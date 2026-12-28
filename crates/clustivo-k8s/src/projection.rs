//! Projects `kube::api::DynamicObject` instances into lean [`ResourceRecord`] DTOs, evaluates
//! CRD `additionalPrinterColumns` JSONPath expressions, and computes [`DerivedPodHealth`].

use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use clustivo_types::{
    ClusterId, CpuMillicores, DerivedPodHealth, HealthLevel, MemoryBytes, ObjectKey,
    PodStateBreakdown, ResourceKindRef, ResourceRecord, ResourceUid,
};
use kube::api::DynamicObject;
use serde_json::Value;

use crate::codec::{base64_decode, base64_encode, parse_rfc3339_to_epoch_ms};
use crate::discovery::PrinterColumnSpec;

/// Projects a [`DynamicObject`] into a lean [`ResourceRecord`] suitable for 100k+ row virtualized
/// tables (stripping `managedFields` and Secret `.data` values from `summary_json`).
#[must_use]
pub fn project_dynamic_object(
    cluster_id: &ClusterId,
    kind: &ResourceKindRef,
    obj: &DynamicObject,
    printer_columns: &[PrinterColumnSpec],
) -> ResourceRecord {
    let name = obj.metadata.name.clone().unwrap_or_default();
    let namespace = obj.metadata.namespace.clone();
    let uid_str = obj.metadata.uid.clone().unwrap_or_else(|| {
        format!(
            "{}/{}/{}",
            kind.canonical_key(),
            namespace.as_deref().unwrap_or("_"),
            name
        )
    });
    let uid = ResourceUid::new(uid_str);
    let resource_version = obj.metadata.resource_version.clone().unwrap_or_default();
    let created_at_epoch_ms = obj
        .metadata
        .creation_timestamp
        .as_ref()
        .and_then(|ts| parse_rfc3339_to_epoch_ms(&ts.0.to_string()))
        .unwrap_or(0);

    let is_secret = kind.group.is_empty() && kind.kind == "Secret";
    let labels: BTreeMap<String, String> = obj.metadata.labels.clone().unwrap_or_default();
    let annotations: BTreeMap<String, String> = sanitize_record_annotations(
        is_secret,
        obj.metadata.annotations.clone().unwrap_or_default(),
    );
    let owner_uids: Vec<ResourceUid> = obj
        .metadata
        .owner_references
        .as_ref()
        .map(|refs| {
            refs.iter()
                .map(|r| ResourceUid::new(r.uid.clone()))
                .collect()
        })
        .unwrap_or_default();

    let mut record = ResourceRecord {
        key: ObjectKey {
            cluster_id: cluster_id.clone(),
            kind: kind.clone(),
            namespace,
            name,
            uid,
        },
        resource_version,
        created_at_epoch_ms,
        labels,
        annotations,
        owner_uids,
        status_phase: "Active".to_owned(),
        health: HealthLevel::Unknown,
        derived_pod_health: None,
        restarts: None,
        node_name: None,
        pod_ip: None,
        ready_ratio: None,
        cpu_usage_m: None,
        cpu_request_m: None,
        cpu_limit_m: None,
        mem_usage_bytes: None,
        mem_request_bytes: None,
        mem_limit_bytes: None,
        extra_columns: BTreeMap::new(),
        summary_json: Some(std::sync::Arc::new(build_thin_summary_json(kind, obj))),
    };

    populate_kind_specific_fields(kind, obj, &mut record);

    // Evaluate CRD additionalPrinterColumns, avoiding full DynamicObject serialization (and
    // cloning `managedFields` / `obj.data`) by lazily serializing only `metadata` without
    // `managedFields` when a printer column explicitly targets `metadata.*`.
    if !printer_columns.is_empty() && !is_secret {
        let mut light_meta_val: Option<Value> = None;
        let now_ms = current_epoch_ms();
        for col in printer_columns {
            let p = col
                .json_path
                .trim()
                .trim_start_matches('$')
                .trim_start_matches('.');
            let rendered = if p == "apiVersion" {
                Some(
                    obj.types
                        .as_ref()
                        .map(|t| t.api_version.clone())
                        .unwrap_or_else(|| {
                            if kind.group.is_empty() {
                                kind.version.clone()
                            } else {
                                format!("{}/{}", kind.group, kind.version)
                            }
                        }),
                )
            } else if p == "kind" {
                Some(
                    obj.types
                        .as_ref()
                        .map(|t| t.kind.clone())
                        .unwrap_or_else(|| kind.kind.clone()),
                )
            } else if p == "metadata" || p.starts_with("metadata.") || p.starts_with("metadata[") {
                let meta_wrapper = light_meta_val.get_or_insert_with(|| {
                    let mut meta = obj.metadata.clone();
                    meta.managed_fields = None;
                    let meta_json = serde_json::to_value(meta).unwrap_or(Value::Null);
                    serde_json::json!({ "metadata": meta_json })
                });
                eval_simple_jsonpath(meta_wrapper, &col.json_path)
                    .or_else(|| eval_simple_jsonpath(&obj.data, &col.json_path))
            } else {
                eval_simple_jsonpath(&obj.data, &col.json_path)
            };
            if let Some(rendered) = rendered {
                let formatted = if col.column_type.eq_ignore_ascii_case("date") {
                    parse_rfc3339_to_epoch_ms(&rendered)
                        .map(|ts| format_relative_age(ts, now_ms))
                        .unwrap_or(rendered)
                } else {
                    rendered
                };
                record.extra_columns.insert(col.name.clone(), formatted);
            }
        }
    }

    record
}

/// Computes rolled-up [`DerivedPodHealth`] for a parent workload from its child Pod records.
#[must_use]
pub fn compute_derived_pod_health(pods: &[&ResourceRecord]) -> DerivedPodHealth {
    if pods.is_empty() {
        return DerivedPodHealth {
            worst_state: "ScaledToZero".to_owned(),
            worst_count: 0,
            other_problem_count: 0,
            ready_pods: 0,
            total_pods: 0,
            total_restarts: 0,
            breakdown: Vec::new(),
        };
    }

    let mut counts: BTreeMap<String, (u32, HealthLevel)> = BTreeMap::new();
    let mut ready_pods: u32 = 0;
    let mut total_restarts: u32 = 0;

    for pod in pods {
        if let Some((ready, total)) = pod.ready_ratio
            && total > 0
            && ready == total
        {
            ready_pods = ready_pods.saturating_add(1);
        }
        total_restarts = total_restarts.saturating_add(pod.restarts.unwrap_or(0));
        let entry = counts
            .entry(pod.status_phase.clone())
            .or_insert((0, pod.health));
        entry.0 = entry.0.saturating_add(1);
        if severity_rank(pod.health) > severity_rank(entry.1) {
            entry.1 = pod.health;
        }
    }

    let mut breakdown: Vec<PodStateBreakdown> = counts
        .into_iter()
        .map(|(state, (count, health))| PodStateBreakdown {
            state,
            count,
            health,
        })
        .collect();
    breakdown.sort_by(|a, b| {
        severity_rank(b.health)
            .cmp(&severity_rank(a.health))
            .then_with(|| pod_state_priority(&b.state).cmp(&pod_state_priority(&a.state)))
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| a.state.cmp(&b.state))
    });

    let worst = &breakdown[0];
    let other_problem_count: u32 = breakdown
        .iter()
        .skip(1)
        .filter(|b| b.health != HealthLevel::Healthy)
        .map(|b| b.count)
        .sum();

    DerivedPodHealth {
        worst_state: worst.state.clone(),
        worst_count: worst.count,
        other_problem_count,
        ready_pods,
        total_pods: u32::try_from(pods.len()).unwrap_or(u32::MAX),
        total_restarts,
        breakdown,
    }
}

const MAX_SIMPLE_JSONPATH_DEPTH: usize = 32;
const MAX_SIMPLE_JSONPATH_NODES: usize = 1024;

fn current_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

/// Formats an RFC3339 timestamp (in epoch ms) as a kubectl-style relative age (`12s`, `5m`, `3h`, `4d`).
#[must_use]
pub fn format_relative_age(timestamp_epoch_ms: i64, now_epoch_ms: i64) -> String {
    let diff_ms = now_epoch_ms.saturating_sub(timestamp_epoch_ms);
    if diff_ms <= 0 {
        return "0s".to_owned();
    }
    let secs = diff_ms / 1_000;
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3_600 {
        format!("{}m", secs / 60)
    } else if secs < 86_400 {
        format!("{}h", secs / 3_600)
    } else {
        format!("{}d", secs / 86_400)
    }
}

/// Evaluates a Kubernetes `additionalPrinterColumns` JSONPath expression (supporting `.a.b`,
/// escaped dots `\.`, multi-match `[*]`, positive & negative indices `[-1]`, filter predicates
/// `[?(@.type=='Ready')]`, and chained brackets `[?(@.type=='Ready')][0].status`).
#[must_use]
pub fn eval_simple_jsonpath(root: &Value, json_path: &str) -> Option<String> {
    eval_simple_jsonpath_depth(root, json_path, 0)
}

fn eval_simple_jsonpath_depth(root: &Value, json_path: &str, depth: usize) -> Option<String> {
    if depth >= MAX_SIMPLE_JSONPATH_DEPTH {
        return None;
    }
    let mut path = json_path.trim();
    if path.is_empty() {
        return None;
    }
    if let Some(stripped) = path.strip_prefix('$') {
        path = stripped;
    }
    if let Some(stripped) = path.strip_prefix('.') {
        path = stripped;
    }
    if path.is_empty() {
        return value_to_column_string(root);
    }

    // Zero-allocation fast path for simple dotted paths (e.g. `.status.phase`, `.spec.replicas`).
    if depth == 0 && !path.contains(['[', ']', '\\', '\'', '"']) {
        let mut cursor = root;
        for seg in path.split('.') {
            if seg.is_empty() {
                continue;
            }
            cursor = cursor.get(seg)?;
        }
        return value_to_column_string(cursor);
    }

    let mut current: Vec<&Value> = vec![root];
    for segment in split_jsonpath_segments(path) {
        let (field_raw, brackets) = parse_segment_field_and_brackets(segment)?;
        if !field_raw.is_empty() {
            let field = unescape_jsonpath_key(field_raw);
            let mut next = Vec::new();
            for node in current {
                if let Some(child) = node.get(&field) {
                    next.push(child);
                    if next.len() >= MAX_SIMPLE_JSONPATH_NODES {
                        break;
                    }
                }
            }
            current = next;
            if current.is_empty() {
                return None;
            }
        }

        let mut is_filtered_sequence = false;
        for inner_raw in brackets {
            let inner = inner_raw.trim();
            if inner == "*" {
                let mut next = Vec::new();
                for node in current {
                    match node {
                        Value::Array(arr) => {
                            for item in arr {
                                next.push(item);
                                if next.len() >= MAX_SIMPLE_JSONPATH_NODES {
                                    break;
                                }
                            }
                        }
                        Value::Object(map) => {
                            for item in map.values() {
                                next.push(item);
                                if next.len() >= MAX_SIMPLE_JSONPATH_NODES {
                                    break;
                                }
                            }
                        }
                        _ => {}
                    }
                    if next.len() >= MAX_SIMPLE_JSONPATH_NODES {
                        break;
                    }
                }
                current = next;
                is_filtered_sequence = true;
            } else if let Ok(idx) = inner.parse::<isize>() {
                if is_filtered_sequence {
                    let resolved = resolve_array_index(current.len(), idx);
                    current = resolved
                        .and_then(|i| current.get(i).copied())
                        .into_iter()
                        .collect();
                } else {
                    let mut next = Vec::new();
                    for node in current {
                        if let Some(arr) = node.as_array()
                            && let Some(resolved) = resolve_array_index(arr.len(), idx)
                            && let Some(item) = arr.get(resolved)
                        {
                            next.push(item);
                            if next.len() >= MAX_SIMPLE_JSONPATH_NODES {
                                break;
                            }
                        }
                    }
                    current = next;
                }
                is_filtered_sequence = false;
            } else if let Some(filter_raw) = inner.strip_prefix('?') {
                let mut cond = filter_raw.trim();
                if let Some(stripped) = cond.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
                    cond = stripped.trim();
                }
                let (lhs_raw, op_eq, rhs_raw) = if let Some((l, r)) = cond.split_once("==") {
                    (l, true, r)
                } else if let Some((l, r)) = cond.split_once("!=") {
                    (l, false, r)
                } else {
                    return None;
                };
                let lhs = lhs_raw
                    .trim()
                    .strip_prefix('@')
                    .unwrap_or(lhs_raw.trim())
                    .trim();
                let expected = rhs_raw.trim().trim_matches('\'').trim_matches('"');
                let mut next = Vec::new();
                for node in current {
                    if let Some(arr) = node.as_array() {
                        for item in arr {
                            let actual = eval_simple_jsonpath_depth(item, lhs, depth + 1);
                            let matched = if op_eq {
                                actual.as_deref() == Some(expected)
                            } else {
                                actual.as_deref() != Some(expected)
                            };
                            if matched {
                                next.push(item);
                                if next.len() >= MAX_SIMPLE_JSONPATH_NODES {
                                    break;
                                }
                            }
                        }
                    }
                    if next.len() >= MAX_SIMPLE_JSONPATH_NODES {
                        break;
                    }
                }
                current = next;
                is_filtered_sequence = true;
            } else {
                let key = unescape_jsonpath_key(inner.trim_matches('\'').trim_matches('"'));
                let mut next = Vec::new();
                for node in current {
                    if let Some(child) = node.get(&key) {
                        next.push(child);
                        if next.len() >= MAX_SIMPLE_JSONPATH_NODES {
                            break;
                        }
                    }
                }
                current = next;
                is_filtered_sequence = false;
            }

            if current.is_empty() {
                return None;
            }
        }
    }

    let rendered: Vec<String> = current
        .into_iter()
        .filter_map(value_to_column_string)
        .collect();
    if rendered.is_empty() {
        None
    } else {
        Some(rendered.join(","))
    }
}

fn resolve_array_index(len: usize, idx: isize) -> Option<usize> {
    if idx >= 0 {
        let u = idx.unsigned_abs();
        (u < len).then_some(u)
    } else {
        let offset = idx.unsigned_abs();
        len.checked_sub(offset)
    }
}

fn unescape_jsonpath_key(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\'
            && let Some(next) = chars.next()
        {
            out.push(next);
            continue;
        }
        out.push(ch);
    }
    out
}

fn parse_segment_field_and_brackets(segment: &str) -> Option<(&str, Vec<&str>)> {
    let bytes = segment.as_bytes();
    let mut first_bracket = None;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'[' {
            first_bracket = Some(i);
            break;
        }
        i += 1;
    }

    let Some(start_idx) = first_bracket else {
        return Some((segment, Vec::new()));
    };
    let field = &segment[..start_idx];
    let mut brackets = Vec::new();
    let mut pos = start_idx;
    while pos < bytes.len() {
        if bytes[pos] != b'[' {
            return None;
        }
        let mut depth = 0usize;
        let mut quote: Option<u8> = None;
        let mut j = pos;
        let mut found_end = None;
        while j < bytes.len() {
            let b = bytes[j];
            if let Some(q) = quote {
                if b == b'\\' {
                    j += 2;
                    continue;
                }
                if b == q {
                    quote = None;
                }
            } else {
                match b {
                    b'\'' | b'"' => quote = Some(b),
                    b'[' => depth += 1,
                    b']' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            found_end = Some(j);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            j += 1;
        }
        let end_idx = found_end?;
        brackets.push(&segment[pos + 1..end_idx]);
        pos = end_idx + 1;
    }
    Some((field, brackets))
}

fn split_jsonpath_segments(path: &str) -> Vec<&str> {
    let mut segments = Vec::new();
    let mut start = 0;
    let mut bracket_depth = 0usize;
    let mut quote: Option<u8> = None;
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'\\' if bracket_depth == 0 => {
                i += 2;
                continue;
            }
            b'\'' | b'"' => quote = Some(b),
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b'.' if bracket_depth == 0 => {
                if i > start {
                    segments.push(&path[start..i]);
                }
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if start < path.len() {
        segments.push(&path[start..]);
    }
    segments
}

fn value_to_column_string(val: &Value) -> Option<String> {
    match val {
        Value::Null => None,
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        Value::String(s) => Some(s.clone()),
        Value::Array(arr) => {
            let rendered: Vec<String> = arr.iter().filter_map(value_to_column_string).collect();
            if rendered.is_empty() {
                None
            } else {
                Some(rendered.join(","))
            }
        }
        Value::Object(_) => Some(val.to_string()),
    }
}

pub(crate) const REDACTED_ANNOTATION_VALUE: &str = "[REDACTED]";

pub(crate) fn is_last_applied_configuration_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower == "kubectl.kubernetes.io/last-applied-configuration"
        || lower.ends_with("/last-applied-configuration")
}

pub(crate) fn is_sensitive_secret_annotation_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower == "kubectl.kubernetes.io/last-applied-configuration"
        || lower.ends_with("/last-applied-configuration")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("token")
        || lower.contains("credential")
        || lower.contains("private-key")
        || lower.contains("private_key")
        || lower.contains("api-key")
        || lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("authorization")
}

fn sanitize_record_annotations(
    is_secret: bool,
    mut annotations: BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    if is_secret {
        for (k, v) in &mut annotations {
            if is_sensitive_secret_annotation_key(k) {
                *v = REDACTED_ANNOTATION_VALUE.to_owned();
            }
        }
    } else {
        annotations.retain(|k, _| !is_last_applied_configuration_key(k));
    }
    annotations
}

fn is_public_cert_candidate_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    if lower.ends_with(".key")
        || lower.contains("private")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("token")
    {
        return false;
    }
    matches!(
        lower.as_str(),
        "tls.crt" | "ca.crt" | "cert.pem" | "certificate.crt" | "server.crt"
    ) || lower.ends_with(".crt")
        || lower.ends_with(".pem")
}

/// Extracts strictly `-----BEGIN CERTIFICATE-----` ... `-----END CERTIFICATE-----` PEM blocks,
/// discarding any private keys or other sensitive PEM sections.
fn extract_public_pem_cert_blocks(text: &str) -> Vec<String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut blocks = Vec::new();
    let mut cursor = text;
    while let Some(start) = cursor.find(BEGIN) {
        let rest = &cursor[start..];
        let Some(end_rel) = rest.find(END) else {
            break;
        };
        let end_pos = end_rel + END.len();
        blocks.push(rest[..end_pos].trim().to_owned());
        cursor = &rest[end_pos..];
    }
    blocks
}

fn extract_public_cert_payload(key: &str, raw_val: &str, is_base64: bool) -> Option<String> {
    if !is_public_cert_candidate_key(key) {
        return None;
    }
    let decoded_bytes = if is_base64 {
        if let Ok(decoded) = base64_decode(raw_val) {
            decoded
        } else {
            // Allow direct PEM strings in test/synthetic payloads, extracting only CERTIFICATE blocks.
            let blocks = extract_public_pem_cert_blocks(raw_val);
            return (!blocks.is_empty()).then(|| blocks.join("\n"));
        }
    } else {
        raw_val.as_bytes().to_vec()
    };

    if decoded_bytes.is_empty() {
        return None;
    }

    if let Ok(text) = std::str::from_utf8(&decoded_bytes) {
        let blocks = extract_public_pem_cert_blocks(text);
        if !blocks.is_empty() {
            return Some(blocks.join("\n"));
        }
        return None;
    }

    // Raw ASN.1 DER X.509 certificate (starts with SEQUENCE tag 0x30) under a `.crt` key.
    if key.to_ascii_lowercase().ends_with(".crt") && decoded_bytes.first() == Some(&0x30) {
        return Some(base64_encode(&decoded_bytes));
    }

    None
}

fn build_thin_summary_json(kind: &ResourceKindRef, obj: &DynamicObject) -> Value {
    let is_secret = kind.group.is_empty() && kind.kind == "Secret";
    let is_configmap = kind.group.is_empty() && kind.kind == "ConfigMap";
    let mut data = if let Some(root) = obj.data.as_object() {
        let mut out = serde_json::Map::with_capacity(root.len());
        for (k, v) in root {
            if k == "managedFields" {
                continue;
            }
            if is_secret && (k == "data" || k == "stringData") {
                continue;
            }
            if is_configmap && (k == "data" || k == "binaryData") {
                continue;
            }
            if k == "metadata"
                && let Some(meta) = v.as_object()
            {
                let mut clean_meta = serde_json::Map::with_capacity(meta.len());
                for (mk, mv) in meta {
                    if mk == "managedFields" {
                        continue;
                    }
                    if mk == "annotations"
                        && let Some(anns) = mv.as_object()
                    {
                        let mut clean_anns = serde_json::Map::with_capacity(anns.len());
                        for (ak, av) in anns {
                            if is_secret {
                                if is_sensitive_secret_annotation_key(ak) {
                                    clean_anns.insert(
                                        ak.clone(),
                                        Value::String(REDACTED_ANNOTATION_VALUE.to_owned()),
                                    );
                                } else {
                                    clean_anns.insert(ak.clone(), av.clone());
                                }
                            } else if !is_last_applied_configuration_key(ak) {
                                clean_anns.insert(ak.clone(), av.clone());
                            }
                        }
                        clean_meta.insert(mk.clone(), Value::Object(clean_anns));
                    } else {
                        clean_meta.insert(mk.clone(), mv.clone());
                    }
                }
                out.insert(k.clone(), Value::Object(clean_meta));
            } else {
                out.insert(k.clone(), v.clone());
            }
        }
        Value::Object(out)
    } else {
        obj.data.clone()
    };

    if is_configmap && let (Some(src), Some(dst)) = (obj.data.as_object(), data.as_object_mut()) {
        // Omit raw ConfigMap payloads from list cache; retain key names for key-only diffs/counts.
        let mut key_names = BTreeSet::new();
        if let Some(Value::Object(cm_data)) = src.get("data") {
            key_names.extend(cm_data.keys().cloned());
        }
        if let Some(Value::Object(cm_bin)) = src.get("binaryData") {
            key_names.extend(cm_bin.keys().cloned());
        }
        if !key_names.is_empty() {
            let keys: Vec<Value> = key_names.into_iter().map(Value::String).collect();
            dst.insert("dataKeys".to_owned(), Value::Array(keys));
        }
    }

    if is_secret {
        // Never keep decoded/raw Secret payload values, private keys, or sensitive annotations
        // inside cache. Preserve key names (`dataKeys`) and strictly public X.509 certificates
        // (`publicCerts`) so TLS expiry inspection works on live clusters without caching `tls.key`.
        if let (Some(src), Some(dst)) = (obj.data.as_object(), data.as_object_mut()) {
            let mut key_names = BTreeSet::new();
            let mut public_certs = serde_json::Map::new();

            if let Some(Value::Object(secret_data)) = src.get("data") {
                for (k, v) in secret_data {
                    if let Some(s) = v.as_str()
                        && let Some(cert_payload) = extract_public_cert_payload(k, s, true)
                    {
                        public_certs.insert(k.clone(), Value::String(cert_payload));
                    }
                    key_names.insert(k.clone());
                }
            }
            if let Some(Value::Object(string_data)) = src.get("stringData") {
                for (k, v) in string_data {
                    if !public_certs.contains_key(k)
                        && let Some(s) = v.as_str()
                        && let Some(cert_payload) = extract_public_cert_payload(k, s, false)
                    {
                        public_certs.insert(k.clone(), Value::String(cert_payload));
                    }
                    key_names.insert(k.clone());
                }
            }
            if !key_names.is_empty() {
                let keys: Vec<Value> = key_names.into_iter().map(Value::String).collect();
                dst.insert("dataKeys".to_owned(), Value::Array(keys));
            }
            if !public_certs.is_empty() {
                dst.insert("publicCerts".to_owned(), Value::Object(public_certs));
            }
        }
    }
    if let Some(owner_refs) = obj
        .metadata
        .owner_references
        .as_ref()
        .filter(|r| !r.is_empty())
        && let Ok(refs_json) = serde_json::to_value(owner_refs)
        && let Some(root) = data.as_object_mut()
    {
        let meta = root
            .entry("metadata".to_owned())
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
        if let Some(meta_obj) = meta.as_object_mut() {
            meta_obj
                .entry("ownerReferences".to_owned())
                .or_insert(refs_json);
        }
    }
    redact_eso_object_in_place(&kind.group, &kind.kind, &mut data);
    data
}

fn is_sensitive_eso_header_or_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("authorization")
        || lower.contains("token")
        || lower.contains("apikey")
        || lower.contains("api-key")
        || lower.contains("api_key")
        || lower.contains("password")
        || lower.contains("secret")
}

fn redact_eso_headers_map(map: &mut serde_json::Map<String, Value>) {
    for (k, v) in map.iter_mut() {
        if is_sensitive_eso_header_or_key(k) {
            *v = Value::String(REDACTED_ANNOTATION_VALUE.to_owned());
        }
    }
}

fn redact_eso_value_recursive(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if k.eq_ignore_ascii_case("headers")
                    && let Value::Object(hdrs) = v
                {
                    redact_eso_headers_map(hdrs);
                    continue;
                }
                match v {
                    Value::Object(_) | Value::Array(_) => redact_eso_value_recursive(v),
                    Value::Null => {}
                    _ if is_sensitive_eso_header_or_key(k) => {
                        *v = Value::String(REDACTED_ANNOTATION_VALUE.to_owned());
                    }
                    _ => {}
                }
            }
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                redact_eso_value_recursive(item);
            }
        }
        _ => {}
    }
}

/// Redacts sensitive inline payloads on External Secrets Operator resources in place:
/// - `generators.external-secrets.io/*/Fake`: replaces all values under `spec.data` with `"[REDACTED]"`.
/// - `external-secrets.io/*/{SecretStore,ClusterSecretStore}` and
///   `generators.external-secrets.io/*/Webhook`: redacts any header/map entries whose key
///   (case-insensitive) contains `authorization`, `token`, `apikey`, `api-key`, `api_key`,
///   `password`, or `secret` with `"[REDACTED]"`.
pub(crate) fn redact_eso_object_in_place(group: &str, kind: &str, data: &mut Value) {
    if group == "generators.external-secrets.io" && kind == "Fake" {
        if let Some(spec_data) = data.pointer_mut("/spec/data") {
            match spec_data {
                Value::Object(map) => {
                    for v in map.values_mut() {
                        *v = Value::String(REDACTED_ANNOTATION_VALUE.to_owned());
                    }
                }
                Value::Array(items) => {
                    for item in items.iter_mut() {
                        if let Some(obj) = item.as_object_mut()
                            && let Some(val) = obj.get_mut("value")
                        {
                            *val = Value::String(REDACTED_ANNOTATION_VALUE.to_owned());
                        }
                    }
                }
                _ => {}
            }
        }
        return;
    }

    let should_redact_maps = (group == "external-secrets.io"
        && matches!(kind, "SecretStore" | "ClusterSecretStore"))
        || (group == "generators.external-secrets.io" && kind == "Webhook");
    if should_redact_maps && let Some(spec) = data.get_mut("spec") {
        redact_eso_value_recursive(spec);
    }
}

fn populate_kind_specific_fields(
    kind: &ResourceKindRef,
    obj: &DynamicObject,
    record: &mut ResourceRecord,
) {
    let data = &obj.data;
    match (kind.group.as_str(), kind.kind.as_str()) {
        ("", "Pod") => project_pod(obj, data, record),
        ("", "Node") => project_node(data, record),
        ("apps", "Deployment") | ("apps", "ReplicaSet") => project_deployment_like(data, record),
        ("apps", "StatefulSet") => project_statefulset(data, record),
        ("apps", "DaemonSet") => project_daemonset(data, record),
        ("batch", "Job") => project_job(data, record),
        ("batch", "CronJob") => project_cronjob(data, record),
        ("", "Service") => project_service(data, record),
        ("networking.k8s.io", "Ingress") => project_ingress(obj, data, record),
        ("gateway.networking.k8s.io", "Gateway") => project_gateway(data, record),
        ("gateway.networking.k8s.io", "HTTPRoute") => project_http_route(data, record),
        ("resource.k8s.io", "ResourceSlice") => project_resource_slice(data, record),
        ("resource.k8s.io", "ResourceClaim") => project_resource_claim(data, record),
        ("resource.k8s.io", "ResourceClaimTemplate") => {
            project_resource_claim_template(data, record);
        }
        ("resource.k8s.io", "DeviceClass") => project_device_class(data, record),
        ("", "PersistentVolumeClaim") | ("", "PersistentVolume") => project_pv_pvc(data, record),
        ("storage.k8s.io", "StorageClass") => project_storage_class(data, record),
        ("", "Namespace") => project_namespace(data, record),
        ("", "Secret") => project_secret(data, record),
        ("", "ConfigMap") => project_configmap(data, record),
        ("", "Event") | ("events.k8s.io", "Event") => project_event(data, record),
        _ => project_generic_status(data, record),
    }
}

fn parse_container_resources(c: &Value) -> (Option<u64>, Option<u64>, Option<u64>, Option<u64>) {
    let cpu_req = c
        .pointer("/resources/requests/cpu")
        .and_then(Value::as_str)
        .and_then(|s| CpuMillicores::parse_k8s(s).ok())
        .map(CpuMillicores::as_millicores);
    let cpu_lim = c
        .pointer("/resources/limits/cpu")
        .and_then(Value::as_str)
        .and_then(|s| CpuMillicores::parse_k8s(s).ok())
        .map(CpuMillicores::as_millicores);
    let mem_req = c
        .pointer("/resources/requests/memory")
        .and_then(Value::as_str)
        .and_then(|s| MemoryBytes::parse_k8s(s).ok())
        .map(MemoryBytes::as_bytes);
    let mem_lim = c
        .pointer("/resources/limits/memory")
        .and_then(Value::as_str)
        .and_then(|s| MemoryBytes::parse_k8s(s).ok())
        .map(MemoryBytes::as_bytes);
    (cpu_req, cpu_lim, mem_req, mem_lim)
}

fn pick_worse_container_reason(current: Option<String>, candidate: String) -> Option<String> {
    match current {
        None => Some(candidate),
        Some(prev) => {
            if pod_state_priority(&candidate) > pod_state_priority(&prev) {
                Some(candidate)
            } else {
                Some(prev)
            }
        }
    }
}

fn project_pod(obj: &DynamicObject, data: &Value, record: &mut ResourceRecord) {
    record.node_name = data
        .pointer("/spec/nodeName")
        .and_then(Value::as_str)
        .map(str::to_owned);
    record.pod_ip = data
        .pointer("/status/podIP")
        .and_then(Value::as_str)
        .map(str::to_owned);

    // Compute effective Pod CPU & Memory requests and limits including initContainers and
    // K8s 1.28+ native sidecar initContainers (`restartPolicy: Always`).
    let mut app_cpu_req = 0u64;
    let mut app_cpu_lim = 0u64;
    let mut app_mem_req = 0u64;
    let mut app_mem_lim = 0u64;
    let mut has_cpu_req = false;
    let mut has_cpu_lim = false;
    let mut has_mem_req = false;
    let mut has_mem_lim = false;

    if let Some(containers) = data.pointer("/spec/containers").and_then(Value::as_array) {
        for c in containers {
            let (cr, cl, mr, ml) = parse_container_resources(c);
            if let Some(v) = cr {
                app_cpu_req = app_cpu_req.saturating_add(v);
                has_cpu_req = true;
            }
            if let Some(v) = cl {
                app_cpu_lim = app_cpu_lim.saturating_add(v);
                has_cpu_lim = true;
            }
            if let Some(v) = mr {
                app_mem_req = app_mem_req.saturating_add(v);
                has_mem_req = true;
            }
            if let Some(v) = ml {
                app_mem_lim = app_mem_lim.saturating_add(v);
                has_mem_lim = true;
            }
        }
    }

    let mut sidecar_cpu_req = 0u64;
    let mut sidecar_cpu_lim = 0u64;
    let mut sidecar_mem_req = 0u64;
    let mut sidecar_mem_lim = 0u64;
    let mut max_init_cpu_req = 0u64;
    let mut max_init_cpu_lim = 0u64;
    let mut max_init_mem_req = 0u64;
    let mut max_init_mem_lim = 0u64;

    if let Some(init_containers) = data
        .pointer("/spec/initContainers")
        .and_then(Value::as_array)
    {
        for c in init_containers {
            let is_sidecar = c
                .get("restartPolicy")
                .and_then(Value::as_str)
                .is_some_and(|p| p == "Always");
            let (cr, cl, mr, ml) = parse_container_resources(c);
            if is_sidecar {
                if let Some(v) = cr {
                    sidecar_cpu_req = sidecar_cpu_req.saturating_add(v);
                    max_init_cpu_req = max_init_cpu_req.max(sidecar_cpu_req);
                    has_cpu_req = true;
                }
                if let Some(v) = cl {
                    sidecar_cpu_lim = sidecar_cpu_lim.saturating_add(v);
                    max_init_cpu_lim = max_init_cpu_lim.max(sidecar_cpu_lim);
                    has_cpu_lim = true;
                }
                if let Some(v) = mr {
                    sidecar_mem_req = sidecar_mem_req.saturating_add(v);
                    max_init_mem_req = max_init_mem_req.max(sidecar_mem_req);
                    has_mem_req = true;
                }
                if let Some(v) = ml {
                    sidecar_mem_lim = sidecar_mem_lim.saturating_add(v);
                    max_init_mem_lim = max_init_mem_lim.max(sidecar_mem_lim);
                    has_mem_lim = true;
                }
            } else {
                if let Some(v) = cr {
                    max_init_cpu_req = max_init_cpu_req.max(sidecar_cpu_req.saturating_add(v));
                    has_cpu_req = true;
                }
                if let Some(v) = cl {
                    max_init_cpu_lim = max_init_cpu_lim.max(sidecar_cpu_lim.saturating_add(v));
                    has_cpu_lim = true;
                }
                if let Some(v) = mr {
                    max_init_mem_req = max_init_mem_req.max(sidecar_mem_req.saturating_add(v));
                    has_mem_req = true;
                }
                if let Some(v) = ml {
                    max_init_mem_lim = max_init_mem_lim.max(sidecar_mem_lim.saturating_add(v));
                    has_mem_lim = true;
                }
            }
        }
    }

    if has_cpu_req {
        record.cpu_request_m = Some(
            app_cpu_req
                .saturating_add(sidecar_cpu_req)
                .max(max_init_cpu_req),
        );
    }
    if has_cpu_lim {
        record.cpu_limit_m = Some(
            app_cpu_lim
                .saturating_add(sidecar_cpu_lim)
                .max(max_init_cpu_lim),
        );
    }
    if has_mem_req {
        record.mem_request_bytes = Some(
            app_mem_req
                .saturating_add(sidecar_mem_req)
                .max(max_init_mem_req),
        );
    }
    if has_mem_lim {
        record.mem_limit_bytes = Some(
            app_mem_lim
                .saturating_add(sidecar_mem_lim)
                .max(max_init_mem_lim),
        );
    }

    let container_statuses = data
        .pointer("/status/containerStatuses")
        .and_then(Value::as_array);
    let init_container_statuses = data
        .pointer("/status/initContainerStatuses")
        .and_then(Value::as_array);
    let total_containers = data
        .pointer("/spec/containers")
        .and_then(Value::as_array)
        .map_or(0, Vec::len) as u32;

    let mut ready_count = 0u32;
    let mut restarts = 0u32;
    let mut container_reason: Option<String> = None;

    // Inspect initContainerStatuses for `Init:` failures and init container restarts.
    if let Some(init_statuses) = init_container_statuses {
        for st in init_statuses {
            let rc = st
                .get("restartCount")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);
            restarts = restarts.saturating_add(rc);

            if let Some(reason) = st
                .pointer("/state/waiting/reason")
                .and_then(Value::as_str)
                .filter(|r| !r.is_empty() && *r != "PodInitializing")
            {
                container_reason =
                    pick_worse_container_reason(container_reason, format!("Init:{reason}"));
            } else if let Some(term) = st.pointer("/state/terminated") {
                let exit_code = term.get("exitCode").and_then(Value::as_i64).unwrap_or(0);
                let reason = term
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if exit_code != 0 || (!reason.is_empty() && reason != "Completed") {
                    let label = if !reason.is_empty() {
                        format!("Init:{reason}")
                    } else {
                        format!("Init:ExitCode:{exit_code}")
                    };
                    container_reason = pick_worse_container_reason(container_reason, label);
                }
            } else if let Some(reason) = st
                .pointer("/lastState/terminated/reason")
                .and_then(Value::as_str)
                .filter(|r| *r == "OOMKilled")
                && !st.get("ready").and_then(Value::as_bool).unwrap_or(false)
                && st.pointer("/state/running").is_none()
            {
                container_reason =
                    pick_worse_container_reason(container_reason, format!("Init:{reason}"));
            }
        }
    }

    if let Some(statuses) = container_statuses {
        for st in statuses {
            if st.get("ready").and_then(Value::as_bool).unwrap_or(false) {
                ready_count += 1;
            }
            let rc = st
                .get("restartCount")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);
            restarts = restarts.saturating_add(rc);

            if let Some(reason) = st
                .pointer("/state/waiting/reason")
                .and_then(Value::as_str)
                .filter(|r| !r.is_empty())
            {
                container_reason = pick_worse_container_reason(container_reason, reason.to_owned());
            } else if let Some(reason) = st
                .pointer("/state/terminated/reason")
                .and_then(Value::as_str)
                .filter(|r| !r.is_empty() && *r != "Completed")
            {
                container_reason = pick_worse_container_reason(container_reason, reason.to_owned());
            } else if let Some(reason) = st
                .pointer("/lastState/terminated/reason")
                .and_then(Value::as_str)
                .filter(|r| *r == "OOMKilled")
                && !st.get("ready").and_then(Value::as_bool).unwrap_or(false)
            {
                container_reason = pick_worse_container_reason(container_reason, reason.to_owned());
            }
        }
    }

    record.ready_ratio = Some((ready_count, total_containers));
    record.restarts = Some(restarts);

    let phase = data
        .pointer("/status/phase")
        .and_then(Value::as_str)
        .unwrap_or("Unknown");
    let status_text = if obj.metadata.deletion_timestamp.is_some() {
        "Terminating".to_owned()
    } else if let Some(reason) = container_reason {
        reason
    } else if let Some(reason) = data.pointer("/status/reason").and_then(Value::as_str)
        && !reason.is_empty()
    {
        reason.to_owned()
    } else {
        phase.to_owned()
    };

    record.health = classify_pod_health(&status_text, ready_count, total_containers);
    record.status_phase = status_text;
    if let Some(qos) = data.pointer("/status/qosClass").and_then(Value::as_str) {
        record
            .extra_columns
            .insert("QoS".to_owned(), qos.to_owned());
    }
    if let Some(node_name) = data
        .pointer("/spec/nodeName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        record
            .extra_columns
            .insert("Node".to_owned(), node_name.to_owned());
    }
    if let Some(pod_ip) = data
        .pointer("/status/podIP")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        record
            .extra_columns
            .insert("IP".to_owned(), pod_ip.to_owned());
    }
    if let Some(ephem_count) = data
        .pointer("/status/ephemeralContainerStatuses")
        .and_then(Value::as_array)
        .map(Vec::len)
        .filter(|&n| n > 0)
    {
        record
            .extra_columns
            .insert("Ephemeral".to_owned(), ephem_count.to_string());
    }
    if restarts > 0
        && let Some(last_term) = container_statuses.and_then(|statuses| {
            statuses.iter().find_map(|st| {
                let term = st.pointer("/lastState/terminated")?;
                let exit_code = term.get("exitCode").and_then(Value::as_i64).unwrap_or(0);
                let reason = term
                    .get("reason")
                    .and_then(Value::as_str)
                    .filter(|r| !r.is_empty())
                    .unwrap_or("Terminated");
                if exit_code != 0 || reason != "Completed" {
                    Some(format!("{reason} (exit={exit_code})"))
                } else {
                    None
                }
            })
        })
    {
        record
            .extra_columns
            .insert("LastExit".to_owned(), last_term);
    }
}

fn project_node(data: &Value, record: &mut ResourceRecord) {
    let mut ready_status = "Unknown";
    let mut pressure_flags = Vec::new();
    if let Some(conds) = data.pointer("/status/conditions").and_then(Value::as_array) {
        for c in conds {
            let ctype = c.get("type").and_then(Value::as_str).unwrap_or_default();
            let status = c.get("status").and_then(Value::as_str).unwrap_or_default();
            if ctype == "Ready" {
                ready_status = match status {
                    "True" => "Ready",
                    "False" => "NotReady",
                    _ => "Unknown",
                };
            } else if status == "True"
                && (ctype.ends_with("Pressure") || ctype == "NetworkUnavailable")
            {
                pressure_flags.push(ctype.to_owned());
            }
        }
    }
    let unschedulable = data
        .pointer("/spec/unschedulable")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let mut status = ready_status.to_owned();
    if unschedulable {
        status.push_str(",SchedulingDisabled");
    }
    if !pressure_flags.is_empty() {
        record
            .extra_columns
            .insert("Conditions".to_owned(), pressure_flags.join(","));
    }

    record.status_phase = status;
    record.health = match ready_status {
        "Ready" if pressure_flags.is_empty() && !unschedulable => HealthLevel::Healthy,
        "Ready" => HealthLevel::Warning,
        "NotReady" => HealthLevel::Error,
        _ => HealthLevel::Unknown,
    };

    if let Some(cpu) = data
        .pointer("/status/allocatable/cpu")
        .and_then(Value::as_str)
        && let Ok(m) = CpuMillicores::parse_k8s(cpu)
    {
        record.cpu_limit_m = Some(m.as_millicores());
    }
    if let Some(mem) = data
        .pointer("/status/allocatable/memory")
        .and_then(Value::as_str)
        && let Ok(b) = MemoryBytes::parse_k8s(mem)
    {
        record.mem_limit_bytes = Some(b.as_bytes());
    }
    if let Some(ver) = data
        .pointer("/status/nodeInfo/kubeletVersion")
        .and_then(Value::as_str)
    {
        record
            .extra_columns
            .insert("Version".to_owned(), ver.to_owned());
    }
    if let Some(runtime) = data
        .pointer("/status/nodeInfo/containerRuntimeVersion")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        record
            .extra_columns
            .insert("Runtime".to_owned(), runtime.to_owned());
    }
    if let Some(os_img) = data
        .pointer("/status/nodeInfo/osImage")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        record
            .extra_columns
            .insert("OS".to_owned(), os_img.to_owned());
    }
    if let Some(accel_summary) = format_node_accelerators(data) {
        record
            .extra_columns
            .insert("Accelerators".to_owned(), accel_summary);
    }
}

fn is_extended_accelerator_resource(name: &str) -> bool {
    matches!(
        name,
        "nvidia.com/gpu"
            | "amd.com/gpu"
            | "intel.com/gpu"
            | "habana.ai/gaudi"
            | "aws.amazon.com/neuron"
            | "google.com/tpu"
    ) || name.starts_with("nvidia.com/mig-")
}

fn parse_accelerator_count(val: &Value) -> Option<u64> {
    if let Some(n) = val.as_u64() {
        return Some(n);
    }
    let s = val.as_str()?.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(n) = s.parse::<u64>() {
        return Some(n);
    }
    CpuMillicores::parse_k8s(s)
        .ok()
        .map(|m| m.as_millicores() / 1_000)
}

fn format_node_accelerators(data: &Value) -> Option<String> {
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    if let Some(alloc) = data
        .pointer("/status/allocatable")
        .and_then(Value::as_object)
    {
        for (key, val) in alloc {
            if is_extended_accelerator_resource(key)
                && let Some(n) = parse_accelerator_count(val)
                && n > 0
            {
                counts.insert(key.clone(), n);
            }
        }
    }
    if let Some(cap) = data.pointer("/status/capacity").and_then(Value::as_object) {
        for (key, val) in cap {
            if is_extended_accelerator_resource(key)
                && !counts.contains_key(key)
                && let Some(n) = parse_accelerator_count(val)
                && n > 0
            {
                counts.insert(key.clone(), n);
            }
        }
    }
    if counts.is_empty() {
        return None;
    }
    let parts: Vec<String> = counts
        .into_iter()
        .map(|(name, count)| format!("{count}× {name}"))
        .collect();
    Some(parts.join(", "))
}

fn project_deployment_like(data: &Value, record: &mut ResourceRecord) {
    let desired = data
        .pointer("/spec/replicas")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(1);
    let ready = data
        .pointer("/status/readyReplicas")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    record.ready_ratio = Some((ready, desired));
    if desired == 0 {
        record.status_phase = "ScaledToZero".to_owned();
        record.health = HealthLevel::Healthy;
    } else if ready >= desired {
        record.status_phase = "Available".to_owned();
        record.health = HealthLevel::Healthy;
    } else {
        record.status_phase = "Degraded".to_owned();
        record.health = HealthLevel::Warning;
    }
}

fn project_statefulset(data: &Value, record: &mut ResourceRecord) {
    let desired = data
        .pointer("/spec/replicas")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(1);
    let ready = data
        .pointer("/status/readyReplicas")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    record.ready_ratio = Some((ready, desired));
    record.status_phase = if ready >= desired {
        "Ready".to_owned()
    } else {
        "Progressing".to_owned()
    };
    record.health = if ready >= desired {
        HealthLevel::Healthy
    } else {
        HealthLevel::Warning
    };
}

fn project_daemonset(data: &Value, record: &mut ResourceRecord) {
    let desired = data
        .pointer("/status/desiredNumberScheduled")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    let ready = data
        .pointer("/status/numberReady")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    record.ready_ratio = Some((ready, desired));
    record.status_phase = if ready >= desired {
        "Ready".to_owned()
    } else {
        "Degraded".to_owned()
    };
    record.health = if ready >= desired {
        HealthLevel::Healthy
    } else {
        HealthLevel::Warning
    };
}

fn project_job(data: &Value, record: &mut ResourceRecord) {
    let completions_opt = data
        .pointer("/spec/completions")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok());
    let succeeded = data
        .pointer("/status/succeeded")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    let active = data
        .pointer("/status/active")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    let failed = data
        .pointer("/status/failed")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let mut is_complete = false;
    let mut is_failed = false;
    let mut is_suspended = data
        .pointer("/spec/suspend")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    if let Some(conds) = data.pointer("/status/conditions").and_then(Value::as_array) {
        for c in conds {
            let status_true = c.get("status").and_then(Value::as_str) == Some("True");
            if !status_true {
                continue;
            }
            match c.get("type").and_then(Value::as_str) {
                Some("Complete") => is_complete = true,
                Some("Failed") => is_failed = true,
                Some("Suspended") => is_suspended = true,
                _ => {}
            }
        }
    }

    let denominator = completions_opt.unwrap_or_else(|| {
        if is_complete {
            succeeded
        } else {
            succeeded.saturating_add(active)
        }
    });
    record.ready_ratio = Some((succeeded, denominator));

    if is_failed {
        record.status_phase = "Failed".to_owned();
        record.health = HealthLevel::Error;
    } else if is_complete {
        record.status_phase = "Complete".to_owned();
        record.health = HealthLevel::Healthy;
    } else if is_suspended {
        record.status_phase = "Suspended".to_owned();
        record.health = HealthLevel::Warning;
    } else if completions_opt.is_some_and(|c| succeeded >= c) {
        record.status_phase = "Complete".to_owned();
        record.health = HealthLevel::Healthy;
    } else if active > 0 {
        record.status_phase = "Running".to_owned();
        record.health = HealthLevel::Pending;
    } else if failed > 0 {
        record.status_phase = "Failed".to_owned();
        record.health = HealthLevel::Error;
    } else {
        record.status_phase = "Running".to_owned();
        record.health = HealthLevel::Pending;
    }
}

fn project_cronjob(data: &Value, record: &mut ResourceRecord) {
    let suspended = data
        .pointer("/spec/suspend")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if let Some(sched) = data.pointer("/spec/schedule").and_then(Value::as_str) {
        record
            .extra_columns
            .insert("Schedule".to_owned(), sched.to_owned());
    }
    record.extra_columns.insert(
        "Suspend".to_owned(),
        if suspended { "True" } else { "False" }.to_owned(),
    );
    record.status_phase = if suspended {
        "Suspended".to_owned()
    } else {
        "Active".to_owned()
    };
    record.health = if suspended {
        HealthLevel::Warning
    } else {
        HealthLevel::Healthy
    };
}

fn project_service(data: &Value, record: &mut ResourceRecord) {
    let svc_type = data
        .pointer("/spec/type")
        .and_then(Value::as_str)
        .unwrap_or("ClusterIP");
    record
        .extra_columns
        .insert("Type".to_owned(), svc_type.to_owned());
    if let Some(ip) = data.pointer("/spec/clusterIP").and_then(Value::as_str) {
        record
            .extra_columns
            .insert("ClusterIP".to_owned(), ip.to_owned());
    }
    record.status_phase = svc_type.to_owned();
    record.health = HealthLevel::Healthy;
}

fn project_pv_pvc(data: &Value, record: &mut ResourceRecord) {
    let phase = data
        .pointer("/status/phase")
        .and_then(Value::as_str)
        .unwrap_or("Unknown");
    record.status_phase = phase.to_owned();
    record.health = match phase {
        "Bound" | "Available" => HealthLevel::Healthy,
        "Pending" | "Released" => HealthLevel::Pending,
        "Failed" | "Lost" => HealthLevel::Error,
        _ => HealthLevel::Unknown,
    };
    if let Some(cap) = data
        .pointer("/status/capacity/storage")
        .or_else(|| data.pointer("/spec/resources/requests/storage"))
        .or_else(|| data.pointer("/spec/capacity/storage"))
        .and_then(Value::as_str)
    {
        record
            .extra_columns
            .insert("Capacity".to_owned(), cap.to_owned());
    }
    if let Some(modes) = data
        .pointer("/status/accessModes")
        .or_else(|| data.pointer("/spec/accessModes"))
        .and_then(Value::as_array)
    {
        let joined: Vec<&str> = modes
            .iter()
            .filter_map(Value::as_str)
            .map(|m| match m {
                "ReadWriteOnce" => "RWO",
                "ReadOnlyMany" => "ROX",
                "ReadWriteMany" => "RWX",
                "ReadWriteOncePod" => "RWOP",
                other => other,
            })
            .collect();
        if !joined.is_empty() {
            record
                .extra_columns
                .insert("AccessModes".to_owned(), joined.join(","));
        }
    }
    if let Some(sc) = data
        .pointer("/spec/storageClassName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        record
            .extra_columns
            .insert("StorageClass".to_owned(), sc.to_owned());
    }
    if let Some(reclaim) = data
        .pointer("/spec/persistentVolumeReclaimPolicy")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        record
            .extra_columns
            .insert("ReclaimPolicy".to_owned(), reclaim.to_owned());
    }
}

fn project_ingress(obj: &DynamicObject, data: &Value, record: &mut ResourceRecord) {
    let class = data
        .pointer("/spec/ingressClassName")
        .and_then(Value::as_str)
        .or_else(|| {
            obj.metadata
                .annotations
                .as_ref()
                .and_then(|a| a.get("kubernetes.io/ingress.class"))
                .map(String::as_str)
        });
    if let Some(cls) = class.filter(|s| !s.is_empty()) {
        record
            .extra_columns
            .insert("Class".to_owned(), cls.to_owned());
    }

    let hosts: Vec<&str> = data
        .pointer("/spec/rules")
        .and_then(Value::as_array)
        .map(|rules| {
            rules
                .iter()
                .filter_map(|r| r.get("host").and_then(Value::as_str))
                .filter(|h| !h.is_empty())
                .collect()
        })
        .unwrap_or_default();
    if !hosts.is_empty() {
        record
            .extra_columns
            .insert("Hosts".to_owned(), hosts.join(", "));
    }

    let addrs: Vec<&str> = data
        .pointer("/status/loadBalancer/ingress")
        .and_then(Value::as_array)
        .map(|ing| {
            ing.iter()
                .filter_map(|e| {
                    e.get("ip")
                        .and_then(Value::as_str)
                        .or_else(|| e.get("hostname").and_then(Value::as_str))
                })
                .filter(|a| !a.is_empty())
                .collect()
        })
        .unwrap_or_default();
    if !addrs.is_empty() {
        record
            .extra_columns
            .insert("Address".to_owned(), addrs.join(", "));
    }

    let has_tls = data
        .pointer("/spec/tls")
        .and_then(Value::as_array)
        .is_some_and(|t| !t.is_empty());
    record.extra_columns.insert(
        "Ports".to_owned(),
        if has_tls { "80, 443" } else { "80" }.to_owned(),
    );

    record.status_phase = if addrs.is_empty() {
        "Pending".to_owned()
    } else {
        "Active".to_owned()
    };
    record.health = if addrs.is_empty() {
        HealthLevel::Pending
    } else {
        HealthLevel::Healthy
    };
}

fn project_gateway(data: &Value, record: &mut ResourceRecord) {
    if let Some(cls) = data
        .pointer("/spec/gatewayClassName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        record
            .extra_columns
            .insert("Class".to_owned(), cls.to_owned());
    }
    let addrs: Vec<&str> = data
        .pointer("/status/addresses")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|a| a.get("value").and_then(Value::as_str))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    if !addrs.is_empty() {
        record
            .extra_columns
            .insert("Address".to_owned(), addrs.join(", "));
    }
    let listeners = data
        .pointer("/spec/listeners")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    record
        .extra_columns
        .insert("Listeners".to_owned(), listeners.to_string());

    let programmed = data
        .pointer("/status/conditions")
        .and_then(Value::as_array)
        .and_then(|conds| {
            conds
                .iter()
                .find(|c| c.get("type").and_then(Value::as_str) == Some("Programmed"))
                .and_then(|c| c.get("status").and_then(Value::as_str))
        });
    match programmed {
        Some("True") => {
            record.status_phase = "Programmed".to_owned();
            record.health = HealthLevel::Healthy;
        }
        Some("False") => {
            record.status_phase = "NotProgrammed".to_owned();
            record.health = HealthLevel::Warning;
        }
        _ => {
            record.status_phase = "Pending".to_owned();
            record.health = HealthLevel::Pending;
        }
    }
}

fn project_http_route(data: &Value, record: &mut ResourceRecord) {
    let hostnames: Vec<&str> = data
        .pointer("/spec/hostnames")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    if !hostnames.is_empty() {
        record
            .extra_columns
            .insert("Hostnames".to_owned(), hostnames.join(", "));
    }
    let parents: Vec<&str> = data
        .pointer("/spec/parentRefs")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|p| p.get("name").and_then(Value::as_str))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    if !parents.is_empty() {
        record
            .extra_columns
            .insert("Parents".to_owned(), parents.join(", "));
    }
    let rules_count = data
        .pointer("/spec/rules")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    record
        .extra_columns
        .insert("Rules".to_owned(), rules_count.to_string());

    let accepted = data
        .pointer("/status/parents")
        .and_then(Value::as_array)
        .and_then(|ps| ps.first())
        .and_then(|p| p.get("conditions").and_then(Value::as_array))
        .and_then(|conds| {
            conds
                .iter()
                .find(|c| c.get("type").and_then(Value::as_str) == Some("Accepted"))
                .and_then(|c| c.get("status").and_then(Value::as_str))
        });
    match accepted {
        Some("True") => {
            record.status_phase = "Accepted".to_owned();
            record.health = HealthLevel::Healthy;
        }
        Some("False") => {
            record.status_phase = "Rejected".to_owned();
            record.health = HealthLevel::Error;
        }
        _ => {
            record.status_phase = "Active".to_owned();
            record.health = HealthLevel::Healthy;
        }
    }
}

fn project_resource_slice(data: &Value, record: &mut ResourceRecord) {
    if let Some(driver) = data
        .pointer("/spec/driver")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        record
            .extra_columns
            .insert("Driver".to_owned(), driver.to_owned());
    }
    let node_label = data
        .pointer("/spec/nodeName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(|n| {
            record.node_name = Some(n.to_owned());
            n.to_owned()
        })
        .or_else(|| {
            data.pointer("/spec/allNodes")
                .and_then(Value::as_bool)
                .filter(|&all| all)
                .map(|_| "All Nodes".to_owned())
        });
    if let Some(node) = node_label {
        record.extra_columns.insert("Node".to_owned(), node);
    }
    if let Some(pool) = data
        .pointer("/spec/pool/name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        record
            .extra_columns
            .insert("Pool".to_owned(), pool.to_owned());
    }
    let device_count = data
        .pointer("/spec/devices")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    record
        .extra_columns
        .insert("Devices".to_owned(), device_count.to_string());
    record.status_phase = "Active".to_owned();
    record.health = HealthLevel::Healthy;
}

fn project_resource_claim(data: &Value, record: &mut ResourceRecord) {
    let alloc_devices = data
        .pointer("/status/allocation/devices/results")
        .and_then(Value::as_array);
    let reserved_count = data
        .pointer("/status/reservedFor")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let has_allocation = data
        .pointer("/status/allocation")
        .is_some_and(|v| !v.is_null());

    let alloc_state = if has_allocation && reserved_count > 0 {
        "Allocated (In Use)"
    } else if has_allocation {
        "Allocated"
    } else {
        "Pending"
    };
    record
        .extra_columns
        .insert("Allocation State".to_owned(), alloc_state.to_owned());

    let driver = alloc_devices
        .and_then(|arr| arr.first())
        .and_then(|d| d.get("driver").and_then(Value::as_str))
        .or_else(|| {
            data.pointer("/spec/devices/requests/0/deviceClassName")
                .and_then(Value::as_str)
        });
    if let Some(d) = driver.filter(|s| !s.is_empty()) {
        record
            .extra_columns
            .insert("Driver".to_owned(), d.to_owned());
    }

    let pool = alloc_devices
        .and_then(|arr| arr.first())
        .and_then(|d| d.get("pool").and_then(Value::as_str));
    if let Some(p) = pool.filter(|s| !s.is_empty()) {
        record.extra_columns.insert("Pool".to_owned(), p.to_owned());
    }

    let device_count = alloc_devices.map_or_else(
        || {
            data.pointer("/spec/devices/requests")
                .and_then(Value::as_array)
                .map_or(0, Vec::len)
        },
        Vec::len,
    );
    record
        .extra_columns
        .insert("Devices".to_owned(), device_count.to_string());

    record.status_phase = alloc_state.to_owned();
    record.health = if has_allocation {
        HealthLevel::Healthy
    } else {
        HealthLevel::Pending
    };
}

fn extract_cel_device_drivers(expr: &str) -> Vec<String> {
    let mut drivers = Vec::new();
    let mut cursor = expr;
    while let Some(idx) = cursor.find("device.driver") {
        let after_ident = &cursor[idx + "device.driver".len()..];
        let trimmed = after_ident.trim_start();
        if let Some(after_eq) = trimmed.strip_prefix("==") {
            let after_ws = after_eq.trim_start();
            let mut chars = after_ws.chars();
            if let Some(quote @ ('"' | '\'')) = chars.next() {
                let inner = &after_ws[quote.len_utf8()..];
                if let Some(end) = inner.find(quote) {
                    let driver = inner[..end].trim();
                    if !driver.is_empty() {
                        drivers.push(driver.to_owned());
                    }
                    cursor = &inner[end + quote.len_utf8()..];
                    continue;
                }
            }
        }
        cursor = after_ident;
    }
    drivers
}

fn push_unique(vec: &mut Vec<String>, item: &str) {
    let trimmed = item.trim();
    if !trimmed.is_empty() && !vec.iter().any(|existing| existing == trimmed) {
        vec.push(trimmed.to_owned());
    }
}

fn project_device_class(data: &Value, record: &mut ResourceRecord) {
    let selectors = data
        .pointer("/spec/selectors")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let mut drivers: Vec<String> = Vec::new();
    for sel in selectors {
        if let Some(expr) = sel.pointer("/cel/expression").and_then(Value::as_str) {
            for driver in extract_cel_device_drivers(expr) {
                push_unique(&mut drivers, &driver);
            }
        }
    }
    if !drivers.is_empty() {
        record
            .extra_columns
            .insert("Driver(s)".to_owned(), drivers.join(", "));
    }
    record
        .extra_columns
        .insert("Selectors".to_owned(), selectors.len().to_string());
    record.status_phase = "Active".to_owned();
    record.health = HealthLevel::Healthy;
}

fn project_resource_claim_template(data: &Value, record: &mut ResourceRecord) {
    let requests = data
        .pointer("/spec/spec/devices/requests")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let mut device_classes: Vec<String> = Vec::new();
    let mut alloc_modes: Vec<String> = Vec::new();

    for req in requests {
        if let Some(dc) = req
            .get("deviceClassName")
            .or_else(|| req.pointer("/exactly/deviceClassName"))
            .and_then(Value::as_str)
        {
            push_unique(&mut device_classes, dc);
        }
        if let Some(alts) = req.get("firstAvailable").and_then(Value::as_array) {
            for alt in alts {
                if let Some(dc) = alt.get("deviceClassName").and_then(Value::as_str) {
                    push_unique(&mut device_classes, dc);
                }
            }
        }
        if let Some(mode) = req
            .get("allocationMode")
            .or_else(|| req.pointer("/exactly/allocationMode"))
            .and_then(Value::as_str)
        {
            push_unique(&mut alloc_modes, mode);
        }
    }

    if !device_classes.is_empty() {
        record
            .extra_columns
            .insert("DeviceClasses".to_owned(), device_classes.join(", "));
    }
    record
        .extra_columns
        .insert("Requests".to_owned(), requests.len().to_string());
    if !alloc_modes.is_empty() {
        record
            .extra_columns
            .insert("AllocationMode".to_owned(), alloc_modes.join(", "));
    }
    record.status_phase = "Active".to_owned();
    record.health = HealthLevel::Healthy;
}

fn project_namespace(data: &Value, record: &mut ResourceRecord) {
    let phase = data
        .pointer("/status/phase")
        .and_then(Value::as_str)
        .unwrap_or("Active");
    record.status_phase = phase.to_owned();
    record.health = match phase {
        "Active" => HealthLevel::Healthy,
        "Terminating" => HealthLevel::Warning,
        _ => HealthLevel::Unknown,
    };
}

fn project_secret(data: &Value, record: &mut ResourceRecord) {
    let sec_type = data.get("type").and_then(Value::as_str).unwrap_or("Opaque");
    let count = data
        .get("data")
        .and_then(Value::as_object)
        .map_or(0, serde_json::Map::len);
    record
        .extra_columns
        .insert("Type".to_owned(), sec_type.to_owned());
    record
        .extra_columns
        .insert("Keys".to_owned(), count.to_string());
    record.status_phase = sec_type.to_owned();
    record.health = HealthLevel::Healthy;
}

fn project_configmap(data: &Value, record: &mut ResourceRecord) {
    let data_count = data
        .get("data")
        .and_then(Value::as_object)
        .map_or(0, serde_json::Map::len);
    let bin_count = data
        .get("binaryData")
        .and_then(Value::as_object)
        .map_or(0, serde_json::Map::len);
    record
        .extra_columns
        .insert("Keys".to_owned(), (data_count + bin_count).to_string());
    record.status_phase = "Active".to_owned();
    record.health = HealthLevel::Healthy;
}

fn project_storage_class(data: &Value, record: &mut ResourceRecord) {
    if let Some(provisioner) = data
        .get("provisioner")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        record
            .extra_columns
            .insert("Provisioner".to_owned(), provisioner.to_owned());
    }
    let reclaim = data
        .get("reclaimPolicy")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("Delete");
    record
        .extra_columns
        .insert("ReclaimPolicy".to_owned(), reclaim.to_owned());
    let binding = data
        .get("volumeBindingMode")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("Immediate");
    record
        .extra_columns
        .insert("VolumeBindingMode".to_owned(), binding.to_owned());
    let allow_exp = data
        .get("allowVolumeExpansion")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    record.extra_columns.insert(
        "AllowVolumeExpansion".to_owned(),
        if allow_exp { "true" } else { "false" }.to_owned(),
    );
    record.status_phase = "Active".to_owned();
    record.health = HealthLevel::Healthy;
}

fn project_event(data: &Value, record: &mut ResourceRecord) {
    let ev_type = data.get("type").and_then(Value::as_str).unwrap_or("Normal");
    let reason = data
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or(ev_type);
    record.status_phase = reason.to_owned();
    record.health = if ev_type == "Warning" {
        HealthLevel::Warning
    } else {
        HealthLevel::Healthy
    };
    if let Some(msg) = data
        .get("message")
        .or_else(|| data.get("note"))
        .and_then(Value::as_str)
    {
        record
            .extra_columns
            .insert("Message".to_owned(), msg.to_owned());
    }
    if let Some(target) = data.get("involvedObject").or_else(|| data.get("regarding")) {
        if let Some(uid) = target
            .get("uid")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            record
                .extra_columns
                .insert("InvolvedUID".to_owned(), uid.to_owned());
        }
        let obj_kind = target
            .get("kind")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let obj_name = target
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        match (obj_kind, obj_name) {
            (Some(k), Some(n)) => {
                record
                    .extra_columns
                    .insert("Object".to_owned(), format!("{k}/{n}"));
            }
            (None, Some(n)) => {
                record
                    .extra_columns
                    .insert("Object".to_owned(), n.to_owned());
            }
            _ => {}
        }
    }
}

fn project_generic_status(data: &Value, record: &mut ResourceRecord) {
    if let Some(phase) = data.pointer("/status/phase").and_then(Value::as_str) {
        record.status_phase = phase.to_owned();
        record.health = match phase {
            "Ready" | "Running" | "Active" | "Synced" | "Healthy" | "Bound" | "Succeeded" => {
                HealthLevel::Healthy
            }
            "Failed" | "Error" | "Degraded" => HealthLevel::Error,
            "Pending" | "Progressing" | "Creating" => HealthLevel::Pending,
            _ => HealthLevel::Unknown,
        };
        return;
    }
    if let Some(conds) = data.pointer("/status/conditions").and_then(Value::as_array)
        && let Some(ready) = conds
            .iter()
            .find(|c| c.get("type").and_then(Value::as_str) == Some("Ready"))
    {
        match ready.get("status").and_then(Value::as_str) {
            Some("True") => {
                record.status_phase = "Ready".to_owned();
                record.health = HealthLevel::Healthy;
            }
            Some("False") => {
                record.status_phase = ready
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("NotReady")
                    .to_owned();
                record.health = HealthLevel::Error;
            }
            _ => {}
        }
    }
}

fn classify_pod_health(status: &str, ready: u32, total: u32) -> HealthLevel {
    let normalized = status.strip_prefix("Init:").unwrap_or(status);
    match normalized {
        "Running" if total == 0 || ready == total => HealthLevel::Healthy,
        "Running" => HealthLevel::Warning,
        "Succeeded" | "Completed" => HealthLevel::Healthy,
        "Pending" | "ContainerCreating" | "PodInitializing" | "Terminating" => HealthLevel::Pending,
        "CrashLoopBackOff"
        | "OOMKilled"
        | "ImagePullBackOff"
        | "ErrImagePull"
        | "CreateContainerConfigError"
        | "CreateContainerError"
        | "Failed"
        | "Error"
        | "Evicted" => HealthLevel::Error,
        s if s.starts_with("ExitCode:") => HealthLevel::Error,
        _ => HealthLevel::Warning,
    }
}

fn severity_rank(level: HealthLevel) -> u8 {
    match level {
        HealthLevel::Error => 4,
        HealthLevel::Warning => 3,
        HealthLevel::Pending => 2,
        HealthLevel::Unknown => 1,
        HealthLevel::Healthy => 0,
    }
}

fn pod_state_priority(state: &str) -> u8 {
    let normalized = state.strip_prefix("Init:").unwrap_or(state);
    match normalized {
        "OOMKilled" => 10,
        "CrashLoopBackOff" => 9,
        "ImagePullBackOff" | "ErrImagePull" => 8,
        "CreateContainerConfigError" | "CreateContainerError" | "Failed" | "Error" | "Evicted" => 7,
        s if s.starts_with("ExitCode:") => 7,
        "Pending" | "ContainerCreating" | "PodInitializing" => 4,
        "Running" => 1,
        _ => 3,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kube::api::ObjectMeta;

    #[test]
    fn projects_pod_with_resources_restarts_and_crashloop_status() {
        let obj = DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some("api-0".to_owned()),
                namespace: Some("payments".to_owned()),
                uid: Some("uid-pod-1".to_owned()),
                resource_version: Some("42".to_owned()),
                ..ObjectMeta::default()
            },
            data: serde_json::json!({
                "spec": {
                    "nodeName": "worker-1",
                    "containers": [{
                        "name": "app",
                        "resources": {
                            "requests": { "cpu": "250m", "memory": "128Mi" },
                            "limits": { "cpu": "1", "memory": "512Mi" }
                        }
                    }]
                },
                "status": {
                    "phase": "Running",
                    "podIP": "10.244.0.15",
                    "containerStatuses": [{
                        "name": "app",
                        "ready": false,
                        "restartCount": 7,
                        "state": { "waiting": { "reason": "CrashLoopBackOff" } }
                    }]
                }
            }),
        };

        let rec =
            project_dynamic_object(&ClusterId::from("prod"), &ResourceKindRef::pod(), &obj, &[]);
        assert_eq!(rec.status_phase, "CrashLoopBackOff");
        assert_eq!(rec.health, HealthLevel::Error);
        assert_eq!(rec.restarts, Some(7));
        assert_eq!(rec.ready_ratio, Some((0, 1)));
        assert_eq!(rec.node_name.as_deref(), Some("worker-1"));
        assert_eq!(rec.pod_ip.as_deref(), Some("10.244.0.15"));
        assert_eq!(rec.cpu_request_m, Some(250));
        assert_eq!(rec.cpu_limit_m, Some(1000));
        assert_eq!(rec.mem_request_bytes, Some(128 * 1024 * 1024));
        assert_eq!(rec.mem_limit_bytes, Some(512 * 1024 * 1024));
    }

    #[test]
    fn evaluates_crd_printer_columns_jsonpath() {
        let crd_obj = DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some("widget-a".to_owned()),
                namespace: Some("default".to_owned()),
                uid: Some("uid-w1".to_owned()),
                ..ObjectMeta::default()
            },
            data: serde_json::json!({
                "spec": { "replicas": 3 },
                "status": {
                    "phase": "Synced",
                    "conditions": [
                        { "type": "Ready", "status": "True" }
                    ]
                }
            }),
        };
        let cols = vec![
            PrinterColumnSpec {
                name: "Phase".to_owned(),
                column_type: "string".to_owned(),
                json_path: ".status.phase".to_owned(),
                priority: 0,
            },
            PrinterColumnSpec {
                name: "Replicas".to_owned(),
                column_type: "integer".to_owned(),
                json_path: ".spec.replicas".to_owned(),
                priority: 0,
            },
            PrinterColumnSpec {
                name: "Ready".to_owned(),
                column_type: "string".to_owned(),
                json_path: ".status.conditions[?(@.type=='Ready')].status".to_owned(),
                priority: 0,
            },
        ];
        let kind = ResourceKindRef {
            group: "widgets.example.io".to_owned(),
            version: "v1alpha1".to_owned(),
            kind: "Widget".to_owned(),
            plural: "widgets".to_owned(),
            namespaced: true,
            ..ResourceKindRef::default()
        };

        let rec = project_dynamic_object(&ClusterId::from("dev"), &kind, &crd_obj, &cols);
        assert_eq!(
            rec.extra_columns.get("Phase").map(String::as_str),
            Some("Synced")
        );
        assert_eq!(
            rec.extra_columns.get("Replicas").map(String::as_str),
            Some("3")
        );
        assert_eq!(
            rec.extra_columns.get("Ready").map(String::as_str),
            Some("True")
        );
    }

    #[test]
    fn computes_derived_pod_health_compact_label() {
        let make =
            |status: &str, health: HealthLevel, ready: (u32, u32), restarts: u32| ResourceRecord {
                status_phase: status.to_owned(),
                health,
                ready_ratio: Some(ready),
                restarts: Some(restarts),
                ..ResourceRecord::default()
            };
        let p1 = make("CrashLoopBackOff", HealthLevel::Error, (0, 1), 5);
        let p2 = make("CrashLoopBackOff", HealthLevel::Error, (0, 1), 3);
        let p3 = make("Pending", HealthLevel::Pending, (0, 1), 0);
        let p4 = make("Running", HealthLevel::Healthy, (1, 1), 0);
        let derived = compute_derived_pod_health(&[&p1, &p2, &p3, &p4]);
        assert_eq!(derived.compact_label(), "CrashLoopBackOff (2) +1");
        assert_eq!(derived.ready_pods, 1);
        assert_eq!(derived.total_pods, 4);
        assert_eq!(derived.total_restarts, 8);
    }

    #[test]
    fn project_secret_redacts_last_applied_configuration_in_annotations_and_summary() {
        let mut annotations = BTreeMap::new();
        annotations.insert(
            "kubectl.kubernetes.io/last-applied-configuration".to_owned(),
            r#"{"apiVersion":"v1","kind":"Secret","data":{"db_pass":"c3VwZXItc2VjcmV0"}}"#
                .to_owned(),
        );
        annotations.insert(
            "custom.example.io/api-token".to_owned(),
            "ghp_superSecretTokenValue".to_owned(),
        );
        annotations.insert(
            "meta.helm.sh/release-name".to_owned(),
            "payments-api".to_owned(),
        );

        let secret_obj = DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some("db-creds".to_owned()),
                namespace: Some("prod".to_owned()),
                uid: Some("uid-sec-1".to_owned()),
                annotations: Some(annotations),
                ..ObjectMeta::default()
            },
            data: serde_json::json!({
                "type": "Opaque",
                "metadata": {
                    "annotations": {
                        "kubectl.kubernetes.io/last-applied-configuration": "{\"data\":{\"db_pass\":\"c3VwZXItc2VjcmV0\"}}",
                        "auth.example.io/password": "plain-password",
                        "meta.helm.sh/release-name": "payments-api"
                    }
                },
                "data": { "db_pass": "c3VwZXItc2VjcmV0" },
                "stringData": { "raw": "super-secret" }
            }),
        };

        let secret_kind = ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "Secret".to_owned(),
            plural: "secrets".to_owned(),
            namespaced: true,
            ..ResourceKindRef::default()
        };

        let rec = project_dynamic_object(&ClusterId::from("prod"), &secret_kind, &secret_obj, &[]);

        assert_eq!(
            rec.annotations
                .get("kubectl.kubernetes.io/last-applied-configuration")
                .map(String::as_str),
            Some("[REDACTED]")
        );
        assert_eq!(
            rec.annotations
                .get("custom.example.io/api-token")
                .map(String::as_str),
            Some("[REDACTED]")
        );
        assert_eq!(
            rec.annotations
                .get("meta.helm.sh/release-name")
                .map(String::as_str),
            Some("payments-api")
        );

        let summary_str = rec.summary_json.as_ref().unwrap().to_string();
        assert!(!summary_str.contains("c3VwZXItc2VjcmV0"));
        assert!(!summary_str.contains("super-secret"));
        assert!(!summary_str.contains("plain-password"));
        assert_eq!(
            rec.summary_json
                .as_ref()
                .unwrap()
                .pointer("/metadata/annotations/kubectl.kubernetes.io~1last-applied-configuration")
                .and_then(Value::as_str),
            Some("[REDACTED]")
        );
    }

    #[test]
    fn project_configmap_strips_payload_and_last_applied_configuration() {
        let mut annotations = BTreeMap::new();
        annotations.insert(
            "kubectl.kubernetes.io/last-applied-configuration".to_owned(),
            r#"{"apiVersion":"v1","kind":"ConfigMap","data":{"huge":"x"}}"#.to_owned(),
        );
        annotations.insert("app.kubernetes.io/name".to_owned(), "web".to_owned());
        let cm_obj = DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some("app-cfg".to_owned()),
                namespace: Some("default".to_owned()),
                uid: Some("uid-cm-1".to_owned()),
                annotations: Some(annotations),
                ..ObjectMeta::default()
            },
            data: serde_json::json!({
                "metadata": {
                    "annotations": {
                        "kubectl.kubernetes.io/last-applied-configuration": "{\"data\":{\"huge\":\"x\"}}",
                        "app.kubernetes.io/name": "web"
                    }
                },
                "data": { "config.yaml": "very-large-payload" },
                "binaryData": { "blob.bin": "AAECAw==" }
            }),
        };
        let cm_kind = ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "ConfigMap".to_owned(),
            plural: "configmaps".to_owned(),
            namespaced: true,
            ..ResourceKindRef::default()
        };

        let rec = project_dynamic_object(&ClusterId::from("c1"), &cm_kind, &cm_obj, &[]);
        assert!(
            !rec.annotations
                .contains_key("kubectl.kubernetes.io/last-applied-configuration")
        );
        assert_eq!(
            rec.annotations
                .get("app.kubernetes.io/name")
                .map(String::as_str),
            Some("web")
        );
        assert_eq!(rec.extra_columns.get("Keys").map(String::as_str), Some("2"));

        let summary = rec.summary_json.as_ref().unwrap();
        assert!(summary.get("data").is_none());
        assert!(summary.get("binaryData").is_none());
        assert!(
            summary
                .pointer("/metadata/annotations/kubectl.kubernetes.io~1last-applied-configuration")
                .is_none()
        );
        assert_eq!(
            summary.get("dataKeys"),
            Some(&serde_json::json!(["blob.bin", "config.yaml"]))
        );
    }

    #[test]
    fn project_dynamic_object_preserves_top_level_owner_references_in_summary_json() {
        let pod_obj = DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some("web-abc123-xyz".to_owned()),
                namespace: Some("prod".to_owned()),
                uid: Some("uid-pod-1".to_owned()),
                owner_references: Some(vec![
                    k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference {
                        api_version: "apps/v1".to_owned(),
                        kind: "ReplicaSet".to_owned(),
                        name: "web-abc123".to_owned(),
                        uid: "uid-rs-1".to_owned(),
                        controller: Some(true),
                        block_owner_deletion: Some(true),
                    },
                ]),
                ..ObjectMeta::default()
            },
            // Real kube::api::DynamicObject deserialization keeps `metadata` separate from `data`.
            data: serde_json::json!({
                "spec": { "containers": [{ "name": "app", "image": "nginx:1.27" }] },
                "status": { "phase": "Running" }
            }),
        };
        let pod_kind = ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "Pod".to_owned(),
            plural: "pods".to_owned(),
            namespaced: true,
            ..ResourceKindRef::default()
        };

        let rec = project_dynamic_object(&ClusterId::from("prod"), &pod_kind, &pod_obj, &[]);
        assert_eq!(rec.owner_uids, vec![ResourceUid::from("uid-rs-1")]);
        let owners = rec
            .summary_json
            .as_ref()
            .and_then(|s| s.pointer("/metadata/ownerReferences"))
            .and_then(Value::as_array)
            .expect("ownerReferences must be preserved in summary_json");
        assert_eq!(owners.len(), 1);
        assert_eq!(owners[0]["kind"], "ReplicaSet");
        assert_eq!(owners[0]["name"], "web-abc123");
        assert_eq!(owners[0]["uid"], "uid-rs-1");
        assert_eq!(owners[0]["controller"], true);
    }

    #[test]
    fn project_tls_secret_preserves_public_cert_only_and_strips_private_key() {
        // DOM-12: live projected TLS Secret must expose `publicCerts["tls.crt"]` and `dataKeys`,
        // while keeping `tls.key` and any embedded PRIVATE KEY completely stripped.
        let pem_bundle = "-----BEGIN CERTIFICATE-----\nMIIBFAKECERTDATA==\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nSUPERSECRETPRIVATEKEYDATA\n-----END PRIVATE KEY-----\n";
        let secret_obj = DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some("ingress-tls".to_owned()),
                namespace: Some("prod".to_owned()),
                uid: Some("uid-tls-1".to_owned()),
                ..ObjectMeta::default()
            },
            data: serde_json::json!({
                "type": "kubernetes.io/tls",
                "data": {
                    "tls.crt": base64_encode(pem_bundle.as_bytes()),
                    "tls.key": base64_encode(b"-----BEGIN PRIVATE KEY-----\nPRIVATEKEYBYTES\n-----END PRIVATE KEY-----")
                }
            }),
        };
        let secret_kind = ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "Secret".to_owned(),
            plural: "secrets".to_owned(),
            namespaced: true,
            ..ResourceKindRef::default()
        };

        let rec = project_dynamic_object(&ClusterId::from("prod"), &secret_kind, &secret_obj, &[]);
        let summary = rec.summary_json.as_ref().unwrap();
        let summary_str = summary.to_string();
        assert!(summary.get("data").is_none());
        assert!(!summary_str.contains("PRIVATE KEY"));
        assert!(!summary_str.contains("PRIVATEKEYBYTES"));
        assert!(!summary_str.contains("SUPERSECRETPRIVATEKEYDATA"));
        let cert = summary
            .pointer("/publicCerts/tls.crt")
            .and_then(Value::as_str)
            .expect("publicCerts[tls.crt] must be preserved");
        assert!(cert.contains("-----BEGIN CERTIFICATE-----"));
        assert!(!cert.contains("PRIVATE KEY"));
        let keys: Vec<&str> = summary["dataKeys"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(keys, vec!["tls.crt", "tls.key"]);
    }

    #[test]
    fn project_pod_inspects_init_containers_picks_worst_reason_and_effective_resources() {
        // DOM-13(a): stuck init container surfaces Init:CrashLoopBackOff, init restarts, and max init requests.
        let init_pod = DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some("init-fail-0".to_owned()),
                namespace: Some("default".to_owned()),
                ..ObjectMeta::default()
            },
            data: serde_json::json!({
                "spec": {
                    "initContainers": [{
                        "name": "migrate",
                        "resources": {
                            "requests": { "cpu": "500m", "memory": "512Mi" },
                            "limits": { "cpu": "1", "memory": "1Gi" }
                        }
                    }],
                    "containers": [{
                        "name": "app",
                        "resources": {
                            "requests": { "cpu": "100m", "memory": "128Mi" },
                            "limits": { "cpu": "200m", "memory": "256Mi" }
                        }
                    }]
                },
                "status": {
                    "phase": "Pending",
                    "initContainerStatuses": [{
                        "name": "migrate",
                        "ready": false,
                        "restartCount": 5,
                        "state": { "waiting": { "reason": "CrashLoopBackOff" } }
                    }],
                    "containerStatuses": [{
                        "name": "app",
                        "ready": false,
                        "restartCount": 0,
                        "state": { "waiting": { "reason": "PodInitializing" } }
                    }]
                }
            }),
        };
        let rec = project_dynamic_object(
            &ClusterId::from("c1"),
            &ResourceKindRef::pod(),
            &init_pod,
            &[],
        );
        assert_eq!(rec.status_phase, "Init:CrashLoopBackOff");
        assert_eq!(rec.health, HealthLevel::Error);
        assert_eq!(rec.restarts, Some(5));
        assert_eq!(rec.cpu_request_m, Some(500));
        assert_eq!(rec.mem_request_bytes, Some(512 * 1024 * 1024));

        // DOM-13(b): multi-container Pod picks CrashLoopBackOff over later ContainerCreating.
        let multi_pod = DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some("multi-0".to_owned()),
                namespace: Some("default".to_owned()),
                ..ObjectMeta::default()
            },
            data: serde_json::json!({
                "spec": {
                    "containers": [{ "name": "c0" }, { "name": "c1" }]
                },
                "status": {
                    "phase": "Pending",
                    "containerStatuses": [
                        {
                            "name": "c0",
                            "ready": false,
                            "restartCount": 3,
                            "state": { "waiting": { "reason": "CrashLoopBackOff" } }
                        },
                        {
                            "name": "c1",
                            "ready": false,
                            "restartCount": 0,
                            "state": { "waiting": { "reason": "ContainerCreating" } }
                        }
                    ]
                }
            }),
        };
        let rec2 = project_dynamic_object(
            &ClusterId::from("c1"),
            &ResourceKindRef::pod(),
            &multi_pod,
            &[],
        );
        assert_eq!(rec2.status_phase, "CrashLoopBackOff");
        assert_eq!(rec2.health, HealthLevel::Error);
    }

    #[test]
    fn project_job_uses_conditions_for_retrying_and_work_queue_jobs() {
        // DOM-13(c): active retrying Job (active: 1, failed: 1, no Failed condition) is Running/Pending.
        let job_kind = ResourceKindRef {
            group: "batch".to_owned(),
            version: "v1".to_owned(),
            kind: "Job".to_owned(),
            plural: "jobs".to_owned(),
            namespaced: true,
            ..ResourceKindRef::default()
        };
        let retrying_job = DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some("retry-job".to_owned()),
                namespace: Some("default".to_owned()),
                ..ObjectMeta::default()
            },
            data: serde_json::json!({
                "spec": { "backoffLimit": 6, "completions": 1 },
                "status": { "active": 1, "failed": 1, "succeeded": 0 }
            }),
        };
        let rec = project_dynamic_object(&ClusterId::from("c1"), &job_kind, &retrying_job, &[]);
        assert_eq!(rec.status_phase, "Running");
        assert_eq!(rec.health, HealthLevel::Pending);

        // Work-queue Job with spec.completions omitted and Complete condition True.
        let wq_job = DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some("queue-job".to_owned()),
                namespace: Some("default".to_owned()),
                ..ObjectMeta::default()
            },
            data: serde_json::json!({
                "spec": { "parallelism": 4 },
                "status": {
                    "succeeded": 4,
                    "conditions": [{ "type": "Complete", "status": "True" }]
                }
            }),
        };
        let rec2 = project_dynamic_object(&ClusterId::from("c1"), &job_kind, &wq_job, &[]);
        assert_eq!(rec2.status_phase, "Complete");
        assert_eq!(rec2.health, HealthLevel::Healthy);
        assert_eq!(rec2.ready_ratio, Some((4, 4)));
    }

    #[test]
    fn eval_simple_jsonpath_supports_wildcards_negative_indices_chained_filters_escaped_dots_and_depth_limit()
     {
        // DOM-19: multi-match [*], negative index [-1], chained brackets, escaped dots, date column, depth guard.
        let doc = serde_json::json!({
            "metadata": {
                "creationTimestamp": "2020-01-01T00:00:00Z",
                "labels": {
                    "app.kubernetes.io/name": "payments"
                }
            },
            "spec": {
                "dnsNames": ["a.example.com", "b.example.com", "c.example.com"]
            },
            "status": {
                "addresses": [
                    { "address": "10.0.0.1" },
                    { "address": "10.0.0.2" }
                ],
                "conditions": [
                    { "type": "Initialized", "status": "True" },
                    { "type": "Ready", "status": "True" },
                    { "type": "Synced", "status": "False" }
                ]
            }
        });

        assert_eq!(
            eval_simple_jsonpath(&doc, ".spec.dnsNames[*]").as_deref(),
            Some("a.example.com,b.example.com,c.example.com")
        );
        assert_eq!(
            eval_simple_jsonpath(&doc, ".status.addresses[*].address").as_deref(),
            Some("10.0.0.1,10.0.0.2")
        );
        assert_eq!(
            eval_simple_jsonpath(&doc, ".status.conditions[-1].type").as_deref(),
            Some("Synced")
        );
        assert_eq!(
            eval_simple_jsonpath(&doc, ".status.conditions[?(@.type=='Ready')][0].status")
                .as_deref(),
            Some("True")
        );
        assert_eq!(
            eval_simple_jsonpath(&doc, r".metadata.labels.app\.kubernetes\.io/name").as_deref(),
            Some("payments")
        );

        // Deeply nested filter must terminate safely without stack overflow.
        let deep = format!(".status.conditions{}", "[?(@.a==1)]".repeat(200));
        assert_eq!(eval_simple_jsonpath(&doc, &deep), None);

        // Date column renders as relative age rather than raw RFC3339 string.
        let crd_obj = DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some("cert-a".to_owned()),
                namespace: Some("default".to_owned()),
                ..ObjectMeta::default()
            },
            data: doc,
        };
        let kind = ResourceKindRef {
            group: "cert-manager.io".to_owned(),
            version: "v1".to_owned(),
            kind: "Certificate".to_owned(),
            plural: "certificates".to_owned(),
            namespaced: true,
            ..ResourceKindRef::default()
        };
        let cols = vec![PrinterColumnSpec {
            name: "Age".to_owned(),
            json_path: ".metadata.creationTimestamp".to_owned(),
            column_type: "date".to_owned(),
            priority: 0,
        }];
        let rec = project_dynamic_object(&ClusterId::from("c1"), &kind, &crd_obj, &cols);
        let age = rec.extra_columns.get("Age").expect("Age column rendered");
        assert!(
            age.ends_with('d'),
            "expected relative age in days, got {age}"
        );
    }

    #[test]
    fn project_cronjob_populates_suspend_column() {
        let cj_kind = ResourceKindRef {
            group: "batch".to_owned(),
            version: "v1".to_owned(),
            kind: "CronJob".to_owned(),
            plural: "cronjobs".to_owned(),
            namespaced: true,
            ..ResourceKindRef::default()
        };

        let suspended_cj = DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some("nightly-db".to_owned()),
                namespace: Some("prod".to_owned()),
                ..ObjectMeta::default()
            },
            data: serde_json::json!({
                "spec": { "schedule": "0 2 * * *", "suspend": true }
            }),
        };
        let rec = project_dynamic_object(&ClusterId::from("c1"), &cj_kind, &suspended_cj, &[]);
        assert_eq!(rec.status_phase, "Suspended");
        assert_eq!(rec.health, HealthLevel::Warning);
        assert_eq!(
            rec.extra_columns.get("Suspend").map(String::as_str),
            Some("True")
        );
        assert_eq!(
            rec.extra_columns.get("Schedule").map(String::as_str),
            Some("0 2 * * *")
        );

        let active_cj = DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some("hourly-sync".to_owned()),
                namespace: Some("prod".to_owned()),
                ..ObjectMeta::default()
            },
            data: serde_json::json!({
                "spec": { "schedule": "0 * * * *" }
            }),
        };
        let rec2 = project_dynamic_object(&ClusterId::from("c1"), &cj_kind, &active_cj, &[]);
        assert_eq!(rec2.status_phase, "Active");
        assert_eq!(rec2.health, HealthLevel::Healthy);
        assert_eq!(
            rec2.extra_columns.get("Suspend").map(String::as_str),
            Some("False")
        );
    }

    #[test]
    fn project_event_populates_involved_uid_and_object_for_core_and_events_v1() {
        let core_ev_kind = ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "Event".to_owned(),
            plural: "events".to_owned(),
            namespaced: true,
            ..ResourceKindRef::default()
        };
        let core_ev = DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some("ev-1".to_owned()),
                namespace: Some("default".to_owned()),
                ..ObjectMeta::default()
            },
            data: serde_json::json!({
                "type": "Warning",
                "reason": "BackOff",
                "message": "Back-off restarting failed container",
                "involvedObject": {
                    "kind": "Pod",
                    "name": "api-0",
                    "uid": "uid-pod-api-0"
                }
            }),
        };
        let rec = project_dynamic_object(&ClusterId::from("c1"), &core_ev_kind, &core_ev, &[]);
        assert_eq!(
            rec.extra_columns.get("InvolvedUID").map(String::as_str),
            Some("uid-pod-api-0")
        );
        assert_eq!(
            rec.extra_columns.get("Object").map(String::as_str),
            Some("Pod/api-0")
        );
        assert_eq!(
            rec.extra_columns.get("Message").map(String::as_str),
            Some("Back-off restarting failed container")
        );

        let v1_ev_kind = ResourceKindRef {
            group: "events.k8s.io".to_owned(),
            version: "v1".to_owned(),
            kind: "Event".to_owned(),
            plural: "events".to_owned(),
            namespaced: true,
            ..ResourceKindRef::default()
        };
        let v1_ev = DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some("custom-event-name".to_owned()),
                namespace: Some("payments".to_owned()),
                ..ObjectMeta::default()
            },
            data: serde_json::json!({
                "type": "Normal",
                "reason": "ScalingReplicaSet",
                "note": "Scaled up replica set checkout-abc to 3",
                "regarding": {
                    "kind": "Deployment",
                    "name": "checkout",
                    "uid": "uid-deploy-checkout"
                }
            }),
        };
        let rec2 = project_dynamic_object(&ClusterId::from("c1"), &v1_ev_kind, &v1_ev, &[]);
        assert_eq!(
            rec2.extra_columns.get("InvolvedUID").map(String::as_str),
            Some("uid-deploy-checkout")
        );
        assert_eq!(
            rec2.extra_columns.get("Object").map(String::as_str),
            Some("Deployment/checkout")
        );
        assert_eq!(
            rec2.extra_columns.get("Message").map(String::as_str),
            Some("Scaled up replica set checkout-abc to 3")
        );
    }

    #[test]
    fn project_storage_class_populates_expansion_and_provisioner_columns() {
        let sc_kind = ResourceKindRef {
            group: "storage.k8s.io".to_owned(),
            version: "v1".to_owned(),
            kind: "StorageClass".to_owned(),
            plural: "storageclasses".to_owned(),
            namespaced: false,
            ..ResourceKindRef::default()
        };

        let expandable = DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some("gp3".to_owned()),
                ..ObjectMeta::default()
            },
            data: serde_json::json!({
                "provisioner": "ebs.csi.aws.com",
                "reclaimPolicy": "Retain",
                "volumeBindingMode": "WaitForFirstConsumer",
                "allowVolumeExpansion": true
            }),
        };
        let rec = project_dynamic_object(&ClusterId::from("c1"), &sc_kind, &expandable, &[]);
        assert_eq!(rec.status_phase, "Active");
        assert_eq!(rec.health, HealthLevel::Healthy);
        assert_eq!(
            rec.extra_columns.get("Provisioner").map(String::as_str),
            Some("ebs.csi.aws.com")
        );
        assert_eq!(
            rec.extra_columns.get("ReclaimPolicy").map(String::as_str),
            Some("Retain")
        );
        assert_eq!(
            rec.extra_columns
                .get("VolumeBindingMode")
                .map(String::as_str),
            Some("WaitForFirstConsumer")
        );
        assert_eq!(
            rec.extra_columns
                .get("AllowVolumeExpansion")
                .map(String::as_str),
            Some("true")
        );

        let fixed = DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some("local-path".to_owned()),
                ..ObjectMeta::default()
            },
            data: serde_json::json!({
                "provisioner": "rancher.io/local-path"
            }),
        };
        let rec2 = project_dynamic_object(&ClusterId::from("c1"), &sc_kind, &fixed, &[]);
        assert_eq!(
            rec2.extra_columns.get("Provisioner").map(String::as_str),
            Some("rancher.io/local-path")
        );
        assert_eq!(
            rec2.extra_columns.get("ReclaimPolicy").map(String::as_str),
            Some("Delete")
        );
        assert_eq!(
            rec2.extra_columns
                .get("VolumeBindingMode")
                .map(String::as_str),
            Some("Immediate")
        );
        assert_eq!(
            rec2.extra_columns
                .get("AllowVolumeExpansion")
                .map(String::as_str),
            Some("false")
        );
    }

    #[test]
    fn project_device_class_and_resource_claim_template_extract_dra_columns() {
        let cid = ClusterId::from("c1");
        let dc_kind = ResourceKindRef {
            group: "resource.k8s.io".to_owned(),
            version: "v1".to_owned(),
            kind: "DeviceClass".to_owned(),
            plural: "deviceclasses".to_owned(),
            namespaced: false,
            ..ResourceKindRef::default()
        };
        let dc_obj = DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some("gpu.nvidia.com".to_owned()),
                ..ObjectMeta::default()
            },
            data: serde_json::json!({
                "spec": {
                    "selectors": [
                        { "cel": { "expression": r#"device.driver == "gpu.nvidia.com""# } },
                        { "cel": { "expression": "device.driver == 'amd.com/gpu' || device.driver == \"gpu.nvidia.com\"" } }
                    ]
                }
            }),
        };
        let dc_rec = project_dynamic_object(&cid, &dc_kind, &dc_obj, &[]);
        assert_eq!(dc_rec.status_phase, "Active");
        assert_eq!(dc_rec.health, HealthLevel::Healthy);
        assert_eq!(
            dc_rec.extra_columns.get("Driver(s)").map(String::as_str),
            Some("gpu.nvidia.com, amd.com/gpu")
        );
        assert_eq!(
            dc_rec.extra_columns.get("Selectors").map(String::as_str),
            Some("2")
        );

        let rct_kind = ResourceKindRef {
            group: "resource.k8s.io".to_owned(),
            version: "v1".to_owned(),
            kind: "ResourceClaimTemplate".to_owned(),
            plural: "resourceclaimtemplates".to_owned(),
            namespaced: true,
            ..ResourceKindRef::default()
        };
        let rct_obj = DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some("train-gpu-tmpl".to_owned()),
                namespace: Some("ml".to_owned()),
                ..ObjectMeta::default()
            },
            data: serde_json::json!({
                "spec": {
                    "spec": {
                        "devices": {
                            "requests": [
                                {
                                    "name": "gpu",
                                    "deviceClassName": "gpu.nvidia.com",
                                    "allocationMode": "ExactCount",
                                    "count": 2
                                },
                                {
                                    "name": "nic",
                                    "exactly": {
                                        "deviceClassName": "rdma.mellanox.com",
                                        "allocationMode": "All"
                                    }
                                }
                            ]
                        }
                    }
                }
            }),
        };
        let rct_rec = project_dynamic_object(&cid, &rct_kind, &rct_obj, &[]);
        assert_eq!(rct_rec.status_phase, "Active");
        assert_eq!(rct_rec.health, HealthLevel::Healthy);
        assert_eq!(
            rct_rec
                .extra_columns
                .get("DeviceClasses")
                .map(String::as_str),
            Some("gpu.nvidia.com, rdma.mellanox.com")
        );
        assert_eq!(
            rct_rec.extra_columns.get("Requests").map(String::as_str),
            Some("2")
        );
        assert_eq!(
            rct_rec
                .extra_columns
                .get("AllocationMode")
                .map(String::as_str),
            Some("ExactCount, All")
        );
    }

    #[test]
    fn project_node_extracts_multi_vendor_accelerators() {
        let node_kind = ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "Node".to_owned(),
            plural: "nodes".to_owned(),
            namespaced: false,
            ..ResourceKindRef::default()
        };
        let node_obj = DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some("accel-node-1".to_owned()),
                ..ObjectMeta::default()
            },
            data: serde_json::json!({
                "status": {
                    "conditions": [{ "type": "Ready", "status": "True" }],
                    "allocatable": {
                        "cpu": "64",
                        "memory": "256Gi",
                        "nvidia.com/gpu": "4",
                        "nvidia.com/mig-1g.5gb": "7",
                        "amd.com/gpu": "0"
                    },
                    "capacity": {
                        "cpu": "64",
                        "memory": "256Gi",
                        "nvidia.com/gpu": "4",
                        "habana.ai/gaudi": "2"
                    }
                }
            }),
        };
        let rec = project_dynamic_object(&ClusterId::from("c1"), &node_kind, &node_obj, &[]);
        assert_eq!(
            rec.extra_columns.get("Accelerators").map(String::as_str),
            Some("2× habana.ai/gaudi, 4× nvidia.com/gpu, 7× nvidia.com/mig-1g.5gb")
        );
    }

    #[test]
    fn build_thin_summary_json_redacts_eso_fake_and_webhook_and_store_secrets() {
        let cid = ClusterId::from("c1");
        let fake_kind = ResourceKindRef {
            group: "generators.external-secrets.io".to_owned(),
            version: "v1alpha1".to_owned(),
            kind: "Fake".to_owned(),
            plural: "fakes".to_owned(),
            namespaced: true,
            ..ResourceKindRef::default()
        };
        let fake_obj = DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some("fake-gen".to_owned()),
                namespace: Some("app".to_owned()),
                ..ObjectMeta::default()
            },
            data: serde_json::json!({
                "spec": {
                    "data": {
                        "username": "admin",
                        "password": "ultra-secret-password"
                    }
                }
            }),
        };
        let fake_rec = project_dynamic_object(&cid, &fake_kind, &fake_obj, &[]);
        let fake_summary = fake_rec.summary_json.as_ref().unwrap();
        assert_eq!(
            fake_summary
                .pointer("/spec/data/username")
                .and_then(Value::as_str),
            Some("[REDACTED]")
        );
        assert_eq!(
            fake_summary
                .pointer("/spec/data/password")
                .and_then(Value::as_str),
            Some("[REDACTED]")
        );
        assert!(!fake_summary.to_string().contains("ultra-secret-password"));

        let webhook_kind = ResourceKindRef {
            group: "generators.external-secrets.io".to_owned(),
            version: "v1alpha1".to_owned(),
            kind: "Webhook".to_owned(),
            plural: "webhooks".to_owned(),
            namespaced: true,
            ..ResourceKindRef::default()
        };
        let webhook_obj = DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some("wh-gen".to_owned()),
                namespace: Some("app".to_owned()),
                ..ObjectMeta::default()
            },
            data: serde_json::json!({
                "spec": {
                    "url": "https://secrets.internal/v1",
                    "headers": {
                        "Authorization": "Bearer super-secret-bearer",
                        "X-Api-Key": "sk-live-secret",
                        "X-API_KEY": "sk-alt-secret",
                        "X-Custom-Token": "tok-123",
                        "Content-Type": "application/json"
                    },
                    "body": {
                        "password": "inline-password",
                        "clientSecret": "inline-client-secret",
                        "scope": "read"
                    }
                }
            }),
        };
        let wh_rec = project_dynamic_object(&cid, &webhook_kind, &webhook_obj, &[]);
        let wh_summary = wh_rec.summary_json.as_ref().unwrap();
        assert_eq!(
            wh_summary
                .pointer("/spec/headers/Authorization")
                .and_then(Value::as_str),
            Some("[REDACTED]")
        );
        assert_eq!(
            wh_summary
                .pointer("/spec/headers/X-Api-Key")
                .and_then(Value::as_str),
            Some("[REDACTED]")
        );
        assert_eq!(
            wh_summary
                .pointer("/spec/headers/X-API_KEY")
                .and_then(Value::as_str),
            Some("[REDACTED]")
        );
        assert_eq!(
            wh_summary
                .pointer("/spec/headers/X-Custom-Token")
                .and_then(Value::as_str),
            Some("[REDACTED]")
        );
        assert_eq!(
            wh_summary
                .pointer("/spec/headers/Content-Type")
                .and_then(Value::as_str),
            Some("application/json")
        );
        assert_eq!(
            wh_summary
                .pointer("/spec/body/password")
                .and_then(Value::as_str),
            Some("[REDACTED]")
        );
        assert_eq!(
            wh_summary
                .pointer("/spec/body/clientSecret")
                .and_then(Value::as_str),
            Some("[REDACTED]")
        );
        assert_eq!(
            wh_summary
                .pointer("/spec/body/scope")
                .and_then(Value::as_str),
            Some("read")
        );
        let wh_str = wh_summary.to_string();
        assert!(!wh_str.contains("super-secret-bearer"));
        assert!(!wh_str.contains("sk-live-secret"));
        assert!(!wh_str.contains("inline-password"));

        let store_kind = ResourceKindRef {
            group: "external-secrets.io".to_owned(),
            version: "v1".to_owned(),
            kind: "ClusterSecretStore".to_owned(),
            plural: "clustersecretstores".to_owned(),
            namespaced: false,
            ..ResourceKindRef::default()
        };
        let store_obj = DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some("aws-store".to_owned()),
                ..ObjectMeta::default()
            },
            data: serde_json::json!({
                "spec": {
                    "provider": {
                        "aws": {
                            "service": "SecretsManager",
                            "auth": {
                                "secretRef": {
                                    "accessKeyIDSecretRef": {
                                        "name": "aws-creds",
                                        "key": "access-key-id"
                                    }
                                }
                            }
                        },
                        "webhook": {
                            "headers": {
                                "Authorization": "Token store-secret-tok",
                                "X-ApiKey": "ak-store-secret"
                            }
                        }
                    }
                }
            }),
        };
        let store_rec = project_dynamic_object(&cid, &store_kind, &store_obj, &[]);
        let store_summary = store_rec.summary_json.as_ref().unwrap();
        assert_eq!(
            store_summary
                .pointer("/spec/provider/aws/auth/secretRef/accessKeyIDSecretRef/name")
                .and_then(Value::as_str),
            Some("aws-creds")
        );
        assert_eq!(
            store_summary
                .pointer("/spec/provider/webhook/headers/Authorization")
                .and_then(Value::as_str),
            Some("[REDACTED]")
        );
        assert_eq!(
            store_summary
                .pointer("/spec/provider/webhook/headers/X-ApiKey")
                .and_then(Value::as_str),
            Some("[REDACTED]")
        );
    }

    #[test]
    fn project_pod_and_node_extract_extended_diagnostic_columns() {
        let cid = ClusterId::from("c-proj");
        let pod_obj = DynamicObject {
            types: None,
            metadata: kube::api::ObjectMeta {
                name: Some("api-0".to_owned()),
                namespace: Some("prod".to_owned()),
                uid: Some("p-uid".to_owned()),
                ..Default::default()
            },
            data: serde_json::json!({
                "spec": {
                    "nodeName": "worker-1",
                    "containers": [{ "name": "api", "image": "app:1" }]
                },
                "status": {
                    "phase": "Running",
                    "podIP": "10.0.0.42",
                    "qosClass": "Burstable",
                    "ephemeralContainerStatuses": [{ "name": "dbg-1" }],
                    "containerStatuses": [{
                        "name": "api",
                        "ready": true,
                        "restartCount": 2,
                        "lastState": { "terminated": { "reason": "Error", "exitCode": 137 } }
                    }]
                }
            }),
        };
        let pod_rec = project_dynamic_object(&cid, &ResourceKindRef::pod(), &pod_obj, &[]);
        assert_eq!(
            pod_rec.extra_columns.get("Node").map(String::as_str),
            Some("worker-1")
        );
        assert_eq!(
            pod_rec.extra_columns.get("IP").map(String::as_str),
            Some("10.0.0.42")
        );
        assert_eq!(
            pod_rec.extra_columns.get("Ephemeral").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            pod_rec.extra_columns.get("LastExit").map(String::as_str),
            Some("Error (exit=137)")
        );

        let node_obj = DynamicObject {
            types: None,
            metadata: kube::api::ObjectMeta {
                name: Some("worker-1".to_owned()),
                uid: Some("n-uid".to_owned()),
                ..Default::default()
            },
            data: serde_json::json!({
                "status": {
                    "conditions": [
                        { "type": "Ready", "status": "True" },
                        { "type": "NetworkUnavailable", "status": "True" }
                    ],
                    "nodeInfo": {
                        "kubeletVersion": "v1.34.0",
                        "containerRuntimeVersion": "containerd://2.0.0",
                        "osImage": "Talos v1.9"
                    }
                }
            }),
        };
        let node_rec = project_dynamic_object(&cid, &ResourceKindRef::node(), &node_obj, &[]);
        assert_eq!(node_rec.health, HealthLevel::Warning);
        assert_eq!(
            node_rec.extra_columns.get("Conditions").map(String::as_str),
            Some("NetworkUnavailable")
        );
        assert_eq!(
            node_rec.extra_columns.get("Runtime").map(String::as_str),
            Some("containerd://2.0.0")
        );
        assert_eq!(
            node_rec.extra_columns.get("OS").map(String::as_str),
            Some("Talos v1.9")
        );
    }
}

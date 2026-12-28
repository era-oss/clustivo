//! Internal pure-Rust helpers shared across `clustivo-analysis` modules.
//!
//! Zero I/O, zero `tokio`, zero external crates beyond `clustivo-types` and `serde_json`.

use std::collections::{BTreeMap, HashMap};

use clustivo_types::{ClusterSnapshot, ObjectKey, ResourceRecord};
use serde_json::Value;

/// Returns all records in `snapshot` matching `kind` (case-insensitive on `key.kind.kind`).
///
/// Fast-paths canonical bucket keys (`"<group>/<version>/<kind>"` or `"<kind>"`) so most calls
/// skip every unrelated kind bucket instead of scanning the entire snapshot.
pub(crate) fn resources_of_kind<'a>(
    snapshot: &'a ClusterSnapshot,
    kind: &str,
) -> Vec<&'a ResourceRecord> {
    let mut out = Vec::new();
    for (bucket_key, records) in &snapshot.resources_by_kind {
        if records.is_empty() {
            continue;
        }
        let key_kind = bucket_key.rsplit('/').next().unwrap_or(bucket_key.as_str());
        if key_kind.eq_ignore_ascii_case(kind) {
            for rec in records.iter() {
                if rec.key.kind.kind.eq_ignore_ascii_case(kind) {
                    out.push(rec);
                }
            }
            continue;
        }
        // Only fall back to scanning records if the bucket key is non-canonical and mismatched
        // (i.e. doesn't match its own first record's kind).
        if let Some(first) = records.first()
            && !first.key.kind.kind.eq_ignore_ascii_case(key_kind)
        {
            for rec in records.iter() {
                if rec.key.kind.kind.eq_ignore_ascii_case(kind) {
                    out.push(rec);
                }
            }
        }
    }
    out
}

/// Returns every record in `snapshot`.
pub(crate) fn all_resources(snapshot: &ClusterSnapshot) -> Vec<&ResourceRecord> {
    let mut out = Vec::new();
    for records in snapshot.resources_by_kind.values() {
        out.extend(records.iter());
    }
    out
}

/// Traverses a JSON object path safely.
pub(crate) fn json_at<'a>(root: &'a Value, path: &[&str]) -> Option<&'a Value> {
    let mut cur = root;
    for key in path {
        cur = cur.get(*key)?;
    }
    Some(cur)
}

/// Extracts a string at a JSON path.
pub(crate) fn json_str<'a>(root: &'a Value, path: &[&str]) -> Option<&'a str> {
    json_at(root, path)?.as_str()
}

/// Extracts a `u64` at a JSON path (accepting integer or numeric string).
pub(crate) fn json_u64(root: &Value, path: &[&str]) -> Option<u64> {
    let v = json_at(root, path)?;
    v.as_u64()
        .or_else(|| v.as_i64().and_then(|n| u64::try_from(n).ok()))
        .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
}

/// Extracts an `i64` at a JSON path.
pub(crate) fn json_i64(root: &Value, path: &[&str]) -> Option<i64> {
    let v = json_at(root, path)?;
    v.as_i64()
        .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
}

/// Extracts a `bool` at a JSON path.
pub(crate) fn json_bool(root: &Value, path: &[&str]) -> Option<bool> {
    json_at(root, path)?.as_bool()
}

/// Parsed Kubernetes `LabelSelector` (`matchLabels` + `matchExpressions`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct LabelSelectorSpec {
    pub match_labels: BTreeMap<String, String>,
    pub match_expressions: Vec<LabelExpression>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LabelExpression {
    pub key: String,
    pub operator: String,
    pub values: Vec<String>,
}

impl LabelSelectorSpec {
    /// Returns `true` if this selector is empty (matches everything in NetworkPolicy / selector specs).
    pub(crate) fn is_empty(&self) -> bool {
        self.match_labels.is_empty() && self.match_expressions.is_empty()
    }

    /// Parses a Kubernetes `LabelSelector` JSON object (or flat `matchLabels` map).
    pub(crate) fn from_k8s_selector_json(val: &Value) -> Option<Self> {
        let obj = val.as_object()?;
        let mut spec = Self::default();

        if let Some(ml) = obj.get("matchLabels").and_then(Value::as_object) {
            for (k, v) in ml {
                if let Some(s) = v.as_str() {
                    spec.match_labels.insert(k.clone(), s.to_owned());
                }
            }
        }
        if let Some(exprs) = obj.get("matchExpressions").and_then(Value::as_array) {
            for expr in exprs {
                let Some(key) = expr.get("key").and_then(Value::as_str) else {
                    continue;
                };
                let Some(operator) = expr.get("operator").and_then(Value::as_str) else {
                    continue;
                };
                let values = expr
                    .get("values")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                spec.match_expressions.push(LabelExpression {
                    key: key.to_owned(),
                    operator: operator.to_owned(),
                    values,
                });
            }
        }

        // If neither `matchLabels` nor `matchExpressions` keys existed and object has plain string entries,
        // treat it as a flat Service-style selector map.
        if !obj.contains_key("matchLabels") && !obj.contains_key("matchExpressions") {
            for (k, v) in obj {
                if let Some(s) = v.as_str() {
                    spec.match_labels.insert(k.clone(), s.to_owned());
                }
            }
        }

        Some(spec)
    }

    /// Evaluates this selector against a resource's labels.
    pub(crate) fn matches(&self, labels: &BTreeMap<String, String>) -> bool {
        for (k, expected) in &self.match_labels {
            if labels.get(k) != Some(expected) {
                return false;
            }
        }
        for expr in &self.match_expressions {
            let actual = labels.get(&expr.key);
            let ok = match expr.operator.as_str() {
                "In" => actual.is_some_and(|v| expr.values.iter().any(|cand| cand == v)),
                "NotIn" => actual.is_none_or(|v| !expr.values.iter().any(|cand| cand == v)),
                "Exists" => actual.is_some(),
                "DoesNotExist" => actual.is_none(),
                _ => false,
            };
            if !ok {
                return false;
            }
        }
        true
    }
}

/// Inverted `(label_key, label_value) -> Vec<item_index>` index for fast Kubernetes
/// [`LabelSelectorSpec`] matching across large resource sets.
pub(crate) struct LabelSelectorIndex<'a> {
    by_label: HashMap<&'a str, HashMap<&'a str, Vec<usize>>>,
}

impl<'a> LabelSelectorIndex<'a> {
    pub(crate) fn new() -> Self {
        Self {
            by_label: HashMap::new(),
        }
    }

    /// Indexes all `(key, value)` pairs for `idx`. Callers must insert in ascending `idx`
    /// order so posting lists stay sorted and deduplicated.
    pub(crate) fn insert_labels(&mut self, idx: usize, labels: &'a BTreeMap<String, String>) {
        for (k, v) in labels {
            let list = self
                .by_label
                .entry(k.as_str())
                .or_default()
                .entry(v.as_str())
                .or_default();
            if list.last().copied() != Some(idx) {
                list.push(idx);
            }
        }
    }

    /// Returns a sorted, deduplicated candidate slice when `sel` constrains at least one
    /// exact `(key, value)` pair, `Some(&[])` when `sel` can provably match nothing, or
    /// `None` when callers should fall back to scanning all items.
    pub(crate) fn candidates<'b>(&'b self, sel: &LabelSelectorSpec) -> Option<&'b [usize]> {
        let mut best: Option<&'b [usize]> = None;
        for (k, v) in &sel.match_labels {
            let Some(list) = self
                .by_label
                .get(k.as_str())
                .and_then(|inner| inner.get(v.as_str()))
            else {
                return Some(&[]);
            };
            let slice = list.as_slice();
            if best.is_none_or(|cur| slice.len() < cur.len()) {
                best = Some(slice);
            }
        }
        for expr in &sel.match_expressions {
            if expr.operator == "In" {
                if expr.values.is_empty() {
                    return Some(&[]);
                }
                if expr.values.len() == 1 {
                    let Some(list) = self
                        .by_label
                        .get(expr.key.as_str())
                        .and_then(|inner| inner.get(expr.values[0].as_str()))
                    else {
                        return Some(&[]);
                    };
                    let slice = list.as_slice();
                    if best.is_none_or(|cur| slice.len() < cur.len()) {
                        best = Some(slice);
                    }
                }
            }
        }
        best
    }
}

/// Extracts workload/Service selector from `summary_json`.
pub(crate) fn extract_workload_selector(record: &ResourceRecord) -> Option<LabelSelectorSpec> {
    let json = record.summary_json.as_ref()?;
    match record.key.kind.kind.as_str() {
        "NetworkPolicy" => match json_at(json, &["spec", "podSelector"]) {
            Some(Value::Null) => Some(LabelSelectorSpec::default()),
            Some(val) => LabelSelectorSpec::from_k8s_selector_json(val),
            None => None,
        },
        "Service" => {
            json_at(json, &["spec", "selector"]).and_then(LabelSelectorSpec::from_k8s_selector_json)
        }
        "Deployment"
        | "ReplicaSet"
        | "StatefulSet"
        | "DaemonSet"
        | "PodDisruptionBudget"
        | "Job" => {
            json_at(json, &["spec", "selector"]).and_then(LabelSelectorSpec::from_k8s_selector_json)
        }
        _ => {
            json_at(json, &["spec", "selector"]).and_then(LabelSelectorSpec::from_k8s_selector_json)
        }
    }
}

/// Extracts pod template spec (or pod spec for `Pod` records).
pub(crate) fn extract_pod_spec(record: &ResourceRecord) -> Option<&Value> {
    let json = record.summary_json.as_ref()?;
    match record.key.kind.kind.as_str() {
        "Pod" => json.get("spec"),
        "Deployment" | "ReplicaSet" | "StatefulSet" | "DaemonSet" | "Job" => {
            json_at(json, &["spec", "template", "spec"])
        }
        "CronJob" => json_at(json, &["spec", "jobTemplate", "spec", "template", "spec"]),
        _ => None,
    }
}

/// Extracts containers (initContainers + containers) from a Pod or Workload record.
pub(crate) fn extract_all_containers(record: &ResourceRecord) -> Vec<(&Value, bool)> {
    let Some(spec) = extract_pod_spec(record) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(inits) = spec.get("initContainers").and_then(Value::as_array) {
        for c in inits {
            out.push((c, true));
        }
    }
    if let Some(containers) = spec.get("containers").and_then(Value::as_array) {
        for c in containers {
            out.push((c, false));
        }
    }
    out
}

/// Checks if a resource belongs to a well-known platform/system namespace.
pub(crate) fn is_platform_namespace(ns: &str) -> bool {
    matches!(
        ns,
        "kube-system"
            | "kube-public"
            | "kube-node-lease"
            | "ingress-nginx"
            | "istio-system"
            | "cert-manager"
            | "argocd"
            | "flux-system"
            | "monitoring"
            | "observability"
            | "cilium"
            | "cilium-system"
            | "calico-system"
            | "tigera-operator"
            | "metallb-system"
            | "external-secrets"
            | "keda"
            | "karpenter"
            | "envoy-gateway-system"
    )
}

/// Extracts `metadata.ownerReferences` entries as `(uid, kind, name)`.
pub(crate) fn owner_ref_tuples(record: &ResourceRecord) -> Vec<(String, String, String)> {
    let mut refs = Vec::new();
    if let Some(arr) = record
        .summary_json
        .as_ref()
        .and_then(|j| json_at(j, &["metadata", "ownerReferences"]))
        .and_then(Value::as_array)
    {
        for item in arr {
            let uid = item
                .get("uid")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let kind = item
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let name = item
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            if !uid.is_empty() || !name.is_empty() {
                refs.push((uid, kind, name));
            }
        }
    }
    refs
}

/// Returns a stable unique node ID for a Kubernetes [`ObjectKey`].
pub(crate) fn object_node_id(key: &ObjectKey) -> String {
    if !key.uid.as_str().is_empty() {
        return key.uid.as_str().to_owned();
    }
    let ns = key.namespace.as_deref().unwrap_or("_cluster");
    format!("{}/{}/{}/{}", key.kind.canonical_key(), ns, key.name, "")
}

fn parse_ascii_digits_u32(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok()
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn parse_tz_offset_secs(rest: &str, allow_empty: bool) -> Option<i64> {
    if rest.is_empty() {
        return if allow_empty { Some(0) } else { None };
    }
    if rest == "Z" || rest == "z" {
        return Some(0);
    }
    let bytes = rest.as_bytes();
    let sign = match bytes.first() {
        Some(b'+') => 1i64,
        Some(b'-') => -1i64,
        _ => return None,
    };
    let (oh, om) = if rest.len() == 6 && bytes.get(3) == Some(&b':') {
        (
            parse_ascii_digits_u32(rest.get(1..3)?)?,
            parse_ascii_digits_u32(rest.get(4..6)?)?,
        )
    } else if rest.len() == 5 {
        (
            parse_ascii_digits_u32(rest.get(1..3)?)?,
            parse_ascii_digits_u32(rest.get(3..5)?)?,
        )
    } else {
        return None;
    };
    if oh > 23 || om > 59 {
        return None;
    }
    Some(sign * (i64::from(oh) * 3_600 + i64::from(om) * 60))
}

/// Parses an RFC 3339 / ISO 8601 UTC timestamp string (e.g. `"2026-04-12T10:20:30Z"`) into epoch ms.
pub(crate) fn parse_rfc3339_epoch_ms(s: &str) -> Option<i64> {
    let s = s.trim();
    if !s.is_ascii() || s.len() < 19 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return None;
    }
    let sep = *bytes.get(10)?;
    if sep != b'T' && sep != b't' && sep != b' ' {
        return None;
    }
    if bytes.get(13) != Some(&b':') || bytes.get(16) != Some(&b':') {
        return None;
    }
    let year = i64::from(parse_ascii_digits_u32(s.get(0..4)?)?);
    let month = parse_ascii_digits_u32(s.get(5..7)?)?;
    let day = parse_ascii_digits_u32(s.get(8..10)?)?;
    let hour = parse_ascii_digits_u32(s.get(11..13)?)?;
    let min = parse_ascii_digits_u32(s.get(14..16)?)?;
    let sec = parse_ascii_digits_u32(s.get(17..19)?)?;

    if !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
        || hour > 23
        || min > 59
        || sec > 60
    {
        return None;
    }

    let mut idx = 19;
    let mut millis: i64 = 0;
    if bytes.get(idx) == Some(&b'.') {
        idx += 1;
        let frac_start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == frac_start {
            return None;
        }
        let frac = &s[frac_start..idx];
        let mut mul = 100;
        for b in frac.bytes().take(3) {
            millis += i64::from(b - b'0') * mul;
            mul /= 10;
        }
    }

    let tz_offset_secs = parse_tz_offset_secs(s.get(idx..)?, true)?;

    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600 + i64::from(min) * 60 + i64::from(sec))?
        .checked_sub(tz_offset_secs)?;
    secs.checked_mul(1_000)?.checked_add(millis)
}

/// Howard Hinnant's civil date to Unix epoch days algorithm.
pub(crate) fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let m = i64::from(month);
    let d = i64::from(day);
    let y = if m <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Minimal pure-Rust Base64 decoder (ignores ASCII whitespace).
pub(crate) fn decode_base64(input: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    let cleaned: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if cleaned.is_empty() {
        return Some(Vec::new());
    }
    if !cleaned.len().is_multiple_of(4) {
        return None;
    }

    let mut out = Vec::with_capacity(cleaned.len() / 4 * 3);
    for chunk in cleaned.as_chunks::<4>().0 {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3])?;
                out.push((c << 6) | d);
            }
        }
    }
    Some(out)
}

/// Parses an X.509 certificate (PEM-encoded or raw DER) and returns its `notAfter` epoch ms.
///
/// Implements minimal RFC 5280 ASN.1 DER traversal:
/// `Certificate (SEQUENCE) -> tbsCertificate (SEQUENCE) -> [version] serial sig issuer validity (SEQUENCE) -> [notBefore, notAfter]`.
pub(crate) fn parse_x509_not_after_ms(raw: &[u8]) -> Option<i64> {
    let der = if let Ok(text) = std::str::from_utf8(raw) {
        if let Some(start) = text.find("-----BEGIN CERTIFICATE-----") {
            let body_start = start + "-----BEGIN CERTIFICATE-----".len();
            let end = text[body_start..].find("-----END CERTIFICATE-----")?;
            let b64 = &text[body_start..body_start + end];
            decode_base64(b64)?
        } else {
            // Try treating text as base64-encoded PEM/DER.
            let decoded = decode_base64(text)?;
            if let Ok(inner) = std::str::from_utf8(&decoded)
                && let Some(start) = inner.find("-----BEGIN CERTIFICATE-----")
            {
                let body_start = start + "-----BEGIN CERTIFICATE-----".len();
                let end = inner[body_start..].find("-----END CERTIFICATE-----")?;
                decode_base64(&inner[body_start..body_start + end])?
            } else {
                decoded
            }
        }
    } else {
        raw.to_vec()
    };

    let (cert_tag, cert_content, _) = read_der_tlv(&der)?;
    if cert_tag != 0x30 {
        return None;
    }
    let (tbs_tag, tbs_content, _) = read_der_tlv(cert_content)?;
    if tbs_tag != 0x30 {
        return None;
    }

    let mut rest = tbs_content;
    // Optional [0] EXPLICIT version (tag 0xA0)
    if let Some((tag, _, next)) = read_der_tlv(rest)
        && tag == 0xA0
    {
        rest = next;
    }
    // serialNumber
    let (_, _, rest) = read_der_tlv(rest)?;
    // signature AlgorithmIdentifier
    let (_, _, rest) = read_der_tlv(rest)?;
    // issuer Name
    let (_, _, rest) = read_der_tlv(rest)?;
    // validity SEQUENCE
    let (val_tag, val_content, _) = read_der_tlv(rest)?;
    if val_tag != 0x30 {
        return None;
    }
    // skip notBefore
    let (_, _, after_start) = read_der_tlv(val_content)?;
    // parse notAfter
    let (na_tag, na_bytes, _) = read_der_tlv(after_start)?;
    let na_str = std::str::from_utf8(na_bytes).ok()?;
    parse_asn1_time_ms(na_tag, na_str)
}

pub(crate) fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *input.first()?;
    let len_byte = *input.get(1)?;
    let (len, hdr) = if len_byte & 0x80 == 0 {
        (usize::from(len_byte), 2usize)
    } else {
        let num_bytes = usize::from(len_byte & 0x7f);
        if num_bytes == 0 || num_bytes > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..num_bytes {
            len = (len << 8) | usize::from(*input.get(2 + i)?);
        }
        (len, 2 + num_bytes)
    };
    let end = hdr.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[hdr..end], &input[end..]))
}

pub(crate) fn parse_asn1_time_ms(tag: u8, s: &str) -> Option<i64> {
    if !s.is_ascii() {
        return None;
    }
    match tag {
        // UTCTime: YYMMDDHHMMSSZ (or ±HHMM / ±HH:MM)
        0x17 if s.len() >= 13 => {
            let yy = i64::from(parse_ascii_digits_u32(s.get(0..2)?)?);
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            let month = parse_ascii_digits_u32(s.get(2..4)?)?;
            let day = parse_ascii_digits_u32(s.get(4..6)?)?;
            let hour = parse_ascii_digits_u32(s.get(6..8)?)?;
            let min = parse_ascii_digits_u32(s.get(8..10)?)?;
            let sec = parse_ascii_digits_u32(s.get(10..12)?)?;
            if !(1..=12).contains(&month)
                || !(1..=days_in_month(year, month)).contains(&day)
                || hour > 23
                || min > 59
                || sec > 60
            {
                return None;
            }
            let tz_offset_secs = parse_tz_offset_secs(s.get(12..)?, false)?;
            let days = days_from_civil(year, month, day);
            let secs = days
                .checked_mul(86_400)?
                .checked_add(i64::from(hour) * 3_600 + i64::from(min) * 60 + i64::from(sec))?
                .checked_sub(tz_offset_secs)?;
            secs.checked_mul(1_000)
        }
        // GeneralizedTime: YYYYMMDDHHMMSS[.frac]Z (or ±HHMM / ±HH:MM)
        0x18 if s.len() >= 15 => {
            let year = i64::from(parse_ascii_digits_u32(s.get(0..4)?)?);
            let month = parse_ascii_digits_u32(s.get(4..6)?)?;
            let day = parse_ascii_digits_u32(s.get(6..8)?)?;
            let hour = parse_ascii_digits_u32(s.get(8..10)?)?;
            let min = parse_ascii_digits_u32(s.get(10..12)?)?;
            let sec = parse_ascii_digits_u32(s.get(12..14)?)?;
            if !(1..=12).contains(&month)
                || !(1..=days_in_month(year, month)).contains(&day)
                || hour > 23
                || min > 59
                || sec > 60
            {
                return None;
            }
            let bytes = s.as_bytes();
            let mut idx = 14;
            let mut millis = 0i64;
            if bytes.get(idx) == Some(&b'.') {
                idx += 1;
                let frac_start = idx;
                while idx < bytes.len() && bytes[idx].is_ascii_digit() {
                    idx += 1;
                }
                if idx == frac_start {
                    return None;
                }
                let frac = &s[frac_start..idx];
                let mut mul = 100;
                for b in frac.bytes().take(3) {
                    millis += i64::from(b - b'0') * mul;
                    mul /= 10;
                }
            }
            let tz_offset_secs = parse_tz_offset_secs(s.get(idx..)?, false)?;
            let days = days_from_civil(year, month, day);
            let secs = days
                .checked_mul(86_400)?
                .checked_add(i64::from(hour) * 3_600 + i64::from(min) * 60 + i64::from(sec))?
                .checked_sub(tz_offset_secs)?;
            secs.checked_mul(1_000)?.checked_add(millis)
        }
        _ => None,
    }
}

/// Checks whether a container image reference uses `:latest` or omits both tag and digest.
pub(crate) fn is_unpinned_image(image: &str) -> bool {
    let trimmed = image.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.contains("@sha256:") {
        return false;
    }
    let last_segment = trimmed.rsplit('/').next().unwrap_or(trimmed);
    match last_segment.rsplit_once(':') {
        None => true,
        Some((_, tag)) => tag.is_empty() || tag.eq_ignore_ascii_case("latest"),
    }
}

/// Returns `true` if a `ResourceRecord` represents a workload controller.
pub(crate) fn is_workload_kind(kind: &str) -> bool {
    matches!(
        kind,
        "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet" | "Job" | "CronJob"
    )
}

/// Extracts the target object reference from either an `events.k8s.io/v1` Event (`regarding`)
/// or a `core/v1` Event (`involvedObject`). Returns `None` when neither is present or non-empty.
pub(crate) fn event_target_obj(ev: &Value) -> Option<&serde_json::Map<String, Value>> {
    let regarding = ev.get("regarding").and_then(Value::as_object).filter(|m| {
        !m.is_empty()
            && (m
                .get("uid")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
                || m.get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty())
                || m.get("kind")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty()))
    });
    if regarding.is_some() {
        return regarding;
    }
    ev.get("involvedObject")
        .and_then(Value::as_object)
        .filter(|m| {
            !m.is_empty()
                && (m
                    .get("uid")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty())
                    || m.get("name")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.is_empty())
                    || m.get("kind")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.is_empty()))
        })
}

/// Extracts an event timestamp in epoch ms, checking `series.lastObservedTime` first so active
/// `events.k8s.io/v1` event series are never dropped due to an older initial `eventTime`.
pub(crate) fn extract_event_timestamp_ms(ev: &Value, prefer_last_timestamp: bool) -> Option<i64> {
    let paths: [&[&str]; 5] = if prefer_last_timestamp {
        [
            &["series", "lastObservedTime"],
            &["eventTime"],
            &["lastTimestamp"],
            &["firstTimestamp"],
            &["metadata", "creationTimestamp"],
        ]
    } else {
        [
            &["series", "lastObservedTime"],
            &["eventTime"],
            &["firstTimestamp"],
            &["lastTimestamp"],
            &["metadata", "creationTimestamp"],
        ]
    };
    for path in paths {
        if let Some(ts) = json_str(ev, path).and_then(parse_rfc3339_epoch_ms) {
            return Some(ts);
        }
    }
    None
}

/// Proper Kubernetes resource pluralizer (e.g. `Ingress -> ingresses`, `NetworkPolicy ->
/// networkpolicies`, `StorageClass -> storageclasses`, `Endpoints -> endpoints`).
pub(crate) fn pluralize_k8s_kind(kind: &str) -> String {
    let lower = kind.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return String::new();
    }
    match lower.as_str() {
        "endpoints" => return "endpoints".to_owned(),
        "componentstatus" => return "componentstatuses".to_owned(),
        "ingress" => return "ingresses".to_owned(),
        "gateway" => return "gateways".to_owned(),
        "networkpolicy" => return "networkpolicies".to_owned(),
        "storageclass" => return "storageclasses".to_owned(),
        "ingressclass" => return "ingressclasses".to_owned(),
        "priorityclass" => return "priorityclasses".to_owned(),
        "runtimeclass" => return "runtimeclasses".to_owned(),
        "gatewayclass" => return "gatewayclasses".to_owned(),
        "volumeattributesclass" => return "volumeattributesclasses".to_owned(),
        "podsecuritypolicy" => return "podsecuritypolicies".to_owned(),
        "validatingadmissionpolicy" => return "validatingadmissionpolicies".to_owned(),
        "mutatingadmissionpolicy" => return "mutatingadmissionpolicies".to_owned(),
        "tracingpolicy" => return "tracingpolicies".to_owned(),
        "tracingpolicynamespaced" => return "tracingpoliciesnamespaced".to_owned(),
        _ => {}
    }

    if let Some(stem) = lower.strip_suffix('y') {
        let prev_is_vowel = stem
            .as_bytes()
            .last()
            .is_some_and(|b| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u'));
        if !prev_is_vowel && !stem.is_empty() {
            return format!("{stem}ies");
        }
    }
    if lower.ends_with('s')
        || lower.ends_with('x')
        || lower.ends_with('z')
        || lower.ends_with("ch")
        || lower.ends_with("sh")
    {
        return format!("{lower}es");
    }
    format!("{lower}s")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dom32_parse_asn1_time_rejects_out_of_range_and_negative_fields() {
        assert_eq!(parse_asn1_time_ms(0x17, "999999999999Z"), None);
        assert_eq!(parse_asn1_time_ms(0x17, "-10101000000Z"), None);
        assert_eq!(parse_asn1_time_ms(0x17, "260230000000Z"), None);
        assert_eq!(parse_asn1_time_ms(0x17, "260101240000Z"), None);
        assert_eq!(parse_asn1_time_ms(0x17, "260101000000X"), None);
        assert_eq!(parse_asn1_time_ms(0x18, "20261301000000Z"), None);
        assert_eq!(parse_asn1_time_ms(0x18, "-0260101000000Z"), None);
        assert_eq!(parse_asn1_time_ms(0x18, "20260101000000+9900"), None);

        assert!(parse_asn1_time_ms(0x17, "260412102030Z").is_some());
        assert!(parse_asn1_time_ms(0x18, "20260412102030Z").is_some());
        assert!(parse_asn1_time_ms(0x18, "20260412102030+0200").is_some());
    }

    #[test]
    fn dom32_parse_rfc3339_validates_calendar_and_timezone_ranges() {
        assert_eq!(parse_rfc3339_epoch_ms("2026-02-30T00:00:00Z"), None);
        assert_eq!(parse_rfc3339_epoch_ms("2026-01-01T24:00:00Z"), None);
        assert_eq!(parse_rfc3339_epoch_ms("2026-01-01T00:00:00+99:99"), None);
        assert_eq!(parse_rfc3339_epoch_ms("-026-01-01T00:00:00Z"), None);
        assert_eq!(parse_rfc3339_epoch_ms("2026-01-01T00:00:0éZ"), None);
        assert_eq!(parse_rfc3339_epoch_ms("2026-01-01T00:00:00junk"), None);

        assert!(parse_rfc3339_epoch_ms("2024-02-29T23:59:59Z").is_some());
        assert_eq!(parse_rfc3339_epoch_ms("2025-02-29T23:59:59Z"), None);
        assert!(parse_rfc3339_epoch_ms("2026-04-12T10:20:30+02:00").is_some());
    }

    #[test]
    fn label_selector_index_matches_full_scan_and_preserves_order() {
        let items = [
            BTreeMap::from([
                ("app".to_owned(), "api".to_owned()),
                ("tier".to_owned(), "backend".to_owned()),
                ("env".to_owned(), "prod".to_owned()),
            ]),
            BTreeMap::from([
                ("app".to_owned(), "web".to_owned()),
                ("tier".to_owned(), "frontend".to_owned()),
                ("env".to_owned(), "prod".to_owned()),
            ]),
            BTreeMap::from([
                ("app".to_owned(), "api".to_owned()),
                ("tier".to_owned(), "backend".to_owned()),
                ("env".to_owned(), "staging".to_owned()),
            ]),
        ];
        let mut index = LabelSelectorIndex::new();
        for (idx, labels) in items.iter().enumerate() {
            index.insert_labels(idx, labels);
        }
        // Duplicate insert for same idx must not duplicate entry.
        index.insert_labels(2, &items[2]);

        let match_api_prod = LabelSelectorSpec {
            match_labels: BTreeMap::from([
                ("app".to_owned(), "api".to_owned()),
                ("env".to_owned(), "prod".to_owned()),
            ]),
            match_expressions: Vec::new(),
        };
        assert_eq!(index.candidates(&match_api_prod), Some(&[0, 2][..]));

        let miss = LabelSelectorSpec {
            match_labels: BTreeMap::from([("app".to_owned(), "missing".to_owned())]),
            match_expressions: Vec::new(),
        };
        assert_eq!(index.candidates(&miss), Some(&[][..]));

        let single_in = LabelSelectorSpec {
            match_labels: BTreeMap::new(),
            match_expressions: vec![LabelExpression {
                key: "tier".to_owned(),
                operator: "In".to_owned(),
                values: vec!["backend".to_owned()],
            }],
        };
        assert_eq!(index.candidates(&single_in), Some(&[0, 2][..]));

        let empty_in = LabelSelectorSpec {
            match_labels: BTreeMap::new(),
            match_expressions: vec![LabelExpression {
                key: "tier".to_owned(),
                operator: "In".to_owned(),
                values: Vec::new(),
            }],
        };
        assert_eq!(index.candidates(&empty_in), Some(&[][..]));

        let exists_only = LabelSelectorSpec {
            match_labels: BTreeMap::new(),
            match_expressions: vec![LabelExpression {
                key: "app".to_owned(),
                operator: "Exists".to_owned(),
                values: Vec::new(),
            }],
        };
        assert_eq!(index.candidates(&exists_only), None);
    }
}

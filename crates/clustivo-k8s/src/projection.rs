//! Projects `kube::api::DynamicObject` instances into lean [`ResourceRecord`] DTOs, evaluates
//! CRD `additionalPrinterColumns` JSONPath expressions, and computes [`DerivedPodHealth`].

use std::collections::BTreeMap;

use clustivo_types::{
    ClusterId, CpuMillicores, DerivedPodHealth, HealthLevel, MemoryBytes, ObjectKey,
    PodStateBreakdown, ResourceKindRef, ResourceRecord, ResourceUid,
};
use kube::api::DynamicObject;
use serde_json::Value;

use crate::codec::parse_rfc3339_to_epoch_ms;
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
        summary_json: Some(build_thin_summary_json(kind, obj)),
    };

    populate_kind_specific_fields(kind, obj, &mut record);

    // Evaluate CRD additionalPrinterColumns against the full object JSON.
    if !printer_columns.is_empty() && !is_secret {
        let full_value = serde_json::to_value(obj).unwrap_or(Value::Null);
        for col in printer_columns {
            if let Some(rendered) = eval_simple_jsonpath(&full_value, &col.json_path) {
                record.extra_columns.insert(col.name.clone(), rendered);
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

/// Evaluates a simple Kubernetes `additionalPrinterColumns` JSONPath expression (such as
/// `.status.phase`, `.spec.replicas`, `.status.conditions[0].type`, `.metadata.labels.app`).
#[must_use]
pub fn eval_simple_jsonpath(root: &Value, json_path: &str) -> Option<String> {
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

    let mut current = root;
    for segment in split_jsonpath_segments(path) {
        if let Some((field, idx_part)) = segment.split_once('[') {
            if !field.is_empty() {
                current = current.get(field)?;
            }
            let inner = idx_part.trim_end_matches(']').trim();
            if inner == "*" {
                current = current.as_array()?.first()?;
            } else if let Ok(idx) = inner.parse::<usize>() {
                current = current.as_array()?.get(idx)?;
            } else if let Some(filter) = inner.strip_prefix("?(@.") {
                let cond = filter.trim_end_matches(')');
                let (lhs, rhs) = cond.split_once("==")?;
                let expected = rhs.trim().trim_matches('\'').trim_matches('"');
                let arr = current.as_array()?;
                current = arr.iter().find(|item| {
                    eval_simple_jsonpath(item, lhs.trim()).is_some_and(|actual| actual == expected)
                })?;
            } else {
                let key = inner.trim_matches('\'').trim_matches('"');
                current = current.get(key)?;
            }
        } else {
            current = current.get(segment)?;
        }
    }

    value_to_column_string(current)
}

fn split_jsonpath_segments(path: &str) -> Vec<&str> {
    let mut segments = Vec::new();
    let mut start = 0;
    let mut bracket_depth = 0usize;
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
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

const REDACTED_ANNOTATION_VALUE: &str = "[REDACTED]";

fn is_sensitive_secret_annotation_key(key: &str) -> bool {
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
    }
    annotations
}

fn build_thin_summary_json(kind: &ResourceKindRef, obj: &DynamicObject) -> Value {
    let mut data = obj.data.clone();
    if kind.group.is_empty() && kind.kind == "Secret" {
        // Never keep decoded/raw Secret payload values or sensitive annotations inside cache.
        if let Some(map) = data.as_object_mut() {
            if let Some(Value::Object(secret_data)) = map.remove("data") {
                let keys: Vec<Value> = secret_data.keys().cloned().map(Value::String).collect();
                map.insert("dataKeys".to_owned(), Value::Array(keys));
            }
            map.remove("stringData");
            if let Some(Value::Object(meta)) = map.get_mut("metadata")
                && let Some(Value::Object(anns)) = meta.get_mut("annotations")
            {
                for (k, v) in anns.iter_mut() {
                    if is_sensitive_secret_annotation_key(k) {
                        *v = Value::String(REDACTED_ANNOTATION_VALUE.to_owned());
                    }
                }
            }
        }
    }
    data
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
        ("", "PersistentVolumeClaim") | ("", "PersistentVolume") => project_pv_pvc(data, record),
        ("", "Namespace") => project_namespace(data, record),
        ("", "Secret") => project_secret(data, record),
        ("", "ConfigMap") => project_configmap(data, record),
        ("", "Event") | ("events.k8s.io", "Event") => project_event(data, record),
        _ => project_generic_status(data, record),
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

    // Sum container CPU & Memory requests and limits.
    let mut cpu_req = 0u64;
    let mut cpu_lim = 0u64;
    let mut mem_req = 0u64;
    let mut mem_lim = 0u64;
    let mut has_cpu_req = false;
    let mut has_cpu_lim = false;
    let mut has_mem_req = false;
    let mut has_mem_lim = false;

    if let Some(containers) = data.pointer("/spec/containers").and_then(Value::as_array) {
        for c in containers {
            if let Some(s) = c.pointer("/resources/requests/cpu").and_then(Value::as_str)
                && let Ok(m) = CpuMillicores::parse_k8s(s)
            {
                cpu_req = cpu_req.saturating_add(m.as_millicores());
                has_cpu_req = true;
            }
            if let Some(s) = c.pointer("/resources/limits/cpu").and_then(Value::as_str)
                && let Ok(m) = CpuMillicores::parse_k8s(s)
            {
                cpu_lim = cpu_lim.saturating_add(m.as_millicores());
                has_cpu_lim = true;
            }
            if let Some(s) = c
                .pointer("/resources/requests/memory")
                .and_then(Value::as_str)
                && let Ok(b) = MemoryBytes::parse_k8s(s)
            {
                mem_req = mem_req.saturating_add(b.as_bytes());
                has_mem_req = true;
            }
            if let Some(s) = c
                .pointer("/resources/limits/memory")
                .and_then(Value::as_str)
                && let Ok(b) = MemoryBytes::parse_k8s(s)
            {
                mem_lim = mem_lim.saturating_add(b.as_bytes());
                has_mem_lim = true;
            }
        }
    }
    if has_cpu_req {
        record.cpu_request_m = Some(cpu_req);
    }
    if has_cpu_lim {
        record.cpu_limit_m = Some(cpu_lim);
    }
    if has_mem_req {
        record.mem_request_bytes = Some(mem_req);
    }
    if has_mem_lim {
        record.mem_limit_bytes = Some(mem_lim);
    }

    let container_statuses = data
        .pointer("/status/containerStatuses")
        .and_then(Value::as_array);
    let total_containers = data
        .pointer("/spec/containers")
        .and_then(Value::as_array)
        .map_or(0, Vec::len) as u32;

    let mut ready_count = 0u32;
    let mut restarts = 0u32;
    let mut container_reason: Option<String> = None;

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
                container_reason = Some(reason.to_owned());
            } else if let Some(reason) = st
                .pointer("/state/terminated/reason")
                .and_then(Value::as_str)
                .filter(|r| !r.is_empty() && *r != "Completed")
            {
                container_reason = Some(reason.to_owned());
            } else if let Some(reason) = st
                .pointer("/lastState/terminated/reason")
                .and_then(Value::as_str)
                .filter(|r| *r == "OOMKilled")
                && container_reason.is_none()
                && !st.get("ready").and_then(Value::as_bool).unwrap_or(false)
            {
                container_reason = Some(reason.to_owned());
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
            } else if status == "True" && ctype.ends_with("Pressure") {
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
    let completions = data
        .pointer("/spec/completions")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(1);
    let succeeded = data
        .pointer("/status/succeeded")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    let failed = data
        .pointer("/status/failed")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    record.ready_ratio = Some((succeeded, completions));
    if failed > 0 && succeeded < completions {
        record.status_phase = "Failed".to_owned();
        record.health = HealthLevel::Error;
    } else if succeeded >= completions {
        record.status_phase = "Complete".to_owned();
        record.health = HealthLevel::Healthy;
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
        .and_then(Value::as_str)
    {
        record
            .extra_columns
            .insert("Capacity".to_owned(), cap.to_owned());
    }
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
    let count = data
        .get("data")
        .and_then(Value::as_object)
        .map_or(0, serde_json::Map::len);
    record
        .extra_columns
        .insert("Keys".to_owned(), count.to_string());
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
    match status {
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
    match state {
        "OOMKilled" => 10,
        "CrashLoopBackOff" => 9,
        "ImagePullBackOff" | "ErrImagePull" => 8,
        "CreateContainerConfigError" | "Failed" | "Evicted" => 7,
        "Pending" | "ContainerCreating" => 4,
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
}

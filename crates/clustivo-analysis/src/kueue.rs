//! Pure-Rust unified Kueue (`kueue.x-k8s.io`) & JobSet (`jobset.x-k8s.io`) AI/ML GPU Queue
//! analysis engine (`P0-5`).
//!
//! Zero I/O, zero `tokio`, zero external crates beyond `clustivo-types` and `serde_json`.

use std::collections::BTreeMap;

use clustivo_types::{
    ClusterId, ClusterSnapshot, CpuMillicores, HealthLevel, JobSetReplicatedJobSummary, JobSetRow,
    KueueClusterQueueRow, KueueDashboardReport, KueueLocalQueueRow, KueueResourceQuotaRow,
    KueueWorkloadRow, KueueWorkloadState, MemoryBytes, ObjectKey, ResourceCategory,
    ResourceKindRef, ResourceUid,
};
use serde_json::Value;

use crate::helpers::{json_at, json_bool, json_i64, json_str, json_u64, resources_of_kind};

/// Raw Kubernetes JSON inputs passed into [`analyze_kueue_and_jobset`].
#[derive(Clone, Debug, Default)]
pub struct KueueJobSetRawInput {
    pub kueue_detected: bool,
    pub jobset_detected: bool,
    pub cluster_queues: Vec<Value>,
    pub local_queues: Vec<Value>,
    pub workloads: Vec<Value>,
    pub resource_flavors: Vec<Value>,
    pub jobsets: Vec<Value>,
}

/// Analyzes Kueue `ClusterQueue`/`LocalQueue`/`Workload` and `JobSet` objects from raw JSON lists.
#[must_use]
pub fn analyze_kueue_and_jobset(
    cluster_id: &ClusterId,
    namespace: Option<&str>,
    raw: &KueueJobSetRawInput,
    now_epoch_ms: i64,
) -> KueueDashboardReport {
    let ns_filter = namespace.map(str::trim).filter(|s| !s.is_empty());
    let matches_ns = |ns: &str| ns_filter.is_none_or(|target| target == ns);

    let kueue_detected = raw.kueue_detected
        || !raw.cluster_queues.is_empty()
        || !raw.local_queues.is_empty()
        || !raw.workloads.is_empty()
        || !raw.resource_flavors.is_empty();
    let jobset_detected = raw.jobset_detected || !raw.jobsets.is_empty();

    // Index LocalQueue -> ClusterQueue for Workload attribution.
    let mut lq_to_cq: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut local_queues = Vec::new();
    for obj in &raw.local_queues {
        let name = json_str(obj, &["metadata", "name"])
            .unwrap_or("unknown")
            .to_owned();
        let ns = json_str(obj, &["metadata", "namespace"])
            .unwrap_or("default")
            .to_owned();
        let uid = json_str(obj, &["metadata", "uid"]).unwrap_or("");
        let version = api_version_part(obj, "v1beta1");
        let cluster_queue = json_str(obj, &["spec", "clusterQueue"])
            .unwrap_or("")
            .to_owned();
        if !cluster_queue.is_empty() {
            lq_to_cq.insert((ns.clone(), name.clone()), cluster_queue.clone());
        }
        if !matches_ns(&ns) {
            continue;
        }
        let admitted_workloads = json_u64(obj, &["status", "admittedWorkloads"]).unwrap_or(0);
        let pending_workloads = json_u64(obj, &["status", "pendingWorkloads"]).unwrap_or(0);
        let active = find_condition(obj, "Active")
            .and_then(|(s, _, _)| s)
            .is_none_or(|s| s.eq_ignore_ascii_case("True"));
        let health = if !active {
            HealthLevel::Error
        } else if pending_workloads > 0 {
            HealthLevel::Warning
        } else {
            HealthLevel::Healthy
        };

        local_queues.push(KueueLocalQueueRow {
            key: make_kueue_key(
                cluster_id,
                "kueue.x-k8s.io",
                &version,
                "LocalQueue",
                "localqueues",
                true,
                Some(ns.clone()),
                &name,
                uid,
            ),
            name,
            namespace: ns,
            cluster_queue,
            admitted_workloads,
            pending_workloads,
            health,
        });
    }
    local_queues.sort_by(|a, b| {
        a.namespace
            .cmp(&b.namespace)
            .then_with(|| a.name.cmp(&b.name))
    });

    // Build ClusterQueue quota rows and index saturated resources for pending explanations.
    let mut cluster_queues = Vec::new();
    let mut cq_saturated_resources: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut cq_inactive: BTreeMap<String, Option<String>> = BTreeMap::new();

    for obj in &raw.cluster_queues {
        let name = json_str(obj, &["metadata", "name"])
            .unwrap_or("unknown")
            .to_owned();
        let uid = json_str(obj, &["metadata", "uid"]).unwrap_or("");
        let version = api_version_part(obj, "v1beta1");
        let cohort = json_str(obj, &["spec", "cohort"])
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let admitted_workloads = json_u64(obj, &["status", "admittedWorkloads"]).unwrap_or(0);
        let pending_workloads = json_u64(obj, &["status", "pendingWorkloads"]).unwrap_or(0);
        let reserving_workloads = json_u64(obj, &["status", "reservingWorkloads"]).unwrap_or(0);
        let active_cond = find_condition(obj, "Active");
        let active = active_cond
            .and_then(|(s, _, _)| s)
            .is_none_or(|s| s.eq_ignore_ascii_case("True"));
        if !active {
            cq_inactive.insert(
                name.clone(),
                active_cond
                    .and_then(|(_, _, m)| m)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
            );
        }

        let usage_map = extract_cq_usage_map(obj);
        let quotas = extract_cq_quotas(obj, &usage_map);
        let saturated: Vec<String> = quotas
            .iter()
            .filter(|q| q.utilization_pct >= 95)
            .map(|q| format!("{} ({}/{})", q.resource_name, q.used, q.nominal_quota))
            .collect();
        if !saturated.is_empty() {
            cq_saturated_resources.insert(name.clone(), saturated);
        }

        let health = if !active {
            HealthLevel::Error
        } else if quotas.iter().any(|q| q.utilization_pct >= 100) || pending_workloads > 0 {
            HealthLevel::Warning
        } else {
            HealthLevel::Healthy
        };

        cluster_queues.push(KueueClusterQueueRow {
            key: make_kueue_key(
                cluster_id,
                "kueue.x-k8s.io",
                &version,
                "ClusterQueue",
                "clusterqueues",
                false,
                None,
                &name,
                uid,
            ),
            name,
            cohort,
            admitted_workloads,
            pending_workloads,
            reserving_workloads,
            active,
            health,
            quotas,
        });
    }
    cluster_queues.sort_by(|a, b| a.name.cmp(&b.name));

    // Build Workload rows with deterministic admission/preemption explanations.
    let mut workloads = Vec::new();
    let mut total_admitted_workloads = 0usize;
    let mut total_pending_workloads = 0usize;
    let mut total_evicted_or_preempted = 0usize;

    for obj in &raw.workloads {
        let ns = json_str(obj, &["metadata", "namespace"])
            .unwrap_or("default")
            .to_owned();
        if !matches_ns(&ns) {
            continue;
        }
        let name = json_str(obj, &["metadata", "name"])
            .unwrap_or("unknown")
            .to_owned();
        let uid = json_str(obj, &["metadata", "uid"]).unwrap_or("");
        let version = api_version_part(obj, "v1beta1");
        let queue_name = json_str(obj, &["spec", "queueName"])
            .unwrap_or("")
            .to_owned();
        let cluster_queue = json_str(obj, &["status", "admission", "clusterQueue"])
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| lq_to_cq.get(&(ns.clone(), queue_name.clone())).cloned());
        let priority = json_i64(obj, &["spec", "priority"])
            .and_then(|p| i32::try_from(p).ok())
            .unwrap_or(0);
        let owner_ref = json_at(obj, &["metadata", "ownerReferences"])
            .and_then(Value::as_array)
            .and_then(|arr| arr.first());
        let owner_kind = owner_ref
            .and_then(|r| r.get("kind").and_then(Value::as_str))
            .map(str::to_owned);
        let owner_name = owner_ref
            .and_then(|r| r.get("name").and_then(Value::as_str))
            .map(str::to_owned);

        let (requested_gpus, requested_summary) = summarize_workload_requests(obj);
        let (state, admission_explanation) = classify_workload_state(
            obj,
            cluster_queue.as_deref(),
            &cq_saturated_resources,
            &cq_inactive,
        );

        match state {
            KueueWorkloadState::Admitted => total_admitted_workloads += 1,
            KueueWorkloadState::Pending
            | KueueWorkloadState::QuotaReserved
            | KueueWorkloadState::Suspended => total_pending_workloads += 1,
            KueueWorkloadState::Evicted | KueueWorkloadState::Preempted => {
                total_evicted_or_preempted += 1;
            }
            KueueWorkloadState::Finished => {}
        }

        let health = match state {
            KueueWorkloadState::Admitted | KueueWorkloadState::Finished => HealthLevel::Healthy,
            KueueWorkloadState::QuotaReserved => HealthLevel::Pending,
            KueueWorkloadState::Pending | KueueWorkloadState::Suspended => HealthLevel::Warning,
            KueueWorkloadState::Evicted | KueueWorkloadState::Preempted => HealthLevel::Error,
        };

        workloads.push(KueueWorkloadRow {
            key: make_kueue_key(
                cluster_id,
                "kueue.x-k8s.io",
                &version,
                "Workload",
                "workloads",
                true,
                Some(ns.clone()),
                &name,
                uid,
            ),
            name,
            namespace: ns,
            queue_name,
            cluster_queue,
            state,
            priority,
            owner_kind,
            owner_name,
            requested_gpus,
            requested_summary,
            admission_explanation,
            health,
        });
    }
    workloads.sort_by(|a, b| {
        workload_state_rank(a.state)
            .cmp(&workload_state_rank(b.state))
            .then_with(|| b.priority.cmp(&a.priority))
            .then_with(|| a.namespace.cmp(&b.namespace))
            .then_with(|| a.name.cmp(&b.name))
    });

    // Build JobSet rows.
    let mut jobsets = Vec::new();
    for obj in &raw.jobsets {
        let ns = json_str(obj, &["metadata", "namespace"])
            .unwrap_or("default")
            .to_owned();
        if !matches_ns(&ns) {
            continue;
        }
        let name = json_str(obj, &["metadata", "name"])
            .unwrap_or("unknown")
            .to_owned();
        let uid = json_str(obj, &["metadata", "uid"]).unwrap_or("");
        let version = api_version_part(obj, "v1alpha2");
        let suspended = json_bool(obj, &["spec", "suspend"]).unwrap_or(false);
        let kueue_queue_name = json_str(obj, &["metadata", "labels", "kueue.x-k8s.io/queue-name"])
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let replicated_jobs = extract_replicated_jobs(obj);
        let (status, health) = classify_jobset_status(obj, suspended, &replicated_jobs);

        jobsets.push(JobSetRow {
            key: make_kueue_key(
                cluster_id,
                "jobset.x-k8s.io",
                &version,
                "JobSet",
                "jobsets",
                true,
                Some(ns.clone()),
                &name,
                uid,
            ),
            name,
            namespace: ns,
            status,
            suspended,
            health,
            kueue_queue_name,
            replicated_jobs,
        });
    }
    jobsets.sort_by(|a, b| {
        a.namespace
            .cmp(&b.namespace)
            .then_with(|| a.name.cmp(&b.name))
    });
    let total_jobsets = jobsets.len();

    KueueDashboardReport {
        cluster_id: cluster_id.clone(),
        namespace: ns_filter.map(str::to_owned),
        kueue_detected,
        jobset_detected,
        total_admitted_workloads,
        total_pending_workloads,
        total_evicted_or_preempted,
        total_jobsets,
        cluster_queues,
        local_queues,
        workloads,
        jobsets,
        generated_at_epoch_ms: now_epoch_ms,
    }
}

/// Builds a [`KueueDashboardReport`] from resources already cached inside a [`ClusterSnapshot`].
#[must_use]
pub fn analyze_kueue_from_snapshot(
    snapshot: &ClusterSnapshot,
    namespace: Option<&str>,
    now_epoch_ms: i64,
) -> KueueDashboardReport {
    let mut raw = KueueJobSetRawInput::default();
    for k in &snapshot.discovered_kinds {
        if k.group.eq_ignore_ascii_case("kueue.x-k8s.io") {
            raw.kueue_detected = true;
        } else if k.group.eq_ignore_ascii_case("jobset.x-k8s.io") {
            raw.jobset_detected = true;
        }
    }
    for (kind, target) in [
        ("ClusterQueue", &mut raw.cluster_queues),
        ("LocalQueue", &mut raw.local_queues),
        ("Workload", &mut raw.workloads),
        ("ResourceFlavor", &mut raw.resource_flavors),
        ("JobSet", &mut raw.jobsets),
    ] {
        for rec in resources_of_kind(snapshot, kind) {
            if let Some(json) = rec.summary_json.as_deref() {
                target.push(json.clone());
            }
        }
    }
    analyze_kueue_and_jobset(&snapshot.cluster_id, namespace, &raw, now_epoch_ms)
}

fn api_version_part(obj: &Value, default_version: &str) -> String {
    json_str(obj, &["apiVersion"])
        .and_then(|av| av.split_once('/').map(|(_, v)| v))
        .filter(|v| !v.is_empty())
        .unwrap_or(default_version)
        .to_owned()
}

fn find_condition<'a>(
    obj: &'a Value,
    cond_type: &str,
) -> Option<(Option<&'a str>, Option<&'a str>, Option<&'a str>)> {
    let arr = json_at(obj, &["status", "conditions"])?.as_array()?;
    for c in arr {
        if c.get("type")
            .and_then(Value::as_str)
            .is_some_and(|t| t.eq_ignore_ascii_case(cond_type))
        {
            return Some((
                c.get("status").and_then(Value::as_str),
                c.get("reason").and_then(Value::as_str),
                c.get("message").and_then(Value::as_str),
            ));
        }
    }
    None
}

fn extract_cq_usage_map(obj: &Value) -> BTreeMap<(String, String), String> {
    let mut usage = BTreeMap::new();
    let Some(flavors_usage) = json_at(obj, &["status", "flavorsUsage"]).and_then(Value::as_array)
    else {
        return usage;
    };
    for fu in flavors_usage {
        let flavor_name = fu.get("name").and_then(Value::as_str).unwrap_or("default");
        let Some(resources) = fu.get("resources").and_then(Value::as_array) else {
            continue;
        };
        for r in resources {
            let Some(res_name) = r.get("name").and_then(Value::as_str) else {
                continue;
            };
            let total = value_to_quantity_string(r.get("total"));
            usage.insert((flavor_name.to_owned(), res_name.to_owned()), total);
        }
    }
    usage
}

fn extract_cq_quotas(
    obj: &Value,
    usage_map: &BTreeMap<(String, String), String>,
) -> Vec<KueueResourceQuotaRow> {
    let mut quotas = Vec::new();
    let Some(groups) = json_at(obj, &["spec", "resourceGroups"]).and_then(Value::as_array) else {
        return quotas;
    };
    for g in groups {
        let Some(flavors) = g.get("flavors").and_then(Value::as_array) else {
            continue;
        };
        for f in flavors {
            let flavor_name = f
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("default")
                .to_owned();
            let Some(resources) = f.get("resources").and_then(Value::as_array) else {
                continue;
            };
            for r in resources {
                let Some(resource_name) = r.get("name").and_then(Value::as_str) else {
                    continue;
                };
                let nominal_quota = value_to_quantity_string(r.get("nominalQuota"));
                let borrowing_limit = r
                    .get("borrowingLimit")
                    .map(|v| value_to_quantity_string(Some(v)))
                    .filter(|s| !s.is_empty());
                let used = usage_map
                    .get(&(flavor_name.clone(), resource_name.to_owned()))
                    .cloned()
                    .unwrap_or_else(|| "0".to_owned());
                let utilization_pct = compute_utilization_pct(resource_name, &used, &nominal_quota);
                quotas.push(KueueResourceQuotaRow {
                    resource_name: resource_name.to_owned(),
                    flavor_name: flavor_name.clone(),
                    nominal_quota,
                    borrowing_limit,
                    used,
                    utilization_pct,
                });
            }
        }
    }
    quotas
}

fn value_to_quantity_string(val: Option<&Value>) -> String {
    match val {
        Some(Value::String(s)) => s.trim().to_owned(),
        Some(Value::Number(n)) => n.to_string(),
        _ => "0".to_owned(),
    }
}

fn compute_utilization_pct(resource_name: &str, used: &str, nominal: &str) -> u8 {
    let lower = resource_name.to_ascii_lowercase();
    let (u, n) = if lower == "cpu" {
        (
            CpuMillicores::parse_k8s(used)
                .ok()
                .map(|v| v.as_millicores() as f64),
            CpuMillicores::parse_k8s(nominal)
                .ok()
                .map(|v| v.as_millicores() as f64),
        )
    } else if lower == "memory" || lower.contains("storage") {
        (
            MemoryBytes::parse_k8s(used)
                .ok()
                .map(|v| v.as_bytes() as f64),
            MemoryBytes::parse_k8s(nominal)
                .ok()
                .map(|v| v.as_bytes() as f64),
        )
    } else {
        (
            used.trim().parse::<f64>().ok(),
            nominal.trim().parse::<f64>().ok(),
        )
    };
    match (u, n) {
        (Some(u_val), Some(n_val)) if n_val > 0.0 => {
            ((u_val / n_val) * 100.0).round().clamp(0.0, 100.0) as u8
        }
        _ => 0,
    }
}

fn summarize_workload_requests(obj: &Value) -> (u64, String) {
    let mut totals: BTreeMap<String, u64> = BTreeMap::new();
    let mut cpu_m = 0u64;
    let mut mem_bytes = 0u64;
    let mut gpus = 0u64;

    if let Some(pod_sets) = json_at(obj, &["spec", "podSets"]).and_then(Value::as_array) {
        for ps in pod_sets {
            let count = ps.get("count").and_then(Value::as_u64).unwrap_or(1);
            let containers =
                json_at(ps, &["template", "spec", "containers"]).and_then(Value::as_array);
            let Some(containers) = containers else {
                continue;
            };
            for c in containers {
                let reqs = json_at(c, &["resources", "requests"]).and_then(Value::as_object);
                let lims = json_at(c, &["resources", "limits"]).and_then(Value::as_object);
                let mut merged: BTreeMap<&str, &Value> = BTreeMap::new();
                if let Some(m) = lims {
                    for (k, v) in m {
                        merged.insert(k.as_str(), v);
                    }
                }
                if let Some(m) = reqs {
                    for (k, v) in m {
                        merged.insert(k.as_str(), v);
                    }
                }
                for (k, v) in merged {
                    let s = value_to_quantity_string(Some(v));
                    if k == "cpu" {
                        if let Ok(m) = CpuMillicores::parse_k8s(&s) {
                            cpu_m = cpu_m.saturating_add(m.as_millicores().saturating_mul(count));
                        }
                    } else if k == "memory" {
                        if let Ok(b) = MemoryBytes::parse_k8s(&s) {
                            mem_bytes =
                                mem_bytes.saturating_add(b.as_bytes().saturating_mul(count));
                        }
                    } else if is_gpu_resource(k) {
                        let q = s.parse::<u64>().unwrap_or(0).saturating_mul(count);
                        gpus = gpus.saturating_add(q);
                        *totals.entry(k.to_owned()).or_insert(0) += q;
                    }
                }
            }
        }
    }

    let mut parts = Vec::new();
    for (k, v) in totals {
        if v > 0 {
            parts.push(format!("{v}× {k}"));
        }
    }
    if cpu_m > 0 {
        if cpu_m.is_multiple_of(1000) {
            parts.push(format!("{} CPU", cpu_m / 1000));
        } else {
            parts.push(format!("{cpu_m}m CPU"));
        }
    }
    if mem_bytes > 0 {
        let gib = mem_bytes / (1024 * 1024 * 1024);
        if gib > 0 {
            parts.push(format!("{gib}Gi"));
        } else {
            parts.push(format!("{}Mi", mem_bytes / (1024 * 1024)));
        }
    }
    let summary = if parts.is_empty() {
        "none".to_owned()
    } else {
        parts.join(" · ")
    };
    (gpus, summary)
}

fn is_gpu_resource(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("gpu")
        || lower.starts_with("nvidia.com/mig-")
        || lower.contains("habana.ai/gaudi")
        || lower.contains("aws.amazon.com/neuron")
        || lower.contains("google.com/tpu")
}

fn classify_workload_state(
    obj: &Value,
    cluster_queue: Option<&str>,
    cq_saturated: &BTreeMap<String, Vec<String>>,
    cq_inactive: &BTreeMap<String, Option<String>>,
) -> (KueueWorkloadState, String) {
    let suspended = json_bool(obj, &["spec", "active"]) == Some(false);
    let finished = find_condition(obj, "Finished");
    let preempted = find_condition(obj, "Preempted");
    let evicted = find_condition(obj, "Evicted");
    let admitted = find_condition(obj, "Admitted");
    let quota_reserved = find_condition(obj, "QuotaReserved");

    if matches!(finished, Some((Some("True"), _, _))) {
        let msg = finished
            .and_then(|(_, _, m)| m)
            .filter(|s| !s.is_empty())
            .unwrap_or("Workload completed.");
        return (KueueWorkloadState::Finished, msg.to_owned());
    }
    if matches!(preempted, Some((Some("True"), _, _))) {
        let msg = preempted
            .and_then(|(_, _, m)| m)
            .filter(|s| !s.is_empty())
            .unwrap_or("Workload was preempted by a higher-priority workload.");
        return (KueueWorkloadState::Preempted, msg.to_owned());
    }
    if matches!(evicted, Some((Some("True"), _, _))) {
        let reason = evicted.and_then(|(_, r, _)| r).unwrap_or("Evicted");
        let msg = evicted
            .and_then(|(_, _, m)| m)
            .filter(|s| !s.is_empty())
            .unwrap_or("Workload was evicted.");
        if reason.to_ascii_lowercase().contains("preempt") {
            return (KueueWorkloadState::Preempted, msg.to_owned());
        }
        return (KueueWorkloadState::Evicted, format!("{reason}: {msg}"));
    }
    if suspended {
        return (
            KueueWorkloadState::Suspended,
            "Workload is suspended (spec.active=false).".to_owned(),
        );
    }
    if matches!(admitted, Some((Some("True"), _, _))) {
        let msg = cluster_queue.map_or_else(
            || "Admitted by Kueue scheduler.".to_owned(),
            |cq| format!("Admitted in ClusterQueue '{cq}'."),
        );
        return (KueueWorkloadState::Admitted, msg);
    }
    if matches!(quota_reserved, Some((Some("True"), _, _))) {
        let msg = quota_reserved
            .and_then(|(_, _, m)| m)
            .filter(|s| !s.is_empty())
            .unwrap_or("Quota reserved; waiting for admission checks.");
        return (KueueWorkloadState::QuotaReserved, msg.to_owned());
    }

    // Pending: synthesize the clearest deterministic reason.
    if let Some((_, reason, msg)) = quota_reserved.filter(|(s, _, _)| *s == Some("False")) {
        let reason_str = reason.unwrap_or("Inadmissible");
        let msg_str = msg.filter(|s| !s.is_empty()).unwrap_or("");
        if !msg_str.is_empty() {
            return (
                KueueWorkloadState::Pending,
                format!("{reason_str}: {msg_str}"),
            );
        }
        return (
            KueueWorkloadState::Pending,
            format!("Quota reservation blocked ({reason_str})."),
        );
    }
    if let Some(cq) = cluster_queue {
        if let Some(inactive_msg) = cq_inactive.get(cq) {
            return (
                KueueWorkloadState::Pending,
                inactive_msg
                    .clone()
                    .unwrap_or_else(|| format!("ClusterQueue '{cq}' is inactive.")),
            );
        }
        if let Some(sat) = cq_saturated.get(cq) {
            return (
                KueueWorkloadState::Pending,
                format!(
                    "Waiting for capacity in ClusterQueue '{cq}': {} exhausted.",
                    sat.join(", ")
                ),
            );
        }
    }
    if let Some((_, reason, msg)) = admitted.filter(|(s, _, _)| *s == Some("False"))
        && let Some(m) = msg.filter(|s| !s.is_empty())
    {
        return (
            KueueWorkloadState::Pending,
            format!("{}: {m}", reason.unwrap_or("Pending")),
        );
    }
    (
        KueueWorkloadState::Pending,
        "Awaiting quota evaluation by Kueue scheduler.".to_owned(),
    )
}

fn extract_replicated_jobs(obj: &Value) -> Vec<JobSetReplicatedJobSummary> {
    let mut desired_by_name: BTreeMap<String, u32> = BTreeMap::new();
    if let Some(spec_jobs) = json_at(obj, &["spec", "replicatedJobs"]).and_then(Value::as_array) {
        for rj in spec_jobs {
            if let Some(name) = rj.get("name").and_then(Value::as_str) {
                let replicas = rj
                    .get("replicas")
                    .and_then(Value::as_u64)
                    .and_then(|n| u32::try_from(n).ok())
                    .unwrap_or(1);
                desired_by_name.insert(name.to_owned(), replicas);
            }
        }
    }

    let mut summaries = Vec::new();
    if let Some(statuses) =
        json_at(obj, &["status", "replicatedJobsStatus"]).and_then(Value::as_array)
    {
        for st in statuses {
            let Some(name) = st.get("name").and_then(Value::as_str) else {
                continue;
            };
            let replicas = desired_by_name.remove(name).unwrap_or(1);
            let ready = st
                .get("ready")
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
                .unwrap_or(0);
            let succeeded = st
                .get("succeeded")
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
                .unwrap_or(0);
            let failed = st
                .get("failed")
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
                .unwrap_or(0);
            let active = st
                .get("active")
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
                .unwrap_or(0);
            summaries.push(JobSetReplicatedJobSummary {
                name: name.to_owned(),
                replicas,
                ready,
                succeeded,
                failed,
                active,
            });
        }
    }

    for (name, replicas) in desired_by_name {
        summaries.push(JobSetReplicatedJobSummary {
            name,
            replicas,
            ready: 0,
            succeeded: 0,
            failed: 0,
            active: 0,
        });
    }
    summaries
}

fn classify_jobset_status(
    obj: &Value,
    suspended: bool,
    replicated_jobs: &[JobSetReplicatedJobSummary],
) -> (String, HealthLevel) {
    if matches!(find_condition(obj, "Failed"), Some((Some("True"), _, _)))
        || replicated_jobs.iter().any(|r| r.failed > 0)
    {
        return ("Failed".to_owned(), HealthLevel::Error);
    }
    if matches!(find_condition(obj, "Completed"), Some((Some("True"), _, _)))
        || (!replicated_jobs.is_empty()
            && replicated_jobs.iter().all(|r| r.succeeded >= r.replicas))
    {
        return ("Completed".to_owned(), HealthLevel::Healthy);
    }
    if suspended {
        return ("Suspended".to_owned(), HealthLevel::Warning);
    }
    if !replicated_jobs.is_empty()
        && replicated_jobs
            .iter()
            .all(|r| r.ready.saturating_add(r.succeeded) >= r.replicas)
    {
        return ("Running".to_owned(), HealthLevel::Healthy);
    }
    if replicated_jobs.iter().any(|r| r.active > 0 || r.ready > 0) {
        return ("Starting".to_owned(), HealthLevel::Pending);
    }
    ("Pending".to_owned(), HealthLevel::Pending)
}

const fn workload_state_rank(s: KueueWorkloadState) -> u8 {
    match s {
        KueueWorkloadState::Preempted => 0,
        KueueWorkloadState::Evicted => 1,
        KueueWorkloadState::Pending => 2,
        KueueWorkloadState::QuotaReserved => 3,
        KueueWorkloadState::Suspended => 4,
        KueueWorkloadState::Admitted => 5,
        KueueWorkloadState::Finished => 6,
    }
}

#[allow(clippy::too_many_arguments)]
fn make_kueue_key(
    cluster_id: &ClusterId,
    group: &str,
    version: &str,
    kind: &str,
    plural: &str,
    namespaced: bool,
    namespace: Option<String>,
    name: &str,
    uid: &str,
) -> ObjectKey {
    ObjectKey {
        cluster_id: cluster_id.clone(),
        kind: ResourceKindRef {
            group: group.to_owned(),
            version: version.to_owned(),
            kind: kind.to_owned(),
            plural: plural.to_owned(),
            namespaced,
            short_names: Vec::new(),
            category: ResourceCategory::Custom,
        },
        namespace,
        name: name.to_owned(),
        uid: ResourceUid::from(uid),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn summarize_workload_requests_merges_limits_only_gpu_per_key() {
        let wl = json!({
            "spec": {
                "podSets": [{
                    "count": 2,
                    "template": {
                        "spec": {
                            "containers": [{
                                "resources": {
                                    "requests": { "cpu": "1000m", "memory": "2Gi" },
                                    "limits": { "nvidia.com/gpu": "4" }
                                }
                            }]
                        }
                    }
                }]
            }
        });
        let (gpus, summary) = summarize_workload_requests(&wl);
        assert_eq!(gpus, 8);
        assert!(summary.contains("nvidia.com/gpu"));
        assert!(summary.contains("2 CPU"));
    }

    #[test]
    fn classify_jobset_status_saturates_ready_plus_succeeded() {
        let rj = vec![JobSetReplicatedJobSummary {
            name: "workers".to_owned(),
            replicas: 2,
            ready: u32::MAX,
            succeeded: 1,
            failed: 0,
            active: 0,
        }];
        let (status, health) = classify_jobset_status(&json!({}), false, &rj);
        assert_eq!(status, "Running");
        assert_eq!(health, HealthLevel::Healthy);
    }
}

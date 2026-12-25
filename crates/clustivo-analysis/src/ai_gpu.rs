//! Pure-Rust AI/LLM Workload Micro-Views & Idle-GPU Waste Attribution (`F-22.1`).
//!
//! Extracts:
//! - `InferencePool` (`inference.networking.x-k8s.io`)
//! - `LeaderWorkerSet` (`leaderworkerset.x-k8s.io`)
//! - `RayCluster`, `RayJob`, `RayService` (`ray.io`)
//! - Idle-GPU (<10% DCGM utilization) waste attribution priced with [`LocalPricingConfig`]
//!
//! Zero I/O, zero `tokio`.

use clustivo_types::{
    AiWorkloadRow, AiWorkloadsReport, ClusterSnapshot, HealthLevel, IdleGpuWasteRow,
    LocalPricingConfig, ResourceRecord,
};
use serde_json::Value;

use crate::helpers::{all_resources, json_at, json_str, json_u64, resources_of_kind};
use crate::node_topology::{extract_node_allocatable, extract_pod_gpu_request};

/// Utilization percentage threshold below which an allocated GPU is classified as idle.
pub const IDLE_GPU_UTIL_THRESHOLD_PCT: f64 = 10.0;

/// Analyzes AI/LLM workload CRDs and idle-GPU waste in `snapshot`, optionally scoped to `namespace`.
#[must_use]
pub fn analyze_ai_workloads(
    snapshot: &ClusterSnapshot,
    pricing: &LocalPricingConfig,
    namespace: Option<&str>,
) -> AiWorkloadsReport {
    let mut workloads = Vec::new();

    for rec in all_resources(snapshot) {
        if namespace.is_some_and(|ns| rec.key.namespace.as_deref() != Some(ns)) {
            continue;
        }
        let g = rec.key.kind.group.to_ascii_lowercase();
        let kind = rec.key.kind.kind.as_str();
        let is_inference = g.contains("inference.networking") && kind == "InferencePool";
        let is_lws = g.contains("leaderworkerset") && kind == "LeaderWorkerSet";
        let is_ray = g.contains("ray.io") && matches!(kind, "RayCluster" | "RayJob" | "RayService");

        if !(is_inference || is_lws || is_ray) {
            continue;
        }

        workloads.push(extract_ai_workload_row(rec));
    }

    workloads.sort_by(|a, b| {
        a.workload_kind
            .cmp(&b.workload_kind)
            .then_with(|| a.key.namespace.cmp(&b.key.namespace))
            .then_with(|| a.key.name.cmp(&b.key.name))
    });

    // GPU allocation & DCGM idle waste attribution across Pods and Nodes
    let mut total_allocated_gpus = 0u32;
    let mut idle_gpu_count = 0u32;
    let mut est_monthly_waste_usd = 0.0_f64;
    let mut has_dcgm_metrics = false;
    let mut idle_waste_rows = Vec::new();

    let monthly_per_gpu = pricing.gpu_per_hour_usd * pricing.hours_per_month;

    for pod in resources_of_kind(snapshot, "Pod") {
        if namespace.is_some_and(|ns| pod.key.namespace.as_deref() != Some(ns)) {
            continue;
        }
        let gpu_req = extract_pod_gpu_request(pod);
        if gpu_req == 0 {
            continue;
        }
        total_allocated_gpus = total_allocated_gpus.saturating_add(gpu_req);

        let util_pct = extract_dcgm_utilization_pct(pod);
        if util_pct.is_some() {
            has_dcgm_metrics = true;
        }
        let is_idle = util_pct.is_some_and(|u| u < IDLE_GPU_UTIL_THRESHOLD_PCT);
        let waste_usd = if is_idle {
            f64::from(gpu_req) * monthly_per_gpu
        } else {
            0.0
        };
        if is_idle {
            idle_gpu_count = idle_gpu_count.saturating_add(gpu_req);
            est_monthly_waste_usd += waste_usd;
        }

        let note = match util_pct {
            Some(u) if is_idle => format!(
                "DCGM utilization {u:.1}% < {IDLE_GPU_UTIL_THRESHOLD_PCT:.0}% idle threshold"
            ),
            Some(u) => format!("DCGM utilization {u:.1}%"),
            None => "DCGM utilization metrics unavailable".to_owned(),
        };

        idle_waste_rows.push(IdleGpuWasteRow {
            node_or_pod: pod.key.clone(),
            allocated_gpus: gpu_req,
            gpu_utilization_pct: util_pct,
            est_monthly_waste_usd: waste_usd,
            is_idle,
            note,
        });
    }

    // If no GPU Pods reported DCGM utilization, check GPU Nodes for node-level DCGM metrics.
    if total_allocated_gpus == 0 {
        for node in resources_of_kind(snapshot, "Node") {
            let (_, _, _, gpu_count) = extract_node_allocatable(node);
            if gpu_count == 0 {
                continue;
            }
            let util_pct = extract_dcgm_utilization_pct(node);
            if util_pct.is_some() {
                has_dcgm_metrics = true;
            }
            let is_idle = util_pct.is_some_and(|u| u < IDLE_GPU_UTIL_THRESHOLD_PCT);
            if is_idle {
                idle_gpu_count = idle_gpu_count.saturating_add(gpu_count);
                est_monthly_waste_usd += f64::from(gpu_count) * monthly_per_gpu;
            }
            idle_waste_rows.push(IdleGpuWasteRow {
                node_or_pod: node.key.clone(),
                allocated_gpus: gpu_count,
                gpu_utilization_pct: util_pct,
                est_monthly_waste_usd: if is_idle {
                    f64::from(gpu_count) * monthly_per_gpu
                } else {
                    0.0
                },
                is_idle,
                note: match util_pct {
                    Some(u) if is_idle => format!(
                        "Node DCGM utilization {u:.1}% < {IDLE_GPU_UTIL_THRESHOLD_PCT:.0}% threshold"
                    ),
                    Some(u) => format!("Node DCGM utilization {u:.1}%"),
                    None => "Node GPU detected; DCGM metrics unavailable".to_owned(),
                },
            });
        }
    }

    AiWorkloadsReport {
        cluster_id: snapshot.cluster_id.clone(),
        total_allocated_gpus,
        idle_gpu_count,
        est_monthly_waste_usd,
        has_dcgm_metrics,
        workloads,
        idle_waste_rows,
    }
}

fn extract_ai_workload_row(rec: &ResourceRecord) -> AiWorkloadRow {
    let kind = rec.key.kind.kind.as_str();
    let json = rec.summary_json.as_ref();
    let mut details = vec![("Kind".to_owned(), kind.to_owned())];

    let (status, health, replicas_summary, gpu_count) = match kind {
        "InferencePool" => {
            let target_port = json
                .and_then(|j| json_u64(j, &["spec", "targetPortNumber"]))
                .map(|p| p.to_string());
            if let Some(p) = target_port {
                details.push(("Target Port".to_owned(), p));
            }
            let ready = json
                .and_then(|j| json_u64(j, &["status", "parents", "0", "conditions"]))
                .unwrap_or(0);
            let _ = ready;
            let status = if !rec.status_phase.is_empty() {
                rec.status_phase.clone()
            } else {
                "Active".to_owned()
            };
            (status, rec.health, "pool".to_owned(), 0)
        }
        "LeaderWorkerSet" => {
            let desired = json
                .and_then(|j| json_u64(j, &["spec", "replicas"]))
                .unwrap_or(1);
            let ready = json
                .and_then(|j| json_u64(j, &["status", "readyReplicas"]))
                .unwrap_or(0);
            let size = json
                .and_then(|j| json_u64(j, &["spec", "leaderWorkerTemplate", "size"]))
                .unwrap_or(1);
            details.push(("Group Size".to_owned(), size.to_string()));
            let health = if ready >= desired && desired > 0 {
                HealthLevel::Healthy
            } else if ready > 0 {
                HealthLevel::Warning
            } else {
                HealthLevel::Pending
            };
            let gpus = json
                .map(|j| sum_json_gpu_requests(j))
                .unwrap_or(0)
                .saturating_mul(u32::try_from(desired).unwrap_or(1));
            (
                if ready >= desired {
                    "Ready".to_owned()
                } else {
                    "Progressing".to_owned()
                },
                health,
                format!("{ready}/{desired} groups"),
                gpus,
            )
        }
        "RayCluster" | "RayJob" | "RayService" => {
            let state = json
                .and_then(|j| json_str(j, &["status", "state"]))
                .or_else(|| json.and_then(|j| json_str(j, &["status", "jobStatus"])))
                .or((!rec.status_phase.is_empty()).then_some(rec.status_phase.as_str()))
                .unwrap_or("Unknown")
                .to_owned();
            let avail_workers = json
                .and_then(|j| json_u64(j, &["status", "availableWorkerReplicas"]))
                .unwrap_or(0);
            let desired_workers = json
                .and_then(|j| json_u64(j, &["status", "desiredWorkerReplicas"]))
                .unwrap_or(avail_workers);
            let health = match state.to_ascii_lowercase().as_str() {
                "ready" | "running" | "succeeded" => HealthLevel::Healthy,
                "failed" | "error" => HealthLevel::Error,
                "suspended" | "pending" => HealthLevel::Pending,
                _ => rec.health,
            };
            let gpus = json.map(|j| sum_json_gpu_requests(j)).unwrap_or(0);
            if gpus > 0 {
                details.push(("GPUs".to_owned(), gpus.to_string()));
            }
            (
                state,
                health,
                format!("{avail_workers}/{desired_workers} workers"),
                gpus,
            )
        }
        _ => (rec.status_phase.clone(), rec.health, "-".to_owned(), 0),
    };

    AiWorkloadRow {
        key: rec.key.clone(),
        workload_kind: kind.to_owned(),
        status,
        health,
        replicas_summary,
        gpu_count,
        details,
    }
}

fn extract_dcgm_utilization_pct(rec: &ResourceRecord) -> Option<f64> {
    if let Some(val) = rec
        .annotations
        .get("clustivo.io/dcgm-gpu-utilization")
        .or_else(|| rec.annotations.get("nvidia.com/gpu-utilization"))
        .and_then(|s| s.trim().trim_end_matches('%').parse::<f64>().ok())
    {
        return Some(val.clamp(0.0, 100.0));
    }
    let json = rec.summary_json.as_ref()?;
    for path in [
        &["status", "gpuUtilizationPct"][..],
        &["status", "dcgm", "gpuUtilizationPct"][..],
        &["metrics", "dcgm_fi_dev_gpu_util"][..],
    ] {
        if let Some(v) = json_at(json, path)
            .and_then(Value::as_f64)
            .filter(|f| f.is_finite())
        {
            return Some(v.clamp(0.0, 100.0));
        }
    }
    None
}

const MAX_GPU_JSON_DEPTH: usize = 64;

fn sum_json_gpu_requests(value: &Value) -> u32 {
    sum_json_gpu_requests_bounded(value, 0)
}

fn sum_json_gpu_requests_bounded(value: &Value, depth: usize) -> u32 {
    if depth >= MAX_GPU_JSON_DEPTH {
        return 0;
    }
    match value {
        Value::Object(map) => {
            let mut sum = 0u32;
            for (k, v) in map {
                if k == "nvidia.com/gpu" || k == "amd.com/gpu" || k == "intel.com/gpu" {
                    let count = v
                        .as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                        .unwrap_or(0);
                    sum = sum.saturating_add(u32::try_from(count).unwrap_or(u32::MAX));
                } else {
                    sum = sum.saturating_add(sum_json_gpu_requests_bounded(v, depth + 1));
                }
            }
            sum
        }
        Value::Array(arr) => arr.iter().fold(0u32, |acc, v| {
            acc.saturating_add(sum_json_gpu_requests_bounded(v, depth + 1))
        }),
        _ => 0,
    }
}

/// Advisory summary covering GPU sharing modes (MIG/time-slicing), vendor skew, and unmonitored GPUs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GpuTopologyAdvisory {
    pub mig_nodes: Vec<String>,
    pub time_sliced_nodes: Vec<String>,
    pub detected_vendors: Vec<String>,
    pub has_vendor_skew: bool,
    pub pods_without_dcgm_metrics: usize,
}

/// Inspects nodes and GPU-requesting pods for MIG/time-slicing sharing, mixed GPU vendors, and
/// missing DCGM utilization signals.
#[must_use]
pub fn analyze_gpu_sharing_and_vendor_skew(snapshot: &ClusterSnapshot) -> GpuTopologyAdvisory {
    let mut adv = GpuTopologyAdvisory::default();
    let mut vendors = std::collections::BTreeSet::new();

    for node in resources_of_kind(snapshot, "Node") {
        let mut is_mig = false;
        let mut is_timesliced = false;
        if let Some(alloc) = node
            .summary_json
            .as_deref()
            .and_then(|j| json_at(j, &["status", "allocatable"]))
            .and_then(Value::as_object)
        {
            for k in alloc.keys() {
                if k.starts_with("nvidia.com/mig-") {
                    is_mig = true;
                    vendors.insert("nvidia".to_owned());
                } else if k == "nvidia.com/gpu" {
                    vendors.insert("nvidia".to_owned());
                } else if k.starts_with("amd.com/gpu") {
                    vendors.insert("amd".to_owned());
                } else if k.starts_with("intel.com/gpu") {
                    vendors.insert("intel".to_owned());
                } else if k.starts_with("google.com/tpu") {
                    vendors.insert("google-tpu".to_owned());
                } else if k.starts_with("habana.ai/gaudi") {
                    vendors.insert("habana".to_owned());
                }
            }
        }
        if node
            .labels
            .get("nvidia.com/mig.config")
            .is_some_and(|v| v != "all-disabled")
        {
            is_mig = true;
        }
        if node.labels.contains_key("nvidia.com/gpu.replicas")
            || node
                .annotations
                .keys()
                .any(|k| k.contains("gpu-sharing") || k.contains("time-slicing"))
        {
            is_timesliced = true;
        }
        if is_mig {
            adv.mig_nodes.push(node.key.name.clone());
        }
        if is_timesliced {
            adv.time_sliced_nodes.push(node.key.name.clone());
        }
    }

    for pod in resources_of_kind(snapshot, "Pod") {
        if extract_pod_gpu_request(pod) > 0 && extract_dcgm_utilization_pct(pod).is_none() {
            adv.pods_without_dcgm_metrics += 1;
        }
    }

    adv.detected_vendors = vendors.into_iter().collect();
    adv.has_vendor_skew = adv.detected_vendors.len() > 1;
    adv.mig_nodes.sort();
    adv.time_sliced_nodes.sort();
    adv
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::{ClusterId, ObjectKey, ResourceCategory, ResourceKindRef, ResourceUid};
    use serde_json::json;
    use std::sync::Arc;

    #[test]
    fn gpu_advisory_detects_mig_timeslicing_vendor_skew_and_missing_dcgm() {
        let mut snap = ClusterSnapshot {
            cluster_id: ClusterId::new("c1"),
            ..ClusterSnapshot::default()
        };
        let n1 = ResourceRecord {
            key: ObjectKey {
                cluster_id: ClusterId::new("c1"),
                kind: ResourceKindRef {
                    group: String::new(),
                    version: "v1".to_owned(),
                    kind: "Node".to_owned(),
                    plural: "nodes".to_owned(),
                    namespaced: false,
                    category: ResourceCategory::Custom,
                    short_names: Vec::new(),
                },
                namespace: None,
                name: "gpu-1".to_owned(),
                uid: ResourceUid::new("n1"),
            },
            summary_json: Some(Arc::new(
                json!({ "status": { "allocatable": { "nvidia.com/mig-1g.5gb": "7" } } }),
            )),
            ..ResourceRecord::default()
        };
        let mut n2 = n1.clone();
        n2.key.name = "gpu-2".to_owned();
        n2.key.uid = ResourceUid::new("n2");
        n2.labels
            .insert("nvidia.com/gpu.replicas".to_owned(), "4".to_owned());
        n2.summary_json = Some(Arc::new(
            json!({ "status": { "allocatable": { "amd.com/gpu": "2" } } }),
        ));
        let base_key = n2.key.clone();
        let k = n1.key.kind.canonical_key();
        snap.kind_records_mut(k).extend([n1, n2]);

        let p = ResourceRecord {
            key: ObjectKey {
                kind: ResourceKindRef {
                    kind: "Pod".to_owned(),
                    plural: "pods".to_owned(),
                    namespaced: true,
                    ..ResourceKindRef::default()
                },
                namespace: Some("ml".to_owned()),
                name: "train-0".to_owned(),
                uid: ResourceUid::new("p1"),
                ..base_key
            },
            summary_json: Some(Arc::new(json!({
                "spec": { "containers": [{ "name": "t", "resources": { "requests": { "nvidia.com/gpu": "1" } } }] }
            }))),
            ..ResourceRecord::default()
        };
        let pk = p.key.kind.canonical_key();
        snap.kind_records_mut(pk).push(p);

        let adv = analyze_gpu_sharing_and_vendor_skew(&snap);
        assert_eq!(adv.mig_nodes, vec!["gpu-1".to_owned()]);
        assert_eq!(adv.time_sliced_nodes, vec!["gpu-2".to_owned()]);
        assert!(adv.has_vendor_skew);
        assert_eq!(adv.pods_without_dcgm_metrics, 1);
    }
}

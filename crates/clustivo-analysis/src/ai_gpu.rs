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

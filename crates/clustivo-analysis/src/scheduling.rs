//! Pure-Rust Stranded Capacity & Scheduling-Blocker Diagnostics (`F-21.3`).
//!
//! Detects:
//! - Blocking `PodDisruptionBudget`s (`status.disruptionsAllowed == 0`)
//! - `cluster-autoscaler.kubernetes.io/safe-to-evict: "false"` and
//!   `karpenter.sh/do-not-disrupt: "true"` annotations
//! - Local `emptyDir` / `hostPath` pins on nodes
//! - Rigid `requiredDuringSchedulingIgnoredDuringExecution` pod anti-affinity
//! - Per-Pending-Pod node fit diagnostics (taints, CPU/Mem/GPU headroom, unbound PVCs)
//!
//! Zero I/O, zero `tokio`.

use std::collections::{BTreeMap, BTreeSet};

use clustivo_types::{
    ClusterSnapshot, PendingPodFitReport, ResourceRecord, SchedulingBlockerKind,
    StrandedCapacityFinding, StrandedCapacityReport,
};
use serde_json::Value;

use crate::helpers::{json_at, json_str, json_u64, resources_of_kind};
use crate::node_topology::{extract_node_allocatable, extract_pod_gpu_request};

/// Analyzes stranded capacity and scheduling blockers in `snapshot`, optionally scoped to
/// `namespace` for Pod/PDB findings.
#[must_use]
pub fn analyze_stranded_capacity(
    snapshot: &ClusterSnapshot,
    namespace: Option<&str>,
) -> StrandedCapacityReport {
    let nodes = resources_of_kind(snapshot, "Node");
    let pods = resources_of_kind(snapshot, "Pod");
    let pdbs = resources_of_kind(snapshot, "PodDisruptionBudget");
    let pvcs = resources_of_kind(snapshot, "PersistentVolumeClaim");

    let mut pvc_phase: BTreeMap<(Option<&str>, &str), &str> = BTreeMap::new();
    for pvc in &pvcs {
        let phase = pvc
            .summary_json
            .as_ref()
            .and_then(|j| json_str(j, &["status", "phase"]))
            .unwrap_or(pvc.status_phase.as_str());
        pvc_phase.insert((pvc.key.namespace.as_deref(), pvc.key.name.as_str()), phase);
    }

    let mut node_used_cpu_m: BTreeMap<&str, u64> = BTreeMap::new();
    let mut node_used_mem_b: BTreeMap<&str, u64> = BTreeMap::new();
    let mut node_used_gpu: BTreeMap<&str, u64> = BTreeMap::new();

    for pod in &pods {
        let Some(node_name) = pod
            .summary_json
            .as_ref()
            .and_then(|j| json_str(j, &["spec", "nodeName"]))
        else {
            continue;
        };
        let (cpu_m, mem_b) = extract_pod_requests(pod);
        let gpu = u64::from(extract_pod_gpu_request(pod));
        *node_used_cpu_m.entry(node_name).or_insert(0) += cpu_m;
        *node_used_mem_b.entry(node_name).or_insert(0) += mem_b;
        *node_used_gpu.entry(node_name).or_insert(0) += gpu;
    }

    let mut findings = Vec::new();
    let mut blocked_nodes: BTreeSet<String> = BTreeSet::new();
    let mut total_stranded_cpu_m = 0u64;
    let mut total_stranded_mem_bytes = 0u64;

    // 1. Blocking PDBs (`disruptionsAllowed == 0`)
    for pdb in &pdbs {
        if namespace.is_some_and(|ns| pdb.key.namespace.as_deref() != Some(ns)) {
            continue;
        }
        let disruptions_allowed = pdb
            .summary_json
            .as_ref()
            .and_then(|j| json_u64(j, &["status", "disruptionsAllowed"]));
        if disruptions_allowed == Some(0) {
            findings.push(StrandedCapacityFinding {
                kind: SchedulingBlockerKind::BlockingPdb,
                target: pdb.key.clone(),
                node_name: None,
                reason: "PodDisruptionBudget reports disruptionsAllowed=0".to_owned(),
                remediation: "Scale workload above minAvailable or relax PDB maxUnavailable."
                    .to_owned(),
                stranded_cpu_m: 0,
                stranded_mem_bytes: 0,
            });
        }
    }

    // 2. Pod-level eviction / disruption blockers + Pending Pod fit reports
    let mut pending_fits = Vec::new();
    let mut node_summaries: Option<Vec<NodeCapacitySummary<'_>>> = None;

    for pod in &pods {
        if namespace.is_some_and(|ns| pod.key.namespace.as_deref() != Some(ns)) {
            continue;
        }
        let phase = pod
            .summary_json
            .as_ref()
            .and_then(|j| json_str(j, &["status", "phase"]))
            .unwrap_or(pod.status_phase.as_str());
        let node_name = pod
            .summary_json
            .as_ref()
            .and_then(|j| json_str(j, &["spec", "nodeName"]));
        let (pod_cpu_m, pod_mem_b) = extract_pod_requests(pod);

        // Do-not-disrupt / safe-to-evict: false
        let safe_to_evict_false = pod
            .annotations
            .get("cluster-autoscaler.kubernetes.io/safe-to-evict")
            .is_some_and(|v| v.eq_ignore_ascii_case("false"));
        let do_not_disrupt = pod
            .annotations
            .get("karpenter.sh/do-not-disrupt")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        if safe_to_evict_false || do_not_disrupt {
            if let Some(nn) = node_name {
                blocked_nodes.insert(nn.to_owned());
            }
            total_stranded_cpu_m = total_stranded_cpu_m.saturating_add(pod_cpu_m);
            total_stranded_mem_bytes = total_stranded_mem_bytes.saturating_add(pod_mem_b);
            findings.push(StrandedCapacityFinding {
                kind: SchedulingBlockerKind::DoNotDisruptAnnotation,
                target: pod.key.clone(),
                node_name: node_name.map(str::to_owned),
                reason: if do_not_disrupt {
                    "Annotation karpenter.sh/do-not-disrupt=true blocks consolidation".to_owned()
                } else {
                    "Annotation cluster-autoscaler.kubernetes.io/safe-to-evict=false blocks drain"
                        .to_owned()
                },
                remediation:
                    "Remove eviction-blocking annotation or move Pod to a dedicated node pool."
                        .to_owned(),
                stranded_cpu_m: pod_cpu_m,
                stranded_mem_bytes: pod_mem_b,
            });
        }

        // Local storage pins (emptyDir / hostPath)
        if let Some(vols) = pod
            .summary_json
            .as_ref()
            .and_then(|j| json_at(j, &["spec", "volumes"]))
            .and_then(Value::as_array)
        {
            let has_local = vols
                .iter()
                .any(|v| v.get("hostPath").is_some() || v.get("emptyDir").is_some());
            if has_local {
                if let Some(nn) = node_name {
                    blocked_nodes.insert(nn.to_owned());
                }
                findings.push(StrandedCapacityFinding {
                    kind: SchedulingBlockerKind::LocalStoragePin,
                    target: pod.key.clone(),
                    node_name: node_name.map(str::to_owned),
                    reason: "Pod mounts local storage (emptyDir or hostPath)".to_owned(),
                    remediation:
                        "Ensure workload tolerates restarts or migrate to PVC-backed storage."
                            .to_owned(),
                    stranded_cpu_m: pod_cpu_m,
                    stranded_mem_bytes: pod_mem_b,
                });
            }
        }

        // Rigid podAntiAffinity
        if pod
            .summary_json
            .as_ref()
            .and_then(|j| {
                json_at(
                    j,
                    &[
                        "spec",
                        "affinity",
                        "podAntiAffinity",
                        "requiredDuringSchedulingIgnoredDuringExecution",
                    ],
                )
            })
            .and_then(Value::as_array)
            .is_some_and(|arr| !arr.is_empty())
        {
            findings.push(StrandedCapacityFinding {
                kind: SchedulingBlockerKind::RigidAntiAffinity,
                target: pod.key.clone(),
                node_name: node_name.map(str::to_owned),
                reason: "Pod defines requiredDuringSchedulingIgnoredDuringExecution anti-affinity"
                    .to_owned(),
                remediation: "Consider preferredDuringScheduling or topologySpreadConstraints."
                    .to_owned(),
                stranded_cpu_m: pod_cpu_m,
                stranded_mem_bytes: pod_mem_b,
            });
        }

        // Pending Pod node fit report
        if phase.eq_ignore_ascii_case("Pending") && node_name.is_none() {
            let mut blocker_reasons = Vec::new();
            let mut details = Vec::new();

            // Check unbound PVCs
            let unbound_pvcs = find_unbound_pvcs(pod, &pvc_phase);
            if !unbound_pvcs.is_empty() {
                blocker_reasons.push(SchedulingBlockerKind::UnboundPvc);
                details.push(format!("Unbound PVC(s): {}", unbound_pvcs.join(", ")));
            }

            let req_gpu = u64::from(extract_pod_gpu_request(pod));
            let tolerations = pod
                .summary_json
                .as_ref()
                .and_then(|j| json_at(j, &["spec", "tolerations"]))
                .and_then(Value::as_array);

            let summaries = node_summaries.get_or_insert_with(|| {
                nodes
                    .iter()
                    .map(|&node| {
                        let (alloc_cpu_m, alloc_mem_b, _alloc_pods, alloc_gpu) =
                            extract_node_allocatable(node);
                        let nn = node.key.name.as_str();
                        NodeCapacitySummary {
                            node,
                            avail_cpu_m: alloc_cpu_m
                                .saturating_sub(*node_used_cpu_m.get(nn).unwrap_or(&0)),
                            avail_mem_b: alloc_mem_b
                                .saturating_sub(*node_used_mem_b.get(nn).unwrap_or(&0)),
                            avail_gpu: u64::from(alloc_gpu)
                                .saturating_sub(*node_used_gpu.get(nn).unwrap_or(&0)),
                        }
                    })
                    .collect()
            });

            let nodes_checked = summaries.len();
            let mut nodes_matching_taints = 0usize;
            let mut nodes_with_cpu_mem = 0usize;

            for summary in summaries.iter() {
                if node_taints_tolerated(summary.node, tolerations) {
                    nodes_matching_taints += 1;
                }
                if summary.avail_cpu_m >= pod_cpu_m
                    && summary.avail_mem_b >= pod_mem_b
                    && summary.avail_gpu >= req_gpu
                {
                    nodes_with_cpu_mem += 1;
                }
            }

            if nodes_checked > 0 && nodes_matching_taints == 0 {
                blocker_reasons.push(SchedulingBlockerKind::TaintMismatch);
                details.push("No nodes match Pod tolerations.".to_owned());
            }
            if nodes_checked > 0 && nodes_with_cpu_mem == 0 {
                blocker_reasons.push(SchedulingBlockerKind::InsufficientCpuMemGpu);
                details.push(format!(
                    "Insufficient headroom for cpu={pod_cpu_m}m mem={}Mi gpu={req_gpu}.",
                    pod_mem_b / (1024 * 1024)
                ));
            }
            if details.is_empty() {
                details.push(
                    "Pending scheduling; check scheduler events for predicate details.".to_owned(),
                );
            }

            let nominated_node = pod
                .summary_json
                .as_ref()
                .and_then(|j| json_str(j, &["status", "nominatedNodeName"]))
                .map(str::to_owned);

            pending_fits.push(PendingPodFitReport {
                pod_key: pod.key.clone(),
                nominated_node,
                blocker_reasons,
                nodes_checked,
                nodes_matching_taints,
                nodes_with_cpu_mem,
                detail: details.join(" "),
            });
        }
    }

    StrandedCapacityReport {
        cluster_id: snapshot.cluster_id.clone(),
        blocked_node_count: blocked_nodes.len(),
        pending_pod_count: pending_fits.len(),
        total_stranded_cpu_m,
        total_stranded_mem_bytes,
        findings,
        pending_fits,
    }
}

struct NodeCapacitySummary<'a> {
    node: &'a ResourceRecord,
    avail_cpu_m: u64,
    avail_mem_b: u64,
    avail_gpu: u64,
}

fn find_unbound_pvcs(
    pod: &ResourceRecord,
    pvc_phase: &BTreeMap<(Option<&str>, &str), &str>,
) -> Vec<String> {
    let mut out = Vec::new();
    let Some(vols) = pod
        .summary_json
        .as_ref()
        .and_then(|j| json_at(j, &["spec", "volumes"]))
        .and_then(Value::as_array)
    else {
        return out;
    };
    for v in vols {
        let Some(claim_name) = json_str(v, &["persistentVolumeClaim", "claimName"]) else {
            continue;
        };
        if let Some(phase) = pvc_phase.get(&(pod.key.namespace.as_deref(), claim_name))
            && !phase.eq_ignore_ascii_case("Bound")
        {
            out.push(format!("{claim_name} ({phase})"));
        }
    }
    out
}

fn node_taints_tolerated(node: &ResourceRecord, tolerations: Option<&Vec<Value>>) -> bool {
    let Some(taints) = node
        .summary_json
        .as_ref()
        .and_then(|j| json_at(j, &["spec", "taints"]))
        .and_then(Value::as_array)
    else {
        return true;
    };
    for taint in taints {
        let effect = taint.get("effect").and_then(Value::as_str).unwrap_or("");
        if !matches!(effect, "NoSchedule" | "NoExecute") {
            continue;
        }
        let t_key = taint.get("key").and_then(Value::as_str).unwrap_or("");
        let t_val = taint.get("value").and_then(Value::as_str).unwrap_or("");
        let tolerated = tolerations.is_some_and(|tols| {
            tols.iter().any(|tol| {
                let k = tol.get("key").and_then(Value::as_str).unwrap_or("");
                let op = tol
                    .get("operator")
                    .and_then(Value::as_str)
                    .unwrap_or("Equal");
                let v = tol.get("value").and_then(Value::as_str).unwrap_or("");
                let e = tol.get("effect").and_then(Value::as_str).unwrap_or("");
                let effect_ok = e.is_empty() || e == effect;
                if !effect_ok {
                    return false;
                }
                if op == "Exists" && (k.is_empty() || k == t_key) {
                    return true;
                }
                op == "Equal" && k == t_key && v == t_val
            })
        });
        if !tolerated {
            return false;
        }
    }
    true
}

fn extract_pod_requests(pod: &ResourceRecord) -> (u64, u64) {
    let Some(containers) = pod
        .summary_json
        .as_ref()
        .and_then(|j| json_at(j, &["spec", "containers"]))
        .and_then(Value::as_array)
    else {
        return (0, 0);
    };
    let mut cpu_m = 0u64;
    let mut mem_b = 0u64;
    for c in containers {
        if let Some(s) = json_str(c, &["resources", "requests", "cpu"]) {
            cpu_m = cpu_m.saturating_add(parse_cpu_millis(s));
        }
        if let Some(s) = json_str(c, &["resources", "requests", "memory"]) {
            mem_b = mem_b.saturating_add(parse_mem_bytes(s));
        }
    }
    (cpu_m, mem_b)
}

fn parse_cpu_millis(s: &str) -> u64 {
    let trimmed = s.trim();
    if let Some(m) = trimmed.strip_suffix('m') {
        m.parse::<u64>().unwrap_or(0)
    } else {
        trimmed
            .parse::<f64>()
            .map(|cores| (cores * 1000.0).max(0.0) as u64)
            .unwrap_or(0)
    }
}

fn parse_mem_bytes(s: &str) -> u64 {
    let trimmed = s.trim();
    for (suffix, mult) in [
        ("Ki", 1024u64),
        ("Mi", 1024 * 1024),
        ("Gi", 1024 * 1024 * 1024),
        ("Ti", 1024 * 1024 * 1024 * 1024),
        ("K", 1000),
        ("M", 1_000_000),
        ("G", 1_000_000_000),
        ("T", 1_000_000_000_000),
    ] {
        if let Some(num) = trimmed.strip_suffix(suffix) {
            return num.trim().parse::<u64>().unwrap_or(0).saturating_mul(mult);
        }
    }
    trimmed.parse::<u64>().unwrap_or(0)
}

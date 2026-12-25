//! Derived worst-pod workload status and deterministic zero-LLM Pod triage engine.

use std::collections::{BTreeMap, HashSet};

use clustivo_types::{
    ClusterSnapshot, ContainerRoleKind, DerivedPodHealth, HealthLevel, PodStateBreakdown,
    PodTriageCard, PodTriageCause, ResourceRecord, WorkloadDerivedStatus,
};
use serde_json::Value;

use crate::helpers::{
    extract_workload_selector, json_at, json_i64, json_str, owner_ref_tuples, resources_of_kind,
};

/// Restart-rate anomaly assessment for a Pod or workload.
#[derive(Clone, Debug, PartialEq)]
pub struct RestartAnomaly {
    /// Normalized anomaly score in `0.0..=1.0`.
    pub score: f32,
    /// Estimated average restarts per hour since pod creation.
    pub restarts_per_hour: f32,
    /// Total observed restarts.
    pub total_restarts: u32,
    /// Whether the restart rate is anomalous enough to highlight.
    pub is_anomalous: bool,
    pub summary: String,
}

/// Classifies a container's lifecycle role within a Pod (`F-20.5`).
///
/// Kubernetes 1.33+ GA native sidecars are declared in `spec.initContainers` with
/// `restartPolicy: "Always"`.
#[must_use]
pub fn classify_container_role(
    is_init: bool,
    restart_policy: Option<&str>,
    is_ephemeral: bool,
) -> ContainerRoleKind {
    if is_ephemeral {
        ContainerRoleKind::Ephemeral
    } else if is_init {
        if restart_policy.is_some_and(|p| p.eq_ignore_ascii_case("Always")) {
            ContainerRoleKind::Sidecar
        } else {
            ContainerRoleKind::Init
        }
    } else {
        ContainerRoleKind::Main
    }
}

/// Computes severity rank for pod/container state strings (higher = worse).
fn state_severity_rank(state: &str) -> (u8, HealthLevel) {
    match state {
        "OOMKilled" => (100, HealthLevel::Error),
        "CrashLoopBackOff" => (95, HealthLevel::Error),
        "ImagePullBackOff" | "ErrImagePull" | "InvalidImageName" => (90, HealthLevel::Error),
        "CreateContainerConfigError" | "CreateContainerError" | "RunContainerError" => {
            (85, HealthLevel::Error)
        }
        "Evicted" => (82, HealthLevel::Error),
        "Error" | "Failed" | "Segfault" => (80, HealthLevel::Error),
        "ResizeInfeasible" => (74, HealthLevel::Warning),
        "Unschedulable" => (70, HealthLevel::Pending),
        "Terminating" => (60, HealthLevel::Warning),
        "ResizeDeferred" => (55, HealthLevel::Warning),
        "Init:Error" | "Init:CrashLoopBackOff" => (88, HealthLevel::Error),
        "Pending" => (50, HealthLevel::Pending),
        "ContainerCreating" | "PodInitializing" => (40, HealthLevel::Pending),
        "Unknown" => (35, HealthLevel::Unknown),
        "ResizeInProgress" | "ResizeProposed" => (30, HealthLevel::Pending),
        "Running" => (10, HealthLevel::Healthy),
        "Completed" | "Succeeded" => (5, HealthLevel::Healthy),
        _ => (25, HealthLevel::Warning),
    }
}

/// Extracts the most severe observed state for a single Pod record.
#[must_use]
pub fn classify_pod_state(pod: &ResourceRecord) -> (String, HealthLevel) {
    let mut best_state = if pod.status_phase.is_empty() {
        "Unknown".to_owned()
    } else {
        pod.status_phase.clone()
    };
    let mut best_rank = state_severity_rank(&best_state);

    if let Some(json) = pod.summary_json.as_ref() {
        // Check deletionTimestamp -> Terminating
        if json_str(json, &["metadata", "deletionTimestamp"]).is_some() {
            let cand = state_severity_rank("Terminating");
            if cand.0 > best_rank.0 {
                best_state = "Terminating".to_owned();
                best_rank = cand;
            }
        }

        // Check top-level status.reason (e.g. "Evicted")
        if let Some(reason) = json_str(json, &["status", "reason"])
            && !reason.is_empty()
        {
            let cand = state_severity_rank(reason);
            if cand.0 > best_rank.0 {
                best_state = reason.to_owned();
                best_rank = cand;
            }
        }

        // Check PodScheduled condition for Unschedulable and K8s 1.33-1.35 PodResize* conditions.
        if let Some(conds) = json_at(json, &["status", "conditions"]).and_then(Value::as_array) {
            for cond in conds {
                let c_type = cond.get("type").and_then(Value::as_str).unwrap_or("");
                let c_status = cond.get("status").and_then(Value::as_str).unwrap_or("");
                let c_reason = cond.get("reason").and_then(Value::as_str).unwrap_or("");
                if c_type == "PodScheduled" && c_status == "False" && c_reason == "Unschedulable" {
                    let cand = state_severity_rank("Unschedulable");
                    if cand.0 > best_rank.0 {
                        best_state = "Unschedulable".to_owned();
                        best_rank = cand;
                    }
                } else if c_type == "PodResizePending" && c_status == "True" {
                    let resize_state = if c_reason.eq_ignore_ascii_case("Infeasible") {
                        "ResizeInfeasible"
                    } else {
                        "ResizeDeferred"
                    };
                    let cand = state_severity_rank(resize_state);
                    if cand.0 > best_rank.0 {
                        best_state = resize_state.to_owned();
                        best_rank = cand;
                    }
                } else if c_type == "PodResizeInProgress" && c_status == "True" {
                    let cand = state_severity_rank("ResizeInProgress");
                    if cand.0 > best_rank.0 {
                        best_state = "ResizeInProgress".to_owned();
                        best_rank = cand;
                    }
                }
            }
        }

        // Check K8s 1.33-1.35 legacy/direct `status.resize` field.
        if let Some(resize_val) = json_str(json, &["status", "resize"]) {
            let mapped = match resize_val {
                "Infeasible" => Some("ResizeInfeasible"),
                "Deferred" => Some("ResizeDeferred"),
                "InProgress" => Some("ResizeInProgress"),
                "Proposed" => Some("ResizeProposed"),
                _ => None,
            };
            if let Some(state_label) = mapped {
                let cand = state_severity_rank(state_label);
                if cand.0 > best_rank.0 {
                    best_state = state_label.to_owned();
                    best_rank = cand;
                }
            }
        }

        // Inspect initContainerStatuses and containerStatuses
        for field in ["initContainerStatuses", "containerStatuses"] {
            if let Some(statuses) = json_at(json, &["status", field]).and_then(Value::as_array) {
                for cs in statuses {
                    if let Some(reason) = json_str(cs, &["state", "waiting", "reason"]) {
                        let normalized = if field == "initContainerStatuses"
                            && matches!(reason, "Error" | "CrashLoopBackOff")
                        {
                            format!("Init:{reason}")
                        } else {
                            reason.to_owned()
                        };
                        let cand = state_severity_rank(&normalized);
                        if cand.0 > best_rank.0 {
                            best_state = normalized;
                            best_rank = cand;
                        }
                    }
                    if let Some(reason) = json_str(cs, &["state", "terminated", "reason"]) {
                        let exit = json_i64(cs, &["state", "terminated", "exitCode"]);
                        let normalized = if reason == "OOMKilled" || exit == Some(137) {
                            "OOMKilled".to_owned()
                        } else if exit == Some(139) {
                            "Segfault".to_owned()
                        } else {
                            reason.to_owned()
                        };
                        let cand = state_severity_rank(&normalized);
                        if cand.0 > best_rank.0 {
                            best_state = normalized;
                            best_rank = cand;
                        }
                    }
                    if let Some(reason) = json_str(cs, &["lastState", "terminated", "reason"]) {
                        let exit = json_i64(cs, &["lastState", "terminated", "exitCode"]);
                        let is_running = json_at(cs, &["state", "running"]).is_some();
                        let ready = cs.get("ready").and_then(Value::as_bool).unwrap_or(false);
                        // Do not flag a currently Running + Ready container as actively failing from historical lastState.
                        if !(is_running && ready) && (reason == "OOMKilled" || exit == Some(137)) {
                            let cand = state_severity_rank("OOMKilled");
                            if cand.0 > best_rank.0 {
                                best_state = "OOMKilled".to_owned();
                                best_rank = cand;
                            }
                        }
                    }
                }
            }
        }
    }

    (best_state, best_rank.1)
}

/// Computes `WorkloadDerivedStatus` (`DerivedPodHealth`) by rolling up all matching child Pods.
///
/// Matches Pods by:
/// 1. Direct `owner_uids` / `metadata.ownerReferences` pointing to `workload.key.uid`,
/// 2. Transitive ownership via `intermediate_owner_uids` (e.g. `Deployment -> ReplicaSet -> Pod`
///    or `CronJob -> Job -> Pod`),
/// 3. Namespace + label selector match when present (including `CronJob` job-template labels when
///    no explicit intermediate Job UIDs are passed).
#[must_use]
pub fn derive_workload_status(
    workload: &ResourceRecord,
    pods: &[&ResourceRecord],
    intermediate_rs_uids: &[&str],
) -> WorkloadDerivedStatus {
    let wl_uid = workload.key.uid.as_str();
    let wl_ns = workload.key.namespace.as_deref();
    let selector = extract_workload_selector(workload);

    let mut rs_uid_set: HashSet<&str> = intermediate_rs_uids.iter().copied().collect();
    if !wl_uid.is_empty() {
        rs_uid_set.insert(wl_uid);
    }

    let matched_pods: Vec<&ResourceRecord> = pods
        .iter()
        .copied()
        .filter(|pod| {
            if pod.key.namespace.as_deref() != wl_ns {
                return false;
            }
            // Direct or transitive owner match
            if pod
                .owner_uids
                .iter()
                .any(|u| rs_uid_set.contains(u.as_str()))
            {
                return true;
            }
            if owner_ref_tuples(pod)
                .iter()
                .any(|(uid, _, _)| rs_uid_set.contains(uid.as_str()))
            {
                return true;
            }
            // Selector fallback (only when selector is non-empty)
            if let Some(sel) = &selector
                && !sel.is_empty()
            {
                return sel.matches(&pod.labels);
            }
            false
        })
        .collect();

    if matched_pods.is_empty() {
        return DerivedPodHealth {
            worst_state: workload.status_phase.clone(),
            worst_count: 0,
            other_problem_count: 0,
            ready_pods: workload.ready_ratio.map_or(0, |(r, _)| r),
            total_pods: workload.ready_ratio.map_or(0, |(_, t)| t),
            total_restarts: 0,
            breakdown: Vec::new(),
        };
    }

    let mut counts: BTreeMap<String, (u32, HealthLevel)> = BTreeMap::new();
    let mut ready_pods: u32 = 0;
    let mut total_restarts: u32 = 0;

    for pod in &matched_pods {
        let (state, health) = classify_pod_state(pod);
        let entry = counts.entry(state).or_insert((0, health));
        entry.0 += 1;
        total_restarts = total_restarts.saturating_add(pod.restarts.unwrap_or(0));

        let is_ready = match pod.ready_ratio {
            Some((r, t)) if t > 0 => r == t,
            _ => health == HealthLevel::Healthy && pod.status_phase == "Running",
        };
        if is_ready {
            ready_pods += 1;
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

    // Sort worst severity first, then highest count, then lexical state name for determinism.
    breakdown.sort_by(|a, b| {
        let ra = state_severity_rank(&a.state).0;
        let rb = state_severity_rank(&b.state).0;
        rb.cmp(&ra)
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| a.state.cmp(&b.state))
    });

    let worst = breakdown.first();
    let worst_state = worst.map_or_else(|| "Unknown".to_owned(), |w| w.state.clone());
    let worst_count = worst.map_or(0, |w| w.count);
    let other_problem_count: u32 = breakdown
        .iter()
        .skip(1)
        .filter(|b| b.health != HealthLevel::Healthy)
        .map(|b| b.count)
        .sum();

    DerivedPodHealth {
        worst_state,
        worst_count,
        other_problem_count,
        ready_pods,
        total_pods: u32::try_from(matched_pods.len()).unwrap_or(u32::MAX),
        total_restarts,
        breakdown,
    }
}

/// Computes `WorkloadDerivedStatus` for a `CronJob` by traversing `CronJob -> Job -> Pod`
/// ownership chains (matching child Jobs by `owner_uids` or `metadata.ownerReferences`) (`F-04.2`).
#[must_use]
pub fn derive_cronjob_status(
    cronjob: &ResourceRecord,
    jobs: &[&ResourceRecord],
    pods: &[&ResourceRecord],
) -> WorkloadDerivedStatus {
    let cj_uid = cronjob.key.uid.as_str();
    let cj_ns = cronjob.key.namespace.as_deref();
    let cj_name = cronjob.key.name.as_str();

    let mut owned_job_uids: Vec<&str> = Vec::new();
    let mut owned_job_names: HashSet<&str> = HashSet::new();
    for job in jobs {
        if job.key.namespace.as_deref() != cj_ns {
            continue;
        }
        let owned = (!cj_uid.is_empty() && job.owner_uids.iter().any(|u| u.as_str() == cj_uid))
            || owner_ref_tuples(job).iter().any(|(uid, kind, name)| {
                (!cj_uid.is_empty() && uid == cj_uid)
                    || (kind.eq_ignore_ascii_case("CronJob") && name == cj_name)
            });
        if owned {
            if !job.key.uid.as_str().is_empty() {
                owned_job_uids.push(job.key.uid.as_str());
            }
            owned_job_names.insert(job.key.name.as_str());
        }
    }

    if owned_job_uids.is_empty() && !owned_job_names.is_empty() {
        // Fallback when child Jobs lack UIDs: match Pods via `ownerReferences` Job name or
        // `job-name` label and roll up via a synthetic pass.
        let matching_pods: Vec<&ResourceRecord> = pods
            .iter()
            .copied()
            .filter(|pod| {
                if pod.key.namespace.as_deref() != cj_ns {
                    return false;
                }
                owner_ref_tuples(pod).iter().any(|(_, kind, name)| {
                    kind.eq_ignore_ascii_case("Job") && owned_job_names.contains(name.as_str())
                }) || pod
                    .labels
                    .get("job-name")
                    .is_some_and(|jn| owned_job_names.contains(jn.as_str()))
            })
            .collect();
        if !matching_pods.is_empty() {
            let synth_owner_uids: Vec<&str> = matching_pods
                .iter()
                .flat_map(|p| p.owner_uids.iter().map(|u| u.as_str()))
                .collect();
            if !synth_owner_uids.is_empty() {
                return derive_workload_status(cronjob, &matching_pods, &synth_owner_uids);
            }
            // Roll up matched pods directly using the same severity sorting.
            let mut counts: BTreeMap<String, (u32, HealthLevel)> = BTreeMap::new();
            let mut ready_pods = 0u32;
            let mut total_restarts = 0u32;
            for pod in &matching_pods {
                let (state, health) = classify_pod_state(pod);
                let entry = counts.entry(state).or_insert((0, health));
                entry.0 += 1;
                total_restarts = total_restarts.saturating_add(pod.restarts.unwrap_or(0));
                let is_ready = match pod.ready_ratio {
                    Some((r, t)) if t > 0 => r == t,
                    _ => health == HealthLevel::Healthy && pod.status_phase == "Running",
                };
                if is_ready {
                    ready_pods += 1;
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
                let ra = state_severity_rank(&a.state).0;
                let rb = state_severity_rank(&b.state).0;
                rb.cmp(&ra)
                    .then_with(|| b.count.cmp(&a.count))
                    .then_with(|| a.state.cmp(&b.state))
            });
            let worst = breakdown.first();
            return DerivedPodHealth {
                worst_state: worst.map_or_else(|| "Unknown".to_owned(), |w| w.state.clone()),
                worst_count: worst.map_or(0, |w| w.count),
                other_problem_count: breakdown
                    .iter()
                    .skip(1)
                    .filter(|b| b.health != HealthLevel::Healthy)
                    .map(|b| b.count)
                    .sum(),
                ready_pods,
                total_pods: u32::try_from(matching_pods.len()).unwrap_or(u32::MAX),
                total_restarts,
                breakdown,
            };
        }
    }

    derive_workload_status(cronjob, pods, &owned_job_uids)
}

/// Computes `WorkloadDerivedStatus` for any workload (`Deployment`, `StatefulSet`, `DaemonSet`,
/// `ReplicaSet`, `Job`, `CronJob`) directly from a [`ClusterSnapshot`] (`F-04.2`).
#[must_use]
pub fn derive_workload_status_from_snapshot(
    snapshot: &ClusterSnapshot,
    workload: &ResourceRecord,
) -> WorkloadDerivedStatus {
    let pods = resources_of_kind(snapshot, "Pod");
    match workload.key.kind.kind.as_str() {
        "CronJob" => {
            let jobs = resources_of_kind(snapshot, "Job");
            derive_cronjob_status(workload, &jobs, &pods)
        }
        "Deployment" => {
            let rss = resources_of_kind(snapshot, "ReplicaSet");
            let wl_uid = workload.key.uid.as_str();
            let wl_ns = workload.key.namespace.as_deref();
            let rs_uids: Vec<&str> = rss
                .iter()
                .filter(|rs| {
                    rs.key.namespace.as_deref() == wl_ns
                        && ((!wl_uid.is_empty()
                            && rs.owner_uids.iter().any(|u| u.as_str() == wl_uid))
                            || owner_ref_tuples(rs).iter().any(|(uid, kind, name)| {
                                (!wl_uid.is_empty() && uid == wl_uid)
                                    || (kind.eq_ignore_ascii_case("Deployment")
                                        && name.as_str() == workload.key.name)
                            }))
                })
                .map(|rs| rs.key.uid.as_str())
                .filter(|u| !u.is_empty())
                .collect();
            derive_workload_status(workload, &pods, &rs_uids)
        }
        _ => derive_workload_status(workload, &pods, &[]),
    }
}

/// Computes a restart-rate anomaly assessment for a Pod.
#[must_use]
pub fn restart_anomaly_score(record: &ResourceRecord, now_epoch_ms: i64) -> RestartAnomaly {
    let total_restarts = record.restarts.unwrap_or(0);
    if total_restarts == 0 {
        return RestartAnomaly {
            score: 0.0,
            restarts_per_hour: 0.0,
            total_restarts: 0,
            is_anomalous: false,
            summary: "No container restarts recorded".to_owned(),
        };
    }

    let age_ms = now_epoch_ms
        .saturating_sub(record.created_at_epoch_ms)
        .max(60_000);
    let age_hours = age_ms as f64 / 3_600_000.0;
    let rate = (f64::from(total_restarts) / age_hours) as f32;

    // Score combines absolute restarts and restart rate; clamped strictly to 0.0..=1.0.
    let rate_component = (rate / 6.0).clamp(0.0, 1.0);
    let count_component = (total_restarts as f32 / 20.0).clamp(0.0, 1.0);
    let score = (rate_component * 0.65 + count_component * 0.35).clamp(0.0, 1.0);
    let is_anomalous = total_restarts >= 5 || rate >= 2.0;

    let summary = if is_anomalous {
        format!("{total_restarts} restarts ({rate:.1}/hr) — unstable restart pattern")
    } else {
        format!("{total_restarts} restarts ({rate:.1}/hr)")
    };

    RestartAnomaly {
        score,
        restarts_per_hour: rate,
        total_restarts,
        is_anomalous,
        summary,
    }
}

/// Generates a deterministic zero-LLM triage card for a Pod record.
#[must_use]
pub fn triage_pod(record: &ResourceRecord) -> Option<PodTriageCard> {
    triage_pod_with_events(record, &[])
}

/// Generates a deterministic zero-LLM triage card for a Pod using optional correlated Events.
#[must_use]
pub fn triage_pod_with_events(
    record: &ResourceRecord,
    events: &[&ResourceRecord],
) -> Option<PodTriageCard> {
    if !record.key.kind.kind.eq_ignore_ascii_case("Pod") {
        return None;
    }

    let json = record.summary_json.as_ref();

    // 1. Stuck Terminating check
    if let Some(j) = json
        && json_str(j, &["metadata", "deletionTimestamp"]).is_some()
    {
        return Some(PodTriageCard {
            cause: PodTriageCause::TerminatingStuck,
            headline: "Pod is stuck terminating".to_owned(),
            explanation: "A deletion timestamp is set, but the Pod has not exited. Check finalizers, hung preStop hooks, or unreachable kubelet node.".to_owned(),
            exit_code: None,
            container_name: None,
            suggested_actions: vec![
                "Inspect metadata.finalizers and remove only if safe (Force Finalize)".to_owned(),
                "Check node Ready status and kubelet logs".to_owned(),
                "Use Force Delete (--grace-period=0) if node is permanently gone".to_owned(),
            ],
        });
    }

    // 2. Inspect containerStatuses / initContainerStatuses for exact exit codes & waiting reasons
    if let Some(j) = json {
        for field in ["initContainerStatuses", "containerStatuses"] {
            let Some(statuses) = json_at(j, &["status", field]).and_then(Value::as_array) else {
                continue;
            };
            for cs in statuses {
                let cname = cs.get("name").and_then(Value::as_str).map(str::to_owned);
                let restarts = json_i64(cs, &["restartCount"]).unwrap_or(0);
                let is_running = json_at(cs, &["state", "running"]).is_some();
                let ready = cs.get("ready").and_then(Value::as_bool).unwrap_or(false);
                let actively_healthy = is_running && ready;
                let waiting_reason = json_str(cs, &["state", "waiting", "reason"]);
                let waiting_msg = json_str(cs, &["state", "waiting", "message"]).unwrap_or("");
                let term_reason = json_str(cs, &["state", "terminated", "reason"]).or_else(|| {
                    (!actively_healthy)
                        .then(|| json_str(cs, &["lastState", "terminated", "reason"]))
                        .flatten()
                });
                let term_exit = json_i64(cs, &["state", "terminated", "exitCode"])
                    .or_else(|| {
                        (!actively_healthy)
                            .then(|| json_i64(cs, &["lastState", "terminated", "exitCode"]))
                            .flatten()
                    })
                    .and_then(|c| i32::try_from(c).ok());
                let term_msg = json_str(cs, &["state", "terminated", "message"])
                    .or_else(|| {
                        (!actively_healthy)
                            .then(|| json_str(cs, &["lastState", "terminated", "message"]))
                            .flatten()
                    })
                    .unwrap_or("");

                // OOMKilled (reason or exit code 137)
                if term_reason == Some("OOMKilled") || term_exit == Some(137) {
                    let container_label = cname.as_deref().unwrap_or("container");
                    let detail = if !term_msg.is_empty() {
                        format!(" ({term_msg})")
                    } else {
                        String::new()
                    };
                    return Some(PodTriageCard {
                        cause: PodTriageCause::OomKilled,
                        headline: format!("OOMKilled — exit code 137 ({container_label})"),
                        explanation: format!(
                            "Container '{container_label}' was terminated by the kernel OOM killer (SIGKILL / exit 137){detail}. Memory usage exceeded its configured limit or node memory pressure forced eviction."
                        ),
                        exit_code: Some(137),
                        container_name: cname,
                        suggested_actions: vec![
                            "Compare peak memory usage against spec.containers[].resources.limits.memory".to_owned(),
                            "Check previous container logs for heap growth or unbounded buffers".to_owned(),
                            "Raise memory limits or investigate memory leak before restarting".to_owned(),
                        ],
                    });
                }

                // ImagePullBackOff / ErrImagePull
                if matches!(
                    waiting_reason,
                    Some("ImagePullBackOff" | "ErrImagePull" | "InvalidImageName")
                ) {
                    let reason = waiting_reason.unwrap_or("ImagePullBackOff");
                    let root = classify_image_pull_error(waiting_msg);
                    return Some(PodTriageCard {
                        cause: PodTriageCause::ImagePullBackOff,
                        headline: format!("{reason} — {root}"),
                        explanation: if waiting_msg.is_empty() {
                            format!("Kubernetes cannot pull the container image ({root}).")
                        } else {
                            format!("Image pull failed ({root}): {waiting_msg}")
                        },
                        exit_code: None,
                        container_name: cname,
                        suggested_actions: vec![
                            "Verify image repository, tag, and digest exist in the registry"
                                .to_owned(),
                            "Confirm imagePullSecrets are present in this namespace and valid"
                                .to_owned(),
                            "Check egress firewall / registry rate limits from the worker node"
                                .to_owned(),
                        ],
                    });
                }

                // CreateContainerConfigError
                if waiting_reason == Some("CreateContainerConfigError") {
                    return Some(PodTriageCard {
                        cause: PodTriageCause::CreateContainerConfigError,
                        headline: "Container configuration error".to_owned(),
                        explanation: if waiting_msg.is_empty() {
                            "A referenced ConfigMap, Secret, or envFrom key is missing or malformed.".to_owned()
                        } else {
                            crate::ai_bundle::redact_bundle_text(waiting_msg)
                        },
                        exit_code: None,
                        container_name: cname,
                        suggested_actions: vec![
                            "Verify all referenced ConfigMaps and Secrets exist in the same namespace".to_owned(),
                            "Confirm optional keys are marked optional: true or populated".to_owned(),
                        ],
                    });
                }

                // CrashLoopBackOff
                if waiting_reason == Some("CrashLoopBackOff") {
                    let exit_diag = exit_code_diagnosis(term_exit);
                    let container_label = cname.as_deref().unwrap_or("container");
                    let term_snippet = format_term_msg_snippet(term_msg);
                    let mut actions = vec![
                        "Open previous container logs (shortcut: p) to read the crash stack trace".to_owned(),
                        "Inspect startup/liveness probes to ensure the app is not killed prematurely".to_owned(),
                    ];
                    if let Some(hint) = exit_diag.action_hint {
                        actions.insert(0, hint.to_owned());
                    }
                    let mut card = PodTriageCard {
                        cause: PodTriageCause::CrashLoopBackOff,
                        headline: match term_exit {
                            Some(code) => {
                                format!("CrashLoopBackOff — exit {code} ({})", exit_diag.label)
                            }
                            None => format!("CrashLoopBackOff ({restarts} restarts)"),
                        },
                        explanation: format!(
                            "Container '{container_label}' repeatedly crashes after startup ({restarts} restarts). {}{}",
                            exit_diag.explanation, term_snippet
                        ),
                        exit_code: term_exit,
                        container_name: cname,
                        suggested_actions: actions,
                    };
                    append_pod_spec_advisories(&mut card, j);
                    return Some(card);
                }

                // Notable terminated exit codes (139, 143, 126, 127)
                if let Some(code @ (139 | 143 | 126 | 127)) = term_exit {
                    let exit_diag = exit_code_diagnosis(Some(code));
                    let container_label = cname.as_deref().unwrap_or("container");
                    let term_snippet = format_term_msg_snippet(term_msg);
                    let mut card = PodTriageCard {
                        cause: PodTriageCause::UnknownFailure,
                        headline: format!(
                            "Container exited {code} ({}) — {container_label}",
                            exit_diag.label
                        ),
                        explanation: format!("{}{}", exit_diag.explanation, term_snippet),
                        exit_code: Some(code),
                        container_name: cname,
                        suggested_actions: exit_diag
                            .action_hint
                            .map(|h| vec![h.to_owned()])
                            .unwrap_or_default(),
                    };
                    append_pod_spec_advisories(&mut card, j);
                    return Some(card);
                }
            }
        }

        // 3. Unschedulable condition
        if let Some(conds) = json_at(j, &["status", "conditions"]).and_then(Value::as_array) {
            for cond in conds {
                if cond.get("type").and_then(Value::as_str) == Some("PodScheduled")
                    && cond.get("status").and_then(Value::as_str) == Some("False")
                {
                    let msg = cond.get("message").and_then(Value::as_str).unwrap_or("");
                    let reason = classify_scheduling_error(msg);
                    return Some(PodTriageCard {
                        cause: PodTriageCause::Unschedulable,
                        headline: format!("Unschedulable — {reason}"),
                        explanation: if msg.is_empty() {
                            "No eligible node satisfied this Pod's scheduling constraints."
                                .to_owned()
                        } else {
                            msg.to_owned()
                        },
                        exit_code: None,
                        container_name: None,
                        suggested_actions: scheduling_suggestions(msg),
                    });
                }
            }
        }

        // 3b. Eviction / ephemeral-storage pressure check.
        if json_str(j, &["status", "reason"]) == Some("Evicted") {
            let status_msg = json_str(j, &["status", "message"]).unwrap_or("");
            let lower = status_msg.to_ascii_lowercase();
            let (headline, mut actions) = if lower.contains("ephemeral-storage")
                || lower.contains("ephemeral local storage")
            {
                (
                    "Evicted — ephemeral-storage limit exceeded".to_owned(),
                    vec![
                        "Set explicit resources.limits.ephemeral-storage and check /tmp or log growth".to_owned(),
                        "Inspect writable layers / emptyDir volumes for unbounded files".to_owned(),
                    ],
                )
            } else if lower.contains("disk") {
                (
                    "Evicted — node DiskPressure".to_owned(),
                    vec!["Check node disk/inode usage and prune unused images or logs".to_owned()],
                )
            } else if lower.contains("memory") {
                (
                    "Evicted — node MemoryPressure".to_owned(),
                    vec![
                        "Set accurate memory requests/limits so QoS protects critical pods"
                            .to_owned(),
                    ],
                )
            } else {
                (
                    "Pod evicted by kubelet".to_owned(),
                    vec![
                        "Inspect node conditions (MemoryPressure, DiskPressure, PIDPressure)"
                            .to_owned(),
                    ],
                )
            };
            if json_str(j, &["status", "qosClass"]) == Some("BestEffort") {
                actions.push(
                    "QoS class is BestEffort — add CPU/memory requests to avoid being evicted first"
                        .to_owned(),
                );
            }
            return Some(PodTriageCard {
                cause: PodTriageCause::UnknownFailure,
                headline,
                explanation: if status_msg.is_empty() {
                    "Kubelet evicted this Pod due to node resource pressure.".to_owned()
                } else {
                    crate::ai_bundle::redact_bundle_text(status_msg)
                },
                exit_code: None,
                container_name: None,
                suggested_actions: actions,
            });
        }

        // 3c. Kubernetes 1.33-1.35 In-Place Pod Vertical Resize diagnostics (`F-20.5`).
        if let Some(card) = detect_pod_resize_triage(j) {
            return Some(card);
        }
    }

    // 4. Probe failure events
    if let Some(ev) = events.iter().find(|e| {
        let msg = e
            .summary_json
            .as_ref()
            .and_then(|j| json_str(j, &["message"]))
            .unwrap_or("");
        msg.contains("probe failed") || msg.contains("Unhealthy")
    }) {
        let msg = ev
            .summary_json
            .as_ref()
            .and_then(|j| json_str(j, &["message"]))
            .unwrap_or("Health probe reported failure");
        return Some(PodTriageCard {
            cause: PodTriageCause::ProbeFailure,
            headline: "Readiness/Liveness probe failing".to_owned(),
            explanation: msg.to_owned(),
            exit_code: None,
            container_name: None,
            suggested_actions: vec![
                "Verify probe path, port, and scheme match the running server".to_owned(),
                "Increase initialDelaySeconds or add a startupProbe for slow-booting services"
                    .to_owned(),
            ],
        });
    }

    // 5. Fallback from canonical status_phase when summary_json is thin
    match record.status_phase.as_str() {
        "CrashLoopBackOff" => Some(PodTriageCard {
            cause: PodTriageCause::CrashLoopBackOff,
            headline: format!(
                "CrashLoopBackOff ({} restarts)",
                record.restarts.unwrap_or(0)
            ),
            explanation: "Pod is repeatedly crashing and entering exponential backoff.".to_owned(),
            exit_code: None,
            container_name: None,
            suggested_actions: vec![
                "Open previous container logs (p) to inspect the crash reason".to_owned(),
            ],
        }),
        "OOMKilled" => Some(PodTriageCard {
            cause: PodTriageCause::OomKilled,
            headline: "OOMKilled — exit code 137".to_owned(),
            explanation: "Pod container was terminated due to exceeding its memory limit."
                .to_owned(),
            exit_code: Some(137),
            container_name: None,
            suggested_actions: vec![
                "Increase container memory limit or optimize application memory usage".to_owned(),
            ],
        }),
        "ImagePullBackOff" | "ErrImagePull" => Some(PodTriageCard {
            cause: PodTriageCause::ImagePullBackOff,
            headline: "ImagePullBackOff".to_owned(),
            explanation: "Kubernetes failed to pull one or more container images.".to_owned(),
            exit_code: None,
            container_name: None,
            suggested_actions: vec![
                "Check image name/tag and namespace imagePullSecrets".to_owned(),
            ],
        }),
        "CreateContainerConfigError" => Some(PodTriageCard {
            cause: PodTriageCause::CreateContainerConfigError,
            headline: "CreateContainerConfigError".to_owned(),
            explanation: "Missing or invalid ConfigMap/Secret reference prevented container start."
                .to_owned(),
            exit_code: None,
            container_name: None,
            suggested_actions: vec!["Verify referenced ConfigMaps and Secrets exist".to_owned()],
        }),
        "Pending" | "Unschedulable" if record.health != HealthLevel::Healthy => {
            Some(PodTriageCard {
                cause: PodTriageCause::Unschedulable,
                headline: "Pod is Pending".to_owned(),
                explanation: "Waiting for scheduler placement, image pull, or volume binding."
                    .to_owned(),
                exit_code: None,
                container_name: None,
                suggested_actions: vec![
                    "Inspect Pod events for Insufficient cpu/memory, taint, or PVC binding errors"
                        .to_owned(),
                ],
            })
        }
        "Failed" | "Error" | "Evicted" => Some(PodTriageCard {
            cause: PodTriageCause::UnknownFailure,
            headline: format!("Pod status: {}", record.status_phase),
            explanation: "Pod terminated abnormally.".to_owned(),
            exit_code: None,
            container_name: None,
            suggested_actions: vec![
                "Inspect container logs and cluster Events for failure details".to_owned(),
            ],
        }),
        _ => None,
    }
}

struct ExitCodeDiagnosis {
    label: &'static str,
    explanation: &'static str,
    action_hint: Option<&'static str>,
}

fn exit_code_diagnosis(code: Option<i32>) -> ExitCodeDiagnosis {
    match code {
        Some(137) => ExitCodeDiagnosis {
            label: "SIGKILL / OOMKilled",
            explanation: "Process was forcibly killed (SIGKILL), most commonly by the cgroup OOM killer.",
            action_hint: Some("Check memory limits vs peak RSS and inspect node OOM events"),
        },
        Some(139) => ExitCodeDiagnosis {
            label: "SIGSEGV / Segmentation Fault",
            explanation: "Process crashed due to an invalid memory access (segmentation fault).",
            action_hint: Some(
                "Check native library compatibility, CPU architecture, or core dumps",
            ),
        },
        Some(143) => ExitCodeDiagnosis {
            label: "SIGTERM",
            explanation: "Process received SIGTERM (graceful shutdown), often from a failing liveness probe, eviction, or rollout termination.",
            action_hint: Some("Check livenessProbe thresholds and SIGTERM handlers"),
        },
        Some(126) => ExitCodeDiagnosis {
            label: "Command Not Executable",
            explanation: "Entrypoint/command exists but lacks execute permission or has the wrong binary format.",
            action_hint: Some("Verify chmod +x on the entrypoint script and target OS/arch"),
        },
        Some(127) => ExitCodeDiagnosis {
            label: "Command Not Found",
            explanation: "Configured command or entrypoint binary could not be found inside the container image.",
            action_hint: Some("Verify spec.containers[].command/args and PATH inside the image"),
        },
        Some(1) => ExitCodeDiagnosis {
            label: "Application Error",
            explanation: "Process exited with generic status 1 (uncaught exception or configuration error).",
            action_hint: Some("Inspect previous container logs for the startup error message"),
        },
        Some(2) => ExitCodeDiagnosis {
            label: "Misuse / CLI Error",
            explanation: "Process exited with status 2 (invalid CLI flags or shell syntax error).",
            action_hint: Some("Check container args and environment variable expansion"),
        },
        _ => ExitCodeDiagnosis {
            label: "Abnormal Exit",
            explanation: "Container terminated unexpectedly before stabilizing.",
            action_hint: None,
        },
    }
}

fn classify_image_pull_error(msg: &str) -> &'static str {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("401")
        || lower.contains("403")
        || lower.contains("unauthorized")
        || lower.contains("authentication required")
        || lower.contains("access denied")
    {
        "Authentication / Registry Access Denied"
    } else if lower.contains("404")
        || lower.contains("not found")
        || lower.contains("manifest unknown")
    {
        "Image or Tag Not Found"
    } else if lower.contains("429")
        || lower.contains("toomanyrequests")
        || lower.contains("rate limit")
    {
        "Registry Rate Limit Exceeded"
    } else if lower.contains("timeout") || lower.contains("deadline exceeded") {
        "Network Timeout Reaching Registry"
    } else if lower.contains("invalid image") {
        "Invalid Image Reference Syntax"
    } else {
        "Pull Failure"
    }
}

fn classify_scheduling_error(msg: &str) -> &'static str {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("insufficient cpu") || lower.contains("insufficient memory") {
        "Insufficient Cluster Capacity"
    } else if lower.contains("untolerated taint") || lower.contains("had taint") {
        "Node Taint Not Tolerated"
    } else if lower.contains("affinity") || lower.contains("nodeselector") {
        "Node Selector / Affinity Mismatch"
    } else if lower.contains("persistentvolumeclaim") || lower.contains("unbound immediate") {
        "Unbound PersistentVolumeClaim"
    } else if lower.contains("topology spread") {
        "Topology Spread Constraint Unmet"
    } else {
        "Scheduling Constraints Unmet"
    }
}

fn scheduling_suggestions(msg: &str) -> Vec<String> {
    let lower = msg.to_ascii_lowercase();
    let mut suggestions = Vec::new();
    if lower.contains("insufficient cpu") || lower.contains("insufficient memory") {
        suggestions
            .push("Lower Pod resource requests or scale up the matching Node pool".to_owned());
    }
    if lower.contains("taint") {
        suggestions.push("Add a matching toleration or verify node cordon/taint status".to_owned());
    }
    if lower.contains("affinity") || lower.contains("nodeselector") {
        suggestions
            .push("Verify nodeSelector and nodeAffinity labels match available nodes".to_owned());
    }
    if lower.contains("persistentvolumeclaim") || lower.contains("unbound") {
        suggestions.push("Check PVC binding status and StorageClass provisioner health".to_owned());
    }
    if suggestions.is_empty() {
        suggestions.push("Inspect node allocatable capacity, taints, and Pod events".to_owned());
    }
    suggestions
}

/// Detects Kubernetes 1.33–1.35 in-place Pod vertical resize states (`status.resize` and
/// `PodResizePending` / `PodResizeInProgress` conditions) and emits an actionable triage card
/// (`F-20.5`).
fn detect_pod_resize_triage(pod_json: &Value) -> Option<PodTriageCard> {
    let mut resize_state: Option<String> = json_str(pod_json, &["status", "resize"])
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let mut condition_detail: Option<String> = None;

    if let Some(conds) = json_at(pod_json, &["status", "conditions"]).and_then(Value::as_array) {
        for cond in conds {
            let c_type = cond.get("type").and_then(Value::as_str).unwrap_or("");
            let c_status = cond.get("status").and_then(Value::as_str).unwrap_or("");
            if c_status != "True" {
                continue;
            }
            let c_reason = cond.get("reason").and_then(Value::as_str).unwrap_or("");
            let c_msg = cond.get("message").and_then(Value::as_str).unwrap_or("");

            if c_type == "PodResizePending" {
                let effective = if c_reason.eq_ignore_ascii_case("Infeasible") {
                    "Infeasible"
                } else if c_reason.eq_ignore_ascii_case("Deferred") {
                    "Deferred"
                } else {
                    resize_state.as_deref().unwrap_or("Deferred")
                };
                resize_state = Some(effective.to_owned());
                if !c_msg.is_empty() {
                    condition_detail = Some(c_msg.to_owned());
                }
            } else if c_type == "PodResizeInProgress" && resize_state.is_none() {
                resize_state = Some("InProgress".to_owned());
                if !c_msg.is_empty() {
                    condition_detail = Some(c_msg.to_owned());
                }
            }
        }
    }

    let state = resize_state?;
    match state.as_str() {
        "Infeasible" => Some(PodTriageCard {
            cause: PodTriageCause::Unschedulable,
            headline: "In-place Pod resize Infeasible".to_owned(),
            explanation: condition_detail.unwrap_or_else(|| {
                "Kubelet rejected the requested in-place vertical resize as infeasible on the current node (requested CPU/memory exceeds node capacity or QoS constraints).".to_owned()
            }),
            exit_code: None,
            container_name: None,
            suggested_actions: vec![
                "Lower target CPU/memory requests to fit within the node's allocatable capacity"
                    .to_owned(),
                "Check PodResizePending condition message and node allocatable resources"
                    .to_owned(),
                "Recreate the Pod so the scheduler can place it onto a larger node".to_owned(),
            ],
        }),
        "Deferred" => Some(PodTriageCard {
            cause: PodTriageCause::Unschedulable,
            headline: "In-place Pod resize Deferred".to_owned(),
            explanation: condition_detail.unwrap_or_else(|| {
                "In-place vertical resize is temporarily deferred because the node lacks free headroom right now; kubelet will retry automatically.".to_owned()
            }),
            exit_code: None,
            container_name: None,
            suggested_actions: vec![
                "Monitor node free CPU/memory until headroom becomes available".to_owned(),
                "Evict lower-priority Pods or reduce requested target if resize stays Deferred"
                    .to_owned(),
            ],
        }),
        "InProgress" => Some(PodTriageCard {
            cause: PodTriageCause::Healthy,
            headline: "In-place Pod resize InProgress".to_owned(),
            explanation: condition_detail.unwrap_or_else(|| {
                "Kubelet is actively applying the new container CPU/memory allocations in place."
                    .to_owned()
            }),
            exit_code: None,
            container_name: None,
            suggested_actions: vec![
                "Watch status.containerStatuses[].resources and PodResizeInProgress condition"
                    .to_owned(),
            ],
        }),
        "Proposed" => Some(PodTriageCard {
            cause: PodTriageCause::Healthy,
            headline: "In-place Pod resize Proposed".to_owned(),
            explanation: condition_detail.unwrap_or_else(|| {
                "API server recorded a proposed in-place resource resize awaiting kubelet admission."
                    .to_owned()
            }),
            exit_code: None,
            container_name: None,
            suggested_actions: vec![
                "Wait for kubelet to transition status.resize to InProgress or inspect node health"
                    .to_owned(),
            ],
        }),
        _ => None,
    }
}

fn format_term_msg_snippet(msg: &str) -> String {
    let trimmed = msg.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let redacted = crate::ai_bundle::redact_bundle_text(trimmed);
    let clipped: String = redacted.chars().take(200).collect();
    if redacted.chars().count() > 200 {
        format!(" Termination message: \"{clipped}…\"")
    } else {
        format!(" Termination message: \"{clipped}\"")
    }
}

fn append_pod_spec_advisories(card: &mut PodTriageCard, pod_json: &Value) {
    if json_str(pod_json, &["status", "qosClass"]) == Some("BestEffort") {
        card.suggested_actions.push(
            "QoS class is BestEffort (no CPU/memory requests) — first evicted under node pressure"
                .to_owned(),
        );
    }
    if let Some(cname) = card.container_name.as_deref()
        && let Some(containers) =
            json_at(pod_json, &["spec", "containers"]).and_then(Value::as_array)
        && let Some(c) = containers
            .iter()
            .find(|c| c.get("name").and_then(Value::as_str) == Some(cname))
    {
        if c.get("readinessProbe").is_none() && c.get("startupProbe").is_none() {
            card.suggested_actions.push(format!(
                "Container '{cname}' has no readinessProbe or startupProbe configured"
            ));
        }
        if json_str(c, &["resources", "limits", "ephemeral-storage"]).is_none()
            && json_str(c, &["resources", "requests", "ephemeral-storage"]).is_none()
        {
            // Keep advisory concise; only mention missing ephemeral-storage on pods with emptyDir volumes.
            if json_at(pod_json, &["spec", "volumes"])
                .and_then(Value::as_array)
                .is_some_and(|vols| vols.iter().any(|v| v.get("emptyDir").is_some()))
            {
                card.suggested_actions.push(format!(
                    "Container '{cname}' mounts emptyDir with no ephemeral-storage request/limit"
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::{ClusterId, ObjectKey, ResourceCategory, ResourceKindRef, ResourceUid};
    use serde_json::json;
    use std::sync::Arc;

    fn mk_pod(summary: Value) -> ResourceRecord {
        ResourceRecord {
            key: ObjectKey {
                cluster_id: ClusterId::new("c1"),
                kind: ResourceKindRef {
                    group: String::new(),
                    version: "v1".to_owned(),
                    kind: "Pod".to_owned(),
                    plural: "pods".to_owned(),
                    namespaced: true,
                    category: ResourceCategory::Custom,
                    short_names: Vec::new(),
                },
                namespace: Some("app".to_owned()),
                name: "web-0".to_owned(),
                uid: ResourceUid::new("pod-0"),
            },
            summary_json: Some(Arc::new(summary)),
            ..ResourceRecord::default()
        }
    }

    #[test]
    fn triage_surfaces_termination_message_qos_probes_and_ephemeral_eviction() {
        let crash = mk_pod(json!({
            "spec": {
                "volumes": [{ "name": "tmp", "emptyDir": {} }],
                "containers": [{ "name": "app", "image": "app:1" }]
            },
            "status": {
                "qosClass": "BestEffort",
                "containerStatuses": [{
                    "name": "app",
                    "ready": false,
                    "restartCount": 5,
                    "state": { "waiting": { "reason": "CrashLoopBackOff" } },
                    "lastState": { "terminated": { "exitCode": 1, "message": "panic: missing DATABASE_URL" } }
                }]
            }
        }));
        let card = triage_pod(&crash).unwrap();
        assert!(card.explanation.contains("panic: missing DATABASE_URL"));
        assert!(
            card.suggested_actions
                .iter()
                .any(|a| a.contains("BestEffort"))
        );
        assert!(
            card.suggested_actions
                .iter()
                .any(|a| a.contains("readinessProbe"))
        );
        assert!(
            card.suggested_actions
                .iter()
                .any(|a| a.contains("ephemeral-storage"))
        );

        let evicted = mk_pod(json!({
            "status": {
                "reason": "Evicted",
                "qosClass": "BestEffort",
                "message": "Pod ephemeral local storage usage exceeds the total limit of containers 500Mi."
            }
        }));
        let ev_card = triage_pod(&evicted).unwrap();
        assert!(ev_card.headline.contains("ephemeral-storage"));
        assert!(
            ev_card
                .suggested_actions
                .iter()
                .any(|a| a.contains("BestEffort"))
        );
    }

    #[test]
    fn triage_redacts_secrets_in_termination_and_eviction_messages() {
        let crash = mk_pod(json!({
            "status": {
                "containerStatuses": [{
                    "name": "app",
                    "ready": false,
                    "restartCount": 2,
                    "state": { "waiting": { "reason": "CrashLoopBackOff" } },
                    "lastState": { "terminated": {
                        "exitCode": 1,
                        "message": "auth failed: Bearer sk-live-secret-1234567890"
                    } }
                }]
            }
        }));
        let card = triage_pod(&crash).unwrap();
        assert!(!card.explanation.contains("sk-live-secret-1234567890"));
        assert!(
            card.explanation
                .contains(crate::ai_bundle::BUNDLE_REDACTED_MARKER)
        );

        let evicted = mk_pod(json!({
            "status": {
                "reason": "Evicted",
                "message": "evicted while dumping token=supersecretvalue123"
            }
        }));
        let ev_card = triage_pod(&evicted).unwrap();
        assert!(!ev_card.explanation.contains("supersecretvalue123"));
        assert!(
            ev_card
                .explanation
                .contains(crate::ai_bundle::BUNDLE_REDACTED_MARKER)
        );
    }
}

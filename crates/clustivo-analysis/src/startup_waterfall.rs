//! Pure-Rust Pod Startup Latency Waterfall Analyzer (`F-20.6`).
//!
//! Correlates `metadata.creationTimestamp`, `status.conditions` (`PodScheduled`, `Initialized`,
//! `ContainersReady`, `Ready`), container `startedAt`/`finishedAt` timestamps, and Kubernetes
//! Events (`Scheduled`, `SuccessfulAttachVolume`, `SuccessfulMountVolume`, `Pulling`, `Pulled`,
//! `Created`, `Started`, `Unhealthy`) into ordered startup phases and marks the single longest
//! non-trivial phase as `bottleneck = true`.

use std::collections::HashMap;

use clustivo_types::{ObjectKey, PodStartupPhase, PodStartupWaterfall};
use serde_json::Value;

use crate::helpers::{
    event_target_obj, extract_event_timestamp_ms as shared_event_timestamp_ms, json_at, json_str,
    parse_rfc3339_epoch_ms,
};

/// Computes an ordered Pod Startup Latency Waterfall breakdown from a Pod's JSON and its
/// correlated Kubernetes Event JSON objects (`F-20.6`).
#[must_use]
pub fn compute_pod_startup_waterfall(
    key: &ObjectKey,
    pod_json: &Value,
    events: &[Value],
) -> PodStartupWaterfall {
    let created_ms =
        json_str(pod_json, &["metadata", "creationTimestamp"]).and_then(parse_rfc3339_epoch_ms);
    let pod_start_ms =
        json_str(pod_json, &["status", "startTime"]).and_then(parse_rfc3339_epoch_ms);

    // Parse Pod status.conditions into (is_true, transition_epoch_ms, message).
    let mut cond_map: HashMap<&str, (bool, Option<i64>, String)> = HashMap::new();
    if let Some(conds) = json_at(pod_json, &["status", "conditions"]).and_then(Value::as_array) {
        for cond in conds {
            let Some(ty) = cond.get("type").and_then(Value::as_str) else {
                continue;
            };
            let is_true = cond
                .get("status")
                .and_then(Value::as_str)
                .is_some_and(|s| s.eq_ignore_ascii_case("True"));
            let ts = cond
                .get("lastTransitionTime")
                .and_then(Value::as_str)
                .and_then(parse_rfc3339_epoch_ms);
            let msg = cond
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            cond_map.insert(ty, (is_true, ts, msg));
        }
    }

    let is_ready = cond_map.get("Ready").is_some_and(|(ok, _, _)| *ok);
    let scheduled_cond_ms = cond_map
        .get("PodScheduled")
        .filter(|(ok, _, _)| *ok)
        .and_then(|(_, ts, _)| *ts);
    let initialized_cond_ms = cond_map
        .get("Initialized")
        .filter(|(ok, _, _)| *ok)
        .and_then(|(_, ts, _)| *ts);
    let containers_ready_ms = cond_map
        .get("ContainersReady")
        .filter(|(ok, _, _)| *ok)
        .and_then(|(_, ts, _)| *ts);
    let ready_cond_ms = cond_map
        .get("Ready")
        .filter(|(ok, _, _)| *ok)
        .and_then(|(_, ts, _)| *ts);

    // Extract relevant Event timestamps for this Pod.
    let pod_events = extract_pod_event_signals(key, events);

    // Extract init & main container timestamps.
    let (init_earliest_start, init_latest_finish, init_count) =
        extract_init_container_span(pod_json);
    let (main_earliest_start, main_latest_start, any_restarted) =
        extract_main_container_span(pod_json);

    // Determine anchor timeline start (Pod creationTimestamp or earliest observed event/status).
    let base_start_ms = created_ms
        .or(pod_start_ms)
        .or(pod_events.earliest_any)
        .or(scheduled_cond_ms)
        .or(main_earliest_start)
        .unwrap_or(0);

    let mut phases: Vec<PodStartupPhase> = Vec::new();
    let mut cursor_ms = base_start_ms;

    // 1. Scheduling
    let scheduled_end_ms = scheduled_cond_ms
        .or(pod_events.scheduled_ms)
        .or(pod_start_ms);
    if let Some(end_ms) = scheduled_end_ms {
        let dur = saturating_delta_ms(base_start_ms, end_ms);
        let node_note = json_str(pod_json, &["spec", "nodeName"])
            .map(|n| format!("Scheduled onto node {n}"))
            .or_else(|| pod_events.scheduled_detail.clone())
            .unwrap_or_else(|| "Pod scheduled to node".to_owned());
        phases.push(PodStartupPhase {
            phase_name: "Scheduling".to_owned(),
            start_epoch_ms: base_start_ms,
            duration_ms: dur,
            detail: node_note,
            bottleneck: false,
        });
        cursor_ms = cursor_ms.max(end_ms);
    } else if let Some((_, _, msg)) = cond_map.get("PodScheduled")
        && !msg.is_empty()
    {
        phases.push(PodStartupPhase {
            phase_name: "Scheduling".to_owned(),
            start_epoch_ms: base_start_ms,
            duration_ms: 0,
            detail: format!("Pending scheduling: {msg}"),
            bottleneck: false,
        });
    }

    // 2. VolumeAttach
    if let Some(vol_end) = pod_events.volume_end_ms {
        let vol_start = pod_events
            .volume_start_ms
            .map_or(cursor_ms, |vs| vs.max(base_start_ms).min(vol_end));
        let start = if vol_start < cursor_ms && pod_events.volume_start_ms.is_none() {
            cursor_ms
        } else {
            vol_start
        };
        let dur = saturating_delta_ms(start, vol_end);
        phases.push(PodStartupPhase {
            phase_name: "VolumeAttach".to_owned(),
            start_epoch_ms: start,
            duration_ms: dur,
            detail: pod_events
                .volume_detail
                .clone()
                .unwrap_or_else(|| "Attached and mounted Pod volumes".to_owned()),
            bottleneck: false,
        });
        cursor_ms = cursor_ms.max(vol_end);
    }

    // 3. ImagePull
    if let Some(pulled_ms) = pod_events.pulled_ms {
        let pull_start = pod_events
            .pulling_ms
            .unwrap_or(cursor_ms)
            .max(base_start_ms);
        let dur = saturating_delta_ms(pull_start, pulled_ms);
        phases.push(PodStartupPhase {
            phase_name: "ImagePull".to_owned(),
            start_epoch_ms: pull_start,
            duration_ms: dur,
            detail: pod_events
                .pull_detail
                .clone()
                .unwrap_or_else(|| "Pulled container image(s)".to_owned()),
            bottleneck: false,
        });
        cursor_ms = cursor_ms.max(pulled_ms);
    } else if let Some(pulling_ms) = pod_events.pulling_ms {
        phases.push(PodStartupPhase {
            phase_name: "ImagePull".to_owned(),
            start_epoch_ms: pulling_ms,
            duration_ms: 0,
            detail: pod_events
                .pull_detail
                .clone()
                .unwrap_or_else(|| "Image pull in progress".to_owned()),
            bottleneck: false,
        });
        cursor_ms = cursor_ms.max(pulling_ms);
    }

    // 4. InitContainers (only emitted when init containers exist or Initialized lags scheduling)
    let init_end_ms = init_latest_finish.or(initialized_cond_ms);
    let has_init_phase = init_count > 0
        || init_earliest_start.is_some()
        || initialized_cond_ms.is_some_and(|t| t > cursor_ms);
    if has_init_phase && let Some(end_ms) = init_end_ms {
        let start = init_earliest_start.unwrap_or(cursor_ms).max(base_start_ms);
        let dur = saturating_delta_ms(start, end_ms);
        let detail = if init_count > 0 {
            format!("{init_count} init container(s) completed")
        } else {
            "Pod Initialized condition satisfied".to_owned()
        };
        phases.push(PodStartupPhase {
            phase_name: "InitContainers".to_owned(),
            start_epoch_ms: start,
            duration_ms: dur,
            detail,
            bottleneck: false,
        });
        cursor_ms = cursor_ms.max(end_ms);
    }

    // 5. ContainerStart
    // When a container has restarted (`restartCount > 0`), prefer `lastState.terminated.startedAt`
    // or the earliest `Started`/`Pulled` event timestamps rather than the latest restart time.
    let container_start_end = if any_restarted {
        main_latest_start
            .or(pod_events.first_started_ms)
            .or(pod_events.pulled_ms)
            .or(pod_events.started_ms)
    } else {
        main_latest_start.or(pod_events.started_ms)
    };
    if let Some(end_ms) = container_start_end {
        let start = pod_events
            .created_ms
            .or(main_earliest_start.filter(|&s| s < end_ms))
            .unwrap_or(cursor_ms)
            .max(base_start_ms);
        let dur = saturating_delta_ms(start, end_ms);
        phases.push(PodStartupPhase {
            phase_name: "ContainerStart".to_owned(),
            start_epoch_ms: start,
            duration_ms: dur,
            detail: pod_events
                .started_detail
                .clone()
                .unwrap_or_else(|| "Created and started application container(s)".to_owned()),
            bottleneck: false,
        });
        cursor_ms = cursor_ms.max(end_ms);
    }

    // 6. ReadinessProbe
    let probe_end_ms = ready_cond_ms.or(containers_ready_ms);
    if let Some(end_ms) = probe_end_ms {
        let start = container_start_end.unwrap_or(cursor_ms).max(base_start_ms);
        let dur = saturating_delta_ms(start, end_ms);
        let detail = if let Some(ref fail_msg) = pod_events.unhealthy_detail {
            format!("Passed readiness after probe retries ({fail_msg})")
        } else {
            "Containers passed readiness checks".to_owned()
        };
        phases.push(PodStartupPhase {
            phase_name: "ReadinessProbe".to_owned(),
            start_epoch_ms: start,
            duration_ms: dur,
            detail,
            bottleneck: false,
        });
        cursor_ms = cursor_ms.max(end_ms);
    } else if let Some(ref fail_msg) = pod_events.unhealthy_detail {
        phases.push(PodStartupPhase {
            phase_name: "ReadinessProbe".to_owned(),
            start_epoch_ms: cursor_ms,
            duration_ms: 0,
            detail: format!("Readiness probe failing: {fail_msg}"),
            bottleneck: false,
        });
    }

    // 7. Ready milestone
    if is_ready {
        let ready_ts = ready_cond_ms.unwrap_or(cursor_ms);
        phases.push(PodStartupPhase {
            phase_name: "Ready".to_owned(),
            start_epoch_ms: ready_ts,
            duration_ms: 0,
            detail: "Pod reached Ready condition".to_owned(),
            bottleneck: false,
        });
        cursor_ms = cursor_ms.max(ready_ts);
    }

    // Flag the single longest non-trivial phase as `bottleneck = true`.
    let mut best_idx: Option<usize> = None;
    let mut best_dur = 0u64;
    for (idx, phase) in phases.iter().enumerate() {
        if phase.phase_name == "Ready" {
            continue;
        }
        if phase.duration_ms > best_dur {
            best_dur = phase.duration_ms;
            best_idx = Some(idx);
        }
    }
    if let Some(idx) = best_idx
        && let Some(phase) = phases.get_mut(idx)
    {
        phase.bottleneck = true;
    }

    let total_duration_ms = if cursor_ms > base_start_ms {
        saturating_delta_ms(base_start_ms, cursor_ms)
    } else {
        phases
            .iter()
            .fold(0u64, |acc, p| acc.saturating_add(p.duration_ms))
    };

    PodStartupWaterfall {
        key: key.clone(),
        total_duration_ms,
        is_ready,
        phases,
    }
}

#[derive(Default)]
struct PodEventSignals {
    earliest_any: Option<i64>,
    scheduled_ms: Option<i64>,
    scheduled_detail: Option<String>,
    volume_start_ms: Option<i64>,
    volume_end_ms: Option<i64>,
    volume_detail: Option<String>,
    pulling_ms: Option<i64>,
    pulled_ms: Option<i64>,
    pull_detail: Option<String>,
    created_ms: Option<i64>,
    first_started_ms: Option<i64>,
    started_ms: Option<i64>,
    started_detail: Option<String>,
    unhealthy_detail: Option<String>,
}

fn extract_pod_event_signals(key: &ObjectKey, events: &[Value]) -> PodEventSignals {
    let mut sig = PodEventSignals::default();

    for ev in events {
        if !ev.is_object() {
            continue;
        }
        if !event_matches_pod(key, ev) {
            continue;
        }
        let Some(ts) = extract_event_timestamp_ms(ev) else {
            continue;
        };
        sig.earliest_any = Some(sig.earliest_any.map_or(ts, |prev| prev.min(ts)));

        let reason = ev
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let message = ev
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();

        match reason {
            "Scheduled" => {
                sig.scheduled_ms = Some(sig.scheduled_ms.map_or(ts, |p| p.min(ts)));
                if !message.is_empty() && sig.scheduled_detail.is_none() {
                    sig.scheduled_detail = Some(message.to_owned());
                }
            }
            "AttachVolume" | "FailedAttachVolume" | "FailedMount" => {
                sig.volume_start_ms = Some(sig.volume_start_ms.map_or(ts, |p| p.min(ts)));
                sig.volume_end_ms = Some(sig.volume_end_ms.map_or(ts, |p| p.max(ts)));
                if !message.is_empty() {
                    sig.volume_detail = Some(message.to_owned());
                }
            }
            "SuccessfulAttachVolume" | "SuccessfulMountVolume" => {
                sig.volume_end_ms = Some(sig.volume_end_ms.map_or(ts, |p| p.max(ts)));
                if !message.is_empty() {
                    sig.volume_detail = Some(message.to_owned());
                }
            }
            "Pulling" => {
                sig.pulling_ms = Some(sig.pulling_ms.map_or(ts, |p| p.min(ts)));
                if !message.is_empty() && sig.pull_detail.is_none() {
                    sig.pull_detail = Some(message.to_owned());
                }
            }
            "Pulled" => {
                sig.pulled_ms = Some(sig.pulled_ms.map_or(ts, |p| p.max(ts)));
                if !message.is_empty() {
                    sig.pull_detail = Some(message.to_owned());
                }
            }
            "Created" => {
                sig.created_ms = Some(sig.created_ms.map_or(ts, |p| p.min(ts)));
            }
            "Started" => {
                sig.first_started_ms = Some(sig.first_started_ms.map_or(ts, |p| p.min(ts)));
                sig.started_ms = Some(sig.started_ms.map_or(ts, |p| p.max(ts)));
                if !message.is_empty() {
                    sig.started_detail = Some(message.to_owned());
                }
            }
            "Unhealthy" if !message.is_empty() => {
                sig.unhealthy_detail = Some(message.to_owned());
            }
            _ => {}
        }
    }

    sig
}

fn event_matches_pod(key: &ObjectKey, ev: &Value) -> bool {
    let Some(target) = event_target_obj(ev) else {
        // Never leak untargeted or foreign events into a Pod waterfall.
        return false;
    };
    if let Some(ev_uid) = target.get("uid").and_then(Value::as_str)
        && !ev_uid.is_empty()
        && !key.uid.as_str().is_empty()
    {
        return ev_uid == key.uid.as_str();
    }
    if let Some(ev_name) = target.get("name").and_then(Value::as_str)
        && !ev_name.is_empty()
    {
        if ev_name != key.name {
            return false;
        }
    } else {
        return false;
    }
    if let Some(ev_ns) = target.get("namespace").and_then(Value::as_str)
        && !ev_ns.is_empty()
        && let Some(ref pod_ns) = key.namespace
        && ev_ns != pod_ns
    {
        return false;
    }
    true
}

fn extract_event_timestamp_ms(ev: &Value) -> Option<i64> {
    shared_event_timestamp_ms(ev, false)
}

fn extract_init_container_span(pod_json: &Value) -> (Option<i64>, Option<i64>, usize) {
    let mut earliest_start: Option<i64> = None;
    let mut latest_finish: Option<i64> = None;
    let mut count = 0usize;

    // Identify native sidecars (`initContainers` with `restartPolicy: "Always"`) so we use
    // `startedAt` for them instead of expecting `terminated.finishedAt`.
    let mut sidecar_names: HashMap<&str, bool> = HashMap::new();
    if let Some(inits) = json_at(pod_json, &["spec", "initContainers"]).and_then(Value::as_array) {
        for c in inits {
            if let Some(name) = c.get("name").and_then(Value::as_str) {
                let is_sidecar = c
                    .get("restartPolicy")
                    .and_then(Value::as_str)
                    .is_some_and(|p| p.eq_ignore_ascii_case("Always"));
                sidecar_names.insert(name, is_sidecar);
            }
        }
    }

    if let Some(statuses) =
        json_at(pod_json, &["status", "initContainerStatuses"]).and_then(Value::as_array)
    {
        for cs in statuses {
            count += 1;
            let name = cs.get("name").and_then(Value::as_str).unwrap_or("");
            let is_sidecar = sidecar_names.get(name).copied().unwrap_or(false);

            let started = json_str(cs, &["state", "terminated", "startedAt"])
                .or_else(|| json_str(cs, &["state", "running", "startedAt"]))
                .and_then(parse_rfc3339_epoch_ms);
            let finished = if is_sidecar {
                started
            } else {
                json_str(cs, &["state", "terminated", "finishedAt"])
                    .and_then(parse_rfc3339_epoch_ms)
                    .or(started)
            };

            if let Some(s) = started {
                earliest_start = Some(earliest_start.map_or(s, |p| p.min(s)));
            }
            if let Some(f) = finished {
                latest_finish = Some(latest_finish.map_or(f, |p| p.max(f)));
            }
        }
    }

    (earliest_start, latest_finish, count)
}

fn extract_main_container_span(pod_json: &Value) -> (Option<i64>, Option<i64>, bool) {
    let mut earliest: Option<i64> = None;
    let mut latest: Option<i64> = None;
    let mut any_restarted = false;

    if let Some(statuses) =
        json_at(pod_json, &["status", "containerStatuses"]).and_then(Value::as_array)
    {
        for cs in statuses {
            let restart_count = cs.get("restartCount").and_then(Value::as_u64).unwrap_or(0);
            let started = if restart_count > 0 {
                any_restarted = true;
                // Prefer the prior terminated run's `startedAt` over the post-restart `running.startedAt`.
                json_str(cs, &["lastState", "terminated", "startedAt"])
                    .and_then(parse_rfc3339_epoch_ms)
            } else {
                json_str(cs, &["state", "running", "startedAt"])
                    .or_else(|| json_str(cs, &["state", "terminated", "startedAt"]))
                    .and_then(parse_rfc3339_epoch_ms)
            };
            if let Some(s) = started {
                earliest = Some(earliest.map_or(s, |p| p.min(s)));
                latest = Some(latest.map_or(s, |p| p.max(s)));
            }
        }
    }

    (earliest, latest, any_restarted)
}

fn saturating_delta_ms(start: i64, end: i64) -> u64 {
    if end <= start {
        0
    } else {
        u64::try_from(end.saturating_sub(start)).unwrap_or(u64::MAX)
    }
}

/// Namespace/cohort startup latency summary across a set of [`PodStartupWaterfall`]s.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StartupCohortStats {
    pub pod_count: usize,
    pub p50_total_ms: u64,
    pub p95_total_ms: u64,
    pub avg_image_pull_ms: u64,
    pub avg_init_ms: u64,
    pub avg_scheduling_ms: u64,
    pub slowest_phase_name: Option<String>,
}

/// Computes p50/p95 startup latency and phase-level bottleneck averages across `waterfalls`.
#[must_use]
pub fn compute_startup_cohort_stats(waterfalls: &[PodStartupWaterfall]) -> StartupCohortStats {
    if waterfalls.is_empty() {
        return StartupCohortStats::default();
    }
    let mut totals: Vec<u64> = waterfalls.iter().map(|w| w.total_duration_ms).collect();
    totals.sort_unstable();
    let pct = |p: usize| -> u64 {
        let idx = ((totals.len().saturating_sub(1)) * p) / 100;
        totals.get(idx).copied().unwrap_or(0)
    };
    let mut pull_sum = 0u64;
    let mut init_sum = 0u64;
    let mut sched_sum = 0u64;
    let mut phase_totals: std::collections::BTreeMap<String, u64> =
        std::collections::BTreeMap::new();
    for wf in waterfalls {
        for p in &wf.phases {
            let lower = p.phase_name.to_ascii_lowercase();
            if lower.contains("pull") || lower.contains("image") {
                pull_sum = pull_sum.saturating_add(p.duration_ms);
            } else if lower.contains("init") {
                init_sum = init_sum.saturating_add(p.duration_ms);
            } else if lower.contains("sched") || lower.contains("sandbox") {
                sched_sum = sched_sum.saturating_add(p.duration_ms);
            }
            *phase_totals.entry(p.phase_name.clone()).or_insert(0) += p.duration_ms;
        }
    }
    let n = waterfalls.len() as u64;
    let slowest_phase_name = phase_totals
        .into_iter()
        .max_by_key(|(_, total)| *total)
        .map(|(name, _)| name);
    StartupCohortStats {
        pod_count: waterfalls.len(),
        p50_total_ms: pct(50),
        p95_total_ms: pct(95),
        avg_image_pull_ms: pull_sum / n,
        avg_init_ms: init_sum / n,
        avg_scheduling_ms: sched_sum / n,
        slowest_phase_name,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::{ClusterId, ObjectKey, ResourceCategory, ResourceKindRef, ResourceUid};

    #[test]
    fn startup_cohort_stats_computes_percentiles_and_bottleneck_phase() {
        let mk_key = |name: &str| ObjectKey {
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
            name: name.to_owned(),
            uid: ResourceUid::new(name),
        };
        let mk_phase = |name: &str, dur: u64| PodStartupPhase {
            phase_name: name.to_owned(),
            start_epoch_ms: 0,
            duration_ms: dur,
            detail: String::new(),
            bottleneck: false,
        };
        let wfs = vec![
            PodStartupWaterfall {
                key: mk_key("p1"),
                total_duration_ms: 1_000,
                is_ready: true,
                phases: vec![mk_phase("Scheduling", 100), mk_phase("Image Pull", 800)],
            },
            PodStartupWaterfall {
                key: mk_key("p2"),
                total_duration_ms: 5_000,
                is_ready: true,
                phases: vec![mk_phase("Scheduling", 200), mk_phase("Image Pull", 4_200)],
            },
        ];
        let stats = compute_startup_cohort_stats(&wfs);
        assert_eq!(stats.pod_count, 2);
        assert_eq!(stats.avg_image_pull_ms, 2_500);
        assert_eq!(stats.avg_scheduling_ms, 150);
        assert_eq!(stats.slowest_phase_name.as_deref(), Some("Image Pull"));
    }
}

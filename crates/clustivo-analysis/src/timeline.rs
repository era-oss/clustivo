//! Change Timeline Correlator merging Kubernetes Events, workload rollout revisions,
//! Helm release revisions, and config updates into a collision-compacted chronological feed.

use clustivo_types::{ChangeTimelineEntry, ChangeTimelineKind, ClusterSnapshot, HealthLevel};

use crate::helpers::{json_str, parse_rfc3339_epoch_ms, resources_of_kind};

/// Compaction + correlation output item wrapping a [`ChangeTimelineEntry`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CorrelatedTimelineItem {
    pub entry: ChangeTimelineEntry,
    /// Number of merged occurrences inside the compaction window (`>= 1`).
    pub repeat_count: u32,
    /// ID of a preceding change (`Rollout`/`HelmRevision`/`ConfigChange`) correlated with this failure.
    pub correlated_change_id: Option<String>,
    pub correlation_note: Option<String>,
}

/// Builds a chronological, collision-compacted change timeline from a cluster snapshot.
#[must_use]
pub fn build_change_timeline(
    snapshot: &ClusterSnapshot,
    namespace: Option<&str>,
    compact_window_ms: i64,
) -> Vec<ChangeTimelineEntry> {
    let mut entries = Vec::new();

    // 1. Kubernetes Events
    for ev in resources_of_kind(snapshot, "Event") {
        if let Some(ns) = namespace
            && ev.key.namespace.as_deref() != Some(ns)
        {
            continue;
        }
        let j = ev.summary_json.as_ref();
        let ev_type = j.and_then(|v| json_str(v, &["type"])).unwrap_or("Normal");
        let reason = j.and_then(|v| json_str(v, &["reason"])).unwrap_or("Event");
        let message = j
            .and_then(|v| json_str(v, &["note"]).or_else(|| json_str(v, &["message"])))
            .unwrap_or(&ev.status_phase);
        let target_name = j
            .and_then(|v| {
                json_str(v, &["regarding", "name"])
                    .or_else(|| json_str(v, &["involvedObject", "name"]))
            })
            .unwrap_or(&ev.key.name)
            .to_owned();
        let ts = j
            .and_then(|v| {
                json_str(v, &["eventTime"])
                    .or_else(|| json_str(v, &["lastTimestamp"]))
                    .or_else(|| json_str(v, &["firstTimestamp"]))
            })
            .and_then(parse_rfc3339_epoch_ms)
            .unwrap_or(ev.created_at_epoch_ms);

        let health = if ev_type.eq_ignore_ascii_case("Warning") {
            HealthLevel::Warning
        } else {
            HealthLevel::Healthy
        };

        entries.push(ChangeTimelineEntry {
            id: format!("ev:{}", ev.key.uid),
            cluster_id: snapshot.cluster_id.clone(),
            namespace: ev.key.namespace.clone(),
            target_uid: Some(ev.key.uid.clone()),
            target_name,
            kind: ChangeTimelineKind::KubernetesEvent,
            timestamp_epoch_ms: ts,
            summary: format!("{reason}: {message}"),
            detail: Some(format!("Event type: {ev_type}")),
            health,
        });
    }

    // 2. Rollout revisions (ReplicaSets / ControllerRevisions / Deployments / StatefulSets)
    for kind in [
        "ReplicaSet",
        "ControllerRevision",
        "Deployment",
        "StatefulSet",
    ] {
        for rec in resources_of_kind(snapshot, kind) {
            if let Some(ns) = namespace
                && rec.key.namespace.as_deref() != Some(ns)
            {
                continue;
            }
            let rev = rec
                .annotations
                .get("deployment.kubernetes.io/revision")
                .cloned();
            let image_hint = extract_all_container_images(rec.summary_json.as_deref());

            let summary = match (&rev, &image_hint) {
                (Some(r), Some(img)) => format!("{kind} {} rollout rev {r} ({img})", rec.key.name),
                (Some(r), None) => format!("{kind} {} rollout rev {r}", rec.key.name),
                (None, Some(img)) => format!("{kind} {} updated ({img})", rec.key.name),
                (None, None) => format!("{kind} {} created/updated", rec.key.name),
            };

            entries.push(ChangeTimelineEntry {
                id: format!("roll:{}:{}", kind, rec.key.uid),
                cluster_id: snapshot.cluster_id.clone(),
                namespace: rec.key.namespace.clone(),
                target_uid: Some(rec.key.uid.clone()),
                target_name: rec.key.name.clone(),
                kind: ChangeTimelineKind::Rollout,
                timestamp_epoch_ms: rec.created_at_epoch_ms,
                summary,
                detail: image_hint,
                health: rec.health,
            });
        }
    }

    // 2b. GitOps controllers (Flux Kustomization / HelmRelease, Argo CD Application)
    for kind in ["Kustomization", "HelmRelease", "Application"] {
        for rec in resources_of_kind(snapshot, kind) {
            if let Some(ns) = namespace
                && rec.key.namespace.as_deref() != Some(ns)
            {
                continue;
            }
            let j = rec.summary_json.as_deref();
            let rev = j.and_then(|v| {
                json_str(v, &["status", "lastAppliedRevision"])
                    .or_else(|| json_str(v, &["status", "lastAttemptedRevision"]))
                    .or_else(|| json_str(v, &["status", "sync", "revision"]))
            });
            let sync_status = j.and_then(|v| json_str(v, &["status", "sync", "status"]));
            let suspended = j
                .and_then(|v| v.pointer("/spec/suspend"))
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let detail = match (rev, sync_status, suspended) {
                (Some(r), Some(s), true) => Some(format!("rev {r} · {s} · suspended")),
                (Some(r), Some(s), false) => Some(format!("rev {r} · {s}")),
                (Some(r), None, true) => Some(format!("rev {r} · suspended")),
                (Some(r), None, false) => Some(format!("rev {r}")),
                (None, Some(s), true) => Some(format!("{s} · suspended")),
                (None, Some(s), false) => Some(s.to_owned()),
                (None, None, true) => Some("suspended".to_owned()),
                (None, None, false) => None,
            };
            entries.push(ChangeTimelineEntry {
                id: format!("gitops:{}:{}", kind, rec.key.uid),
                cluster_id: snapshot.cluster_id.clone(),
                namespace: rec.key.namespace.clone(),
                target_uid: Some(rec.key.uid.clone()),
                target_name: rec.key.name.clone(),
                kind: ChangeTimelineKind::Rollout,
                timestamp_epoch_ms: rec.created_at_epoch_ms,
                summary: match rev {
                    Some(r) => format!("GitOps {kind} '{}' reconciled ({r})", rec.key.name),
                    None => format!("GitOps {kind} '{}' updated", rec.key.name),
                },
                detail,
                health: rec.health,
            });
        }
    }

    // 4b. Scaling, availability & network policy config changes
    for kind in [
        "HorizontalPodAutoscaler",
        "PodDisruptionBudget",
        "NetworkPolicy",
    ] {
        for rec in resources_of_kind(snapshot, kind) {
            if let Some(ns) = namespace
                && rec.key.namespace.as_deref() != Some(ns)
            {
                continue;
            }
            entries.push(ChangeTimelineEntry {
                id: format!("policy:{}:{}", kind, rec.key.uid),
                cluster_id: snapshot.cluster_id.clone(),
                namespace: rec.key.namespace.clone(),
                target_uid: Some(rec.key.uid.clone()),
                target_name: rec.key.name.clone(),
                kind: ChangeTimelineKind::ConfigChange,
                timestamp_epoch_ms: rec.created_at_epoch_ms,
                summary: format!("{kind} '{}' updated", rec.key.name),
                detail: None,
                health: rec.health,
            });
        }
    }

    // 4c. Node pressure / readiness condition transitions (cluster-scoped)
    if namespace.is_none() {
        for node in resources_of_kind(snapshot, "Node") {
            let Some(conds) = node
                .summary_json
                .as_deref()
                .and_then(|v| v.pointer("/status/conditions"))
                .and_then(serde_json::Value::as_array)
            else {
                continue;
            };
            for cond in conds {
                let ctype = cond
                    .get("type")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let status = cond
                    .get("status")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let degraded = (ctype == "Ready" && status != "True")
                    || (matches!(
                        ctype,
                        "DiskPressure" | "MemoryPressure" | "PIDPressure" | "NetworkUnavailable"
                    ) && status == "True");
                if !degraded {
                    continue;
                }
                let ts = cond
                    .get("lastTransitionTime")
                    .and_then(serde_json::Value::as_str)
                    .and_then(parse_rfc3339_epoch_ms)
                    .unwrap_or(node.created_at_epoch_ms);
                let msg = cond
                    .get("message")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                entries.push(ChangeTimelineEntry {
                    id: format!("node:{}:{ctype}", node.key.uid),
                    cluster_id: snapshot.cluster_id.clone(),
                    namespace: None,
                    target_uid: Some(node.key.uid.clone()),
                    target_name: node.key.name.clone(),
                    kind: ChangeTimelineKind::KubernetesEvent,
                    timestamp_epoch_ms: ts,
                    summary: format!("Node {} condition {ctype}={status}", node.key.name),
                    detail: (!msg.is_empty()).then(|| msg.to_owned()),
                    health: if ctype == "Ready" {
                        HealthLevel::Error
                    } else {
                        HealthLevel::Warning
                    },
                });
            }
        }
    }

    // 3. Helm release revisions (`sh.helm.release.v1.*` Secrets)
    for sec in resources_of_kind(snapshot, "Secret") {
        if let Some(ns) = namespace
            && sec.key.namespace.as_deref() != Some(ns)
        {
            continue;
        }
        if !sec.key.name.starts_with("sh.helm.release.v1.") {
            continue;
        }
        entries.push(ChangeTimelineEntry {
            id: format!("helm:{}", sec.key.uid),
            cluster_id: snapshot.cluster_id.clone(),
            namespace: sec.key.namespace.clone(),
            target_uid: Some(sec.key.uid.clone()),
            target_name: sec.key.name.clone(),
            kind: ChangeTimelineKind::HelmRevision,
            timestamp_epoch_ms: sec.created_at_epoch_ms,
            summary: format!("Helm release update: {}", sec.key.name),
            detail: None,
            health: sec.health,
        });
    }

    // 4. ConfigMap changes
    for cm in resources_of_kind(snapshot, "ConfigMap") {
        if let Some(ns) = namespace
            && cm.key.namespace.as_deref() != Some(ns)
        {
            continue;
        }
        if cm.key.name == "kube-root-ca.crt" {
            continue;
        }
        entries.push(ChangeTimelineEntry {
            id: format!("cfg:{}", cm.key.uid),
            cluster_id: snapshot.cluster_id.clone(),
            namespace: cm.key.namespace.clone(),
            target_uid: Some(cm.key.uid.clone()),
            target_name: cm.key.name.clone(),
            kind: ChangeTimelineKind::ConfigChange,
            timestamp_epoch_ms: cm.created_at_epoch_ms,
            summary: format!("ConfigMap '{}' updated", cm.key.name),
            detail: None,
            health: HealthLevel::Healthy,
        });
    }

    entries.sort_by(|a, b| {
        a.timestamp_epoch_ms
            .cmp(&b.timestamp_epoch_ms)
            .then_with(|| a.id.cmp(&b.id))
    });

    if compact_window_ms > 0 {
        compact_sorted_timeline_entries(entries, compact_window_ms)
    } else {
        entries
    }
}

/// Collapses duplicate consecutive entries targeting the same `(namespace, target_name, summary)`
/// within `window_ms` into a single entry with repeat count appended.
#[must_use]
pub fn compact_timeline_entries(
    mut entries: Vec<ChangeTimelineEntry>,
    window_ms: i64,
) -> Vec<ChangeTimelineEntry> {
    if entries.is_empty() {
        return entries;
    }
    entries.sort_by(|a, b| {
        a.timestamp_epoch_ms
            .cmp(&b.timestamp_epoch_ms)
            .then_with(|| a.id.cmp(&b.id))
    });
    compact_sorted_timeline_entries(entries, window_ms)
}

fn compact_sorted_timeline_entries(
    entries: Vec<ChangeTimelineEntry>,
    window_ms: i64,
) -> Vec<ChangeTimelineEntry> {
    if entries.is_empty() {
        return entries;
    }

    let mut compacted: Vec<(ChangeTimelineEntry, u32)> = Vec::new();
    for entry in entries {
        let should_merge = compacted.last().is_some_and(|(prev, _)| {
            prev.namespace == entry.namespace
                && prev.target_name == entry.target_name
                && prev.kind == entry.kind
                && prev.summary == entry.summary
                && window_ms >= 0
                && entry.timestamp_epoch_ms.abs_diff(prev.timestamp_epoch_ms) <= window_ms as u64
        });
        if should_merge {
            if let Some((prev, count)) = compacted.last_mut() {
                *count += 1;
                prev.timestamp_epoch_ms = entry.timestamp_epoch_ms;
            }
        } else {
            compacted.push((entry, 1));
        }
    }

    compacted
        .into_iter()
        .map(|(mut entry, count)| {
            if count > 1 {
                entry.summary = format!("{} (x{count})", entry.summary);
                entry.detail = Some(match entry.detail {
                    Some(d) => format!("{d} · compacted {count} occurrences"),
                    None => format!("compacted {count} occurrences"),
                });
            }
            entry
        })
        .collect()
}

/// Correlates failure events (`Warning`/`Error`) with recent `Rollout`, `HelmRevision`, or
/// `ConfigChange` entries in the same namespace within `correlation_window_ms`.
#[must_use]
pub fn correlate_timeline(
    entries: &[ChangeTimelineEntry],
    compact_window_ms: i64,
    correlation_window_ms: i64,
) -> Vec<CorrelatedTimelineItem> {
    let mut sorted = entries.to_vec();
    sorted.sort_by(|a, b| {
        a.timestamp_epoch_ms
            .cmp(&b.timestamp_epoch_ms)
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut items: Vec<CorrelatedTimelineItem> = Vec::new();
    for entry in sorted {
        let merged = items.last().is_some_and(|prev| {
            prev.entry.namespace == entry.namespace
                && prev.entry.target_name == entry.target_name
                && prev.entry.kind == entry.kind
                && prev.entry.summary == entry.summary
                && compact_window_ms >= 0
                && entry
                    .timestamp_epoch_ms
                    .abs_diff(prev.entry.timestamp_epoch_ms)
                    <= compact_window_ms as u64
        });
        if merged {
            if let Some(prev) = items.last_mut() {
                prev.repeat_count += 1;
                prev.entry.timestamp_epoch_ms = entry.timestamp_epoch_ms;
            }
            continue;
        }

        let mut correlated_change_id = None;
        let mut correlation_note = None;

        if matches!(entry.health, HealthLevel::Warning | HealthLevel::Error)
            && correlation_window_ms >= 0
        {
            let corr_window_u64 = correlation_window_ms as u64;
            // Find the most recent change in the same namespace preceding this failure inside window.
            for prev in items.iter().rev() {
                if entry.timestamp_epoch_ms < prev.entry.timestamp_epoch_ms {
                    continue;
                }
                let delta = entry
                    .timestamp_epoch_ms
                    .abs_diff(prev.entry.timestamp_epoch_ms);
                if delta > corr_window_u64 {
                    break;
                }
                if prev.entry.namespace == entry.namespace
                    && matches!(
                        prev.entry.kind,
                        ChangeTimelineKind::Rollout
                            | ChangeTimelineKind::HelmRevision
                            | ChangeTimelineKind::ConfigChange
                    )
                {
                    correlated_change_id = Some(prev.entry.id.clone());
                    let secs = delta / 1_000;
                    correlation_note =
                        Some(format!("Occurred {secs}s after {}", prev.entry.summary));
                    break;
                }
            }
        }

        items.push(CorrelatedTimelineItem {
            entry,
            repeat_count: 1,
            correlated_change_id,
            correlation_note,
        });
    }

    items
}

fn extract_all_container_images(json: Option<&serde_json::Value>) -> Option<String> {
    let j = json?;
    let mut images = Vec::new();
    for field in ["initContainers", "containers"] {
        if let Some(arr) = j
            .pointer(&format!("/spec/template/spec/{field}"))
            .and_then(serde_json::Value::as_array)
        {
            for c in arr {
                if let Some(img) = c.get("image").and_then(serde_json::Value::as_str)
                    && !img.is_empty()
                {
                    images.push(img);
                }
            }
        }
    }
    if images.is_empty() {
        return None;
    }
    if images.len() <= 3 {
        Some(images.join(", "))
    } else {
        Some(format!(
            "{}, +{} more",
            images[..3].join(", "),
            images.len() - 3
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use clustivo_types::{
        ClusterId, ObjectKey, ResourceCategory, ResourceKindRef, ResourceRecord, ResourceUid,
    };
    use serde_json::json;

    fn mk(
        group: &str,
        version: &str,
        kind: &str,
        ns: Option<&str>,
        name: &str,
        ts: i64,
        json: serde_json::Value,
    ) -> ResourceRecord {
        ResourceRecord {
            key: ObjectKey {
                cluster_id: ClusterId::new("c1"),
                kind: ResourceKindRef {
                    group: group.to_owned(),
                    version: version.to_owned(),
                    kind: kind.to_owned(),
                    plural: format!("{}s", kind.to_ascii_lowercase()),
                    namespaced: ns.is_some(),
                    category: ResourceCategory::Custom,
                    short_names: Vec::new(),
                },
                namespace: ns.map(str::to_owned),
                name: name.to_owned(),
                uid: ResourceUid::new(format!("{kind}-{name}")),
            },
            created_at_epoch_ms: ts,
            summary_json: Some(Arc::new(json)),
            ..ResourceRecord::default()
        }
    }

    #[test]
    fn timeline_includes_gitops_statefulset_multi_container_and_node_conditions() {
        let mut snap = ClusterSnapshot {
            cluster_id: ClusterId::new("c1"),
            ..ClusterSnapshot::default()
        };
        let sts = mk(
            "apps",
            "v1",
            "StatefulSet",
            Some("app"),
            "db",
            1000,
            json!({
                "spec": { "template": { "spec": {
                    "initContainers": [{ "image": "init:v1" }],
                    "containers": [{ "image": "db:16" }, { "image": "exporter:2" }]
                } } }
            }),
        );
        let ks = mk(
            "kustomize.toolkit.fluxcd.io",
            "v1",
            "Kustomization",
            Some("flux-system"),
            "apps",
            2000,
            json!({ "status": { "lastAppliedRevision": "main@sha1:abc" }, "spec": { "suspend": true } }),
        );
        let np = mk(
            "networking.k8s.io",
            "v1",
            "NetworkPolicy",
            Some("app"),
            "deny",
            2500,
            json!({}),
        );
        let node = mk(
            "",
            "v1",
            "Node",
            None,
            "worker-1",
            3000,
            json!({ "status": { "conditions": [{
                "type": "MemoryPressure",
                "status": "True",
                "lastTransitionTime": "2024-01-01T00:00:00Z",
                "message": "kubelet has insufficient memory"
            }] } }),
        );
        for rec in [sts, ks, np, node] {
            let key = rec.key.kind.canonical_key();
            snap.kind_records_mut(key).push(rec);
        }

        let entries = build_change_timeline(&snap, None, 0);
        assert!(
            entries
                .iter()
                .any(|e| e.summary.contains("init:v1, db:16, exporter:2"))
        );
        assert!(
            entries
                .iter()
                .any(|e| e.summary.contains("GitOps Kustomization")
                    && e.detail.as_deref().is_some_and(|d| d.contains("suspended")))
        );
        assert!(
            entries
                .iter()
                .any(|e| e.summary.contains("NetworkPolicy 'deny'"))
        );
        assert!(
            entries
                .iter()
                .any(|e| e.summary.contains("MemoryPressure=True")
                    && e.health == HealthLevel::Warning)
        );
    }
}

//! Pure-Rust Correlated Incidents Rollup Engine (`F-20.6`).
//!
//! Clusters Kubernetes Warning events, firing Prometheus alerts, and unhealthy workloads within
//! a 10-minute correlation window along [`TopologyGraph`] owner/service/node edges, selecting the
//! highest-indegree / earliest failing resource as `root_candidate`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use clustivo_types::{
    ClusterId, ClusterSnapshot, CorrelatedIncident, HealthLevel, ObjectKey, PrometheusAlert,
    PrometheusAlertState, ResourceCategory, ResourceKindRef, ResourceRecord, ResourceUid,
    TopologyGraph, TopologyRelationKind,
};
use serde_json::Value;

use crate::helpers::{
    all_resources, event_target_obj, extract_event_timestamp_ms as shared_event_timestamp_ms,
    json_str, owner_ref_tuples, parse_rfc3339_epoch_ms, resources_of_kind,
};

/// Correlation time window for clustering related failure signals (10 minutes).
pub const INCIDENT_CORRELATION_WINDOW_MS: i64 = 10 * 60 * 1_000;

#[derive(Clone, Debug)]
struct ResourceSignal {
    key: ObjectKey,
    first_seen_ms: i64,
    last_seen_ms: i64,
    severity: HealthLevel,
    alert_names: BTreeSet<String>,
    warning_event_count: usize,
    reasons: BTreeSet<String>,
}

/// Clusters warning events, firing Prometheus alerts, and unhealthy workloads within a 10-minute
/// window along [`TopologyGraph`] owner/service/node edges into ranked [`CorrelatedIncident`]s
/// (`F-20.6`).
#[must_use]
pub fn build_correlated_incidents(
    snapshot: &ClusterSnapshot,
    topology: &TopologyGraph,
    alerts: &[PrometheusAlert],
    events: &[Value],
    now_ms: i64,
) -> Vec<CorrelatedIncident> {
    let window_start = now_ms.saturating_sub(INCIDENT_CORRELATION_WINDOW_MS);
    let window_end = now_ms.saturating_add(60_000);

    // Index snapshot resources for resolution and correlation.
    let mut by_canon: HashMap<String, &ResourceRecord> = HashMap::new();
    let mut by_uid: HashMap<&str, &ResourceRecord> = HashMap::new();
    let mut by_kind_ns_name: HashMap<(String, Option<String>, String), &ResourceRecord> =
        HashMap::new();
    let mut by_ns_name: HashMap<(String, String), &ResourceRecord> = HashMap::new();
    let mut nodes_by_name: HashMap<&str, &ResourceRecord> = HashMap::new();

    for rec in all_resources(snapshot) {
        if rec.key.kind.kind == "Event" {
            continue;
        }
        let ck = canon_key(&rec.key);
        by_canon.insert(ck, rec);
        if !rec.key.uid.as_str().is_empty() {
            by_uid.insert(rec.key.uid.as_str(), rec);
        }
        by_kind_ns_name.insert(
            (
                rec.key.kind.kind.to_ascii_lowercase(),
                rec.key.namespace.clone(),
                rec.key.name.clone(),
            ),
            rec,
        );
        if let Some(ref ns) = rec.key.namespace {
            by_ns_name
                .entry((ns.clone(), rec.key.name.clone()))
                .or_insert(rec);
        }
        if rec.key.kind.kind == "Node" {
            nodes_by_name.insert(rec.key.name.as_str(), rec);
        }
    }

    let mut signals: BTreeMap<String, ResourceSignal> = BTreeMap::new();
    let mut timeline_by_ns: BTreeMap<Option<String>, Vec<clustivo_types::ChangeTimelineEntry>> =
        BTreeMap::new();

    // 1. Collect unhealthy workloads, Pods, and Nodes from `snapshot`.
    for rec in all_resources(snapshot) {
        if rec.key.kind.kind == "Event" {
            continue;
        }
        if !matches!(
            rec.health,
            HealthLevel::Error | HealthLevel::Warning | HealthLevel::Pending
        ) {
            continue;
        }
        let ts = if rec.created_at_epoch_ms >= window_start && rec.created_at_epoch_ms <= window_end
        {
            rec.created_at_epoch_ms
        } else {
            now_ms
        };
        let ck = canon_key(&rec.key);
        let entry = signals.entry(ck).or_insert_with(|| ResourceSignal {
            key: rec.key.clone(),
            first_seen_ms: ts,
            last_seen_ms: ts,
            severity: rec.health,
            alert_names: BTreeSet::new(),
            warning_event_count: 0,
            reasons: BTreeSet::new(),
        });
        entry.severity = worse_health(entry.severity, rec.health);
        if !rec.status_phase.is_empty() {
            entry.reasons.insert(rec.status_phase.clone());
        }
    }

    // 2. Collect Warning Events within the 10-minute window (falling back to snapshot Events if
    // caller passed an empty slice).
    let fallback_event_refs: Vec<&Value> = if events.is_empty() {
        resources_of_kind(snapshot, "Event")
            .into_iter()
            .filter_map(|r| r.summary_json.as_deref())
            .collect()
    } else {
        Vec::new()
    };
    let event_iter: Box<dyn Iterator<Item = &Value>> = if events.is_empty() {
        Box::new(fallback_event_refs.into_iter())
    } else {
        Box::new(events.iter())
    };

    for ev in event_iter {
        if !ev.is_object() {
            continue;
        }
        let ev_type = ev.get("type").and_then(Value::as_str).unwrap_or("Normal");
        if !ev_type.eq_ignore_ascii_case("Warning") {
            continue;
        }
        let ts = extract_event_ts_ms(ev).unwrap_or(now_ms);
        if ts < window_start || ts > window_end {
            continue;
        }

        let count = ev
            .pointer("/series/count")
            .filter(|v| !v.is_null())
            .or_else(|| ev.get("count"))
            .and_then(Value::as_u64)
            .and_then(|c| usize::try_from(c).ok())
            .filter(|&c| c > 0)
            .unwrap_or(1);
        let reason = ev
            .get("reason")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("Warning");

        let obj_key = resolve_event_target(&snapshot.cluster_id, ev, &by_uid, &by_kind_ns_name);
        let ck = canon_key(&obj_key);
        let entry = signals.entry(ck).or_insert_with(|| ResourceSignal {
            key: obj_key,
            first_seen_ms: ts,
            last_seen_ms: ts,
            severity: HealthLevel::Warning,
            alert_names: BTreeSet::new(),
            warning_event_count: 0,
            reasons: BTreeSet::new(),
        });
        entry.first_seen_ms = entry.first_seen_ms.min(ts);
        entry.last_seen_ms = entry.last_seen_ms.max(ts);
        entry.warning_event_count = entry.warning_event_count.saturating_add(count);
        entry.reasons.insert(reason.to_owned());
        if entry.warning_event_count >= 3 {
            entry.severity = worse_health(entry.severity, HealthLevel::Error);
        }
    }

    // 3. Collect firing/pending Prometheus alerts within the window.
    for alert in alerts {
        if alert.state == PrometheusAlertState::Inactive {
            continue;
        }
        let ts = alert
            .active_at
            .as_deref()
            .and_then(parse_rfc3339_epoch_ms)
            .unwrap_or(now_ms);
        // Firing alerts active now are always included; if active_at is older than 10m but still
        // firing, clamp last_seen to now_ms while preserving first_seen.
        let effective_ts = if ts > window_end { now_ms } else { ts };

        let obj_key = resolve_alert_target(
            &snapshot.cluster_id,
            alert,
            &by_kind_ns_name,
            &by_ns_name,
            &nodes_by_name,
        );
        let alert_sev = if alert.severity.eq_ignore_ascii_case("critical")
            || alert.severity.eq_ignore_ascii_case("error")
        {
            HealthLevel::Error
        } else {
            HealthLevel::Warning
        };

        let ck = canon_key(&obj_key);
        let entry = signals.entry(ck).or_insert_with(|| ResourceSignal {
            key: obj_key,
            first_seen_ms: effective_ts,
            last_seen_ms: now_ms.max(effective_ts),
            severity: alert_sev,
            alert_names: BTreeSet::new(),
            warning_event_count: 0,
            reasons: BTreeSet::new(),
        });
        entry.first_seen_ms = entry.first_seen_ms.min(effective_ts);
        entry.last_seen_ms = entry.last_seen_ms.max(now_ms);
        entry.severity = worse_health(entry.severity, alert_sev);
        entry.alert_names.insert(alert.name.clone());
    }

    if signals.is_empty() {
        return Vec::new();
    }

    // 4. Build deduplicated undirected correlation graph and directed indegree counts from
    // TopologyGraph + snapshot owner/node edges.
    let mut undirected: HashMap<String, HashSet<String>> = HashMap::new();
    let mut directed_edges: HashSet<(String, String)> = HashSet::new();
    let mut topo_id_to_canon: HashMap<&str, String> = HashMap::new();

    for node in &topology.nodes {
        topo_id_to_canon.insert(node.id.as_str(), canon_key(&node.key));
    }
    for edge in &topology.edges {
        if let (Some(from_c), Some(to_c)) = (
            topo_id_to_canon.get(edge.from.as_str()),
            topo_id_to_canon.get(edge.to.as_str()),
        ) {
            if from_c == to_c {
                continue;
            }
            link_undirected(&mut undirected, from_c, to_c);
            // Normalize edge polarity consistently to `child/dependent -> dependency/owner/node`
            // so root Nodes, Deployments, Services, and PVCs accumulate indegree instead of leaf Pods.
            match edge.relation {
                TopologyRelationKind::Owner
                | TopologyRelationKind::Selector
                | TopologyRelationKind::NetPol
                | TopologyRelationKind::Bridged => {
                    directed_edges.insert((to_c.clone(), from_c.clone()));
                }
                TopologyRelationKind::Mount
                | TopologyRelationKind::Rbac
                | TopologyRelationKind::Route => {
                    directed_edges.insert((from_c.clone(), to_c.clone()));
                }
            }
        }
    }

    // Augment with deduplicated ownerReferences and Pod -> Node edges from snapshot so incidents
    // correlate across Deployment -> ReplicaSet -> Pod -> Node even if ReplicaSets or Nodes are hidden.
    for rec in all_resources(snapshot) {
        if rec.key.kind.kind == "Event" {
            continue;
        }
        let rec_c = canon_key(&rec.key);
        let mut seen_owners: HashSet<&str> = HashSet::new();
        for uid in &rec.owner_uids {
            seen_owners.insert(uid.as_str());
        }
        for (uid, _, _) in owner_ref_tuples(rec) {
            if let Some(owner) = by_uid.get(uid.as_str()) {
                let owner_c = canon_key(&owner.key);
                link_undirected(&mut undirected, &owner_c, &rec_c);
                directed_edges.insert((rec_c.clone(), owner_c));
            }
        }
        for uid in seen_owners {
            if let Some(owner) = by_uid.get(uid) {
                let owner_c = canon_key(&owner.key);
                link_undirected(&mut undirected, &owner_c, &rec_c);
                directed_edges.insert((rec_c.clone(), owner_c));
            }
        }
        if rec.key.kind.kind == "Pod"
            && let Some(ref node_name) = rec.node_name
            && let Some(node_rec) = nodes_by_name.get(node_name.as_str())
        {
            let node_c = canon_key(&node_rec.key);
            link_undirected(&mut undirected, &node_c, &rec_c);
            directed_edges.insert((rec_c.clone(), node_c));
        }
    }

    let mut indegree: HashMap<String, usize> = HashMap::new();
    for (_, target) in &directed_edges {
        *indegree.entry(target.clone()).or_insert(0) += 1;
    }

    // 5. Find connected components over signaled nodes (allowing traversal through up to 2
    // intermediate healthy bridge nodes like ReplicaSet/Service so Deployment <-> Pod or
    // Service <-> Pod failures cluster into one incident).
    let signal_keys: Vec<String> = signals.keys().cloned().collect();
    let mut visited_signals: HashSet<String> = HashSet::new();
    let mut incidents: Vec<CorrelatedIncident> = Vec::new();
    let mut used_ids: HashSet<String> = HashSet::new();

    for start_ck in &signal_keys {
        if visited_signals.contains(start_ck) {
            continue;
        }

        let mut component: Vec<String> = Vec::new();
        let mut queue: VecDeque<String> = VecDeque::new();
        visited_signals.insert(start_ck.clone());
        queue.push_back(start_ck.clone());

        while let Some(curr) = queue.pop_front() {
            component.push(curr.clone());
            let Some(curr_sig) = signals.get(&curr) else {
                continue;
            };

            // BFS up to 2 hops in the topology graph to find neighboring signaled nodes.
            // Track expanded bridge nodes globally per component to avoid `O(sum(deg^2))`
            // re-traversal of high-degree hubs (Nodes/Services).
            let mut expanded_bridges: HashSet<&str> = HashSet::new();
            let mut hop_queue: VecDeque<(&str, u8)> = VecDeque::new();
            let mut hop_seen: HashSet<&str> = HashSet::new();
            hop_seen.insert(curr.as_str());
            hop_queue.push_back((curr.as_str(), 0));

            while let Some((node, depth)) = hop_queue.pop_front() {
                if depth >= 2 {
                    continue;
                }
                let Some(neighbors) = undirected.get(node) else {
                    continue;
                };
                for nb in neighbors {
                    let nb_s = nb.as_str();
                    if !hop_seen.insert(nb_s) {
                        continue;
                    }
                    if let Some(nb_sig) = signals.get(nb_s) {
                        if signals_within_window(curr_sig, nb_sig)
                            && visited_signals.insert(nb.clone())
                        {
                            queue.push_back(nb.clone());
                        }
                    } else if depth + 1 < 2 && expanded_bridges.insert(nb_s) {
                        hop_queue.push_back((nb_s, depth + 1));
                    }
                }
            }
        }

        // Build CorrelatedIncident for this connected component.
        let mut first_seen = i64::MAX;
        let mut last_seen = i64::MIN;
        let mut severity = HealthLevel::Warning;
        let mut alert_names: BTreeSet<String> = BTreeSet::new();
        let mut warning_event_count = 0usize;
        let mut reasons: BTreeSet<String> = BTreeSet::new();

        for ck in &component {
            if let Some(sig) = signals.get(ck) {
                first_seen = first_seen.min(sig.first_seen_ms);
                last_seen = last_seen.max(sig.last_seen_ms);
                severity = worse_health(severity, sig.severity);
                alert_names.extend(sig.alert_names.iter().cloned());
                warning_event_count = warning_event_count.saturating_add(sig.warning_event_count);
                reasons.extend(sig.reasons.iter().cloned());
            }
        }
        if first_seen == i64::MAX {
            first_seen = now_ms;
        }
        if last_seen == i64::MIN {
            last_seen = now_ms;
        }

        // Choose root_candidate: highest indegree in topology/correlation graph, then earliest
        // failing timestamp, then infrastructure/controller kind priority, then lexical key.
        let root_ck = component
            .iter()
            .max_by(|a, b| {
                let in_a = indegree.get(*a).copied().unwrap_or(0);
                let in_b = indegree.get(*b).copied().unwrap_or(0);
                let ts_a = signals.get(*a).map_or(i64::MAX, |s| s.first_seen_ms);
                let ts_b = signals.get(*b).map_or(i64::MAX, |s| s.first_seen_ms);
                let kind_a = signals
                    .get(*a)
                    .map_or(0, |s| root_kind_priority(&s.key.kind.kind));
                let kind_b = signals
                    .get(*b)
                    .map_or(0, |s| root_kind_priority(&s.key.kind.kind));
                in_a.cmp(&in_b)
                    .then_with(|| ts_b.cmp(&ts_a)) // earlier timestamp wins
                    .then_with(|| kind_a.cmp(&kind_b))
                    .then_with(|| b.cmp(a))
            })
            .cloned();

        let root_candidate = root_ck
            .as_deref()
            .and_then(|ck| signals.get(ck))
            .map(|s| s.key.clone());

        let mut affected_resources: Vec<ObjectKey> = component
            .iter()
            .filter_map(|ck| signals.get(ck).map(|s| s.key.clone()))
            .collect();
        affected_resources.sort_by(|a, b| {
            a.kind
                .kind
                .cmp(&b.kind.kind)
                .then_with(|| {
                    a.namespace
                        .as_deref()
                        .unwrap_or("_cluster")
                        .cmp(b.namespace.as_deref().unwrap_or("_cluster"))
                })
                .then_with(|| a.name.cmp(&b.name))
        });

        let alert_vec: Vec<String> = alert_names.into_iter().collect();
        let reason_vec: Vec<String> = reasons.into_iter().collect();

        let base_id = match &root_candidate {
            Some(rc) => format!(
                "inc:{}:{}:{}",
                rc.namespace.as_deref().unwrap_or("_cluster"),
                rc.kind.kind.to_ascii_lowercase(),
                rc.name
            ),
            None => format!("inc:cluster:{}", incidents.len() + 1),
        };
        let mut id = base_id.clone();
        let mut suffix = 2usize;
        while !used_ids.insert(id.clone()) {
            id = format!("{base_id}-{suffix}");
            suffix += 1;
        }

        let title = build_incident_title(
            root_candidate.as_ref(),
            &alert_vec,
            &reason_vec,
            affected_resources.len(),
        );
        let mut summary = build_incident_summary(
            &affected_resources,
            &alert_vec,
            &reason_vec,
            warning_event_count,
        );
        if let Some(ref rc) = root_candidate {
            // Reuse the pre-built TopologyGraph once instead of rebuilding petgraph per incident.
            let blast_count = crate::topology::compute_blast_radius_in_graph(topology, rc).len();
            if blast_count > 1 {
                summary.push_str(&format!(" · blast_radius: {blast_count}"));
            }
            // Enrich with most recent preceding timeline change (Rollout/Helm/GitOps/Config) in window.
            let rc_ns = rc.namespace.as_deref();
            let ns_changes = timeline_by_ns
                .entry(rc_ns.map(str::to_owned))
                .or_insert_with(|| {
                    crate::timeline::build_change_timeline(snapshot, rc_ns, 0)
                        .into_iter()
                        .filter(|e| {
                            matches!(
                                e.kind,
                                clustivo_types::ChangeTimelineKind::Rollout
                                    | clustivo_types::ChangeTimelineKind::HelmRevision
                                    | clustivo_types::ChangeTimelineKind::ConfigChange
                            )
                        })
                        .collect()
                });
            if let Some(change) = ns_changes.iter().rev().find(|c| {
                c.namespace.as_deref() == rc_ns
                    && c.timestamp_epoch_ms <= last_seen
                    && last_seen.saturating_sub(c.timestamp_epoch_ms)
                        <= INCIDENT_CORRELATION_WINDOW_MS
            }) {
                let delta_s = last_seen.saturating_sub(change.timestamp_epoch_ms) / 1_000;
                summary.push_str(&format!(" · {}s after {}", delta_s, change.summary));
            }
        }

        incidents.push(CorrelatedIncident {
            id,
            severity,
            root_candidate,
            title,
            first_seen_epoch_ms: first_seen,
            last_seen_epoch_ms: last_seen,
            affected_resources,
            alert_names: alert_vec,
            warning_event_count,
            summary,
        });
    }

    // Deterministic ranking: Error before Warning, most signals first, earliest first_seen, then id.
    incidents.sort_by(|a, b| {
        health_rank(b.severity)
            .cmp(&health_rank(a.severity))
            .then_with(|| {
                let sa = a.alert_names.len().saturating_add(a.warning_event_count);
                let sb = b.alert_names.len().saturating_add(b.warning_event_count);
                sb.cmp(&sa)
            })
            .then_with(|| b.affected_resources.len().cmp(&a.affected_resources.len()))
            .then_with(|| a.first_seen_epoch_ms.cmp(&b.first_seen_epoch_ms))
            .then_with(|| a.id.cmp(&b.id))
    });

    incidents
}

fn canon_key(key: &ObjectKey) -> String {
    let ns = key.namespace.as_deref().unwrap_or("_cluster");
    format!("{}/{}/{}", key.kind.kind, ns, key.name)
}

/// Computes a deterministic fingerprint (FNV-1a 64-bit hex) for incident deduplication across refreshes.
#[must_use]
pub fn incident_fingerprint(incident: &CorrelatedIncident) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut mix = |s: &str| {
        for b in s.bytes() {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        hash ^= 0xFF;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    };
    mix(&format!("{:?}", incident.severity));
    if let Some(rc) = &incident.root_candidate {
        mix(&canon_key(rc));
    }
    for a in &incident.alert_names {
        mix(a);
    }
    for r in &incident.affected_resources {
        mix(&canon_key(r));
    }
    format!("{hash:016x}")
}

fn link_undirected(map: &mut HashMap<String, HashSet<String>>, a: &str, b: &str) {
    if a == b {
        return;
    }
    map.entry(a.to_owned()).or_default().insert(b.to_owned());
    map.entry(b.to_owned()).or_default().insert(a.to_owned());
}

fn signals_within_window(a: &ResourceSignal, b: &ResourceSignal) -> bool {
    let gap = if a.last_seen_ms < b.first_seen_ms {
        b.first_seen_ms.saturating_sub(a.last_seen_ms)
    } else if b.last_seen_ms < a.first_seen_ms {
        a.first_seen_ms.saturating_sub(b.last_seen_ms)
    } else {
        0
    };
    gap <= INCIDENT_CORRELATION_WINDOW_MS
}

fn health_rank(h: HealthLevel) -> u8 {
    match h {
        HealthLevel::Error => 3,
        HealthLevel::Warning => 2,
        HealthLevel::Pending => 1,
        HealthLevel::Healthy | HealthLevel::Unknown => 0,
    }
}

fn worse_health(a: HealthLevel, b: HealthLevel) -> HealthLevel {
    if health_rank(b) > health_rank(a) {
        b
    } else {
        a
    }
}

fn root_kind_priority(kind: &str) -> u8 {
    match kind {
        "Node" => 6,
        "PersistentVolumeClaim" | "PersistentVolume" => 5,
        "Deployment" | "StatefulSet" | "DaemonSet" => 4,
        "Service" | "Ingress" | "HTTPRoute" => 3,
        "ReplicaSet" | "Job" | "CronJob" => 2,
        "Pod" => 1,
        _ => 0,
    }
}

fn extract_event_ts_ms(ev: &Value) -> Option<i64> {
    shared_event_timestamp_ms(ev, true)
}

fn resolve_event_target(
    cluster_id: &ClusterId,
    ev: &Value,
    by_uid: &HashMap<&str, &ResourceRecord>,
    by_kind_ns_name: &HashMap<(String, Option<String>, String), &ResourceRecord>,
) -> ObjectKey {
    let target = event_target_obj(ev);
    let uid = target
        .and_then(|m| m.get("uid"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if !uid.is_empty()
        && let Some(rec) = by_uid.get(uid)
    {
        return rec.key.clone();
    }

    let kind = target
        .and_then(|m| m.get("kind"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("Event");
    let ns = target
        .and_then(|m| m.get("namespace"))
        .and_then(Value::as_str)
        .or_else(|| json_str(ev, &["metadata", "namespace"]))
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let name = target
        .and_then(|m| m.get("name"))
        .and_then(Value::as_str)
        .or_else(|| json_str(ev, &["metadata", "name"]))
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown");

    if let Some(rec) =
        by_kind_ns_name.get(&(kind.to_ascii_lowercase(), ns.clone(), name.to_owned()))
    {
        return rec.key.clone();
    }

    synthetic_object_key(cluster_id, kind, ns, name, uid)
}

fn resolve_alert_target(
    cluster_id: &ClusterId,
    alert: &PrometheusAlert,
    by_kind_ns_name: &HashMap<(String, Option<String>, String), &ResourceRecord>,
    by_ns_name: &HashMap<(String, String), &ResourceRecord>,
    nodes_by_name: &HashMap<&str, &ResourceRecord>,
) -> ObjectKey {
    let ns = alert
        .namespace
        .clone()
        .or_else(|| alert.labels.get("namespace").cloned())
        .filter(|s| !s.is_empty());

    // 1. Try explicit Pod match
    if let Some(pod_name) = alert
        .pod
        .as_deref()
        .or_else(|| alert.labels.get("pod").map(String::as_str))
        .filter(|s| !s.is_empty())
    {
        if let Some(rec) = by_kind_ns_name.get(&("pod".to_owned(), ns.clone(), pod_name.to_owned()))
        {
            return rec.key.clone();
        }
        return synthetic_object_key(cluster_id, "Pod", ns, pod_name, "");
    }

    // 2. Try workload / service / PVC labels
    for (label_key, kind) in [
        ("deployment", "Deployment"),
        ("statefulset", "StatefulSet"),
        ("daemonset", "DaemonSet"),
        ("service", "Service"),
        ("persistentvolumeclaim", "PersistentVolumeClaim"),
    ] {
        if let Some(name) = alert.labels.get(label_key).filter(|s| !s.is_empty()) {
            if let Some(rec) =
                by_kind_ns_name.get(&(kind.to_ascii_lowercase(), ns.clone(), name.clone()))
            {
                return rec.key.clone();
            }
            return synthetic_object_key(cluster_id, kind, ns, name, "");
        }
    }

    // 3. Try Node label
    if let Some(node_name) = alert
        .labels
        .get("node")
        .or_else(|| alert.labels.get("instance"))
        .filter(|s| !s.is_empty())
    {
        if let Some(rec) = nodes_by_name.get(node_name.as_str()) {
            return rec.key.clone();
        }
        if alert.labels.contains_key("node") {
            return synthetic_object_key(cluster_id, "Node", None, node_name, "");
        }
    }

    // 4. Fallback to namespace/alert_name or cluster alert
    if let Some(ref ns_str) = ns
        && let Some(rec) = by_ns_name.get(&(ns_str.clone(), alert.name.clone()))
    {
        return rec.key.clone();
    }

    synthetic_object_key(cluster_id, "Alert", ns, &alert.name, "")
}

fn synthetic_object_key(
    cluster_id: &ClusterId,
    kind: &str,
    namespace: Option<String>,
    name: &str,
    uid: &str,
) -> ObjectKey {
    let (group, version) = match kind {
        "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet" => ("apps", "v1"),
        "Job" | "CronJob" => ("batch", "v1"),
        "Ingress" => ("networking.k8s.io", "v1"),
        _ => ("", "v1"),
    };
    ObjectKey {
        cluster_id: cluster_id.clone(),
        kind: ResourceKindRef {
            group: group.to_owned(),
            version: version.to_owned(),
            kind: kind.to_owned(),
            plural: format!("{}s", kind.to_ascii_lowercase()),
            namespaced: namespace.is_some(),
            short_names: Vec::new(),
            category: ResourceCategory::Workloads,
        },
        namespace,
        name: name.to_owned(),
        uid: ResourceUid::new(uid),
    }
}

fn build_incident_title(
    root: Option<&ObjectKey>,
    alerts: &[String],
    reasons: &[String],
    resource_count: usize,
) -> String {
    let target_label = root.map_or_else(
        || "Cluster incident".to_owned(),
        |r| format!("{}/{}", r.kind.kind, r.display_qualified()),
    );
    let primary_signal = alerts
        .first()
        .or_else(|| reasons.first())
        .map(String::as_str)
        .unwrap_or("Degraded");
    if resource_count > 1 {
        format!("{target_label}: {primary_signal} ({resource_count} affected resources)")
    } else {
        format!("{target_label}: {primary_signal}")
    }
}

fn build_incident_summary(
    resources: &[ObjectKey],
    alerts: &[String],
    reasons: &[String],
    warning_events: usize,
) -> String {
    let mut parts = Vec::new();
    parts.push(format!("{} resource(s)", resources.len()));
    if !alerts.is_empty() {
        parts.push(format!("alerts: {}", alerts.join(", ")));
    }
    if warning_events > 0 {
        parts.push(format!("{warning_events} warning event(s)"));
    }
    if !reasons.is_empty() {
        let preview: Vec<&str> = reasons.iter().take(3).map(String::as_str).collect();
        parts.push(format!("reasons: {}", preview.join(", ")));
    }
    parts.join(" · ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incident_fingerprint_is_deterministic_and_sensitive_to_root() {
        let key_a = ObjectKey {
            cluster_id: ClusterId::new("c1"),
            kind: ResourceKindRef {
                group: "apps".to_owned(),
                version: "v1".to_owned(),
                kind: "Deployment".to_owned(),
                plural: "deployments".to_owned(),
                namespaced: true,
                category: ResourceCategory::Custom,
                short_names: Vec::new(),
            },
            namespace: Some("app".to_owned()),
            name: "api".to_owned(),
            uid: ResourceUid::new("u1"),
        };
        let key_b = ObjectKey {
            name: "worker".to_owned(),
            ..key_a.clone()
        };
        let inc_a = CorrelatedIncident {
            id: "inc-1".to_owned(),
            severity: HealthLevel::Error,
            root_candidate: Some(key_a.clone()),
            title: "t".to_owned(),
            first_seen_epoch_ms: 1,
            last_seen_epoch_ms: 2,
            affected_resources: vec![key_a],
            alert_names: vec!["HighErrorRate".to_owned()],
            warning_event_count: 1,
            summary: String::new(),
        };
        let inc_b = CorrelatedIncident {
            root_candidate: Some(key_b),
            ..inc_a.clone()
        };
        let fp1 = incident_fingerprint(&inc_a);
        assert_eq!(fp1, incident_fingerprint(&inc_a));
        assert_ne!(fp1, incident_fingerprint(&inc_b));
        assert_eq!(fp1.len(), 16);
    }

    #[test]
    fn incidents_reuse_topology_blast_radius_and_filter_timeline_by_root_ns() {
        let mut snap = ClusterSnapshot {
            cluster_id: ClusterId::new("c1"),
            ..ClusterSnapshot::default()
        };
        let mk = |kind: &str, ns: &str, name: &str, health: HealthLevel, ts: i64| ResourceRecord {
            key: ObjectKey {
                cluster_id: ClusterId::new("c1"),
                kind: ResourceKindRef {
                    group: "apps".to_owned(),
                    version: "v1".to_owned(),
                    kind: kind.to_owned(),
                    plural: format!("{}s", kind.to_ascii_lowercase()),
                    namespaced: true,
                    category: ResourceCategory::Custom,
                    short_names: Vec::new(),
                },
                namespace: Some(ns.to_owned()),
                name: name.to_owned(),
                uid: ResourceUid::new(format!("{ns}-{name}")),
            },
            health,
            created_at_epoch_ms: ts,
            ..ResourceRecord::default()
        };
        let now = 1_700_000_600_000i64;
        let dep = mk("Deployment", "app", "api", HealthLevel::Error, now - 60_000);
        let pod = mk("Pod", "app", "api-0", HealthLevel::Error, now - 30_000);
        let other_dep = mk(
            "Deployment",
            "other",
            "unrelated",
            HealthLevel::Healthy,
            now - 20_000,
        );
        let dep_key = dep.key.clone();
        let pod_key = pod.key.clone();
        for r in [dep, pod, other_dep] {
            let k = r.key.kind.canonical_key();
            snap.kind_records_mut(k).push(r);
        }
        let mk_node = |key: &ObjectKey| clustivo_types::TopologyNode {
            id: crate::helpers::object_node_id(key),
            key: key.clone(),
            x: 0.0,
            y: 0.0,
            w: 100.0,
            h: 40.0,
            group_id: None,
            health: HealthLevel::Error,
            badges: Vec::new(),
            in_blast_radius: false,
        };
        let topo = TopologyGraph {
            cluster_id: ClusterId::new("c1"),
            nodes: vec![mk_node(&dep_key), mk_node(&pod_key)],
            edges: vec![clustivo_types::TopologyEdge {
                from: crate::helpers::object_node_id(&dep_key),
                to: crate::helpers::object_node_id(&pod_key),
                relation: TopologyRelationKind::Owner,
                label: None,
            }],
            ..TopologyGraph::default()
        };
        let incs = build_correlated_incidents(&snap, &topo, &[], &[], now);
        assert_eq!(incs.len(), 1);
        assert!(incs[0].summary.contains("blast_radius: 2"));
        assert!(!incs[0].summary.contains("unrelated"));
    }
}

//! Pure-Rust Multi-Cluster Fleet & Federation Controller Inspector (`F-23.9`).
//!
//! Strictly read-only parser for:
//! - **Karmada** (`cluster.karmada.io/*`, `policy.karmada.io/*`, `work.karmada.io/*`)
//! - **Open Cluster Management (OCM)** (`cluster.open-cluster-management.io/*`, `work.open-cluster-management.io/*`)
//! - **Rancher Fleet** (`fleet.cattle.io/*`: `Cluster`, `GitRepo`, `Bundle`, `BundleDeployment`)
//!
//! Strips embedded credentials (`user:pass@`) from GitRepo URLs before emitting status summaries.

use std::collections::BTreeSet;

use clustivo_types::{
    ClusterSnapshot, FederatedMemberCluster, FederationBindingRow, FederationControllerKind,
    FederationReport, HealthLevel, ResourceRecord,
};
use serde_json::Value;

use crate::helpers::{all_resources, json_at, json_bool, json_i64, json_str};

/// Inspects a hub [`ClusterSnapshot`] for Karmada, Open Cluster Management (OCM), and Rancher
/// Fleet federation resources (`F-23.9`).
#[must_use]
pub fn inspect_federation(snapshot: &ClusterSnapshot, now_ms: i64) -> FederationReport {
    let mut controllers: BTreeSet<u8> = BTreeSet::new();
    let mut member_clusters: Vec<FederatedMemberCluster> = Vec::new();
    let mut bindings: Vec<FederationBindingRow> = Vec::new();

    for dk in &snapshot.discovered_kinds {
        let g = dk.group.to_ascii_lowercase();
        if g.ends_with("karmada.io") {
            controllers.insert(0);
        } else if g.ends_with("open-cluster-management.io") {
            controllers.insert(1);
        } else if g == "fleet.cattle.io" {
            controllers.insert(2);
        }
    }

    // Pre-index confirmed applied cluster counts from Karmada ResourceBindings /
    // ClusterResourceBindings keyed by (Option<ns>, policy_name) so PropagationPolicies
    // reflect real ResourceBinding readiness instead of assuming 100% ready.
    let mut karmada_policy_confirmed_ready: std::collections::HashMap<
        (Option<String>, String),
        u32,
    > = std::collections::HashMap::new();
    for rec in all_resources(snapshot) {
        let group = rec.key.kind.group.to_ascii_lowercase();
        let kind = rec.key.kind.kind.as_str();
        if !group.ends_with("karmada.io")
            || !matches!(kind, "ResourceBinding" | "ClusterResourceBinding")
        {
            continue;
        }
        let applied_cnt = rec
            .summary_json
            .as_ref()
            .and_then(|v| json_at(v, &["status", "aggregatedStatus"]))
            .and_then(Value::as_array)
            .map_or(0u32, |agg| {
                agg.iter()
                    .filter(|s| s.get("applied").and_then(Value::as_bool).unwrap_or(false))
                    .count() as u32
            });
        if applied_cnt == 0 {
            continue;
        }
        if let Some(pp_name) = rec
            .labels
            .get("propagationpolicy.karmada.io/name")
            .or_else(|| rec.annotations.get("propagationpolicy.karmada.io/name"))
            .filter(|s| !s.is_empty())
        {
            let entry = karmada_policy_confirmed_ready
                .entry((rec.key.namespace.clone(), pp_name.clone()))
                .or_insert(0);
            *entry = (*entry).max(applied_cnt);
        }
        if let Some(cpp_name) = rec
            .labels
            .get("clusterpropagationpolicy.karmada.io/name")
            .or_else(|| {
                rec.annotations
                    .get("clusterpropagationpolicy.karmada.io/name")
            })
            .filter(|s| !s.is_empty())
        {
            let entry = karmada_policy_confirmed_ready
                .entry((None, cpp_name.clone()))
                .or_insert(0);
            *entry = (*entry).max(applied_cnt);
        }
    }

    for rec in all_resources(snapshot) {
        let group = rec.key.kind.group.to_ascii_lowercase();
        let kind = rec.key.kind.kind.as_str();

        // 1. Karmada
        if group.ends_with("karmada.io") {
            controllers.insert(0);
            match kind {
                "Cluster" => member_clusters.push(parse_karmada_member(rec)),
                "PropagationPolicy"
                | "ClusterPropagationPolicy"
                | "ResourceBinding"
                | "ClusterResourceBinding" => {
                    let confirmed = if kind == "PropagationPolicy" {
                        karmada_policy_confirmed_ready
                            .get(&(rec.key.namespace.clone(), rec.key.name.clone()))
                            .copied()
                    } else if kind == "ClusterPropagationPolicy" {
                        karmada_policy_confirmed_ready
                            .get(&(None, rec.key.name.clone()))
                            .copied()
                    } else {
                        None
                    };
                    bindings.push(parse_karmada_binding(rec, confirmed));
                }
                _ => {}
            }
        }
        // 2. Open Cluster Management (OCM)
        else if group.ends_with("open-cluster-management.io") {
            controllers.insert(1);
            match kind {
                "ManagedCluster" => member_clusters.push(parse_ocm_member(rec)),
                "ManifestWork" | "Placement" | "PlacementDecision" => {
                    bindings.push(parse_ocm_binding(rec));
                }
                _ => {}
            }
        }
        // 3. Rancher Fleet
        else if group == "fleet.cattle.io" {
            controllers.insert(2);
            match kind {
                "Cluster" => member_clusters.push(parse_fleet_member(rec)),
                "GitRepo" | "Bundle" | "BundleDeployment" => {
                    bindings.push(parse_fleet_binding(rec));
                }
                _ => {}
            }
        }
    }

    member_clusters.sort_by(|a, b| {
        controller_rank(a.controller)
            .cmp(&controller_rank(b.controller))
            .then_with(|| a.member_name.cmp(&b.member_name))
    });

    bindings.sort_by(|a, b| {
        controller_rank(a.controller)
            .cmp(&controller_rank(b.controller))
            .then_with(|| a.key.namespace.cmp(&b.key.namespace))
            .then_with(|| a.key.name.cmp(&b.key.name))
    });

    let detected_controllers: Vec<FederationControllerKind> = controllers
        .into_iter()
        .map(|code| match code {
            0 => FederationControllerKind::Karmada,
            1 => FederationControllerKind::OpenClusterManagement,
            _ => FederationControllerKind::RancherFleet,
        })
        .collect();

    FederationReport {
        hub_cluster_id: snapshot.cluster_id.clone(),
        detected_controllers,
        member_clusters,
        bindings,
        scanned_at_epoch_ms: now_ms,
    }
}

fn parse_karmada_member(rec: &ResourceRecord) -> FederatedMemberCluster {
    let j = rec.summary_json.as_deref();
    let ready =
        condition_status_true(j, "Ready").unwrap_or_else(|| rec.health == HealthLevel::Healthy);
    let sync_mode = j
        .and_then(|v| json_str(v, &["spec", "syncMode"]))
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let k8s_version = j
        .and_then(|v| json_str(v, &["status", "kubernetesVersion"]))
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let health = if ready {
        HealthLevel::Healthy
    } else {
        HealthLevel::Error
    };
    let summary = format!(
        "Karmada member ({}) — {}",
        sync_mode.as_deref().unwrap_or("Push"),
        if ready { "Ready" } else { "NotReady" }
    );

    FederatedMemberCluster {
        controller: FederationControllerKind::Karmada,
        key: rec.key.clone(),
        member_name: rec.key.name.clone(),
        ready,
        health,
        sync_mode,
        k8s_version,
        summary,
    }
}

fn parse_karmada_binding(
    rec: &ResourceRecord,
    confirmed_policy_ready: Option<u32>,
) -> FederationBindingRow {
    let j = rec.summary_json.as_ref();
    let kind = rec.key.kind.kind.as_str();
    let mut placed_clusters: Vec<String> = Vec::new();

    if let Some(arr) = j
        .and_then(|v| json_at(v, &["spec", "clusters"]))
        .and_then(Value::as_array)
    {
        for c in arr {
            if let Some(name) = c.get("name").and_then(Value::as_str) {
                placed_clusters.push(name.to_owned());
            }
        }
    }
    if placed_clusters.is_empty()
        && let Some(arr) = j
            .and_then(|v| json_at(v, &["spec", "placement", "clusterAffinity", "clusterNames"]))
            .and_then(Value::as_array)
    {
        for c in arr {
            if let Some(name) = c.as_str() {
                placed_clusters.push(name.to_owned());
            }
        }
    }
    placed_clusters.sort();
    placed_clusters.dedup();

    let desired_clusters = u32::try_from(placed_clusters.len()).unwrap_or(u32::MAX);
    let is_policy = matches!(kind, "PropagationPolicy" | "ClusterPropagationPolicy");
    let has_aggregated_status = j
        .and_then(|v| json_at(v, &["status", "aggregatedStatus"]))
        .and_then(Value::as_array)
        .is_some();
    let ready_clusters = if let Some(agg) = j
        .and_then(|v| json_at(v, &["status", "aggregatedStatus"]))
        .and_then(Value::as_array)
    {
        agg.iter()
            .filter(|s| s.get("applied").and_then(Value::as_bool).unwrap_or(false))
            .count() as u32
    } else if is_policy {
        confirmed_policy_ready.map_or(0, |c| {
            if desired_clusters > 0 {
                c.min(desired_clusters)
            } else {
                c
            }
        })
    } else if condition_status_true(j.map(std::sync::Arc::as_ref), "Scheduled") == Some(true) {
        desired_clusters
    } else {
        0
    };

    let target_resource = j
        .and_then(|v| {
            let rk = json_str(v, &["spec", "resource", "kind"])?;
            let rn = json_str(v, &["spec", "resource", "name"])?;
            Some(format!("{rk}/{rn}"))
        })
        .or_else(|| {
            j.and_then(|v| json_at(v, &["spec", "resourceSelectors"]))
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(|s| {
                    let rk = s.get("kind").and_then(Value::as_str)?;
                    let rn = s.get("name").and_then(Value::as_str).unwrap_or("*");
                    Some(format!("{rk}/{rn}"))
                })
        })
        .unwrap_or_else(|| format!("{kind}/{}", rec.key.name));

    let (health, status_summary) = if is_policy
        && !has_aggregated_status
        && confirmed_policy_ready.is_none()
    {
        (
            HealthLevel::Pending,
            format!(
                "Policy defined ({desired_clusters} target cluster(s); awaiting ResourceBinding)"
            ),
        )
    } else {
        let h = if desired_clusters > 0 && ready_clusters >= desired_clusters {
            HealthLevel::Healthy
        } else if desired_clusters == 0 {
            HealthLevel::Pending
        } else {
            HealthLevel::Warning
        };
        (
            h,
            format!("{ready_clusters}/{desired_clusters} clusters applied"),
        )
    };

    FederationBindingRow {
        controller: FederationControllerKind::Karmada,
        key: rec.key.clone(),
        policy_or_repo_name: rec.key.name.clone(),
        target_resource,
        placed_clusters,
        ready_clusters,
        desired_clusters,
        health,
        status_summary,
    }
}

fn parse_ocm_member(rec: &ResourceRecord) -> FederatedMemberCluster {
    let j = rec.summary_json.as_deref();
    let ready = condition_status_true(j, "ManagedClusterConditionAvailable")
        .or_else(|| condition_status_true(j, "Ready"))
        .unwrap_or(rec.health == HealthLevel::Healthy);
    let hub_accepts = j
        .and_then(|v| json_bool(v, &["spec", "hubAcceptsClient"]))
        .unwrap_or(false);
    let sync_mode = Some(if hub_accepts {
        "HubAcceptsClient".to_owned()
    } else {
        "PendingAccept".to_owned()
    });
    let k8s_version = j
        .and_then(|v| json_str(v, &["status", "version", "kubernetes"]))
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let health = if ready {
        HealthLevel::Healthy
    } else if !hub_accepts {
        HealthLevel::Pending
    } else {
        HealthLevel::Error
    };
    let summary = format!(
        "OCM ManagedCluster — {}",
        if ready { "Available" } else { "Unavailable" }
    );

    FederatedMemberCluster {
        controller: FederationControllerKind::OpenClusterManagement,
        key: rec.key.clone(),
        member_name: rec.key.name.clone(),
        ready,
        health,
        sync_mode,
        k8s_version,
        summary,
    }
}

fn parse_ocm_binding(rec: &ResourceRecord) -> FederationBindingRow {
    let j = rec.summary_json.as_ref();
    let kind = rec.key.kind.kind.as_str();

    let mut placed_clusters: Vec<String> = Vec::new();
    if kind == "ManifestWork" {
        if let Some(ns) = rec.key.namespace.as_deref() {
            placed_clusters.push(ns.to_owned());
        }
    } else if let Some(decisions) = j
        .and_then(|v| json_at(v, &["status", "decisions"]))
        .and_then(Value::as_array)
    {
        for d in decisions {
            if let Some(cn) = d.get("clusterName").and_then(Value::as_str) {
                placed_clusters.push(cn.to_owned());
            }
        }
    }
    placed_clusters.sort();
    placed_clusters.dedup();

    let desired_clusters = j
        .and_then(|v| json_i64(v, &["status", "numberOfSelectedClusters"]))
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or_else(|| u32::try_from(placed_clusters.len()).unwrap_or(u32::MAX));

    let applied_ok = condition_status_true(j.map(std::sync::Arc::as_ref), "Applied")
        .or_else(|| condition_status_true(j.map(std::sync::Arc::as_ref), "Available"))
        .or_else(|| condition_status_true(j.map(std::sync::Arc::as_ref), "PlacementSatisfied"))
        .unwrap_or(rec.health == HealthLevel::Healthy);
    let ready_clusters = if applied_ok { desired_clusters } else { 0 };

    let target_resource = j
        .and_then(|v| json_at(v, &["spec", "workload", "manifests"]))
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(|m| {
            let mk = m.get("kind").and_then(Value::as_str)?;
            let mn = json_str(m, &["metadata", "name"]).unwrap_or("*");
            Some(format!("{mk}/{mn}"))
        })
        .unwrap_or_else(|| format!("{kind}/{}", rec.key.name));

    let health = if desired_clusters > 0 && ready_clusters >= desired_clusters {
        HealthLevel::Healthy
    } else if desired_clusters == 0 {
        HealthLevel::Pending
    } else {
        HealthLevel::Warning
    };

    FederationBindingRow {
        controller: FederationControllerKind::OpenClusterManagement,
        key: rec.key.clone(),
        policy_or_repo_name: rec.key.name.clone(),
        target_resource,
        placed_clusters,
        ready_clusters,
        desired_clusters,
        health,
        status_summary: format!("OCM {kind}: {ready_clusters}/{desired_clusters} ready"),
    }
}

fn parse_fleet_member(rec: &ResourceRecord) -> FederatedMemberCluster {
    let j = rec.summary_json.as_deref();
    let ready =
        condition_status_true(j, "Ready").unwrap_or_else(|| rec.health == HealthLevel::Healthy);
    let k8s_version = j
        .and_then(|v| {
            json_str(v, &["status", "agent", "kubernetesVersion"])
                .or_else(|| json_str(v, &["status", "kubernetesVersion"]))
        })
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let display_state = j
        .and_then(|v| json_str(v, &["status", "display", "state"]))
        .filter(|s| !s.is_empty());
    let ready_bundles = j
        .and_then(|v| json_i64(v, &["status", "summary", "ready"]))
        .unwrap_or(0);
    let desired_bundles = j
        .and_then(|v| json_i64(v, &["status", "summary", "desiredReady"]))
        .unwrap_or(0);

    let summary = match display_state {
        Some(state) => {
            format!("Fleet cluster ({state}): {ready_bundles}/{desired_bundles} bundles ready")
        }
        None => format!("Fleet cluster: {ready_bundles}/{desired_bundles} bundles ready"),
    };

    FederatedMemberCluster {
        controller: FederationControllerKind::RancherFleet,
        key: rec.key.clone(),
        member_name: rec.key.name.clone(),
        ready,
        health: if ready {
            HealthLevel::Healthy
        } else {
            HealthLevel::Warning
        },
        sync_mode: Some("Pull".to_owned()),
        k8s_version,
        summary,
    }
}

fn parse_fleet_binding(rec: &ResourceRecord) -> FederationBindingRow {
    let j = rec.summary_json.as_ref();
    let kind = rec.key.kind.kind.as_str();

    let desired_clusters = j
        .and_then(|v| json_i64(v, &["status", "desiredReadyClusters"]))
        .or_else(|| j.and_then(|v| json_i64(v, &["status", "summary", "desiredReady"])))
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or(0);
    let ready_clusters = j
        .and_then(|v| json_i64(v, &["status", "readyClusters"]))
        .or_else(|| j.and_then(|v| json_i64(v, &["status", "summary", "ready"])))
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or(0);

    let mut placed_clusters: Vec<String> = Vec::new();
    if let Some(cluster_label) = rec.labels.get("fleet.cattle.io/cluster") {
        placed_clusters.push(cluster_label.clone());
    } else if let Some(targets) = j
        .and_then(|v| json_at(v, &["spec", "targets"]))
        .and_then(Value::as_array)
    {
        for t in targets {
            if let Some(name) = t
                .get("clusterName")
                .or_else(|| t.get("clusterGroup"))
                .or_else(|| t.get("name"))
                .and_then(Value::as_str)
                && !name.is_empty()
            {
                placed_clusters.push(name.to_owned());
            }
        }
    }
    placed_clusters.sort();
    placed_clusters.dedup();

    let target_resource = if kind == "GitRepo" {
        let raw_repo = j.and_then(|v| json_str(v, &["spec", "repo"])).unwrap_or("");
        let branch = j
            .and_then(|v| json_str(v, &["spec", "branch"]))
            .unwrap_or("main");
        let safe_repo = strip_url_credentials(raw_repo);
        if safe_repo.is_empty() {
            format!("GitRepo/{}", rec.key.name)
        } else {
            format!("{safe_repo}@{branch}")
        }
    } else {
        format!("{kind}/{}", rec.key.name)
    };

    let health = if desired_clusters > 0 && ready_clusters >= desired_clusters {
        HealthLevel::Healthy
    } else if desired_clusters == 0 && ready_clusters == 0 {
        HealthLevel::Pending
    } else {
        HealthLevel::Warning
    };

    FederationBindingRow {
        controller: FederationControllerKind::RancherFleet,
        key: rec.key.clone(),
        policy_or_repo_name: rec.key.name.clone(),
        target_resource,
        placed_clusters,
        ready_clusters,
        desired_clusters,
        health,
        status_summary: format!("Fleet {kind}: {ready_clusters}/{desired_clusters} clusters ready"),
    }
}

/// Strips embedded `user:password@` credentials and URL query/fragment tokens
/// (`?private_token=...`, `#...`) from any `scheme://...` URL so GitRepo secrets never leak
/// into UI rows, exports, or diagnostics (`F-23.9`).
fn strip_url_credentials(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_query = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
    if let Some(scheme_end) = without_query.find("://") {
        let scheme_part = &without_query[..scheme_end + 3];
        let rest = &without_query[scheme_end + 3..];
        let auth_end = rest.find('/').unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        let path_tail = &rest[auth_end..];
        if let Some((_, host_part)) = authority.rsplit_once('@') {
            return format!("{scheme_part}{host_part}{path_tail}");
        }
    }
    without_query.to_owned()
}

fn condition_status_true(root: Option<&Value>, cond_type: &str) -> Option<bool> {
    let arr = root
        .and_then(|v| json_at(v, &["status", "conditions"]))
        .and_then(Value::as_array)?;
    for c in arr {
        if c.get("type")
            .and_then(Value::as_str)
            .is_some_and(|t| t.eq_ignore_ascii_case(cond_type))
        {
            return c
                .get("status")
                .and_then(Value::as_str)
                .map(|s| s.eq_ignore_ascii_case("True"));
        }
    }
    None
}

fn controller_rank(c: FederationControllerKind) -> u8 {
    match c {
        FederationControllerKind::Karmada => 0,
        FederationControllerKind::OpenClusterManagement => 1,
        FederationControllerKind::RancherFleet => 2,
    }
}

/// Fleet health advisories covering heartbeat staleness, version skew, and Argo ApplicationSets.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FederationDiagnostics {
    pub stale_members: Vec<String>,
    pub member_version_skew: bool,
    pub detected_versions: Vec<String>,
    pub application_set_count: usize,
    pub clustermesh_detected: bool,
}

/// Evaluates federation member version skew, stale heartbeats (`> 5m`), ApplicationSet count,
/// and Cilium ClusterMesh presence.
#[must_use]
pub fn analyze_federation_diagnostics(
    report: &FederationReport,
    snapshot: &ClusterSnapshot,
) -> FederationDiagnostics {
    let mut diag = FederationDiagnostics::default();
    let mut versions = std::collections::BTreeSet::new();

    for m in &report.member_clusters {
        if let Some(ref v) = m.k8s_version
            && !v.trim().is_empty()
        {
            versions.insert(v.trim().to_owned());
        }
        if !m.ready || m.summary.to_ascii_lowercase().contains("stale") {
            diag.stale_members.push(m.member_name.clone());
        }
    }
    diag.detected_versions = versions.into_iter().collect();
    diag.member_version_skew = diag.detected_versions.len() > 1;
    diag.application_set_count = snapshot
        .resources_by_kind
        .values()
        .flat_map(|v| v.iter())
        .filter(|r| {
            r.key.kind.group.eq_ignore_ascii_case("argoproj.io")
                && r.key.kind.kind == "ApplicationSet"
        })
        .count();
    diag.clustermesh_detected = snapshot
        .resources_by_kind
        .values()
        .flat_map(|v| v.iter())
        .any(|r| {
            r.key
                .name
                .to_ascii_lowercase()
                .contains("clustermesh-apiserver")
        })
        || snapshot
            .discovered_kinds
            .iter()
            .any(|k| k.group.to_ascii_lowercase().contains("submariner.io"));
    diag
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::{ClusterId, ObjectKey};

    #[test]
    fn federation_diagnostics_flags_stale_heartbeat_and_version_skew() {
        let now = 1_700_000_600_000i64;
        let report = FederationReport {
            hub_cluster_id: ClusterId::new("hub"),
            detected_controllers: vec![FederationControllerKind::Karmada],
            member_clusters: vec![
                FederatedMemberCluster {
                    controller: FederationControllerKind::Karmada,
                    key: ObjectKey::default(),
                    member_name: "eu-1".to_owned(),
                    ready: false,
                    health: HealthLevel::Warning,
                    sync_mode: Some("Push".to_owned()),
                    k8s_version: Some("v1.34.0".to_owned()),
                    summary: "Heartbeat stale".to_owned(),
                },
                FederatedMemberCluster {
                    controller: FederationControllerKind::Karmada,
                    key: ObjectKey::default(),
                    member_name: "us-1".to_owned(),
                    ready: true,
                    health: HealthLevel::Healthy,
                    sync_mode: Some("Push".to_owned()),
                    k8s_version: Some("v1.33.2".to_owned()),
                    summary: "Ready".to_owned(),
                },
            ],
            bindings: Vec::new(),
            scanned_at_epoch_ms: now,
        };
        let d = analyze_federation_diagnostics(&report, &ClusterSnapshot::default());
        assert_eq!(d.stale_members, vec!["eu-1".to_owned()]);
        assert!(d.member_version_skew);
    }
}

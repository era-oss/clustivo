//! Pure-Rust Cluster API (`CAPI`) Read-Only Inventory Inspector (`F-23.5`).
//!
//! Parses `cluster.x-k8s.io/*` (`Cluster`, `MachineDeployment`, `MachineSet`, `Machine`,
//! `ClusterClass`) and `controlplane.cluster.x-k8s.io/*` (`KubeadmControlPlane`) objects from a
//! [`ClusterSnapshot`] and groups machines and machine deployments under their parent CAPI Cluster.

use std::collections::{BTreeMap, BTreeSet};

use clustivo_types::{
    CapiClusterSummary, CapiInventoryReport, CapiMachineRow, ClusterSnapshot, HealthLevel,
    ResourceRecord,
};
use serde_json::Value;

use crate::helpers::{all_resources, json_at, json_bool, json_i64, json_str};

/// Inspects a [`ClusterSnapshot`] for Cluster API (`cluster.x-k8s.io/*` &
/// `controlplane.cluster.x-k8s.io/*`) resources (`F-23.5`).
#[must_use]
pub fn inspect_cluster_api(snapshot: &ClusterSnapshot, now_ms: i64) -> CapiInventoryReport {
    let mut capi_clusters: Vec<&ResourceRecord> = Vec::new();
    let mut machines: Vec<&ResourceRecord> = Vec::new();
    let mut machine_deployments: Vec<&ResourceRecord> = Vec::new();
    let mut control_planes: Vec<&ResourceRecord> = Vec::new();
    let mut other_capi_present = false;

    let discovered_capi = snapshot.discovered_kinds.iter().any(|k| {
        k.group.eq_ignore_ascii_case("cluster.x-k8s.io")
            || k.group
                .eq_ignore_ascii_case("controlplane.cluster.x-k8s.io")
    });

    for rec in all_resources(snapshot) {
        let group = rec.key.kind.group.to_ascii_lowercase();
        let kind = rec.key.kind.kind.as_str();
        let is_capi_group = group == "cluster.x-k8s.io"
            || group == "controlplane.cluster.x-k8s.io"
            || group.ends_with(".cluster.x-k8s.io");
        if !is_capi_group {
            continue;
        }
        match kind {
            "Cluster" => capi_clusters.push(rec),
            "Machine" => machines.push(rec),
            "MachineDeployment" => machine_deployments.push(rec),
            "KubeadmControlPlane" => control_planes.push(rec),
            "MachineSet" | "ClusterClass" => other_capi_present = true,
            _ => other_capi_present = true,
        }
    }

    let detected = discovered_capi
        || !capi_clusters.is_empty()
        || !machines.is_empty()
        || !machine_deployments.is_empty()
        || !control_planes.is_empty()
        || other_capi_present;

    // Index machines by (namespace, cluster_name)
    let mut machines_by_cluster: BTreeMap<(String, String), Vec<CapiMachineRow>> = BTreeMap::new();
    for m in &machines {
        let ns = m
            .key
            .namespace
            .clone()
            .unwrap_or_else(|| "default".to_owned());
        let cluster_name = extract_capi_cluster_name(m);
        let j = m.summary_json.as_ref();
        let fallback_phase = if m.status_phase.is_empty() {
            "Unknown"
        } else {
            m.status_phase.as_str()
        };
        let phase = j
            .and_then(|v| json_str(v, &["status", "phase"]))
            .filter(|s| !s.is_empty())
            .unwrap_or(fallback_phase)
            .to_owned();
        let version = j
            .and_then(|v| json_str(v, &["spec", "version"]))
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let node_name = j
            .and_then(|v| json_str(v, &["status", "nodeRef", "name"]))
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let failure_message = j
            .and_then(|v| {
                json_str(v, &["status", "failureMessage"])
                    .or_else(|| json_str(v, &["status", "failureReason"]))
            })
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        machines_by_cluster
            .entry((ns, cluster_name.clone()))
            .or_default()
            .push(CapiMachineRow {
                key: m.key.clone(),
                cluster_name,
                phase,
                version,
                node_name,
                failure_message,
            });
    }

    // Index MachineDeployments by (namespace, cluster_name)
    let mut mds_by_cluster: BTreeMap<(String, String), (BTreeSet<String>, u32, u32)> =
        BTreeMap::new();
    for md in &machine_deployments {
        let ns = md
            .key
            .namespace
            .clone()
            .unwrap_or_else(|| "default".to_owned());
        let cluster_name = extract_capi_cluster_name(md);
        let desired = md
            .summary_json
            .as_ref()
            .and_then(|j| json_i64(j, &["spec", "replicas"]))
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let ready = md
            .summary_json
            .as_ref()
            .and_then(|j| json_i64(j, &["status", "readyReplicas"]))
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let entry = mds_by_cluster.entry((ns, cluster_name)).or_default();
        entry.0.insert(md.key.name.clone());
        entry.1 = entry.1.saturating_add(desired);
        entry.2 = entry.2.saturating_add(ready);
    }

    // Index KubeadmControlPlane version & desired/ready replicas by (namespace, cluster_name)
    type ControlPlaneInfo = (Option<String>, u32, u32, bool);
    let mut cp_by_cluster: BTreeMap<(String, String), ControlPlaneInfo> = BTreeMap::new();
    for cp in &control_planes {
        let ns = cp
            .key
            .namespace
            .clone()
            .unwrap_or_else(|| "default".to_owned());
        let cluster_name = extract_capi_cluster_name(cp);
        let j = cp.summary_json.as_ref();
        let version = j
            .and_then(|v| json_str(v, &["spec", "version"]))
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let desired = j
            .and_then(|v| json_i64(v, &["spec", "replicas"]))
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or(0);
        let ready = j
            .and_then(|v| json_i64(v, &["status", "readyReplicas"]))
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or(0);
        let cp_ready = j
            .and_then(|v| json_bool(v, &["status", "ready"]))
            .unwrap_or(ready > 0 && ready >= desired);
        cp_by_cluster.insert((ns, cluster_name), (version, desired, ready, cp_ready));
    }

    let mut summaries: Vec<CapiClusterSummary> = Vec::with_capacity(capi_clusters.len());
    for cl in &capi_clusters {
        let ns = cl
            .key
            .namespace
            .clone()
            .unwrap_or_else(|| "default".to_owned());
        let pair = (ns, cl.key.name.clone());
        let j = cl.summary_json.as_ref();

        let fallback_phase = if cl.status_phase.is_empty() {
            "Unknown"
        } else {
            cl.status_phase.as_str()
        };
        let phase = j
            .and_then(|v| json_str(v, &["status", "phase"]))
            .filter(|s| !s.is_empty())
            .unwrap_or(fallback_phase)
            .to_owned();

        let cp_info = cp_by_cluster.get(&pair);
        let control_plane_ready = j
            .and_then(|v| json_bool(v, &["status", "controlPlaneReady"]))
            .or_else(|| condition_is_true(j.map(std::sync::Arc::as_ref), "ControlPlaneReady"))
            .or_else(|| cp_info.map(|c| c.3))
            .unwrap_or(false);
        let infrastructure_ready = j
            .and_then(|v| json_bool(v, &["status", "infrastructureReady"]))
            .or_else(|| condition_is_true(j.map(std::sync::Arc::as_ref), "InfrastructureReady"))
            .unwrap_or(false);

        let mut cl_machines = machines_by_cluster.remove(&pair).unwrap_or_default();
        cl_machines.sort_by(|a, b| a.key.name.cmp(&b.key.name));

        let (md_names, md_desired, md_ready) = mds_by_cluster
            .remove(&pair)
            .map(|(s, d, r)| (s.into_iter().collect::<Vec<_>>(), d, r))
            .unwrap_or_default();

        let k8s_version = j
            .and_then(|v| json_str(v, &["spec", "topology", "version"]))
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| cp_info.and_then(|c| c.0.clone()))
            .or_else(|| cl_machines.iter().find_map(|m| m.version.clone()));

        let machine_ready_count = cl_machines
            .iter()
            .filter(|m| m.phase.eq_ignore_ascii_case("Running") && m.failure_message.is_none())
            .count() as u32;
        let cp_desired = cp_info.map_or(0, |c| c.1);
        let cp_ready_cnt = cp_info.map_or(0, |c| c.2);

        let desired_machines = if !cl_machines.is_empty() {
            (cl_machines.len() as u32).max(md_desired.saturating_add(cp_desired))
        } else {
            md_desired.saturating_add(cp_desired)
        };
        let ready_machines = if !cl_machines.is_empty() {
            machine_ready_count
        } else {
            md_ready.saturating_add(cp_ready_cnt)
        };

        let any_machine_failed = cl_machines.iter().any(|m| {
            m.failure_message.is_some()
                || m.phase.eq_ignore_ascii_case("Failed")
                || m.phase.eq_ignore_ascii_case("Deleting")
        });

        let health = if phase.eq_ignore_ascii_case("Failed") || any_machine_failed {
            HealthLevel::Error
        } else if phase.eq_ignore_ascii_case("Provisioned")
            && control_plane_ready
            && infrastructure_ready
            && (desired_machines == 0 || ready_machines >= desired_machines)
        {
            HealthLevel::Healthy
        } else if phase.eq_ignore_ascii_case("Provisioning")
            || phase.eq_ignore_ascii_case("Pending")
        {
            HealthLevel::Pending
        } else {
            HealthLevel::Warning
        };

        summaries.push(CapiClusterSummary {
            key: cl.key.clone(),
            phase,
            control_plane_ready,
            infrastructure_ready,
            k8s_version,
            desired_machines,
            ready_machines,
            machine_deployments: md_names,
            machines: cl_machines,
            health,
        });
    }

    summaries.sort_by(|a, b| {
        a.key
            .namespace
            .cmp(&b.key.namespace)
            .then_with(|| a.key.name.cmp(&b.key.name))
    });

    CapiInventoryReport {
        cluster_id: snapshot.cluster_id.clone(),
        detected,
        clusters: summaries,
        scanned_at_epoch_ms: now_ms,
    }
}

fn extract_capi_cluster_name(rec: &ResourceRecord) -> String {
    rec.labels
        .get("cluster.x-k8s.io/cluster-name")
        .filter(|s| !s.is_empty())
        .cloned()
        .or_else(|| {
            rec.summary_json
                .as_ref()
                .and_then(|j| json_str(j, &["spec", "clusterName"]))
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        })
        .unwrap_or_default()
}

fn condition_is_true(root: Option<&Value>, cond_type: &str) -> Option<bool> {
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

/// Diagnostic advisories extracted from Cluster API resources (skew, zone balance, paused, orphans).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CapiDiagnostics {
    pub paused_clusters: Vec<String>,
    pub version_skewed_machines: Vec<String>,
    pub orphan_machines: Vec<String>,
    pub zone_counts: std::collections::BTreeMap<String, usize>,
}

/// Evaluates Cluster API version skew, paused clusters, failure-domain distribution, and orphan Machines.
#[must_use]
pub fn analyze_capi_diagnostics(snapshot: &ClusterSnapshot) -> CapiDiagnostics {
    let mut diag = CapiDiagnostics::default();
    let mut known_clusters = std::collections::BTreeSet::new();
    let mut cp_versions: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();

    for rec in crate::helpers::resources_of_kind(snapshot, "Cluster") {
        if !rec
            .key
            .kind
            .group
            .to_ascii_lowercase()
            .contains("cluster.x-k8s.io")
        {
            continue;
        }
        known_clusters.insert(rec.key.name.clone());
        if let Some(j) = rec.summary_json.as_deref()
            && json_at(j, &["spec", "paused"]).and_then(Value::as_bool) == Some(true)
        {
            diag.paused_clusters.push(rec.key.name.clone());
        }
    }
    for kcp in crate::helpers::resources_of_kind(snapshot, "KubeadmControlPlane") {
        let cname = extract_capi_cluster_name(kcp);
        if !cname.is_empty()
            && let Some(ver) = kcp
                .summary_json
                .as_deref()
                .and_then(|j| json_str(j, &["spec", "version"]))
        {
            cp_versions.insert(cname, ver.to_owned());
        }
    }
    for m in crate::helpers::resources_of_kind(snapshot, "Machine") {
        if !m
            .key
            .kind
            .group
            .to_ascii_lowercase()
            .contains("cluster.x-k8s.io")
        {
            continue;
        }
        let cname = extract_capi_cluster_name(m);
        if !cname.is_empty() {
            if !known_clusters.is_empty() && !known_clusters.contains(&cname) {
                diag.orphan_machines.push(m.key.name.clone());
            }
            if let Some(cp_ver) = cp_versions.get(&cname)
                && let Some(m_ver) = m
                    .summary_json
                    .as_deref()
                    .and_then(|j| json_str(j, &["spec", "version"]))
                && m_ver != cp_ver
            {
                diag.version_skewed_machines
                    .push(format!("{} ({m_ver} vs CP {cp_ver})", m.key.name));
            }
        } else {
            diag.orphan_machines.push(m.key.name.clone());
        }
        if let Some(fd) = m
            .summary_json
            .as_deref()
            .and_then(|j| json_str(j, &["spec", "failureDomain"]))
        {
            *diag.zone_counts.entry(fd.to_owned()).or_insert(0) += 1;
        }
    }
    diag
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::{ClusterId, ObjectKey, ResourceCategory, ResourceKindRef, ResourceUid};
    use serde_json::json;
    use std::sync::Arc;

    #[test]
    fn capi_diagnostics_detects_paused_skew_zones_and_orphan_machines() {
        let mut snap = ClusterSnapshot::default();
        let mk = |group: &str, kind: &str, name: &str, labels: &[(&str, &str)], summary: Value| {
            ResourceRecord {
                key: ObjectKey {
                    cluster_id: ClusterId::new("c1"),
                    kind: ResourceKindRef {
                        group: group.to_owned(),
                        version: "v1beta1".to_owned(),
                        kind: kind.to_owned(),
                        plural: format!("{}s", kind.to_ascii_lowercase()),
                        namespaced: true,
                        category: ResourceCategory::Custom,
                        short_names: Vec::new(),
                    },
                    namespace: Some("default".to_owned()),
                    name: name.to_owned(),
                    uid: ResourceUid::new(format!("{kind}-{name}")),
                },
                labels: labels
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
                summary_json: Some(Arc::new(summary)),
                ..ResourceRecord::default()
            }
        };
        let c = mk(
            "cluster.x-k8s.io",
            "Cluster",
            "prod",
            &[],
            json!({ "spec": { "paused": true } }),
        );
        let kcp = mk(
            "controlplane.cluster.x-k8s.io",
            "KubeadmControlPlane",
            "prod-cp",
            &[("cluster.x-k8s.io/cluster-name", "prod")],
            json!({ "spec": { "version": "v1.34.0" } }),
        );
        let m1 = mk(
            "cluster.x-k8s.io",
            "Machine",
            "w1",
            &[("cluster.x-k8s.io/cluster-name", "prod")],
            json!({ "spec": { "version": "v1.33.1", "failureDomain": "us-east-1a" } }),
        );
        let m2 = mk(
            "cluster.x-k8s.io",
            "Machine",
            "orphan",
            &[("cluster.x-k8s.io/cluster-name", "deleted-cluster")],
            json!({}),
        );
        for r in [c, kcp, m1, m2] {
            let k = r.key.kind.canonical_key();
            snap.kind_records_mut(k).push(r);
        }
        let d = analyze_capi_diagnostics(&snap);
        assert_eq!(d.paused_clusters, vec!["prod".to_owned()]);
        assert_eq!(d.version_skewed_machines.len(), 1);
        assert_eq!(d.orphan_machines, vec!["orphan".to_owned()]);
        assert_eq!(d.zone_counts.get("us-east-1a"), Some(&1));
    }
}

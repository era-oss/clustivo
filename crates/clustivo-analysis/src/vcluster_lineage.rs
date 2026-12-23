//! Pure-Rust vCluster Host <-> Virtual Lineage Analyzer (`F-22.3`).
//!
//! Correlates host cluster `vcluster` StatefulSets, Pods, and Services with registered
//! [`ClusterCatalogEntry`] entries and counts synced workload Pods per virtual cluster.
//!
//! Zero I/O, zero `tokio`.

use std::collections::BTreeMap;

use clustivo_types::{
    ClusterCatalogEntry, ClusterId, ClusterSnapshot, HealthLevel, ObjectKey, ResourceRecord,
    VClusterLineageEntry, VClusterLineageReport,
};

use crate::helpers::resources_of_kind;

/// Builds a [`VClusterLineageReport`] linking host `vcluster` workloads in `host_snapshot`
/// to matching entries in `catalog`.
#[must_use]
pub fn analyze_vcluster_lineage(
    host_cluster_id: &ClusterId,
    host_snapshot: &ClusterSnapshot,
    catalog: &[ClusterCatalogEntry],
) -> VClusterLineageReport {
    struct Acc {
        host_namespace: String,
        vcluster_name: String,
        host_workload_key: Option<ObjectKey>,
        status: String,
        health: HealthLevel,
        synced_pod_count: usize,
    }

    let mut by_key: BTreeMap<(String, String), Acc> = BTreeMap::new();

    // 1. Detect vCluster StatefulSets on the host cluster
    for sts in resources_of_kind(host_snapshot, "StatefulSet") {
        let Some(vc_name) = detect_vcluster_name(sts) else {
            continue;
        };
        let ns = sts.key.namespace.clone().unwrap_or_default();
        by_key.insert(
            (ns.clone(), vc_name.clone()),
            Acc {
                host_namespace: ns,
                vcluster_name: vc_name,
                host_workload_key: Some(sts.key.clone()),
                status: if !sts.status_phase.is_empty() {
                    sts.status_phase.clone()
                } else {
                    "Detected".to_owned()
                },
                health: sts.health,
                synced_pod_count: 0,
            },
        );
    }

    // 2. Count synced Pods (and detect vCluster control-plane Pods if no StatefulSet is cached)
    for pod in resources_of_kind(host_snapshot, "Pod") {
        let ns = pod.key.namespace.clone().unwrap_or_default();
        if let Some(managed_by) = pod
            .labels
            .get("vcluster.loft.sh/managed-by")
            .filter(|s| !s.is_empty())
        {
            let entry = by_key
                .entry((ns.clone(), managed_by.clone()))
                .or_insert_with(|| Acc {
                    host_namespace: ns.clone(),
                    vcluster_name: managed_by.clone(),
                    host_workload_key: None,
                    status: "Active".to_owned(),
                    health: pod.health,
                    synced_pod_count: 0,
                });
            entry.synced_pod_count += 1;
        } else if let Some(vc_name) = detect_vcluster_name(pod) {
            by_key
                .entry((ns.clone(), vc_name.clone()))
                .or_insert_with(|| Acc {
                    host_namespace: ns,
                    vcluster_name: vc_name,
                    host_workload_key: Some(pod.key.clone()),
                    status: if !pod.status_phase.is_empty() {
                        pod.status_phase.clone()
                    } else {
                        "Running".to_owned()
                    },
                    health: pod.health,
                    synced_pod_count: 0,
                });
        }
    }

    // 3. Detect standalone vCluster Services if neither StatefulSet nor Pod was discovered
    for svc in resources_of_kind(host_snapshot, "Service") {
        if let Some(vc_name) = detect_vcluster_name(svc) {
            let ns = svc.key.namespace.clone().unwrap_or_default();
            by_key
                .entry((ns.clone(), vc_name.clone()))
                .or_insert_with(|| Acc {
                    host_namespace: ns,
                    vcluster_name: vc_name,
                    host_workload_key: Some(svc.key.clone()),
                    status: "ServiceOnly".to_owned(),
                    health: svc.health,
                    synced_pod_count: 0,
                });
        }
    }

    let entries = by_key
        .into_values()
        .map(|acc| {
            let matched =
                find_matching_catalog_entry(&acc.vcluster_name, &acc.host_namespace, catalog);
            VClusterLineageEntry {
                host_cluster_id: host_cluster_id.clone(),
                host_namespace: acc.host_namespace,
                vcluster_name: acc.vcluster_name,
                host_workload_key: acc.host_workload_key,
                virtual_cluster_id: matched.map(|c| c.cluster_id.clone()),
                virtual_context_name: matched.map(|c| c.context_name.clone()),
                status: acc.status,
                health: acc.health,
                synced_pod_count: acc.synced_pod_count,
            }
        })
        .collect();

    VClusterLineageReport {
        host_cluster_id: host_cluster_id.clone(),
        entries,
    }
}

fn detect_vcluster_name(rec: &ResourceRecord) -> Option<String> {
    if let Some(app) = rec.labels.get("app")
        && app == "vcluster"
        && let Some(release) = rec.labels.get("release").filter(|s| !s.is_empty())
    {
        return Some(release.clone());
    }
    if let Some(instance) = rec.labels.get("app.kubernetes.io/instance")
        && rec
            .labels
            .get("app.kubernetes.io/name")
            .is_some_and(|n| n.eq_ignore_ascii_case("vcluster"))
    {
        return Some(instance.clone());
    }
    None
}

fn find_matching_catalog_entry<'a>(
    vcluster_name: &str,
    host_namespace: &str,
    catalog: &'a [ClusterCatalogEntry],
) -> Option<&'a ClusterCatalogEntry> {
    let vc_lower = vcluster_name.to_ascii_lowercase();
    let ns_lower = host_namespace.to_ascii_lowercase();
    catalog.iter().find(|entry| {
        let ctx = entry.context_name.to_ascii_lowercase();
        let name = entry.cluster_name.to_ascii_lowercase();
        let disp = entry.display_name.to_ascii_lowercase();
        let matches_name =
            ctx.contains(&vc_lower) || name.contains(&vc_lower) || disp.contains(&vc_lower);
        let looks_vcluster = ctx.contains("vcluster")
            || name.contains("vcluster")
            || disp.contains("vcluster")
            || (!ns_lower.is_empty() && ctx.contains(&ns_lower));
        matches_name && looks_vcluster
    })
}

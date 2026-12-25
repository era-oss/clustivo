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

/// Extended diagnostic note for a host vCluster StatefulSet (sleep mode, version skew, syncer health).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VclusterHealthNote {
    pub name: String,
    pub namespace: String,
    pub sleeping: bool,
    pub syncer_image: Option<String>,
    pub has_version_skew: bool,
}

fn parse_k8s_major_minor(raw: &str) -> Option<(u32, u32)> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let mut parts = trimmed.split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor_part = parts.next()?;
    let minor_digits: String = minor_part
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if minor_digits.is_empty() {
        return None;
    }
    let minor: u32 = minor_digits.parse().ok()?;
    Some((major, minor))
}

fn extract_image_k8s_major_minor(image: &str) -> Option<(u32, u32)> {
    let no_digest = image.split('@').next().unwrap_or(image);
    let last_segment = no_digest.rsplit('/').next().unwrap_or(no_digest);
    let (_, tag) = last_segment.split_once(':')?;
    parse_k8s_major_minor(tag)
}

/// Checks vCluster StatefulSets for sleep-mode (`replicas == 0` / pause annotation) and
/// syncer image vs host Kubernetes version skew.
#[must_use]
pub fn inspect_vcluster_health_notes(snapshot: &ClusterSnapshot) -> Vec<VclusterHealthNote> {
    let host_ver = snapshot
        .server_version
        .as_deref()
        .and_then(parse_k8s_major_minor);
    let mut notes = Vec::new();
    for sts in resources_of_kind(snapshot, "StatefulSet") {
        let is_vc = sts.key.name.to_ascii_lowercase().contains("vcluster")
            || sts.labels.contains_key("app")
                && sts
                    .labels
                    .get("app")
                    .is_some_and(|v| v.eq_ignore_ascii_case("vcluster"));
        if !is_vc {
            continue;
        }
        let j = sts.summary_json.as_deref();
        let replicas = j
            .and_then(|v| v.pointer("/spec/replicas"))
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(1);
        let sleeping = replicas == 0
            || sts
                .annotations
                .get("loft.sh/paused")
                .is_some_and(|v| v == "true");
        let syncer_image = j
            .and_then(|v| v.pointer("/spec/template/spec/containers"))
            .and_then(serde_json::Value::as_array)
            .and_then(|cs| cs.first())
            .and_then(|c| c.get("image"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let has_version_skew = match (
            host_ver,
            syncer_image
                .as_deref()
                .and_then(extract_image_k8s_major_minor),
        ) {
            (Some(host_mm), Some(img_mm)) => host_mm != img_mm,
            _ => false,
        };
        notes.push(VclusterHealthNote {
            name: sts.key.name.clone(),
            namespace: sts.key.namespace.clone().unwrap_or_default(),
            sleeping,
            syncer_image,
            has_version_skew,
        });
    }
    notes
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::{
        ClusterId, ObjectKey, ResourceCategory, ResourceKindRef, ResourceRecord, ResourceUid,
    };
    use serde_json::json;
    use std::sync::Arc;

    #[test]
    fn vcluster_health_notes_detect_sleep_mode_and_syncer_image() {
        let mut snap = ClusterSnapshot {
            cluster_id: ClusterId::new("host"),
            server_version: Some("v1.34.0".to_owned()),
            ..ClusterSnapshot::default()
        };
        let sts = ResourceRecord {
            key: ObjectKey {
                cluster_id: ClusterId::new("host"),
                kind: ResourceKindRef {
                    group: "apps".to_owned(),
                    version: "v1".to_owned(),
                    kind: "StatefulSet".to_owned(),
                    plural: "statefulsets".to_owned(),
                    namespaced: true,
                    category: ResourceCategory::Custom,
                    short_names: Vec::new(),
                },
                namespace: Some("vc-dev".to_owned()),
                name: "vcluster-dev".to_owned(),
                uid: ResourceUid::new("sts-vc"),
            },
            summary_json: Some(Arc::new(json!({
                "spec": {
                    "replicas": 0,
                    "template": { "spec": { "containers": [{ "name": "syncer", "image": "rancher/k3s:v1.30.0-k3s1" }] } }
                }
            }))),
            ..ResourceRecord::default()
        };
        let k = sts.key.kind.canonical_key();
        snap.kind_records_mut(k).push(sts);
        let notes = inspect_vcluster_health_notes(&snap);
        assert_eq!(notes.len(), 1);
        assert!(notes[0].sleeping);
        assert!(notes[0].has_version_skew);
    }

    #[test]
    fn vcluster_version_parse_handles_non_ascii_and_prevents_prefix_collision() {
        assert_eq!(parse_k8s_major_minor("v1.3"), Some((1, 3)));
        assert_eq!(parse_k8s_major_minor("v1.30.1"), Some((1, 30)));
        assert_eq!(parse_k8s_major_minor("v1.34.0-eks"), Some((1, 34)));
        assert_eq!(parse_k8s_major_minor("v1.π.0"), None);
        assert_eq!(parse_k8s_major_minor("αβγδε"), None);

        assert_eq!(
            extract_image_k8s_major_minor("rancher/k3s:v1.30.0-k3s1"),
            Some((1, 30))
        );
        assert_ne!(
            extract_image_k8s_major_minor("rancher/k3s:v1.30.0-k3s1"),
            parse_k8s_major_minor("v1.3.0")
        );
        assert_ne!(
            extract_image_k8s_major_minor("rancher/k3s:v1.34.0-k3s1"),
            parse_k8s_major_minor("v1.340.0")
        );
    }
}

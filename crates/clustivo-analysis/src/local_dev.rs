//! Pure-Rust Local Development Kubernetes Cluster Detector (`F-01.14`).
//!
//! Automatically recognizes `k3d`, `kind`, `minikube`, `OrbStack`, `Colima`, `Rancher Desktop`,
//! `Docker Desktop`, and `vCluster` from kubeconfig context name, API server URL, node names,
//! node labels, and kubelet version strings, returning clean badge metadata.

use std::collections::BTreeMap;

use clustivo_types::{
    ClusterCatalogEntry, ClusterId, ClusterSnapshot, LocalDevClusterInfo, LocalDevClusterKind,
};

use crate::helpers::{json_str, resources_of_kind};

/// Detects whether a catalog entry (with optional live [`ClusterSnapshot`]) is a local dev cluster.
#[must_use]
pub fn detect_local_dev_cluster(
    entry: &ClusterCatalogEntry,
    snapshot: Option<&ClusterSnapshot>,
) -> Option<LocalDevClusterInfo> {
    let mut node_names: Vec<&str> = Vec::new();
    let mut node_labels: Vec<&BTreeMap<String, String>> = Vec::new();
    let mut kubelet_versions: Vec<&str> = Vec::new();

    if let Some(snap) = snapshot {
        for node in resources_of_kind(snap, "Node") {
            node_names.push(node.key.name.as_str());
            node_labels.push(&node.labels);
            if let Some(kv) = node
                .summary_json
                .as_ref()
                .and_then(|j| json_str(j, &["status", "nodeInfo", "kubeletVersion"]))
                .or_else(|| {
                    node.extra_columns
                        .get("Version")
                        .or_else(|| node.extra_columns.get("version"))
                        .map(String::as_str)
                })
            {
                kubelet_versions.push(kv);
            }
        }
        if let Some(sv) = snap.server_version.as_deref() {
            kubelet_versions.push(sv);
        }
    } else if let Some(sv) = entry.server_version.as_deref() {
        kubelet_versions.push(sv);
    }

    detect_local_dev_from_signals(
        &entry.cluster_id,
        &entry.context_name,
        &entry.server_url,
        &node_names,
        &node_labels,
        &kubelet_versions,
    )
}

/// Detects local development clusters across an entire cluster catalog.
#[must_use]
pub fn detect_local_dev_clusters(
    entries: &[ClusterCatalogEntry],
    snapshots: &BTreeMap<ClusterId, ClusterSnapshot>,
) -> Vec<LocalDevClusterInfo> {
    entries
        .iter()
        .filter_map(|e| detect_local_dev_cluster(e, snapshots.get(&e.cluster_id)))
        .collect()
}

/// Pure signal-based detector usable with or without a full [`ClusterSnapshot`].
#[must_use]
pub fn detect_local_dev_from_signals(
    cluster_id: &ClusterId,
    context_name: &str,
    server_url: &str,
    node_names: &[&str],
    node_labels: &[&BTreeMap<String, String>],
    kubelet_versions: &[&str],
) -> Option<LocalDevClusterInfo> {
    let ctx = context_name.to_ascii_lowercase();
    let url = server_url.to_ascii_lowercase();

    let has_label_prefix = |prefix: &str| {
        node_labels
            .iter()
            .any(|m| m.keys().any(|k| k.starts_with(prefix)))
    };
    let has_node_containing = |needle: &str| {
        node_names
            .iter()
            .any(|n| n.to_ascii_lowercase().contains(needle))
    };
    let has_kubelet_containing = |needle: &str| {
        kubelet_versions
            .iter()
            .any(|v| v.to_ascii_lowercase().contains(needle))
    };

    // 1. vCluster (check first since vCluster can run on top of other clusters)
    if ctx.starts_with("vcluster_")
        || ctx.starts_with("vcluster-")
        || ctx.contains("vcluster")
        || url.contains("vcluster")
        || has_label_prefix("vcluster.loft.sh/")
    {
        return Some(make_info(
            cluster_id,
            context_name,
            LocalDevClusterKind::VCluster,
            "vCluster",
        ));
    }

    // 2. k3d
    if ctx.starts_with("k3d-") || has_node_containing("k3d-") || has_label_prefix("k3d.io/") {
        return Some(make_info(
            cluster_id,
            context_name,
            LocalDevClusterKind::K3d,
            "k3d",
        ));
    }

    // 3. kind
    if ctx.starts_with("kind-")
        || ctx == "kind"
        || has_label_prefix("kind.x-k8s.io/")
        || node_names
            .iter()
            .any(|n| n.ends_with("-control-plane") && is_loopback_url(&url))
    {
        return Some(make_info(
            cluster_id,
            context_name,
            LocalDevClusterKind::Kind,
            "kind",
        ));
    }

    // 4. OrbStack
    if ctx == "orbstack"
        || ctx.starts_with("orbstack-")
        || url.contains("orbstack")
        || url.contains("orb.local")
        || node_names
            .iter()
            .any(|n| n.eq_ignore_ascii_case("orbstack"))
        || has_label_prefix("orbstack.dev/")
    {
        return Some(make_info(
            cluster_id,
            context_name,
            LocalDevClusterKind::OrbStack,
            "OrbStack",
        ));
    }

    // 5. Colima
    if ctx == "colima"
        || ctx.starts_with("colima-")
        || node_names.iter().any(|n| {
            n.eq_ignore_ascii_case("colima") || n.to_ascii_lowercase().starts_with("colima-")
        })
        || has_label_prefix("colima.dev/")
    {
        return Some(make_info(
            cluster_id,
            context_name,
            LocalDevClusterKind::Colima,
            "Colima",
        ));
    }

    // 6. Rancher Desktop (mapped to `LocalDevClusterKind::Other` with explicit `"Rancher Desktop"` badge)
    if ctx == "rancher-desktop"
        || ctx.starts_with("rancher-desktop-")
        || has_node_containing("rancher-desktop")
        || has_label_prefix("rancher-desktop.io/")
    {
        return Some(make_info(
            cluster_id,
            context_name,
            LocalDevClusterKind::Other,
            "Rancher Desktop",
        ));
    }

    // 7. Docker Desktop
    if ctx == "docker-desktop"
        || ctx == "docker-for-desktop"
        || url.contains("kubernetes.docker.internal")
        || node_names
            .iter()
            .any(|n| n.eq_ignore_ascii_case("docker-desktop"))
    {
        return Some(make_info(
            cluster_id,
            context_name,
            LocalDevClusterKind::DockerDesktop,
            "Docker Desktop",
        ));
    }

    // 8. minikube
    if ctx == "minikube"
        || ctx.starts_with("minikube-")
        || has_label_prefix("minikube.k8s.io/")
        || node_names.iter().any(|n| {
            n.eq_ignore_ascii_case("minikube") || n.to_ascii_lowercase().starts_with("minikube-")
        })
    {
        return Some(make_info(
            cluster_id,
            context_name,
            LocalDevClusterKind::Minikube,
            "minikube",
        ));
    }

    // 9. Generic local k3s/microk8s on loopback API server
    if is_loopback_url(&url) {
        if has_kubelet_containing("+k3s") {
            return Some(make_info(
                cluster_id,
                context_name,
                LocalDevClusterKind::Other,
                "Local k3s",
            ));
        }
        if ctx.contains("microk8s") || has_kubelet_containing("microk8s") {
            return Some(make_info(
                cluster_id,
                context_name,
                LocalDevClusterKind::Other,
                "MicroK8s",
            ));
        }
    }

    None
}

fn is_loopback_url(url_lower: &str) -> bool {
    url_lower.contains("://127.0.0.1")
        || url_lower.contains("://localhost")
        || url_lower.contains("://0.0.0.0")
        || url_lower.contains("://[::1]")
}

fn make_info(
    cluster_id: &ClusterId,
    context_name: &str,
    kind: LocalDevClusterKind,
    badge_label: &str,
) -> LocalDevClusterInfo {
    LocalDevClusterInfo {
        cluster_id: cluster_id.clone(),
        context_name: context_name.to_owned(),
        kind,
        badge_label: badge_label.to_owned(),
    }
}

/// Readiness checklist for common local development Kubernetes add-ons.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalDevAddonReadiness {
    pub has_default_storage_class: bool,
    pub has_metrics_server: bool,
    pub has_ingress_controller: bool,
    pub has_load_balancer: bool,
    pub has_local_registry: bool,
}

/// Detects local-dev add-on readiness (default StorageClass, metrics-server, Ingress/Gateway,
/// MetalLB/LoadBalancer, local registry) purely from a [`ClusterSnapshot`].
#[must_use]
pub fn detect_local_dev_addon_readiness(
    snapshot: &clustivo_types::ClusterSnapshot,
) -> LocalDevAddonReadiness {
    let mut r = LocalDevAddonReadiness::default();
    for sc in crate::helpers::resources_of_kind(snapshot, "StorageClass") {
        let is_default = sc
            .annotations
            .get("storageclass.kubernetes.io/is-default-class")
            .or_else(|| {
                sc.annotations
                    .get("storageclass.beta.kubernetes.io/is-default-class")
            })
            .is_some_and(|v| v == "true");
        if is_default {
            r.has_default_storage_class = true;
        }
    }
    for rec in snapshot.resources_by_kind.values().flat_map(|v| v.iter()) {
        let name = rec.key.name.to_ascii_lowercase();
        if name.contains("metrics-server") {
            r.has_metrics_server = true;
        }
        if name.contains("ingress-nginx") || name.contains("traefik") || name.contains("contour") {
            r.has_ingress_controller = true;
        }
        if name.contains("metallb")
            || name.contains("svclb-")
            || name.contains("cloud-provider-kind")
        {
            r.has_load_balancer = true;
        }
        if name.contains("registry") && rec.key.kind.kind == "Service" {
            r.has_local_registry = true;
        }
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::{
        ClusterId, ClusterSnapshot, ObjectKey, ResourceCategory, ResourceKindRef, ResourceRecord,
        ResourceUid,
    };
    use std::collections::BTreeMap;

    #[test]
    fn local_dev_addon_readiness_detects_installed_components() {
        let mut snap = ClusterSnapshot::default();
        let mk = |kind: &str, name: &str, anns: BTreeMap<String, String>| ResourceRecord {
            key: ObjectKey {
                cluster_id: ClusterId::new("c1"),
                kind: ResourceKindRef {
                    group: String::new(),
                    version: "v1".to_owned(),
                    kind: kind.to_owned(),
                    plural: format!("{}s", kind.to_ascii_lowercase()),
                    namespaced: kind != "StorageClass",
                    category: ResourceCategory::Custom,
                    short_names: Vec::new(),
                },
                namespace: (kind != "StorageClass").then(|| "kube-system".to_owned()),
                name: name.to_owned(),
                uid: ResourceUid::new(format!("{kind}-{name}")),
            },
            annotations: anns,
            ..ResourceRecord::default()
        };
        let sc = mk(
            "StorageClass",
            "local-path",
            BTreeMap::from([(
                "storageclass.kubernetes.io/is-default-class".to_owned(),
                "true".to_owned(),
            )]),
        );
        let ms = mk("Deployment", "metrics-server", BTreeMap::new());
        let ing = mk("Deployment", "ingress-nginx-controller", BTreeMap::new());
        let lb = mk("DaemonSet", "svclb-traefik", BTreeMap::new());
        let reg = mk("Service", "k3d-registry", BTreeMap::new());
        for rec in [sc, ms, ing, lb, reg] {
            let k = rec.key.kind.canonical_key();
            snap.kind_records_mut(k).push(rec);
        }
        let r = detect_local_dev_addon_readiness(&snap);
        assert!(r.has_default_storage_class);
        assert!(r.has_metrics_server);
        assert!(r.has_ingress_controller);
        assert!(r.has_load_balancer);
        assert!(r.has_local_registry);
    }
}

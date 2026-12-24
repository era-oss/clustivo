//! Cross-View Correlation Mesh lookup & filter helpers (`U-01`).
//!
//! Pure, read-only resolvers that map dead-end view entries (RBAC subjects/bindings,
//! Upgrade findings & kubelet skew nodes, Image inventory rows, Compliance multi-resource
//! controls, Federation members/bindings, PVC mounted pods/nodes, Timeline entries, and
//! Runtime Security alerts) into real cached [`ObjectKey`]s, cluster switches, or
//! `ColumnFilterExpr`-compatible filter queries.

use clustivo_types::{
    ChangeTimelineEntry, ChangeTimelineKind, ClusterId, ObjectKey, ResourceCategory,
    ResourceKindRef, ResourceUid,
};

use crate::state::GuiState;

/// Default maximum affected-resource chips shown inline on a Compliance control before `+N more`.
pub const COMPLIANCE_COLLAPSED_RESOURCE_LIMIT: usize = 6;

/// Constructs a `ResourceKindRef` for `ServiceAccount`.
#[must_use]
pub fn service_account_kind() -> ResourceKindRef {
    ResourceKindRef {
        group: String::new(),
        version: "v1".to_owned(),
        kind: "ServiceAccount".to_owned(),
        plural: "serviceaccounts".to_owned(),
        namespaced: true,
        short_names: vec!["sa".to_owned()],
        category: ResourceCategory::Rbac,
    }
}

/// Constructs a `ResourceKindRef` for `RoleBinding` or `ClusterRoleBinding`.
#[must_use]
pub fn rbac_binding_kind(namespaced: bool) -> ResourceKindRef {
    if namespaced {
        ResourceKindRef {
            group: "rbac.authorization.k8s.io".to_owned(),
            version: "v1".to_owned(),
            kind: "RoleBinding".to_owned(),
            plural: "rolebindings".to_owned(),
            namespaced: true,
            short_names: vec!["rb".to_owned()],
            category: ResourceCategory::Rbac,
        }
    } else {
        ResourceKindRef {
            group: "rbac.authorization.k8s.io".to_owned(),
            version: "v1".to_owned(),
            kind: "ClusterRoleBinding".to_owned(),
            plural: "clusterrolebindings".to_owned(),
            namespaced: false,
            short_names: vec!["crb".to_owned()],
            category: ResourceCategory::Rbac,
        }
    }
}

/// Constructs a `ResourceKindRef` for `Role` or `ClusterRole`.
#[must_use]
pub fn rbac_role_kind(role_kind: &str) -> ResourceKindRef {
    if role_kind.eq_ignore_ascii_case("Role") {
        ResourceKindRef {
            group: "rbac.authorization.k8s.io".to_owned(),
            version: "v1".to_owned(),
            kind: "Role".to_owned(),
            plural: "roles".to_owned(),
            namespaced: true,
            short_names: Vec::new(),
            category: ResourceCategory::Rbac,
        }
    } else {
        ResourceKindRef {
            group: "rbac.authorization.k8s.io".to_owned(),
            version: "v1".to_owned(),
            kind: "ClusterRole".to_owned(),
            plural: "clusterroles".to_owned(),
            namespaced: false,
            short_names: Vec::new(),
            category: ResourceCategory::Rbac,
        }
    }
}

/// Resolves an [`ObjectKey`] from the active cluster's resource cache (preserving real UIDs),
/// falling back to a deterministic synthetic [`ObjectKey`] so Inspector can still fetch live YAML.
#[must_use]
pub fn resolve_cached_object_key(
    gui: &GuiState,
    cluster_id: &ClusterId,
    kind: &ResourceKindRef,
    namespace: Option<&str>,
    name: &str,
) -> ObjectKey {
    if let Some(cs) = gui.clusters.get(cluster_id) {
        let canonical = kind.canonical_key();
        if let Some(records) = cs.resources_by_kind.get(&canonical)
            && let Some(found) = records.iter().find(|r| {
                r.key.name == name
                    && (namespace.is_none() || r.key.namespace.as_deref() == namespace)
            })
        {
            return found.key.clone();
        }
        // Also search any kind map matching the Kind name (handles CRD/API-group variance).
        for records in cs.resources_by_kind.values() {
            if let Some(found) = records.iter().find(|r| {
                r.key.kind.kind.eq_ignore_ascii_case(&kind.kind)
                    && r.key.name == name
                    && (namespace.is_none() || r.key.namespace.as_deref() == namespace)
            }) {
                return found.key.clone();
            }
        }
    }

    let ns_part = namespace.unwrap_or("_");
    ObjectKey {
        cluster_id: cluster_id.clone(),
        kind: kind.clone(),
        namespace: namespace.map(ToOwned::to_owned),
        name: name.to_owned(),
        uid: ResourceUid::from(format!("synthetic:{}:{ns_part}:{name}", kind.kind)),
    }
}

/// Resolves a Pod [`ObjectKey`] from cache or constructs a fetchable fallback key.
#[must_use]
pub fn resolve_pod_key(
    gui: &GuiState,
    cluster_id: &ClusterId,
    namespace: Option<&str>,
    pod_name: &str,
) -> ObjectKey {
    resolve_cached_object_key(
        gui,
        cluster_id,
        &ResourceKindRef::pod(),
        namespace,
        pod_name,
    )
}

/// Resolves a Node [`ObjectKey`] from cache or constructs a fetchable fallback key.
#[must_use]
pub fn resolve_node_key(gui: &GuiState, cluster_id: &ClusterId, node_name: &str) -> ObjectKey {
    resolve_cached_object_key(gui, cluster_id, &ResourceKindRef::node(), None, node_name)
}

/// Resolves a ServiceAccount [`ObjectKey`] from cache or constructs a fetchable fallback key.
#[must_use]
pub fn resolve_service_account_key(
    gui: &GuiState,
    cluster_id: &ClusterId,
    namespace: Option<&str>,
    sa_name: &str,
) -> ObjectKey {
    resolve_cached_object_key(
        gui,
        cluster_id,
        &service_account_kind(),
        namespace.or(Some("default")),
        sa_name,
    )
}

/// Resolves a `RoleBinding` or `ClusterRoleBinding` [`ObjectKey`].
#[must_use]
pub fn resolve_rbac_binding_key(
    gui: &GuiState,
    cluster_id: &ClusterId,
    binding_name: &str,
    binding_namespace: Option<&str>,
) -> ObjectKey {
    let kind = rbac_binding_kind(binding_namespace.is_some());
    resolve_cached_object_key(gui, cluster_id, &kind, binding_namespace, binding_name)
}

/// Resolves a `Role` or `ClusterRole` [`ObjectKey`].
#[must_use]
pub fn resolve_rbac_role_key(
    gui: &GuiState,
    cluster_id: &ClusterId,
    role_kind: &str,
    role_name: &str,
    binding_namespace: Option<&str>,
) -> ObjectKey {
    let kind = rbac_role_kind(role_kind);
    let ns = if kind.namespaced {
        binding_namespace
    } else {
        None
    };
    resolve_cached_object_key(gui, cluster_id, &kind, ns, role_name)
}

/// Resolves a [`ChangeTimelineEntry`] to a cached [`ObjectKey`] (by UID first, then by
/// `(kind, namespace, name)` or `(namespace, name)`). Returns `None` for `HelmRevision` entries
/// which correlate to Helm releases instead of K8s objects.
#[must_use]
pub fn resolve_timeline_target_key(
    gui: &GuiState,
    entry: &ChangeTimelineEntry,
) -> Option<ObjectKey> {
    if entry.kind == ChangeTimelineKind::HelmRevision {
        return None;
    }
    let cs = gui.clusters.get(&entry.cluster_id)?;

    // 1. Exact UID lookup via O(1) `resource_uid_index` first, falling back to full scan.
    if let Some(uid) = &entry.target_uid {
        for (canonical, uid_map) in &cs.resource_uid_index {
            if let Some(&pos) = uid_map.get(uid)
                && let Some(records) = cs.resources_by_kind.get(canonical)
                && let Some(found) = records.get(pos)
                && &found.key.uid == uid
            {
                return Some(found.key.clone());
            }
        }
        for records in cs.resources_by_kind.values() {
            if let Some(found) = records.iter().find(|r| &r.key.uid == uid) {
                return Some(found.key.clone());
            }
        }
    }

    // 2. Parse optional "Kind/name" or "ns/name" formats in `entry.target_name`.
    let (maybe_kind, name_needle) = if let Some((lhs, rhs)) = entry.target_name.split_once('/') {
        let lhs_is_ns = entry.namespace.as_deref() == Some(lhs);
        if lhs_is_ns {
            (None, rhs)
        } else {
            (Some(lhs), rhs)
        }
    } else {
        (None, entry.target_name.as_str())
    };

    for records in cs.resources_by_kind.values() {
        if let Some(found) = records.iter().find(|r| {
            let kind_ok = maybe_kind.is_none_or(|k| r.key.kind.kind.eq_ignore_ascii_case(k));
            let ns_ok = entry.namespace.is_none() || r.key.namespace == entry.namespace;
            kind_ok && ns_ok && r.key.name == name_needle
        }) {
            return Some(found.key.clone());
        }
    }

    None
}

/// Matches a federated member cluster name (Karmada/OCM/Fleet) to a configured [`ClusterId`] in
/// Clustivo so users can jump straight to that cluster in 1 click.
#[must_use]
pub fn resolve_federation_member_cluster_id(
    gui: &GuiState,
    member_name: &str,
) -> Option<ClusterId> {
    let needle = member_name.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return None;
    }
    // Exact ID or display name match first.
    if let Some(cid) = gui.cluster_order.iter().find(|id| {
        id.0.eq_ignore_ascii_case(&needle)
            || gui.cluster_display_name(id).eq_ignore_ascii_case(&needle)
    }) {
        return Some(cid.clone());
    }
    // Fallback to substring match on context ID or display name.
    gui.cluster_order
        .iter()
        .find(|id| {
            id.0.to_ascii_lowercase().contains(&needle)
                || gui
                    .cluster_display_name(id)
                    .to_ascii_lowercase()
                    .contains(&needle)
        })
        .cloned()
}

/// Builds a `ColumnFilterExpr`-compatible filter string matching Pods/Workloads running `image_raw`.
#[must_use]
pub fn build_image_pod_filter(image_raw: &str) -> String {
    let trimmed = image_raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.chars().any(char::is_whitespace) {
        format!("image : \"{trimmed}\"")
    } else {
        format!("image : {trimmed}")
    }
}

/// Builds a `ColumnFilterExpr`-compatible filter string matching Pods running under `sa_name`.
#[must_use]
pub fn build_sa_pod_filter(sa_name: &str) -> String {
    let trimmed = sa_name.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.chars().any(char::is_whitespace) {
        format!("sa = \"{trimmed}\"")
    } else {
        format!("sa = {trimmed}")
    }
}

/// Returns the `(visible_slice, hidden_count)` for a Compliance control's affected resources.
/// When `expanded` is `true`, returns ALL resources with `hidden_count == 0`.
#[must_use]
pub fn compliance_visible_resources(
    resources: &[ObjectKey],
    expanded: bool,
    collapsed_limit: usize,
) -> (&[ObjectKey], usize) {
    if expanded || resources.len() <= collapsed_limit {
        (resources, 0)
    } else {
        (
            &resources[..collapsed_limit],
            resources.len() - collapsed_limit,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::ClusterRuntimeState;
    use clustivo_types::{
        AppConfig, ClusterCatalogEntry, ColumnFilterExpr, HealthLevel, PlatformProfile,
        ResourceRecord,
    };

    fn make_record(
        cid: &str,
        kind: ResourceKindRef,
        ns: Option<&str>,
        name: &str,
        uid: &str,
        summary_json: Option<serde_json::Value>,
    ) -> ResourceRecord {
        ResourceRecord {
            key: ObjectKey {
                cluster_id: ClusterId::from(cid),
                kind,
                namespace: ns.map(ToOwned::to_owned),
                name: name.to_owned(),
                uid: ResourceUid::from(uid),
            },
            status_phase: "Running".to_owned(),
            health: HealthLevel::Healthy,
            ready_ratio: Some((1, 1)),
            restarts: Some(0),
            node_name: Some("node-a".to_owned()),
            pod_ip: Some("10.0.0.5".to_owned()),
            created_at_epoch_ms: 1_000,
            summary_json: summary_json.map(std::sync::Arc::new),
            ..ResourceRecord::default()
        }
    }

    #[test]
    fn resolves_cached_keys_for_rbac_timeline_and_federation() {
        let mut gui = GuiState::new(PlatformProfile::default(), AppConfig::default());
        let cid = ClusterId::from("prod-us-east");
        gui.cluster_order.push(cid.clone());
        let mut cs = ClusterRuntimeState {
            entry: ClusterCatalogEntry {
                cluster_id: cid.clone(),
                display_name: "prod-us-east".to_owned(),
                context_name: "prod-us-east".to_owned(),
                ..ClusterCatalogEntry::default()
            },
            ..ClusterRuntimeState::default()
        };

        let pod = make_record(
            "prod-us-east",
            ResourceKindRef::pod(),
            Some("payments"),
            "api-0",
            "uid-pod-api",
            Some(serde_json::json!({
                "spec": {
                    "serviceAccountName": "payments-sa",
                    "containers": [{ "name": "api", "image": "ghcr.io/acme/api:v2.1" }]
                }
            })),
        );
        let sa = make_record(
            "prod-us-east",
            service_account_kind(),
            Some("payments"),
            "payments-sa",
            "uid-sa-payments",
            None,
        );
        let rb = make_record(
            "prod-us-east",
            rbac_binding_kind(true),
            Some("payments"),
            "payments-edit",
            "uid-rb-1",
            None,
        );
        let role = make_record(
            "prod-us-east",
            rbac_role_kind("Role"),
            Some("payments"),
            "editor",
            "uid-role-1",
            None,
        );
        let node = make_record(
            "prod-us-east",
            ResourceKindRef::node(),
            None,
            "worker-gpu-1",
            "uid-node-1",
            None,
        );

        cs.resources_by_kind
            .insert(ResourceKindRef::pod().canonical_key(), vec![pod.clone()]);
        cs.resources_by_kind
            .insert(service_account_kind().canonical_key(), vec![sa.clone()]);
        cs.resources_by_kind
            .insert(rbac_binding_kind(true).canonical_key(), vec![rb.clone()]);
        cs.resources_by_kind
            .insert(rbac_role_kind("Role").canonical_key(), vec![role.clone()]);
        cs.resources_by_kind
            .insert(ResourceKindRef::node().canonical_key(), vec![node.clone()]);
        gui.clusters.insert(cid.clone(), cs);

        // RBAC exact UID resolution
        assert_eq!(
            resolve_service_account_key(&gui, &cid, Some("payments"), "payments-sa").uid,
            ResourceUid::from("uid-sa-payments")
        );
        assert_eq!(
            resolve_rbac_binding_key(&gui, &cid, "payments-edit", Some("payments")).uid,
            ResourceUid::from("uid-rb-1")
        );
        assert_eq!(
            resolve_rbac_role_key(&gui, &cid, "Role", "editor", Some("payments")).uid,
            ResourceUid::from("uid-role-1")
        );
        // Node resolution (upgrade skew / pvc_disk)
        assert_eq!(
            resolve_node_key(&gui, &cid, "worker-gpu-1").uid,
            ResourceUid::from("uid-node-1")
        );

        // Timeline resolution by UID and by Kind/name
        let tl_uid = ChangeTimelineEntry {
            id: "t1".to_owned(),
            cluster_id: cid.clone(),
            namespace: Some("payments".to_owned()),
            target_uid: Some(ResourceUid::from("uid-pod-api")),
            target_name: "api-0".to_owned(),
            kind: ChangeTimelineKind::KubernetesEvent,
            timestamp_epoch_ms: 5_000,
            summary: "Started".to_owned(),
            detail: None,
            health: HealthLevel::Healthy,
        };
        assert_eq!(
            resolve_timeline_target_key(&gui, &tl_uid),
            Some(pod.key.clone())
        );

        let tl_helm = ChangeTimelineEntry {
            kind: ChangeTimelineKind::HelmRevision,
            ..tl_uid.clone()
        };
        assert_eq!(resolve_timeline_target_key(&gui, &tl_helm), None);

        // Federation member cluster jump resolution
        assert_eq!(
            resolve_federation_member_cluster_id(&gui, "prod-us-east"),
            Some(cid.clone())
        );
        assert_eq!(
            resolve_federation_member_cluster_id(&gui, "nonexistent"),
            None
        );

        // Generated filters parse & match the cached Pod record!
        let img_filter = ColumnFilterExpr::parse(&build_image_pod_filter("ghcr.io/acme/api:v2.1"))
            .expect("image filter parses");
        assert!(
            img_filter
                .evaluate(&pod, &["name", "status"], 2_000)
                .is_some()
        );

        let sa_filter =
            ColumnFilterExpr::parse(&build_sa_pod_filter("payments-sa")).expect("sa filter parses");
        assert!(
            sa_filter
                .evaluate(&pod, &["name", "status"], 2_000)
                .is_some()
        );
    }

    #[test]
    fn compliance_visible_resources_shows_all_when_expanded() {
        let keys: Vec<ObjectKey> = (0..10)
            .map(|i| ObjectKey {
                cluster_id: ClusterId::from("c1"),
                kind: ResourceKindRef::deployment(),
                namespace: Some("default".to_owned()),
                name: format!("app-{i}"),
                uid: ResourceUid::from(format!("uid-{i}")),
            })
            .collect();

        let (collapsed, hidden) =
            compliance_visible_resources(&keys, false, COMPLIANCE_COLLAPSED_RESOURCE_LIMIT);
        assert_eq!(collapsed.len(), 6);
        assert_eq!(hidden, 4);

        let (expanded, hidden_exp) =
            compliance_visible_resources(&keys, true, COMPLIANCE_COLLAPSED_RESOURCE_LIMIT);
        assert_eq!(expanded.len(), 10);
        assert_eq!(hidden_exp, 0);
        assert_eq!(expanded[9].name, "app-9");
    }
}

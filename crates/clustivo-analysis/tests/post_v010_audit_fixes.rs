//! Regression test suite for all 10 post-v0.1.0 audit fixes in `crates/clustivo-analysis`.
//!
//! Pure `std` — zero `tokio`, zero I/O, zero extra dev-dependencies.

use std::collections::BTreeMap;

use clustivo_analysis::{
    LocalPricingConfig, SanitizerOptions, TopologyOptions, aggregate_hubble_l7_summaries,
    analyze_attack_paths_with_scope, analyze_cloud_iam, build_node_topology,
    build_optimization_plan, build_rbac_subject_tree, build_topology, compute_reachability,
    compute_rightsizing_recommendations, detect_rbac_escalation_risks, hubble_flow_window_secs,
    hubble_flows_to_traffic_edges, hubble_summaries_to_traffic_edges_with_window_secs,
    inspect_federation, lint_helm_template_sources, run_sanitizer_with_options,
    scan_orphaned_resources, who_can,
};
use clustivo_types::{
    ClusterConnectionState, ClusterId, ClusterSnapshot, FederationControllerKind, HealthLevel,
    HubbleFlowRecord, HubbleL7Protocol, HubbleVerdict, ObjectKey, OptimizationCategory,
    ReachabilityVerdict, ResourceCategory, ResourceKindRef, ResourceRecord, ResourceUid,
    RightsizingKind, TopologyLayoutKind, TrafficOverlaySource,
};
use serde_json::{Value, json};

const NOW_MS: i64 = 1_760_000_000_000;

fn empty_snapshot(cluster: &str) -> ClusterSnapshot {
    ClusterSnapshot {
        cluster_id: ClusterId::new(cluster),
        cluster_name: cluster.to_owned(),
        server_version: Some("v1.34.0".to_owned()),
        connection_state: ClusterConnectionState::Connected,
        read_only: false,
        namespaces: vec!["default".to_owned(), "prod".to_owned()],
        discovered_kinds: Vec::new(),
        resources_by_kind: BTreeMap::new(),
        control_plane: None,
        captured_at_epoch_ms: NOW_MS,
    }
}

fn kind_ref(
    group: &str,
    version: &str,
    kind: &str,
    plural: &str,
    namespaced: bool,
    category: ResourceCategory,
) -> ResourceKindRef {
    ResourceKindRef {
        group: group.to_owned(),
        version: version.to_owned(),
        kind: kind.to_owned(),
        plural: plural.to_owned(),
        namespaced,
        short_names: Vec::new(),
        category,
    }
}

fn make_record(
    cluster: &str,
    kind: ResourceKindRef,
    ns: Option<&str>,
    name: &str,
    uid: &str,
    summary_json: Option<Value>,
) -> ResourceRecord {
    ResourceRecord {
        key: ObjectKey {
            cluster_id: ClusterId::new(cluster),
            kind,
            namespace: ns.map(str::to_owned),
            name: name.to_owned(),
            uid: ResourceUid::new(uid),
        },
        resource_version: "1".to_owned(),
        created_at_epoch_ms: NOW_MS - 30_000,
        status_phase: "Running".to_owned(),
        health: HealthLevel::Healthy,
        derived_pod_health: None,
        ready_ratio: None,
        restarts: None,
        node_name: None,
        pod_ip: None,
        cpu_request_m: None,
        cpu_limit_m: None,
        cpu_usage_m: None,
        mem_request_bytes: None,
        mem_limit_bytes: None,
        mem_usage_bytes: None,
        labels: BTreeMap::new(),
        annotations: BTreeMap::new(),
        owner_uids: Vec::new(),
        extra_columns: BTreeMap::new(),
        summary_json: summary_json.map(std::sync::Arc::new),
    }
}

fn push_record(snap: &mut ClusterSnapshot, rec: ResourceRecord) {
    let key = rec.key.kind.kind.clone();
    snap.kind_records_mut(key).push(rec);
}

// =========================================================================
// 1. BUG-P5-13: Valid Unquoted PDB `minAvailable: 1` & Single-Replica Scale
// =========================================================================

#[test]
fn bug_p5_13_optimizer_pdb_unquoted_integer_and_single_replica_scale() {
    let mut snap = empty_snapshot("prod");

    // 1-replica Deployment + RS + Pod
    let dep1 = make_record(
        "prod",
        ResourceKindRef::deployment(),
        Some("apps"),
        "solo-api",
        "dep-solo",
        Some(json!({ "spec": { "replicas": 1 } })),
    );
    let mut rs1 = make_record(
        "prod",
        kind_ref(
            "apps",
            "v1",
            "ReplicaSet",
            "replicasets",
            true,
            ResourceCategory::Workloads,
        ),
        Some("apps"),
        "solo-api-abc",
        "rs-solo",
        Some(json!({
            "metadata": {
                "ownerReferences": [{ "uid": "dep-solo", "kind": "Deployment", "name": "solo-api" }]
            }
        })),
    );
    rs1.owner_uids = vec![ResourceUid::new("dep-solo")];
    let mut pod1 = make_record(
        "prod",
        ResourceKindRef::pod(),
        Some("apps"),
        "solo-api-abc-1",
        "pod-solo-1",
        Some(json!({
            "metadata": {
                "ownerReferences": [{ "uid": "rs-solo", "kind": "ReplicaSet", "name": "solo-api-abc" }]
            },
            "spec": { "containers": [{ "name": "api", "image": "acme/api:1.0" }] }
        })),
    );
    pod1.labels.insert("app".to_owned(), "solo-api".to_owned());

    // 2-replica Deployment + RS + Pod
    let dep2 = make_record(
        "prod",
        ResourceKindRef::deployment(),
        Some("apps"),
        "pair-api",
        "dep-pair",
        Some(json!({ "spec": { "replicas": 2 } })),
    );
    let mut rs2 = make_record(
        "prod",
        kind_ref(
            "apps",
            "v1",
            "ReplicaSet",
            "replicasets",
            true,
            ResourceCategory::Workloads,
        ),
        Some("apps"),
        "pair-api-def",
        "rs-pair",
        Some(json!({
            "metadata": {
                "ownerReferences": [{ "uid": "dep-pair", "kind": "Deployment", "name": "pair-api" }]
            }
        })),
    );
    rs2.owner_uids = vec![ResourceUid::new("dep-pair")];
    let mut pod2 = make_record(
        "prod",
        ResourceKindRef::pod(),
        Some("apps"),
        "pair-api-def-1",
        "pod-pair-1",
        Some(json!({
            "metadata": {
                "ownerReferences": [{ "uid": "rs-pair", "kind": "ReplicaSet", "name": "pair-api-def" }]
            },
            "spec": { "containers": [{ "name": "api", "image": "acme/api:1.0" }] }
        })),
    );
    pod2.labels.insert("app".to_owned(), "pair-api".to_owned());

    // 4-replica Deployment + RS + Pod
    let dep4 = make_record(
        "prod",
        ResourceKindRef::deployment(),
        Some("apps"),
        "fleet-api",
        "dep-fleet",
        Some(json!({ "spec": { "replicas": 4 } })),
    );
    let mut rs4 = make_record(
        "prod",
        kind_ref(
            "apps",
            "v1",
            "ReplicaSet",
            "replicasets",
            true,
            ResourceCategory::Workloads,
        ),
        Some("apps"),
        "fleet-api-ghi",
        "rs-fleet",
        Some(json!({
            "metadata": {
                "ownerReferences": [{ "uid": "dep-fleet", "kind": "Deployment", "name": "fleet-api" }]
            }
        })),
    );
    rs4.owner_uids = vec![ResourceUid::new("dep-fleet")];
    let mut pod4 = make_record(
        "prod",
        ResourceKindRef::pod(),
        Some("apps"),
        "fleet-api-ghi-1",
        "pod-fleet-1",
        Some(json!({
            "metadata": {
                "ownerReferences": [{ "uid": "rs-fleet", "kind": "ReplicaSet", "name": "fleet-api-ghi" }]
            },
            "spec": { "containers": [{ "name": "api", "image": "acme/api:1.0" }] }
        })),
    );
    pod4.labels.insert("app".to_owned(), "fleet-api".to_owned());

    for r in [dep1, rs1, pod1, dep2, rs2, pod2, dep4, rs4, pod4] {
        push_record(&mut snap, r);
    }

    let orphans = scan_orphaned_resources(&snap, None, &[], NOW_MS);
    let sanitizer = run_sanitizer_with_options(&snap, &SanitizerOptions::default());
    let plan = build_optimization_plan(&snap, &[], &orphans, &sanitizer, None, None, NOW_MS);

    let pdb_props: Vec<_> = plan
        .proposals
        .iter()
        .filter(|p| p.category == OptimizationCategory::ReliabilityPdb)
        .collect();
    assert_eq!(pdb_props.len(), 3);

    // Never emit invalid quoted `minAvailable: "1"` anywhere.
    for p in &pdb_props {
        assert!(
            !p.after_yaml.contains("minAvailable: \"1\""),
            "invalid quoted integer PDB in {}: {}",
            p.id,
            p.after_yaml
        );
    }

    // Single-replica workload proposes scaling `replicas: 2` alongside unquoted `minAvailable: 1`.
    let solo = pdb_props
        .iter()
        .find(|p| p.id == "opt:pdb:apps:solo-api")
        .expect("solo-api PDB proposal");
    assert!(solo.after_yaml.contains("kind: Deployment"));
    assert!(solo.after_yaml.contains("replicas: 2"));
    assert!(solo.after_yaml.contains("\n---\n"));
    assert!(solo.after_yaml.contains("kind: PodDisruptionBudget"));
    assert!(solo.after_yaml.contains("minAvailable: 1\n"));

    // 2-replica workload emits unquoted integer `minAvailable: 1` without a scale doc.
    let pair = pdb_props
        .iter()
        .find(|p| p.id == "opt:pdb:apps:pair-api")
        .expect("pair-api PDB proposal");
    assert!(!pair.after_yaml.contains("replicas: 2"));
    assert!(pair.after_yaml.contains("minAvailable: 1\n"));

    // 4-replica workload emits quoted percentage `minAvailable: "50%"`.
    let fleet = pdb_props
        .iter()
        .find(|p| p.id == "opt:pdb:apps:fleet-api")
        .expect("fleet-api PDB proposal");
    assert!(fleet.after_yaml.contains("minAvailable: \"50%\"\n"));
}

// =========================================================================
// 2. BUG-P5-10: Hubble Windowed RPS Calculation
// =========================================================================

#[test]
fn bug_p5_10_hubble_windowed_rps_300_flows_over_300s_equals_1_rps() {
    let start_ms = 1_760_000_000_000i64;
    let mut flows = Vec::with_capacity(300);
    for i in 0..300i64 {
        // Spread evenly from t=0s to t=300s (last flow at start_ms + 300_000).
        let ts = if i == 299 {
            start_ms + 300_000
        } else {
            start_ms + i * 1_000
        };
        flows.push(HubbleFlowRecord {
            timestamp_epoch_ms: ts,
            verdict: HubbleVerdict::Forwarded,
            drop_reason: None,
            source_namespace: "prod".to_owned(),
            source_pod: "web-0".to_owned(),
            source_workload: "web".to_owned(),
            dest_namespace: "prod".to_owned(),
            dest_pod: "api-0".to_owned(),
            dest_workload: "api".to_owned(),
            dest_port: 8080,
            protocol: HubbleL7Protocol::Http,
            l7_summary: Some("GET /health -> 200".to_owned()),
            status_code: Some(200),
            latency_ms: Some(12.5),
            is_error: false,
        });
    }

    let window_secs = hubble_flow_window_secs(&flows);
    assert!((window_secs - 300.0).abs() < 1e-6);

    let summaries = aggregate_hubble_l7_summaries(&flows);
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].total_flows, 300);

    let edges_explicit = hubble_summaries_to_traffic_edges_with_window_secs(&summaries, 300.0);
    assert_eq!(edges_explicit.len(), 1);
    assert_eq!(edges_explicit[0].source, TrafficOverlaySource::Hubble);
    assert!(
        (edges_explicit[0].requests_per_sec - 1.0).abs() < 1e-6,
        "expected 1.0 rps, got {}",
        edges_explicit[0].requests_per_sec
    );

    let edges_direct = hubble_flows_to_traffic_edges(&flows);
    assert_eq!(edges_direct.len(), 1);
    assert!(
        (edges_direct[0].requests_per_sec - 1.0).abs() < 1e-6,
        "expected 1.0 rps from flow batch, got {}",
        edges_direct[0].requests_per_sec
    );

    // Zero or invalid window clamps cleanly to >= 1.0s without NaN/Inf.
    let clamped = hubble_summaries_to_traffic_edges_with_window_secs(&summaries, 0.0);
    assert!((clamped[0].requests_per_sec - 300.0).abs() < 1e-6);
}

// =========================================================================
// 3. BUG-15 (Part 4): `:attackpaths` Namespace Filter & Reachability Lateral Hops
// =========================================================================

#[test]
fn bug_15_attack_paths_namespace_scope_and_reachability_lateral_movement() {
    let mut snap = empty_snapshot("prod");
    snap.namespaces = vec!["payments".to_owned(), "staging".to_owned()];

    let ing_kind = kind_ref(
        "networking.k8s.io",
        "v1",
        "Ingress",
        "ingresses",
        true,
        ResourceCategory::Networking,
    );
    let np_kind = kind_ref(
        "networking.k8s.io",
        "v1",
        "NetworkPolicy",
        "networkpolicies",
        true,
        ResourceCategory::Networking,
    );
    let crb_kind = kind_ref(
        "rbac.authorization.k8s.io",
        "v1",
        "ClusterRoleBinding",
        "clusterrolebindings",
        false,
        ResourceCategory::Rbac,
    );
    let sa_kind = kind_ref(
        "",
        "v1",
        "ServiceAccount",
        "serviceaccounts",
        true,
        ResourceCategory::Rbac,
    );

    // Namespace `payments`: public `frontend` -> internal `vault-proxy` (privileged SA)
    push_record(
        &mut snap,
        make_record(
            "prod",
            ing_kind,
            Some("payments"),
            "public-ing",
            "ing-1",
            Some(json!({
                "spec": {
                    "rules": [{
                        "http": {
                            "paths": [{
                                "backend": { "service": { "name": "frontend-svc", "port": { "number": 80 } } }
                            }]
                        }
                    }]
                }
            })),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            ResourceKindRef::service(),
            Some("payments"),
            "frontend-svc",
            "svc-fe",
            Some(json!({ "spec": { "selector": { "app": "frontend" } } })),
        ),
    );
    let mut fe_dep = make_record(
        "prod",
        ResourceKindRef::deployment(),
        Some("payments"),
        "frontend",
        "dep-fe",
        Some(json!({
            "spec": {
                "selector": { "matchLabels": { "app": "frontend" } },
                "template": {
                    "metadata": { "labels": { "app": "frontend" } },
                    "spec": { "containers": [{ "name": "web", "image": "acme/fe:1.0" }] }
                }
            }
        })),
    );
    fe_dep
        .labels
        .insert("app".to_owned(), "frontend".to_owned());
    push_record(&mut snap, fe_dep);

    // Internal `vault-proxy`: NOT directly behind Ingress/Service, but has cluster-admin SA
    let mut vp_dep = make_record(
        "prod",
        ResourceKindRef::deployment(),
        Some("payments"),
        "vault-proxy",
        "dep-vp",
        Some(json!({
            "spec": {
                "selector": { "matchLabels": { "app": "vault-proxy" } },
                "template": {
                    "metadata": { "labels": { "app": "vault-proxy" } },
                    "spec": {
                        "serviceAccountName": "vault-admin-sa",
                        "containers": [{ "name": "proxy", "image": "acme/vp:1.0" }]
                    }
                }
            }
        })),
    );
    vp_dep
        .labels
        .insert("app".to_owned(), "vault-proxy".to_owned());
    push_record(&mut snap, vp_dep);
    push_record(
        &mut snap,
        make_record(
            "prod",
            sa_kind,
            Some("payments"),
            "vault-admin-sa",
            "sa-vp",
            None,
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            crb_kind,
            None,
            "vault-cluster-admin",
            "crb-vp",
            Some(json!({
                "roleRef": { "kind": "ClusterRole", "name": "cluster-admin" },
                "subjects": [{ "kind": "ServiceAccount", "name": "vault-admin-sa", "namespace": "payments" }]
            })),
        ),
    );

    // Unrelated risky pod in `staging` that MUST be excluded when scoped to `payments`.
    push_record(
        &mut snap,
        make_record(
            "prod",
            ResourceKindRef::pod(),
            Some("staging"),
            "staging-privileged",
            "pod-stg",
            Some(json!({
                "spec": {
                    "hostNetwork": true,
                    "containers": [{ "name": "dbg", "securityContext": { "privileged": true } }]
                }
            })),
        ),
    );

    let topo = build_topology(&snap, &TopologyOptions::default());
    let reach_allow = compute_reachability(&snap, "payments");
    let rbac = build_rbac_subject_tree(&snap);
    let iam = analyze_cloud_iam(&snap, NOW_MS);

    // Scoped to `payments`: staging pod is excluded AND `vault-proxy` inherits lateral PublicEntrypoint.
    let report = analyze_attack_paths_with_scope(
        &snap,
        &topo,
        &reach_allow,
        &rbac,
        &iam,
        &[],
        &[],
        Some("payments"),
        NOW_MS,
    );
    assert!(
        report
            .chains
            .iter()
            .all(|c| c.id.starts_with("ap:payments:")),
        "expected only payments chains, got: {:?}",
        report.chains.iter().map(|c| &c.id).collect::<Vec<_>>()
    );
    assert!(
        !report
            .tags_by_object
            .keys()
            .any(|k| k.contains("/staging/")),
        "staging objects must be filtered out of tags_by_object"
    );

    let vp_chain = report
        .chains
        .iter()
        .find(|c| c.id == "ap:payments:deployment:vault-proxy")
        .expect("vault-proxy lateral chain");
    assert!(
        vp_chain
            .risk_tags
            .contains(&clustivo_types::AttackPathRiskTag::PublicEntrypoint),
        "allowed ReachabilityMatrix edge should propagate lateral PublicEntrypoint to vault-proxy"
    );
    assert!(
        vp_chain.hops.iter().any(|h| h.name == "public-ing")
            && vp_chain.hops.iter().any(|h| h.name == "frontend")
            && vp_chain.hops.iter().any(|h| h.name == "vault-proxy"),
        "expected Ingress -> frontend -> vault-proxy lateral hops, got: {:?}",
        vp_chain.hops.iter().map(|h| &h.name).collect::<Vec<_>>()
    );

    // Now add a default-deny Ingress NetworkPolicy on `vault-proxy` so frontend -> vault-proxy is DENIED.
    push_record(
        &mut snap,
        make_record(
            "prod",
            np_kind,
            Some("payments"),
            "deny-vault-ingress",
            "np-vp",
            Some(json!({
                "spec": {
                    "podSelector": { "matchLabels": { "app": "vault-proxy" } },
                    "policyTypes": ["Ingress"],
                    "ingress": []
                }
            })),
        ),
    );
    let reach_deny = compute_reachability(&snap, "payments");
    let denied_report = analyze_attack_paths_with_scope(
        &snap,
        &topo,
        &reach_deny,
        &rbac,
        &iam,
        &[],
        &[],
        Some("payments"),
        NOW_MS,
    );
    let vp_denied = denied_report
        .chains
        .iter()
        .find(|c| c.id == "ap:payments:deployment:vault-proxy")
        .expect("vault-proxy still has privileged SA + NoEgressNetPol");
    assert!(
        !vp_denied
            .risk_tags
            .contains(&clustivo_types::AttackPathRiskTag::PublicEntrypoint),
        "denied ReachabilityMatrix edge must block lateral PublicEntrypoint propagation"
    );
}

// =========================================================================
// 4. BUG-10 (Part 3): RBAC `pods/*` Escalation & `resourceNames` in `who_can`
// =========================================================================

#[test]
fn bug_10_rbac_pods_wildcard_escalation_and_resource_names_who_can() {
    let mut snap = empty_snapshot("rbac");
    let role_kind = kind_ref(
        "rbac.authorization.k8s.io",
        "v1",
        "Role",
        "roles",
        true,
        ResourceCategory::Rbac,
    );
    let rb_kind = kind_ref(
        "rbac.authorization.k8s.io",
        "v1",
        "RoleBinding",
        "rolebindings",
        true,
        ResourceCategory::Rbac,
    );

    push_record(
        &mut snap,
        make_record(
            "rbac",
            role_kind,
            Some("prod"),
            "secret-and-subres",
            "role-1",
            Some(json!({
                "rules": [
                    {
                        "apiGroups": [""],
                        "resources": ["secrets"],
                        "verbs": ["get"],
                        "resourceNames": ["prod-db-password", "tls-key"]
                    },
                    {
                        "apiGroups": [""],
                        "resources": ["pods/*"],
                        "verbs": ["create"]
                    }
                ]
            })),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "rbac",
            rb_kind,
            Some("prod"),
            "reader-binding",
            "rb-1",
            Some(json!({
                "roleRef": { "kind": "Role", "name": "secret-and-subres" },
                "subjects": [{ "kind": "ServiceAccount", "name": "reader", "namespace": "prod" }]
            })),
        ),
    );

    // 1. `detect_rbac_escalation_risks` catches `pods/*` identically to `pods/exec`.
    let tree = build_rbac_subject_tree(&snap);
    let risks = detect_rbac_escalation_risks(&tree);
    assert!(
        risks
            .iter()
            .any(|r| r.subject_name == "reader" && r.risk_code == "RBAC-EXEC"),
        "expected RBAC-EXEC for pods/*, got: {risks:?}"
    );

    // 2. `who_can` surfaces `resourceNames`-scoped secret reader with `(only: ...)` annotation.
    let secret_readers = who_can(&snap, "get", "secrets", Some("prod"));
    assert_eq!(secret_readers.len(), 1);
    assert_eq!(secret_readers[0].subject_name, "reader");
    assert_eq!(
        secret_readers[0].via_role,
        "Role/secret-and-subres (only: prod-db-password,tls-key)"
    );
}

// =========================================================================
// 5. BUG-01 (Part 3): Grouped Topology Argo CD / Flux Group Labels
// =========================================================================

#[test]
fn bug_01_grouped_topology_argo_and_flux_labels_never_cluster_scope() {
    let mut snap = empty_snapshot("gitops");

    // Argo CD resource carrying BOTH `app.kubernetes.io/instance` and `argocd.argoproj.io/instance`
    let mut argo_dep = make_record(
        "gitops",
        ResourceKindRef::deployment(),
        Some("prod"),
        "payments-api",
        "dep-argo",
        None,
    );
    argo_dep.labels.insert(
        "app.kubernetes.io/instance".to_owned(),
        "payments".to_owned(),
    );
    argo_dep.labels.insert(
        "argocd.argoproj.io/instance".to_owned(),
        "payments-argo".to_owned(),
    );

    // Flux resource carrying BOTH `app.kubernetes.io/instance` and `kustomize.toolkit.fluxcd.io/name`
    let mut flux_dep = make_record(
        "gitops",
        ResourceKindRef::deployment(),
        Some("prod"),
        "checkout-api",
        "dep-flux",
        None,
    );
    flux_dep.labels.insert(
        "app.kubernetes.io/instance".to_owned(),
        "checkout".to_owned(),
    );
    flux_dep.labels.insert(
        "kustomize.toolkit.fluxcd.io/name".to_owned(),
        "checkout-ks".to_owned(),
    );

    // Flux resource with empty `helm.toolkit.fluxcd.io/name` marker + `app.kubernetes.io/instance`
    let mut flux_fallback = make_record(
        "gitops",
        ResourceKindRef::deployment(),
        Some("prod"),
        "charts-worker",
        "dep-flux-fb",
        None,
    );
    flux_fallback
        .labels
        .insert("app.kubernetes.io/instance".to_owned(), "charts".to_owned());
    flux_fallback
        .labels
        .insert("helm.toolkit.fluxcd.io/name".to_owned(), String::new());

    push_record(&mut snap, argo_dep);
    push_record(&mut snap, flux_dep);
    push_record(&mut snap, flux_fallback);

    let graph = build_topology(
        &snap,
        &TopologyOptions {
            layout: TopologyLayoutKind::Grouped,
            ..TopologyOptions::default()
        },
    );

    assert!(
        !graph.groups.iter().any(|g| g.title == "Cluster Scope"),
        "GitOps resources must never fall into Cluster Scope: {:?}",
        graph.groups
    );
    assert!(
        graph
            .groups
            .iter()
            .any(|g| g.kind == "argocd" && g.title == "Argo CD: payments-argo"),
        "expected Argo CD group, got: {:?}",
        graph.groups
    );
    assert!(
        graph
            .groups
            .iter()
            .any(|g| g.kind == "flux" && g.title == "Flux: checkout-ks"),
        "expected Flux kustomize group, got: {:?}",
        graph.groups
    );
    assert!(
        graph
            .groups
            .iter()
            .any(|g| g.kind == "flux" && g.title == "Flux: charts"),
        "expected Flux fallback group, got: {:?}",
        graph.groups
    );
}

// =========================================================================
// 6. BUG-05 (Part 3): Cilium `nodeSelector` & Entity/CIDR/FQDN Over-Matching
// =========================================================================

#[test]
fn bug_05_cilium_node_selector_and_entity_cidr_fqdn_overmatching() {
    let mut snap = empty_snapshot("cilium");
    let cnp_kind = kind_ref(
        "cilium.io",
        "v2",
        "CiliumNetworkPolicy",
        "ciliumnetworkpolicies",
        true,
        ResourceCategory::Networking,
    );
    let ccnp_kind = kind_ref(
        "cilium.io",
        "v2",
        "CiliumClusterwideNetworkPolicy",
        "ciliumclusterwidenetworkpolicies",
        false,
        ResourceCategory::Networking,
    );

    let mut web = make_record(
        "cilium",
        ResourceKindRef::deployment(),
        Some("prod"),
        "web",
        "dep-web",
        Some(json!({ "spec": { "template": { "metadata": { "labels": { "app": "web" } } } } })),
    );
    web.labels.insert("app".to_owned(), "web".to_owned());

    let mut api = make_record(
        "cilium",
        ResourceKindRef::deployment(),
        Some("prod"),
        "api",
        "dep-api",
        Some(json!({ "spec": { "template": { "metadata": { "labels": { "app": "api" } } } } })),
    );
    api.labels.insert("app".to_owned(), "api".to_owned());

    // 1. CCNP with `nodeSelector` and NO `endpointSelector`: MUST be ignored for pods.
    let ccnp_node = make_record(
        "cilium",
        ccnp_kind,
        None,
        "host-firewall",
        "ccnp-1",
        Some(json!({
            "spec": {
                "nodeSelector": { "matchLabels": { "role": "worker" } },
                "ingress": [{ "fromEntities": ["host"] }]
            }
        })),
    );
    push_record(&mut snap, web);
    push_record(&mut snap, api);
    push_record(&mut snap, ccnp_node);

    let matrix_node_only = compute_reachability(&snap, "prod");
    let cell = |m: &clustivo_types::ReachabilityMatrix, s: &str, d: &str| {
        let si = m.workloads.iter().position(|w| w == s).unwrap();
        let di = m.workloads.iter().position(|w| w == d).unwrap();
        m.cells
            .iter()
            .find(|c| c.src_idx == si && c.dst_idx == di)
            .unwrap()
            .verdict
    };
    assert_eq!(
        cell(&matrix_node_only, "web", "api"),
        ReachabilityVerdict::Allow,
        "nodeSelector CCNP must not isolate internal pods"
    );

    // 2. CNP allowing only `fromEntities: ["world"]` on `api` must NOT allow internal `web` -> `api`.
    push_record(
        &mut snap,
        make_record(
            "cilium",
            cnp_kind.clone(),
            Some("prod"),
            "api-world-only",
            "cnp-world",
            Some(json!({
                "spec": {
                    "endpointSelector": { "matchLabels": { "app": "api" } },
                    "ingress": [{ "fromEntities": ["world"] }]
                }
            })),
        ),
    );
    let matrix_world = compute_reachability(&snap, "prod");
    assert_eq!(
        cell(&matrix_world, "web", "api"),
        ReachabilityVerdict::Deny,
        "fromEntities: [world] must not match internal pod peers"
    );

    // 3. CNP with `toFQDNs` only on `web` must NOT allow egress to internal `api`.
    let mut snap_fqdn = empty_snapshot("cilium");
    push_record(
        &mut snap_fqdn,
        make_record(
            "cilium",
            ResourceKindRef::deployment(),
            Some("prod"),
            "web",
            "dep-w",
            Some(json!({ "spec": { "template": { "metadata": { "labels": { "app": "web" } } } } })),
        ),
    );
    push_record(
        &mut snap_fqdn,
        make_record(
            "cilium",
            ResourceKindRef::deployment(),
            Some("prod"),
            "api",
            "dep-a",
            Some(json!({ "spec": { "template": { "metadata": { "labels": { "app": "api" } } } } })),
        ),
    );
    push_record(
        &mut snap_fqdn,
        make_record(
            "cilium",
            cnp_kind.clone(),
            Some("prod"),
            "web-fqdn-only",
            "cnp-fqdn",
            Some(json!({
                "spec": {
                    "endpointSelector": { "matchLabels": { "app": "web" } },
                    "egress": [{ "toFQDNs": [{ "matchName": "api.stripe.com" }] }]
                }
            })),
        ),
    );
    let matrix_fqdn = compute_reachability(&snap_fqdn, "prod");
    assert_eq!(
        cell(&matrix_fqdn, "web", "api"),
        ReachabilityVerdict::Deny,
        "toFQDNs without toEndpoints must not match internal pod peers"
    );

    // 4. CNP with `fromEntities: ["cluster"]` DOES allow internal pod peers.
    let mut snap_cluster = empty_snapshot("cilium");
    push_record(
        &mut snap_cluster,
        make_record(
            "cilium",
            ResourceKindRef::deployment(),
            Some("prod"),
            "web",
            "dep-w2",
            Some(json!({ "spec": { "template": { "metadata": { "labels": { "app": "web" } } } } })),
        ),
    );
    push_record(
        &mut snap_cluster,
        make_record(
            "cilium",
            ResourceKindRef::deployment(),
            Some("prod"),
            "api",
            "dep-a2",
            Some(json!({ "spec": { "template": { "metadata": { "labels": { "app": "api" } } } } })),
        ),
    );
    push_record(
        &mut snap_cluster,
        make_record(
            "cilium",
            cnp_kind,
            Some("prod"),
            "api-cluster-entity",
            "cnp-cluster",
            Some(json!({
                "spec": {
                    "endpointSelector": { "matchLabels": { "app": "api" } },
                    "ingress": [{ "fromEntities": ["cluster"] }]
                }
            })),
        ),
    );
    let matrix_cluster = compute_reachability(&snap_cluster, "prod");
    assert_eq!(
        cell(&matrix_cluster, "web", "api"),
        ReachabilityVerdict::Allow,
        "fromEntities: [cluster] must match internal pod peers"
    );
}

// =========================================================================
// 7. BUG-14 (Part 3): Rightsizing Standalone `Pod` Invalid Patch Guard
// =========================================================================

#[test]
fn bug_14_rightsizing_standalone_pod_suppresses_invalid_patch() {
    let mut snap = empty_snapshot("cap");

    // Standalone Pod 1: MissingRequests
    let mut pod_missing = make_record(
        "cap",
        ResourceKindRef::pod(),
        Some("prod"),
        "standalone-missing",
        "pod-m",
        Some(json!({ "spec": { "containers": [{ "name": "app" }] } })),
    );
    pod_missing.cpu_request_m = None;
    pod_missing.mem_request_bytes = None;

    // Standalone Pod 2: OomRisk
    let mut pod_oom = make_record(
        "cap",
        ResourceKindRef::pod(),
        Some("prod"),
        "standalone-oom",
        "pod-o",
        Some(json!({ "spec": { "containers": [{ "name": "app" }] } })),
    );
    pod_oom.cpu_request_m = Some(500);
    pod_oom.mem_request_bytes = Some(512 * 1024 * 1024);
    pod_oom.mem_limit_bytes = Some(512 * 1024 * 1024);
    pod_oom.cpu_usage_m = Some(250);
    pod_oom.mem_usage_bytes = Some(480 * 1024 * 1024);

    // Standalone Pod 3: Overprovisioned / Idle
    let mut pod_over = make_record(
        "cap",
        ResourceKindRef::pod(),
        Some("prod"),
        "standalone-over",
        "pod-ov",
        Some(json!({ "spec": { "containers": [{ "name": "app" }] } })),
    );
    pod_over.cpu_request_m = Some(4000);
    pod_over.mem_request_bytes = Some(4 * 1024 * 1024 * 1024);
    pod_over.cpu_usage_m = Some(50);
    pod_over.mem_usage_bytes = Some(64 * 1024 * 1024);

    // Deployment-owned overprovisioned Pod: MUST still emit a Deployment patch.
    let dep = make_record(
        "cap",
        ResourceKindRef::deployment(),
        Some("prod"),
        "managed-web",
        "dep-web",
        Some(json!({ "spec": { "replicas": 2 } })),
    );
    let mut rs = make_record(
        "cap",
        kind_ref(
            "apps",
            "v1",
            "ReplicaSet",
            "replicasets",
            true,
            ResourceCategory::Workloads,
        ),
        Some("prod"),
        "managed-web-123",
        "rs-web",
        Some(json!({
            "metadata": {
                "ownerReferences": [{ "uid": "dep-web", "kind": "Deployment", "name": "managed-web" }]
            }
        })),
    );
    rs.owner_uids = vec![ResourceUid::new("dep-web")];
    let mut managed_pod = make_record(
        "cap",
        ResourceKindRef::pod(),
        Some("prod"),
        "managed-web-123-a",
        "pod-managed",
        Some(json!({
            "metadata": {
                "ownerReferences": [{ "uid": "rs-web", "kind": "ReplicaSet", "name": "managed-web-123" }]
            },
            "spec": { "containers": [{ "name": "web" }] }
        })),
    );
    managed_pod.cpu_request_m = Some(4000);
    managed_pod.mem_request_bytes = Some(4 * 1024 * 1024 * 1024);
    managed_pod.cpu_usage_m = Some(50);
    managed_pod.mem_usage_bytes = Some(64 * 1024 * 1024);

    for r in [pod_missing, pod_oom, pod_over, dep, rs, managed_pod] {
        push_record(&mut snap, r);
    }

    let recs = compute_rightsizing_recommendations(&[&snap], &LocalPricingConfig::default());
    for standalone_name in ["standalone-missing", "standalone-oom", "standalone-over"] {
        let rec = recs
            .iter()
            .find(|r| r.pod_name == standalone_name)
            .unwrap_or_else(|| panic!("expected recommendation for {standalone_name}"));
        assert!(
            rec.patch_yaml.is_none(),
            "standalone Pod {standalone_name} ({:?}) must not emit invalid kind: Pod patch: {:?}",
            rec.kind,
            rec.patch_yaml
        );
    }

    let managed = recs
        .iter()
        .find(|r| r.pod_name == "managed-web-123-a")
        .expect("managed-web recommendation");
    assert!(matches!(
        managed.kind,
        RightsizingKind::Idle | RightsizingKind::Overprovisioned
    ));
    let patch = managed
        .patch_yaml
        .as_deref()
        .expect("Deployment-owned pod must still produce patch_yaml");
    assert!(patch.contains("kind: Deployment"));
}

// =========================================================================
// 8. BUG-03 (Part 3): `build_node_topology` Excludes Terminated Pods
// =========================================================================

#[test]
fn bug_03_node_topology_excludes_terminated_pods_from_ratios() {
    let mut snap = empty_snapshot("nodes");
    let mut node = make_record(
        "nodes",
        ResourceKindRef::node(),
        None,
        "worker-1",
        "node-1",
        Some(json!({
            "status": {
                "allocatable": {
                    "cpu": "4",
                    "memory": "8Gi",
                    "pods": "110",
                    "nvidia.com/gpu": "2"
                }
            }
        })),
    );
    node.labels.insert(
        "topology.kubernetes.io/region".to_owned(),
        "us-east-1".to_owned(),
    );
    node.labels.insert(
        "topology.kubernetes.io/zone".to_owned(),
        "us-east-1a".to_owned(),
    );
    push_record(&mut snap, node);

    // 1 active Running pod: 1000m CPU, 1GiB RAM, 1 GPU
    let mut active_pod = make_record(
        "nodes",
        ResourceKindRef::pod(),
        Some("prod"),
        "active-worker",
        "pod-active",
        Some(json!({
            "spec": {
                "nodeName": "worker-1",
                "containers": [{ "name": "app", "resources": { "requests": { "nvidia.com/gpu": "1" } } }]
            },
            "status": { "phase": "Running" }
        })),
    );
    active_pod.node_name = Some("worker-1".to_owned());
    active_pod.cpu_request_m = Some(1000);
    active_pod.mem_request_bytes = Some(1024 * 1024 * 1024);
    push_record(&mut snap, active_pod);

    // 50 Succeeded + 10 Failed Job pods on the same node
    for i in 0..60 {
        let phase = if i < 50 { "Succeeded" } else { "Failed" };
        let mut p = make_record(
            "nodes",
            ResourceKindRef::pod(),
            Some("batch"),
            &format!("job-pod-{i:02}"),
            &format!("pod-term-{i}"),
            Some(json!({
                "spec": {
                    "nodeName": "worker-1",
                    "containers": [{ "name": "job", "resources": { "requests": { "nvidia.com/gpu": "1" } } }]
                },
                "status": { "phase": phase }
            })),
        );
        p.status_phase = phase.to_owned();
        p.node_name = Some("worker-1".to_owned());
        p.cpu_request_m = Some(1000);
        p.mem_request_bytes = Some(1024 * 1024 * 1024);
        push_record(&mut snap, p);
    }

    let topo = build_node_topology(&snap);
    let card = &topo.regions[0].zones[0].nodes[0];
    assert_eq!(card.cpu.requested, 1000);
    assert!((card.cpu.requested_ratio - 0.25).abs() < 1e-4);
    assert_eq!(card.memory.requested, 1024 * 1024 * 1024);
    assert_eq!(card.gpu_requested, 1);
    assert_eq!(card.pods_ratio.requested, 1);
    assert_eq!(card.pods_ratio.actual, Some(1));
}

// =========================================================================
// 9. BUG-P5-29: `TPL-001` Multi-Line Helm Comments & Unclosed Delimiters
// =========================================================================

#[test]
fn bug_p5_29_tpl_001_multiline_helm_comments_and_unclosed_delimiters() {
    let helpers_tpl = r#"{{/*
Expand the name of the chart.
Supports references like {{ .Chart.Name }} inside multi-line doc comments!
*/}}
{{- define "mychart.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- /*
Another multi-line comment with trim markers and toYaml example
*/ -}}
{{- if and
    .Values.enabled
    .Values.replicas
-}}
enabled: true
{{- end }}
"#;

    let clean_diags = lint_helm_template_sources(
        &[("templates/_helpers.tpl".to_owned(), helpers_tpl.to_owned())],
        Some("v1.34.0"),
    );
    assert!(
        clean_diags.is_empty(),
        "valid _helpers.tpl multi-line comments must emit zero diagnostics, got: {clean_diags:?}"
    );

    // Unclosed comment block at EOF -> TPL-001
    let unclosed_comment = "{{/*\nforgot to close this header\n";
    let comment_diags = lint_helm_template_sources(
        &[(
            "templates/bad-comment.tpl".to_owned(),
            unclosed_comment.to_owned(),
        )],
        None,
    );
    assert!(
        comment_diags.iter().any(|d| d.rule_id == "TPL-001"),
        "expected TPL-001 for unclosed comment, got: {comment_diags:?}"
    );

    // Stray closing `}}` -> TPL-001
    let stray_close = "name: foo }}\n";
    let stray_diags = lint_helm_template_sources(
        &[("templates/stray.yaml".to_owned(), stray_close.to_owned())],
        None,
    );
    assert!(
        stray_diags
            .iter()
            .any(|d| d.rule_id == "TPL-001" && d.line_no == Some(1)),
        "expected TPL-001 on line 1 for stray '}}}}', got: {stray_diags:?}"
    );
}

// =========================================================================
// 10. BUG-P5-26: Federation Karmada Policy, Fleet State & Query-Token Strip
// =========================================================================

#[test]
fn bug_p5_26_federation_karmada_policy_fleet_state_and_query_redaction() {
    let mut snap = empty_snapshot("hub");

    // 1. Unscheduled Karmada PropagationPolicy (no ResourceBinding confirms readiness)
    push_record(
        &mut snap,
        make_record(
            "hub",
            kind_ref(
                "policy.karmada.io",
                "v1alpha1",
                "PropagationPolicy",
                "propagationpolicies",
                true,
                ResourceCategory::Custom,
            ),
            Some("prod"),
            "unscheduled-pp",
            "pp-1",
            Some(json!({
                "spec": {
                    "resourceSelectors": [{ "kind": "Deployment", "name": "api" }],
                    "placement": { "clusterAffinity": { "clusterNames": ["eu", "us"] } }
                }
            })),
        ),
    );

    // 2. Karmada PropagationPolicy WITH a confirming ResourceBinding (1/2 applied)
    push_record(
        &mut snap,
        make_record(
            "hub",
            kind_ref(
                "policy.karmada.io",
                "v1alpha1",
                "PropagationPolicy",
                "propagationpolicies",
                true,
                ResourceCategory::Custom,
            ),
            Some("prod"),
            "bound-pp",
            "pp-2",
            Some(json!({
                "spec": {
                    "resourceSelectors": [{ "kind": "Deployment", "name": "web" }],
                    "placement": { "clusterAffinity": { "clusterNames": ["eu", "us"] } }
                }
            })),
        ),
    );
    let mut rb = make_record(
        "hub",
        kind_ref(
            "work.karmada.io",
            "v1alpha2",
            "ResourceBinding",
            "resourcebindings",
            true,
            ResourceCategory::Custom,
        ),
        Some("prod"),
        "web-deployment",
        "rb-web",
        Some(json!({
            "spec": {
                "resource": { "kind": "Deployment", "name": "web" },
                "clusters": [{ "name": "eu" }, { "name": "us" }]
            },
            "status": {
                "aggregatedStatus": [
                    { "clusterName": "eu", "applied": true },
                    { "clusterName": "us", "applied": false }
                ]
            }
        })),
    );
    rb.labels.insert(
        "propagationpolicy.karmada.io/name".to_owned(),
        "bound-pp".to_owned(),
    );
    push_record(&mut snap, rb);

    // 3. Rancher Fleet Cluster with `status.display.state = "Active"`
    push_record(
        &mut snap,
        make_record(
            "hub",
            kind_ref(
                "fleet.cattle.io",
                "v1alpha1",
                "Cluster",
                "clusters",
                true,
                ResourceCategory::Custom,
            ),
            Some("fleet-default"),
            "edge-cluster",
            "fc-1",
            Some(json!({
                "status": {
                    "display": { "state": "Active" },
                    "conditions": [{ "type": "Ready", "status": "True" }],
                    "summary": { "ready": 4, "desiredReady": 5 }
                }
            })),
        ),
    );

    // 4. Rancher Fleet GitRepo with query-string private_token
    push_record(
        &mut snap,
        make_record(
            "hub",
            kind_ref(
                "fleet.cattle.io",
                "v1alpha1",
                "GitRepo",
                "gitrepos",
                true,
                ResourceCategory::Custom,
            ),
            Some("fleet-default"),
            "token-repo",
            "gr-tok",
            Some(json!({
                "spec": {
                    "repo": "https://gitlab.internal/platform/fleet.git?private_token=glpat-superSecret999&ref=main",
                    "branch": "main"
                },
                "status": { "desiredReadyClusters": 2, "readyClusters": 2 }
            })),
        ),
    );

    let report = inspect_federation(&snap, NOW_MS);

    let unsched = report
        .bindings
        .iter()
        .find(|b| b.policy_or_repo_name == "unscheduled-pp")
        .expect("unscheduled-pp");
    assert_eq!(unsched.desired_clusters, 2);
    assert_eq!(
        unsched.ready_clusters, 0,
        "unscheduled PropagationPolicy must not report fake 100% ready"
    );
    assert_eq!(unsched.health, HealthLevel::Pending);

    let bound = report
        .bindings
        .iter()
        .find(|b| b.policy_or_repo_name == "bound-pp")
        .expect("bound-pp");
    assert_eq!(bound.desired_clusters, 2);
    assert_eq!(bound.ready_clusters, 1);
    assert_eq!(bound.health, HealthLevel::Warning);

    let fleet_member = report
        .member_clusters
        .iter()
        .find(|m| m.controller == FederationControllerKind::RancherFleet)
        .expect("fleet member");
    assert_eq!(
        fleet_member.k8s_version, None,
        "status.display.state must not populate k8s_version"
    );
    assert!(
        fleet_member.summary.contains("Active"),
        "expected display state in summary, got: {}",
        fleet_member.summary
    );

    let gitrepo = report
        .bindings
        .iter()
        .find(|b| b.policy_or_repo_name == "token-repo")
        .expect("token-repo");
    assert!(!gitrepo.target_resource.contains("glpat-superSecret999"));
    assert!(!gitrepo.target_resource.contains("private_token"));
    assert_eq!(
        gitrepo.target_resource,
        "https://gitlab.internal/platform/fleet.git@main"
    );
}

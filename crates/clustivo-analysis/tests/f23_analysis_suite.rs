//! Comprehensive pure-Rust regression & expansion test suite covering:
//! - ALL Track 2 `clustivo-analysis` bug fixes (T2-01..T2-36)
//! - ALL 8 `F-23` pure analysis modules (`F-23.3`..`F-23.10`)

use std::collections::{BTreeMap, HashSet};

use clustivo_analysis::{
    LocalPricingConfig, MAX_HUBBLE_FLOWS, MAX_RUNTIME_ALERTS, RightsizingKind, SanitizerOptions,
    TopologyOptions, aggregate_hubble_l7_summaries, analyze_attack_paths,
    analyze_attack_paths_with_runtime, analyze_cloud_iam, assess_drain_pdb_risks,
    assess_workload_reliability, build_correlated_incidents, build_node_topology,
    build_optimization_plan, build_rbac_subject_tree, build_topology, build_xray_tree,
    canonical_attack_object_key, compute_pod_startup_waterfall, compute_pvc_disk_usage,
    compute_reachability, compute_rightsizing_recommendations, compute_yaml_blame,
    dedup_runtime_alerts, derive_cronjob_status, derive_workload_status_from_snapshot,
    export_jsonpath_csv, export_sarif_2_1_0, extract_pod_resize_status, extract_workload_idp_cards,
    global_search_snapshots, hubble_summaries_to_traffic_edges, inspect_cluster_api,
    inspect_federation, inspect_pipelines, lint_helm_template_sources, lint_kustomization_yaml,
    lint_rendered_manifests, parse_falco_event_json, parse_hubble_flow_json_line,
    parse_hubble_flow_ndjson, parse_policy_reports_in_namespace, parse_tetragon_event_json,
    parse_tetragon_tracing_policies, render_minimal_unified_diff, run_sanitizer_with_options,
    scan_orphaned_resources, scan_orphaned_resources_with_verified_crds,
};
use clustivo_types::{
    AttackPathRiskTag, ClusterConnectionState, ClusterId, ClusterSnapshot,
    FederationControllerKind, GlobalSearchQuery, HealthLevel, HubbleL7Protocol, HubbleVerdict,
    JsonPathQueryResult, JsonPathQueryRow, KubeletNodeStats, KubeletVolumeStat, MetricsSourceKind,
    ObjectKey, OptimizationCategory, PipelineEngineKind, RenderedTemplateDoc, ResourceCategory,
    ResourceKindRef, ResourceRecord, ResourceUid, RuntimeAlertCategory, RuntimeSecurityAlert,
    RuntimeSecuritySource, SanitizerSeverity, SecuritySeverity, TopologyRelationKind,
    TrafficOverlaySource,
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
        ready_ratio: Some((1, 1)),
        restarts: Some(0),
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

fn sa_kind() -> ResourceKindRef {
    kind_ref(
        "",
        "v1",
        "ServiceAccount",
        "serviceaccounts",
        true,
        ResourceCategory::Rbac,
    )
}

fn cm_kind() -> ResourceKindRef {
    kind_ref(
        "",
        "v1",
        "ConfigMap",
        "configmaps",
        true,
        ResourceCategory::Config,
    )
}

fn secret_kind() -> ResourceKindRef {
    kind_ref(
        "",
        "v1",
        "Secret",
        "secrets",
        true,
        ResourceCategory::Config,
    )
}

fn push_record(snap: &mut ClusterSnapshot, rec: ResourceRecord) {
    let key = rec.key.kind.canonical_key();
    snap.kind_records_mut(key).push(rec);
}

// =========================================================================
// Track 2 Regressions: T2-01 & T2-02 (orphans.rs)
// =========================================================================

#[test]
fn t2_01_t2_02_orphans_crd_gating_selectorless_service_and_httproute_filters() {
    let mut snap = empty_snapshot("prod");
    let crd_kind = kind_ref(
        "apiextensions.k8s.io",
        "v1",
        "CustomResourceDefinition",
        "customresourcedefinitions",
        false,
        ResourceCategory::Custom,
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            crd_kind,
            None,
            "certificates.cert-manager.io",
            "crd-cert",
            Some(json!({ "spec": { "names": { "kind": "Certificate" } } })),
        ),
    );

    // Selector-less Service (manual external DB) when no Endpoints/EndpointSlice are in snapshot
    push_record(
        &mut snap,
        make_record(
            "prod",
            ResourceKindRef::service(),
            Some("prod"),
            "external-postgres",
            "svc-ext-db",
            Some(json!({ "spec": { "type": "ClusterIP" } })),
        ),
    );

    // HTTPRoutes with RequestRedirect, DirectResponse, and non-Service backendRef (ServiceImport)
    let hr_kind = kind_ref(
        "gateway.networking.k8s.io",
        "v1",
        "HTTPRoute",
        "httproutes",
        true,
        ResourceCategory::Networking,
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            hr_kind.clone(),
            Some("prod"),
            "http-to-https",
            "hr-redir",
            Some(json!({
                "spec": {
                    "rules": [{ "filters": [{ "type": "RequestRedirect" }] }]
                }
            })),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            hr_kind.clone(),
            Some("prod"),
            "static-health",
            "hr-direct",
            Some(json!({
                "spec": {
                    "rules": [{ "filters": [{ "type": "DirectResponse" }] }]
                }
            })),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            hr_kind,
            Some("prod"),
            "mcs-route",
            "hr-mcs",
            Some(json!({
                "spec": {
                    "rules": [{
                        "backendRefs": [{ "kind": "ServiceImport", "name": "global-api" }]
                    }]
                }
            })),
        ),
    );

    let rep = scan_orphaned_resources(&snap, None, &[], NOW_MS);
    assert!(
        rep.entries.is_empty(),
        "expected 0 orphans on partial snapshot, got: {:?}",
        rep.entries.iter().map(|e| &e.key.name).collect::<Vec<_>>()
    );

    // Explicit verified zero-instance CRD set flags the CRD cleanly.
    let mut verified = HashSet::new();
    verified.insert("certificates.cert-manager.io".to_owned());
    let rep_verified =
        scan_orphaned_resources_with_verified_crds(&snap, None, &[], Some(&verified), NOW_MS);
    assert_eq!(rep_verified.entries.len(), 1);
    assert_eq!(
        rep_verified.entries[0].key.name,
        "certificates.cert-manager.io"
    );
}

// =========================================================================
// Track 2 Regressions: T2-05 & T2-29 (rightsizing.rs & capacity.rs)
// =========================================================================

#[test]
fn t2_05_extract_pod_resize_status_includes_init_container_sidecars() {
    let pod = make_record(
        "prod",
        ResourceKindRef::pod(),
        Some("prod"),
        "web-0",
        "pod-web-0",
        Some(json!({
            "status": {
                "resize": "InProgress",
                "initContainerStatuses": [{
                    "name": "envoy-sidecar",
                    "allocatedResources": { "cpu": "250m", "memory": "128Mi" }
                }],
                "containerStatuses": [{
                    "name": "app",
                    "allocatedResources": { "cpu": "500m", "memory": "512Mi" }
                }]
            }
        })),
    );
    let status = extract_pod_resize_status(&pod).expect("resize status");
    assert!(status.allocated_resources.contains_key("envoy-sidecar"));
    assert!(status.allocated_resources.contains_key("app"));
    assert_eq!(status.allocated_resources["envoy-sidecar"]["cpu"], "250m");
}

#[test]
fn t2_29_missing_requests_one_sided_and_pod_anti_affinity_warnings() {
    let mut snap = empty_snapshot("prod");
    for n in ["node-a", "node-b"] {
        push_record(
            &mut snap,
            make_record("prod", ResourceKindRef::node(), None, n, n, None),
        );
    }

    let dep = make_record(
        "prod",
        ResourceKindRef::deployment(),
        Some("prod"),
        "checkout",
        "dep-chk",
        Some(json!({
            "spec": {
                "replicas": 2,
                "selector": { "matchLabels": { "app": "checkout" } },
                "template": {
                    "metadata": { "labels": { "app": "checkout" } },
                    "spec": {
                        "affinity": {
                            "podAntiAffinity": {
                                "requiredDuringSchedulingIgnoredDuringExecution": [{
                                    "topologyKey": "kubernetes.io/hostname"
                                }]
                            }
                        }
                    }
                }
            }
        })),
    );
    push_record(&mut snap, dep);

    // PDB exists and allows disruption, so hard podAntiAffinity must surface as a drain risk!
    let pdb_kind = kind_ref(
        "policy",
        "v1",
        "PodDisruptionBudget",
        "poddisruptionbudgets",
        true,
        ResourceCategory::Workloads,
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            pdb_kind,
            Some("prod"),
            "checkout-pdb",
            "pdb-chk",
            Some(json!({
                "spec": { "minAvailable": 1, "selector": { "matchLabels": { "app": "checkout" } } },
                "status": { "disruptionsAllowed": 1 }
            })),
        ),
    );

    let mut pod = make_record(
        "prod",
        ResourceKindRef::pod(),
        Some("prod"),
        "checkout-0",
        "pod-chk-0",
        Some(json!({
            "metadata": { "ownerReferences": [{ "uid": "dep-chk", "kind": "Deployment", "name": "checkout" }] },
            "spec": { "containers": [{ "name": "app" }] }
        })),
    );
    pod.labels.insert("app".to_owned(), "checkout".to_owned());
    pod.node_name = Some("node-a".to_owned());
    // Only CPU request is set; memory request is 0 -> MUST flag MissingRequests!
    pod.cpu_request_m = Some(250);
    pod.mem_request_bytes = Some(0);
    push_record(&mut snap, pod.clone());

    let recs = compute_rightsizing_recommendations(&[&snap], &LocalPricingConfig::default());
    assert!(
        recs.iter()
            .any(|r| r.pod_name == "checkout-0" && r.kind == RightsizingKind::MissingRequests),
        "one-sided missing memory request must flag MissingRequests"
    );

    let guardrail = assess_workload_reliability(&snap, &pod);
    assert!(guardrail.has_pod_anti_affinity);
    assert!(
        guardrail
            .warnings
            .iter()
            .any(|w| w.contains("podAntiAffinity")),
        "expected podAntiAffinity warning, got: {:?}",
        guardrail.warnings
    );

    let drain_risks = assess_drain_pdb_risks(&snap, "node-a");
    assert!(
        drain_risks
            .iter()
            .any(|r| r.reason.contains("podAntiAffinity")),
        "expected podAntiAffinity drain risk, got: {drain_risks:?}"
    );
}

// =========================================================================
// Track 2 Regressions: T2-06, T2-07, T2-08 (startup_waterfall & incidents)
// =========================================================================

#[test]
fn t2_06_t2_08_startup_waterfall_regarding_no_cross_pod_leak_and_restarted_pod() {
    let key = ObjectKey {
        cluster_id: ClusterId::new("prod"),
        kind: ResourceKindRef::pod(),
        namespace: Some("prod".to_owned()),
        name: "api-0".to_owned(),
        uid: ResourceUid::new("pod-api-0"),
    };
    let pod_json = json!({
        "metadata": { "creationTimestamp": "2026-04-12T10:00:00Z" },
        "spec": { "nodeName": "worker-1" },
        "status": {
            "conditions": [
                { "type": "PodScheduled", "status": "True", "lastTransitionTime": "2026-04-12T10:00:02Z" },
                { "type": "Ready", "status": "True", "lastTransitionTime": "2026-04-12T10:00:15Z" }
            ],
            "containerStatuses": [{
                "name": "app",
                "restartCount": 3,
                "lastState": { "terminated": { "startedAt": "2026-04-12T10:00:10Z" } },
                // Hours-later restart MUST NOT inflate total_duration_ms!
                "state": { "running": { "startedAt": "2026-04-12T18:00:00Z" } }
            }]
        }
    });

    let events = vec![
        // events.k8s.io/v1 event using `regarding` + `series.lastObservedTime` for this Pod
        json!({
            "reason": "Pulled",
            "series": { "lastObservedTime": "2026-04-12T10:00:08Z" },
            "regarding": { "uid": "pod-api-0", "name": "api-0", "namespace": "prod" }
        }),
        // Foreign pod event with `regarding` (must NOT leak!)
        json!({
            "reason": "Pulled",
            "eventTime": "2026-04-12T10:55:00Z",
            "regarding": { "uid": "pod-other", "name": "other-0", "namespace": "prod" }
        }),
        // Event with neither `regarding` nor `involvedObject` (must NOT leak!)
        json!({
            "reason": "Pulled",
            "eventTime": "2026-04-12T10:59:00Z"
        }),
    ];

    let wf = compute_pod_startup_waterfall(&key, &pod_json, &events);
    assert!(wf.is_ready);
    assert_eq!(wf.total_duration_ms, 15_000);
}

#[test]
fn t2_07_t2_08_incidents_regarding_series_last_observed_and_root_polarity() {
    let mut snap = empty_snapshot("prod");
    let mut dep = make_record(
        "prod",
        ResourceKindRef::deployment(),
        Some("prod"),
        "orders",
        "dep-orders",
        Some(json!({ "spec": { "selector": { "matchLabels": { "app": "orders" } } } })),
    );
    dep.health = HealthLevel::Warning;
    dep.created_at_epoch_ms = NOW_MS - 60_000;
    push_record(&mut snap, dep);

    let mut pod = make_record(
        "prod",
        ResourceKindRef::pod(),
        Some("prod"),
        "orders-0",
        "pod-orders-0",
        Some(json!({
            "metadata": { "ownerReferences": [{ "uid": "dep-orders", "kind": "Deployment", "name": "orders" }] }
        })),
    );
    pod.owner_uids = vec![ResourceUid::new("dep-orders")];
    pod.health = HealthLevel::Error;
    pod.created_at_epoch_ms = NOW_MS - 60_000;
    push_record(&mut snap, pod);

    let topo = build_topology(&snap, &TopologyOptions::default());

    // events.k8s.io/v1 Warning event with old eventTime (>10m ago) but fresh series.lastObservedTime
    // 2025-10-09T08:53:20Z == 1_760_000_000_000ms
    let events = vec![json!({
        "type": "Warning",
        "reason": "BackOff",
        "eventTime": "2020-01-01T00:00:00Z",
        "series": { "count": 5, "lastObservedTime": "2025-10-09T08:52:20Z" },
        "regarding": { "kind": "Pod", "namespace": "prod", "name": "orders-0", "uid": "pod-orders-0" }
    })];

    let incidents = build_correlated_incidents(&snap, &topo, &[], &events, NOW_MS);
    assert_eq!(incidents.len(), 1);
    assert_eq!(incidents[0].warning_event_count, 5);
    let root = incidents[0].root_candidate.as_ref().expect("root");
    assert_eq!(
        root.kind.kind, "Deployment",
        "Deployment must outrank leaf Pod when directed_edges are normalized"
    );
}

// =========================================================================
// Track 2 Regressions: T2-09 & T2-36 (sweep.rs)
// =========================================================================

#[test]
fn t2_09_t2_36_global_search_label_prefix_compound_image_tag_and_csv_formula_guard() {
    let mut snap = empty_snapshot("prod");
    let mut pod = make_record(
        "prod",
        ResourceKindRef::pod(),
        Some("prod"),
        "api-0",
        "pod-api",
        Some(json!({
            "spec": { "containers": [{ "name": "api", "image": "acme/api:v2" }] }
        })),
    );
    pod.labels.insert("app".to_owned(), "api".to_owned());
    pod.annotations
        .insert("team".to_owned(), "payments".to_owned());
    push_record(&mut snap, pod);

    let q_label = GlobalSearchQuery {
        expr: "label.app=api".to_owned(),
        cluster_ids: Vec::new(),
        limit: 50,
    };
    assert_eq!(global_search_snapshots(&[&snap], &q_label).len(), 1);

    let q_ann = GlobalSearchQuery {
        expr: "annotation.team:pay".to_owned(),
        cluster_ids: Vec::new(),
        limit: 50,
    };
    assert_eq!(global_search_snapshots(&[&snap], &q_ann).len(), 1);

    let q_compound_img = GlobalSearchQuery {
        expr: "ns:prod acme/api:v2".to_owned(),
        cluster_ids: Vec::new(),
        limit: 50,
    };
    assert_eq!(global_search_snapshots(&[&snap], &q_compound_img).len(), 1);

    // T2-36: CSV formula injection neutralization + RFC 4180 quoting
    let res = JsonPathQueryResult {
        expression: "$.metadata.name".to_owned(),
        rows: vec![JsonPathQueryRow {
            key: ObjectKey {
                cluster_id: ClusterId::new("prod"),
                kind: ResourceKindRef::pod(),
                namespace: Some("prod".to_owned()),
                name: "=CMD|' /C calc'!A0".to_owned(),
                uid: ResourceUid::new("u1"),
            },
            values: vec!["+1+1, \"quoted\"".to_owned()],
        }],
        matched_count: 1,
    };
    let csv = export_jsonpath_csv(&res);
    assert!(csv.contains("'=CMD|' /C calc'!A0"));
    assert!(csv.contains("\"'"));
    assert!(csv.contains("\"\"quoted\"\""));
}

// =========================================================================
// Track 2 Regressions: T2-10, T2-11 & F-23.8 (attack_paths.rs)
// =========================================================================

#[test]
fn t2_10_t2_11_attack_paths_ingress_only_netpol_gateway_sa_automount_and_standalone_pod() {
    let mut snap = empty_snapshot("prod");
    let gw_kind = kind_ref(
        "gateway.networking.k8s.io",
        "v1",
        "Gateway",
        "gateways",
        true,
        ResourceCategory::Networking,
    );
    let hr_kind = kind_ref(
        "gateway.networking.k8s.io",
        "v1",
        "HTTPRoute",
        "httproutes",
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

    // Public Gateway -> HTTPRoute -> Service -> Deployment
    push_record(
        &mut snap,
        make_record(
            "prod",
            gw_kind,
            Some("prod"),
            "public-gw",
            "gw-1",
            Some(json!({})),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            hr_kind.clone(),
            Some("prod"),
            "api-route",
            "hr-1",
            Some(json!({
                "spec": {
                    "parentRefs": [{ "kind": "Gateway", "name": "public-gw" }],
                    "rules": [{ "backendRefs": [{ "name": "api-svc" }] }]
                }
            })),
        ),
    );
    // Mesh-internal GAMMA HTTPRoute (parentRefs targets Service) -> NOT PublicEntrypoint!
    push_record(
        &mut snap,
        make_record(
            "prod",
            hr_kind,
            Some("prod"),
            "mesh-internal",
            "hr-mesh",
            Some(json!({
                "spec": {
                    "parentRefs": [{ "kind": "Service", "name": "internal-svc" }],
                    "rules": [{ "backendRefs": [{ "name": "internal-svc" }] }]
                }
            })),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            ResourceKindRef::service(),
            Some("prod"),
            "api-svc",
            "svc-api",
            Some(json!({ "spec": { "selector": { "app": "api" } } })),
        ),
    );

    // ServiceAccount with automountServiceAccountToken: false + cluster-admin RBAC
    push_record(
        &mut snap,
        make_record(
            "prod",
            sa_kind(),
            Some("prod"),
            "no-mount-sa",
            "sa-1",
            Some(json!({ "automountServiceAccountToken": false })),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            kind_ref(
                "rbac.authorization.k8s.io",
                "v1",
                "ClusterRoleBinding",
                "clusterrolebindings",
                false,
                ResourceCategory::Rbac,
            ),
            None,
            "crb-1",
            "crb-1",
            Some(json!({
                "roleRef": { "kind": "ClusterRole", "name": "cluster-admin" },
                "subjects": [{ "kind": "ServiceAccount", "namespace": "prod", "name": "no-mount-sa" }]
            })),
        ),
    );

    // Deployment using no-mount-sa (SA disables automount -> PrivilegedSa must NOT trigger!)
    let mut dep = make_record(
        "prod",
        ResourceKindRef::deployment(),
        Some("prod"),
        "api",
        "dep-api",
        Some(json!({
            "spec": {
                "selector": { "matchLabels": { "app": "api" } },
                "template": {
                    "metadata": { "labels": { "app": "api" } },
                    "spec": {
                        "serviceAccountName": "no-mount-sa",
                        "containers": [{ "name": "api", "image": "acme/api:1.0" }]
                    }
                }
            }
        })),
    );
    dep.labels.insert("app".to_owned(), "api".to_owned());
    push_record(&mut snap, dep);

    // Standalone privileged Pod sharing `app: api` label WITHOUT ownerReferences -> MUST NOT be suppressed!
    let mut rogue_pod = make_record(
        "prod",
        ResourceKindRef::pod(),
        Some("prod"),
        "rogue-debug-pod",
        "pod-rogue",
        Some(json!({
            "spec": {
                "hostNetwork": true,
                "containers": [{ "name": "dbg", "image": "alpine:3.20", "securityContext": { "privileged": true } }]
            }
        })),
    );
    rogue_pod.labels.insert("app".to_owned(), "api".to_owned());
    push_record(&mut snap, rogue_pod);

    // Ingress-only NetworkPolicy on another workload `db` MUST NOT clear NoEgressNetPol on `api`!
    let mut db = make_record(
        "prod",
        ResourceKindRef::deployment(),
        Some("prod"),
        "db",
        "dep-db",
        Some(json!({ "spec": { "selector": { "matchLabels": { "app": "db" } } } })),
    );
    db.labels.insert("app".to_owned(), "db".to_owned());
    push_record(&mut snap, db);
    push_record(
        &mut snap,
        make_record(
            "prod",
            np_kind,
            Some("prod"),
            "db-ingress-only",
            "np-db",
            Some(json!({
                "spec": {
                    "podSelector": { "matchLabels": { "app": "db" } },
                    "policyTypes": ["Ingress"],
                    "ingress": []
                }
            })),
        ),
    );

    let topo = build_topology(&snap, &TopologyOptions::default());
    let reach = compute_reachability(&snap, "prod");
    let rbac = build_rbac_subject_tree(&snap);
    let iam = analyze_cloud_iam(&snap, NOW_MS);

    let rep = analyze_attack_paths(&snap, &topo, &reach, &rbac, &iam, &[], NOW_MS);

    // 1. Gateway -> HTTPRoute chain starts at Gateway, has NoEgressNetPol (NOT cleared by db ingress-only NP),
    //    and does NOT carry PrivilegedSa because SA has automountServiceAccountToken: false.
    let api_chain = rep
        .chains
        .iter()
        .find(|c| c.id == "ap:prod:deployment:api")
        .expect("api chain");
    assert_eq!(api_chain.hops[0].kind.kind, "Gateway");
    assert!(
        api_chain
            .risk_tags
            .contains(&AttackPathRiskTag::NoEgressNetPol)
    );
    assert!(
        !api_chain
            .risk_tags
            .contains(&AttackPathRiskTag::PrivilegedSa)
    );

    // 2. Mesh-internal GAMMA HTTPRoute is NOT tagged PublicEntrypoint.
    assert!(
        !rep.tags_by_object
            .get("HTTPRoute/prod/mesh-internal")
            .is_some_and(|tags| tags.contains(&AttackPathRiskTag::PublicEntrypoint))
    );

    // 3. Standalone privileged Pod without ownerReferences is NOT suppressed by Deployment `api`.
    assert!(
        rep.chains
            .iter()
            .any(|c| c.id == "ap:prod:pod:rogue-debug-pod"),
        "standalone privileged pod must emit its own chain"
    );
}

#[test]
fn f23_8_attack_paths_with_runtime_boosts_score_and_tags_active_alert() {
    let mut snap = empty_snapshot("prod");
    let mut dep = make_record(
        "prod",
        ResourceKindRef::deployment(),
        Some("prod"),
        "billing",
        "dep-bill",
        Some(json!({
            "spec": {
                "selector": { "matchLabels": { "app": "billing" } },
                "template": {
                    "metadata": { "labels": { "app": "billing" } },
                    "spec": { "containers": [{ "name": "app", "image": "acme/billing:1.0" }] }
                }
            }
        })),
    );
    dep.labels.insert("app".to_owned(), "billing".to_owned());
    push_record(&mut snap, dep.clone());

    let mut pod = make_record(
        "prod",
        ResourceKindRef::pod(),
        Some("prod"),
        "billing-0",
        "pod-bill-0",
        Some(json!({
            "metadata": { "ownerReferences": [{ "uid": "dep-bill", "kind": "Deployment", "name": "billing" }] },
            "spec": { "containers": [{ "name": "app", "image": "acme/billing:1.0" }] }
        })),
    );
    pod.owner_uids = vec![ResourceUid::new("dep-bill")];
    pod.labels.insert("app".to_owned(), "billing".to_owned());
    push_record(&mut snap, pod);

    let topo = build_topology(&snap, &TopologyOptions::default());
    let reach = compute_reachability(&snap, "prod");
    let rbac = build_rbac_subject_tree(&snap);
    let iam = analyze_cloud_iam(&snap, NOW_MS);

    let baseline = analyze_attack_paths(&snap, &topo, &reach, &rbac, &iam, &[], NOW_MS);
    assert!(baseline.chains.is_empty());

    let crit_alert = RuntimeSecurityAlert {
        id: "rt-1".to_owned(),
        cluster_id: ClusterId::new("prod"),
        source: RuntimeSecuritySource::FalcoPodLogs,
        category: RuntimeAlertCategory::UnexpectedShell,
        severity: SecuritySeverity::Critical,
        rule_name: "Terminal shell in container".to_owned(),
        message: "Shell spawned".to_owned(),
        namespace: Some("prod".to_owned()),
        pod_name: Some("billing-0".to_owned()),
        container_name: Some("app".to_owned()),
        process_binary: Some("/bin/sh".to_owned()),
        action_taken: Some("Alert".to_owned()),
        timestamp_epoch_ms: NOW_MS,
        occurrence_count: 1,
    };

    let boosted = analyze_attack_paths_with_runtime(
        &snap,
        &topo,
        &reach,
        &rbac,
        &iam,
        &[],
        &[crit_alert],
        NOW_MS,
    );
    assert_eq!(boosted.chains.len(), 1);
    assert!(
        boosted.chains[0]
            .risk_tags
            .contains(&AttackPathRiskTag::ActiveRuntimeAlert)
    );
    // NoEgressNetPol (+10) + ActiveRuntimeAlert Crit (+25) = 35
    assert_eq!(boosted.chains[0].score, 35);
    assert!(
        boosted
            .tags_by_object
            .get(&canonical_attack_object_key(&dep.key))
            .is_some_and(|t| t.contains(&AttackPathRiskTag::ActiveRuntimeAlert))
    );
}

// =========================================================================
// Track 2 Regressions: T2-13, T2-14, T2-15, T2-17, T2-28, T2-33, T2-35
// =========================================================================

#[test]
fn t2_13_policy_reports_pluralizer_and_namespace_scoping() {
    let snap = empty_snapshot("prod");
    let raw = vec![json!({
        "apiVersion": "wgpolicyk8s.io/v1beta1",
        "kind": "ClusterPolicyReport",
        "metadata": { "name": "cpolr-1" },
        "results": [
            {
                "policy": "require-tls",
                "rule": "ingress-tls",
                "source": "kyverno",
                "result": "fail",
                "severity": "high",
                "resources": [
                    { "apiVersion": "networking.k8s.io/v1", "kind": "Ingress", "namespace": "prod", "name": "web" },
                    { "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "namespace": "staging", "name": "np" }
                ]
            },
            {
                "policy": "sc-check",
                "rule": "sc-reclaim",
                "source": "kyverno",
                "result": "warn",
                "severity": "medium",
                "resources": [
                    { "apiVersion": "storage.k8s.io/v1", "kind": "StorageClass", "name": "gp3" }
                ]
            }
        ]
    })];

    let all = parse_policy_reports_in_namespace(&snap, &raw, None, NOW_MS);
    let plurals: Vec<String> = all
        .findings
        .iter()
        .filter_map(|f| f.target.as_ref().map(|t| t.kind.plural.clone()))
        .collect();
    assert!(plurals.contains(&"ingresses".to_owned()), "got {plurals:?}");
    assert!(
        plurals.contains(&"networkpolicies".to_owned()),
        "got {plurals:?}"
    );
    assert!(
        plurals.contains(&"storageclasses".to_owned()),
        "got {plurals:?}"
    );

    let prod_only = parse_policy_reports_in_namespace(&snap, &raw, Some("prod"), NOW_MS);
    assert_eq!(prod_only.findings.len(), 1);
    assert_eq!(
        prod_only.findings[0]
            .target
            .as_ref()
            .and_then(|t| t.namespace.as_deref()),
        Some("prod")
    );
}

#[test]
fn t2_14_blame_apply_vs_update_conflict_default_tcp_and_yaml_quoting() {
    let obj = json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {
            "name": "web",
            "annotations": {
                "flag": "y",
                "inf": ".inf",
                "tabbed": "a\tb"
            },
            "managedFields": [
                {
                    "manager": "argocd-controller",
                    "operation": "Apply",
                    "time": "2026-04-12T10:00:00Z",
                    "fieldsV1": {
                        "f:spec": {
                            "f:replicas": {},
                            "f:ports": {
                                "k:{\"containerPort\":8080,\"protocol\":\"TCP\"}": {
                                    "f:name": {}
                                }
                            }
                        }
                    }
                },
                {
                    "manager": "kube-controller-manager",
                    "operation": "Update",
                    "time": "2026-04-12T10:05:00Z",
                    "fieldsV1": {
                        "f:spec": {
                            "f:replicas": {}
                        }
                    }
                }
            ]
        },
        "spec": {
            "replicas": 4,
            "ports": [{ "containerPort": 8080, "name": "http" }]
        }
    });

    let key = ObjectKey {
        cluster_id: ClusterId::new("prod"),
        kind: ResourceKindRef::deployment(),
        namespace: Some("prod".to_owned()),
        name: "web".to_owned(),
        uid: ResourceUid::new("dep-web"),
    };
    let blame = compute_yaml_blame(&key, &obj);
    let replicas_line = blame
        .lines
        .iter()
        .find(|l| l.field_path == "spec.replicas")
        .expect("spec.replicas line");
    assert!(
        replicas_line.conflict,
        "Apply vs Update co-ownership must flag conflict"
    );

    let port_name_line = blame
        .lines
        .iter()
        .find(|l| {
            l.field_path == "spec.ports[containerPort=8080].name"
                || (l.field_path.ends_with(".name") && l.field_path.starts_with("spec.ports"))
        })
        .expect("port name line");
    assert_eq!(
        port_name_line.manager, "argocd-controller",
        "defaulted protocol=TCP must match associative key"
    );

    assert!(blame.canonical_yaml.contains("\"y\""));
    assert!(blame.canonical_yaml.contains("\".inf\""));
    assert!(blame.canonical_yaml.contains("\"a\\tb\""));
}

#[test]
fn t2_15_rwx_pvc_prefers_max_used_bytes_and_kubelet_stats_source() {
    let mut snap = empty_snapshot("prod");
    let pvc_kind = kind_ref(
        "",
        "v1",
        "PersistentVolumeClaim",
        "persistentvolumeclaims",
        true,
        ResourceCategory::Storage,
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            pvc_kind,
            Some("prod"),
            "shared-rwx",
            "pvc-rwx",
            Some(json!({ "status": { "capacity": { "storage": "100Gi" } } })),
        ),
    );

    let kubelet = vec![
        KubeletNodeStats {
            cluster_id: ClusterId::new("prod"),
            node_name: "node-1".to_owned(),
            volumes: vec![KubeletVolumeStat {
                pvc_name: "shared-rwx".to_owned(),
                namespace: "prod".to_owned(),
                pod_name: "app-0".to_owned(),
                used_bytes: 1_000,
                capacity_bytes: 0,
                available_bytes: 0,
                inodes_used: None,
                inodes_total: None,
            }],
            ..KubeletNodeStats::default()
        },
        KubeletNodeStats {
            cluster_id: ClusterId::new("prod"),
            node_name: "node-2".to_owned(),
            volumes: vec![KubeletVolumeStat {
                pvc_name: "shared-rwx".to_owned(),
                namespace: "prod".to_owned(),
                pod_name: "app-1".to_owned(),
                used_bytes: 75_000,
                capacity_bytes: 100_000,
                available_bytes: 25_000,
                inodes_used: None,
                inodes_total: None,
            }],
            ..KubeletNodeStats::default()
        },
    ];

    let rows = compute_pvc_disk_usage(&snap, &kubelet, &[]);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].used_bytes, Some(75_000));
    assert_eq!(rows[0].capacity_bytes, 100_000);
    assert_eq!(rows[0].source, MetricsSourceKind::KubeletStats);
}

#[test]
fn t2_17_cronjob_to_job_to_pod_worst_health_traversal() {
    let mut snap = empty_snapshot("prod");
    let cj_kind = kind_ref(
        "batch",
        "v1",
        "CronJob",
        "cronjobs",
        true,
        ResourceCategory::Workloads,
    );
    let job_kind = kind_ref(
        "batch",
        "v1",
        "Job",
        "jobs",
        true,
        ResourceCategory::Workloads,
    );
    let cj = make_record("prod", cj_kind, Some("prod"), "nightly-etl", "cj-1", None);
    let mut job = make_record(
        "prod",
        job_kind,
        Some("prod"),
        "nightly-etl-28900",
        "job-1",
        None,
    );
    job.owner_uids = vec![ResourceUid::new("cj-1")];
    let mut pod = make_record(
        "prod",
        ResourceKindRef::pod(),
        Some("prod"),
        "nightly-etl-28900-abc",
        "pod-1",
        Some(json!({
            "status": {
                "containerStatuses": [{
                    "name": "etl",
                    "state": { "waiting": { "reason": "CrashLoopBackOff" } }
                }]
            }
        })),
    );
    pod.owner_uids = vec![ResourceUid::new("job-1")];
    pod.health = HealthLevel::Error;
    pod.status_phase = "CrashLoopBackOff".to_owned();
    pod.restarts = Some(4);

    push_record(&mut snap, cj.clone());
    push_record(&mut snap, job.clone());
    push_record(&mut snap, pod.clone());

    let direct = derive_cronjob_status(&cj, &[&job], &[&pod]);
    assert_eq!(direct.worst_state, "CrashLoopBackOff");
    assert_eq!(direct.total_pods, 1);
    assert_eq!(direct.total_restarts, 4);

    let via_snap = derive_workload_status_from_snapshot(&snap, &cj);
    assert_eq!(via_snap.worst_state, "CrashLoopBackOff");
}

#[test]
fn t2_28_sarif_information_uri_uses_era_oss_repo() {
    let sarif = export_sarif_2_1_0(None, &[]);
    let uri = sarif
        .pointer("/runs/0/tool/driver/informationUri")
        .and_then(Value::as_str);
    assert_eq!(uri, Some("https://github.com/era-oss/clustivo"));
}

#[test]
fn t2_33_node_topology_agentpool_spot_arch_zone_and_kubelet_skew() {
    let mut snap = empty_snapshot("aks");
    snap.server_version = Some("v1.34.0".to_owned());

    let mut node = make_record(
        "aks",
        ResourceKindRef::node(),
        None,
        "aks-spot-0",
        "node-1",
        Some(json!({
            "status": {
                "nodeInfo": { "kubeletVersion": "v1.30.2", "architecture": "arm64" }
            }
        })),
    );
    node.labels
        .insert("agentpool".to_owned(), "gpu-spot".to_owned());
    node.labels.insert(
        "topology.kubernetes.io/region".to_owned(),
        "eastus".to_owned(),
    );
    node.labels.insert(
        "topology.kubernetes.io/zone".to_owned(),
        "eastus-1".to_owned(),
    );
    node.labels.insert(
        "kubernetes.azure.com/scalesetpriority".to_owned(),
        "spot".to_owned(),
    );
    push_record(&mut snap, node);

    let topo = build_node_topology(&snap);
    let card = &topo.regions[0].zones[0].nodes[0];
    assert_eq!(card.node_pool, "gpu-spot");
    assert_eq!(card.zone, "eastus-1");
    assert_eq!(card.arch.as_deref(), Some("arm64"));
    assert!(card.is_spot);
    assert_eq!(card.kubelet_version.as_deref(), Some("v1.30.2"));
    assert!(card.kubelet_version_skew);
}

#[test]
fn t2_35_topology_and_xray_extended_edges() {
    let mut snap = empty_snapshot("prod");
    let gw_kind = kind_ref(
        "gateway.networking.k8s.io",
        "v1",
        "Gateway",
        "gateways",
        true,
        ResourceCategory::Networking,
    );
    let hr_kind = kind_ref(
        "gateway.networking.k8s.io",
        "v1",
        "HTTPRoute",
        "httproutes",
        true,
        ResourceCategory::Networking,
    );
    let sc_kind = kind_ref(
        "storage.k8s.io",
        "v1",
        "StorageClass",
        "storageclasses",
        false,
        ResourceCategory::Storage,
    );
    let pvc_kind = kind_ref(
        "",
        "v1",
        "PersistentVolumeClaim",
        "persistentvolumeclaims",
        true,
        ResourceCategory::Storage,
    );
    let rb_kind = kind_ref(
        "rbac.authorization.k8s.io",
        "v1",
        "RoleBinding",
        "rolebindings",
        true,
        ResourceCategory::Rbac,
    );
    let role_kind = kind_ref(
        "rbac.authorization.k8s.io",
        "v1",
        "Role",
        "roles",
        true,
        ResourceCategory::Rbac,
    );
    let ing_kind = kind_ref(
        "networking.k8s.io",
        "v1",
        "Ingress",
        "ingresses",
        true,
        ResourceCategory::Networking,
    );

    push_record(
        &mut snap,
        make_record(
            "prod",
            gw_kind,
            Some("prod"),
            "main-gw",
            "gw-1",
            Some(json!({})),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            hr_kind,
            Some("prod"),
            "api-hr",
            "hr-1",
            Some(json!({
                "spec": {
                    "parentRefs": [{ "name": "main-gw" }],
                    "rules": [{ "backendRefs": [{ "name": "api-svc" }] }]
                }
            })),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            ResourceKindRef::service(),
            Some("prod"),
            "api-svc",
            "svc-1",
            Some(json!({})),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            ing_kind,
            Some("prod"),
            "api-ing",
            "ing-1",
            Some(json!({
                "spec": { "defaultBackend": { "service": { "name": "api-svc" } } }
            })),
        ),
    );
    push_record(
        &mut snap,
        make_record("prod", sc_kind, None, "gp3", "sc-1", Some(json!({}))),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            pvc_kind,
            Some("prod"),
            "data-pvc",
            "pvc-1",
            Some(json!({ "spec": { "storageClassName": "gp3" } })),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            cm_kind(),
            Some("prod"),
            "app-cfg",
            "cm-1",
            Some(json!({})),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            secret_kind(),
            Some("prod"),
            "app-sec",
            "sec-1",
            Some(json!({})),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            sa_kind(),
            Some("prod"),
            "api-sa",
            "sa-1",
            Some(json!({})),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            role_kind,
            Some("prod"),
            "api-role",
            "role-1",
            Some(json!({})),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            rb_kind,
            Some("prod"),
            "api-rb",
            "rb-1",
            Some(json!({
                "subjects": [{ "kind": "ServiceAccount", "name": "api-sa" }],
                "roleRef": { "kind": "Role", "name": "api-role" }
            })),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            ResourceKindRef::pod(),
            Some("prod"),
            "api-0",
            "pod-1",
            Some(json!({
                "spec": {
                    "serviceAccountName": "api-sa",
                    "volumes": [{ "name": "d", "persistentVolumeClaim": { "claimName": "data-pvc" } }],
                    "containers": [{
                        "name": "app",
                        "envFrom": [{ "configMapRef": { "name": "app-cfg" } }],
                        "env": [{ "name": "KEY", "valueFrom": { "secretKeyRef": { "name": "app-sec", "key": "k" } } }]
                    }]
                }
            })),
        ),
    );

    let topo = build_topology(&snap, &TopologyOptions::default());
    let has_edge = |from: &str, to: &str, rel: TopologyRelationKind| {
        topo.edges
            .iter()
            .any(|e| e.from == from && e.to == to && e.relation == rel)
    };
    assert!(has_edge("gw-1", "hr-1", TopologyRelationKind::Route));
    assert!(has_edge("sa-1", "rb-1", TopologyRelationKind::Rbac));
    assert!(has_edge("rb-1", "role-1", TopologyRelationKind::Rbac));
    assert!(has_edge("pvc-1", "sc-1", TopologyRelationKind::Mount));
    assert!(has_edge("pod-1", "cm-1", TopologyRelationKind::Mount));
    assert!(has_edge("pod-1", "sec-1", TopologyRelationKind::Mount));

    // XRay tree: Ingress -> Service and Pod -> ConfigMap/Secret/PVC
    let tree = build_xray_tree(&snap, Some("prod"), None);
    let ing_node = tree
        .iter()
        .find(|n| n.key.name == "api-ing")
        .expect("ing root");
    assert!(ing_node.children.iter().any(|c| c.key.name == "api-svc"));

    let pod_node = tree
        .iter()
        .find(|n| n.key.name == "api-0")
        .expect("pod root");
    let child_names: Vec<&str> = pod_node
        .children
        .iter()
        .map(|c| c.key.name.as_str())
        .collect();
    assert!(child_names.contains(&"app-cfg"));
    assert!(child_names.contains(&"app-sec"));
    assert!(child_names.contains(&"data-pvc"));
}

// =========================================================================
// F-23.3: Hubble Relay & L7 Flow Inspector
// =========================================================================

#[test]
fn f23_3_hubble_flows_ndjson_aggregation_and_traffic_edges() {
    let ndjson = [
        r#"{"flow":{"time":"2026-04-12T10:00:01Z","verdict":"FORWARDED","source":{"namespace":"prod","pod_name":"web-0","workloads":[{"name":"web"}]},"destination":{"namespace":"prod","pod_name":"api-0","workloads":[{"name":"api"}]},"l4":{"TCP":{"destination_port":8080}},"l7":{"latency_ns":12000000,"http":{"method":"GET","url":"/v1/orders","code":200}}}}"#,
        r#"{"flow":{"time":"2026-04-12T10:00:02Z","verdict":"FORWARDED","source":{"namespace":"prod","pod_name":"web-0","workloads":[{"name":"web"}]},"destination":{"namespace":"prod","pod_name":"api-0","workloads":[{"name":"api"}]},"l4":{"TCP":{"destination_port":8080}},"l7":{"latency_ns":48000000,"http":{"method":"POST","url":"/v1/orders","code":503}}}}"#,
        r#"{"flow":{"time":"2026-04-12T10:00:03Z","verdict":"DROPPED","drop_reason_desc":"POLICY_DENIED","source":{"namespace":"prod","pod_name":"web-0","workloads":[{"name":"web"}]},"destination":{"namespace":"prod","pod_name":"db-0","workloads":[{"name":"db"}]},"l4":{"TCP":{"destination_port":5432}}}}"#,
        r#"{"flow":{"time":"2026-04-12T10:00:04Z","verdict":"FORWARDED","source":{"namespace":"prod","pod_name":"api-0","workloads":[{"name":"api"}]},"destination":{"namespace":"kube-system","pod_name":"coredns-0","workloads":[{"name":"coredns"}]},"l4":{"UDP":{"destination_port":53}},"l7":{"latency_ns":3000000,"dns":{"query":"db.prod.svc.","qtypes":["A"],"rcode":0}}}}"#,
        "not-valid-json",
    ]
    .join("\n");

    let flows = parse_hubble_flow_ndjson(&ndjson);
    assert_eq!(flows.len(), 4);
    assert_eq!(flows[0].protocol, HubbleL7Protocol::Http);
    assert_eq!(
        flows[0].l7_summary.as_deref(),
        Some("GET /v1/orders -> 200")
    );
    assert!(!flows[0].is_error);
    assert!(flows[1].is_error);
    assert_eq!(flows[2].verdict, HubbleVerdict::Dropped);
    assert_eq!(flows[2].drop_reason.as_deref(), Some("POLICY_DENIED"));
    assert_eq!(flows[3].protocol, HubbleL7Protocol::Dns);

    let summaries = aggregate_hubble_l7_summaries(&flows);
    let web_api = summaries
        .iter()
        .find(|s| s.source_workload == "web" && s.dest_workload == "api")
        .expect("web->api summary");
    assert_eq!(web_api.total_flows, 2);
    assert!((web_api.error_rate_percent - 50.0).abs() < 0.01);
    assert!(web_api.p95_latency_ms.is_some());

    let edges = hubble_summaries_to_traffic_edges(&summaries);
    assert_eq!(edges.len(), summaries.len());
    assert!(
        edges
            .iter()
            .all(|e| e.source == TrafficOverlaySource::Hubble)
    );

    // Bound check: > MAX_HUBBLE_FLOWS lines retain exactly MAX_HUBBLE_FLOWS
    let single = r#"{"verdict":"FORWARDED","source":{"namespace":"a","pod_name":"p1"},"destination":{"namespace":"b","pod_name":"p2"}}"#;
    assert!(parse_hubble_flow_json_line(single).is_some());
    let mut big = String::with_capacity((single.len() + 1) * (MAX_HUBBLE_FLOWS + 25));
    for _ in 0..(MAX_HUBBLE_FLOWS + 25) {
        big.push_str(single);
        big.push('\n');
    }
    assert_eq!(parse_hubble_flow_ndjson(&big).len(), MAX_HUBBLE_FLOWS);
}

// =========================================================================
// F-23.4: Autonomous Optimization & Minimal Unified Diff
// =========================================================================

#[test]
fn f23_4_optimizer_plan_respects_pdb_guardrails_and_orphan_keep_annotations() {
    let mut snap = empty_snapshot("prod");
    let mut pod_safe = make_record(
        "prod",
        ResourceKindRef::pod(),
        Some("prod"),
        "worker-0",
        "pod-w0",
        Some(json!({ "spec": { "containers": [{ "name": "worker", "image": "acme/w:1" }] } })),
    );
    pod_safe
        .labels
        .insert("app".to_owned(), "worker".to_owned());
    pod_safe.cpu_request_m = Some(2000);
    pod_safe.mem_request_bytes = Some(2 * 1024 * 1024 * 1024);
    pod_safe.cpu_usage_m = Some(100);
    pod_safe.mem_usage_bytes = Some(128 * 1024 * 1024);
    push_record(&mut snap, pod_safe);

    // Unused ConfigMaps: one normal orphan, one protected by `clustivo.dev/keep: "true"`
    push_record(
        &mut snap,
        make_record("prod", cm_kind(), Some("prod"), "dead-cm", "cm-dead", None),
    );
    let mut kept_cm = make_record("prod", cm_kind(), Some("prod"), "kept-cm", "cm-kept", None);
    kept_cm
        .annotations
        .insert("clustivo.dev/keep".to_owned(), "true".to_owned());
    push_record(&mut snap, kept_cm);

    let rightsizing = compute_rightsizing_recommendations(&[&snap], &LocalPricingConfig::default());
    let orphans = scan_orphaned_resources(&snap, None, &[], NOW_MS);
    let sanitizer = run_sanitizer_with_options(&snap, &SanitizerOptions::default());

    let plan = build_optimization_plan(
        &snap,
        &rightsizing,
        &orphans,
        &sanitizer,
        None,
        None,
        NOW_MS,
    );
    // Unprotected single-replica shrink is skipped, while a ReliabilityPdb proposal is emitted.
    assert!(
        plan.proposals
            .iter()
            .any(|p| p.category == OptimizationCategory::ReliabilityPdb)
    );
    // `dead-cm` proposed for cleanup; `kept-cm` MUST NOT appear.
    assert!(plan.proposals.iter().any(|p| p.target.name == "dead-cm"));
    assert!(!plan.proposals.iter().any(|p| p.target.name == "kept-cm"));
    assert!(plan.pr_body_markdown.contains("Clustivo Optimization Plan"));

    let diff = render_minimal_unified_diff(
        "deploy.yaml",
        "replicas: 1\nimage: v1\n",
        "replicas: 3\nimage: v1\n",
    );
    assert!(diff.contains("--- a/deploy.yaml"));
    assert!(diff.contains("-replicas: 1"));
    assert!(diff.contains("+replicas: 3"));
}

// =========================================================================
// F-23.5: Cluster API (`CAPI`) Read-Only Inventory
// =========================================================================

#[test]
fn f23_5_capi_inventory_groups_machines_deployments_and_control_plane() {
    let mut snap = empty_snapshot("mgmt");
    let capi_cluster_kind = kind_ref(
        "cluster.x-k8s.io",
        "v1beta1",
        "Cluster",
        "clusters",
        true,
        ResourceCategory::Custom,
    );
    let capi_md_kind = kind_ref(
        "cluster.x-k8s.io",
        "v1beta1",
        "MachineDeployment",
        "machinedeployments",
        true,
        ResourceCategory::Custom,
    );
    let capi_machine_kind = kind_ref(
        "cluster.x-k8s.io",
        "v1beta1",
        "Machine",
        "machines",
        true,
        ResourceCategory::Custom,
    );
    let kcp_kind = kind_ref(
        "controlplane.cluster.x-k8s.io",
        "v1beta1",
        "KubeadmControlPlane",
        "kubeadmcontrolplanes",
        true,
        ResourceCategory::Custom,
    );

    push_record(
        &mut snap,
        make_record(
            "mgmt",
            capi_cluster_kind,
            Some("capi-system"),
            "workload-eu",
            "capi-cl-1",
            Some(json!({
                "status": {
                    "phase": "Provisioned",
                    "controlPlaneReady": true,
                    "infrastructureReady": true
                }
            })),
        ),
    );
    let mut kcp = make_record(
        "mgmt",
        kcp_kind,
        Some("capi-system"),
        "workload-eu-cp",
        "kcp-1",
        Some(json!({
            "spec": { "version": "v1.34.1", "replicas": 1 },
            "status": { "ready": true, "readyReplicas": 1 }
        })),
    );
    kcp.labels.insert(
        "cluster.x-k8s.io/cluster-name".to_owned(),
        "workload-eu".to_owned(),
    );
    push_record(&mut snap, kcp);

    let mut md = make_record(
        "mgmt",
        capi_md_kind,
        Some("capi-system"),
        "workload-eu-workers",
        "md-1",
        Some(json!({
            "spec": { "clusterName": "workload-eu", "replicas": 2 },
            "status": { "readyReplicas": 1 }
        })),
    );
    md.labels.insert(
        "cluster.x-k8s.io/cluster-name".to_owned(),
        "workload-eu".to_owned(),
    );
    push_record(&mut snap, md);

    let mut m_ok = make_record(
        "mgmt",
        capi_machine_kind.clone(),
        Some("capi-system"),
        "workload-eu-w0",
        "m-0",
        Some(json!({
            "spec": { "clusterName": "workload-eu", "version": "v1.34.1" },
            "status": { "phase": "Running", "nodeRef": { "name": "node-w0" } }
        })),
    );
    m_ok.labels.insert(
        "cluster.x-k8s.io/cluster-name".to_owned(),
        "workload-eu".to_owned(),
    );
    push_record(&mut snap, m_ok);

    let mut m_fail = make_record(
        "mgmt",
        capi_machine_kind,
        Some("capi-system"),
        "workload-eu-w1",
        "m-1",
        Some(json!({
            "spec": { "clusterName": "workload-eu", "version": "v1.34.1" },
            "status": { "phase": "Failed", "failureMessage": "InsufficientInstanceCapacity" }
        })),
    );
    m_fail.labels.insert(
        "cluster.x-k8s.io/cluster-name".to_owned(),
        "workload-eu".to_owned(),
    );
    push_record(&mut snap, m_fail);

    let report = inspect_cluster_api(&snap, NOW_MS);
    assert!(report.detected);
    assert_eq!(report.clusters.len(), 1);
    let cl = &report.clusters[0];
    assert_eq!(cl.key.name, "workload-eu");
    assert_eq!(cl.k8s_version.as_deref(), Some("v1.34.1"));
    assert_eq!(cl.machines.len(), 2);
    assert_eq!(cl.ready_machines, 1);
    assert_eq!(cl.health, HealthLevel::Error);
    assert_eq!(
        cl.machines[1].failure_message.as_deref(),
        Some("InsufficientInstanceCapacity")
    );
}

// =========================================================================
// F-23.7: In-Cluster CI/CD Pipelines & Strict https:// IDP Cards
// =========================================================================

#[test]
fn f23_7_pipelines_tekton_argo_and_strict_https_idp_cards() {
    let mut snap = empty_snapshot("ci");
    let pr_kind = kind_ref(
        "tekton.dev",
        "v1",
        "PipelineRun",
        "pipelineruns",
        true,
        ResourceCategory::Custom,
    );
    let tr_kind = kind_ref(
        "tekton.dev",
        "v1",
        "TaskRun",
        "taskruns",
        true,
        ResourceCategory::Custom,
    );
    let wf_kind = kind_ref(
        "argoproj.io",
        "v1alpha1",
        "Workflow",
        "workflows",
        true,
        ResourceCategory::Custom,
    );

    push_record(
        &mut snap,
        make_record(
            "ci",
            pr_kind,
            Some("ci"),
            "build-main-001",
            "pr-1",
            Some(json!({
                "spec": { "pipelineRef": { "name": "ci-build" } },
                "status": {
                    "startTime": "2026-04-12T10:00:00Z",
                    "completionTime": "2026-04-12T10:02:00Z",
                    "conditions": [{ "type": "Succeeded", "status": "True" }]
                }
            })),
        ),
    );
    let mut tr = make_record(
        "ci",
        tr_kind,
        Some("ci"),
        "build-main-001-test",
        "tr-1",
        Some(json!({
            "status": {
                "podName": "build-main-001-test-pod",
                "steps": [{
                    "name": "cargo-test",
                    "container": "step-cargo-test",
                    "terminated": {
                        "exitCode": 0,
                        "startedAt": "2026-04-12T10:00:10Z",
                        "finishedAt": "2026-04-12T10:01:40Z"
                    }
                }]
            }
        })),
    );
    tr.labels.insert(
        "tekton.dev/pipelineRun".to_owned(),
        "build-main-001".to_owned(),
    );
    tr.labels
        .insert("tekton.dev/pipelineTask".to_owned(), "test".to_owned());
    push_record(&mut snap, tr);

    push_record(
        &mut snap,
        make_record(
            "ci",
            wf_kind,
            Some("ci"),
            "release-dag",
            "wf-1",
            Some(json!({
                "spec": { "entrypoint": "release" },
                "status": {
                    "phase": "Failed",
                    "startedAt": "2026-04-12T10:05:00Z",
                    "finishedAt": "2026-04-12T10:06:00Z",
                    "nodes": {
                        "release-dag-1": {
                            "type": "Pod",
                            "displayName": "publish",
                            "templateName": "publish-img",
                            "phase": "Failed",
                            "startedAt": "2026-04-12T10:05:05Z",
                            "finishedAt": "2026-04-12T10:05:55Z",
                            "outputs": { "exitCode": "1" }
                        }
                    }
                }
            })),
        ),
    );

    // Workload with 1 valid https:// IDP link + 3 unsafe links (http, javascript, userinfo)
    let mut dep = make_record(
        "ci",
        ResourceKindRef::deployment(),
        Some("prod"),
        "payments",
        "dep-pay",
        None,
    );
    dep.annotations.insert(
        "backstage.io/source-location".to_owned(),
        "url:https://github.com/era-oss/clustivo".to_owned(),
    );
    dep.annotations.insert(
        "backstage.io/view-url".to_owned(),
        "http://insecure.internal/catalog".to_owned(),
    );
    dep.annotations.insert(
        "clustivo.dev/idp-url".to_owned(),
        "javascript:alert(1)".to_owned(),
    );
    dep.annotations.insert(
        "gitlab.com/project-url".to_owned(),
        "https://user:secret@gitlab.com/org/repo".to_owned(),
    );
    push_record(&mut snap, dep);

    let hub = inspect_pipelines(&snap, NOW_MS);
    assert!(hub.detected_engines.contains(&PipelineEngineKind::Tekton));
    assert!(
        hub.detected_engines
            .contains(&PipelineEngineKind::ArgoWorkflows)
    );
    assert_eq!(hub.runs.len(), 2);

    let cards = extract_workload_idp_cards(&snap);
    assert_eq!(
        cards.len(),
        1,
        "only strict https:// URL without userinfo allowed"
    );
    assert_eq!(cards[0].https_url, "https://github.com/era-oss/clustivo");
    assert_eq!(cards[0].provider_label, "GitHub");
}

// =========================================================================
// F-23.8: Runtime Security Streams (Falco & Tetragon)
// =========================================================================

#[test]
fn f23_8_runtime_security_tetragon_falco_secret_redaction_and_dedup() {
    let mut snap = empty_snapshot("prod");
    let tp_kind = kind_ref(
        "cilium.io",
        "v1alpha1",
        "TracingPolicy",
        "tracingpolicies",
        false,
        ResourceCategory::Workloads,
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            tp_kind,
            None,
            "block-shadow-read",
            "tp-1",
            Some(json!({
                "spec": {
                    "kprobes": [{
                        "call": "security_file_open",
                        "selectors": [{ "matchActions": [{ "action": "Sigkill" }] }]
                    }],
                    "tracepoints": [{ "subsystem": "syscalls", "event": "sys_enter_execve" }]
                }
            })),
        ),
    );

    let policies = parse_tetragon_tracing_policies(&snap);
    assert_eq!(policies.len(), 1);
    assert_eq!(policies[0].kprobe_count, 1);
    assert_eq!(policies[0].tracepoint_count, 1);
    assert!(policies[0].enforces_sigkill);

    let cid = ClusterId::new("prod");
    let tetra_line = r#"{"time":"2026-04-12T10:00:00Z","process_kprobe":{"policy_name":"block-shadow-read","function_name":"security_file_open","action":"KPROBE_ACTION_SIGKILL","process":{"binary":"/usr/bin/cat","arguments":"/etc/shadow token=supersecret","pod":{"namespace":"prod","name":"web-0","container":{"name":"app"}}}}}"#;
    let t_alert = parse_tetragon_event_json(&cid, tetra_line).expect("tetragon alert");
    assert_eq!(
        t_alert.category,
        RuntimeAlertCategory::KernelProbeEnforcement
    );
    assert_eq!(t_alert.severity, SecuritySeverity::Critical);
    assert_eq!(t_alert.action_taken.as_deref(), Some("Sigkill"));
    assert!(!t_alert.message.contains("supersecret"));
    assert!(t_alert.message.contains("[REDACTED]"));

    let falco_line = r#"{"time":"2026-04-12T10:00:05Z","rule":"Terminal shell in container","priority":"Notice","output":"Shell spawned Authorization: Bearer eyJhbGciOiJIUzI1NiJ9","output_fields":{"k8s.ns.name":"prod","k8s.pod.name":"web-0","container.name":"app","proc.exepath":"/bin/bash"}}"#;
    let f_alert1 = parse_falco_event_json(
        &cid,
        RuntimeSecuritySource::FalcosidekickWebhook,
        falco_line,
    )
    .expect("falco alert");
    assert_eq!(f_alert1.category, RuntimeAlertCategory::UnexpectedShell);
    assert!(!f_alert1.message.contains("eyJhbGci"));

    let mut f_alert2 = f_alert1.clone();
    f_alert2.timestamp_epoch_ms += 5_000;
    let deduped = dedup_runtime_alerts(vec![f_alert1, f_alert2], 60_000);
    assert_eq!(deduped.len(), 1);
    assert_eq!(deduped[0].occurrence_count, 2);

    // Cap check: > MAX_RUNTIME_ALERTS distinct alerts truncated to MAX_RUNTIME_ALERTS
    let many: Vec<RuntimeSecurityAlert> = (0..(MAX_RUNTIME_ALERTS + 50))
        .map(|i| RuntimeSecurityAlert {
            id: format!("a-{i}"),
            cluster_id: cid.clone(),
            source: RuntimeSecuritySource::FalcoPodLogs,
            category: RuntimeAlertCategory::Other,
            severity: SecuritySeverity::Low,
            rule_name: format!("rule-{i}"),
            message: "msg".to_owned(),
            timestamp_epoch_ms: NOW_MS + i as i64,
            occurrence_count: 1,
            ..RuntimeSecurityAlert::default()
        })
        .collect();
    assert_eq!(dedup_runtime_alerts(many, 60_000).len(), MAX_RUNTIME_ALERTS);
}

// =========================================================================
// F-23.9: Multi-Cluster Federation (Karmada, OCM, Rancher Fleet)
// =========================================================================

#[test]
fn f23_9_federation_karmada_ocm_fleet_and_gitrepo_credential_stripping() {
    let mut snap = empty_snapshot("hub");

    // Karmada member + ResourceBinding
    push_record(
        &mut snap,
        make_record(
            "hub",
            kind_ref(
                "cluster.karmada.io",
                "v1alpha1",
                "Cluster",
                "clusters",
                false,
                ResourceCategory::Custom,
            ),
            None,
            "member-eu",
            "km-1",
            Some(json!({
                "spec": { "syncMode": "Push" },
                "status": {
                    "kubernetesVersion": "v1.34.0",
                    "conditions": [{ "type": "Ready", "status": "True" }]
                }
            })),
        ),
    );
    push_record(
        &mut snap,
        make_record(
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
            "api-binding",
            "krb-1",
            Some(json!({
                "spec": {
                    "resource": { "kind": "Deployment", "name": "api" },
                    "clusters": [{ "name": "member-eu" }]
                },
                "status": { "aggregatedStatus": [{ "clusterName": "member-eu", "applied": true }] }
            })),
        ),
    );

    // OCM ManagedCluster + ManifestWork
    push_record(
        &mut snap,
        make_record(
            "hub",
            kind_ref(
                "cluster.open-cluster-management.io",
                "v1",
                "ManagedCluster",
                "managedclusters",
                false,
                ResourceCategory::Custom,
            ),
            None,
            "spoke-us",
            "ocm-1",
            Some(json!({
                "spec": { "hubAcceptsClient": true },
                "status": {
                    "version": { "kubernetes": "v1.33.4" },
                    "conditions": [{ "type": "ManagedClusterConditionAvailable", "status": "True" }]
                }
            })),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "hub",
            kind_ref(
                "work.open-cluster-management.io",
                "v1",
                "ManifestWork",
                "manifestworks",
                true,
                ResourceCategory::Custom,
            ),
            Some("spoke-us"),
            "mw-app",
            "mw-1",
            Some(json!({
                "spec": { "workload": { "manifests": [{ "kind": "Deployment", "metadata": { "name": "web" } }] } },
                "status": { "conditions": [{ "type": "Applied", "status": "True" }] }
            })),
        ),
    );

    // Rancher Fleet GitRepo with embedded credentials that MUST be stripped!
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
            "platform-apps",
            "gr-1",
            Some(json!({
                "spec": {
                    "repo": "https://gituser:ghp_secretToken123@github.com/era-oss/fleet-demo.git",
                    "branch": "main"
                },
                "status": { "desiredReadyClusters": 3, "readyClusters": 3 }
            })),
        ),
    );

    let report = inspect_federation(&snap, NOW_MS);
    assert_eq!(report.detected_controllers.len(), 3);
    assert!(
        report
            .detected_controllers
            .contains(&FederationControllerKind::Karmada)
    );
    assert!(
        report
            .detected_controllers
            .contains(&FederationControllerKind::OpenClusterManagement)
    );
    assert!(
        report
            .detected_controllers
            .contains(&FederationControllerKind::RancherFleet)
    );
    assert_eq!(report.member_clusters.len(), 2);
    assert_eq!(report.bindings.len(), 3);

    let fleet_row = report
        .bindings
        .iter()
        .find(|b| b.controller == FederationControllerKind::RancherFleet)
        .expect("fleet gitrepo row");
    assert!(!fleet_row.target_resource.contains("ghp_secretToken123"));
    assert!(!fleet_row.target_resource.contains("gituser"));
    assert_eq!(
        fleet_row.target_resource,
        "https://github.com/era-oss/fleet-demo.git@main"
    );
}

// =========================================================================
// F-23.10: Helm / Kustomize Template Static Linter
// =========================================================================

#[test]
fn f23_10_template_lint_helm_kustomize_and_rendered_manifests() {
    let helm_files = vec![(
        "templates/deploy.yaml".to_owned(),
        "apiVersion: policy/v1beta1\nkind: PodDisruptionBudget\nmetadata:\n  name: {{ .Release.Name\n  labels:\n    {{ toYaml .Values.labels }}\n".to_owned(),
    )];
    let helm_diags = lint_helm_template_sources(&helm_files, Some("v1.34.0"));
    let helm_ids: Vec<&str> = helm_diags.iter().map(|d| d.rule_id.as_str()).collect();
    assert!(
        helm_ids.contains(&"TPL-001"),
        "unbalanced delimiters: {helm_ids:?}"
    );
    assert!(
        helm_ids.contains(&"TPL-002"),
        "toYaml without indent: {helm_ids:?}"
    );
    assert!(
        helm_ids.contains(&"TPL-003"),
        "deprecated apiVersion: {helm_ids:?}"
    );

    let kustomization = "\
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
bases:
  - ../../escape
patchesStrategicMerge:
  - missing-patch.yaml
resources:
  - deployment.yaml
";
    let kust_diags = lint_kustomization_yaml(
        "kustomization.yaml",
        kustomization,
        &["deployment.yaml".to_owned()],
    );
    let kust_ids: Vec<&str> = kust_diags.iter().map(|d| d.rule_id.as_str()).collect();
    assert!(kust_ids.contains(&"KUST-001"), "bases: {kust_ids:?}");
    assert!(
        kust_ids.contains(&"KUST-002"),
        "patchesStrategicMerge: {kust_ids:?}"
    );
    assert!(kust_ids.contains(&"KUST-003"), "missing file: {kust_ids:?}");
    assert!(
        kust_ids.contains(&"KUST-004"),
        "path traversal: {kust_ids:?}"
    );

    let rendered = vec![
        RenderedTemplateDoc {
            source_file: "templates/a.yaml".to_owned(),
            api_version: "apps/v1".to_owned(),
            kind: "Deployment".to_owned(),
            namespace: Some("prod".to_owned()),
            name: "api".to_owned(),
            rendered_yaml: "spec:\n  template:\n    spec:\n      containers:\n        - image: nginx:latest\n          securityContext:\n            privileged: true\n".to_owned(),
        },
        RenderedTemplateDoc {
            source_file: "templates/b.yaml".to_owned(),
            api_version: "apps/v1".to_owned(),
            kind: "Deployment".to_owned(),
            namespace: Some("prod".to_owned()),
            name: "api".to_owned(),
            rendered_yaml: "spec: {}\n".to_owned(),
        },
    ];
    let rend_diags = lint_rendered_manifests(&rendered, Some("v1.34.0"));
    let rend_ids: Vec<&str> = rend_diags.iter().map(|d| d.rule_id.as_str()).collect();
    assert!(rend_ids.contains(&"TPL-004"), ":latest image: {rend_ids:?}");
    assert!(
        rend_ids.contains(&"TPL-005"),
        "duplicate object: {rend_ids:?}"
    );
    assert!(
        rend_ids.contains(&"TPL-006"),
        "privileged container: {rend_ids:?}"
    );
    assert_eq!(
        rend_diags
            .iter()
            .find(|d| d.rule_id == "TPL-005")
            .map(|d| d.severity),
        Some(SanitizerSeverity::Error)
    );
}

#[test]
fn dr36_hubble_traced_verdict_maps_to_audit_without_inflating_drops_or_error_rate() {
    let traced_line = r#"{"flow":{"time":"2026-04-12T10:00:05Z","verdict":"TRACED","source":{"namespace":"prod","pod_name":"web-0","workloads":[{"name":"web"}]},"destination":{"namespace":"prod","pod_name":"api-0","workloads":[{"name":"api"}]},"l4":{"TCP":{"destination_port":8080}},"l7":{"latency_ns":5000000,"http":{"method":"GET","url":"/healthz","code":200}}}}"#;
    let rec = parse_hubble_flow_json_line(traced_line).expect("valid TRACED flow");
    assert_eq!(rec.verdict, HubbleVerdict::Audit);
    assert!(!rec.is_error);
    assert!(rec.drop_reason.is_none());

    let summaries = aggregate_hubble_l7_summaries(&[rec]);
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].total_flows, 1);
    assert_eq!(summaries[0].audit_flows, 1);
    assert_eq!(summaries[0].dropped_flows, 0);
    assert!((summaries[0].error_rate_percent - 0.0).abs() < f64::EPSILON);
}

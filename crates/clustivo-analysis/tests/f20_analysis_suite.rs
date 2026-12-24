//! Comprehensive pure-Rust test suite for Track C (`F-20.1`–`F-20.8`) analysis engines.

use std::collections::BTreeMap;

use clustivo_analysis::{
    MAX_ATTACK_PATH_CHAINS, TopologyOptions, analyze_attack_paths, analyze_cloud_iam,
    analyze_webhook_objects, analyze_webhooks, build_correlated_incidents, build_rbac_subject_tree,
    build_topology, canonical_attack_object_key, classify_container_role, classify_pod_containers,
    classify_pod_state, compute_pod_startup_waterfall, compute_pvc_disk_usage,
    compute_reachability, compute_yaml_blame, extract_pod_resize_status, global_search_snapshots,
    index_policy_findings_by_target, parse_policy_reports, parse_policy_reports_in_namespace,
    scan_orphaned_resources, scan_orphaned_resources_with_verified_crds, triage_pod,
};
use clustivo_types::{
    AttackPathRiskTag, ClusterId, ClusterSnapshot, ContainerRoleKind, GlobalSearchQuery,
    HealthLevel, KubeletNodeStats, KubeletVolumeStat, MetricsSourceKind, ObjectKey, PodTriageCause,
    PolicyReportResult, PrometheusAlert, PrometheusAlertState, ResourceCategory, ResourceKindRef,
    ResourceRecord, ResourceUid, SecurityReportKind, SecurityReportSummary, SecuritySeverity,
    WebhookKind, WebhookRiskLevel,
};
use serde_json::{Value, json};

const NOW_MS: i64 = 1_760_000_000_000;

fn kind_ref(
    group: &str,
    version: &str,
    kind: &str,
    plural: &str,
    namespaced: bool,
) -> ResourceKindRef {
    ResourceKindRef {
        group: group.to_owned(),
        version: version.to_owned(),
        kind: kind.to_owned(),
        plural: plural.to_owned(),
        namespaced,
        short_names: Vec::new(),
        category: ResourceCategory::Workloads,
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
        created_at_epoch_ms: NOW_MS - 3_600_000,
        status_phase: "Running".to_owned(),
        health: HealthLevel::Healthy,
        summary_json: summary_json.map(std::sync::Arc::new),
        ..ResourceRecord::default()
    }
}

fn push_record(snap: &mut ClusterSnapshot, rec: ResourceRecord) {
    let key = rec.key.kind.canonical_key();
    snap.kind_records_mut(key).push(rec);
}

fn empty_snapshot(cluster: &str) -> ClusterSnapshot {
    ClusterSnapshot {
        cluster_id: ClusterId::new(cluster),
        cluster_name: cluster.to_owned(),
        captured_at_epoch_ms: NOW_MS,
        ..ClusterSnapshot::default()
    }
}

// =========================================================================
// F-20.1: Server-Side Apply (`managedFields`) YAML Blame Engine
// =========================================================================

#[test]
fn f20_1_yaml_blame_attributes_lines_strips_managed_fields_and_detects_ssa_conflicts() {
    let key = ObjectKey {
        cluster_id: ClusterId::new("prod"),
        kind: ResourceKindRef::deployment(),
        namespace: Some("payments".to_owned()),
        name: "checkout".to_owned(),
        uid: ResourceUid::new("dep-checkout"),
    };

    let raw_obj = json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {
            "name": "checkout",
            "namespace": "payments",
            "labels": {
                "app": "checkout",
                "env": "prod"
            },
            "managedFields": [
                {
                    "manager": "argocd-controller",
                    "operation": "Apply",
                    "time": "2026-04-12T10:00:00Z",
                    "fieldsV1": {
                        "f:metadata": {
                            "f:labels": {
                                ".": {},
                                "f:app": {}
                            }
                        },
                        "f:spec": {
                            "f:replicas": {},
                            "f:template": {
                                "f:spec": {
                                    "f:containers": {
                                        "k:{\"name\":\"app\"}": {
                                            ".": {},
                                            "f:image": {},
                                            "f:name": {},
                                            "f:args": {
                                                "v:\"--port=8080\"": {}
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                },
                {
                    "manager": "hpa-controller",
                    "operation": "Apply",
                    "time": "2026-04-12T10:05:00Z",
                    "fieldsV1": {
                        "f:metadata": {
                            "f:labels": {
                                ".": {},
                                "f:env": {}
                            }
                        },
                        "f:spec": {
                            "f:replicas": {}
                        }
                    }
                },
                {
                    "manager": "kube-controller-manager",
                    "operation": "Update",
                    "subresource": "status",
                    "time": "2026-04-12T10:06:00Z",
                    "fieldsV1": {
                        "f:status": {
                            "f:readyReplicas": {}
                        }
                    }
                }
            ]
        },
        "spec": {
            "replicas": 4,
            "template": {
                "spec": {
                    "containers": [
                        {
                            "name": "app",
                            "image": "ghcr.io/clustivo/checkout:v2.1.0",
                            "args": ["--port=8080"]
                        }
                    ]
                }
            }
        },
        "status": {
            "readyReplicas": 4
        }
    });

    let report = compute_yaml_blame(&key, &raw_obj);

    // managedFields itself MUST NOT appear in canonical YAML.
    assert!(!report.canonical_yaml.contains("managedFields"));
    assert_eq!(report.canonical_yaml.lines().count(), report.lines.len());
    assert!(!report.managers.is_empty());

    // spec.replicas is claimed by BOTH argocd-controller and hpa-controller with Apply -> conflict!
    assert!(
        report.conflict_paths.iter().any(|p| p == "spec.replicas"),
        "expected spec.replicas conflict, got {:?}",
        report.conflict_paths
    );
    let replicas_line = report
        .lines
        .iter()
        .find(|l| l.field_path == "spec.replicas")
        .expect("spec.replicas line");
    assert!(replicas_line.conflict);
    // Most recent timestamp wins primary manager attribution.
    assert_eq!(replicas_line.manager, "hpa-controller");
    assert_eq!(replicas_line.operation, "Apply");

    // Disjoint label keys under metadata.labels MUST NOT be flagged as conflicts!
    let app_label = report
        .lines
        .iter()
        .find(|l| l.field_path == "metadata.labels.app")
        .expect("app label line");
    assert_eq!(app_label.manager, "argocd-controller");
    assert!(!app_label.conflict);

    let env_label = report
        .lines
        .iter()
        .find(|l| l.field_path == "metadata.labels.env")
        .expect("env label line");
    assert_eq!(env_label.manager, "hpa-controller");
    assert!(!env_label.conflict);

    // Associative key `k:{"name":"app"}` attributes container image to argocd-controller.
    let img_line = report
        .lines
        .iter()
        .find(|l| l.field_path == "spec.template.spec.containers[name=app].image")
        .expect("container image line");
    assert_eq!(img_line.manager, "argocd-controller");
    assert!(!img_line.conflict);

    // Set value `v:"--port=8080"` attributes args item to argocd-controller.
    let arg_line = report
        .lines
        .iter()
        .find(|l| l.field_path == "spec.template.spec.containers[name=app].args[0]")
        .expect("args item line");
    assert_eq!(arg_line.manager, "argocd-controller");

    // Subresource status attributed to kube-controller-manager.
    let status_line = report
        .lines
        .iter()
        .find(|l| l.field_path == "status.readyReplicas")
        .expect("readyReplicas line");
    assert_eq!(status_line.manager, "kube-controller-manager");
    assert_eq!(status_line.operation, "Update");
    assert_eq!(status_line.subresource.as_deref(), Some("status"));
}

#[test]
fn f20_1_yaml_blame_is_panic_safe_on_empty_malformed_and_deep_json() {
    let key = ObjectKey::default();

    // Null / scalar / missing managedFields
    let r_null = compute_yaml_blame(&key, &Value::Null);
    assert_eq!(r_null.canonical_yaml.trim(), "null");
    assert!(r_null.conflict_paths.is_empty());

    // Malformed k:{broken} and invalid timestamps
    let malformed = json!({
        "metadata": {
            "name": "broken",
            "managedFields": [
                {
                    "manager": "bad",
                    "operation": "Apply",
                    "time": "not-a-timestamp",
                    "fieldsV1": {
                        "f:spec": {
                            "k:{not-valid-json}": {},
                            "v:{also-broken}": {}
                        }
                    }
                }
            ]
        },
        "spec": ["x", {"name": "y"}]
    });
    let r_bad = compute_yaml_blame(&key, &malformed);
    assert!(!r_bad.lines.is_empty());

    // Deeply nested JSON (> 80 levels) must terminate cleanly without stack overflow.
    let mut deep = json!("leaf");
    for _ in 0..85 {
        deep = json!({ "nested": deep });
    }
    let r_deep = compute_yaml_blame(&key, &deep);
    assert!(!r_deep.lines.is_empty());
}

// =========================================================================
// F-20.2: 25-Kind Orphaned & Unused Resource Sweeper
// =========================================================================

#[test]
fn f20_2_orphan_sweeper_cross_references_kinds_skips_defaults_and_honors_annotations() {
    let mut snap = empty_snapshot("prod");

    let cm_kind = kind_ref("", "v1", "ConfigMap", "configmaps", true);
    let sec_kind = kind_ref("", "v1", "Secret", "secrets", true);
    let pvc_kind = kind_ref(
        "",
        "v1",
        "PersistentVolumeClaim",
        "persistentvolumeclaims",
        true,
    );
    let pv_kind = kind_ref("", "v1", "PersistentVolume", "persistentvolumes", false);
    let sc_kind = kind_ref(
        "storage.k8s.io",
        "v1",
        "StorageClass",
        "storageclasses",
        false,
    );
    let svc_kind = ResourceKindRef::service();
    let ing_kind = kind_ref("networking.k8s.io", "v1", "Ingress", "ingresses", true);
    let hr_kind = kind_ref(
        "gateway.networking.k8s.io",
        "v1",
        "HTTPRoute",
        "httproutes",
        true,
    );
    let rs_kind = kind_ref("apps", "v1", "ReplicaSet", "replicasets", true);
    let job_kind = kind_ref("batch", "v1", "Job", "jobs", true);
    let cj_kind = kind_ref("batch", "v1", "CronJob", "cronjobs", true);
    let hpa_kind = kind_ref(
        "autoscaling",
        "v2",
        "HorizontalPodAutoscaler",
        "horizontalpodautoscalers",
        true,
    );
    let pdb_kind = kind_ref(
        "policy",
        "v1",
        "PodDisruptionBudget",
        "poddisruptionbudgets",
        true,
    );
    let np_kind = kind_ref(
        "networking.k8s.io",
        "v1",
        "NetworkPolicy",
        "networkpolicies",
        true,
    );
    let sa_kind = kind_ref("", "v1", "ServiceAccount", "serviceaccounts", true);
    let role_kind = kind_ref("rbac.authorization.k8s.io", "v1", "Role", "roles", true);
    let crole_kind = kind_ref(
        "rbac.authorization.k8s.io",
        "v1",
        "ClusterRole",
        "clusterroles",
        false,
    );
    let rb_kind = kind_ref(
        "rbac.authorization.k8s.io",
        "v1",
        "RoleBinding",
        "rolebindings",
        true,
    );
    let pc_kind = kind_ref(
        "scheduling.k8s.io",
        "v1",
        "PriorityClass",
        "priorityclasses",
        false,
    );
    let crd_kind = kind_ref(
        "apiextensions.k8s.io",
        "v1",
        "CustomResourceDefinition",
        "customresourcedefinitions",
        false,
    );

    // Active running Pod referencing used-cm, used-sec, used-pvc, used-sa, used-pc
    let mut active_pod = make_record(
        "prod",
        ResourceKindRef::pod(),
        Some("app"),
        "web-0",
        "pod-web-0",
        Some(json!({
            "spec": {
                "serviceAccountName": "used-sa",
                "priorityClassName": "used-pc",
                "volumes": [
                    { "name": "cfg", "configMap": { "name": "used-cm" } },
                    { "name": "data", "persistentVolumeClaim": { "claimName": "used-pvc" } }
                ],
                "containers": [
                    {
                        "name": "web",
                        "envFrom": [{ "secretRef": { "name": "used-sec" } }]
                    }
                ]
            },
            "status": { "phase": "Running" }
        })),
    );
    active_pod.labels.insert("app".to_owned(), "web".to_owned());
    push_record(&mut snap, active_pod);

    // Evicted Pod (orphan)
    let mut evicted_pod = make_record(
        "prod",
        ResourceKindRef::pod(),
        Some("app"),
        "web-evicted",
        "pod-evicted",
        Some(json!({ "status": { "phase": "Failed", "reason": "Evicted" } })),
    );
    evicted_pod.status_phase = "Failed".to_owned();
    push_record(&mut snap, evicted_pod);

    // ConfigMaps: used, unused, kept-by-annotation, system kube-root-ca.crt
    push_record(
        &mut snap,
        make_record(
            "prod",
            cm_kind.clone(),
            Some("app"),
            "used-cm",
            "cm-1",
            Some(json!({})),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            cm_kind.clone(),
            Some("app"),
            "stale-cm",
            "cm-2",
            Some(json!({})),
        ),
    );
    let mut kept_cm = make_record(
        "prod",
        cm_kind.clone(),
        Some("app"),
        "kept-cm",
        "cm-3",
        Some(json!({})),
    );
    kept_cm
        .annotations
        .insert("kor/used".to_owned(), "true".to_owned());
    push_record(&mut snap, kept_cm);
    push_record(
        &mut snap,
        make_record(
            "prod",
            cm_kind,
            Some("app"),
            "kube-root-ca.crt",
            "cm-sys",
            Some(json!({})),
        ),
    );

    // Secrets: used, unused, helm release (skipped), SA token (skipped)
    push_record(
        &mut snap,
        make_record(
            "prod",
            sec_kind.clone(),
            Some("app"),
            "used-sec",
            "sec-1",
            Some(json!({"type": "Opaque"})),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            sec_kind.clone(),
            Some("app"),
            "stale-sec",
            "sec-2",
            Some(json!({"type": "Opaque"})),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            sec_kind.clone(),
            Some("app"),
            "sh.helm.release.v1.app.v1",
            "sec-helm",
            Some(json!({"type": "helm.sh/release.v1"})),
        ),
    );
    let mut sa_tok = make_record(
        "prod",
        sec_kind,
        Some("app"),
        "used-sa-token",
        "sec-tok",
        Some(json!({"type": "kubernetes.io/service-account-token"})),
    );
    sa_tok.annotations.insert(
        "kubernetes.io/service-account.name".to_owned(),
        "used-sa".to_owned(),
    );
    push_record(&mut snap, sa_tok);

    // PVCs: mounted, unmounted (10Gi reclaimable), unmounted with clustivo.dev/keep: true (50Gi excluded!)
    push_record(
        &mut snap,
        make_record(
            "prod",
            pvc_kind.clone(),
            Some("app"),
            "used-pvc",
            "pvc-1",
            Some(json!({
                "spec": { "storageClassName": "gp3", "resources": { "requests": { "storage": "20Gi" } } },
                "status": { "capacity": { "storage": "20Gi" } }
            })),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            pvc_kind.clone(),
            Some("app"),
            "orphan-pvc",
            "pvc-2",
            Some(json!({
                "spec": { "storageClassName": "gp3", "resources": { "requests": { "storage": "10Gi" } } },
                "status": { "capacity": { "storage": "10Gi" } }
            })),
        ),
    );
    let mut kept_pvc = make_record(
        "prod",
        pvc_kind,
        Some("app"),
        "kept-pvc",
        "pvc-3",
        Some(json!({
            "spec": { "storageClassName": "gp3", "resources": { "requests": { "storage": "50Gi" } } },
            "status": { "capacity": { "storage": "50Gi" } }
        })),
    );
    kept_pvc
        .annotations
        .insert("clustivo.dev/keep".to_owned(), "true".to_owned());
    push_record(&mut snap, kept_pvc);

    // PV: Released (5Gi reclaimable)
    push_record(
        &mut snap,
        make_record(
            "prod",
            pv_kind,
            None,
            "pv-released",
            "pv-1",
            Some(json!({
                "spec": { "capacity": { "storage": "5Gi" }, "storageClassName": "gp3" },
                "status": { "phase": "Released" }
            })),
        ),
    );

    // StorageClasses: gp3 (used), default-sc (default -> skipped), legacy-sc (unused)
    push_record(
        &mut snap,
        make_record(
            "prod",
            sc_kind.clone(),
            None,
            "gp3",
            "sc-1",
            Some(json!({})),
        ),
    );
    let mut def_sc = make_record(
        "prod",
        sc_kind.clone(),
        None,
        "default-sc",
        "sc-2",
        Some(json!({})),
    );
    def_sc.annotations.insert(
        "storageclass.kubernetes.io/is-default-class".to_owned(),
        "true".to_owned(),
    );
    push_record(&mut snap, def_sc);
    push_record(
        &mut snap,
        make_record("prod", sc_kind, None, "legacy-sc", "sc-3", Some(json!({}))),
    );

    // Services: matching web-svc, orphan zero-pod svc, system kubernetes svc
    push_record(
        &mut snap,
        make_record(
            "prod",
            svc_kind.clone(),
            Some("app"),
            "web-svc",
            "svc-1",
            Some(json!({
                "spec": { "selector": { "app": "web" } }
            })),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            svc_kind.clone(),
            Some("app"),
            "dead-svc",
            "svc-2",
            Some(json!({
                "spec": { "selector": { "app": "ghost" } }
            })),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            svc_kind,
            Some("default"),
            "kubernetes",
            "svc-k8s",
            Some(json!({})),
        ),
    );

    // Ingress & HTTPRoute pointing to missing service
    push_record(
        &mut snap,
        make_record(
            "prod",
            ing_kind,
            Some("app"),
            "dead-ing",
            "ing-1",
            Some(json!({
                "spec": { "rules": [{ "http": { "paths": [{ "backend": { "service": { "name": "missing-svc" } } }] } }] }
            })),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            hr_kind,
            Some("app"),
            "dead-hr",
            "hr-1",
            Some(json!({
                "spec": { "rules": [{ "backendRefs": [{ "name": "missing-svc" }] }] }
            })),
        ),
    );

    // Old 0-replica ReplicaSet, Completed Job, Suspended CronJob, dangling HPA, PDB, NetworkPolicy
    push_record(
        &mut snap,
        make_record(
            "prod",
            rs_kind,
            Some("app"),
            "web-old-rs",
            "rs-1",
            Some(json!({
                "spec": { "replicas": 0 }, "status": { "replicas": 0 }
            })),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            job_kind,
            Some("app"),
            "migrate-v1",
            "job-1",
            Some(json!({
                "status": { "active": 0, "succeeded": 1 }
            })),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            cj_kind,
            Some("app"),
            "nightly-old",
            "cj-1",
            Some(json!({
                "spec": { "suspend": true }, "status": { "active": [] }
            })),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            hpa_kind,
            Some("app"),
            "ghost-hpa",
            "hpa-1",
            Some(json!({
                "spec": { "scaleTargetRef": { "kind": "Deployment", "name": "deleted-dep" } }
            })),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            pdb_kind,
            Some("app"),
            "ghost-pdb",
            "pdb-1",
            Some(json!({
                "spec": { "selector": { "matchLabels": { "app": "deleted" } } }
            })),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            np_kind,
            Some("app"),
            "ghost-np",
            "np-1",
            Some(json!({
                "spec": { "podSelector": { "matchLabels": { "app": "deleted" } } }
            })),
        ),
    );

    // RBAC & PriorityClass & CRD
    push_record(
        &mut snap,
        make_record(
            "prod",
            sa_kind.clone(),
            Some("app"),
            "used-sa",
            "sa-1",
            Some(json!({})),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            sa_kind.clone(),
            Some("app"),
            "stale-sa",
            "sa-2",
            Some(json!({})),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            sa_kind,
            Some("app"),
            "default",
            "sa-def",
            Some(json!({})),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            role_kind,
            Some("app"),
            "unused-role",
            "role-1",
            Some(json!({})),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            crole_kind.clone(),
            None,
            "unused-crole",
            "cr-1",
            Some(json!({})),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            crole_kind,
            None,
            "system:node",
            "cr-sys",
            Some(json!({})),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            rb_kind,
            Some("app"),
            "empty-rb",
            "rb-1",
            Some(json!({
                "roleRef": { "kind": "Role", "name": "missing-role" },
                "subjects": []
            })),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            pc_kind.clone(),
            None,
            "used-pc",
            "pc-1",
            Some(json!({})),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            pc_kind.clone(),
            None,
            "unused-pc",
            "pc-2",
            Some(json!({})),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            pc_kind,
            None,
            "system-cluster-critical",
            "pc-sys",
            Some(json!({})),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            crd_kind,
            None,
            "widgets.example.com",
            "crd-1",
            Some(json!({
                "spec": { "names": { "kind": "Widget" } }
            })),
        ),
    );

    // Record empty inventoried buckets for Deployments and ClusterRoleBindings (simulating
    // successful cluster watches that returned 0 objects) so HPA, SA, and ClusterRole rules
    // know inventory is complete rather than RBAC-403 / partial (`DR-12`).
    snap.resources_by_kind
        .entry(ResourceKindRef::deployment().canonical_key())
        .or_default();
    let crb_kind = kind_ref(
        "rbac.authorization.k8s.io",
        "v1",
        "ClusterRoleBinding",
        "clusterrolebindings",
        false,
    );
    snap.resources_by_kind
        .entry(crb_kind.canonical_key())
        .or_default();

    let report = scan_orphaned_resources(&snap, None, &[], NOW_MS);
    let names: Vec<&str> = report.entries.iter().map(|e| e.key.name.as_str()).collect();

    // Active / system defaults MUST NOT appear
    for skipped in [
        "used-cm",
        "kube-root-ca.crt",
        "used-sec",
        "sh.helm.release.v1.app.v1",
        "used-sa-token",
        "used-pvc",
        "gp3",
        "default-sc",
        "web-svc",
        "kubernetes",
        "used-sa",
        "default",
        "system:node",
        "used-pc",
        "system-cluster-critical",
        "web-0",
    ] {
        assert!(
            !names.contains(&skipped),
            "should NOT flag {skipped} as orphan"
        );
    }

    // Orphans MUST appear
    for expected in [
        "stale-cm",
        "stale-sec",
        "orphan-pvc",
        "pv-released",
        "legacy-sc",
        "dead-svc",
        "dead-ing",
        "dead-hr",
        "web-old-rs",
        "migrate-v1",
        "nightly-old",
        "web-evicted",
        "ghost-hpa",
        "ghost-pdb",
        "ghost-np",
        "stale-sa",
        "unused-role",
        "unused-crole",
        "empty-rb",
        "unused-pc",
    ] {
        assert!(
            names.contains(&expected),
            "expected orphan {expected}, got {names:?}"
        );
    }

    // Rule #24 CRD orphan MUST NOT fire on unverified partial snapshots, and MUST fire when
    // explicitly listed in `verified_zero_instance_crds` (T2-01).
    assert!(
        !names.contains(&"widgets.example.com"),
        "unverified CRD must not be flagged in partial snapshot"
    );
    let mut verified_crds = std::collections::HashSet::new();
    verified_crds.insert("widgets.example.com".to_owned());
    let verified_report =
        scan_orphaned_resources_with_verified_crds(&snap, None, &[], Some(&verified_crds), NOW_MS);
    assert!(
        verified_report
            .entries
            .iter()
            .any(|e| e.key.name == "widgets.example.com"),
        "verified zero-instance CRD should be flagged"
    );

    // Suppressed annotations recorded with suppressed_by_annotation=true and EXCLUDED from totals.
    let kept_cm_entry = report
        .entries
        .iter()
        .find(|e| e.key.name == "kept-cm")
        .expect("kept-cm");
    assert!(kept_cm_entry.suppressed_by_annotation);
    let kept_pvc_entry = report
        .entries
        .iter()
        .find(|e| e.key.name == "kept-pvc")
        .expect("kept-pvc");
    assert!(kept_pvc_entry.suppressed_by_annotation);

    // Total reclaimable = 10Gi (orphan-pvc) + 5Gi (pv-released) = 15Gi (50Gi kept-pvc excluded!)
    let expected_bytes = 15 * 1024 * 1024 * 1024u64;
    assert_eq!(report.total_reclaimable_bytes, expected_bytes);
    assert_eq!(report.counts_by_kind.get("ConfigMap"), Some(&1));
    assert_eq!(report.counts_by_kind.get("PersistentVolumeClaim"), Some(&1));

    // Include kinds filter + namespace filter
    let filtered = scan_orphaned_resources(&snap, Some("app"), &["ConfigMap".to_owned()], NOW_MS);
    assert!(
        filtered
            .entries
            .iter()
            .all(|e| e.key.kind.kind == "ConfigMap")
    );
    assert_eq!(filtered.entries.len(), 2); // stale-cm + kept-cm

    // Empty snapshot safety
    let empty_rep = scan_orphaned_resources(&empty_snapshot("empty"), None, &[], NOW_MS);
    assert!(empty_rep.entries.is_empty());
    assert_eq!(empty_rep.total_reclaimable_bytes, 0);
}

// =========================================================================
// F-20.3: Policy Reports (`wgpolicyk8s.io` + Gatekeeper) & MutatingAdmissionPolicy
// =========================================================================

#[test]
fn f20_3_parse_policy_reports_handles_wgpolicy_and_gatekeeper_with_correlation() {
    let mut snap = empty_snapshot("prod");
    let pod = make_record(
        "prod",
        ResourceKindRef::pod(),
        Some("payments"),
        "api-0",
        "uid-api-0",
        None,
    );
    push_record(&mut snap, pod);

    let raw_reports = vec![
        json!({
            "apiVersion": "wgpolicyk8s.io/v1alpha2",
            "kind": "PolicyReport",
            "metadata": { "name": "polr-payments", "namespace": "payments" },
            "results": [
                {
                    "policy": "disallow-privileged",
                    "rule": "check-privileged",
                    "source": "kyverno",
                    "category": "Pod Security Standards",
                    "severity": "critical",
                    "result": "fail",
                    "message": "Privileged containers are disallowed",
                    "timestamp": { "seconds": 1760000000, "nanos": 500000000 },
                    "resources": [
                        { "apiVersion": "v1", "kind": "Pod", "namespace": "payments", "name": "api-0", "uid": "uid-api-0" }
                    ]
                },
                {
                    "policy": "require-probes",
                    "rule": "readiness",
                    "source": "trivy",
                    "category": "Best Practices",
                    "severity": "low",
                    "result": "pass",
                    "message": "Readiness probe present",
                    "resources": [
                        { "apiVersion": "v1", "kind": "Pod", "namespace": "payments", "name": "api-0" }
                    ]
                }
            ]
        }),
        json!({
            "apiVersion": "wgpolicyk8s.io/v1alpha2",
            "kind": "ClusterPolicyReport",
            "metadata": {
                "name": "cpolr-kubescape",
                "labels": { "app.kubernetes.io/managed-by": "kubescape" }
            },
            "summary": { "pass": 3, "fail": 0, "warn": 1, "error": 0, "skip": 2 }
        }),
        json!({
            "apiVersion": "constraints.gatekeeper.sh/v1beta1",
            "kind": "K8sRequiredLabels",
            "metadata": { "name": "ns-must-have-owner" },
            "spec": { "enforcementAction": "deny" },
            "status": {
                "auditTimestamp": "2026-04-12T10:00:00Z",
                "violations": [
                    {
                        "kind": "Pod",
                        "namespace": "payments",
                        "name": "api-0",
                        "message": "Missing required label 'owner'"
                    },
                    {
                        "kind": "Pod",
                        "namespace": "payments",
                        "name": "worker-1",
                        "enforcementAction": "warn",
                        "message": "Deprecated label key"
                    }
                ]
            }
        }),
        Value::String("malformed-entry".to_owned()),
    ];

    let summary = parse_policy_reports(&snap, &raw_reports, NOW_MS);
    assert_eq!(summary.pass_count, 4); // 1 result + 3 summary
    assert_eq!(summary.fail_count, 2); // 1 kyverno + 1 gatekeeper deny
    assert_eq!(summary.warn_count, 2); // 1 summary + 1 gatekeeper warn
    assert_eq!(summary.error_count, 0);
    assert_eq!(summary.skip_count, 2);
    assert_eq!(
        summary.detected_sources,
        vec!["gatekeeper", "kubescape", "kyverno", "trivy"]
    );

    // Verify UID correlation on target ObjectKey + index lookup
    let by_target = index_policy_findings_by_target(&summary);
    let api_findings = by_target.get("Pod/payments/api-0").expect("api-0 findings");
    assert_eq!(api_findings.len(), 3);
    assert!(
        api_findings
            .iter()
            .any(|f| f.result == PolicyReportResult::Fail)
    );
    assert!(api_findings.iter().all(|f| {
        f.target
            .as_ref()
            .is_some_and(|t| t.uid.as_str() == "uid-api-0")
    }));
}

#[test]
fn f20_3_webhooks_audit_mutating_admission_policy_and_binding() {
    let mut snap = empty_snapshot("prod");
    let map_kind = kind_ref(
        "admissionregistration.k8s.io",
        "v1beta1",
        "MutatingAdmissionPolicy",
        "mutatingadmissionpolicies",
        false,
    );
    let mapb_kind = kind_ref(
        "admissionregistration.k8s.io",
        "v1beta1",
        "MutatingAdmissionPolicyBinding",
        "mutatingadmissionpolicybindings",
        false,
    );

    let healthy_map = json!({
        "apiVersion": "admissionregistration.k8s.io/v1beta1",
        "kind": "MutatingAdmissionPolicy",
        "metadata": { "name": "inject-sidecar-label" },
        "spec": {
            "failurePolicy": "Ignore",
            "reinvocationPolicy": "Never",
            "matchConstraints": {
                "namespaceSelector": {
                    "matchExpressions": [{
                        "key": "kubernetes.io/metadata.name",
                        "operator": "NotIn",
                        "values": ["kube-system"]
                    }]
                },
                "resourceRules": [{
                    "apiGroups": [""],
                    "apiVersions": ["v1"],
                    "operations": ["CREATE"],
                    "resources": ["pods"]
                }]
            },
            "matchConditions": [{
                "name": "only-app",
                "expression": "object.metadata.namespace != 'kube-system'"
            }],
            "mutations": [{
                "patchType": "ApplyConfiguration",
                "applyConfiguration": {
                    "expression": "Object{metadata: Object.metadata{labels: {'injected': 'true'}}}"
                }
            }]
        }
    });

    let risky_map = json!({
        "apiVersion": "admissionregistration.k8s.io/v1beta1",
        "kind": "MutatingAdmissionPolicy",
        "metadata": { "name": "broken-wildcard-mutator" },
        "spec": {
            "failurePolicy": "Fail",
            "reinvocationPolicy": "IfNeeded",
            "matchConstraints": {
                "resourceRules": [{
                    "apiGroups": ["*"],
                    "apiVersions": ["*"],
                    "operations": ["*"],
                    "resources": ["*"]
                }]
            },
            "mutations": [{
                "patchType": "ApplyConfiguration",
                "applyConfiguration": { "expression": "" }
            }]
        }
    });

    let dangling_binding = json!({
        "apiVersion": "admissionregistration.k8s.io/v1beta1",
        "kind": "MutatingAdmissionPolicyBinding",
        "metadata": { "name": "stale-binding" },
        "spec": {
            "policyName": "non-existent-policy",
            "paramRef": { "parameterNotFoundAction": "Deny" }
        }
    });

    push_record(
        &mut snap,
        make_record(
            "prod",
            map_kind.clone(),
            None,
            "inject-sidecar-label",
            "map-1",
            Some(healthy_map.clone()),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            map_kind,
            None,
            "broken-wildcard-mutator",
            "map-2",
            Some(risky_map.clone()),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            mapb_kind,
            None,
            "stale-binding",
            "mapb-1",
            Some(dangling_binding.clone()),
        ),
    );

    let report = analyze_webhooks(&snap, NOW_MS);
    assert_eq!(report.entries.len(), 3);
    assert_eq!(report.critical_count, 1);
    assert_eq!(report.warning_count, 1);

    let risky_entry = report
        .entries
        .iter()
        .find(|e| e.config_name == "broken-wildcard-mutator")
        .expect("risky map");
    assert_eq!(risky_entry.kind, WebhookKind::MutatingAdmissionPolicy);
    assert_eq!(risky_entry.risk, WebhookRiskLevel::Critical);
    assert!(risky_entry.finding.contains("reinvocationPolicy: IfNeeded"));

    let healthy_entry = report
        .entries
        .iter()
        .find(|e| e.config_name == "inject-sidecar-label")
        .expect("healthy map");
    assert_eq!(healthy_entry.risk, WebhookRiskLevel::Healthy);
    assert!(healthy_entry.finding.contains("CEL:"));
    assert!(healthy_entry.finding.contains("1 matchCondition(s)"));

    let binding_entry = report
        .entries
        .iter()
        .find(|e| e.config_name == "stale-binding")
        .expect("stale binding");
    assert_eq!(
        binding_entry.kind,
        WebhookKind::MutatingAdmissionPolicyBinding
    );
    assert_eq!(binding_entry.risk, WebhookRiskLevel::Warning);
    assert!(
        binding_entry
            .finding
            .contains("missing MutatingAdmissionPolicy")
    );

    // Direct analyze_webhook_objects check with empty policyName -> Critical
    let empty_policy_binding = json!({
        "kind": "MutatingAdmissionPolicyBinding",
        "metadata": { "name": "empty-ref" },
        "spec": {}
    });
    let direct = analyze_webhook_objects(
        &ClusterId::new("prod"),
        &[empty_policy_binding],
        &[],
        &[],
        &[],
        NOW_MS,
    );
    assert_eq!(direct.critical_count, 1);
}

// =========================================================================
// F-20.4: DevSec Attack-Path Graph & Toxic Combination Analyzer
// =========================================================================

#[test]
fn f20_4_attack_paths_composes_all_5_analyzers_and_caps_at_100() {
    let mut snap = empty_snapshot("prod");
    let ing_kind = kind_ref("networking.k8s.io", "v1", "Ingress", "ingresses", true);
    let sa_kind = kind_ref("", "v1", "ServiceAccount", "serviceaccounts", true);
    let crb_kind = kind_ref(
        "rbac.authorization.k8s.io",
        "v1",
        "ClusterRoleBinding",
        "clusterrolebindings",
        false,
    );
    let np_kind = kind_ref(
        "networking.k8s.io",
        "v1",
        "NetworkPolicy",
        "networkpolicies",
        true,
    );

    // Public Ingress -> Service -> Deployment/Pod with HostEscape + CriticalCve + cluster-admin SA + AWS IRSA + NoEgressNetPol
    push_record(
        &mut snap,
        make_record(
            "prod",
            ing_kind,
            Some("payments"),
            "public-ing",
            "ing-1",
            Some(json!({
                "spec": { "rules": [{ "http": { "paths": [{ "backend": { "service": { "name": "api-svc" } } }] } }] }
            })),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            ResourceKindRef::service(),
            Some("payments"),
            "api-svc",
            "svc-1",
            Some(json!({
                "spec": { "selector": { "app": "api" } }
            })),
        ),
    );

    let mut toxic_sa = make_record(
        "prod",
        sa_kind,
        Some("payments"),
        "admin-sa",
        "sa-admin",
        Some(json!({})),
    );
    toxic_sa.annotations.insert(
        "eks.amazonaws.com/role-arn".to_owned(),
        "arn:aws:iam::123456789012:role/prod-admin-role".to_owned(),
    );
    push_record(&mut snap, toxic_sa);

    push_record(
        &mut snap,
        make_record(
            "prod",
            crb_kind,
            None,
            "admin-sa-binding",
            "crb-1",
            Some(json!({
                "roleRef": { "kind": "ClusterRole", "name": "cluster-admin" },
                "subjects": [{ "kind": "ServiceAccount", "name": "admin-sa", "namespace": "payments" }]
            })),
        ),
    );

    let mut toxic_dep = make_record(
        "prod",
        ResourceKindRef::deployment(),
        Some("payments"),
        "api",
        "dep-api",
        Some(json!({
            "spec": {
                "selector": { "matchLabels": { "app": "api" } },
                "template": {
                    "metadata": { "labels": { "app": "api" } },
                    "spec": {
                        "serviceAccountName": "admin-sa",
                        "hostNetwork": true,
                        "containers": [{
                            "name": "api",
                            "image": "ghcr.io/clustivo/vuln-api:1.0",
                            "securityContext": { "privileged": true }
                        }]
                    }
                }
            }
        })),
    );
    toxic_dep.labels.insert("app".to_owned(), "api".to_owned());
    push_record(&mut snap, toxic_dep.clone());

    let mut toxic_pod = make_record(
        "prod",
        ResourceKindRef::pod(),
        Some("payments"),
        "api-0",
        "pod-api-0",
        Some(json!({
            "spec": {
                "serviceAccountName": "admin-sa",
                "hostNetwork": true,
                "containers": [{
                    "name": "api",
                    "image": "ghcr.io/clustivo/vuln-api:1.0",
                    "securityContext": { "privileged": true }
                }]
            }
        })),
    );
    toxic_pod.labels.insert("app".to_owned(), "api".to_owned());
    toxic_pod.owner_uids = vec![ResourceUid::new("dep-api")];
    push_record(&mut snap, toxic_pod);

    // Hardened workload with Egress NetworkPolicy and no risks
    let mut safe_dep = make_record(
        "prod",
        ResourceKindRef::deployment(),
        Some("payments"),
        "safe-worker",
        "dep-safe",
        Some(json!({
            "spec": {
                "selector": { "matchLabels": { "app": "safe" } },
                "template": {
                    "metadata": { "labels": { "app": "safe" } },
                    "spec": {
                        "automountServiceAccountToken": false,
                        "containers": [{ "name": "worker", "image": "ghcr.io/clustivo/safe:1.0" }]
                    }
                }
            }
        })),
    );
    safe_dep.labels.insert("app".to_owned(), "safe".to_owned());
    push_record(&mut snap, safe_dep);

    push_record(
        &mut snap,
        make_record(
            "prod",
            np_kind,
            Some("payments"),
            "safe-egress",
            "np-safe",
            Some(json!({
                "spec": {
                    "podSelector": { "matchLabels": { "app": "safe" } },
                    "policyTypes": ["Egress"],
                    "egress": []
                }
            })),
        ),
    );

    let topo = build_topology(&snap, &TopologyOptions::default());
    let reach = compute_reachability(&snap, "payments");
    let rbac = build_rbac_subject_tree(&snap);
    let iam = analyze_cloud_iam(&snap, NOW_MS);
    let sec = vec![SecurityReportSummary {
        id: "trivy-1".to_owned(),
        cluster_id: ClusterId::new("prod"),
        namespace: Some("payments".to_owned()),
        resource_name: "api".to_owned(),
        image: Some("ghcr.io/clustivo/vuln-api:1.0".to_owned()),
        kind: SecurityReportKind::VulnerabilityReport,
        critical: 2,
        ..SecurityReportSummary::default()
    }];

    let report = analyze_attack_paths(&snap, &topo, &reach, &rbac, &iam, &sec, NOW_MS);
    assert_eq!(report.chains.len(), 1);
    let chain = &report.chains[0];
    assert_eq!(chain.severity, SecuritySeverity::Critical);
    assert_eq!(chain.score, 100);
    assert!(
        chain
            .risk_tags
            .contains(&AttackPathRiskTag::PublicEntrypoint)
    );
    assert!(chain.risk_tags.contains(&AttackPathRiskTag::HostEscape));
    assert!(chain.risk_tags.contains(&AttackPathRiskTag::CriticalCve));
    assert!(chain.risk_tags.contains(&AttackPathRiskTag::PrivilegedSa));
    assert!(
        chain
            .risk_tags
            .contains(&AttackPathRiskTag::ClusterEscalation)
    );
    assert!(
        chain
            .risk_tags
            .contains(&AttackPathRiskTag::SecretReadAccess)
    );
    assert!(chain.risk_tags.contains(&AttackPathRiskTag::CloudIamRole));
    assert!(chain.risk_tags.contains(&AttackPathRiskTag::NoEgressNetPol));
    assert!(chain.hops.len() >= 3);
    assert!(!chain.remediation.is_empty());

    // tags_by_object populated for Topology DevSecAttackSurface overlay
    let dep_key = canonical_attack_object_key(&toxic_dep.key);
    let dep_tags = report.tags_by_object.get(&dep_key).expect("dep tags");
    assert!(dep_tags.contains(&AttackPathRiskTag::PublicEntrypoint));
    assert!(dep_tags.contains(&AttackPathRiskTag::HostEscape));

    // Cap at top 100 sorted by (score DESC, id ASC)
    let mut big_snap = empty_snapshot("scale");
    for i in 0..125 {
        let pod = make_record(
            "scale",
            ResourceKindRef::pod(),
            Some("ns"),
            &format!("risky-{i:03}"),
            &format!("uid-{i}"),
            Some(json!({
                "spec": {
                    "hostNetwork": true,
                    "containers": [{ "name": "c", "securityContext": { "privileged": true } }]
                }
            })),
        );
        push_record(&mut big_snap, pod);
    }
    let big_rep = analyze_attack_paths(
        &big_snap,
        &Default::default(),
        &Default::default(),
        &Default::default(),
        &Default::default(),
        &[],
        NOW_MS,
    );
    assert_eq!(big_rep.chains.len(), MAX_ATTACK_PATH_CHAINS);
    for pair in big_rep.chains.windows(2) {
        assert!(
            pair[0].score > pair[1].score
                || (pair[0].score == pair[1].score && pair[0].id < pair[1].id)
        );
    }
}

// =========================================================================
// F-20.5: Native Sidecars & K8s 1.33-1.35 In-Place Pod Vertical Resize Triage
// =========================================================================

#[test]
fn f20_5_container_role_classification_and_resize_triage() {
    assert_eq!(
        classify_container_role(false, None, false),
        ContainerRoleKind::Main
    );
    assert_eq!(
        classify_container_role(true, None, false),
        ContainerRoleKind::Init
    );
    assert_eq!(
        classify_container_role(true, Some("OnFailure"), false),
        ContainerRoleKind::Init
    );
    assert_eq!(
        classify_container_role(true, Some("Always"), false),
        ContainerRoleKind::Sidecar
    );
    assert_eq!(
        classify_container_role(false, None, true),
        ContainerRoleKind::Ephemeral
    );

    let pod_json = json!({
        "spec": {
            "initContainers": [
                { "name": "db-migrate" },
                { "name": "envoy-proxy", "restartPolicy": "Always" }
            ],
            "containers": [{ "name": "api" }],
            "ephemeralContainers": [{ "name": "netshoot" }]
        },
        "status": {
            "phase": "Running",
            "resize": "Infeasible",
            "conditions": [{
                "type": "PodResizePending",
                "status": "True",
                "reason": "Infeasible",
                "message": "Node does not have enough CPU (requested 64)"
            }],
            "containerStatuses": [{
                "name": "api",
                "ready": true,
                "state": { "running": { "startedAt": "2026-04-12T10:00:00Z" } },
                "allocatedResources": { "cpu": "500m", "memory": "512Mi" }
            }]
        }
    });

    let roles = classify_pod_containers(&pod_json);
    assert_eq!(
        roles,
        vec![
            ("db-migrate".to_owned(), ContainerRoleKind::Init),
            ("envoy-proxy".to_owned(), ContainerRoleKind::Sidecar),
            ("api".to_owned(), ContainerRoleKind::Main),
            ("netshoot".to_owned(), ContainerRoleKind::Ephemeral),
        ]
    );

    let pod = make_record(
        "prod",
        ResourceKindRef::pod(),
        Some("app"),
        "api-0",
        "p1",
        Some(pod_json),
    );
    let (state, health) = classify_pod_state(&pod);
    assert_eq!(state, "ResizeInfeasible");
    assert_eq!(health, HealthLevel::Warning);

    let card = triage_pod(&pod).expect("infeasible resize card");
    assert_eq!(card.cause, PodTriageCause::Unschedulable);
    assert!(card.headline.contains("Infeasible"));
    assert!(card.explanation.contains("enough CPU"));

    let resize_status = extract_pod_resize_status(&pod).expect("resize status");
    assert_eq!(resize_status.status_resize.as_deref(), Some("Infeasible"));
    assert_eq!(
        resize_status
            .allocated_resources
            .get("api")
            .and_then(|m| m.get("cpu"))
            .map(String::as_str),
        Some("500m")
    );
    assert_eq!(resize_status.conditions.len(), 1);

    // Deferred condition & InProgress condition
    let deferred_pod = make_record(
        "prod",
        ResourceKindRef::pod(),
        Some("app"),
        "api-1",
        "p2",
        Some(json!({
            "status": {
                "phase": "Running",
                "conditions": [{
                    "type": "PodResizePending",
                    "status": "True",
                    "reason": "Deferred",
                    "message": "Waiting for node memory headroom"
                }]
            }
        })),
    );
    let def_card = triage_pod(&deferred_pod).expect("deferred card");
    assert!(def_card.headline.contains("Deferred"));

    let inprog_pod = make_record(
        "prod",
        ResourceKindRef::pod(),
        Some("app"),
        "api-2",
        "p3",
        Some(json!({
            "status": {
                "phase": "Running",
                "conditions": [{
                    "type": "PodResizeInProgress",
                    "status": "True"
                }]
            }
        })),
    );
    let inp_card = triage_pod(&inprog_pod).expect("inprogress card");
    assert!(inp_card.headline.contains("InProgress"));

    // Normal healthy pod without resize still returns None from triage_pod
    let healthy_pod = make_record(
        "prod",
        ResourceKindRef::pod(),
        Some("app"),
        "ok-0",
        "p4",
        Some(json!({ "status": { "phase": "Running" } })),
    );
    assert!(triage_pod(&healthy_pod).is_none());
}

// =========================================================================
// F-20.6: Pod Startup Waterfall & Correlated Incidents
// =========================================================================

#[test]
fn f20_6_pod_startup_waterfall_computes_phases_and_single_bottleneck() {
    let key = ObjectKey {
        cluster_id: ClusterId::new("prod"),
        kind: ResourceKindRef::pod(),
        namespace: Some("payments".to_owned()),
        name: "checkout-0".to_owned(),
        uid: ResourceUid::new("pod-chk-0"),
    };

    let pod_json = json!({
        "metadata": {
            "name": "checkout-0",
            "creationTimestamp": "2026-04-12T10:00:00Z"
        },
        "spec": {
            "nodeName": "worker-1",
            "initContainers": [
                { "name": "migrate" },
                { "name": "sidecar", "restartPolicy": "Always" }
            ]
        },
        "status": {
            "startTime": "2026-04-12T10:00:02Z",
            "conditions": [
                { "type": "PodScheduled", "status": "True", "lastTransitionTime": "2026-04-12T10:00:02Z" },
                { "type": "Initialized", "status": "True", "lastTransitionTime": "2026-04-12T10:00:38Z" },
                { "type": "ContainersReady", "status": "True", "lastTransitionTime": "2026-04-12T10:00:43Z" },
                { "type": "Ready", "status": "True", "lastTransitionTime": "2026-04-12T10:00:43Z" }
            ],
            "initContainerStatuses": [
                {
                    "name": "migrate",
                    "state": {
                        "terminated": {
                            "startedAt": "2026-04-12T10:00:32Z",
                            "finishedAt": "2026-04-12T10:00:38Z"
                        }
                    }
                },
                {
                    "name": "sidecar",
                    "state": {
                        "running": { "startedAt": "2026-04-12T10:00:38Z" }
                    }
                }
            ],
            "containerStatuses": [
                {
                    "name": "app",
                    "state": {
                        "running": { "startedAt": "2026-04-12T10:00:39Z" }
                    }
                }
            ]
        }
    });

    let events = vec![
        json!({
            "reason": "Scheduled",
            "eventTime": "2026-04-12T10:00:02Z",
            "involvedObject": { "uid": "pod-chk-0", "name": "checkout-0" }
        }),
        json!({
            "reason": "SuccessfulMountVolume",
            "eventTime": "2026-04-12T10:00:07Z",
            "involvedObject": { "uid": "pod-chk-0", "name": "checkout-0" }
        }),
        json!({
            "reason": "Pulling",
            "eventTime": "2026-04-12T10:00:07Z",
            "involvedObject": { "uid": "pod-chk-0", "name": "checkout-0" }
        }),
        json!({
            "reason": "Pulled",
            "eventTime": "2026-04-12T10:00:32Z",
            "involvedObject": { "uid": "pod-chk-0", "name": "checkout-0" }
        }),
        json!({
            "reason": "Created",
            "eventTime": "2026-04-12T10:00:38Z",
            "involvedObject": { "uid": "pod-chk-0", "name": "checkout-0" }
        }),
        json!({
            "reason": "Started",
            "eventTime": "2026-04-12T10:00:39Z",
            "involvedObject": { "uid": "pod-chk-0", "name": "checkout-0" }
        }),
    ];

    let wf = compute_pod_startup_waterfall(&key, &pod_json, &events);
    assert!(wf.is_ready);
    assert_eq!(wf.total_duration_ms, 43_000);

    let names: Vec<&str> = wf.phases.iter().map(|p| p.phase_name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "Scheduling",
            "VolumeAttach",
            "ImagePull",
            "InitContainers",
            "ContainerStart",
            "ReadinessProbe",
            "Ready"
        ]
    );

    let bottlenecks: Vec<&str> = wf
        .phases
        .iter()
        .filter(|p| p.bottleneck)
        .map(|p| p.phase_name.as_str())
        .collect();
    assert_eq!(bottlenecks, vec!["ImagePull"]);
    let pull = wf
        .phases
        .iter()
        .find(|p| p.phase_name == "ImagePull")
        .expect("ImagePull");
    assert_eq!(pull.duration_ms, 25_000);

    // Malformed / empty input safety
    let empty_wf = compute_pod_startup_waterfall(&key, &Value::Null, &[]);
    assert!(!empty_wf.is_ready);
    assert_eq!(empty_wf.total_duration_ms, 0);
}

#[test]
fn f20_6_correlated_incidents_clusters_topology_edges_and_picks_root_candidate() {
    let mut snap = empty_snapshot("prod");

    let mut node = make_record(
        "prod",
        ResourceKindRef::node(),
        None,
        "worker-1",
        "node-w1",
        None,
    );
    node.health = HealthLevel::Error;
    node.status_phase = "NotReady".to_owned();
    node.created_at_epoch_ms = NOW_MS - 300_000;
    push_record(&mut snap, node);

    let mut dep = make_record(
        "prod",
        ResourceKindRef::deployment(),
        Some("payments"),
        "checkout",
        "dep-1",
        Some(json!({
            "spec": { "selector": { "matchLabels": { "app": "checkout" } } }
        })),
    );
    dep.health = HealthLevel::Warning;
    dep.status_phase = "Degraded".to_owned();
    dep.created_at_epoch_ms = NOW_MS - 120_000;
    push_record(&mut snap, dep);

    let mut pod1 = make_record(
        "prod",
        ResourceKindRef::pod(),
        Some("payments"),
        "checkout-a",
        "pod-a",
        Some(json!({
            "metadata": { "ownerReferences": [{ "uid": "dep-1", "kind": "Deployment", "name": "checkout" }] }
        })),
    );
    pod1.owner_uids = vec![ResourceUid::new("dep-1")];
    pod1.node_name = Some("worker-1".to_owned());
    pod1.health = HealthLevel::Error;
    pod1.status_phase = "CrashLoopBackOff".to_owned();
    pod1.created_at_epoch_ms = NOW_MS - 100_000;
    push_record(&mut snap, pod1);

    let mut pod2 = make_record(
        "prod",
        ResourceKindRef::pod(),
        Some("payments"),
        "checkout-b",
        "pod-b",
        Some(json!({
            "metadata": { "ownerReferences": [{ "uid": "dep-1", "kind": "Deployment", "name": "checkout" }] }
        })),
    );
    pod2.owner_uids = vec![ResourceUid::new("dep-1")];
    pod2.node_name = Some("worker-1".to_owned());
    pod2.health = HealthLevel::Error;
    pod2.status_phase = "OOMKilled".to_owned();
    pod2.created_at_epoch_ms = NOW_MS - 90_000;
    push_record(&mut snap, pod2);

    // Unrelated isolated failure in another namespace on another node
    let mut isolated = make_record(
        "prod",
        ResourceKindRef::pod(),
        Some("analytics"),
        "etl-0",
        "pod-etl",
        None,
    );
    isolated.health = HealthLevel::Warning;
    isolated.status_phase = "Pending".to_owned();
    isolated.created_at_epoch_ms = NOW_MS - 60_000;
    push_record(&mut snap, isolated);

    let topo = build_topology(&snap, &TopologyOptions::default());

    let mut node_labels = BTreeMap::new();
    node_labels.insert("node".to_owned(), "worker-1".to_owned());
    let alerts = vec![PrometheusAlert {
        name: "KubeNodeNotReady".to_owned(),
        severity: "critical".to_owned(),
        state: PrometheusAlertState::Firing,
        namespace: None,
        pod: None,
        summary: "worker-1 is NotReady".to_owned(),
        active_at: None,
        labels: node_labels,
    }];

    // One recent warning event inside 10m window + one stale event outside 10m window (ignored)
    let events = vec![
        json!({
            "type": "Warning",
            "reason": "BackOff",
            "count": 4,
            "involvedObject": { "kind": "Pod", "namespace": "payments", "name": "checkout-a", "uid": "pod-a" }
        }),
        json!({
            "type": "Warning",
            "reason": "OldEvent",
            "eventTime": "2020-01-01T00:00:00Z",
            "involvedObject": { "kind": "Pod", "namespace": "payments", "name": "ghost-old" }
        }),
    ];

    let incidents = build_correlated_incidents(&snap, &topo, &alerts, &events, NOW_MS);
    assert_eq!(incidents.len(), 2);

    let primary = &incidents[0];
    assert_eq!(primary.severity, HealthLevel::Error);
    assert_eq!(primary.warning_event_count, 4);
    assert_eq!(primary.alert_names, vec!["KubeNodeNotReady"]);
    assert_eq!(primary.affected_resources.len(), 4); // worker-1, checkout, checkout-a, checkout-b
    let root = primary.root_candidate.as_ref().expect("root candidate");
    assert_eq!(root.kind.kind, "Node");
    assert_eq!(root.name, "worker-1");

    // Empty inputs yield empty incidents
    assert!(
        build_correlated_incidents(&empty_snapshot("e"), &Default::default(), &[], &[], NOW_MS)
            .is_empty()
    );
}

// =========================================================================
// F-20.7: PVC Disk Usage (`df-pv`)
// =========================================================================

#[test]
fn f20_7_compute_pvc_disk_usage_joins_metadata_and_sorts_desc_unknown_last() {
    let mut snap = empty_snapshot("prod");
    let pvc_kind = kind_ref(
        "",
        "v1",
        "PersistentVolumeClaim",
        "persistentvolumeclaims",
        true,
    );
    let pv_kind = kind_ref("", "v1", "PersistentVolume", "persistentvolumes", false);
    let sc_kind = kind_ref(
        "storage.k8s.io",
        "v1",
        "StorageClass",
        "storageclasses",
        false,
    );

    push_record(
        &mut snap,
        make_record(
            "prod",
            sc_kind.clone(),
            None,
            "gp3-expand",
            "sc-1",
            Some(json!({
                "allowVolumeExpansion": true
            })),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "prod",
            sc_kind,
            None,
            "local-static",
            "sc-2",
            Some(json!({
                "allowVolumeExpansion": false
            })),
        ),
    );

    push_record(
        &mut snap,
        make_record(
            "prod",
            pv_kind,
            None,
            "pv-db",
            "pv-1",
            Some(json!({
                "spec": { "capacity": { "storage": "100Gi" }, "storageClassName": "gp3-expand" }
            })),
        ),
    );

    // PVC 1: kubelet stats (90% used), expandable, VolumeAttributesClass set
    push_record(
        &mut snap,
        make_record(
            "prod",
            pvc_kind.clone(),
            Some("db"),
            "pg-data",
            "pvc-1",
            Some(json!({
                "spec": {
                    "volumeName": "pv-db",
                    "storageClassName": "gp3-expand",
                    "volumeAttributesClassName": "high-iops",
                    "resources": { "requests": { "storage": "100Gi" } }
                },
                "status": { "capacity": { "storage": "100Gi" } }
            })),
        ),
    );
    // PVC 2: Prometheus fallback (40% used)
    push_record(
        &mut snap,
        make_record(
            "prod",
            pvc_kind.clone(),
            Some("db"),
            "redis-data",
            "pvc-2",
            Some(json!({
                "spec": {
                    "storageClassName": "local-static",
                    "resources": { "requests": { "storage": "10Gi" } }
                }
            })),
        ),
    );
    // PVC 3: unmounted / unknown usage -> must sort LAST
    push_record(
        &mut snap,
        make_record(
            "prod",
            pvc_kind,
            Some("db"),
            "archive-data",
            "pvc-3",
            Some(json!({
                "spec": {
                    "storageClassName": "gp3-expand",
                    "resources": { "requests": { "storage": "500Gi" } }
                }
            })),
        ),
    );

    let mut pg_pod = make_record(
        "prod",
        ResourceKindRef::pod(),
        Some("db"),
        "pg-0",
        "pod-pg",
        Some(json!({
            "spec": {
                "nodeName": "node-a",
                "volumes": [{ "name": "d", "persistentVolumeClaim": { "claimName": "pg-data" } }]
            }
        })),
    );
    pg_pod.node_name = Some("node-a".to_owned());
    push_record(&mut snap, pg_pod);

    let kubelet = vec![KubeletNodeStats {
        cluster_id: ClusterId::new("prod"),
        node_name: "node-a".to_owned(),
        volumes: vec![KubeletVolumeStat {
            pvc_name: "pg-data".to_owned(),
            namespace: "db".to_owned(),
            pod_name: "pg-0".to_owned(),
            used_bytes: 90_000,
            capacity_bytes: 100_000,
            available_bytes: 10_000,
            inodes_used: Some(250),
            inodes_total: Some(1_000),
        }],
        ..KubeletNodeStats::default()
    }];

    // Confirmed tuple order with f20-k8s: (namespace, pvc_name, capacity_bytes, used_bytes, inodes_used_percent)
    let prom = vec![(
        "db".to_owned(),
        "redis-data".to_owned(),
        10_000u64,
        4_000u64,
        Some(12.5),
    )];

    let rows = compute_pvc_disk_usage(&snap, &kubelet, &prom);
    assert_eq!(rows.len(), 3);

    // Sorted by used_percent DESC, unknown last
    assert_eq!(rows[0].pvc_key.name, "pg-data");
    assert_eq!(rows[0].source, MetricsSourceKind::KubeletStats);
    assert_eq!(rows[0].pod_name.as_deref(), Some("pg-0"));
    assert_eq!(rows[0].node_name.as_deref(), Some("node-a"));
    assert!(rows[0].allow_expansion);
    assert_eq!(
        rows[0].volume_attributes_class.as_deref(),
        Some("high-iops")
    );
    assert!((rows[0].used_percent.expect("pct") - 90.0).abs() < 0.01);
    assert!((rows[0].inodes_used_percent.expect("inodes") - 25.0).abs() < 0.01);

    assert_eq!(rows[1].pvc_key.name, "redis-data");
    assert_eq!(rows[1].source, MetricsSourceKind::PrometheusProxy);
    assert!(!rows[1].allow_expansion);
    assert!((rows[1].used_percent.expect("pct") - 40.0).abs() < 0.01);
    assert!((rows[1].inodes_used_percent.expect("inodes") - 12.5).abs() < 0.01);

    assert_eq!(rows[2].pvc_key.name, "archive-data");
    assert_eq!(rows[2].source, MetricsSourceKind::RequestsLimits);
    assert!(rows[2].used_percent.is_none());
    assert!(rows[2].note.is_some());
}

// =========================================================================
// F-20.8: Cross-Cluster Global Search
// =========================================================================

#[test]
fn f20_8_global_search_snapshots_matches_across_clusters_fields_and_filter_dsl() {
    let mut prod = empty_snapshot("prod");
    let mut staging = empty_snapshot("staging");

    let mut prod_pod = make_record(
        "prod",
        ResourceKindRef::pod(),
        Some("payments"),
        "checkout-api-0",
        "p-1",
        Some(json!({
            "spec": { "containers": [{ "name": "app", "image": "ghcr.io/acme/checkout:v4.2" }] }
        })),
    );
    prod_pod.pod_ip = Some("10.244.1.42".to_owned());
    prod_pod.status_phase = "CrashLoopBackOff".to_owned();
    prod_pod.health = HealthLevel::Error;
    prod_pod.restarts = Some(7);
    prod_pod
        .labels
        .insert("team".to_owned(), "billing".to_owned());
    prod_pod
        .annotations
        .insert("owner".to_owned(), "oncall@acme.dev".to_owned());
    push_record(&mut prod, prod_pod);

    let staging_svc = make_record(
        "staging",
        ResourceKindRef::service(),
        Some("payments"),
        "checkout-svc",
        "s-1",
        Some(json!({
            "spec": { "clusterIP": "10.96.200.15" }
        })),
    );
    push_record(&mut staging, staging_svc);

    let snaps = [&prod, &staging];

    // Cross-cluster substring search
    let hits = global_search_snapshots(
        &snaps,
        &GlobalSearchQuery {
            expr: "checkout".to_owned(),
            cluster_ids: Vec::new(),
            limit: 0, // defaults to 200
        },
    );
    assert_eq!(hits.len(), 2);

    // Search by container image
    let img_hits = global_search_snapshots(
        &snaps,
        &GlobalSearchQuery {
            expr: "acme/checkout:v4.2".to_owned(),
            cluster_ids: Vec::new(),
            limit: 50,
        },
    );
    assert_eq!(img_hits.len(), 1);
    assert_eq!(img_hits[0].key.name, "checkout-api-0");
    assert!(img_hits[0].matched_fields.iter().any(|f| f == "image"));

    // Search by Service clusterIP
    let ip_hits = global_search_snapshots(
        &snaps,
        &GlobalSearchQuery {
            expr: "10.96.200.15".to_owned(),
            cluster_ids: Vec::new(),
            limit: 50,
        },
    );
    assert_eq!(ip_hits.len(), 1);
    assert_eq!(ip_hits[0].cluster_id, ClusterId::new("staging"));
    assert!(ip_hits[0].matched_fields.iter().any(|f| f == "ip"));

    // Search by ColumnFilterExpr structured predicate
    let dsl_hits = global_search_snapshots(
        &snaps,
        &GlobalSearchQuery {
            expr: "status = CrashLoopBackOff && restarts > 3".to_owned(),
            cluster_ids: Vec::new(),
            limit: 50,
        },
    );
    assert_eq!(dsl_hits.len(), 1);
    assert_eq!(dsl_hits[0].key.name, "checkout-api-0");

    // Cluster filter scoping & limit enforcement
    let scoped = global_search_snapshots(
        &snaps,
        &GlobalSearchQuery {
            expr: "payments".to_owned(),
            cluster_ids: vec![ClusterId::new("staging")],
            limit: 1,
        },
    );
    assert_eq!(scoped.len(), 1);
    assert_eq!(scoped[0].cluster_id, ClusterId::new("staging"));

    // Empty query returns empty; malformed regex falls back gracefully without panicking
    assert!(
        global_search_snapshots(
            &snaps,
            &GlobalSearchQuery {
                expr: "   ".to_owned(),
                cluster_ids: Vec::new(),
                limit: 10,
            }
        )
        .is_empty()
    );
    assert!(
        global_search_snapshots(
            &snaps,
            &GlobalSearchQuery {
                expr: "/[unclosed".to_owned(),
                cluster_ids: Vec::new(),
                limit: 10,
            },
        )
        .is_empty()
    );
}

// =========================================================================
// Delta Review Regressions: DR-12, DR-36, DR-47
// =========================================================================

#[test]
fn dr12_orphans_partial_snapshot_crd_hpa_and_same_kind_different_group_crds() {
    // 1. Partial snapshot missing Pod/Service/Deployment/RoleBinding/ClusterRoleBinding/PV/PVC:
    // none of the inventory-dependent rules may produce false positives.
    let mut partial = empty_snapshot("prod");
    let cm_kind = kind_ref("", "v1", "ConfigMap", "configmaps", true);
    let sec_kind = kind_ref("", "v1", "Secret", "secrets", true);
    let pvc_kind = kind_ref(
        "",
        "v1",
        "PersistentVolumeClaim",
        "persistentvolumeclaims",
        true,
    );
    let sc_kind = kind_ref(
        "storage.k8s.io",
        "v1",
        "StorageClass",
        "storageclasses",
        false,
    );
    let ing_kind = kind_ref("networking.k8s.io", "v1", "Ingress", "ingresses", true);
    let hr_kind = kind_ref(
        "gateway.networking.k8s.io",
        "v1",
        "HTTPRoute",
        "httproutes",
        true,
    );
    let hpa_kind = kind_ref(
        "autoscaling",
        "v2",
        "HorizontalPodAutoscaler",
        "horizontalpodautoscalers",
        true,
    );
    let pdb_kind = kind_ref(
        "policy",
        "v1",
        "PodDisruptionBudget",
        "poddisruptionbudgets",
        true,
    );
    let np_kind = kind_ref(
        "networking.k8s.io",
        "v1",
        "NetworkPolicy",
        "networkpolicies",
        true,
    );
    let sa_kind = kind_ref("", "v1", "ServiceAccount", "serviceaccounts", true);
    let role_kind = kind_ref("rbac.authorization.k8s.io", "v1", "Role", "roles", true);
    let crole_kind = kind_ref(
        "rbac.authorization.k8s.io",
        "v1",
        "ClusterRole",
        "clusterroles",
        false,
    );
    let pc_kind = kind_ref(
        "scheduling.k8s.io",
        "v1",
        "PriorityClass",
        "priorityclasses",
        false,
    );

    push_record(
        &mut partial,
        make_record(
            "prod",
            cm_kind,
            Some("app"),
            "live-cm",
            "cm-1",
            Some(json!({})),
        ),
    );
    push_record(
        &mut partial,
        make_record(
            "prod",
            sec_kind.clone(),
            Some("app"),
            "live-sec",
            "sec-1",
            Some(json!({"type": "Opaque"})),
        ),
    );
    push_record(
        &mut partial,
        make_record(
            "prod",
            pvc_kind,
            Some("app"),
            "live-pvc",
            "pvc-1",
            Some(json!({})),
        ),
    );
    push_record(
        &mut partial,
        make_record("prod", sc_kind, None, "live-sc", "sc-1", Some(json!({}))),
    );
    push_record(
        &mut partial,
        make_record(
            "prod",
            ing_kind,
            Some("app"),
            "live-ing",
            "ing-1",
            Some(json!({
                "spec": { "rules": [{ "http": { "paths": [{ "backend": { "service": { "name": "api" } } }] } }] }
            })),
        ),
    );
    push_record(
        &mut partial,
        make_record(
            "prod",
            hr_kind,
            Some("app"),
            "live-hr",
            "hr-1",
            Some(json!({
                "spec": { "rules": [{ "backendRefs": [{ "name": "api" }] }] }
            })),
        ),
    );
    push_record(
        &mut partial,
        make_record(
            "prod",
            hpa_kind.clone(),
            Some("app"),
            "live-deploy-hpa",
            "hpa-1",
            Some(json!({
                "spec": { "scaleTargetRef": { "apiVersion": "apps/v1", "kind": "Deployment", "name": "api" } }
            })),
        ),
    );
    push_record(
        &mut partial,
        make_record(
            "prod",
            pdb_kind,
            Some("app"),
            "live-pdb",
            "pdb-1",
            Some(json!({ "spec": { "selector": { "matchLabels": { "app": "api" } } } })),
        ),
    );
    push_record(
        &mut partial,
        make_record(
            "prod",
            np_kind,
            Some("app"),
            "live-np",
            "np-1",
            Some(json!({ "spec": { "podSelector": { "matchLabels": { "app": "api" } } } })),
        ),
    );
    push_record(
        &mut partial,
        make_record(
            "prod",
            sa_kind,
            Some("app"),
            "live-sa",
            "sa-1",
            Some(json!({})),
        ),
    );
    push_record(
        &mut partial,
        make_record(
            "prod",
            role_kind,
            Some("app"),
            "live-role",
            "role-1",
            Some(json!({})),
        ),
    );
    push_record(
        &mut partial,
        make_record(
            "prod",
            crole_kind,
            None,
            "live-crole",
            "cr-1",
            Some(json!({})),
        ),
    );
    push_record(
        &mut partial,
        make_record("prod", pc_kind, None, "live-pc", "pc-1", Some(json!({}))),
    );

    let partial_rep = scan_orphaned_resources(&partial, None, &[], NOW_MS);
    assert!(
        partial_rep.entries.is_empty(),
        "partial snapshot without referencing kinds must yield 0 false-positive orphans, got: {:?}",
        partial_rep
            .entries
            .iter()
            .map(|e| (&e.key.kind.kind, &e.key.name))
            .collect::<Vec<_>>()
    );

    // 2. Even when Pod is loaded, a TLS Secret without Ingress/Gateway inventory and a Service
    // selector without Pod inventory must not produce false positives; and CRD-backed HPA
    // targeting `argoproj.io/v1alpha1` `Rollout` must NOT be flagged even when Deployments are loaded.
    let mut crd_hpa_snap = empty_snapshot("prod");
    crd_hpa_snap
        .resources_by_kind
        .entry(ResourceKindRef::pod().canonical_key())
        .or_default();
    crd_hpa_snap
        .resources_by_kind
        .entry(ResourceKindRef::deployment().canonical_key())
        .or_default();
    push_record(
        &mut crd_hpa_snap,
        make_record(
            "prod",
            sec_kind,
            Some("app"),
            "gateway-tls-cert",
            "sec-tls",
            Some(json!({ "type": "kubernetes.io/tls" })),
        ),
    );
    push_record(
        &mut crd_hpa_snap,
        make_record(
            "prod",
            hpa_kind,
            Some("app"),
            "rollout-hpa",
            "hpa-rollout",
            Some(json!({
                "spec": {
                    "scaleTargetRef": {
                        "apiVersion": "argoproj.io/v1alpha1",
                        "kind": "Rollout",
                        "name": "checkout-rollout"
                    }
                }
            })),
        ),
    );
    let crd_hpa_rep = scan_orphaned_resources(&crd_hpa_snap, None, &[], NOW_MS);
    assert!(
        crd_hpa_rep.entries.is_empty(),
        "CRD-backed HPA and TLS secret without Ingress/Gateway must not be flagged, got: {:?}",
        crd_hpa_rep
            .entries
            .iter()
            .map(|e| &e.key.name)
            .collect::<Vec<_>>()
    );

    // 3. Same-kind, different-group CRDs: live instance of `acme.internal/v1` `Certificate`
    // must NOT suppress verified zero-instance `cert-manager.io` `Certificate` CRD, while
    // `acme.internal` `Certificate` CRD MUST NOT be flagged because its `(group, kind)` has instances.
    let mut crd_snap = empty_snapshot("prod");
    let crd_kind = kind_ref(
        "apiextensions.k8s.io",
        "v1",
        "CustomResourceDefinition",
        "customresourcedefinitions",
        false,
    );
    push_record(
        &mut crd_snap,
        make_record(
            "prod",
            crd_kind.clone(),
            None,
            "certificates.cert-manager.io",
            "crd-cm",
            Some(json!({
                "spec": {
                    "group": "cert-manager.io",
                    "names": { "kind": "Certificate" }
                }
            })),
        ),
    );
    push_record(
        &mut crd_snap,
        make_record(
            "prod",
            crd_kind,
            None,
            "certificates.acme.internal",
            "crd-acme",
            Some(json!({
                "spec": {
                    "group": "acme.internal",
                    "names": { "kind": "Certificate" }
                }
            })),
        ),
    );
    let acme_cert_kind = kind_ref("acme.internal", "v1", "Certificate", "certificates", true);
    push_record(
        &mut crd_snap,
        make_record(
            "prod",
            acme_cert_kind,
            Some("app"),
            "wildcard-cert",
            "cert-1",
            Some(json!({})),
        ),
    );

    let mut verified = std::collections::HashSet::new();
    verified.insert("certificates.cert-manager.io".to_owned());
    verified.insert("certificates.acme.internal".to_owned());
    let crd_rep =
        scan_orphaned_resources_with_verified_crds(&crd_snap, None, &[], Some(&verified), NOW_MS);
    let crd_names: Vec<&str> = crd_rep
        .entries
        .iter()
        .map(|e| e.key.name.as_str())
        .collect();
    assert_eq!(
        crd_names,
        vec!["certificates.cert-manager.io"],
        "only the zero-instance group/kind CRD should be flagged"
    );
}

#[test]
fn dr36_and_dr47_policy_reports_handle_i64_min_timestamp_and_namespace_object_targets() {
    let snap = empty_snapshot("prod");
    let raw_reports = vec![json!({
        "apiVersion": "wgpolicyk8s.io/v1alpha2",
        "kind": "ClusterPolicyReport",
        "metadata": { "name": "cpolr-ns-checks" },
        "results": [
            {
                "policy": "require-ns-labels",
                "rule": "check-team-label",
                "source": "kyverno",
                "severity": "medium",
                "result": "fail",
                "message": "Namespace payments missing team label",
                "timestamp": i64::MIN,
                "resources": [
                    { "apiVersion": "v1", "kind": "Namespace", "name": "payments" }
                ]
            },
            {
                "policy": "require-ns-labels",
                "rule": "check-team-label",
                "source": "kyverno",
                "severity": "medium",
                "result": "fail",
                "message": "Namespace staging missing team label",
                "timestamp": 1_760_000_000_i64,
                "resources": [
                    { "apiVersion": "v1", "kind": "Namespace", "name": "staging" }
                ]
            }
        ]
    })];

    let filtered = parse_policy_reports_in_namespace(&snap, &raw_reports, Some("payments"), NOW_MS);
    assert_eq!(filtered.findings.len(), 1);
    assert_eq!(filtered.fail_count, 1);
    assert_eq!(filtered.findings[0].timestamp_epoch_ms, Some(i64::MIN));
    let target = filtered.findings[0].target.as_ref().expect("target");
    assert_eq!(target.kind.kind, "Namespace");
    assert_eq!(target.name, "payments");
    assert_eq!(target.namespace, None);
}

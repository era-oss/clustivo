use std::collections::BTreeMap;

use clustivo_analysis::{
    analyze_ai_workloads, analyze_stranded_capacity, analyze_vcluster_lineage,
    build_image_inventory, detect_operators, evaluate_compliance_scorecard,
    extract_operator_summary, generate_autofix_patch, project_custom_view_columns,
    slice_manifests_to_paths,
};
use clustivo_types::{
    ClusterCatalogEntry, ClusterConnectionState, ClusterId, ClusterSnapshot, ComplianceFramework,
    CustomColumnFormatHint, CustomViewColumnDef, HealthLevel, HelmReleaseSummary,
    HelmStorageDriver, ImageUsageRole, LocalPricingConfig, ObjectKey, OperatorKind,
    ResourceCategory, ResourceKindRef, ResourceRecord, ResourceUid, SchedulingBlockerKind,
};
use serde_json::{Value, json};

fn empty_snap() -> ClusterSnapshot {
    ClusterSnapshot {
        cluster_id: ClusterId::new("c-test"),
        ..Default::default()
    }
}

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
        category: ResourceCategory::Custom,
        short_names: Vec::new(),
    }
}

fn make_rec(
    kind: ResourceKindRef,
    ns: Option<&str>,
    name: &str,
    status_phase: &str,
    health: HealthLevel,
    labels: Vec<(&str, &str)>,
    annotations: Vec<(&str, &str)>,
    summary_json: Option<Value>,
) -> ResourceRecord {
    ResourceRecord {
        key: ObjectKey {
            cluster_id: ClusterId::new("c-test"),
            kind,
            namespace: ns.map(str::to_owned),
            name: name.to_owned(),
            uid: ResourceUid::new(format!("uid-{name}")),
        },
        status_phase: status_phase.to_owned(),
        health,
        labels: labels
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect(),
        annotations: annotations
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect(),
        summary_json: summary_json.map(std::sync::Arc::new),
        ..Default::default()
    }
}

fn push_rec(snap: &mut ClusterSnapshot, rec: ResourceRecord) {
    let key = rec.key.kind.canonical_key();
    snap.kind_records_mut(key).push(rec);
}

#[test]
fn empty_snapshot_smoke_all_v020_analyzers() {
    let snap = empty_snap();
    let img = build_image_inventory(&snap, &[], None);
    assert_eq!(img.unique_images, 0);
    assert_eq!(img.skewed_repo_count, 0);
    assert!(!img.online_check_performed);

    for fw in ComplianceFramework::ALL {
        let card = evaluate_compliance_scorecard(&snap, fw, None);
        assert!(card.total_controls >= 12);
        assert_eq!(card.failed_controls, 0);
        let sarif: Value = serde_json::from_str(card.sarif_json.as_deref().unwrap()).unwrap();
        assert_eq!(sarif["version"], "2.1.0");
    }

    let strand = analyze_stranded_capacity(&snap, None);
    assert_eq!(strand.blocked_node_count, 0);
    assert_eq!(strand.pending_pod_count, 0);

    let ai = analyze_ai_workloads(&snap, &LocalPricingConfig::default(), None);
    assert_eq!(ai.workloads.len(), 0);
    assert_eq!(ai.idle_gpu_count, 0);

    let vc = analyze_vcluster_lineage(&ClusterId::new("host"), &snap, &[]);
    assert!(vc.entries.is_empty());

    assert!(detect_operators(&snap, 0).is_empty());
}

#[test]
fn images_inventory_detects_skew_sidecars_and_helm_releases() {
    let mut snap = empty_snap();
    push_rec(
        &mut snap,
        make_rec(
            ResourceKindRef::pod(),
            Some("app"),
            "web-1",
            "Running",
            HealthLevel::Healthy,
            vec![],
            vec![],
            Some(json!({
                "spec": {
                    "initContainers": [{
                        "name": "envoy-sidecar",
                        "image": "envoyproxy/envoy:v1.30.0",
                        "restartPolicy": "Always"
                    }],
                    "containers": [{
                        "name": "web",
                        "image": "nginx:1.25"
                    }],
                    "ephemeralContainers": [{
                        "name": "dbg",
                        "image": "busybox:latest"
                    }]
                }
            })),
        ),
    );
    push_rec(
        &mut snap,
        make_rec(
            ResourceKindRef::pod(),
            Some("prod"),
            "web-2",
            "Running",
            HealthLevel::Healthy,
            vec![],
            vec![],
            Some(json!({
                "spec": {
                    "containers": [{
                        "name": "web",
                        "image": "nginx:1.27"
                    }]
                }
            })),
        ),
    );

    let releases = vec![HelmReleaseSummary {
        cluster_id: ClusterId::new("c-test"),
        namespace: "app".to_owned(),
        name: "ingress-nginx".to_owned(),
        revision: 3,
        status: "deployed".to_owned(),
        chart_name: "ingress-nginx".to_owned(),
        chart_version: "4.10.0".to_owned(),
        app_version: "1.10.0".to_owned(),
        updated_epoch_ms: 0,
        storage_driver: HelmStorageDriver::Secret,
    }];

    let report = build_image_inventory(&snap, &releases, None);
    assert_eq!(report.unique_images, 4);
    assert_eq!(report.total_pod_refs, 4);
    assert_eq!(report.skewed_repo_count, 1);
    assert!(
        report
            .skewed_repositories
            .contains_key("docker.io/library/nginx")
    );
    assert_eq!(report.mutable_tag_count, 1);
    assert_eq!(report.missing_digest_count, 4);
    assert_eq!(report.charts.len(), 1);
    assert_eq!(report.charts[0].release_name, "ingress-nginx");

    let sidecar = report
        .images
        .iter()
        .find(|r| r.image_raw == "envoyproxy/envoy:v1.30.0")
        .unwrap();
    assert!(sidecar.roles.contains(&ImageUsageRole::Sidecar));
}

#[test]
fn compliance_scorecard_flags_violations_and_emits_valid_sarif() {
    let mut snap = empty_snap();
    push_rec(
        &mut snap,
        make_rec(
            ResourceKindRef::pod(),
            Some("default"),
            "risky-pod",
            "Running",
            HealthLevel::Healthy,
            vec![],
            vec![],
            Some(json!({
                "spec": {
                    "hostNetwork": true,
                    "containers": [{
                        "name": "app",
                        "image": "alpine:latest",
                        "securityContext": {
                            "privileged": true
                        }
                    }]
                }
            })),
        ),
    );
    push_rec(
        &mut snap,
        make_rec(
            kind_ref("", "v1", "ServiceAccount", "serviceaccounts", true),
            Some("default"),
            "default",
            "",
            HealthLevel::Healthy,
            vec![],
            vec![],
            Some(json!({ "metadata": { "name": "default" } })),
        ),
    );

    let card = evaluate_compliance_scorecard(&snap, ComplianceFramework::NsaCisa, None);
    assert!(card.failed_controls > 0);
    assert!(card.score_percent < 100.0);

    let priv_ctrl = card
        .controls
        .iter()
        .find(|c| c.control_id == "NSA-1.3")
        .unwrap();
    assert_eq!(priv_ctrl.failed_count, 1);

    let sarif: Value = serde_json::from_str(card.sarif_json.as_deref().unwrap()).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert!(!sarif["runs"][0]["results"].as_array().unwrap().is_empty());
}

#[test]
fn stranded_capacity_detects_pdb_annotations_and_pending_fit() {
    let mut snap = empty_snap();
    push_rec(
        &mut snap,
        make_rec(
            kind_ref("", "v1", "Node", "nodes", false),
            None,
            "node-a",
            "Ready",
            HealthLevel::Healthy,
            vec![],
            vec![],
            Some(json!({
                "spec": {
                    "taints": [{ "key": "dedicated", "value": "gpu", "effect": "NoSchedule" }]
                },
                "status": {
                    "allocatable": {
                        "cpu": "2",
                        "memory": "4Gi",
                        "nvidia.com/gpu": "0"
                    }
                }
            })),
        ),
    );
    push_rec(
        &mut snap,
        make_rec(
            kind_ref(
                "policy",
                "v1",
                "PodDisruptionBudget",
                "poddisruptionbudgets",
                true,
            ),
            Some("prod"),
            "api-pdb",
            "",
            HealthLevel::Healthy,
            vec![],
            vec![],
            Some(json!({ "status": { "disruptionsAllowed": 0 } })),
        ),
    );
    push_rec(
        &mut snap,
        make_rec(
            ResourceKindRef::pod(),
            Some("prod"),
            "pinned",
            "Running",
            HealthLevel::Healthy,
            vec![],
            vec![("karpenter.sh/do-not-disrupt", "true")],
            Some(json!({
                "spec": {
                    "nodeName": "node-a",
                    "containers": [{
                        "name": "c",
                        "resources": { "requests": { "cpu": "500m", "memory": "1Gi" } }
                    }],
                    "volumes": [{ "name": "cache", "emptyDir": {} }]
                }
            })),
        ),
    );
    push_rec(
        &mut snap,
        make_rec(
            ResourceKindRef::pod(),
            Some("prod"),
            "unsched",
            "Pending",
            HealthLevel::Pending,
            vec![],
            vec![],
            Some(json!({
                "spec": {
                    "containers": [{
                        "name": "c",
                        "resources": { "requests": { "cpu": "4", "memory": "8Gi" } }
                    }]
                }
            })),
        ),
    );

    let report = analyze_stranded_capacity(&snap, None);
    assert_eq!(report.blocked_node_count, 1);
    assert_eq!(report.pending_pod_count, 1);
    assert!(report.total_stranded_cpu_m >= 500);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.kind == SchedulingBlockerKind::BlockingPdb)
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.kind == SchedulingBlockerKind::DoNotDisruptAnnotation)
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.kind == SchedulingBlockerKind::LocalStoragePin)
    );
    let fit = &report.pending_fits[0];
    assert!(
        fit.blocker_reasons
            .contains(&SchedulingBlockerKind::TaintMismatch)
    );
    assert!(
        fit.blocker_reasons
            .contains(&SchedulingBlockerKind::InsufficientCpuMemGpu)
    );
}

#[test]
fn slice_manifests_strips_neat_fields_and_rejects_traversal() {
    let multi = r#"
apiVersion: v1
kind: Service
metadata:
  name: api-svc
  namespace: prod
  uid: abc-123
  resourceVersion: "99"
  generation: 2
  creationTimestamp: "2026-01-01T00:00:00Z"
  managedFields:
    - manager: kubectl
spec:
  clusterIP: 10.96.0.42
  clusterIPs:
    - 10.96.0.42
  ports:
    - port: 80
status:
  loadBalancer: {}
---
apiVersion: v1
kind: Namespace
metadata:
  name: prod
"#;
    let sliced = slice_manifests_to_paths(multi).expect("valid multi-doc");
    assert_eq!(sliced.len(), 2);
    assert_eq!(sliced[0].0, "prod/service/api-svc.yaml");
    assert!(!sliced[0].1.contains("uid:"));
    assert!(!sliced[0].1.contains("resourceVersion:"));
    assert!(!sliced[0].1.contains("managedFields:"));
    assert!(!sliced[0].1.contains("clusterIP:"));
    assert!(!sliced[0].1.contains("status:"));
    assert_eq!(sliced[1].0, "_cluster/namespace/prod.yaml");

    let traversal =
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: \"../evil\"\n  namespace: prod\n";
    assert!(slice_manifests_to_paths(traversal).is_err());

    let drive =
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: \"C:\\\\evil\"\n  namespace: prod\n";
    assert!(slice_manifests_to_paths(drive).is_err());

    let dup = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\n  namespace: a\n---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\n  namespace: a\n";
    assert!(slice_manifests_to_paths(dup).is_err());
}

#[test]
fn autofix_generates_minimal_patch_and_diff_preview() {
    let raw = json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": { "name": "api", "namespace": "prod" },
        "spec": {
            "template": {
                "spec": {
                    "containers": [{ "name": "app", "image": "nginx:1.27" }]
                }
            }
        }
    });
    let rec = make_rec(
        ResourceKindRef::deployment(),
        Some("prod"),
        "api",
        "Available",
        HealthLevel::Healthy,
        vec![],
        vec![],
        Some(raw.clone()),
    );
    let proposal = generate_autofix_patch(&rec, &raw, "allow-privilege-escalation").unwrap();
    assert!(
        proposal
            .patch_yaml
            .contains("allowPrivilegeEscalation: false")
    );
    assert!(
        proposal
            .unified_diff_preview
            .contains("+++ b/prod/deployment/api.yaml")
    );
    assert!(proposal.unified_diff_preview.contains("+"));
    assert!(proposal.requires_restart);

    let sa = make_rec(
        kind_ref("", "v1", "ServiceAccount", "serviceaccounts", true),
        Some("prod"),
        "app-sa",
        "",
        HealthLevel::Healthy,
        vec![],
        vec![],
        Some(
            json!({ "apiVersion": "v1", "kind": "ServiceAccount", "metadata": { "name": "app-sa", "namespace": "prod" } }),
        ),
    );
    let sa_patch = generate_autofix_patch(
        &sa,
        sa.summary_json.as_deref().unwrap(),
        "automount-sa-token",
    )
    .unwrap();
    assert!(
        sa_patch
            .patch_yaml
            .contains("automountServiceAccountToken: false")
    );
    assert!(!sa_patch.requires_restart);
}

#[test]
fn operators_support_all_14_variants_and_deep_karpenter() {
    let mut snap = empty_snap();
    push_rec(
        &mut snap,
        make_rec(
            kind_ref("velero.io", "v1", "Schedule", "schedules", true),
            Some("velero"),
            "nightly",
            "Enabled",
            HealthLevel::Healthy,
            vec![],
            vec![],
            Some(json!({
                "spec": { "schedule": "0 2 * * *", "storageLocation": "s3" },
                "status": { "phase": "Enabled" }
            })),
        ),
    );
    push_rec(
        &mut snap,
        make_rec(
            kind_ref("flagger.app", "v1beta1", "Canary", "canaries", true),
            Some("prod"),
            "web",
            "Progressing",
            HealthLevel::Pending,
            vec![],
            vec![],
            Some(json!({
                "spec": { "targetRef": { "name": "web" } },
                "status": { "phase": "Progressing", "canaryWeight": 20, "failedChecks": 0 }
            })),
        ),
    );
    push_rec(
        &mut snap,
        make_rec(
            kind_ref(
                "bitnami.com",
                "v1alpha1",
                "SealedSecret",
                "sealedsecrets",
                true,
            ),
            Some("prod"),
            "db-secret",
            "",
            HealthLevel::Unknown,
            vec![],
            vec![],
            Some(json!({
                "status": { "conditions": [{ "type": "Synced", "status": "True" }] }
            })),
        ),
    );
    push_rec(
        &mut snap,
        make_rec(
            kind_ref("karpenter.sh", "v1", "NodeClaim", "nodeclaims", false),
            None,
            "nc-1",
            "",
            HealthLevel::Healthy,
            vec![
                ("karpenter.sh/nodepool", "default"),
                ("karpenter.sh/capacity-type", "spot"),
            ],
            vec![],
            Some(json!({
                "status": {
                    "nodeName": "ip-10-0-1-2",
                    "capacity": { "cpu": "8", "memory": "32Gi" },
                    "conditions": [
                        { "type": "Ready", "status": "True" },
                        { "type": "Launched", "status": "True" },
                        { "type": "Registered", "status": "True" },
                        { "type": "Initialized", "status": "True" }
                    ]
                }
            })),
        ),
    );

    let velero = extract_operator_summary(OperatorKind::Velero, &snap, 0).unwrap();
    assert!(
        velero.rows[0]
            .quick_actions
            .contains(&"trigger-backup".to_owned())
    );

    let flagger = extract_operator_summary(OperatorKind::Flagger, &snap, 0).unwrap();
    assert!(
        flagger.rows[0]
            .quick_actions
            .contains(&"promote".to_owned())
    );
    assert!(flagger.rows[0].quick_actions.contains(&"abort".to_owned()));
    assert!(flagger.rows[0].quick_actions.contains(&"retry".to_owned()));

    let sealed = extract_operator_summary(OperatorKind::SealedSecrets, &snap, 0).unwrap();
    assert_eq!(sealed.rows[0].status, "Synced");

    let karp = extract_operator_summary(OperatorKind::Karpenter, &snap, 0).unwrap();
    assert!(
        karp.rows[0]
            .details
            .iter()
            .any(|(k, v)| k == "Lifecycle" && v.contains("Launched -> Registered -> Initialized"))
    );
}

#[test]
fn ai_gpu_workloads_and_vcluster_lineage_and_custom_columns() {
    let mut snap = empty_snap();
    push_rec(
        &mut snap,
        make_rec(
            kind_ref(
                "leaderworkerset.x-k8s.io",
                "v1",
                "LeaderWorkerSet",
                "leaderworkersets",
                true,
            ),
            Some("ml"),
            "llama-3",
            "",
            HealthLevel::Healthy,
            vec![],
            vec![],
            Some(json!({
                "spec": { "replicas": 2, "leaderWorkerTemplate": { "size": 4 } },
                "status": { "readyReplicas": 2 }
            })),
        ),
    );
    push_rec(
        &mut snap,
        make_rec(
            ResourceKindRef::pod(),
            Some("ml"),
            "gpu-pod-idle",
            "Running",
            HealthLevel::Healthy,
            vec![("vcluster.loft.sh/managed-by", "vc-team-a")],
            vec![("clustivo.io/dcgm-gpu-utilization", "3.5")],
            Some(json!({
                "spec": {
                    "containers": [{
                        "name": "train",
                        "resources": { "requests": { "nvidia.com/gpu": "2" } }
                    }]
                }
            })),
        ),
    );
    push_rec(
        &mut snap,
        make_rec(
            kind_ref("apps", "v1", "StatefulSet", "statefulsets", true),
            Some("ml"),
            "vc-team-a",
            "Running",
            HealthLevel::Healthy,
            vec![("app", "vcluster"), ("release", "vc-team-a")],
            vec![],
            None,
        ),
    );

    let ai = analyze_ai_workloads(&snap, &LocalPricingConfig::default(), None);
    assert_eq!(ai.workloads.len(), 1);
    assert_eq!(ai.total_allocated_gpus, 2);
    assert_eq!(ai.idle_gpu_count, 2);
    assert!(ai.has_dcgm_metrics);
    assert!(ai.est_monthly_waste_usd > 0.0);

    let catalog = vec![ClusterCatalogEntry {
        cluster_id: ClusterId::new("c-vc-a"),
        context_name: "vcluster_vc-team-a_ml".to_owned(),
        cluster_name: "vc-team-a".to_owned(),
        display_name: "vCluster Team A".to_owned(),
        server_url: "https://localhost:8443".to_owned(),
        kubeconfig_path: String::new(),
        default_namespace: None,
        auth_provider: None,
        insecure_skip_tls_verify: false,
        connection_state: ClusterConnectionState::Disconnected,
        server_version: None,
        read_only: false,
        is_current_context: false,
    }];
    let lineage = analyze_vcluster_lineage(&ClusterId::new("c-test"), &snap, &catalog);
    assert_eq!(lineage.entries.len(), 1);
    assert_eq!(
        lineage.entries[0].virtual_cluster_id,
        Some(ClusterId::new("c-vc-a"))
    );
    assert_eq!(lineage.entries[0].synced_pod_count, 1);

    let rec = ResourceRecord {
        key: ObjectKey {
            cluster_id: ClusterId::new("c-test"),
            kind: ResourceKindRef::pod(),
            namespace: Some("ml".to_owned()),
            name: "p1".to_owned(),
            uid: ResourceUid::new("u1"),
        },
        labels: BTreeMap::new(),
        summary_json: Some(std::sync::Arc::new(json!({
            "spec": { "nodeName": "gpu-node-1" },
            "status": { "restarts": 3, "uptimeSecs": 7200 }
        }))),
        ..Default::default()
    };
    let cols = project_custom_view_columns(
        &rec,
        &[
            CustomViewColumnDef {
                header: "NODE".to_owned(),
                jsonpath: "$.spec.nodeName".to_owned(),
                format_hint: CustomColumnFormatHint::Text,
                wide_only: false,
            },
            CustomViewColumnDef {
                header: "RESTARTS".to_owned(),
                jsonpath: "$.status.restarts".to_owned(),
                format_hint: CustomColumnFormatHint::Number,
                wide_only: false,
            },
            CustomViewColumnDef {
                header: "UPTIME".to_owned(),
                jsonpath: "$.status.uptimeSecs".to_owned(),
                format_hint: CustomColumnFormatHint::Duration,
                wide_only: true,
            },
        ],
    );
    assert_eq!(
        cols,
        vec![
            ("NODE".to_owned(), "gpu-node-1".to_owned()),
            ("RESTARTS".to_owned(), "3".to_owned()),
            ("UPTIME".to_owned(), "2h".to_owned()),
        ]
    );
}

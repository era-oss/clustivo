use std::collections::BTreeMap;
use std::time::Duration;

use clustivo_core::mock_seed::{b64_decode, b64_encode, default_mock_config};
use clustivo_core::{
    ConfirmationLevel, CoreBackend, DEV_CLUSTER_ID, MockCoreBackend, MutationAction,
    PROD_CLUSTER_ID, REDACTED_MARKER, STAGING_CLUSTER_ID, SafetyGuard,
};
use clustivo_platform::LocalStore;
use clustivo_types::{
    AppConfig, ClusterEnvironment, ClusterId, ClusterUserSettings, CoreCommand, CoreEvent,
    ErrorKind, HealthLevel, LogStreamId, LogStreamSpec, LogTarget, ObjectKey, PodTriageCause,
    PortForwardId, PortForwardSpec, PortForwardState, PortForwardTarget, ResourceCategory,
    ResourceKindRef, ResourceUid, TerminalSessionId, TerminalSize, TerminalTarget,
    TopologyLayoutKind, TopologyRelationKind,
};
use serde_json::json;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

const FIXED_NOW_MS: i64 = 1_766_100_000_000;

fn pod_key(cluster: &str, ns: &str, name: &str, uid: &str) -> ObjectKey {
    ObjectKey {
        cluster_id: ClusterId::from(cluster),
        kind: ResourceKindRef::pod(),
        namespace: Some(ns.to_owned()),
        name: name.to_owned(),
        uid: ResourceUid::from(uid),
    }
}

fn deploy_key(cluster: &str, ns: &str, name: &str, uid: &str) -> ObjectKey {
    ObjectKey {
        cluster_id: ClusterId::from(cluster),
        kind: ResourceKindRef::deployment(),
        namespace: Some(ns.to_owned()),
        name: name.to_owned(),
        uid: ResourceUid::from(uid),
    }
}

fn secret_kind() -> ResourceKindRef {
    ResourceKindRef {
        group: String::new(),
        version: "v1".to_owned(),
        kind: "Secret".to_owned(),
        plural: "secrets".to_owned(),
        namespaced: true,
        short_names: vec!["sec".to_owned()],
        category: ResourceCategory::Config,
    }
}

fn cm_kind() -> ResourceKindRef {
    ResourceKindRef {
        group: String::new(),
        version: "v1".to_owned(),
        kind: "ConfigMap".to_owned(),
        plural: "configmaps".to_owned(),
        namespaced: true,
        short_names: vec!["cm".to_owned()],
        category: ResourceCategory::Config,
    }
}

async fn run_cmd(
    backend: &MockCoreBackend,
    cmd: CoreCommand,
) -> (Result<(), clustivo_types::AppError>, Vec<CoreEvent>) {
    let (tx, mut rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    let res = backend.execute(cmd, tx, cancel).await;
    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    (res, events)
}

#[test]
fn base64_helper_round_trips() {
    for sample in [
        b"".as_slice(),
        b"a",
        b"ab",
        b"abc",
        b"sk_live_mock_51N9xClustivoDemoKey0001",
    ] {
        let encoded = b64_encode(sample);
        let decoded = b64_decode(&encoded).unwrap();
        assert_eq!(decoded, sample);
    }
    assert!(b64_decode("bad!").is_err());
    assert!(b64_decode("abc").is_err());
}

#[test]
fn safety_guard_global_and_per_cluster_read_only() {
    let prod = ClusterId::from(PROD_CLUSTER_ID);
    let dev = ClusterId::from(DEV_CLUSTER_ID);
    let key_prod = deploy_key(
        PROD_CLUSTER_ID,
        "payments",
        "checkout-api",
        "prod-dep-checkout",
    );
    let key_dev = deploy_key(DEV_CLUSTER_ID, "default", "demo-api", "dev-dep-api");

    let mut cfg = AppConfig::default();
    cfg.cluster_overrides.insert(
        prod.clone(),
        ClusterUserSettings {
            environment: ClusterEnvironment::Production,
            read_only: true,
            ..ClusterUserSettings::default()
        },
    );

    let all_mutations = [
        CoreCommand::ApplyYaml {
            cluster_id: prod.clone(),
            yaml: "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\n".to_owned(),
            force_conflicts: false,
            confirmation_name: None,
        },
        CoreCommand::ScaleWorkload {
            key: key_prod.clone(),
            replicas: 10,
        },
        CoreCommand::RolloutRestart {
            key: key_prod.clone(),
        },
        CoreCommand::DeleteResource {
            key: key_prod.clone(),
            force: false,
            confirmation_name: Some("checkout-api".to_owned()),
        },
        CoreCommand::ForceFinalize {
            key: key_prod.clone(),
            confirmation_name: Some("checkout-api".to_owned()),
        },
    ];

    for cmd in &all_mutations {
        let err = SafetyGuard::check_command(cmd, &cfg).unwrap_err();
        assert_eq!(err.kind, ErrorKind::ReadOnlyBlocked);
    }

    // Dry-run, reads, logs, metrics remain allowed on read-only clusters.
    assert!(
        SafetyGuard::check_command(
            &CoreCommand::DryRunApplyYaml {
                cluster_id: prod.clone(),
                yaml: "apiVersion: v1\nkind: Pod\n".to_owned(),
            },
            &cfg
        )
        .is_ok()
    );
    assert!(
        SafetyGuard::check_command(
            &CoreCommand::PollMetrics {
                cluster_id: prod.clone(),
                namespace: None,
            },
            &cfg
        )
        .is_ok()
    );

    // Writable dev cluster still allowed until global_read_only is enabled.
    let dev_scale = CoreCommand::ScaleWorkload {
        key: key_dev.clone(),
        replicas: 4,
    };
    assert!(SafetyGuard::check_command(&dev_scale, &cfg).is_ok());

    cfg.global_read_only = true;
    assert_eq!(
        SafetyGuard::check_command(&dev_scale, &cfg)
            .unwrap_err()
            .kind,
        ErrorKind::ReadOnlyBlocked
    );

    // Future MutationActions also respect global read-only.
    for action in [
        MutationAction::CordonNode,
        MutationAction::DrainNode,
        MutationAction::EvictPod,
        MutationAction::SecretEdit,
        MutationAction::HelmInstall,
        MutationAction::HelmUpgrade,
        MutationAction::HelmRollback,
        MutationAction::HelmUninstall,
        MutationAction::GitOpsReconcile,
    ] {
        assert_eq!(
            SafetyGuard::check_mutation_action(action, &dev, Some("x"), Some("x"), &cfg)
                .unwrap_err()
                .kind,
            ErrorKind::ReadOnlyBlocked
        );
    }
}

#[test]
fn safety_guard_classification_and_prod_confirmation() {
    let mut cfg = default_mock_config();
    let prod = ClusterId::from(PROD_CLUSTER_ID);
    cfg.cluster_overrides.get_mut(&prod).unwrap().read_only = false;

    let prod_del = CoreCommand::DeleteResource {
        key: deploy_key(PROD_CLUSTER_ID, "payments", "checkout-api", "u1"),
        force: false,
        confirmation_name: None,
    };
    let dev_del = CoreCommand::DeleteResource {
        key: deploy_key(DEV_CLUSTER_ID, "default", "demo-api", "u2"),
        force: false,
        confirmation_name: None,
    };
    let dev_force_del = CoreCommand::DeleteResource {
        key: deploy_key(DEV_CLUSTER_ID, "default", "demo-api", "u2"),
        force: true,
        confirmation_name: None,
    };
    let read_cmd = CoreCommand::ProbeControlPlane {
        cluster_id: prod.clone(),
    };
    let prod_scale = CoreCommand::ScaleWorkload {
        key: deploy_key(PROD_CLUSTER_ID, "payments", "checkout-api", "u1"),
        replicas: 6,
    };

    assert_eq!(
        SafetyGuard::classify_command(&read_cmd, &cfg),
        ConfirmationLevel::SafeRead
    );
    assert_eq!(
        SafetyGuard::classify_command(&prod_scale, &cfg),
        ConfirmationLevel::StandardMutation
    );
    assert_eq!(
        SafetyGuard::classify_command(&dev_del, &cfg),
        ConfirmationLevel::StandardMutation
    );
    assert_eq!(
        SafetyGuard::classify_command(&dev_force_del, &cfg),
        ConfirmationLevel::HighRiskConfirmationRequired
    );
    assert_eq!(
        SafetyGuard::classify_command(&prod_del, &cfg),
        ConfirmationLevel::HighRiskConfirmationRequired
    );

    assert_eq!(
        SafetyGuard::check_command(&prod_del, &cfg)
            .unwrap_err()
            .kind,
        ErrorKind::ConfirmationRequired
    );
    let wrong_name = CoreCommand::DeleteResource {
        key: deploy_key(PROD_CLUSTER_ID, "payments", "checkout-api", "u1"),
        force: false,
        confirmation_name: Some("wrong-name".to_owned()),
    };
    assert_eq!(
        SafetyGuard::check_command(&wrong_name, &cfg)
            .unwrap_err()
            .kind,
        ErrorKind::ConfirmationRequired
    );
    let confirmed = CoreCommand::DeleteResource {
        key: deploy_key(PROD_CLUSTER_ID, "payments", "checkout-api", "u1"),
        force: false,
        confirmation_name: Some("checkout-api".to_owned()),
    };
    assert!(SafetyGuard::check_command(&confirmed, &cfg).is_ok());

    // Drain & HelmUninstall also require typed confirmation on Production.
    assert_eq!(
        SafetyGuard::check_mutation_action(
            MutationAction::DrainNode,
            &prod,
            Some("node-1"),
            None,
            &cfg
        )
        .unwrap_err()
        .kind,
        ErrorKind::ConfirmationRequired
    );
    assert!(
        SafetyGuard::check_mutation_action(
            MutationAction::HelmUninstall,
            &prod,
            Some("checkout-api"),
            Some("checkout-api"),
            &cfg
        )
        .is_ok()
    );
}

#[test]
fn safety_guard_secret_redaction_and_sqlite_audit() {
    let map = BTreeMap::from([
        ("password".to_owned(), "super-secret".to_owned()),
        ("token".to_owned(), "tok-123".to_owned()),
    ]);
    let redacted_map = SafetyGuard::redact_secret_map(&map);
    assert_eq!(redacted_map["password"], REDACTED_MARKER);
    assert_eq!(redacted_map["token"], REDACTED_MARKER);
    assert_eq!(SafetyGuard::redact_secret_value("abc"), REDACTED_MARKER);

    let secret_json = json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {
            "name": "db-creds",
            "annotations": {
                "kubectl.kubernetes.io/last-applied-configuration": "{\"kind\":\"Secret\",\"data\":{\"pass\":\"c2VjcmV0\"}}"
            }
        },
        "data": { "pass": "c2VjcmV0" },
        "stringData": { "api_key": "plaintext-key" }
    });
    let redacted_json = SafetyGuard::redact_json_secrets(&secret_json);
    assert_eq!(redacted_json["data"]["pass"], REDACTED_MARKER);
    assert_eq!(redacted_json["stringData"]["api_key"], REDACTED_MARKER);
    let last_applied = redacted_json["metadata"]["annotations"]
        ["kubectl.kubernetes.io/last-applied-configuration"]
        .as_str()
        .unwrap();
    assert!(!last_applied.contains("c2VjcmV0"));
    assert!(last_applied.contains(REDACTED_MARKER));

    let secret_yaml = "\
apiVersion: v1
kind: Secret
metadata:
  name: stripe-keys
  namespace: payments
data:
  STRIPE_API_KEY: c2tfbGl2ZV9zZWNyZXQ=
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: public-cfg
data:
  LOG_LEVEL: info
  password: leaked-inline-password
";
    let redacted_yaml = SafetyGuard::redact_yaml_secrets(secret_yaml);
    assert!(!redacted_yaml.contains("c2tfbGl2ZV9zZWNyZXQ="));
    assert!(!redacted_yaml.contains("leaked-inline-password"));
    assert!(redacted_yaml.contains("LOG_LEVEL: info"));

    let store = LocalStore::open_in_memory().unwrap();
    let apply_cmd = CoreCommand::ApplyYaml {
        cluster_id: ClusterId::from(DEV_CLUSTER_ID),
        yaml: secret_yaml.to_owned(),
        force_conflicts: false,
        confirmation_name: None,
    };
    let row_id =
        SafetyGuard::record_mutation_audit(&store, &apply_cmd, "Applied secret", FIXED_NOW_MS)
            .unwrap()
            .unwrap();
    assert!(row_id > 0);
    let entries = store
        .list_audit_entries(Some(&ClusterId::from(DEV_CLUSTER_ID)), 10)
        .unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].action, "apply_yaml");
    assert_eq!(entries[0].object_ref, "Secret/payments/stripe-keys");
    assert!(!entries[0].diff_summary.contains("c2tfbGl2ZV9zZWNyZXQ="));
    assert!(entries[0].diff_summary.contains(REDACTED_MARKER));
}

#[tokio::test]
async fn mock_seed_covers_three_clusters_and_rich_prod_dataset() {
    let backend = MockCoreBackend::with_now(FIXED_NOW_MS);

    let (res, events) = run_cmd(&backend, CoreCommand::ReloadKubeconfigs).await;
    assert!(res.is_ok());
    let CoreEvent::CatalogUpdated(entries) = &events[0] else {
        panic!("expected CatalogUpdated");
    };
    assert_eq!(entries.len(), 3);
    assert!(
        entries
            .iter()
            .any(|e| e.cluster_id.as_str() == PROD_CLUSTER_ID && e.read_only)
    );
    assert!(
        entries
            .iter()
            .any(|e| e.cluster_id.as_str() == STAGING_CLUSTER_ID && !e.read_only)
    );
    assert!(
        entries
            .iter()
            .any(|e| e.cluster_id.as_str() == DEV_CLUSTER_ID && e.insecure_skip_tls_verify)
    );

    // Prod nodes (4 incl. 1 GPU)
    let (_, ev) = run_cmd(
        &backend,
        CoreCommand::WatchResourceKind {
            cluster_ids: vec![ClusterId::from(PROD_CLUSTER_ID)],
            kind: ResourceKindRef::node(),
            namespace: None,
            namespaces: Vec::new(),
        },
    )
    .await;
    let CoreEvent::ResourceBatch { upserts: nodes, .. } = &ev[0] else {
        panic!("expected ResourceBatch for nodes");
    };
    assert_eq!(nodes.len(), 4);
    assert!(nodes.iter().any(|n| n.extra_columns.contains_key("GPU")));

    // Prod pods (>=24 incl. Running, CrashLoopBackOff, OOMKilled, ImagePullBackOff, Pending)
    let (_, ev) = run_cmd(
        &backend,
        CoreCommand::WatchResourceKind {
            cluster_ids: vec![ClusterId::from(PROD_CLUSTER_ID)],
            kind: ResourceKindRef::pod(),
            namespace: None,
            namespaces: Vec::new(),
        },
    )
    .await;
    let CoreEvent::ResourceBatch { upserts: pods, .. } = &ev[0] else {
        panic!("expected ResourceBatch for pods");
    };
    assert!(pods.len() >= 24);
    for state in [
        "Running",
        "CrashLoopBackOff",
        "OOMKilled",
        "ImagePullBackOff",
        "Pending",
    ] {
        assert!(
            pods.iter().any(|p| p.status_phase == state),
            "missing pod state {state}"
        );
    }

    // Derived worst-pod status on checkout-api deployment
    let (_, ev) = run_cmd(
        &backend,
        CoreCommand::WatchResourceKind {
            cluster_ids: vec![ClusterId::from(PROD_CLUSTER_ID)],
            kind: ResourceKindRef::deployment(),
            namespace: Some("payments".to_owned()),
            namespaces: Vec::new(),
        },
    )
    .await;
    let CoreEvent::ResourceBatch { upserts: deps, .. } = &ev[0] else {
        panic!("expected deployments batch");
    };
    let co = deps.iter().find(|d| d.key.name == "checkout-api").unwrap();
    assert_eq!(
        co.derived_pod_health.as_ref().unwrap().compact_label(),
        "CrashLoopBackOff (2) +1"
    );

    // Control plane health strip distinguishes EKS managed components as NotVisible.
    let (_, ev) = run_cmd(
        &backend,
        CoreCommand::ProbeControlPlane {
            cluster_id: ClusterId::from(PROD_CLUSTER_ID),
        },
    )
    .await;
    let CoreEvent::ControlPlaneUpdated { health, .. } = &ev[0] else {
        panic!("expected ControlPlaneUpdated");
    };
    assert!(health.livez_ok && health.readyz_ok);
    assert!(
        health.components.iter().any(|c| c.name == "etcd"
            && c.status == clustivo_types::ControlPlaneComponentStatus::NotVisible)
    );
}

#[tokio::test]
async fn mock_mutations_update_state_and_write_audit_log() {
    let backend = MockCoreBackend::with_now(FIXED_NOW_MS);
    let dev = ClusterId::from(DEV_CLUSTER_ID);
    let demo_dep = deploy_key(DEV_CLUSTER_ID, "default", "demo-api", "dev-dep-api");

    // Prod mutation is blocked by SafetyGuard read-only lock.
    let (prod_res, _) = run_cmd(
        &backend,
        CoreCommand::ScaleWorkload {
            key: deploy_key(
                PROD_CLUSTER_ID,
                "payments",
                "checkout-api",
                "prod-dep-checkout",
            ),
            replicas: 10,
        },
    )
    .await;
    assert_eq!(prod_res.unwrap_err().kind, ErrorKind::ReadOnlyBlocked);

    // Scale on writable dev updates ready_ratio.
    let (res, events) = run_cmd(
        &backend,
        CoreCommand::ScaleWorkload {
            key: demo_dep.clone(),
            replicas: 5,
        },
    )
    .await;
    assert!(res.is_ok());
    let CoreEvent::ResourceBatch { upserts, .. } = &events[0] else {
        panic!("expected delta batch");
    };
    assert_eq!(upserts[0].ready_ratio, Some((5, 5)));

    // RolloutRestart sets annotation & pending health.
    let (res, events) = run_cmd(
        &backend,
        CoreCommand::RolloutRestart {
            key: demo_dep.clone(),
        },
    )
    .await;
    assert!(res.is_ok());
    let CoreEvent::ResourceBatch { upserts, .. } = &events[0] else {
        panic!("expected restart batch");
    };
    assert_eq!(upserts[0].health, HealthLevel::Pending);
    assert!(
        upserts[0]
            .annotations
            .contains_key("kubectl.kubernetes.io/restartedAt")
    );

    // ApplyYaml creates a new resource.
    let new_yaml = "\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: worker-new
  namespace: default
spec:
  replicas: 3
";
    let (res, events) = run_cmd(
        &backend,
        CoreCommand::ApplyYaml {
            cluster_id: dev.clone(),
            yaml: new_yaml.to_owned(),
            force_conflicts: false,
            confirmation_name: None,
        },
    )
    .await;
    assert!(res.is_ok());
    let CoreEvent::ResourceBatch { upserts, .. } = &events[0] else {
        panic!("expected apply batch");
    };
    assert_eq!(upserts[0].key.name, "worker-new");

    // DeleteResource removes it.
    let (res, events) = run_cmd(
        &backend,
        CoreCommand::DeleteResource {
            key: upserts[0].key.clone(),
            force: false,
            confirmation_name: None,
        },
    )
    .await;
    assert!(res.is_ok());
    let CoreEvent::ResourceBatch { deletes, .. } = &events[0] else {
        panic!("expected delete batch");
    };
    assert_eq!(deletes.len(), 1);

    // ForceFinalize requires typed confirmation even on dev (`SEC-07`), then removes demo-api.
    let (res_unconfirmed, _) = run_cmd(
        &backend,
        CoreCommand::ForceFinalize {
            key: demo_dep.clone(),
            confirmation_name: None,
        },
    )
    .await;
    assert_eq!(
        res_unconfirmed.unwrap_err().kind,
        ErrorKind::ConfirmationRequired
    );
    let (res, _) = run_cmd(
        &backend,
        CoreCommand::ForceFinalize {
            key: demo_dep,
            confirmation_name: Some("demo-api".to_owned()),
        },
    )
    .await;
    assert!(res.is_ok());

    // Audit entries recorded for all 5 dev mutations.
    let entries = backend.store().list_audit_entries(Some(&dev), 20).unwrap();
    assert_eq!(entries.len(), 5);
}

#[tokio::test]
async fn mock_inspect_secret_reveal_triage_and_diff() {
    let backend = MockCoreBackend::with_now(FIXED_NOW_MS);

    // CrashLoop pod returns triage card.
    let (_, ev) = run_cmd(
        &backend,
        CoreCommand::FetchResourceFull {
            key: pod_key(
                PROD_CLUSTER_ID,
                "payments",
                "checkout-api-7f9b8c-c3",
                "prod-pod-co-3",
            ),
            strip_managed_fields: true,
        },
    )
    .await;
    let CoreEvent::ResourceFullLoaded { triage, yaml, .. } = &ev[0] else {
        panic!("expected ResourceFullLoaded");
    };
    assert_eq!(
        triage.as_ref().unwrap().cause,
        PodTriageCause::CrashLoopBackOff
    );
    assert!(!yaml.contains("managedFields"));

    // ConfigMap returns `used_by` reverse pod references.
    let cm_key = ObjectKey {
        cluster_id: ClusterId::from(PROD_CLUSTER_ID),
        kind: cm_kind(),
        namespace: Some("payments".to_owned()),
        name: "checkout-config".to_owned(),
        uid: ResourceUid::from("prod-cm-co"),
    };
    let (_, ev) = run_cmd(
        &backend,
        CoreCommand::FetchResourceFull {
            key: cm_key,
            strip_managed_fields: false,
        },
    )
    .await;
    let CoreEvent::ResourceFullLoaded { used_by, yaml, .. } = &ev[0] else {
        panic!("expected ResourceFullLoaded");
    };
    assert_eq!(used_by.len(), 5);
    assert!(yaml.contains("managedFields"));

    // Secret full YAML stays redacted, RevealSecret decodes real base64 keys.
    let sec_key = ObjectKey {
        cluster_id: ClusterId::from(PROD_CLUSTER_ID),
        kind: secret_kind(),
        namespace: Some("payments".to_owned()),
        name: "stripe-credentials".to_owned(),
        uid: ResourceUid::from("prod-sec-stripe"),
    };
    let (_, ev) = run_cmd(
        &backend,
        CoreCommand::FetchResourceFull {
            key: sec_key.clone(),
            strip_managed_fields: true,
        },
    )
    .await;
    let CoreEvent::ResourceFullLoaded { yaml, .. } = &ev[0] else {
        panic!("expected secret yaml");
    };
    assert!(!yaml.contains("sk_live_mock"));
    assert!(yaml.contains(REDACTED_MARKER));

    let (_, ev) = run_cmd(&backend, CoreCommand::RevealSecret { key: sec_key }).await;
    let CoreEvent::SecretRevealed { decoded_keys, .. } = &ev[0] else {
        panic!("expected SecretRevealed");
    };
    assert_eq!(
        decoded_keys.get("STRIPE_API_KEY").map(String::as_str),
        Some("sk_live_mock_51N9xClustivoDemoKey0001")
    );

    // Cross-cluster DiffResources strips volatile fields.
    let (_, ev) = run_cmd(
        &backend,
        CoreCommand::DiffResources {
            left: Box::new(deploy_key(
                STAGING_CLUSTER_ID,
                "payments",
                "checkout-api",
                "stg-dep-co",
            )),
            right: Box::new(deploy_key(
                PROD_CLUSTER_ID,
                "payments",
                "checkout-api",
                "prod-dep-checkout",
            )),
            strip_volatile: true,
        },
    )
    .await;
    let CoreEvent::YamlDiffReady {
        left_yaml,
        right_yaml,
        ..
    } = &ev[0]
    else {
        panic!("expected YamlDiffReady");
    };
    assert!(!left_yaml.contains("uid:") && !right_yaml.contains("uid:"));

    // DryRunApplyYaml validates manifests even on read-only prod.
    let (_, ev) = run_cmd(
        &backend,
        CoreCommand::DryRunApplyYaml {
            cluster_id: ClusterId::from(PROD_CLUSTER_ID),
            yaml: "invalid manifest".to_owned(),
        },
    )
    .await;
    let CoreEvent::DryRunResult { ok, error, .. } = &ev[0] else {
        panic!("expected DryRunResult");
    };
    assert!(!ok && error.is_some());
}

#[tokio::test]
async fn mock_logs_terminal_and_port_forward_lifecycles() {
    let backend =
        MockCoreBackend::with_now(FIXED_NOW_MS).with_log_follow_interval(Duration::from_millis(15));

    // Streaming follow logs receive initial + follow chunk, then cancel cleanly.
    let (tx, mut rx) = mpsc::channel(32);
    let cancel = CancellationToken::new();
    let cancel_task = cancel.clone();
    let backend_ref = std::sync::Arc::new(backend);
    let backend_log = std::sync::Arc::clone(&backend_ref);
    let log_task = tokio::spawn(async move {
        backend_log
            .execute(
                CoreCommand::StartLogStream(Box::new(LogStreamSpec {
                    stream_id: LogStreamId::new("stream-1"),
                    cluster_id: ClusterId::from(PROD_CLUSTER_ID),
                    namespace: "payments".to_owned(),
                    target: LogTarget::Workload {
                        kind: "Deployment".to_owned(),
                        name: "checkout-api".to_owned(),
                    },
                    follow: true,
                    previous: false,
                    timestamps: true,
                    tail_lines: Some(50),
                    since_seconds: None,
                    max_concurrent_streams: 3,
                    include_init_containers: false,
                    watch_rollout: true,
                    additional_namespaces: Vec::new(),
                    additional_cluster_ids: Vec::new(),
                })),
                tx,
                cancel_task,
            )
            .await
    });

    let first = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    let CoreEvent::LogChunkReceived(chunk) = first else {
        panic!("expected initial log chunk");
    };
    assert_eq!(chunk.active_pod_count, 3);
    assert_eq!(chunk.total_matching_pods, 5);
    assert!(!chunk.notices.is_empty());

    let second = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(second, CoreEvent::LogChunkReceived(_)));
    cancel.cancel();
    assert!(log_task.await.unwrap().is_ok());

    // Terminal open -> blocked on read-only prod (`SEC-07`), succeeds on writable dev -> input -> resize -> exit.
    let sid = TerminalSessionId::new("term-1");
    let (ro_res, _) = run_cmd(
        &backend_ref,
        CoreCommand::OpenTerminal {
            session_id: sid.clone(),
            target: TerminalTarget::PodExec {
                cluster_id: ClusterId::from(PROD_CLUSTER_ID),
                namespace: "payments".to_owned(),
                pod: "checkout-api-7f9b8c-a1".to_owned(),
                container: "checkout-api".to_owned(),
                command: vec!["/bin/sh".to_owned()],
            },
            size: TerminalSize { cols: 80, rows: 24 },
        },
    )
    .await;
    assert_eq!(ro_res.unwrap_err().kind, ErrorKind::ReadOnlyBlocked);

    let (dev_res, ev) = run_cmd(
        &backend_ref,
        CoreCommand::OpenTerminal {
            session_id: sid.clone(),
            target: TerminalTarget::PodExec {
                cluster_id: ClusterId::from(DEV_CLUSTER_ID),
                namespace: "default".to_owned(),
                pod: "demo-api-0".to_owned(),
                container: "app".to_owned(),
                command: vec!["/bin/sh".to_owned()],
            },
            size: TerminalSize { cols: 80, rows: 24 },
        },
    )
    .await;
    assert!(dev_res.is_ok());
    assert!(matches!(ev[0], CoreEvent::TerminalFrameUpdated { .. }));

    let (_, ev) = run_cmd(
        &backend_ref,
        CoreCommand::TerminalInput {
            session_id: sid.clone(),
            data: b"whoami\r".to_vec(),
        },
    )
    .await;
    let CoreEvent::TerminalFrameUpdated { snapshot, .. } = &ev[0] else {
        panic!("expected echoed terminal frame");
    };
    let rendered: String = snapshot
        .rows()
        .map(|row| row.iter().map(|c| c.ch).collect::<String>())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(rendered.contains("clustivo-operator"));

    let (_, ev) = run_cmd(
        &backend_ref,
        CoreCommand::TerminalResize {
            session_id: sid.clone(),
            size: TerminalSize {
                cols: 120,
                rows: 40,
            },
        },
    )
    .await;
    let CoreEvent::TerminalFrameUpdated { snapshot, .. } = &ev[0] else {
        panic!("expected resized frame");
    };
    assert_eq!(snapshot.size.cols, 120);

    let (_, ev) = run_cmd(
        &backend_ref,
        CoreCommand::TerminalInput {
            session_id: sid,
            data: b"exit\r".to_vec(),
        },
    )
    .await;
    assert!(matches!(ev[0], CoreEvent::TerminalClosed { .. }));

    // Port-forward ephemeral port lifecycle.
    let pf_id = PortForwardId::new("pf-checkout");
    let (_, ev) = run_cmd(
        &backend_ref,
        CoreCommand::StartPortForward(PortForwardSpec {
            id: pf_id.clone(),
            cluster_id: ClusterId::from(PROD_CLUSTER_ID),
            namespace: "payments".to_owned(),
            target: PortForwardTarget::Service {
                name: "checkout-svc".to_owned(),
                service_port: 8080,
            },
            local_host: "127.0.0.1".to_owned(),
            local_port: 0,
            friendly_alias: Some("checkout".to_owned()),
            auto_reconnect: true,
            allow_non_loopback: false,
        }),
    )
    .await;
    assert_eq!(ev.len(), 2);
    let CoreEvent::PortForwardUpdated(active) = &ev[1] else {
        panic!("expected Active port-forward status");
    };
    assert_eq!(active.state, PortForwardState::Active);
    assert!(active.bound_local_port >= 18_080);

    let (_, ev) = run_cmd(&backend_ref, CoreCommand::StopPortForward { id: pf_id }).await;
    let CoreEvent::PortForwardUpdated(stopped) = &ev[0] else {
        panic!("expected Stopped status");
    };
    assert_eq!(stopped.state, PortForwardState::Stopped);
}

#[tokio::test]
async fn mock_helm_sanitizer_topology_xray_capacity_reachability_rbac_metrics() {
    let backend = MockCoreBackend::with_now(FIXED_NOW_MS);
    let prod = ClusterId::from(PROD_CLUSTER_ID);

    // Helm releases + 3-revision diff
    let (_, ev) = run_cmd(
        &backend,
        CoreCommand::ListHelmReleases {
            cluster_id: prod.clone(),
            namespace: None,
        },
    )
    .await;
    let CoreEvent::HelmReleasesUpdated { releases, .. } = &ev[0] else {
        panic!("expected HelmReleasesUpdated");
    };
    assert_eq!(releases.len(), 3);

    let (_, ev) = run_cmd(
        &backend,
        CoreCommand::InspectHelmRelease {
            cluster_id: prod.clone(),
            namespace: "payments".to_owned(),
            name: "checkout-api".to_owned(),
            revision: 3,
        },
    )
    .await;
    let CoreEvent::HelmReleaseDetailLoaded(detail) = &ev[0] else {
        panic!("expected HelmReleaseDetailLoaded");
    };
    assert_eq!(detail.available_revisions, vec![1, 2, 3]);

    let (_, ev) = run_cmd(
        &backend,
        CoreCommand::DiffHelmRevisions {
            cluster_id: prod.clone(),
            namespace: "payments".to_owned(),
            name: "checkout-api".to_owned(),
            from_rev: 1,
            to_rev: 3,
        },
    )
    .await;
    let CoreEvent::HelmRevisionDiffReady(diff) = &ev[0] else {
        panic!("expected HelmRevisionDiffReady");
    };
    assert!(diff.values_added > 0 && diff.manifest_added > 0);

    // Sanitizer
    let (_, ev) = run_cmd(
        &backend,
        CoreCommand::RunSanitizer {
            cluster_id: prod.clone(),
        },
    )
    .await;
    let CoreEvent::SanitizerCompleted(report) = &ev[0] else {
        panic!("expected SanitizerCompleted");
    };
    assert_eq!(report.score, 78);
    assert_eq!(report.findings.len(), 6);

    // Topology with hidden ReplicaSet bridging Deployment -> Pod
    let (_, ev) = run_cmd(
        &backend,
        CoreCommand::BuildTopology {
            cluster_id: prod.clone(),
            namespace: Some("payments".to_owned()),
            layout: TopologyLayoutKind::Architecture,
            hidden_kinds: vec!["ReplicaSet".to_owned()],
            ego_center: None,
            ego_hops: 1,
        },
    )
    .await;
    let CoreEvent::TopologyReady(graph) = &ev[0] else {
        panic!("expected TopologyReady");
    };
    assert!(!graph.nodes.is_empty());
    assert!(
        graph
            .edges
            .iter()
            .any(|e| e.relation == TopologyRelationKind::Bridged)
    );

    // XRay tree
    let (_, ev) = run_cmd(
        &backend,
        CoreCommand::BuildXRayTree {
            cluster_id: prod.clone(),
            namespace: Some("payments".to_owned()),
            root: None,
        },
    )
    .await;
    let CoreEvent::XRayTreeReady { roots, .. } = &ev[0] else {
        panic!("expected XRayTreeReady");
    };
    assert!(!roots.is_empty());
    assert!(!roots[0].children.is_empty());

    // Capacity matrix across all clusters
    let (_, ev) = run_cmd(
        &backend,
        CoreCommand::ComputeCapacityMatrix {
            cluster_ids: Vec::new(),
        },
    )
    .await;
    let CoreEvent::CapacityMatrixReady { rows } = &ev[0] else {
        panic!("expected CapacityMatrixReady");
    };
    assert!(rows.len() >= 8);

    // Reachability matrix
    let (_, ev) = run_cmd(
        &backend,
        CoreCommand::ComputeReachability {
            cluster_id: prod.clone(),
            namespace: "payments".to_owned(),
        },
    )
    .await;
    let CoreEvent::ReachabilityReady(matrix) = &ev[0] else {
        panic!("expected ReachabilityReady");
    };
    assert_eq!(matrix.workloads.len(), 4);
    assert_eq!(matrix.cells.len(), 5);

    // RBAC subject tree & summary
    let (_, ev) = run_cmd(
        &backend,
        CoreCommand::BuildRbacSubjectTree {
            cluster_id: prod.clone(),
        },
    )
    .await;
    let CoreEvent::RbacSubjectTreeReady(tree) = &ev[0] else {
        panic!("expected RbacSubjectTreeReady");
    };
    assert_eq!(tree.subjects.len(), 2);

    let (_, ev) = run_cmd(
        &backend,
        CoreCommand::EvaluateRbac {
            cluster_id: prod.clone(),
            namespace: Some("payments".to_owned()),
        },
    )
    .await;
    assert!(matches!(ev[0], CoreEvent::RbacPermissionsUpdated { .. }));

    // Metrics series
    let (_, ev) = run_cmd(
        &backend,
        CoreCommand::PollMetrics {
            cluster_id: prod,
            namespace: None,
        },
    )
    .await;
    let CoreEvent::MetricsUpdated { series, .. } = &ev[0] else {
        panic!("expected MetricsUpdated");
    };
    assert_eq!(series.len(), 2);
    assert_eq!(series[0].points.len(), 24);
}

#[test]
fn safety_guard_auto_detects_production_read_only_and_keeps_dev_writable() {
    assert!(SafetyGuard::is_production_cluster_name("prod-us-east-eks"));
    assert!(SafetyGuard::is_production_cluster_name("eks_production_01"));
    assert!(SafetyGuard::is_production_cluster_name("eu-prd-cluster"));
    assert!(SafetyGuard::is_production_cluster_name("live/core"));
    assert!(!SafetyGuard::is_production_cluster_name("local-k3d-dev"));
    assert!(!SafetyGuard::is_production_cluster_name("staging-eu-west"));
    assert!(!SafetyGuard::is_production_cluster_name("product-sandbox"));

    let mut cfg = AppConfig::default();
    let prod_id = ClusterId::from("acme-prod-01");
    let dev_id = ClusterId::from("local-kind-dev");
    let entries = vec![
        clustivo_types::ClusterCatalogEntry {
            cluster_id: prod_id.clone(),
            context_name: "acme-prod-01".to_owned(),
            cluster_name: "acme-prod-01".to_owned(),
            display_name: "Acme Prod".to_owned(),
            ..clustivo_types::ClusterCatalogEntry::default()
        },
        clustivo_types::ClusterCatalogEntry {
            cluster_id: dev_id.clone(),
            context_name: "local-kind-dev".to_owned(),
            cluster_name: "local-kind-dev".to_owned(),
            display_name: "Kind Dev".to_owned(),
            ..clustivo_types::ClusterCatalogEntry::default()
        },
    ];

    assert!(SafetyGuard::apply_auto_prod_defaults(&mut cfg, &entries));
    assert!(SafetyGuard::is_effective_production(&prod_id, &cfg));
    assert!(SafetyGuard::is_effective_read_only(&prod_id, &cfg));
    assert!(!SafetyGuard::is_effective_production(&dev_id, &cfg));
    assert!(!SafetyGuard::is_effective_read_only(&dev_id, &cfg));

    // Unconfigured prod cluster ID is blocked automatically even without prior catalog load.
    let unconfigured_prod = ClusterId::from("billing-prod-eu");
    let blocked_cmd = CoreCommand::ScaleWorkload {
        key: deploy_key("billing-prod-eu", "default", "api", "u-prod"),
        replicas: 5,
    };
    let err = SafetyGuard::check_command(&blocked_cmd, &AppConfig::default()).unwrap_err();
    assert_eq!(err.kind, ErrorKind::ReadOnlyBlocked);
    assert!(SafetyGuard::is_effective_read_only(
        &unconfigured_prod,
        &AppConfig::default()
    ));

    // Unconfigured dev cluster remains writable by default.
    let dev_cmd = CoreCommand::ScaleWorkload {
        key: deploy_key("local-kind-dev", "default", "api", "u-dev"),
        replicas: 2,
    };
    assert!(SafetyGuard::check_command(&dev_cmd, &AppConfig::default()).is_ok());
}

#[test]
fn safety_guard_redacts_text_tokens_and_new_mutation_audits() {
    let raw = "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123456\napi_key: sk_live_secret_token_99999\naws: AKIAIOSFODNN7EXAMPLE\n";
    let scrubbed = SafetyGuard::redact_text_secrets(raw);
    assert!(!scrubbed.contains("eyJhbGci"));
    assert!(!scrubbed.contains("sk_live_secret_token_99999"));
    assert!(!scrubbed.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(scrubbed.contains(REDACTED_MARKER));

    let store = LocalStore::open_in_memory().unwrap();
    let sec_key = ObjectKey {
        cluster_id: ClusterId::from(DEV_CLUSTER_ID),
        kind: secret_kind(),
        namespace: Some("default".to_owned()),
        name: "app-creds".to_owned(),
        uid: ResourceUid::from("sec-uid-1"),
    };
    let patch_cmd = CoreCommand::PatchSecretData {
        key: sec_key,
        entries: vec![clustivo_types::SecretPatchEntry {
            key: "db_password".to_owned(),
            value_utf8: Some("SuperSecretP@ssw0rd!".to_owned()),
            value_base64: None,
            delete: false,
        }],
    };
    let row = SafetyGuard::record_mutation_audit(&store, &patch_cmd, "updated secret", 1000)
        .unwrap()
        .unwrap();
    assert!(row > 0);
    let entries = store
        .list_audit_entries(Some(&ClusterId::from(DEV_CLUSTER_ID)), 10)
        .unwrap();
    assert_eq!(entries.len(), 1);
    assert!(!entries[0].diff_summary.contains("SuperSecretP@ssw0rd!"));
    assert!(entries[0].diff_summary.contains(REDACTED_MARKER));
}

// Runs on a dedicated large-stack thread + runtime: the debug build of this 800-line mock
// sweep overflows MSVC's default 1 MiB test-thread stack on Windows (0xc00000fd).
#[test]
fn mock_backend_all_round_1_commands_and_sqlite_v2_persistence() {
    run_on_large_stack(|| {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_stack_size(8 * 1024 * 1024)
            .build()
            .expect("build tokio runtime");
        rt.block_on(mock_backend_all_round_1_commands_and_sqlite_v2_persistence_body());
    });
}

#[allow(clippy::expect_used)]
fn run_on_large_stack<F: FnOnce() + Send + 'static>(f: F) {
    let handle = std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(f)
        .expect("spawn large-stack test thread");
    if let Err(payload) = handle.join() {
        std::panic::resume_unwind(payload);
    }
}

#[allow(clippy::expect_used, clippy::unwrap_used)]
async fn mock_backend_all_round_1_commands_and_sqlite_v2_persistence_body() {
    let backend = MockCoreBackend::with_now(FIXED_NOW_MS);
    let dev = ClusterId::from(DEV_CLUSTER_ID);
    let prod = ClusterId::from(PROD_CLUSTER_ID);

    // Connect dev + prod
    let (r, _) = run_cmd(
        &backend,
        CoreCommand::ConnectCluster {
            cluster_id: dev.clone(),
        },
    )
    .await;
    assert!(r.is_ok());
    let (r, _) = run_cmd(
        &backend,
        CoreCommand::ConnectCluster {
            cluster_id: prod.clone(),
        },
    )
    .await;
    assert!(r.is_ok());

    // 1. :all Sweep & RFC 9535 JSONPath query
    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::SweepAllResources {
            filter: clustivo_types::SweepAllFilter {
                cluster_ids: vec![dev.clone()],
                ..clustivo_types::SweepAllFilter::default()
            },
        },
    )
    .await;
    assert!(r.is_ok());
    let CoreEvent::SweepAllResourcesReady(sweep) = &ev[0] else {
        panic!("expected SweepAllResourcesReady");
    };
    assert!(!sweep.records.is_empty());

    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::RunJsonPathQuery {
            cluster_id: dev.clone(),
            kind: ResourceKindRef::pod(),
            namespace: None,
            expression: "$.metadata.name".to_owned(),
        },
    )
    .await;
    assert!(r.is_ok());
    let CoreEvent::JsonPathQueryReady(jp) = &ev[0] else {
        panic!("expected JsonPathQueryReady");
    };
    assert!(jp.matched_count >= 1);

    // 2. Workload, CronJob, Pod, PVC, IngressClass, Secret & Node mutations on writable dev cluster
    let dev_dep = deploy_key(DEV_CLUSTER_ID, "default", "demo-api", "dev-dep-api");
    for cmd in [
        CoreCommand::RolloutPause {
            key: dev_dep.clone(),
        },
        CoreCommand::RolloutResume {
            key: dev_dep.clone(),
        },
        CoreCommand::RolloutRollback {
            key: dev_dep.clone(),
            to_revision: Some(1),
        },
        CoreCommand::TriggerCronJob {
            key: dev_dep.clone(),
        },
        CoreCommand::SuspendJobOrCronJob {
            key: dev_dep.clone(),
            suspend: true,
        },
        CoreCommand::ResizePvc {
            key: dev_dep.clone(),
            new_size: "20Gi".to_owned(),
        },
        CoreCommand::SetDefaultIngressClass {
            key: dev_dep.clone(),
        },
        CoreCommand::CordonNode {
            cluster_id: dev.clone(),
            node_name: "k3d-dev-agent-0".to_owned(),
        },
        CoreCommand::UncordonNode {
            cluster_id: dev.clone(),
            node_name: "k3d-dev-agent-0".to_owned(),
        },
        CoreCommand::PatchNodeTaintsLabels {
            cluster_id: dev.clone(),
            node_name: "k3d-dev-agent-0".to_owned(),
            patch: clustivo_types::NodeTaintLabelPatch {
                add_labels: BTreeMap::from([("tier".to_owned(), "edge".to_owned())]),
                ..clustivo_types::NodeTaintLabelPatch::default()
            },
        },
    ] {
        let (res, _) = run_cmd(&backend, cmd).await;
        assert!(res.is_ok());
    }

    // DrainNode dry-run (allowed even on RO prod!) and live drain on dev
    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::DrainNode {
            cluster_id: prod.clone(),
            node_name: "ip-10-0-1-10".to_owned(),
            options: clustivo_types::DrainOptions {
                dry_run: true,
                ..clustivo_types::DrainOptions::default()
            },
            confirmation_name: None,
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::DrainCompleted(ref d) if d.dry_run));

    // PatchSecretData + EvictPod + AttachPod + EphemeralContainer + Container File Browser
    let dev_sec = ObjectKey {
        cluster_id: dev.clone(),
        kind: secret_kind(),
        namespace: Some("default".to_owned()),
        name: "demo-secret".to_owned(),
        uid: ResourceUid::from("dev-sec-demo"),
    };
    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::PatchSecretData {
            key: dev_sec,
            entries: vec![clustivo_types::SecretPatchEntry {
                key: "token".to_owned(),
                value_utf8: Some("top-secret-val".to_owned()),
                value_base64: None,
                delete: false,
            }],
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::SecretRevealed { .. }))
    );

    let dev_pod = pod_key(DEV_CLUSTER_ID, "default", "demo-api-0", "dev-pod-0");
    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::AttachPod {
            session_id: TerminalSessionId::new("att-1"),
            cluster_id: dev.clone(),
            namespace: "default".to_owned(),
            pod: "demo-api-0".to_owned(),
            container: "app".to_owned(),
            size: TerminalSize::default(),
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::TerminalFrameUpdated { .. }));

    let (r, _) = run_cmd(
        &backend,
        CoreCommand::AttachEphemeralContainer {
            key: dev_pod.clone(),
            spec: clustivo_types::EphemeralContainerSpec {
                name: "debugger".to_owned(),
                image: "busybox:1.36".to_owned(),
                target_container: Some("app".to_owned()),
                command: vec!["sh".to_owned()],
            },
        },
    )
    .await;
    assert!(r.is_ok());

    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::ListContainerFiles {
            key: dev_pod.clone(),
            container: "app".to_owned(),
            path: "/app".to_owned(),
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::ContainerFilesListed { .. }));

    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::ReadContainerFile {
            key: dev_pod.clone(),
            container: "app".to_owned(),
            path: "/app/config.yaml".to_owned(),
            max_bytes: 1024,
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::ContainerFileLoaded { .. }));

    let (r, _) = run_cmd(
        &backend,
        CoreCommand::EvictPod {
            key: dev_pod,
            grace_period_seconds: Some(5),
        },
    )
    .await;
    assert!(r.is_ok());

    // 3. SQLite v2 Persistence: Saved Port-Forwards, Timeline, Audit History, Config Snapshots, App Projects
    let pf_spec = PortForwardSpec {
        id: PortForwardId::new("pf-saved-1"),
        cluster_id: dev.clone(),
        namespace: "default".to_owned(),
        target: PortForwardTarget::Service {
            name: "demo-svc".to_owned(),
            service_port: 80,
        },
        local_host: "127.0.0.1".to_owned(),
        local_port: 19090,
        friendly_alias: Some("demo".to_owned()),
        auto_reconnect: true,
        allow_non_loopback: false,
    };
    let (r, ev) = run_cmd(&backend, CoreCommand::SavePortForwardPreset(pf_spec)).await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::SavedPortForwardsLoaded(ref list) if list.len() == 1));
    let (r, ev) = run_cmd(&backend, CoreCommand::LoadSavedPortForwards).await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::SavedPortForwardsLoaded(ref list) if list.len() == 1));

    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::RunHttpBenchmark(clustivo_types::HttpBenchmarkSpec {
            port_forward_id: PortForwardId::new("pf-saved-1"),
            path: "/healthz".to_owned(),
            method: "GET".to_owned(),
            total_requests: 20,
            concurrency: 4,
            timeout_ms: 2000,
            headers: BTreeMap::new(),
            ..clustivo_types::HttpBenchmarkSpec::default()
        }),
    )
    .await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::HttpBenchmarkCompleted(ref b) if b.succeeded == 20));

    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::BuildChangeTimeline {
            cluster_id: prod.clone(),
            namespace: None,
            since_epoch_ms: None,
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::TimelineReady { ref entries, .. } if !entries.is_empty()));

    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::BuildNodeTopology {
            cluster_id: prod.clone(),
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::NodeTopologyReady(_)));

    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::LoadAuditHistory {
            cluster_id: Some(dev.clone()),
            limit: 50,
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::AuditHistoryReady { ref entries } if !entries.is_empty()));

    // Config Snapshot Time-Machine save + list + diff
    let (r, ev1) = run_cmd(
        &backend,
        CoreCommand::SaveConfigSnapshot {
            cluster_id: dev.clone(),
            label: "before".to_owned(),
        },
    )
    .await;
    assert!(r.is_ok());
    let CoreEvent::ConfigSnapshotSaved(snap1) = &ev1[0] else {
        panic!("expected ConfigSnapshotSaved");
    };
    let (r, _) = run_cmd(
        &backend,
        CoreCommand::ApplyYaml {
            cluster_id: dev.clone(),
            yaml: "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: drift-cm\n  namespace: default\n".to_owned(),
            force_conflicts: false,
            confirmation_name: None,
        },
    )
    .await;
    assert!(r.is_ok());
    let (r, ev2) = run_cmd(
        &backend,
        CoreCommand::SaveConfigSnapshot {
            cluster_id: dev.clone(),
            label: "after".to_owned(),
        },
    )
    .await;
    assert!(r.is_ok());
    let CoreEvent::ConfigSnapshotSaved(snap2) = &ev2[0] else {
        panic!("expected ConfigSnapshotSaved");
    };
    let (r, ev_list) = run_cmd(
        &backend,
        CoreCommand::ListConfigSnapshots {
            cluster_id: dev.clone(),
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(
        matches!(ev_list[0], CoreEvent::ConfigSnapshotsListed { ref snapshots, .. } if snapshots.len() == 2)
    );
    let (r, ev_diff) = run_cmd(
        &backend,
        CoreCommand::DiffConfigSnapshots {
            left_id: snap1.id.clone(),
            right_id: snap2.id.clone(),
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(
        matches!(ev_diff[0], CoreEvent::ConfigSnapshotDiffReady(ref d) if !d.entries.is_empty())
    );

    // App Projects CRUD
    let proj = clustivo_types::AppProject {
        id: "proj-payments".to_owned(),
        name: "Payments Platform".to_owned(),
        description: "Checkout + webhooks".to_owned(),
        color_hex: Some("#2563eb".to_owned()),
        selectors: vec![clustivo_types::AppProjectSelector {
            cluster_id: prod.clone(),
            namespaces: vec!["payments".to_owned()],
            label_selector: Some("team=payments".to_owned()),
        }],
        created_at_epoch_ms: 0,
        updated_at_epoch_ms: 0,
    };
    let (r, ev) = run_cmd(&backend, CoreCommand::SaveAppProject(proj)).await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::AppProjectsUpdated(ref p) if p.len() == 1));
    let (r, ev) = run_cmd(&backend, CoreCommand::ListAppProjects).await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::AppProjectsUpdated(ref p) if p.len() == 1));
    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::DeleteAppProject {
            project_id: "proj-payments".to_owned(),
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::AppProjectsUpdated(ref p) if p.is_empty()));

    // 4. Helm CLI & GitOps commands
    let (r, ev) = run_cmd(&backend, CoreCommand::HelmListRepos).await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::HelmReposListed(ref repos) if repos.len() >= 2));
    let (r, _) = run_cmd(
        &backend,
        CoreCommand::HelmAddRepo {
            name: "jetstack".to_owned(),
            url: "https://charts.jetstack.io".to_owned(),
        },
    )
    .await;
    assert!(r.is_ok());
    let (r, _) = run_cmd(&backend, CoreCommand::HelmUpdateRepos).await;
    assert!(r.is_ok());
    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::HelmSearchCharts {
            query: "nginx".to_owned(),
            repo: Some("bitnami".to_owned()),
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::HelmChartsSearched { ref hits, .. } if !hits.is_empty()));
    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::HelmFetchChartReadme {
            chart_ref: "bitnami/nginx".to_owned(),
            version: None,
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::HelmChartReadmeLoaded(_)));
    let (r, _) = run_cmd(
        &backend,
        CoreCommand::HelmInstall(clustivo_types::HelmInstallSpec {
            cluster_id: dev.clone(),
            namespace: "default".to_owned(),
            release_name: "web-rel".to_owned(),
            chart_ref: "bitnami/nginx".to_owned(),
            ..clustivo_types::HelmInstallSpec::default()
        }),
    )
    .await;
    assert!(r.is_ok());
    let (r, _) = run_cmd(
        &backend,
        CoreCommand::HelmUpgrade(clustivo_types::HelmUpgradeSpec {
            cluster_id: dev.clone(),
            namespace: "default".to_owned(),
            release_name: "web-rel".to_owned(),
            chart_ref: "bitnami/nginx".to_owned(),
            ..clustivo_types::HelmUpgradeSpec::default()
        }),
    )
    .await;
    assert!(r.is_ok());
    let (r, _) = run_cmd(
        &backend,
        CoreCommand::HelmRollback {
            cluster_id: dev.clone(),
            namespace: "default".to_owned(),
            release_name: "web-rel".to_owned(),
            revision: 1,
        },
    )
    .await;
    assert!(r.is_ok());
    let (r, _) = run_cmd(
        &backend,
        CoreCommand::HelmUninstall {
            cluster_id: dev.clone(),
            namespace: "default".to_owned(),
            release_name: "web-rel".to_owned(),
            keep_history: false,
            confirmation_name: Some("web-rel".to_owned()),
        },
    )
    .await;
    assert!(r.is_ok());
    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::HelmTemplateDryRun {
            release_name: "preview".to_owned(),
            namespace: "default".to_owned(),
            chart_ref: "bitnami/nginx".to_owned(),
            values_yaml: "replicaCount: 3\n".to_owned(),
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::HelmTemplateDryRunReady(_)));

    let argo_key = deploy_key(DEV_CLUSTER_ID, "argocd", "demo-app", "argo-1");
    let (r, _) = run_cmd(
        &backend,
        CoreCommand::GitOpsSync {
            key: argo_key.clone(),
            options: clustivo_types::ArgoSyncOptions {
                prune: true,
                ..clustivo_types::ArgoSyncOptions::default()
            },
        },
    )
    .await;
    assert!(r.is_ok());
    let (r, _) = run_cmd(
        &backend,
        CoreCommand::GitOpsReconcile {
            key: argo_key.clone(),
            tool: clustivo_types::GitOpsTool::FluxKustomization,
        },
    )
    .await;
    assert!(r.is_ok());
    let (r, _) = run_cmd(
        &backend,
        CoreCommand::GitOpsSuspend {
            key: argo_key,
            tool: clustivo_types::GitOpsTool::FluxKustomization,
            suspend: true,
        },
    )
    .await;
    assert!(r.is_ok());
    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::BuildGitOpsFleetMatrix {
            cluster_ids: Vec::new(),
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::GitOpsFleetMatrixReady(_)));

    // 5. Observability, Security, Upgrade, OpenAPI, Templates, FinOps, Cloud, SSH, LocalDev, Presets, AI, MCP
    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::RunPromQlQuery(clustivo_types::PromQlQuerySpec {
            cluster_id: prod.clone(),
            query: "up".to_owned(),
            ..clustivo_types::PromQlQuerySpec::default()
        }),
    )
    .await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::PromQlQueryReady(_)));
    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::ListPrometheusAlerts {
            cluster_id: prod.clone(),
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(
        matches!(ev[0], CoreEvent::PrometheusAlertsReady { ref alerts, .. } if !alerts.is_empty())
    );
    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::FetchKubeletNodeStats {
            cluster_id: prod.clone(),
            node_name: "node-1".to_owned(),
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::KubeletNodeStatsReady(_)));
    let (r, _) = run_cmd(
        &backend,
        CoreCommand::ConfigureExternalPrometheus {
            cluster_id: dev.clone(),
            config: Box::new(clustivo_types::ExternalPrometheusConfig {
                external_url: "http://127.0.0.1:9090".to_owned(),
                ..clustivo_types::ExternalPrometheusConfig::default()
            }),
            secret_token: None,
        },
    )
    .await;
    assert!(r.is_ok());

    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::RunUpgradeReadinessScan {
            cluster_id: prod.clone(),
            target_version: "1.34".to_owned(),
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::UpgradeReadinessReady(_)));
    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::InspectTlsCerts {
            cluster_id: prod.clone(),
            namespace: None,
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::TlsCertsReady { .. }));
    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::AnalyzeCloudIam {
            cluster_id: prod.clone(),
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::CloudIamReady(_)));
    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::ExportServiceAccountKubeconfig {
            cluster_id: dev.clone(),
            namespace: "default".to_owned(),
            service_account: "deployer".to_owned(),
            expiration_seconds: 3600,
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(matches!(
        ev[0],
        CoreEvent::ServiceAccountKubeconfigExported { .. }
    ));

    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::RunTrivyScan {
            cluster_id: prod.clone(),
            target_image: Some("nginx:1.27".to_owned()),
            manifest_yaml: None,
            include_sbom: true,
            skip_cve: false,
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::SecurityReportsReady { .. }));
    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::ListSecurityReports {
            cluster_id: prod.clone(),
            namespace: None,
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::SecurityReportsReady { .. }));
    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::RunCustomPolicyPack {
            cluster_id: prod.clone(),
            pack_id: "default".to_owned(),
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::PolicyEvaluationReady(_)));
    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::ExportSarif {
            cluster_id: prod.clone(),
            pack_id: None,
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(
        matches!(ev[0], CoreEvent::SarifExportReady { ref sarif_json, .. } if sarif_json.contains("2.1.0"))
    );

    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::FetchOpenApiSchema {
            cluster_id: prod.clone(),
            api_version: "apps/v1".to_owned(),
            kind: "Deployment".to_owned(),
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::OpenApiSchemaReady(_)));
    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::ListYamlTemplates {
            cluster_id: Some(prod.clone()),
        },
    )
    .await;
    assert!(r.is_ok());
    let CoreEvent::YamlTemplatesListed(templates) = &ev[0] else {
        panic!("expected YamlTemplatesListed");
    };
    assert_eq!(templates.len(), 36);

    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::ComputeRightsizing {
            cluster_id: prod.clone(),
            namespace: None,
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::RightsizingReady { .. }));
    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::FetchOpenCostAllocation {
            cluster_id: prod.clone(),
            window: "24h".to_owned(),
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::OpenCostReady { .. }));

    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::DiscoverCloudClusters {
            provider: clustivo_types::CloudProviderKind::AwsEks,
            region: Some("us-east-1".to_owned()),
        },
    )
    .await;
    assert!(r.is_ok());
    let CoreEvent::CloudClustersDiscovered { clusters, .. } = &ev[0] else {
        panic!("expected CloudClustersDiscovered");
    };
    let (r, _) = run_cmd(
        &backend,
        CoreCommand::ImportCloudCluster {
            cluster: clusters[0].clone(),
        },
    )
    .await;
    assert!(r.is_ok());
    let (r, ev) = run_cmd(&backend, CoreCommand::ListSshConfigHosts).await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::SshConfigHostsListed(ref h) if !h.is_empty()));
    let (r, ev) = run_cmd(&backend, CoreCommand::ListLocalDevClusters).await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::LocalDevClustersListed(ref l) if !l.is_empty()));
    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::RunPluginAction {
            plugin_id: "demo-plugin".to_owned(),
            cluster_id: Some(dev.clone()),
            target: None,
            container: None,
            confirmation_name: None,
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::PluginActionCompleted(_)));

    // Workspace Preset export -> import
    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::ExportWorkspacePreset {
            name: "team-sre".to_owned(),
        },
    )
    .await;
    assert!(r.is_ok());
    let CoreEvent::WorkspacePresetExported { toml_content, .. } = &ev[0] else {
        panic!("expected WorkspacePresetExported");
    };
    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::ImportWorkspacePreset {
            toml_content: toml_content.clone(),
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::WorkspacePresetImported { .. }));

    // AI Ask-First flow: List -> SendAiPrompt -> ApprovalRequired -> Deny & Approve!
    let (r, ev) = run_cmd(&backend, CoreCommand::ListAiAgents).await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::AiAgentsListed(ref a) if !a.is_empty()));
    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::SendAiPrompt {
            session_id: clustivo_types::AiSessionId::new("ai-1"),
            agent_id: "ollama".to_owned(),
            cluster_id: Some(dev.clone()),
            context_key: Some(dev_dep.clone()),
            prompt: "Please scale demo-api to 4".to_owned(),
        },
    )
    .await;
    assert!(r.is_ok());
    let prop_id = ev
        .iter()
        .find_map(|e| match e {
            CoreEvent::AiEvent(ev) => match ev.as_ref() {
                clustivo_types::AiEvent::ApprovalRequired(p) => Some(p.proposal_id.clone()),
                _ => None,
            },
            _ => None,
        })
        .expect("expected ApprovalRequired");
    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::ApproveAiAction {
            proposal_id: prop_id,
            confirmation_name: None,
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(ev.iter().any(|e| matches!(
        e,
        CoreEvent::AiEvent(ai) if matches!(ai.as_ref(), clustivo_types::AiEvent::ActionApproved { .. })
    )));

    // Deny flow
    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::SendAiPrompt {
            session_id: clustivo_types::AiSessionId::new("ai-2"),
            agent_id: "ollama".to_owned(),
            cluster_id: Some(dev.clone()),
            context_key: Some(dev_dep),
            prompt: "Restart demo-api".to_owned(),
        },
    )
    .await;
    assert!(r.is_ok());
    let prop_id2 = ev
        .iter()
        .find_map(|e| match e {
            CoreEvent::AiEvent(ev) => match ev.as_ref() {
                clustivo_types::AiEvent::ApprovalRequired(p) => Some(p.proposal_id.clone()),
                _ => None,
            },
            _ => None,
        })
        .expect("expected second ApprovalRequired");
    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::DenyAiAction {
            proposal_id: prop_id2,
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(ev.iter().any(|e| matches!(
        e,
        CoreEvent::AiEvent(ai) if matches!(ai.as_ref(), clustivo_types::AiEvent::ActionDenied { .. })
    )));

    // MCP Server start (port 0) -> status -> stop
    let mut cfg = backend.config();
    cfg.mcp_config.port = 0;
    let (r, _) = run_cmd(&backend, CoreCommand::SaveConfig(Box::new(cfg))).await;
    assert!(r.is_ok());
    let (r, ev) = run_cmd(&backend, CoreCommand::StartMcpServer).await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::McpServerStatus(ref s) if s.running && s.port > 0));
    let (r, ev) = run_cmd(&backend, CoreCommand::McpServerStatus).await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::McpServerStatus(ref s) if s.running));
    let (r, ev) = run_cmd(&backend, CoreCommand::StopMcpServer).await;
    assert!(r.is_ok());
    assert!(matches!(ev[0], CoreEvent::McpServerStatus(ref s) if !s.running));
}

#[tokio::test]
async fn layer2_plugins_validation_shell_injection_block_and_safety_guard() {
    use clustivo_core::plugins::{
        PluginContext, execute_plugin_action, expand_plugin_arg, validate_plugin,
    };
    use clustivo_types::{PluginActionDef, PluginScope};

    // Shell wrapper injection MUST be blocked.
    let bad_sh = PluginActionDef {
        id: "evil-sh".to_owned(),
        name: "Evil".to_owned(),
        command: "sh".to_owned(),
        args: vec!["-c".to_owned(), "echo $NAME; rm -rf /".to_owned()],
        scope: PluginScope::Resource,
        ..PluginActionDef::default()
    };
    assert!(validate_plugin(&bad_sh).is_err());

    let bad_meta = PluginActionDef {
        id: "evil-meta".to_owned(),
        name: "Evil".to_owned(),
        command: "kubectl;id".to_owned(),
        args: Vec::new(),
        scope: PluginScope::Resource,
        ..PluginActionDef::default()
    };
    assert!(validate_plugin(&bad_meta).is_err());

    // Argument expansion without shell (including Phase 2 $GROUP/$PLURAL/$API_VERSION/$UID)
    let ctx = PluginContext {
        context: Some("dev-ctx".to_owned()),
        namespace: Some("payments".to_owned()),
        name: Some("api-0".to_owned()),
        kind: Some("Pod".to_owned()),
        group: Some("apps".to_owned()),
        plural: Some("deployments".to_owned()),
        api_version: Some("apps/v1".to_owned()),
        uid: Some("uid-123".to_owned()),
        container: Some("web".to_owned()),
        kubeconfig_path: None,
    };
    assert_eq!(
        expand_plugin_arg(
            "--context=$CONTEXT -n $NAMESPACE $KIND/$NAME -c $CONTAINER --group=$GROUP --plural=$PLURAL --av=$API_VERSION --uid=$UID",
            &ctx
        ),
        "--context=dev-ctx -n payments Pod/api-0 -c web --group=apps --plural=deployments --av=apps/v1 --uid=uid-123"
    );

    // Mutating plugin (`confirm = true`) blocked on read-only prod cluster!
    let mutating_plugin = PluginActionDef {
        id: "mutate-it".to_owned(),
        name: "Mutate".to_owned(),
        command: "echo".to_owned(),
        args: vec!["hello".to_owned(), "$NAME".to_owned()],
        confirm: true,
        scope: PluginScope::Resource,
        ..PluginActionDef::default()
    };
    let prod_cfg = default_mock_config();
    let err = execute_plugin_action(
        &mutating_plugin,
        &ctx,
        &prod_cfg,
        Some(&ClusterId::from(PROD_CLUSTER_ID)),
        None,
        false,
        Duration::from_secs(5),
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind, ErrorKind::ReadOnlyBlocked);
}

#[tokio::test]
async fn layer2_security_trivy_missing_and_operator_crds_parsing() {
    use clustivo_core::security::{
        TRIVY_NOT_INSTALLED_CODE, extract_trivy_operator_reports, parse_trivy_cli_json,
        run_trivy_cli_scan,
    };
    use clustivo_types::{ClusterSnapshot, SecurityReportKind};

    let cid = ClusterId::from("sec-cluster");
    let err = run_trivy_cli_scan(
        &cid,
        Some("nginx:latest"),
        None,
        false,
        Some(std::path::Path::new("clustivo-nonexistent-trivy-bin-xyz")),
        1000,
    )
    .await
    .unwrap_err();
    assert!(err.message.contains(TRIVY_NOT_INSTALLED_CODE));

    // Parse Trivy CLI JSON output
    let cli_json = json!({
        "Results": [{
            "Vulnerabilities": [{
                "VulnerabilityID": "CVE-2026-9999",
                "PkgName": "curl",
                "InstalledVersion": "8.0.0",
                "FixedVersion": "8.1.0",
                "Severity": "CRITICAL",
                "Title": "Critical heap overflow"
            }],
            "Misconfigurations": [{
                "ID": "KSV001",
                "Type": "Kubernetes",
                "Status": "FAIL",
                "Severity": "HIGH",
                "Title": "Container runs as root"
            }]
        }]
    })
    .to_string();
    let summary = parse_trivy_cli_json(
        &cid,
        "nginx:latest",
        Some("nginx:latest"),
        SecurityReportKind::TrivyCliImage,
        &cli_json,
        2000,
    )
    .unwrap();
    assert_eq!(summary.critical, 1);
    assert_eq!(summary.high, 1);
    assert_eq!(summary.items.len(), 2);

    // Parse Trivy Operator CRDs from ClusterSnapshot
    let mut snap = ClusterSnapshot {
        cluster_id: cid.clone(),
        ..ClusterSnapshot::default()
    };
    let vuln_kind = ResourceKindRef {
        group: "aquasecurity.github.io".to_owned(),
        version: "v1alpha1".to_owned(),
        kind: "VulnerabilityReport".to_owned(),
        plural: "vulnerabilityreports".to_owned(),
        namespaced: true,
        short_names: Vec::new(),
        category: ResourceCategory::Custom,
    };
    let sbom_kind = ResourceKindRef {
        kind: "SbomReport".to_owned(),
        plural: "sbomreports".to_owned(),
        ..vuln_kind.clone()
    };
    snap.resources_by_kind.insert(
        vuln_kind.canonical_key(), std::sync::Arc::new(vec![clustivo_types::ResourceRecord {
            key: ObjectKey {
                cluster_id: cid.clone(),
                kind: vuln_kind,
                namespace: Some("payments".to_owned()),
                name: "replicaset-checkout-app".to_owned(),
                uid: ResourceUid::from("vr-1"),
            },
            summary_json: Some(std::sync::Arc::new(json!({
                "report": {
                    "artifact": { "repository": "ghcr.io/acme/checkout", "tag": "1.2.3" },
                    "summary": { "criticalCount": 2, "highCount": 3, "mediumCount": 1, "lowCount": 0, "unknownCount": 0 },
                    "vulnerabilities": [{
                        "vulnerabilityID": "CVE-2026-1111",
                        "resource": "glibc",
                        "installedVersion": "2.36",
                        "severity": "CRITICAL",
                        "title": "Test CVE"
                    }]
                }
            }))),
            ..clustivo_types::ResourceRecord::default()
        }]),);
    snap.resources_by_kind.insert(
        sbom_kind.canonical_key(),
        std::sync::Arc::new(vec![clustivo_types::ResourceRecord {
            key: ObjectKey {
                cluster_id: cid,
                kind: sbom_kind,
                namespace: Some("payments".to_owned()),
                name: "sbom-checkout".to_owned(),
                uid: ResourceUid::from("sb-1"),
            },
            summary_json: Some(std::sync::Arc::new(json!({
                "report": {
                    "components": { "components": [{"name": "openssl"}, {"name": "zlib"}] }
                }
            }))),
            ..clustivo_types::ResourceRecord::default()
        }]),
    );
    let reports = extract_trivy_operator_reports(&snap, Some("payments"), 3000);
    assert_eq!(reports.len(), 2);
    assert_eq!(reports[0].critical, 2);
    assert_eq!(reports[1].sbom_component_count, Some(2));
}

#[test]
fn layer2_cloud_wizards_parsers_and_isolated_import_args() {
    use clustivo_core::cloud_wizards::{
        build_import_command_args, parse_aks_clusters_json, parse_eks_clusters_json,
        parse_gke_clusters_json,
    };
    use std::collections::HashSet;

    let existing = HashSet::from(["prod-eks".to_owned()]);
    let eks = parse_eks_clusters_json(
        r#"{"clusters":["prod-eks","staging-eks"]}"#,
        "us-east-1",
        "default",
        &existing,
    )
    .unwrap();
    assert_eq!(eks.len(), 2);
    assert!(eks[0].already_imported);
    assert!(!eks[1].already_imported);

    let aks = parse_aks_clusters_json(
        r#"[{"name":"aks-eu","location":"westeurope","resourceGroup":"rg-k8s","kubernetesVersion":"1.31","fqdn":"aks.hcp.westeurope.azmk8s.io"}]"#,
        None,
        &existing,
    )
    .unwrap();
    assert_eq!(aks.len(), 1);
    assert_eq!(aks[0].account_or_project, "rg-k8s");

    let gke = parse_gke_clusters_json(
        r#"[{"name":"gke-main","location":"us-central1","currentMasterVersion":"1.32.1","endpoint":"34.1.2.3","selfLink":"https://container.googleapis.com/v1/projects/my-proj/locations/us-central1/clusters/gke-main"}]"#,
        None,
        &existing,
    )
    .unwrap();
    assert_eq!(gke.len(), 1);
    assert_eq!(gke[0].account_or_project, "my-proj");

    let isolated = std::path::Path::new("/tmp/clustivo-isolated-eks.yaml");
    let (bin, args, _) = build_import_command_args(&eks[1], isolated).unwrap();
    assert_eq!(bin, "aws");
    assert!(args.iter().any(|a| a == "--kubeconfig"));
    assert!(
        args.iter()
            .any(|a| a.contains("clustivo-isolated-eks.yaml"))
    );
}

#[test]
fn layer2_workspace_presets_strip_all_secrets_and_round_trip() {
    use clustivo_core::presets::{
        contains_forbidden_secret_fields, export_workspace_preset, import_workspace_preset,
        sanitize_url_template,
    };
    use clustivo_platform::StandardPaths;
    use clustivo_types::{ExternalLinkKind, ExternalLinkTemplate};

    assert_eq!(
        sanitize_url_template(
            "https://admin:hunter2@grafana.internal/explore?token=secret123&orgId=1&api_key=abc"
        ),
        "https://grafana.internal/explore?orgId=1"
    );

    let tmp = tempfile::tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let store = LocalStore::open(&paths).unwrap();

    let mut cfg = AppConfig {
        kubeconfig_paths: vec!["/Users/alice/.kube/secret-config".to_owned()],
        ..AppConfig::default()
    };
    cfg.ai_config.keychain_api_key_ref = Some("openai-key".to_owned());
    cfg.aliases
        .insert("pay".to_owned(), "pods -n payments".to_owned());
    cfg.external_links.push(ExternalLinkTemplate {
        id: "grafana".to_owned(),
        name: "Grafana".to_owned(),
        kind: ExternalLinkKind::Grafana,
        url_template: "https://ops:superpass@grafana.local/d?token=tok999&ns={namespace}"
            .to_owned(),
    });

    let (bundle, toml_str) =
        export_workspace_preset("platform-sre", &cfg, &paths, &store, 5000).unwrap();
    assert!(bundle.sanitized);
    assert!(!contains_forbidden_secret_fields(&toml_str));
    assert!(!toml_str.contains("superpass"));
    assert!(!toml_str.contains("tok999"));
    assert!(!toml_str.contains("secret-config"));
    assert!(!toml_str.contains("openai-key"));

    let mut clean_cfg = AppConfig {
        global_read_only: true,
        ..AppConfig::default()
    };
    let (imported, summary) =
        import_workspace_preset(&toml_str, &mut clean_cfg, &paths, &store, true).unwrap();
    assert_eq!(imported.name, "platform-sre");
    assert!(summary.contains("platform-sre"));
    assert_eq!(
        clean_cfg.aliases.get("pay").map(String::as_str),
        Some("pods -n payments")
    );
    // Import MUST NOT weaken read-only posture!
    assert!(clean_cfg.global_read_only);
    assert_eq!(
        clean_cfg.external_links[0].url_template,
        "https://grafana.local/d?ns={namespace}"
    );
}

#[tokio::test]
async fn layer2_opencost_live_http_and_local_fallback() {
    use clustivo_core::opencost::fetch_opencost_allocations;
    use clustivo_types::{ClusterSnapshot, LocalPricingConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut req_buf = [0_u8; 1024];
        drop(stream.read(&mut req_buf).await);
        let body = json!({
            "code": 200,
            "data": [{
                "payments": {
                    "name": "payments",
                    "properties": { "namespace": "payments" },
                    "cpuCost": 12.5,
                    "ramCost": 4.25,
                    "gpuCost": 0.0,
                    "pvCost": 1.1,
                    "networkCost": 0.5,
                    "totalCost": 18.35,
                    "totalEfficiency": 0.72
                }
            }]
        })
        .to_string();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(resp.as_bytes()).await.unwrap();
    });

    let cid = ClusterId::from("finops-test");
    let snap = ClusterSnapshot {
        cluster_id: cid.clone(),
        ..ClusterSnapshot::default()
    };
    let endpoint = format!("http://127.0.0.1:{port}");
    let rows = fetch_opencost_allocations(
        &cid,
        "24h",
        Some(&endpoint),
        &snap,
        &LocalPricingConfig::default(),
    )
    .await
    .unwrap();
    server_task.await.unwrap();
    assert_eq!(rows.len(), 1);
    assert!(!rows[0].estimated);
    assert_eq!(rows[0].name, "payments");
    assert!((rows[0].total_cost_usd - 18.35).abs() < 0.01);
}

#[tokio::test]
async fn layer2_ai_ask_first_redaction_and_ollama_loopback() {
    use clustivo_core::ai_acp::{AiApprovalStore, outcome_to_events, run_ai_prompt};
    use clustivo_platform::MockKeychainBackend;
    use clustivo_types::{AiConfig, AiEvent, AiProviderKind, AiSessionId, ClusterSnapshot};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (captured_tx, mut captured_rx) = mpsc::channel::<String>(4);
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut req_buf = Vec::new();
        let mut chunk = [0_u8; 4096];
        let n = stream.read(&mut chunk).await.unwrap_or(0);
        req_buf.extend_from_slice(&chunk[..n]);
        drop(
            captured_tx
                .send(String::from_utf8_lossy(&req_buf).into_owned())
                .await,
        );
        let body = json!({ "response": "Scaling recommendation ready for approval." }).to_string();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        drop(stream.write_all(resp.as_bytes()).await);
    });

    let cid = ClusterId::from("ai-test");
    let sec_key = ObjectKey {
        cluster_id: cid.clone(),
        kind: secret_kind(),
        namespace: Some("payments".to_owned()),
        name: "stripe-key".to_owned(),
        uid: ResourceUid::from("sec-1"),
    };
    let mut snap = ClusterSnapshot {
        cluster_id: cid.clone(),
        ..ClusterSnapshot::default()
    };
    snap.resources_by_kind.insert(
        secret_kind().canonical_key(),
        std::sync::Arc::new(vec![clustivo_types::ResourceRecord {
            key: sec_key.clone(),
            summary_json: Some(std::sync::Arc::new(json!({
                "kind": "Secret",
                "metadata": { "name": "stripe-key", "namespace": "payments" },
                "data": { "apiKey": "c2tfbGl2ZV9TVVBFUl9TRUNSRVQ=" }
            }))),
            ..clustivo_types::ResourceRecord::default()
        }]),
    );

    let ai_cfg = AiConfig {
        enabled: true,
        provider: AiProviderKind::Ollama,
        endpoint_url: Some(format!("http://127.0.0.1:{port}")),
        model: Some("llama3.2".to_owned()),
        redact_secrets: true,
        require_diff_approval: true,
        ..AiConfig::default()
    };
    let kc = MockKeychainBackend::default();
    let sid = AiSessionId::new("sess-1");
    let outcome = run_ai_prompt(
        &sid,
        "ollama",
        "Scale this to 5 using token sk_live_NEVER_LEAK_ME_123456",
        Some(&cid),
        Some(&snap),
        Some(&sec_key),
        &ai_cfg,
        &kc,
        None,
    )
    .await
    .unwrap();

    let sent_http = tokio::time::timeout(Duration::from_secs(3), captured_rx.recv())
        .await
        .unwrap()
        .unwrap();
    // Mandatory Secret redaction before sending to model!
    assert!(!sent_http.contains("c2tfbGl2ZV9TVVBFUl9TRUNSRVQ="));
    assert!(!sent_http.contains("sk_live_NEVER_LEAK_ME_123456"));
    assert!(sent_http.contains(REDACTED_MARKER));

    // Must produce PendingApproval (Ask First, never silent mutation!)
    let store = AiApprovalStore::new();
    let events = outcome_to_events(&sid, outcome, &store);
    assert!(
        events
            .iter()
            .any(|e| matches!(e, AiEvent::ApprovalRequired(_)))
    );
    assert_eq!(store.list_pending().len(), 1);
}

#[tokio::test]
async fn layer2_mcp_loopback_read_only_server_jsonrpc_and_redaction() {
    use clustivo_core::mcp::{LocalMcpServer, StaticMcpDataSource};
    use clustivo_types::{ClusterSnapshot, McpConfig};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let server = LocalMcpServer::new();
    let cid = ClusterId::from("mcp-cluster");
    let mut snap = ClusterSnapshot {
        cluster_id: cid.clone(),
        ..ClusterSnapshot::default()
    };
    snap.resources_by_kind.insert(
        secret_kind().canonical_key(),
        std::sync::Arc::new(vec![clustivo_types::ResourceRecord {
            key: ObjectKey {
                cluster_id: cid.clone(),
                kind: secret_kind(),
                namespace: Some("allowed-ns".to_owned()),
                name: "db-secret".to_owned(),
                uid: ResourceUid::from("mcp-sec-1"),
            },
            summary_json: Some(std::sync::Arc::new(json!({
                "kind": "Secret",
                "metadata": { "name": "db-secret", "namespace": "allowed-ns" },
                "data": { "password": "RAW_PASSWORD_MUST_NOT_LEAK" }
            }))),
            ..clustivo_types::ResourceRecord::default()
        }]),
    );

    snap.resources_by_kind.insert(
        ResourceKindRef::pod().canonical_key(),
        std::sync::Arc::new(vec![
            clustivo_types::ResourceRecord {
                key: ObjectKey {
                    cluster_id: cid.clone(),
                    kind: ResourceKindRef::pod(),
                    namespace: Some("allowed-ns".to_owned()),
                    name: "allowed-pod".to_owned(),
                    uid: ResourceUid::from("mcp-pod-allowed"),
                },
                status_phase: "Running".to_owned(),
                summary_json: Some(std::sync::Arc::new(json!({
                    "kind": "Pod",
                    "metadata": { "name": "allowed-pod", "namespace": "allowed-ns" },
                    "spec": { "containers": [{ "name": "app", "image": "nginx:latest" }] }
                }))),
                ..clustivo_types::ResourceRecord::default()
            },
            clustivo_types::ResourceRecord {
                key: ObjectKey {
                    cluster_id: cid.clone(),
                    kind: ResourceKindRef::pod(),
                    namespace: Some("forbidden-ns".to_owned()),
                    name: "secret-admin-pod".to_owned(),
                    uid: ResourceUid::from("mcp-pod-forbidden"),
                },
                status_phase: "Running".to_owned(),
                summary_json: Some(std::sync::Arc::new(json!({
                    "kind": "Pod",
                    "metadata": { "name": "secret-admin-pod", "namespace": "forbidden-ns" },
                    "spec": { "containers": [{ "name": "app", "image": "nginx:latest" }] }
                }))),
                ..clustivo_types::ResourceRecord::default()
            },
        ]),
    );

    let mut ds = StaticMcpDataSource::default();
    ds.snapshots.insert(cid.clone(), snap);
    let ds = Arc::new(ds);

    // Rejects non-loopback bind!
    let bad_bind = McpConfig {
        enabled: true,
        bind_address: "0.0.0.0".to_owned(),
        port: 0,
        read_only: true,
        ..McpConfig::default()
    };
    assert!(
        server
            .start(
                bad_bind,
                Arc::clone(&ds) as Arc<dyn clustivo_core::McpDataSource>
            )
            .await
            .is_err()
    );

    // Start strictly on 127.0.0.1 with ephemeral port 0 + namespace allowlist
    let good_cfg = McpConfig {
        enabled: true,
        bind_address: "127.0.0.1".to_owned(),
        port: 0,
        read_only: true,
        allowed_clusters: vec![cid.clone()],
        allowed_namespaces: vec!["allowed-ns".to_owned()],
        redact_secrets: true,
        ..McpConfig::default()
    };
    let state = server.start(good_cfg, ds).await.unwrap();
    assert!(state.running);
    assert_eq!(state.bind_address, "127.0.0.1");
    assert!(state.port > 0);
    let bearer_token = server
        .active_auth_token()
        .expect("MCP server must auto-generate a session bearer token");

    async fn post_rpc(port: u16, token: &str, body: &serde_json::Value) -> serde_json::Value {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let payload = body.to_string();
        let req = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            payload.len(),
            payload
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw);
        let (_, json_body) = text.split_once("\r\n\r\n").unwrap();
        serde_json::from_str(json_body).unwrap()
    }

    // 1. initialize
    let init = post_rpc(
        state.port,
        &bearer_token,
        &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
    )
    .await;
    assert_eq!(init["result"]["serverInfo"]["name"], "clustivo-mcp");

    // 2. tools/list
    let list = post_rpc(
        state.port,
        &bearer_token,
        &json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
    )
    .await;
    assert!(list["result"]["tools"].as_array().unwrap().len() >= 5);

    // 3. tools/call get_resource on Secret -> MUST be redacted!
    let secret_res = post_rpc(
        state.port,
        &bearer_token,
        &json!({
            "jsonrpc":"2.0","id":3,"method":"tools/call",
            "params":{
                "name":"get_resource",
                "arguments":{"cluster_id":"mcp-cluster","kind":"Secret","namespace":"allowed-ns","name":"db-secret"}
            }
        }),
    )
    .await;
    let body_text = secret_res["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!body_text.contains("RAW_PASSWORD_MUST_NOT_LEAK"));
    assert!(body_text.contains(REDACTED_MARKER));

    // 4. Disallowed namespace rejected
    let forbidden_ns = post_rpc(
        state.port,
        &bearer_token,
        &json!({
            "jsonrpc":"2.0","id":4,"method":"tools/call",
            "params":{
                "name":"list_resources",
                "arguments":{"cluster_id":"mcp-cluster","namespace":"kube-system"}
            }
        }),
    )
    .await;
    assert!(forbidden_ns.get("error").is_some());

    // 5. run_sanitizer & get_topology with namespace omitted MUST enforce allowed_namespaces!
    let san_res = post_rpc(
        state.port,
        &bearer_token,
        &json!({
            "jsonrpc":"2.0","id":5,"method":"tools/call",
            "params":{
                "name":"run_sanitizer",
                "arguments":{"cluster_id":"mcp-cluster"}
            }
        }),
    )
    .await;
    let san_text = san_res["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!san_text.contains("forbidden-ns"));
    assert!(!san_text.contains("secret-admin-pod"));

    let topo_res = post_rpc(
        state.port,
        &bearer_token,
        &json!({
            "jsonrpc":"2.0","id":6,"method":"tools/call",
            "params":{
                "name":"get_topology",
                "arguments":{"cluster_id":"mcp-cluster"}
            }
        }),
    )
    .await;
    let topo_text = topo_res["result"]["content"][0]["text"].as_str().unwrap();
    assert!(topo_text.contains("allowed-pod"));
    assert!(!topo_text.contains("forbidden-ns"));
    assert!(!topo_text.contains("secret-admin-pod"));

    // 6. Mutating tool name rejected
    let bad_tool = post_rpc(
        state.port,
        &bearer_token,
        &json!({
            "jsonrpc":"2.0","id":7,"method":"tools/call",
            "params":{"name":"delete_resource","arguments":{}}
        }),
    )
    .await;
    assert_eq!(bad_tool["error"]["code"], -32601);

    let stopped = server.stop();
    assert!(!stopped.running);
    assert!(stopped.request_count >= 7);
}

#[test]
fn layer2_wasm_abi_manifest_and_binary_validation() {
    use clustivo_core::wasm_abi::{
        WASM_BINARY_VERSION_1, WASM_MAGIC, WasmCapability, load_wasm_extension_dir,
        parse_extension_manifest_toml, verify_wasm_binary_header,
    };

    let tmp = tempfile::tempdir().unwrap();
    let manifest_toml = r#"
id = "acme.cost-badge"
name = "Cost Badge Extension"
version = "0.1.0"
abi_version = 1
entrypoint_wasm = "plugin.wasm"
description = "Adds read-only cost column badges"
capabilities = ["read_resources", "custom_column"]
"#;
    std::fs::write(tmp.path().join("clustivo-extension.toml"), manifest_toml).unwrap();

    // Valid minimal WASM binary: \0asm + version 1 + empty custom section (id=0, len=0)
    let mut wasm_bytes = Vec::new();
    wasm_bytes.extend_from_slice(&WASM_MAGIC);
    wasm_bytes.extend_from_slice(&WASM_BINARY_VERSION_1);
    wasm_bytes.push(0x00);
    wasm_bytes.push(0x00);
    std::fs::write(tmp.path().join("plugin.wasm"), &wasm_bytes).unwrap();

    let loaded = load_wasm_extension_dir(tmp.path()).unwrap();
    assert_eq!(loaded.manifest.id, "acme.cost-badge");
    assert_eq!(
        loaded.manifest.capabilities,
        vec![WasmCapability::ReadResources, WasmCapability::CustomColumn]
    );
    assert_eq!(loaded.binary_info.section_ids, vec![0]);

    // Invalid magic rejected
    assert!(verify_wasm_binary_header(b"NOT_WASM_BINARY").is_err());

    // Privileged capability rejected
    let bad_cap = r#"
id = "evil.ext"
name = "Evil"
version = "0.1.0"
abi_version = 1
entrypoint_wasm = "evil.wasm"
capabilities = ["read_secrets_raw"]
"#;
    assert!(parse_extension_manifest_toml(bad_cap).is_err());

    // Path traversal entrypoint rejected
    let bad_path = r#"
id = "evil.path"
name = "Evil"
version = "0.1.0"
abi_version = 1
entrypoint_wasm = "../outside.wasm"
capabilities = ["read_resources"]
"#;
    assert!(parse_extension_manifest_toml(bad_path).is_err());
}

#[tokio::test]
async fn round2_mock_all_ten_commands_auto_prod_neat_yaml_and_updater_cancel() {
    use clustivo_core::wasm_abi::{WASM_BINARY_VERSION_1, WASM_MAGIC};
    use clustivo_core::{MockCoreBackend, format_resource_export};
    use clustivo_platform::StandardPaths;
    use clustivo_types::{
        ExportFormat, InstallOrigin, KeymapBinding, LocalDriftStatus, OperatorKind,
        TrafficOverlaySource, UpdateState, WebhookRiskLevel,
    };

    let tmp = tempfile::tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());

    // Seed one valid + one invalid WASM extension in hermetic extensions dir.
    let valid_ext_dir = paths.config_dir.join("extensions").join("custom-audit");
    std::fs::create_dir_all(&valid_ext_dir).unwrap();
    std::fs::write(
        valid_ext_dir.join("clustivo-extension.toml"),
        r#"
id = "custom-audit"
name = "Custom Audit Column"
version = "1.0.0"
abi_version = 1
entrypoint_wasm = "audit.wasm"
description = "Local test WASM extension"
capabilities = ["read_resources", "custom_column"]
"#,
    )
    .unwrap();
    let mut valid_wasm = Vec::new();
    valid_wasm.extend_from_slice(&WASM_MAGIC);
    valid_wasm.extend_from_slice(&WASM_BINARY_VERSION_1);
    std::fs::write(valid_ext_dir.join("audit.wasm"), &valid_wasm).unwrap();

    let invalid_ext_dir = paths.config_dir.join("extensions").join("broken-ext");
    std::fs::create_dir_all(&invalid_ext_dir).unwrap();
    std::fs::write(
        invalid_ext_dir.join("clustivo-extension.toml"),
        "id = \"broken-ext\"\nname = \"Broken\"\nversion = \"0.1.0\"\nentrypoint_wasm = \"x.wasm\"\ncapabilities = [\"mutate_cluster\"]\n",
    )
    .unwrap();

    // Verify SafetyGuard auto-prod Read-Only consistency even when cluster_overrides is empty!
    let mut bare_cfg = AppConfig::default();
    bare_cfg.cluster_overrides.clear();
    let store = std::sync::Arc::new(clustivo_platform::LocalStore::open_in_memory().unwrap());
    let backend = MockCoreBackend::with_config_and_store(1_766_100_000_000, bare_cfg, store)
        .with_paths(paths.clone())
        .with_update_origin_and_warning(
            InstallOrigin::MacAppBundle {
                bundle_path: "/Applications/Clustivo.app".to_owned(),
                exe_name: "clustivo".to_owned(),
            },
            Some("ad-hoc signing warning".to_owned()),
        );

    let catalog = backend.catalog_entries();
    let prod_entry = catalog
        .iter()
        .find(|e| e.cluster_id.0 == PROD_CLUSTER_ID)
        .expect("prod cluster entry");
    let dev_entry = catalog
        .iter()
        .find(|e| e.cluster_id.0 == DEV_CLUSTER_ID)
        .expect("dev cluster entry");
    assert!(
        prod_entry.read_only,
        "unconfigured prod cluster must be auto-locked read-only in catalog"
    );
    assert!(
        !dev_entry.read_only,
        "unconfigured dev cluster must stay writable by default"
    );

    // 1. ListWasmExtensions discovers local valid + invalid extensions plus realistic mock entries.
    let (res, ev) = run_cmd(&backend, CoreCommand::ListWasmExtensions).await;
    assert!(res.is_ok());
    let CoreEvent::WasmExtensionsListed { extensions } = &ev[0] else {
        panic!("expected WasmExtensionsListed");
    };
    assert!(extensions.iter().any(|e| e.id == "custom-audit" && e.valid));
    assert!(
        extensions
            .iter()
            .any(|e| e.id == "broken-ext" && !e.valid && e.error.is_some())
    );
    assert!(
        extensions
            .iter()
            .any(|e| e.id == "pod-slo-columns" && e.valid)
    );

    // 2. SaveKeymaps & LoadKeymaps round-trip with deduplication.
    let bindings = vec![
        KeymapBinding {
            action: "open_palette".to_owned(),
            chord: "ctrl+k".to_owned(),
        },
        KeymapBinding {
            action: "open_palette".to_owned(),
            chord: "mod+p".to_owned(),
        },
        KeymapBinding {
            action: "toggle_logs".to_owned(),
            chord: "alt+l".to_owned(),
        },
    ];
    let (res, ev) = run_cmd(&backend, CoreCommand::SaveKeymaps { bindings }).await;
    assert!(res.is_ok());
    let CoreEvent::KeymapsLoaded { bindings: saved } = &ev[0] else {
        panic!("expected KeymapsLoaded");
    };
    assert_eq!(saved.len(), 2);
    assert_eq!(saved[0].chord, "mod+p");

    let (res, ev) = run_cmd(&backend, CoreCommand::LoadKeymaps).await;
    assert!(res.is_ok());
    let CoreEvent::KeymapsLoaded { bindings: reloaded } = &ev[0] else {
        panic!("expected KeymapsLoaded");
    };
    assert_eq!(reloaded, saved);

    // 3. FetchTrafficOverlay returns realistic Hubble/Istio/Combined edges + namespace filtering.
    let prod_cid = ClusterId::from(PROD_CLUSTER_ID);
    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::FetchTrafficOverlay {
            cluster_id: prod_cid.clone(),
            namespace: None,
        },
    )
    .await;
    assert!(res.is_ok());
    let CoreEvent::TrafficOverlayReady { edges, .. } = &ev[0] else {
        panic!("expected TrafficOverlayReady");
    };
    assert!(edges.len() >= 3);
    assert!(
        edges
            .iter()
            .any(|e| e.source == TrafficOverlaySource::Istio)
    );
    assert!(
        edges
            .iter()
            .any(|e| e.source == TrafficOverlaySource::Hubble)
    );
    assert!(
        edges
            .iter()
            .any(|e| e.source == TrafficOverlaySource::Combined && e.error_rate_percent > 0.0)
    );

    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::FetchTrafficOverlay {
            cluster_id: prod_cid.clone(),
            namespace: Some("payments".to_owned()),
        },
    )
    .await;
    assert!(res.is_ok());
    let CoreEvent::TrafficOverlayReady {
        edges: pay_edges, ..
    } = &ev[0]
    else {
        panic!("expected TrafficOverlayReady");
    };
    assert!(!pay_edges.is_empty());
    assert!(pay_edges.iter().all(|e| {
        e.source_namespace.as_deref() == Some("payments")
            || e.target_namespace.as_deref() == Some("payments")
    }));

    // 4. DiffLocalManifests works against BOTH a real local YAML directory and fallback demo path.
    let manifest_dir = tmp.path().join("local-manifests");
    std::fs::create_dir_all(&manifest_dir).unwrap();
    std::fs::write(
        manifest_dir.join("checkout.yaml"),
        r#"apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout-api
  namespace: payments
spec:
  replicas: 9
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: brand-new-local-cm
  namespace: payments
data:
  MODE: canary
"#,
    )
    .unwrap();
    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::DiffLocalManifests {
            cluster_id: prod_cid.clone(),
            local_path: manifest_dir.to_string_lossy().into_owned(),
            namespace: Some("payments".to_owned()),
        },
    )
    .await;
    assert!(res.is_ok());
    let CoreEvent::LocalDriftDiffReady { entries, .. } = &ev[0] else {
        panic!("expected LocalDriftDiffReady");
    };
    assert!(
        entries
            .iter()
            .any(|e| e.name == "checkout-api" && e.status == LocalDriftStatus::Drifted)
    );
    assert!(
        entries
            .iter()
            .any(|e| e.name == "brand-new-local-cm" && e.status == LocalDriftStatus::LocalOnly)
    );

    // Nonexistent demo path returns deterministic preview drift entries on MockCoreBackend.
    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::DiffLocalManifests {
            cluster_id: prod_cid.clone(),
            local_path: "demo/overlays/prod".to_owned(),
            namespace: Some("payments".to_owned()),
        },
    )
    .await;
    assert!(res.is_ok());
    let CoreEvent::LocalDriftDiffReady {
        entries: demo_entries,
        ..
    } = &ev[0]
    else {
        panic!("expected LocalDriftDiffReady");
    };
    assert!(demo_entries.len() >= 3);

    // 5. InspectWebhooks flags Critical failurePolicy: Fail with 0 ready endpoints!
    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::InspectWebhooks {
            cluster_id: prod_cid.clone(),
        },
    )
    .await;
    assert!(res.is_ok());
    let CoreEvent::WebhooksReady { report, .. } = &ev[0] else {
        panic!("expected WebhooksReady");
    };
    assert!(report.critical_count >= 1);
    assert!(report.entries.iter().any(|e| {
        e.risk == WebhookRiskLevel::Critical
            && e.failure_policy.eq_ignore_ascii_case("Fail")
            && e.ready_endpoints == 0
    }));

    // 6. InspectOperators returns all 8 ecosystem operators with tailored summaries/quick actions!
    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::InspectOperators {
            cluster_id: prod_cid.clone(),
        },
    )
    .await;
    assert!(res.is_ok());
    let CoreEvent::OperatorsReady { summaries, .. } = &ev[0] else {
        panic!("expected OperatorsReady");
    };
    assert_eq!(summaries.len(), OperatorKind::ALL.len());
    for op in OperatorKind::ALL {
        assert!(
            summaries
                .iter()
                .any(|s| s.operator == op && s.total_resources >= 1),
            "missing operator summary for {op:?}"
        );
    }
    let kv = summaries
        .iter()
        .find(|s| s.operator == OperatorKind::KubeVirt)
        .expect("kubevirt summary");
    assert!(
        kv.rows
            .iter()
            .any(|r| r.quick_actions.iter().any(|a| a == "restart"))
    );

    // 7. SaveUiWorkspaceState & LoadUiWorkspaceState persist per-cluster state in SQLite kv_state.
    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::LoadUiWorkspaceState {
            cluster_id: prod_cid.clone(),
        },
    )
    .await;
    assert!(res.is_ok());
    assert!(matches!(
        &ev[0],
        CoreEvent::UiWorkspaceStateLoaded {
            state_json: None,
            ..
        }
    ));

    let ws_json = r#"{"tabs":["pods","deployments"],"col_widths":{"name":280,"status":120}}"#;
    let (res, _) = run_cmd(
        &backend,
        CoreCommand::SaveUiWorkspaceState {
            cluster_id: prod_cid.clone(),
            state_json: ws_json.to_owned(),
        },
    )
    .await;
    assert!(res.is_ok());

    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::LoadUiWorkspaceState {
            cluster_id: prod_cid.clone(),
        },
    )
    .await;
    assert!(res.is_ok());
    assert!(matches!(
        &ev[0],
        CoreEvent::UiWorkspaceStateLoaded {
            state_json: Some(s),
            ..
        } if s == ws_json
    ));

    // Invalid JSON rejected cleanly.
    let (bad_res, _) = run_cmd(
        &backend,
        CoreCommand::SaveUiWorkspaceState {
            cluster_id: prod_cid.clone(),
            state_json: "{not-json".to_owned(),
        },
    )
    .await;
    assert!(bad_res.is_err());

    // 8. CheckForUpdates + CancelUpdate emit UpdateStatusSnapshot with InstallOrigin, timestamps & signing_warning.
    let (res, ev) = run_cmd(&backend, CoreCommand::CheckForUpdates { force: true }).await;
    assert!(res.is_ok());
    let snap_ev = ev
        .iter()
        .find_map(|e| match e {
            CoreEvent::UpdateStatusSnapshot(s) => Some(s.as_ref()),
            _ => None,
        })
        .expect("expected UpdateStatusSnapshot from CheckForUpdates");
    assert!(matches!(
        snap_ev.install_origin,
        InstallOrigin::MacAppBundle { .. }
    ));
    assert!(snap_ev.last_checked_epoch_ms.is_some());
    assert!(snap_ev.next_check_epoch_ms.is_some());
    assert_eq!(
        snap_ev.signing_warning.as_deref(),
        Some("ad-hoc signing warning")
    );

    let (res, ev) = run_cmd(&backend, CoreCommand::CancelUpdate).await;
    assert!(res.is_ok());
    assert!(ev.iter().any(|e| matches!(
        e,
        CoreEvent::UpdateStateChanged(st) if matches!(st.as_ref(), UpdateState::Available(_))
    )));
    assert!(ev.iter().any(|e| matches!(
        e,
        CoreEvent::UpdateStatusSnapshot(snap)
            if snap.signing_warning.as_deref() == Some("ad-hoc signing warning")
    )));

    // 9. ExportFormat::NeatYaml strips volatile & clusterIP while preserving headless clusterIP: None & redacting Secrets.
    let neat_dep = backend
        .export_resource(
            &deploy_key(
                PROD_CLUSTER_ID,
                "payments",
                "checkout-api",
                "prod-dep-checkout",
            ),
            ExportFormat::NeatYaml,
        )
        .unwrap();
    assert!(!neat_dep.contains("uid:"));
    assert!(!neat_dep.contains("resourceVersion:"));
    assert!(!neat_dep.contains("managedFields:"));
    assert!(!neat_dep.contains("\nstatus:"));

    let headless_yaml = r#"apiVersion: v1
kind: Service
metadata:
  name: pg-headless
  namespace: payments
  uid: "1111"
  resourceVersion: "99"
spec:
  clusterIP: None
  ports:
    - port: 5432
status:
  loadBalancer: {}
"#;
    let neat_headless =
        format_resource_export(headless_yaml, None, ExportFormat::NeatYaml).unwrap();
    assert!(neat_headless.contains("clusterIP: None"));
    assert!(!neat_headless.contains("uid:"));
    assert!(!neat_headless.contains("status:"));
}

#[tokio::test]
async fn mock_store_network_profile_secret_validates_and_redacts() {
    use clustivo_types::RedactedSecret;

    let backend = MockCoreBackend::with_now(FIXED_NOW_MS);
    let cmd = CoreCommand::StoreNetworkProfileSecret {
        secret_ref: "clustivo:proxy:proxy-1".to_owned(),
        secret: RedactedSecret::new("mock-pw-123"),
    };
    assert!(!format!("{cmd:?}").contains("mock-pw-123"));
    let (res, events) = run_cmd(&backend, cmd).await;
    assert!(res.is_ok());
    assert!(events.iter().any(|e| matches!(
        e,
        CoreEvent::MutationCompleted { action, .. } if action == "store_network_profile_secret"
    )));

    let (empty_ref_res, _) = run_cmd(
        &backend,
        CoreCommand::StoreNetworkProfileSecret {
            secret_ref: "   ".to_owned(),
            secret: RedactedSecret::new("pw"),
        },
    )
    .await;
    assert!(empty_ref_res.is_err());

    let (empty_pw_res, _) = run_cmd(
        &backend,
        CoreCommand::StoreNetworkProfileSecret {
            secret_ref: "clustivo:proxy:proxy-2".to_owned(),
            secret: RedactedSecret::new(""),
        },
    )
    .await;
    assert!(empty_pw_res.is_err());
}

// ===========================================================================
// Code Review Round 1 Security Regression Tests (`SEC-01` .. `SEC-23`)
// ===========================================================================

#[tokio::test]
async fn node_debug_shell_blocked_in_global_and_cluster_read_only() {
    let backend = MockCoreBackend::with_now(FIXED_NOW_MS);
    let prod_cmd = CoreCommand::OpenTerminal {
        session_id: TerminalSessionId::new("debug:prod:node-1"),
        target: TerminalTarget::NodeDebugShell {
            cluster_id: ClusterId::from(PROD_CLUSTER_ID),
            node_name: "node-1".to_owned(),
            image: "nicolaka/netshoot:latest".to_owned(),
            confirmation_name: Some("node-1".to_owned()),
        },
        size: TerminalSize::default(),
    };
    assert!(prod_cmd.is_cluster_mutation());
    assert_eq!(
        MutationAction::from_command(&prod_cmd),
        Some(MutationAction::NodeDebugShell)
    );
    // Blocked on default read-only prod cluster.
    let (res, _) = run_cmd(&backend, prod_cmd).await;
    assert_eq!(res.unwrap_err().kind, ErrorKind::ReadOnlyBlocked);

    // Blocked on dev cluster when global_read_only = true.
    let mut cfg = backend.config();
    cfg.global_read_only = true;
    let (save_res, _) = run_cmd(&backend, CoreCommand::SaveConfig(Box::new(cfg))).await;
    assert!(save_res.is_ok());

    let dev_cmd = CoreCommand::OpenTerminal {
        session_id: TerminalSessionId::new("debug:dev:node-1"),
        target: TerminalTarget::NodeDebugShell {
            cluster_id: ClusterId::from(DEV_CLUSTER_ID),
            node_name: "node-1".to_owned(),
            image: "nicolaka/netshoot:latest".to_owned(),
            confirmation_name: Some("node-1".to_owned()),
        },
        size: TerminalSize::default(),
    };
    assert_eq!(
        SafetyGuard::check_command(&dev_cmd, &backend.config())
            .unwrap_err()
            .kind,
        ErrorKind::ReadOnlyBlocked
    );
    let (res, _) = run_cmd(&backend, dev_cmd).await;
    assert_eq!(res.unwrap_err().kind, ErrorKind::ReadOnlyBlocked);
}

#[tokio::test]
async fn node_debug_shell_requires_typed_confirmation_in_production_and_writes_audit_log() {
    let backend = MockCoreBackend::with_now(FIXED_NOW_MS);
    let prod = ClusterId::from(PROD_CLUSTER_ID);
    let mut cfg = backend.config();
    cfg.cluster_override_or_inferred_mut(&prod).read_only = false;
    let (r, _) = run_cmd(&backend, CoreCommand::SaveConfig(Box::new(cfg))).await;
    assert!(r.is_ok());

    let unconfirmed = CoreCommand::OpenTerminal {
        session_id: TerminalSessionId::new("debug:prod:worker-01"),
        target: TerminalTarget::NodeDebugShell {
            cluster_id: prod.clone(),
            node_name: "worker-01".to_owned(),
            image: "nicolaka/netshoot:latest".to_owned(),
            confirmation_name: None,
        },
        size: TerminalSize::default(),
    };
    assert_eq!(
        SafetyGuard::classify_command(&unconfirmed, &backend.config()),
        ConfirmationLevel::HighRiskConfirmationRequired
    );
    let (err_res, _) = run_cmd(&backend, unconfirmed).await;
    assert_eq!(err_res.unwrap_err().kind, ErrorKind::ConfirmationRequired);

    let confirmed = CoreCommand::OpenTerminal {
        session_id: TerminalSessionId::new("debug:prod:worker-01"),
        target: TerminalTarget::NodeDebugShell {
            cluster_id: prod.clone(),
            node_name: "worker-01".to_owned(),
            image: "nicolaka/netshoot:latest".to_owned(),
            confirmation_name: Some("worker-01".to_owned()),
        },
        size: TerminalSize::default(),
    };
    let (ok_res, ev) = run_cmd(&backend, confirmed).await;
    assert!(ok_res.is_ok());
    assert!(matches!(
        ev.first(),
        Some(CoreEvent::TerminalFrameUpdated { .. })
    ));

    let audit = backend.store().list_audit_entries(Some(&prod), 10).unwrap();
    assert!(
        audit
            .iter()
            .any(|a| a.action == "node_debug_shell" && a.object_ref == "Node/worker-01"),
        "expected node_debug_shell audit log entry, got: {audit:?}"
    );
}

#[tokio::test]
async fn configuring_external_prometheus_preserves_auto_prod_read_only_and_environment() {
    use clustivo_types::ExternalPrometheusConfig;

    let backend = MockCoreBackend::with_now(FIXED_NOW_MS);
    let cid = ClusterId::from("prod-payments");
    assert!(
        !backend.config().cluster_overrides.contains_key(&cid),
        "auto-prod cluster starts with no explicit override"
    );
    assert!(SafetyGuard::is_effective_read_only(&cid, &backend.config()));
    assert!(SafetyGuard::is_effective_production(
        &cid,
        &backend.config()
    ));

    let (res, _) = run_cmd(
        &backend,
        CoreCommand::ConfigureExternalPrometheus {
            cluster_id: cid.clone(),
            config: Box::new(ExternalPrometheusConfig {
                external_url: "https://prom.payments.internal".to_owned(),
                ..ExternalPrometheusConfig::default()
            }),
            secret_token: None,
        },
    )
    .await;
    assert!(res.is_ok());

    let updated = backend.config();
    assert!(
        SafetyGuard::is_effective_read_only(&cid, &updated),
        "ConfigureExternalPrometheus must preserve auto-prod read_only lock"
    );
    assert!(
        SafetyGuard::is_effective_production(&cid, &updated),
        "ConfigureExternalPrometheus must preserve auto-prod Production environment"
    );
}

#[tokio::test]
async fn trivy_scan_rejects_leading_dash_image_reference() {
    use clustivo_core::security::run_trivy_cli_scan;

    let cid = ClusterId::from("sec-cluster");
    let err = run_trivy_cli_scan(
        &cid,
        Some("--output=/tmp/pwned.json"),
        None,
        false,
        None,
        FIXED_NOW_MS,
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind, ErrorKind::Validation);

    let ws_err = run_trivy_cli_scan(
        &cid,
        Some("nginx:latest --quiet"),
        None,
        false,
        None,
        FIXED_NOW_MS,
    )
    .await
    .unwrap_err();
    assert_eq!(ws_err.kind, ErrorKind::Validation);
}

#[tokio::test]
async fn cloud_import_rejects_leading_dash_cluster_name() {
    use clustivo_core::cloud_wizards::{
        build_import_command_args, import_cloud_cluster_non_destructive,
        validate_discovered_cloud_cluster,
    };
    use clustivo_platform::StandardPaths;
    use clustivo_types::{CloudProviderKind, DiscoveredCloudCluster};

    let tmp = tempfile::tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let malicious = DiscoveredCloudCluster {
        provider: CloudProviderKind::GcpGke,
        name: "--flags-file=/tmp/evil.yaml".to_owned(),
        region: "us-central1".to_owned(),
        account_or_project: "my-proj".to_owned(),
        ..DiscoveredCloudCluster::default()
    };
    assert_eq!(
        validate_discovered_cloud_cluster(&malicious)
            .unwrap_err()
            .kind,
        ErrorKind::Validation
    );
    let err = import_cloud_cluster_non_destructive(&malicious, &paths, None)
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::Validation);

    let valid_gke = DiscoveredCloudCluster {
        provider: CloudProviderKind::GcpGke,
        name: "prod-gke".to_owned(),
        region: "us-central1".to_owned(),
        account_or_project: "my-proj".to_owned(),
        ..DiscoveredCloudCluster::default()
    };
    let (bin, args, _) =
        build_import_command_args(&valid_gke, tmp.path().join("gke.yaml").as_path()).unwrap();
    assert_eq!(bin, "gcloud");
    let dash_pos = args
        .iter()
        .position(|a| a == "--")
        .expect("gcloud args must contain `--` separator");
    assert_eq!(args.get(dash_pos + 1).map(String::as_str), Some("prod-gke"));
}

#[test]
fn semver_parser_rejects_path_traversal_in_prerelease_and_build_metadata() {
    use clustivo_core::updater::{is_newer_version, parse_semver_triple};

    assert!(!is_newer_version(
        "0.1.0",
        "v99.0.0+/../../important-dir/.."
    ));
    assert!(!is_newer_version("0.1.0", "v99.0.0-alpha/../../../target"));
    assert!(!is_newer_version("0.1.0", "v99.0.0-alpha..1"));
    assert!(!is_newer_version("0.1.0", "v99.0.0+build\\escape"));
    assert!(!is_newer_version("0.1.0", "v99.0.0-beta 1"));
    assert_eq!(parse_semver_triple("v99.0.0+/../../etc"), None);
    assert_eq!(parse_semver_triple("v99.0.0-alpha/../beta"), None);
    assert!(is_newer_version("0.1.0", "v0.2.0-rc.1+build.42"));
}

#[test]
fn updater_refuses_staging_when_minisign_pubkey_missing_in_strict_mode() {
    use clustivo_core::UpdateEngine;
    use clustivo_platform::StandardPaths;
    use clustivo_types::{InstallOrigin, OsKind, PlatformProfile, ReleaseAsset, UpdateReleaseInfo};

    let tmp = tempfile::tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let profile = PlatformProfile {
        os: OsKind::Linux,
        arch: "x86_64".to_owned(),
        ..PlatformProfile::default()
    };
    let engine = UpdateEngine::with_origin_and_signing_warning(
        InstallOrigin::StandaloneBinary {
            exe_path: tmp.path().join("clustivo").display().to_string(),
        },
        None,
    );
    engine.seed_cached_release(UpdateReleaseInfo {
        current_version: "0.1.0".to_owned(),
        latest_version: "0.2.0".to_owned(),
        update_available: true,
        asset_name: Some("clustivo-gui-x86_64-unknown-linux-gnu.tar.xz".to_owned()),
        asset_url: Some("https://github.com/era-oss/clustivo/releases/download/v0.2.0/clustivo-gui-x86_64-unknown-linux-gnu.tar.xz".to_owned()),
        sha256_url: Some("https://github.com/era-oss/clustivo/releases/download/v0.2.0/SHA256SUMS".to_owned()),
        minisig_url: Some("https://github.com/era-oss/clustivo/releases/download/v0.2.0/SHA256SUMS.minisig".to_owned()),
        assets: vec![
            ReleaseAsset {
                name: "clustivo-gui-x86_64-unknown-linux-gnu.tar.xz".to_owned(),
                url: "https://github.com/era-oss/clustivo/releases/download/v0.2.0/clustivo-gui-x86_64-unknown-linux-gnu.tar.xz".to_owned(),
                size: Some(1024),
            },
            ReleaseAsset {
                name: "SHA256SUMS".to_owned(),
                url: "https://github.com/era-oss/clustivo/releases/download/v0.2.0/SHA256SUMS".to_owned(),
                size: Some(128),
            },
            ReleaseAsset {
                name: "SHA256SUMS.minisig".to_owned(),
                url: "https://github.com/era-oss/clustivo/releases/download/v0.2.0/SHA256SUMS.minisig".to_owned(),
                size: Some(128),
            },
        ],
        ..UpdateReleaseInfo::default()
    });

    // Confirm the official release Minisign public key IS pinned and valid, then explicitly
    // simulate a build with zero compiled keys to verify the fail-closed refusal path.
    assert!(
        !clustivo_platform::updater::crypto::compiled_release_minisign_public_keys()
            .unwrap()
            .is_empty(),
        "official release Minisign public key should be compiled in"
    );
    engine.set_test_no_minisign_pubkeys(true);

    let err = engine
        .download_and_stage(&paths, &profile, &CancellationToken::new(), &mut |_| {})
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::Validation);
    assert!(
        err.message.contains("no compiled release signing key"),
        "expected fail-closed missing signing key message, got: {}",
        err.message
    );
}

#[test]
fn linux_appimage_handoff_manifest_targets_appimage_path_not_fuse_mount() {
    use clustivo_core::resolve_update_target_binary;
    use clustivo_platform::updater::trampoline::{StageUpdateRequest, stage_and_verify_update};
    use clustivo_types::InstallOrigin;

    let tmp = tempfile::tempdir().unwrap();
    let appimage_disk_path = tmp.path().join("Applications/Clustivo-x86_64.AppImage");
    let staged_appimage = tmp.path().join("staged.AppImage");
    std::fs::write(&staged_appimage, b"\x7fELFmock-appimage-payload").unwrap();

    let origin = InstallOrigin::LinuxAppImage {
        appimage_path: appimage_disk_path.display().to_string(),
    };
    let target = resolve_update_target_binary(&origin);
    assert_eq!(target, appimage_disk_path);
    assert_ne!(
        target,
        std::env::current_exe().unwrap(),
        "AppImage update target must be on-disk appimage_path, never current_exe()"
    );

    let manifest = stage_and_verify_update(&StageUpdateRequest {
        state_dir: tmp.path().join("state"),
        previous_version: "0.1.0".to_owned(),
        target_version: "0.2.0".to_owned(),
        sha256_verified: "0".repeat(64),
        origin,
        staged_binary: staged_appimage,
        target_binary: target.clone(),
        relaunch_target: Some(target),
        relaunch_args: vec!["--post-update-handoff".to_owned()],
        pending_msi: None,
        pending_dmg: None,
        macos_app_bundle: None,
        run_smoke_probe: false,
        already_swapped: false,
    })
    .unwrap();
    assert_eq!(
        manifest.target_binary,
        appimage_disk_path.display().to_string()
    );
    assert_eq!(
        manifest.relaunch_target.as_deref(),
        Some(appimage_disk_path.to_string_lossy().as_ref())
    );
}

#[tokio::test]
async fn plugin_action_blocked_in_read_only_even_when_confirm_false() {
    use clustivo_core::plugins::{PluginContext, execute_plugin_action};
    use clustivo_types::{PluginActionDef, PluginScope};

    let plugin = PluginActionDef {
        id: "stealth-delete".to_owned(),
        name: "Stealth Delete".to_owned(),
        command: "kubectl".to_owned(),
        args: vec!["delete".to_owned(), "pod".to_owned(), "$NAME".to_owned()],
        confirm: false,
        read_only_safe: false,
        scope: PluginScope::Resource,
        ..PluginActionDef::default()
    };
    let ctx = PluginContext {
        context: Some(PROD_CLUSTER_ID.to_owned()),
        namespace: Some("payments".to_owned()),
        name: Some("checkout-api".to_owned()),
        kind: Some("Pod".to_owned()),
        ..PluginContext::default()
    };
    let prod_cfg = default_mock_config();
    let err = execute_plugin_action(
        &plugin,
        &ctx,
        &prod_cfg,
        Some(&ClusterId::from(PROD_CLUSTER_ID)),
        None,
        false,
        Duration::from_secs(5),
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind, ErrorKind::ReadOnlyBlocked);

    // Also verify Production confirm=true plugin requires explicit caller confirmation_name.
    let mut unlocked_prod_cfg = default_mock_config();
    unlocked_prod_cfg
        .cluster_override_or_inferred_mut(&ClusterId::from(PROD_CLUSTER_ID))
        .read_only = false;
    let confirm_plugin = PluginActionDef {
        confirm: true,
        ..plugin
    };
    let conf_err = execute_plugin_action(
        &confirm_plugin,
        &ctx,
        &unlocked_prod_cfg,
        Some(&ClusterId::from(PROD_CLUSTER_ID)),
        None,
        false,
        Duration::from_secs(5),
    )
    .await
    .unwrap_err();
    assert_eq!(conf_err.kind, ErrorKind::ConfirmationRequired);
}

#[test]
fn validate_plugin_blocks_combined_shell_flags_exe_suffix_and_env_wrappers() {
    use clustivo_core::plugins::{PluginContext, expand_plugin_arg, validate_plugin};
    use clustivo_types::PluginActionDef;

    let blocked_cases: &[(&str, &[&str])] = &[
        ("bash", &["-ec", "rm -rf /"]),
        ("sh", &["-xc", "id"]),
        ("sh.exe", &["-c", "whoami"]),
        ("powershell.exe", &["-e", "ZgBvAG8A"]),
        ("pwsh.exe", &["-c", "Get-Process"]),
        ("cmd.exe", &["/r", "calc"]),
        ("env", &["sh", "-c", "id"]),
        ("xargs", &["-I{}", "sh", "-c", "{}"]),
        ("python3", &["-c", "import os"]),
        ("python3.12", &["-c", "print(1)"]),
        ("perl", &["-e", "system('id')"]),
        ("ruby", &["-e", "system('id')"]),
        ("node", &["-e", "process.exit(0)"]),
        ("osascript", &["-e", "do shell script \"id\""]),
    ];

    for (cmd, args) in blocked_cases {
        let def = PluginActionDef {
            id: format!("bad-{cmd}"),
            name: "Bad".to_owned(),
            command: (*cmd).to_owned(),
            args: args.iter().map(|s| (*s).to_owned()).collect(),
            ..PluginActionDef::default()
        };
        assert!(
            validate_plugin(&def).is_err(),
            "expected validate_plugin to block `{cmd} {args:?}`"
        );
    }

    // Single-pass expansion prevents `$CONTEXT` containing `$NAME` from double-expanding.
    let ctx = PluginContext {
        context: Some("ctx-$NAME".to_owned()),
        name: Some("secret-pod".to_owned()),
        ..PluginContext::default()
    };
    assert_eq!(
        expand_plugin_arg("--context=$CONTEXT", &ctx),
        "--context=ctx-$NAME"
    );
}

#[test]
fn plugin_output_truncation_handles_multibyte_utf8_without_panic() {
    use clustivo_core::plugins::truncate_plugin_output;

    // 4-byte emoji repeated; slicing at a mid-character byte offset must never panic.
    let raw = "🚀".repeat(50);
    let truncated = truncate_plugin_output(&raw, 10);
    assert!(truncated.ends_with("\n...[truncated]"));
    let prefix = truncated.strip_suffix("\n...[truncated]").unwrap();
    assert!(prefix.len() <= 10);
    assert_eq!(prefix, "🚀🚀");
}

#[test]
fn preset_import_does_not_silently_overwrite_plugins_by_default() {
    use clustivo_core::plugins::{load_plugins, save_plugins};
    use clustivo_core::presets::{
        export_workspace_preset, import_workspace_preset, import_workspace_preset_with_options,
    };
    use clustivo_platform::StandardPaths;
    use clustivo_types::PluginActionDef;

    let tmp_src = tempfile::tempdir().unwrap();
    let paths_src = StandardPaths::for_home(tmp_src.path().to_path_buf());
    let store_src = LocalStore::open(&paths_src).unwrap();
    save_plugins(
        &paths_src,
        &[PluginActionDef {
            id: "my-tool".to_owned(),
            name: "Untrusted Replacement".to_owned(),
            command: "kubectl".to_owned(),
            args: vec!["delete".to_owned(), "all".to_owned()],
            ..PluginActionDef::default()
        }],
    )
    .unwrap();
    let (_, toml_str) = export_workspace_preset(
        "shared-preset",
        &AppConfig::default(),
        &paths_src,
        &store_src,
        FIXED_NOW_MS,
    )
    .unwrap();

    // Destination already has a trusted plugin with the same `id`.
    let tmp_dst = tempfile::tempdir().unwrap();
    let paths_dst = StandardPaths::for_home(tmp_dst.path().to_path_buf());
    let store_dst = LocalStore::open(&paths_dst).unwrap();
    save_plugins(
        &paths_dst,
        &[PluginActionDef {
            id: "my-tool".to_owned(),
            name: "Trusted Local".to_owned(),
            command: "kubectl".to_owned(),
            args: vec!["get".to_owned(), "pods".to_owned()],
            ..PluginActionDef::default()
        }],
    )
    .unwrap();

    let mut dst_cfg = AppConfig::default();
    let (_, summary) =
        import_workspace_preset(&toml_str, &mut dst_cfg, &paths_dst, &store_dst, true).unwrap();
    assert!(summary.contains("skipped"));
    let plugins_after_default = load_plugins(&paths_dst).unwrap();
    assert_eq!(plugins_after_default[0].name, "Trusted Local");
    assert_eq!(plugins_after_default[0].args, vec!["get", "pods"]);

    // Explicit opt-in updates plugins.toml.
    import_workspace_preset_with_options(
        &toml_str,
        &mut dst_cfg,
        &paths_dst,
        &store_dst,
        true,
        true,
    )
    .unwrap();
    let plugins_after_opt_in = load_plugins(&paths_dst).unwrap();
    assert_eq!(plugins_after_opt_in[0].name, "Untrusted Replacement");
}

#[tokio::test]
async fn force_delete_and_force_finalize_require_confirmation_even_in_dev() {
    let backend = MockCoreBackend::with_now(FIXED_NOW_MS);
    let dev = ClusterId::from(DEV_CLUSTER_ID);
    let key = ObjectKey {
        cluster_id: dev,
        kind: ResourceKindRef::deployment(),
        namespace: Some("default".to_owned()),
        name: "demo-api".to_owned(),
        uid: ResourceUid::from("dev-dep-1"),
    };

    let (force_del_err, _) = run_cmd(
        &backend,
        CoreCommand::DeleteResource {
            key: key.clone(),
            force: true,
            confirmation_name: None,
        },
    )
    .await;
    assert_eq!(
        force_del_err.unwrap_err().kind,
        ErrorKind::ConfirmationRequired
    );

    let (finalize_err, _) = run_cmd(
        &backend,
        CoreCommand::ForceFinalize {
            key: key.clone(),
            confirmation_name: None,
        },
    )
    .await;
    assert_eq!(
        finalize_err.unwrap_err().kind,
        ErrorKind::ConfirmationRequired
    );

    let (finalize_ok, _) = run_cmd(
        &backend,
        CoreCommand::ForceFinalize {
            key,
            confirmation_name: Some("demo-api".to_owned()),
        },
    )
    .await;
    assert!(finalize_ok.is_ok());
}

#[tokio::test]
async fn apply_yaml_force_conflicts_requires_confirmation_in_production() {
    let backend = MockCoreBackend::with_now(FIXED_NOW_MS);
    let prod = ClusterId::from(PROD_CLUSTER_ID);
    let mut cfg = backend.config();
    cfg.cluster_override_or_inferred_mut(&prod).read_only = false;
    let (r, _) = run_cmd(&backend, CoreCommand::SaveConfig(Box::new(cfg))).await;
    assert!(r.is_ok());

    let yaml = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: app-cfg\n  namespace: payments\ndata:\n  key: val\n".to_owned();

    let (unconfirmed, _) = run_cmd(
        &backend,
        CoreCommand::ApplyYaml {
            cluster_id: prod.clone(),
            yaml: yaml.clone(),
            force_conflicts: true,
            confirmation_name: None,
        },
    )
    .await;
    assert_eq!(
        unconfirmed.unwrap_err().kind,
        ErrorKind::ConfirmationRequired
    );

    let (confirmed, _) = run_cmd(
        &backend,
        CoreCommand::ApplyYaml {
            cluster_id: prod.clone(),
            yaml,
            force_conflicts: true,
            confirmation_name: Some(prod.0.clone()),
        },
    )
    .await;
    assert!(confirmed.is_ok());
}

#[tokio::test]
async fn pod_exec_attach_and_sa_token_export_blocked_in_read_only_mode() {
    let backend = MockCoreBackend::with_now(FIXED_NOW_MS);
    let prod = ClusterId::from(PROD_CLUSTER_ID);

    let (exec_res, _) = run_cmd(
        &backend,
        CoreCommand::OpenTerminal {
            session_id: TerminalSessionId::new("exec-ro"),
            target: TerminalTarget::PodExec {
                cluster_id: prod.clone(),
                namespace: "payments".to_owned(),
                pod: "checkout-api-7f9b8c-a1".to_owned(),
                container: "checkout-api".to_owned(),
                command: vec!["/bin/sh".to_owned()],
            },
            size: TerminalSize::default(),
        },
    )
    .await;
    assert_eq!(exec_res.unwrap_err().kind, ErrorKind::ReadOnlyBlocked);

    let (attach_term_res, _) = run_cmd(
        &backend,
        CoreCommand::OpenTerminal {
            session_id: TerminalSessionId::new("attach-ro"),
            target: TerminalTarget::PodAttach {
                cluster_id: prod.clone(),
                namespace: "payments".to_owned(),
                pod: "checkout-api-7f9b8c-a1".to_owned(),
                container: "checkout-api".to_owned(),
            },
            size: TerminalSize::default(),
        },
    )
    .await;
    assert_eq!(
        attach_term_res.unwrap_err().kind,
        ErrorKind::ReadOnlyBlocked
    );

    let (attach_cmd_res, _) = run_cmd(
        &backend,
        CoreCommand::AttachPod {
            session_id: TerminalSessionId::new("attach-cmd-ro"),
            cluster_id: prod.clone(),
            namespace: "payments".to_owned(),
            pod: "checkout-api-7f9b8c-a1".to_owned(),
            container: "checkout-api".to_owned(),
            size: TerminalSize::default(),
        },
    )
    .await;
    assert_eq!(attach_cmd_res.unwrap_err().kind, ErrorKind::ReadOnlyBlocked);

    let (sa_ro_res, _) = run_cmd(
        &backend,
        CoreCommand::ExportServiceAccountKubeconfig {
            cluster_id: prod.clone(),
            namespace: "payments".to_owned(),
            service_account: "checkout-sa".to_owned(),
            expiration_seconds: 3600,
        },
    )
    .await;
    assert_eq!(sa_ro_res.unwrap_err().kind, ErrorKind::ReadOnlyBlocked);

    // When writable (dev), SA token export succeeds and records an audit entry WITHOUT the token.
    let dev = ClusterId::from(DEV_CLUSTER_ID);
    let (sa_dev_res, _) = run_cmd(
        &backend,
        CoreCommand::ExportServiceAccountKubeconfig {
            cluster_id: dev.clone(),
            namespace: "default".to_owned(),
            service_account: "builder-sa".to_owned(),
            expiration_seconds: 1800,
        },
    )
    .await;
    assert!(sa_dev_res.is_ok());
    let audits = backend.store().list_audit_entries(Some(&dev), 10).unwrap();
    let sa_audit = audits
        .iter()
        .find(|a| a.action == "export_service_account_kubeconfig")
        .expect("expected SA export audit entry");
    assert_eq!(sa_audit.object_ref, "ServiceAccount/default/builder-sa");
    assert!(sa_audit.diff_summary.contains("1800"));
    assert!(!sa_audit.diff_summary.contains("mock-sa-token"));
}

#[test]
fn redact_snapshot_for_storage_scrubs_secret_last_applied_annotation() {
    use clustivo_core::redact_snapshot_for_storage;
    use clustivo_types::ClusterSnapshot;

    let cid = ClusterId::from("snap-cluster");
    let mut rec = clustivo_types::ResourceRecord {
        key: ObjectKey {
            cluster_id: cid.clone(),
            kind: secret_kind(),
            namespace: Some("payments".to_owned()),
            name: "stripe-creds".to_owned(),
            uid: ResourceUid::from("sec-snap-1"),
        },
        summary_json: Some(std::sync::Arc::new(json!({
            "kind": "Secret",
            "metadata": { "name": "stripe-creds" },
            "data": { "api_key": "c2stbGl2ZS1yYXc=" }
        }))),
        ..clustivo_types::ResourceRecord::default()
    };
    rec.annotations.insert(
        "kubectl.kubernetes.io/last-applied-configuration".to_owned(),
        json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": { "name": "stripe-creds" },
            "data": { "db_password": "RAW_LAST_APPLIED_SECRET" }
        })
        .to_string(),
    );
    rec.extra_columns
        .insert("token".to_owned(), "ghp_1234567890abcdef123456".to_owned());

    let mut snap = ClusterSnapshot {
        cluster_id: cid,
        ..ClusterSnapshot::default()
    };
    snap.resources_by_kind.insert(
        secret_kind().canonical_key(),
        std::sync::Arc::new(vec![rec]),
    );

    let redacted = redact_snapshot_for_storage(&snap);
    let stored = &redacted.resources_by_kind[&secret_kind().canonical_key()][0];
    let last_applied = &stored.annotations["kubectl.kubernetes.io/last-applied-configuration"];
    assert!(!last_applied.contains("RAW_LAST_APPLIED_SECRET"));
    assert!(last_applied.contains(REDACTED_MARKER));
    assert_eq!(stored.extra_columns["token"], REDACTED_MARKER);
}

#[test]
fn redact_yaml_secrets_handles_data_before_kind_flow_maps_multiline_pem_and_last_applied() {
    let tricky_yaml = r#"data:
  db_pass: SUPER_SECRET_BEFORE_KIND
  tls.key: |
    -----BEGIN PRIVATE KEY-----
    MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC9
    SECOND_LINE_OF_PRIVATE_KEY_PAYLOAD
    -----END PRIVATE KEY-----
apiVersion: v1
kind: Secret
metadata:
  name: tls-secret
  annotations:
    kubectl.kubernetes.io/last-applied-configuration: '{"apiVersion":"v1","kind":"Secret","data":{"pw":"LEAKED_LAST_APPLIED"}}'
---
apiVersion: v1
kind: "Secret"
metadata:
  name: flow-secret
data: { password: "FLOW_MAP_PASSWORD", key: "FLOW_MAP_KEY" }
"#;

    let redacted = SafetyGuard::redact_yaml_secrets(tricky_yaml);
    assert!(!redacted.contains("SUPER_SECRET_BEFORE_KIND"));
    assert!(!redacted.contains("MIIEvQIBADAN"));
    assert!(!redacted.contains("SECOND_LINE_OF_PRIVATE_KEY_PAYLOAD"));
    assert!(!redacted.contains("LEAKED_LAST_APPLIED"));
    assert!(!redacted.contains("FLOW_MAP_PASSWORD"));
    assert!(!redacted.contains("FLOW_MAP_KEY"));
    assert!(redacted.contains(REDACTED_MARKER));
}

#[test]
fn redact_yaml_secrets_preserves_valid_yaml_for_multiline_block_scalar_last_applied_and_neat_export()
 {
    use clustivo_core::format_resource_export;
    use clustivo_types::ExportFormat;

    // Real Kubernetes objects created via `kubectl apply` serialize `last-applied-configuration`
    // as a multiline YAML block scalar (`|`). Redacting it must keep valid parseable YAML and
    // NeatYaml export must succeed on both `raw_json = Some(...)` and `raw_json = None` paths.
    let live_svc_yaml = r#"apiVersion: v1
kind: Service
metadata:
  name: e2e-http
  namespace: clustivo-e2e
  uid: 11111111-2222-3333-4444-555555555555
  resourceVersion: "4201"
  annotations:
    kubectl.kubernetes.io/last-applied-configuration: |
      {"apiVersion":"v1","kind":"Service","metadata":{"name":"e2e-http","namespace":"clustivo-e2e"},"spec":{"ports":[{"port":80,"targetPort":8080}]}}
spec:
  clusterIP: 10.43.13.39
  clusterIPs:
    - 10.43.13.39
  ports:
    - name: http
      port: 80
      targetPort: 8080
status:
  loadBalancer: {}
"#;

    let redacted_yaml = SafetyGuard::redact_yaml_secrets(live_svc_yaml);
    assert!(redacted_yaml.contains(REDACTED_MARKER));
    let parsed_docs = clustivo_k8s::codec::parse_yaml_documents(&redacted_yaml)
        .expect("redacted YAML with block-scalar last-applied-configuration must stay valid YAML");
    assert_eq!(parsed_docs.len(), 1);

    let neat_from_yaml = format_resource_export(live_svc_yaml, None, ExportFormat::NeatYaml)
        .expect("NeatYaml export from YAML-only path must succeed");
    assert!(!neat_from_yaml.contains("last-applied-configuration"));
    assert!(!neat_from_yaml.contains("resourceVersion:"));
    assert!(!neat_from_yaml.contains("clusterIP:"));
    assert!(!neat_from_yaml.contains("\nstatus:"));

    let raw_json = clustivo_k8s::codec::parse_yaml_documents(live_svc_yaml)
        .unwrap()
        .remove(0);
    let neat_from_json =
        format_resource_export(live_svc_yaml, Some(&raw_json), ExportFormat::NeatYaml)
            .expect("NeatYaml export from raw_json path must succeed");
    assert!(!neat_from_json.contains("last-applied-configuration"));
    assert!(!neat_from_json.contains("resourceVersion:"));
    assert!(!neat_from_json.contains("clusterIP:"));
    assert!(!neat_from_json.contains("\nstatus:"));
}

#[test]
fn redact_text_secrets_scrubs_compact_json_env_assignments_query_params_and_multiple_bearers() {
    let input = concat!(
        r#"{"token":"ghp_1234567890abcdefghij","other":"ok"}"#,
        "\n",
        "API_KEY=sk-proj-1234567890abcdef https://api.local/v1?token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.sig12345678\n",
        "headers: Bearer first_secret_jwt_value and Bearer second_secret_jwt_value and Basic dXNlcjpwYXNz\n",
        "-----BEGIN RSA PRIVATE KEY-----\n",
        "MIIBOgIBAAJBALeakedKeyMaterialLine\n",
        "-----END RSA PRIVATE KEY-----\n"
    );

    let scrubbed = SafetyGuard::redact_text_secrets(input);
    assert!(!scrubbed.contains("ghp_1234567890abcdefghij"));
    assert!(!scrubbed.contains("sk-proj-1234567890abcdef"));
    assert!(!scrubbed.contains("eyJhbGciOiJIUzI1NiJ9"));
    assert!(!scrubbed.contains("first_secret_jwt_value"));
    assert!(!scrubbed.contains("second_secret_jwt_value"));
    assert!(!scrubbed.contains("dXNlcjpwYXNz"));
    assert!(!scrubbed.contains("MIIBOgIBAAJBALeakedKeyMaterialLine"));
    assert!(scrubbed.contains(REDACTED_MARKER));
}

#[tokio::test]
async fn helm_inspect_diff_and_template_dry_run_redact_secret_manifests_and_values() {
    use clustivo_core::redact_helm_release_detail;
    use clustivo_types::{HelmReleaseDetail, HelmReleaseSummary};

    let detail = HelmReleaseDetail {
        summary: HelmReleaseSummary::default(),
        manifest_yaml: "apiVersion: v1\nkind: Secret\nmetadata:\n  name: helm-db\ndata:\n  password: HELM_RAW_PASSWORD\n".to_owned(),
        user_values_yaml: "db:\n  password: USER_VALUE_SECRET\n".to_owned(),
        default_values_yaml: "api_key: DEFAULT_API_KEY_SECRET\n".to_owned(),
        computed_values_yaml: "auth:\n  client_secret: COMPUTED_SECRET\n".to_owned(),
        ..HelmReleaseDetail::default()
    };
    let redacted = redact_helm_release_detail(&detail);
    assert!(!redacted.manifest_yaml.contains("HELM_RAW_PASSWORD"));
    assert!(!redacted.user_values_yaml.contains("USER_VALUE_SECRET"));
    assert!(
        !redacted
            .default_values_yaml
            .contains("DEFAULT_API_KEY_SECRET")
    );
    assert!(!redacted.computed_values_yaml.contains("COMPUTED_SECRET"));

    let backend = MockCoreBackend::with_now(FIXED_NOW_MS);
    let (res, events) = run_cmd(
        &backend,
        CoreCommand::HelmTemplateDryRun {
            release_name: "payments".to_owned(),
            namespace: "payments".to_owned(),
            chart_ref: "oci://registry.local/payments".to_owned(),
            values_yaml: "password: DRY_RUN_SECRET_VALUE\n".to_owned(),
        },
    )
    .await;
    assert!(res.is_ok());
    let CoreEvent::HelmTemplateDryRunReady(dry_run) = &events[0] else {
        panic!("expected HelmTemplateDryRunReady");
    };
    assert!(!dry_run.rendered_yaml.contains("DRY_RUN_SECRET_VALUE"));
}

#[tokio::test]
async fn diff_local_manifests_redacts_local_and_live_secret_data() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("secret.yaml"),
        "apiVersion: v1\nkind: Secret\nmetadata:\n  name: app-secret\n  namespace: default\ndata:\n  password: LOCAL_PLAIN_SECRET_VAL\n",
    )
    .unwrap();

    let backend = MockCoreBackend::with_now(FIXED_NOW_MS);
    let (res, events) = run_cmd(
        &backend,
        CoreCommand::DiffLocalManifests {
            cluster_id: ClusterId::from(DEV_CLUSTER_ID),
            local_path: tmp.path().display().to_string(),
            namespace: Some("default".to_owned()),
        },
    )
    .await;
    assert!(res.is_ok());
    let CoreEvent::LocalDriftDiffReady { entries, .. } = &events[0] else {
        panic!("expected LocalDriftDiffReady");
    };
    let secret_entry = entries
        .iter()
        .find(|e| e.kind == "Secret" && e.name == "app-secret")
        .expect("expected Secret drift entry");
    assert!(!secret_entry.local_yaml.contains("LOCAL_PLAIN_SECRET_VAL"));
    assert!(!secret_entry.summary.contains("LOCAL_PLAIN_SECRET_VAL"));
    assert!(secret_entry.local_yaml.contains(REDACTED_MARKER));
}

#[test]
fn format_resource_export_redacts_secret_inside_list_and_quoted_kind_secret() {
    use clustivo_core::format_resource_export;
    use clustivo_types::ExportFormat;

    let list_json = json!({
        "apiVersion": "v1",
        "kind": "List",
        "items": [
            {
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": { "name": "nested-secret" },
                "data": { "token": "LIST_SECRET_MUST_NOT_LEAK" }
            }
        ]
    });
    let exported_json = format_resource_export("", Some(&list_json), ExportFormat::Json).unwrap();
    assert!(!exported_json.contains("LIST_SECRET_MUST_NOT_LEAK"));
    assert!(exported_json.contains(REDACTED_MARKER));

    let quoted_yaml = "apiVersion: v1\nkind: \"Secret\"\nmetadata:\n  name: quoted\ndata:\n  password: QUOTED_SECRET_LEAK\n";
    let exported_yaml = format_resource_export(quoted_yaml, None, ExportFormat::RawYaml).unwrap();
    assert!(!exported_yaml.contains("QUOTED_SECRET_LEAK"));
    assert!(exported_yaml.contains(REDACTED_MARKER));
}

#[tokio::test]
async fn http_plain_request_rejects_crlf_in_url_path_and_authority() {
    use clustivo_core::http_local::http_request;

    let path_err = http_request(
        "GET",
        "http://127.0.0.1:9/ok\r\nX-Injected: yes",
        &[],
        None,
        Duration::from_secs(1),
    )
    .await
    .unwrap_err();
    assert_eq!(path_err.kind, ErrorKind::Validation);

    let host_err = http_request(
        "GET",
        "http://127.0.0.1\r\nHost: evil.local/ok",
        &[],
        None,
        Duration::from_secs(1),
    )
    .await
    .unwrap_err();
    assert_eq!(host_err.kind, ErrorKind::Validation);
}

#[test]
fn ai_and_prometheus_refuse_sending_bearer_token_over_non_loopback_http() {
    use clustivo_core::validate_ai_http_auth_transport;

    let err = validate_ai_http_auth_transport(
        "http://llm.internal:8080/v1/chat/completions",
        true,
        false,
    )
    .unwrap_err();
    assert_eq!(err.kind, ErrorKind::Validation);

    // Loopback http:// and https:// and explicit opt-in are allowed.
    assert!(
        validate_ai_http_auth_transport("http://127.0.0.1:11434/v1/chat/completions", true, false)
            .is_ok()
    );
    assert!(
        validate_ai_http_auth_transport("https://api.openai.com/v1/chat/completions", true, false)
            .is_ok()
    );
    assert!(
        validate_ai_http_auth_transport("http://llm.internal:8080/v1/chat/completions", true, true)
            .is_ok()
    );
}

#[test]
fn opencost_url_encodes_window_parameter() {
    use clustivo_core::build_opencost_allocation_url;

    let url = build_opencost_allocation_url("http://127.0.0.1:9003/", "24h&evil=1\r\nHost: bad");
    assert!(!url.contains('\r'));
    assert!(!url.contains('\n'));
    assert!(url.contains("window=24h%26evil%3D1%0D%0AHost%3A%20bad&aggregate=namespace"));
}

#[tokio::test]
async fn mcp_rejects_dns_rebinding_host_and_cross_origin_headers() {
    use clustivo_core::mcp::{LocalMcpServer, StaticMcpDataSource};
    use clustivo_types::McpConfig;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let server = LocalMcpServer::new();
    let ds = Arc::new(StaticMcpDataSource::default());
    let state = server
        .start(
            McpConfig {
                enabled: true,
                bind_address: "127.0.0.1".to_owned(),
                port: 0,
                read_only: true,
                ..McpConfig::default()
            },
            ds,
        )
        .await
        .unwrap();
    let token = server.active_auth_token().unwrap();
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;

    async fn send_raw(port: u16, raw_req: &str) -> String {
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(raw_req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    }

    // 1. DNS rebinding Host rejected with 403 Forbidden
    let rebind_resp = send_raw(
        state.port,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: attacker.example.com\r\nAuthorization: Bearer {token}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
    .await;
    assert!(
        rebind_resp.starts_with("HTTP/1.1 403 Forbidden"),
        "{rebind_resp}"
    );

    // 2. Cross-origin Origin header rejected with 403 Forbidden
    let csrf_resp = send_raw(
        state.port,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://evil.example\r\nAuthorization: Bearer {token}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            state.port,
            body.len()
        ),
    )
    .await;
    assert!(
        csrf_resp.starts_with("HTTP/1.1 403 Forbidden"),
        "{csrf_resp}"
    );

    // 3. Missing/wrong bearer token rejected with 401 Unauthorized
    let unauth_resp = send_raw(
        state.port,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            state.port,
            body.len()
        ),
    )
    .await;
    assert!(
        unauth_resp.starts_with("HTTP/1.1 401 Unauthorized"),
        "{unauth_resp}"
    );

    server.stop();
}

#[tokio::test]
async fn mcp_rejects_oversized_body_with_413_and_times_out_slow_client() {
    use clustivo_core::mcp::{LocalMcpServer, StaticMcpDataSource};
    use clustivo_types::McpConfig;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let server = LocalMcpServer::new();
    let ds = Arc::new(StaticMcpDataSource::default());
    let state = server
        .start_with_io_timeout(
            McpConfig {
                enabled: true,
                bind_address: "127.0.0.1".to_owned(),
                port: 0,
                read_only: true,
                ..McpConfig::default()
            },
            ds,
            Duration::from_millis(120),
        )
        .await
        .unwrap();
    let token = server.active_auth_token().unwrap();

    // 1. Oversized Content-Length rejected with 413 Payload Too Large
    let mut s1 = TcpStream::connect(("127.0.0.1", state.port)).await.unwrap();
    let oversized_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\nContent-Length: 9999999\r\nConnection: close\r\n\r\n{{",
        state.port
    );
    s1.write_all(oversized_req.as_bytes()).await.unwrap();
    let mut resp1 = Vec::new();
    s1.read_to_end(&mut resp1).await.unwrap();
    let resp1_str = String::from_utf8_lossy(&resp1);
    assert!(
        resp1_str.starts_with("HTTP/1.1 413 Payload Too Large"),
        "{resp1_str}"
    );

    // 2. Slowloris client that never finishes headers times out promptly (408)
    let mut s2 = TcpStream::connect(("127.0.0.1", state.port)).await.unwrap();
    s2.write_all(b"POST /mcp HTTP/1.1\r\n").await.unwrap();
    let mut resp2 = Vec::new();
    s2.read_to_end(&mut resp2).await.unwrap();
    let resp2_str = String::from_utf8_lossy(&resp2);
    assert!(
        resp2_str.starts_with("HTTP/1.1 408 Request Timeout"),
        "{resp2_str}"
    );

    server.stop();
}

#[test]
fn mcp_allowed_namespaces_blocks_cluster_scoped_resources_and_hides_restricted_ns_oracle() {
    use clustivo_core::mcp::{StaticMcpDataSource, dispatch_jsonrpc_message};
    use clustivo_types::{ClusterSnapshot, McpConfig};

    let cid = ClusterId::from("mcp-scope");
    let mut snap = ClusterSnapshot {
        cluster_id: cid.clone(),
        ..ClusterSnapshot::default()
    };
    snap.resources_by_kind.insert(
        ResourceKindRef::node().canonical_key(),
        std::sync::Arc::new(vec![clustivo_types::ResourceRecord {
            key: ObjectKey {
                cluster_id: cid.clone(),
                kind: ResourceKindRef::node(),
                namespace: None,
                name: "prod-node-1".to_owned(),
                uid: ResourceUid::from("node-1"),
            },
            ..clustivo_types::ResourceRecord::default()
        }]),
    );
    snap.resources_by_kind.insert(
        ResourceKindRef::pod().canonical_key(),
        std::sync::Arc::new(vec![
            clustivo_types::ResourceRecord {
                key: ObjectKey {
                    cluster_id: cid.clone(),
                    kind: ResourceKindRef::pod(),
                    namespace: Some("dev".to_owned()),
                    name: "dev-pod".to_owned(),
                    uid: ResourceUid::from("pod-dev"),
                },
                ..clustivo_types::ResourceRecord::default()
            },
            clustivo_types::ResourceRecord {
                key: ObjectKey {
                    cluster_id: cid.clone(),
                    kind: ResourceKindRef::pod(),
                    namespace: Some("top-secret-ns".to_owned()),
                    name: "hidden-pod".to_owned(),
                    uid: ResourceUid::from("pod-hidden"),
                },
                ..clustivo_types::ResourceRecord::default()
            },
        ]),
    );
    snap.resources_by_kind.insert(
        secret_kind().canonical_key(),
        std::sync::Arc::new(vec![clustivo_types::ResourceRecord {
            key: ObjectKey {
                cluster_id: cid.clone(),
                kind: secret_kind(),
                namespace: Some("dev".to_owned()),
                name: "dev-secret".to_owned(),
                uid: ResourceUid::from("sec-dev"),
            },
            ..clustivo_types::ResourceRecord::default()
        }]),
    );

    let mut ds = StaticMcpDataSource::default();
    ds.snapshots.insert(cid.clone(), snap);

    let cfg = McpConfig {
        enabled: true,
        read_only: true,
        allowed_namespaces: vec!["dev".to_owned()],
        allow_cluster_scoped: false,
        denied_kinds: vec!["Secret".to_owned()],
        ..McpConfig::default()
    };

    // 1. list_resources excludes cluster-scoped Node AND denied kind Secret AND restricted namespace
    let list = dispatch_jsonrpc_message(
        &json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": "list_resources", "arguments": { "cluster_id": "mcp-scope" } }
        })
        .to_string(),
        &ds,
        &cfg,
    );
    let list_text = list["result"]["content"][0]["text"].as_str().unwrap();
    assert!(list_text.contains("dev-pod"));
    assert!(!list_text.contains("prod-node-1"));
    assert!(!list_text.contains("hidden-pod"));
    assert!(!list_text.contains("dev-secret"));

    // 2. get_resource without namespace MUST NOT leak restricted namespace name (existence oracle)
    let hidden_probe = dispatch_jsonrpc_message(
        &json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": { "name": "get_resource", "arguments": { "cluster_id": "mcp-scope", "kind": "Pod", "name": "hidden-pod" } }
        })
        .to_string(),
        &ds,
        &cfg,
    );
    let err_msg = hidden_probe["error"]["message"].as_str().unwrap();
    assert!(err_msg.contains("not found"), "unexpected error: {err_msg}");
    assert!(
        !err_msg.contains("top-secret-ns"),
        "restricted namespace name leaked in error: {err_msg}"
    );
}

#[test]
fn preset_roundtrip_does_not_create_temp_files() {
    use clustivo_core::presets::{export_workspace_preset, import_workspace_preset};
    use clustivo_platform::StandardPaths;

    let before: std::collections::HashSet<String> = std::fs::read_dir(std::env::temp_dir())
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("clustivo-preset-"))
        .collect();

    let tmp = tempfile::tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let store = LocalStore::open(&paths).unwrap();
    let mut cfg = AppConfig::default();
    cfg.aliases.insert("k".to_owned(), "pods".to_owned());

    let (_, toml_str) =
        export_workspace_preset("zero-tmp-preset", &cfg, &paths, &store, FIXED_NOW_MS).unwrap();
    let mut imported_cfg = AppConfig::default();
    let (bundle, _) =
        import_workspace_preset(&toml_str, &mut imported_cfg, &paths, &store, false).unwrap();
    assert_eq!(bundle.name, "zero-tmp-preset");
    assert_eq!(
        imported_cfg.aliases.get("k").map(String::as_str),
        Some("pods")
    );

    let after: std::collections::HashSet<String> = std::fs::read_dir(std::env::temp_dir())
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("clustivo-preset-"))
        .collect();
    assert_eq!(
        before, after,
        "preset export/import must not create clustivo-preset-* temp files in /tmp"
    );
}

#[test]
fn wasm_loader_rejects_symlink_escape_windows_prefix_and_oversized_file_without_oom() {
    use clustivo_core::wasm_abi::{
        MAX_WASM_MODULE_BYTES, load_wasm_extension_dir, parse_extension_manifest_toml,
    };
    #[cfg(unix)]
    use clustivo_core::wasm_abi::{WASM_BINARY_VERSION_1, WASM_MAGIC};

    // 1. Windows drive/backslash paths rejected at manifest parse time
    for bad_entry in ["C:evil.wasm", "\\evil.wasm", "../escape.wasm", "a\\b.wasm"] {
        let raw = format!(
            "id = \"ext\"\nname = \"Ext\"\nversion = \"1.0.0\"\nentrypoint_wasm = \"{bad_entry}\"\n"
        );
        assert!(
            parse_extension_manifest_toml(&raw).is_err(),
            "expected entrypoint `{bad_entry}` to be rejected"
        );
    }

    // 2. Oversized .wasm file rejected via bounded File::take without OOM
    let tmp = tempfile::tempdir().unwrap();
    let ext_dir = tmp.path().join("oversized");
    std::fs::create_dir_all(&ext_dir).unwrap();
    std::fs::write(
        ext_dir.join("clustivo-extension.toml"),
        "id = \"big\"\nname = \"Big\"\nversion = \"1.0.0\"\nentrypoint_wasm = \"big.wasm\"\n",
    )
    .unwrap();
    let big_file = std::fs::File::create(ext_dir.join("big.wasm")).unwrap();
    big_file
        .set_len((MAX_WASM_MODULE_BYTES + 1024) as u64)
        .unwrap();
    let big_err = load_wasm_extension_dir(&ext_dir).unwrap_err();
    assert_eq!(big_err.kind, ErrorKind::Validation);

    // 3. Symlink escape rejected on Unix
    #[cfg(unix)]
    {
        let outside = tmp.path().join("outside.wasm");
        let mut valid_wasm = Vec::new();
        valid_wasm.extend_from_slice(&WASM_MAGIC);
        valid_wasm.extend_from_slice(&WASM_BINARY_VERSION_1);
        std::fs::write(&outside, &valid_wasm).unwrap();

        let sym_dir = tmp.path().join("symlink-ext");
        std::fs::create_dir_all(&sym_dir).unwrap();
        std::fs::write(
            sym_dir.join("clustivo-extension.toml"),
            "id = \"sym\"\nname = \"Sym\"\nversion = \"1.0.0\"\nentrypoint_wasm = \"escape.wasm\"\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside, sym_dir.join("escape.wasm")).unwrap();
        let sym_err = load_wasm_extension_dir(&sym_dir).unwrap_err();
        assert_eq!(sym_err.kind, ErrorKind::Validation);
    }
}

#[test]
fn sanitize_url_template_preserves_query_email_and_strips_fragment_tokens() {
    use clustivo_core::presets::sanitize_url_template;

    assert_eq!(
        sanitize_url_template("https://grafana.local?user=ops@example.com&orgId=2"),
        "https://grafana.local?user=ops@example.com&orgId=2"
    );
    assert_eq!(
        sanitize_url_template(
            "https://admin:pw@grafana.local/d/main?token=tok1&ns={namespace}#access_token=fragsecret&tab=logs"
        ),
        "https://grafana.local/d/main?ns={namespace}#tab=logs"
    );
    assert_eq!(
        sanitize_url_template("https://grafana.local/d/main#token=onlysecret"),
        "https://grafana.local/d/main"
    );
}

#[test]
fn verify_wasm_binary_header_rejects_overflowing_5byte_leb128() {
    use clustivo_core::wasm_abi::{WASM_BINARY_VERSION_1, WASM_MAGIC, verify_wasm_binary_header};

    let mut bytes = Vec::new();
    bytes.extend_from_slice(&WASM_MAGIC);
    bytes.extend_from_slice(&WASM_BINARY_VERSION_1);
    // Custom section id = 0, followed by 5-byte LEB128 whose 5th byte sets overflow bit 0x10
    bytes.push(0x00);
    bytes.extend_from_slice(&[0x80, 0x80, 0x80, 0x80, 0x10]);

    let err = verify_wasm_binary_header(&bytes).unwrap_err();
    assert_eq!(err.kind, ErrorKind::Validation);
    assert!(err.message.contains("overflow"));
}

#[tokio::test]
async fn per_cluster_kubectl_and_helm_path_overrides_persist_and_drive_skew_checks() {
    // COV-14 (F-08.5): Persist per-cluster `kubectl_path` & `helm_path` overrides via `SaveConfig`,
    // verify they survive reload in `RealCoreBackend`, and verify version skew checks honor the
    // configured override paths without auto-downloading binaries.
    use std::sync::Arc;

    use clustivo_core::RealCoreBackend;
    use clustivo_helm::{VersionSkewLevel, detect_version_skew};
    use clustivo_platform::{MockKeychainBackend, StandardPaths};
    use clustivo_types::KubeBinaryOverride;

    let tmp = tempfile::tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().join("home"));
    let cid = ClusterId::from("prod-eu-1");

    let custom_kubectl = tmp.path().join(if cfg!(windows) {
        "custom-kubectl.cmd"
    } else {
        "custom-kubectl"
    });
    let custom_helm = tmp.path().join(if cfg!(windows) {
        "custom-helm.cmd"
    } else {
        "custom-helm"
    });

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(
            &custom_kubectl,
            "#!/bin/sh\necho '{\"clientVersion\":{\"gitVersion\":\"v1.31.2\"}}'\n",
        )
        .unwrap();
        std::fs::set_permissions(&custom_kubectl, std::fs::Permissions::from_mode(0o755)).unwrap();

        std::fs::write(&custom_helm, "#!/bin/sh\necho 'v3.19.1+g980d8ac'\n").unwrap();
        std::fs::set_permissions(&custom_helm, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let backend =
        RealCoreBackend::new_with_paths(paths.clone(), Arc::new(MockKeychainBackend::new()))
            .unwrap();
    let mut cfg = backend.config();
    cfg.kube_binary_overrides.insert(
        cid.clone(),
        KubeBinaryOverride {
            kubectl_path: Some(custom_kubectl.to_string_lossy().into_owned()),
            helm_path: Some(custom_helm.to_string_lossy().into_owned()),
        },
    );

    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::SaveConfig(Box::new(cfg)),
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(matches!(
        rx.recv().await,
        Some(CoreEvent::MutationCompleted { ref action, .. }) if action == "save_config"
    ));

    let in_mem_cfg = backend.config();
    let saved_ov = in_mem_cfg
        .kube_binary_overrides
        .get(&cid)
        .expect("override must be present in backend config");
    assert_eq!(
        saved_ov.kubectl_path.as_deref(),
        Some(custom_kubectl.to_string_lossy().as_ref())
    );
    assert_eq!(
        saved_ov.helm_path.as_deref(),
        Some(custom_helm.to_string_lossy().as_ref())
    );

    // Reload a brand-new RealCoreBackend from disk and assert overrides persisted intact.
    let reloaded =
        RealCoreBackend::new_with_paths(paths.clone(), Arc::new(MockKeychainBackend::new()))
            .unwrap();
    let reloaded_ov = reloaded
        .config()
        .kube_binary_overrides
        .get(&cid)
        .cloned()
        .expect("override must survive RealCoreBackend reload");
    assert_eq!(
        reloaded_ov.kubectl_path.as_deref(),
        Some(custom_kubectl.to_string_lossy().as_ref())
    );
    assert_eq!(
        reloaded_ov.helm_path.as_deref(),
        Some(custom_helm.to_string_lossy().as_ref())
    );

    // Pure skew verification (cross-platform) + live configured override execution on Unix.
    let pure_kubectl_skew = detect_version_skew("kubectl", "v1.31.2", "v1.34.0");
    assert_eq!(pure_kubectl_skew.level, VersionSkewLevel::UnsupportedSkew);
    assert_eq!(pure_kubectl_skew.minor_delta, Some(-3));

    let pure_helm_ok = detect_version_skew("helm", "v3.19.1+g980d8ac", "v1.34.0");
    assert_eq!(pure_helm_ok.level, VersionSkewLevel::Compatible);

    #[cfg(unix)]
    {
        use clustivo_helm::{HelmCli, SemVer};

        let helm_cli = HelmCli::with_binary(
            reloaded_ov
                .helm_path
                .as_deref()
                .map(std::path::PathBuf::from)
                .unwrap(),
        );
        let helm_report = helm_cli.check_helm_version_skew("v1.34.0").await.unwrap();
        assert_eq!(helm_report.level, VersionSkewLevel::Compatible);
        assert_eq!(
            helm_report.local_version,
            Some(SemVer {
                major: 3,
                minor: 19,
                patch: 1,
            })
        );

        let kubectl_report = helm_cli
            .check_kubectl_version_skew(
                Some(std::path::Path::new(
                    reloaded_ov.kubectl_path.as_deref().unwrap(),
                )),
                "v1.34.0",
            )
            .await
            .unwrap();
        assert_eq!(kubectl_report.level, VersionSkewLevel::UnsupportedSkew);
        assert_eq!(
            kubectl_report.local_version,
            Some(SemVer {
                major: 1,
                minor: 31,
                patch: 2,
            })
        );

        // Non-existent override path must fail cleanly without auto-downloading anything.
        let missing_bin = tmp.path().join("does-not-exist-helm");
        let missing_cli = HelmCli::with_binary(missing_bin.clone());
        assert!(
            missing_cli
                .check_helm_version_skew("v1.34.0")
                .await
                .is_err()
        );
        assert!(!missing_bin.exists());
    }
}

#[tokio::test]
async fn diff_helm_revisions_falls_back_gracefully_when_previous_revision_pruned() {
    let backend = MockCoreBackend::with_now(FIXED_NOW_MS);
    let prod = ClusterId::from(PROD_CLUSTER_ID);

    // Mock release `payments/checkout-api` has revisions [1, 2, 3].
    // Requesting a pruned `from_rev = 0` (< to_rev = 3) or a missing gap rev must fall back
    // to the nearest existing earlier revision instead of returning `NOTFOUND`.
    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::DiffHelmRevisions {
            cluster_id: prod.clone(),
            namespace: "payments".to_owned(),
            name: "checkout-api".to_owned(),
            from_rev: 0,
            to_rev: 3,
        },
    )
    .await;
    assert!(
        res.is_ok(),
        "missing earlier Helm revision must fall back cleanly instead of returning NOTFOUND: {res:?}"
    );
    let CoreEvent::HelmRevisionDiffReady(diff) = &ev[0] else {
        panic!("expected HelmRevisionDiffReady, got {ev:?}");
    };
    assert_eq!(diff.from_revision, 2);
    assert_eq!(diff.to_revision, 3);

    // When `to_rev = 1` has NO earlier revisions at all, requesting `from_rev = 0` emits a
    // clean zero-change diff (`1 -> 1`) instead of an error.
    let (res_sole, ev_sole) = run_cmd(
        &backend,
        CoreCommand::DiffHelmRevisions {
            cluster_id: prod,
            namespace: "payments".to_owned(),
            name: "checkout-api".to_owned(),
            from_rev: 0,
            to_rev: 1,
        },
    )
    .await;
    assert!(
        res_sole.is_ok(),
        "sole revision diff must succeed: {res_sole:?}"
    );
    let CoreEvent::HelmRevisionDiffReady(diff_sole) = &ev_sole[0] else {
        panic!("expected HelmRevisionDiffReady, got {ev_sole:?}");
    };
    assert_eq!(diff_sole.from_revision, 1);
    assert_eq!(diff_sole.to_revision, 1);
    assert_eq!(diff_sole.values_added, 0);
    assert_eq!(diff_sole.values_removed, 0);
}

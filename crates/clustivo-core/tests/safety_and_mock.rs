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

    // ForceFinalize removes demo-api.
    let (res, _) = run_cmd(
        &backend,
        CoreCommand::ForceFinalize {
            key: demo_dep,
            confirmation_name: None,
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
            left: deploy_key(STAGING_CLUSTER_ID, "payments", "checkout-api", "stg-dep-co"),
            right: deploy_key(
                PROD_CLUSTER_ID,
                "payments",
                "checkout-api",
                "prod-dep-checkout",
            ),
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
                CoreCommand::StartLogStream(LogStreamSpec {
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
                }),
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

    // Terminal open -> input -> resize -> exit.
    let sid = TerminalSessionId::new("term-1");
    let (_, ev) = run_cmd(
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
        .rows
        .iter()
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

#[tokio::test]
async fn mock_backend_all_round_1_commands_and_sqlite_v2_persistence() {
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
            config: clustivo_types::ExternalPrometheusConfig {
                external_url: "http://127.0.0.1:9090".to_owned(),
                ..clustivo_types::ExternalPrometheusConfig::default()
            },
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
            CoreEvent::AiEvent(clustivo_types::AiEvent::ApprovalRequired(p)) => {
                Some(p.proposal_id.clone())
            }
            _ => None,
        })
        .expect("expected ApprovalRequired");
    let (r, ev) = run_cmd(
        &backend,
        CoreCommand::ApproveAiAction {
            proposal_id: prop_id,
        },
    )
    .await;
    assert!(r.is_ok());
    assert!(ev.iter().any(|e| matches!(
        e,
        CoreEvent::AiEvent(clustivo_types::AiEvent::ActionApproved { .. })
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
            CoreEvent::AiEvent(clustivo_types::AiEvent::ApprovalRequired(p)) => {
                Some(p.proposal_id.clone())
            }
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
        CoreEvent::AiEvent(clustivo_types::AiEvent::ActionDenied { .. })
    )));

    // MCP Server start (port 0) -> status -> stop
    let mut cfg = backend.config();
    cfg.mcp_config.port = 0;
    let (r, _) = run_cmd(&backend, CoreCommand::SaveConfig(cfg)).await;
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

    // Argument expansion without shell
    let ctx = PluginContext {
        context: Some("dev-ctx".to_owned()),
        namespace: Some("payments".to_owned()),
        name: Some("api-0".to_owned()),
        kind: Some("Pod".to_owned()),
        container: Some("web".to_owned()),
        kubeconfig_path: None,
    };
    assert_eq!(
        expand_plugin_arg(
            "--context=$CONTEXT -n $NAMESPACE $KIND/$NAME -c $CONTAINER",
            &ctx
        ),
        "--context=dev-ctx -n payments Pod/api-0 -c web"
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
        vuln_kind.canonical_key(),
        vec![clustivo_types::ResourceRecord {
            key: ObjectKey {
                cluster_id: cid.clone(),
                kind: vuln_kind,
                namespace: Some("payments".to_owned()),
                name: "replicaset-checkout-app".to_owned(),
                uid: ResourceUid::from("vr-1"),
            },
            summary_json: Some(json!({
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
            })),
            ..clustivo_types::ResourceRecord::default()
        }],
    );
    snap.resources_by_kind.insert(
        sbom_kind.canonical_key(),
        vec![clustivo_types::ResourceRecord {
            key: ObjectKey {
                cluster_id: cid,
                kind: sbom_kind,
                namespace: Some("payments".to_owned()),
                name: "sbom-checkout".to_owned(),
                uid: ResourceUid::from("sb-1"),
            },
            summary_json: Some(json!({
                "report": {
                    "components": { "components": [{"name": "openssl"}, {"name": "zlib"}] }
                }
            })),
            ..clustivo_types::ResourceRecord::default()
        }],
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
    let (bin, args, _) = build_import_command_args(&eks[1], isolated);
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
        vec![clustivo_types::ResourceRecord {
            key: sec_key.clone(),
            summary_json: Some(json!({
                "kind": "Secret",
                "metadata": { "name": "stripe-key", "namespace": "payments" },
                "data": { "apiKey": "c2tfbGl2ZV9TVVBFUl9TRUNSRVQ=" }
            })),
            ..clustivo_types::ResourceRecord::default()
        }],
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
        vec![clustivo_types::ResourceRecord {
            key: ObjectKey {
                cluster_id: cid.clone(),
                kind: secret_kind(),
                namespace: Some("allowed-ns".to_owned()),
                name: "db-secret".to_owned(),
                uid: ResourceUid::from("mcp-sec-1"),
            },
            summary_json: Some(json!({
                "kind": "Secret",
                "metadata": { "name": "db-secret", "namespace": "allowed-ns" },
                "data": { "password": "RAW_PASSWORD_MUST_NOT_LEAK" }
            })),
            ..clustivo_types::ResourceRecord::default()
        }],
    );

    snap.resources_by_kind.insert(
        ResourceKindRef::pod().canonical_key(),
        vec![
            clustivo_types::ResourceRecord {
                key: ObjectKey {
                    cluster_id: cid.clone(),
                    kind: ResourceKindRef::pod(),
                    namespace: Some("allowed-ns".to_owned()),
                    name: "allowed-pod".to_owned(),
                    uid: ResourceUid::from("mcp-pod-allowed"),
                },
                status_phase: "Running".to_owned(),
                summary_json: Some(json!({
                    "kind": "Pod",
                    "metadata": { "name": "allowed-pod", "namespace": "allowed-ns" },
                    "spec": { "containers": [{ "name": "app", "image": "nginx:latest" }] }
                })),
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
                summary_json: Some(json!({
                    "kind": "Pod",
                    "metadata": { "name": "secret-admin-pod", "namespace": "forbidden-ns" },
                    "spec": { "containers": [{ "name": "app", "image": "nginx:latest" }] }
                })),
                ..clustivo_types::ResourceRecord::default()
            },
        ],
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

    async fn post_rpc(port: u16, body: &serde_json::Value) -> serde_json::Value {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let payload = body.to_string();
        let req = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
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
        &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
    )
    .await;
    assert_eq!(init["result"]["serverInfo"]["name"], "clustivo-mcp");

    // 2. tools/list
    let list = post_rpc(
        state.port,
        &json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
    )
    .await;
    assert!(list["result"]["tools"].as_array().unwrap().len() >= 5);

    // 3. tools/call get_resource on Secret -> MUST be redacted!
    let secret_res = post_rpc(
        state.port,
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

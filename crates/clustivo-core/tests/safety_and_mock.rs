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

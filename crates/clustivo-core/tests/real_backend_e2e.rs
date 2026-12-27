#![cfg(feature = "test-support")]
#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use clustivo_core::mock_seed::b64_encode;
use clustivo_core::{CoreBackend, RealCoreBackend, SafetyGuard};
use clustivo_k8s::DrainOptions;
use clustivo_k8s::fakekube::{FakeKubeServer, FakeRbacMode};
use clustivo_platform::{
    MockKeychainBackend, StandardPaths, load_config_or_default, save_config_atomic,
};
use clustivo_types::{
    AppConfig, ClusterConnectionState, ClusterEnvironment, ClusterId, ClusterUserSettings,
    CoreCommand, CoreEvent, ErrorKind, LogStreamId, LogStreamSpec, LogTarget, ObjectKey,
    ResourceCategory, ResourceKindRef, ResourceUid, TopologyLayoutKind,
};
use serde_json::json;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Minimal RFC 1952 gzip encoder using uncompressed DEFLATE stored blocks (type 00).
/// Keeps E2E tests hermetic without adding `flate2` to `clustivo-core/Cargo.toml`.
fn gzip_stored(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 32);
    // Gzip header: ID1, ID2, CM=deflate, FLG=0, MTIME=0, XFL=0, OS=unknown(255)
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xff]);

    let chunks: Vec<&[u8]> = if data.is_empty() {
        vec![&[]]
    } else {
        data.chunks(65_535).collect()
    };
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_final = idx + 1 == chunks.len();
        out.push(u8::from(is_final));
        let len = u16::try_from(chunk.len()).unwrap();
        let nlen = !len;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&nlen.to_le_bytes());
        out.extend_from_slice(chunk);
    }

    // CRC32 (IEEE 802.3)
    let mut crc: u32 = 0xffff_ffff;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    crc = !crc;
    out.extend_from_slice(&crc.to_le_bytes());
    let isize_val = u32::try_from(data.len() & 0xffff_ffff).unwrap();
    out.extend_from_slice(&isize_val.to_le_bytes());
    out
}

fn build_helm_secret_object(
    ns: &str,
    release: &str,
    rev: u32,
    replicas: u32,
    tag: &str,
) -> serde_json::Value {
    let payload = json!({
        "name": release,
        "namespace": ns,
        "version": rev,
        "info": {
            "status": if rev == 2 { "deployed" } else { "superseded" },
            "description": format!("revision {rev}"),
            "first_deployed": "2026-01-01T00:00:00Z",
            "last_deployed": format!("2026-01-0{rev}T12:00:00Z"),
            "notes": "installed ok"
        },
        "chart": {
            "metadata": {
                "name": release,
                "version": format!("1.{rev}.0"),
                "appVersion": tag
            },
            "values": {
                "replicaCount": 1,
                "image": { "tag": "v1.0.0" }
            }
        },
        "config": {
            "replicaCount": replicas,
            "image": { "tag": tag }
        },
        "manifest": format!(
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {release}\nspec:\n  replicas: {replicas}\n  image: demo:{tag}\n"
        )
    });
    let gz = gzip_stored(payload.to_string().as_bytes());
    let inner_b64 = b64_encode(&gz);
    let outer_b64 = b64_encode(inner_b64.as_bytes());

    json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "type": "helm.sh/release.v1",
        "metadata": {
            "name": format!("sh.helm.release.v1.{release}.v{rev}"),
            "namespace": ns,
            "labels": {
                "owner": "helm",
                "name": release
            }
        },
        "data": {
            "release": outer_b64
        }
    })
}

async fn setup_backend_with_fakekube(
    context_name: &str,
    read_only: bool,
    env: ClusterEnvironment,
) -> (
    tempfile::TempDir,
    FakeKubeServer,
    Arc<RealCoreBackend>,
    ClusterId,
) {
    let tmp = tempfile::tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let server = FakeKubeServer::start().await.unwrap();
    let kc_path = tmp.path().join("kubeconfig.yaml");
    server.write_kubeconfig(&kc_path, context_name).unwrap();

    let mut cfg = AppConfig {
        kubeconfig_paths: vec![kc_path.to_string_lossy().into_owned()],
        ..AppConfig::default()
    };
    save_config_atomic(&paths, &cfg).unwrap();

    let backend = Arc::new(
        RealCoreBackend::new_with_paths(paths.clone(), Arc::new(MockKeychainBackend::default()))
            .unwrap(),
    );

    // Reload catalog and resolve the real stable ClusterId generated from (kubeconfig_path, context_name).
    let (tx, mut rx) = mpsc::channel(32);
    backend
        .execute(CoreCommand::ReloadKubeconfigs, tx, CancellationToken::new())
        .await
        .unwrap();
    let Some(CoreEvent::CatalogUpdated(entries)) = rx.recv().await else {
        panic!("expected CatalogUpdated");
    };
    assert_eq!(entries.len(), 1);
    let cluster_id = entries[0].cluster_id.clone();

    // Persist cluster override (read-only / environment).
    cfg.cluster_overrides.insert(
        cluster_id.clone(),
        ClusterUserSettings {
            environment: env,
            read_only,
            ..ClusterUserSettings::default()
        },
    );
    let (tx_cfg, _rx_cfg) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::SaveConfig(Box::new(cfg)),
            tx_cfg,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let reloaded = load_config_or_default(&paths).unwrap();
    assert_eq!(reloaded.is_cluster_read_only(&cluster_id), read_only);

    // Connect cluster!
    let (tx_conn, mut rx_conn) = mpsc::channel(32);
    backend
        .execute(
            CoreCommand::ConnectCluster {
                cluster_id: cluster_id.clone(),
            },
            tx_conn,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let mut connected = false;
    while let Ok(ev) = rx_conn.try_recv() {
        if matches!(
            ev,
            CoreEvent::ClusterStateChanged {
                state: ClusterConnectionState::Connected,
                ..
            }
        ) {
            connected = true;
        }
    }
    assert!(connected, "expected ClusterStateChanged(Connected)");

    (tmp, server, backend, cluster_id)
}

#[tokio::test]
async fn real_backend_e2e_watch_inspect_secret_logs_analysis_helm() {
    let (_tmp, server, backend, cid) =
        setup_backend_with_fakekube("fakekube-e2e", false, ClusterEnvironment::Development).await;

    // Seed Helm v3 release revisions (v1 & v2) and pod logs into fakekube.
    server.upsert_object(
        "/api/v1/secrets",
        build_helm_secret_object("default", "demo-app", 1, 2, "v1.1.0"),
    );
    server.upsert_object(
        "/api/v1/secrets",
        build_helm_secret_object("default", "demo-app", 2, 4, "v1.2.0"),
    );
    server.set_pod_logs(
        "default",
        "web-0",
        "nginx",
        false,
        vec![
            r#"2026-01-01T00:00:01Z {"level":"info","msg":"listening on :8080"}"#.to_owned(),
            "2026-01-01T00:00:02Z WARN cache miss on startup".to_owned(),
        ],
    );

    // 1. Live reflector watch for Pods + Deployments (verifies initial snapshot + live upsert!).
    let watch_cancel = CancellationToken::new();
    let (ev_tx, mut ev_rx) = mpsc::channel(64);
    let backend_w = Arc::clone(&backend);
    let cid_w = cid.clone();
    let cancel_w = watch_cancel.clone();
    let watch_task = tokio::spawn(async move {
        backend_w
            .execute(
                CoreCommand::WatchResourceKind {
                    cluster_ids: vec![cid_w],
                    kind: ResourceKindRef::pod(),
                    namespace: Some("default".to_owned()),
                    namespaces: Vec::new(),
                },
                ev_tx,
                cancel_w,
            )
            .await
    });

    let first_batch = tokio::time::timeout(Duration::from_secs(3), ev_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let CoreEvent::ResourceBatch {
        is_reset, upserts, ..
    } = first_batch
    else {
        panic!("expected initial ResourceBatch for pods");
    };
    assert!(is_reset);
    assert!(!upserts.is_empty());

    // Push a live Pod into fakekube and confirm the reflector emits a delta upsert!
    server.upsert_object(
        "/api/v1/pods",
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "live-added-pod",
                "namespace": "default",
                "labels": { "app": "web" }
            },
            "spec": {
                "containers": [{ "name": "app", "image": "nginx:1.27" }]
            },
            "status": { "phase": "Running" }
        }),
    );

    let mut saw_live = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(CoreEvent::ResourceBatch { upserts, .. })) =
            tokio::time::timeout(Duration::from_millis(500), ev_rx.recv()).await
            && upserts.iter().any(|r| r.key.name == "live-added-pod")
        {
            saw_live = true;
            break;
        }
    }
    assert!(saw_live, "reflector watch should emit live-added-pod delta");
    watch_cancel.cancel();
    drop(watch_task.await);

    // Also snapshot Deployments so XRay / Topology / Sanitizer / DerivedPodHealth have them.
    let dep_cancel = CancellationToken::new();
    let (dep_tx, mut dep_rx) = mpsc::channel(32);
    let backend_d = Arc::clone(&backend);
    let cid_d = cid.clone();
    let cancel_d = dep_cancel.clone();
    let dep_task = tokio::spawn(async move {
        backend_d
            .execute(
                CoreCommand::WatchResourceKind {
                    cluster_ids: vec![cid_d],
                    kind: ResourceKindRef::deployment(),
                    namespace: Some("default".to_owned()),
                    namespaces: Vec::new(),
                },
                dep_tx,
                cancel_d,
            )
            .await
    });
    let _ = tokio::time::timeout(Duration::from_secs(3), dep_rx.recv())
        .await
        .unwrap();
    dep_cancel.cancel();
    drop(dep_task.await);

    // 2. FetchResourceFull on Secret is REDACTED; RevealSecret decodes real base64 keys!
    let sec_key = ObjectKey {
        cluster_id: cid.clone(),
        kind: ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "Secret".to_owned(),
            plural: "secrets".to_owned(),
            namespaced: true,
            short_names: vec!["sec".to_owned()],
            category: ResourceCategory::Config,
        },
        namespace: Some("default".to_owned()),
        name: "app-secret".to_owned(),
        uid: ResourceUid::from("uid-secret"),
    };
    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::FetchResourceFull {
                key: sec_key.clone(),
                strip_managed_fields: true,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let CoreEvent::ResourceFullLoaded { yaml, .. } = rx.recv().await.unwrap() else {
        panic!("expected ResourceFullLoaded");
    };
    assert!(yaml.contains("[REDACTED]"));

    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::RevealSecret {
                key: sec_key.clone(),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let CoreEvent::SecretRevealed { decoded_keys, .. } = rx.recv().await.unwrap() else {
        panic!("expected SecretRevealed");
    };
    assert!(!decoded_keys.is_empty());

    // 3. Stream logs into both CoreEvent AND clustivo-terminal::LogEngine ring buffer!
    let stream_id = LogStreamId::new("e2e-log-stream");
    let (tx, mut rx) = mpsc::channel(16);
    backend
        .execute(
            CoreCommand::StartLogStream(Box::new(LogStreamSpec {
                stream_id: stream_id.clone(),
                cluster_id: cid.clone(),
                namespace: "default".to_owned(),
                target: LogTarget::Pod {
                    name: "web-0".to_owned(),
                    container: Some("nginx".to_owned()),
                },
                follow: false,
                previous: false,
                timestamps: true,
                tail_lines: Some(50),
                since_seconds: None,
                max_concurrent_streams: 4,
                include_init_containers: false,
                watch_rollout: true,
                additional_namespaces: Vec::new(),
                additional_cluster_ids: Vec::new(),
            })),
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let mut received_lines = 0;
    while let Ok(CoreEvent::LogChunkReceived(chunk)) = rx.try_recv() {
        received_lines += chunk.lines.len();
    }
    assert_eq!(received_lines, 2);
    assert!(!backend.logs().search(&stream_id, "listening").is_empty());

    // 4. Pure-Rust Helm v3 decode + revision diff (rev 1 vs rev 2)!
    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::ListHelmReleases {
                cluster_id: cid.clone(),
                namespace: Some("default".to_owned()),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let CoreEvent::HelmReleasesUpdated { releases, .. } = rx.recv().await.unwrap() else {
        panic!("expected HelmReleasesUpdated");
    };
    assert_eq!(releases.len(), 1);
    assert_eq!(releases[0].name, "demo-app");
    assert_eq!(releases[0].revision, 2);

    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::DiffHelmRevisions {
                cluster_id: cid.clone(),
                namespace: "default".to_owned(),
                name: "demo-app".to_owned(),
                from_rev: 1,
                to_rev: 2,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let CoreEvent::HelmRevisionDiffReady(diff) = rx.recv().await.unwrap() else {
        panic!("expected HelmRevisionDiffReady");
    };
    assert!(diff.values_added > 0 && diff.manifest_added > 0);

    // 5. clustivo-analysis engines over live cached snapshot!
    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::RunSanitizer {
                cluster_id: cid.clone(),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let CoreEvent::SanitizerCompleted(report) = rx.recv().await.unwrap() else {
        panic!("expected SanitizerCompleted");
    };
    assert!(report.score <= 100);

    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::BuildTopology {
                cluster_id: cid.clone(),
                namespace: Some("default".to_owned()),
                layout: TopologyLayoutKind::Architecture,
                hidden_kinds: Vec::new(),
                ego_center: None,
                ego_hops: 1,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let CoreEvent::TopologyReady(graph) = rx.recv().await.unwrap() else {
        panic!("expected TopologyReady");
    };
    assert!(!graph.nodes.is_empty());

    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::BuildXRayTree {
                cluster_id: cid.clone(),
                namespace: Some("default".to_owned()),
                root: None,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(matches!(
        rx.recv().await.unwrap(),
        CoreEvent::XRayTreeReady { .. }
    ));

    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::ComputeCapacityMatrix {
                cluster_ids: vec![cid.clone()],
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(matches!(
        rx.recv().await.unwrap(),
        CoreEvent::CapacityMatrixReady { .. }
    ));

    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::ComputeReachability {
                cluster_id: cid.clone(),
                namespace: "default".to_owned(),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(matches!(
        rx.recv().await.unwrap(),
        CoreEvent::ReachabilityReady(_)
    ));

    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::BuildRbacSubjectTree {
                cluster_id: cid.clone(),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(matches!(
        rx.recv().await.unwrap(),
        CoreEvent::RbacSubjectTreeReady(_)
    ));

    // Direct node topology & timeline helpers
    let _nt = backend.build_node_topology(&cid);
    let _tl = backend.build_change_timeline(&cid, Some("default"));

    // 6. RBAC (1-SSAR shortcut), Control Plane, Metrics!
    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::EvaluateRbac {
                cluster_id: cid.clone(),
                namespace: None,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let CoreEvent::RbacPermissionsUpdated { summary, .. } = rx.recv().await.unwrap() else {
        panic!("expected RbacPermissionsUpdated");
    };
    assert!(summary.is_cluster_admin);
    assert_eq!(server.ssar_call_count(), 1);

    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::ProbeControlPlane {
                cluster_id: cid.clone(),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let CoreEvent::ControlPlaneUpdated { health, .. } = rx.recv().await.unwrap() else {
        panic!("expected ControlPlaneUpdated");
    };
    assert!(health.livez_ok && health.readyz_ok);

    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::PollMetrics {
                cluster_id: cid.clone(),
                namespace: Some("default".to_owned()),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(matches!(
        rx.recv().await.unwrap(),
        CoreEvent::MetricsUpdated { .. }
    ));

    // 7. GitOps parse & reconcile patch helper
    let argo_obj = json!({
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "Application",
        "metadata": { "name": "payments", "namespace": "argocd" },
        "spec": { "source": { "repoURL": "https://example.com/repo.git", "targetRevision": "main" } },
        "status": { "sync": { "status": "Synced" }, "health": { "status": "Healthy" } }
    });
    let app = backend.parse_gitops(&cid, &argo_obj).unwrap();
    assert_eq!(app.name, "payments");
    assert!(
        backend
            .build_gitops_reconcile_patch(&cid, "payments", true, false)
            .is_ok()
    );

    // 8. Secret patch + redaction check in audit log
    let mut updates = BTreeMap::new();
    updates.insert("API_TOKEN".to_owned(), "super-secret-value".to_owned());
    let _ = backend
        .patch_secret_data(&sec_key, &updates, &[])
        .await
        .unwrap();
    let audits = backend.list_audit_entries(Some(&cid), 10).unwrap();
    assert!(audits.iter().any(|a| a.action == "secret_edit"));
    assert!(
        audits
            .iter()
            .all(|a| !a.diff_summary.contains("super-secret-value"))
    );
}

#[tokio::test]
async fn real_backend_safety_guard_blocks_ro_and_requires_prod_confirmation() {
    let (_tmp, server, backend, cid) =
        setup_backend_with_fakekube("prod-ro", true, ClusterEnvironment::Production).await;

    let web_dep = ObjectKey {
        cluster_id: cid.clone(),
        kind: ResourceKindRef::deployment(),
        namespace: Some("default".to_owned()),
        name: "web".to_owned(),
        uid: ResourceUid::from("uid-web"),
    };

    // Dry-run is allowed even when Read-Only is enabled!
    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::DryRunApplyYaml {
                cluster_id: cid.clone(),
                yaml: "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: dry-cm\n  namespace: default\ndata:\n  a: b\n".to_owned(),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let CoreEvent::DryRunResult { ok, .. } = rx.recv().await.unwrap() else {
        panic!("expected DryRunResult");
    };
    assert!(ok);

    // Mutations are strictly blocked by Read-Only lock!
    let (tx, _rx) = mpsc::channel(8);
    let err = backend
        .execute(
            CoreCommand::ScaleWorkload {
                key: web_dep.clone(),
                replicas: 5,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::ReadOnlyBlocked);
    assert_eq!(
        backend
            .cordon_node(&cid, "worker-1")
            .await
            .unwrap_err()
            .kind,
        ErrorKind::ReadOnlyBlocked
    );

    // Unlock per-cluster RO -> Prod typed confirmation still blocks unconfirmed Delete!
    let mut cfg = backend.config();
    cfg.cluster_overrides.get_mut(&cid).unwrap().read_only = false;
    let (tx, _rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::SaveConfig(Box::new(cfg)),
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();

    let (tx, _rx) = mpsc::channel(8);
    let err = backend
        .execute(
            CoreCommand::DeleteResource {
                key: web_dep.clone(),
                force: false,
                confirmation_name: None,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::ConfirmationRequired);

    // Scale works now and records SQLite audit!
    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::ScaleWorkload {
                key: web_dep.clone(),
                replicas: 3,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(matches!(
        rx.recv().await.unwrap(),
        CoreEvent::MutationCompleted { .. }
    ));

    // Cordon / Drain (with PDB protection) / Uncordon!
    server.mark_pdb_protected("default", "web-0");
    backend.cordon_node(&cid, "worker-1").await.unwrap();
    let drain_report = backend
        .drain_node(&cid, "worker-1", &DrainOptions::default(), Some("worker-1"))
        .await
        .unwrap();
    assert!(drain_report.cordoned);
    assert!(
        drain_report
            .pdb_blocked_pods
            .iter()
            .any(|p| p.contains("web-0"))
    );
    backend.uncordon_node(&cid, "worker-1").await.unwrap();

    // Confirmed delete on Production succeeds and audits!
    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::DeleteResource {
                key: web_dep,
                force: false,
                confirmation_name: Some("web".to_owned()),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(matches!(
        rx.recv().await.unwrap(),
        CoreEvent::MutationCompleted { .. }
    ));

    let audits = backend.list_audit_entries(Some(&cid), 20).unwrap();
    assert!(audits.len() >= 4);

    // SignInNeeded propagation on HTTP 401!
    server.set_rbac_mode(FakeRbacMode::Restricted {
        can_list_namespaces: false,
        can_read_secrets: false,
        can_exec_pods: false,
        can_port_forward: false,
        can_mutate_workloads: false,
    });
    server.set_force_unauthorized(true);
    let (tx, _rx) = mpsc::channel(8);
    let err = backend
        .execute(
            CoreCommand::ConnectCluster {
                cluster_id: cid.clone(),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::SignInNeeded);
    assert_eq!(SafetyGuard::redact_secret_value("x"), "[REDACTED]");
}

#[tokio::test]
async fn real_backend_e2e_round1_auto_prod_watcher_mutations_sqlite_v2_and_mcp() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    // 1. Auto-detect Production context into per-cluster RO on ReloadKubeconfigs!
    let prod_tmp = tempfile::tempdir().unwrap();
    let prod_paths = StandardPaths::for_home(prod_tmp.path().to_path_buf());
    let prod_server = FakeKubeServer::start().await.unwrap();
    let prod_kc = prod_tmp.path().join("prod-kubeconfig.yaml");
    prod_server
        .write_kubeconfig(&prod_kc, "acme-prod-us-east")
        .unwrap();
    let prod_cfg = AppConfig {
        kubeconfig_paths: vec![prod_kc.to_string_lossy().into_owned()],
        ..AppConfig::default()
    };
    save_config_atomic(&prod_paths, &prod_cfg).unwrap();
    let prod_backend =
        RealCoreBackend::new_with_paths(prod_paths, Arc::new(MockKeychainBackend::default()))
            .unwrap();

    let (watch_tx, mut watch_rx) = mpsc::channel(32);
    prod_backend
        .execute(
            CoreCommand::ReloadKubeconfigs,
            watch_tx.clone(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let Some(CoreEvent::CatalogUpdated(entries)) = watch_rx.recv().await else {
        panic!("expected initial CatalogUpdated");
    };
    assert_eq!(entries.len(), 1);
    assert!(
        entries[0].read_only,
        "prod context should auto-default to read_only=true"
    );
    let prod_cid = entries[0].cluster_id.clone();
    assert!(SafetyGuard::is_effective_production(
        &prod_cid,
        &prod_backend.config()
    ));
    let blocked = prod_backend
        .execute(
            CoreCommand::CordonNode {
                cluster_id: prod_cid,
                node_name: "worker-1".to_owned(),
            },
            watch_tx.clone(),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(blocked.kind, ErrorKind::ReadOnlyBlocked);

    // 2. Live KubeconfigWatcher emits CatalogUpdated automatically when kubeconfig file changes!
    prod_backend.start_kubeconfig_watcher(watch_tx.clone());
    let updated_kc = std::fs::read_to_string(&prod_kc)
        .unwrap()
        .replace("acme-prod-us-east", "acme-prod-us-east-v2");
    std::fs::write(&prod_kc, updated_kc).unwrap();
    let live_reload = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match watch_rx.recv().await {
                Some(CoreEvent::CatalogUpdated(ref list))
                    if list
                        .iter()
                        .any(|e| e.context_name == "acme-prod-us-east-v2") =>
                {
                    break true;
                }
                Some(_) => continue,
                None => break false,
            }
        }
    })
    .await
    .unwrap_or(false);
    assert!(
        live_reload,
        "expected live KubeconfigWatcher CatalogUpdated"
    );

    // 3. Full Round 1 commands against writable FakeKubeServer!
    let (_tmp, server, backend, cid) =
        setup_backend_with_fakekube("fakekube-r1-dev", false, ClusterEnvironment::Development)
            .await;

    // Seed a CronJob + Secret so mutations & analysis exercise real fakekube objects
    server.upsert_object(
        "/apis/batch/v1/cronjobs",
        json!({
            "apiVersion": "batch/v1",
            "kind": "CronJob",
            "metadata": { "name": "nightly-sync", "namespace": "default", "uid": "cj-uid-1" },
            "spec": {
                "schedule": "0 2 * * *",
                "suspend": false,
                "jobTemplate": {
                    "spec": {
                        "template": {
                            "spec": {
                                "restartPolicy": "OnFailure",
                                "containers": [{ "name": "sync", "image": "busybox:1.36" }]
                            }
                        }
                    }
                }
            }
        }),
    );

    // Start a quick watch to populate snapshot cache for analysis, snapshots, JSONPath & MCP
    let w_cancel = CancellationToken::new();
    let (w_tx, mut w_rx) = mpsc::channel(64);
    let b_clone = Arc::clone(&backend);
    let c_clone = cid.clone();
    let wc_clone = w_cancel.clone();
    let w_task = tokio::spawn(async move {
        drop(
            b_clone
                .execute(
                    CoreCommand::WatchResourceKind {
                        cluster_ids: vec![c_clone],
                        kind: ResourceKindRef::pod(),
                        namespace: Some("default".to_owned()),
                        namespaces: Vec::new(),
                    },
                    w_tx,
                    wc_clone,
                )
                .await,
        );
    });
    drop(tokio::time::timeout(Duration::from_secs(5), w_rx.recv()).await);
    w_cancel.cancel();
    drop(w_task.await);

    let dep_key = ObjectKey {
        cluster_id: cid.clone(),
        kind: ResourceKindRef::deployment(),
        namespace: Some("default".to_owned()),
        name: "web".to_owned(),
        uid: ResourceUid::from("web-uid"),
    };
    let cj_key = ObjectKey {
        cluster_id: cid.clone(),
        kind: ResourceKindRef {
            group: "batch".to_owned(),
            version: "v1".to_owned(),
            kind: "CronJob".to_owned(),
            plural: "cronjobs".to_owned(),
            namespaced: true,
            short_names: vec!["cj".to_owned()],
            category: ResourceCategory::Workloads,
        },
        namespace: Some("default".to_owned()),
        name: "nightly-sync".to_owned(),
        uid: ResourceUid::from("cj-uid-1"),
    };
    let sec_key = ObjectKey {
        cluster_id: cid.clone(),
        kind: ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "Secret".to_owned(),
            plural: "secrets".to_owned(),
            namespaced: true,
            short_names: vec!["sec".to_owned()],
            category: ResourceCategory::Config,
        },
        namespace: Some("default".to_owned()),
        name: "app-secret".to_owned(),
        uid: ResourceUid::from("sec-uid"),
    };

    // RolloutPause, RolloutResume, TriggerCronJob, SuspendJobOrCronJob, PatchSecretData, Node Ops
    for cmd in [
        CoreCommand::RolloutPause {
            key: dep_key.clone(),
        },
        CoreCommand::RolloutResume {
            key: dep_key.clone(),
        },
        CoreCommand::TriggerCronJob {
            key: cj_key.clone(),
        },
        CoreCommand::SuspendJobOrCronJob {
            key: cj_key,
            suspend: true,
        },
        CoreCommand::CordonNode {
            cluster_id: cid.clone(),
            node_name: "worker-1".to_owned(),
        },
        CoreCommand::DrainNode {
            cluster_id: cid.clone(),
            node_name: "worker-1".to_owned(),
            options: DrainOptions {
                dry_run: true,
                ..DrainOptions::default()
            },
            confirmation_name: None,
        },
        CoreCommand::UncordonNode {
            cluster_id: cid.clone(),
            node_name: "worker-1".to_owned(),
        },
        CoreCommand::PatchNodeTaintsLabels {
            cluster_id: cid.clone(),
            node_name: "worker-1".to_owned(),
            patch: clustivo_types::NodeTaintLabelPatch {
                add_labels: BTreeMap::from([("env".to_owned(), "dev".to_owned())]),
                ..clustivo_types::NodeTaintLabelPatch::default()
            },
        },
        CoreCommand::PatchSecretData {
            key: sec_key,
            entries: vec![clustivo_types::SecretPatchEntry {
                key: "api_key".to_owned(),
                value_utf8: Some("LIVE_SECRET_DO_NOT_AUDIT".to_owned()),
                value_base64: None,
                delete: false,
            }],
        },
    ] {
        let (tx, _rx) = mpsc::channel(16);
        backend
            .execute(cmd, tx, CancellationToken::new())
            .await
            .unwrap();
    }

    // Verify SQLite audit history loaded via CoreCommand and redacted!
    let (tx, mut rx) = mpsc::channel(16);
    backend
        .execute(
            CoreCommand::LoadAuditHistory {
                cluster_id: Some(cid.clone()),
                limit: 50,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let Some(CoreEvent::AuditHistoryReady { entries: audits }) = rx.recv().await else {
        panic!("expected AuditHistoryReady");
    };
    assert!(audits.len() >= 5);
    assert!(
        audits
            .iter()
            .all(|a| !a.diff_summary.contains("LIVE_SECRET_DO_NOT_AUDIT"))
    );

    // SQLite v2: Config Snapshots, App Projects, Saved Port-Forwards, Timeline, Sweep, JSONPath, Analysis
    let (tx, mut rx) = mpsc::channel(16);
    backend
        .execute(
            CoreCommand::SaveConfigSnapshot {
                cluster_id: cid.clone(),
                label: "baseline".to_owned(),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let Some(CoreEvent::ConfigSnapshotSaved(meta1)) = rx.recv().await else {
        panic!("expected ConfigSnapshotSaved");
    };

    let (tx, mut rx) = mpsc::channel(16);
    backend
        .execute(
            CoreCommand::DiffConfigSnapshots {
                left_id: meta1.id.clone(),
                right_id: meta1.id.clone(),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(matches!(
        rx.recv().await,
        Some(CoreEvent::ConfigSnapshotDiffReady(_))
    ));

    let (tx, mut rx) = mpsc::channel(16);
    backend
        .execute(
            CoreCommand::ListYamlTemplates {
                cluster_id: Some(cid.clone()),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let Some(CoreEvent::YamlTemplatesListed(tpls)) = rx.recv().await else {
        panic!("expected YamlTemplatesListed");
    };
    assert_eq!(tpls.len(), 36);

    let (tx, mut rx) = mpsc::channel(16);
    backend
        .execute(
            CoreCommand::RunJsonPathQuery {
                cluster_id: cid.clone(),
                kind: ResourceKindRef::pod(),
                namespace: Some("default".to_owned()),
                expression: "$.metadata.name".to_owned(),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(matches!(
        rx.recv().await,
        Some(CoreEvent::JsonPathQueryReady(ref r)) if r.matched_count >= 1
    ));

    let (tx, mut rx) = mpsc::channel(16);
    backend
        .execute(
            CoreCommand::RunUpgradeReadinessScan {
                cluster_id: cid.clone(),
                target_version: "1.34".to_owned(),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(matches!(
        rx.recv().await,
        Some(CoreEvent::UpgradeReadinessReady(_))
    ));

    let (tx, mut rx) = mpsc::channel(16);
    backend
        .execute(
            CoreCommand::ExportSarif {
                cluster_id: cid.clone(),
                pack_id: None,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(matches!(
        rx.recv().await,
        Some(CoreEvent::SarifExportReady { ref sarif_json, .. }) if sarif_json.contains("2.1.0")
    ));

    // 4. Live Loopback MCP Server over RealCoreBackend live snapshot!
    let mut cfg = backend.config();
    cfg.mcp_config.port = 0;
    let (tx, _rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::SaveConfig(Box::new(cfg)),
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();

    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(CoreCommand::StartMcpServer, tx, CancellationToken::new())
        .await
        .unwrap();
    let Some(CoreEvent::McpServerStatus(mcp_state)) = rx.recv().await else {
        panic!("expected McpServerStatus");
    };
    assert!(mcp_state.running);
    assert_eq!(mcp_state.bind_address, "127.0.0.1");

    let mcp_token = backend
        .mcp_auth_token()
        .expect("running MCP server must expose session bearer token");
    let mut stream = TcpStream::connect(("127.0.0.1", mcp_state.port))
        .await
        .unwrap();
    let body = json!({
        "jsonrpc": "2.0",
        "id": 42,
        "method": "tools/call",
        "params": { "name": "list_clusters", "arguments": {} }
    })
    .to_string();
    let req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {mcp_token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let resp_str = String::from_utf8_lossy(&raw);
    assert!(resp_str.contains(&cid.0));

    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(CoreCommand::StopMcpServer, tx, CancellationToken::new())
        .await
        .unwrap();
    assert!(matches!(
        rx.recv().await,
        Some(CoreEvent::McpServerStatus(ref s)) if !s.running
    ));
}

#[tokio::test]
async fn round2_real_backend_safety_auto_prod_kubelet_cfs_gpu_and_all_ten_commands() {
    use clustivo_core::wasm_abi::{WASM_BINARY_VERSION_1, WASM_MAGIC};
    use clustivo_platform::load_keymaps_or_default;
    use clustivo_types::{
        ExportFormat, KeymapBinding, LocalDriftStatus, OperatorKind, TrafficOverlaySource,
        UpdateReleaseInfo, UpdateState, WebhookRiskLevel,
    };

    // 1. Verify SafetyGuard auto-prod consistency on RealCoreBackend (real.rs:645, 842)!
    let prod_server = FakeKubeServer::start().await.unwrap();
    let prod_tmp = tempfile::tempdir().unwrap();
    let prod_paths = StandardPaths::for_home(prod_tmp.path().join("home"));
    let prod_kc = prod_tmp.path().join("prod-kubeconfig.yaml");
    prod_server
        .write_kubeconfig(&prod_kc, "prod-live-e2e")
        .unwrap();

    let mut prod_cfg = AppConfig::default();
    prod_cfg
        .kubeconfig_paths
        .push(prod_kc.to_string_lossy().into_owned());
    // Intentionally leave `cluster_overrides` EMPTY so auto-prod detection is exercised!
    assert!(prod_cfg.cluster_overrides.is_empty());
    save_config_atomic(&prod_paths, &prod_cfg).unwrap();

    let prod_backend = Arc::new(
        RealCoreBackend::new_with_paths(prod_paths.clone(), Arc::new(MockKeychainBackend::new()))
            .unwrap(),
    );
    let (tx, mut rx) = mpsc::channel(32);
    prod_backend
        .execute(CoreCommand::ReloadKubeconfigs, tx, CancellationToken::new())
        .await
        .unwrap();
    let Some(CoreEvent::CatalogUpdated(entries)) = rx.recv().await else {
        panic!("expected CatalogUpdated");
    };
    let prod_cid = entries[0].cluster_id.clone();
    assert!(
        entries[0].read_only,
        "prod-live-e2e must be auto-locked read-only in catalog"
    );

    // Clear overrides again to specifically verify `emit_post_connect_events` & `update_snapshot_batch`
    // both honor `SafetyGuard::is_effective_read_only` even without an explicit override!
    let mut no_ov_cfg = prod_backend.config();
    no_ov_cfg.cluster_overrides.clear();
    let (tx, _rx) = mpsc::channel(8);
    prod_backend
        .execute(
            CoreCommand::SaveConfig(Box::new(no_ov_cfg)),
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();

    let (tx, _rx) = mpsc::channel(32);
    prod_backend
        .execute(
            CoreCommand::ConnectCluster {
                cluster_id: prod_cid.clone(),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();

    // Watch Pod kind so `update_snapshot_batch` runs too!
    let (w_tx, mut w_rx) = mpsc::channel(32);
    let w_cancel = CancellationToken::new();
    let pb = Arc::clone(&prod_backend);
    let pc = prod_cid.clone();
    let wc = w_cancel.clone();
    let w_task = tokio::spawn(async move {
        drop(
            pb.execute(
                CoreCommand::WatchResourceKind {
                    cluster_ids: vec![pc],
                    kind: ResourceKindRef::pod(),
                    namespace: Some("default".to_owned()),
                    namespaces: Vec::new(),
                },
                w_tx,
                wc,
            )
            .await,
        );
    });
    drop(tokio::time::timeout(Duration::from_secs(5), w_rx.recv()).await);
    w_cancel.cancel();
    drop(w_task.await);

    // Mutations must remain blocked on unconfigured auto-prod cluster!
    let (tx, _rx) = mpsc::channel(8);
    let err = prod_backend
        .execute(
            CoreCommand::CordonNode {
                cluster_id: prod_cid.clone(),
                node_name: "worker-1".to_owned(),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::ReadOnlyBlocked);

    // 2. Full Round 2 live E2E against a writable dev FakeKubeServer!
    let server = FakeKubeServer::start().await.unwrap();

    // Seed a Service with 0 ready Endpoints + a Critical failurePolicy: Fail ValidatingWebhookConfiguration,
    // a Healthy webhook, and a ValidatingAdmissionPolicy!
    server.upsert_object(
        "/api/v1/services",
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": { "name": "broken-webhook-svc", "namespace": "default" },
            "spec": { "clusterIP": "10.96.44.10", "ports": [{ "port": 443 }] }
        }),
    );
    server.upsert_object(
        "/api/v1/endpoints",
        json!({
            "apiVersion": "v1",
            "kind": "Endpoints",
            "metadata": { "name": "broken-webhook-svc", "namespace": "default" },
            "subsets": []
        }),
    );
    server.upsert_object(
        "/api/v1/services",
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": { "name": "healthy-webhook-svc", "namespace": "default" },
            "spec": { "clusterIP": "10.96.44.11", "ports": [{ "port": 443 }] }
        }),
    );
    server.upsert_object(
        "/api/v1/endpoints",
        json!({
            "apiVersion": "v1",
            "kind": "Endpoints",
            "metadata": { "name": "healthy-webhook-svc", "namespace": "default" },
            "subsets": [{ "addresses": [{ "ip": "10.244.0.12" }, { "ip": "10.244.0.13" }] }]
        }),
    );
    server.upsert_object(
        "/api/v1/services",
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": { "name": "headless-db", "namespace": "default" },
            "spec": { "clusterIP": "None", "ports": [{ "port": 5432 }] }
        }),
    );
    server.upsert_object(
        "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations",
        json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingWebhookConfiguration",
            "metadata": { "name": "broken-fail-webhook" },
            "webhooks": [{
                "name": "block-all.broken.io",
                "failurePolicy": "Fail",
                "timeoutSeconds": 10,
                "clientConfig": {
                    "service": { "namespace": "default", "name": "broken-webhook-svc", "port": 443 }
                },
                "rules": [{
                    "apiGroups": [""],
                    "apiVersions": ["v1"],
                    "operations": ["CREATE"],
                    "resources": ["pods"]
                }]
            }]
        }),
    );
    server.upsert_object(
        "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations",
        json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingWebhookConfiguration",
            "metadata": { "name": "healthy-cert-webhook" },
            "webhooks": [{
                "name": "validate.certs.io",
                "failurePolicy": "Fail",
                "timeoutSeconds": 5,
                "namespaceSelector": {
                    "matchExpressions": [{
                        "key": "kubernetes.io/metadata.name",
                        "operator": "NotIn",
                        "values": ["kube-system"]
                    }]
                },
                "clientConfig": {
                    "service": { "namespace": "default", "name": "healthy-webhook-svc", "port": 443 }
                },
                "rules": [{
                    "apiGroups": ["cert-manager.io"],
                    "apiVersions": ["v1"],
                    "operations": ["CREATE"],
                    "resources": ["certificates"]
                }]
            }]
        }),
    );
    server.upsert_object(
        "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies",
        json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicy",
            "metadata": { "name": "deny-privileged-pods" },
            "spec": {
                "failurePolicy": "Fail",
                "matchConstraints": {
                    "resourceRules": [{
                        "apiGroups": [""],
                        "apiVersions": ["v1"],
                        "operations": ["CREATE"],
                        "resources": ["pods"]
                    }]
                },
                "validations": [{
                    "expression": "true",
                    "message": "ok"
                }]
            }
        }),
    );
    server.upsert_object(
        "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings",
        json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicyBinding",
            "metadata": { "name": "deny-privileged-pods-binding" },
            "spec": {
                "policyName": "deny-privileged-pods",
                "matchResources": {
                    "namespaceSelector": {
                        "matchExpressions": [{
                            "key": "kubernetes.io/metadata.name",
                            "operator": "NotIn",
                            "values": ["kube-system", "kube-public"]
                        }]
                    }
                }
            }
        }),
    );
    // Non-default namespace webhook backed solely by EndpointSlice (no legacy Endpoints).
    server.upsert_object(
        "/api/v1/services",
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": { "name": "cnpg-webhook-service", "namespace": "cnpg-system" },
            "spec": { "clusterIP": "10.96.44.50", "ports": [{ "port": 443 }] }
        }),
    );
    server.upsert_object(
        "/apis/discovery.k8s.io/v1/endpointslices",
        json!({
            "apiVersion": "discovery.k8s.io/v1",
            "kind": "EndpointSlice",
            "metadata": {
                "name": "cnpg-webhook-service-abc",
                "namespace": "cnpg-system",
                "labels": { "kubernetes.io/service-name": "cnpg-webhook-service" }
            },
            "addressType": "IPv4",
            "endpoints": [
                { "addresses": ["10.244.1.20"], "conditions": { "ready": true } },
                { "addresses": ["10.244.1.21"] }
            ]
        }),
    );
    server.upsert_object(
        "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations",
        json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingWebhookConfiguration",
            "metadata": { "name": "cnpg-slice-only-webhook" },
            "webhooks": [{
                "name": "vcluster.cnpg.io",
                "failurePolicy": "Fail",
                "timeoutSeconds": 5,
                "namespaceSelector": {
                    "matchExpressions": [{
                        "key": "kubernetes.io/metadata.name",
                        "operator": "NotIn",
                        "values": ["kube-system"]
                    }]
                },
                "clientConfig": {
                    "service": { "namespace": "cnpg-system", "name": "cnpg-webhook-service", "port": 443 }
                },
                "rules": [{
                    "apiGroups": ["postgresql.cnpg.io"],
                    "apiVersions": ["v1"],
                    "operations": ["CREATE"],
                    "resources": ["clusters"]
                }]
            }]
        }),
    );

    let tmp = tempfile::tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().join("home"));
    let kc = tmp.path().join("dev-kubeconfig.yaml");
    server.write_kubeconfig(&kc, "dev-r2-e2e").unwrap();

    let mut cfg = AppConfig::default();
    cfg.kubeconfig_paths.push(kc.to_string_lossy().into_owned());
    save_config_atomic(&paths, &cfg).unwrap();

    // Seed WASM extensions (1 valid + 1 invalid) into hermetic extensions dir.
    let valid_ext = paths.config_dir.join("extensions").join("gpu-badge");
    std::fs::create_dir_all(&valid_ext).unwrap();
    std::fs::write(
        valid_ext.join("clustivo-extension.toml"),
        "id = \"gpu-badge\"\nname = \"GPU Badge\"\nversion = \"1.0.0\"\nabi_version = 1\nentrypoint_wasm = \"badge.wasm\"\ncapabilities = [\"read_resources\", \"read_metrics\"]\n",
    )
    .unwrap();
    let mut wasm_buf = Vec::new();
    wasm_buf.extend_from_slice(&WASM_MAGIC);
    wasm_buf.extend_from_slice(&WASM_BINARY_VERSION_1);
    std::fs::write(valid_ext.join("badge.wasm"), &wasm_buf).unwrap();

    let bad_ext = paths.config_dir.join("extensions").join("bad-magic");
    std::fs::create_dir_all(&bad_ext).unwrap();
    std::fs::write(
        bad_ext.join("clustivo-extension.toml"),
        "id = \"bad-magic\"\nname = \"Bad\"\nversion = \"0.1.0\"\nabi_version = 1\nentrypoint_wasm = \"bad.wasm\"\ncapabilities = [\"read_resources\"]\n",
    )
    .unwrap();
    std::fs::write(bad_ext.join("bad.wasm"), b"NOT_WASM").unwrap();

    let backend = Arc::new(
        RealCoreBackend::new_with_paths(paths.clone(), Arc::new(MockKeychainBackend::new()))
            .unwrap(),
    );

    let (tx, mut rx) = mpsc::channel(32);
    backend
        .execute(CoreCommand::ReloadKubeconfigs, tx, CancellationToken::new())
        .await
        .unwrap();
    let Some(CoreEvent::CatalogUpdated(entries)) = rx.recv().await else {
        panic!("expected CatalogUpdated");
    };
    let cid = entries[0].cluster_id.clone();

    let (tx, _rx) = mpsc::channel(32);
    backend
        .execute(
            CoreCommand::ConnectCluster {
                cluster_id: cid.clone(),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();

    // 2a. FetchKubeletNodeStats WITH Prometheus + DCGM populates cpu_cfs_throttled_percent + MetricsUpdated!
    let (tx, mut rx) = mpsc::channel(16);
    backend
        .execute(
            CoreCommand::FetchKubeletNodeStats {
                cluster_id: cid.clone(),
                node_name: "gpu-node-1".to_owned(),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let Some(CoreEvent::KubeletNodeStatsReady(node_stats)) = rx.recv().await else {
        panic!("expected KubeletNodeStatsReady first");
    };
    assert!(
        node_stats.cpu_cfs_throttled_percent.is_some(),
        "CFS throttling % must be populated when Prometheus is available"
    );
    let Some(CoreEvent::MetricsUpdated { series, .. }) = rx.recv().await else {
        panic!("expected MetricsUpdated with CFS/OOM/DCGM telemetry series");
    };
    assert!(
        series
            .iter()
            .any(|s| s.id.starts_with("dcgm_gpu_utilization_percent:"))
    );
    assert!(series.iter().any(|s| s.id.starts_with("oom_kills:")));
    let prom_queries = server.recorded_prom_queries();
    assert!(
        prom_queries
            .iter()
            .any(|q| q.contains("container_cpu_cfs_throttled_periods_total"))
    );
    assert!(
        prom_queries
            .iter()
            .any(|q| q.contains("DCGM_FI_DEV_GPU_UTIL"))
    );

    // 2b. FetchTrafficOverlay queries live Hubble + Istio PromQL edges!
    let (tx, mut rx) = mpsc::channel(16);
    backend
        .execute(
            CoreCommand::FetchTrafficOverlay {
                cluster_id: cid.clone(),
                namespace: Some("default".to_owned()),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let Some(CoreEvent::TrafficOverlayReady { edges, .. }) = rx.recv().await else {
        panic!("expected TrafficOverlayReady");
    };
    assert_eq!(edges.len(), 2);
    assert!(edges.iter().any(|e| e.source_workload == "frontend"
        && e.target_workload == "api"
        && e.source == TrafficOverlaySource::Combined));
    assert!(edges.iter().any(|e| e.source_workload == "api"
        && e.target_workload == "payments"
        && e.source == TrafficOverlaySource::Istio));

    // 2c. Delete Prometheus service -> FetchKubeletNodeStats gracefully keeps cpu_cfs_throttled_percent == None!
    server.delete_object(
        "/api/v1/services",
        "monitoring",
        "kube-prometheus-stack-prometheus",
    );
    let (tx, mut rx) = mpsc::channel(16);
    backend
        .execute(
            CoreCommand::FetchKubeletNodeStats {
                cluster_id: cid.clone(),
                node_name: "gpu-node-1".to_owned(),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let Some(CoreEvent::KubeletNodeStatsReady(no_prom_stats)) = rx.recv().await else {
        panic!("expected KubeletNodeStatsReady without Prometheus");
    };
    assert_eq!(no_prom_stats.cpu_cfs_throttled_percent, None);

    // 2d. ListWasmExtensions discovers both valid & invalid extensions on disk!
    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::ListWasmExtensions,
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let Some(CoreEvent::WasmExtensionsListed { extensions }) = rx.recv().await else {
        panic!("expected WasmExtensionsListed");
    };
    assert_eq!(extensions.len(), 2);
    assert!(extensions.iter().any(|e| e.id == "gpu-badge" && e.valid));
    assert!(extensions.iter().any(|e| e.id == "bad-magic" && !e.valid));

    // 2e. SaveKeymaps & LoadKeymaps persist atomically to keymaps.toml!
    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::SaveKeymaps {
                bindings: vec![KeymapBinding {
                    action: "open_palette".to_owned(),
                    chord: "ctrl+shift+p".to_owned(),
                }],
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let Some(CoreEvent::KeymapsLoaded { bindings }) = rx.recv().await else {
        panic!("expected KeymapsLoaded");
    };
    assert_eq!(bindings.len(), 1);
    assert_eq!(load_keymaps_or_default(&paths).unwrap().keymaps, bindings);

    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(CoreCommand::LoadKeymaps, tx, CancellationToken::new())
        .await
        .unwrap();
    let Some(CoreEvent::KeymapsLoaded { bindings: loaded }) = rx.recv().await else {
        panic!("expected KeymapsLoaded");
    };
    assert_eq!(loaded, bindings);

    // 2f. InspectWebhooks audits live FakeKubeServer webhooks + 0-endpoint Services!
    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::InspectWebhooks {
                cluster_id: cid.clone(),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let Some(CoreEvent::WebhooksReady { report, .. }) = rx.recv().await else {
        panic!("expected WebhooksReady");
    };
    assert_eq!(report.critical_count, 1);
    assert!(report.entries.iter().any(|e| {
        e.config_name == "broken-fail-webhook"
            && e.risk == WebhookRiskLevel::Critical
            && e.ready_endpoints == 0
    }));
    assert!(report.entries.iter().any(|e| {
        e.config_name == "healthy-cert-webhook"
            && e.risk == WebhookRiskLevel::Healthy
            && e.ready_endpoints == 2
    }));
    assert!(report.entries.iter().any(|e| {
        e.config_name == "deny-privileged-pods" && e.risk == WebhookRiskLevel::Healthy
    }));
    assert!(report.entries.iter().any(|e| {
        e.config_name == "cnpg-slice-only-webhook"
            && e.risk == WebhookRiskLevel::Healthy
            && e.ready_endpoints == 2
    }));

    // 2g. InspectOperators runs live against RealCoreBackend snapshot & discovered kinds!
    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::InspectOperators {
                cluster_id: cid.clone(),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let Some(CoreEvent::OperatorsReady { summaries, .. }) = rx.recv().await else {
        panic!("expected OperatorsReady");
    };
    assert!(
        summaries
            .iter()
            .all(|s| OperatorKind::ALL.contains(&s.operator))
    );

    // 2h. DiffLocalManifests diffs a real local YAML directory against live FakeKubeServer resources!
    let drift_dir = tmp.path().join("drift-manifests");
    std::fs::create_dir_all(&drift_dir).unwrap();
    std::fs::write(
        drift_dir.join("manifests.yaml"),
        r#"apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: default
spec:
  replicas: 7
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: only-in-git
  namespace: default
data:
  ENV: prod
"#,
    )
    .unwrap();
    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::DiffLocalManifests {
                cluster_id: cid.clone(),
                local_path: drift_dir.to_string_lossy().into_owned(),
                namespace: Some("default".to_owned()),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let Some(CoreEvent::LocalDriftDiffReady { entries, .. }) = rx.recv().await else {
        panic!("expected LocalDriftDiffReady");
    };
    assert!(
        entries
            .iter()
            .any(|e| e.name == "web" && e.status == LocalDriftStatus::Drifted)
    );
    assert!(
        entries
            .iter()
            .any(|e| e.name == "only-in-git" && e.status == LocalDriftStatus::LocalOnly)
    );

    // 2i. SaveUiWorkspaceState & LoadUiWorkspaceState round-trip in SQLite kv_state!
    let ws_payload = r#"{"open_tabs":["pods","webhooks"],"widths":{"name":300}}"#;
    let (tx, _rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::SaveUiWorkspaceState {
                cluster_id: cid.clone(),
                state_json: ws_payload.to_owned(),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();

    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::LoadUiWorkspaceState {
                cluster_id: cid.clone(),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(matches!(
        rx.recv().await,
        Some(CoreEvent::UiWorkspaceStateLoaded {
            state_json: Some(ref s),
            ..
        }) if s == ws_payload
    ));

    // 2j. CancelUpdate cancels active token, reverts to Available, and emits UpdateStatusSnapshot!
    backend
        .updater()
        .set_signing_warning(Some("local cert missing".to_owned()));
    backend.updater().seed_cached_release(UpdateReleaseInfo {
        current_version: "0.1.0".to_owned(),
        latest_version: "0.2.0".to_owned(),
        update_available: true,
        checked_at_epoch_ms: Some(1_760_000_000_000),
        next_check_at_epoch_ms: Some(1_760_043_200_000),
        ..UpdateReleaseInfo::default()
    });
    let parent_tok = CancellationToken::new();
    let (_dl_id, dl_tok) = backend.updater().begin_download_cancel_token(&parent_tok);
    assert!(!dl_tok.is_cancelled());

    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(CoreCommand::CancelUpdate, tx, CancellationToken::new())
        .await
        .unwrap();
    assert!(dl_tok.is_cancelled());
    let Some(CoreEvent::UpdateStateChanged(state)) = rx.recv().await else {
        panic!("expected UpdateStateChanged");
    };
    assert!(matches!(state.as_ref(), UpdateState::Available(_)));
    let Some(CoreEvent::UpdateStatusSnapshot(upd_snap)) = rx.recv().await else {
        panic!("expected UpdateStatusSnapshot");
    };
    assert_eq!(upd_snap.last_checked_epoch_ms, Some(1_760_000_000_000));
    assert_eq!(upd_snap.next_check_epoch_ms, Some(1_760_043_200_000));
    assert_eq!(
        upd_snap.signing_warning.as_deref(),
        Some("local cert missing")
    );

    // 2k. RealCoreBackend::export_resource with ExportFormat::NeatYaml strips volatile & clusterIP
    //     on regular Services while preserving `clusterIP: None` on headless Services!
    let regular_svc_key = ObjectKey {
        cluster_id: cid.clone(),
        kind: ResourceKindRef::service(),
        namespace: Some("default".to_owned()),
        name: "broken-webhook-svc".to_owned(),
        uid: ResourceUid::default(),
    };
    let neat_regular = backend
        .export_resource(&regular_svc_key, ExportFormat::NeatYaml)
        .await
        .unwrap();
    assert!(!neat_regular.contains("clusterIP:"));
    assert!(!neat_regular.contains("resourceVersion:"));
    assert!(!neat_regular.contains("uid:"));

    let headless_svc_key = ObjectKey {
        cluster_id: cid,
        kind: ResourceKindRef::service(),
        namespace: Some("default".to_owned()),
        name: "headless-db".to_owned(),
        uid: ResourceUid::default(),
    };
    let neat_headless = backend
        .export_resource(&headless_svc_key, ExportFormat::NeatYaml)
        .await
        .unwrap();
    assert!(neat_headless.contains("clusterIP: None"));
    assert!(!neat_headless.contains("resourceVersion:"));
}

/// Minimal DER TLV builder for hermetic X.509 v3 test certificates inside E2E tests.
fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else if body.len() < 256 {
        out.push(0x81);
        out.push(body.len() as u8);
    } else {
        out.push(0x82);
        out.push((body.len() >> 8) as u8);
        out.push((body.len() & 0xff) as u8);
    }
    out.extend_from_slice(body);
    out
}

fn build_synthetic_x509_pem(cn: &str, not_before_utc: &str, not_after_utc: &str) -> String {
    let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
    let serial = der_tlv(0x02, &[0x01]);
    let alg = der_tlv(
        0x30,
        &[
            der_tlv(
                0x06,
                &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B],
            ),
            der_tlv(0x05, &[]),
        ]
        .concat(),
    );
    let cn_attr = der_tlv(
        0x30,
        &[
            der_tlv(0x06, &[0x55, 0x04, 0x03]),
            der_tlv(0x0C, cn.as_bytes()),
        ]
        .concat(),
    );
    let name = der_tlv(0x30, &der_tlv(0x31, &cn_attr));
    let validity = der_tlv(
        0x30,
        &[
            der_tlv(0x17, not_before_utc.as_bytes()),
            der_tlv(0x17, not_after_utc.as_bytes()),
        ]
        .concat(),
    );
    let spki = der_tlv(0x30, &[alg.clone(), der_tlv(0x03, &[0x00, 0x01])].concat());
    let tbs = der_tlv(
        0x30,
        &[
            version,
            serial,
            alg.clone(),
            name.clone(),
            validity,
            name,
            spki,
        ]
        .concat(),
    );
    let cert_der = der_tlv(0x30, &[tbs, alg, der_tlv(0x03, &[0x00, 0x02])].concat());
    let b64 = b64_encode(&cert_der);
    format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n")
}

#[tokio::test]
async fn dom03_partial_rbac_403_resilience_connect_watch_and_helm() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let server = FakeKubeServer::start().await.unwrap();

    // Seed namespace-scoped objects in `team-payments`.
    server.upsert_object(
        "/api/v1/pods",
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "payments-api-0",
                "namespace": "team-payments",
                "uid": "uid-pay-pod-0"
            },
            "spec": { "nodeName": "worker-1", "containers": [{ "name": "api", "image": "payments:v1" }] },
            "status": { "phase": "Running", "containerStatuses": [{ "name": "api", "ready": true, "restartCount": 0 }] }
        }),
    );
    server.upsert_object(
        "/api/v1/secrets",
        build_helm_secret_object("team-payments", "payments-chart", 2, 2, "v2.0.0"),
    );

    // Restrict cluster-wide discovery, namespace listing, and cluster-wide pod listing with 403!
    server.set_path_status_override("/api", Some(403));
    server.set_path_status_override("/apis", Some(403));
    server.set_path_status_override("/api/v1/namespaces", Some(403));
    server.set_path_status_override("/api/v1/pods", Some(403));

    // Write a kubeconfig whose context sets `namespace: team-payments`.
    let kc_path = tmp.path().join("kubeconfig.yaml");
    let kc_yaml = format!(
        "apiVersion: v1\nkind: Config\ncurrent-context: restricted-ctx\nclusters:\n  - name: restricted-cluster\n    cluster:\n      server: {}\nusers:\n  - name: dev-user\n    user:\n      token: dev-token\ncontexts:\n  - name: restricted-ctx\n    context:\n      cluster: restricted-cluster\n      user: dev-user\n      namespace: team-payments\n",
        server.url()
    );
    std::fs::write(&kc_path, kc_yaml).unwrap();

    let cfg = AppConfig {
        kubeconfig_paths: vec![kc_path.to_string_lossy().into_owned()],
        ..AppConfig::default()
    };
    save_config_atomic(&paths, &cfg).unwrap();

    let backend = Arc::new(
        RealCoreBackend::new_with_paths(paths, Arc::new(MockKeychainBackend::default())).unwrap(),
    );

    let (tx, mut rx) = mpsc::channel(32);
    backend
        .execute(CoreCommand::ReloadKubeconfigs, tx, CancellationToken::new())
        .await
        .unwrap();
    let Some(CoreEvent::CatalogUpdated(entries)) = rx.recv().await else {
        panic!("expected CatalogUpdated");
    };
    let cid = entries[0].cluster_id.clone();

    // 1. Connect succeeds despite 403 on /api, /apis, and /api/v1/namespaces!
    let (tx, mut rx) = mpsc::channel(32);
    backend
        .execute(
            CoreCommand::ConnectCluster {
                cluster_id: cid.clone(),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();

    let mut saw_connected = false;
    let mut saw_team_payments_ns = false;
    let mut saw_warning = false;
    let mut saw_fallback_pod_kind = false;
    while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await {
        match ev {
            CoreEvent::ClusterStateChanged {
                state: ClusterConnectionState::Connected,
                ..
            } => saw_connected = true,
            CoreEvent::NamespacesUpdated { namespaces, .. } => {
                if namespaces.iter().any(|n| n == "team-payments") {
                    saw_team_payments_ns = true;
                }
            }
            CoreEvent::WarningToast(msg) if msg.contains("403") => saw_warning = true,
            CoreEvent::DiscoveredKindsUpdated { kinds, .. }
                if kinds.iter().any(|k| k.kind == "Pod") =>
            {
                saw_fallback_pod_kind = true;
            }
            _ => {}
        }
    }
    assert!(
        saw_connected,
        "connect must succeed with fallback discovery"
    );
    assert!(
        saw_team_payments_ns,
        "NamespacesUpdated must include kubeconfig context namespace `team-payments`"
    );
    assert!(
        saw_warning,
        "partial-RBAC discovery fallback should emit non-fatal WarningToast"
    );
    assert!(
        saw_fallback_pod_kind,
        "fallback discovery must include core Pod kind"
    );

    // 2. Watching Pods with `namespace: None` (All Namespaces) gracefully falls back to `team-payments`!
    let watch_cancel = CancellationToken::new();
    let (wtx, mut wrx) = mpsc::channel(32);
    let backend_clone = Arc::clone(&backend);
    let cid_clone = cid.clone();
    let cancel_clone = watch_cancel.clone();
    let watch_task = tokio::spawn(async move {
        drop(
            backend_clone
                .execute(
                    CoreCommand::WatchResourceKind {
                        cluster_ids: vec![cid_clone],
                        kind: ResourceKindRef::pod(),
                        namespace: None,
                        namespaces: Vec::new(),
                    },
                    wtx,
                    cancel_clone,
                )
                .await,
        );
    });

    let mut found_payments_pod = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(500), wrx.recv()).await {
            Ok(Some(CoreEvent::ResourceBatch { upserts, .. })) => {
                if upserts.iter().any(|r| {
                    r.key.name == "payments-api-0"
                        && r.key.namespace.as_deref() == Some("team-payments")
                }) {
                    found_payments_pod = true;
                    break;
                }
            }
            Ok(Some(_)) => {}
            _ => break,
        }
    }
    watch_cancel.cancel();
    drop(watch_task.await);
    assert!(
        found_payments_pod,
        "all-namespaces Pod watch on 403 must fall back to team-payments and stream payments-api-0"
    );

    // 3. Helm releases load from `team-payments` when cluster-wide namespace listing returns 403!
    let (htx, mut hrx) = mpsc::channel(16);
    backend
        .execute(
            CoreCommand::ListHelmReleases {
                cluster_id: cid.clone(),
                namespace: None,
            },
            htx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let Some(CoreEvent::HelmReleasesUpdated { releases, .. }) = hrx.recv().await else {
        panic!("expected HelmReleasesUpdated");
    };
    assert!(
        releases
            .iter()
            .any(|r| r.name == "payments-chart" && r.namespace == "team-payments"),
        "expected payments-chart from team-payments, got: {releases:?}"
    );

    server.shutdown();
}

#[tokio::test]
async fn dom12_live_projected_tls_secret_inspect_and_sanitizer_e2e() {
    let (_tmp, server, backend, cid) =
        setup_backend_with_fakekube("tls-e2e", false, ClusterEnvironment::Development).await;

    let expired_pem =
        build_synthetic_x509_pem("expired.example.com", "200101000000Z", "220101000000Z");
    let broken_key_pem =
        "-----BEGIN PRIVATE KEY-----\nTOPSECRETPRIVATEKEYMATERIAL\n-----END PRIVATE KEY-----\n";

    // Seed an expired kubernetes.io/tls Secret and an incomplete kubernetes.io/tls Secret (missing tls.key).
    server.upsert_object(
        "/api/v1/secrets",
        json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "type": "kubernetes.io/tls",
            "metadata": {
                "name": "live-expired-tls",
                "namespace": "default",
                "uid": "uid-live-expired-tls"
            },
            "data": {
                "tls.crt": b64_encode(expired_pem.as_bytes()),
                "tls.key": b64_encode(broken_key_pem.as_bytes())
            }
        }),
    );
    server.upsert_object(
        "/api/v1/secrets",
        json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "type": "kubernetes.io/tls",
            "metadata": {
                "name": "live-incomplete-tls",
                "namespace": "default",
                "uid": "uid-live-incomplete-tls"
            },
            "data": {
                "tls.crt": b64_encode(expired_pem.as_bytes())
            }
        }),
    );

    // Connect and watch Secrets so RealCoreBackend populates its live ClusterSnapshot via project_dynamic_object.
    let (tx, _rx) = mpsc::channel(32);
    backend
        .execute(
            CoreCommand::ConnectCluster {
                cluster_id: cid.clone(),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();

    let watch_cancel = CancellationToken::new();
    let (wtx, mut wrx) = mpsc::channel(32);
    let backend_clone = Arc::clone(&backend);
    let cid_clone = cid.clone();
    let cancel_clone = watch_cancel.clone();
    let watch_task = tokio::spawn(async move {
        drop(
            backend_clone
                .execute(
                    CoreCommand::WatchResourceKind {
                        cluster_ids: vec![cid_clone],
                        kind: ResourceKindRef {
                            group: String::new(),
                            version: "v1".to_owned(),
                            kind: "Secret".to_owned(),
                            plural: "secrets".to_owned(),
                            namespaced: true,
                            ..ResourceKindRef::default()
                        },
                        namespace: Some("default".to_owned()),
                        namespaces: Vec::new(),
                    },
                    wtx,
                    cancel_clone,
                )
                .await,
        );
    });

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(CoreEvent::ResourceBatch { upserts, .. })) =
            tokio::time::timeout(Duration::from_millis(500), wrx.recv()).await
            && upserts.iter().any(|r| r.key.name == "live-expired-tls")
        {
            break;
        }
    }
    watch_cancel.cancel();
    drop(watch_task.await);

    // Verify tls.key / PRIVATE KEY is completely stripped from snapshot summary_json!
    let snap = backend.cached_snapshot(&cid).unwrap();
    let expired_rec = snap
        .resources_by_kind
        .values()
        .flat_map(|v| v.iter())
        .find(|r| r.key.name == "live-expired-tls")
        .expect("live-expired-tls must be in snapshot");
    let summary_str = expired_rec.summary_json.as_ref().unwrap().to_string();
    assert!(!summary_str.contains("PRIVATE KEY"));
    assert!(!summary_str.contains("TOPSECRETPRIVATEKEYMATERIAL"));

    // Run live TLS cert inspector via CoreCommand::InspectTlsCerts!
    let (ttx, mut trx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::InspectTlsCerts {
                cluster_id: cid.clone(),
                namespace: Some("default".to_owned()),
            },
            ttx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let Some(CoreEvent::TlsCertsReady { certs, .. }) = trx.recv().await else {
        panic!("expected TlsCertsReady");
    };
    let live_cert = certs
        .iter()
        .find(|c| c.key.name == "live-expired-tls")
        .expect("live-expired-tls must appear in TlsCertsReady");
    assert_eq!(live_cert.status, clustivo_types::TlsCertStatus::Expired);
    assert!(live_cert.subject.contains("expired.example.com"));
    assert!(live_cert.not_after_epoch_ms.is_some());

    // Run sanitizer and assert CLV-353 (expired) and CLV-355 (missing tls.key) fire on live snapshot!
    let report = clustivo_analysis::run_sanitizer(&snap, 1_760_000_000_000);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "CLV-353" && f.target.name == "live-expired-tls"),
        "expected CLV-353 for live-expired-tls, got: {:?}",
        report.findings
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "CLV-355" && f.target.name == "live-incomplete-tls"),
        "expected CLV-355 for live-incomplete-tls, got: {:?}",
        report.findings
    );

    server.shutdown();
}

#[tokio::test]
async fn real_backend_e2e_diff_resources_strips_volatile_across_namespaces() {
    // COV-11 (F-06.5): Execute `CoreCommand::DiffResources { strip_volatile: true }` against two
    // live FakeKubeServer namespaces and verify volatile metadata is stripped while spec/data
    // differences remain visible.
    let server = FakeKubeServer::start().await.unwrap();
    server.upsert_object(
        "/api/v1/namespaces",
        json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": { "name": "staging" }
        }),
    );
    server.upsert_object(
        "/api/v1/configmaps",
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "service-config",
                "namespace": "default",
                "uid": "uid-cm-default-volatile",
                "creationTimestamp": "2026-01-01T00:00:00Z",
                "managedFields": [{ "manager": "kubectl", "operation": "Apply" }]
            },
            "data": {
                "log_level": "info",
                "replicas_hint": "2"
            }
        }),
    );
    server.upsert_object(
        "/api/v1/configmaps",
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "service-config",
                "namespace": "staging",
                "uid": "uid-cm-staging-volatile",
                "creationTimestamp": "2026-02-02T00:00:00Z",
                "managedFields": [{ "manager": "helm", "operation": "Update" }]
            },
            "data": {
                "log_level": "debug",
                "replicas_hint": "4"
            }
        }),
    );

    let tmp = tempfile::tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().join("home"));
    let kc = tmp.path().join("diff-kubeconfig.yaml");
    server.write_kubeconfig(&kc, "dev-diff-e2e").unwrap();

    let mut cfg = AppConfig::default();
    cfg.kubeconfig_paths.push(kc.to_string_lossy().into_owned());
    save_config_atomic(&paths, &cfg).unwrap();

    let backend = Arc::new(
        RealCoreBackend::new_with_paths(paths, Arc::new(MockKeychainBackend::new())).unwrap(),
    );
    let (tx, mut rx) = mpsc::channel(16);
    backend
        .execute(CoreCommand::ReloadKubeconfigs, tx, CancellationToken::new())
        .await
        .unwrap();
    let Some(CoreEvent::CatalogUpdated(entries)) = rx.recv().await else {
        panic!("expected CatalogUpdated");
    };
    let cid = entries[0].cluster_id.clone();

    let (tx, _rx) = mpsc::channel(32);
    backend
        .execute(
            CoreCommand::ConnectCluster {
                cluster_id: cid.clone(),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();

    let cm_kind = ResourceKindRef {
        group: String::new(),
        version: "v1".to_owned(),
        kind: "ConfigMap".to_owned(),
        plural: "configmaps".to_owned(),
        namespaced: true,
        ..ResourceKindRef::default()
    };
    let left = ObjectKey {
        cluster_id: cid.clone(),
        kind: cm_kind.clone(),
        namespace: Some("default".to_owned()),
        name: "service-config".to_owned(),
        uid: ResourceUid::from("uid-cm-default-volatile"),
    };
    let right = ObjectKey {
        cluster_id: cid.clone(),
        kind: cm_kind,
        namespace: Some("staging".to_owned()),
        name: "service-config".to_owned(),
        uid: ResourceUid::from("uid-cm-staging-volatile"),
    };

    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::DiffResources {
                left: Box::new(left),
                right: Box::new(right),
                strip_volatile: true,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();

    let Some(CoreEvent::YamlDiffReady {
        title,
        left_label,
        right_label,
        left_yaml,
        right_yaml,
    }) = rx.recv().await
    else {
        panic!("expected YamlDiffReady");
    };
    assert!(title.contains("default/service-config"));
    assert!(title.contains("staging/service-config"));
    assert!(left_label.contains("default/service-config"));
    assert!(right_label.contains("staging/service-config"));

    // Volatile fields must be stripped from both sides.
    for volatile in [
        "uid-cm-default-volatile",
        "uid-cm-staging-volatile",
        "resourceVersion:",
        "managedFields:",
        "creationTimestamp:",
    ] {
        assert!(
            !left_yaml.contains(volatile),
            "left_yaml should strip `{volatile}`, got:\n{left_yaml}"
        );
        assert!(
            !right_yaml.contains(volatile),
            "right_yaml should strip `{volatile}`, got:\n{right_yaml}"
        );
    }

    // Actual data differences must remain intact.
    assert!(left_yaml.contains("log_level: info"));
    assert!(right_yaml.contains("log_level: debug"));
    assert!(left_yaml.contains("replicas_hint: '2'") || left_yaml.contains("replicas_hint: \"2\""));
    assert!(
        right_yaml.contains("replicas_hint: '4'") || right_yaml.contains("replicas_hint: \"4\"")
    );

    server.shutdown();
}

#[tokio::test]
async fn real_backend_e2e_promql_instant_range_queries_and_promql_toml_snippet_persistence() {
    // COV-18 (F-10.7): Exercise `CoreCommand::RunPromQlQuery` (instant + range) against
    // FakeKubeServer Prometheus API Service Proxy and verify PromQL snippet save/load persistence
    // to `promql.toml` (including through workspace preset export/import).
    use clustivo_platform::{
        PromQlFile, load_promql_snippets_or_default, save_promql_snippets_atomic,
    };
    use clustivo_types::{
        MetricUnit, MetricsSourceKind, PromQlQueryKind, PromQlQuerySpec, SavedPromQlSnippet,
    };

    let server = FakeKubeServer::start().await.unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().join("home"));
    let kc = tmp.path().join("promql-kubeconfig.yaml");
    server.write_kubeconfig(&kc, "dev-promql-e2e").unwrap();

    let mut cfg = AppConfig::default();
    cfg.kubeconfig_paths.push(kc.to_string_lossy().into_owned());
    save_config_atomic(&paths, &cfg).unwrap();

    let backend = Arc::new(
        RealCoreBackend::new_with_paths(paths.clone(), Arc::new(MockKeychainBackend::new()))
            .unwrap(),
    );
    let (tx, mut rx) = mpsc::channel(16);
    backend
        .execute(CoreCommand::ReloadKubeconfigs, tx, CancellationToken::new())
        .await
        .unwrap();
    let Some(CoreEvent::CatalogUpdated(entries)) = rx.recv().await else {
        panic!("expected CatalogUpdated");
    };
    let cid = entries[0].cluster_id.clone();

    let (tx, _rx) = mpsc::channel(32);
    backend
        .execute(
            CoreCommand::ConnectCluster {
                cluster_id: cid.clone(),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();

    // 1. Instant PromQL query via in-cluster Prometheus API Service Proxy.
    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::RunPromQlQuery(PromQlQuerySpec {
                cluster_id: cid.clone(),
                query: r#"sum(rate(container_cpu_usage_seconds_total{namespace="default"}[5m]))"#
                    .to_owned(),
                kind: PromQlQueryKind::Instant,
                start_epoch_ms: None,
                end_epoch_ms: None,
                step_secs: None,
            }),
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let Some(CoreEvent::PromQlQueryReady(instant_res)) = rx.recv().await else {
        panic!("expected PromQlQueryReady for instant query");
    };
    assert!(!instant_res.empty_samples);
    assert_eq!(instant_res.series.len(), 1);
    assert_eq!(
        instant_res.series[0].source,
        MetricsSourceKind::PrometheusProxy
    );
    assert_eq!(instant_res.series[0].points.len(), 1);

    // 2. Range PromQL query via in-cluster Prometheus API Service Proxy.
    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::RunPromQlQuery(PromQlQuerySpec {
                cluster_id: cid.clone(),
                query: "container_memory_working_set_bytes".to_owned(),
                kind: PromQlQueryKind::Range,
                start_epoch_ms: Some(1_700_000_000_000),
                end_epoch_ms: Some(1_700_000_600_000),
                step_secs: Some(60),
            }),
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let Some(CoreEvent::PromQlQueryReady(range_res)) = rx.recv().await else {
        panic!("expected PromQlQueryReady for range query");
    };
    assert!(!range_res.empty_samples);
    assert_eq!(range_res.series.len(), 1);
    assert_eq!(
        range_res.series[0].source,
        MetricsSourceKind::PrometheusProxy
    );
    assert_eq!(range_res.series[0].points.len(), 3);

    // 3. Persist PromQL snippets to `promql.toml`, export via RealCoreBackend, and import into a
    // clean workspace verifying `promql.toml` is created and reloaded cleanly.
    let snippet = SavedPromQlSnippet {
        id: "e2e-pod-cpu".to_owned(),
        name: "Default Pod CPU".to_owned(),
        description: "CPU usage rate for default namespace".to_owned(),
        query: r#"sum(rate(container_cpu_usage_seconds_total{namespace="default"}[5m]))"#
            .to_owned(),
        category: "compute".to_owned(),
        unit: MetricUnit::Millicores,
    };
    save_promql_snippets_atomic(
        &paths,
        &PromQlFile {
            snippets: vec![snippet.clone()],
        },
    )
    .unwrap();
    assert!(paths.promql_toml_path().is_file());
    let loaded = load_promql_snippets_or_default(&paths).unwrap();
    assert_eq!(loaded.snippets, vec![snippet.clone()]);

    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::ExportWorkspacePreset {
                name: "promql-e2e-preset".to_owned(),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let Some(CoreEvent::WorkspacePresetExported { name, toml_content }) = rx.recv().await else {
        panic!("expected WorkspacePresetExported");
    };
    assert_eq!(name, "promql-e2e-preset");
    assert!(toml_content.contains("e2e-pod-cpu"));

    // Import into a fresh RealCoreBackend home and verify `promql.toml` is persisted on disk.
    let import_tmp = tempfile::tempdir().unwrap();
    let import_paths = StandardPaths::for_home(import_tmp.path().join("home"));
    let import_backend =
        RealCoreBackend::new_with_paths(import_paths.clone(), Arc::new(MockKeychainBackend::new()))
            .unwrap();
    let (tx, mut rx) = mpsc::channel(8);
    import_backend
        .execute(
            CoreCommand::ImportWorkspacePreset { toml_content },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(matches!(
        rx.recv().await,
        Some(CoreEvent::WorkspacePresetImported { .. })
    ));
    let imported_snippets = load_promql_snippets_or_default(&import_paths).unwrap();
    assert_eq!(imported_snippets.snippets, vec![snippet]);

    server.shutdown();
}

#[tokio::test]
async fn fetch_kubelet_node_stats_403_falls_back_gracefully_to_ephemeral_storage() {
    let (_tmp, server, backend, cid) =
        setup_backend_with_fakekube("rbac-node-disk-ctx", false, ClusterEnvironment::Development)
            .await;

    let (tx, mut rx) = mpsc::channel(64);
    backend
        .execute(
            CoreCommand::ConnectCluster {
                cluster_id: cid.clone(),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let mut connected = false;
    while let Ok(ev) = rx.try_recv() {
        if matches!(
            ev,
            CoreEvent::ClusterStateChanged {
                state: ClusterConnectionState::Connected,
                ..
            }
        ) {
            connected = true;
        }
    }
    assert!(connected, "cluster must connect cleanly");

    // Deny kubelet nodes/proxy/stats/summary with RBAC 403 Forbidden.
    server.set_path_status_override("/api/v1/nodes/worker-1/proxy/stats/summary", Some(403));

    let (tx, mut rx) = mpsc::channel(16);
    let res = backend
        .execute(
            CoreCommand::FetchKubeletNodeStats {
                cluster_id: cid.clone(),
                node_name: "worker-1".to_owned(),
            },
            tx,
            CancellationToken::new(),
        )
        .await;
    assert!(
        res.is_ok(),
        "403 on kubelet stats/summary must gracefully succeed without error spam: {res:?}"
    );
    let Some(CoreEvent::KubeletNodeStatsReady(stats)) = rx.recv().await else {
        panic!("expected graceful fallback KubeletNodeStatsReady on 403");
    };
    assert_eq!(stats.node_name, "worker-1");
    assert_eq!(stats.fs_used_bytes, 0);
    assert_eq!(stats.fs_capacity_bytes, 0);
    assert!(
        stats
            .stats_unavailable_reason
            .as_deref()
            .is_some_and(|r| r.contains("RBAC")),
        "expected RBAC reason, got {:?}",
        stats.stats_unavailable_reason
    );

    let node_json = json!({
        "status": {
            "capacity": { "ephemeral-storage": "100Gi" },
            "allocatable": { "ephemeral-storage": "92Gi" }
        }
    });
    let disk = clustivo_types::resolve_node_disk_summary(Some(&node_json), Some(&stats))
        .expect("ephemeral-storage baseline must resolve on 403 fallback");
    assert!(!disk.from_kubelet_stats);
    assert_eq!(disk.used_bytes, None);
    assert_eq!(disk.total_bytes, Some(92 * 1024 * 1024 * 1024));

    // PollMetrics must also succeed with MetricsUpdated first even when stats/summary returns 403.
    let (tx, mut rx) = mpsc::channel(16);
    backend
        .execute(
            CoreCommand::PollMetrics {
                cluster_id: cid,
                namespace: None,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(matches!(
        rx.recv().await,
        Some(CoreEvent::MetricsUpdated { .. })
    ));

    server.shutdown();
}

#[tokio::test]
async fn real_backend_inspect_webhooks_probes_context_and_handles_403() {
    use clustivo_types::{WebhookObjectProbeStatus, WebhookRiskLevel, WebhookScopeClass};

    let server = FakeKubeServer::start().await.unwrap();

    // Seed kube-system with custom labels, kube-node-lease, and an extra critical namespace.
    server.upsert_object(
        "/api/v1/namespaces",
        json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": "kube-system",
                "labels": {
                    "kubernetes.io/metadata.name": "kube-system",
                    "env": "system"
                }
            }
        }),
    );
    server.upsert_object(
        "/api/v1/namespaces",
        json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": "kube-node-lease",
                "labels": { "kubernetes.io/metadata.name": "kube-node-lease" }
            }
        }),
    );
    server.upsert_object(
        "/api/v1/namespaces",
        json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": "platform-critical",
                "labels": { "kubernetes.io/metadata.name": "platform-critical" }
            }
        }),
    );

    // Seed CRDs: VMServiceScrape (Namespaced), KEDA mixed CRDs, and an RBAC-denied CRD.
    server.upsert_object(
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
        json!({
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": { "name": "vmservicescrapes.operator.victoriametrics.com" },
            "spec": {
                "group": "operator.victoriametrics.com",
                "scope": "Namespaced",
                "names": { "kind": "VMServiceScrape", "plural": "vmservicescrapes" },
                "versions": [{ "name": "v1beta1", "served": true, "storage": true }]
            }
        }),
    );
    server.upsert_object(
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
        json!({
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": { "name": "scaledobjects.keda.sh" },
            "spec": {
                "group": "keda.sh",
                "scope": "Namespaced",
                "names": { "kind": "ScaledObject", "plural": "scaledobjects" },
                "versions": [{ "name": "v1alpha1", "served": true, "storage": true }]
            }
        }),
    );
    server.upsert_object(
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
        json!({
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": { "name": "clustertriggerauthentications.keda.sh" },
            "spec": {
                "group": "keda.sh",
                "scope": "Cluster",
                "names": {
                    "kind": "ClusterTriggerAuthentication",
                    "plural": "clustertriggerauthentications"
                },
                "versions": [{ "name": "v1alpha1", "served": true, "storage": true }]
            }
        }),
    );
    server.upsert_object(
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
        json!({
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": { "name": "widgets.rbac-denied.example.com" },
            "spec": {
                "group": "rbac-denied.example.com",
                "scope": "Namespaced",
                "names": { "kind": "Widget", "plural": "widgets" },
                "versions": [{ "name": "v1", "served": true, "storage": true }]
            }
        }),
    );

    // Seed 5 VMServiceScrape resources inside kube-system.
    for i in 1..=5 {
        server.upsert_object(
            "/apis/operator.victoriametrics.com/v1beta1/vmservicescrapes",
            json!({
                "apiVersion": "operator.victoriametrics.com/v1beta1",
                "kind": "VMServiceScrape",
                "metadata": {
                    "name": format!("kube-scrape-{i}"),
                    "namespace": "kube-system"
                }
            }),
        );
    }

    // Deny listing widgets in kube-system with RBAC 403.
    server.set_path_status_override(
        "/apis/rbac-denied.example.com/v1/namespaces/kube-system/widgets",
        Some(403),
    );

    // Seed Services & EndpointSlices backing each webhook.
    for (ns, name, addrs) in [
        ("monitoring", "vm-svc", vec!["10.244.1.10", "10.244.1.11"]),
        ("keda-system", "keda-svc", vec!["10.244.2.10"]),
        ("default", "denied-svc", vec!["10.244.3.10", "10.244.3.11"]),
        ("default", "core-svc", vec!["10.244.4.10", "10.244.4.11"]),
    ] {
        server.upsert_object(
            "/api/v1/services",
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": { "name": name, "namespace": ns },
                "spec": { "clusterIP": "10.96.50.1", "ports": [{ "port": 443 }] }
            }),
        );
        let endpoints: Vec<_> = addrs
            .into_iter()
            .map(|ip| json!({ "addresses": [ip], "conditions": { "ready": true } }))
            .collect();
        server.upsert_object(
            "/apis/discovery.k8s.io/v1/endpointslices",
            json!({
                "apiVersion": "discovery.k8s.io/v1",
                "kind": "EndpointSlice",
                "metadata": {
                    "name": format!("{name}-slice"),
                    "namespace": ns,
                    "labels": { "kubernetes.io/service-name": name }
                },
                "addressType": "IPv4",
                "endpoints": endpoints
            }),
        );
    }

    // 1. Ignore + VMServiceScrape (5 existing objects in kube-system) + scope: "*".
    server.upsert_object(
        "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations",
        json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingWebhookConfiguration",
            "metadata": { "name": "vm-operator-webhook" },
            "webhooks": [{
                "name": "vmservicescrape.kb.io",
                "failurePolicy": "Ignore",
                "timeoutSeconds": 10,
                "namespaceSelector": {},
                "clientConfig": {
                    "service": { "namespace": "monitoring", "name": "vm-svc", "port": 443 }
                },
                "rules": [{
                    "apiGroups": ["operator.victoriametrics.com"],
                    "apiVersions": ["v1beta1"],
                    "operations": ["CREATE", "UPDATE"],
                    "resources": ["vmservicescrapes"],
                    "scope": "*"
                }]
            }]
        }),
    );

    // 2. Ignore + KEDA mixed Namespaced & Cluster CRDs (0 objects in kube-system).
    server.upsert_object(
        "/apis/admissionregistration.k8s.io/v1/mutatingwebhookconfigurations",
        json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "MutatingWebhookConfiguration",
            "metadata": { "name": "keda-admission" },
            "webhooks": [{
                "name": "keda.sh",
                "failurePolicy": "Ignore",
                "timeoutSeconds": 10,
                "namespaceSelector": {},
                "clientConfig": {
                    "service": { "namespace": "keda-system", "name": "keda-svc", "port": 443 }
                },
                "rules": [{
                    "apiGroups": ["keda.sh"],
                    "apiVersions": ["v1alpha1"],
                    "operations": ["CREATE", "UPDATE"],
                    "resources": ["scaledobjects", "clustertriggerauthentications"],
                    "scope": "*"
                }]
            }]
        }),
    );

    // 3. Fail + CRD-only where listing kube-system returns RBAC 403 -> SkippedNoPermission.
    server.upsert_object(
        "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations",
        json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingWebhookConfiguration",
            "metadata": { "name": "denied-crd-webhook" },
            "webhooks": [{
                "name": "widgets.rbac-denied.example.com",
                "failurePolicy": "Fail",
                "timeoutSeconds": 5,
                "namespaceSelector": {},
                "clientConfig": {
                    "service": { "namespace": "default", "name": "denied-svc", "port": 443 }
                },
                "rules": [{
                    "apiGroups": ["rbac-denied.example.com"],
                    "apiVersions": ["v1"],
                    "operations": ["CREATE"],
                    "resources": ["widgets"]
                }]
            }]
        }),
    );

    // 4. Fail + core pods excluding kube-system & kube-node-lease, but missing configured
    //    AppConfig.webhook_critical_namespaces entry ("platform-critical").
    server.upsert_object(
        "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations",
        json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingWebhookConfiguration",
            "metadata": { "name": "core-custom-ns-webhook" },
            "webhooks": [{
                "name": "pods.platform.io",
                "failurePolicy": "Fail",
                "timeoutSeconds": 5,
                "namespaceSelector": {
                    "matchExpressions": [{
                        "key": "kubernetes.io/metadata.name",
                        "operator": "NotIn",
                        "values": ["kube-system", "kube-node-lease"]
                    }]
                },
                "clientConfig": {
                    "service": { "namespace": "default", "name": "core-svc", "port": 443 }
                },
                "rules": [{
                    "apiGroups": [""],
                    "apiVersions": ["v1"],
                    "operations": ["CREATE"],
                    "resources": ["pods"]
                }]
            }]
        }),
    );

    let tmp = tempfile::tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().join("home"));
    let kc = tmp.path().join("webhook-ctx.yaml");
    server.write_kubeconfig(&kc, "webhook-ctx-e2e").unwrap();

    let mut cfg = AppConfig::default();
    cfg.kubeconfig_paths.push(kc.to_string_lossy().into_owned());
    cfg.webhook_critical_namespaces = vec!["platform-critical".to_owned()];
    save_config_atomic(&paths, &cfg).unwrap();

    let backend = Arc::new(
        RealCoreBackend::new_with_paths(paths, Arc::new(MockKeychainBackend::new())).unwrap(),
    );

    let (tx, mut rx) = mpsc::channel(32);
    backend
        .execute(CoreCommand::ReloadKubeconfigs, tx, CancellationToken::new())
        .await
        .unwrap();
    let Some(CoreEvent::CatalogUpdated(entries)) = rx.recv().await else {
        panic!("expected CatalogUpdated");
    };
    let cid = entries[0].cluster_id.clone();

    let (tx, _rx) = mpsc::channel(32);
    backend
        .execute(
            CoreCommand::ConnectCluster {
                cluster_id: cid.clone(),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();

    let (tx, mut rx) = mpsc::channel(8);
    let res = backend
        .execute(
            CoreCommand::InspectWebhooks { cluster_id: cid },
            tx,
            CancellationToken::new(),
        )
        .await;
    assert!(
        res.is_ok(),
        "InspectWebhooks must succeed even when CRD list returns 403: {res:?}"
    );
    let Some(CoreEvent::WebhooksReady { report, .. }) = rx.recv().await else {
        panic!("expected WebhooksReady");
    };

    assert_eq!(report.info_count, 2);
    assert_eq!(report.warning_count, 1);
    assert_eq!(report.critical_count, 1);
    assert_eq!(report.fail_policy_count, 2);
    assert_eq!(report.ignore_policy_count, 2);
    let summary = report.summary_line();
    assert!(
        summary.contains("CRITICAL: 1"),
        "unexpected summary: {summary}"
    );
    assert!(
        summary.contains("WARNING: 1"),
        "unexpected summary: {summary}"
    );
    assert!(summary.contains("INFO: 2"), "unexpected summary: {summary}");

    // VMServiceScrape: CRD-only Namespaced + 5 existing objects -> Do NOT exclude kube-system!
    let vm = report
        .entries
        .iter()
        .find(|e| e.config_name == "vm-operator-webhook")
        .expect("vm-operator-webhook entry");
    assert_eq!(vm.risk, WebhookRiskLevel::Info);
    assert_eq!(vm.scope_class, WebhookScopeClass::CrdOnlyNamespaced);
    let vm_probe = vm
        .existing_objects_in_kube_system
        .as_ref()
        .expect("vm existing objects probe");
    assert_eq!(vm_probe.status, WebhookObjectProbeStatus::Counted);
    assert_eq!(vm_probe.total_count, 5);
    assert!(
        vm.remediation.contains("Do NOT exclude `kube-system`") && vm.remediation.contains('5'),
        "expected Do NOT exclude warning, got {:?}",
        vm.remediation
    );

    // KEDA: CRD-only Mixed + cluster_scoped_note populated + 0 objects in kube-system.
    let keda = report
        .entries
        .iter()
        .find(|e| e.config_name == "keda-admission")
        .expect("keda-admission entry");
    assert_eq!(keda.risk, WebhookRiskLevel::Info);
    assert_eq!(keda.scope_class, WebhookScopeClass::CrdOnlyMixed);
    assert!(keda.cluster_scoped_note.is_some());
    let keda_probe = keda
        .existing_objects_in_kube_system
        .as_ref()
        .expect("keda existing objects probe");
    assert_eq!(keda_probe.status, WebhookObjectProbeStatus::Counted);
    assert_eq!(keda_probe.total_count, 0);

    // Denied CRD: RBAC 403 mapped gracefully to SkippedNoPermission.
    let denied = report
        .entries
        .iter()
        .find(|e| e.config_name == "denied-crd-webhook")
        .expect("denied-crd-webhook entry");
    assert_eq!(denied.risk, WebhookRiskLevel::Warning);
    assert_eq!(denied.scope_class, WebhookScopeClass::CrdOnlyNamespaced);
    let denied_probe = denied
        .existing_objects_in_kube_system
        .as_ref()
        .expect("denied existing objects probe");
    assert_eq!(
        denied_probe.status,
        WebhookObjectProbeStatus::SkippedNoPermission
    );
    assert_eq!(denied_probe.display_summary(), "skipped/no-permission");

    // Core webhook: extra configured critical namespace "platform-critical" was wired from config.
    let core_entry = report
        .entries
        .iter()
        .find(|e| e.config_name == "core-custom-ns-webhook")
        .expect("core-custom-ns-webhook entry");
    assert_eq!(core_entry.risk, WebhookRiskLevel::Critical);
    assert!(
        core_entry.finding.contains("platform-critical")
            || core_entry.remediation.contains("platform-critical"),
        "expected platform-critical in core webhook finding: {:?} / {:?}",
        core_entry.finding,
        core_entry.remediation
    );

    server.shutdown();
}

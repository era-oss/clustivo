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
            CoreCommand::SaveConfig(cfg),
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
            CoreCommand::StartLogStream(LogStreamSpec {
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
            }),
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
        .execute(CoreCommand::SaveConfig(cfg), tx, CancellationToken::new())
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

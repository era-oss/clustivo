#![allow(clippy::unwrap_used, clippy::expect_used)]

//! End-to-end integration tests for Clustivo's Cross-Platform User-Space Daemon (`F-19`).
//!
//! Covers:
//! - Deterministic `build_id()` fingerprint format
//! - Bounded-line (`>= MAX_DAEMON_FRAME_BYTES`) pre-buffering rejection + K8s secret-safe NDJSON
//!   error scrubbing (`SafeNdjsonEnvelope` + `sanitize_serde_json_error`)
//! - Live `DaemonServer` + 2 concurrent `DaemonCoreBackend` clients: handshake, `HelloReject`,
//!   `GetStatus`, streaming `CoreCommand`s, per-request `Cancel` forwarding, and two-tier panic
//!   isolation keeping sibling clients healthy
//! - Pub/Sub retained snapshot replay (`DaemonStatus`, `ClusterState`, `PortForwards`,
//!   `BreakGlassState`; non-retained `ErrorLogs`) + drop-oldest lag accounting (`dropped > 0`)
//! - Daemon-owned Port-Forward persistence across client disconnect & reconnect (`test-support`)
//! - `prepare_daemon_for_self_update_endpoint` cleanly stopping a live server and releasing IPC
//!   socket & PID file
//! - Always Keep-Alive teardown policy (`evaluate_gui_daemon_teardown_policy` +
//!   `shutdown_daemon_if_idle_on_gui_quit`)
//! - Exhaustive `is_idempotent_retryable_command` matrix (zero post-dispatch mutation retry)
//! - `CLUSTIVO_NO_DAEMON=1` & `daemon_enabled = false` standalone fallback

use std::sync::Arc;
use std::time::Duration;

use clustivo_core::daemon::{
    ClientFrame, DAEMON_PROTOCOL_VERSION, DaemonClientConfig, DaemonEndpoint, DaemonPushPayload,
    DaemonServer, DaemonServerConfig, DaemonTopic, DaemonTopicSet, DaemonUpdatePrepOutcome,
    GuiDaemonQuitAction, MAX_DAEMON_FRAME_BYTES, ServerFrame, build_id,
    connect_cli_or_fallback_with_paths, connect_existing, connect_gui_or_fallback_with_paths,
    connect_or_spawn, evaluate_gui_daemon_teardown_policy, extract_safe_ndjson_envelope,
    is_daemon_build_mismatch_error, is_idempotent_retryable_command, is_no_daemon_env_set,
    prepare_daemon_for_self_update_endpoint, read_bounded_line, read_frame,
    sanitize_serde_json_error, shutdown_daemon_if_idle_on_gui_quit, write_frame,
};
use clustivo_core::{BackendMode, CoreBackend, MockCoreBackend, RealCoreBackend};
use clustivo_platform::daemon_transport::{DaemonListener, connect_stream};
use clustivo_platform::{
    LATEST_SCHEMA_VERSION, MockKeychainBackend, StandardPaths, save_config_atomic,
};
use clustivo_types::{
    AppConfig, AppErrorLogEntry, AppErrorLogOrigin, AppErrorSeverity, AppErrorSource, AppProject,
    BreakGlassDuration, BreakGlassUnlockState, ClusterConnectionState, ClusterId,
    ClusterWorkspaceDef, CoreCommand, CoreEvent, DaemonClientKind, DaemonStatusInfo, ErrorKind,
    GlobalSearchQuery, ObjectKey, PortForwardId, PortForwardSpec, PortForwardState,
    PortForwardStatus, PortForwardTarget, ResourceKindRef,
};
use tokio::io::BufReader;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[cfg(unix)]
fn create_test_endpoint(tag: &str) -> (tempfile::TempDir, StandardPaths, DaemonEndpoint) {
    let base = std::env::var_os("TMPDIR")
        .map(std::path::PathBuf::from)
        .filter(|p| p.as_os_str().len() <= 40 && p.is_dir())
        .unwrap_or_else(|| std::path::PathBuf::from("/tmp"));
    let tmp = tempfile::Builder::new()
        .prefix("cld-")
        .tempdir_in(&base)
        .expect("create short tempdir for Unix socket sun_path limit");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let sock_dir = tmp.path().join("s");
    clustivo_platform::ensure_secure_socket_dir(&sock_dir).expect("create secure sock dir");
    let endpoint = DaemonEndpoint::Unix(sock_dir.join(format!("{tag}.sock")));
    (tmp, paths, endpoint)
}

#[cfg(windows)]
fn create_test_endpoint(tag: &str) -> (tempfile::TempDir, StandardPaths, DaemonEndpoint) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static PIPE_SEQ: AtomicU64 = AtomicU64::new(1);

    let tmp = tempfile::tempdir().expect("create tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let seq = PIPE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pipe = format!(r"\\.\pipe\clustivo-int-{}-{tag}-{seq}", std::process::id());
    (tmp, paths, DaemonEndpoint::WindowsPipe(pipe))
}

async fn spawn_test_daemon(
    paths: &StandardPaths,
    endpoint: DaemonEndpoint,
) -> (
    Arc<RealCoreBackend>,
    Arc<clustivo_core::daemon::DaemonEventBus>,
    CancellationToken,
    tokio::task::JoinHandle<Result<(), clustivo_types::AppError>>,
    Arc<DaemonServerTestHandle>,
) {
    let backend = Arc::new(
        RealCoreBackend::new_with_paths(paths.clone(), Arc::new(MockKeychainBackend::new()))
            .expect("init RealCoreBackend"),
    );
    let cfg = DaemonServerConfig::new(endpoint).with_pid_path(paths.daemon_pid_path());
    let server = DaemonServer::bind(cfg, Arc::clone(&backend))
        .await
        .expect("bind DaemonServer");
    let bus = server.event_bus();
    let shutdown = server.shutdown_token();
    let test_handle = Arc::new(DaemonServerTestHandle { _dummy: () });
    let handle = tokio::spawn(async move { server.serve().await });
    (backend, bus, shutdown, handle, test_handle)
}

struct DaemonServerTestHandle {
    _dummy: (),
}

#[test]
fn build_fingerprint_is_deterministic_and_well_formed() {
    let fp = build_id();
    assert!(
        fp.starts_with(&format!(
            "core:{}-p{DAEMON_PROTOCOL_VERSION}-",
            env!("CARGO_PKG_VERSION")
        )),
        "unexpected build_id format: {fp}"
    );
    assert_eq!(fp, build_id());
    let suffix = fp.rsplit('-').next().expect("hex suffix");
    assert_eq!(suffix.len(), 32);
    assert!(suffix.chars().all(|c| c.is_ascii_hexdigit()));
}

#[tokio::test]
async fn protocol_bounded_line_rejects_oversized_and_scrubs_k8s_secrets() {
    // 1. Pre-buffering rejection at MAX_DAEMON_FRAME_BYTES ceiling.
    let huge = vec![b'a'; MAX_DAEMON_FRAME_BYTES + 32];
    let mut reader = BufReader::new(huge.as_slice());
    let err = read_bounded_line(&mut reader, MAX_DAEMON_FRAME_BYTES)
        .await
        .expect_err("payload >= MAX_DAEMON_FRAME_BYTES must be rejected before buffering");
    assert_eq!(err.kind, ErrorKind::Validation);
    assert!(err.message.contains("exceeded"));

    // 2. Malformed SecretRevealed & PatchSecretData frames never leak secret material.
    let secret_token = "ghp_SuperSecretK8sCredentialToken99887766";
    let malformed_secret_frame = format!(
        r#"{{"type":"command_event","req_id":77,"event":{{"event":"secret_revealed","data":{{"key":"{secret_token}","decoded_keys":"not-a-map"}}}}}}"#
    );
    let env = extract_safe_ndjson_envelope(&malformed_secret_frame);
    assert_eq!(env.frame_type.as_deref(), Some("command_event"));
    assert_eq!(env.variant.as_deref(), Some("secret_revealed"));
    assert_eq!(env.req_id, Some(77));

    let wire = format!("{malformed_secret_frame}\n");
    let mut frame_reader = BufReader::new(wire.as_bytes());
    let parse_err = read_frame::<_, ServerFrame>(&mut frame_reader)
        .await
        .expect_err("malformed SecretRevealed must fail parsing");
    assert!(
        !parse_err.message.contains(secret_token),
        "raw secret leaked in parse error: {}",
        parse_err.message
    );
    assert!(parse_err.message.contains("req_id=77"));
    assert!(parse_err.message.contains("variant=secret_revealed"));

    // 3. Backtick-quoted unknown variant errors are also scrubbed.
    let bad_variant_secret = "Bearer_TopSecretKubeToken_XYZ";
    let bad_json = format!(r#"{{"type":"{bad_variant_secret}"}}"#);
    let raw_serde_err =
        serde_json::from_str::<ClientFrame>(&bad_json).expect_err("unknown variant fails");
    let sanitized = sanitize_serde_json_error(&raw_serde_err);
    assert!(
        !sanitized.contains(bad_variant_secret),
        "backticked secret leaked in sanitized serde_json error: {sanitized}"
    );
}

#[tokio::test]
async fn live_daemon_concurrent_clients_cancel_and_panic_isolation() {
    let (_tmp, paths, endpoint) = create_test_endpoint("multi");
    let backend = Arc::new(
        RealCoreBackend::new_with_paths(paths.clone(), Arc::new(MockKeychainBackend::new()))
            .expect("init backend"),
    );
    let server_cfg =
        DaemonServerConfig::new(endpoint.clone()).with_pid_path(paths.daemon_pid_path());
    let server = DaemonServer::bind(server_cfg, Arc::clone(&backend))
        .await
        .expect("bind server");
    // Arm deterministic one-shot panic inside inner task for client1's req_id == 4
    // (client1 allocates: 1=Ping, 2=GetStatus, 3=SaveAppProject, 4=ListAppProjects).
    server.set_test_panic_req_id(4);
    let shutdown = server.shutdown_token();
    let server_task = tokio::spawn(async move { server.serve().await });

    // 1. Handshake mismatch rejection check (`HelloReject { build_mismatch: true }`).
    {
        let mut raw_stream = connect_stream(&endpoint).await.expect("raw connect");
        write_frame(
            &mut raw_stream,
            &ClientFrame::Hello {
                protocol_version: DAEMON_PROTOCOL_VERSION,
                client_kind: DaemonClientKind::Cli,
                app_version: "0.0.1".to_owned(),
                build_id: "core:0.0.1-p1-00000000000000000000000000000000".to_owned(),
                schema_version: LATEST_SCHEMA_VERSION,
                allow_build_mismatch: false,
            },
        )
        .await
        .expect("write mismatch Hello");
        let mut r = BufReader::new(&mut raw_stream);
        let reply = read_frame::<_, ServerFrame>(&mut r)
            .await
            .expect("read HelloReject")
            .expect("expected frame");
        assert!(matches!(
            reply,
            ServerFrame::HelloReject {
                build_mismatch: true,
                daemon_schema_version,
                ..
            } if daemon_schema_version == LATEST_SCHEMA_VERSION
        ));
    }

    // 2. Connect two concurrent DaemonCoreBackend clients.
    let client1 = connect_existing(&endpoint, DaemonClientKind::Gui)
        .await
        .expect("connect client1");
    let client2 = connect_existing(&endpoint, DaemonClientKind::Cli)
        .await
        .expect("connect client2");

    assert!(matches!(client1.backend_mode(), BackendMode::Daemon { .. }));
    assert!(matches!(client2.backend_mode(), BackendMode::Daemon { .. }));
    client1.ping().await.expect("client1 ping");
    client2.ping().await.expect("client2 ping");

    let status = client1.daemon_status().await.expect("daemon_status");
    assert!(status.running);
    assert_eq!(status.pid, Some(std::process::id()));
    assert_eq!(status.connected_clients, 2);

    // 3. Client 1 req_id=3: normal SaveAppProject -> succeeds and persists in shared SQLite.
    let (tx1, mut rx1) = mpsc::channel(16);
    client1
        .execute(
            CoreCommand::SaveAppProject(AppProject {
                id: "proj-payments".to_owned(),
                name: "Payments".to_owned(),
                ..AppProject::default()
            }),
            tx1,
            CancellationToken::new(),
        )
        .await
        .expect("client1 SaveAppProject req_id=3");
    // Wait until event received.
    let mut saw_project = false;
    while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(500), rx1.recv()).await {
        if let CoreEvent::AppProjectsUpdated(projects) = ev
            && projects.iter().any(|p| p.id == "proj-payments")
        {
            saw_project = true;
            break;
        }
    }
    assert!(saw_project, "client1 must receive AppProjectsUpdated");

    // 4. Client 1 req_id=4 triggers an injected panic inside the inner server task!
    // Two-tier panic isolation must return an error ONLY to req_id=4 while keeping client1,
    // client2, and the daemon completely healthy!
    let (panic_tx, _panic_rx) = mpsc::channel(8);
    let panic_err = client1
        .execute(
            CoreCommand::ListAppProjects,
            panic_tx,
            CancellationToken::new(),
        )
        .await
        .expect_err("req_id=4 should fail with panic error");
    assert_eq!(panic_err.kind, ErrorKind::Internal);
    assert!(
        panic_err.message.contains("panicked"),
        "expected panic error message, got: {}",
        panic_err.message
    );

    // 5. Both Client 1 (req_id=5+) and Client 2 remain healthy and see the shared SQLite state!
    let (tx2, mut rx2) = mpsc::channel(16);
    client2
        .execute(CoreCommand::ListAppProjects, tx2, CancellationToken::new())
        .await
        .expect("client2 remains healthy after client1 panic");
    let mut client2_saw_project = false;
    while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(500), rx2.recv()).await {
        if let CoreEvent::AppProjectsUpdated(projects) = ev
            && projects.iter().any(|p| p.id == "proj-payments")
        {
            client2_saw_project = true;
            break;
        }
    }
    assert!(
        client2_saw_project,
        "client2 must observe shared SQLite project written by client1"
    );

    // 6. Client 1 starts a streaming WatchCatalog and cancels it via CancellationToken ->
    // Cancel frame forwarded cleanly, client1 stays usable afterward!
    let watch_cancel = CancellationToken::new();
    let (w_tx, _w_rx) = mpsc::channel(8);
    let cancel_trigger = watch_cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        cancel_trigger.cancel();
    });
    let watch_res = tokio::time::timeout(
        Duration::from_secs(3),
        client1.watch_kubeconfig_catalog(w_tx, watch_cancel),
    )
    .await
    .expect("cancelled WatchCatalog must return promptly");
    assert!(
        watch_res.is_ok()
            || matches!(
                watch_res,
                Err(ref e) if e.kind == ErrorKind::Cancelled
            ),
        "unexpected WatchCatalog cancel result: {watch_res:?}"
    );
    client1
        .ping()
        .await
        .expect("client1 stays healthy after cancel");

    // 7. Client shutdown closes only client IPC, NOT the daemon!
    client1.shutdown().await;
    client2
        .ping()
        .await
        .expect("daemon stays alive after client1 closes");
    client2.shutdown().await;

    shutdown.cancel();
    server_task
        .await
        .expect("server join")
        .expect("server clean exit");
}

#[tokio::test]
async fn pubsub_retained_snapshot_replay_and_drop_oldest_lag_accounting() {
    let (_tmp, paths, endpoint) = create_test_endpoint("pubsub");
    let backend = Arc::new(
        RealCoreBackend::new_with_paths(paths.clone(), Arc::new(MockKeychainBackend::new()))
            .expect("init backend"),
    );
    let server = DaemonServer::bind(DaemonServerConfig::new(endpoint.clone()), backend)
        .await
        .expect("bind server")
        .with_event_bus_capacity_for_test(4);
    let bus = server.event_bus();
    let shutdown = server.shutdown_token();
    let server_task = tokio::spawn(async move { server.serve().await });

    // Publish retained snapshots & a non-retained error log BEFORE the client subscribes.
    bus.publish(DaemonPushPayload::ClusterState {
        cluster_id: ClusterId::from("prod-us"),
        state: ClusterConnectionState::Connected,
        version: Some("v1.35.5".to_owned()),
    });
    bus.publish(DaemonPushPayload::PortForwardUpdated(PortForwardStatus {
        spec: PortForwardSpec {
            id: PortForwardId::new("pf-api"),
            cluster_id: ClusterId::from("prod-us"),
            namespace: "default".to_owned(),
            target: PortForwardTarget::Pod {
                name: "api-0".to_owned(),
                remote_port: 8080,
            },
            local_host: "127.0.0.1".to_owned(),
            local_port: 18080,
            friendly_alias: None,
            auto_reconnect: true,
            allow_non_loopback: false,
        },
        bound_local_port: 18080,
        resolved_pod_name: Some("api-0".to_owned()),
        state: PortForwardState::Active,
        active_connections: 0,
        bytes_in: 0,
        bytes_out: 0,
        started_at_epoch_ms: 1_766_000_000_000,
        total_connections: 0,
        failed_dials: 0,
        tx_bytes_per_sec: 0,
        rx_bytes_per_sec: 0,
        last_error: None,
    }));
    bus.publish(DaemonPushPayload::BreakGlassState(vec![
        BreakGlassUnlockState {
            cluster_id: ClusterId::from("prod-us"),
            cluster_name: "Production US".to_owned(),
            unlocked_at_epoch_ms: 1_766_000_000_000,
            expires_at_epoch_ms: 1_766_000_900_000,
            duration: BreakGlassDuration::Minutes15,
            reason: Some("incident".to_owned()),
        },
    ]));
    bus.publish(DaemonPushPayload::ErrorLog(AppErrorLogEntry {
        id: 1,
        timestamp_epoch_ms: 1_766_000_000_000,
        severity: AppErrorSeverity::Error,
        source: AppErrorSource::Core,
        target: "clustivo_core::daemon".to_owned(),
        error_kind: None,
        error_code: None,
        os_errno: None,
        cluster_id: None,
        message: "old error must not replay".to_owned(),
        detail: None,
        callsite: None,
        thread_name: None,
        span_trace: Vec::new(),
        session_id: None,
        app_version: None,
        schema_version: None,
        origin: AppErrorLogOrigin::Live,
        occurrence_count: 1,
        first_seen_epoch_ms: None,
        last_seen_epoch_ms: None,
    }));

    let client = connect_existing(&endpoint, DaemonClientKind::Gui)
        .await
        .expect("connect client");
    let mut push_rx = client
        .subscribe_events(DaemonTopicSet::all())
        .await
        .expect("subscribe all topics");

    let mut saw_status = false;
    let mut saw_cluster = false;
    let mut saw_pf_snapshot = false;
    let mut saw_break_glass = false;
    let mut saw_historical_error = false;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !(saw_status && saw_cluster && saw_pf_snapshot && saw_break_glass)
        && tokio::time::Instant::now() < deadline
    {
        match tokio::time::timeout(Duration::from_millis(250), push_rx.recv()).await {
            Ok(Ok(ev)) => match ev.payload {
                DaemonPushPayload::DaemonStatus(_) => saw_status = true,
                DaemonPushPayload::ClusterState { cluster_id, .. }
                    if cluster_id == ClusterId::from("prod-us") =>
                {
                    saw_cluster = true;
                }
                DaemonPushPayload::PortForwardSnapshot(list)
                    if list.len() == 1 && list[0].spec.id == PortForwardId::new("pf-api") =>
                {
                    saw_pf_snapshot = true;
                }
                DaemonPushPayload::BreakGlassState(list) if list.len() == 1 => {
                    saw_break_glass = true;
                }
                DaemonPushPayload::ErrorLog(_) => saw_historical_error = true,
                _ => {}
            },
            _ => break,
        }
    }

    assert!(saw_status, "expected retained DaemonStatus replay");
    assert!(saw_cluster, "expected retained ClusterState replay");
    assert!(
        saw_pf_snapshot,
        "expected retained PortForwardSnapshot replay"
    );
    assert!(saw_break_glass, "expected retained BreakGlassState replay");
    assert!(
        !saw_historical_error,
        "ErrorLogs topic must not replay historical entries"
    );

    // Verify drop-oldest lag accounting on a slow raw subscriber (ring capacity = 4).
    let mut slow_rx = bus.subscribe_raw();
    for i in 1..=12u64 {
        bus.publish(DaemonPushPayload::DaemonStatus(DaemonStatusInfo {
            uptime_secs: i,
            ..DaemonStatusInfo::default()
        }));
    }
    match slow_rx.recv().await {
        Err(tokio::sync::broadcast::error::RecvError::Lagged(dropped)) => {
            assert!(dropped >= 8, "expected drop-oldest lag >= 8, got {dropped}");
        }
        other => panic!("expected broadcast Lagged error, got {other:?}"),
    }

    client.shutdown().await;
    shutdown.cancel();
    server_task
        .await
        .expect("server join")
        .expect("server exit");
}

#[tokio::test]
async fn prepare_daemon_for_self_update_stops_live_server_and_releases_socket() {
    let (_tmp, paths, endpoint) = create_test_endpoint("selfupd");
    let pid_path = paths.daemon_pid_path();
    let (_backend, _bus, _shutdown, server_task, _test_handle) =
        spawn_test_daemon(&paths, endpoint.clone()).await;

    assert!(pid_path.exists(), "daemon.pid should exist while serving");

    let outcome = prepare_daemon_for_self_update_endpoint(&endpoint, false)
        .await
        .expect("prepare_daemon_for_self_update must stop idle server cleanly");
    assert_eq!(
        outcome,
        DaemonUpdatePrepOutcome::StoppedGracefully {
            pid: std::process::id()
        }
    );

    tokio::time::timeout(Duration::from_secs(3), server_task)
        .await
        .expect("server task should exit promptly after shutdown")
        .expect("server join")
        .expect("server clean Ok");

    // Socket & PID file are cleanly released.
    assert!(
        connect_stream(&endpoint).await.is_err(),
        "endpoint must be closed after prepare_daemon_for_self_update"
    );
    assert!(
        !pid_path.exists(),
        "daemon.pid must be removed after server exit"
    );

    // Calling again when stopped reports NotRunning cleanly.
    let second = prepare_daemon_for_self_update_endpoint(&endpoint, false)
        .await
        .expect("second self-update prep should succeed");
    assert_eq!(second, DaemonUpdatePrepOutcome::NotRunning);
}

#[tokio::test]
async fn always_keep_alive_policy_and_gui_quit_teardown_behavior() {
    let default_cfg = AppConfig::default();
    assert!(
        default_cfg.daemon_keep_alive_on_close,
        "Always Keep-Alive must be default true"
    );

    let idle_status = DaemonStatusInfo {
        running: true,
        pid: Some(4242),
        connected_clients: 1,
        keep_alive_on_gui_close: false,
        ..DaemonStatusInfo::default()
    };
    assert_eq!(
        evaluate_gui_daemon_teardown_policy(&default_cfg, &idle_status),
        GuiDaemonQuitAction::KeepRunningPolicyEnabled
    );

    // Live server verification:
    // 1. With default Always Keep-Alive (`daemon_keep_alive_on_close = true`), quitting GUI leaves
    //    the daemon alive!
    let (_tmp, paths, endpoint) = create_test_endpoint("quitpol");
    let cfg = AppConfig {
        daemon_keep_alive_on_close: false,
        ..AppConfig::default()
    };
    save_config_atomic(&paths, &cfg).expect("save config");

    let (_backend, _bus, _shutdown, server_task, _test_handle) =
        spawn_test_daemon(&paths, endpoint.clone()).await;

    let client = connect_existing(&endpoint, DaemonClientKind::Gui)
        .await
        .expect("connect gui client");
    let ctrl = client.daemon_control().expect("daemon_control");

    // Keep-alive enabled in config -> keeps daemon running!
    let action_keep = shutdown_daemon_if_idle_on_gui_quit(
        Arc::clone(&ctrl),
        &AppConfig::default(),
        Duration::from_secs(2),
    )
    .await;
    assert_eq!(action_keep, GuiDaemonQuitAction::KeepRunningPolicyEnabled);
    client
        .ping()
        .await
        .expect("daemon must still be alive under Always Keep-Alive");

    // Keep-alive disabled AND daemon idle -> shuts down cleanly!
    let action_stop = shutdown_daemon_if_idle_on_gui_quit(ctrl, &cfg, Duration::from_secs(3)).await;
    assert_eq!(action_stop, GuiDaemonQuitAction::ShutdownAndWait);
    client.shutdown().await;

    tokio::time::timeout(Duration::from_secs(3), server_task)
        .await
        .expect("server exits after idle quit shutdown")
        .expect("join")
        .expect("ok");
}

#[test]
fn idempotent_retryable_command_never_retries_mutations_or_f20_writes() {
    let cid = ClusterId::from("prod-eu");
    let key = ObjectKey {
        cluster_id: cid.clone(),
        kind: ResourceKindRef::pod(),
        namespace: Some("payments".to_owned()),
        name: "checkout-0".to_owned(),
        ..ObjectKey::default()
    };

    // Read-only commands are retryable.
    assert!(is_idempotent_retryable_command(
        &CoreCommand::GetDaemonStatus
    ));
    assert!(is_idempotent_retryable_command(
        &CoreCommand::ComputeYamlBlame { key: key.clone() }
    ));
    assert!(is_idempotent_retryable_command(
        &CoreCommand::ScanOrphanedResources {
            cluster_id: cid.clone(),
            namespace: None,
            include_kinds: Vec::new(),
        }
    ));
    assert!(is_idempotent_retryable_command(
        &CoreCommand::InspectPolicyReports {
            cluster_id: cid.clone(),
            namespace: None,
        }
    ));
    assert!(is_idempotent_retryable_command(
        &CoreCommand::AnalyzeAttackPaths {
            cluster_id: cid.clone(),
            namespace: None,
        }
    ));
    assert!(is_idempotent_retryable_command(
        &CoreCommand::PreviewResizePodInPlace {
            key: key.clone(),
            container_resizes: Vec::new(),
        }
    ));
    assert!(is_idempotent_retryable_command(
        &CoreCommand::ComputePodStartupWaterfall { key: key.clone() }
    ));
    assert!(is_idempotent_retryable_command(
        &CoreCommand::BuildIncidents {
            cluster_id: cid.clone(),
            namespace: None,
        }
    ));
    assert!(is_idempotent_retryable_command(
        &CoreCommand::ComputePvcDiskUsage {
            cluster_id: cid.clone(),
            namespace: None,
        }
    ));
    assert!(is_idempotent_retryable_command(
        &CoreCommand::GlobalSearchAcrossClusters(GlobalSearchQuery::default())
    ));

    // Mutations & state-changing commands NEVER auto-retry post-dispatch.
    let mutations = [
        CoreCommand::ScaleWorkload {
            key: key.clone(),
            replicas: 5,
        },
        CoreCommand::DeleteResource {
            key: key.clone(),
            force: false,
            confirmation_name: Some("checkout-0".to_owned()),
        },
        CoreCommand::DeleteOrphanedResources {
            cluster_id: cid.clone(),
            keys: vec![key.clone()],
            confirmation_name: Some("prod-eu".to_owned()),
        },
        CoreCommand::ResizePodInPlace {
            key: key.clone(),
            container_resizes: Vec::new(),
            confirmation_name: Some("checkout-0".to_owned()),
        },
        CoreCommand::UpdatePvcVolumeAttributesClass {
            key: key.clone(),
            class_name: "gp3-high-iops".to_owned(),
            confirmation_name: None,
        },
        CoreCommand::SaveClusterWorkspace(ClusterWorkspaceDef::default()),
        CoreCommand::DeleteClusterWorkspace {
            workspace_id: "ws-1".to_owned(),
        },
        CoreCommand::UnlockClusterTemporarily {
            cluster_id: cid.clone(),
            confirmation_name: "prod-eu".to_owned(),
            duration: BreakGlassDuration::Minutes15,
            reason: None,
        },
        CoreCommand::RelockCluster {
            cluster_id: cid.clone(),
        },
        CoreCommand::StopDaemon,
        CoreCommand::RestartDaemon,
    ];
    for cmd in &mutations {
        assert!(
            !is_idempotent_retryable_command(cmd),
            "command must NOT auto-retry post-dispatch: {cmd:?}"
        );
    }
}

#[tokio::test]
async fn no_daemon_env_and_disabled_config_fall_back_to_standalone() {
    // Subprocess branch verifying genuine `CLUSTIVO_NO_DAEMON=1` env var handling with ZERO unsafe!
    if std::env::var("CLUSTIVO_TEST_NO_DAEMON_CHILD").as_deref() == Ok("1") {
        assert!(
            is_no_daemon_env_set(),
            "child process must observe CLUSTIVO_NO_DAEMON=1"
        );
        let paths = StandardPaths::resolve().expect("resolve child paths");
        let gui_backend = connect_gui_or_fallback_with_paths(&paths, false)
            .await
            .expect("GUI fallback");
        assert_eq!(gui_backend.backend_mode(), BackendMode::Standalone);
        assert!(gui_backend.daemon_control().is_none());

        let cli_backend = connect_cli_or_fallback_with_paths(&paths, false, false)
            .await
            .expect("CLI fallback");
        assert_eq!(cli_backend.backend_mode(), BackendMode::Standalone);
        return;
    }

    let (tmp, paths, endpoint) = create_test_endpoint("nodaemon");
    let (_backend, _bus, shutdown, server_task, _test_handle) =
        spawn_test_daemon(&paths, endpoint.clone()).await;

    // 1. Explicit `no_daemon = true` bypasses live daemon -> Standalone.
    let direct_no_daemon = connect_gui_or_fallback_with_paths(&paths, true)
        .await
        .expect("no_daemon flag fallback");
    assert_eq!(direct_no_daemon.backend_mode(), BackendMode::Standalone);

    // 2. Spawn self test binary with `CLUSTIVO_NO_DAEMON=1` while daemon is live -> Standalone!
    let exe = std::env::current_exe().expect("current test exe");
    let output = tokio::process::Command::new(exe)
        .args([
            "--exact",
            "no_daemon_env_and_disabled_config_fall_back_to_standalone",
            "--nocapture",
        ])
        .env("CLUSTIVO_TEST_NO_DAEMON_CHILD", "1")
        .env("CLUSTIVO_NO_DAEMON", "1")
        .env("CLUSTIVO_HOME", tmp.path())
        .env("CLUSTIVO_DAEMON_SOCKET", endpoint.as_path())
        .output()
        .await
        .expect("spawn CLUSTIVO_NO_DAEMON=1 child probe");
    assert!(
        output.status.success(),
        "CLUSTIVO_NO_DAEMON=1 child probe failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    // 3. `daemon_enabled = false` in config.toml forces Standalone.
    let disabled_cfg = AppConfig {
        daemon_enabled: false,
        ..AppConfig::default()
    };
    save_config_atomic(&paths, &disabled_cfg).expect("save disabled daemon config");
    let disabled_backend = connect_gui_or_fallback_with_paths(&paths, false)
        .await
        .expect("disabled config fallback");
    assert_eq!(disabled_backend.backend_mode(), BackendMode::Standalone);

    // 4. Standalone RealCoreBackend & MockCoreBackend handle GetDaemonStatus/StopDaemon/RestartDaemon cleanly.
    let (tx, mut rx) = mpsc::channel(8);
    disabled_backend
        .execute(CoreCommand::GetDaemonStatus, tx, CancellationToken::new())
        .await
        .expect("standalone GetDaemonStatus");
    assert!(matches!(
        rx.recv().await,
        Some(CoreEvent::DaemonStatusUpdated(info)) if !info.running && info.pid.is_none()
    ));

    let mock = MockCoreBackend::new();
    let (mtx, mut mrx) = mpsc::channel(8);
    mock.execute(CoreCommand::GetDaemonStatus, mtx, CancellationToken::new())
        .await
        .expect("mock GetDaemonStatus");
    assert!(matches!(
        mrx.recv().await,
        Some(CoreEvent::DaemonStatusUpdated(info)) if !info.running
    ));

    shutdown.cancel();
    server_task
        .await
        .expect("server join")
        .expect("server exit");
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn daemon_port_forward_and_warm_cluster_survive_client_disconnect_and_reconnect() {
    use clustivo_k8s::fakekube::FakeKubeServer;
    use clustivo_types::{ClusterEnvironment, ClusterUserSettings};

    let (tmp, paths, endpoint) = create_test_endpoint("pfpersist");
    let kube = FakeKubeServer::start().await.expect("start FakeKubeServer");
    let kc_path = tmp.path().join("kubeconfig.yaml");
    kube.write_kubeconfig(&kc_path, "daemon-dev")
        .expect("write kubeconfig");

    let cfg = AppConfig {
        kubeconfig_paths: vec![kc_path.to_string_lossy().into_owned()],
        ..AppConfig::default()
    };
    save_config_atomic(&paths, &cfg).expect("save config");

    let backend = Arc::new(
        RealCoreBackend::new_with_paths(paths.clone(), Arc::new(MockKeychainBackend::new()))
            .expect("init backend"),
    );
    let server = DaemonServer::bind(
        DaemonServerConfig::new(endpoint.clone()),
        Arc::clone(&backend),
    )
    .await
    .expect("bind DaemonServer");
    let shutdown = server.shutdown_token();
    let server_task = tokio::spawn(async move { server.serve().await });

    // Client 1 connects, reloads kubeconfigs, connects cluster, and starts a PortForward.
    let client1 = connect_existing(&endpoint, DaemonClientKind::Gui)
        .await
        .expect("connect client1");

    let (cat_tx, mut cat_rx) = mpsc::channel(16);
    client1
        .execute(
            CoreCommand::ReloadKubeconfigs,
            cat_tx,
            CancellationToken::new(),
        )
        .await
        .expect("ReloadKubeconfigs");
    let cid = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(ev) = cat_rx.recv().await {
            if let CoreEvent::CatalogUpdated(entries) = ev
                && let Some(first) = entries.first()
            {
                return first.cluster_id.clone();
            }
        }
        panic!("expected CatalogUpdated with cluster");
    })
    .await
    .expect("catalog timeout");

    let mut writable_cfg = client1.config();
    writable_cfg.cluster_overrides.insert(
        cid.clone(),
        ClusterUserSettings {
            environment: ClusterEnvironment::Development,
            read_only: false,
            ..ClusterUserSettings::default()
        },
    );
    let (s_tx, _s_rx) = mpsc::channel(8);
    client1
        .execute(
            CoreCommand::SaveConfig(Box::new(writable_cfg)),
            s_tx,
            CancellationToken::new(),
        )
        .await
        .expect("SaveConfig");

    let (conn_tx, _conn_rx) = mpsc::channel(32);
    client1
        .execute(
            CoreCommand::ConnectCluster {
                cluster_id: cid.clone(),
            },
            conn_tx,
            CancellationToken::new(),
        )
        .await
        .expect("ConnectCluster");

    let pf_id = PortForwardId::new("pf:daemon-survives-close");
    let pf_start_at = std::time::Instant::now();
    let (pf_tx, mut pf_rx) = mpsc::channel(16);
    client1
        .execute(
            CoreCommand::StartPortForward(PortForwardSpec {
                id: pf_id.clone(),
                cluster_id: cid.clone(),
                namespace: "default".to_owned(),
                target: PortForwardTarget::Pod {
                    name: "web-0".to_owned(),
                    remote_port: 8080,
                },
                local_host: "127.0.0.1".to_owned(),
                local_port: 0,
                friendly_alias: Some("web".to_owned()),
                auto_reconnect: false,
                allow_non_loopback: false,
            }),
            pf_tx,
            CancellationToken::new(),
        )
        .await
        .expect("StartPortForward");
    assert!(
        pf_start_at.elapsed() < Duration::from_millis(1_500),
        "daemon StartPortForward must not stall on 2s forwarder drain timeout (elapsed={:?})",
        pf_start_at.elapsed()
    );

    // Also poll metrics and watch Pods briefly so the daemon warms its in-memory snapshot.
    let (m_tx, _m_rx) = mpsc::channel(16);
    client1
        .execute(
            CoreCommand::PollMetrics {
                cluster_id: cid.clone(),
                namespace: None,
            },
            m_tx,
            CancellationToken::new(),
        )
        .await
        .expect("PollMetrics");
    let watch_cancel = CancellationToken::new();
    let (w_tx, mut w_rx) = mpsc::channel(32);
    let w_cancel = watch_cancel.clone();
    let watch_fut = client1.execute(
        CoreCommand::WatchResourceKind {
            cluster_ids: vec![cid.clone()],
            kind: clustivo_types::ResourceKindRef::pod(),
            namespace: None,
            namespaces: Vec::new(),
        },
        w_tx,
        w_cancel,
    );
    let recv_fut = async {
        tokio::time::timeout(Duration::from_secs(3), async {
            while let Some(ev) = w_rx.recv().await {
                if matches!(ev, CoreEvent::ResourceBatch { .. }) {
                    break;
                }
            }
        })
        .await
        .expect("initial Pod watch batch");
        watch_cancel.cancel();
    };
    let (_, ()) = tokio::join!(watch_fut, recv_fut);

    let bound_port = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(ev) = pf_rx.recv().await {
            if let CoreEvent::PortForwardUpdated(st) = ev
                && st.bound_local_port > 0
            {
                return st.bound_local_port;
            }
        }
        0
    })
    .await
    .expect("initial PortForwardUpdated timeout");
    assert!(bound_port > 0, "expected bound local port > 0");

    // Client 1 disconnects completely (simulating GUI window close!).
    client1.shutdown().await;
    drop(client1);

    // Wait briefly for server disconnect bookkeeping, then verify tunnel TCP listener AND
    // warm cluster are STILL alive on the daemon!
    tokio::time::timeout(Duration::from_secs(2), async {
        while backend.daemon_runtime_metrics().1 != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("daemon must retain active port-forward");

    let (connected_clusters, active_pfs, _ssh, _mcp) = backend.daemon_runtime_metrics();
    assert_eq!(
        connected_clusters, 1,
        "cluster must remain warm after GUI close"
    );
    assert_eq!(active_pfs, 1, "port-forward must survive GUI close");

    let tcp_probe = tokio::net::TcpStream::connect(("127.0.0.1", bound_port)).await;
    assert!(
        tcp_probe.is_ok(),
        "local port-forward TCP listener on 127.0.0.1:{bound_port} must stay listening after client1 disconnects"
    );
    drop(tcp_probe);

    // Client 2 reconnects (simulating GUI reopen) and immediately receives retained PortForwardSnapshot!
    let client2 = connect_existing(&endpoint, DaemonClientKind::Gui)
        .await
        .expect("connect client2");
    let status2 = client2.daemon_status().await.expect("status2");
    assert_eq!(status2.connected_clusters, 1);
    assert_eq!(status2.active_port_forwards, 1);

    let mut push_rx2 = client2
        .subscribe_events(DaemonTopicSet::from(DaemonTopic::PortForwards))
        .await
        .expect("subscribe PortForwards");
    let replayed = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Ok(ev) = push_rx2.recv().await
                && let DaemonPushPayload::PortForwardSnapshot(list) = ev.payload
            {
                return list;
            }
        }
    })
    .await
    .expect("client2 must receive retained PortForwardSnapshot");
    assert_eq!(replayed.len(), 1);
    assert_eq!(replayed[0].spec.id, pf_id);
    assert_eq!(replayed[0].bound_local_port, bound_port);

    // Client 2 calls ConnectCluster on the ALREADY warm cluster: daemon must reuse the existing
    // session (zero disconnect/reconnect) and immediately replay cached snapshots & metrics!
    let (warm_tx, mut warm_rx) = mpsc::channel(64);
    client2
        .execute(
            CoreCommand::ConnectCluster {
                cluster_id: cid.clone(),
            },
            warm_tx,
            CancellationToken::new(),
        )
        .await
        .expect("warm ConnectCluster");
    let mut saw_connected = false;
    let mut saw_cached_batch = false;
    let mut saw_warm_pf = false;
    while let Ok(ev) = warm_rx.try_recv() {
        match ev {
            CoreEvent::ClusterStateChanged {
                state: clustivo_types::ClusterConnectionState::Connected,
                ..
            } => saw_connected = true,
            CoreEvent::ResourceBatch { upserts, .. } if !upserts.is_empty() => {
                saw_cached_batch = true;
            }
            CoreEvent::PortForwardUpdated(pf) if pf.spec.id == pf_id => saw_warm_pf = true,
            _ => {}
        }
    }
    assert!(saw_connected, "warm ConnectCluster must emit Connected");
    assert!(
        saw_cached_batch,
        "warm ConnectCluster must immediately replay cached ResourceBatch snapshots"
    );
    assert!(
        saw_warm_pf,
        "warm ConnectCluster must replay active PortForwardUpdated"
    );

    // Verify TCP port-forward listener remained undisturbed through client2 warm ConnectCluster!
    let tcp_probe2 = tokio::net::TcpStream::connect(("127.0.0.1", bound_port)).await;
    assert!(
        tcp_probe2.is_ok(),
        "warm ConnectCluster must NOT tear down existing session or port-forward tunnel"
    );
    drop(tcp_probe2);

    // Client 2 stops the port-forward cleanly.
    let (stop_tx, _stop_rx) = mpsc::channel(8);
    client2
        .execute(
            CoreCommand::StopPortForward { id: pf_id },
            stop_tx,
            CancellationToken::new(),
        )
        .await
        .expect("StopPortForward");
    assert_eq!(backend.active_port_forward_count(), 0);

    client2.shutdown().await;
    shutdown.cancel();
    server_task
        .await
        .expect("server join")
        .expect("server clean exit");
}

#[test]
fn daemon_client_config_defaults_to_keep_alive() {
    let (_tmp, paths, endpoint) = create_test_endpoint("cfgdef");
    let cfg = DaemonClientConfig::for_paths(&paths, endpoint, DaemonClientKind::Gui);
    assert!(cfg.auto_spawn);
    assert!(
        cfg.idle_timeout_secs.is_none(),
        "Always Keep-Alive default must not set an idle auto-exit timeout"
    );
}

#[tokio::test]
async fn handshake_handles_stale_mismatched_daemons_safely_on_upgrade() {
    use clustivo_types::PlatformProfile;
    use std::sync::atomic::{AtomicBool, Ordering};

    async fn spawn_fake_mismatched_daemon(
        endpoint: DaemonEndpoint,
        paths: StandardPaths,
        daemon_version: &'static str,
        active_commands: usize,
    ) -> (Arc<AtomicBool>, tokio::task::JoinHandle<()>) {
        let mut listener = DaemonListener::bind(&endpoint)
            .await
            .expect("bind fake daemon");
        let shutdown_seen = Arc::new(AtomicBool::new(false));
        let shutdown_flag = Arc::clone(&shutdown_seen);
        let ep_str = endpoint.to_string();

        let task = tokio::spawn(async move {
            while let Ok(stream) = listener.accept().await {
                let (read_half, mut write_half) = tokio::io::split(stream);
                let mut reader = BufReader::new(read_half);
                let Ok(Some(ClientFrame::Hello {
                    allow_build_mismatch,
                    ..
                })) = read_frame::<_, ClientFrame>(&mut reader).await
                else {
                    continue;
                };
                if !allow_build_mismatch {
                    let reject = ServerFrame::HelloReject {
                        reason: format!("fake mismatch v{daemon_version}"),
                        build_mismatch: true,
                        daemon_version: daemon_version.to_owned(),
                        daemon_build_id: format!("core:{daemon_version}-old"),
                        daemon_schema_version: LATEST_SCHEMA_VERSION,
                        pid: 0,
                        active_commands,
                        active_port_forwards: 0,
                    };
                    drop(write_frame(&mut write_half, &reject).await);
                    continue;
                }
                let status = DaemonStatusInfo {
                    running: true,
                    pid: Some(0),
                    protocol_version: DAEMON_PROTOCOL_VERSION,
                    app_version: daemon_version.to_owned(),
                    build_id: format!("core:{daemon_version}-old"),
                    endpoint: ep_str.clone(),
                    active_commands,
                    ..DaemonStatusInfo::default()
                };
                let ack = ServerFrame::HelloAck {
                    protocol_version: DAEMON_PROTOCOL_VERSION,
                    app_version: daemon_version.to_owned(),
                    build_id: format!("core:{daemon_version}-old"),
                    schema_version: LATEST_SCHEMA_VERSION,
                    pid: 0,
                    endpoint: ep_str.clone(),
                    status: status.clone(),
                    profile: Box::new(PlatformProfile::default()),
                    config: Box::new(AppConfig::default()),
                    paths: Box::new(paths.clone()),
                };
                if write_frame(&mut write_half, &ack).await.is_err() {
                    continue;
                }
                while let Ok(Some(frame)) = read_frame::<_, ClientFrame>(&mut reader).await {
                    match frame {
                        ClientFrame::GetStatus { req_id } => {
                            drop(
                                write_frame(
                                    &mut write_half,
                                    &ServerFrame::Status {
                                        req_id,
                                        status: status.clone(),
                                    },
                                )
                                .await,
                            );
                        }
                        ClientFrame::DaemonShutdown { req_id, .. } => {
                            shutdown_flag.store(true, Ordering::SeqCst);
                            drop(
                                write_frame(
                                    &mut write_half,
                                    &ServerFrame::ShutdownAck {
                                        req_id,
                                        pid: 0,
                                        accepted: true,
                                        reason: "stopping for upgrade".to_owned(),
                                    },
                                )
                                .await,
                            );
                            drop(write_half);
                            listener.cleanup();
                            return;
                        }
                        _ => {}
                    }
                }
            }
        });
        (shutdown_seen, task)
    }

    // Case A: Older v0.2.0 daemon with active_commands > 0 MUST NOT be killed.
    {
        let (_tmp, paths, endpoint) = create_test_endpoint("upgbusy");
        let (shutdown_seen, task) =
            spawn_fake_mismatched_daemon(endpoint.clone(), paths.clone(), "0.2.0", 2).await;
        let mut cfg = DaemonClientConfig::for_paths(&paths, endpoint, DaemonClientKind::Gui);
        cfg.spawn_exe = Some(paths.state_dir.join("missing-test-daemon-bin"));
        let err = match connect_or_spawn(cfg).await {
            Ok(_) => panic!("busy mismatched daemon must not be silently accepted"),
            Err(e) => e,
        };
        assert!(
            is_daemon_build_mismatch_error(&err),
            "expected DAEMON_BUILD_MISMATCH, got: {err:?}"
        );
        assert!(
            !shutdown_seen.load(Ordering::SeqCst),
            "busy older daemon must NOT receive DaemonShutdown"
        );
        task.abort();
    }

    // Case B: Newer v99.0.0 daemon (even idle) MUST NOT be downgraded or killed.
    {
        let (_tmp, paths, endpoint) = create_test_endpoint("upgnew");
        let (shutdown_seen, task) =
            spawn_fake_mismatched_daemon(endpoint.clone(), paths.clone(), "99.0.0", 0).await;
        let mut cfg = DaemonClientConfig::for_paths(&paths, endpoint, DaemonClientKind::Gui);
        cfg.spawn_exe = Some(paths.state_dir.join("missing-test-daemon-bin"));
        let err = match connect_or_spawn(cfg).await {
            Ok(_) => panic!("newer mismatched daemon must not be silently accepted"),
            Err(e) => e,
        };
        assert!(
            is_daemon_build_mismatch_error(&err),
            "expected DAEMON_BUILD_MISMATCH, got: {err:?}"
        );
        assert!(
            !shutdown_seen.load(Ordering::SeqCst),
            "newer daemon must NOT receive DaemonShutdown"
        );
        task.abort();
    }

    // Case C: Idle older v0.2.0 daemon IS gracefully recycled via allow_build_mismatch teardown.
    {
        let (_tmp, paths, endpoint) = create_test_endpoint("upgidle");
        let (shutdown_seen, task) =
            spawn_fake_mismatched_daemon(endpoint.clone(), paths.clone(), "0.2.0", 0).await;
        let mut cfg = DaemonClientConfig::for_paths(&paths, endpoint, DaemonClientKind::Gui);
        cfg.connect_timeout = Duration::from_secs(2);
        // Point spawn_exe at a missing file so the test stops cleanly right after recycling
        // the old daemon without spawning a stray background process.
        cfg.spawn_exe = Some(paths.state_dir.join("missing-test-daemon-bin"));
        let _err = match connect_or_spawn(cfg).await {
            Ok(_) => panic!("missing spawn_exe cannot launch replacement daemon"),
            Err(e) => e,
        };
        assert!(
            shutdown_seen.load(Ordering::SeqCst),
            "idle older v0.2.0 daemon MUST be gracefully recycled via DaemonShutdown"
        );
        task.await.expect("fake idle daemon task clean exit");
    }
}

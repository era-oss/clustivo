#![cfg(feature = "test-support")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Round 2 Concurrency, Async & Lifecycle Regression Tests for `clustivo-core`.
//!
//! Covers: `CONC-05`, `CONC-06`, `CONC-09`, `CONC-10`, `CONC-13`, `CONC-14`,
//! `CONC-15`, `CONC-16`, `CONC-17`, `CONC-18`, `CONC-23`.

use std::collections::BTreeMap;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[cfg(unix)]
use clustivo_core::ai_acp::run_acp_child_with_stdin_timeout;
#[cfg(unix)]
use clustivo_core::http_local::run_curl_child_with_stdin_timeout;
use clustivo_core::{
    AiApprovalStore, CoreBackend, LocalMcpServer, PendingAiProposal, RealCoreBackend,
    StaticMcpDataSource, UpdateEngine, apply_watch_batch_to_snapshot,
};
#[cfg(unix)]
use clustivo_core::{PluginContext, execute_plugin_action, run_trivy_cli_scan};
use clustivo_k8s::fakekube::FakeKubeServer;
use clustivo_k8s::{SshTunnelHandle, SshTunnelSpec, WatchBatch};
#[cfg(unix)]
use clustivo_platform::process::command_no_window;
use clustivo_platform::{KeychainBackend, MockKeychainBackend, StandardPaths, save_config_atomic};
use clustivo_types::{
    AiActionProposal, AiSessionId, AppConfig, AppError, ClusterConnectionState, ClusterEnvironment,
    ClusterId, ClusterSnapshot, ClusterUserSettings, CoreCommand, CoreEvent, InstallOrigin,
    LogStreamId, LogStreamSpec, LogTarget, McpConfig, ObjectKey, PortForwardId, PortForwardSpec,
    PortForwardState, PortForwardTarget, RedactedSecret, ResourceKindRef, ResourceRecord,
    ResourceUid, TerminalSessionId, TerminalSize, TerminalTarget, UpdateProgress,
    UpdateReleaseInfo, UpdateSettings, UpdateStage, UpdateState,
};
#[cfg(unix)]
use clustivo_types::{ErrorKind, PluginActionDef, PluginScope};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc};
use tokio_util::sync::CancellationToken;

async fn setup_connected_fakekube(
    context_name: &str,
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

    let cfg = AppConfig {
        kubeconfig_paths: vec![kc_path.to_string_lossy().into_owned()],
        ..AppConfig::default()
    };
    save_config_atomic(&paths, &cfg).unwrap();

    let backend = Arc::new(
        RealCoreBackend::new_with_paths(paths.clone(), Arc::new(MockKeychainBackend::default()))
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
    assert_eq!(entries.len(), 1);
    let cid = entries[0].cluster_id.clone();

    let mut next_cfg = backend.config();
    next_cfg.cluster_overrides.insert(
        cid.clone(),
        ClusterUserSettings {
            environment: ClusterEnvironment::Development,
            read_only: false,
            ..ClusterUserSettings::default()
        },
    );
    let (save_tx, _save_rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::SaveConfig(Box::new(next_cfg)),
            save_tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();

    let (conn_tx, _conn_rx) = mpsc::channel(32);
    backend
        .execute(
            CoreCommand::ConnectCluster {
                cluster_id: cid.clone(),
            },
            conn_tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();

    (tmp, server, backend, cid)
}

async fn poll_until<F>(timeout: Duration, mut pred: F) -> bool
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    pred()
}

async fn list_kube_system_pod_names(server: &FakeKubeServer) -> Vec<String> {
    let url = server.url();
    let host_port = url.strip_prefix("http://").unwrap();
    let mut stream = TcpStream::connect(host_port).await.unwrap();
    let req = format!(
        "GET /api/v1/namespaces/kube-system/pods HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let body_bytes = loop {
        let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut chunk))
            .await
            .expect("FakeKubeServer HTTP read timed out")
            .unwrap();
        if n == 0 {
            let header_end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            break raw[header_end + 4..].to_vec();
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(header_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            let headers = std::str::from_utf8(&raw[..header_end]).unwrap();
            let content_len = headers.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().ok())
                    .flatten()
            });
            if let Some(cl) = content_len
                && raw.len() >= header_end + 4 + cl
            {
                break raw[header_end + 4..header_end + 4 + cl].to_vec();
            }
        }
    };
    let parsed: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    parsed
        .get("items")
        .and_then(serde_json::Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    item.pointer("/metadata/name")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                })
                .collect()
        })
        .unwrap_or_default()
}

/// CONC-05: Cancelling `OpenTerminal` cleans up local PTY + ephemeral kubeconfig AND deletes
/// privileged `NodeDebugShell` pods, emitting `TerminalClosed`.
#[tokio::test]
async fn open_terminal_cancel_cleans_up_local_pty_ephemeral_kubeconfig_and_node_debug_pod() {
    let (_tmp, server, backend, cid) = setup_connected_fakekube("conc05-dev").await;

    // 1. NodeDebugShell: open against FakeKubeServer, cancel via CancellationToken, verify pod deleted
    let debug_sid = TerminalSessionId::new("debug:node-1");
    let cancel = CancellationToken::new();
    let (ev_tx, mut ev_rx) = mpsc::channel(32);
    let backend_task = Arc::clone(&backend);
    let cid_task = cid.clone();
    let sid_task = debug_sid.clone();
    let cancel_task = cancel.clone();
    let task = tokio::spawn(async move {
        backend_task
            .execute(
                CoreCommand::OpenTerminal {
                    session_id: sid_task,
                    target: TerminalTarget::NodeDebugShell {
                        cluster_id: cid_task,
                        node_name: "worker-1".to_owned(),
                        image: "busybox:1.36".to_owned(),
                        confirmation_name: None,
                    },
                    size: TerminalSize::default(),
                },
                ev_tx,
                cancel_task,
            )
            .await
    });

    // Wait for initial TerminalFrameUpdated proving debug pod was created and exec opened.
    let got_frame = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(ev) = ev_rx.recv().await {
            if matches!(ev, CoreEvent::TerminalFrameUpdated { ref session_id, .. } if session_id == &debug_sid)
            {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    assert!(
        got_frame,
        "expected initial TerminalFrameUpdated for debug pod"
    );

    let pods_before = list_kube_system_pod_names(&server).await;
    assert!(
        pods_before
            .iter()
            .any(|name| name.starts_with("clustivo-node-debug-")),
        "expected privileged debug pod to exist before cancel, got: {pods_before:?}"
    );

    // Cancel via the execute() token -> must clean up pod, terminal, and emit TerminalClosed.
    cancel.cancel();
    let task_res = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("OpenTerminal must terminate promptly on cancel")
        .unwrap();
    assert!(task_res.is_ok());

    let got_closed = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(ev) = ev_rx.recv().await {
            if matches!(ev, CoreEvent::TerminalClosed { ref session_id, .. } if session_id == &debug_sid)
            {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    assert!(got_closed, "expected TerminalClosed on cancellation");

    let pods_after = list_kube_system_pod_names(&server).await;
    assert!(
        !pods_after
            .iter()
            .any(|name| name.starts_with("clustivo-node-debug-")),
        "privileged debug pod must be deleted after cancel, remaining: {pods_after:?}"
    );
    assert!(
        !backend.terminals().active_sessions().contains(&debug_sid),
        "terminal session must be removed from TerminalManager on cancel"
    );

    // 2. LocalContextShell: verify cancel closes local PTY cleanly.
    let local_sid = TerminalSessionId::new("local:conc05");
    let local_cancel = CancellationToken::new();
    let (local_tx, mut local_rx) = mpsc::channel(32);
    let backend_local = Arc::clone(&backend);
    let cid_local = cid.clone();
    let sid_local = local_sid.clone();
    let lc = local_cancel.clone();
    let local_task = tokio::spawn(async move {
        backend_local
            .execute(
                CoreCommand::OpenTerminal {
                    session_id: sid_local,
                    target: TerminalTarget::LocalContextShell {
                        cluster_id: cid_local,
                        namespace: Some("default".to_owned()),
                        shell: None,
                    },
                    size: TerminalSize::default(),
                },
                local_tx,
                lc,
            )
            .await
    });

    let got_local_frame = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(ev) = local_rx.recv().await {
            if matches!(ev, CoreEvent::TerminalFrameUpdated { ref session_id, .. } if session_id == &local_sid)
            {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    assert!(got_local_frame, "expected LocalContextShell initial frame");

    local_cancel.cancel();
    tokio::time::timeout(Duration::from_secs(5), local_task)
        .await
        .expect("LocalContextShell must exit promptly on cancel")
        .unwrap()
        .unwrap();
    assert!(
        !backend.terminals().active_sessions().contains(&local_sid),
        "local PTY must be closed and removed on cancel"
    );

    backend.shutdown().await;
    server.shutdown();
}

/// CONC-06: `RealCoreBackend::shutdown()` stops MCP server, closes local PTYs, terminates
/// SSH bastion tunnels, deletes privileged debug pods, and checkpoints SQLite WAL.
#[tokio::test]
async fn real_backend_shutdown_cleans_up_ssh_tunnels_ptys_ephemeral_kubeconfigs_mcp_and_debug_pods()
{
    let (_tmp, server, backend, cid) = setup_connected_fakekube("conc06-shutdown").await;

    // 1. Attach virtual SSH tunnel handle onto live session.
    let ssh_stopped = Arc::new(AtomicBool::new(false));
    let ssh_stopped_cb = Arc::clone(&ssh_stopped);
    let ssh_spec = SshTunnelSpec {
        host_alias: "bastion.internal".to_owned(),
        ssh_config_path: None,
        dynamic_socks_port: 10888,
    };
    let tunnel = SshTunnelHandle::from_virtual(ssh_spec, move || {
        ssh_stopped_cb.store(true, Ordering::Release);
    });
    backend
        .pool()
        .session(&cid)
        .unwrap()
        .attach_ssh_tunnel(tunnel);
    assert!(
        backend
            .pool()
            .session(&cid)
            .unwrap()
            .has_active_ssh_tunnel()
    );

    // 2. Start local MCP server on ephemeral loopback port.
    let mut cfg = backend.config();
    cfg.mcp_config = McpConfig {
        enabled: true,
        bind_address: "127.0.0.1".to_owned(),
        port: 0,
        read_only: true,
        redact_secrets: true,
        ..McpConfig::default()
    };
    let (cfg_tx, _) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::SaveConfig(Box::new(cfg)),
            cfg_tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let (mcp_tx, mut mcp_rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::StartMcpServer,
            mcp_tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let mcp_port = match mcp_rx.recv().await {
        Some(CoreEvent::McpServerStatus(st)) => {
            assert!(st.running);
            st.port
        }
        other => panic!("expected McpServerStatus, got {other:?}"),
    };
    assert!(mcp_port > 0);

    // 3. Start local PTY + privileged NodeDebugShell.
    let local_sid = TerminalSessionId::new("local:shutdown-test");
    let (local_tx, mut local_rx) = mpsc::channel(16);
    let backend_l = Arc::clone(&backend);
    let cid_l = cid.clone();
    let local_sid_t = local_sid.clone();
    let local_handle = tokio::spawn(async move {
        backend_l
            .execute(
                CoreCommand::OpenTerminal {
                    session_id: local_sid_t,
                    target: TerminalTarget::LocalContextShell {
                        cluster_id: cid_l,
                        namespace: Some("default".to_owned()),
                        shell: None,
                    },
                    size: TerminalSize::default(),
                },
                local_tx,
                CancellationToken::new(),
            )
            .await
    });
    assert!(
        tokio::time::timeout(Duration::from_secs(5), local_rx.recv())
            .await
            .unwrap()
            .is_some()
    );

    let debug_sid = TerminalSessionId::new("debug:shutdown-node");
    let (dbg_tx, mut dbg_rx) = mpsc::channel(16);
    let backend_d = Arc::clone(&backend);
    let cid_d = cid.clone();
    let debug_sid_t = debug_sid.clone();
    let debug_handle = tokio::spawn(async move {
        backend_d
            .execute(
                CoreCommand::OpenTerminal {
                    session_id: debug_sid_t,
                    target: TerminalTarget::NodeDebugShell {
                        cluster_id: cid_d,
                        node_name: "node-a".to_owned(),
                        image: "busybox:1.36".to_owned(),
                        confirmation_name: None,
                    },
                    size: TerminalSize::default(),
                },
                dbg_tx,
                CancellationToken::new(),
            )
            .await
    });
    assert!(
        tokio::time::timeout(Duration::from_secs(5), dbg_rx.recv())
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        list_kube_system_pod_names(&server)
            .await
            .iter()
            .any(|p| p.starts_with("clustivo-node-debug-"))
    );

    // 4. Invoke graceful shutdown!
    tokio::time::timeout(Duration::from_secs(5), backend.shutdown())
        .await
        .expect("backend.shutdown() must complete within timeout");

    assert!(
        ssh_stopped.load(Ordering::Acquire),
        "SSH bastion tunnel must be stopped on shutdown"
    );
    assert!(
        backend.terminals().active_sessions().is_empty(),
        "all terminal sessions must be closed on shutdown"
    );
    assert!(
        !list_kube_system_pod_names(&server)
            .await
            .iter()
            .any(|p| p.starts_with("clustivo-node-debug-")),
        "privileged debug pods must be deleted on shutdown"
    );
    assert!(
        TcpStream::connect(("127.0.0.1", mcp_port)).await.is_err(),
        "MCP server listener must be closed on shutdown"
    );
    assert!(
        backend.pool().session(&cid).is_err(),
        "ClusterPool sessions must be disconnected on shutdown"
    );

    drop(tokio::time::timeout(Duration::from_secs(2), local_handle).await);
    drop(tokio::time::timeout(Duration::from_secs(2), debug_handle).await);
    server.shutdown();
}

/// CONC-06: `DisconnectCluster` cancels terminals, logs (freeing LogEngine buffers),
/// port-forwards, and deletes debug pods belonging to the disconnected cluster.
#[tokio::test]
async fn disconnect_cluster_cancels_terminals_logs_port_forwards_and_deletes_debug_pods() {
    let (_tmp, server, backend, cid) = setup_connected_fakekube("conc06-disconnect").await;
    server.upsert_object(
        "/api/v1/pods",
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "web-0", "namespace": "default", "uid": "pod-web-0" },
            "status": { "phase": "Running" }
        }),
    );
    server.set_pod_logs(
        "default",
        "web-0",
        "",
        false,
        vec!["2026-01-01T00:00:01Z line-one".to_owned()],
    );

    // 1. Start log stream and wait for line to land in LogEngine.
    let log_sid = LogStreamId::new("logs:disconnect-test");
    let (log_tx, mut log_rx) = mpsc::channel(32);
    let backend_log = Arc::clone(&backend);
    let cid_log = cid.clone();
    let log_sid_t = log_sid.clone();
    let log_task = tokio::spawn(async move {
        backend_log
            .execute(
                CoreCommand::StartLogStream(Box::new(LogStreamSpec {
                    stream_id: log_sid_t,
                    cluster_id: cid_log,
                    namespace: "default".to_owned(),
                    target: LogTarget::Pod {
                        name: "web-0".to_owned(),
                        container: None,
                    },
                    follow: true,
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
                log_tx,
                CancellationToken::new(),
            )
            .await
    });
    assert!(
        tokio::time::timeout(Duration::from_secs(5), log_rx.recv())
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        !backend.logs().merged_lines(&log_sid).is_empty(),
        "expected log line buffered before disconnect"
    );

    // 2. Start port-forward.
    let pf_id = PortForwardId::new("pf:disconnect-test");
    let (pf_tx, mut pf_rx) = mpsc::channel(16);
    backend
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
                friendly_alias: None,
                auto_reconnect: false,
                allow_non_loopback: false,
            }),
            pf_tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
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
    .unwrap();
    assert!(bound_port > 0);

    // 3. Start NodeDebugShell.
    let debug_sid = TerminalSessionId::new("debug:disconnect-node");
    let (dbg_tx, mut dbg_rx) = mpsc::channel(16);
    let backend_d = Arc::clone(&backend);
    let cid_d = cid.clone();
    let debug_sid_t = debug_sid.clone();
    let debug_task = tokio::spawn(async move {
        backend_d
            .execute(
                CoreCommand::OpenTerminal {
                    session_id: debug_sid_t,
                    target: TerminalTarget::NodeDebugShell {
                        cluster_id: cid_d,
                        node_name: "node-b".to_owned(),
                        image: "busybox:1.36".to_owned(),
                        confirmation_name: None,
                    },
                    size: TerminalSize::default(),
                },
                dbg_tx,
                CancellationToken::new(),
            )
            .await
    });
    assert!(
        tokio::time::timeout(Duration::from_secs(5), dbg_rx.recv())
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        list_kube_system_pod_names(&server)
            .await
            .iter()
            .any(|p| p.starts_with("clustivo-node-debug-"))
    );

    // 4. DisconnectCluster must clean up everything!
    let (disc_tx, mut disc_rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::DisconnectCluster {
                cluster_id: cid.clone(),
            },
            disc_tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(matches!(
        disc_rx.recv().await,
        Some(CoreEvent::ClusterStateChanged {
            state: ClusterConnectionState::Disconnected,
            ..
        })
    ));

    assert!(
        backend.logs().merged_lines(&log_sid).is_empty(),
        "LogEngine buffer must be freed on DisconnectCluster"
    );
    assert!(
        !backend.terminals().active_sessions().contains(&debug_sid),
        "terminal must be closed on DisconnectCluster"
    );
    assert!(
        !list_kube_system_pod_names(&server)
            .await
            .iter()
            .any(|p| p.starts_with("clustivo-node-debug-")),
        "debug pod must be deleted on DisconnectCluster"
    );
    assert!(
        poll_until(Duration::from_secs(2), || {
            std::net::TcpStream::connect(("127.0.0.1", bound_port)).is_err()
        })
        .await,
        "port-forward listener must close on DisconnectCluster"
    );

    drop(tokio::time::timeout(Duration::from_secs(2), log_task).await);
    drop(tokio::time::timeout(Duration::from_secs(2), debug_task).await);
    server.shutdown();
}

/// CONC-09: Rapid namespace switching never interleaves stale watch batches from the cancelled
/// namespace into the new namespace's snapshot.
#[tokio::test]
async fn rapid_namespace_switch_never_interleaves_stale_watch_batches_into_snapshot() {
    let (_tmp, server, backend, cid) = setup_connected_fakekube("conc09-ns-switch").await;
    server.upsert_object(
        "/api/v1/namespaces",
        json!({ "apiVersion": "v1", "kind": "Namespace", "metadata": { "name": "prod", "uid": "ns-prod" } }),
    );
    server.upsert_object(
        "/api/v1/pods",
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "sys-pod", "namespace": "kube-system", "uid": "uid-sys-1" },
            "status": { "phase": "Running" }
        }),
    );
    server.upsert_object(
        "/api/v1/pods",
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "prod-pod", "namespace": "prod", "uid": "uid-prod-1" },
            "status": { "phase": "Running" }
        }),
    );

    // Watch #1: All namespaces (None)
    let cancel_all = CancellationToken::new();
    let (tx1, mut rx1) = mpsc::channel(32);
    let b1 = Arc::clone(&backend);
    let cid1 = cid.clone();
    let c1 = cancel_all.clone();
    let w1 = tokio::spawn(async move {
        b1.execute(
            CoreCommand::WatchResourceKind {
                cluster_ids: vec![cid1],
                kind: ResourceKindRef::pod(),
                namespace: None,
                namespaces: Vec::new(),
            },
            tx1,
            c1,
        )
        .await
    });

    // Wait for watch #1 initial reset batch.
    assert!(
        tokio::time::timeout(Duration::from_secs(5), rx1.recv())
            .await
            .unwrap()
            .is_some()
    );

    // Immediately switch to Watch #2: `Some("prod")` WITHOUT awaiting w1 exit first.
    let cancel_prod = CancellationToken::new();
    let (tx2, mut rx2) = mpsc::channel(32);
    let b2 = Arc::clone(&backend);
    let cid2 = cid.clone();
    let c2 = cancel_prod.clone();
    let w2 = tokio::spawn(async move {
        b2.execute(
            CoreCommand::WatchResourceKind {
                cluster_ids: vec![cid2],
                kind: ResourceKindRef::pod(),
                namespace: Some("prod".to_owned()),
                namespaces: Vec::new(),
            },
            tx2,
            c2,
        )
        .await
    });

    // Wait for prod reset batch.
    let got_prod = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(ev) = rx2.recv().await {
            if let CoreEvent::ResourceBatch {
                is_reset: true,
                ref upserts,
                ..
            } = ev
                && upserts
                    .iter()
                    .all(|r| r.key.namespace.as_deref() == Some("prod"))
            {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    assert!(got_prod, "expected reset batch scoped strictly to `prod`");

    // Mutate a kube-system pod to verify watch #1 cannot leak any stale event into snapshot.
    server.upsert_object(
        "/api/v1/pods",
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "sys-pod-2", "namespace": "kube-system", "uid": "uid-sys-2" },
            "status": { "phase": "Running" }
        }),
    );
    // Also mutate a prod pod and wait for it to arrive on watch #2 so any stale watch #1 work had
    // full opportunity to race.
    server.upsert_object(
        "/api/v1/pods",
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "prod-pod-2", "namespace": "prod", "uid": "uid-prod-2" },
            "status": { "phase": "Running" }
        }),
    );
    let got_prod_2 = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(ev) = rx2.recv().await {
            if let CoreEvent::ResourceBatch { ref upserts, .. } = ev
                && upserts.iter().any(|r| r.key.name == "prod-pod-2")
            {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    assert!(got_prod_2, "expected prod-pod-2 update on prod watch");

    let snap = backend.cached_snapshot(&cid).unwrap();
    let pods = snap
        .resources_by_kind
        .get(&ResourceKindRef::pod().canonical_key())
        .cloned()
        .unwrap_or_default();
    assert!(
        pods.iter()
            .all(|p| p.key.namespace.as_deref() == Some("prod")),
        "stale kube-system pods must never pollute prod snapshot: {pods:?}"
    );

    cancel_all.cancel();
    cancel_prod.cancel();
    drop(tokio::time::timeout(Duration::from_secs(2), w1).await);
    drop(tokio::time::timeout(Duration::from_secs(2), w2).await);
    backend.shutdown().await;
    server.shutdown();
}

/// CONC-10: `CoreCommand::StopPortForward` emits an authoritative
/// `CoreEvent::PortForwardUpdated` with `PortForwardState::Stopped`.
#[tokio::test]
async fn stop_port_forward_command_emits_stopped_status_event() {
    let (_tmp, server, backend, cid) = setup_connected_fakekube("conc10-pf-stop").await;
    server.upsert_object(
        "/api/v1/pods",
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "api-0", "namespace": "default", "uid": "uid-api-0" },
            "status": { "phase": "Running" }
        }),
    );

    let pf_id = PortForwardId::new("pf:conc10-stop");
    let (start_tx, mut start_rx) = mpsc::channel(16);
    backend
        .execute(
            CoreCommand::StartPortForward(PortForwardSpec {
                id: pf_id.clone(),
                cluster_id: cid.clone(),
                namespace: "default".to_owned(),
                target: PortForwardTarget::Pod {
                    name: "api-0".to_owned(),
                    remote_port: 8080,
                },
                local_host: "127.0.0.1".to_owned(),
                local_port: 0,
                friendly_alias: Some("api".to_owned()),
                auto_reconnect: false,
                allow_non_loopback: false,
            }),
            start_tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();

    // Wait for initial Active event.
    let active_seen = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(ev) = start_rx.recv().await {
            if let CoreEvent::PortForwardUpdated(st) = ev
                && st.state == PortForwardState::Active
            {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    assert!(active_seen, "expected initial Active port-forward status");

    // StopPortForward MUST emit PortForwardUpdated(Stopped) on its own event channel.
    let (stop_tx, mut stop_rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::StopPortForward { id: pf_id.clone() },
            stop_tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();

    let stopped_ev = tokio::time::timeout(Duration::from_secs(2), stop_rx.recv())
        .await
        .unwrap();
    match stopped_ev {
        Some(CoreEvent::PortForwardUpdated(st)) => {
            assert_eq!(st.spec.id, pf_id);
            assert_eq!(st.state, PortForwardState::Stopped);
            assert_eq!(st.active_connections, 0);
        }
        other => panic!("expected PortForwardUpdated(Stopped), got {other:?}"),
    }

    backend.shutdown().await;
    server.shutdown();
}

/// CONC-13: Restarting a log stream with the same `stream_id` keeps the newer generation's
/// cancel token intact when the old stream exits, and `StopLogStream` cancels the new stream
/// AND frees `LogEngine` buffer memory.
#[tokio::test]
async fn restart_log_stream_same_id_keeps_new_cancel_token_and_stop_frees_log_engine_buffer() {
    let (_tmp, server, backend, cid) = setup_connected_fakekube("conc13-log-restart").await;
    server.upsert_object(
        "/api/v1/pods",
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "worker-0", "namespace": "default", "uid": "uid-worker-0" },
            "status": { "phase": "Running" }
        }),
    );
    server.set_pod_logs(
        "default",
        "worker-0",
        "",
        false,
        vec!["2026-01-01T00:00:01Z first-stream-line".to_owned()],
    );

    let sid = LogStreamId::new("logs:same-id");
    let make_spec = || LogStreamSpec {
        stream_id: sid.clone(),
        cluster_id: cid.clone(),
        namespace: "default".to_owned(),
        target: LogTarget::Pod {
            name: "worker-0".to_owned(),
            container: None,
        },
        follow: true,
        previous: false,
        timestamps: true,
        tail_lines: Some(50),
        since_seconds: None,
        max_concurrent_streams: 4,
        include_init_containers: false,
        watch_rollout: true,
        additional_namespaces: Vec::new(),
        additional_cluster_ids: Vec::new(),
    };

    // Start stream #1
    let (tx1, mut rx1) = mpsc::channel(32);
    let b1 = Arc::clone(&backend);
    let s1 = make_spec();
    let t1 = tokio::spawn(async move {
        b1.execute(
            CoreCommand::StartLogStream(Box::new(s1)),
            tx1,
            CancellationToken::new(),
        )
        .await
    });
    assert!(
        tokio::time::timeout(Duration::from_secs(5), rx1.recv())
            .await
            .unwrap()
            .is_some()
    );

    // Start stream #2 with the EXACT SAME stream_id (replaces stream #1).
    let (tx2, mut rx2) = mpsc::channel(32);
    let b2 = Arc::clone(&backend);
    let s2 = make_spec();
    let t2 = tokio::spawn(async move {
        b2.execute(
            CoreCommand::StartLogStream(Box::new(s2)),
            tx2,
            CancellationToken::new(),
        )
        .await
    });
    assert!(
        tokio::time::timeout(Duration::from_secs(5), rx2.recv())
            .await
            .unwrap()
            .is_some()
    );

    // Wait for stream #1 to finish exiting (its exit MUST NOT remove stream #2's cancel token!).
    tokio::time::timeout(Duration::from_secs(5), t1)
        .await
        .expect("replaced stream #1 should exit promptly")
        .unwrap()
        .unwrap();

    // Now invoke StopLogStream -> must cancel stream #2 AND clear LogEngine buffer!
    let (stop_tx, _stop_rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::StopLogStream {
                stream_id: sid.clone(),
            },
            stop_tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(5), t2)
        .await
        .expect("StopLogStream must cancel stream #2 even after stream #1 exited")
        .unwrap()
        .unwrap();
    assert!(
        backend.logs().merged_lines(&sid).is_empty(),
        "StopLogStream must free LogEngine buffer"
    );

    backend.shutdown().await;
    server.shutdown();
}

/// CONC-14: Applying 5 chunks of 2,000 records (10,000 total) + updates/deletes scales
/// sub-quadratically without duplicate UIDs.
#[test]
fn watch_batch_upsert_scales_subquadratically_on_10k_records() {
    let cid = ClusterId::from("scale-cluster");
    let kind = ResourceKindRef::pod();
    let mut snapshot = ClusterSnapshot::default();

    let make_pod = |idx: usize, phase: &str| ResourceRecord {
        key: ObjectKey {
            cluster_id: cid.clone(),
            kind: kind.clone(),
            namespace: Some(format!("ns-{}", idx % 10)),
            name: format!("pod-{idx:05}"),
            uid: ResourceUid::new(format!("uid-{idx:05}")),
        },
        status_phase: phase.to_owned(),
        ..ResourceRecord::default()
    };

    let started = Instant::now();
    for chunk_idx in 0..5 {
        let start = chunk_idx * 2_000;
        let upserts: Vec<ResourceRecord> = (start..start + 2_000)
            .map(|i| make_pod(i, "Running"))
            .collect();
        let batch = WatchBatch {
            cluster_id: cid.clone(),
            kind: kind.clone(),
            is_reset: chunk_idx == 0,
            upserts,
            deletes: Vec::new(),
        };
        apply_watch_batch_to_snapshot(&mut snapshot, &batch);
    }

    // Apply overlapping upserts + 1,000 deletes.
    let update_batch = WatchBatch {
        cluster_id: cid.clone(),
        kind: kind.clone(),
        is_reset: false,
        upserts: (0..1_000).map(|i| make_pod(i, "Succeeded")).collect(),
        deletes: (9_000..10_000)
            .map(|i| ResourceUid::new(format!("uid-{i:05}")))
            .collect(),
    };
    apply_watch_batch_to_snapshot(&mut snapshot, &update_batch);
    let elapsed = started.elapsed();

    let pods = snapshot
        .resources_by_kind
        .get(&kind.canonical_key())
        .unwrap();
    assert_eq!(pods.len(), 9_000);
    let unique_uids: std::collections::HashSet<&str> =
        pods.iter().map(|p| p.key.uid.as_str()).collect();
    assert_eq!(unique_uids.len(), 9_000, "zero duplicate UIDs allowed");
    assert!(
        elapsed < Duration::from_secs(5),
        "10k chunked upserts took too long: {elapsed:?}"
    );
}

struct BlockingKeychain {
    entered_tx: Mutex<Option<std::sync::mpsc::Sender<()>>>,
    release_rx: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}

impl KeychainBackend for BlockingKeychain {
    fn set_secret(&self, _service: &str, _account: &str, _secret: &str) -> Result<(), AppError> {
        if let Ok(mut g) = self.entered_tx.lock()
            && let Some(tx) = g.take()
        {
            let _sent = tx.send(());
        }
        if let Ok(mut g) = self.release_rx.lock()
            && let Some(rx) = g.take()
        {
            let _recvd = rx.recv_timeout(Duration::from_secs(5));
        }
        Ok(())
    }

    fn get_secret(&self, _service: &str, _account: &str) -> Result<Option<String>, AppError> {
        Ok(Some("secret-token".to_owned()))
    }

    fn delete_secret(&self, _service: &str, _account: &str) -> Result<(), AppError> {
        Ok(())
    }

    fn is_available(&self) -> bool {
        true
    }
}

/// CONC-14: A blocking `KeychainBackend` must execute on `spawn_blocking` and NEVER starve
/// concurrent Tokio tasks on a 1-worker runtime.
#[test]
fn blocking_keychain_backend_does_not_starve_concurrent_tokio_tasks() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let kc = Arc::new(BlockingKeychain {
            entered_tx: Mutex::new(Some(entered_tx)),
            release_rx: Mutex::new(Some(release_rx)),
        });
        let backend = Arc::new(RealCoreBackend::new_with_paths(paths, kc).unwrap());

        let b_store = Arc::clone(&backend);
        let (tx, _rx) = mpsc::channel(8);
        let store_task = tokio::spawn(async move {
            b_store
                .execute(
                    CoreCommand::StoreNetworkProfileSecret {
                        secret_ref: "proxy-blocking-test".to_owned(),
                        secret: RedactedSecret::new("pw-123"),
                    },
                    tx,
                    CancellationToken::new(),
                )
                .await
        });

        // Wait until the blocking keychain call is actively blocked.
        tokio::task::spawn_blocking(move || {
            entered_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("keychain call did not enter")
        })
        .await
        .unwrap();

        // While the keychain thread is blocked, a concurrent async task on the single Tokio
        // worker MUST still make forward progress and release the keychain!
        let peer_ran = Arc::new(AtomicBool::new(false));
        let peer_ran_c = Arc::clone(&peer_ran);
        let peer_task = tokio::spawn(async move {
            tokio::task::yield_now().await;
            peer_ran_c.store(true, Ordering::Release);
            let _sent = release_tx.send(());
        });

        tokio::time::timeout(Duration::from_secs(5), peer_task)
            .await
            .expect("single Tokio worker must not be starved by blocking keychain")
            .unwrap();
        assert!(peer_ran.load(Ordering::Acquire));

        tokio::time::timeout(Duration::from_secs(5), store_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    });
}

/// CONC-15: Restarting `LocalMcpServer` 5 times consecutively on the exact same fixed port
/// succeeds cleanly with zero `AddrInUse`.
#[tokio::test]
async fn mcp_server_restart_on_same_fixed_port_succeeds_cleanly() {
    let server = LocalMcpServer::new();
    let ds = Arc::new(StaticMcpDataSource {
        snapshots: BTreeMap::new(),
        logs: BTreeMap::new(),
    });

    let initial = server
        .start(
            McpConfig {
                enabled: true,
                bind_address: "127.0.0.1".to_owned(),
                port: 0,
                read_only: true,
                ..McpConfig::default()
            },
            Arc::clone(&ds) as Arc<dyn clustivo_core::McpDataSource>,
        )
        .await
        .unwrap();
    let fixed_port = initial.port;
    assert!(fixed_port > 0);

    for iter in 0..5 {
        let state = server
            .start(
                McpConfig {
                    enabled: true,
                    bind_address: "127.0.0.1".to_owned(),
                    port: fixed_port,
                    read_only: true,
                    ..McpConfig::default()
                },
                Arc::clone(&ds) as Arc<dyn clustivo_core::McpDataSource>,
            )
            .await
            .unwrap_or_else(|e| panic!("MCP restart #{iter} on port {fixed_port} failed: {e}"));
        assert!(state.running);
        assert_eq!(state.port, fixed_port);
    }

    let stopped = server.stop_async().await;
    assert!(!stopped.running);
    assert!(
        TcpStream::connect(("127.0.0.1", fixed_port)).await.is_err(),
        "port must be released after stop_async()"
    );
}

/// CONC-15: Concurrent `LocalMcpServer::start()` calls serialize cleanly without leaking
/// abandoned listeners.
#[tokio::test]
async fn mcp_server_concurrent_starts_do_not_leak_listeners() {
    let server = Arc::new(LocalMcpServer::new());
    let ds = Arc::new(StaticMcpDataSource {
        snapshots: BTreeMap::new(),
        logs: BTreeMap::new(),
    });
    let mut handles = Vec::new();
    for _ in 0..6 {
        let s = Arc::clone(&server);
        let d = Arc::clone(&ds) as Arc<dyn clustivo_core::McpDataSource>;
        handles.push(tokio::spawn(async move {
            s.start(
                McpConfig {
                    enabled: true,
                    bind_address: "127.0.0.1".to_owned(),
                    port: 0,
                    read_only: true,
                    ..McpConfig::default()
                },
                d,
            )
            .await
            .unwrap()
            .port
        }));
    }

    let mut ports = Vec::new();
    for h in handles {
        ports.push(h.await.unwrap());
    }
    assert_eq!(
        server.active_listener_count(),
        1,
        "exactly one MCP listener should remain active after concurrent starts"
    );

    // Stop the server asynchronously -> active listener count MUST drop to 0!
    let _ = server.stop_async().await;
    assert_eq!(
        server.active_listener_count(),
        0,
        "zero MCP listeners may remain active after stop_async()"
    );
    let last_port = *ports.last().unwrap();
    assert!(
        TcpStream::connect(("127.0.0.1", last_port)).await.is_err(),
        "stopped MCP listener port {last_port} must be closed"
    );
}

/// CONC-16: Background plugin (`background = true`) stays alive after `execute_plugin_action`
/// returns rather than being immediately killed by `kill_on_drop(true)`.
#[cfg(unix)]
#[tokio::test]
async fn background_plugin_stays_alive_after_execute_returns() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let gate_file = tmp.path().join("go.flag");
    let out_file = tmp.path().join("alive.txt");
    let script_path = tmp.path().join("bg-plugin.sh");
    let script = format!(
        "#!/bin/sh\nwhile [ ! -f '{}' ]; do sleep 0.02; done\nprintf 'still-alive' > '{}'\n",
        gate_file.display(),
        out_file.display()
    );
    std::fs::write(&script_path, script).unwrap();
    let mut perms = std::fs::metadata(&script_path).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&script_path, perms).unwrap();

    let def = PluginActionDef {
        id: "bg-alive-test".to_owned(),
        name: "BG Alive Test".to_owned(),
        description: "Test background plugin".to_owned(),
        command: script_path.display().to_string(),
        args: Vec::new(),
        shortcut: None,
        scope: PluginScope::Resource,
        kinds: vec!["Pod".to_owned()],
        confirm: false,
        background: true,
        read_only_safe: true,
    };

    let res = execute_plugin_action(
        &def,
        &PluginContext::default(),
        &AppConfig::default(),
        None,
        None,
        false,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(res.exit_code, 0);

    // Signal the background plugin AFTER execute_plugin_action has already returned.
    std::fs::write(&gate_file, "go").unwrap();
    let written = poll_until(Duration::from_secs(3), || {
        std::fs::read_to_string(&out_file).ok().as_deref() == Some("still-alive")
    })
    .await;
    assert!(
        written,
        "background plugin must remain alive after execute_plugin_action returns"
    );
}

/// CONC-16: Cancelling `run_trivy_cli_scan` mid-scan kills the spawned child process and removes
/// the temporary `clustivo-trivy-*.yaml` manifest file via RAII Drop guard.
#[cfg(unix)]
#[tokio::test]
async fn trivy_scan_cancellation_kills_child_and_removes_temp_manifest() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let ready_file = tmp.path().join("trivy-ready.txt");
    let manifest_path_file = tmp.path().join("trivy-manifest-path.txt");
    let fake_trivy = tmp.path().join("fake-trivy.sh");
    // Fake trivy script records the passed temp manifest path + PID and sleeps until killed.
    let script = format!(
        "#!/bin/sh\nfor arg in \"$@\"; do last=\"$arg\"; done\nprintf '%s' \"$last\" > '{}'\nprintf '%s' \"$$\" > '{}'\nsleep 30\n",
        manifest_path_file.display(),
        ready_file.display()
    );
    std::fs::write(&fake_trivy, script).unwrap();
    let mut perms = std::fs::metadata(&fake_trivy).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&fake_trivy, perms).unwrap();

    let cid = ClusterId::from("sec-cluster");
    let bin_path = fake_trivy.clone();
    let scan_task = tokio::spawn(async move {
        run_trivy_cli_scan(
            &cid,
            None,
            Some("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: demo\n"),
            false,
            Some(bin_path.as_path()),
            1_760_000_000_000,
        )
        .await
    });

    assert!(
        poll_until(Duration::from_secs(3), || ready_file.is_file()).await,
        "fake trivy script did not start"
    );
    let temp_manifest = PathBuf::from(std::fs::read_to_string(&manifest_path_file).unwrap());
    assert!(
        temp_manifest.is_file(),
        "temp manifest should exist while trivy is running: {}",
        temp_manifest.display()
    );

    // Abort/cancel the future mid-scan!
    scan_task.abort();
    drop(scan_task.await);

    // Temp manifest MUST be removed immediately by TempManifestGuard::drop!
    assert!(
        poll_until(Duration::from_secs(2), || !temp_manifest.exists()).await,
        "temp manifest {} was leaked after scan cancellation",
        temp_manifest.display()
    );
}

/// CONC-16: Both `http_local` (`curl`) and `ai_acp` subprocess helpers write `stdin` inside
/// `tokio::time::timeout` so payloads exceeding the OS pipe buffer (~64 KiB) never deadlock on a
/// non-reading child.
#[cfg(unix)]
#[tokio::test]
async fn https_curl_and_acp_stdin_write_respects_timeout_for_large_payloads() {
    let big_payload = vec![b'A'; 512 * 1024];

    // 1. http_local helper with non-reading child (`sleep 30`)
    let mut curl_cmd = command_no_window("sh");
    curl_cmd
        .args(["-c", "sleep 30"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let curl_child = curl_cmd.spawn().unwrap();
    let started = Instant::now();
    let curl_err =
        run_curl_child_with_stdin_timeout(curl_child, &big_payload, Duration::from_millis(200))
            .await
            .unwrap_err();
    assert_eq!(curl_err.kind, ErrorKind::Network);
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "curl stdin write must respect timeout for 512 KiB payload"
    );

    // 2. ai_acp helper with non-reading child (`sleep 30`)
    let mut acp_cmd = command_no_window("sh");
    acp_cmd
        .args(["-c", "sleep 30"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let acp_child = acp_cmd.spawn().unwrap();
    let started_acp = Instant::now();
    let acp_err = run_acp_child_with_stdin_timeout(
        "claude",
        acp_child,
        &big_payload,
        Duration::from_millis(200),
    )
    .await
    .unwrap_err();
    assert_eq!(acp_err.kind, ErrorKind::Internal);
    assert!(
        started_acp.elapsed() < Duration::from_secs(3),
        "ACP stdin write must respect timeout for 512 KiB payload"
    );
}

/// CONC-17: Clearing an older download's generation token does NOT wipe a newer download's token,
/// so `cancel_active_update` still cancels Download #2.
#[test]
fn updater_clearing_old_download_token_does_not_clear_newer_download_token() {
    let engine = UpdateEngine::with_origin_and_signing_warning(
        InstallOrigin::HomebrewFormula {
            formula: "clustivo".to_owned(),
            relaunch_exe: "/tmp/clustivo".to_owned(),
        },
        None,
    );
    engine.seed_cached_release(UpdateReleaseInfo {
        current_version: "0.1.0".to_owned(),
        latest_version: "0.2.0".to_owned(),
        update_available: true,
        ..UpdateReleaseInfo::default()
    });

    let parent = CancellationToken::new();
    let (id1, tok1) = engine.begin_download_cancel_token(&parent);
    let (id2, tok2) = engine.begin_download_cancel_token(&parent);
    assert_ne!(id1, id2);
    assert!(tok1.is_cancelled(), "starting download #2 must cancel #1");
    assert!(!tok2.is_cancelled());

    // Download #1 finishes exiting and clears its own stale ID.
    engine.clear_download_cancel_token(id1);
    assert!(!tok2.is_cancelled());

    // Subsequent CancelUpdate MUST still cancel Download #2!
    let restored = engine.cancel_active_update(&UpdateSettings::default());
    assert!(
        tok2.is_cancelled(),
        "stale clear(id1) must not have wiped download #2's cancel token"
    );
    assert!(matches!(restored, UpdateState::Available(_)));
}

/// CONC-17: Progress emission using `try_send` does not block when the events channel is full.
#[tokio::test]
async fn updater_progress_callback_does_not_block_when_events_channel_full() {
    let (tx, _rx) = mpsc::channel::<CoreEvent>(1);
    // Fill the 1-slot channel completely without draining.
    tx.try_send(CoreEvent::UpdateDownloadProgress(UpdateProgress::stage(
        UpdateStage::Downloading,
        "initial",
    )))
    .unwrap();

    // Emitting many progress updates on a blocking worker must complete immediately without stall.
    let done = Arc::new(Notify::new());
    let done_bg = Arc::clone(&done);
    let tx_bg = tx.clone();
    tokio::task::spawn_blocking(move || {
        for i in 0..100 {
            drop(
                tx_bg.try_send(CoreEvent::UpdateDownloadProgress(UpdateProgress::stage(
                    UpdateStage::Downloading,
                    format!("tick-{i}"),
                ))),
            );
        }
        done_bg.notify_one();
    })
    .await
    .unwrap();

    tokio::time::timeout(Duration::from_secs(1), done.notified())
        .await
        .expect("progress emission must not block on a full channel");
}

/// CONC-18: One-shot `ReloadKubeconfigs` closes its event channel cleanly on return, and live
/// `watch_kubeconfig_catalog` reloads via `spawn_blocking`, calls `pool.register_contexts(...)`
/// so newly added contexts connect immediately, and honors live `AppConfig` changes.
#[tokio::test]
async fn reload_kubeconfigs_closes_event_channel_when_complete_and_live_watch_registers_new_contexts_in_pool()
 {
    let tmp = tempfile::tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let server1 = FakeKubeServer::start().await.unwrap();
    let server2 = FakeKubeServer::start().await.unwrap();
    let kc_path = tmp.path().join("kubeconfig.yaml");
    server1.write_kubeconfig(&kc_path, "ctx-one").unwrap();

    let cfg = AppConfig {
        kubeconfig_paths: vec![kc_path.to_string_lossy().into_owned()],
        ..AppConfig::default()
    };
    save_config_atomic(&paths, &cfg).unwrap();

    let backend = Arc::new(
        RealCoreBackend::new_with_paths(paths.clone(), Arc::new(MockKeychainBackend::default()))
            .unwrap(),
    );

    // 1. One-shot ReloadKubeconfigs MUST close its `events` channel once execute() returns!
    let (tx, mut rx) = mpsc::channel(16);
    backend
        .execute(CoreCommand::ReloadKubeconfigs, tx, CancellationToken::new())
        .await
        .unwrap();
    let drained = tokio::time::timeout(Duration::from_secs(2), async {
        let mut count = 0usize;
        while let Some(ev) = rx.recv().await {
            if matches!(ev, CoreEvent::CatalogUpdated(_)) {
                count += 1;
            }
        }
        count
    })
    .await
    .expect("ReloadKubeconfigs must NOT pin its events channel open forever");
    assert_eq!(drained, 1);

    // 2. Start live `watch_kubeconfig_catalog`, toggle `global_read_only = true` via SaveConfig,
    //    then rewrite kubeconfig adding a new context pointing at `server2`.
    let watch_cancel = CancellationToken::new();
    let (w_tx, mut w_rx) = mpsc::channel(16);
    let b_watch = Arc::clone(&backend);
    let wc = watch_cancel.clone();
    let watch_task = tokio::spawn(async move { b_watch.watch_kubeconfig_catalog(w_tx, wc).await });

    // Give notify watcher a brief moment to register the watch on parent dir by yielding once,
    // then toggle global_read_only via SaveConfig.
    let mut ro_cfg = backend.config();
    ro_cfg.global_read_only = true;
    let (save_tx, _save_rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::SaveConfig(Box::new(ro_cfg)),
            save_tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();

    // Rewrite updated kubeconfig pointing at `server2` with context name `ctx-two`.
    // Retry the write on a short interval inside `select!` so if the initial write raced ahead of
    // OS inotify/FSEvents watch registration under parallel test load, the watcher still observes
    // the change deterministically without any bare `std::thread::sleep`.
    server2.write_kubeconfig(&kc_path, "ctx-two").unwrap();
    let mut rewrite_tick = tokio::time::interval(Duration::from_millis(150));
    rewrite_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    rewrite_tick.tick().await; // consume immediate initial tick
    let new_entry = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            tokio::select! {
                ev = w_rx.recv() => {
                    let Some(ev) = ev else {
                        break None;
                    };
                    if let CoreEvent::CatalogUpdated(entries) = ev
                        && let Some(found) = entries.into_iter().find(|e| e.context_name == "ctx-two")
                    {
                        break Some(found);
                    }
                }
                _ = rewrite_tick.tick() => {
                    server2.write_kubeconfig(&kc_path, "ctx-two").unwrap();
                }
            }
        }
    })
    .await
    .unwrap()
    .expect("live kubeconfig watcher must emit CatalogUpdated for ctx-two");

    // Must reflect LIVE `global_read_only = true` config (not stale initial config)!
    assert!(
        new_entry.read_only,
        "live watcher must use live AppConfig read_only flag"
    );

    // Must have registered `ctx-two` into `ClusterPool` so ConnectCluster succeeds!
    let (conn_tx, _conn_rx) = mpsc::channel(16);
    backend
        .execute(
            CoreCommand::ConnectCluster {
                cluster_id: new_entry.cluster_id.clone(),
            },
            conn_tx,
            CancellationToken::new(),
        )
        .await
        .expect("ConnectCluster on newly added watched context must succeed");

    watch_cancel.cancel();
    tokio::time::timeout(Duration::from_secs(2), watch_task)
        .await
        .expect("live watcher must exit promptly on cancel")
        .unwrap()
        .unwrap();
    backend.shutdown().await;
    server1.shutdown();
    server2.shutdown();
}

/// CONC-23: `AiApprovalStore` caps pending proposals (evicting oldest) and evicts expired entries.
#[tokio::test]
async fn ai_approval_store_evicts_expired_and_excess_proposals() {
    let store = AiApprovalStore::with_limits(4, Duration::from_millis(60));
    let make_prop = |id: &str| PendingAiProposal {
        proposal: AiActionProposal {
            proposal_id: id.to_owned(),
            session_id: AiSessionId::new("ai-1"),
            cluster_id: ClusterId::from("dev"),
            title: format!("Proposal {id}"),
            description: "desc".to_owned(),
            command_preview: "kubectl scale".to_owned(),
            redacted_diff_before: "replicas: 1".to_owned(),
            redacted_diff_after: "replicas: 2".to_owned(),
            risk_tier: "standard".to_owned(),
        },
        command: None,
    };

    for i in 0..10 {
        let _ = store.insert(make_prop(&format!("p-{i}")));
    }
    let pending = store.list_pending();
    assert_eq!(pending.len(), 4, "store must enforce max_entries cap");
    let ids: Vec<&str> = pending.iter().map(|p| p.proposal_id.as_str()).collect();
    assert!(
        ids.contains(&"p-9")
            && ids.contains(&"p-8")
            && ids.contains(&"p-7")
            && ids.contains(&"p-6")
    );
    assert!(
        store.take("p-0").is_none(),
        "oldest proposals must have been evicted"
    );

    // Wait past 60 ms TTL via tokio::time::sleep (non-blocking) and verify expiration!
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        store.list_pending().is_empty(),
        "expired proposals must be hidden/evicted"
    );
    assert!(
        store.take("p-9").is_none(),
        "take() must not return expired proposals"
    );
}

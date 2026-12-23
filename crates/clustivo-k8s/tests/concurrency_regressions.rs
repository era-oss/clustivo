//! Concurrency, async cancellation, watch/reconnect, and lifecycle regression tests
//! for `clustivo-k8s` (`CONC-05`, `CONC-08`, `CONC-09`, `CONC-10`, `CONC-11`, `CONC-21`).

#![cfg(feature = "test-support")]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use clustivo_k8s::fakekube::FakeKubeServer;
use clustivo_k8s::{
    ClusterPool, DiscoveryCache, INITIAL_CHUNK_SIZE, MAX_CONCURRENT_NAMESPACE_LISTS,
    PodExecOptions, PortForwardManager, WatchManager, active_cancel_bridge_count,
    ensure_rustls_provider, stream_logs, stream_logs_watching_rollout,
};
use clustivo_types::{
    ClusterConnectionState, ClusterId, ErrorKind, LogStreamId, LogStreamSpec, LogTarget,
    PortForwardId, PortForwardSpec, PortForwardState, PortForwardTarget, ResourceKindRef,
    TerminalSize,
};
use kube::Client;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

fn pod_json(name: &str, rv: &str, phase: &str, waiting_reason: Option<&str>) -> serde_json::Value {
    let mut status = serde_json::json!({ "phase": phase });
    if let Some(reason) = waiting_reason {
        status["containerStatuses"] = serde_json::json!([{
            "name": "app",
            "ready": false,
            "state": { "waiting": { "reason": reason } }
        }]);
    } else if phase == "Running" {
        status["containerStatuses"] = serde_json::json!([{
            "name": "app",
            "ready": true,
            "state": { "running": { "startedAt": "2026-01-01T00:00:00Z" } }
        }]);
    }
    serde_json::json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": name,
            "namespace": "default",
            "uid": format!("uid-{name}"),
            "resourceVersion": rv,
            "labels": { "app": "web" }
        },
        "spec": {
            "containers": [{ "name": "app", "image": "nginx:1.28" }]
        },
        "status": status
    })
}

async fn read_http_request_head(stream: &mut TcpStream) -> Option<(String, String)> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 16 * 1024 {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let first_line = text.lines().next()?;
    let mut parts = first_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let path_and_query = parts.next()?.to_owned();
    Some((method, path_and_query))
}

async fn write_http_json(stream: &mut TcpStream, status: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    drop(stream.write_all(resp.as_bytes()).await);
    drop(stream.flush().await);
}

async fn write_chunked_header(stream: &mut TcpStream, content_type: &str) {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    );
    drop(stream.write_all(head.as_bytes()).await);
    drop(stream.flush().await);
}

async fn write_chunk(stream: &mut TcpStream, data: &[u8]) -> bool {
    let prefix = format!("{:x}\r\n", data.len());
    if stream.write_all(prefix.as_bytes()).await.is_err() {
        return false;
    }
    if stream.write_all(data).await.is_err() {
        return false;
    }
    if stream.write_all(b"\r\n").await.is_err() {
        return false;
    }
    stream.flush().await.is_ok()
}

// ============================================================================
// CONC-05: PodExecSession & PodExecIoParts Drop aborts WebSocket + resize_task
// ============================================================================

#[tokio::test]
async fn pod_exec_io_parts_drop_aborts_websocket_and_resize_task() {
    let server = FakeKubeServer::start().await.unwrap();
    let pool = ClusterPool::new();
    let cid = ClusterId::from("exec-drop-cluster");
    pool.connect_with_kube_config(cid.clone(), server.kube_config().unwrap())
        .await
        .unwrap();

    let opts =
        PodExecOptions::interactive_shell("default", "web-0", Some("nginx".to_owned()), vec![]);
    let session = pool.exec_pod(&cid, &opts).await.unwrap();
    let parts = session.into_io_parts();
    assert!(parts.cleanup.is_active());
    let resize_tx = parts.resize.expect("TTY exec must have resize sender");

    // Dropping the cleanup guard must abort `resize_task` so `resize_tx` closes promptly.
    drop(parts.cleanup);

    tokio::time::timeout(Duration::from_secs(2), resize_tx.closed())
        .await
        .expect("dropping PodExecCleanupGuard must abort resize_task and close resize channel");
    assert!(
        resize_tx
            .try_send(TerminalSize { cols: 80, rows: 24 })
            .is_err()
    );
}

// ============================================================================
// CONC-08: Rollout log watch pending->running, 410 relist + backoff, full-rx cancel
// ============================================================================

#[tokio::test]
async fn rollout_log_watch_attaches_pod_transitioning_from_pending_to_running_and_respects_max_streams()
 {
    ensure_rustls_provider();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv_cancel = CancellationToken::new();
    let pending_log_400_seen = Arc::new(Notify::new());
    let logs_ready = Arc::new(AtomicBool::new(false));
    let waiting_pod_log_called_early = Arc::new(AtomicBool::new(false));

    let srv_task = tokio::spawn({
        let cancel = srv_cancel.clone();
        let notify_400 = Arc::clone(&pending_log_400_seen);
        let ready = Arc::clone(&logs_ready);
        let waiting_early = Arc::clone(&waiting_pod_log_called_early);
        async move {
            loop {
                let accepted = tokio::select! {
                    () = cancel.cancelled() => break,
                    res = listener.accept() => res,
                };
                let Ok((mut stream, _)) = accepted else {
                    break;
                };
                let c = cancel.clone();
                let n400 = Arc::clone(&notify_400);
                let r = Arc::clone(&ready);
                let we = Arc::clone(&waiting_early);
                tokio::spawn(async move {
                    let Some((_method, path_query)) = read_http_request_head(&mut stream).await
                    else {
                        return;
                    };
                    if path_query.contains("/log") {
                        if path_query.contains("/pods/web-pending-1/log") {
                            if !r.load(Ordering::Acquire) {
                                let body = r#"{"kind":"Status","apiVersion":"v1","status":"Failure","message":"container is waiting to start: ContainerCreating","code":400}"#;
                                write_http_json(&mut stream, "400 Bad Request", body).await;
                                n400.notify_waiters();
                                return;
                            }
                            write_chunked_header(&mut stream, "text/plain").await;
                            let _ =
                                write_chunk(&mut stream, b"INFO pending-now-running-ok\n").await;
                            c.cancelled().await;
                            return;
                        }
                        if path_query.contains("/pods/web-waiting-2/log") {
                            if !r.load(Ordering::Acquire) {
                                we.store(true, Ordering::Release);
                                let body = r#"{"kind":"Status","apiVersion":"v1","status":"Failure","message":"ContainerCreating","code":400}"#;
                                write_http_json(&mut stream, "400 Bad Request", body).await;
                                return;
                            }
                            write_chunked_header(&mut stream, "text/plain").await;
                            let _ =
                                write_chunk(&mut stream, b"INFO waiting-now-running-ok\n").await;
                            c.cancelled().await;
                            return;
                        }
                        if path_query.contains("/pods/web-cap-3/log") {
                            write_chunked_header(&mut stream, "text/plain").await;
                            let _ = write_chunk(&mut stream, b"INFO third-pod-log\n").await;
                            c.cancelled().await;
                        }
                    } else if path_query.contains("watch=true") {
                        write_chunked_header(&mut stream, "application/json").await;

                        // 1. Emit `web-pending-1` in Pending WITHOUT containerStatuses (will hit 400 on /log).
                        let p1 = pod_json("web-pending-1", "2", "Pending", None);
                        let evt1 =
                            format!("{}\n", serde_json::json!({ "type": "ADDED", "object": p1 }));
                        if !write_chunk(&mut stream, evt1.as_bytes()).await {
                            return;
                        }

                        // 2. Emit `web-waiting-2` with containerStatuses.state.waiting = ContainerCreating (must defer!).
                        let p2 =
                            pod_json("web-waiting-2", "3", "Pending", Some("ContainerCreating"));
                        let evt2 =
                            format!("{}\n", serde_json::json!({ "type": "ADDED", "object": p2 }));
                        if !write_chunk(&mut stream, evt2.as_bytes()).await {
                            return;
                        }

                        // Wait until `web-pending-1` hits its 400 Bad Request and fails its initial attach.
                        tokio::select! {
                            () = c.cancelled() => return,
                            () = n400.notified() => {}
                        }
                        // Allow the 400 stream task to finish cleanly, then transition both pods to Running.
                        r.store(true, Ordering::Release);

                        let p1_run = pod_json("web-pending-1", "4", "Running", None);
                        let evt3 = format!(
                            "{}\n",
                            serde_json::json!({ "type": "MODIFIED", "object": p1_run })
                        );
                        let _ = write_chunk(&mut stream, evt3.as_bytes()).await;

                        let p2_run = pod_json("web-waiting-2", "5", "Running", None);
                        let evt4 = format!(
                            "{}\n",
                            serde_json::json!({ "type": "MODIFIED", "object": p2_run })
                        );
                        let _ = write_chunk(&mut stream, evt4.as_bytes()).await;

                        // 3. Emit a 3rd running pod while max_concurrent_streams=2 to verify cap.
                        let p3_run = pod_json("web-cap-3", "6", "Running", None);
                        let evt5 = format!(
                            "{}\n",
                            serde_json::json!({ "type": "ADDED", "object": p3_run })
                        );
                        let _ = write_chunk(&mut stream, evt5.as_bytes()).await;

                        c.cancelled().await;
                    } else {
                        let list = serde_json::json!({
                            "apiVersion": "v1",
                            "kind": "PodList",
                            "metadata": { "resourceVersion": "1" },
                            "items": []
                        });
                        write_http_json(&mut stream, "200 OK", &list.to_string()).await;
                    }
                });
            }
        }
    });

    let cfg = kube::Config::new(format!("http://{addr}").parse().unwrap());
    let client = Client::try_from(cfg).unwrap();
    let discovery = DiscoveryCache::new();
    let (tx, mut rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();

    let spec = LogStreamSpec {
        stream_id: LogStreamId::new("rollout-pending-test"),
        cluster_id: ClusterId::from("test"),
        namespace: "default".to_owned(),
        target: LogTarget::LabelSelector("app=web".to_owned()),
        follow: true,
        previous: false,
        timestamps: false,
        tail_lines: None,
        since_seconds: None,
        max_concurrent_streams: 2,
        include_init_containers: false,
        watch_rollout: true,
        additional_namespaces: Vec::new(),
        additional_cluster_ids: Vec::new(),
    };

    let task = tokio::spawn({
        let c = cancel.clone();
        async move { stream_logs_watching_rollout(client, &discovery, spec, tx, c).await }
    });

    let mut saw_pending_line = false;
    let mut saw_waiting_line = false;
    let mut max_observed_active = 0usize;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && !(saw_pending_line && saw_waiting_line) {
        if let Ok(Some(chunk)) = tokio::time::timeout(Duration::from_millis(500), rx.recv()).await {
            max_observed_active = max_observed_active.max(chunk.active_pod_count);
            for line in &chunk.lines {
                if line.plain_text.contains("pending-now-running-ok") {
                    saw_pending_line = true;
                }
                if line.plain_text.contains("waiting-now-running-ok") {
                    saw_waiting_line = true;
                }
            }
        }
    }

    assert!(
        saw_pending_line,
        "expected log line from web-pending-1 after transitioning Pending->Running"
    );
    assert!(
        saw_waiting_line,
        "expected log line from web-waiting-2 after transitioning ContainerCreating->Running"
    );
    assert!(
        !waiting_pod_log_called_early.load(Ordering::Acquire),
        "container in ContainerCreating waiting state should have been deferred until Running"
    );
    assert!(
        max_observed_active <= 2,
        "active_pod_count exceeded max_concurrent_streams (2): {max_observed_active}"
    );

    cancel.cancel();
    srv_cancel.cancel();
    tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    drop(srv_task.await);
}

#[tokio::test]
async fn rollout_log_watch_410_relist_reconciles_deleted_and_added_pods_with_backoff() {
    ensure_rustls_provider();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv_cancel = CancellationToken::new();
    let list_calls = Arc::new(AtomicUsize::new(0));
    let watch_calls = Arc::new(AtomicUsize::new(0));
    let old_pod_log_disconnected = Arc::new(Notify::new());
    let old_pod_log_started = Arc::new(Notify::new());
    let second_watch_at = Arc::new(std::sync::Mutex::new(None::<Instant>));
    let first_410_sent_at = Arc::new(std::sync::Mutex::new(None::<Instant>));

    let srv_task = tokio::spawn({
        let cancel = srv_cancel.clone();
        let lists = Arc::clone(&list_calls);
        let watches = Arc::clone(&watch_calls);
        let old_disc = Arc::clone(&old_pod_log_disconnected);
        let old_start = Arc::clone(&old_pod_log_started);
        let t_410 = Arc::clone(&first_410_sent_at);
        let t_w2 = Arc::clone(&second_watch_at);
        async move {
            loop {
                let accepted = tokio::select! {
                    () = cancel.cancelled() => break,
                    res = listener.accept() => res,
                };
                let Ok((mut stream, _)) = accepted else {
                    break;
                };
                let c = cancel.clone();
                let lists = Arc::clone(&lists);
                let watches = Arc::clone(&watches);
                let old_disc = Arc::clone(&old_disc);
                let old_start = Arc::clone(&old_start);
                let t_410 = Arc::clone(&t_410);
                let t_w2 = Arc::clone(&t_w2);
                tokio::spawn(async move {
                    let Some((_method, path_query)) = read_http_request_head(&mut stream).await
                    else {
                        return;
                    };
                    if path_query.contains("/pods/pod-old/log") {
                        write_chunked_header(&mut stream, "text/plain").await;
                        let _ = write_chunk(&mut stream, b"INFO old-pod-alive\n").await;
                        old_start.notify_waiters();
                        // Stay open until client detaches/aborts `pod-old`.
                        let mut buf = [0u8; 64];
                        loop {
                            tokio::select! {
                                () = c.cancelled() => break,
                                res = stream.read(&mut buf) => {
                                    if matches!(res, Ok(0) | Err(_)) {
                                        break;
                                    }
                                }
                            }
                        }
                        old_disc.notify_waiters();
                    } else if path_query.contains("/pods/pod-new/log") {
                        write_chunked_header(&mut stream, "text/plain").await;
                        let _ = write_chunk(&mut stream, b"INFO new-pod-after-410\n").await;
                        c.cancelled().await;
                    } else if path_query.contains("watch=true") {
                        let call_num = watches.fetch_add(1, Ordering::AcqRel) + 1;
                        if call_num == 1 {
                            // Wait until `pod-old` log stream is live before sending 410 Gone.
                            tokio::select! {
                                () = c.cancelled() => return,
                                () = old_start.notified() => {}
                            }
                            write_chunked_header(&mut stream, "application/json").await;
                            let err_evt = serde_json::json!({
                                "type": "ERROR",
                                "object": {
                                    "kind": "Status",
                                    "apiVersion": "v1",
                                    "status": "Failure",
                                    "reason": "Expired",
                                    "message": "too old resource version: 10 (20)",
                                    "code": 410
                                }
                            });
                            let line = format!("{err_evt}\n");
                            let _ = write_chunk(&mut stream, line.as_bytes()).await;
                            drop(stream.write_all(b"0\r\n\r\n").await);
                            drop(stream.flush().await);
                            if let Ok(mut g) = t_410.lock() {
                                *g = Some(Instant::now());
                            }
                        } else {
                            if let Ok(mut g) = t_w2.lock() {
                                *g = Some(Instant::now());
                            }
                            write_chunked_header(&mut stream, "application/json").await;
                            c.cancelled().await;
                        }
                    } else {
                        let list_num = lists.fetch_add(1, Ordering::AcqRel) + 1;
                        let list = if list_num == 1 {
                            serde_json::json!({
                                "apiVersion": "v1",
                                "kind": "PodList",
                                "metadata": { "resourceVersion": "10" },
                                "items": [pod_json("pod-old", "10", "Running", None)]
                            })
                        } else {
                            // After 410 relist: `pod-old` is deleted and `pod-new` appeared.
                            serde_json::json!({
                                "apiVersion": "v1",
                                "kind": "PodList",
                                "metadata": { "resourceVersion": "20" },
                                "items": [pod_json("pod-new", "20", "Running", None)]
                            })
                        };
                        write_http_json(&mut stream, "200 OK", &list.to_string()).await;
                    }
                });
            }
        }
    });

    let cfg = kube::Config::new(format!("http://{addr}").parse().unwrap());
    let client = Client::try_from(cfg).unwrap();
    let discovery = DiscoveryCache::new();
    let (tx, mut rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();

    let spec = LogStreamSpec {
        stream_id: LogStreamId::new("rollout-410-test"),
        cluster_id: ClusterId::from("test"),
        namespace: "default".to_owned(),
        target: LogTarget::LabelSelector("app=web".to_owned()),
        follow: true,
        previous: false,
        timestamps: false,
        tail_lines: None,
        since_seconds: None,
        max_concurrent_streams: 10,
        include_init_containers: false,
        watch_rollout: true,
        additional_namespaces: Vec::new(),
        additional_cluster_ids: Vec::new(),
    };

    let task = tokio::spawn({
        let c = cancel.clone();
        async move { stream_logs_watching_rollout(client, &discovery, spec, tx, c).await }
    });

    let mut saw_detach_old = false;
    let mut saw_new_line = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && !(saw_detach_old && saw_new_line) {
        if let Ok(Some(chunk)) = tokio::time::timeout(Duration::from_millis(500), rx.recv()).await {
            if chunk
                .notices
                .iter()
                .any(|n| n.contains("pod-old") && n.contains("detached"))
            {
                saw_detach_old = true;
            }
            if chunk
                .lines
                .iter()
                .any(|l| l.plain_text.contains("new-pod-after-410"))
            {
                saw_new_line = true;
            }
        }
    }

    assert!(
        saw_detach_old,
        "expected 410 relist to detach deleted pod-old"
    );
    assert!(
        saw_new_line,
        "expected 410 relist to attach and stream pod-new"
    );

    // Wait for the second watch attempt and confirm bounded backoff was applied (not 0ms spin).
    let w2_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < w2_deadline && watch_calls.load(Ordering::Acquire) < 2 {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        watch_calls.load(Ordering::Acquire) >= 2,
        "expected watch loop to reconnect after 410"
    );
    let t1 = first_410_sent_at.lock().unwrap().unwrap();
    let t2 = second_watch_at.lock().unwrap().unwrap();
    assert!(
        t2.saturating_duration_since(t1) >= Duration::from_millis(150),
        "expected backoff before re-watching after 410 Gone, got {:?}",
        t2.saturating_duration_since(t1)
    );

    cancel.cancel();
    srv_cancel.cancel();
    tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    drop(srv_task.await);
}

#[tokio::test]
async fn log_stream_cancel_exits_promptly_when_receiver_full() {
    let server = FakeKubeServer::start().await.unwrap();
    // Populate >300 lines so `stream_single_container` fills the 1-slot channel and would block
    // permanently on `tx.send().await` if sends were not raced against `cancel`.
    let many_lines: Vec<String> = (0..400).map(|i| format!("INFO log line {i}")).collect();
    server.set_pod_logs("default", "web-0", "nginx", false, many_lines);

    let client = server.kube_client().unwrap();
    let discovery = DiscoveryCache::new();
    // Capacity 1, deliberately NOT drained!
    let (tx, _rx_kept_alive_full) = mpsc::channel(1);
    let cancel = CancellationToken::new();

    let spec = LogStreamSpec {
        stream_id: LogStreamId::new("full-rx-cancel"),
        cluster_id: ClusterId::from("test"),
        namespace: "default".to_owned(),
        target: LogTarget::Pod {
            name: "web-0".to_owned(),
            container: Some("nginx".to_owned()),
        },
        follow: false,
        previous: false,
        timestamps: false,
        tail_lines: None,
        since_seconds: None,
        max_concurrent_streams: 4,
        include_init_containers: false,
        watch_rollout: true,
        additional_namespaces: Vec::new(),
        additional_cluster_ids: Vec::new(),
    };

    let task = tokio::spawn({
        let c = cancel.clone();
        async move { stream_logs(client, &discovery, spec, tx, c).await }
    });

    // Wait until the 1-slot channel is full (bounded poll, no blind sleep).
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && _rx_kept_alive_full.is_empty() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("stream_logs must exit promptly on cancel even when receiver is full")
        .unwrap()
        .unwrap();
}

// ============================================================================
// CONC-09: WatchManager concurrent start_watch + list_namespaces_fallback JoinSet
// ============================================================================

#[tokio::test]
async fn watch_manager_concurrent_start_watch_cancels_replaced_reflector_and_cleans_map() {
    let server = FakeKubeServer::start().await.unwrap();
    let client = server.kube_client().unwrap();
    let discovery = Arc::new(DiscoveryCache::new());
    discovery.refresh(&client).await.unwrap();

    let manager = Arc::new(WatchManager::new(ClusterId::from("watch-race")));
    let parent_cancel = CancellationToken::new();
    let kind = ResourceKindRef::pod();

    let mut receivers = Vec::new();
    let mut spawn_set = tokio::task::JoinSet::new();
    for idx in 0..8 {
        let mgr = Arc::clone(&manager);
        let cli = client.clone();
        let disc = Arc::clone(&discovery);
        let k = kind.clone();
        let cancel = parent_cancel.clone();
        let (tx, rx) = mpsc::channel(16);
        receivers.push(rx);
        let ns = if idx % 2 == 0 {
            None
        } else {
            Some("default".to_owned())
        };
        spawn_set.spawn(async move {
            mgr.start_watch(cli, &disc, k, ns, tx, cancel);
        });
    }
    while spawn_set.join_next().await.is_some() {}

    // Only a single winning watch must remain registered for `Pod` (stale same-key AND other-ns
    // watches must have been cancelled and removed).
    assert_eq!(
        manager.active_watch_count(),
        1,
        "concurrent start_watch must leave exactly 1 active watch for Pod"
    );

    // At least 7 of the 8 replaced receivers must close promptly because their reflectors exited.
    let mut closed_count = 0usize;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && closed_count < 7 {
        closed_count = receivers.iter().filter(|rx| rx.is_closed()).count();
        if closed_count < 7 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    }
    assert!(
        closed_count >= 7,
        "expected replaced reflectors to close promptly, closed={closed_count}"
    );

    // Cancelling parent token must cleanly remove the remaining watch from the map on loop exit.
    parent_cancel.cancel();
    let clean_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < clean_deadline && manager.active_watch_count() > 0 {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(
        manager.active_watch_count(),
        0,
        "WatchManager must clean its map entry when reflector exits"
    );
}

#[tokio::test]
async fn list_namespaces_fallback_aborts_in_flight_tasks_on_first_error() {
    ensure_rustls_provider();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv_cancel = CancellationToken::new();
    let hang_started = Arc::new(AtomicUsize::new(0));
    let hang_aborted = Arc::new(AtomicUsize::new(0));
    let hang_ready_notify = Arc::new(Notify::new());
    let hang_abort_notify = Arc::new(Notify::new());
    let hang_target = 3usize;

    let srv_task = tokio::spawn({
        let cancel = srv_cancel.clone();
        let started = Arc::clone(&hang_started);
        let aborted = Arc::clone(&hang_aborted);
        let ready_n = Arc::clone(&hang_ready_notify);
        let abort_n = Arc::clone(&hang_abort_notify);
        async move {
            loop {
                let accepted = tokio::select! {
                    () = cancel.cancelled() => break,
                    res = listener.accept() => res,
                };
                let Ok((mut stream, _)) = accepted else {
                    break;
                };
                let c = cancel.clone();
                let started = Arc::clone(&started);
                let aborted = Arc::clone(&aborted);
                let ready_n = Arc::clone(&ready_n);
                let abort_n = Arc::clone(&abort_n);
                tokio::spawn(async move {
                    let Some((_method, path_query)) = read_http_request_head(&mut stream).await
                    else {
                        return;
                    };
                    if path_query.contains("/namespaces/ns-fail/") {
                        // Wait until all slow namespace requests are in-flight before failing.
                        while started.load(Ordering::Acquire) < hang_target {
                            tokio::select! {
                                () = c.cancelled() => return,
                                () = ready_n.notified() => {}
                            }
                        }
                        let body = r#"{"kind":"Status","apiVersion":"v1","status":"Failure","message":"internal error","code":500}"#;
                        write_http_json(&mut stream, "500 Internal Server Error", body).await;
                    } else {
                        if started.fetch_add(1, Ordering::AcqRel) + 1 >= hang_target {
                            ready_n.notify_waiters();
                        }
                        let mut buf = [0u8; 64];
                        loop {
                            tokio::select! {
                                () = c.cancelled() => break,
                                res = stream.read(&mut buf) => {
                                    if matches!(res, Ok(0) | Err(_)) {
                                        break;
                                    }
                                }
                            }
                        }
                        if aborted.fetch_add(1, Ordering::AcqRel) + 1 >= hang_target {
                            abort_n.notify_waiters();
                        }
                    }
                });
            }
        }
    });

    let cfg = kube::Config::new(format!("http://{addr}").parse().unwrap());
    let client = Client::try_from(cfg).unwrap();
    let discovery = DiscoveryCache::new();
    let manager = WatchManager::new(ClusterId::from("ns-fallback-abort"));

    let namespaces = vec![
        "ns-hang-1".to_owned(),
        "ns-hang-2".to_owned(),
        "ns-hang-3".to_owned(),
        "ns-fail".to_owned(),
    ];
    let err = tokio::time::timeout(
        Duration::from_secs(5),
        manager.list_namespaces_fallback(&client, &discovery, &ResourceKindRef::pod(), &namespaces),
    )
    .await
    .expect("list_namespaces_fallback should fail promptly on first error")
    .unwrap_err();
    assert!(
        err.message.contains("500") || err.message.contains("internal error"),
        "unexpected error: {err:?}"
    );

    // Verify all hanging namespace requests were aborted by `JoinSet::drop` promptly.
    tokio::time::timeout(Duration::from_secs(3), async {
        while hang_aborted.load(Ordering::Acquire) < hang_target {
            hang_abort_notify.notified().await;
        }
    })
    .await
    .expect("remaining namespace fallback tasks must be aborted on first error");

    srv_cancel.cancel();
    drop(srv_task.await);
}

// ============================================================================
// CONC-10: PortForward stop with active connection + fixed-port restart
// ============================================================================

#[tokio::test]
async fn port_forward_stop_with_active_connection_ends_with_stopped_not_active() {
    let server = FakeKubeServer::start().await.unwrap();
    let client = server.kube_client().unwrap();
    let mgr = PortForwardManager::new();
    let (tx, mut rx) = mpsc::channel(64);
    let pf_id = PortForwardId::new("pf-active-stop");

    let spec = PortForwardSpec {
        id: pf_id.clone(),
        cluster_id: ClusterId::from("pf-test"),
        namespace: "default".to_owned(),
        target: PortForwardTarget::Pod {
            name: "web-0".to_owned(),
            remote_port: 80,
        },
        local_host: "127.0.0.1".to_owned(),
        local_port: 0,
        friendly_alias: None,
        auto_reconnect: false,
        allow_non_loopback: false,
    };

    let bound_port = mgr
        .start(client, spec, tx, CancellationToken::new())
        .await
        .unwrap();

    // Open a live TCP connection through the port-forward and exchange bytes.
    let mut tcp = TcpStream::connect(("127.0.0.1", bound_port)).await.unwrap();
    tcp.write_all(b"hello-pf").await.unwrap();
    let mut echoed = [0u8; 8];
    tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"hello-pf");

    // Stop while the TCP connection is STILL OPEN!
    mgr.stop(&pf_id);

    // Drain ALL status events until channel closes (meaning accept loop + all conn tasks exited).
    let mut states = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(st) = rx.recv().await {
            states.push(st.state);
        }
    })
    .await
    .expect("port-forward status channel must close after stop");

    assert!(!states.is_empty());
    assert_eq!(
        states.last(),
        Some(&PortForwardState::Stopped),
        "final state must be strictly Stopped (no late Active resurrection): {states:?}"
    );
    let stopped_pos = states
        .iter()
        .position(|s| *s == PortForwardState::Stopped)
        .expect("Stopped state must be emitted");
    assert_eq!(
        stopped_pos,
        states.len() - 1,
        "no status may arrive after Stopped: {states:?}"
    );
    drop(tcp);
}

#[tokio::test]
async fn port_forward_restart_on_same_fixed_port_succeeds_without_eaddrinuse() {
    let server = FakeKubeServer::start().await.unwrap();
    let client = server.kube_client().unwrap();
    let mgr = PortForwardManager::new();
    let pf_id = PortForwardId::new("pf-fixed-restart");

    let initial_spec = PortForwardSpec {
        id: pf_id.clone(),
        cluster_id: ClusterId::from("pf-test"),
        namespace: "default".to_owned(),
        target: PortForwardTarget::Pod {
            name: "web-0".to_owned(),
            remote_port: 80,
        },
        local_host: "127.0.0.1".to_owned(),
        local_port: 0,
        friendly_alias: None,
        auto_reconnect: false,
        allow_non_loopback: false,
    };

    let (tx0, _rx0) = mpsc::channel(16);
    let fixed_port = mgr
        .start(client.clone(), initial_spec, tx0, CancellationToken::new())
        .await
        .unwrap();
    assert!(fixed_port > 0);

    // Restart 4 times consecutively on the exact same fixed port:
    // alternating direct `start()` replacement and `stop()` + `start()`.
    for iter in 0..4 {
        if iter % 2 == 1 {
            mgr.stop(&pf_id);
        }
        let spec = PortForwardSpec {
            id: pf_id.clone(),
            cluster_id: ClusterId::from("pf-test"),
            namespace: "default".to_owned(),
            target: PortForwardTarget::Pod {
                name: "web-0".to_owned(),
                remote_port: 80,
            },
            local_host: "127.0.0.1".to_owned(),
            local_port: fixed_port,
            friendly_alias: None,
            auto_reconnect: false,
            allow_non_loopback: false,
        };
        let (tx, _rx) = mpsc::channel(16);
        let rebound = mgr
            .start(client.clone(), spec, tx, CancellationToken::new())
            .await
            .expect("fixed-port restart must not fail with EADDRINUSE");
        assert_eq!(rebound, fixed_port);
    }

    mgr.stop_all();
    assert_eq!(mgr.active_count(), 0);
}

// ============================================================================
// CONC-11: Leak-free cancellation bridges + disconnect during in-flight connect
// ============================================================================

#[tokio::test]
async fn pool_stream_logs_and_watch_cancel_bridges_exit_when_session_cancels_or_finishes() {
    let server = FakeKubeServer::start().await.unwrap();
    let pool = ClusterPool::new();
    let cid = ClusterId::from("bridge-leak-cluster");
    pool.connect_with_kube_config(cid.clone(), server.kube_config().unwrap())
        .await
        .unwrap();

    let baseline = active_cancel_bridge_count();

    // 1. Non-follow `stream_logs` finishes naturally WITHOUT caller cancelling `log_cancel`.
    let log_cancel = CancellationToken::new();
    let (log_tx, mut log_rx) = mpsc::channel(32);
    let log_spec = LogStreamSpec {
        stream_id: LogStreamId::new("bridge-log"),
        cluster_id: cid.clone(),
        namespace: "default".to_owned(),
        target: LogTarget::Pod {
            name: "web-0".to_owned(),
            container: Some("nginx".to_owned()),
        },
        follow: false,
        previous: false,
        timestamps: false,
        tail_lines: Some(10),
        since_seconds: None,
        max_concurrent_streams: 4,
        include_init_containers: false,
        watch_rollout: true,
        additional_namespaces: Vec::new(),
        additional_cluster_ids: Vec::new(),
    };
    pool.stream_logs(log_spec, log_tx, log_cancel.clone())
        .await
        .unwrap();
    while log_rx.try_recv().is_ok() {}
    assert!(!log_cancel.is_cancelled());

    // 2. `watch_resource_kind` stopped via `unwatch_resource_kind` WITHOUT cancelling `watch_cancel`.
    let watch_cancel = CancellationToken::new();
    let (watch_tx, _watch_rx) = mpsc::channel(16);
    pool.watch_resource_kind(
        &cid,
        ResourceKindRef::pod(),
        None,
        watch_tx,
        watch_cancel.clone(),
    )
    .unwrap();
    pool.unwatch_resource_kind(&cid, &ResourceKindRef::pod(), None)
        .unwrap();
    assert!(!watch_cancel.is_cancelled());

    // 3. `start_port_forward` stopped via `stop_port_forward` WITHOUT cancelling `pf_cancel`.
    let pf_cancel = CancellationToken::new();
    let (pf_tx, _pf_rx) = mpsc::channel(16);
    let pf_id = PortForwardId::new("bridge-pf");
    pool.start_port_forward(
        PortForwardSpec {
            id: pf_id.clone(),
            cluster_id: cid.clone(),
            namespace: "default".to_owned(),
            target: PortForwardTarget::Pod {
                name: "web-0".to_owned(),
                remote_port: 80,
            },
            local_host: "127.0.0.1".to_owned(),
            local_port: 0,
            friendly_alias: None,
            auto_reconnect: false,
            allow_non_loopback: false,
        },
        pf_tx,
        pf_cancel.clone(),
    )
    .await
    .unwrap();
    pool.stop_port_forward(&pf_id).await.unwrap();
    assert!(!pf_cancel.is_cancelled());

    // 4. Another watch cancelled solely via `pool.disconnect()` WITHOUT cancelling caller token.
    let watch_cancel2 = CancellationToken::new();
    let (watch_tx2, _watch_rx2) = mpsc::channel(16);
    pool.watch_resource_kind(
        &cid,
        ResourceKindRef::service(),
        None,
        watch_tx2,
        watch_cancel2.clone(),
    )
    .unwrap();
    pool.disconnect(&cid).await.unwrap();
    assert!(!watch_cancel2.is_cancelled());

    // Bounded poll confirming all 4 cancellation-bridge tasks exited cleanly.
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && active_cancel_bridge_count() > baseline {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        active_cancel_bridge_count() <= baseline,
        "cancellation bridge tasks leaked: baseline={baseline}, current={}",
        active_cancel_bridge_count()
    );
}

#[tokio::test]
async fn pool_disconnect_during_in_flight_connect_does_not_resurrect_session() {
    ensure_rustls_provider();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv_cancel = CancellationToken::new();
    let discovery_entered = Arc::new(Notify::new());
    let discovery_release = Arc::new(Notify::new());

    let srv_task = tokio::spawn({
        let cancel = srv_cancel.clone();
        let entered = Arc::clone(&discovery_entered);
        let release = Arc::clone(&discovery_release);
        async move {
            loop {
                let accepted = tokio::select! {
                    () = cancel.cancelled() => break,
                    res = listener.accept() => res,
                };
                let Ok((mut stream, _)) = accepted else {
                    break;
                };
                let c = cancel.clone();
                let entered = Arc::clone(&entered);
                let release = Arc::clone(&release);
                tokio::spawn(async move {
                    let Some((_method, path_query)) = read_http_request_head(&mut stream).await
                    else {
                        return;
                    };
                    if path_query == "/api" || path_query == "/apis" {
                        entered.notify_waiters();
                        tokio::select! {
                            () = c.cancelled() => return,
                            () = release.notified() => {}
                        }
                        if path_query == "/api" {
                            let body = r#"{"kind":"APIVersions","versions":["v1"]}"#;
                            write_http_json(&mut stream, "200 OK", body).await;
                        } else {
                            let body = r#"{"kind":"APIGroupList","apiVersion":"v1","groups":[]}"#;
                            write_http_json(&mut stream, "200 OK", body).await;
                        }
                    } else {
                        let body =
                            r#"{"kind":"APIResourceList","groupVersion":"v1","resources":[]}"#;
                        write_http_json(&mut stream, "200 OK", body).await;
                    }
                });
            }
        }
    });

    let pool = Arc::new(ClusterPool::new());
    let cid = ClusterId::from("race-disconnect-cluster");
    let cfg = kube::Config::new(format!("http://{addr}").parse().unwrap());

    let connect_task = tokio::spawn({
        let p = Arc::clone(&pool);
        let c = cid.clone();
        async move { p.connect_with_kube_config(c, cfg).await }
    });

    // Wait deterministically until `connect` is paused inside `discovery.refresh()`.
    tokio::time::timeout(Duration::from_secs(3), discovery_entered.notified())
        .await
        .expect("connect should enter discovery");

    // Disconnect while connect is in flight, then release the stalled discovery response.
    pool.disconnect(&cid).await.unwrap();
    discovery_release.notify_waiters();

    let connect_res = tokio::time::timeout(Duration::from_secs(3), connect_task)
        .await
        .expect("in-flight connect must exit promptly after disconnect")
        .unwrap();
    let err = connect_res.expect_err("connect must not succeed after concurrent disconnect");
    assert_eq!(err.kind, ErrorKind::Cancelled);
    assert!(
        pool.session(&cid).is_err(),
        "disconnected cluster session must NEVER be resurrected"
    );
    assert_eq!(
        pool.connection_state(&cid),
        ClusterConnectionState::Disconnected
    );

    srv_cancel.cancel();
    drop(srv_task.await);
}

// ============================================================================
// CONC-21: WatchManager silent 410 Gone recovery + chunked reconnect deltas
// ============================================================================

#[tokio::test]
async fn watch_manager_410_gone_recovers_silently_with_chunked_deltas_and_no_error_event() {
    ensure_rustls_provider();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv_cancel = CancellationToken::new();
    let list_calls = Arc::new(AtomicUsize::new(0));
    let watch_calls = Arc::new(AtomicUsize::new(0));

    // Prebuild the 2,050-pod relist payload (1 unchanged + 2,050 new = >INITIAL_CHUNK_SIZE).
    let reconnect_new_count = INITIAL_CHUNK_SIZE + 50;
    let mut relist_items = Vec::with_capacity(reconnect_new_count + 1);
    relist_items.push(pod_json("pod-keep", "1", "Running", None));
    for i in 0..reconnect_new_count {
        relist_items.push(pod_json(&format!("pod-new-{i}"), "2", "Running", None));
    }
    let relist_body = Arc::new(
        serde_json::json!({
            "apiVersion": "v1",
            "kind": "PodList",
            "metadata": { "resourceVersion": "2" },
            "items": relist_items
        })
        .to_string(),
    );
    let initial_body = Arc::new(
        serde_json::json!({
            "apiVersion": "v1",
            "kind": "PodList",
            "metadata": { "resourceVersion": "1" },
            "items": [
                pod_json("pod-keep", "1", "Running", None),
                pod_json("pod-gone", "1", "Running", None)
            ]
        })
        .to_string(),
    );

    let srv_task = tokio::spawn({
        let cancel = srv_cancel.clone();
        let lists = Arc::clone(&list_calls);
        let watches = Arc::clone(&watch_calls);
        let init_b = Arc::clone(&initial_body);
        let relist_b = Arc::clone(&relist_body);
        async move {
            loop {
                let accepted = tokio::select! {
                    () = cancel.cancelled() => break,
                    res = listener.accept() => res,
                };
                let Ok((mut stream, _)) = accepted else {
                    break;
                };
                let c = cancel.clone();
                let lists = Arc::clone(&lists);
                let watches = Arc::clone(&watches);
                let init_b = Arc::clone(&init_b);
                let relist_b = Arc::clone(&relist_b);
                tokio::spawn(async move {
                    let Some((_method, path_query)) = read_http_request_head(&mut stream).await
                    else {
                        return;
                    };
                    if path_query.contains("watch=true") {
                        let w_num = watches.fetch_add(1, Ordering::AcqRel) + 1;
                        write_chunked_header(&mut stream, "application/json").await;
                        if w_num == 1 {
                            let gone = serde_json::json!({
                                "type": "ERROR",
                                "object": {
                                    "kind": "Status",
                                    "apiVersion": "v1",
                                    "status": "Failure",
                                    "reason": "Expired",
                                    "message": "too old resource version: 1 (2)",
                                    "code": 410
                                }
                            });
                            let line = format!("{gone}\n");
                            let _ = write_chunk(&mut stream, line.as_bytes()).await;
                            drop(stream.write_all(b"0\r\n\r\n").await);
                            drop(stream.flush().await);
                        } else {
                            c.cancelled().await;
                        }
                    } else {
                        let l_num = lists.fetch_add(1, Ordering::AcqRel) + 1;
                        if l_num == 1 {
                            write_http_json(&mut stream, "200 OK", &init_b).await;
                        } else {
                            write_http_json(&mut stream, "200 OK", &relist_b).await;
                        }
                    }
                });
            }
        }
    });

    let cfg = kube::Config::new(format!("http://{addr}").parse().unwrap());
    let client = Client::try_from(cfg).unwrap();
    let discovery = DiscoveryCache::new();
    let manager = WatchManager::new(ClusterId::from("watch-410-cluster"));
    let (tx, mut rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();

    manager.start_watch(
        client,
        &discovery,
        ResourceKindRef::pod(),
        Some("default".to_owned()),
        tx,
        cancel.clone(),
    );

    // 1. Initial snapshot reset batch: 2 pods.
    let first = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap()
        .expect("initial load must succeed without error");
    assert!(first.is_reset);
    assert_eq!(first.upserts.len(), 2);

    // 2. Reconnect delta batches after 410 Gone: MUST emit ZERO errors and chunk at INITIAL_CHUNK_SIZE!
    let mut reconnect_chunks = 0usize;
    let mut reconnect_upserts = 0usize;
    let mut saw_delete_on_first_chunk = false;
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline && reconnect_upserts < reconnect_new_count {
        let item = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("expected reconnect chunk after 410 Gone")
            .expect("watch channel must stay open");
        let batch = item.expect("410 Gone must recover silently with NO user-facing Err event");
        assert!(!batch.is_reset);
        assert!(
            batch.upserts.len() <= INITIAL_CHUNK_SIZE,
            "reconnect batch exceeded INITIAL_CHUNK_SIZE: {}",
            batch.upserts.len()
        );
        if reconnect_chunks == 0 {
            saw_delete_on_first_chunk = batch.deletes.iter().any(|uid| uid.0 == "uid-pod-gone");
        } else {
            assert!(
                batch.deletes.is_empty(),
                "deletes should only be emitted on first reconnect chunk"
            );
        }
        reconnect_chunks += 1;
        reconnect_upserts += batch.upserts.len();
    }

    assert_eq!(
        reconnect_upserts, reconnect_new_count,
        "expected all {reconnect_new_count} changed pods (skipping unchanged pod-keep)"
    );
    assert!(
        reconnect_chunks >= 2,
        "expected >=2 chunked reconnect batches for {reconnect_new_count} upserts, got {reconnect_chunks}"
    );
    assert!(
        saw_delete_on_first_chunk,
        "expected deleted pod-gone UID on first reconnect chunk"
    );

    cancel.cancel();
    srv_cancel.cancel();
    drop(srv_task.await);
}

// ============================================================================
// COV-05 (F-01.12): Namespace fallback listing caps peak in-flight concurrency at 16
// ============================================================================

#[tokio::test]
async fn list_namespaces_fallback_caps_peak_in_flight_concurrency_at_16() {
    ensure_rustls_provider();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv_cancel = CancellationToken::new();
    let in_flight = Arc::new(AtomicUsize::new(0));
    let peak_in_flight = Arc::new(AtomicUsize::new(0));
    let wave_gate = Arc::new(Notify::new());
    let gate_released = Arc::new(AtomicBool::new(false));

    let srv_task = tokio::spawn({
        let cancel = srv_cancel.clone();
        let in_flight = Arc::clone(&in_flight);
        let peak = Arc::clone(&peak_in_flight);
        let gate = Arc::clone(&wave_gate);
        let released = Arc::clone(&gate_released);
        async move {
            loop {
                let accepted = tokio::select! {
                    () = cancel.cancelled() => break,
                    res = listener.accept() => res,
                };
                let Ok((mut stream, _)) = accepted else {
                    break;
                };
                let c = cancel.clone();
                let in_flight = Arc::clone(&in_flight);
                let peak = Arc::clone(&peak);
                let gate = Arc::clone(&gate);
                let released = Arc::clone(&released);
                tokio::spawn(async move {
                    let Some((_method, path_query)) = read_http_request_head(&mut stream).await
                    else {
                        return;
                    };
                    // Extract namespace from `/api/v1/namespaces/<ns>/pods`.
                    let ns = path_query.split('/').nth(4).unwrap_or("default").to_owned();

                    let current = in_flight.fetch_add(1, Ordering::AcqRel) + 1;
                    peak.fetch_max(current, Ordering::AcqRel);

                    // Hold the first wave until concurrency reaches the cap (16) or a short
                    // bounded timeout elapses so any missing semaphore would surge past 16.
                    if current >= MAX_CONCURRENT_NAMESPACE_LISTS {
                        // Brief overlap window so any 17th unthrottled task would also enter.
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        released.store(true, Ordering::Release);
                        gate.notify_waiters();
                    } else if !released.load(Ordering::Acquire) {
                        tokio::select! {
                            () = c.cancelled() => {
                                in_flight.fetch_sub(1, Ordering::AcqRel);
                                return;
                            }
                            () = gate.notified() => {}
                            () = tokio::time::sleep(Duration::from_millis(120)) => {
                                released.store(true, Ordering::Release);
                                gate.notify_waiters();
                            }
                        }
                    }

                    let body = serde_json::json!({
                        "apiVersion": "v1",
                        "kind": "PodList",
                        "metadata": { "resourceVersion": "1" },
                        "items": [{
                            "apiVersion": "v1",
                            "kind": "Pod",
                            "metadata": {
                                "name": format!("pod-{ns}"),
                                "namespace": ns,
                                "uid": format!("uid-{ns}"),
                                "resourceVersion": "1"
                            },
                            "spec": { "containers": [{ "name": "app", "image": "nginx:1.28" }] },
                            "status": { "phase": "Running" }
                        }]
                    })
                    .to_string();
                    write_http_json(&mut stream, "200 OK", &body).await;
                    in_flight.fetch_sub(1, Ordering::AcqRel);
                });
            }
        }
    });

    let cfg = kube::Config::new(format!("http://{addr}").parse().unwrap());
    let client = Client::try_from(cfg).unwrap();
    let discovery = DiscoveryCache::new();
    let manager = WatchManager::new(ClusterId::from("ns-cap-cluster"));

    let namespaces: Vec<String> = (0..24).map(|i| format!("ns-{i:02}")).collect();
    let records = tokio::time::timeout(
        Duration::from_secs(5),
        manager.list_namespaces_fallback(&client, &discovery, &ResourceKindRef::pod(), &namespaces),
    )
    .await
    .expect("list_namespaces_fallback must complete promptly")
    .unwrap();

    srv_cancel.cancel();
    drop(srv_task.await);

    let peak = peak_in_flight.load(Ordering::Acquire);
    assert_eq!(
        records.len(),
        24,
        "expected 1 pod from each of 24 namespaces"
    );
    assert!(
        peak <= MAX_CONCURRENT_NAMESPACE_LISTS,
        "peak in-flight namespace lists ({peak}) exceeded MAX_CONCURRENT_NAMESPACE_LISTS ({MAX_CONCURRENT_NAMESPACE_LISTS})"
    );
    assert!(
        peak >= 2,
        "expected concurrent namespace requests (peak={peak})"
    );
}

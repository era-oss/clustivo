//! Local TCP port-forwarder (`Api::portforward` -> `127.0.0.1:<local_port>`) with Service
//! `EndpointSlice` resolution, cancellation handles, auto-rebind, and live connection/byte stats.

use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use clustivo_types::{
    AppError, ErrorKind, PortForwardId, PortForwardSpec, PortForwardState, PortForwardStatus,
    PortForwardTarget,
};
use dashmap::DashMap;
use k8s_openapi::api::core::v1::{Pod, Service};
use k8s_openapi::api::discovery::v1::EndpointSlice;
use kube::Client;
use kube::api::{Api, ListParams};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::codec::now_epoch_ms;
use crate::error::map_kube_error;

const LISTENER_STOP_WAIT_TIMEOUT: Duration = Duration::from_secs(2);
const CONN_SHUTDOWN_GRACE: Duration = Duration::from_millis(500);
const STOPPED_STATUS_SEND_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_CONCURRENT_PORTFORWARD_CONNS: usize = 128;
const PORTFORWARD_COPY_BUF_BYTES: usize = 64 * 1024;

struct ActiveForward {
    generation: u64,
    cancel: CancellationToken,
    local_host: String,
    bound_local_port: u16,
    listener_dropped_rx: watch::Receiver<bool>,
}

/// Rolling throughput rate window for a single port-forward listener.
#[derive(Debug)]
struct RateWindow {
    last_instant: Instant,
    last_bytes_in: u64,
    last_bytes_out: u64,
    last_rx_bps: u64,
    last_tx_bps: u64,
}

/// Shared live atomic statistics for a single port-forward listener.
#[derive(Debug, Default)]
struct ForwardStats {
    active_connections: AtomicU32,
    total_connections: AtomicU64,
    failed_dials: AtomicU64,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    last_error: RwLock<Option<String>>,
    rate: Mutex<Option<RateWindow>>,
}

impl ForwardStats {
    fn set_last_error(&self, err: Option<String>) {
        if let Ok(mut guard) = self.last_error.write() {
            *guard = err;
        }
    }

    fn last_error(&self) -> Option<String> {
        self.last_error.read().ok().and_then(|g| g.clone())
    }

    /// Samples `(rx_bytes_per_sec, tx_bytes_per_sec)` from cumulative `(bytes_in, bytes_out)`
    /// counters, holding the prior rate across sub-100ms intervals to avoid division jitter and
    /// decaying to `(0, 0)` when idle with no active connections or byte deltas.
    fn sample_rates(
        &self,
        bytes_in: u64,
        bytes_out: u64,
        active_connections: u32,
        now: Instant,
    ) -> (u64, u64) {
        let Ok(mut guard) = self.rate.lock() else {
            return (0, 0);
        };
        let Some(win) = guard.as_mut() else {
            *guard = Some(RateWindow {
                last_instant: now,
                last_bytes_in: bytes_in,
                last_bytes_out: bytes_out,
                last_rx_bps: 0,
                last_tx_bps: 0,
            });
            return (0, 0);
        };
        let no_delta = bytes_in == win.last_bytes_in && bytes_out == win.last_bytes_out;
        let elapsed = now.saturating_duration_since(win.last_instant);
        if elapsed < Duration::from_millis(100) {
            if active_connections == 0 && no_delta {
                win.last_rx_bps = 0;
                win.last_tx_bps = 0;
                return (0, 0);
            }
            return (win.last_rx_bps, win.last_tx_bps);
        }
        if active_connections == 0 && no_delta {
            win.last_instant = now;
            win.last_rx_bps = 0;
            win.last_tx_bps = 0;
            return (0, 0);
        }
        let secs = elapsed.as_secs_f64();
        let rx_bps = (bytes_in.saturating_sub(win.last_bytes_in) as f64 / secs) as u64;
        let tx_bps = (bytes_out.saturating_sub(win.last_bytes_out) as f64 / secs) as u64;
        win.last_instant = now;
        win.last_bytes_in = bytes_in;
        win.last_bytes_out = bytes_out;
        win.last_rx_bps = rx_bps;
        win.last_tx_bps = tx_bps;
        (rx_bps, tx_bps)
    }
}

/// Guarantees listener-release signaling, generation-checked map cleanup, and cancellation bridge
/// teardown even if the accept-loop task exits early or is aborted.
struct ForwardCleanupGuard {
    id: PortForwardId,
    generation: u64,
    forwards: Arc<DashMap<PortForwardId, ActiveForward>>,
    exiting: Arc<DashMap<PortForwardId, (u64, watch::Receiver<bool>)>>,
    listener_dropped_tx: watch::Sender<bool>,
    on_exit_cancel: Option<CancellationToken>,
}

impl Drop for ForwardCleanupGuard {
    fn drop(&mut self) {
        self.listener_dropped_tx.send_replace(true);
        self.forwards
            .remove_if(&self.id, |_, active| active.generation == self.generation);
        self.exiting
            .remove_if(&self.id, |_, (gen_id, _)| *gen_id == self.generation);
        if let Some(tok) = self.on_exit_cancel.take() {
            tok.cancel();
        }
    }
}

/// Manages local TCP <-> Kubernetes Pod/Service port-forward tunnels for a cluster.
pub struct PortForwardManager {
    forwards: Arc<DashMap<PortForwardId, ActiveForward>>,
    exiting: Arc<DashMap<PortForwardId, (u64, watch::Receiver<bool>)>>,
    next_gen: AtomicU64,
}

impl Default for PortForwardManager {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for PortForwardManager {
    fn drop(&mut self) {
        self.stop_all();
    }
}

impl std::fmt::Debug for PortForwardManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortForwardManager")
            .field("active_count", &self.forwards.len())
            .finish()
    }
}

impl PortForwardManager {
    #[must_use]
    pub fn new() -> Self {
        Self {
            forwards: Arc::new(DashMap::new()),
            exiting: Arc::new(DashMap::new()),
            next_gen: AtomicU64::new(1),
        }
    }

    /// Starts a local TCP listener forwarding connections into the target Pod (or Service
    /// resolved via `EndpointSlice`), returning the bound local port immediately while pumping
    /// connections in the background until cancelled or stopped via [`Self::stop`].
    pub async fn start(
        &self,
        client: Client,
        spec: PortForwardSpec,
        updates: mpsc::Sender<PortForwardStatus>,
        parent_cancel: CancellationToken,
    ) -> Result<u16, AppError> {
        self.start_with_exit_token(client, spec, updates, parent_cancel, None)
            .await
    }

    /// Crate-internal variant that cancels `on_exit_cancel` when start fails or the accept loop
    /// exits, allowing `ClusterPool` cancellation bridges to exit without leaking tasks.
    pub(crate) async fn start_with_exit_token(
        &self,
        client: Client,
        spec: PortForwardSpec,
        updates: mpsc::Sender<PortForwardStatus>,
        parent_cancel: CancellationToken,
        on_exit_cancel: Option<CancellationToken>,
    ) -> Result<u16, AppError> {
        // Ensure `on_exit_cancel` is cancelled if we return early with an error before spawning.
        struct EarlyExitGuard(Option<CancellationToken>);
        impl Drop for EarlyExitGuard {
            fn drop(&mut self) {
                if let Some(tok) = self.0.take() {
                    tok.cancel();
                }
            }
        }
        let mut early_exit = EarlyExitGuard(on_exit_cancel);

        let mut spec = spec;
        let host = if spec.local_host.trim().is_empty() {
            "127.0.0.1".to_owned()
        } else {
            spec.local_host.trim().to_owned()
        };
        if !spec.allow_non_loopback && !is_loopback_bind_host(&host) {
            return Err(AppError::validation(format!(
                "refusing to bind port-forward to non-loopback host `{host}` without explicit allow_non_loopback opt-in"
            )));
        }

        // Stop and await any prior listener for `spec.id` BEFORE binding so fixed-port restarts
        // never fail with `EADDRINUSE`.
        let prev_rx = if let Some((_, prev)) = self.forwards.remove(&spec.id) {
            prev.cancel.cancel();
            Some(prev.listener_dropped_rx)
        } else {
            self.exiting.remove(&spec.id).map(|(_, (_, rx))| rx)
        };
        if let Some(mut rx) = prev_rx {
            let wait_res = tokio::select! {
                biased;
                () = parent_cancel.cancelled() => return Err(AppError::cancelled()),
                res = tokio::time::timeout(
                    LISTENER_STOP_WAIT_TIMEOUT,
                    rx.wait_for(|&dropped| dropped),
                ) => res,
            };
            drop(wait_res);
        }

        let bind_addr = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{}", spec.local_port)
        } else {
            format!("{host}:{}", spec.local_port)
        };
        let listener = TcpListener::bind(&bind_addr).await.map_err(|err| {
            AppError::new(
                ErrorKind::Network,
                format!("failed to bind local port-forward on `{bind_addr}`: {err}"),
            )
        })?;
        let bound_port = listener.local_addr().map_err(AppError::from)?.port();

        let (resolved_pod, remote_port, effective_spec_port) = tokio::select! {
            biased;
            () = parent_cancel.cancelled() => return Err(AppError::cancelled()),
            res = resolve_target_pod_inner(&client, &spec) => res?,
        };
        match &mut spec.target {
            PortForwardTarget::Pod { remote_port, .. } if *remote_port == 0 => {
                *remote_port = effective_spec_port;
            }
            PortForwardTarget::Service { service_port, .. } if *service_port == 0 => {
                *service_port = effective_spec_port;
            }
            _ => {}
        }

        let generation = self.next_gen.fetch_add(1, Ordering::Relaxed);
        let cancel = parent_cancel.child_token();
        let (listener_dropped_tx, listener_dropped_rx) = watch::channel(false);

        if let Some(prev) = self.forwards.insert(
            spec.id.clone(),
            ActiveForward {
                generation,
                cancel: cancel.clone(),
                local_host: host,
                bound_local_port: bound_port,
                listener_dropped_rx,
            },
        ) {
            prev.cancel.cancel();
        }

        let started_at_epoch_ms = now_epoch_ms();
        let stats = Arc::new(ForwardStats::default());
        let initial_status = PortForwardStatus {
            spec: spec.clone(),
            bound_local_port: bound_port,
            resolved_pod_name: Some(resolved_pod.clone()),
            state: PortForwardState::Active,
            active_connections: 0,
            total_connections: 0,
            failed_dials: 0,
            bytes_in: 0,
            bytes_out: 0,
            tx_bytes_per_sec: 0,
            rx_bytes_per_sec: 0,
            last_error: None,
            started_at_epoch_ms,
        };
        let _ = send_status_cancellable(&updates, initial_status, &cancel).await;

        let cleanup = ForwardCleanupGuard {
            id: spec.id.clone(),
            generation,
            forwards: Arc::clone(&self.forwards),
            exiting: Arc::clone(&self.exiting),
            listener_dropped_tx,
            on_exit_cancel: early_exit.0.take(),
        };

        tokio::spawn(run_accept_loop(
            client,
            listener,
            spec,
            bound_port,
            resolved_pod,
            remote_port,
            started_at_epoch_ms,
            stats,
            updates,
            cancel,
            cleanup,
        ));

        Ok(bound_port)
    }

    /// Stops and removes an active port-forward by ID.
    pub fn stop(&self, id: &PortForwardId) {
        if let Some((_, active)) = self.forwards.remove(id) {
            self.exiting
                .insert(id.clone(), (active.generation, active.listener_dropped_rx));
            active.cancel.cancel();
        }
    }

    /// Stops all active port-forwards managed by this cluster session.
    pub fn stop_all(&self) {
        let ids: Vec<PortForwardId> = self.forwards.iter().map(|e| e.key().clone()).collect();
        for id in ids {
            self.stop(&id);
        }
    }

    #[must_use]
    pub fn active_count(&self) -> usize {
        self.forwards.len()
    }

    /// Returns the bound local `(host, port)` for an active port-forward (used by the built-in
    /// HTTP burst benchmark runner `F-09.3`).
    #[must_use]
    pub fn bound_endpoint(&self, id: &PortForwardId) -> Option<(String, u16)> {
        self.forwards
            .get(id)
            .map(|entry| (entry.local_host.clone(), entry.bound_local_port))
    }
}

async fn send_status_cancellable(
    updates: &mpsc::Sender<PortForwardStatus>,
    status: PortForwardStatus,
    cancel: &CancellationToken,
) -> bool {
    if cancel.is_cancelled() {
        return false;
    }
    tokio::select! {
        biased;
        () = cancel.cancelled() => false,
        res = updates.send(status) => res.is_ok(),
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_accept_loop(
    client: Client,
    listener: TcpListener,
    spec: PortForwardSpec,
    bound_local_port: u16,
    initial_pod: String,
    initial_remote_port: u16,
    started_at_epoch_ms: i64,
    stats: Arc<ForwardStats>,
    updates: mpsc::Sender<PortForwardStatus>,
    cancel: CancellationToken,
    cleanup: ForwardCleanupGuard,
) {
    let target_state = Arc::new(RwLock::new((initial_pod, initial_remote_port)));
    let conn_sem = Arc::new(tokio::sync::Semaphore::new(
        MAX_CONCURRENT_PORTFORWARD_CONNS,
    ));
    let mut conn_tasks: JoinSet<()> = JoinSet::new();

    loop {
        let permit = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            p = Arc::clone(&conn_sem).acquire_owned() => match p {
                Ok(permit) => permit,
                Err(_) => break,
            },
        };
        let accepted = if conn_tasks.is_empty() {
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                res = listener.accept() => res,
            }
        } else {
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                _ = conn_tasks.join_next() => {
                    drop(permit);
                    continue;
                }
                res = listener.accept() => res,
            }
        };

        let Ok((stream, _peer)) = accepted else {
            break;
        };

        stats.total_connections.fetch_add(1, Ordering::Relaxed);
        while conn_tasks.try_join_next().is_some() {}

        let conn_client = client.clone();
        let conn_stats = Arc::clone(&stats);
        let conn_updates = updates.clone();
        let conn_spec = spec.clone();
        let conn_target = Arc::clone(&target_state);
        let conn_cancel = cancel.child_token();

        conn_tasks.spawn(async move {
            let _permit = permit;
            let (mut pod_name, mut remote_port) = conn_target
                .read()
                .map(|g| g.clone())
                .unwrap_or_else(|_| (String::new(), 0));

            let pods_api: Api<Pod> = Api::namespaced(conn_client.clone(), &conn_spec.namespace);
            let ports = [remote_port];
            let mut pf_res = tokio::select! {
                biased;
                () = conn_cancel.cancelled() => return,
                res = pods_api.portforward(&pod_name, &ports) => res,
            };

            if pf_res.is_err()
                && conn_spec.auto_reconnect
                && matches!(conn_spec.target, PortForwardTarget::Service { .. })
            {
                let _ = send_status_cancellable(
                    &conn_updates,
                    snapshot_status(
                        &conn_spec,
                        bound_local_port,
                        Some(pod_name.clone()),
                        PortForwardState::Rebinding(
                            "re-resolving ready Service endpoint".to_owned(),
                        ),
                        &conn_stats,
                        started_at_epoch_ms,
                    ),
                    &conn_cancel,
                )
                .await;

                let resolved = tokio::select! {
                    biased;
                    () = conn_cancel.cancelled() => return,
                    res = resolve_target_pod(&conn_client, &conn_spec) => res,
                };
                if let Ok((new_pod, new_port)) = resolved {
                    pod_name = new_pod;
                    remote_port = new_port;
                    if let Ok(mut g) = conn_target.write() {
                        *g = (pod_name.clone(), remote_port);
                    }
                    let retry_ports = [remote_port];
                    pf_res = tokio::select! {
                        biased;
                        () = conn_cancel.cancelled() => return,
                        res = pods_api.portforward(&pod_name, &retry_ports) => res,
                    };
                }
            }

            let mut pf = match pf_res {
                Ok(pf) => pf,
                Err(err) => {
                    if !conn_cancel.is_cancelled() {
                        let app_err = map_kube_error(
                            &format!(
                                "portforward {}/{pod_name}:{remote_port}",
                                conn_spec.namespace
                            ),
                            &err,
                        );
                        conn_stats.failed_dials.fetch_add(1, Ordering::Relaxed);
                        conn_stats.set_last_error(Some(app_err.message.clone()));
                        let _ = send_status_cancellable(
                            &conn_updates,
                            snapshot_status(
                                &conn_spec,
                                bound_local_port,
                                Some(pod_name),
                                PortForwardState::Error(app_err.message),
                                &conn_stats,
                                started_at_epoch_ms,
                            ),
                            &conn_cancel,
                        )
                        .await;
                    }
                    return;
                }
            };

            let Some(upstream) = pf.take_stream(remote_port) else {
                pf.abort();
                return;
            };
            let err_task = pf.take_error(remote_port).map(tokio::spawn);
            let bytes_in_before = conn_stats.bytes_in.load(Ordering::Relaxed);

            conn_stats
                .active_connections
                .fetch_add(1, Ordering::Relaxed);
            let _ = send_status_cancellable(
                &conn_updates,
                snapshot_status(
                    &conn_spec,
                    bound_local_port,
                    Some(pod_name.clone()),
                    PortForwardState::Active,
                    &conn_stats,
                    started_at_epoch_ms,
                ),
                &conn_cancel,
            )
            .await;

            pump_connection(
                stream,
                upstream,
                Arc::clone(&conn_stats),
                conn_cancel.clone(),
            )
            .await;

            // Capture any kubelet pod-side dial error (e.g. `connect: connection refused`
            // on the wrong container port) before aborting `pf` so users see why a browser
            // request failed instead of a silent disconnect. Zero delay on normal responses
            // that delivered data (`bytes_in > bytes_in_before`).
            let bytes_in_after = conn_stats.bytes_in.load(Ordering::Relaxed);
            let pod_err = if let Some(mut handle) = err_task {
                if handle.is_finished() {
                    handle
                        .await
                        .ok()
                        .flatten()
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty())
                } else if bytes_in_after == bytes_in_before && !conn_cancel.is_cancelled() {
                    match tokio::time::timeout(Duration::from_millis(50), &mut handle).await {
                        Ok(Ok(Some(msg))) if !msg.trim().is_empty() => Some(msg.trim().to_owned()),
                        _ => {
                            handle.abort();
                            None
                        }
                    }
                } else {
                    handle.abort();
                    None
                }
            } else {
                None
            };
            pf.abort();

            conn_stats
                .active_connections
                .fetch_sub(1, Ordering::Relaxed);
            if !conn_cancel.is_cancelled() {
                let next_state = match pod_err {
                    Some(msg) => {
                        let formatted =
                            format!("{}/{pod_name}:{remote_port}: {msg}", conn_spec.namespace);
                        conn_stats.failed_dials.fetch_add(1, Ordering::Relaxed);
                        conn_stats.set_last_error(Some(formatted.clone()));
                        PortForwardState::Error(formatted)
                    }
                    None => {
                        conn_stats.set_last_error(None);
                        PortForwardState::Active
                    }
                };
                let _ = send_status_cancellable(
                    &conn_updates,
                    snapshot_status(
                        &conn_spec,
                        bound_local_port,
                        Some(pod_name),
                        next_state,
                        &conn_stats,
                        started_at_epoch_ms,
                    ),
                    &conn_cancel,
                )
                .await;
            }
        });
    }

    // Drop listener immediately so the OS port is released before awaiting active connections.
    drop(listener);
    cleanup.listener_dropped_tx.send_replace(true);

    // Ensure all per-connection tasks are cancelled and joined/aborted BEFORE emitting `Stopped`
    // so no task can ever emit a late `Active` status after `Stopped`.
    cancel.cancel();
    let drain_res = tokio::time::timeout(CONN_SHUTDOWN_GRACE, async {
        while conn_tasks.join_next().await.is_some() {}
    })
    .await;
    if drain_res.is_err() {
        conn_tasks.abort_all();
        while conn_tasks.join_next().await.is_some() {}
    }

    // Release map entries and exit bridge before final terminal status.
    drop(cleanup);

    let last_pod = target_state.read().ok().map(|g| g.0.clone());
    drop(
        tokio::time::timeout(
            STOPPED_STATUS_SEND_TIMEOUT,
            updates.send(snapshot_status(
                &spec,
                bound_local_port,
                last_pod,
                PortForwardState::Stopped,
                &stats,
                started_at_epoch_ms,
            )),
        )
        .await,
    );
}

async fn pump_connection(
    local: TcpStream,
    remote: tokio::io::DuplexStream,
    stats: Arc<ForwardStats>,
    cancel: CancellationToken,
) {
    let (mut local_r, mut local_w) = local.into_split();
    let (mut remote_r, mut remote_w) = tokio::io::split(remote);

    let out_stats = Arc::clone(&stats);
    let client_to_pod = async move {
        let mut buf = vec![0u8; PORTFORWARD_COPY_BUF_BYTES];
        loop {
            match local_r.read(&mut buf).await {
                Ok(0) => {
                    drop(remote_w.shutdown().await);
                    break;
                }
                Ok(n) => {
                    out_stats.bytes_out.fetch_add(n as u64, Ordering::Relaxed);
                    if remote_w.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    };

    let in_stats = Arc::clone(&stats);
    let pod_to_client = async move {
        let mut buf = vec![0u8; PORTFORWARD_COPY_BUF_BYTES];
        loop {
            match remote_r.read(&mut buf).await {
                Ok(0) => {
                    drop(local_w.shutdown().await);
                    break;
                }
                Ok(n) => {
                    in_stats.bytes_in.fetch_add(n as u64, Ordering::Relaxed);
                    if local_w.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    };

    tokio::select! {
        () = cancel.cancelled() => {}
        () = async {
            let _ = tokio::join!(client_to_pod, pod_to_client);
        } => {}
    }
}

fn snapshot_status(
    spec: &PortForwardSpec,
    bound_local_port: u16,
    resolved_pod_name: Option<String>,
    state: PortForwardState,
    stats: &ForwardStats,
    started_at_epoch_ms: i64,
) -> PortForwardStatus {
    let active_connections = stats.active_connections.load(Ordering::Relaxed);
    let bytes_in = stats.bytes_in.load(Ordering::Relaxed);
    let bytes_out = stats.bytes_out.load(Ordering::Relaxed);
    let (rx_bytes_per_sec, tx_bytes_per_sec) =
        stats.sample_rates(bytes_in, bytes_out, active_connections, Instant::now());
    PortForwardStatus {
        spec: spec.clone(),
        bound_local_port,
        resolved_pod_name,
        state,
        active_connections,
        total_connections: stats.total_connections.load(Ordering::Relaxed),
        failed_dials: stats.failed_dials.load(Ordering::Relaxed),
        bytes_in,
        bytes_out,
        tx_bytes_per_sec,
        rx_bytes_per_sec,
        last_error: stats.last_error(),
        started_at_epoch_ms,
    }
}

/// Resolves a [`PortForwardTarget`] into a concrete `(pod_name, pod_target_port)`.
/// For `Service` targets, inspects `EndpointSlice`s labeled `kubernetes.io/service-name=<svc>`
/// and falls back to matching the Service selector against Ready Pods.
/// Passing port `0` auto-detects the preferred TCP port from the live `Service` or `Pod` spec.
pub async fn resolve_target_pod(
    client: &Client,
    spec: &PortForwardSpec,
) -> Result<(String, u16), AppError> {
    let (pod_name, pod_port, _spec_port) = resolve_target_pod_inner(client, spec).await?;
    Ok((pod_name, pod_port))
}

fn port_preference_rank(name: Option<&str>, port: u16) -> u8 {
    let lower = name.unwrap_or_default().to_ascii_lowercase();
    if lower == "http" || lower.starts_with("http-") || lower == "web" || lower == "ui" {
        return 0;
    }
    if matches!(port, 80 | 8080 | 8000 | 3000 | 5000 | 4000 | 8443 | 443) {
        return 1;
    }
    if lower.contains("http") || lower.contains("api") || lower.contains("app") {
        return 2;
    }
    3
}

fn pick_preferred_pod_port(pod: &Pod) -> Option<u16> {
    let spec = pod.spec.as_ref()?;
    spec.containers
        .iter()
        .flat_map(|c| c.ports.iter().flatten())
        .filter(|cp| {
            cp.protocol
                .as_deref()
                .is_none_or(|p| p.eq_ignore_ascii_case("TCP"))
        })
        .filter_map(|cp| {
            let port = u16::try_from(cp.container_port).ok().filter(|p| *p > 0)?;
            Some((port_preference_rank(cp.name.as_deref(), port), port))
        })
        .min_by_key(|(rank, _)| *rank)
        .map(|(_, port)| port)
}

fn pick_preferred_service_port(
    ports: &[k8s_openapi::api::core::v1::ServicePort],
) -> Option<&k8s_openapi::api::core::v1::ServicePort> {
    ports
        .iter()
        .filter(|sp| {
            sp.protocol
                .as_deref()
                .is_none_or(|p| p.eq_ignore_ascii_case("TCP"))
                && u16::try_from(sp.port).is_ok_and(|p| p > 0)
        })
        .min_by_key(|sp| {
            let port = u16::try_from(sp.port).unwrap_or(0);
            port_preference_rank(sp.name.as_deref(), port)
        })
}

async fn resolve_target_pod_inner(
    client: &Client,
    spec: &PortForwardSpec,
) -> Result<(String, u16, u16), AppError> {
    match &spec.target {
        PortForwardTarget::Pod { name, remote_port } => {
            if *remote_port > 0 {
                return Ok((name.clone(), *remote_port, *remote_port));
            }
            let pods: Api<Pod> = Api::namespaced(client.clone(), &spec.namespace);
            let pod = pods.get(name).await.map_err(|err| {
                map_kube_error(&format!("get pod {}/{name}", spec.namespace), &err)
            })?;
            if let Some(phase) = pod.status.as_ref().and_then(|s| s.phase.as_deref())
                && phase != "Running"
            {
                return Err(AppError::validation(format!(
                    "pod `{}/{name}` is in phase `{phase}` (must be Running to port-forward)",
                    spec.namespace
                )));
            }
            let chosen = pick_preferred_pod_port(&pod).ok_or_else(|| {
                AppError::validation(format!(
                    "pod `{}/{name}` declares no TCP containerPort; enter the target port in the Port-Forward bar",
                    spec.namespace
                ))
            })?;
            Ok((name.clone(), chosen, chosen))
        }
        PortForwardTarget::Service { name, service_port } => {
            let svcs: Api<Service> = Api::namespaced(client.clone(), &spec.namespace);
            let svc = svcs.get(name).await.map_err(|err| {
                map_kube_error(&format!("get service {}/{name}", spec.namespace), &err)
            })?;

            // Resolve ServicePort.name and numeric/named targetPort from Service.spec.ports.
            let mut effective_service_port = *service_port;
            let mut service_port_name: Option<String> = None;
            let mut target_port_num: Option<u16> = None;
            let mut target_port_name: Option<String> = None;
            if let Some(ports) = svc.spec.as_ref().and_then(|s| s.ports.as_ref()) {
                let matched_sp = if *service_port == 0 {
                    pick_preferred_service_port(ports).ok_or_else(|| {
                        AppError::validation(format!(
                            "service `{}/{name}` exposes no TCP ports",
                            spec.namespace
                        ))
                    })?
                } else if let Some(sp) = ports
                    .iter()
                    .find(|sp| sp.port == i32::from(*service_port))
                    .or_else(|| {
                        // Also allow matching directly by numeric targetPort if the user typed the
                        // container port instead of the Service's external port.
                        ports.iter().find(|sp| {
                            matches!(
                                sp.target_port,
                                Some(
                                    k8s_openapi::apimachinery::pkg::util::intstr::IntOrString::Int(
                                        tp
                                    )
                                ) if tp == i32::from(*service_port)
                            )
                        })
                    })
                {
                    sp
                } else if !ports.is_empty() {
                    let available = ports
                        .iter()
                        .map(|sp| {
                            let proto = sp.protocol.as_deref().unwrap_or("TCP");
                            match &sp.name {
                                Some(n) if !n.is_empty() => format!("{} ({n}/{proto})", sp.port),
                                _ => format!("{}/{proto}", sp.port),
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(", ");
                    return Err(AppError::validation(format!(
                        "service `{}/{name}` does not expose port {service_port} (available: {available})",
                        spec.namespace
                    )));
                } else {
                    return Err(AppError::validation(format!(
                        "service `{}/{name}` exposes no ports",
                        spec.namespace
                    )));
                };

                effective_service_port = u16::try_from(matched_sp.port).unwrap_or(*service_port);
                service_port_name = matched_sp.name.clone();
                match &matched_sp.target_port {
                    Some(k8s_openapi::apimachinery::pkg::util::intstr::IntOrString::Int(p)) => {
                        target_port_num = u16::try_from(*p).ok();
                    }
                    Some(k8s_openapi::apimachinery::pkg::util::intstr::IntOrString::String(
                        pname,
                    )) => {
                        target_port_name = Some(pname.clone());
                    }
                    None => target_port_num = Some(effective_service_port),
                }
            } else if *service_port == 0 {
                return Err(AppError::validation(format!(
                    "service `{}/{name}` has no spec.ports; specify a port manually",
                    spec.namespace
                )));
            }

            // Prefer EndpointSlice ready Pod references.
            let slices: Api<EndpointSlice> = Api::namespaced(client.clone(), &spec.namespace);
            let lp = ListParams::default().labels(&format!("kubernetes.io/service-name={name}"));
            if let Ok(list) = slices.list(&lp).await {
                for slice in list.items {
                    let slice_port = slice
                        .ports
                        .as_ref()
                        .and_then(|ports| {
                            // In Kubernetes, EndpointSlice.ports[].name matches Service.spec.ports[].name
                            // (not targetPort). Check service_port_name first before falling back to
                            // targetPort name/number (`BUG-P2-15`).
                            service_port_name
                                .as_deref()
                                .filter(|n| !n.is_empty())
                                .and_then(|sname| {
                                    ports.iter().find(|p| p.name.as_deref() == Some(sname))
                                })
                                .or_else(|| {
                                    ports.iter().find(|p| {
                                        target_port_name
                                            .as_deref()
                                            .is_some_and(|n| p.name.as_deref() == Some(n))
                                            || p.port == target_port_num.map(i32::from)
                                    })
                                })
                                .or_else(|| ports.first())
                                .and_then(|p| p.port)
                                .and_then(|p| u16::try_from(p).ok())
                        })
                        .or(target_port_num)
                        .unwrap_or(effective_service_port);

                    for ep in slice.endpoints {
                        let ready = ep.conditions.as_ref().and_then(|c| c.ready).unwrap_or(true);
                        if !ready {
                            continue;
                        }
                        if let Some(target_ref) = ep.target_ref
                            && target_ref.kind.as_deref() == Some("Pod")
                            && let Some(pod_name) = target_ref.name
                        {
                            return Ok((pod_name, slice_port, effective_service_port));
                        }
                    }
                }
            }

            // Fallback: list Pods matching Service selector.
            if let Some(selector) = svc.spec.as_ref().and_then(|s| s.selector.as_ref())
                && !selector.is_empty()
            {
                let label_expr = selector
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join(",");
                let pods: Api<Pod> = Api::namespaced(client.clone(), &spec.namespace);
                let pod_list = pods
                    .list(&ListParams::default().labels(&label_expr))
                    .await
                    .map_err(|err| {
                        map_kube_error(
                            &format!("resolve pods for service {}/{name}", spec.namespace),
                            &err,
                        )
                    })?;
                let candidate = pod_list.items.into_iter().find(|pod| {
                    pod.metadata.deletion_timestamp.is_none()
                        && pod.status.as_ref().and_then(|s| s.phase.as_deref()) == Some("Running")
                        && pod
                            .status
                            .as_ref()
                            .and_then(|s| s.conditions.as_ref())
                            .is_some_and(|conds| {
                                conds
                                    .iter()
                                    .any(|c| c.type_ == "Ready" && c.status == "True")
                            })
                });
                if let Some(pod) = candidate
                    && let Some(pod_name) = pod.metadata.name.clone()
                {
                    let resolved_port = target_port_name
                        .as_deref()
                        .and_then(|pname| {
                            pod.spec.as_ref().and_then(|spec| {
                                spec.containers.iter().find_map(|c| {
                                    c.ports.as_ref().and_then(|ports| {
                                        ports.iter().find_map(|cp| {
                                            (cp.name.as_deref() == Some(pname))
                                                .then(|| u16::try_from(cp.container_port).ok())
                                                .flatten()
                                        })
                                    })
                                })
                            })
                        })
                        .or(target_port_num)
                        .unwrap_or(effective_service_port);
                    return Ok((pod_name, resolved_port, effective_service_port));
                }
            }

            Err(AppError::not_found(format!(
                "service `{}/{name}` has no ready backing pods for port-forward",
                spec.namespace
            )))
        }
    }
}

fn is_loopback_bind_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if host.starts_with('[') || host.ends_with(']') {
        return host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .and_then(|inner| inner.parse::<Ipv6Addr>().ok())
            .is_some_and(|ip| ip.is_loopback());
    }
    host.parse::<IpAddr>()
        .ok()
        .is_some_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::ClusterId;

    #[tokio::test]
    async fn port_forward_rejects_non_loopback_bind_host_by_default() {
        crate::error::ensure_rustls_provider();
        let cfg = kube::Config::new("http://127.0.0.1:1".parse().unwrap());
        let client = Client::try_from(cfg).unwrap();
        let mgr = PortForwardManager::new();
        let (tx, _rx) = mpsc::channel(4);

        for bad_host in ["0.0.0.0", "::", "[::]", "192.168.1.10", "127.example.com"] {
            let spec = PortForwardSpec {
                id: PortForwardId::new("pf-bad"),
                cluster_id: ClusterId::from("prod"),
                namespace: "default".to_owned(),
                target: PortForwardTarget::Pod {
                    name: "web-0".to_owned(),
                    remote_port: 8080,
                },
                local_host: bad_host.to_owned(),
                local_port: 0,
                friendly_alias: None,
                auto_reconnect: false,
                allow_non_loopback: false,
            };
            let err = mgr
                .start(client.clone(), spec, tx.clone(), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(
                err.kind,
                ErrorKind::Validation,
                "expected Validation error for `{bad_host}`"
            );
            assert!(err.message.contains("non-loopback"));
        }

        // Loopback hosts are recognized cleanly.
        assert!(is_loopback_bind_host("127.0.0.1"));
        assert!(is_loopback_bind_host("127.0.0.2"));
        assert!(is_loopback_bind_host("::1"));
        assert!(is_loopback_bind_host("[::1]"));
        assert!(is_loopback_bind_host("localhost"));
        assert!(!is_loopback_bind_host("0.0.0.0"));
        assert!(!is_loopback_bind_host("::"));
        assert!(!is_loopback_bind_host("127.example.com"));
    }

    #[tokio::test]
    async fn resolve_target_pod_matches_multiport_service_port_name_in_endpoint_slice() {
        use crate::fakekube::FakeKubeServer;

        let server = FakeKubeServer::start().await.unwrap();
        let client = server.kube_client().unwrap();

        server.upsert_object(
            "/api/v1/services",
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": { "name": "multi-web", "namespace": "default" },
                "spec": {
                    "selector": { "app": "multi-web" },
                    "ports": [
                        { "name": "metrics", "port": 9090, "targetPort": 9090 },
                        { "name": "http", "port": 80, "targetPort": "app-http" }
                    ]
                }
            }),
        );
        server.upsert_object(
            "/apis/discovery.k8s.io/v1/endpointslices",
            serde_json::json!({
                "apiVersion": "discovery.k8s.io/v1",
                "kind": "EndpointSlice",
                "metadata": {
                    "name": "multi-web-abc",
                    "namespace": "default",
                    "labels": { "kubernetes.io/service-name": "multi-web" }
                },
                "addressType": "IPv4",
                "ports": [
                    { "name": "metrics", "port": 9090, "protocol": "TCP" },
                    { "name": "http", "port": 8080, "protocol": "TCP" }
                ],
                "endpoints": [
                    {
                        "addresses": ["10.244.0.15"],
                        "conditions": { "ready": true },
                        "targetRef": { "kind": "Pod", "name": "multi-web-0", "namespace": "default" }
                    }
                ]
            }),
        );

        let spec = PortForwardSpec {
            id: PortForwardId::new("pf-multi"),
            cluster_id: ClusterId::from("test"),
            namespace: "default".to_owned(),
            target: PortForwardTarget::Service {
                name: "multi-web".to_owned(),
                service_port: 80,
            },
            local_host: "127.0.0.1".to_owned(),
            local_port: 0,
            friendly_alias: None,
            auto_reconnect: false,
            allow_non_loopback: false,
        };

        let (pod_name, resolved_port) = resolve_target_pod(&client, &spec).await.unwrap();
        assert_eq!(pod_name, "multi-web-0");
        assert_eq!(
            resolved_port, 8080,
            "must match ServicePort.name (`http`) -> 8080, not fall back to ports[0] (`metrics`: 9090)"
        );

        server.shutdown();
    }

    #[tokio::test]
    async fn resolve_target_pod_auto_detects_service_port_zero_and_rejects_mismatched_port() {
        use crate::fakekube::FakeKubeServer;

        let server = FakeKubeServer::start().await.unwrap();
        let client = server.kube_client().unwrap();

        server.upsert_object(
            "/api/v1/services",
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": { "name": "apprise-service", "namespace": "apps" },
                "spec": {
                    "selector": { "app": "apprise" },
                    "ports": [
                        { "name": "http", "port": 80, "targetPort": 8000, "protocol": "TCP" }
                    ]
                }
            }),
        );
        server.upsert_object(
            "/apis/discovery.k8s.io/v1/endpointslices",
            serde_json::json!({
                "apiVersion": "discovery.k8s.io/v1",
                "kind": "EndpointSlice",
                "metadata": {
                    "name": "apprise-abc",
                    "namespace": "apps",
                    "labels": { "kubernetes.io/service-name": "apprise-service" }
                },
                "addressType": "IPv4",
                "ports": [
                    { "name": "http", "port": 8000, "protocol": "TCP" }
                ],
                "endpoints": [
                    {
                        "addresses": ["10.244.0.22"],
                        "conditions": { "ready": true },
                        "targetRef": { "kind": "Pod", "name": "apprise-service-0", "namespace": "apps" }
                    }
                ]
            }),
        );

        let auto_spec = PortForwardSpec {
            id: PortForwardId::new("pf-auto"),
            cluster_id: ClusterId::from("test"),
            namespace: "apps".to_owned(),
            target: PortForwardTarget::Service {
                name: "apprise-service".to_owned(),
                service_port: 0,
            },
            local_host: "127.0.0.1".to_owned(),
            local_port: 0,
            friendly_alias: None,
            auto_reconnect: false,
            allow_non_loopback: false,
        };
        let (pod, port, effective_svc_port) =
            resolve_target_pod_inner(&client, &auto_spec).await.unwrap();
        assert_eq!(pod, "apprise-service-0");
        assert_eq!(port, 8000);
        assert_eq!(effective_svc_port, 80);

        // Wrong explicit port (e.g. hardcoded 8080) must fail cleanly listing actual ports!
        let bad_spec = PortForwardSpec {
            target: PortForwardTarget::Service {
                name: "apprise-service".to_owned(),
                service_port: 8080,
            },
            ..auto_spec
        };
        let err = resolve_target_pod_inner(&client, &bad_spec)
            .await
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Validation);
        assert!(
            err.message.contains("80 (http/TCP)"),
            "expected available ports in error, got: {}",
            err.message
        );

        server.shutdown();
    }

    #[tokio::test]
    async fn resolve_target_pod_auto_detects_pod_port_zero_and_validates_phase() {
        use crate::fakekube::FakeKubeServer;

        let server = FakeKubeServer::start().await.unwrap();
        let client = server.kube_client().unwrap();

        server.upsert_object(
            "/api/v1/pods",
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": { "name": "apprise-0", "namespace": "apps" },
                "spec": {
                    "containers": [
                        {
                            "name": "apprise",
                            "image": "caronc/apprise",
                            "ports": [
                                { "name": "metrics", "containerPort": 9090, "protocol": "TCP" },
                                { "name": "http", "containerPort": 8000, "protocol": "TCP" }
                            ]
                        }
                    ]
                },
                "status": { "phase": "Running" }
            }),
        );

        let spec = PortForwardSpec {
            id: PortForwardId::new("pf-pod-auto"),
            cluster_id: ClusterId::from("test"),
            namespace: "apps".to_owned(),
            target: PortForwardTarget::Pod {
                name: "apprise-0".to_owned(),
                remote_port: 0,
            },
            local_host: "127.0.0.1".to_owned(),
            local_port: 0,
            friendly_alias: None,
            auto_reconnect: false,
            allow_non_loopback: false,
        };
        let (pod, port, eff) = resolve_target_pod_inner(&client, &spec).await.unwrap();
        assert_eq!(pod, "apprise-0");
        assert_eq!(port, 8000);
        assert_eq!(eff, 8000);

        server.shutdown();
    }

    #[test]
    fn forward_stats_tracks_totals_errors_and_throughput_rates() {
        let stats = ForwardStats::default();
        let t0 = Instant::now();
        stats.total_connections.fetch_add(3, Ordering::Relaxed);
        stats.failed_dials.fetch_add(1, Ordering::Relaxed);
        stats.set_last_error(Some("connection refused".to_owned()));

        assert_eq!(stats.sample_rates(0, 0, 1, t0), (0, 0));
        // Sub-100ms window retains previous rate while active.
        assert_eq!(
            stats.sample_rates(100, 200, 1, t0 + Duration::from_millis(50)),
            (0, 0)
        );
        // 2-second window computes bytes/sec accurately (bytes_in -> rx, bytes_out -> tx).
        assert_eq!(
            stats.sample_rates(2000, 6000, 1, t0 + Duration::from_secs(2)),
            (1000, 3000)
        );
        // Idle with no active connections and no byte delta decays back to (0, 0).
        assert_eq!(
            stats.sample_rates(2000, 6000, 0, t0 + Duration::from_secs(3)),
            (0, 0)
        );
        // Restore active rate for snapshot check.
        assert_eq!(
            stats.sample_rates(3000, 9000, 1, t0 + Duration::from_secs(4)),
            (1000, 3000)
        );

        let spec = PortForwardSpec {
            id: PortForwardId::new("pf-stats"),
            cluster_id: ClusterId::from("test"),
            namespace: "default".to_owned(),
            target: PortForwardTarget::Pod {
                name: "web-0".to_owned(),
                remote_port: 8080,
            },
            local_host: "127.0.0.1".to_owned(),
            local_port: 8080,
            friendly_alias: None,
            auto_reconnect: false,
            allow_non_loopback: false,
        };
        let status = snapshot_status(
            &spec,
            8080,
            Some("web-0".to_owned()),
            PortForwardState::Active,
            &stats,
            1000,
        );
        assert_eq!(status.total_connections, 3);
        assert_eq!(status.failed_dials, 1);
        assert_eq!(status.rx_bytes_per_sec, 1000);
        assert_eq!(status.tx_bytes_per_sec, 3000);
        assert_eq!(status.last_error.as_deref(), Some("connection refused"));

        stats.set_last_error(None);
        assert_eq!(stats.last_error(), None);
    }
}

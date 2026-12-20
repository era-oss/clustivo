//! Local TCP port-forwarder (`Api::portforward` -> `127.0.0.1:<local_port>`) with Service
//! `EndpointSlice` resolution, cancellation handles, auto-rebind, and live connection/byte stats.

use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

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

struct ActiveForward {
    generation: u64,
    cancel: CancellationToken,
    local_host: String,
    bound_local_port: u16,
    listener_dropped_rx: watch::Receiver<bool>,
}

/// Shared live atomic statistics for a single port-forward listener.
#[derive(Debug, Default)]
struct ForwardStats {
    active_connections: AtomicU32,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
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

        let host = if spec.local_host.trim().is_empty() {
            "127.0.0.1"
        } else {
            spec.local_host.trim()
        };
        if !spec.allow_non_loopback && !is_loopback_bind_host(host) {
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

        let (resolved_pod, remote_port) = tokio::select! {
            biased;
            () = parent_cancel.cancelled() => return Err(AppError::cancelled()),
            res = resolve_target_pod(&client, &spec) => res?,
        };

        let generation = self.next_gen.fetch_add(1, Ordering::Relaxed);
        let cancel = parent_cancel.child_token();
        let (listener_dropped_tx, listener_dropped_rx) = watch::channel(false);

        if let Some(prev) = self.forwards.insert(
            spec.id.clone(),
            ActiveForward {
                generation,
                cancel: cancel.clone(),
                local_host: host.to_owned(),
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
            bytes_in: 0,
            bytes_out: 0,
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
    let mut conn_tasks: JoinSet<()> = JoinSet::new();

    loop {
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
                _ = conn_tasks.join_next() => continue,
                res = listener.accept() => res,
            }
        };

        let Ok((stream, _peer)) = accepted else {
            break;
        };

        while conn_tasks.try_join_next().is_some() {}

        let conn_client = client.clone();
        let conn_stats = Arc::clone(&stats);
        let conn_updates = updates.clone();
        let conn_spec = spec.clone();
        let conn_target = Arc::clone(&target_state);
        let conn_cancel = cancel.child_token();

        conn_tasks.spawn(async move {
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
            pf.abort();

            conn_stats
                .active_connections
                .fetch_sub(1, Ordering::Relaxed);
            if !conn_cancel.is_cancelled() {
                let _ = send_status_cancellable(
                    &conn_updates,
                    snapshot_status(
                        &conn_spec,
                        bound_local_port,
                        Some(pod_name),
                        PortForwardState::Active,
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
    let (mut local_r, mut local_w) = tokio::io::split(local);
    let (mut remote_r, mut remote_w) = tokio::io::split(remote);

    let out_stats = Arc::clone(&stats);
    let client_to_pod = async move {
        let mut buf = [0u8; 8192];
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
        let mut buf = [0u8; 8192];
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
    PortForwardStatus {
        spec: spec.clone(),
        bound_local_port,
        resolved_pod_name,
        state,
        active_connections: stats.active_connections.load(Ordering::Relaxed),
        bytes_in: stats.bytes_in.load(Ordering::Relaxed),
        bytes_out: stats.bytes_out.load(Ordering::Relaxed),
        started_at_epoch_ms,
    }
}

/// Resolves a [`PortForwardTarget`] into a concrete `(pod_name, pod_target_port)`.
/// For `Service` targets, inspects `EndpointSlice`s labeled `kubernetes.io/service-name=<svc>`
/// and falls back to matching the Service selector against Ready Pods.
pub async fn resolve_target_pod(
    client: &Client,
    spec: &PortForwardSpec,
) -> Result<(String, u16), AppError> {
    match &spec.target {
        PortForwardTarget::Pod { name, remote_port } => Ok((name.clone(), *remote_port)),
        PortForwardTarget::Service { name, service_port } => {
            let svcs: Api<Service> = Api::namespaced(client.clone(), &spec.namespace);
            let svc = svcs.get(name).await.map_err(|err| {
                map_kube_error(&format!("get service {}/{name}", spec.namespace), &err)
            })?;

            // Resolve ServicePort.name and numeric/named targetPort from Service.spec.ports.
            let mut service_port_name: Option<String> = None;
            let mut target_port_num: Option<u16> = None;
            let mut target_port_name: Option<String> = None;
            if let Some(ports) = svc.spec.as_ref().and_then(|s| s.ports.as_ref()) {
                for sp in ports {
                    if sp.port == i32::from(*service_port) {
                        service_port_name = sp.name.clone();
                        match &sp.target_port {
                            Some(
                                k8s_openapi::apimachinery::pkg::util::intstr::IntOrString::Int(p),
                            ) => {
                                target_port_num = u16::try_from(*p).ok();
                            }
                            Some(
                                k8s_openapi::apimachinery::pkg::util::intstr::IntOrString::String(
                                    pname,
                                ),
                            ) => {
                                target_port_name = Some(pname.clone());
                            }
                            None => target_port_num = Some(*service_port),
                        }
                        break;
                    }
                }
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
                        .unwrap_or(*service_port);

                    for ep in slice.endpoints {
                        let ready = ep.conditions.as_ref().and_then(|c| c.ready).unwrap_or(true);
                        if !ready {
                            continue;
                        }
                        if let Some(target_ref) = ep.target_ref
                            && target_ref.kind.as_deref() == Some("Pod")
                            && let Some(pod_name) = target_ref.name
                        {
                            return Ok((pod_name, slice_port));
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
                        .unwrap_or(*service_port);
                    return Ok((pod_name, resolved_port));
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
}

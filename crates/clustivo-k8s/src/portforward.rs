//! Local TCP port-forwarder (`Api::portforward` -> `127.0.0.1:<local_port>`) with Service
//! `EndpointSlice` resolution, cancellation handles, auto-rebind, and live connection/byte stats.

use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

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
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::codec::now_epoch_ms;
use crate::error::map_kube_error;

struct ActiveForward {
    cancel: CancellationToken,
    local_host: String,
    bound_local_port: u16,
}

/// Shared live atomic statistics for a single port-forward listener.
#[derive(Debug, Default)]
struct ForwardStats {
    active_connections: AtomicU32,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
}

/// Manages local TCP <-> Kubernetes Pod/Service port-forward tunnels for a cluster.
#[derive(Default)]
pub struct PortForwardManager {
    forwards: DashMap<PortForwardId, ActiveForward>,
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
        Self::default()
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

        let (resolved_pod, remote_port) = resolve_target_pod(&client, &spec).await?;

        let cancel = parent_cancel.child_token();
        if let Some((_, prev)) = self.forwards.remove(&spec.id) {
            prev.cancel.cancel();
        }
        self.forwards.insert(
            spec.id.clone(),
            ActiveForward {
                cancel: cancel.clone(),
                local_host: host.to_owned(),
                bound_local_port: bound_port,
            },
        );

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
        drop(updates.send(initial_status).await);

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
        ));

        Ok(bound_port)
    }

    /// Stops and removes an active port-forward by ID.
    pub fn stop(&self, id: &PortForwardId) {
        if let Some((_, active)) = self.forwards.remove(id) {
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

#[allow(clippy::too_many_arguments)]
async fn run_accept_loop(
    client: Client,
    listener: TcpListener,
    spec: PortForwardSpec,
    bound_local_port: u16,
    mut current_pod: String,
    mut current_remote_port: u16,
    started_at_epoch_ms: i64,
    stats: Arc<ForwardStats>,
    updates: mpsc::Sender<PortForwardStatus>,
    cancel: CancellationToken,
) {
    loop {
        let accepted = tokio::select! {
            () = cancel.cancelled() => break,
            res = listener.accept() => res,
        };

        let Ok((stream, _peer)) = accepted else {
            break;
        };

        // For Service targets with auto_reconnect, re-resolve ready pod if needed when opening.
        let pods_api: Api<Pod> = Api::namespaced(client.clone(), &spec.namespace);
        let mut pf_res = pods_api
            .portforward(&current_pod, &[current_remote_port])
            .await;

        if pf_res.is_err()
            && spec.auto_reconnect
            && matches!(spec.target, PortForwardTarget::Service { .. })
        {
            drop(
                updates
                    .send(snapshot_status(
                        &spec,
                        bound_local_port,
                        Some(current_pod.clone()),
                        PortForwardState::Rebinding(
                            "re-resolving ready Service endpoint".to_owned(),
                        ),
                        &stats,
                        started_at_epoch_ms,
                    ))
                    .await,
            );
            if let Ok((new_pod, new_port)) = resolve_target_pod(&client, &spec).await {
                current_pod = new_pod;
                current_remote_port = new_port;
                pf_res = pods_api
                    .portforward(&current_pod, &[current_remote_port])
                    .await;
            }
        }

        let mut pf = match pf_res {
            Ok(pf) => pf,
            Err(err) => {
                let app_err = map_kube_error(
                    &format!(
                        "portforward {}/{current_pod}:{current_remote_port}",
                        spec.namespace
                    ),
                    &err,
                );
                drop(
                    updates
                        .send(snapshot_status(
                            &spec,
                            bound_local_port,
                            Some(current_pod.clone()),
                            PortForwardState::Error(app_err.message),
                            &stats,
                            started_at_epoch_ms,
                        ))
                        .await,
                );
                continue;
            }
        };

        let Some(upstream) = pf.take_stream(current_remote_port) else {
            continue;
        };

        let conn_stats = Arc::clone(&stats);
        let conn_updates = updates.clone();
        let conn_spec = spec.clone();
        let conn_pod = current_pod.clone();
        let conn_cancel = cancel.child_token();

        tokio::spawn(async move {
            conn_stats
                .active_connections
                .fetch_add(1, Ordering::Relaxed);
            drop(
                conn_updates
                    .send(snapshot_status(
                        &conn_spec,
                        bound_local_port,
                        Some(conn_pod.clone()),
                        PortForwardState::Active,
                        &conn_stats,
                        started_at_epoch_ms,
                    ))
                    .await,
            );

            pump_connection(stream, upstream, Arc::clone(&conn_stats), conn_cancel).await;
            pf.abort();

            conn_stats
                .active_connections
                .fetch_sub(1, Ordering::Relaxed);
            drop(
                conn_updates
                    .send(snapshot_status(
                        &conn_spec,
                        bound_local_port,
                        Some(conn_pod),
                        PortForwardState::Active,
                        &conn_stats,
                        started_at_epoch_ms,
                    ))
                    .await,
            );
        });
    }

    drop(
        updates
            .send(snapshot_status(
                &spec,
                bound_local_port,
                Some(current_pod),
                PortForwardState::Stopped,
                &stats,
                started_at_epoch_ms,
            ))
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

            // Resolve numeric targetPort (or port name) from Service.spec.ports.
            let mut target_port_num: Option<u16> = None;
            let mut target_port_name: Option<String> = None;
            if let Some(ports) = svc.spec.as_ref().and_then(|s| s.ports.as_ref()) {
                for sp in ports {
                    if sp.port == i32::from(*service_port) {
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
                            ports
                                .iter()
                                .find(|p| {
                                    target_port_name
                                        .as_deref()
                                        .is_some_and(|n| p.name.as_deref() == Some(n))
                                        || p.port == target_port_num.map(i32::from)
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
                if let Some(pod) = pod_list.items.into_iter().next()
                    && let Some(pod_name) = pod.metadata.name
                {
                    return Ok((pod_name, target_port_num.unwrap_or(*service_port)));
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
}

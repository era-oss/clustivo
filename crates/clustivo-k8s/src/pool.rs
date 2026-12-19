//! Concurrent, fault-isolated multi-cluster [`ClusterPool`] and [`ClusterSession`].

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use clustivo_types::{
    AppError, ClusterConnectionState, ClusterId, ControlPlaneHealth, ErrorKind, LogChunk,
    LogStreamSpec, MetricUnit, MetricsSeries, NetworkProfile, ObjectKey, PortForwardId,
    PortForwardSpec, PortForwardStatus, PrometheusConfig, RbacEffectiveSummary, ResourceKindRef,
};
use dashmap::DashMap;
use k8s_openapi::api::core::v1::Namespace;
use kube::Client;
use kube::api::{Api, ListParams};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::control_plane::ControlPlaneProber;
use crate::discovery::DiscoveryCache;
use crate::error::{ensure_rustls_provider, is_sign_in_error, map_kube_error};
use crate::exec::{
    NodeDebugPodSpec, PodExecOptions, PodExecSession, attach_ephemeral_container, attach_pod,
    create_node_debug_pod, delete_node_debug_pod, exec_pod,
};
use crate::kubeconfig::{
    KubeconfigCatalog, ResolvedKubeContext, build_kube_config_for_context, probe_exec_plugin,
};
use crate::logs::stream_logs;
use crate::metrics::{DiscoveredPrometheusService, MetricsClient};
use crate::mutations::{
    ApplyOutcome, DrainOptions, DrainReport, apply_yaml, cordon_node, delete_resource, drain_node,
    fetch_resource_yaml, force_finalize, patch_secret_data, reveal_secret, rollout_restart,
    scale_workload, uncordon_node,
};
use crate::network::SshTunnelEndpointHook;
use crate::portforward::PortForwardManager;
use crate::rbac::RbacEvaluator;
use crate::watch::{WatchBatch, WatchKey, WatchManager};

/// Isolated live session for a single connected Kubernetes cluster.
pub struct ClusterSession {
    pub cluster_id: ClusterId,
    pub server_url: String,
    pub client: Client,
    pub discovery: DiscoveryCache,
    pub watches: WatchManager,
    pub rbac: RbacEvaluator,
    pub port_forwards: PortForwardManager,
    pub control_plane_prober: ControlPlaneProber,
    pub metrics: MetricsClient,
    pub cancel: CancellationToken,
    prometheus_cfg: std::sync::RwLock<Option<PrometheusConfig>>,
}

impl std::fmt::Debug for ClusterSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClusterSession")
            .field("cluster_id", &self.cluster_id)
            .field("server_url", &self.server_url)
            .field("discovery", &self.discovery)
            .field("watches", &self.watches)
            .finish()
    }
}

impl ClusterSession {
    /// Creates a new session wrapping an initialized [`kube::Client`].
    #[must_use]
    pub fn new(cluster_id: ClusterId, server_url: String, client: Client) -> Self {
        Self {
            watches: WatchManager::new(cluster_id.clone()),
            cluster_id,
            server_url,
            client,
            discovery: DiscoveryCache::new(),
            rbac: RbacEvaluator::default(),
            port_forwards: PortForwardManager::new(),
            control_plane_prober: ControlPlaneProber::new(),
            metrics: MetricsClient::new(),
            cancel: CancellationToken::new(),
            prometheus_cfg: std::sync::RwLock::new(None),
        }
    }

    pub fn set_prometheus_config(&self, cfg: Option<PrometheusConfig>) {
        if let Ok(mut guard) = self.prometheus_cfg.write() {
            *guard = cfg;
        }
    }

    #[must_use]
    pub fn prometheus_config(&self) -> Option<PrometheusConfig> {
        self.prometheus_cfg
            .read()
            .ok()
            .and_then(|guard| guard.clone())
    }

    /// Cancels all watches, port-forwards, and child tasks belonging to this cluster session.
    pub fn shutdown(&self) {
        self.cancel.cancel();
        self.watches.stop_all();
        self.port_forwards.stop_all();
    }
}

/// Fault-isolated concurrent multi-cluster connection pool.
#[derive(Default)]
pub struct ClusterPool {
    catalog_contexts: DashMap<ClusterId, ResolvedKubeContext>,
    sessions: DashMap<ClusterId, Arc<ClusterSession>>,
    states: DashMap<ClusterId, ClusterConnectionState>,
    ssh_hook: std::sync::RwLock<Option<Arc<dyn SshTunnelEndpointHook>>>,
}

impl std::fmt::Debug for ClusterPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClusterPool")
            .field("catalog_count", &self.catalog_contexts.len())
            .field("connected_count", &self.sessions.len())
            .finish()
    }
}

impl ClusterPool {
    #[must_use]
    pub fn new() -> Self {
        ensure_rustls_provider();
        Self::default()
    }

    /// Installs an optional custom SSH bastion tunnel endpoint hook used when connecting clusters
    /// with a [`clustivo_types::NetworkTransport::SshBastion`] profile.
    pub fn set_ssh_tunnel_hook(&self, hook: Option<Arc<dyn SshTunnelEndpointHook>>) {
        if let Ok(mut guard) = self.ssh_hook.write() {
            *guard = hook;
        }
    }

    /// Registers discovered kubeconfig contexts into the pool so [`Self::connect`] can resolve
    /// any [`ClusterId`] directly.
    pub fn register_contexts(&self, contexts: Vec<ResolvedKubeContext>) {
        for ctx in contexts {
            let cid = ctx.entry.cluster_id.clone();
            self.catalog_contexts.insert(cid.clone(), ctx);
            self.states
                .entry(cid)
                .or_insert(ClusterConnectionState::Disconnected);
        }
    }

    /// Refreshes registered contexts from a [`KubeconfigCatalog`].
    pub fn reload_from_catalog(
        &self,
        catalog: &KubeconfigCatalog,
    ) -> Result<Vec<ResolvedKubeContext>, AppError> {
        let contexts = catalog.load_resolved_contexts()?;
        self.register_contexts(contexts.clone());
        Ok(contexts)
    }

    /// Connects a cluster directly from an explicit [`kube::Config`] (ideal for tests, `fakekube`,
    /// or custom proxy/TLS configurations), refreshing API discovery immediately.
    pub async fn connect_with_kube_config(
        &self,
        cluster_id: ClusterId,
        kube_config: kube::Config,
    ) -> Result<Arc<ClusterSession>, AppError> {
        ensure_rustls_provider();
        self.states
            .insert(cluster_id.clone(), ClusterConnectionState::Connecting);
        let server_url = kube_config.cluster_url.to_string();
        let client = Client::try_from(kube_config)
            .map_err(|err| map_kube_error(&format!("connect {cluster_id}"), &err))?;

        let session = Arc::new(ClusterSession::new(cluster_id.clone(), server_url, client));
        if let Err(err) = session.discovery.refresh(&session.client).await {
            let state = if is_sign_in_error(&err) {
                ClusterConnectionState::SignInNeeded(err.message.clone())
            } else {
                ClusterConnectionState::Error(err.message.clone())
            };
            self.states.insert(cluster_id, state);
            return Err(err);
        }

        if let Some(prev) = self
            .sessions
            .insert(cluster_id.clone(), Arc::clone(&session))
        {
            prev.shutdown();
        }
        self.states
            .insert(cluster_id, ClusterConnectionState::Connected);
        Ok(session)
    }

    /// Connects a cataloged cluster using an optional [`NetworkProfile`] and proxy credential.
    pub async fn connect_with_profile(
        &self,
        cluster_id: &ClusterId,
        network_profile: Option<&NetworkProfile>,
        proxy_secret: Option<&str>,
    ) -> Result<Arc<ClusterSession>, AppError> {
        let ctx = self
            .catalog_contexts
            .get(cluster_id)
            .map(|r| r.value().clone())
            .ok_or_else(|| {
                AppError::not_found(format!(
                    "cluster `{cluster_id}` not found in kubeconfig catalog"
                ))
            })?;

        self.states
            .insert(cluster_id.clone(), ClusterConnectionState::Connecting);

        if ctx.detected_auth.is_exec_plugin()
            && let Err(err) = probe_exec_plugin(&ctx, Duration::from_secs(15)).await
        {
            let state = if is_sign_in_error(&err) {
                ClusterConnectionState::SignInNeeded(
                    err.detail.clone().unwrap_or_else(|| err.message.clone()),
                )
            } else {
                ClusterConnectionState::Error(err.message.clone())
            };
            self.states.insert(cluster_id.clone(), state);
            return Err(err);
        }

        let hook = self.ssh_hook.read().ok().and_then(|g| g.clone());
        let kube_cfg =
            build_kube_config_for_context(&ctx, network_profile, proxy_secret, hook.as_ref())
                .await?;
        self.connect_with_kube_config(cluster_id.clone(), kube_cfg)
            .await
    }

    /// Connects a cataloged cluster (preserving the Phase 2 `ClusterPool::connect` signature).
    pub async fn connect(&self, cluster_id: &ClusterId) -> Result<(), AppError> {
        let _ = self.connect_with_profile(cluster_id, None, None).await?;
        Ok(())
    }

    /// Disconnects a cluster, cancelling all active watches and port-forwards cleanly.
    pub async fn disconnect(&self, cluster_id: &ClusterId) -> Result<(), AppError> {
        if let Some((_, session)) = self.sessions.remove(cluster_id) {
            session.shutdown();
        }
        self.states
            .insert(cluster_id.clone(), ClusterConnectionState::Disconnected);
        Ok(())
    }

    /// Returns the live [`ClusterSession`] if connected.
    pub fn session(&self, cluster_id: &ClusterId) -> Result<Arc<ClusterSession>, AppError> {
        self.sessions
            .get(cluster_id)
            .map(|entry| Arc::clone(entry.value()))
            .ok_or_else(|| {
                AppError::new(
                    ErrorKind::Network,
                    format!("cluster `{cluster_id}` is not connected"),
                )
            })
    }

    /// Returns the current [`ClusterConnectionState`] tracked for `cluster_id`.
    #[must_use]
    pub fn connection_state(&self, cluster_id: &ClusterId) -> ClusterConnectionState {
        self.states
            .get(cluster_id)
            .map(|s| s.value().clone())
            .unwrap_or(ClusterConnectionState::Disconnected)
    }

    /// Lists all visible Namespace names for a connected cluster.
    pub async fn list_namespaces(&self, cluster_id: &ClusterId) -> Result<Vec<String>, AppError> {
        let session = self.session(cluster_id)?;
        let api: Api<Namespace> = Api::all(session.client.clone());
        let list = api
            .list(&ListParams::default())
            .await
            .map_err(|err| map_kube_error("list namespaces", &err))?;
        let mut names: Vec<String> = list
            .items
            .into_iter()
            .filter_map(|ns| ns.metadata.name)
            .collect();
        names.sort();
        Ok(names)
    }

    /// Probes control-plane health (`/version`, `/livez`, `/readyz`, `kube-system` components).
    pub async fn probe_control_plane(
        &self,
        cluster_id: &ClusterId,
    ) -> Result<ControlPlaneHealth, AppError> {
        let session = self.session(cluster_id)?;
        session
            .control_plane_prober
            .probe(&session.client, &session.server_url)
            .await
    }

    /// Evaluates effective RBAC permissions using 1-SSAR fast-path + cached SSRR/SSAR.
    pub async fn evaluate_rbac(
        &self,
        cluster_id: &ClusterId,
        namespace: Option<&str>,
    ) -> Result<RbacEffectiveSummary, AppError> {
        let session = self.session(cluster_id)?;
        session
            .rbac
            .evaluate_effective(&session.client, namespace)
            .await
    }

    /// Fetches a Kubernetes object as YAML (optionally stripping `managedFields`) + raw JSON.
    pub async fn fetch_resource_yaml(
        &self,
        key: &ObjectKey,
        strip_managed_fields: bool,
    ) -> Result<(String, serde_json::Value), AppError> {
        let session = self.session(&key.cluster_id)?;
        fetch_resource_yaml(
            &session.client,
            &session.discovery,
            key,
            strip_managed_fields,
        )
        .await
    }

    /// Polls `metrics.k8s.io/v1beta1` metrics (`NodeMetrics` + `PodMetrics`).
    pub async fn poll_metrics(
        &self,
        cluster_id: &ClusterId,
        namespace: Option<&str>,
    ) -> Result<Vec<MetricsSeries>, AppError> {
        let session = self.session(cluster_id)?;
        session
            .metrics
            .poll_metrics_server(&session.client, namespace)
            .await
    }

    /// Discovers an in-cluster Prometheus service (or honors per-cluster [`PrometheusConfig`]).
    pub async fn discover_prometheus(
        &self,
        cluster_id: &ClusterId,
    ) -> Result<Option<DiscoveredPrometheusService>, AppError> {
        let session = self.session(cluster_id)?;
        let cfg = session.prometheus_config();
        session
            .metrics
            .discover_prometheus_service(&session.client, cfg.as_ref())
            .await
    }

    /// Executes an instant PromQL query through the cluster's API Service Proxy.
    pub async fn query_prometheus_instant(
        &self,
        cluster_id: &ClusterId,
        service: &DiscoveredPrometheusService,
        promql: &str,
        unit: MetricUnit,
    ) -> Result<Vec<MetricsSeries>, AppError> {
        let session = self.session(cluster_id)?;
        session
            .metrics
            .query_prometheus_instant(&session.client, service, promql, unit)
            .await
    }

    /// Executes a range PromQL query through the cluster's API Service Proxy.
    #[allow(clippy::too_many_arguments)]
    pub async fn query_prometheus_range(
        &self,
        cluster_id: &ClusterId,
        service: &DiscoveredPrometheusService,
        promql: &str,
        start_secs: i64,
        end_secs: i64,
        step_secs: u64,
        unit: MetricUnit,
    ) -> Result<Vec<MetricsSeries>, AppError> {
        let session = self.session(cluster_id)?;
        session
            .metrics
            .query_prometheus_range(
                &session.client,
                service,
                promql,
                start_secs,
                end_secs,
                step_secs,
                unit,
            )
            .await
    }

    /// Starts a local TCP port-forward tunnel to a Pod or Service.
    pub async fn start_port_forward(
        &self,
        spec: PortForwardSpec,
        updates: mpsc::Sender<PortForwardStatus>,
        cancel: CancellationToken,
    ) -> Result<(), AppError> {
        let session = self.session(&spec.cluster_id)?;
        let linked_cancel = session.cancel.child_token();
        tokio::spawn({
            let linked = linked_cancel.clone();
            async move {
                cancel.cancelled().await;
                linked.cancel();
            }
        });
        let _bound = session
            .port_forwards
            .start(session.client.clone(), spec, updates, linked_cancel)
            .await?;
        Ok(())
    }

    /// Stops an active port-forward across all connected sessions.
    pub async fn stop_port_forward(&self, id: &PortForwardId) -> Result<(), AppError> {
        for entry in &self.sessions {
            entry.value().port_forwards.stop(id);
        }
        Ok(())
    }

    /// Lists all discovered resource kinds cached for `cluster_id`.
    pub async fn list_discovered_kinds(
        &self,
        cluster_id: &ClusterId,
    ) -> Result<Vec<ResourceKindRef>, AppError> {
        let session = self.session(cluster_id)?;
        let kinds = session.discovery.list_kinds();
        if kinds.is_empty() {
            return session.discovery.refresh(&session.client).await;
        }
        Ok(kinds)
    }

    /// Starts a lazy reflector-backed watch for `(cluster_id, kind, namespace)`.
    pub fn watch_resource_kind(
        &self,
        cluster_id: &ClusterId,
        kind: ResourceKindRef,
        namespace: Option<String>,
        tx: mpsc::Sender<Result<WatchBatch, AppError>>,
        cancel: CancellationToken,
    ) -> Result<WatchKey, AppError> {
        let session = self.session(cluster_id)?;
        let linked = session.cancel.child_token();
        tokio::spawn({
            let linked = linked.clone();
            async move {
                cancel.cancelled().await;
                linked.cancel();
            }
        });
        Ok(session.watches.start_watch(
            session.client.clone(),
            &session.discovery,
            kind,
            namespace,
            tx,
            linked,
        ))
    }

    /// Stops any active watch for `(cluster_id, kind)`.
    pub fn unwatch_resource_kind(
        &self,
        cluster_id: &ClusterId,
        kind: &ResourceKindRef,
        namespace: Option<&str>,
    ) -> Result<(), AppError> {
        let session = self.session(cluster_id)?;
        session.watches.stop_watch(kind, namespace);
        Ok(())
    }

    /// Applies (or server-side dry-runs) YAML manifests via Server-Side Apply.
    pub async fn apply_yaml(
        &self,
        cluster_id: &ClusterId,
        yaml: &str,
        dry_run: bool,
        force_conflicts: bool,
    ) -> Result<ApplyOutcome, AppError> {
        let session = self.session(cluster_id)?;
        apply_yaml(
            &session.client,
            &session.discovery,
            yaml,
            dry_run,
            force_conflicts,
        )
        .await
    }

    /// Scales a workload via its `/scale` subresource.
    pub async fn scale_workload(&self, key: &ObjectKey, replicas: i32) -> Result<i32, AppError> {
        let session = self.session(&key.cluster_id)?;
        scale_workload(&session.client, &session.discovery, key, replicas).await
    }

    /// Triggers a rolling restart on a Deployment, StatefulSet, or DaemonSet.
    pub async fn rollout_restart(&self, key: &ObjectKey) -> Result<String, AppError> {
        let session = self.session(&key.cluster_id)?;
        rollout_restart(&session.client, &session.discovery, key).await
    }

    /// Cordons a Node.
    pub async fn cordon_node(
        &self,
        cluster_id: &ClusterId,
        node_name: &str,
    ) -> Result<(), AppError> {
        let session = self.session(cluster_id)?;
        cordon_node(&session.client, &session.discovery, node_name).await
    }

    /// Uncordons a Node.
    pub async fn uncordon_node(
        &self,
        cluster_id: &ClusterId,
        node_name: &str,
    ) -> Result<(), AppError> {
        let session = self.session(cluster_id)?;
        uncordon_node(&session.client, &session.discovery, node_name).await
    }

    /// Safely drains a Node using PDB-aware Eviction.
    pub async fn drain_node(
        &self,
        cluster_id: &ClusterId,
        node_name: &str,
        options: &DrainOptions,
    ) -> Result<DrainReport, AppError> {
        let session = self.session(cluster_id)?;
        drain_node(&session.client, &session.discovery, node_name, options).await
    }

    /// Deletes a resource (with optional `force` setting `gracePeriodSeconds=0`).
    pub async fn delete_resource(&self, key: &ObjectKey, force: bool) -> Result<(), AppError> {
        let session = self.session(&key.cluster_id)?;
        delete_resource(&session.client, &session.discovery, key, force).await
    }

    /// Strips `metadata.finalizers` to unblock a stuck terminating resource.
    pub async fn force_finalize(&self, key: &ObjectKey) -> Result<(), AppError> {
        let session = self.session(&key.cluster_id)?;
        force_finalize(&session.client, &session.discovery, key).await
    }

    /// Decodes a Secret's `.data` map from Base64 into UTF-8 values.
    pub async fn reveal_secret(
        &self,
        key: &ObjectKey,
    ) -> Result<BTreeMap<String, String>, AppError> {
        let session = self.session(&key.cluster_id)?;
        reveal_secret(&session.client, &session.discovery, key).await
    }

    /// Patches a Secret's `.data` keys in place (encoding values to Base64 and removing listed keys).
    pub async fn patch_secret_data(
        &self,
        key: &ObjectKey,
        updates: &BTreeMap<String, String>,
        remove_keys: &[String],
    ) -> Result<BTreeMap<String, String>, AppError> {
        let session = self.session(&key.cluster_id)?;
        patch_secret_data(
            &session.client,
            &session.discovery,
            key,
            updates,
            remove_keys,
        )
        .await
    }

    /// Streams single- or multi-pod logs matching `spec` onto `tx`.
    pub async fn stream_logs(
        &self,
        spec: LogStreamSpec,
        tx: mpsc::Sender<LogChunk>,
        cancel: CancellationToken,
    ) -> Result<(), AppError> {
        let session = self.session(&spec.cluster_id)?;
        let linked = session.cancel.child_token();
        tokio::spawn({
            let linked = linked.clone();
            async move {
                cancel.cancelled().await;
                linked.cancel();
            }
        });
        stream_logs(session.client.clone(), &session.discovery, spec, tx, linked).await
    }

    /// Opens an interactive or non-interactive WebSocket `exec` session inside a Pod container.
    pub async fn exec_pod(
        &self,
        cluster_id: &ClusterId,
        options: &PodExecOptions,
    ) -> Result<PodExecSession, AppError> {
        let session = self.session(cluster_id)?;
        exec_pod(&session.client, options).await
    }

    /// Attaches to an existing running container inside a Pod.
    pub async fn attach_pod(
        &self,
        cluster_id: &ClusterId,
        namespace: &str,
        pod: &str,
        container: Option<&str>,
        tty: bool,
    ) -> Result<PodExecSession, AppError> {
        let session = self.session(cluster_id)?;
        attach_pod(&session.client, namespace, pod, container, tty).await
    }

    /// Spawns a Clustivo-labeled ephemeral Node Debug Pod.
    pub async fn create_node_debug_pod(
        &self,
        cluster_id: &ClusterId,
        spec: &NodeDebugPodSpec,
    ) -> Result<(String, String), AppError> {
        let session = self.session(cluster_id)?;
        create_node_debug_pod(&session.client, spec).await
    }

    /// Cleans up a previously spawned Node Debug Pod.
    pub async fn delete_node_debug_pod(
        &self,
        cluster_id: &ClusterId,
        namespace: &str,
        pod_name: &str,
    ) -> Result<(), AppError> {
        let session = self.session(cluster_id)?;
        delete_node_debug_pod(&session.client, namespace, pod_name).await
    }

    /// Attaches an ephemeral debug container (`kubectl debug`) to a running Pod.
    #[allow(clippy::too_many_arguments)]
    pub async fn attach_ephemeral_container(
        &self,
        cluster_id: &ClusterId,
        namespace: &str,
        pod_name: &str,
        debug_container_name: &str,
        image: &str,
        target_container: Option<&str>,
        command: &[String],
    ) -> Result<String, AppError> {
        let session = self.session(cluster_id)?;
        attach_ephemeral_container(
            &session.client,
            namespace,
            pod_name,
            debug_container_name,
            image,
            target_container,
            command,
        )
        .await
    }
}

//! Concurrent, fault-isolated multi-cluster [`ClusterPool`] and [`ClusterSession`] with
//! managed SSH bastion tunnel lifecycle, client-side QPS/burst rate limiting, per-cluster TLS
//! CA overrides, OpenAPI v3 caching, and full M1–M3 Kubernetes operations.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use clustivo_types::{
    AppError, ClusterConnectionState, ClusterId, ContainerFileContent, ContainerFileEntry,
    ControlPlaneHealth, ErrorKind, ExternalPrometheusConfig, HttpBenchmarkResult,
    HttpBenchmarkSpec, KubeletNodeStats, LogChunk, LogStreamSpec, MetricUnit, MetricsSeries,
    NetworkProfile, NodeTaintLabelPatch, ObjectKey, OpenApiSchemaDoc, PortForwardId,
    PortForwardSpec, PortForwardStatus, PromQlQueryKind, PromQlQueryResult, PromQlQuerySpec,
    PrometheusAlert, PrometheusConfig, RbacEffectiveSummary, ResourceKindRef, SweepAllFilter,
    SweepAllResult, TrafficEdgeMetric,
};
use dashmap::DashMap;
use k8s_openapi::api::core::v1::Namespace;
use kube::Client;
use kube::api::{Api, ListParams};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::benchmark::run_http_benchmark_for_endpoint;
use crate::codec::{base64_encode, now_epoch_ms};
use crate::control_plane::ControlPlaneProber;
use crate::discovery::{DEFAULT_SWEEP_ALL_MAX_RECORDS, DiscoveryCache, sweep_all_resources};
use crate::error::{ensure_rustls_provider, is_sign_in_error, map_kube_error};
use crate::exec::{
    NodeDebugPodSpec, PodExecOptions, PodExecSession, attach_ephemeral_container, attach_pod,
    create_node_debug_pod, delete_node_debug_pod, exec_pod,
};
use crate::kubeconfig::{
    InteractiveExecOutcome, InteractiveExecProgress, KubeconfigCatalog, ResolvedKubeContext,
    build_kube_config_with_options, probe_exec_plugin, wait_for_interactive_exec_plugin,
};
use crate::logs::stream_logs;
use crate::metrics::{
    DcgmGpuMetrics, DiscoveredPrometheusService, ExternalPrometheusClient,
    ExternalPrometheusClientCert, MetricsClient,
};
use crate::mutations::{
    ApplyOutcome, DrainOptions, DrainReport, apply_yaml, cordon_node, delete_resource, drain_node,
    evict_pod, export_service_account_kubeconfig, fetch_resource_yaml, force_finalize,
    list_container_files, patch_node_taints_labels, patch_secret_data, read_container_file,
    resize_pvc, reveal_secret, rollout_pause, rollout_restart, rollout_resume, rollout_rollback,
    scale_workload, set_default_ingress_class, suspend_job_or_cronjob, trigger_cronjob,
    uncordon_node,
};
use crate::network::{
    ApiRateLimiter, DefaultSshTunnelHook, SshTunnelEndpointHook, SshTunnelHandle, SshTunnelSpec,
    TlsOverrideOptions,
};
use crate::openapi::OpenApiSchemaCache;
use crate::portforward::PortForwardManager;
use crate::rbac::RbacEvaluator;
use crate::watch::{WatchBatch, WatchKey, WatchManager};
use crate::webhooks::{AdmissionWebhookSnapshot, fetch_admission_webhooks};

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
    pub openapi: OpenApiSchemaCache,
    pub rate_limiter: Arc<ApiRateLimiter>,
    pub cancel: CancellationToken,
    prometheus_cfg: RwLock<Option<PrometheusConfig>>,
    external_prometheus: RwLock<Option<Arc<ExternalPrometheusClient>>>,
    ssh_tunnel: Mutex<Option<SshTunnelHandle>>,
    ca_data_base64: RwLock<Option<String>>,
}

impl std::fmt::Debug for ClusterSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClusterSession")
            .field("cluster_id", &self.cluster_id)
            .field("server_url", &self.server_url)
            .field("discovery", &self.discovery)
            .field("watches", &self.watches)
            .field("has_ssh_tunnel", &self.has_active_ssh_tunnel())
            .finish()
    }
}

impl Drop for ClusterSession {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl ClusterSession {
    /// Creates a new session wrapping an initialized [`kube::Client`].
    #[must_use]
    pub fn new(cluster_id: ClusterId, server_url: String, client: Client) -> Self {
        Self::with_rate_limiter(
            cluster_id,
            server_url,
            client,
            Arc::new(ApiRateLimiter::default()),
        )
    }

    /// Creates a new session sharing the pool's [`ApiRateLimiter`].
    #[must_use]
    pub fn with_rate_limiter(
        cluster_id: ClusterId,
        server_url: String,
        client: Client,
        rate_limiter: Arc<ApiRateLimiter>,
    ) -> Self {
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
            openapi: OpenApiSchemaCache::default(),
            rate_limiter,
            cancel: CancellationToken::new(),
            prometheus_cfg: RwLock::new(None),
            external_prometheus: RwLock::new(None),
            ssh_tunnel: Mutex::new(None),
            ca_data_base64: RwLock::new(None),
        }
    }

    /// Attaches a managed [`SshTunnelHandle`] whose lifetime is bound to this session.
    /// Any previously attached tunnel is terminated immediately.
    pub fn attach_ssh_tunnel(&self, handle: SshTunnelHandle) {
        if let Ok(mut guard) = self.ssh_tunnel.lock()
            && let Some(prev) = guard.replace(handle)
        {
            prev.stop_sync();
        }
    }

    /// Returns `true` if this session currently owns an active managed SSH bastion tunnel.
    #[must_use]
    pub fn has_active_ssh_tunnel(&self) -> bool {
        self.ssh_tunnel
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(SshTunnelHandle::is_active))
            .unwrap_or(false)
    }

    /// Returns the active managed SSH tunnel spec, if any.
    #[must_use]
    pub fn ssh_tunnel_spec(&self) -> Option<SshTunnelSpec> {
        self.ssh_tunnel
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(|h| h.spec().clone()))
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

    pub fn set_external_prometheus(&self, client: Option<ExternalPrometheusClient>) {
        if let Ok(mut guard) = self.external_prometheus.write() {
            *guard = client.map(Arc::new);
        }
    }

    #[must_use]
    pub fn external_prometheus(&self) -> Option<Arc<ExternalPrometheusClient>> {
        self.external_prometheus
            .read()
            .ok()
            .and_then(|guard| guard.clone())
    }

    pub fn set_ca_data_base64(&self, ca_b64: Option<String>) {
        if let Ok(mut guard) = self.ca_data_base64.write() {
            *guard = ca_b64;
        }
    }

    #[must_use]
    pub fn ca_data_base64(&self) -> Option<String> {
        self.ca_data_base64
            .read()
            .ok()
            .and_then(|guard| guard.clone())
    }

    /// Synchronously cancels all watches, port-forwards, child tasks, and terminates any owned
    /// SSH bastion tunnel.
    pub fn shutdown(&self) {
        self.cancel.cancel();
        self.watches.stop_all();
        self.port_forwards.stop_all();
        if let Ok(mut guard) = self.ssh_tunnel.lock()
            && let Some(handle) = guard.take()
        {
            handle.stop_sync();
        }
    }

    /// Asynchronously cancels all watches, port-forwards, child tasks, and cleanly awaits
    /// termination of any owned SSH bastion tunnel process.
    pub async fn shutdown_async(&self) {
        self.cancel.cancel();
        self.watches.stop_all();
        self.port_forwards.stop_all();
        let tunnel = self
            .ssh_tunnel
            .lock()
            .ok()
            .and_then(|mut guard| guard.take());
        if let Some(handle) = tunnel {
            handle.stop().await;
        }
    }
}

/// Fault-isolated concurrent multi-cluster connection pool.
#[derive(Default)]
pub struct ClusterPool {
    catalog_contexts: DashMap<ClusterId, ResolvedKubeContext>,
    sessions: DashMap<ClusterId, Arc<ClusterSession>>,
    states: DashMap<ClusterId, ClusterConnectionState>,
    ssh_hook: RwLock<Option<Arc<dyn SshTunnelEndpointHook>>>,
    tls_overrides: DashMap<ClusterId, TlsOverrideOptions>,
    rate_limiter: Arc<ApiRateLimiter>,
}

impl std::fmt::Debug for ClusterPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClusterPool")
            .field("catalog_count", &self.catalog_contexts.len())
            .field("connected_count", &self.sessions.len())
            .field("api_qps", &self.rate_limiter.qps())
            .field("api_burst", &self.rate_limiter.burst())
            .finish()
    }
}

impl ClusterPool {
    #[must_use]
    pub fn new() -> Self {
        ensure_rustls_provider();
        Self::default()
    }

    /// Creates a [`ClusterPool`] configured with explicit client-side API QPS and burst limits
    /// (matching `AppConfig.api_qps` and `AppConfig.api_burst`).
    #[must_use]
    pub fn with_rate_limit(qps: f32, burst: u32) -> Self {
        ensure_rustls_provider();
        Self {
            rate_limiter: Arc::new(ApiRateLimiter::new(qps, burst)),
            ..Self::default()
        }
    }

    /// Updates the live client-side API rate limiter across all connected sessions.
    pub fn set_rate_limit(&self, qps: f32, burst: u32) {
        self.rate_limiter.update(qps, burst);
    }

    /// Returns a shared handle to the pool's client-side [`ApiRateLimiter`].
    #[must_use]
    pub fn rate_limiter(&self) -> Arc<ApiRateLimiter> {
        Arc::clone(&self.rate_limiter)
    }

    /// Configures or clears a per-cluster custom TLS CA / verification override.
    pub fn set_cluster_tls_override(
        &self,
        cluster_id: &ClusterId,
        tls: Option<TlsOverrideOptions>,
    ) {
        match tls {
            Some(opts) => {
                self.tls_overrides.insert(cluster_id.clone(), opts);
            }
            None => {
                self.tls_overrides.remove(cluster_id);
            }
        }
    }

    /// Configures or clears a per-cluster custom CA bundle file path override (`F-01.8`),
    /// preserving any other existing [`TlsOverrideOptions`] flags for the cluster.
    pub fn set_cluster_ca_bundle_path(
        &self,
        cluster_id: &ClusterId,
        ca_bundle_path: Option<PathBuf>,
    ) {
        match ca_bundle_path.filter(|p| !p.as_os_str().is_empty()) {
            Some(path) => {
                let mut opts = self
                    .tls_overrides
                    .get(cluster_id)
                    .map(|r| r.value().clone())
                    .unwrap_or_default();
                opts.ca_bundle_path = Some(path);
                self.tls_overrides.insert(cluster_id.clone(), opts);
            }
            None => {
                if let Some(mut entry) = self.tls_overrides.get_mut(cluster_id) {
                    entry.ca_bundle_path = None;
                }
            }
        }
    }

    /// Returns the currently configured [`TlsOverrideOptions`] for `cluster_id`, if any.
    #[must_use]
    pub fn cluster_tls_override(&self, cluster_id: &ClusterId) -> Option<TlsOverrideOptions> {
        self.tls_overrides
            .get(cluster_id)
            .map(|r| r.value().clone())
    }

    /// Runs a bounded interactive exec-plugin sign-in wait (up to 15 min) with cooperative
    /// cancellation and live device-code URL/code streaming callback for a cataloged cluster (`F-01.8`).
    pub async fn wait_for_interactive_sign_in<F>(
        &self,
        cluster_id: &ClusterId,
        timeout: Duration,
        cancel: CancellationToken,
        on_progress: F,
    ) -> Result<InteractiveExecOutcome, AppError>
    where
        F: FnMut(InteractiveExecProgress) + Send,
    {
        let ctx = self
            .catalog_contexts
            .get(cluster_id)
            .map(|r| r.value().clone())
            .ok_or_else(|| {
                AppError::not_found(format!(
                    "cluster `{cluster_id}` not found in kubeconfig catalog"
                ))
            })?;
        wait_for_interactive_exec_plugin(&ctx, timeout, cancel, on_progress).await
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
        self.connect_with_kube_config_and_tunnel(cluster_id, kube_config, None)
            .await
    }

    async fn connect_with_kube_config_and_tunnel(
        &self,
        cluster_id: ClusterId,
        kube_config: kube::Config,
        ssh_tunnel: Option<SshTunnelHandle>,
    ) -> Result<Arc<ClusterSession>, AppError> {
        ensure_rustls_provider();
        self.states
            .insert(cluster_id.clone(), ClusterConnectionState::Connecting);
        let server_url = kube_config.cluster_url.to_string();
        let ca_b64 = extract_ca_pem_base64(&kube_config);
        let client = match Client::try_from(kube_config) {
            Ok(c) => c,
            Err(err) => {
                if let Some(handle) = ssh_tunnel {
                    handle.stop().await;
                }
                let mapped = map_kube_error(&format!("connect {cluster_id}"), &err);
                self.states.insert(
                    cluster_id,
                    ClusterConnectionState::Error(mapped.message.clone()),
                );
                return Err(mapped);
            }
        };

        let session = Arc::new(ClusterSession::with_rate_limiter(
            cluster_id.clone(),
            server_url,
            client,
            Arc::clone(&self.rate_limiter),
        ));
        session.set_ca_data_base64(ca_b64);
        if let Some(handle) = ssh_tunnel {
            session.attach_ssh_tunnel(handle);
        }

        session.rate_limiter.acquire().await;
        if let Err(err) = session.discovery.refresh(&session.client).await {
            session.shutdown_async().await;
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
            prev.shutdown_async().await;
        }
        self.states
            .insert(cluster_id, ClusterConnectionState::Connected);
        Ok(session)
    }

    /// Connects a cataloged cluster using an optional [`NetworkProfile`] and proxy credential.
    /// When `network_profile` specifies an SSH bastion tunnel (and is not bypassed by `no_proxy`),
    /// spawns and attaches the managed [`SshTunnelHandle`] onto the resulting [`ClusterSession`].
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
        let tls_override = self
            .tls_overrides
            .get(cluster_id)
            .map(|r| r.value().clone());
        let (mut kube_cfg, resolved_net) = build_kube_config_with_options(
            &ctx,
            network_profile,
            proxy_secret,
            hook.as_ref(),
            tls_override.as_ref(),
        )
        .await?;

        let mut ssh_handle = None;
        if let Some(net) = resolved_net
            && !net.bypassed_by_no_proxy
            && let Some(spec) = net.ssh_tunnel_spec
        {
            let (proxy_uri, handle) = match hook.as_ref() {
                Some(h) => h.open_tunnel(&spec)?,
                None => DefaultSshTunnelHook.open_tunnel(&spec)?,
            };
            kube_cfg.proxy_url = Some(proxy_uri);
            ssh_handle = handle;
        }

        self.connect_with_kube_config_and_tunnel(cluster_id.clone(), kube_cfg, ssh_handle)
            .await
    }

    /// Connects a cataloged cluster (preserving the Phase 2 `ClusterPool::connect` signature).
    pub async fn connect(&self, cluster_id: &ClusterId) -> Result<(), AppError> {
        let _ = self.connect_with_profile(cluster_id, None, None).await?;
        Ok(())
    }

    /// Disconnects a cluster, cancelling all active watches, port-forwards, and cleanly
    /// terminating any managed SSH bastion tunnel process.
    pub async fn disconnect(&self, cluster_id: &ClusterId) -> Result<(), AppError> {
        if let Some((_, session)) = self.sessions.remove(cluster_id) {
            session.shutdown_async().await;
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
        session.rate_limiter.acquire().await;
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
        session.rate_limiter.acquire().await;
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
        session.rate_limiter.acquire().await;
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
        session.rate_limiter.acquire().await;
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
        session.rate_limiter.acquire().await;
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
        session.rate_limiter.acquire().await;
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
        session.rate_limiter.acquire().await;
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
        session.rate_limiter.acquire().await;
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

    /// Configures an external Prometheus / Mimir / Thanos HTTP client on `cluster_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn configure_external_prometheus(
        &self,
        cluster_id: &ClusterId,
        config: ExternalPrometheusConfig,
        secret_token: Option<&str>,
        client_cert: Option<&ExternalPrometheusClientCert>,
        network_profile: Option<&NetworkProfile>,
        proxy_secret: Option<&str>,
    ) -> Result<(), AppError> {
        let session = self.session(cluster_id)?;
        let hook = self.ssh_hook.read().ok().and_then(|g| g.clone());
        let client = ExternalPrometheusClient::new(
            config,
            secret_token,
            client_cert,
            network_profile,
            proxy_secret,
            hook.as_ref(),
        )?;
        session.set_external_prometheus(Some(client));
        Ok(())
    }

    /// Executes a [`PromQlQuerySpec`] using the cluster's external Prometheus/Mimir client if
    /// configured, falling back to an auto-discovered in-cluster Prometheus API Service Proxy.
    pub async fn run_promql_query(
        &self,
        spec: &PromQlQuerySpec,
        unit: MetricUnit,
    ) -> Result<PromQlQueryResult, AppError> {
        let session = self.session(&spec.cluster_id)?;
        session.rate_limiter.acquire().await;
        if let Some(ext) = session.external_prometheus() {
            return ext.execute_query_spec(spec, unit).await;
        }
        let cfg = session.prometheus_config();
        let service = session
            .metrics
            .discover_prometheus_service(&session.client, cfg.as_ref())
            .await?
            .ok_or_else(|| {
                AppError::not_found(format!(
                    "no Prometheus service discovered or configured for cluster `{}`",
                    spec.cluster_id
                ))
            })?;
        let now_ms = now_epoch_ms();
        let series = match spec.kind {
            PromQlQueryKind::Instant => {
                session
                    .metrics
                    .query_prometheus_instant(&session.client, &service, &spec.query, unit)
                    .await?
            }
            PromQlQueryKind::Range => {
                let end_secs = spec.end_epoch_ms.unwrap_or(now_ms) / 1000;
                let start_secs = spec
                    .start_epoch_ms
                    .map(|ms| ms / 1000)
                    .unwrap_or_else(|| end_secs.saturating_sub(3600));
                let step = spec.step_secs.unwrap_or(60).max(1);
                session
                    .metrics
                    .query_prometheus_range(
                        &session.client,
                        &service,
                        &spec.query,
                        start_secs,
                        end_secs,
                        step,
                        unit,
                    )
                    .await?
            }
        };
        let empty_samples = series.iter().all(|s| s.points.is_empty());
        Ok(PromQlQueryResult {
            cluster_id: spec.cluster_id.clone(),
            query: spec.query.clone(),
            series,
            empty_samples,
            warning: None,
            executed_at_epoch_ms: now_ms,
        })
    }

    /// Lists active Prometheus alerts (`/api/v1/alerts`) from external Prometheus/Mimir or
    /// auto-discovered in-cluster Prometheus service proxy.
    pub async fn list_prometheus_alerts(
        &self,
        cluster_id: &ClusterId,
    ) -> Result<Vec<PrometheusAlert>, AppError> {
        let session = self.session(cluster_id)?;
        session.rate_limiter.acquire().await;
        if let Some(ext) = session.external_prometheus() {
            return ext.list_alerts().await;
        }
        let cfg = session.prometheus_config();
        let Some(service) = session
            .metrics
            .discover_prometheus_service(&session.client, cfg.as_ref())
            .await?
        else {
            return Ok(Vec::new());
        };
        session
            .metrics
            .list_prometheus_alerts(&session.client, &service)
            .await
    }

    /// Scrapes kubelet `nodes/<name>/proxy/stats/summary` for node disk, imagefs, and PVC stats.
    pub async fn fetch_kubelet_node_stats(
        &self,
        cluster_id: &ClusterId,
        node_name: &str,
    ) -> Result<KubeletNodeStats, AppError> {
        let session = self.session(cluster_id)?;
        session.rate_limiter.acquire().await;
        session
            .metrics
            .fetch_kubelet_node_stats(&session.client, cluster_id, node_name)
            .await
    }

    /// Fetches structured OpenAPI schema documentation from `/openapi/v3` (with `/openapi/v2`
    /// fallback) using the session's bounded LRU schema cache.
    pub async fn fetch_openapi_schema(
        &self,
        cluster_id: &ClusterId,
        api_version: &str,
        kind: &str,
    ) -> Result<OpenApiSchemaDoc, AppError> {
        let session = self.session(cluster_id)?;
        session.rate_limiter.acquire().await;
        session
            .openapi
            .fetch_schema(&session.client, cluster_id, api_version, kind)
            .await
    }

    /// Runs an exhaustive `:all` (`ketall`) sweep across all discoverable listable kinds in one
    /// or more connected clusters (`filter.cluster_ids`, or all connected clusters when empty).
    pub async fn sweep_all_resources(
        &self,
        filter: &SweepAllFilter,
    ) -> Result<SweepAllResult, AppError> {
        let target_ids: Vec<ClusterId> = if filter.cluster_ids.is_empty() {
            self.sessions.iter().map(|e| e.key().clone()).collect()
        } else {
            filter.cluster_ids.clone()
        };

        let mut combined_records = Vec::new();
        let mut total_scanned_kinds = 0usize;
        let mut truncated = false;

        for cid in target_ids {
            let session = self.session(&cid)?;
            session.rate_limiter.acquire().await;
            let remaining = DEFAULT_SWEEP_ALL_MAX_RECORDS.saturating_sub(combined_records.len());
            if remaining == 0 {
                truncated = true;
                break;
            }
            let partial =
                sweep_all_resources(&session.client, &cid, &session.discovery, filter, remaining)
                    .await?;
            total_scanned_kinds = total_scanned_kinds.saturating_add(partial.scanned_kinds);
            if partial.truncated {
                truncated = true;
            }
            combined_records.extend(partial.records);
        }

        Ok(SweepAllResult {
            records: combined_records,
            scanned_kinds: total_scanned_kinds,
            truncated,
        })
    }

    /// Runs a bounded `hey`-style HTTP/1.1 latency/RPS burst benchmark against an active local
    /// port-forward identified by `spec.port_forward_id` (`F-09.3`).
    pub async fn run_http_benchmark(
        &self,
        spec: &HttpBenchmarkSpec,
        cancel: CancellationToken,
    ) -> Result<HttpBenchmarkResult, AppError> {
        let endpoint = self.sessions.iter().find_map(|entry| {
            entry
                .value()
                .port_forwards
                .bound_endpoint(&spec.port_forward_id)
        });
        let (host, port) = endpoint.ok_or_else(|| {
            AppError::not_found(format!(
                "active port-forward `{}` not found",
                spec.port_forward_id.0
            ))
        })?;
        run_http_benchmark_for_endpoint(&host, port, spec, cancel).await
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

    /// Applies (or server-side dry-runs) YAML manifests in dependency order via Server-Side Apply.
    pub async fn apply_yaml(
        &self,
        cluster_id: &ClusterId,
        yaml: &str,
        dry_run: bool,
        force_conflicts: bool,
    ) -> Result<ApplyOutcome, AppError> {
        let session = self.session(cluster_id)?;
        session.rate_limiter.acquire().await;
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
        session.rate_limiter.acquire().await;
        scale_workload(&session.client, &session.discovery, key, replicas).await
    }

    /// Triggers a rolling restart on a Deployment, StatefulSet, or DaemonSet.
    pub async fn rollout_restart(&self, key: &ObjectKey) -> Result<String, AppError> {
        let session = self.session(&key.cluster_id)?;
        session.rate_limiter.acquire().await;
        rollout_restart(&session.client, &session.discovery, key).await
    }

    /// Pauses rollout progression on a Deployment.
    pub async fn rollout_pause(&self, key: &ObjectKey) -> Result<(), AppError> {
        let session = self.session(&key.cluster_id)?;
        session.rate_limiter.acquire().await;
        rollout_pause(&session.client, &session.discovery, key).await
    }

    /// Resumes a paused Deployment rollout.
    pub async fn rollout_resume(&self, key: &ObjectKey) -> Result<(), AppError> {
        let session = self.session(&key.cluster_id)?;
        session.rate_limiter.acquire().await;
        rollout_resume(&session.client, &session.discovery, key).await
    }

    /// Rolls a Deployment back to `to_revision` (or the previous ReplicaSet revision when `None`).
    pub async fn rollout_rollback(
        &self,
        key: &ObjectKey,
        to_revision: Option<u32>,
    ) -> Result<u32, AppError> {
        let session = self.session(&key.cluster_id)?;
        session.rate_limiter.acquire().await;
        rollout_rollback(&session.client, &session.discovery, key, to_revision).await
    }

    /// Triggers a manual `Job` from a `CronJob`'s `spec.jobTemplate`.
    pub async fn trigger_cronjob(&self, key: &ObjectKey) -> Result<String, AppError> {
        let session = self.session(&key.cluster_id)?;
        session.rate_limiter.acquire().await;
        trigger_cronjob(&session.client, &session.discovery, key).await
    }

    /// Suspends or resumes a `Job` or `CronJob`.
    pub async fn suspend_job_or_cronjob(
        &self,
        key: &ObjectKey,
        suspend: bool,
    ) -> Result<bool, AppError> {
        let session = self.session(&key.cluster_id)?;
        session.rate_limiter.acquire().await;
        suspend_job_or_cronjob(&session.client, &session.discovery, key, suspend).await
    }

    /// Evicts a single Pod via `policy/v1` Eviction (respecting PDB HTTP 429).
    pub async fn evict_pod(
        &self,
        key: &ObjectKey,
        grace_period_seconds: Option<i64>,
    ) -> Result<(), AppError> {
        let session = self.session(&key.cluster_id)?;
        session.rate_limiter.acquire().await;
        evict_pod(&session.client, key, grace_period_seconds).await
    }

    /// Resizes a PVC after verifying its `StorageClass.allowVolumeExpansion == true`.
    pub async fn resize_pvc(&self, key: &ObjectKey, new_size: &str) -> Result<String, AppError> {
        let session = self.session(&key.cluster_id)?;
        session.rate_limiter.acquire().await;
        resize_pvc(&session.client, &session.discovery, key, new_size).await
    }

    /// Sets an `IngressClass` as the cluster default (clearing previous defaults).
    pub async fn set_default_ingress_class(&self, key: &ObjectKey) -> Result<(), AppError> {
        let session = self.session(&key.cluster_id)?;
        session.rate_limiter.acquire().await;
        set_default_ingress_class(&session.client, &session.discovery, key).await
    }

    /// Patches labels and/or taints on a Kubernetes Node.
    pub async fn patch_node_taints_labels(
        &self,
        cluster_id: &ClusterId,
        node_name: &str,
        patch: &NodeTaintLabelPatch,
    ) -> Result<(), AppError> {
        let session = self.session(cluster_id)?;
        session.rate_limiter.acquire().await;
        patch_node_taints_labels(&session.client, &session.discovery, node_name, patch).await
    }

    /// Exports a self-contained ServiceAccount kubeconfig via `authentication.k8s.io/v1` `TokenRequest`.
    pub async fn export_service_account_kubeconfig(
        &self,
        cluster_id: &ClusterId,
        namespace: &str,
        service_account: &str,
        expiration_seconds: u64,
    ) -> Result<String, AppError> {
        let session = self.session(cluster_id)?;
        session.rate_limiter.acquire().await;
        let cluster_name = self
            .catalog_contexts
            .get(cluster_id)
            .map(|c| c.cluster_name.clone())
            .unwrap_or_else(|| cluster_id.0.clone());
        let ca_b64 = session.ca_data_base64();
        export_service_account_kubeconfig(
            &session.client,
            &cluster_name,
            &session.server_url,
            ca_b64.as_deref(),
            namespace,
            service_account,
            expiration_seconds,
        )
        .await
    }

    /// Opt-in helper listing files inside a running Pod container via path-sanitized `exec_pod`.
    pub async fn list_container_files(
        &self,
        key: &ObjectKey,
        container: &str,
        path: &str,
    ) -> Result<Vec<ContainerFileEntry>, AppError> {
        let session = self.session(&key.cluster_id)?;
        session.rate_limiter.acquire().await;
        list_container_files(&session.client, key, container, path).await
    }

    /// Opt-in helper reading a bounded prefix of a file inside a running Pod container via `exec_pod`.
    pub async fn read_container_file(
        &self,
        key: &ObjectKey,
        container: &str,
        path: &str,
        max_bytes: usize,
    ) -> Result<ContainerFileContent, AppError> {
        let session = self.session(&key.cluster_id)?;
        session.rate_limiter.acquire().await;
        read_container_file(&session.client, key, container, path, max_bytes).await
    }

    /// Cordons a Node.
    pub async fn cordon_node(
        &self,
        cluster_id: &ClusterId,
        node_name: &str,
    ) -> Result<(), AppError> {
        let session = self.session(cluster_id)?;
        session.rate_limiter.acquire().await;
        cordon_node(&session.client, &session.discovery, node_name).await
    }

    /// Uncordons a Node.
    pub async fn uncordon_node(
        &self,
        cluster_id: &ClusterId,
        node_name: &str,
    ) -> Result<(), AppError> {
        let session = self.session(cluster_id)?;
        session.rate_limiter.acquire().await;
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
        session.rate_limiter.acquire().await;
        drain_node(&session.client, &session.discovery, node_name, options).await
    }

    /// Deletes a resource (with optional `force` setting `gracePeriodSeconds=0`).
    pub async fn delete_resource(&self, key: &ObjectKey, force: bool) -> Result<(), AppError> {
        let session = self.session(&key.cluster_id)?;
        session.rate_limiter.acquire().await;
        delete_resource(&session.client, &session.discovery, key, force).await
    }

    /// Strips `metadata.finalizers` to unblock a stuck terminating resource.
    pub async fn force_finalize(&self, key: &ObjectKey) -> Result<(), AppError> {
        let session = self.session(&key.cluster_id)?;
        session.rate_limiter.acquire().await;
        force_finalize(&session.client, &session.discovery, key).await
    }

    /// Decodes a Secret's `.data` map from Base64 into UTF-8 values.
    pub async fn reveal_secret(
        &self,
        key: &ObjectKey,
    ) -> Result<BTreeMap<String, String>, AppError> {
        let session = self.session(&key.cluster_id)?;
        session.rate_limiter.acquire().await;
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
        session.rate_limiter.acquire().await;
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

    /// Fetches `MutatingWebhookConfiguration`, `ValidatingWebhookConfiguration`, and
    /// `ValidatingAdmissionPolicy` objects for `cluster_id` (`F-05.8`).
    pub async fn fetch_admission_webhooks(
        &self,
        cluster_id: &ClusterId,
    ) -> Result<AdmissionWebhookSnapshot, AppError> {
        let session = self.session(cluster_id)?;
        session.rate_limiter.acquire().await;
        fetch_admission_webhooks(&session.client).await
    }

    /// Queries NVIDIA `dcgm-exporter` GPU utilization and framebuffer memory metrics via the
    /// cluster's external or auto-discovered in-cluster Prometheus (`F-04.4`).
    pub async fn query_dcgm_gpu_utilization(
        &self,
        cluster_id: &ClusterId,
        node: Option<&str>,
        namespace: Option<&str>,
        pod: Option<&str>,
    ) -> Result<DcgmGpuMetrics, AppError> {
        let session = self.session(cluster_id)?;
        session.rate_limiter.acquire().await;
        if let Some(ext) = session.external_prometheus() {
            return ext.query_dcgm_gpu_utilization(node, namespace, pod).await;
        }
        let cfg = session.prometheus_config();
        let Some(svc) = session
            .metrics
            .discover_prometheus_service(&session.client, cfg.as_ref())
            .await?
        else {
            return Ok(DcgmGpuMetrics::default());
        };
        session
            .metrics
            .query_dcgm_gpu_utilization(&session.client, &svc, node, namespace, pod)
            .await
    }

    /// Queries Hubble and Istio traffic overlay edges (RPS, error rate %, p99 latency) via the
    /// cluster's external or auto-discovered in-cluster Prometheus (`F-11.10`).
    pub async fn query_hubble_istio_edges(
        &self,
        cluster_id: &ClusterId,
        namespace: Option<&str>,
    ) -> Result<Vec<TrafficEdgeMetric>, AppError> {
        let session = self.session(cluster_id)?;
        session.rate_limiter.acquire().await;
        if let Some(ext) = session.external_prometheus() {
            return ext.query_hubble_istio_edges(namespace).await;
        }
        let cfg = session.prometheus_config();
        let Some(svc) = session
            .metrics
            .discover_prometheus_service(&session.client, cfg.as_ref())
            .await?
        else {
            return Ok(Vec::new());
        };
        session
            .metrics
            .query_hubble_istio_edges(&session.client, &svc, namespace)
            .await
    }
}

fn extract_ca_pem_base64(cfg: &kube::Config) -> Option<String> {
    let certs = cfg.root_cert.as_ref()?;
    if certs.is_empty() {
        return None;
    }
    let mut pem = String::new();
    for der in certs {
        let b64 = base64_encode(der);
        pem.push_str("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            if let Ok(line) = std::str::from_utf8(chunk) {
                pem.push_str(line);
                pem.push('\n');
            }
        }
        pem.push_str("-----END CERTIFICATE-----\n");
    }
    Some(base64_encode(pem.as_bytes()))
}

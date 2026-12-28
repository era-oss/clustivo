//! Concurrent, fault-isolated multi-cluster [`ClusterPool`] and [`ClusterSession`] with
//! managed SSH bastion tunnel lifecycle, client-side QPS/burst rate limiting, per-cluster TLS
//! CA overrides, OpenAPI v3 caching, and full M1–M3 Kubernetes operations.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use clustivo_types::{
    AppError, ClusterConnectionState, ClusterId, ClusterUserSettings, ContainerFileContent,
    ContainerFileEntry, ControlPlaneHealth, ErrorKind, ExternalPrometheusConfig,
    HttpBenchmarkResult, HttpBenchmarkSpec, ImpersonationSpec, KubeletNodeStats, LogChunk,
    LogStreamSpec, MetricUnit, MetricsSeries, NetworkProfile, NodeTaintLabelPatch, ObjectKey,
    OpenApiSchemaDoc, PortForwardId, PortForwardSpec, PortForwardStatus, PromQlQueryKind,
    PromQlQueryResult, PromQlQuerySpec, PrometheusAlert, PrometheusConfig, RbacEffectiveSummary,
    ResourceKindRef, SweepAllFilter, SweepAllResult, TrafficEdgeMetric, WebhookAuditContext,
};
use dashmap::DashMap;
use k8s_openapi::api::core::v1::Namespace;
use kube::Client;
use kube::api::{Api, DynamicObject, ListParams, Patch, PatchParams};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::benchmark::run_http_benchmark_for_endpoint;
use crate::codec::{DecodedSecretEntry, base64_encode, now_epoch_ms};
use crate::control_plane::ControlPlaneProber;
use crate::discovery::{DEFAULT_SWEEP_ALL_MAX_RECORDS, DiscoveryCache, sweep_all_resources};
use crate::error::{ensure_rustls_provider, is_sign_in_error, map_kube_error};
use crate::exec::{
    NodeDebugPodSpec, PodExecOptions, PodExecSession, attach_ephemeral_container, attach_pod,
    create_node_debug_pod, delete_node_debug_pod, exec_pod, wait_for_pod_running,
};
use crate::kubeconfig::{
    InteractiveExecOutcome, InteractiveExecProgress, KubeconfigCatalog, ResolvedKubeContext,
    build_kube_config_with_options, wait_for_interactive_exec_plugin,
};
use crate::logs::stream_logs;
use crate::metrics::{
    DcgmGpuMetrics, DiscoveredPrometheusService, ExternalPrometheusClient,
    ExternalPrometheusClientCert, MetricsClient,
};
use crate::mutations::{
    ApplyOutcome, DrainOptions, DrainReport, apply_yaml, cordon_node, delete_resource, drain_node,
    evict_pod, export_service_account_kubeconfig, fetch_resource_yaml, force_finalize,
    list_container_files, patch_node_taints_labels, patch_secret_data, patch_secret_data_raw,
    read_container_file, resize_pvc, reveal_secret, reveal_secret_entries, rollout_pause,
    rollout_restart, rollout_resume, rollout_rollback, scale_workload, set_default_ingress_class,
    suspend_job_or_cronjob, trigger_cronjob, uncordon_node,
};
use crate::network::{
    ApiRateLimiter, DEFAULT_SSH_TUNNEL_READY_TIMEOUT, SshTunnelEndpointHook, SshTunnelHandle,
    SshTunnelSpec, TlsOverrideOptions,
};
use crate::openapi::OpenApiSchemaCache;
use crate::portforward::PortForwardManager;
use crate::rbac::RbacEvaluator;
use crate::watch::{WatchBatch, WatchKey, WatchManager};
use crate::webhooks::{
    AdmissionWebhookSnapshot, fetch_admission_webhooks, normalize_critical_namespaces,
    probe_webhook_audit_context,
};

/// Isolated live session for a single connected Kubernetes cluster.
pub struct ClusterSession {
    pub cluster_id: ClusterId,
    pub server_url: String,
    client: Client,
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
    /// Known fallback namespaces (kubeconfig context namespace + configured cluster namespaces)
    /// used when cluster-wide `LIST /api/v1/namespaces` or all-namespaces watches return `403`.
    fallback_namespaces: RwLock<Vec<String>>,
    /// Base [`kube::Config`] cloned before constructing `self.client` so ephemeral RBAC
    /// impersonation can clone clients inheriting exact TLS/proxy/SSH tunnel/exec settings.
    base_kube_config: RwLock<Option<kube::Config>>,
    /// Currently active ephemeral RBAC impersonation client and spec (`P0-1`, RAM-only),
    /// stored together under one lock so `effective_client()` and `active_impersonation()`
    /// never observe split-brain state.
    impersonation: RwLock<Option<(Client, ImpersonationSpec)>>,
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
        let default_ns = client.default_namespace().trim().to_owned();
        let initial_fallbacks = if default_ns.is_empty() {
            Vec::new()
        } else {
            vec![default_ns]
        };
        let watches = WatchManager::new(cluster_id.clone());
        watches.set_fallback_namespaces(initial_fallbacks.clone());
        Self {
            watches,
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
            fallback_namespaces: RwLock::new(initial_fallbacks),
            base_kube_config: RwLock::new(None),
            impersonation: RwLock::new(None),
        }
    }

    /// Stores the base [`kube::Config`] (pre-`Client::try_from`) so session-scoped RBAC
    /// impersonation can clone clients without mutating kubeconfig files on disk.
    pub fn set_base_kube_config(&self, cfg: kube::Config) {
        if let Ok(mut guard) = self.base_kube_config.write() {
            *guard = Some(cfg);
        }
    }

    /// Returns the authentic, non-impersonated [`kube::Client`] for this session.
    #[must_use]
    pub fn base_client(&self) -> &Client {
        &self.client
    }

    /// Returns the active impersonated [`kube::Client`] when RBAC impersonation is active,
    /// otherwise clones `self.client` (O(1) `Arc` clone).
    #[must_use]
    pub fn effective_client(&self) -> Client {
        if let Ok(guard) = self.impersonation.read()
            && let Some((imp, _)) = guard.as_ref()
        {
            return imp.clone();
        }
        self.client.clone()
    }

    /// Returns the active ephemeral [`ImpersonationSpec`], if any.
    #[must_use]
    pub fn active_impersonation(&self) -> Option<ImpersonationSpec> {
        self.impersonation
            .read()
            .ok()
            .and_then(|guard| guard.as_ref().map(|(_, spec)| spec.clone()))
    }

    /// Applies ephemeral RBAC impersonation (`P0-1`) onto this session by cloning
    /// `base_kube_config` and setting `kube::Config.auth_info.impersonate*`.
    /// Never mutates kubeconfig files on disk and preserves active TLS/proxy/SSH tunnel settings.
    pub fn apply_impersonation(&self, spec: ImpersonationSpec) -> Result<(), AppError> {
        let normalized = normalize_and_validate_impersonation(&spec)?;
        let mut cfg = self
            .base_kube_config
            .read()
            .ok()
            .and_then(|guard| guard.clone())
            .ok_or_else(|| {
                AppError::validation(
                    "base kubeconfig is unavailable for this session; cannot clone impersonated client",
                )
            })?;
        // Strip any preexisting impersonate-* custom headers so kube's native auth_info fields
        // remain the single source of truth on the wire.
        cfg.headers
            .retain(|(name, _)| !name.as_str().starts_with("impersonate-"));
        cfg.auth_info.impersonate = Some(normalized.user.clone());
        cfg.auth_info.impersonate_uid = normalized.uid.clone();
        cfg.auth_info.impersonate_groups =
            (!normalized.groups.is_empty()).then(|| normalized.groups.clone());
        cfg.auth_info.impersonate_user_extra = (!normalized.extra.is_empty()).then(|| {
            normalized
                .extra
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        });

        let imp_client = Client::try_from(cfg)
            .map_err(|err| map_kube_error("build impersonated kube client", &err))?;

        if let Ok(mut guard) = self.impersonation.write() {
            *guard = Some((imp_client, normalized));
        }
        self.rbac.clear_cache();
        Ok(())
    }

    /// Clears any active RBAC impersonation on this session, immediately reverting
    /// [`Self::effective_client`] back to the authentic base identity.
    pub fn clear_impersonation(&self) {
        if let Ok(mut guard) = self.impersonation.write() {
            *guard = None;
        }
        self.rbac.clear_cache();
    }

    /// Sets fallback namespaces (e.g. kubeconfig default namespace + configured project namespaces)
    /// used on partial-RBAC (`403`) clusters for namespace listing and watch fallback.
    pub fn set_fallback_namespaces(&self, namespaces: Vec<String>) {
        let mut dedup: Vec<String> = Vec::new();
        for ns in namespaces {
            let trimmed = ns.trim();
            if !trimmed.is_empty() && !dedup.iter().any(|existing| existing == trimmed) {
                dedup.push(trimmed.to_owned());
            }
        }
        let default_ns = self.client.default_namespace().trim();
        if !default_ns.is_empty() && !dedup.iter().any(|existing| existing == default_ns) {
            dedup.push(default_ns.to_owned());
        }
        dedup.sort();
        if let Ok(mut guard) = self.fallback_namespaces.write() {
            *guard = dedup.clone();
        }
        self.watches.set_fallback_namespaces(dedup);
    }

    /// Returns configured fallback namespaces for this session (always including the kubeconfig
    /// context's default namespace when non-empty).
    #[must_use]
    pub fn fallback_namespaces(&self) -> Vec<String> {
        let mut out = self
            .fallback_namespaces
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let default_ns = self.client.default_namespace().trim();
        if !default_ns.is_empty() && !out.iter().any(|existing| existing == default_ns) {
            out.push(default_ns.to_owned());
            out.sort();
        }
        out
    }

    /// Attaches a managed [`SshTunnelHandle`] whose lifetime is bound to this session.
    /// Any previously attached tunnel is terminated immediately.
    pub fn attach_ssh_tunnel(&self, handle: SshTunnelHandle) {
        let prev = self
            .ssh_tunnel
            .lock()
            .ok()
            .and_then(|mut guard| guard.replace(handle));
        if let Some(prev) = prev {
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
        let tunnel = self
            .ssh_tunnel
            .lock()
            .ok()
            .and_then(|mut guard| guard.take());
        if let Some(handle) = tunnel {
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

    /// Forwards a strictly read-only (`GET`, `HEAD`, `OPTIONS`) Kubernetes API HTTP request
    /// through this session's configured [`kube::Client`], inheriting its `NetworkProfile`,
    /// TLS CA bundle, exec-plugin auth, and client-side rate limiter.
    ///
    /// Returns `(status_code, content_type, body_bytes)`. Non-read-only methods and sensitive
    /// endpoints (including `secrets`, `podcertificaterequests`, `exec`, `attach`, `portforward`,
    /// `proxy`, `eviction`, `tokenreviews`, `certificatesigningrequests`, and
    /// `/serviceaccounts/<name>/token`) are rejected fail-closed before any network request.
    ///
    /// Note: ESO/SealedSecret CRDs (`externalsecrets`, `sealedsecrets`, `secretstores`,
    /// `clustersecretstores`) are passed through so `clustivo-core`'s `k8s_ro_proxy` (the sole
    /// caller) can redact sensitive fields while preserving `status.conditions`.
    pub async fn forward_readonly_http(
        &self,
        method: &str,
        path_and_query: &str,
        accept: Option<&str>,
        max_response_bytes: usize,
    ) -> Result<(u16, String, Vec<u8>), AppError> {
        let http_method = match method.trim().to_ascii_uppercase().as_str() {
            "GET" => http::Method::GET,
            "HEAD" => http::Method::HEAD,
            "OPTIONS" => http::Method::OPTIONS,
            other => {
                return Err(AppError::new(
                    ErrorKind::Forbidden,
                    format!(
                        "read-only K8s forwarder refuses HTTP method `{other}` (only GET/HEAD/OPTIONS allowed)"
                    ),
                ));
            }
        };
        validate_readonly_http_path(path_and_query)?;

        self.rate_limiter.acquire().await;

        let mut builder = http::Request::builder()
            .method(http_method)
            .uri(path_and_query);
        if let Some(acc) = accept.filter(|s| !s.trim().is_empty()) {
            builder = builder.header(http::header::ACCEPT, acc.trim());
        }
        let req = builder
            .body(kube::client::Body::empty())
            .map_err(|e| AppError::validation(format!("invalid K8s API request: {e}")))?;

        let resp = self
            .effective_client()
            .send(req)
            .await
            .map_err(|e| map_kube_error(&format!("{method} {path_and_query}"), &e))?;
        let status = resp.status().as_u16();
        let content_type = resp
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/json")
            .to_owned();
        let cap = max_response_bytes.max(1024);
        if let Some(content_len) = resp
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok())
            && content_len > cap
        {
            return Err(AppError::new(
                ErrorKind::Network,
                format!("K8s proxy response exceeds maximum size ({content_len} > {cap} bytes)"),
            ));
        }
        let body = collect_body_bounded(resp.into_body(), cap, "K8s proxy read failed").await?;
        Ok((status, content_type, body))
    }
}

/// Validates that a path/query forwarded through [`ClusterSession::forward_readonly_http`]
/// is an absolute API path free of traversal/control characters and does not target sensitive
/// resources or subresources (`BUG-02` defense in depth, matching `clustivo-core`'s
/// `k8s_ro_proxy::validate_ro_proxy_request`).
pub fn validate_readonly_http_path(path_and_query: &str) -> Result<(), AppError> {
    let trimmed = path_and_query.trim();
    if !trimmed.starts_with('/') {
        return Err(AppError::validation(format!(
            "read-only K8s forwarder requires an absolute API path starting with `/`, got `{path_and_query}`"
        )));
    }
    if trimmed.contains('#') {
        return Err(AppError::new(
            ErrorKind::Forbidden,
            "read-only K8s forwarder rejects URL fragments (`#`) in request target",
        ));
    }
    let raw_path = trimmed.split('?').next().unwrap_or(trimmed);
    let decoded_path = decode_path_bounded(raw_path, 3)?;
    if decoded_path.contains('\0') || decoded_path.contains('\\') || decoded_path.contains('#') {
        return Err(AppError::new(
            ErrorKind::Forbidden,
            "read-only K8s forwarder rejects control, backslash, or fragment characters in request path",
        ));
    }
    let segments: Vec<String> = decoded_path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();
    if segments.iter().any(|s| s == ".." || s == ".") {
        return Err(AppError::new(
            ErrorKind::Forbidden,
            "read-only K8s forwarder rejects path traversal segments",
        ));
    }
    for seg in &segments {
        if matches!(
            seg.as_str(),
            "secrets"
                | "podcertificaterequests"
                | "exec"
                | "attach"
                | "portforward"
                | "proxy"
                | "eviction"
                | "tokenreviews"
                | "certificatesigningrequests"
        ) {
            return Err(AppError::new(
                ErrorKind::Forbidden,
                format!("read-only K8s forwarder forbids sensitive path segment `/{seg}`"),
            ));
        }
    }
    for window in segments.windows(3) {
        if window[0] == "serviceaccounts" && window[2] == "token" {
            return Err(AppError::new(
                ErrorKind::Forbidden,
                "read-only K8s forwarder forbids serviceaccount token endpoint",
            ));
        }
    }
    Ok(())
}

/// Iteratively percent-decodes a request path up to `max_passes` times until fixed point.
/// Rejects paths that still contain `%` after bounded decoding to prevent double-/multi-encoding
/// bypasses (valid Kubernetes API paths and RFC 1123 names never contain literal `%`).
fn decode_path_bounded(raw: &str, max_passes: usize) -> Result<String, AppError> {
    let mut current = raw.to_owned();
    for _ in 0..max_passes {
        if !current.contains('%') {
            return Ok(current);
        }
        let next = percent_decode_lossy(&current);
        if next == current {
            break;
        }
        current = next;
    }
    if current.contains('%') {
        return Err(AppError::new(
            ErrorKind::Forbidden,
            "read-only K8s forwarder rejects unresolved or excessively percent-encoded request path",
        ));
    }
    Ok(current)
}

fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

static ACTIVE_CANCEL_BRIDGES: AtomicUsize = AtomicUsize::new(0);

/// Returns the number of currently live cancellation-bridge tasks across all [`ClusterPool`]s
/// (intended for lifecycle leak verification in tests).
#[must_use]
pub fn active_cancel_bridge_count() -> usize {
    ACTIVE_CANCEL_BRIDGES.load(Ordering::Acquire)
}

/// RAII guard that cancels a linked child token when dropped so its cancellation-bridge task
/// exits deterministically even when an operation finishes naturally without caller cancellation.
struct CancelLinkGuard {
    linked: CancellationToken,
}

impl Drop for CancelLinkGuard {
    fn drop(&mut self) {
        self.linked.cancel();
    }
}

struct BridgeCounterGuard;
impl Drop for BridgeCounterGuard {
    fn drop(&mut self) {
        ACTIVE_CANCEL_BRIDGES.fetch_sub(1, Ordering::Release);
    }
}

/// Links `caller_cancel` onto a child of `session_cancel` without leaking a background task:
/// the bridge exits immediately as soon as EITHER `caller_cancel` OR `linked` cancels.
fn link_cancellation_detached(
    session_cancel: &CancellationToken,
    caller_cancel: CancellationToken,
) -> CancellationToken {
    let linked = session_cancel.child_token();
    let linked_task = linked.clone();
    ACTIVE_CANCEL_BRIDGES.fetch_add(1, Ordering::AcqRel);
    tokio::spawn(async move {
        let _counter_guard = BridgeCounterGuard;
        tokio::select! {
            biased;
            () = caller_cancel.cancelled() => {
                linked_task.cancel();
            }
            () = linked_task.cancelled() => {}
        }
    });
    linked
}

/// Scoped variant of [`link_cancellation_detached`] returning an RAII [`CancelLinkGuard`] that
/// cancels `linked` when dropped.
fn link_cancellation(
    session_cancel: &CancellationToken,
    caller_cancel: CancellationToken,
) -> (CancellationToken, CancelLinkGuard) {
    let linked = link_cancellation_detached(session_cancel, caller_cancel);
    let guard = CancelLinkGuard {
        linked: linked.clone(),
    };
    (linked, guard)
}

/// Fault-isolated concurrent multi-cluster connection pool.
#[derive(Default)]
pub struct ClusterPool {
    catalog_contexts: DashMap<ClusterId, ResolvedKubeContext>,
    sessions: DashMap<ClusterId, Arc<ClusterSession>>,
    states: DashMap<ClusterId, ClusterConnectionState>,
    connect_epochs: DashMap<ClusterId, u64>,
    connect_cancels: DashMap<ClusterId, (u64, CancellationToken)>,
    ssh_hook: RwLock<Option<Arc<dyn SshTunnelEndpointHook>>>,
    tls_overrides: DashMap<ClusterId, TlsOverrideOptions>,
    cluster_rate_limits: DashMap<ClusterId, (Option<f32>, Option<u32>)>,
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

    /// Updates the default client-side API rate limiter and refreshes live sessions that do not
    /// have an explicit per-cluster override.
    pub fn set_rate_limit(&self, qps: f32, burst: u32) {
        self.rate_limiter.update(qps, burst);
        for entry in &self.sessions {
            let cid = entry.key();
            let (eff_qps, eff_burst) = self.effective_rate_limit_for(cid);
            entry.value().rate_limiter.update(eff_qps, eff_burst);
        }
    }

    /// Configures or clears per-cluster API rate limit overrides (`ClusterUserSettings.{api_qps, api_burst}`),
    /// immediately updating any connected [`ClusterSession`]'s isolated [`ApiRateLimiter`] (`F-01.12`).
    pub fn set_cluster_rate_limit(
        &self,
        cluster_id: &ClusterId,
        api_qps: Option<u32>,
        api_burst: Option<u32>,
    ) {
        let qps_opt = api_qps.filter(|&q| q > 0).map(|q| q as f32);
        let burst_opt = api_burst.filter(|&b| b > 0);
        if qps_opt.is_none() && burst_opt.is_none() {
            self.cluster_rate_limits.remove(cluster_id);
        } else {
            self.cluster_rate_limits
                .insert(cluster_id.clone(), (qps_opt, burst_opt));
        }
        if let Some(session) = self.sessions.get(cluster_id) {
            let (eff_qps, eff_burst) = self.effective_rate_limit_for(cluster_id);
            session.rate_limiter.update(eff_qps, eff_burst);
        }
    }

    /// Applies relevant [`ClusterUserSettings`] overrides (`api_qps`, `api_burst`, `ca_bundle_path`,
    /// `prometheus`) to the pool and any active session for `cluster_id`.
    pub fn apply_cluster_user_settings(
        &self,
        cluster_id: &ClusterId,
        settings: &ClusterUserSettings,
    ) {
        self.set_cluster_rate_limit(cluster_id, settings.api_qps, settings.api_burst);
        self.set_cluster_ca_bundle_path(
            cluster_id,
            settings.ca_bundle_path.as_deref().map(PathBuf::from),
        );
        if let Some(session) = self.sessions.get(cluster_id) {
            session.set_prometheus_config(settings.prometheus.clone());
        }
    }

    fn effective_rate_limit_for(&self, cluster_id: &ClusterId) -> (f32, u32) {
        let default_qps = self.rate_limiter.qps();
        let default_burst = self.rate_limiter.burst();
        match self.cluster_rate_limits.get(cluster_id) {
            Some(entry) => {
                let (q_opt, b_opt) = *entry.value();
                (q_opt.unwrap_or(default_qps), b_opt.unwrap_or(default_burst))
            }
            None => (default_qps, default_burst),
        }
    }

    /// Returns a shared handle to the pool's default client-side [`ApiRateLimiter`].
    #[must_use]
    pub fn rate_limiter(&self) -> Arc<ApiRateLimiter> {
        Arc::clone(&self.rate_limiter)
    }

    /// Returns the total number of currently active managed SSH bastion tunnels across all
    /// connected cluster sessions (`F-19.3`).
    #[must_use]
    pub fn active_ssh_tunnel_count(&self) -> usize {
        self.sessions
            .iter()
            .filter(|entry| entry.value().has_active_ssh_tunnel())
            .count()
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
    /// atomically preserving any other existing [`TlsOverrideOptions`] flags for the cluster.
    pub fn set_cluster_ca_bundle_path(
        &self,
        cluster_id: &ClusterId,
        ca_bundle_path: Option<PathBuf>,
    ) {
        match ca_bundle_path.filter(|p| !p.as_os_str().is_empty()) {
            Some(path) => {
                self.tls_overrides
                    .entry(cluster_id.clone())
                    .and_modify(|opts| opts.ca_bundle_path = Some(path.clone()))
                    .or_insert_with(|| TlsOverrideOptions {
                        ca_bundle_path: Some(path),
                        ..TlsOverrideOptions::default()
                    });
            }
            None => {
                if let Some(mut entry) = self.tls_overrides.get_mut(cluster_id) {
                    entry.ca_bundle_path = None;
                }
            }
        }
    }

    /// Configures or clears a per-cluster explicit TLS SNI `server-name` override (`F-21.8`),
    /// atomically preserving any other existing [`TlsOverrideOptions`] flags for the cluster.
    pub fn set_cluster_tls_server_name_override(
        &self,
        cluster_id: &ClusterId,
        tls_server_name: Option<String>,
    ) {
        let normalized = tls_server_name
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        match normalized {
            Some(sni) => {
                self.tls_overrides
                    .entry(cluster_id.clone())
                    .and_modify(|opts| opts.tls_server_name = Some(sni.clone()))
                    .or_insert_with(|| TlsOverrideOptions {
                        tls_server_name: Some(sni),
                        ..TlsOverrideOptions::default()
                    });
            }
            None => {
                if let Some(mut entry) = self.tls_overrides.get_mut(cluster_id) {
                    entry.tls_server_name = None;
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

    /// Refreshes registered contexts from a [`KubeconfigCatalog`], pruning disconnected removed
    /// catalog entries so stale metadata does not accumulate across reloads.
    pub fn reload_from_catalog(
        &self,
        catalog: &KubeconfigCatalog,
    ) -> Result<Vec<ResolvedKubeContext>, AppError> {
        let contexts = catalog.load_resolved_contexts()?;
        let active_ids: std::collections::HashSet<ClusterId> = contexts
            .iter()
            .map(|c| c.entry.cluster_id.clone())
            .collect();
        self.register_contexts(contexts.clone());
        self.prune_removed_catalog_entries(&active_ids);
        Ok(contexts)
    }

    /// Removes catalog and per-cluster metadata entries for contexts no longer present in
    /// `active_ids` that are neither connected nor mid-connect.
    pub fn prune_removed_catalog_entries(&self, active_ids: &std::collections::HashSet<ClusterId>) {
        self.catalog_contexts
            .retain(|cid, _| active_ids.contains(cid));
        let keep = |cid: &ClusterId| {
            active_ids.contains(cid)
                || self.sessions.contains_key(cid)
                || self.connect_cancels.contains_key(cid)
        };
        self.states.retain(|cid, _| keep(cid));
        self.connect_epochs.retain(|cid, _| keep(cid));
        self.tls_overrides.retain(|cid, _| keep(cid));
        self.cluster_rate_limits.retain(|cid, _| keep(cid));
    }

    fn begin_connect_attempt(
        &self,
        cluster_id: &ClusterId,
        caller_cancel: CancellationToken,
    ) -> (u64, CancellationToken, CancelLinkGuard) {
        let epoch = {
            let mut entry = self.connect_epochs.entry(cluster_id.clone()).or_insert(0);
            *entry = entry.wrapping_add(1).max(1);
            *entry
        };
        let attempt_cancel = CancellationToken::new();
        if let Some((_, prev)) = self
            .connect_cancels
            .insert(cluster_id.clone(), (epoch, attempt_cancel.clone()))
        {
            prev.cancel();
        }
        let (linked, guard) = link_cancellation(&attempt_cancel, caller_cancel);
        (epoch, linked, guard)
    }

    fn clear_connect_cancel_if_epoch(&self, cluster_id: &ClusterId, epoch: u64) {
        self.connect_cancels
            .remove_if(cluster_id, |_, (e, _)| *e == epoch);
    }

    fn set_state_if_epoch_current(
        &self,
        cluster_id: &ClusterId,
        epoch: u64,
        state: ClusterConnectionState,
    ) {
        let guard = self.connect_epochs.get(cluster_id);
        if guard.as_deref() == Some(&epoch) {
            self.states.insert(cluster_id.clone(), state);
        }
    }

    /// Connects a cluster directly from an explicit [`kube::Config`] (ideal for tests, `fakekube`,
    /// or custom proxy/TLS configurations), refreshing API discovery immediately.
    pub async fn connect_with_kube_config(
        &self,
        cluster_id: ClusterId,
        kube_config: kube::Config,
    ) -> Result<Arc<ClusterSession>, AppError> {
        self.connect_with_kube_config_cancellable(cluster_id, kube_config, CancellationToken::new())
            .await
    }

    /// Cancellable variant of [`Self::connect_with_kube_config`] guarded by per-cluster connect
    /// epochs so a concurrent [`Self::disconnect`] cancels and tears down the in-flight session.
    pub async fn connect_with_kube_config_cancellable(
        &self,
        cluster_id: ClusterId,
        kube_config: kube::Config,
        cancel: CancellationToken,
    ) -> Result<Arc<ClusterSession>, AppError> {
        let (epoch, attempt_cancel, _cancel_guard) =
            self.begin_connect_attempt(&cluster_id, cancel);
        let res = self
            .connect_with_kube_config_and_tunnel(
                cluster_id.clone(),
                kube_config,
                None,
                epoch,
                attempt_cancel,
            )
            .await;
        self.clear_connect_cancel_if_epoch(&cluster_id, epoch);
        res
    }

    async fn connect_with_kube_config_and_tunnel(
        &self,
        cluster_id: ClusterId,
        kube_config: kube::Config,
        ssh_tunnel: Option<SshTunnelHandle>,
        epoch: u64,
        cancel: CancellationToken,
    ) -> Result<Arc<ClusterSession>, AppError> {
        ensure_rustls_provider();
        if cancel.is_cancelled() {
            if let Some(handle) = ssh_tunnel {
                handle.stop().await;
            }
            return Err(AppError::cancelled());
        }
        self.set_state_if_epoch_current(&cluster_id, epoch, ClusterConnectionState::Connecting);
        let server_url = kube_config.cluster_url.to_string();
        let ca_b64 = extract_ca_pem_base64(&kube_config);
        let base_kube_config = kube_config.clone();
        let client = match Client::try_from(kube_config) {
            Ok(c) => c,
            Err(err) => {
                if let Some(handle) = ssh_tunnel {
                    handle.stop().await;
                }
                let mapped = map_kube_error(&format!("connect {cluster_id}"), &err);
                self.set_state_if_epoch_current(
                    &cluster_id,
                    epoch,
                    ClusterConnectionState::Error(mapped.message.clone()),
                );
                return Err(mapped);
            }
        };

        let (eff_qps, eff_burst) = self.effective_rate_limit_for(&cluster_id);
        let session_limiter = Arc::new(ApiRateLimiter::new(eff_qps, eff_burst));
        let session = Arc::new(ClusterSession::with_rate_limiter(
            cluster_id.clone(),
            server_url,
            client,
            session_limiter,
        ));
        session.set_base_kube_config(base_kube_config);
        session.set_ca_data_base64(ca_b64);
        if let Some(handle) = ssh_tunnel {
            session.attach_ssh_tunnel(handle);
        }

        let acquire_cancelled = tokio::select! {
            biased;
            () = cancel.cancelled() => true,
            () = session.rate_limiter.acquire() => false,
        };
        if acquire_cancelled {
            session.shutdown_async().await;
            return Err(AppError::cancelled());
        }

        let refresh_res = tokio::select! {
            biased;
            () = cancel.cancelled() => Err(AppError::cancelled()),
            res = session.discovery.refresh(&session.client) => res,
        };
        if let Err(err) = refresh_res {
            session.shutdown_async().await;
            if err.kind != ErrorKind::Cancelled {
                let state = if is_sign_in_error(&err) {
                    ClusterConnectionState::SignInNeeded(err.message.clone())
                } else {
                    ClusterConnectionState::Error(err.message.clone())
                };
                self.set_state_if_epoch_current(&cluster_id, epoch, state);
            }
            return Err(err);
        }

        // Atomically commit the connected session ONLY if neither `cancel` fired nor
        // `disconnect()` / a newer `connect()` advanced `connect_epochs`.
        let replaced = {
            let epoch_guard = self.connect_epochs.get(&cluster_id);
            let still_current = !cancel.is_cancelled() && epoch_guard.as_deref() == Some(&epoch);
            if !still_current {
                drop(epoch_guard);
                session.shutdown_async().await;
                return Err(AppError::cancelled());
            }
            let prev = self
                .sessions
                .insert(cluster_id.clone(), Arc::clone(&session));
            self.states
                .insert(cluster_id.clone(), ClusterConnectionState::Connected);
            prev
        };
        if let Some(prev) = replaced {
            prev.shutdown_async().await;
        }
        Ok(session)
    }

    /// Connects a cataloged cluster using an optional [`NetworkProfile`] and proxy credential.
    /// When `network_profile` specifies an SSH bastion tunnel (and is not bypassed by `no_proxy`),
    /// spawns, awaits SOCKS5 TCP readiness, and attaches the managed [`SshTunnelHandle`] onto the
    /// resulting [`ClusterSession`].
    pub async fn connect_with_profile(
        &self,
        cluster_id: &ClusterId,
        network_profile: Option<&NetworkProfile>,
        proxy_secret: Option<&str>,
    ) -> Result<Arc<ClusterSession>, AppError> {
        self.connect_with_profile_cancellable(
            cluster_id,
            network_profile,
            proxy_secret,
            CancellationToken::new(),
        )
        .await
    }

    /// Cancellable variant of [`Self::connect_with_profile`] guarded by per-cluster connect epochs
    /// so `disconnect()` or caller cancellation during exec preflight, SSH tunnel startup, or API
    /// discovery tears down all in-flight resources and never resurrects a disconnected session.
    pub async fn connect_with_profile_cancellable(
        &self,
        cluster_id: &ClusterId,
        network_profile: Option<&NetworkProfile>,
        proxy_secret: Option<&str>,
        cancel: CancellationToken,
    ) -> Result<Arc<ClusterSession>, AppError> {
        self.connect_with_options(cluster_id, network_profile, proxy_secret, cancel, false)
            .await
    }

    /// Connects a cataloged cluster with explicit network profile, cancellation token, and
    /// optional `skip_exec_preflight` flag (avoiding redundant consecutive exec-plugin spawns
    /// immediately after interactive re-authentication, `F-01.8`).
    pub async fn connect_with_options(
        &self,
        cluster_id: &ClusterId,
        network_profile: Option<&NetworkProfile>,
        proxy_secret: Option<&str>,
        cancel: CancellationToken,
        skip_exec_preflight: bool,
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

        let (epoch, attempt_cancel, _cancel_guard) = self.begin_connect_attempt(cluster_id, cancel);
        self.set_state_if_epoch_current(cluster_id, epoch, ClusterConnectionState::Connecting);

        let res = async {
            if !skip_exec_preflight
                && ctx.detected_auth.is_exec_plugin()
                && let Err(err) = wait_for_interactive_exec_plugin(
                    &ctx,
                    Duration::from_secs(15),
                    attempt_cancel.clone(),
                    |_| {},
                )
                .await
            {
                if err.kind != ErrorKind::Cancelled {
                    let state = if is_sign_in_error(&err) {
                        ClusterConnectionState::SignInNeeded(
                            err.detail.clone().unwrap_or_else(|| err.message.clone()),
                        )
                    } else {
                        ClusterConnectionState::Error(err.message.clone())
                    };
                    self.set_state_if_epoch_current(cluster_id, epoch, state);
                }
                return Err(err);
            }

            if attempt_cancel.is_cancelled() {
                return Err(AppError::cancelled());
            }

            let hook = self.ssh_hook.read().ok().and_then(|g| g.clone());
            let tls_override = self
                .tls_overrides
                .get(cluster_id)
                .map(|r| r.value().clone());
            let (mut kube_cfg, resolved_net) = tokio::select! {
                biased;
                () = attempt_cancel.cancelled() => return Err(AppError::cancelled()),
                res = build_kube_config_with_options(
                    &ctx,
                    network_profile,
                    proxy_secret,
                    hook.as_ref(),
                    tls_override.as_ref(),
                ) => res?,
            };

            let mut ssh_handle = None;
            if let Some(net) = resolved_net
                && !net.bypassed_by_no_proxy
                && let Some(spec) = net.ssh_tunnel_spec
            {
                if attempt_cancel.is_cancelled() {
                    return Err(AppError::cancelled());
                }
                let (proxy_uri, handle) = match hook.as_ref() {
                    Some(h) => h.open_tunnel(&spec)?,
                    None => {
                        let uri = spec.socks_uri()?;
                        let handle = spec.spawn_with_login_path().await?;
                        (uri, Some(handle))
                    }
                };
                if let Some(ref h) = handle
                    && let Err(err) = h
                        .wait_until_ready(DEFAULT_SSH_TUNNEL_READY_TIMEOUT, attempt_cancel.clone())
                        .await
                {
                    if let Some(h_owned) = handle {
                        h_owned.stop().await;
                    }
                    if err.kind != ErrorKind::Cancelled {
                        self.set_state_if_epoch_current(
                            cluster_id,
                            epoch,
                            ClusterConnectionState::Error(err.message.clone()),
                        );
                    }
                    return Err(err);
                }
                kube_cfg.proxy_url = Some(proxy_uri);
                ssh_handle = handle;
            }

            self.connect_with_kube_config_and_tunnel(
                cluster_id.clone(),
                kube_cfg,
                ssh_handle,
                epoch,
                attempt_cancel,
            )
            .await
        }
        .await;

        self.clear_connect_cancel_if_epoch(cluster_id, epoch);
        res
    }

    /// Connects a cataloged cluster (preserving the Phase 2 `ClusterPool::connect` signature).
    pub async fn connect(&self, cluster_id: &ClusterId) -> Result<(), AppError> {
        let _ = self.connect_with_profile(cluster_id, None, None).await?;
        Ok(())
    }

    /// Disconnects a cluster, advancing its connect epoch and cancelling any in-flight connect
    /// attempt, all active watches, port-forwards, and cleanly terminating any managed SSH bastion
    /// tunnel process.
    pub async fn disconnect(&self, cluster_id: &ClusterId) -> Result<(), AppError> {
        let disconnect_epoch = {
            let mut entry = self.connect_epochs.entry(cluster_id.clone()).or_insert(0);
            *entry = entry.wrapping_add(1).max(1);
            *entry
        };
        if let Some((_, (_, cancel))) = self.connect_cancels.remove(cluster_id) {
            cancel.cancel();
        }
        if let Some((_, session)) = self.sessions.remove(cluster_id) {
            session.clear_impersonation();
            session.shutdown_async().await;
        }
        self.set_state_if_epoch_current(
            cluster_id,
            disconnect_epoch,
            ClusterConnectionState::Disconnected,
        );
        Ok(())
    }

    /// Applies ephemeral RBAC impersonation (`P0-1`) onto a connected cluster session.
    pub fn set_session_impersonation(
        &self,
        cluster_id: &ClusterId,
        spec: ImpersonationSpec,
    ) -> Result<(), AppError> {
        let session = self.session(cluster_id)?;
        session.apply_impersonation(spec)
    }

    /// Clears active RBAC impersonation on a connected cluster session (idempotent when disconnected).
    pub fn clear_session_impersonation(&self, cluster_id: &ClusterId) -> Result<(), AppError> {
        if let Some(session) = self.sessions.get(cluster_id) {
            session.value().clear_impersonation();
        }
        Ok(())
    }

    /// Returns the active [`ImpersonationSpec`] for `cluster_id`, if connected and impersonating.
    #[must_use]
    pub fn active_impersonation(&self, cluster_id: &ClusterId) -> Option<ImpersonationSpec> {
        self.sessions
            .get(cluster_id)
            .and_then(|s| s.value().active_impersonation())
    }

    /// Returns the effective [`kube::Client`] for `cluster_id` (impersonated if active, else base).
    pub fn effective_client(&self, cluster_id: &ClusterId) -> Result<Client, AppError> {
        let session = self.session(cluster_id)?;
        Ok(session.effective_client())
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
    /// When `LIST /api/v1/namespaces` returns `403 Forbidden`, falls back to the session's
    /// known fallback namespaces (kubeconfig context's `default_namespace` + configured namespaces).
    pub async fn list_namespaces(&self, cluster_id: &ClusterId) -> Result<Vec<String>, AppError> {
        let session = self.session(cluster_id)?;
        session.rate_limiter.acquire().await;
        let client = session.effective_client();
        let api: Api<Namespace> = Api::all(client);
        match api.list(&ListParams::default().match_any()).await {
            Ok(list) => {
                let mut names: Vec<String> = list
                    .items
                    .into_iter()
                    .filter_map(|ns| ns.metadata.name)
                    .collect();
                names.sort();
                Ok(names)
            }
            Err(err) => {
                let mapped = map_kube_error("list namespaces", &err);
                if mapped.kind == ErrorKind::Forbidden {
                    let fallback = session.fallback_namespaces();
                    tracing::warn!(
                        cluster = %cluster_id,
                        fallback_namespaces = ?fallback,
                        "LIST /api/v1/namespaces returned 403 Forbidden; using fallback namespaces"
                    );
                    return Ok(fallback);
                }
                Err(mapped)
            }
        }
    }

    /// Probes control-plane health (`/version`, `/livez`, `/readyz`, `kube-system` components).
    pub async fn probe_control_plane(
        &self,
        cluster_id: &ClusterId,
    ) -> Result<ControlPlaneHealth, AppError> {
        let session = self.session(cluster_id)?;
        session.rate_limiter.acquire().await;
        let client = session.effective_client();
        session
            .control_plane_prober
            .probe(&client, &session.server_url)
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
        let client = session.effective_client();
        session.rbac.evaluate_effective(&client, namespace).await
    }

    /// Fetches a Kubernetes object as YAML (optionally stripping `managedFields`) + raw JSON.
    pub async fn fetch_resource_yaml(
        &self,
        key: &ObjectKey,
        strip_managed_fields: bool,
    ) -> Result<(String, serde_json::Value), AppError> {
        let session = self.session(&key.cluster_id)?;
        session.rate_limiter.acquire().await;
        let client = session.effective_client();
        fetch_resource_yaml(&client, &session.discovery, key, strip_managed_fields).await
    }

    /// Polls `metrics.k8s.io/v1beta1` metrics (`NodeMetrics` + `PodMetrics`).
    pub async fn poll_metrics(
        &self,
        cluster_id: &ClusterId,
        namespace: Option<&str>,
    ) -> Result<Vec<MetricsSeries>, AppError> {
        let session = self.session(cluster_id)?;
        session.rate_limiter.acquire().await;
        let client = session.effective_client();
        session
            .metrics
            .poll_metrics_server(&client, namespace)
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
        let client = session.effective_client();
        session
            .metrics
            .discover_prometheus_service(&client, cfg.as_ref())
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
        let client = session.effective_client();
        session
            .metrics
            .query_prometheus_instant(&client, service, promql, unit)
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
        let client = session.effective_client();
        session
            .metrics
            .query_prometheus_range(
                &client, service, promql, start_secs, end_secs, step_secs, unit,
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
        let client = session.effective_client();
        let service = session
            .metrics
            .discover_prometheus_service(&client, cfg.as_ref())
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
                    .query_prometheus_instant(&client, &service, &spec.query, unit)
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
                        &client,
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
        let client = session.effective_client();
        let Some(service) = session
            .metrics
            .discover_prometheus_service(&client, cfg.as_ref())
            .await?
        else {
            return Ok(Vec::new());
        };
        session
            .metrics
            .list_prometheus_alerts(&client, &service)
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
        let client = session.effective_client();
        session
            .metrics
            .fetch_kubelet_node_stats(&client, cluster_id, node_name)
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
        let client = session.effective_client();
        session
            .openapi
            .fetch_schema(&client, cluster_id, api_version, kind)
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
            let client = session.effective_client();
            let partial =
                sweep_all_resources(&client, &cid, &session.discovery, filter, remaining).await?;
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
        let linked_cancel = link_cancellation_detached(&session.cancel, cancel);
        let exit_token = linked_cancel.clone();
        let _bound = session
            .port_forwards
            .start_with_exit_token(
                session.effective_client(),
                spec,
                updates,
                linked_cancel,
                Some(exit_token),
            )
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
            let client = session.effective_client();
            return session.discovery.refresh(&client).await;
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
        self.watch_resource_kind_in_namespaces(cluster_id, kind, namespace, Vec::new(), tx, cancel)
    }

    /// Starts a lazy reflector-backed watch scoped to one or more explicit namespaces.
    pub fn watch_resource_kind_in_namespaces(
        &self,
        cluster_id: &ClusterId,
        kind: ResourceKindRef,
        namespace: Option<String>,
        namespaces: Vec<String>,
        tx: mpsc::Sender<Result<WatchBatch, AppError>>,
        cancel: CancellationToken,
    ) -> Result<WatchKey, AppError> {
        let session = self.session(cluster_id)?;
        let linked = link_cancellation_detached(&session.cancel, cancel);
        let exit_token = linked.clone();
        Ok(session.watches.start_watch_namespaces_with_exit_token(
            session.effective_client(),
            &session.discovery,
            kind,
            namespace,
            namespaces,
            tx,
            linked,
            Some(exit_token),
        ))
    }

    /// Stops any active watch for `(cluster_id, kind)`.
    ///
    /// Idempotent when `cluster_id` is disconnected or never connected so switching away from
    /// an unconnected/failed cluster never emits spurious `cluster is not connected` errors.
    pub fn unwatch_resource_kind(
        &self,
        cluster_id: &ClusterId,
        kind: &ResourceKindRef,
        namespace: Option<&str>,
    ) -> Result<(), AppError> {
        if let Some(entry) = self.sessions.get(cluster_id) {
            entry.value().watches.stop_watch(kind, namespace);
        }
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
        let client = session.effective_client();
        apply_yaml(&client, &session.discovery, yaml, dry_run, force_conflicts).await
    }

    /// Patches a single Kubernetes object via RFC 7396 JSON Merge Patch (`kube::api::Patch::Merge`),
    /// ideal for GitOps annotation/spec updates (Argo CD refresh/sync, Flux reconcile/suspend,
    /// `F-12.3`, `F-12.4`) without Server-Side Apply field-ownership conflicts.
    pub async fn merge_patch_object(
        &self,
        key: &ObjectKey,
        patch_json: serde_json::Value,
        dry_run: bool,
    ) -> Result<serde_json::Value, AppError> {
        let session = self.session(&key.cluster_id)?;
        session.rate_limiter.acquire().await;
        let (ar, _) = session.discovery.api_resource_for(&key.kind);
        let client = session.effective_client();
        let api: Api<DynamicObject> = if key.kind.namespaced {
            let ns = key
                .namespace
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| client.default_namespace());
            Api::namespaced_with(client.clone(), ns, &ar)
        } else {
            Api::all_with(client.clone(), &ar)
        };
        let mut pp = PatchParams::default();
        if dry_run {
            pp = pp.dry_run();
        }
        let patched = api
            .patch(&key.name, &pp, &Patch::Merge(&patch_json))
            .await
            .map_err(|err| {
                map_kube_error(&format!("merge patch {}", key.display_qualified()), &err)
            })?;
        Ok(serde_json::to_value(&patched)?)
    }

    /// Patches a Kubernetes object's `/status` subresource via RFC 7396 JSON Merge Patch
    /// (`kube::Api::patch_status` with `Patch::Merge`).
    pub async fn merge_patch_status(
        &self,
        key: &ObjectKey,
        patch: serde_json::Value,
    ) -> Result<(), AppError> {
        let session = self.session(&key.cluster_id)?;
        session.rate_limiter.acquire().await;
        let (ar, _) = session.discovery.api_resource_for(&key.kind);
        let client = session.effective_client();
        let api: Api<DynamicObject> = if key.kind.namespaced {
            let ns = key
                .namespace
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| client.default_namespace());
            Api::namespaced_with(client.clone(), ns, &ar)
        } else {
            Api::all_with(client.clone(), &ar)
        };
        let pp = PatchParams::default();
        api.patch_status(&key.name, &pp, &Patch::Merge(&patch))
            .await
            .map_err(|err| {
                map_kube_error(
                    &format!("merge patch status {}", key.display_qualified()),
                    &err,
                )
            })?;
        Ok(())
    }

    /// Scales a workload via its `/scale` subresource.
    pub async fn scale_workload(&self, key: &ObjectKey, replicas: i32) -> Result<i32, AppError> {
        let session = self.session(&key.cluster_id)?;
        session.rate_limiter.acquire().await;
        let client = session.effective_client();
        scale_workload(&client, &session.discovery, key, replicas).await
    }

    /// Triggers a rolling restart on a Deployment, StatefulSet, or DaemonSet.
    pub async fn rollout_restart(&self, key: &ObjectKey) -> Result<String, AppError> {
        let session = self.session(&key.cluster_id)?;
        session.rate_limiter.acquire().await;
        let client = session.effective_client();
        rollout_restart(&client, &session.discovery, key).await
    }

    /// Pauses rollout progression on a Deployment.
    pub async fn rollout_pause(&self, key: &ObjectKey) -> Result<(), AppError> {
        let session = self.session(&key.cluster_id)?;
        session.rate_limiter.acquire().await;
        let client = session.effective_client();
        rollout_pause(&client, &session.discovery, key).await
    }

    /// Resumes a paused Deployment rollout.
    pub async fn rollout_resume(&self, key: &ObjectKey) -> Result<(), AppError> {
        let session = self.session(&key.cluster_id)?;
        session.rate_limiter.acquire().await;
        let client = session.effective_client();
        rollout_resume(&client, &session.discovery, key).await
    }

    /// Rolls a Deployment back to `to_revision` (or the previous ReplicaSet revision when `None`).
    pub async fn rollout_rollback(
        &self,
        key: &ObjectKey,
        to_revision: Option<u32>,
    ) -> Result<u32, AppError> {
        let session = self.session(&key.cluster_id)?;
        session.rate_limiter.acquire().await;
        let client = session.effective_client();
        rollout_rollback(&client, &session.discovery, key, to_revision).await
    }

    /// Triggers a manual `Job` from a `CronJob`'s `spec.jobTemplate`.
    pub async fn trigger_cronjob(&self, key: &ObjectKey) -> Result<String, AppError> {
        let session = self.session(&key.cluster_id)?;
        session.rate_limiter.acquire().await;
        let client = session.effective_client();
        trigger_cronjob(&client, &session.discovery, key).await
    }

    /// Suspends or resumes a `Job` or `CronJob`.
    pub async fn suspend_job_or_cronjob(
        &self,
        key: &ObjectKey,
        suspend: bool,
    ) -> Result<bool, AppError> {
        let session = self.session(&key.cluster_id)?;
        session.rate_limiter.acquire().await;
        let client = session.effective_client();
        suspend_job_or_cronjob(&client, &session.discovery, key, suspend).await
    }

    /// Evicts a single Pod via `policy/v1` Eviction (respecting PDB HTTP 429).
    pub async fn evict_pod(
        &self,
        key: &ObjectKey,
        grace_period_seconds: Option<i64>,
    ) -> Result<(), AppError> {
        let session = self.session(&key.cluster_id)?;
        session.rate_limiter.acquire().await;
        let client = session.effective_client();
        evict_pod(&client, key, grace_period_seconds).await
    }

    /// Resizes a PVC after verifying its `StorageClass.allowVolumeExpansion == true`.
    pub async fn resize_pvc(&self, key: &ObjectKey, new_size: &str) -> Result<String, AppError> {
        let session = self.session(&key.cluster_id)?;
        session.rate_limiter.acquire().await;
        let client = session.effective_client();
        resize_pvc(&client, &session.discovery, key, new_size).await
    }

    /// Sets an `IngressClass` as the cluster default (clearing previous defaults).
    pub async fn set_default_ingress_class(&self, key: &ObjectKey) -> Result<(), AppError> {
        let session = self.session(&key.cluster_id)?;
        session.rate_limiter.acquire().await;
        let client = session.effective_client();
        set_default_ingress_class(&client, &session.discovery, key).await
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
        let client = session.effective_client();
        patch_node_taints_labels(&client, &session.discovery, node_name, patch).await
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
        let client = session.effective_client();
        export_service_account_kubeconfig(
            &client,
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
        let client = session.effective_client();
        list_container_files(&client, key, container, path).await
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
        let client = session.effective_client();
        read_container_file(&client, key, container, path, max_bytes).await
    }

    /// Cordons a Node.
    pub async fn cordon_node(
        &self,
        cluster_id: &ClusterId,
        node_name: &str,
    ) -> Result<(), AppError> {
        let session = self.session(cluster_id)?;
        session.rate_limiter.acquire().await;
        let client = session.effective_client();
        cordon_node(&client, &session.discovery, node_name).await
    }

    /// Uncordons a Node.
    pub async fn uncordon_node(
        &self,
        cluster_id: &ClusterId,
        node_name: &str,
    ) -> Result<(), AppError> {
        let session = self.session(cluster_id)?;
        session.rate_limiter.acquire().await;
        let client = session.effective_client();
        uncordon_node(&client, &session.discovery, node_name).await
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
        let client = session.effective_client();
        drain_node(&client, &session.discovery, node_name, options).await
    }

    /// Deletes a resource (with optional `force` setting `gracePeriodSeconds=0`).
    pub async fn delete_resource(&self, key: &ObjectKey, force: bool) -> Result<(), AppError> {
        let session = self.session(&key.cluster_id)?;
        session.rate_limiter.acquire().await;
        let client = session.effective_client();
        delete_resource(&client, &session.discovery, key, force).await
    }

    /// Strips `metadata.finalizers` to unblock a stuck terminating resource.
    pub async fn force_finalize(&self, key: &ObjectKey) -> Result<(), AppError> {
        let session = self.session(&key.cluster_id)?;
        session.rate_limiter.acquire().await;
        let client = session.effective_client();
        force_finalize(&client, &session.discovery, key).await
    }

    /// Decodes a Secret's `.data` map into binary-safe [`DecodedSecretEntry`] records preserving
    /// raw Base64 bytes alongside optional UTF-8 text (`BUG-P1-01`).
    pub async fn reveal_secret_entries(
        &self,
        key: &ObjectKey,
    ) -> Result<Vec<DecodedSecretEntry>, AppError> {
        let session = self.session(&key.cluster_id)?;
        session.rate_limiter.acquire().await;
        let client = session.effective_client();
        reveal_secret_entries(&client, &session.discovery, key).await
    }

    /// Decodes a Secret's `.data` map from Base64 into UTF-8 values.
    pub async fn reveal_secret(
        &self,
        key: &ObjectKey,
    ) -> Result<BTreeMap<String, String>, AppError> {
        let session = self.session(&key.cluster_id)?;
        session.rate_limiter.acquire().await;
        let client = session.effective_client();
        reveal_secret(&client, &session.discovery, key).await
    }

    /// Patches a Secret's `.data` keys in place using validated raw Base64 payloads (binary-safe,
    /// without forcing UTF-8 conversion) and removing listed keys (`BUG-P1-01`).
    pub async fn patch_secret_data_raw(
        &self,
        key: &ObjectKey,
        updates_base64: &BTreeMap<String, String>,
        removals: &[String],
    ) -> Result<Vec<DecodedSecretEntry>, AppError> {
        let session = self.session(&key.cluster_id)?;
        session.rate_limiter.acquire().await;
        let client = session.effective_client();
        patch_secret_data_raw(&client, &session.discovery, key, updates_base64, removals).await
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
        let client = session.effective_client();
        patch_secret_data(&client, &session.discovery, key, updates, remove_keys).await
    }

    /// Executes an authenticated HTTP `GET` against a Kubernetes API Server service proxy path
    /// (e.g. `/api/v1/namespaces/opencost/services/opencost:9003/proxy/...`) through the cluster's
    /// `kube::Client`, inheriting its custom CA, mTLS client certs, exec-plugin auth, and
    /// `NetworkProfile` proxy transport (`BUG-15`).
    pub async fn proxy_http_get(
        &self,
        cluster_id: &ClusterId,
        proxy_path: &str,
    ) -> Result<String, AppError> {
        let validated = validate_service_proxy_path(proxy_path)?;
        let session = self.session(cluster_id)?;
        session.rate_limiter.acquire().await;
        let req = http::Request::builder()
            .method("GET")
            .uri(validated)
            .header(http::header::ACCEPT, "application/json")
            .body(Vec::new())
            .map_err(|err| {
                AppError::validation(format!("invalid Kubernetes proxy request URI: {err}"))
            })?;
        let reader = session
            .effective_client()
            .request_stream(req)
            .await
            .map_err(|err| map_kube_error(&format!("proxy GET {validated}"), &err))?;
        const MAX_PROXY_HTTP_GET_BYTES: usize = 16 * 1024 * 1024;
        let bytes = read_stream_bounded(
            reader,
            MAX_PROXY_HTTP_GET_BYTES,
            &format!("proxy GET {validated} read failed"),
        )
        .await?;
        String::from_utf8(bytes).map_err(|err| {
            AppError::new(
                ErrorKind::Network,
                format!("proxy GET {validated}: invalid UTF-8 response: {err}"),
            )
        })
    }

    /// Streams single- or multi-pod logs matching `spec` onto `tx`.
    pub async fn stream_logs(
        &self,
        spec: LogStreamSpec,
        tx: mpsc::Sender<LogChunk>,
        cancel: CancellationToken,
    ) -> Result<(), AppError> {
        let session = self.session(&spec.cluster_id)?;
        let (linked, _cancel_guard) = link_cancellation(&session.cancel, cancel);
        stream_logs(
            session.effective_client(),
            &session.discovery,
            spec,
            tx,
            linked,
        )
        .await
    }

    /// Opens an interactive or non-interactive WebSocket `exec` session inside a Pod container.
    pub async fn exec_pod(
        &self,
        cluster_id: &ClusterId,
        options: &PodExecOptions,
    ) -> Result<PodExecSession, AppError> {
        let session = self.session(cluster_id)?;
        let client = session.effective_client();
        exec_pod(&client, options).await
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
        let client = session.effective_client();
        attach_pod(&client, namespace, pod, container, tty).await
    }

    /// Spawns a Clustivo-labeled ephemeral Node Debug Pod.
    pub async fn create_node_debug_pod(
        &self,
        cluster_id: &ClusterId,
        spec: &NodeDebugPodSpec,
    ) -> Result<(String, String), AppError> {
        let session = self.session(cluster_id)?;
        let client = session.effective_client();
        create_node_debug_pod(&client, spec).await
    }

    /// Waits with bounded polling and cooperative cancellation until `namespace/pod_name` reaches
    /// `status.phase == "Running"`, failing fast on `ImagePullBackOff`/`CrashLoopBackOff` (`F-08.4`).
    pub async fn wait_for_pod_running(
        &self,
        cluster_id: &ClusterId,
        namespace: &str,
        pod_name: &str,
        cancel: CancellationToken,
        timeout: Duration,
    ) -> Result<(), AppError> {
        let session = self.session(cluster_id)?;
        let (linked, _guard) = link_cancellation(&session.cancel, cancel);
        let client = session.effective_client();
        wait_for_pod_running(&client, namespace, pod_name, linked, timeout).await
    }

    /// Cleans up a previously spawned Node Debug Pod.
    pub async fn delete_node_debug_pod(
        &self,
        cluster_id: &ClusterId,
        namespace: &str,
        pod_name: &str,
    ) -> Result<(), AppError> {
        let session = self.session(cluster_id)?;
        let client = session.effective_client();
        delete_node_debug_pod(&client, namespace, pod_name).await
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
        let client = session.effective_client();
        attach_ephemeral_container(
            &client,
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
        let client = session.effective_client();
        fetch_admission_webhooks(&client).await
    }

    /// Probes CRD scopes, critical namespace labels, and live namespaced CRD object counts for
    /// admission webhook auditing (`F-05.8`). Never fails on RBAC `403`/`404`; returns a default
    /// context with `critical_namespaces` set if the cluster session is unavailable.
    pub async fn probe_webhook_audit_context(
        &self,
        cluster_id: &ClusterId,
        webhook_configs: &[serde_json::Value],
        critical_namespaces: &[String],
    ) -> WebhookAuditContext {
        let Ok(session) = self.session(cluster_id) else {
            return WebhookAuditContext {
                critical_namespaces: normalize_critical_namespaces(critical_namespaces),
                ..WebhookAuditContext::default()
            };
        };
        session.rate_limiter.acquire().await;
        let client = session.effective_client();
        probe_webhook_audit_context(
            &client,
            &session.discovery,
            webhook_configs,
            critical_namespaces,
        )
        .await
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
        self.query_dcgm_gpu_utilization_with_service(cluster_id, None, node, namespace, pod)
            .await
    }

    /// Queries NVIDIA `dcgm-exporter` GPU utilization and framebuffer memory metrics using an
    /// optional pre-discovered in-cluster [`DiscoveredPrometheusService`] to avoid a duplicate
    /// Prometheus service discovery lookup (`F-04.4`).
    pub async fn query_dcgm_gpu_utilization_with_service(
        &self,
        cluster_id: &ClusterId,
        service: Option<&DiscoveredPrometheusService>,
        node: Option<&str>,
        namespace: Option<&str>,
        pod: Option<&str>,
    ) -> Result<DcgmGpuMetrics, AppError> {
        let session = self.session(cluster_id)?;
        session.rate_limiter.acquire().await;
        if let Some(ext) = session.external_prometheus() {
            return ext.query_dcgm_gpu_utilization(node, namespace, pod).await;
        }
        let client = session.effective_client();
        let discovered_owned;
        let svc = match service {
            Some(s) => s,
            None => {
                let cfg = session.prometheus_config();
                let Some(found) = session
                    .metrics
                    .discover_prometheus_service(&client, cfg.as_ref())
                    .await?
                else {
                    return Ok(DcgmGpuMetrics::default());
                };
                discovered_owned = found;
                &discovered_owned
            }
        };
        session
            .metrics
            .query_dcgm_gpu_utilization(&client, svc, node, namespace, pod)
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
        let client = session.effective_client();
        let Some(svc) = session
            .metrics
            .discover_prometheus_service(&client, cfg.as_ref())
            .await?
        else {
            return Ok(Vec::new());
        };
        session
            .metrics
            .query_hubble_istio_edges(&client, &svc, namespace)
            .await
    }
}

async fn collect_body_bounded(
    body: kube::client::Body,
    max_bytes: usize,
    err_context: &str,
) -> Result<Vec<u8>, AppError> {
    use futures_util::StreamExt;
    use http_body_util::BodyExt;
    let mut stream = body.into_data_stream();
    let mut out = Vec::new();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res
            .map_err(|e| AppError::new(ErrorKind::Network, format!("{err_context}: {e}")))?;
        if chunk.is_empty() {
            continue;
        }
        let next_len = out.len().saturating_add(chunk.len());
        if next_len > max_bytes {
            return Err(AppError::new(
                ErrorKind::Network,
                format!("{err_context}: response exceeds maximum size ({max_bytes} bytes)"),
            ));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

async fn read_stream_bounded<R>(
    mut reader: R,
    max_bytes: usize,
    err_context: &str,
) -> Result<Vec<u8>, AppError>
where
    R: futures_util::AsyncRead + Unpin,
{
    use futures_util::AsyncReadExt;
    let mut out = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let remaining = max_bytes.saturating_sub(out.len());
        // Read up to `remaining + 1` bytes so exact `max_bytes` succeeds while overflow errors.
        let to_read = buf.len().min(remaining.saturating_add(1));
        let n = reader
            .read(&mut buf[..to_read])
            .await
            .map_err(|e| AppError::new(ErrorKind::Network, format!("{err_context}: {e}")))?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_bytes {
            return Err(AppError::new(
                ErrorKind::Network,
                format!("{err_context}: response exceeds maximum size ({max_bytes} bytes)"),
            ));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

fn validate_service_proxy_path(proxy_path: &str) -> Result<&str, AppError> {
    if !proxy_path.starts_with("/api/v1/namespaces/") {
        return Err(AppError::validation(
            "proxy_path must start with `/api/v1/namespaces/`",
        ));
    }
    if proxy_path.starts_with("//")
        || proxy_path.contains("://")
        || proxy_path.contains('\\')
        || proxy_path
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f)
    {
        return Err(AppError::validation(
            "proxy_path must not contain whitespace, control characters, backslashes, or scheme injection",
        ));
    }
    let path_only = proxy_path.split('?').next().unwrap_or(proxy_path);
    if path_only.contains('#') {
        return Err(AppError::validation(
            "proxy_path must not contain `#` fragments",
        ));
    }
    let lower = path_only.to_ascii_lowercase();
    if path_only.contains("..")
        || lower.contains("%2e%2e")
        || lower.contains("..%2f")
        || lower.contains("%2f..")
    {
        return Err(AppError::validation(
            "proxy_path must not contain `..` path traversal",
        ));
    }
    Ok(proxy_path)
}

fn normalize_and_validate_impersonation(
    spec: &ImpersonationSpec,
) -> Result<ImpersonationSpec, AppError> {
    const MAX_GROUPS: usize = 16;
    const MAX_EXTRA_KEYS: usize = 16;

    let has_ctrl = |s: &str| s.chars().any(char::is_control);

    let user = spec.user.trim();
    if user.is_empty() {
        return Err(AppError::validation("impersonation user must not be empty"));
    }
    if has_ctrl(user) {
        return Err(AppError::validation(
            "impersonation user must not contain control characters",
        ));
    }

    let uid = match spec.uid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(u) if has_ctrl(u) => {
            return Err(AppError::validation(
                "impersonation uid must not contain control characters",
            ));
        }
        Some(u) => Some(u.to_owned()),
        None => None,
    };

    if spec.groups.len() > MAX_GROUPS {
        return Err(AppError::validation(format!(
            "impersonation supports at most {MAX_GROUPS} groups (got {})",
            spec.groups.len()
        )));
    }
    let mut groups = Vec::with_capacity(spec.groups.len());
    for g in &spec.groups {
        let trimmed = g.trim();
        if trimmed.is_empty() {
            continue;
        }
        if has_ctrl(trimmed) {
            return Err(AppError::validation(
                "impersonation group must not contain control characters",
            ));
        }
        groups.push(trimmed.to_owned());
    }

    if spec.extra.len() > MAX_EXTRA_KEYS {
        return Err(AppError::validation(format!(
            "impersonation supports at most {MAX_EXTRA_KEYS} extra header keys (got {})",
            spec.extra.len()
        )));
    }
    let mut extra = BTreeMap::new();
    for (k, values) in &spec.extra {
        let key = k.trim();
        if key.is_empty() {
            return Err(AppError::validation(
                "impersonation extra key must not be empty",
            ));
        }
        if has_ctrl(key) {
            return Err(AppError::validation(
                "impersonation extra key must not contain control characters",
            ));
        }
        let mut norm_vals = Vec::with_capacity(values.len());
        for v in values {
            if has_ctrl(v) {
                return Err(AppError::validation(
                    "impersonation extra value must not contain control characters",
                ));
            }
            norm_vals.push(v.clone());
        }
        if !norm_vals.is_empty() {
            extra.insert(key.to_owned(), norm_vals);
        }
    }

    Ok(ImpersonationSpec {
        user: user.to_owned(),
        groups,
        uid,
        extra,
        allow_mutations: spec.allow_mutations,
    })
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn set_cluster_ca_bundle_path_preserves_concurrent_tls_override_flags() {
        let pool = Arc::new(ClusterPool::new());
        let cid = ClusterId::from("tls-atomic-cluster");
        pool.set_cluster_tls_override(
            &cid,
            Some(TlsOverrideOptions {
                merge_with_existing_roots: true,
                insecure_skip_tls_verify: Some(true),
                ..TlsOverrideOptions::default()
            }),
        );

        let mut tasks = tokio::task::JoinSet::new();
        for idx in 0..32 {
            let p = Arc::clone(&pool);
            let c = cid.clone();
            tasks.spawn(async move {
                p.set_cluster_ca_bundle_path(
                    &c,
                    Some(PathBuf::from(format!("/etc/certs/ca-{idx}.pem"))),
                );
            });
        }
        while tasks.join_next().await.is_some() {}

        let final_opts = pool.cluster_tls_override(&cid).expect("override present");
        assert!(final_opts.merge_with_existing_roots);
        assert_eq!(final_opts.insecure_skip_tls_verify, Some(true));
        assert!(final_opts.ca_bundle_path.is_some());
    }

    #[tokio::test]
    async fn proxy_http_get_validates_paths_and_forwards_authenticated_kube_client_requests() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        ensure_rustls_provider();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let expected_path = "/api/v1/namespaces/opencost/services/opencost:9003/proxy/allocation/compute?window=24h&aggregate=namespace";
        let expected_body = r#"{"code":200,"data":[{"default":{"totalCost":12.5}}]}"#;

        let server_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                let n = stream.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let req_text = String::from_utf8_lossy(&buf);
            let first_line = req_text.lines().next().unwrap_or_default();
            assert!(
                first_line.starts_with(&format!("GET {expected_path} HTTP/")),
                "unexpected request line: {first_line}"
            );
            assert!(
                req_text
                    .lines()
                    .any(|l| l.eq_ignore_ascii_case("authorization: bearer proxy-test-token")),
                "expected kube::Client bearer token header in proxied request: {req_text}"
            );

            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{expected_body}",
                expected_body.len()
            );
            stream.write_all(resp.as_bytes()).await.unwrap();
        });

        let mut cfg = kube::Config::new(format!("http://{addr}").parse().unwrap());
        cfg.auth_info.token = Some("proxy-test-token".to_owned().into());
        let client = Client::try_from(cfg).unwrap();

        let pool = ClusterPool::new();
        let cid = ClusterId::from("opencost-proxy-test");
        pool.sessions.insert(
            cid.clone(),
            Arc::new(ClusterSession::new(
                cid.clone(),
                format!("http://{addr}"),
                client,
            )),
        );

        // Invalid / unsafe proxy paths must be rejected before issuing any HTTP request.
        for bad_path in [
            "/api/v1/secrets",
            "https://evil.example/api/v1/namespaces/opencost/services/s:9003/proxy/x",
            "/api/v1/namespaces/opencost/services/../../secrets",
            "/api/v1/namespaces/opencost/services/%2e%2e/secrets",
            "/api/v1/namespaces/opencost/services/opencost:9003/proxy/a b",
            "/api/v1/namespaces/opencost/services/opencost:9003/proxy/a\r\nInjected: 1",
            "/api/v1/namespaces/opencost/services/opencost:9003/proxy/http://169.254.169.254/",
            "/api/v1/namespaces/opencost/services/opencost:9003/proxy/foo\\bar",
        ] {
            let err = pool.proxy_http_get(&cid, bad_path).await.unwrap_err();
            assert_eq!(
                err.kind,
                ErrorKind::Validation,
                "expected Validation error for bad proxy path `{bad_path}`"
            );
        }

        // Valid service proxy path succeeds through authenticated kube::Client.
        let body = pool.proxy_http_get(&cid, expected_path).await.unwrap();
        assert_eq!(body, expected_body);

        server_task.await.unwrap();
    }

    #[test]
    fn unwatch_resource_kind_is_idempotent_when_cluster_not_connected() {
        let pool = ClusterPool::new();
        let cid = ClusterId::from("never-connected-cluster");
        pool.unwatch_resource_kind(&cid, &ResourceKindRef::pod(), None)
            .expect("unwatch on unconnected cluster must be a no-op, not a network error");
        pool.unwatch_resource_kind(&cid, &ResourceKindRef::deployment(), Some("default"))
            .expect("namespaced unwatch on unconnected cluster must also succeed cleanly");
    }

    #[tokio::test]
    async fn collect_body_bounded_and_read_stream_bounded_error_on_overflow() {
        let exact = kube::client::Body::from(vec![b'a'; 16]);
        let ok_bytes = collect_body_bounded(exact, 16, "test body")
            .await
            .expect("exact cap must succeed");
        assert_eq!(ok_bytes.len(), 16);

        let too_big = kube::client::Body::from(vec![b'b'; 17]);
        let err = collect_body_bounded(too_big, 16, "test body")
            .await
            .expect_err("body exceeding cap must return error instead of truncating");
        assert_eq!(err.kind, ErrorKind::Network);
        assert!(err.message.contains("exceeds maximum size"));

        let reader_ok = futures_util::io::Cursor::new(vec![b'c'; 16]);
        assert_eq!(
            read_stream_bounded(reader_ok, 16, "test stream")
                .await
                .unwrap()
                .len(),
            16
        );
        let reader_big = futures_util::io::Cursor::new(vec![b'd'; 17]);
        let err_s = read_stream_bounded(reader_big, 16, "test stream")
            .await
            .expect_err("stream exceeding cap must return error");
        assert_eq!(err_s.kind, ErrorKind::Network);
        assert!(err_s.message.contains("exceeds maximum size"));
    }

    #[test]
    fn validate_readonly_http_path_rejects_fragments() {
        assert!(validate_readonly_http_path("/api/v1/pods?limit=10").is_ok());
        assert!(validate_readonly_http_path("/api/v1/secrets#frag").is_err());
        assert!(validate_readonly_http_path("/api/v1/secrets%23frag").is_err());
        assert!(validate_readonly_http_path("/api/v1/pods#frag").is_err());
    }

    #[test]
    fn prune_removed_catalog_entries_keeps_active_and_connected_clusters() {
        let pool = ClusterPool::new();
        let keep_id = ClusterId::from("keep");
        let stale_id = ClusterId::from("stale");
        let connected_id = ClusterId::from("connected");

        for cid in [&keep_id, &stale_id, &connected_id] {
            pool.states
                .insert(cid.clone(), ClusterConnectionState::Disconnected);
            pool.connect_epochs.insert(cid.clone(), 1);
            pool.tls_overrides
                .insert(cid.clone(), TlsOverrideOptions::default());
            pool.cluster_rate_limits
                .insert(cid.clone(), (Some(10.0), Some(20)));
        }

        // Simulate an in-flight connect on `connected_id` so it must be retained even if absent
        // from `active_ids`.
        pool.connect_cancels
            .insert(connected_id.clone(), (1, CancellationToken::new()));

        let mut active = std::collections::HashSet::new();
        active.insert(keep_id.clone());
        pool.prune_removed_catalog_entries(&active);

        assert!(pool.states.contains_key(&keep_id));
        assert!(pool.connect_epochs.contains_key(&keep_id));
        assert!(pool.tls_overrides.contains_key(&keep_id));
        assert!(pool.cluster_rate_limits.contains_key(&keep_id));

        assert!(pool.states.contains_key(&connected_id));
        assert!(pool.connect_epochs.contains_key(&connected_id));

        assert!(!pool.states.contains_key(&stale_id));
        assert!(!pool.connect_epochs.contains_key(&stale_id));
        assert!(!pool.tls_overrides.contains_key(&stale_id));
        assert!(!pool.cluster_rate_limits.contains_key(&stale_id));
    }

    #[tokio::test]
    async fn disconnect_does_not_overwrite_newer_epoch_state() {
        let pool = ClusterPool::new();
        let cid = ClusterId::from("epoch-race");
        pool.connect_epochs.insert(cid.clone(), 5);
        pool.states
            .insert(cid.clone(), ClusterConnectionState::Connected);
        pool.disconnect(&cid).await.unwrap();
        assert_eq!(
            pool.connection_state(&cid),
            ClusterConnectionState::Disconnected
        );
        assert_eq!(*pool.connect_epochs.get(&cid).unwrap(), 6);

        // Stale epoch 5 must not overwrite Disconnected at epoch 6.
        pool.set_state_if_epoch_current(&cid, 5, ClusterConnectionState::Connected);
        assert_eq!(
            pool.connection_state(&cid),
            ClusterConnectionState::Disconnected
        );
    }
}

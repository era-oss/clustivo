//! `metrics.k8s.io/v1beta1` (`NodeMetrics`, `PodMetrics`) polling, kubelet
//! `nodes/<name>/proxy/stats/summary` disk/PVC scraping, Prometheus service auto-discovery,
//! PromQL instant/range queries + `/api/v1/alerts`, CPU CFS throttling & OOMKill helpers, and
//! external Prometheus / Mimir / Thanos HTTP URL client (Basic/Bearer/mTLS, `X-Scope-OrgID`,
//! automatic `cluster` label injection).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use clustivo_types::{
    AppError, ClusterId, ErrorKind, ExternalPrometheusConfig, HubbleL7Protocol,
    HubbleServiceLatencySummary, KubeletNodeStats, KubeletVolumeStat, MemoryBytes, MetricPoint,
    MetricUnit, MetricsSeries, MetricsSourceKind, NetworkProfile, PromQlQueryKind,
    PromQlQueryResult, PromQlQuerySpec, PrometheusAlert, PrometheusAlertState, PrometheusAuthKind,
    PrometheusConfig, Quantity, TrafficEdgeMetric, TrafficOverlaySource,
};
use http::{HeaderName, HeaderValue, Request, Uri};
use k8s_metrics::v1beta1::{NodeMetrics, PodMetrics};
use k8s_openapi::api::core::v1::Service;
use kube::Client;
use kube::api::{Api, ApiResource, DynamicObject, ListParams};
use serde_json::Value;

use crate::codec::{base64_encode, now_epoch_ms};
use crate::error::{
    detect_encrypted_client_key, ensure_rustls_provider, is_sign_in_error, map_kube_error,
};
use crate::network::{
    SshTunnelEndpointHook, TlsOverrideOptions, apply_network_profile_to_kube_config,
    apply_tls_override_to_kube_config,
};

/// Validates that a single Kubernetes API path segment (namespace, service name, node name)
/// contains no path traversal, separators, query/fragment delimiters, whitespace, or controls.
fn validate_k8s_path_segment(label: &str, value: &str) -> Result<(), AppError> {
    if value.is_empty() || value != value.trim() {
        return Err(AppError::validation(format!(
            "invalid {label} `{value}`: must be non-empty without leading/trailing whitespace"
        )));
    }
    if value == "."
        || value == ".."
        || value.contains("..")
        || value.contains('/')
        || value.contains('\\')
        || value.contains('?')
        || value.contains('#')
        || value.contains('%')
        || value.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(AppError::validation(format!(
            "invalid {label} `{value}`: contains forbidden path traversal, separator, or control characters"
        )));
    }
    Ok(())
}

fn validate_k8s_proxy_scheme(scheme: &str) -> Result<(), AppError> {
    if matches!(scheme, "http" | "https") {
        Ok(())
    } else {
        Err(AppError::validation(format!(
            "invalid Prometheus API proxy scheme `{scheme}`: expected `http` or `https`"
        )))
    }
}

fn validate_k8s_proxy_path_prefix(path_prefix: &str) -> Result<(), AppError> {
    if path_prefix.is_empty() {
        return Ok(());
    }
    if !path_prefix.starts_with('/') {
        return Err(AppError::validation(format!(
            "invalid Prometheus API proxy path_prefix `{path_prefix}`: non-empty prefix must start with `/`"
        )));
    }
    if path_prefix.contains("..")
        || path_prefix.contains('\\')
        || path_prefix.contains('?')
        || path_prefix.contains('#')
        || path_prefix.contains('%')
        || path_prefix
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(AppError::validation(format!(
            "invalid Prometheus API proxy path_prefix `{path_prefix}`: contains forbidden traversal, query/fragment, whitespace, or control characters"
        )));
    }
    Ok(())
}

/// Discovered in-cluster Prometheus-compatible HTTP service target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredPrometheusService {
    pub namespace: String,
    pub service_name: String,
    pub port: u16,
    pub scheme: String,
    pub path_prefix: String,
    pub tenant_org_id: Option<String>,
}

impl DiscoveredPrometheusService {
    /// Validates all Kubernetes API Service Proxy path segments, scheme, and path prefix.
    pub fn validate(&self) -> Result<(), AppError> {
        validate_k8s_path_segment("namespace", &self.namespace)?;
        validate_k8s_path_segment("service_name", &self.service_name)?;
        validate_k8s_proxy_scheme(&self.scheme)?;
        validate_k8s_proxy_path_prefix(&self.path_prefix)?;
        Ok(())
    }

    /// Constructs the Kubernetes API Service Proxy base path:
    /// `/api/v1/namespaces/{ns}/services/{scheme}:{svc}:{port}/proxy{prefix}`.
    #[must_use]
    pub fn api_proxy_base_path(&self) -> String {
        let prefix = self.path_prefix.trim_end_matches('/');
        format!(
            "/api/v1/namespaces/{}/services/{}:{}:{}/proxy{}",
            self.namespace, self.scheme, self.service_name, self.port, prefix
        )
    }

    /// Validates all proxy path fields and returns the Kubernetes API Service Proxy base path.
    pub fn validated_api_proxy_base_path(&self) -> Result<String, AppError> {
        self.validate()?;
        Ok(self.api_proxy_base_path())
    }
}

/// Metrics & Prometheus proxy query client bound to a cluster's [`kube::Client`].
#[derive(Clone, Default)]
pub struct MetricsClient {
    prom_discovery_cache: Arc<std::sync::Mutex<Option<CachedPrometheusDiscovery>>>,
}

#[derive(Clone)]
struct CachedPrometheusDiscovery {
    key: (Option<String>, Option<String>, Option<String>),
    service: Option<DiscoveredPrometheusService>,
    expires_at: std::time::Instant,
}

impl std::fmt::Debug for MetricsClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MetricsClient").finish()
    }
}

const PROMETHEUS_DISCOVERY_TTL: std::time::Duration = std::time::Duration::from_secs(60);

impl MetricsClient {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Clears the cached auto-discovered Prometheus service target.
    pub fn invalidate_prometheus_cache(&self) {
        if let Ok(mut guard) = self.prom_discovery_cache.lock() {
            *guard = None;
        }
    }

    /// Polls `metrics.k8s.io/v1beta1` for both `NodeMetrics` and `PodMetrics` (optionally scoped
    /// to `namespace`) concurrently, converting results into [`MetricsSeries`].
    pub async fn poll_metrics_server(
        &self,
        client: &Client,
        namespace: Option<&str>,
    ) -> Result<Vec<MetricsSeries>, AppError> {
        let ts = now_epoch_ms();
        let mut series = Vec::new();

        // Use DynamicObject with canonical ApiResource metadata from `k8s-metrics` so a single
        // pod/node returning `"timestamp": null` (e.g. restarting pod with `"containers": []`)
        // never fails deserialization for the entire list or dumps raw JSON into logs.
        let node_ar = ApiResource::erase::<NodeMetrics>(&());
        let pod_ar = ApiResource::erase::<PodMetrics>(&());
        let nodes_api: Api<DynamicObject> = Api::all_with(client.clone(), &node_ar);
        let pods_api: Api<DynamicObject> = match namespace {
            Some(ns) if !ns.is_empty() => Api::namespaced_with(client.clone(), ns, &pod_ar),
            _ => Api::all_with(client.clone(), &pod_ar),
        };
        let list_params = ListParams::default();
        let (nodes_res, pods_res) =
            tokio::join!(nodes_api.list(&list_params), pods_api.list(&list_params));

        let mut node_err: Option<AppError> = None;
        match nodes_res {
            Ok(list) => {
                for nm in &list.items {
                    push_node_metrics_item(nm, ts, &mut series);
                }
            }
            Err(kube::Error::Api(status)) if matches!(status.code, 403 | 404 | 503) => {
                tracing::debug!(
                    code = status.code,
                    reason = %status.reason,
                    message = %status.message,
                    "metrics-server NodeMetrics unavailable"
                );
            }
            Err(err) => {
                tracing::debug!(error = %err, "metrics-server NodeMetrics list failed; continuing to PodMetrics");
                node_err = Some(map_kube_error("list NodeMetrics", &err));
            }
        }

        match pods_res {
            Ok(list) => {
                for pm in &list.items {
                    push_pod_metrics_item(pm, ts, &mut series);
                }
            }
            Err(kube::Error::Api(status)) if matches!(status.code, 403 | 404 | 503) => {
                tracing::debug!(
                    code = status.code,
                    reason = %status.reason,
                    message = %status.message,
                    "metrics-server PodMetrics unavailable"
                );
            }
            Err(err) => {
                let pod_err = map_kube_error("list PodMetrics", &err);
                if series.is_empty() {
                    return Err(node_err.unwrap_or(pod_err));
                }
                tracing::warn!(
                    error = %pod_err.message,
                    "metrics-server PodMetrics list failed; returning NodeMetrics only"
                );
            }
        }

        if series.is_empty()
            && let Some(err) = node_err
        {
            return Err(err);
        }

        Ok(series)
    }

    /// Auto-discovers an in-cluster Prometheus / Thanos / VictoriaMetrics / Mimir Service across
    /// well-known observability namespaces, or honors explicit [`PrometheusConfig`] overrides.
    pub async fn discover_prometheus_service(
        &self,
        client: &Client,
        override_cfg: Option<&PrometheusConfig>,
    ) -> Result<Option<DiscoveredPrometheusService>, AppError> {
        let override_scheme = override_cfg
            .and_then(|c| c.scheme.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let override_prefix = override_cfg
            .and_then(|c| c.path_prefix.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        if let Some(cfg) = override_cfg
            && let (Some(ns), Some(svc)) = (&cfg.service_namespace, &cfg.service_name)
        {
            let discovered = DiscoveredPrometheusService {
                namespace: ns.clone(),
                service_name: svc.clone(),
                port: cfg.service_port.unwrap_or(9090),
                scheme: override_scheme.unwrap_or_else(|| "http".to_owned()),
                path_prefix: override_prefix.unwrap_or_default(),
                tenant_org_id: cfg.tenant_org_id.clone(),
            };
            discovered.validate()?;
            return Ok(Some(discovered));
        }

        let tenant_org_id = override_cfg.and_then(|c| c.tenant_org_id.clone());
        let cache_key = (
            override_scheme.clone(),
            override_prefix.clone(),
            tenant_org_id.clone(),
        );
        if let Some(cached) = self
            .prom_discovery_cache
            .lock()
            .ok()
            .and_then(|g| g.clone())
            && cached.key == cache_key
            && std::time::Instant::now() < cached.expires_at
        {
            match cached.service {
                None => return Ok(None),
                Some(ref svc) => {
                    // Single targeted GET verifies the cached Service still exists (avoiding
                    // 6 namespace LISTs while reacting immediately if the Service is deleted).
                    let svcs: Api<Service> = Api::namespaced(client.clone(), &svc.namespace);
                    match svcs.get(&svc.service_name).await {
                        Ok(_) => return Ok(Some(svc.clone())),
                        Err(kube::Error::Api(status)) if status.code == 404 => {
                            self.invalidate_prometheus_cache();
                        }
                        Err(err) => {
                            let mapped = map_kube_error("validate cached Prometheus service", &err);
                            if is_sign_in_error(&mapped) {
                                self.invalidate_prometheus_cache();
                                return Err(mapped);
                            }
                            tracing::debug!(
                                namespace = %svc.namespace,
                                service = %svc.service_name,
                                error = %mapped.message,
                                "cached Prometheus service validation GET failed; keeping cached target"
                            );
                            return Ok(Some(svc.clone()));
                        }
                    }
                }
            }
        }

        const CANDIDATE_NAMESPACES: &[&str] = &[
            "monitoring",
            "prometheus",
            "observability",
            "metrics",
            "kube-system",
            "default",
        ];

        let lists = futures_util::future::join_all(CANDIDATE_NAMESPACES.iter().enumerate().map(
            |(ns_rank, ns)| {
                let svcs: Api<Service> = Api::namespaced(client.clone(), ns);
                async move {
                    let res = svcs.list(&ListParams::default()).await;
                    (ns_rank, *ns, res)
                }
            },
        ))
        .await;

        let mut best: Option<(i32, DiscoveredPrometheusService)> = None;
        let mut any_definitive_ns = false;
        let mut first_transient_err: Option<AppError> = None;
        for (ns_rank, ns, res) in lists {
            let items = match res {
                Ok(list) => {
                    any_definitive_ns = true;
                    list.items
                }
                Err(kube::Error::Api(status)) if matches!(status.code, 403 | 404) => {
                    any_definitive_ns = true;
                    continue;
                }
                Err(err) => {
                    let mapped = map_kube_error("list Services for Prometheus discovery", &err);
                    if is_sign_in_error(&mapped) {
                        self.invalidate_prometheus_cache();
                        return Err(mapped);
                    }
                    tracing::debug!(
                        namespace = ns,
                        error = %mapped.message,
                        "Prometheus service discovery list failed"
                    );
                    if first_transient_err.is_none() {
                        first_transient_err = Some(mapped);
                    }
                    continue;
                }
            };
            if let Some((score, mut found)) =
                find_best_prometheus_in_services(ns, &items, tenant_org_id.clone())
            {
                // Prefer dedicated observability namespaces (`monitoring`, `prometheus`,
                // `observability`, `metrics`) over `kube-system`/`default` when tied.
                let ns_bonus = (CANDIDATE_NAMESPACES.len() as i32 - ns_rank as i32) * 5;
                let total_score = score + ns_bonus;
                if best.as_ref().is_none_or(|(s, _)| total_score > *s) {
                    if let Some(ref scheme) = override_scheme {
                        found.scheme = scheme.clone();
                    }
                    if let Some(ref prefix) = override_prefix {
                        found.path_prefix = prefix.clone();
                    }
                    if found.validate().is_ok() {
                        best = Some((total_score, found));
                    }
                }
            }
        }
        let discovered = best.map(|(_, found)| found);
        if discovered.is_none() && !any_definitive_ns {
            if let Some(err) = first_transient_err {
                tracing::debug!(
                    error = %err.message,
                    "all candidate namespace Service lists failed during Prometheus discovery; skipping negative cache"
                );
            }
            return Ok(None);
        }
        if let Ok(mut guard) = self.prom_discovery_cache.lock() {
            *guard = Some(CachedPrometheusDiscovery {
                key: cache_key,
                service: discovered.clone(),
                expires_at: std::time::Instant::now() + PROMETHEUS_DISCOVERY_TTL,
            });
        }
        Ok(discovered)
    }

    /// Executes a PromQL instant query (`/api/v1/query`) routed through the Kubernetes API
    /// Service Proxy (injecting `X-Scope-OrgID` when `service.tenant_org_id` is configured).
    pub async fn query_prometheus_instant(
        &self,
        client: &Client,
        service: &DiscoveredPrometheusService,
        promql: &str,
        unit: MetricUnit,
    ) -> Result<Vec<MetricsSeries>, AppError> {
        let base_path = service.validated_api_proxy_base_path()?;
        let encoded_query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("query", promql)
            .finish();
        let uri = format!("{base_path}/api/v1/query?{encoded_query}");
        let body = execute_prom_proxy_get(client, &uri, service.tenant_org_id.as_deref())
            .await
            .inspect_err(|err| {
                if matches!(err.kind, ErrorKind::NotFound | ErrorKind::Network) {
                    self.invalidate_prometheus_cache();
                }
            })?;
        parse_prometheus_response(&body, unit, MetricsSourceKind::PrometheusProxy)
    }

    /// Executes a PromQL range query (`/api/v1/query_range`) routed through the Kubernetes API
    /// Service Proxy (injecting `X-Scope-OrgID` when `service.tenant_org_id` is configured).
    pub async fn query_prometheus_range(
        &self,
        client: &Client,
        service: &DiscoveredPrometheusService,
        promql: &str,
        start_secs: i64,
        end_secs: i64,
        step_secs: u64,
        unit: MetricUnit,
    ) -> Result<Vec<MetricsSeries>, AppError> {
        let base_path = service.validated_api_proxy_base_path()?;
        let step = format!("{}s", step_secs.max(1));
        let encoded = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("query", promql)
            .append_pair("start", &start_secs.to_string())
            .append_pair("end", &end_secs.to_string())
            .append_pair("step", &step)
            .finish();
        let uri = format!("{base_path}/api/v1/query_range?{encoded}");
        let body = execute_prom_proxy_get(client, &uri, service.tenant_org_id.as_deref())
            .await
            .inspect_err(|err| {
                if matches!(err.kind, ErrorKind::NotFound | ErrorKind::Network) {
                    self.invalidate_prometheus_cache();
                }
            })?;
        parse_prometheus_response(&body, unit, MetricsSourceKind::PrometheusProxy)
    }

    /// Fetches active alerts from Prometheus `/api/v1/alerts` via the Kubernetes API Service Proxy.
    pub async fn list_prometheus_alerts(
        &self,
        client: &Client,
        service: &DiscoveredPrometheusService,
    ) -> Result<Vec<PrometheusAlert>, AppError> {
        let base_path = service.validated_api_proxy_base_path()?;
        let uri = format!("{base_path}/api/v1/alerts");
        let body = execute_prom_proxy_get(client, &uri, service.tenant_org_id.as_deref())
            .await
            .inspect_err(|err| {
                if matches!(err.kind, ErrorKind::NotFound | ErrorKind::Network) {
                    self.invalidate_prometheus_cache();
                }
            })?;
        parse_prometheus_alerts_response(&body)
    }

    /// Scrapes kubelet `GET /api/v1/nodes/{node_name}/proxy/stats/summary` for node root disk,
    /// container runtime imagefs, and per-PVC volume byte/inode stats (`F-04.4`, `F-10.5`).
    pub async fn fetch_kubelet_node_stats(
        &self,
        client: &Client,
        cluster_id: &ClusterId,
        node_name: &str,
    ) -> Result<KubeletNodeStats, AppError> {
        validate_k8s_path_segment("node_name", node_name)?;
        let uri = format!("/api/v1/nodes/{node_name}/proxy/stats/summary");
        let req = Request::builder()
            .method("GET")
            .uri(&uri)
            .body(Vec::new())
            .map_err(|err| {
                AppError::internal(format!("failed to build kubelet stats request: {err}"))
            })?;
        let body = client.request_text(req).await.map_err(|err| {
            map_kube_error(&format!("kubelet stats/summary node/{node_name}"), &err)
        })?;
        parse_kubelet_stats_summary(cluster_id, node_name, &body)
    }

    /// Queries CPU CFS throttling % and OOMKill container counts through an in-cluster Prometheus
    /// service proxy for a cluster/namespace/pod scope (`F-10.5`).
    pub async fn query_cfs_throttling_and_oom(
        &self,
        client: &Client,
        service: &DiscoveredPrometheusService,
        namespace: Option<&str>,
        pod: Option<&str>,
    ) -> Result<CfsAndOomMetrics, AppError> {
        let cfs_query = promql_cpu_cfs_throttling(namespace, pod);
        let oom_query = promql_oom_kills(namespace, pod);
        let (cfs_throttling, oom_kills) = tokio::try_join!(
            self.query_prometheus_instant(client, service, &cfs_query, MetricUnit::Percent),
            self.query_prometheus_instant(client, service, &oom_query, MetricUnit::CountPerSec),
        )?;
        Ok(CfsAndOomMetrics {
            cfs_throttling,
            oom_kills,
        })
    }

    /// Queries NVIDIA `dcgm-exporter` GPU utilization (`DCGM_FI_DEV_GPU_UTIL`) and framebuffer
    /// memory (`DCGM_FI_DEV_FB_USED`, `DCGM_FI_DEV_FB_FREE`) broken down by node & pod (`F-04.4`).
    pub async fn query_dcgm_gpu_utilization(
        &self,
        client: &Client,
        service: &DiscoveredPrometheusService,
        node: Option<&str>,
        namespace: Option<&str>,
        pod: Option<&str>,
    ) -> Result<DcgmGpuMetrics, AppError> {
        let queries = promql_dcgm_gpu_utilization(node, namespace, pod);
        let (gpu_utilization, fb_used_bytes, fb_free_bytes) = tokio::try_join!(
            self.query_prometheus_instant(client, service, &queries.gpu_util, MetricUnit::Percent),
            self.query_prometheus_instant(client, service, &queries.fb_used, MetricUnit::Bytes),
            self.query_prometheus_instant(client, service, &queries.fb_free, MetricUnit::Bytes),
        )?;
        Ok(DcgmGpuMetrics {
            gpu_utilization,
            fb_used_bytes,
            fb_free_bytes,
        })
    }

    /// Queries Cilium Hubble (`hubble_flows_processed_total`) and Istio (`istio_requests_total`)
    /// source→destination RPS, error rate %, and p99 latency via in-cluster Prometheus (`F-11.10`).
    pub async fn query_hubble_istio_edges(
        &self,
        client: &Client,
        service: &DiscoveredPrometheusService,
        namespace: Option<&str>,
    ) -> Result<Vec<TrafficEdgeMetric>, AppError> {
        promql_hubble_istio_edges(client, service, namespace).await
    }

    /// Queries PVC disk capacity, used bytes, available bytes, and inode usage % from in-cluster
    /// Prometheus `kubelet_volume_stats_*` metrics (`F-20.7`).
    ///
    /// Returns `(namespace, pvc_name, capacity_bytes, used_bytes, inodes_used_percent)` rows.
    pub async fn fetch_prometheus_volume_stats(
        &self,
        client: &Client,
        service: &DiscoveredPrometheusService,
        namespace: Option<&str>,
    ) -> Result<Vec<PrometheusVolumeStatTuple>, AppError> {
        fetch_prometheus_volume_stats(client, service, namespace).await
    }
}

/// Scrapes kubelet `GET /api/v1/nodes/{node_name}/proxy/stats/summary` for node filesystem and
/// per-PVC volume byte/inode stats (`F-04.4`, `F-10.5`, `F-20.7`).
pub async fn fetch_kubelet_stats_summary(
    client: &Client,
    cluster_id: &ClusterId,
    node_name: &str,
) -> Result<KubeletNodeStats, AppError> {
    MetricsClient::new()
        .fetch_kubelet_node_stats(client, cluster_id, node_name)
        .await
}

/// Converts scraped [`KubeletNodeStats`] per-PVC volume rows into [`MetricsSeries`] tagged
/// with [`MetricsSourceKind::KubeletStats`] (`F-20.7`).
#[must_use]
pub fn kubelet_node_stats_to_volume_series(stats: &KubeletNodeStats) -> Vec<MetricsSeries> {
    let mut series = Vec::with_capacity(stats.volumes.len() * 2);
    for vol in &stats.volumes {
        series.push(MetricsSeries {
            id: format!("pvc:{}/{}:used_bytes", vol.namespace, vol.pvc_name),
            label: format!("PVC {}/{} Used", vol.namespace, vol.pvc_name),
            unit: MetricUnit::Bytes,
            source: MetricsSourceKind::KubeletStats,
            points: vec![MetricPoint {
                timestamp_epoch_ms: stats.collected_at_epoch_ms,
                value: vol.used_bytes as f64,
            }],
        });
        series.push(MetricsSeries {
            id: format!("pvc:{}/{}:capacity_bytes", vol.namespace, vol.pvc_name),
            label: format!("PVC {}/{} Capacity", vol.namespace, vol.pvc_name),
            unit: MetricUnit::Bytes,
            source: MetricsSourceKind::KubeletStats,
            points: vec![MetricPoint {
                timestamp_epoch_ms: stats.collected_at_epoch_ms,
                value: vol.capacity_bytes as f64,
            }],
        });
    }
    series
}

/// Prometheus PVC volume usage tuple `(namespace, pvc_name, capacity_bytes, used_bytes, inodes_used_percent)`
/// matching `clustivo_analysis::compute_pvc_disk_usage` (`F-20.7`).
pub type PrometheusVolumeStatTuple = (String, String, u64, u64, Option<f64>);

/// PromQL query bundle for PVC volume byte & inode statistics (`df-pv`, `F-20.7`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PvcVolumePromqlQueries {
    pub capacity_bytes: String,
    pub used_bytes: String,
    pub available_bytes: String,
    pub inodes_used_percent: String,
}

/// Combined CPU CFS throttling percentage and OOMKill container event series (`F-10.5`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CfsAndOomMetrics {
    pub cfs_throttling: Vec<MetricsSeries>,
    pub oom_kills: Vec<MetricsSeries>,
}

/// PromQL query bundle for NVIDIA `dcgm-exporter` GPU utilization and framebuffer memory
/// broken down by node & pod (`F-04.4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DcgmGpuQueries {
    /// `DCGM_FI_DEV_GPU_UTIL` (0..100%) grouped by node & pod.
    pub gpu_util: String,
    /// `DCGM_FI_DEV_FB_USED` (bytes, converted from MiB) grouped by node & pod.
    pub fb_used: String,
    /// `DCGM_FI_DEV_FB_FREE` (bytes, converted from MiB) grouped by node & pod.
    pub fb_free: String,
}

/// Live NVIDIA `dcgm-exporter` GPU utilization & framebuffer memory time-series (`F-04.4`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DcgmGpuMetrics {
    pub gpu_utilization: Vec<MetricsSeries>,
    pub fb_used_bytes: Vec<MetricsSeries>,
    pub fb_free_bytes: Vec<MetricsSeries>,
}

/// PromQL query bundle for Hubble & Istio topology traffic overlay metrics (`F-11.10`).
///
/// Note: `hubble_p99_latency_ms` and `istio_p99_latency_ms` retain their struct field names for
/// backwards compatibility while querying `histogram_quantile(0.95, ...)` to match
/// [`TrafficEdgeMetric::p95_latency_ms`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrafficEdgePromqlQueries {
    pub hubble_rps: String,
    pub hubble_error_rps: String,
    pub hubble_p99_latency_ms: String,
    pub istio_rps: String,
    pub istio_error_rps: String,
    pub istio_p99_latency_ms: String,
}

/// Extended Hubble L7 (HTTP, DNS, Drops) and optional Tetragon PromQL query bundle
/// (`F-23.3`, `F-23.8`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HubbleL7PromqlQueries {
    /// `hubble_http_requests_total` RPS grouped by workload pair and status.
    pub http_requests_rps: String,
    /// `hubble_http_requests_total` 5xx error rate ratio (`0..1`).
    pub http_error_ratio: String,
    /// `hubble_http_request_duration_seconds_bucket` p95 latency in milliseconds.
    pub http_p95_latency_ms: String,
    /// `hubble_dns_queries_total` DNS query RPS.
    pub dns_queries_rps: String,
    /// `hubble_dns_responses_total` non-`No Error` DNS error RPS.
    pub dns_error_responses_rps: String,
    /// `hubble_drop_total` dropped packet rate grouped by `reason` and workload pair.
    pub drop_rate_by_reason: String,
    /// Optional `tetragon_policy_events_total` runtime enforcement rate (`F-23.8`).
    pub tetragon_policy_events_rate: String,
}

/// Parsed Prometheus snapshot of Hubble L7 HTTP/DNS/Drop metrics and optional Tetragon
/// enforcement rate (`F-23.3`, `F-23.8`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct HubbleL7PrometheusSnapshot {
    pub edges: Vec<TrafficEdgeMetric>,
    pub summaries: Vec<HubbleServiceLatencySummary>,
    pub drops_by_reason: BTreeMap<String, f64>,
    pub dns_queries_rps: f64,
    pub dns_error_responses_rps: f64,
    pub tetragon_policy_events_rps: Option<f64>,
}

/// Optional mTLS client certificate + key PEM material for external Prometheus / Mimir / Thanos.
#[derive(Clone)]
pub struct ExternalPrometheusClientCert {
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
}

impl std::fmt::Debug for ExternalPrometheusClientCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExternalPrometheusClientCert")
            .field("cert_pem_len", &self.cert_pem.len())
            .field("key_pem", &"[REDACTED]")
            .finish()
    }
}

/// Direct external HTTP/HTTPS client for Prometheus, Grafana Mimir, Cortex, or Thanos endpoints
/// supporting Basic Auth, Bearer Token, mTLS client certs, custom CA PEM / `rustls-platform-verifier`,
/// `X-Scope-OrgID`, automatic `cluster` label injection, and `/api/v1/alerts` (`F-10.4`, `F-10.5`).
#[derive(Clone)]
pub struct ExternalPrometheusClient {
    config: ExternalPrometheusConfig,
    client: Client,
    base_path: String,
    auth_header: Option<String>,
}

impl std::fmt::Debug for ExternalPrometheusClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExternalPrometheusClient")
            .field("external_url", &self.config.external_url)
            .field("auth_kind", &self.config.auth_kind)
            .field("tenant_org_id", &self.config.tenant_org_id)
            .field("cluster_label", &self.config.cluster_label)
            .finish()
    }
}

impl ExternalPrometheusClient {
    /// Builds an [`ExternalPrometheusClient`] from [`ExternalPrometheusConfig`], an optional
    /// keychain-resolved secret (Bearer token or Basic password), optional mTLS client cert+key,
    /// and optional outbound [`NetworkProfile`].
    pub fn new(
        config: ExternalPrometheusConfig,
        secret_token: Option<&str>,
        client_cert: Option<&ExternalPrometheusClientCert>,
        network_profile: Option<&NetworkProfile>,
        proxy_secret: Option<&str>,
        ssh_hook: Option<&Arc<dyn SshTunnelEndpointHook>>,
    ) -> Result<Self, AppError> {
        ensure_rustls_provider();
        let parsed = url::Url::parse(config.external_url.trim()).map_err(|err| {
            AppError::config(format!(
                "invalid external Prometheus URL `{}`: {err}",
                config.external_url
            ))
        })?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(AppError::config(format!(
                "unsupported external Prometheus scheme `{}` (expected http or https)",
                parsed.scheme()
            )));
        }

        let origin = parsed.origin().ascii_serialization();
        let origin_uri: Uri = origin.parse().map_err(|err| {
            AppError::config(format!(
                "invalid external Prometheus origin `{origin}`: {err}"
            ))
        })?;

        let url_path = parsed.path().trim_end_matches('/');
        let extra_prefix = config
            .path_prefix
            .as_deref()
            .unwrap_or_default()
            .trim_end_matches('/');
        let base_path = match (url_path.is_empty(), extra_prefix.is_empty()) {
            (true, true) => String::new(),
            (false, true) => url_path.to_owned(),
            (true, false) => {
                if extra_prefix.starts_with('/') {
                    extra_prefix.to_owned()
                } else {
                    format!("/{extra_prefix}")
                }
            }
            (false, false) => {
                if extra_prefix.starts_with('/') {
                    format!("{url_path}{extra_prefix}")
                } else {
                    format!("{url_path}/{extra_prefix}")
                }
            }
        };

        let mut kube_cfg = kube::Config::new(origin_uri);
        kube_cfg.default_retry = false;

        let ca_path = config
            .ca_cert_path
            .as_deref()
            .filter(|p| !p.trim().is_empty())
            .map(PathBuf::from);
        let tls_opts = TlsOverrideOptions {
            custom_ca_pem: None,
            ca_bundle_path: ca_path.clone(),
            custom_ca_path: ca_path,
            insecure_skip_tls_verify: Some(config.insecure_skip_tls_verify),
            merge_with_existing_roots: false,
            tls_server_name: None,
        };
        apply_tls_override_to_kube_config(&mut kube_cfg, &tls_opts)?;

        let auth_header = match config.auth_kind {
            PrometheusAuthKind::None => None,
            PrometheusAuthKind::BearerToken => {
                let token = secret_token
                    .filter(|t| !t.trim().is_empty())
                    .ok_or_else(|| {
                        AppError::config(
                            "external Prometheus BearerToken auth requires a non-empty token",
                        )
                    })?;
                Some(format!("Bearer {}", token.trim()))
            }
            PrometheusAuthKind::BasicAuth => {
                let user = config.username.as_deref().unwrap_or_default();
                let pass = secret_token.unwrap_or_default();
                let encoded = base64_encode(format!("{user}:{pass}").as_bytes());
                Some(format!("Basic {encoded}"))
            }
            PrometheusAuthKind::ClientCert => {
                let cert = client_cert.ok_or_else(|| {
                    AppError::config(
                        "external Prometheus ClientCert auth requires client certificate & key PEM",
                    )
                })?;
                if detect_encrypted_client_key(&cert.key_pem) {
                    return Err(AppError::new(
                        ErrorKind::Auth,
                        "external Prometheus client private key is passphrase-encrypted",
                    ));
                }
                kube_cfg.auth_info.client_certificate_data = Some(base64_encode(&cert.cert_pem));
                kube_cfg.auth_info.client_key_data = Some(base64_encode(&cert.key_pem).into());
                None
            }
        };

        if parsed.scheme() == "http" && auth_header.is_some() && !config.allow_insecure_http {
            let is_loopback = match parsed.host() {
                Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
                None => false,
            };
            if !is_loopback {
                return Err(AppError::config(
                    "refusing to send Prometheus Authorization credentials over plaintext http:// to a non-loopback host (use https:// or explicitly enable allow_insecure_http)",
                ));
            }
        }

        if let Some(profile) = network_profile {
            apply_network_profile_to_kube_config(&mut kube_cfg, profile, proxy_secret, ssh_hook)?;
        }

        let client = Client::try_from(kube_cfg)
            .map_err(|err| map_kube_error("build external Prometheus HTTP client", &err))?;

        Ok(Self {
            config,
            client,
            base_path,
            auth_header,
        })
    }

    #[must_use]
    pub fn config(&self) -> &ExternalPrometheusConfig {
        &self.config
    }

    fn effective_promql(&self, raw_promql: &str) -> String {
        match self.config.cluster_label.as_deref() {
            Some(label) if !label.trim().is_empty() => {
                inject_cluster_label_into_promql(raw_promql, label.trim())
            }
            _ => raw_promql.to_owned(),
        }
    }

    async fn get_path(&self, path_and_query: &str) -> Result<String, AppError> {
        let uri = format!("{}{path_and_query}", self.base_path);
        let mut builder = Request::builder().method("GET").uri(&uri);
        if let Some(ref auth) = self.auth_header {
            let val = HeaderValue::from_str(auth).map_err(|err| {
                AppError::validation(format!("invalid Authorization header: {err}"))
            })?;
            builder = builder.header(http::header::AUTHORIZATION, val);
        }
        if let Some(ref org_id) = self.config.tenant_org_id
            && !org_id.trim().is_empty()
        {
            let val = HeaderValue::from_str(org_id.trim()).map_err(|err| {
                AppError::validation(format!("invalid X-Scope-OrgID header: {err}"))
            })?;
            builder = builder.header(HeaderName::from_static("x-scope-orgid"), val);
        }
        let req = builder.body(Vec::new()).map_err(|err| {
            AppError::internal(format!("failed to build Prometheus request: {err}"))
        })?;
        self.client
            .request_text(req)
            .await
            .map_err(|err| map_kube_error("external Prometheus HTTP query", &err))
    }

    /// Executes an instant PromQL query (`/api/v1/query`) with automatic `cluster` label injection.
    pub async fn query_instant(
        &self,
        promql: &str,
        unit: MetricUnit,
    ) -> Result<Vec<MetricsSeries>, AppError> {
        let query = self.effective_promql(promql);
        let encoded = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("query", &query)
            .finish();
        let body = self.get_path(&format!("/api/v1/query?{encoded}")).await?;
        parse_prometheus_response(&body, unit, MetricsSourceKind::PrometheusExternal)
    }

    /// Executes a range PromQL query (`/api/v1/query_range`) with automatic `cluster` label injection.
    pub async fn query_range(
        &self,
        promql: &str,
        start_secs: i64,
        end_secs: i64,
        step_secs: u64,
        unit: MetricUnit,
    ) -> Result<Vec<MetricsSeries>, AppError> {
        let query = self.effective_promql(promql);
        let step = format!("{}s", step_secs.max(1));
        let encoded = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("query", &query)
            .append_pair("start", &start_secs.to_string())
            .append_pair("end", &end_secs.to_string())
            .append_pair("step", &step)
            .finish();
        let body = self
            .get_path(&format!("/api/v1/query_range?{encoded}"))
            .await?;
        parse_prometheus_response(&body, unit, MetricsSourceKind::PrometheusExternal)
    }

    /// Executes a [`PromQlQuerySpec`] (instant or range) and returns a [`PromQlQueryResult`].
    pub async fn execute_query_spec(
        &self,
        spec: &PromQlQuerySpec,
        unit: MetricUnit,
    ) -> Result<PromQlQueryResult, AppError> {
        let now_ms = now_epoch_ms();
        let series = match spec.kind {
            PromQlQueryKind::Instant => self.query_instant(&spec.query, unit).await?,
            PromQlQueryKind::Range => {
                let end_secs = spec.end_epoch_ms.unwrap_or(now_ms) / 1000;
                let start_secs = spec
                    .start_epoch_ms
                    .map(|ms| ms / 1000)
                    .unwrap_or_else(|| end_secs.saturating_sub(3600));
                let step = spec.step_secs.unwrap_or(60).max(1);
                self.query_range(&spec.query, start_secs, end_secs, step, unit)
                    .await?
            }
        };
        let empty_samples = series.iter().all(|s| s.points.is_empty());
        Ok(PromQlQueryResult {
            cluster_id: spec.cluster_id.clone(),
            query: self.effective_promql(&spec.query),
            series,
            empty_samples,
            warning: None,
            executed_at_epoch_ms: now_ms,
        })
    }

    /// Fetches active Prometheus/Mimir/Thanos alerts from `/api/v1/alerts`.
    pub async fn list_alerts(&self) -> Result<Vec<PrometheusAlert>, AppError> {
        let body = self.get_path("/api/v1/alerts").await?;
        parse_prometheus_alerts_response(&body)
    }

    async fn query_instant_raw(&self, promql: &str) -> Result<String, AppError> {
        let query = self.effective_promql(promql);
        let encoded = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("query", &query)
            .finish();
        self.get_path(&format!("/api/v1/query?{encoded}")).await
    }

    /// Queries NVIDIA `dcgm-exporter` GPU utilization and framebuffer memory from an external
    /// Prometheus / Mimir / Thanos endpoint (`F-04.4`).
    pub async fn query_dcgm_gpu_utilization(
        &self,
        node: Option<&str>,
        namespace: Option<&str>,
        pod: Option<&str>,
    ) -> Result<DcgmGpuMetrics, AppError> {
        let queries = promql_dcgm_gpu_utilization(node, namespace, pod);
        let gpu_utilization = self
            .query_instant(&queries.gpu_util, MetricUnit::Percent)
            .await?;
        let fb_used_bytes = self
            .query_instant(&queries.fb_used, MetricUnit::Bytes)
            .await?;
        let fb_free_bytes = self
            .query_instant(&queries.fb_free, MetricUnit::Bytes)
            .await?;
        Ok(DcgmGpuMetrics {
            gpu_utilization,
            fb_used_bytes,
            fb_free_bytes,
        })
    }

    /// Queries Hubble & Istio source→destination RPS, error rate %, and p95 latency from an
    /// external Prometheus / Mimir / Thanos endpoint (`F-11.10`).
    pub async fn query_hubble_istio_edges(
        &self,
        namespace: Option<&str>,
    ) -> Result<Vec<TrafficEdgeMetric>, AppError> {
        let q = build_hubble_istio_promql(namespace);
        let (hubble_rps, hubble_err, hubble_lat, istio_rps, istio_err, istio_lat) = tokio::try_join!(
            self.query_instant_raw(&q.hubble_rps),
            self.query_instant_raw(&q.hubble_error_rps),
            self.query_instant_raw(&q.hubble_p99_latency_ms),
            self.query_instant_raw(&q.istio_rps),
            self.query_instant_raw(&q.istio_error_rps),
            self.query_instant_raw(&q.istio_p99_latency_ms),
        )?;

        parse_hubble_istio_traffic_edges(
            Some(&hubble_rps),
            Some(&hubble_err),
            Some(&hubble_lat),
            Some(&istio_rps),
            Some(&istio_err),
            Some(&istio_lat),
        )
    }

    /// Queries Hubble L7 HTTP/DNS/Drop metrics and optional Tetragon policy event rate from an
    /// external Prometheus / Mimir / Thanos endpoint (`F-23.3`, `F-23.8`).
    pub async fn query_hubble_l7_metrics(
        &self,
        namespace: Option<&str>,
    ) -> Result<HubbleL7PrometheusSnapshot, AppError> {
        let q = build_hubble_l7_promql(namespace);
        let (http_rps, http_err_ratio, http_p95, dns_q, dns_err, drops, tetragon) = tokio::try_join!(
            self.query_instant_raw(&q.http_requests_rps),
            self.query_instant_raw(&q.http_error_ratio),
            self.query_instant_raw(&q.http_p95_latency_ms),
            self.query_instant_raw(&q.dns_queries_rps),
            self.query_instant_raw(&q.dns_error_responses_rps),
            self.query_instant_raw(&q.drop_rate_by_reason),
            self.query_instant_raw(&q.tetragon_policy_events_rate),
        )?;
        parse_hubble_l7_prometheus_metrics(
            Some(&http_rps),
            Some(&http_err_ratio),
            Some(&http_p95),
            Some(&dns_q),
            Some(&dns_err),
            Some(&drops),
            Some(&tetragon),
        )
    }

    /// Queries PVC volume capacity, used bytes, available bytes, and inode usage % concurrently
    /// from an external Prometheus / Mimir / Thanos endpoint (`df-pv`, `F-20.7`).
    ///
    /// Returns `(namespace, pvc_name, capacity_bytes, used_bytes, inodes_used_percent)` rows.
    pub async fn fetch_volume_stats(
        &self,
        namespace: Option<&str>,
    ) -> Result<Vec<PrometheusVolumeStatTuple>, AppError> {
        let q = build_pvc_volume_stats_promql(namespace);
        let (cap_json, used_json, avail_json, inodes_json) = tokio::try_join!(
            self.query_instant_raw(&q.capacity_bytes),
            self.query_instant_raw(&q.used_bytes),
            self.query_instant_raw(&q.available_bytes),
            self.query_instant_raw(&q.inodes_used_percent),
        )?;

        parse_prometheus_volume_stats(
            Some(&cap_json),
            Some(&used_json),
            Some(&avail_json),
            Some(&inodes_json),
        )
    }

    /// Backwards-compatible alias for [`Self::fetch_volume_stats`].
    pub async fn fetch_prometheus_volume_stats(
        &self,
        namespace: Option<&str>,
    ) -> Result<Vec<PrometheusVolumeStatTuple>, AppError> {
        self.fetch_volume_stats(namespace).await
    }
}

/// Builds PromQL queries for NVIDIA `dcgm-exporter` GPU utilization (`DCGM_FI_DEV_GPU_UTIL`),
/// framebuffer memory used (`DCGM_FI_DEV_FB_USED`), and framebuffer memory free
/// (`DCGM_FI_DEV_FB_FREE`) grouped by node and pod (`F-04.4`).
#[must_use]
pub fn promql_dcgm_gpu_utilization(
    node: Option<&str>,
    namespace: Option<&str>,
    pod: Option<&str>,
) -> DcgmGpuQueries {
    let mut parts = Vec::new();
    if let Some(n) = node.map(str::trim).filter(|s| !s.is_empty()) {
        parts.push(format!(r#"node="{}""#, escape_promql_label_value(n)));
    }
    if let Some(ns) = namespace.map(str::trim).filter(|s| !s.is_empty()) {
        parts.push(format!(r#"namespace="{}""#, escape_promql_label_value(ns)));
    }
    if let Some(p) = pod.map(str::trim).filter(|s| !s.is_empty()) {
        parts.push(format!(r#"pod="{}""#, escape_promql_label_value(p)));
    }
    let filter = parts.join(",");
    DcgmGpuQueries {
        gpu_util: format!(
            "avg by (node, Hostname, namespace, pod, gpu) (DCGM_FI_DEV_GPU_UTIL{{{filter}}})"
        ),
        fb_used: format!(
            "sum by (node, Hostname, namespace, pod, gpu) (DCGM_FI_DEV_FB_USED{{{filter}}}) * 1048576"
        ),
        fb_free: format!(
            "sum by (node, Hostname, namespace, pod, gpu) (DCGM_FI_DEV_FB_FREE{{{filter}}}) * 1048576"
        ),
    }
}

/// Builds Hubble (`hubble_flows_processed_total`, `hubble_http_request_duration_seconds_bucket`)
/// and Istio (`istio_requests_total`, `istio_request_duration_milliseconds_bucket`) PromQL queries
/// for source→destination RPS, error rate %, and p95 latency (`F-11.10`).
#[must_use]
pub fn build_hubble_istio_promql(namespace: Option<&str>) -> TrafficEdgePromqlQueries {
    let ns_opt = namespace
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(escape_promql_label_value);

    let (hubble_rps, hubble_error_rps, hubble_p95_latency_ms) = match &ns_opt {
        Some(ns) => (
            format!(
                r#"sum by (source_namespace, source_workload, destination_namespace, destination_workload, protocol) (rate(hubble_flows_processed_total{{source_namespace="{ns}"}}[5m]) or rate(hubble_flows_processed_total{{destination_namespace="{ns}"}}[5m]))"#
            ),
            format!(
                r#"sum by (source_namespace, source_workload, destination_namespace, destination_workload, protocol) (rate(hubble_flows_processed_total{{source_namespace="{ns}",verdict=~"DROPPED|ERROR"}}[5m]) or rate(hubble_flows_processed_total{{destination_namespace="{ns}",verdict=~"DROPPED|ERROR"}}[5m]))"#
            ),
            format!(
                r#"histogram_quantile(0.95, sum by (le, source_namespace, source_workload, destination_namespace, destination_workload) (rate(hubble_http_request_duration_seconds_bucket{{source_namespace="{ns}"}}[5m]) or rate(hubble_http_request_duration_seconds_bucket{{destination_namespace="{ns}"}}[5m]))) * 1000"#
            ),
        ),
        None => (
            "sum by (source_namespace, source_workload, destination_namespace, destination_workload, protocol) (rate(hubble_flows_processed_total{}[5m]))".to_owned(),
            r#"sum by (source_namespace, source_workload, destination_namespace, destination_workload, protocol) (rate(hubble_flows_processed_total{verdict=~"DROPPED|ERROR"}[5m]))"#.to_owned(),
            "histogram_quantile(0.95, sum by (le, source_namespace, source_workload, destination_namespace, destination_workload) (rate(hubble_http_request_duration_seconds_bucket{}[5m]))) * 1000".to_owned(),
        ),
    };

    let (istio_rps, istio_error_rps, istio_p95_latency_ms) = match &ns_opt {
        Some(ns) => (
            format!(
                r#"sum by (source_workload_namespace, source_workload, destination_workload_namespace, destination_workload, request_protocol) (rate(istio_requests_total{{source_workload_namespace="{ns}"}}[5m]) or rate(istio_requests_total{{destination_workload_namespace="{ns}"}}[5m]))"#
            ),
            format!(
                r#"sum by (source_workload_namespace, source_workload, destination_workload_namespace, destination_workload, request_protocol) (rate(istio_requests_total{{source_workload_namespace="{ns}",response_code=~"5.."}}[5m]) or rate(istio_requests_total{{destination_workload_namespace="{ns}",response_code=~"5.."}}[5m]))"#
            ),
            format!(
                r#"histogram_quantile(0.95, sum by (le, source_workload_namespace, source_workload, destination_workload_namespace, destination_workload) (rate(istio_request_duration_milliseconds_bucket{{source_workload_namespace="{ns}"}}[5m]) or rate(istio_request_duration_milliseconds_bucket{{destination_workload_namespace="{ns}"}}[5m])))"#
            ),
        ),
        None => (
            "sum by (source_workload_namespace, source_workload, destination_workload_namespace, destination_workload, request_protocol) (rate(istio_requests_total{}[5m]))".to_owned(),
            r#"sum by (source_workload_namespace, source_workload, destination_workload_namespace, destination_workload, request_protocol) (rate(istio_requests_total{response_code=~"5.."}[5m]))"#.to_owned(),
            "histogram_quantile(0.95, sum by (le, source_workload_namespace, source_workload, destination_workload_namespace, destination_workload) (rate(istio_request_duration_milliseconds_bucket{}[5m])))".to_owned(),
        ),
    };

    TrafficEdgePromqlQueries {
        hubble_rps,
        hubble_error_rps,
        hubble_p99_latency_ms: hubble_p95_latency_ms,
        istio_rps,
        istio_error_rps,
        istio_p99_latency_ms: istio_p95_latency_ms,
    }
}

/// Builds PromQL for Tetragon runtime policy events (`tetragon_policy_events_total`) (`F-23.8`).
#[must_use]
pub fn promql_tetragon_policy_events(namespace: Option<&str>) -> String {
    let filter = build_selector_filters(namespace, None, None);
    format!(
        "sum by (namespace, policy, hook, action) (rate(tetragon_policy_events_total{{{filter}}}[5m]))"
    )
}

/// Builds extended Hubble L7 HTTP/DNS/Drop PromQL queries plus optional Tetragon policy events
/// (`F-23.3`, `F-23.8`).
#[must_use]
pub fn build_hubble_l7_promql(namespace: Option<&str>) -> HubbleL7PromqlQueries {
    let ns_opt = namespace
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(escape_promql_label_value);

    let (
        http_requests_rps,
        http_error_ratio,
        http_p95_latency_ms,
        dns_queries_rps,
        dns_error_responses_rps,
        drop_rate_by_reason,
    ) = match &ns_opt {
        Some(ns) => (
            format!(
                r#"sum by (source_namespace, source_workload, destination_namespace, destination_workload) (rate(hubble_http_requests_total{{source_namespace="{ns}"}}[5m]) or rate(hubble_http_requests_total{{destination_namespace="{ns}"}}[5m]))"#
            ),
            format!(
                r#"sum by (source_namespace, source_workload, destination_namespace, destination_workload) (rate(hubble_http_requests_total{{source_namespace="{ns}",status=~"5.."}}[5m]) or rate(hubble_http_requests_total{{destination_namespace="{ns}",status=~"5.."}}[5m])) / clamp_min(sum by (source_namespace, source_workload, destination_namespace, destination_workload) (rate(hubble_http_requests_total{{source_namespace="{ns}"}}[5m]) or rate(hubble_http_requests_total{{destination_namespace="{ns}"}}[5m])), 1e-9)"#
            ),
            format!(
                r#"histogram_quantile(0.95, sum by (le, source_namespace, source_workload, destination_namespace, destination_workload) (rate(hubble_http_request_duration_seconds_bucket{{source_namespace="{ns}"}}[5m]) or rate(hubble_http_request_duration_seconds_bucket{{destination_namespace="{ns}"}}[5m]))) * 1000"#
            ),
            format!(
                r#"sum by (source_namespace, source_workload) (rate(hubble_dns_queries_total{{source_namespace="{ns}"}}[5m]))"#
            ),
            format!(
                r#"sum by (source_namespace, source_workload, rcode) (rate(hubble_dns_responses_total{{source_namespace="{ns}",rcode!="No Error"}}[5m]))"#
            ),
            format!(
                r#"sum by (reason, source_namespace, source_workload, destination_namespace, destination_workload) (rate(hubble_drop_total{{source_namespace="{ns}"}}[5m]) or rate(hubble_drop_total{{destination_namespace="{ns}"}}[5m]))"#
            ),
        ),
        None => (
            "sum by (source_namespace, source_workload, destination_namespace, destination_workload) (rate(hubble_http_requests_total{}[5m]))".to_owned(),
            r#"sum by (source_namespace, source_workload, destination_namespace, destination_workload) (rate(hubble_http_requests_total{status=~"5.."}[5m])) / clamp_min(sum by (source_namespace, source_workload, destination_namespace, destination_workload) (rate(hubble_http_requests_total{}[5m])), 1e-9)"#.to_owned(),
            "histogram_quantile(0.95, sum by (le, source_namespace, source_workload, destination_namespace, destination_workload) (rate(hubble_http_request_duration_seconds_bucket{}[5m]))) * 1000".to_owned(),
            "sum by (source_namespace, source_workload) (rate(hubble_dns_queries_total{}[5m]))".to_owned(),
            r#"sum by (source_namespace, source_workload, rcode) (rate(hubble_dns_responses_total{rcode!="No Error"}[5m]))"#.to_owned(),
            "sum by (reason, source_namespace, source_workload, destination_namespace, destination_workload) (rate(hubble_drop_total{}[5m]))".to_owned(),
        ),
    };

    HubbleL7PromqlQueries {
        http_requests_rps,
        http_error_ratio,
        http_p95_latency_ms,
        dns_queries_rps,
        dns_error_responses_rps,
        drop_rate_by_reason,
        tetragon_policy_events_rate: promql_tetragon_policy_events(namespace),
    }
}

/// Queries in-cluster Prometheus via Kubernetes API Service Proxy for Hubble L7 HTTP/DNS/Drop
/// metrics and optional Tetragon policy events concurrently (`F-23.3`, `F-23.8`).
pub async fn query_hubble_l7_metrics(
    client: &Client,
    service: &DiscoveredPrometheusService,
    namespace: Option<&str>,
) -> Result<HubbleL7PrometheusSnapshot, AppError> {
    let q = build_hubble_l7_promql(namespace);
    let (http_rps, http_err_ratio, http_p95, dns_q, dns_err, drops, tetragon) = tokio::try_join!(
        execute_prom_instant_query(client, service, &q.http_requests_rps),
        execute_prom_instant_query(client, service, &q.http_error_ratio),
        execute_prom_instant_query(client, service, &q.http_p95_latency_ms),
        execute_prom_instant_query(client, service, &q.dns_queries_rps),
        execute_prom_instant_query(client, service, &q.dns_error_responses_rps),
        execute_prom_instant_query(client, service, &q.drop_rate_by_reason),
        execute_prom_instant_query(client, service, &q.tetragon_policy_events_rate),
    )?;
    parse_hubble_l7_prometheus_metrics(
        Some(&http_rps),
        Some(&http_err_ratio),
        Some(&http_p95),
        Some(&dns_q),
        Some(&dns_err),
        Some(&drops),
        Some(&tetragon),
    )
}

/// Parses raw Prometheus `/api/v1/query` vector JSON responses for Hubble L7 HTTP/DNS/Drops and
/// optional Tetragon policy events into a [`HubbleL7PrometheusSnapshot`] (`F-23.3`, `F-23.8`).
pub fn parse_hubble_l7_prometheus_metrics(
    http_rps_json: Option<&str>,
    http_error_ratio_json: Option<&str>,
    http_p95_latency_json: Option<&str>,
    dns_queries_json: Option<&str>,
    dns_error_responses_json: Option<&str>,
    drops_json: Option<&str>,
    tetragon_events_json: Option<&str>,
) -> Result<HubbleL7PrometheusSnapshot, AppError> {
    #[derive(Default)]
    struct L7Accum {
        rps: f64,
        error_ratio: f64,
        p95_latency_ms: Option<f64>,
        dropped_rps: f64,
    }

    let mut by_edge: BTreeMap<EdgeKey, L7Accum> = BTreeMap::new();
    let mut drops_by_reason: BTreeMap<String, f64> = BTreeMap::new();
    let mut dns_queries_rps = 0.0_f64;
    let mut dns_error_responses_rps = 0.0_f64;
    let mut tetragon_total: Option<f64> = None;

    if let Some(body) = http_rps_json {
        for sample in parse_prom_vector_samples(body)? {
            if let Some((key, _)) = extract_hubble_edge_key(&sample.labels) {
                by_edge.entry(key).or_default().rps += sample.value.max(0.0);
            }
        }
    }
    if let Some(body) = http_error_ratio_json {
        for sample in parse_prom_vector_samples(body)? {
            if let Some((key, _)) = extract_hubble_edge_key(&sample.labels)
                && sample.value.is_finite()
                && sample.value >= 0.0
            {
                let ratio = sample.value.clamp(0.0, 1.0);
                let entry = by_edge.entry(key).or_default();
                entry.error_ratio = entry.error_ratio.max(ratio);
            }
        }
    }
    if let Some(body) = http_p95_latency_json {
        for sample in parse_prom_vector_samples(body)? {
            if let Some((key, _)) = extract_hubble_edge_key(&sample.labels)
                && sample.value.is_finite()
                && sample.value >= 0.0
            {
                let entry = by_edge.entry(key).or_default();
                entry.p95_latency_ms = Some(
                    entry
                        .p95_latency_ms
                        .map_or(sample.value, |prev| prev.max(sample.value)),
                );
            }
        }
    }
    if let Some(body) = dns_queries_json {
        for sample in parse_prom_vector_samples(body)? {
            if sample.value.is_finite() && sample.value > 0.0 {
                dns_queries_rps += sample.value;
            }
        }
    }
    if let Some(body) = dns_error_responses_json {
        for sample in parse_prom_vector_samples(body)? {
            if sample.value.is_finite() && sample.value > 0.0 {
                dns_error_responses_rps += sample.value;
            }
        }
    }
    if let Some(body) = drops_json {
        for sample in parse_prom_vector_samples(body)? {
            if !sample.value.is_finite() || sample.value <= 0.0 {
                continue;
            }
            let reason = non_empty_label(&sample.labels, &["reason"])
                .unwrap_or_else(|| "POLICY_DENIED".to_owned());
            *drops_by_reason.entry(reason).or_insert(0.0) += sample.value;
            if let Some((key, _)) = extract_hubble_edge_key(&sample.labels) {
                by_edge.entry(key).or_default().dropped_rps += sample.value;
            }
        }
    }
    if let Some(body) = tetragon_events_json {
        for sample in parse_prom_vector_samples(body)? {
            if sample.value.is_finite() && sample.value >= 0.0 {
                *tetragon_total.get_or_insert(0.0) += sample.value;
            }
        }
    }

    let mut edges = Vec::with_capacity(by_edge.len());
    let mut summaries = Vec::with_capacity(by_edge.len());
    for ((src_ns, src_w, dst_ns, dst_w), acc) in by_edge {
        let total_rps = (acc.rps + acc.dropped_rps).max(0.0);
        let error_rate_percent = if total_rps > 0.0 {
            let http_error_rps = acc.rps.max(0.0) * acc.error_ratio;
            compute_error_rate_percent(http_error_rps + acc.dropped_rps.max(0.0), total_rps)
        } else if acc.error_ratio > 0.0 {
            (acc.error_ratio * 100.0).clamp(0.0, 100.0)
        } else {
            0.0
        };
        let forwarded_flows = acc.rps.round().max(0.0) as u64;
        let dropped_flows = acc.dropped_rps.round().max(0.0) as u64;
        let total_flows = forwarded_flows.saturating_add(dropped_flows);

        edges.push(TrafficEdgeMetric {
            source_workload: src_w.clone(),
            target_workload: dst_w.clone(),
            source_namespace: src_ns.clone(),
            target_namespace: dst_ns.clone(),
            requests_per_sec: total_rps,
            error_rate_percent,
            p95_latency_ms: acc.p95_latency_ms,
            protocol: "http".to_owned(),
            source: TrafficOverlaySource::Hubble,
        });
        summaries.push(HubbleServiceLatencySummary {
            source_namespace: src_ns.unwrap_or_else(|| "default".to_owned()),
            source_workload: src_w,
            dest_namespace: dst_ns.unwrap_or_else(|| "default".to_owned()),
            dest_workload: dst_w,
            protocol: HubbleL7Protocol::Http,
            total_flows,
            forwarded_flows,
            dropped_flows,
            audit_flows: 0,
            error_rate_percent,
            p50_latency_ms: None,
            p95_latency_ms: acc.p95_latency_ms,
            p99_latency_ms: None,
        });
    }

    Ok(HubbleL7PrometheusSnapshot {
        edges,
        summaries,
        drops_by_reason,
        dns_queries_rps,
        dns_error_responses_rps,
        tetragon_policy_events_rps: tetragon_total,
    })
}

/// Queries in-cluster Prometheus via Kubernetes API Service Proxy for Cilium Hubble
/// (`hubble_flows_processed_total`) and Istio (`istio_requests_total`) source→destination RPS,
/// error rate %, and p95 latency concurrently, returning normalized [`TrafficEdgeMetric`] rows (`F-11.10`).
pub async fn promql_hubble_istio_edges(
    client: &Client,
    service: &DiscoveredPrometheusService,
    namespace: Option<&str>,
) -> Result<Vec<TrafficEdgeMetric>, AppError> {
    let q = build_hubble_istio_promql(namespace);
    let (hubble_rps, hubble_err, hubble_lat, istio_rps, istio_err, istio_lat) = tokio::try_join!(
        execute_prom_instant_query(client, service, &q.hubble_rps),
        execute_prom_instant_query(client, service, &q.hubble_error_rps),
        execute_prom_instant_query(client, service, &q.hubble_p99_latency_ms),
        execute_prom_instant_query(client, service, &q.istio_rps),
        execute_prom_instant_query(client, service, &q.istio_error_rps),
        execute_prom_instant_query(client, service, &q.istio_p99_latency_ms),
    )?;

    parse_hubble_istio_traffic_edges(
        Some(&hubble_rps),
        Some(&hubble_err),
        Some(&hubble_lat),
        Some(&istio_rps),
        Some(&istio_err),
        Some(&istio_lat),
    )
}

async fn execute_prom_instant_query(
    client: &Client,
    service: &DiscoveredPrometheusService,
    promql: &str,
) -> Result<String, AppError> {
    let base_path = service.validated_api_proxy_base_path()?;
    let encoded = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("query", promql)
        .finish();
    let uri = format!("{base_path}/api/v1/query?{encoded}");
    execute_prom_proxy_get(client, &uri, service.tenant_org_id.as_deref()).await
}

/// Builds PromQL queries for PVC capacity, used bytes, available bytes, and inode utilization %
/// (`kubelet_volume_stats_*`, `F-20.7`).
#[must_use]
pub fn build_pvc_volume_stats_promql(namespace: Option<&str>) -> PvcVolumePromqlQueries {
    let filter = build_selector_filters(namespace, None, None);
    PvcVolumePromqlQueries {
        capacity_bytes: format!(
            "max by (namespace, persistentvolumeclaim) (kubelet_volume_stats_capacity_bytes{{{filter}}})"
        ),
        used_bytes: format!(
            "max by (namespace, persistentvolumeclaim) (kubelet_volume_stats_used_bytes{{{filter}}})"
        ),
        available_bytes: format!(
            "max by (namespace, persistentvolumeclaim) (kubelet_volume_stats_available_bytes{{{filter}}})"
        ),
        inodes_used_percent: format!(
            "100 * max by (namespace, persistentvolumeclaim) (kubelet_volume_stats_inodes_used{{{filter}}}) / max by (namespace, persistentvolumeclaim) (kubelet_volume_stats_inodes{{{filter}}} > 0)"
        ),
    }
}

/// Queries in-cluster Prometheus via Kubernetes API Service Proxy for `kubelet_volume_stats_*`
/// PVC capacity, used bytes, available bytes, and inode utilization % (`F-20.7`).
///
/// Returns `(namespace, pvc_name, capacity_bytes, used_bytes, inodes_used_percent)` rows matching
/// `clustivo_analysis::compute_pvc_disk_usage`.
pub async fn fetch_prometheus_volume_stats(
    client: &Client,
    prom_endpoint: &DiscoveredPrometheusService,
    namespace: Option<&str>,
) -> Result<Vec<PrometheusVolumeStatTuple>, AppError> {
    let q = build_pvc_volume_stats_promql(namespace);
    let (cap_json, used_json, avail_json, inodes_json) = tokio::try_join!(
        execute_prom_instant_query(client, prom_endpoint, &q.capacity_bytes),
        execute_prom_instant_query(client, prom_endpoint, &q.used_bytes),
        execute_prom_instant_query(client, prom_endpoint, &q.available_bytes),
        execute_prom_instant_query(client, prom_endpoint, &q.inodes_used_percent),
    )?;

    parse_prometheus_volume_stats(
        Some(&cap_json),
        Some(&used_json),
        Some(&avail_json),
        Some(&inodes_json),
    )
}

#[derive(Default)]
struct RawPvcVolumeAccum {
    capacity_bytes: Option<u64>,
    used_bytes: Option<u64>,
    available_bytes: Option<u64>,
    inodes_used_percent: Option<f64>,
}

/// Parses raw Prometheus `/api/v1/query` vector JSON responses for `kubelet_volume_stats_*`
/// into deterministically sorted `(namespace, pvc_name, capacity_bytes, used_bytes, inodes_used_percent)`
/// tuples (`F-20.7`).
pub fn parse_prometheus_volume_stats(
    capacity_json: Option<&str>,
    used_json: Option<&str>,
    available_json: Option<&str>,
    inodes_pct_json: Option<&str>,
) -> Result<Vec<PrometheusVolumeStatTuple>, AppError> {
    let mut by_pvc: BTreeMap<(String, String), RawPvcVolumeAccum> = BTreeMap::new();

    let extract_key = |labels: &BTreeMap<String, String>| -> Option<(String, String)> {
        let pvc = non_empty_label(labels, &["persistentvolumeclaim", "pvc"])?;
        let ns = non_empty_label(labels, &["namespace", "exported_namespace"])
            .unwrap_or_else(|| "default".to_owned());
        Some((ns, pvc))
    };

    let sample_to_u64 = |val: f64| -> Option<u64> {
        if !val.is_finite() || val < 0.0 {
            return None;
        }
        let rounded = val.round();
        if rounded >= 18_446_744_073_709_551_616.0 {
            return Some(u64::MAX);
        }
        Some(rounded as u64)
    };

    if let Some(body) = capacity_json {
        for sample in parse_prom_vector_samples(body)? {
            if let (Some(key), Some(bytes)) =
                (extract_key(&sample.labels), sample_to_u64(sample.value))
            {
                let entry = by_pvc.entry(key).or_default();
                entry.capacity_bytes =
                    Some(entry.capacity_bytes.map_or(bytes, |prev| prev.max(bytes)));
            }
        }
    }
    if let Some(body) = used_json {
        for sample in parse_prom_vector_samples(body)? {
            if let (Some(key), Some(bytes)) =
                (extract_key(&sample.labels), sample_to_u64(sample.value))
            {
                let entry = by_pvc.entry(key).or_default();
                entry.used_bytes = Some(entry.used_bytes.map_or(bytes, |prev| prev.max(bytes)));
            }
        }
    }
    if let Some(body) = available_json {
        for sample in parse_prom_vector_samples(body)? {
            if let (Some(key), Some(bytes)) =
                (extract_key(&sample.labels), sample_to_u64(sample.value))
            {
                let entry = by_pvc.entry(key).or_default();
                entry.available_bytes =
                    Some(entry.available_bytes.map_or(bytes, |prev| prev.max(bytes)));
            }
        }
    }
    if let Some(body) = inodes_pct_json {
        for sample in parse_prom_vector_samples(body)? {
            if let Some(key) = extract_key(&sample.labels)
                && sample.value.is_finite()
                && sample.value >= 0.0
            {
                let clamped = sample.value.clamp(0.0, 100.0);
                let entry = by_pvc.entry(key).or_default();
                entry.inodes_used_percent = Some(
                    entry
                        .inodes_used_percent
                        .map_or(clamped, |prev| prev.max(clamped)),
                );
            }
        }
    }

    let mut rows = Vec::with_capacity(by_pvc.len());
    for ((ns, pvc), acc) in by_pvc {
        let capacity_bytes = acc.capacity_bytes.unwrap_or_else(|| {
            acc.used_bytes
                .unwrap_or(0)
                .saturating_add(acc.available_bytes.unwrap_or(0))
        });
        let used_bytes = acc.used_bytes.unwrap_or_else(|| {
            acc.available_bytes
                .map_or(0, |avail| capacity_bytes.saturating_sub(avail))
        });
        rows.push((ns, pvc, capacity_bytes, used_bytes, acc.inodes_used_percent));
    }
    Ok(rows)
}

type EdgeKey = (Option<String>, String, Option<String>, String);

#[derive(Default)]
struct RawEdgeAccum {
    rps: f64,
    error_rps: f64,
    latency_ms: Option<f64>,
    protocol: String,
}

/// Parses raw Prometheus `/api/v1/query` vector JSON responses for Hubble and Istio traffic metrics
/// into merged, deterministically ordered [`TrafficEdgeMetric`] rows (`F-11.10`).
///
/// The p99 tail latency in milliseconds is stored in [`TrafficEdgeMetric::p95_latency_ms`].
pub fn parse_hubble_istio_traffic_edges(
    hubble_rps_json: Option<&str>,
    hubble_err_json: Option<&str>,
    hubble_p99_json: Option<&str>,
    istio_rps_json: Option<&str>,
    istio_err_json: Option<&str>,
    istio_p99_json: Option<&str>,
) -> Result<Vec<TrafficEdgeMetric>, AppError> {
    let mut hubble_map: BTreeMap<EdgeKey, RawEdgeAccum> = BTreeMap::new();
    let mut istio_map: BTreeMap<EdgeKey, RawEdgeAccum> = BTreeMap::new();

    if let Some(body) = hubble_rps_json {
        for sample in parse_prom_vector_samples(body)? {
            if let Some((key, proto)) = extract_hubble_edge_key(&sample.labels) {
                let entry = hubble_map.entry(key).or_default();
                entry.rps += sample.value.max(0.0);
                if entry.protocol.is_empty() && !proto.is_empty() {
                    entry.protocol = proto;
                }
            }
        }
    }
    if let Some(body) = hubble_err_json {
        for sample in parse_prom_vector_samples(body)? {
            if let Some((key, proto)) = extract_hubble_edge_key(&sample.labels) {
                let entry = hubble_map.entry(key).or_default();
                entry.error_rps += sample.value.max(0.0);
                if entry.protocol.is_empty() && !proto.is_empty() {
                    entry.protocol = proto;
                }
            }
        }
    }
    if let Some(body) = hubble_p99_json {
        for sample in parse_prom_vector_samples(body)? {
            if let Some((key, _)) = extract_hubble_edge_key(&sample.labels)
                && sample.value >= 0.0
            {
                let entry = hubble_map.entry(key).or_default();
                entry.latency_ms = Some(
                    entry
                        .latency_ms
                        .map_or(sample.value, |prev| prev.max(sample.value)),
                );
            }
        }
    }

    if let Some(body) = istio_rps_json {
        for sample in parse_prom_vector_samples(body)? {
            if let Some((key, proto)) = extract_istio_edge_key(&sample.labels) {
                let entry = istio_map.entry(key).or_default();
                entry.rps += sample.value.max(0.0);
                if entry.protocol.is_empty() && !proto.is_empty() {
                    entry.protocol = proto;
                }
            }
        }
    }
    if let Some(body) = istio_err_json {
        for sample in parse_prom_vector_samples(body)? {
            if let Some((key, proto)) = extract_istio_edge_key(&sample.labels) {
                let entry = istio_map.entry(key).or_default();
                entry.error_rps += sample.value.max(0.0);
                if entry.protocol.is_empty() && !proto.is_empty() {
                    entry.protocol = proto;
                }
            }
        }
    }
    if let Some(body) = istio_p99_json {
        for sample in parse_prom_vector_samples(body)? {
            if let Some((key, _)) = extract_istio_edge_key(&sample.labels)
                && sample.value >= 0.0
            {
                let entry = istio_map.entry(key).or_default();
                entry.latency_ms = Some(
                    entry
                        .latency_ms
                        .map_or(sample.value, |prev| prev.max(sample.value)),
                );
            }
        }
    }

    let mut all_keys: Vec<EdgeKey> = hubble_map.keys().chain(istio_map.keys()).cloned().collect();
    all_keys.sort();
    all_keys.dedup();

    let mut edges = Vec::with_capacity(all_keys.len());
    for key in all_keys {
        let hubble = hubble_map.remove(&key);
        let istio = istio_map.remove(&key);
        let (source_namespace, source_workload, target_namespace, target_workload) = key;

        let metric = match (hubble, istio) {
            (Some(h), None) => {
                let total = h.rps.max(h.error_rps);
                let error_rate_percent = compute_error_rate_percent(h.error_rps, total);
                TrafficEdgeMetric {
                    source_workload,
                    target_workload,
                    source_namespace,
                    target_namespace,
                    requests_per_sec: total,
                    error_rate_percent,
                    p95_latency_ms: h.latency_ms,
                    protocol: if h.protocol.is_empty() {
                        "tcp".to_owned()
                    } else {
                        h.protocol
                    },
                    source: TrafficOverlaySource::Hubble,
                }
            }
            (None, Some(i)) => {
                let total = i.rps.max(i.error_rps);
                let error_rate_percent = compute_error_rate_percent(i.error_rps, total);
                TrafficEdgeMetric {
                    source_workload,
                    target_workload,
                    source_namespace,
                    target_namespace,
                    requests_per_sec: total,
                    error_rate_percent,
                    p95_latency_ms: i.latency_ms,
                    protocol: if i.protocol.is_empty() {
                        "http".to_owned()
                    } else {
                        i.protocol
                    },
                    source: TrafficOverlaySource::Istio,
                }
            }
            (Some(h), Some(i)) => {
                let h_total = h.rps.max(h.error_rps);
                let i_total = i.rps.max(i.error_rps);
                let h_err_pct = compute_error_rate_percent(h.error_rps, h_total);
                let i_err_pct = compute_error_rate_percent(i.error_rps, i_total);
                let protocol = if !i.protocol.is_empty() {
                    i.protocol
                } else if !h.protocol.is_empty() {
                    h.protocol
                } else {
                    "http".to_owned()
                };
                TrafficEdgeMetric {
                    source_workload,
                    target_workload,
                    source_namespace,
                    target_namespace,
                    requests_per_sec: i_total.max(h_total),
                    error_rate_percent: i_err_pct.max(h_err_pct),
                    p95_latency_ms: i.latency_ms.or(h.latency_ms),
                    protocol,
                    source: TrafficOverlaySource::Combined,
                }
            }
            (None, None) => continue,
        };
        edges.push(metric);
    }

    Ok(edges)
}

fn compute_error_rate_percent(error_rps: f64, total_rps: f64) -> f64 {
    if total_rps > 0.0 && error_rps.is_finite() && total_rps.is_finite() {
        ((error_rps / total_rps) * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    }
}

struct PromVectorSample {
    labels: BTreeMap<String, String>,
    value: f64,
}

fn parse_prom_vector_samples(json_str: &str) -> Result<Vec<PromVectorSample>, AppError> {
    let parsed: Value = serde_json::from_str(json_str)?;
    let status = parsed
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("error");
    if status != "success" {
        let err_msg = parsed
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("unknown Prometheus query error");
        return Err(AppError::new(
            ErrorKind::Internal,
            format!("Prometheus query failed: {err_msg}"),
        ));
    }

    let results = parsed
        .pointer("/data/result")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut out = Vec::with_capacity(results.len());
    for item in results {
        let labels = extract_metric_labels(item.get("metric"));
        let sample = item.get("value").and_then(parse_prom_sample).or_else(|| {
            item.get("values")
                .and_then(Value::as_array)
                .and_then(|arr| arr.last())
                .and_then(parse_prom_sample)
        });
        if let Some(pt) = sample {
            out.push(PromVectorSample {
                labels,
                value: pt.value,
            });
        }
    }
    Ok(out)
}

fn extract_hubble_edge_key(labels: &BTreeMap<String, String>) -> Option<(EdgeKey, String)> {
    let src = non_empty_label(labels, &["source_workload", "source_app", "source"])?;
    let dst = non_empty_label(
        labels,
        &["destination_workload", "destination_app", "destination"],
    )?;
    let src_ns = non_empty_label(labels, &["source_namespace"]);
    let dst_ns = non_empty_label(labels, &["destination_namespace"]);
    let proto = non_empty_label(labels, &["protocol", "subtype"])
        .map(|p| p.to_ascii_lowercase())
        .unwrap_or_default();
    Some(((src_ns, src, dst_ns, dst), proto))
}

fn extract_istio_edge_key(labels: &BTreeMap<String, String>) -> Option<(EdgeKey, String)> {
    let src = non_empty_label(
        labels,
        &["source_workload", "source_canonical_service", "source_app"],
    )?;
    let dst = non_empty_label(
        labels,
        &[
            "destination_workload",
            "destination_canonical_service",
            "destination_service_name",
            "destination_app",
        ],
    )?;
    let src_ns = non_empty_label(labels, &["source_workload_namespace", "source_namespace"]);
    let dst_ns = non_empty_label(
        labels,
        &[
            "destination_workload_namespace",
            "destination_service_namespace",
            "destination_namespace",
        ],
    );
    let proto = non_empty_label(labels, &["request_protocol", "connection_security_policy"])
        .map(|p| p.to_ascii_lowercase())
        .unwrap_or_default();
    Some(((src_ns, src, dst_ns, dst), proto))
}

fn non_empty_label(labels: &BTreeMap<String, String>, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(val) = labels.get(*k) {
            let trimmed = val.trim();
            if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("unknown") {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn escape_promql_label_value(raw: &str) -> String {
    raw.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

/// Built-in read-only PromQL query detecting container restart spikes over the last 15 minutes.
pub const PROMQL_RESTART_SPIKE_RATE: &str = "sum by (namespace, pod, container) (increase(kube_pod_container_status_restarts_total[15m])) > 0";

/// Built-in read-only PromQL query computing API server p99 request latency excluding long-lived streams.
pub const PROMQL_APISERVER_P99_LATENCY: &str = r#"histogram_quantile(0.99, sum by (le, verb, resource) (rate(apiserver_request_duration_seconds_bucket{verb!~"WATCH|CONNECT"}[5m])))"#;

/// Built-in read-only PromQL query computing CoreDNS error response rates by `rcode`.
pub const PROMQL_COREDNS_ERROR_RATE: &str =
    r#"sum by (rcode) (rate(coredns_dns_responses_total{rcode=~"SERVFAIL|NXDOMAIN|REFUSED"}[5m]))"#;

/// Builds a namespace/pod-scoped container restart spike rate PromQL query.
#[must_use]
pub fn promql_restart_spike_rate(namespace: Option<&str>, pod: Option<&str>) -> String {
    let filter = build_selector_filters(namespace, pod, None);
    if filter.is_empty() {
        PROMQL_RESTART_SPIKE_RATE.to_owned()
    } else {
        format!(
            "sum by (namespace, pod, container) (increase(kube_pod_container_status_restarts_total{{{filter}}}[15m])) > 0"
        )
    }
}

/// Builds a PromQL query computing CPU CFS throttling percentage (`0..100`) per Pod/Namespace.
#[must_use]
pub fn promql_cpu_cfs_throttling(namespace: Option<&str>, pod: Option<&str>) -> String {
    let filter = build_selector_filters(namespace, pod, None);
    format!(
        "100 * sum by (namespace, pod) (rate(container_cpu_cfs_throttled_periods_total{{{filter}}}[5m])) / clamp_min(sum by (namespace, pod) (rate(container_cpu_cfs_periods_total{{{filter}}}[5m])), 1)"
    )
}

/// Builds a PromQL query returning OOMKilled container counts per Pod/Container.
#[must_use]
pub fn promql_oom_kills(namespace: Option<&str>, pod: Option<&str>) -> String {
    let filter = build_selector_filters(namespace, pod, Some(r#"reason="OOMKilled""#));
    format!(
        "sum by (namespace, pod, container) (kube_pod_container_status_last_terminated_reason{{{filter}}})"
    )
}

/// Builds a PromQL query for Linux PSI (Pressure Stall Information) CPU contention on nodes.
#[must_use]
pub fn promql_node_psi(node: Option<&str>) -> String {
    match node.filter(|n| !n.trim().is_empty()) {
        Some(n) => {
            let escaped = escape_promql_label_value(n);
            format!(
                r#"rate(node_pressure_cpu_waiting_seconds_total{{node="{escaped}"}}[5m]) * 100"#
            )
        }
        None => "rate(node_pressure_cpu_waiting_seconds_total[5m]) * 100".to_owned(),
    }
}

fn build_selector_filters(
    namespace: Option<&str>,
    pod: Option<&str>,
    extra: Option<&str>,
) -> String {
    let mut parts = Vec::new();
    if let Some(ns) = namespace.filter(|s| !s.trim().is_empty()) {
        let escaped = escape_promql_label_value(ns);
        parts.push(format!(r#"namespace="{escaped}""#));
    }
    if let Some(p) = pod.filter(|s| !s.trim().is_empty()) {
        let escaped = escape_promql_label_value(p);
        parts.push(format!(r#"pod="{escaped}""#));
    }
    if let Some(ex) = extra {
        parts.push(ex.to_owned());
    }
    parts.join(",")
}

/// Checks whether a PromQL label matcher block `{...}` contains an UNQUOTED `cluster` label name
/// (ignoring `"cluster=..."` substrings that appear inside quoted label values).
fn selector_has_unquoted_cluster_label(inner: &str) -> bool {
    let bytes = inner.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        while i < len && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= len {
            break;
        }
        let name_start = i;
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let name = &inner[name_start..i];
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let has_op = if i < len && bytes[i] == b'=' {
                true
            } else {
                i + 1 < len && bytes[i] == b'!' && (bytes[i + 1] == b'=' || bytes[i + 1] == b'~')
            };
            if has_op && name == "cluster" {
                return true;
            }
        }
        while i < len {
            match bytes[i] {
                b',' => {
                    i += 1;
                    break;
                }
                b'"' | b'\'' => {
                    let quote = bytes[i];
                    i += 1;
                    while i < len {
                        if bytes[i] == b'\\' && i + 1 < len {
                            i += 2;
                        } else if bytes[i] == quote {
                            i += 1;
                            break;
                        } else {
                            i += 1;
                        }
                    }
                }
                b'`' => {
                    i += 1;
                    while i < len && bytes[i] != b'`' {
                        i += 1;
                    }
                    if i < len {
                        i += 1;
                    }
                }
                _ => i += 1,
            }
        }
    }
    false
}

fn is_promql_label_list_keyword(ident: &str) -> bool {
    ident.eq_ignore_ascii_case("by")
        || ident.eq_ignore_ascii_case("without")
        || ident.eq_ignore_ascii_case("on")
        || ident.eq_ignore_ascii_case("ignoring")
        || ident.eq_ignore_ascii_case("group_left")
        || ident.eq_ignore_ascii_case("group_right")
}

fn is_promql_keyword(ident: &str) -> bool {
    let lower = ident.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "and"
            | "or"
            | "unless"
            | "by"
            | "without"
            | "on"
            | "ignoring"
            | "group_left"
            | "group_right"
            | "bool"
            | "offset"
            | "start"
            | "end"
            | "atan2"
            | "inf"
            | "nan"
            | "true"
            | "false"
            | "sum"
            | "min"
            | "max"
            | "avg"
            | "group"
            | "stddev"
            | "stdvar"
            | "count"
            | "count_values"
            | "bottomk"
            | "topk"
            | "quantile"
            | "limitk"
            | "limit_ratio"
            | "smoothed"
            | "anchored"
    )
}

/// Injects `cluster="<cluster_label>"` into metric selectors in a PromQL query (for multi-cluster
/// external Mimir/Thanos/Prometheus backends), skipping selectors that already specify an unquoted
/// `cluster` label matcher and injecting `{cluster="..."}` onto bare metric identifiers inside
/// function expressions.
#[must_use]
pub fn inject_cluster_label_into_promql(promql: &str, cluster_label: &str) -> String {
    let trimmed = promql.trim();
    if trimmed.is_empty() || cluster_label.is_empty() {
        return promql.to_owned();
    }
    let escaped = escape_promql_label_value(cluster_label);
    let injection = format!(r#"cluster="{escaped}""#);

    let chars: Vec<char> = trimmed.chars().collect();
    let n = chars.len();
    let mut out = String::with_capacity(trimmed.len() + injection.len() + 16);
    let mut i = 0;

    while i < n {
        let ch = chars[i];

        // Quoted strings ("..." or '...') with backslash escapes.
        if ch == '"' || ch == '\'' {
            let quote = ch;
            out.push(ch);
            i += 1;
            while i < n {
                let c = chars[i];
                out.push(c);
                i += 1;
                if c == '\\' && i < n {
                    out.push(chars[i]);
                    i += 1;
                } else if c == quote {
                    break;
                }
            }
            continue;
        }

        // Raw backtick string (`...`).
        if ch == '`' {
            out.push(ch);
            i += 1;
            while i < n {
                let c = chars[i];
                out.push(c);
                i += 1;
                if c == '`' {
                    break;
                }
            }
            continue;
        }

        // PromQL line comment (# ... \n).
        if ch == '#' {
            while i < n && chars[i] != '\n' {
                out.push(chars[i]);
                i += 1;
            }
            continue;
        }

        // Range/subquery duration bracket ([5m], [1h:5m]).
        if ch == '[' {
            out.push(ch);
            i += 1;
            while i < n {
                let c = chars[i];
                out.push(c);
                i += 1;
                if c == ']' {
                    break;
                }
            }
            continue;
        }

        // Numeric or duration literal (e.g., 100, 0.99, 1e-5, 5m, 1h30m, 0x1a).
        if ch.is_ascii_digit() {
            out.push(ch);
            i += 1;
            while i < n {
                let c = chars[i];
                if c.is_ascii_alphanumeric() || c == '_' || c == '.' {
                    out.push(c);
                    i += 1;
                    if (c == 'e' || c == 'E') && i < n && (chars[i] == '+' || chars[i] == '-') {
                        out.push(chars[i]);
                        i += 1;
                    }
                } else {
                    break;
                }
            }
            continue;
        }

        // Explicit label selector block `{...}`.
        if ch == '{' {
            let mut j = i + 1;
            while j < n {
                match chars[j] {
                    '"' | '\'' => {
                        let q = chars[j];
                        j += 1;
                        while j < n {
                            if chars[j] == '\\' && j + 1 < n {
                                j += 2;
                            } else if chars[j] == q {
                                j += 1;
                                break;
                            } else {
                                j += 1;
                            }
                        }
                    }
                    '`' => {
                        j += 1;
                        while j < n && chars[j] != '`' {
                            j += 1;
                        }
                        if j < n {
                            j += 1;
                        }
                    }
                    '}' => break,
                    _ => j += 1,
                }
            }
            if j < n {
                let inner: String = chars[i + 1..j].iter().collect();
                let inner_trimmed = inner.trim();
                let has_cluster = selector_has_unquoted_cluster_label(inner_trimmed);
                out.push('{');
                if has_cluster {
                    out.push_str(&inner);
                } else if inner_trimmed.is_empty() {
                    out.push_str(&injection);
                } else {
                    out.push_str(&injection);
                    out.push(',');
                    out.push_str(inner_trimmed);
                }
                out.push('}');
                i = j + 1;
                continue;
            }
            out.push(ch);
            i += 1;
            continue;
        }

        // PromQL identifier: function name, keyword, or bare metric identifier.
        if ch.is_ascii_alphabetic() || ch == '_' || ch == ':' {
            let start = i;
            i += 1;
            while i < n && (chars[i].is_ascii_alphanumeric() || chars[i] == '_' || chars[i] == ':')
            {
                i += 1;
            }
            let ident: String = chars[start..i].iter().collect();
            out.push_str(&ident);

            let mut look = i;
            while look < n && chars[look].is_ascii_whitespace() {
                look += 1;
            }
            let next_non_ws = chars.get(look).copied();

            // Grouping/matching clause label lists (`by (node, pod)`, `on (instance)`, etc.)
            // contain label names rather than metric names: copy verbatim.
            if is_promql_label_list_keyword(&ident) && next_non_ws == Some('(') {
                while i < look {
                    out.push(chars[i]);
                    i += 1;
                }
                let mut depth = 0usize;
                while i < n {
                    let c = chars[i];
                    out.push(c);
                    i += 1;
                    if c == '(' {
                        depth += 1;
                    } else if c == ')' {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            break;
                        }
                    }
                }
                continue;
            }

            if next_non_ws == Some('{') || next_non_ws == Some('(') || is_promql_keyword(&ident) {
                continue;
            }

            // Bare metric identifier: attach `{cluster="..."}`.
            out.push('{');
            out.push_str(&injection);
            out.push('}');
            continue;
        }

        out.push(ch);
        i += 1;
    }

    out
}

/// Parses a Prometheus `/api/v1/alerts` JSON payload into [`PrometheusAlert`] rows.
pub fn parse_prometheus_alerts_response(json_str: &str) -> Result<Vec<PrometheusAlert>, AppError> {
    let mut parsed: Value = serde_json::from_str(json_str)?;
    let status = parsed
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("error");
    if status != "success" {
        let err_msg = parsed
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("unknown Prometheus alerts error");
        return Err(AppError::new(
            ErrorKind::Internal,
            format!("Prometheus alerts query failed: {err_msg}"),
        ));
    }

    let alerts = parsed
        .get_mut("data")
        .and_then(Value::as_object_mut)
        .and_then(|d| d.remove("alerts"))
        .and_then(|v| match v {
            Value::Array(arr) => Some(arr),
            _ => None,
        })
        .unwrap_or_default();

    let mut out = Vec::with_capacity(alerts.len());
    for item in alerts {
        let mut labels = extract_metric_labels(item.get("labels"));
        let annotations = extract_metric_labels(item.get("annotations"));
        if let Some(runbook) = annotations
            .get("runbook_url")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            labels
                .entry("runbook_url".to_owned())
                .or_insert_with(|| runbook.to_owned());
        }
        if let Some(val_str) = item.get("value").and_then(|v| {
            v.as_str()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .or_else(|| v.as_f64().map(|n| n.to_string()))
        }) {
            labels.entry("value".to_owned()).or_insert(val_str);
        }
        let name = labels
            .get("alertname")
            .cloned()
            .unwrap_or_else(|| "UnnamedAlert".to_owned());
        let severity = labels
            .get("severity")
            .cloned()
            .unwrap_or_else(|| "warning".to_owned());
        let namespace = labels.get("namespace").cloned();
        let pod = labels.get("pod").cloned();
        let state = match item
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("firing")
            .to_ascii_lowercase()
            .as_str()
        {
            "firing" => PrometheusAlertState::Firing,
            "pending" => PrometheusAlertState::Pending,
            _ => PrometheusAlertState::Inactive,
        };
        let summary = annotations
            .get("summary")
            .or_else(|| annotations.get("description"))
            .or_else(|| annotations.get("message"))
            .cloned()
            .unwrap_or_default();
        let active_at = item
            .get("activeAt")
            .and_then(Value::as_str)
            .map(str::to_owned);

        out.push(PrometheusAlert {
            name,
            severity,
            state,
            namespace,
            pod,
            summary,
            active_at,
            labels,
        });
    }
    Ok(out)
}

/// Parses a kubelet `/stats/summary` JSON payload into [`KubeletNodeStats`] including root disk,
/// runtime `imageFs`, and per-PVC volume usage/inode counts (`F-04.4`, `F-10.5`).
pub fn parse_kubelet_stats_summary(
    cluster_id: &ClusterId,
    node_name: &str,
    json_str: &str,
) -> Result<KubeletNodeStats, AppError> {
    let val: Value = serde_json::from_str(json_str)?;
    let fs_used_bytes = val
        .pointer("/node/fs/usedBytes")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let fs_capacity_bytes = val
        .pointer("/node/fs/capacityBytes")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let fs_available_bytes = val
        .pointer("/node/fs/availableBytes")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| fs_capacity_bytes.saturating_sub(fs_used_bytes));
    let image_fs_used_bytes = val
        .pointer("/node/runtime/imageFs/usedBytes")
        .and_then(Value::as_u64);
    let image_fs_capacity_bytes = val
        .pointer("/node/runtime/imageFs/capacityBytes")
        .and_then(Value::as_u64);
    let image_fs_available_bytes = val
        .pointer("/node/runtime/imageFs/availableBytes")
        .and_then(Value::as_u64)
        .or_else(|| {
            let cap = image_fs_capacity_bytes?;
            let used = image_fs_used_bytes?;
            Some(cap.saturating_sub(used))
        });

    let inode_capacity = val.pointer("/node/fs/inodes").and_then(Value::as_u64);
    let inode_used = val
        .pointer("/node/fs/inodesUsed")
        .and_then(Value::as_u64)
        .or_else(|| {
            let cap = inode_capacity?;
            let free = val.pointer("/node/fs/inodesFree").and_then(Value::as_u64)?;
            Some(cap.saturating_sub(free))
        });
    let rlimit_curproc = val.pointer("/node/rlimit/curproc").and_then(Value::as_u64);
    let rlimit_maxproc = val.pointer("/node/rlimit/maxproc").and_then(Value::as_u64);

    let net = val.pointer("/node/network");
    let net_rx_bytes = net.and_then(|n| extract_network_stat(n, "rxBytes"));
    let net_tx_bytes = net.and_then(|n| extract_network_stat(n, "txBytes"));
    let net_rx_errors = net.and_then(|n| extract_network_stat(n, "rxErrors"));
    let net_tx_errors = net.and_then(|n| extract_network_stat(n, "txErrors"));

    let psi_cpu_some_avg10 = val
        .pointer("/node/cpu/psi/some/avg10")
        .and_then(Value::as_f64)
        .map(|v| v as f32);
    let psi_memory_some_avg10 = val
        .pointer("/node/memory/psi/some/avg10")
        .and_then(Value::as_f64)
        .map(|v| v as f32);
    let psi_io_some_avg10 = val
        .pointer("/node/io/psi/some/avg10")
        .and_then(Value::as_f64)
        .map(|v| v as f32);
    let cpu_psi_full_avg10 = val
        .pointer("/node/cpu/psi/full/avg10")
        .and_then(Value::as_f64);
    let mem_psi_full_avg10 = val
        .pointer("/node/memory/psi/full/avg10")
        .and_then(Value::as_f64);

    let mut volumes = Vec::new();
    if let Some(pods) = val.get("pods").and_then(Value::as_array) {
        for pod in pods {
            let pod_name = pod
                .pointer("/podRef/name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let pod_ns = pod
                .pointer("/podRef/namespace")
                .and_then(Value::as_str)
                .unwrap_or("default")
                .to_owned();
            let Some(vols) = pod.get("volume").and_then(Value::as_array) else {
                continue;
            };
            for vol in vols {
                let Some(pvc_name) = vol.pointer("/pvcRef/name").and_then(Value::as_str) else {
                    continue;
                };
                let pvc_ns = vol
                    .pointer("/pvcRef/namespace")
                    .and_then(Value::as_str)
                    .unwrap_or(&pod_ns)
                    .to_owned();
                let used_bytes = vol.get("usedBytes").and_then(Value::as_u64).unwrap_or(0);
                let capacity_bytes = vol
                    .get("capacityBytes")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let available_bytes = vol
                    .get("availableBytes")
                    .and_then(Value::as_u64)
                    .unwrap_or_else(|| capacity_bytes.saturating_sub(used_bytes));
                let inodes_total = vol.get("inodes").and_then(Value::as_u64);
                let inodes_used = vol.get("inodesUsed").and_then(Value::as_u64).or_else(|| {
                    let total = inodes_total?;
                    let free = vol.get("inodesFree").and_then(Value::as_u64)?;
                    Some(total.saturating_sub(free))
                });

                volumes.push(KubeletVolumeStat {
                    pvc_name: pvc_name.to_owned(),
                    namespace: pvc_ns,
                    pod_name: pod_name.clone(),
                    used_bytes,
                    capacity_bytes,
                    available_bytes,
                    inodes_used,
                    inodes_total,
                });
            }
        }
    }

    Ok(KubeletNodeStats {
        cluster_id: cluster_id.clone(),
        node_name: node_name.to_owned(),
        fs_used_bytes,
        fs_capacity_bytes,
        fs_available_bytes,
        image_fs_used_bytes,
        image_fs_capacity_bytes,
        image_fs_available_bytes,
        cpu_cfs_throttled_percent: None,
        psi_cpu_some_avg10,
        psi_memory_some_avg10,
        psi_io_some_avg10,
        inode_used,
        inode_capacity,
        rlimit_curproc,
        rlimit_maxproc,
        net_rx_bytes,
        net_tx_bytes,
        net_rx_errors,
        net_tx_errors,
        cpu_psi_full_avg10,
        mem_psi_full_avg10,
        volumes,
        stats_unavailable_reason: None,
        collected_at_epoch_ms: now_epoch_ms(),
    })
}

fn is_virtual_network_interface(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "lo"
        || lower.starts_with("veth")
        || lower.starts_with("cali")
        || lower.starts_with("flannel")
        || lower.starts_with("cni")
        || lower.starts_with("docker")
        || lower.starts_with("br-")
        || lower.starts_with("tunl")
        || lower.starts_with("cilium_")
}

fn extract_network_stat(net: &Value, field: &str) -> Option<u64> {
    if let Some(v) = net.get(field).and_then(Value::as_u64) {
        return Some(v);
    }
    let interfaces = net.get("interfaces").and_then(Value::as_array)?;
    let mut found = false;
    let mut sum = 0u64;
    for iface in interfaces {
        if let Some(name) = iface.get("name").and_then(Value::as_str)
            && is_virtual_network_interface(name)
        {
            continue;
        }
        if let Some(v) = iface.get(field).and_then(Value::as_u64) {
            found = true;
            sum = sum.saturating_add(v);
        }
    }
    found.then_some(sum)
}

async fn execute_prom_proxy_get(
    client: &Client,
    uri: &str,
    tenant_org_id: Option<&str>,
) -> Result<String, AppError> {
    let mut builder = Request::builder().method("GET").uri(uri);
    if let Some(org_id) = tenant_org_id
        && !org_id.trim().is_empty()
    {
        let header_name = HeaderName::from_static("x-scope-orgid");
        let header_val = HeaderValue::from_str(org_id.trim())
            .map_err(|err| AppError::validation(format!("invalid X-Scope-OrgID header: {err}")))?;
        builder = builder.header(header_name, header_val);
    }
    let req = builder
        .body(Vec::new())
        .map_err(|err| AppError::internal(format!("failed to build Prometheus request: {err}")))?;

    client
        .request_text(req)
        .await
        .map_err(|err| map_kube_error("Prometheus API service proxy query", &err))
}

/// Substrings identifying non-PromQL companion services shipped by `kube-prometheus-stack`,
/// Prometheus Operator, Thanos, Mimir, and VictoriaMetrics charts (scrape targets, exporters,
/// webhooks, alertmanagers, operators). Never route `/api/v1/query` to these services.
const NON_PROMQL_SERVICE_TOKENS: &[&str] = &[
    "kubelet",
    "alertmanager",
    "operator",
    "grafana",
    "node-exporter",
    "kube-state-metrics",
    "coredns",
    "kube-dns",
    "etcd",
    "scheduler",
    "controller-manager",
    "kube-proxy",
    "adapter",
    "pushgateway",
    "blackbox",
    "webhook",
    "admission",
    "thanos-sidecar",
    "thanos-store",
    "thanos-ruler",
    "thanos-compact",
    "thanos-receive",
    "mimir-ingester",
    "mimir-distributor",
    "mimir-compactor",
    "mimir-store",
    "mimir-ruler",
    "vmagent",
    "vmalert",
    "vminsert",
    "vmstorage",
];

fn select_prometheus_service_port(svc: &Service) -> u16 {
    let Some(ports) = svc.spec.as_ref().and_then(|s| s.ports.as_ref()) else {
        return 9090;
    };
    let is_reloader = |p: &k8s_openapi::api::core::v1::ServicePort| {
        p.name
            .as_deref()
            .is_some_and(|n| n.to_ascii_lowercase().contains("reloader"))
    };
    // Priority: exact PromQL ports (9090/8428/10902/9009) -> web/http-web/prom named port ->
    // 8080 (excluding config-reloader) -> any non-reloader http port -> first port.
    let picked = ports
        .iter()
        .find(|p| p.port == 9090)
        .or_else(|| ports.iter().find(|p| p.port == 8428))
        .or_else(|| ports.iter().find(|p| p.port == 10902 || p.port == 9009))
        .or_else(|| {
            ports.iter().find(|p| {
                !is_reloader(p)
                    && p.name.as_deref().is_some_and(|n| {
                        let ln = n.to_ascii_lowercase();
                        ln == "web" || ln == "http-web" || ln.contains("prom")
                    })
            })
        })
        .or_else(|| ports.iter().find(|p| !is_reloader(p) && p.port == 8080))
        .or_else(|| {
            ports.iter().find(|p| {
                !is_reloader(p)
                    && p.name.as_deref().is_some_and(|n| {
                        let ln = n.to_ascii_lowercase();
                        ln.contains("http") || ln.contains("web")
                    })
            })
        })
        .or_else(|| ports.first());
    picked
        .and_then(|p| u16::try_from(p.port).ok())
        .unwrap_or(9090)
}

fn score_prometheus_service(
    namespace: &str,
    svc: &Service,
    tenant_org_id: Option<String>,
) -> Option<(i32, DiscoveredPrometheusService)> {
    let name = svc.metadata.name.as_deref().unwrap_or_default().trim();
    if name.is_empty() {
        return None;
    }
    let lower = name.to_ascii_lowercase();
    if NON_PROMQL_SERVICE_TOKENS
        .iter()
        .any(|tok| lower.contains(tok))
    {
        return None;
    }

    let labels = svc.metadata.labels.as_ref();
    let excluded_component = labels.is_some_and(|l| {
        l.get("app.kubernetes.io/component").is_some_and(|v| {
            let lv = v.to_ascii_lowercase();
            matches!(
                lv.as_str(),
                "kubelet" | "alertmanager" | "operator" | "exporter" | "webhook" | "metrics"
            )
        })
    });
    if excluded_component {
        return None;
    }

    let is_headless = svc
        .spec
        .as_ref()
        .and_then(|s| s.cluster_ip.as_deref())
        .is_some_and(|ip| ip.eq_ignore_ascii_case("None"));

    let matches_name = lower.contains("prometheus")
        || lower.contains("thanos-query")
        || lower.contains("vmsingle")
        || lower.contains("vmselect")
        || lower.contains("mimir-query-frontend")
        || lower.contains("victoria-metrics");
    let matches_label = labels.is_some_and(|l| {
        l.get("app.kubernetes.io/name").is_some_and(|v| {
            matches!(
                v.as_str(),
                "prometheus" | "victoria-metrics" | "mimir" | "thanos-query"
            )
        }) || l.get("app").is_some_and(|v| {
            matches!(
                v.as_str(),
                "kube-prometheus-stack-prometheus"
                    | "prometheus"
                    | "prometheus-server"
                    | "thanos-query"
                    | "vmsingle"
                    | "vmselect"
            )
        })
    });

    if !matches_name && !matches_label {
        return None;
    }

    let port = select_prometheus_service_port(svc);
    let mut score: i32 = 0;
    if !is_headless {
        score += 100;
    } else if lower == "prometheus-operated" {
        // Prometheus Operator's headless `prometheus-operated` works as a last-resort fallback,
        // but always prefer the non-headless ClusterIP Service (`kube-prometheus-stack-prometheus`).
        score -= 50;
    } else {
        // Other headless scrape/discovery services frequently have no proxyable ClusterIP or
        // empty endpoints (e.g. k0s/k3s kubelet targets).
        return None;
    }

    if matches_label {
        score += 50;
    }
    if matches!(port, 9090 | 8428 | 10902 | 9009) {
        score += 40;
    }
    if lower.ends_with("-prometheus")
        || lower == "prometheus"
        || lower == "prometheus-server"
        || lower.ends_with("-server")
        || lower.contains("thanos-query")
        || lower.contains("vmsingle")
        || lower.contains("vmselect")
        || lower.contains("mimir-query-frontend")
    {
        score += 30;
    }

    Some((
        score,
        DiscoveredPrometheusService {
            namespace: namespace.to_owned(),
            service_name: name.to_owned(),
            port,
            scheme: "http".to_owned(),
            path_prefix: String::new(),
            tenant_org_id,
        },
    ))
}

fn find_best_prometheus_in_services(
    namespace: &str,
    services: &[Service],
    tenant_org_id: Option<String>,
) -> Option<(i32, DiscoveredPrometheusService)> {
    services
        .iter()
        .filter_map(|svc| score_prometheus_service(namespace, svc, tenant_org_id.clone()))
        .max_by_key(|(score, _)| *score)
}

#[cfg(test)]
fn find_prometheus_in_services(
    namespace: &str,
    services: &[Service],
    tenant_org_id: Option<String>,
) -> Option<DiscoveredPrometheusService> {
    find_best_prometheus_in_services(namespace, services, tenant_org_id).map(|(_, svc)| svc)
}

/// Parses a standard Prometheus HTTP API `/api/v1/query` (vector) or `/api/v1/query_range`
/// (matrix) JSON payload into [`MetricsSeries`].
pub fn parse_prometheus_response(
    json_str: &str,
    unit: MetricUnit,
    source: MetricsSourceKind,
) -> Result<Vec<MetricsSeries>, AppError> {
    let mut parsed: Value = serde_json::from_str(json_str)?;
    let status = parsed
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("error");
    if status != "success" {
        let err_msg = parsed
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("unknown Prometheus query error");
        return Err(AppError::new(
            ErrorKind::Internal,
            format!("Prometheus query failed: {err_msg}"),
        ));
    }

    let result_type = parsed
        .pointer("/data/resultType")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();

    if result_type == "scalar" {
        let Some(point) = parsed.pointer("/data/result").and_then(parse_prom_sample) else {
            return Ok(Vec::new());
        };
        return Ok(vec![MetricsSeries {
            id: "prom:scalar".to_owned(),
            label: "scalar".to_owned(),
            unit,
            source,
            points: vec![point],
        }]);
    }

    let results = parsed
        .get_mut("data")
        .and_then(Value::as_object_mut)
        .and_then(|d| d.remove("result"))
        .and_then(|v| match v {
            Value::Array(arr) => Some(arr),
            _ => None,
        })
        .unwrap_or_default();

    let mut out = Vec::with_capacity(results.len());
    for (idx, item) in results.into_iter().enumerate() {
        let metric_labels = extract_metric_labels(item.get("metric"));
        let label = format_metric_label(&metric_labels, idx);
        let id = format!("prom:{label}");

        let points = match result_type.as_str() {
            "matrix" => item
                .get("values")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(parse_prom_sample).collect())
                .unwrap_or_default(),
            "vector" => item
                .get("value")
                .and_then(parse_prom_sample)
                .into_iter()
                .collect(),
            _ => Vec::new(),
        };

        out.push(MetricsSeries {
            id,
            label,
            unit,
            source,
            points,
        });
    }
    Ok(out)
}

fn parse_prom_sample(pair: &Value) -> Option<MetricPoint> {
    let arr = pair.as_array()?;
    if arr.len() < 2 {
        return None;
    }
    let ts_secs = arr[0].as_f64()?;
    let val = arr[1]
        .as_str()
        .and_then(|s| s.parse::<f64>().ok())
        .or_else(|| arr[1].as_f64())?;
    if !ts_secs.is_finite() || !val.is_finite() {
        return None;
    }
    Some(MetricPoint {
        timestamp_epoch_ms: (ts_secs * 1000.0).round() as i64,
        value: val,
    })
}

fn extract_metric_labels(val: Option<&Value>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if let Some(obj) = val.and_then(Value::as_object) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                map.insert(k.clone(), s.to_owned());
            }
        }
    }
    map
}

fn push_node_metrics_item(nm: &DynamicObject, ts: i64, out: &mut Vec<MetricsSeries>) {
    let Some(name) = nm.metadata.name.as_deref().filter(|s| !s.is_empty()) else {
        return;
    };
    let Some(usage) = nm.data.get("usage").and_then(Value::as_object) else {
        return;
    };
    if let Some(raw_cpu) = usage.get("cpu").and_then(Value::as_str)
        && let Some(cpu_m) = parse_usage_cpu_millicores(raw_cpu, None)
    {
        out.push(MetricsSeries {
            id: format!("node:{name}:cpu"),
            label: format!("Node {name} CPU"),
            unit: MetricUnit::Millicores,
            source: MetricsSourceKind::MetricsServer,
            points: vec![MetricPoint {
                timestamp_epoch_ms: ts,
                value: cpu_m,
            }],
        });
    }
    if let Some(raw_mem) = usage.get("memory").and_then(Value::as_str)
        && let Some(mem_bytes) = parse_usage_memory_bytes(raw_mem, None)
    {
        out.push(MetricsSeries {
            id: format!("node:{name}:memory"),
            label: format!("Node {name} Memory"),
            unit: MetricUnit::Bytes,
            source: MetricsSourceKind::MetricsServer,
            points: vec![MetricPoint {
                timestamp_epoch_ms: ts,
                value: mem_bytes as f64,
            }],
        });
    }
}

fn push_pod_metrics_item(pm: &DynamicObject, ts: i64, out: &mut Vec<MetricsSeries>) {
    let Some(name) = pm.metadata.name.as_deref().filter(|s| !s.is_empty()) else {
        return;
    };
    let ns = pm.metadata.namespace.as_deref().unwrap_or("default");
    let Some(containers) = pm.data.get("containers").and_then(Value::as_array) else {
        return;
    };
    let (cpu_sum, cpu_any, mem_sum, mem_any) = containers.iter().fold(
        (0.0_f64, false, 0_u64, false),
        |(c_acc, c_ok, m_acc, m_ok), c| {
            let Some(usage) = c.get("usage").and_then(Value::as_object) else {
                return (c_acc, c_ok, m_acc, m_ok);
            };
            let (nc, nok) = match usage
                .get("cpu")
                .and_then(Value::as_str)
                .and_then(|raw| parse_usage_cpu_millicores(raw, None))
            {
                Some(v) => (c_acc + v, true),
                None => (c_acc, c_ok),
            };
            let (nm, mok) = match usage
                .get("memory")
                .and_then(Value::as_str)
                .and_then(|raw| parse_usage_memory_bytes(raw, None))
            {
                Some(v) => (m_acc.saturating_add(v), true),
                None => (m_acc, m_ok),
            };
            (nc, nok, nm, mok)
        },
    );
    if cpu_any {
        out.push(MetricsSeries {
            id: format!("pod:{ns}/{name}:cpu"),
            label: format!("Pod {ns}/{name} CPU"),
            unit: MetricUnit::Millicores,
            source: MetricsSourceKind::MetricsServer,
            points: vec![MetricPoint {
                timestamp_epoch_ms: ts,
                value: cpu_sum,
            }],
        });
    }
    if mem_any {
        out.push(MetricsSeries {
            id: format!("pod:{ns}/{name}:memory"),
            label: format!("Pod {ns}/{name} Memory"),
            unit: MetricUnit::Bytes,
            source: MetricsSourceKind::MetricsServer,
            points: vec![MetricPoint {
                timestamp_epoch_ms: ts,
                value: mem_sum as f64,
            }],
        });
    }
}

fn parse_usage_cpu_millicores(raw: &str, k8s_metrics_cores: Option<f64>) -> Option<f64> {
    if let Some(cores) = k8s_metrics_cores.filter(|v| v.is_finite() && *v >= 0.0) {
        return Some(cores * 1000.0);
    }
    Quantity::parse(raw.trim())
        .ok()
        .map(Quantity::as_f64)
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map(|cores| cores * 1000.0)
}

fn parse_usage_memory_bytes(raw: &str, k8s_metrics_bytes: Option<i64>) -> Option<u64> {
    // Prefer `clustivo_types::MemoryBytes::parse_k8s` which handles ALL valid K8s units
    // (`Ki`, `Mi`, `Gi`, `Ti`, `Pi`, `k`, `M`, `G`, `T`, scientific notation), falling back
    // to `k8s-metrics`'s parser if ever needed.
    if let Ok(mem) = MemoryBytes::parse_k8s(raw.trim()) {
        return Some(mem.as_bytes());
    }
    k8s_metrics_bytes.map(|b| b.max(0) as u64)
}

/// Rewrites Prometheus per-Pod (`label = "{ns}/{pod}"`) or per-Node (`label = "{node}"`)
/// series IDs into Clustivo's canonical `pod:{ns}/{pod}:cpu|memory` and
/// `node:{node}:cpu|memory` format so both `clustivo-core` snapshots and `clustivo-gui`
/// resource tables hydrate CPU & Memory identically from Metrics Server or Prometheus.
#[must_use]
pub fn normalize_prometheus_usage_series(
    series: Vec<MetricsSeries>,
    is_pod: bool,
) -> Vec<MetricsSeries> {
    let mut out = Vec::with_capacity(series.len());
    for mut s in series {
        let suffix = match s.unit {
            MetricUnit::Millicores => "cpu",
            MetricUnit::Bytes => "memory",
            _ => {
                out.push(s);
                continue;
            }
        };
        let label_trimmed = s.label.trim();
        if is_pod {
            if let Some((ns, pod)) = label_trimmed.split_once('/')
                && !ns.is_empty()
                && !pod.is_empty()
            {
                s.id = format!("pod:{ns}/{pod}:{suffix}");
                s.label = format!(
                    "Pod {ns}/{pod} {}",
                    if suffix == "cpu" { "CPU" } else { "Memory" }
                );
            }
        } else if !label_trimmed.is_empty()
            && !label_trimmed.starts_with("series-")
            && label_trimmed != "scalar"
            && !label_trimmed.contains('/')
        {
            s.id = format!("node:{label_trimmed}:{suffix}");
            s.label = format!(
                "Node {label_trimmed} {}",
                if suffix == "cpu" { "CPU" } else { "Memory" }
            );
        }
        out.push(s);
    }
    out
}

fn format_metric_label(labels: &BTreeMap<String, String>, idx: usize) -> String {
    if let Some(pod) = labels.get("pod") {
        if let Some(ns) = labels.get("namespace") {
            return format!("{ns}/{pod}");
        }
        return pod.clone();
    }
    if let Some(node) = labels
        .get("node")
        .or_else(|| labels.get("instance"))
        .or_else(|| labels.get("Hostname"))
    {
        return node.clone();
    }
    if let Some(name) = labels.get("__name__") {
        return name.clone();
    }
    if labels.is_empty() {
        return format!("series-{idx}");
    }
    labels
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_prometheus_vector_and_matrix_responses() {
        let vector_json = r#"{
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [{
                    "metric": { "namespace": "prod", "pod": "api-0" },
                    "value": [1710000000.5, "125.5"]
                }]
            }
        }"#;
        let vec_series = parse_prometheus_response(
            vector_json,
            MetricUnit::Millicores,
            MetricsSourceKind::PrometheusProxy,
        )
        .unwrap();
        assert_eq!(vec_series.len(), 1);
        assert_eq!(vec_series[0].label, "prod/api-0");
        assert_eq!(vec_series[0].points.len(), 1);
        assert_eq!(
            vec_series[0].points[0].timestamp_epoch_ms,
            1_710_000_000_500
        );
        assert!((vec_series[0].points[0].value - 125.5).abs() < 1e-6);

        let matrix_json = r#"{
            "status": "success",
            "data": {
                "resultType": "matrix",
                "result": [{
                    "metric": { "node": "worker-1" },
                    "values": [
                        [1710000000, "1024"],
                        [1710000060, "2048"]
                    ]
                }]
            }
        }"#;
        let mat_series = parse_prometheus_response(
            matrix_json,
            MetricUnit::Bytes,
            MetricsSourceKind::PrometheusProxy,
        )
        .unwrap();
        assert_eq!(mat_series.len(), 1);
        assert_eq!(mat_series[0].label, "worker-1");
        assert_eq!(mat_series[0].points.len(), 2);
        assert!((mat_series[0].points[1].value - 2048.0).abs() < 1e-6);
    }

    #[test]
    fn formats_api_service_proxy_path() {
        let svc = DiscoveredPrometheusService {
            namespace: "monitoring".to_owned(),
            service_name: "kube-prometheus-stack-prometheus".to_owned(),
            port: 9090,
            scheme: "http".to_owned(),
            path_prefix: "/prom/".to_owned(),
            tenant_org_id: Some("tenant-a".to_owned()),
        };
        assert_eq!(
            svc.api_proxy_base_path(),
            "/api/v1/namespaces/monitoring/services/http:kube-prometheus-stack-prometheus:9090/proxy/prom"
        );
    }

    #[test]
    fn injects_cluster_label_without_duplicating_existing_cluster_selector() {
        assert_eq!(
            inject_cluster_label_into_promql("up", "prod-us"),
            r#"up{cluster="prod-us"}"#
        );
        assert_eq!(
            inject_cluster_label_into_promql(
                r#"sum(rate(container_cpu_usage_seconds_total{namespace="payments"}[5m]))"#,
                "prod-us"
            ),
            r#"sum(rate(container_cpu_usage_seconds_total{cluster="prod-us",namespace="payments"}[5m]))"#
        );
        assert_eq!(
            inject_cluster_label_into_promql(
                r#"container_cpu_usage_seconds_total{cluster="already",namespace="payments"}"#,
                "prod-us"
            ),
            r#"container_cpu_usage_seconds_total{cluster="already",namespace="payments"}"#
        );
    }

    #[test]
    fn parses_prometheus_alerts_and_kubelet_stats_summary() {
        let alerts_json = r#"{
            "status": "success",
            "data": {
                "alerts": [{
                    "labels": {
                        "alertname": "KubePodCrashLooping",
                        "severity": "critical",
                        "namespace": "payments",
                        "pod": "checkout-0"
                    },
                    "annotations": {
                        "summary": "Pod payments/checkout-0 is crash looping"
                    },
                    "state": "firing",
                    "activeAt": "2026-01-01T00:00:00Z"
                }]
            }
        }"#;
        let alerts = parse_prometheus_alerts_response(alerts_json).unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].name, "KubePodCrashLooping");
        assert_eq!(alerts[0].state, PrometheusAlertState::Firing);
        assert_eq!(alerts[0].namespace.as_deref(), Some("payments"));

        let summary_json = r#"{
            "node": {
                "nodeName": "worker-1",
                "fs": { "usedBytes": 1000, "capacityBytes": 4000, "availableBytes": 3000 },
                "runtime": { "imageFs": { "usedBytes": 500, "capacityBytes": 4000 } }
            },
            "pods": [{
                "podRef": { "name": "db-0", "namespace": "default" },
                "volume": [{
                    "name": "data",
                    "pvcRef": { "name": "pg-data", "namespace": "default" },
                    "usedBytes": 2048,
                    "capacityBytes": 10240,
                    "availableBytes": 8192,
                    "inodesUsed": 42,
                    "inodes": 1000
                }]
            }]
        }"#;
        let stats =
            parse_kubelet_stats_summary(&ClusterId::from("c1"), "worker-1", summary_json).unwrap();
        assert_eq!(stats.fs_used_bytes, 1000);
        assert_eq!(stats.fs_capacity_bytes, 4000);
        assert_eq!(stats.fs_available_bytes, 3000);
        assert_eq!(stats.image_fs_used_bytes, Some(500));
        assert_eq!(stats.image_fs_capacity_bytes, Some(4000));
        assert_eq!(stats.image_fs_available_bytes, Some(3500));
        assert_eq!(stats.stats_unavailable_reason, None);
        assert_eq!(stats.volumes.len(), 1);
        assert_eq!(stats.volumes[0].pvc_name, "pg-data");
        assert_eq!(stats.volumes[0].inodes_used, Some(42));
    }

    #[test]
    fn builds_dcgm_gpu_utilization_promql_for_cluster_node_and_pod() {
        let cluster_wide = promql_dcgm_gpu_utilization(None, None, None);
        assert!(cluster_wide.gpu_util.contains("DCGM_FI_DEV_GPU_UTIL{}"));
        assert!(cluster_wide.fb_used.contains("DCGM_FI_DEV_FB_USED{}"));
        assert!(cluster_wide.fb_free.contains("DCGM_FI_DEV_FB_FREE{}"));
        assert!(
            cluster_wide
                .gpu_util
                .contains("by (node, Hostname, namespace, pod, gpu)")
        );

        let scoped = promql_dcgm_gpu_utilization(Some("gpu-node-1"), Some("ml"), Some("train-0"));
        assert!(
            scoped.gpu_util.contains(
                r#"DCGM_FI_DEV_GPU_UTIL{node="gpu-node-1",namespace="ml",pod="train-0"}"#
            )
        );
        assert!(
            scoped
                .fb_used
                .contains(r#"DCGM_FI_DEV_FB_USED{node="gpu-node-1",namespace="ml",pod="train-0"}"#)
        );
        assert!(
            scoped
                .fb_free
                .contains(r#"DCGM_FI_DEV_FB_FREE{node="gpu-node-1",namespace="ml",pod="train-0"}"#)
        );

        // Verify cluster label injection integrates cleanly with DCGM queries.
        let injected = inject_cluster_label_into_promql(&cluster_wide.gpu_util, "prod-gpu");
        assert!(injected.contains(r#"DCGM_FI_DEV_GPU_UTIL{cluster="prod-gpu"}"#));
    }

    #[test]
    fn builds_and_parses_hubble_and_istio_traffic_edge_metrics() {
        let q = build_hubble_istio_promql(Some("payments"));
        assert!(q.hubble_rps.contains("hubble_flows_processed_total"));
        assert!(q.hubble_rps.contains(r#"source_namespace="payments""#));
        assert!(q.istio_rps.contains("istio_requests_total"));
        assert!(q.istio_error_rps.contains(r#"response_code=~"5..""#));
        assert!(q.hubble_p99_latency_ms.contains("histogram_quantile(0.95"));
        assert!(q.istio_p99_latency_ms.contains("histogram_quantile(0.95"));

        let hubble_rps = r#"{
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [
                    {
                        "metric": {
                            "source_namespace": "payments",
                            "source_workload": "gateway",
                            "destination_namespace": "payments",
                            "destination_workload": "checkout",
                            "protocol": "HTTP"
                        },
                        "value": [1710000000, "100.0"]
                    },
                    {
                        "metric": {
                            "source_namespace": "payments",
                            "source_workload": "checkout",
                            "destination_namespace": "db",
                            "destination_workload": "postgres",
                            "protocol": "TCP"
                        },
                        "value": [1710000000, "40.0"]
                    }
                ]
            }
        }"#;
        let hubble_err = r#"{
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [{
                    "metric": {
                        "source_namespace": "payments",
                        "source_workload": "checkout",
                        "destination_namespace": "db",
                        "destination_workload": "postgres",
                        "protocol": "TCP"
                    },
                    "value": [1710000000, "2.0"]
                }]
            }
        }"#;
        let hubble_lat = r#"{
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [{
                    "metric": {
                        "source_namespace": "payments",
                        "source_workload": "gateway",
                        "destination_namespace": "payments",
                        "destination_workload": "checkout"
                    },
                    "value": [1710000000, "42.5"]
                }]
            }
        }"#;
        let istio_rps = r#"{
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [
                    {
                        "metric": {
                            "source_workload_namespace": "payments",
                            "source_workload": "gateway",
                            "destination_workload_namespace": "payments",
                            "destination_workload": "checkout",
                            "request_protocol": "http"
                        },
                        "value": [1710000000, "120.0"]
                    },
                    {
                        "metric": {
                            "source_workload_namespace": "payments",
                            "source_workload": "checkout",
                            "destination_workload_namespace": "payments",
                            "destination_workload": "ledger",
                            "request_protocol": "grpc"
                        },
                        "value": [1710000000, "50.0"]
                    }
                ]
            }
        }"#;
        let istio_err = r#"{
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [{
                    "metric": {
                        "source_workload_namespace": "payments",
                        "source_workload": "gateway",
                        "destination_workload_namespace": "payments",
                        "destination_workload": "checkout",
                        "request_protocol": "http"
                    },
                    "value": [1710000000, "6.0"]
                }]
            }
        }"#;
        let istio_lat = r#"{
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [{
                    "metric": {
                        "source_workload_namespace": "payments",
                        "source_workload": "gateway",
                        "destination_workload_namespace": "payments",
                        "destination_workload": "checkout"
                    },
                    "value": [1710000000, "88.25"]
                }]
            }
        }"#;

        let edges = parse_hubble_istio_traffic_edges(
            Some(hubble_rps),
            Some(hubble_err),
            Some(hubble_lat),
            Some(istio_rps),
            Some(istio_err),
            Some(istio_lat),
        )
        .unwrap();
        assert_eq!(edges.len(), 3);

        let checkout_db = edges
            .iter()
            .find(|e| e.source_workload == "checkout" && e.target_workload == "postgres")
            .unwrap();
        assert_eq!(checkout_db.source, TrafficOverlaySource::Hubble);
        assert!((checkout_db.requests_per_sec - 40.0).abs() < 1e-6);
        assert!((checkout_db.error_rate_percent - 5.0).abs() < 1e-6);
        assert_eq!(checkout_db.protocol, "tcp");

        let checkout_ledger = edges
            .iter()
            .find(|e| e.source_workload == "checkout" && e.target_workload == "ledger")
            .unwrap();
        assert_eq!(checkout_ledger.source, TrafficOverlaySource::Istio);
        assert!((checkout_ledger.requests_per_sec - 50.0).abs() < 1e-6);
        assert_eq!(checkout_ledger.protocol, "grpc");

        let gw_checkout = edges
            .iter()
            .find(|e| e.source_workload == "gateway" && e.target_workload == "checkout")
            .unwrap();
        assert_eq!(gw_checkout.source, TrafficOverlaySource::Combined);
        assert!((gw_checkout.requests_per_sec - 120.0).abs() < 1e-6);
        assert!((gw_checkout.error_rate_percent - 5.0).abs() < 1e-6);
        assert_eq!(gw_checkout.p95_latency_ms, Some(88.25));
    }

    #[tokio::test]
    async fn external_prometheus_refuses_auth_headers_over_non_loopback_http_unless_opted_in() {
        let base_cfg = ExternalPrometheusConfig {
            external_url: "http://prom.corp.example:9090".to_owned(),
            auth_kind: PrometheusAuthKind::BearerToken,
            allow_insecure_http: false,
            ..ExternalPrometheusConfig::default()
        };
        let err = ExternalPrometheusClient::new(
            base_cfg.clone(),
            Some("secret-bearer"),
            None,
            None,
            None,
            None,
        )
        .unwrap_err();
        assert!(err.message.contains("plaintext http://"));

        // BasicAuth over non-loopback http:// is also refused by default.
        let basic_cfg = ExternalPrometheusConfig {
            auth_kind: PrometheusAuthKind::BasicAuth,
            username: Some("ops".to_owned()),
            ..base_cfg.clone()
        };
        assert!(
            ExternalPrometheusClient::new(basic_cfg, Some("pw"), None, None, None, None).is_err()
        );

        // Explicitly opting into allow_insecure_http permits non-loopback http://.
        let opt_in_cfg = ExternalPrometheusConfig {
            allow_insecure_http: true,
            ..base_cfg.clone()
        };
        assert!(
            ExternalPrometheusClient::new(
                opt_in_cfg,
                Some("secret-bearer"),
                None,
                None,
                None,
                None
            )
            .is_ok()
        );

        // Loopback http:// targets remain allowed without opt-in.
        for loopback_url in [
            "http://127.0.0.1:9090",
            "http://localhost:9090",
            "http://[::1]:9090",
        ] {
            let local_cfg = ExternalPrometheusConfig {
                external_url: loopback_url.to_owned(),
                ..base_cfg.clone()
            };
            assert!(
                ExternalPrometheusClient::new(
                    local_cfg,
                    Some("secret-bearer"),
                    None,
                    None,
                    None,
                    None
                )
                .is_ok(),
                "expected loopback URL `{loopback_url}` to be allowed"
            );
        }

        // HTTPS with BearerToken is always allowed.
        let https_cfg = ExternalPrometheusConfig {
            external_url: "https://prom.corp.example:9090".to_owned(),
            ..base_cfg.clone()
        };
        assert!(
            ExternalPrometheusClient::new(https_cfg, Some("secret-bearer"), None, None, None, None)
                .is_ok()
        );

        // Unauthenticated non-loopback http:// does not send Authorization header and is allowed.
        let no_auth_cfg = ExternalPrometheusConfig {
            auth_kind: PrometheusAuthKind::None,
            ..base_cfg
        };
        assert!(ExternalPrometheusClient::new(no_auth_cfg, None, None, None, None, None).is_ok());
    }

    #[test]
    fn debug_format_redacts_external_prometheus_client_cert_key_pem() {
        let cert = ExternalPrometheusClientCert {
            cert_pem: b"-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----\n".to_vec(),
            key_pem:
                b"-----BEGIN PRIVATE KEY-----\nSUPER_SECRET_MTLS_KEY\n-----END PRIVATE KEY-----\n"
                    .to_vec(),
        };
        let dbg_str = format!("{cert:?}");
        assert!(!dbg_str.contains("SUPER_SECRET_MTLS_KEY"));
        assert!(dbg_str.contains("[REDACTED]"));
    }

    #[test]
    fn promql_helpers_escape_quotes_backslashes_and_newlines() {
        let payload = "evil\"}\nor\n1#\\test\r";
        let psi = promql_node_psi(Some(payload));
        assert!(psi.contains(r#"node="evil\"}\nor\n1#\\test\r""#));
        assert!(!psi.contains('\n'));
        assert!(!psi.contains('\r'));

        let cfs = promql_cpu_cfs_throttling(Some("ns\"\\\n"), Some("pod\"\r"));
        assert!(cfs.contains(r#"namespace="ns\"\\\n",pod="pod\"\r""#));
        assert!(!cfs.contains('\n'));
        assert!(!cfs.contains('\r'));

        let oom = promql_oom_kills(Some("a\"b"), Some("c\\d"));
        assert!(oom.contains(r#"namespace="a\"b",pod="c\\d",reason="OOMKilled""#));

        let injected = inject_cluster_label_into_promql("up", "prod\"\\\n\r");
        assert_eq!(injected, r#"up{cluster="prod\"\\\n\r"}"#);
    }

    #[test]
    fn inject_cluster_label_handles_bare_metrics_in_functions_and_ignores_quoted_cluster_eq() {
        // Bare metric inside nested function expressions.
        assert_eq!(
            inject_cluster_label_into_promql("sum(rate(node_cpu_seconds_total[5m]))", "prod-us"),
            r#"sum(rate(node_cpu_seconds_total{cluster="prod-us"}[5m]))"#
        );

        // Grouping `by (...)` label list must NOT be treated as bare metrics.
        assert_eq!(
            inject_cluster_label_into_promql(
                "sum by (node, pod) (rate(node_cpu_seconds_total[5m]))",
                "prod-us"
            ),
            r#"sum by (node, pod) (rate(node_cpu_seconds_total{cluster="prod-us"}[5m]))"#
        );

        // Quoted "cluster=" inside another label value MUST NOT bypass cluster label injection.
        assert_eq!(
            inject_cluster_label_into_promql(
                r#"http_requests_total{note="cluster=other",namespace="app"}"#,
                "prod-us"
            ),
            r#"http_requests_total{cluster="prod-us",note="cluster=other",namespace="app"}"#
        );

        // Prefix-colliding label name like `my_cluster` MUST NOT bypass injection.
        assert_eq!(
            inject_cluster_label_into_promql(
                r#"http_requests_total{my_cluster="other"}"#,
                "prod-us"
            ),
            r#"http_requests_total{cluster="prod-us",my_cluster="other"}"#
        );

        // Real unquoted cluster matcher (with spaces around =~) MUST be preserved without duplication.
        assert_eq!(
            inject_cluster_label_into_promql(
                r#"http_requests_total{namespace="app", cluster =~ "prod.*"}"#,
                "prod-us"
            ),
            r#"http_requests_total{namespace="app", cluster =~ "prod.*"}"#
        );

        // Mixed expression with both braced selector and bare metric.
        assert_eq!(
            inject_cluster_label_into_promql(
                r#"rate(a_total{namespace="x"}[5m]) / clamp_min(rate(b_total[5m]), 1)"#,
                "prod-us"
            ),
            r#"rate(a_total{cluster="prod-us",namespace="x"}[5m]) / clamp_min(rate(b_total{cluster="prod-us"}[5m]), 1)"#
        );
    }

    #[tokio::test]
    async fn metrics_api_proxy_and_kubelet_stats_reject_path_traversal_segments() {
        ensure_rustls_provider();
        let cfg = kube::Config::new("http://127.0.0.1:1".parse().unwrap());
        let client = Client::try_from(cfg).unwrap();
        let mc = MetricsClient::new();

        // Bad namespace / service_name / scheme / path_prefix in DiscoveredPrometheusService.
        let base = DiscoveredPrometheusService {
            namespace: "monitoring".to_owned(),
            service_name: "prometheus".to_owned(),
            port: 9090,
            scheme: "http".to_owned(),
            path_prefix: "/prom".to_owned(),
            tenant_org_id: None,
        };
        assert!(base.validated_api_proxy_base_path().is_ok());

        for bad_seg in [
            "../kube-system",
            "a/b",
            "a\\b",
            "a?x=1",
            "a#frag",
            "a b",
            "a\nb",
            "",
        ] {
            let mut bad_ns = base.clone();
            bad_ns.namespace = bad_seg.to_owned();
            assert!(
                bad_ns.validated_api_proxy_base_path().is_err(),
                "expected namespace `{bad_seg:?}` to be rejected"
            );

            let mut bad_svc = base.clone();
            bad_svc.service_name = bad_seg.to_owned();
            assert!(
                bad_svc.validated_api_proxy_base_path().is_err(),
                "expected service_name `{bad_seg:?}` to be rejected"
            );

            let err = mc
                .fetch_kubelet_node_stats(&client, &ClusterId::from("c1"), bad_seg)
                .await
                .unwrap_err();
            assert_eq!(
                err.kind,
                ErrorKind::Validation,
                "expected node_name `{bad_seg:?}` to be rejected"
            );
        }

        for bad_scheme in ["ftp", "javascript", "http://evil", "", "HTTP"] {
            let mut s = base.clone();
            s.scheme = bad_scheme.to_owned();
            assert!(
                s.validated_api_proxy_base_path().is_err(),
                "expected scheme `{bad_scheme:?}` to be rejected"
            );
        }

        for bad_prefix in [
            "/../secrets",
            "no-leading-slash",
            "/prom?extra=1",
            "/prom#frag",
            "/prom\\evil",
            "/prom\nbar",
        ] {
            let mut s = base.clone();
            s.path_prefix = bad_prefix.to_owned();
            assert!(
                s.validated_api_proxy_base_path().is_err(),
                "expected path_prefix `{bad_prefix:?}` to be rejected"
            );
        }

        // Also ensure query_prometheus_instant rejects invalid service before network I/O.
        let bad_svc = DiscoveredPrometheusService {
            namespace: "../../secrets".to_owned(),
            ..base
        };
        let err = mc
            .query_prometheus_instant(&client, &bad_svc, "up", MetricUnit::CountPerSec)
            .await
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Validation);
    }

    #[test]
    fn parse_prometheus_response_handles_scalar_result_type() {
        // DOM-33: scalar PromQL responses (`[timestamp, "value"]`) must return a series.
        let body = r#"{
            "status": "success",
            "data": {
                "resultType": "scalar",
                "result": [1710000000.5, "42.25"]
            }
        }"#;
        let series = parse_prometheus_response(
            body,
            MetricUnit::CountPerSec,
            MetricsSourceKind::PrometheusProxy,
        )
        .unwrap();
        assert_eq!(series.len(), 1);
        assert_eq!(series[0].label, "scalar");
        assert_eq!(series[0].points.len(), 1);
        assert_eq!(series[0].points[0].timestamp_epoch_ms, 1_710_000_000_500);
        assert!((series[0].points[0].value - 42.25).abs() < f64::EPSILON);

        // NaN scalar must be filtered out safely.
        let nan_body = r#"{
            "status": "success",
            "data": {
                "resultType": "scalar",
                "result": [1710000000, "NaN"]
            }
        }"#;
        let nan_series = parse_prometheus_response(
            nan_body,
            MetricUnit::CountPerSec,
            MetricsSourceKind::PrometheusProxy,
        )
        .unwrap();
        assert!(nan_series.is_empty());
    }

    #[test]
    fn parses_kubelet_psi_cpu_mem_io_and_distinguishes_prom_error_vs_empty_samples() {
        let summary_with_psi = r#"{
            "node": {
                "nodeName": "worker-psi-1",
                "fs": { "usedBytes": 2048, "capacityBytes": 8192, "availableBytes": 6144 },
                "cpu": { "psi": { "some": { "avg10": 12.75 } } },
                "memory": { "psi": { "some": { "avg10": 4.25 } } },
                "io": { "psi": { "some": { "avg10": 19.5 } } }
            },
            "pods": []
        }"#;
        let stats = parse_kubelet_stats_summary(
            &ClusterId::from("psi-cluster"),
            "worker-psi-1",
            summary_with_psi,
        )
        .unwrap();
        assert_eq!(stats.psi_cpu_some_avg10, Some(12.75));
        assert_eq!(stats.psi_memory_some_avg10, Some(4.25));
        assert_eq!(stats.psi_io_some_avg10, Some(19.5));

        let summary_without_psi = r#"{
            "node": {
                "nodeName": "worker-no-psi",
                "fs": { "usedBytes": 100, "capacityBytes": 200 }
            },
            "pods": []
        }"#;
        let stats_none = parse_kubelet_stats_summary(
            &ClusterId::from("psi-cluster"),
            "worker-no-psi",
            summary_without_psi,
        )
        .unwrap();
        assert_eq!(stats_none.psi_cpu_some_avg10, None);
        assert_eq!(stats_none.psi_memory_some_avg10, None);
        assert_eq!(stats_none.psi_io_some_avg10, None);

        // Empty vector result succeeds cleanly with zero series (distinct from query error).
        let empty_vec_json = r#"{
            "status": "success",
            "data": { "resultType": "vector", "result": [] }
        }"#;
        let empty_vec = parse_prometheus_response(
            empty_vec_json,
            MetricUnit::Millicores,
            MetricsSourceKind::PrometheusProxy,
        )
        .unwrap();
        assert!(empty_vec.is_empty());

        // Matrix with empty values array succeeds cleanly with zero samples.
        let empty_matrix_json = r#"{
            "status": "success",
            "data": {
                "resultType": "matrix",
                "result": [{ "metric": { "pod": "web-0" }, "values": [] }]
            }
        }"#;
        let empty_matrix = parse_prometheus_response(
            empty_matrix_json,
            MetricUnit::Bytes,
            MetricsSourceKind::PrometheusProxy,
        )
        .unwrap();
        assert_eq!(empty_matrix.len(), 1);
        assert!(empty_matrix.iter().all(|s| s.points.is_empty()));

        // Prometheus status=error MUST return Err with the backend error message.
        let error_json = r#"{
            "status": "error",
            "errorType": "bad_data",
            "error": "invalid parameter \"query\": parse error at char 5"
        }"#;
        let err = parse_prometheus_response(
            error_json,
            MetricUnit::Millicores,
            MetricsSourceKind::PrometheusProxy,
        )
        .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Internal);
        assert!(err.message.contains("parse error at char 5"));

        // Alerts endpoint likewise distinguishes empty list vs backend error.
        let empty_alerts =
            parse_prometheus_alerts_response(r#"{"status":"success","data":{"alerts":[]}}"#)
                .unwrap();
        assert!(empty_alerts.is_empty());
        let alert_err = parse_prometheus_alerts_response(
            r#"{"status":"error","error":"alertmanager unreachable"}"#,
        )
        .unwrap_err();
        assert_eq!(alert_err.kind, ErrorKind::Internal);
        assert!(alert_err.message.contains("alertmanager unreachable"));
    }

    #[test]
    fn prometheus_discovery_skips_kubelet_headless_and_picks_promql_server_port_9090() {
        use k8s_openapi::api::core::v1::{ServicePort, ServiceSpec};
        use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

        let mk_svc = |name: &str,
                      cluster_ip: Option<&str>,
                      labels: &[(&str, &str)],
                      ports: &[(&str, i32)]|
         -> Service {
            Service {
                metadata: ObjectMeta {
                    name: Some(name.to_owned()),
                    labels: Some(
                        labels
                            .iter()
                            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                            .collect(),
                    ),
                    ..Default::default()
                },
                spec: Some(ServiceSpec {
                    cluster_ip: cluster_ip.map(str::to_owned),
                    ports: Some(
                        ports
                            .iter()
                            .map(|(pname, pnum)| ServicePort {
                                name: Some((*pname).to_owned()),
                                port: *pnum,
                                ..Default::default()
                            })
                            .collect(),
                    ),
                    ..Default::default()
                }),
                ..Default::default()
            }
        };

        // Real kube-prometheus-stack services sorted alphabetically:
        // `kube-prometheus-stack-coredns`, `-kube-etcd`, `-kubelet` all sort BEFORE `-prometheus`.
        let services = vec![
            mk_svc(
                "kube-prometheus-stack-alertmanager",
                Some("10.96.0.10"),
                &[("app", "kube-prometheus-stack-alertmanager")],
                &[("http-web", 9093)],
            ),
            mk_svc(
                "kube-prometheus-stack-coredns",
                Some("None"),
                &[("app", "kube-prometheus-stack-coredns")],
                &[("http-metrics", 9153)],
            ),
            mk_svc(
                "kube-prometheus-stack-kubelet",
                Some("None"),
                &[("app", "kube-prometheus-stack-kubelet")],
                &[("https-metrics", 10250), ("http-metrics", 10255)],
            ),
            mk_svc(
                "prometheus-operated",
                Some("None"),
                &[("operated-prometheus", "true")],
                &[("http-web", 9090)],
            ),
            mk_svc(
                "kube-prometheus-stack-prometheus",
                Some("10.96.0.42"),
                &[("app", "kube-prometheus-stack-prometheus")],
                &[("reloader-web", 8080), ("http-web", 9090)],
            ),
        ];

        let discovered = find_prometheus_in_services("monitoring", &services, None)
            .expect("must discover real Prometheus ClusterIP service");
        assert_eq!(discovered.service_name, "kube-prometheus-stack-prometheus");
        assert_eq!(
            discovered.port, 9090,
            "must prefer 9090 over reloader-web 8080"
        );

        // A namespace with ONLY kubelet/coredns/etcd scrape services must return None.
        let kube_system_only = vec![
            mk_svc(
                "kube-prometheus-stack-kubelet",
                Some("None"),
                &[("app", "kube-prometheus-stack-kubelet")],
                &[("https-metrics", 10250)],
            ),
            mk_svc(
                "kube-prometheus-stack-kube-proxy",
                Some("None"),
                &[],
                &[("http-metrics", 10249)],
            ),
        ];
        assert!(
            find_prometheus_in_services("kube-system", &kube_system_only, None).is_none(),
            "headless kubelet/kube-proxy scrape services must never be selected"
        );
    }

    #[test]
    fn normalize_prometheus_usage_series_emits_canonical_pod_and_node_ids() {
        let pod_cpu_json = r#"{
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [
                    { "metric": { "namespace": "apps", "pod": "apprise-0" }, "value": [1750000000, "42.5"] }
                ]
            }
        }"#;
        let pod_mem_json = r#"{
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [
                    { "metric": { "namespace": "apps", "pod": "apprise-0" }, "value": [1750000000, "134217728"] }
                ]
            }
        }"#;
        let node_cpu_json = r#"{
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [
                    { "metric": { "node": "k0s-worker-1" }, "value": [1750000000, "750"] }
                ]
            }
        }"#;

        let pcpu = normalize_prometheus_usage_series(
            parse_prometheus_response(
                pod_cpu_json,
                MetricUnit::Millicores,
                MetricsSourceKind::PrometheusProxy,
            )
            .unwrap(),
            true,
        );
        assert_eq!(pcpu.len(), 1);
        assert_eq!(pcpu[0].id, "pod:apps/apprise-0:cpu");

        let pmem = normalize_prometheus_usage_series(
            parse_prometheus_response(
                pod_mem_json,
                MetricUnit::Bytes,
                MetricsSourceKind::PrometheusProxy,
            )
            .unwrap(),
            true,
        );
        assert_eq!(pmem.len(), 1);
        assert_eq!(pmem[0].id, "pod:apps/apprise-0:memory");

        let ncpu = normalize_prometheus_usage_series(
            parse_prometheus_response(
                node_cpu_json,
                MetricUnit::Millicores,
                MetricsSourceKind::PrometheusProxy,
            )
            .unwrap(),
            false,
        );
        assert_eq!(ncpu.len(), 1);
        assert_eq!(ncpu[0].id, "node:k0s-worker-1:cpu");
    }

    #[test]
    fn parse_kubelet_stats_summary_extracts_extended_node_signals() {
        let cid = ClusterId::from("c-ext");
        let payload = r#"{
            "node": {
                "fs": {
                    "usedBytes": 1000,
                    "capacityBytes": 4000,
                    "inodes": 1000,
                    "inodesFree": 250
                },
                "rlimit": { "curproc": 400, "maxproc": 1000 },
                "network": {
                    "interfaces": [
                        { "name": "eth0", "rxBytes": 100, "txBytes": 200, "rxErrors": 1, "txErrors": 0 },
                        { "name": "eth1", "rxBytes": 50, "txBytes": 75, "rxErrors": 2, "txErrors": 3 },
                        { "name": "lo", "rxBytes": 9999, "txBytes": 9999, "rxErrors": 9, "txErrors": 9 },
                        { "name": "veth1a2b", "rxBytes": 500, "txBytes": 500 },
                        { "name": "cali123", "rxBytes": 500, "txBytes": 500 },
                        { "name": "flannel.1", "rxBytes": 500, "txBytes": 500 },
                        { "name": "cni0", "rxBytes": 500, "txBytes": 500 },
                        { "name": "docker0", "rxBytes": 500, "txBytes": 500 },
                        { "name": "br-abcd", "rxBytes": 500, "txBytes": 500 },
                        { "name": "tunl0", "rxBytes": 500, "txBytes": 500 },
                        { "name": "cilium_host", "rxBytes": 500, "txBytes": 500 }
                    ]
                },
                "cpu": { "psi": { "some": { "avg10": 1.5 }, "full": { "avg10": 0.4 } } },
                "memory": { "psi": { "some": { "avg10": 2.0 }, "full": { "avg10": 0.8 } } }
            }
        }"#;
        let stats = parse_kubelet_stats_summary(&cid, "node-1", payload).unwrap();
        assert_eq!(stats.inode_used, Some(750));
        assert_eq!(stats.inode_capacity, Some(1000));
        assert_eq!(stats.inode_usage_percent(), Some(75.0));
        assert_eq!(stats.rlimit_curproc, Some(400));
        assert_eq!(stats.rlimit_maxproc, Some(1000));
        assert_eq!(stats.rlimit_usage_percent(), Some(40.0));
        assert_eq!(stats.net_rx_bytes, Some(150));
        assert_eq!(stats.net_tx_bytes, Some(275));
        assert_eq!(stats.net_rx_errors, Some(3));
        assert_eq!(stats.net_tx_errors, Some(3));
        assert_eq!(stats.cpu_psi_full_avg10, Some(0.4));
        assert_eq!(stats.mem_psi_full_avg10, Some(0.8));

        // Top-level network fields take precedence over interfaces[] summation.
        let top_level_payload = r#"{
            "node": {
                "fs": { "inodes": 100, "inodesUsed": 90, "inodesFree": 99 },
                "network": {
                    "rxBytes": 999,
                    "txBytes": 888,
                    "interfaces": [ { "rxBytes": 1, "txBytes": 2 } ]
                }
            }
        }"#;
        let top = parse_kubelet_stats_summary(&cid, "node-2", top_level_payload).unwrap();
        assert_eq!(top.inode_used, Some(90));
        assert_eq!(top.net_rx_bytes, Some(999));
        assert_eq!(top.net_tx_bytes, Some(888));
        assert_eq!(top.net_rx_errors, None);
        assert_eq!(top.rlimit_usage_percent(), None);
    }

    #[test]
    fn parse_prometheus_alerts_captures_runbook_url_and_value() {
        let json = r#"{
            "status": "success",
            "data": {
                "alerts": [
                    {
                        "labels": { "alertname": "HighCPU", "severity": "critical", "namespace": "prod" },
                        "annotations": { "summary": "CPU high", "runbook_url": "https://runbooks.example/cpu" },
                        "state": "firing",
                        "activeAt": "2026-12-25T00:00:00Z",
                        "value": "0.95"
                    }
                ]
            }
        }"#;
        let alerts = parse_prometheus_alerts_response(json).unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(
            alerts[0].labels.get("runbook_url").map(String::as_str),
            Some("https://runbooks.example/cpu")
        );
        assert_eq!(
            alerts[0].labels.get("value").map(String::as_str),
            Some("0.95")
        );
    }

    #[test]
    fn builtin_diagnostic_promql_constants_and_scoped_helper_are_valid() {
        assert!(PROMQL_RESTART_SPIKE_RATE.contains("kube_pod_container_status_restarts_total"));
        assert!(PROMQL_APISERVER_P99_LATENCY.contains("histogram_quantile(0.99"));
        assert!(PROMQL_COREDNS_ERROR_RATE.contains("coredns_dns_responses_total"));
        assert_eq!(
            promql_restart_spike_rate(None, None),
            PROMQL_RESTART_SPIKE_RATE
        );
        let scoped = promql_restart_spike_rate(Some("prod\"bad"), Some("api-0"));
        assert!(scoped.contains(r#"namespace="prod\"bad""#));
        assert!(scoped.contains(r#"pod="api-0""#));
    }

    #[test]
    fn pod_and_node_metrics_tolerate_null_timestamp_and_empty_containers() {
        let raw_pods = serde_json::json!([
            {
                "metadata": {"name": "rabbitmq-passiontech-server-0", "namespace": "rabbitmq"},
                "timestamp": "2026-12-27T04:45:38Z",
                "window": "39.218s",
                "containers": [{"name": "rabbitmq", "usage": {"cpu": "49366923n", "memory": "319560Ki"}}]
            },
            {
                "metadata": {"name": "rabbitmq-passiontech-server-1", "namespace": "rabbitmq"},
                "timestamp": null,
                "window": "0s",
                "containers": []
            },
            {
                "metadata": {"name": "rabbitmq-passiontech-server-2", "namespace": "rabbitmq"},
                "timestamp": "2026-12-27T04:45:40Z",
                "window": "36.138s",
                "containers": [{"name": "rabbitmq", "usage": {"cpu": "44408434n", "memory": "104964Ki"}}]
            }
        ]);
        let mut out = Vec::new();
        for val in raw_pods.as_array().unwrap() {
            let obj: DynamicObject = serde_json::from_value(val.clone()).unwrap();
            push_pod_metrics_item(&obj, 1234, &mut out);
        }
        assert_eq!(out.len(), 4);
        assert_eq!(out[0].id, "pod:rabbitmq/rabbitmq-passiontech-server-0:cpu");
        assert!((out[0].points[0].value - 49.366_923).abs() < 1e-4);
        assert_eq!(
            out[1].id,
            "pod:rabbitmq/rabbitmq-passiontech-server-0:memory"
        );
        assert_eq!(out[1].points[0].value as u64, 319_560 * 1024);
        assert_eq!(out[2].id, "pod:rabbitmq/rabbitmq-passiontech-server-2:cpu");
        assert_eq!(
            out[3].id,
            "pod:rabbitmq/rabbitmq-passiontech-server-2:memory"
        );

        let raw_nodes = serde_json::json!([
            {
                "metadata": {"name": "node-bad"},
                "timestamp": null,
                "window": "0s"
            },
            {
                "metadata": {"name": "node-ok"},
                "timestamp": "2026-12-27T04:45:40Z",
                "usage": {"cpu": "500m", "memory": "1024Mi"}
            }
        ]);
        let mut node_out = Vec::new();
        for val in raw_nodes.as_array().unwrap() {
            let obj: DynamicObject = serde_json::from_value(val.clone()).unwrap();
            push_node_metrics_item(&obj, 1234, &mut node_out);
        }
        assert_eq!(node_out.len(), 2);
        assert_eq!(node_out[0].id, "node:node-ok:cpu");
        assert!((node_out[0].points[0].value - 500.0).abs() < 1e-4);
        assert_eq!(node_out[1].id, "node:node-ok:memory");
        assert_eq!(node_out[1].points[0].value as u64, 1024 * 1024 * 1024);
    }

    #[test]
    fn parse_prom_sample_rejects_non_finite_timestamps_and_values() {
        assert!(parse_prom_sample(&serde_json::json!([1_700_000_000.0, "42.5"])).is_some());
        assert!(parse_prom_sample(&serde_json::json!([f64::NAN, "1.0"])).is_none());
        assert!(parse_prom_sample(&serde_json::json!([f64::INFINITY, "1.0"])).is_none());
        assert!(parse_prom_sample(&serde_json::json!([1_700_000_000.0, "NaN"])).is_none());
        assert!(parse_prom_sample(&serde_json::json!([1_700_000_000.0, "+Inf"])).is_none());
        assert!(parse_prom_sample(&serde_json::json!([1_700_000_000.0, "-Inf"])).is_none());
    }

    #[test]
    fn parse_hubble_l7_combines_http_error_ratio_and_dropped_rps() {
        let http_rps = r#"{
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [{
                    "metric": {
                        "source_namespace": "prod",
                        "source_workload": "api",
                        "destination_namespace": "prod",
                        "destination_workload": "db"
                    },
                    "value": [1700000000, "80"]
                }]
            }
        }"#;
        let http_err_ratio = r#"{
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [{
                    "metric": {
                        "source_namespace": "prod",
                        "source_workload": "api",
                        "destination_namespace": "prod",
                        "destination_workload": "db"
                    },
                    "value": [1700000000, "0.25"]
                }]
            }
        }"#;
        let drops = r#"{
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [{
                    "metric": {
                        "reason": "POLICY_DENIED",
                        "source_namespace": "prod",
                        "source_workload": "api",
                        "destination_namespace": "prod",
                        "destination_workload": "db"
                    },
                    "value": [1700000000, "20"]
                }]
            }
        }"#;

        let snap = parse_hubble_l7_prometheus_metrics(
            Some(http_rps),
            Some(http_err_ratio),
            None,
            None,
            None,
            Some(drops),
            None,
        )
        .unwrap();

        assert_eq!(snap.edges.len(), 1);
        assert_eq!(snap.summaries.len(), 1);
        // 80 forwarded (25% = 20 HTTP 5xx) + 20 dropped = 40 error RPS out of 100 total RPS => 40%
        assert!((snap.edges[0].requests_per_sec - 100.0).abs() < 1e-6);
        assert!((snap.edges[0].error_rate_percent - 40.0).abs() < 1e-6);
        assert!((snap.summaries[0].error_rate_percent - 40.0).abs() < 1e-6);
        assert_eq!(snap.summaries[0].forwarded_flows, 80);
        assert_eq!(snap.summaries[0].dropped_flows, 20);
        assert_eq!(snap.summaries[0].total_flows, 100);
    }
}

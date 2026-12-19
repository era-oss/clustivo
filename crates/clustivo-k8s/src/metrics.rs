//! `metrics.k8s.io/v1beta1` (`NodeMetrics`, `PodMetrics`) polling, kubelet
//! `nodes/<name>/proxy/stats/summary` disk/PVC scraping, Prometheus service auto-discovery,
//! PromQL instant/range queries + `/api/v1/alerts`, CPU CFS throttling & OOMKill helpers, and
//! external Prometheus / Mimir / Thanos HTTP URL client (Basic/Bearer/mTLS, `X-Scope-OrgID`,
//! automatic `cluster` label injection).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use clustivo_types::{
    AppError, ClusterId, ErrorKind, ExternalPrometheusConfig, KubeletNodeStats, KubeletVolumeStat,
    MetricPoint, MetricUnit, MetricsSeries, MetricsSourceKind, NetworkProfile, PromQlQueryKind,
    PromQlQueryResult, PromQlQuerySpec, PrometheusAlert, PrometheusAlertState, PrometheusAuthKind,
    PrometheusConfig, TrafficEdgeMetric, TrafficOverlaySource,
};
use http::{HeaderName, HeaderValue, Request, Uri};
use k8s_metrics::v1beta1::{NodeMetrics, PodMetrics};
use k8s_openapi::api::core::v1::Service;
use kube::Client;
use kube::api::{Api, ListParams};
use serde_json::Value;

use crate::codec::{base64_encode, now_epoch_ms};
use crate::error::{detect_encrypted_client_key, ensure_rustls_provider, map_kube_error};
use crate::network::{
    SshTunnelEndpointHook, TlsOverrideOptions, apply_network_profile_to_kube_config,
    apply_tls_override_to_kube_config,
};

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
}

/// Metrics & Prometheus proxy query client bound to a cluster's [`kube::Client`].
#[derive(Clone, Debug, Default)]
pub struct MetricsClient;

impl MetricsClient {
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    /// Polls `metrics.k8s.io/v1beta1` for both `NodeMetrics` and `PodMetrics` (optionally scoped
    /// to `namespace`), converting results into [`MetricsSeries`].
    pub async fn poll_metrics_server(
        &self,
        client: &Client,
        namespace: Option<&str>,
    ) -> Result<Vec<MetricsSeries>, AppError> {
        let ts = now_epoch_ms();
        let mut series = Vec::new();

        let nodes_api: Api<NodeMetrics> = Api::all(client.clone());
        match nodes_api.list(&ListParams::default()).await {
            Ok(list) => {
                for nm in list.items {
                    let name = nm.metadata.name.clone().unwrap_or_default();
                    if let Ok(cpu_cores) = nm.cpu() {
                        series.push(MetricsSeries {
                            id: format!("node:{name}:cpu"),
                            label: format!("Node {name} CPU"),
                            unit: MetricUnit::Millicores,
                            source: MetricsSourceKind::MetricsServer,
                            points: vec![MetricPoint {
                                timestamp_epoch_ms: ts,
                                value: cpu_cores * 1000.0,
                            }],
                        });
                    }
                    if let Ok(mem_bytes) = nm.memory() {
                        series.push(MetricsSeries {
                            id: format!("node:{name}:memory"),
                            label: format!("Node {name} Memory"),
                            unit: MetricUnit::Bytes,
                            source: MetricsSourceKind::MetricsServer,
                            points: vec![MetricPoint {
                                timestamp_epoch_ms: ts,
                                value: mem_bytes.max(0) as f64,
                            }],
                        });
                    }
                }
            }
            Err(kube::Error::Api(status)) if status.code == 404 || status.code == 403 => {}
            Err(err) => return Err(map_kube_error("list NodeMetrics", &err)),
        }

        let pods_api: Api<PodMetrics> = match namespace {
            Some(ns) if !ns.is_empty() => Api::namespaced(client.clone(), ns),
            _ => Api::all(client.clone()),
        };
        match pods_api.list(&ListParams::default()).await {
            Ok(list) => {
                for pm in list.items {
                    let ns = pm
                        .metadata
                        .namespace
                        .clone()
                        .unwrap_or_else(|| "default".to_owned());
                    let name = pm.metadata.name.clone().unwrap_or_default();
                    if let Ok(cpu_cores) = pm.cpu() {
                        series.push(MetricsSeries {
                            id: format!("pod:{ns}/{name}:cpu"),
                            label: format!("Pod {ns}/{name} CPU"),
                            unit: MetricUnit::Millicores,
                            source: MetricsSourceKind::MetricsServer,
                            points: vec![MetricPoint {
                                timestamp_epoch_ms: ts,
                                value: cpu_cores * 1000.0,
                            }],
                        });
                    }
                    if let Ok(mem_bytes) = pm.memory() {
                        series.push(MetricsSeries {
                            id: format!("pod:{ns}/{name}:memory"),
                            label: format!("Pod {ns}/{name} Memory"),
                            unit: MetricUnit::Bytes,
                            source: MetricsSourceKind::MetricsServer,
                            points: vec![MetricPoint {
                                timestamp_epoch_ms: ts,
                                value: mem_bytes.max(0) as f64,
                            }],
                        });
                    }
                }
            }
            Err(kube::Error::Api(status)) if status.code == 404 || status.code == 403 => {}
            Err(err) => return Err(map_kube_error("list PodMetrics", &err)),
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
        if let Some(cfg) = override_cfg
            && let (Some(ns), Some(svc)) = (&cfg.service_namespace, &cfg.service_name)
        {
            return Ok(Some(DiscoveredPrometheusService {
                namespace: ns.clone(),
                service_name: svc.clone(),
                port: cfg.service_port.unwrap_or(9090),
                scheme: "http".to_owned(),
                path_prefix: String::new(),
                tenant_org_id: cfg.tenant_org_id.clone(),
            }));
        }

        const CANDIDATE_NAMESPACES: &[&str] = &[
            "monitoring",
            "prometheus",
            "observability",
            "metrics",
            "kube-system",
            "default",
        ];

        let tenant_org_id = override_cfg.and_then(|c| c.tenant_org_id.clone());

        for ns in CANDIDATE_NAMESPACES {
            let svcs: Api<Service> = Api::namespaced(client.clone(), ns);
            let Ok(list) = svcs.list(&ListParams::default()).await else {
                continue;
            };
            if let Some(found) = find_prometheus_in_services(ns, &list.items, tenant_org_id.clone())
            {
                return Ok(Some(found));
            }
        }
        Ok(None)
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
        let encoded_query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("query", promql)
            .finish();
        let uri = format!(
            "{}/api/v1/query?{encoded_query}",
            service.api_proxy_base_path()
        );
        let body = execute_prom_proxy_get(client, &uri, service.tenant_org_id.as_deref()).await?;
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
        let step = format!("{}s", step_secs.max(1));
        let encoded = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("query", promql)
            .append_pair("start", &start_secs.to_string())
            .append_pair("end", &end_secs.to_string())
            .append_pair("step", &step)
            .finish();
        let uri = format!(
            "{}/api/v1/query_range?{encoded}",
            service.api_proxy_base_path()
        );
        let body = execute_prom_proxy_get(client, &uri, service.tenant_org_id.as_deref()).await?;
        parse_prometheus_response(&body, unit, MetricsSourceKind::PrometheusProxy)
    }

    /// Fetches active alerts from Prometheus `/api/v1/alerts` via the Kubernetes API Service Proxy.
    pub async fn list_prometheus_alerts(
        &self,
        client: &Client,
        service: &DiscoveredPrometheusService,
    ) -> Result<Vec<PrometheusAlert>, AppError> {
        let uri = format!("{}/api/v1/alerts", service.api_proxy_base_path());
        let body = execute_prom_proxy_get(client, &uri, service.tenant_org_id.as_deref()).await?;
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
        if node_name.trim().is_empty() {
            return Err(AppError::validation("node_name must not be empty"));
        }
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
        let cfs_throttling = self
            .query_prometheus_instant(client, service, &cfs_query, MetricUnit::Percent)
            .await?;
        let oom_kills = self
            .query_prometheus_instant(client, service, &oom_query, MetricUnit::CountPerSec)
            .await?;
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
        let gpu_utilization = self
            .query_prometheus_instant(client, service, &queries.gpu_util, MetricUnit::Percent)
            .await?;
        let fb_used_bytes = self
            .query_prometheus_instant(client, service, &queries.fb_used, MetricUnit::Bytes)
            .await?;
        let fb_free_bytes = self
            .query_prometheus_instant(client, service, &queries.fb_free, MetricUnit::Bytes)
            .await?;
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrafficEdgePromqlQueries {
    pub hubble_rps: String,
    pub hubble_error_rps: String,
    pub hubble_p99_latency_ms: String,
    pub istio_rps: String,
    pub istio_error_rps: String,
    pub istio_p99_latency_ms: String,
}

/// Optional mTLS client certificate + key PEM material for external Prometheus / Mimir / Thanos.
#[derive(Clone, Debug)]
pub struct ExternalPrometheusClientCert {
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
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

    /// Queries Hubble & Istio source→destination RPS, error rate %, and p99 latency from an
    /// external Prometheus / Mimir / Thanos endpoint (`F-11.10`).
    pub async fn query_hubble_istio_edges(
        &self,
        namespace: Option<&str>,
    ) -> Result<Vec<TrafficEdgeMetric>, AppError> {
        let q = build_hubble_istio_promql(namespace);
        let hubble_rps = self.query_instant_raw(&q.hubble_rps).await?;
        let hubble_err = self.query_instant_raw(&q.hubble_error_rps).await?;
        let hubble_lat = self.query_instant_raw(&q.hubble_p99_latency_ms).await?;
        let istio_rps = self.query_instant_raw(&q.istio_rps).await?;
        let istio_err = self.query_instant_raw(&q.istio_error_rps).await?;
        let istio_lat = self.query_instant_raw(&q.istio_p99_latency_ms).await?;

        parse_hubble_istio_traffic_edges(
            Some(&hubble_rps),
            Some(&hubble_err),
            Some(&hubble_lat),
            Some(&istio_rps),
            Some(&istio_err),
            Some(&istio_lat),
        )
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
/// for source→destination RPS, error rate %, and p99 latency (`F-11.10`).
#[must_use]
pub fn build_hubble_istio_promql(namespace: Option<&str>) -> TrafficEdgePromqlQueries {
    let ns_opt = namespace
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(escape_promql_label_value);

    let (hubble_rps, hubble_error_rps, hubble_p99_latency_ms) = match &ns_opt {
        Some(ns) => (
            format!(
                r#"sum by (source_namespace, source_workload, destination_namespace, destination_workload, protocol) (rate(hubble_flows_processed_total{{source_namespace="{ns}"}}[5m]) or rate(hubble_flows_processed_total{{destination_namespace="{ns}"}}[5m]))"#
            ),
            format!(
                r#"sum by (source_namespace, source_workload, destination_namespace, destination_workload, protocol) (rate(hubble_flows_processed_total{{source_namespace="{ns}",verdict=~"DROPPED|ERROR"}}[5m]) or rate(hubble_flows_processed_total{{destination_namespace="{ns}",verdict=~"DROPPED|ERROR"}}[5m]))"#
            ),
            format!(
                r#"histogram_quantile(0.99, sum by (le, source_namespace, source_workload, destination_namespace, destination_workload) (rate(hubble_http_request_duration_seconds_bucket{{source_namespace="{ns}"}}[5m]) or rate(hubble_http_request_duration_seconds_bucket{{destination_namespace="{ns}"}}[5m]))) * 1000"#
            ),
        ),
        None => (
            "sum by (source_namespace, source_workload, destination_namespace, destination_workload, protocol) (rate(hubble_flows_processed_total{}[5m]))".to_owned(),
            r#"sum by (source_namespace, source_workload, destination_namespace, destination_workload, protocol) (rate(hubble_flows_processed_total{verdict=~"DROPPED|ERROR"}[5m]))"#.to_owned(),
            "histogram_quantile(0.99, sum by (le, source_namespace, source_workload, destination_namespace, destination_workload) (rate(hubble_http_request_duration_seconds_bucket{}[5m]))) * 1000".to_owned(),
        ),
    };

    let (istio_rps, istio_error_rps, istio_p99_latency_ms) = match &ns_opt {
        Some(ns) => (
            format!(
                r#"sum by (source_workload_namespace, source_workload, destination_workload_namespace, destination_workload, request_protocol) (rate(istio_requests_total{{source_workload_namespace="{ns}"}}[5m]) or rate(istio_requests_total{{destination_workload_namespace="{ns}"}}[5m]))"#
            ),
            format!(
                r#"sum by (source_workload_namespace, source_workload, destination_workload_namespace, destination_workload, request_protocol) (rate(istio_requests_total{{source_workload_namespace="{ns}",response_code=~"5.."}}[5m]) or rate(istio_requests_total{{destination_workload_namespace="{ns}",response_code=~"5.."}}[5m]))"#
            ),
            format!(
                r#"histogram_quantile(0.99, sum by (le, source_workload_namespace, source_workload, destination_workload_namespace, destination_workload) (rate(istio_request_duration_milliseconds_bucket{{source_workload_namespace="{ns}"}}[5m]) or rate(istio_request_duration_milliseconds_bucket{{destination_workload_namespace="{ns}"}}[5m])))"#
            ),
        ),
        None => (
            "sum by (source_workload_namespace, source_workload, destination_workload_namespace, destination_workload, request_protocol) (rate(istio_requests_total{}[5m]))".to_owned(),
            r#"sum by (source_workload_namespace, source_workload, destination_workload_namespace, destination_workload, request_protocol) (rate(istio_requests_total{response_code=~"5.."}[5m]))"#.to_owned(),
            "histogram_quantile(0.99, sum by (le, source_workload_namespace, source_workload, destination_workload_namespace, destination_workload) (rate(istio_request_duration_milliseconds_bucket{}[5m])))".to_owned(),
        ),
    };

    TrafficEdgePromqlQueries {
        hubble_rps,
        hubble_error_rps,
        hubble_p99_latency_ms,
        istio_rps,
        istio_error_rps,
        istio_p99_latency_ms,
    }
}

/// Queries in-cluster Prometheus via Kubernetes API Service Proxy for Cilium Hubble
/// (`hubble_flows_processed_total`) and Istio (`istio_requests_total`) source→destination RPS,
/// error rate %, and p99 latency, returning normalized [`TrafficEdgeMetric`] rows (`F-11.10`).
pub async fn promql_hubble_istio_edges(
    client: &Client,
    service: &DiscoveredPrometheusService,
    namespace: Option<&str>,
) -> Result<Vec<TrafficEdgeMetric>, AppError> {
    let q = build_hubble_istio_promql(namespace);
    let hubble_rps = execute_prom_instant_query(client, service, &q.hubble_rps).await?;
    let hubble_err = execute_prom_instant_query(client, service, &q.hubble_error_rps).await?;
    let hubble_lat = execute_prom_instant_query(client, service, &q.hubble_p99_latency_ms).await?;
    let istio_rps = execute_prom_instant_query(client, service, &q.istio_rps).await?;
    let istio_err = execute_prom_instant_query(client, service, &q.istio_error_rps).await?;
    let istio_lat = execute_prom_instant_query(client, service, &q.istio_p99_latency_ms).await?;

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
    let encoded = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("query", promql)
        .finish();
    let uri = format!("{}/api/v1/query?{encoded}", service.api_proxy_base_path());
    execute_prom_proxy_get(client, &uri, service.tenant_org_id.as_deref()).await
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
    raw.replace('\\', "\\\\").replace('"', "\\\"")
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
            format!(r#"rate(node_pressure_cpu_waiting_seconds_total{{node="{n}"}}[5m]) * 100"#)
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
        parts.push(format!(r#"namespace="{ns}""#));
    }
    if let Some(p) = pod.filter(|s| !s.trim().is_empty()) {
        parts.push(format!(r#"pod="{p}""#));
    }
    if let Some(ex) = extra {
        parts.push(ex.to_owned());
    }
    parts.join(",")
}

/// Injects `cluster="<cluster_label>"` into metric selectors in a PromQL query (for multi-cluster
/// external Mimir/Thanos/Prometheus backends), skipping selectors that already specify `cluster`.
#[must_use]
pub fn inject_cluster_label_into_promql(promql: &str, cluster_label: &str) -> String {
    let trimmed = promql.trim();
    if trimmed.is_empty() || cluster_label.is_empty() {
        return promql.to_owned();
    }
    let escaped = cluster_label.replace('\\', "\\\\").replace('"', "\\\"");
    let injection = format!(r#"cluster="{escaped}""#);

    if trimmed.contains('{') {
        let mut out = String::with_capacity(trimmed.len() + injection.len() + 8);
        let chars: Vec<char> = trimmed.chars().collect();
        let mut i = 0;
        let mut in_quotes = false;
        while i < chars.len() {
            let ch = chars[i];
            if ch == '"' && (i == 0 || chars[i - 1] != '\\') {
                in_quotes = !in_quotes;
                out.push(ch);
                i += 1;
                continue;
            }
            if !in_quotes && ch == '{' {
                // Find matching '}' respecting quoted strings.
                let mut j = i + 1;
                let mut q = false;
                while j < chars.len() {
                    if chars[j] == '"' && chars[j - 1] != '\\' {
                        q = !q;
                    } else if !q && chars[j] == '}' {
                        break;
                    }
                    j += 1;
                }
                if j < chars.len() {
                    let inner: String = chars[i + 1..j].iter().collect();
                    let inner_trimmed = inner.trim();
                    let has_cluster = inner_trimmed.contains("cluster=")
                        || inner_trimmed.contains("cluster!=")
                        || inner_trimmed.contains("cluster=~")
                        || inner_trimmed.contains("cluster!~");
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
            }
            out.push(ch);
            i += 1;
        }
        return out;
    }

    // Bare metric selector (e.g. `up` or `node_cpu_seconds_total`) with no `{...}` block.
    if trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
    {
        return format!("{trimmed}{{{injection}}}");
    }

    promql.to_owned()
}

/// Parses a Prometheus `/api/v1/alerts` JSON payload into [`PrometheusAlert`] rows.
pub fn parse_prometheus_alerts_response(json_str: &str) -> Result<Vec<PrometheusAlert>, AppError> {
    let parsed: Value = serde_json::from_str(json_str)?;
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
        .pointer("/data/alerts")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut out = Vec::with_capacity(alerts.len());
    for item in alerts {
        let labels = extract_metric_labels(item.get("labels"));
        let annotations = extract_metric_labels(item.get("annotations"));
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
                let inodes_used = vol.get("inodesUsed").and_then(Value::as_u64);
                let inodes_total = vol.get("inodes").and_then(Value::as_u64);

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
        cpu_cfs_throttled_percent: None,
        psi_cpu_some_avg10,
        psi_memory_some_avg10,
        psi_io_some_avg10,
        volumes,
        collected_at_epoch_ms: now_epoch_ms(),
    })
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

fn find_prometheus_in_services(
    namespace: &str,
    services: &[Service],
    tenant_org_id: Option<String>,
) -> Option<DiscoveredPrometheusService> {
    for svc in services {
        let name = svc.metadata.name.as_deref().unwrap_or_default();
        let lower = name.to_ascii_lowercase();
        let labels = svc.metadata.labels.as_ref();
        let matches_name = (lower.contains("prometheus")
            && !lower.contains("alertmanager")
            && !lower.contains("operator"))
            || lower.contains("thanos-query")
            || lower.contains("vmsingle")
            || lower.contains("vmselect")
            || lower.contains("mimir-query-frontend");
        let matches_label = labels.is_some_and(|l| {
            l.get("app.kubernetes.io/name")
                .is_some_and(|v| v == "prometheus" || v == "victoria-metrics" || v == "mimir")
                || l.get("app")
                    .is_some_and(|v| v == "kube-prometheus-stack-prometheus" || v == "prometheus")
        });

        if !matches_name && !matches_label {
            continue;
        }

        let port = svc
            .spec
            .as_ref()
            .and_then(|s| s.ports.as_ref())
            .and_then(|ports| {
                ports
                    .iter()
                    .find(|p| {
                        p.port == 9090
                            || p.port == 8428
                            || p.port == 8080
                            || p.name
                                .as_deref()
                                .is_some_and(|n| n.contains("http") || n.contains("web"))
                    })
                    .or_else(|| ports.first())
                    .and_then(|p| u16::try_from(p.port).ok())
            })
            .unwrap_or(9090);

        return Some(DiscoveredPrometheusService {
            namespace: namespace.to_owned(),
            service_name: name.to_owned(),
            port,
            scheme: "http".to_owned(),
            path_prefix: String::new(),
            tenant_org_id,
        });
    }
    None
}

/// Parses a standard Prometheus HTTP API `/api/v1/query` (vector) or `/api/v1/query_range`
/// (matrix) JSON payload into [`MetricsSeries`].
pub fn parse_prometheus_response(
    json_str: &str,
    unit: MetricUnit,
    source: MetricsSourceKind,
) -> Result<Vec<MetricsSeries>, AppError> {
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

    let result_type = parsed
        .pointer("/data/resultType")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let results = parsed
        .pointer("/data/result")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut out = Vec::with_capacity(results.len());
    for (idx, item) in results.into_iter().enumerate() {
        let metric_labels = extract_metric_labels(item.get("metric"));
        let label = format_metric_label(&metric_labels, idx);
        let id = format!("prom:{label}");

        let points = match result_type {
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
    if !val.is_finite() {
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
                "runtime": { "imageFs": { "usedBytes": 500 } }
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
        assert_eq!(stats.image_fs_used_bytes, Some(500));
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
        assert!(q.istio_p99_latency_ms.contains("histogram_quantile(0.99"));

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
}

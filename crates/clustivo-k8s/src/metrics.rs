//! `metrics.k8s.io/v1beta1` (`NodeMetrics`, `PodMetrics`) polling, Prometheus service
//! auto-discovery, and PromQL instant/range queries routed through `kube::Client` API service
//! proxy (with optional Mimir `X-Scope-OrgID` header).

use std::collections::BTreeMap;

use clustivo_types::{
    AppError, ErrorKind, MetricPoint, MetricUnit, MetricsSeries, MetricsSourceKind,
    PrometheusConfig,
};
use http::{HeaderName, HeaderValue, Request};
use k8s_metrics::v1beta1::{NodeMetrics, PodMetrics};
use k8s_openapi::api::core::v1::Service;
use kube::Client;
use kube::api::{Api, ListParams};
use serde_json::Value;

use crate::codec::now_epoch_ms;
use crate::error::map_kube_error;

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
    if let Some(node) = labels.get("node").or_else(|| labels.get("instance")) {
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
}

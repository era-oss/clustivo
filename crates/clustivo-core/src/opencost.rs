//! Optional OpenCost `/allocation` FinOps client (`F-14.2`).
//!
//! Queries a configured OpenCost HTTP/HTTPS endpoint (or `CLUSTIVO_OPENCOST_URL`) for real
//! cloud allocation breakdowns (`estimated = false`), with a clean local-first fallback
//! computed from cached Kubernetes resource requests + [`LocalPricingConfig`] (`estimated = true`).

use std::collections::BTreeMap;
use std::time::Duration;

use clustivo_types::{
    AppError, ClusterId, ClusterSnapshot, LocalPricingConfig, OpenCostAllocation, ResourceKindRef,
};
use serde_json::Value;

use crate::http_local::http_request;

const OPENCOST_TIMEOUT: Duration = Duration::from_secs(10);

fn percent_encode_query_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Well-known in-cluster OpenCost / Kubecost Services probed via K8s API Service Proxy (`T3-23`).
pub const IN_CLUSTER_OPENCOST_CANDIDATES: &[(&str, &str, u16, &str)] = &[
    ("opencost", "opencost", 9003, "/allocation"),
    ("opencost", "opencost", 9090, "/allocation"),
    (
        "kubecost",
        "kubecost-cost-analyzer",
        9090,
        "/model/allocation",
    ),
];

/// Builds a validated Kubernetes API Service Proxy path targeting an in-cluster OpenCost or
/// Kubecost `/allocation` endpoint (`T3-23`).
pub fn build_k8s_service_proxy_opencost_path(
    namespace: &str,
    service_name: &str,
    port: u16,
    endpoint_path: &str,
    window: &str,
) -> Result<String, AppError> {
    let ns = namespace.trim();
    let svc = service_name.trim();
    if ns.is_empty()
        || !ns
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(AppError::validation(format!(
            "invalid OpenCost proxy namespace `{namespace}`"
        )));
    }
    if svc.is_empty()
        || !svc
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(AppError::validation(format!(
            "invalid OpenCost proxy service name `{service_name}`"
        )));
    }
    if port == 0 {
        return Err(AppError::validation(
            "OpenCost proxy service port must be non-zero",
        ));
    }
    let ep = endpoint_path.trim();
    if !ep.starts_with('/')
        || ep.contains("..")
        || ep.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(AppError::validation(format!(
            "invalid OpenCost proxy endpoint path `{endpoint_path}`"
        )));
    }
    let effective_window = if window.trim().is_empty() {
        "24h"
    } else {
        window.trim()
    };
    let encoded_window = percent_encode_query_component(effective_window);
    Ok(format!(
        "/api/v1/namespaces/{ns}/services/http:{svc}:{port}/proxy{ep}?window={encoded_window}&aggregate=namespace&accumulate=true"
    ))
}

/// Parses a raw HTTP response body returned by the Kubernetes API Service Proxy for OpenCost/Kubecost (`T3-23`).
pub fn parse_k8s_proxy_opencost_response(
    cluster_id: &ClusterId,
    window: &str,
    raw_bytes: &[u8],
) -> Result<Vec<OpenCostAllocation>, AppError> {
    let raw_json = std::str::from_utf8(raw_bytes).map_err(|e| {
        AppError::validation(format!("invalid UTF-8 in OpenCost proxy response: {e}"))
    })?;
    parse_opencost_allocation_json(cluster_id, window, raw_json)
}

/// Builds the OpenCost `/allocation` query URL with `window` strictly percent-encoded (`SEC-12`).
#[must_use]
pub fn build_opencost_allocation_url(base_url: &str, window: &str) -> String {
    let base_trimmed = base_url.trim().trim_end_matches('/');
    let encoded_window = percent_encode_query_component(window.trim());
    format!("{base_trimmed}/allocation?window={encoded_window}&aggregate=namespace&accumulate=true")
}

/// Fetches OpenCost `/allocation` data when an endpoint is configured and reachable; otherwise
/// computes honest local-first estimates from `snapshot` + `pricing` (`estimated = true`).
pub async fn fetch_opencost_allocations(
    cluster_id: &ClusterId,
    window: &str,
    endpoint_url: Option<&str>,
    snapshot: &ClusterSnapshot,
    pricing: &LocalPricingConfig,
) -> Result<Vec<OpenCostAllocation>, AppError> {
    let effective_window = if window.trim().is_empty() {
        "24h"
    } else {
        window.trim()
    };

    let configured_url = endpoint_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            std::env::var("CLUSTIVO_OPENCOST_URL")
                .ok()
                .filter(|s| !s.trim().is_empty())
        });

    if let Some(base) = configured_url {
        let url = build_opencost_allocation_url(&base, effective_window);
        if let Ok(resp) = http_request("GET", &url, &[], None, OPENCOST_TIMEOUT).await
            && (200..300).contains(&resp.status_code)
            && let Ok(parsed) =
                parse_opencost_allocation_json(cluster_id, effective_window, &resp.body)
            && !parsed.is_empty()
        {
            return Ok(parsed);
        }
    }

    Ok(estimate_local_allocations(
        cluster_id,
        effective_window,
        snapshot,
        pricing,
    ))
}

/// Enriched OpenCost allocation entry capturing request/usage averages, shared cost,
/// per-resource efficiency ratios, and estimated idle/waste USD.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct OpenCostDetailedAllocation {
    pub summary: OpenCostAllocation,
    pub cpu_core_request_average: Option<f64>,
    pub cpu_core_usage_average: Option<f64>,
    pub ram_byte_request_average: Option<f64>,
    pub ram_byte_usage_average: Option<f64>,
    pub shared_cost_usd: f64,
    pub cpu_efficiency: Option<f64>,
    pub ram_efficiency: Option<f64>,
    pub estimated_waste_usd: f64,
}

/// Parses OpenCost `/allocation` (or `/model/allocation`) JSON payloads into enriched
/// [`OpenCostDetailedAllocation`] rows containing request/usage averages, `sharedCost`,
/// per-resource efficiency ratios, and estimated idle/waste USD.
pub fn parse_opencost_allocation_details_json(
    cluster_id: &ClusterId,
    window: &str,
    raw_json: &str,
) -> Result<Vec<OpenCostDetailedAllocation>, AppError> {
    let val: Value = serde_json::from_str(raw_json)
        .map_err(|e| AppError::validation(format!("invalid OpenCost allocation JSON: {e}")))?;

    let sets = val
        .get("data")
        .and_then(Value::as_array)
        .ok_or_else(|| AppError::validation("OpenCost payload missing `data` array"))?;

    let mut out = Vec::new();
    for set in sets {
        let Some(map) = set.as_object() else {
            continue;
        };
        for (key_name, entry) in map {
            let summary = parse_single_opencost_entry(cluster_id, window, key_name, entry);
            let cpu_req = opt_nonneg_f64_field(entry, "cpuCoreRequestAverage");
            let cpu_use = opt_nonneg_f64_field(entry, "cpuCoreUsageAverage");
            let ram_req = opt_nonneg_f64_field(entry, "ramByteRequestAverage");
            let ram_use = opt_nonneg_f64_field(entry, "ramByteUsageAverage");
            let shared_cost = round_cents(f64_field(entry, "sharedCost"));

            let cpu_efficiency = match (cpu_use, cpu_req) {
                (Some(u), Some(r)) if r > 0.0 => Some((u / r).clamp(0.0, 1.0)),
                _ => None,
            };
            let ram_efficiency = match (ram_use, ram_req) {
                (Some(u), Some(r)) if r > 0.0 => Some((u / r).clamp(0.0, 1.0)),
                _ => None,
            };

            let cpu_waste =
                cpu_efficiency.map_or(0.0, |eff| summary.cpu_cost_usd.max(0.0) * (1.0 - eff));
            let ram_waste =
                ram_efficiency.map_or(0.0, |eff| summary.ram_cost_usd.max(0.0) * (1.0 - eff));

            out.push(OpenCostDetailedAllocation {
                summary,
                cpu_core_request_average: cpu_req,
                cpu_core_usage_average: cpu_use,
                ram_byte_request_average: ram_req,
                ram_byte_usage_average: ram_use,
                shared_cost_usd: shared_cost,
                cpu_efficiency,
                ram_efficiency,
                estimated_waste_usd: round_cents(cpu_waste + ram_waste),
            });
        }
    }

    out.sort_by(|a, b| {
        b.summary
            .total_cost_usd
            .total_cmp(&a.summary.total_cost_usd)
            .then_with(|| a.summary.name.cmp(&b.summary.name))
    });
    Ok(out)
}

fn parse_single_opencost_entry(
    cluster_id: &ClusterId,
    window: &str,
    key_name: &str,
    entry: &Value,
) -> OpenCostAllocation {
    let name = entry
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(key_name)
        .to_owned();
    let namespace = entry
        .pointer("/properties/namespace")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| {
            if name != "__idle__" && name != "__unallocated__" {
                Some(name.clone())
            } else {
                None
            }
        });
    let cpu_cost = f64_field(entry, "cpuCost");
    let ram_cost = f64_field(entry, "ramCost");
    let gpu_cost = f64_field(entry, "gpuCost");
    let pv_cost = f64_field(entry, "pvCost");
    let network_cost = f64_field(entry, "networkCost");
    let total_cost = entry
        .get("totalCost")
        .and_then(Value::as_f64)
        .unwrap_or(cpu_cost + ram_cost + gpu_cost + pv_cost + network_cost);
    let efficiency = entry.get("totalEfficiency").and_then(Value::as_f64);

    OpenCostAllocation {
        cluster_id: cluster_id.clone(),
        name,
        namespace,
        cpu_cost_usd: round_cents(cpu_cost),
        ram_cost_usd: round_cents(ram_cost),
        gpu_cost_usd: round_cents(gpu_cost),
        pv_cost_usd: round_cents(pv_cost),
        network_cost_usd: round_cents(network_cost),
        total_cost_usd: round_cents(total_cost),
        efficiency,
        window: window.to_owned(),
        estimated: false,
    }
}

/// Parses OpenCost `/allocation` (or `/model/allocation`) JSON payloads into [`OpenCostAllocation`] rows.
pub fn parse_opencost_allocation_json(
    cluster_id: &ClusterId,
    window: &str,
    raw_json: &str,
) -> Result<Vec<OpenCostAllocation>, AppError> {
    let val: Value = serde_json::from_str(raw_json)
        .map_err(|e| AppError::validation(format!("invalid OpenCost allocation JSON: {e}")))?;

    let sets = val
        .get("data")
        .and_then(Value::as_array)
        .ok_or_else(|| AppError::validation("OpenCost payload missing `data` array"))?;

    let mut out = Vec::new();
    for set in sets {
        let Some(map) = set.as_object() else {
            continue;
        };
        for (key_name, entry) in map {
            out.push(parse_single_opencost_entry(
                cluster_id, window, key_name, entry,
            ));
        }
    }

    out.sort_by(|a, b| {
        b.total_cost_usd
            .total_cmp(&a.total_cost_usd)
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(out)
}

/// Computes local-first namespace cost estimates from cached Pod requests + [`LocalPricingConfig`].
#[must_use]
pub fn estimate_local_allocations(
    cluster_id: &ClusterId,
    window: &str,
    snapshot: &ClusterSnapshot,
    pricing: &LocalPricingConfig,
) -> Vec<OpenCostAllocation> {
    let hours = window_to_hours(window, pricing.hours_per_month);
    let mut by_ns: BTreeMap<String, (f64, f64, f64)> = BTreeMap::new();

    if let Some(pods) = snapshot
        .resources_by_kind
        .get(&ResourceKindRef::pod().canonical_key())
    {
        for pod in pods.iter() {
            let ns = pod
                .key
                .namespace
                .clone()
                .unwrap_or_else(|| "default".to_owned());
            let cpu_cores = pod
                .cpu_request_m
                .or(pod.cpu_usage_m)
                .map_or(0.1, |m| (m as f64) / 1000.0);
            let mem_gib = pod
                .mem_request_bytes
                .or(pod.mem_usage_bytes)
                .map_or(0.125, |b| (b as f64) / (1024.0 * 1024.0 * 1024.0));
            let gpus = pod_accelerator_count(pod.summary_json.as_deref());
            let entry = by_ns.entry(ns).or_insert((0.0, 0.0, 0.0));
            entry.0 += cpu_cores;
            entry.1 += mem_gib;
            entry.2 += gpus;
        }
    }

    let mut out = Vec::new();
    for (ns, (cpu_cores, mem_gib, gpus)) in by_ns {
        let cpu_cost = cpu_cores * pricing.cpu_per_core_hour_usd * hours;
        let ram_cost = mem_gib * pricing.memory_per_gib_hour_usd * hours;
        let gpu_cost = gpus * pricing.gpu_per_hour_usd * hours;
        let total = cpu_cost + ram_cost + gpu_cost;
        out.push(OpenCostAllocation {
            cluster_id: cluster_id.clone(),
            name: ns.clone(),
            namespace: Some(ns),
            cpu_cost_usd: round_cents(cpu_cost),
            ram_cost_usd: round_cents(ram_cost),
            gpu_cost_usd: round_cents(gpu_cost),
            pv_cost_usd: 0.0,
            network_cost_usd: 0.0,
            total_cost_usd: round_cents(total),
            efficiency: None,
            window: window.to_owned(),
            estimated: true,
        });
    }
    out.sort_by(|a, b| {
        b.total_cost_usd
            .total_cmp(&a.total_cost_usd)
            .then_with(|| a.name.cmp(&b.name))
    });
    out
}

fn pod_accelerator_count(summary_json: Option<&Value>) -> f64 {
    const ACCELERATOR_KEYS: &[&str] = &["nvidia.com/gpu", "amd.com/gpu", "google.com/tpu"];
    let Some(root) = summary_json else {
        return 0.0;
    };
    let parse_qty = |val: &Value| -> f64 {
        match val {
            Value::Number(n) => n.as_f64().unwrap_or(0.0).max(0.0),
            Value::String(s) => s.trim().parse::<f64>().unwrap_or(0.0).max(0.0),
            _ => 0.0,
        }
    };
    let container_gpus = |container: &Value| -> f64 {
        let mut total = 0.0;
        for key in ACCELERATOR_KEYS {
            let req = container
                .pointer(&format!("/resources/requests/{}", key.replace('/', "~1")))
                .map(parse_qty)
                .unwrap_or(0.0);
            let lim = container
                .pointer(&format!("/resources/limits/{}", key.replace('/', "~1")))
                .map(parse_qty)
                .unwrap_or(0.0);
            total += req.max(lim);
        }
        total
    };

    let app_sum: f64 = root
        .pointer("/spec/containers")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().map(container_gpus).sum())
        .unwrap_or(0.0);
    let init_max: f64 = root
        .pointer("/spec/initContainers")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().map(container_gpus).fold(0.0_f64, f64::max))
        .unwrap_or(0.0);
    app_sum.max(init_max)
}

fn window_to_hours(window: &str, month_hours: f64) -> f64 {
    let trimmed = window.trim().to_ascii_lowercase();
    // Check `"30d"` / `"month"` BEFORE `.strip_suffix('d')` so monthly pricing honors `month_hours` (T3-23).
    if trimmed == "month" || trimmed == "30d" {
        return month_hours;
    }
    if let Some(d) = trimmed.strip_suffix('d')
        && let Ok(days) = d.parse::<f64>()
    {
        return (days * 24.0).max(1.0);
    }
    if let Some(h) = trimmed.strip_suffix('h')
        && let Ok(hrs) = h.parse::<f64>()
    {
        return hrs.max(1.0);
    }
    24.0
}

fn f64_field(v: &Value, key: &str) -> f64 {
    v.get(key).and_then(Value::as_f64).unwrap_or(0.0)
}

fn opt_nonneg_f64_field(v: &Value, key: &str) -> Option<f64> {
    v.get(key)
        .and_then(Value::as_f64)
        .filter(|n| n.is_finite() && *n >= 0.0)
}

fn round_cents(val: f64) -> f64 {
    (val * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use clustivo_types::{
        ClusterId, ClusterSnapshot, LocalPricingConfig, ObjectKey, ResourceKindRef, ResourceRecord,
        ResourceUid,
    };
    use serde_json::json;

    use super::{
        build_k8s_service_proxy_opencost_path, estimate_local_allocations,
        parse_k8s_proxy_opencost_response, window_to_hours,
    };

    #[test]
    fn t3_23_gpu_cost_estimation_30d_window_and_k8s_proxy_path() {
        assert!((window_to_hours("30d", 730.0) - 730.0).abs() < 0.001);
        assert!((window_to_hours("month", 730.0) - 730.0).abs() < 0.001);
        assert!((window_to_hours("7d", 730.0) - 168.0).abs() < 0.001);

        let cid = ClusterId::from("gpu-cluster");
        let mut snap = ClusterSnapshot {
            cluster_id: cid.clone(),
            ..ClusterSnapshot::default()
        };
        snap.resources_by_kind.insert(
            ResourceKindRef::pod().canonical_key(),
            std::sync::Arc::new(vec![ResourceRecord {
                key: ObjectKey {
                    cluster_id: cid.clone(),
                    kind: ResourceKindRef::pod(),
                    namespace: Some("ml".to_owned()),
                    name: "trainer-0".to_owned(),
                    uid: ResourceUid::from("pod-gpu-1"),
                },
                cpu_request_m: Some(2000),
                mem_request_bytes: Some(4 * 1024 * 1024 * 1024),
                summary_json: Some(std::sync::Arc::new(json!({
                    "spec": {
                        "containers": [
                            { "name": "train", "resources": { "limits": { "nvidia.com/gpu": "2" } } },
                            { "name": "tpu-sidecar", "resources": { "requests": { "google.com/tpu": "1" } } }
                        ]
                    }
                }))),
                ..ResourceRecord::default()
            }]),
        );
        let pricing = LocalPricingConfig {
            gpu_per_hour_usd: 1.5,
            ..LocalPricingConfig::default()
        };
        let rows = estimate_local_allocations(&cid, "24h", &snap, &pricing);
        assert_eq!(rows.len(), 1);
        assert!((rows[0].gpu_cost_usd - 108.0).abs() < 0.01);

        let proxy_path = build_k8s_service_proxy_opencost_path(
            "opencost",
            "opencost",
            9003,
            "/allocation",
            "30d",
        )
        .unwrap();
        assert_eq!(
            proxy_path,
            "/api/v1/namespaces/opencost/services/http:opencost:9003/proxy/allocation?window=30d&aggregate=namespace&accumulate=true"
        );
        assert!(
            build_k8s_service_proxy_opencost_path("../bad", "opencost", 9003, "/allocation", "24h")
                .is_err()
        );

        let parsed = parse_k8s_proxy_opencost_response(
            &cid,
            "24h",
            br#"{"data":[{"ml":{"name":"ml","cpuCost":1.0,"ramCost":2.0,"gpuCost":5.0}}]}"#,
        )
        .unwrap();
        assert_eq!(parsed.len(), 1);
        assert!(!parsed[0].estimated);
        assert!((parsed[0].gpu_cost_usd - 5.0).abs() < 0.01);
    }

    #[test]
    fn parse_opencost_allocation_details_extracts_efficiency_shared_cost_and_waste() {
        let cid = ClusterId::from("finops-1");
        let payload = r#"{
            "data": [{
                "payments": {
                    "name": "payments",
                    "properties": { "namespace": "payments" },
                    "cpuCost": 100.0,
                    "ramCost": 80.0,
                    "sharedCost": 12.345,
                    "totalCost": 192.35,
                    "totalEfficiency": 0.45,
                    "cpuCoreRequestAverage": 4.0,
                    "cpuCoreUsageAverage": 1.0,
                    "ramByteRequestAverage": 1073741824.0,
                    "ramByteUsageAverage": 536870912.0
                },
                "edge": {
                    "name": "edge",
                    "cpuCost": 20.0,
                    "ramCost": 10.0,
                    "cpuCoreRequestAverage": 0.0,
                    "cpuCoreUsageAverage": 0.0
                }
            }]
        }"#;

        let rows = super::parse_opencost_allocation_details_json(&cid, "7d", payload).unwrap();
        assert_eq!(rows.len(), 2);
        let pay = &rows[0];
        assert_eq!(pay.summary.name, "payments");
        assert!((pay.shared_cost_usd - 12.35).abs() < 0.001);
        assert!((pay.cpu_efficiency.unwrap() - 0.25).abs() < 0.001);
        assert!((pay.ram_efficiency.unwrap() - 0.5).abs() < 0.001);
        // CPU waste: 100 * 0.75 = 75.0, RAM waste: 80 * 0.5 = 40.0 -> 115.0
        assert!((pay.estimated_waste_usd - 115.0).abs() < 0.01);
        assert!((pay.cpu_core_request_average.unwrap() - 4.0).abs() < 0.001);
        assert!((pay.cpu_core_usage_average.unwrap() - 1.0).abs() < 0.001);

        let edge = &rows[1];
        assert!(edge.cpu_efficiency.is_none());
        assert!(edge.ram_efficiency.is_none());
        assert!((edge.estimated_waste_usd - 0.0).abs() < 0.001);
    }
}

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

            out.push(OpenCostAllocation {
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
            });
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
        for pod in pods {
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
            let entry = by_ns.entry(ns).or_insert((0.0, 0.0, 0.0));
            entry.0 += cpu_cores;
            entry.1 += mem_gib;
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

fn window_to_hours(window: &str, month_hours: f64) -> f64 {
    let trimmed = window.trim().to_ascii_lowercase();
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
    if trimmed == "month" || trimmed == "30d" {
        return month_hours;
    }
    24.0
}

fn f64_field(v: &Value, key: &str) -> f64 {
    v.get(key).and_then(Value::as_f64).unwrap_or(0.0)
}

fn round_cents(val: f64) -> f64 {
    (val * 100.0).round() / 100.0
}

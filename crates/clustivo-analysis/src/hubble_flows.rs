//! Pure-Rust eBPF / Cilium Hubble Relay & L7 Flow Inspector (`F-23.3`).
//!
//! Parses `hubble observe --output json` NDJSON lines (both nested `{"flow": {...}}` and flat
//! `{...}` flow envelopes), aggregates per-edge L7 latencies (`p50`/`p95`/`p99`) and verdicts,
//! and maps summaries to [`TrafficEdgeMetric`] for Topology L7 edge overlays.

use std::collections::BTreeMap;

use clustivo_types::{
    HubbleFlowRecord, HubbleL7Protocol, HubbleServiceLatencySummary, HubbleVerdict,
    TrafficEdgeMetric, TrafficOverlaySource,
};
use serde_json::Value;

use crate::helpers::{json_at, json_str, json_u64, parse_rfc3339_epoch_ms};

/// Hard upper bound on parsed Hubble flow records retained in memory (`F-23.3`).
pub const MAX_HUBBLE_FLOWS: usize = 5_000;

/// Parses a single JSON line emitted by `hubble observe --output json` into a [`HubbleFlowRecord`].
///
/// Accepts both `{"flow": { ... }}` wrapper objects (standard `hubble observe --output json`)
/// and unwrapped flow objects `{ "verdict": ..., "source": ..., "destination": ... }`.
#[must_use]
pub fn parse_hubble_flow_json_line(line: &str) -> Option<HubbleFlowRecord> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let root: Value = serde_json::from_str(trimmed).ok()?;
    let flow = root.get("flow").filter(|v| v.is_object()).unwrap_or(&root);
    if !flow.is_object() {
        return None;
    }

    // Require at least one recognizable Hubble flow field so arbitrary JSON objects are rejected.
    if flow.get("verdict").is_none()
        && flow.get("source").is_none()
        && flow.get("destination").is_none()
        && flow.get("l7").is_none()
        && flow.get("l4").is_none()
    {
        return None;
    }

    let timestamp_epoch_ms = flow
        .get("time")
        .or_else(|| root.get("time"))
        .and_then(|v| {
            v.as_str()
                .and_then(parse_rfc3339_epoch_ms)
                .or_else(|| v.as_i64())
        })
        .unwrap_or(0);

    let verdict = parse_verdict(flow.get("verdict").and_then(Value::as_str));
    let drop_reason = flow
        .get("drop_reason_desc")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("DROP_REASON_UNKNOWN"))
        .map(str::to_owned)
        .or_else(|| {
            if verdict == HubbleVerdict::Dropped {
                flow.get("drop_reason")
                    .and_then(Value::as_u64)
                    .filter(|&code| code > 0)
                    .map(|code| format!("DROP_REASON_{code}"))
            } else {
                None
            }
        });

    let (source_namespace, source_pod, source_workload) =
        extract_endpoint(flow.get("source"), "external");
    let (dest_namespace, dest_pod, dest_workload) =
        extract_endpoint(flow.get("destination"), "external");

    let (l4_proto, dest_port) = extract_l4_info(flow.get("l4"));
    let (l7_proto, l7_summary, status_code, latency_ms, l7_is_error) =
        extract_l7_info(flow.get("l7"));

    let protocol = if l7_proto != HubbleL7Protocol::Unknown {
        l7_proto
    } else {
        l4_proto
    };

    let is_error = l7_is_error
        || matches!(verdict, HubbleVerdict::Dropped | HubbleVerdict::Error)
        || status_code.is_some_and(|c| match protocol {
            HubbleL7Protocol::Http => c >= 500,
            HubbleL7Protocol::Dns | HubbleL7Protocol::Grpc => c != 0,
            _ => false,
        });

    Some(HubbleFlowRecord {
        timestamp_epoch_ms,
        verdict,
        drop_reason,
        source_namespace,
        source_pod,
        source_workload,
        dest_namespace,
        dest_pod,
        dest_workload,
        dest_port,
        protocol,
        l7_summary,
        status_code,
        latency_ms,
        is_error,
    })
}

/// Parses newline-delimited Hubble JSON output, skipping malformed lines and capping retained
/// flows to the latest [`MAX_HUBBLE_FLOWS`] records.
#[must_use]
pub fn parse_hubble_flow_ndjson(raw: &str) -> Vec<HubbleFlowRecord> {
    let mut records: Vec<HubbleFlowRecord> = Vec::new();
    for line in raw.lines() {
        if let Some(rec) = parse_hubble_flow_json_line(line) {
            records.push(rec);
        }
    }
    if records.len() > MAX_HUBBLE_FLOWS {
        let drop_prefix = records.len() - MAX_HUBBLE_FLOWS;
        records.drain(..drop_prefix);
    }
    records
}

/// Aggregates parsed [`HubbleFlowRecord`]s by `(source_ns, source_workload, dest_ns,
/// dest_workload, protocol)` and computes sorted-quantile `p50`/`p95`/`p99` latencies.
#[must_use]
pub fn aggregate_hubble_l7_summaries(
    flows: &[HubbleFlowRecord],
) -> Vec<HubbleServiceLatencySummary> {
    type EdgeKey = (String, String, String, String, u8);

    struct Accum {
        protocol: HubbleL7Protocol,
        total_flows: u64,
        forwarded_flows: u64,
        dropped_flows: u64,
        audit_flows: u64,
        error_flows: u64,
        latencies_ms: Vec<f64>,
    }

    let mut groups: BTreeMap<EdgeKey, Accum> = BTreeMap::new();

    for flow in flows {
        let key: EdgeKey = (
            flow.source_namespace.clone(),
            flow.source_workload.clone(),
            flow.dest_namespace.clone(),
            flow.dest_workload.clone(),
            protocol_rank(flow.protocol),
        );
        let acc = groups.entry(key).or_insert_with(|| Accum {
            protocol: flow.protocol,
            total_flows: 0,
            forwarded_flows: 0,
            dropped_flows: 0,
            audit_flows: 0,
            error_flows: 0,
            latencies_ms: Vec::new(),
        });
        acc.total_flows = acc.total_flows.saturating_add(1);
        match flow.verdict {
            HubbleVerdict::Forwarded => acc.forwarded_flows = acc.forwarded_flows.saturating_add(1),
            HubbleVerdict::Dropped => acc.dropped_flows = acc.dropped_flows.saturating_add(1),
            HubbleVerdict::Audit => acc.audit_flows = acc.audit_flows.saturating_add(1),
            HubbleVerdict::Error | HubbleVerdict::Unknown => {}
        }
        if flow.is_error {
            acc.error_flows = acc.error_flows.saturating_add(1);
        }
        if let Some(lat) = flow.latency_ms
            && lat.is_finite()
            && lat >= 0.0
        {
            acc.latencies_ms.push(lat);
        }
    }

    let mut out: Vec<HubbleServiceLatencySummary> = groups
        .into_iter()
        .map(|((src_ns, src_wl, dst_ns, dst_wl, _), mut acc)| {
            acc.latencies_ms.sort_by(f64::total_cmp);
            let error_rate_percent = if acc.total_flows > 0 {
                ((acc.error_flows as f64 / acc.total_flows as f64) * 100.0).clamp(0.0, 100.0)
            } else {
                0.0
            };
            HubbleServiceLatencySummary {
                source_namespace: src_ns,
                source_workload: src_wl,
                dest_namespace: dst_ns,
                dest_workload: dst_wl,
                protocol: acc.protocol,
                total_flows: acc.total_flows,
                forwarded_flows: acc.forwarded_flows,
                dropped_flows: acc.dropped_flows,
                audit_flows: acc.audit_flows,
                error_rate_percent,
                p50_latency_ms: sorted_quantile(&acc.latencies_ms, 0.50),
                p95_latency_ms: sorted_quantile(&acc.latencies_ms, 0.95),
                p99_latency_ms: sorted_quantile(&acc.latencies_ms, 0.99),
            }
        })
        .collect();

    // Sort deterministically: highest flow volume first, then highest error rate, then lexical edge.
    out.sort_by(|a, b| {
        b.total_flows
            .cmp(&a.total_flows)
            .then_with(|| b.error_rate_percent.total_cmp(&a.error_rate_percent))
            .then_with(|| a.source_namespace.cmp(&b.source_namespace))
            .then_with(|| a.source_workload.cmp(&b.source_workload))
            .then_with(|| a.dest_namespace.cmp(&b.dest_namespace))
            .then_with(|| a.dest_workload.cmp(&b.dest_workload))
    });

    out
}

/// Computes the observed capture time window in seconds from flow timestamps.
///
/// Uses `(max_ts_ms - min_ts_ms).max(1000) as f64 / 1000.0` across all flows with a
/// positive `timestamp_epoch_ms`, defaulting to `1.0` second when timestamps are absent
/// or span less than 1 second.
#[must_use]
pub fn hubble_flow_window_secs(flows: &[HubbleFlowRecord]) -> f64 {
    let mut min_ts: Option<i64> = None;
    let mut max_ts: Option<i64> = None;
    for flow in flows {
        if flow.timestamp_epoch_ms > 0 {
            min_ts =
                Some(min_ts.map_or(flow.timestamp_epoch_ms, |m| m.min(flow.timestamp_epoch_ms)));
            max_ts =
                Some(max_ts.map_or(flow.timestamp_epoch_ms, |m| m.max(flow.timestamp_epoch_ms)));
        }
    }
    match (min_ts, max_ts) {
        (Some(lo), Some(hi)) => hi.saturating_sub(lo).max(1_000) as f64 / 1_000.0,
        _ => 1.0,
    }
}

/// Converts aggregated [`HubbleServiceLatencySummary`] rows into [`TrafficEdgeMetric`] overlays
/// using an explicit capture window duration in seconds (clamped to `>= 1.0`s).
#[must_use]
pub fn hubble_summaries_to_traffic_edges_with_window_secs(
    summaries: &[HubbleServiceLatencySummary],
    window_secs: f64,
) -> Vec<TrafficEdgeMetric> {
    let effective_window = if window_secs.is_finite() && window_secs > 1.0 {
        window_secs
    } else {
        1.0
    };
    summaries
        .iter()
        .map(|s| TrafficEdgeMetric {
            source_workload: s.source_workload.clone(),
            target_workload: s.dest_workload.clone(),
            source_namespace: (!s.source_namespace.is_empty()).then(|| s.source_namespace.clone()),
            target_namespace: (!s.dest_namespace.is_empty()).then(|| s.dest_namespace.clone()),
            requests_per_sec: s.total_flows as f64 / effective_window,
            error_rate_percent: s.error_rate_percent,
            p95_latency_ms: s.p95_latency_ms,
            protocol: protocol_label(s.protocol).to_owned(),
            source: TrafficOverlaySource::Hubble,
        })
        .collect()
}

/// Aggregates parsed [`HubbleFlowRecord`]s and converts them directly into windowed
/// [`TrafficEdgeMetric`] overlays using the batch's observed timestamp span.
#[must_use]
pub fn hubble_flows_to_traffic_edges(flows: &[HubbleFlowRecord]) -> Vec<TrafficEdgeMetric> {
    let summaries = aggregate_hubble_l7_summaries(flows);
    let window_secs = hubble_flow_window_secs(flows);
    hubble_summaries_to_traffic_edges_with_window_secs(&summaries, window_secs)
}

/// Converts aggregated [`HubbleServiceLatencySummary`] rows into [`TrafficEdgeMetric`] overlays
/// consumable directly by the Topology L7 traffic view (defaulting to a 1-second window when
/// no capture span is supplied; prefer [`hubble_summaries_to_traffic_edges_with_window_secs`]
/// or [`hubble_flows_to_traffic_edges`] when flow timestamps are available).
#[must_use]
pub fn hubble_summaries_to_traffic_edges(
    summaries: &[HubbleServiceLatencySummary],
) -> Vec<TrafficEdgeMetric> {
    hubble_summaries_to_traffic_edges_with_window_secs(summaries, 1.0)
}

fn parse_verdict(raw: Option<&str>) -> HubbleVerdict {
    match raw.map(str::trim).map(str::to_ascii_uppercase).as_deref() {
        Some("FORWARDED") => HubbleVerdict::Forwarded,
        Some("DROPPED") => HubbleVerdict::Dropped,
        Some("AUDIT" | "TRACED") => HubbleVerdict::Audit,
        Some("ERROR") => HubbleVerdict::Error,
        _ => HubbleVerdict::Unknown,
    }
}

fn extract_endpoint(ep: Option<&Value>, fallback_workload: &str) -> (String, String, String) {
    let Some(ep) = ep else {
        return (String::new(), String::new(), fallback_workload.to_owned());
    };
    let ns = ep
        .get("namespace")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let pod = ep
        .get("pod_name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();

    // Prefer explicit `workloads[0].name`, then `labels` (`k8s:app=...`), then pod name, then fallback.
    let workload = ep
        .get("workloads")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|w| w.get("name"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| extract_workload_from_hubble_labels(ep.get("labels")))
        .or_else(|| (!pod.is_empty()).then(|| pod.clone()))
        .unwrap_or_else(|| fallback_workload.to_owned());

    (ns, pod, workload)
}

fn extract_workload_from_hubble_labels(labels_val: Option<&Value>) -> Option<String> {
    let arr = labels_val?.as_array()?;
    for preferred_key in [
        "k8s:app.kubernetes.io/name=",
        "k8s:app=",
        "app.kubernetes.io/name=",
        "app=",
    ] {
        for item in arr {
            if let Some(s) = item.as_str()
                && let Some(val) = s.strip_prefix(preferred_key)
                && !val.is_empty()
            {
                return Some(val.to_owned());
            }
        }
    }
    None
}

fn extract_l4_info(l4: Option<&Value>) -> (HubbleL7Protocol, u16) {
    let Some(l4) = l4 else {
        return (HubbleL7Protocol::Unknown, 0);
    };
    if let Some(tcp) = l4.get("TCP").or_else(|| l4.get("tcp")) {
        let port = json_u64(tcp, &["destination_port"])
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(0);
        return (HubbleL7Protocol::Tcp, port);
    }
    if let Some(udp) = l4.get("UDP").or_else(|| l4.get("udp")) {
        let port = json_u64(udp, &["destination_port"])
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(0);
        return (HubbleL7Protocol::Udp, port);
    }
    (HubbleL7Protocol::Unknown, 0)
}

fn extract_l7_info(
    l7: Option<&Value>,
) -> (
    HubbleL7Protocol,
    Option<String>,
    Option<u32>,
    Option<f64>,
    bool,
) {
    let Some(l7) = l7 else {
        return (HubbleL7Protocol::Unknown, None, None, None, false);
    };

    let latency_ms = json_u64(l7, &["latency_ns"]).map(|ns| ns as f64 / 1_000_000.0);

    if let Some(http) = l7.get("http") {
        let method = http.get("method").and_then(Value::as_str).unwrap_or("HTTP");
        let url = http.get("url").and_then(Value::as_str).unwrap_or("/");
        let code = json_u64(http, &["code"]).and_then(|c| u32::try_from(c).ok());
        let summary = match code {
            Some(c) => format!("{method} {url} -> {c}"),
            None => format!("{method} {url}"),
        };
        let is_err = code.is_some_and(|c| c >= 500);
        return (
            HubbleL7Protocol::Http,
            Some(summary),
            code,
            latency_ms,
            is_err,
        );
    }

    if let Some(dns) = l7.get("dns") {
        let query = dns.get("query").and_then(Value::as_str).unwrap_or("");
        let qtype = json_at(dns, &["qtypes"])
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(Value::as_str)
            .unwrap_or("A");
        let rcode = json_u64(dns, &["rcode"]).and_then(|c| u32::try_from(c).ok());
        let rcode_name = match rcode {
            Some(0) => "NOERROR",
            Some(2) => "SERVFAIL",
            Some(3) => "NXDOMAIN",
            Some(5) => "REFUSED",
            Some(_) => "ERROR",
            None => "QUERY",
        };
        let summary = format!("{qtype} {query} -> {rcode_name}");
        let is_err = rcode.is_some_and(|c| c != 0);
        return (
            HubbleL7Protocol::Dns,
            Some(summary),
            rcode,
            latency_ms,
            is_err,
        );
    }

    if let Some(grpc) = l7.get("grpc") {
        let service = json_str(grpc, &["service"]).unwrap_or("");
        let method = json_str(grpc, &["method"]).unwrap_or("");
        let code = json_u64(grpc, &["code"]).and_then(|c| u32::try_from(c).ok());
        let summary = match code {
            Some(c) => format!("gRPC {service}/{method} -> {c}"),
            None => format!("gRPC {service}/{method}"),
        };
        let is_err = code.is_some_and(|c| c != 0);
        return (
            HubbleL7Protocol::Grpc,
            Some(summary),
            code,
            latency_ms,
            is_err,
        );
    }

    (HubbleL7Protocol::Unknown, None, None, latency_ms, false)
}

fn sorted_quantile(sorted: &[f64], q: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let idx = ((sorted.len() - 1) as f64 * q).round() as usize;
    sorted.get(idx.min(sorted.len() - 1)).copied()
}

fn protocol_rank(p: HubbleL7Protocol) -> u8 {
    match p {
        HubbleL7Protocol::Http => 0,
        HubbleL7Protocol::Grpc => 1,
        HubbleL7Protocol::Dns => 2,
        HubbleL7Protocol::Tcp => 3,
        HubbleL7Protocol::Udp => 4,
        HubbleL7Protocol::Unknown => 5,
    }
}

fn protocol_label(p: HubbleL7Protocol) -> &'static str {
    match p {
        HubbleL7Protocol::Http => "HTTP",
        HubbleL7Protocol::Grpc => "gRPC",
        HubbleL7Protocol::Dns => "DNS",
        HubbleL7Protocol::Tcp => "TCP",
        HubbleL7Protocol::Udp => "UDP",
        HubbleL7Protocol::Unknown => "L4",
    }
}

/// Directional, protocol, and drop-reason breakdown of Hubble flows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HubbleFlowBreakdown {
    pub total_flows: usize,
    pub east_west_count: usize,
    pub cross_namespace_count: usize,
    pub external_egress_count: usize,
    pub tls_or_https_count: usize,
    pub dropped_count: usize,
    pub drop_reasons: BTreeMap<String, usize>,
    pub protocols: BTreeMap<String, usize>,
}

/// Computes east-west vs cross-namespace vs external breakdown, protocol counts, TLS/443 hints,
/// and drop-reason counts from parsed [`HubbleFlowRecord`]s.
#[must_use]
pub fn analyze_hubble_flow_breakdown(flows: &[HubbleFlowRecord]) -> HubbleFlowBreakdown {
    let mut b = HubbleFlowBreakdown {
        total_flows: flows.len(),
        ..HubbleFlowBreakdown::default()
    };
    for f in flows {
        if f.dest_namespace.is_empty()
            || f.dest_namespace == "world"
            || f.dest_workload.eq_ignore_ascii_case("world")
        {
            b.external_egress_count += 1;
        } else if f.source_namespace == f.dest_namespace {
            b.east_west_count += 1;
        } else {
            b.cross_namespace_count += 1;
        }
        if f.dest_port == 443
            || f.l7_summary
                .as_deref()
                .is_some_and(|s| s.to_ascii_lowercase().contains("tls"))
        {
            b.tls_or_https_count += 1;
        }
        *b.protocols
            .entry(protocol_label(f.protocol).to_owned())
            .or_insert(0) += 1;
        if f.verdict == HubbleVerdict::Dropped {
            b.dropped_count += 1;
            let reason = f
                .drop_reason
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("UNKNOWN_DROP");
            *b.drop_reasons.entry(reason.to_owned()).or_insert(0) += 1;
        }
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hubble_flow_breakdown_splits_directions_tls_and_drops() {
        let mk =
            |src_ns: &str, dst_ns: &str, port: u16, verdict: HubbleVerdict, drop: Option<&str>| {
                HubbleFlowRecord {
                    timestamp_epoch_ms: 1_000,
                    verdict,
                    drop_reason: drop.map(str::to_owned),
                    source_namespace: src_ns.to_owned(),
                    source_pod: "src".to_owned(),
                    source_workload: "src".to_owned(),
                    dest_namespace: dst_ns.to_owned(),
                    dest_pod: "dst".to_owned(),
                    dest_workload: if dst_ns.is_empty() { "world" } else { "dst" }.to_owned(),
                    dest_port: port,
                    protocol: HubbleL7Protocol::Http,
                    l7_summary: None,
                    status_code: None,
                    latency_ms: None,
                    is_error: verdict == HubbleVerdict::Dropped,
                }
            };
        let flows = vec![
            mk("app", "app", 8080, HubbleVerdict::Forwarded, None),
            mk(
                "app",
                "db",
                5432,
                HubbleVerdict::Dropped,
                Some("POLICY_DENIED"),
            ),
            mk("app", "", 443, HubbleVerdict::Forwarded, None),
        ];
        let b = analyze_hubble_flow_breakdown(&flows);
        assert_eq!(b.east_west_count, 1);
        assert_eq!(b.cross_namespace_count, 1);
        assert_eq!(b.external_egress_count, 1);
        assert_eq!(b.tls_or_https_count, 1);
        assert_eq!(b.dropped_count, 1);
        assert_eq!(b.drop_reasons.get("POLICY_DENIED"), Some(&1));
    }
}

//! Pure-Rust, zero-I/O OpenTelemetry Trace Waterfall, Protobuf/JSON OTLP Decoder,
//! Critical-Path, Error-Rate, and Latency-Percentile Analyzer (`:traces`).
//!
//! Operates strictly in memory (zero `tokio`, zero sockets, zero filesystem I/O).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use clustivo_types::{
    OtlpReceiverStatus, ServiceTraceStats, TraceAnalyticsReport, TraceSpan, TraceSpanEvent,
    TraceSpanKind, TraceSpanStatus, TraceSummary, TraceWaterfallRow,
};
use serde_json::Value;

const MAX_PROTOBUF_DEPTH: usize = 16;
const MAX_DECODED_SPANS_PER_PAYLOAD: usize = 20_000;

/// Filter criteria for the `:traces` view trace list.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TraceFilterOptions<'a> {
    pub search: &'a str,
    pub service: Option<&'a str>,
    pub errors_only: bool,
    pub min_duration_ms: Option<f64>,
}

// ============================================================================
// OTLP/HTTP JSON Decoder (`POST /v1/traces` — application/json)
// ============================================================================

/// Decodes an OTLP/HTTP JSON `ExportTraceServiceRequest` payload (`resourceSpans[]`) into
/// normalized [`TraceSpan`] entries.
pub fn parse_otlp_trace_json(bytes: &[u8]) -> Result<Vec<TraceSpan>, String> {
    let root: Value =
        serde_json::from_slice(bytes).map_err(|e| format!("invalid OTLP trace JSON: {e}"))?;
    let mut out = Vec::new();

    let Some(resource_spans) = root.get("resourceSpans").and_then(Value::as_array) else {
        // Empty valid ExportTraceServiceRequest `{}` produces 0 spans cleanly.
        if root.is_object() {
            return Ok(out);
        }
        return Err("OTLP trace JSON root must be an object".to_owned());
    };

    for rs in resource_spans {
        let resource_attrs = rs
            .get("resource")
            .and_then(|r| r.get("attributes"))
            .map(parse_json_kv_list)
            .unwrap_or_default();

        let Some(scope_spans) = rs
            .get("scopeSpans")
            .or_else(|| rs.get("instrumentationLibrarySpans"))
            .and_then(Value::as_array)
        else {
            continue;
        };

        for ss in scope_spans {
            let Some(spans) = ss.get("spans").and_then(Value::as_array) else {
                continue;
            };
            for raw_span in spans {
                if out.len() >= MAX_DECODED_SPANS_PER_PAYLOAD {
                    return Ok(out);
                }
                if let Some(span) = parse_json_span(raw_span, &resource_attrs) {
                    out.push(span);
                }
            }
        }
    }

    Ok(out)
}

fn parse_json_span(raw: &Value, resource_attrs: &BTreeMap<String, String>) -> Option<TraceSpan> {
    let trace_id = normalize_hex_id(raw.get("traceId")?.as_str()?, 32)?;
    let span_id = normalize_hex_id(raw.get("spanId")?.as_str()?, 16)?;
    let parent_span_id = raw
        .get("parentSpanId")
        .and_then(Value::as_str)
        .and_then(|s| normalize_hex_id(s, 16))
        .filter(|id| id.bytes().any(|b| b != b'0'));

    let operation_name = raw
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("unnamed-span")
        .to_owned();

    let start_time_ns = parse_json_u64(raw.get("startTimeUnixNano")).unwrap_or(0);
    let end_time_ns = parse_json_u64(raw.get("endTimeUnixNano")).unwrap_or(start_time_ns);
    let end_time_ns = end_time_ns.max(start_time_ns);
    let duration_ms = (end_time_ns.saturating_sub(start_time_ns)) as f64 / 1_000_000.0;

    let kind = parse_json_span_kind(raw.get("kind"));
    let (status, status_message) = parse_json_status(raw.get("status"));
    let attributes = raw
        .get("attributes")
        .map(parse_json_kv_list)
        .unwrap_or_default();

    let events = raw
        .get("events")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|ev| TraceSpanEvent {
                    name: ev
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("event")
                        .to_owned(),
                    timestamp_ns: parse_json_u64(ev.get("timeUnixNano")).unwrap_or(start_time_ns),
                    attributes: ev
                        .get("attributes")
                        .map(parse_json_kv_list)
                        .unwrap_or_default(),
                })
                .collect()
        })
        .unwrap_or_default();

    Some(finalize_span(
        trace_id,
        span_id,
        parent_span_id,
        operation_name,
        kind,
        start_time_ns,
        end_time_ns,
        duration_ms,
        status,
        status_message,
        attributes,
        resource_attrs.clone(),
        events,
    ))
}

#[allow(clippy::too_many_arguments)]
fn finalize_span(
    trace_id: String,
    span_id: String,
    parent_span_id: Option<String>,
    operation_name: String,
    kind: TraceSpanKind,
    start_time_ns: u64,
    end_time_ns: u64,
    duration_ms: f64,
    status: TraceSpanStatus,
    status_message: Option<String>,
    attributes: BTreeMap<String, String>,
    resource_attributes: BTreeMap<String, String>,
    events: Vec<TraceSpanEvent>,
) -> TraceSpan {
    let service_name = resource_attributes
        .get("service.name")
        .or_else(|| attributes.get("service.name"))
        .cloned()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "unknown-service".to_owned());

    let k8s_namespace = resource_attributes
        .get("k8s.namespace.name")
        .or_else(|| attributes.get("k8s.namespace.name"))
        .cloned()
        .filter(|s| !s.trim().is_empty());

    let k8s_pod_name = resource_attributes
        .get("k8s.pod.name")
        .or_else(|| attributes.get("k8s.pod.name"))
        .cloned()
        .filter(|s| !s.trim().is_empty());

    let k8s_service_name = attributes
        .get("k8s.service.name")
        .or_else(|| resource_attributes.get("k8s.service.name"))
        .or_else(|| attributes.get("peer.service"))
        .cloned()
        .filter(|s| !s.trim().is_empty());

    TraceSpan {
        trace_id,
        span_id,
        parent_span_id,
        service_name,
        operation_name,
        kind,
        start_time_ns,
        end_time_ns,
        duration_ms,
        status,
        status_message,
        attributes,
        resource_attributes,
        events,
        k8s_namespace,
        k8s_pod_name,
        k8s_service_name,
    }
}

fn parse_json_u64(val: Option<&Value>) -> Option<u64> {
    let v = val?;
    v.as_u64()
        .or_else(|| v.as_i64().and_then(|n| u64::try_from(n).ok()))
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
}

fn parse_json_span_kind(val: Option<&Value>) -> TraceSpanKind {
    let Some(v) = val else {
        return TraceSpanKind::Unspecified;
    };
    if let Some(n) = v.as_u64() {
        return span_kind_from_u64(n);
    }
    match v.as_str().unwrap_or("") {
        "SPAN_KIND_INTERNAL" | "INTERNAL" => TraceSpanKind::Internal,
        "SPAN_KIND_SERVER" | "SERVER" => TraceSpanKind::Server,
        "SPAN_KIND_CLIENT" | "CLIENT" => TraceSpanKind::Client,
        "SPAN_KIND_PRODUCER" | "PRODUCER" => TraceSpanKind::Producer,
        "SPAN_KIND_CONSUMER" | "CONSUMER" => TraceSpanKind::Consumer,
        _ => TraceSpanKind::Unspecified,
    }
}

fn span_kind_from_u64(n: u64) -> TraceSpanKind {
    match n {
        1 => TraceSpanKind::Internal,
        2 => TraceSpanKind::Server,
        3 => TraceSpanKind::Client,
        4 => TraceSpanKind::Producer,
        5 => TraceSpanKind::Consumer,
        _ => TraceSpanKind::Unspecified,
    }
}

fn parse_json_status(val: Option<&Value>) -> (TraceSpanStatus, Option<String>) {
    let Some(obj) = val.and_then(Value::as_object) else {
        return (TraceSpanStatus::Unset, None);
    };
    let code = match obj.get("code") {
        Some(Value::Number(n)) => match n.as_u64() {
            Some(1) => TraceSpanStatus::Ok,
            Some(2) => TraceSpanStatus::Error,
            _ => TraceSpanStatus::Unset,
        },
        Some(Value::String(s)) => match s.as_str() {
            "STATUS_CODE_OK" | "OK" | "1" => TraceSpanStatus::Ok,
            "STATUS_CODE_ERROR" | "ERROR" | "2" => TraceSpanStatus::Error,
            _ => TraceSpanStatus::Unset,
        },
        _ => TraceSpanStatus::Unset,
    };
    let message = obj
        .get("message")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    (code, message)
}

fn parse_json_kv_list(val: &Value) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Some(arr) = val.as_array() else {
        return map;
    };
    for item in arr {
        let Some(key) = item.get("key").and_then(Value::as_str) else {
            continue;
        };
        if let Some(av) = item.get("value") {
            map.insert(key.to_owned(), format_json_any_value(av));
        }
    }
    map
}

fn format_json_any_value(val: &Value) -> String {
    let Some(obj) = val.as_object() else {
        return match val {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
    };
    if let Some(s) = obj.get("stringValue").and_then(Value::as_str) {
        return s.to_owned();
    }
    if let Some(b) = obj.get("boolValue").and_then(Value::as_bool) {
        return b.to_string();
    }
    if let Some(i) = obj.get("intValue") {
        return match i {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
    }
    if let Some(d) = obj.get("doubleValue") {
        return d.to_string();
    }
    if let Some(arr) = obj
        .get("arrayValue")
        .and_then(|a| a.get("values"))
        .and_then(Value::as_array)
    {
        let parts: Vec<String> = arr.iter().map(format_json_any_value).collect();
        return format!("[{}]", parts.join(", "));
    }
    if let Some(kv) = obj.get("kvlistValue").and_then(|k| k.get("values")) {
        let m = parse_json_kv_list(kv);
        let parts: Vec<String> = m.into_iter().map(|(k, v)| format!("{k}={v}")).collect();
        return format!("{{{}}}", parts.join(", "));
    }
    if let Some(b) = obj.get("bytesValue").and_then(Value::as_str) {
        return b.to_owned();
    }
    val.to_string()
}

fn normalize_hex_id(raw: &str, expected_hex_len: usize) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Accept hex directly (standard OTLP JSON)
    if trimmed.len() <= expected_hex_len && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(trimmed.to_ascii_lowercase());
    }
    // Fallback: some encoders emit base64-encoded 16/8-byte IDs
    if let Some(decoded) = crate::helpers::decode_base64(trimmed)
        && !decoded.is_empty()
        && decoded.len() * 2 <= expected_hex_len
    {
        return Some(bytes_to_lower_hex(&decoded));
    }
    None
}

fn bytes_to_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

// ============================================================================
// Pure-Rust OTLP Protobuf Wire Decoder (`ExportTraceServiceRequest`)
// ============================================================================

/// Decodes a binary protobuf `opentelemetry.proto.collector.trace.v1.ExportTraceServiceRequest`
/// message (used by OTLP gRPC `TraceService/Export` and OTLP/HTTP `application/x-protobuf`).
pub fn decode_otlp_trace_protobuf(bytes: &[u8]) -> Result<Vec<TraceSpan>, String> {
    let mut out = Vec::new();
    let mut cursor = ProtoCursor::new(bytes);

    while !cursor.is_eof() {
        let (field_num, wire_type) = cursor.read_tag()?;
        match (field_num, wire_type) {
            (1, 2) => {
                // repeated ResourceSpans resource_spans = 1
                let slice = cursor.read_bytes()?;
                decode_resource_spans(slice, &mut out, 1)?;
                if out.len() >= MAX_DECODED_SPANS_PER_PAYLOAD {
                    return Ok(out);
                }
            }
            _ => cursor.skip_field(wire_type, 1)?,
        }
    }

    Ok(out)
}

fn decode_resource_spans(
    bytes: &[u8],
    out: &mut Vec<TraceSpan>,
    depth: usize,
) -> Result<(), String> {
    if depth > MAX_PROTOBUF_DEPTH {
        return Err("OTLP protobuf nesting depth exceeded".to_owned());
    }
    let mut cursor = ProtoCursor::new(bytes);
    let mut resource_attrs = BTreeMap::new();
    let mut scope_span_blobs: Vec<&[u8]> = Vec::new();

    while !cursor.is_eof() {
        let (field_num, wire_type) = cursor.read_tag()?;
        match (field_num, wire_type) {
            (1, 2) => {
                // Resource resource = 1
                let res_bytes = cursor.read_bytes()?;
                decode_resource(res_bytes, &mut resource_attrs, depth + 1)?;
            }
            (2, 2) => {
                // repeated ScopeSpans scope_spans = 2
                scope_span_blobs.push(cursor.read_bytes()?);
            }
            _ => cursor.skip_field(wire_type, depth + 1)?,
        }
    }

    for blob in scope_span_blobs {
        decode_scope_spans(blob, &resource_attrs, out, depth + 1)?;
        if out.len() >= MAX_DECODED_SPANS_PER_PAYLOAD {
            break;
        }
    }
    Ok(())
}

fn decode_resource(
    bytes: &[u8],
    attrs: &mut BTreeMap<String, String>,
    depth: usize,
) -> Result<(), String> {
    if depth > MAX_PROTOBUF_DEPTH {
        return Err("OTLP protobuf nesting depth exceeded".to_owned());
    }
    let mut cursor = ProtoCursor::new(bytes);
    while !cursor.is_eof() {
        let (field_num, wire_type) = cursor.read_tag()?;
        match (field_num, wire_type) {
            (1, 2) => {
                let kv_bytes = cursor.read_bytes()?;
                if let Some((k, v)) = decode_key_value(kv_bytes, depth + 1)? {
                    attrs.insert(k, v);
                }
            }
            _ => cursor.skip_field(wire_type, depth + 1)?,
        }
    }
    Ok(())
}

fn decode_scope_spans(
    bytes: &[u8],
    resource_attrs: &BTreeMap<String, String>,
    out: &mut Vec<TraceSpan>,
    depth: usize,
) -> Result<(), String> {
    if depth > MAX_PROTOBUF_DEPTH {
        return Err("OTLP protobuf nesting depth exceeded".to_owned());
    }
    let mut cursor = ProtoCursor::new(bytes);
    while !cursor.is_eof() {
        let (field_num, wire_type) = cursor.read_tag()?;
        match (field_num, wire_type) {
            (2, 2) => {
                let span_bytes = cursor.read_bytes()?;
                if let Some(span) = decode_span(span_bytes, resource_attrs, depth + 1)? {
                    out.push(span);
                    if out.len() >= MAX_DECODED_SPANS_PER_PAYLOAD {
                        return Ok(());
                    }
                }
            }
            _ => cursor.skip_field(wire_type, depth + 1)?,
        }
    }
    Ok(())
}

fn decode_span(
    bytes: &[u8],
    resource_attrs: &BTreeMap<String, String>,
    depth: usize,
) -> Result<Option<TraceSpan>, String> {
    if depth > MAX_PROTOBUF_DEPTH {
        return Err("OTLP protobuf nesting depth exceeded".to_owned());
    }
    let mut cursor = ProtoCursor::new(bytes);
    let mut trace_id: Option<String> = None;
    let mut span_id: Option<String> = None;
    let mut parent_span_id: Option<String> = None;
    let mut name = String::new();
    let mut kind = TraceSpanKind::Unspecified;
    let mut start_time_ns: u64 = 0;
    let mut end_time_ns: u64 = 0;
    let mut attributes = BTreeMap::new();
    let mut events = Vec::new();
    let mut status = TraceSpanStatus::Unset;
    let mut status_message: Option<String> = None;

    while !cursor.is_eof() {
        let (field_num, wire_type) = cursor.read_tag()?;
        match (field_num, wire_type) {
            (1, 2) => {
                let raw = cursor.read_bytes()?;
                if !raw.is_empty() {
                    trace_id = Some(bytes_to_lower_hex(raw));
                }
            }
            (2, 2) => {
                let raw = cursor.read_bytes()?;
                if !raw.is_empty() {
                    span_id = Some(bytes_to_lower_hex(raw));
                }
            }
            (4, 2) => {
                let raw = cursor.read_bytes()?;
                if !raw.is_empty() && raw.iter().any(|&b| b != 0) {
                    parent_span_id = Some(bytes_to_lower_hex(raw));
                }
            }
            (5, 2) => {
                name = String::from_utf8_lossy(cursor.read_bytes()?).into_owned();
            }
            (6, 0) => {
                kind = span_kind_from_u64(cursor.read_varint()?);
            }
            (7, 1) => {
                start_time_ns = cursor.read_fixed64()?;
            }
            (8, 1) => {
                end_time_ns = cursor.read_fixed64()?;
            }
            (9, 2) => {
                let kv_bytes = cursor.read_bytes()?;
                if let Some((k, v)) = decode_key_value(kv_bytes, depth + 1)? {
                    attributes.insert(k, v);
                }
            }
            (11, 2) => {
                let ev_bytes = cursor.read_bytes()?;
                events.push(decode_event(ev_bytes, depth + 1)?);
            }
            (15, 2) => {
                let st_bytes = cursor.read_bytes()?;
                let (st, msg) = decode_status(st_bytes, depth + 1)?;
                status = st;
                status_message = msg;
            }
            _ => cursor.skip_field(wire_type, depth + 1)?,
        }
    }

    let Some(tid) = trace_id else {
        return Ok(None);
    };
    let Some(sid) = span_id else {
        return Ok(None);
    };
    if name.is_empty() {
        name = "unnamed-span".to_owned();
    }
    let end_time_ns = end_time_ns.max(start_time_ns);
    let duration_ms = (end_time_ns.saturating_sub(start_time_ns)) as f64 / 1_000_000.0;

    Ok(Some(finalize_span(
        tid,
        sid,
        parent_span_id,
        name,
        kind,
        start_time_ns,
        end_time_ns,
        duration_ms,
        status,
        status_message,
        attributes,
        resource_attrs.clone(),
        events,
    )))
}

fn decode_event(bytes: &[u8], depth: usize) -> Result<TraceSpanEvent, String> {
    if depth > MAX_PROTOBUF_DEPTH {
        return Err("OTLP protobuf nesting depth exceeded".to_owned());
    }
    let mut cursor = ProtoCursor::new(bytes);
    let mut timestamp_ns = 0_u64;
    let mut name = String::new();
    let mut attributes = BTreeMap::new();

    while !cursor.is_eof() {
        let (field_num, wire_type) = cursor.read_tag()?;
        match (field_num, wire_type) {
            (1, 1) => timestamp_ns = cursor.read_fixed64()?,
            (2, 2) => name = String::from_utf8_lossy(cursor.read_bytes()?).into_owned(),
            (3, 2) => {
                let kv_bytes = cursor.read_bytes()?;
                if let Some((k, v)) = decode_key_value(kv_bytes, depth + 1)? {
                    attributes.insert(k, v);
                }
            }
            _ => cursor.skip_field(wire_type, depth + 1)?,
        }
    }

    if name.is_empty() {
        name = "event".to_owned();
    }
    Ok(TraceSpanEvent {
        name,
        timestamp_ns,
        attributes,
    })
}

fn decode_status(bytes: &[u8], depth: usize) -> Result<(TraceSpanStatus, Option<String>), String> {
    if depth > MAX_PROTOBUF_DEPTH {
        return Err("OTLP protobuf nesting depth exceeded".to_owned());
    }
    let mut cursor = ProtoCursor::new(bytes);
    let mut status = TraceSpanStatus::Unset;
    let mut message = None;

    while !cursor.is_eof() {
        let (field_num, wire_type) = cursor.read_tag()?;
        match (field_num, wire_type) {
            (2, 2) => {
                let m = String::from_utf8_lossy(cursor.read_bytes()?).into_owned();
                if !m.is_empty() {
                    message = Some(m);
                }
            }
            (3, 0) => {
                status = match cursor.read_varint()? {
                    1 => TraceSpanStatus::Ok,
                    2 => TraceSpanStatus::Error,
                    _ => TraceSpanStatus::Unset,
                };
            }
            _ => cursor.skip_field(wire_type, depth + 1)?,
        }
    }
    Ok((status, message))
}

fn decode_key_value(bytes: &[u8], depth: usize) -> Result<Option<(String, String)>, String> {
    if depth > MAX_PROTOBUF_DEPTH {
        return Err("OTLP protobuf nesting depth exceeded".to_owned());
    }
    let mut cursor = ProtoCursor::new(bytes);
    let mut key: Option<String> = None;
    let mut val = String::new();

    while !cursor.is_eof() {
        let (field_num, wire_type) = cursor.read_tag()?;
        match (field_num, wire_type) {
            (1, 2) => {
                key = Some(String::from_utf8_lossy(cursor.read_bytes()?).into_owned());
            }
            (2, 2) => {
                let av = cursor.read_bytes()?;
                val = decode_any_value(av, depth + 1)?;
            }
            _ => cursor.skip_field(wire_type, depth + 1)?,
        }
    }
    Ok(key.map(|k| (k, val)))
}

fn decode_any_value(bytes: &[u8], depth: usize) -> Result<String, String> {
    if depth > MAX_PROTOBUF_DEPTH {
        return Err("OTLP protobuf nesting depth exceeded".to_owned());
    }
    let mut cursor = ProtoCursor::new(bytes);
    while !cursor.is_eof() {
        let (field_num, wire_type) = cursor.read_tag()?;
        match (field_num, wire_type) {
            (1, 2) => return Ok(String::from_utf8_lossy(cursor.read_bytes()?).into_owned()),
            (2, 0) => return Ok((cursor.read_varint()? != 0).to_string()),
            (3, 0) => return Ok((cursor.read_varint()? as i64).to_string()),
            (4, 1) => return Ok(f64::from_bits(cursor.read_fixed64()?).to_string()),
            (5, 2) => {
                let arr_bytes = cursor.read_bytes()?;
                let mut ac = ProtoCursor::new(arr_bytes);
                let mut parts = Vec::new();
                while !ac.is_eof() {
                    let (f, wt) = ac.read_tag()?;
                    if f == 1 && wt == 2 {
                        parts.push(decode_any_value(ac.read_bytes()?, depth + 1)?);
                    } else {
                        ac.skip_field(wt, depth + 1)?;
                    }
                }
                return Ok(format!("[{}]", parts.join(", ")));
            }
            (6, 2) => {
                let kv_list_bytes = cursor.read_bytes()?;
                let mut kc = ProtoCursor::new(kv_list_bytes);
                let mut parts = Vec::new();
                while !kc.is_eof() {
                    let (f, wt) = kc.read_tag()?;
                    if f == 1 && wt == 2 {
                        if let Some((k, v)) = decode_key_value(kc.read_bytes()?, depth + 1)? {
                            parts.push(format!("{k}={v}"));
                        }
                    } else {
                        kc.skip_field(wt, depth + 1)?;
                    }
                }
                return Ok(format!("{{{}}}", parts.join(", ")));
            }
            (7, 2) => return Ok(bytes_to_lower_hex(cursor.read_bytes()?)),
            _ => cursor.skip_field(wire_type, depth + 1)?,
        }
    }
    Ok(String::new())
}

struct ProtoCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ProtoCursor<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    const fn is_eof(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn read_varint(&mut self) -> Result<u64, String> {
        let mut out = 0_u64;
        let mut shift = 0_u32;
        for _ in 0..10 {
            if self.pos >= self.buf.len() {
                return Err("truncated protobuf varint".to_owned());
            }
            let b = self.buf[self.pos];
            self.pos += 1;
            out |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Ok(out);
            }
            shift += 7;
        }
        Err("protobuf varint overflow (>10 bytes)".to_owned())
    }

    fn read_tag(&mut self) -> Result<(u32, u8), String> {
        let tag = self.read_varint()?;
        let field_num = u32::try_from(tag >> 3).map_err(|_| "invalid protobuf field number")?;
        let wire_type = (tag & 0x07) as u8;
        if field_num == 0 {
            return Err("invalid protobuf field number 0".to_owned());
        }
        Ok((field_num, wire_type))
    }

    fn read_fixed64(&mut self) -> Result<u64, String> {
        let end = self
            .pos
            .checked_add(8)
            .ok_or_else(|| "protobuf fixed64 offset overflow".to_owned())?;
        if end > self.buf.len() {
            return Err("truncated protobuf fixed64".to_owned());
        }
        let mut arr = [0_u8; 8];
        arr.copy_from_slice(&self.buf[self.pos..end]);
        self.pos = end;
        Ok(u64::from_le_bytes(arr))
    }

    fn read_fixed32(&mut self) -> Result<u32, String> {
        let end = self
            .pos
            .checked_add(4)
            .ok_or_else(|| "protobuf fixed32 offset overflow".to_owned())?;
        if end > self.buf.len() {
            return Err("truncated protobuf fixed32".to_owned());
        }
        let mut arr = [0_u8; 4];
        arr.copy_from_slice(&self.buf[self.pos..end]);
        self.pos = end;
        Ok(u32::from_le_bytes(arr))
    }

    fn read_bytes(&mut self) -> Result<&'a [u8], String> {
        let len = usize::try_from(self.read_varint()?)
            .map_err(|_| "protobuf length exceeds platform usize".to_owned())?;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "protobuf bytes offset overflow".to_owned())?;
        if end > self.buf.len() {
            return Err("truncated protobuf length-delimited field".to_owned());
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn skip_field(&mut self, wire_type: u8, depth: usize) -> Result<(), String> {
        if depth > MAX_PROTOBUF_DEPTH {
            return Err("protobuf skip nesting depth exceeded".to_owned());
        }
        match wire_type {
            0 => {
                let _ = self.read_varint()?;
                Ok(())
            }
            1 => {
                let _ = self.read_fixed64()?;
                Ok(())
            }
            2 => {
                let _ = self.read_bytes()?;
                Ok(())
            }
            5 => {
                let _ = self.read_fixed32()?;
                Ok(())
            }
            other => Err(format!("unsupported protobuf wire type {other}")),
        }
    }
}

// ============================================================================
// Waterfall Tree Builder, Critical Path, Percentiles & Error-Rate Analytics
// ============================================================================

/// Builds a complete [`TraceAnalyticsReport`] from a flat slice of [`TraceSpan`]s.
///
/// Groups spans by `trace_id`, constructs cycle-safe parent→child waterfall trees, computes
/// proportional bar offsets/widths, self durations, critical paths, per-service error rates,
/// and p50/p95/p99 latencies.
#[must_use]
pub fn build_trace_analytics_report(
    spans: &[TraceSpan],
    receiver: OtlpReceiverStatus,
) -> TraceAnalyticsReport {
    let mut by_trace: BTreeMap<&str, Vec<&TraceSpan>> = BTreeMap::new();
    let mut by_service: BTreeMap<String, Vec<(f64, bool)>> = BTreeMap::new();
    let mut all_services: BTreeSet<String> = BTreeSet::new();

    for span in spans {
        by_trace
            .entry(span.trace_id.as_str())
            .or_default()
            .push(span);
        let is_err = span.status == TraceSpanStatus::Error;
        by_service
            .entry(span.service_name.clone())
            .or_default()
            .push((span.duration_ms.max(0.0), is_err));
        all_services.insert(span.service_name.clone());
    }

    let mut traces: Vec<TraceSummary> = by_trace
        .into_iter()
        .map(|(trace_id, trace_spans)| build_single_trace_summary(trace_id, &trace_spans))
        .collect();

    // Sort newest trace first, deterministic tie-breaker by trace_id.
    traces.sort_by(|a, b| {
        b.start_time_ns
            .cmp(&a.start_time_ns)
            .then_with(|| a.trace_id.cmp(&b.trace_id))
    });

    let mut trace_durations: Vec<f64> = traces.iter().map(|t| t.duration_ms.max(0.0)).collect();
    trace_durations.sort_by(f64::total_cmp);

    let total_traces = traces.len();
    let total_spans = spans.len();
    let error_traces = traces.iter().filter(|t| t.has_errors).count();
    let overall_error_rate_pct = if total_traces == 0 {
        0.0
    } else {
        (error_traces as f64 / total_traces as f64) * 100.0
    };

    let mut service_stats: Vec<ServiceTraceStats> = by_service
        .into_iter()
        .map(|(service_name, samples)| {
            let span_count = samples.len();
            let error_count = samples.iter().filter(|(_, err)| *err).count();
            let error_rate_pct = if span_count == 0 {
                0.0
            } else {
                (error_count as f64 / span_count as f64) * 100.0
            };
            let mut durs: Vec<f64> = samples.into_iter().map(|(d, _)| d).collect();
            durs.sort_by(f64::total_cmp);
            let sum: f64 = durs.iter().sum();
            let avg_ms = if durs.is_empty() {
                0.0
            } else {
                sum / durs.len() as f64
            };
            ServiceTraceStats {
                service_name,
                span_count,
                error_count,
                error_rate_pct: round2(error_rate_pct),
                avg_ms: round2(avg_ms),
                p50_ms: round2(percentile_sorted(&durs, 0.50)),
                p95_ms: round2(percentile_sorted(&durs, 0.95)),
                p99_ms: round2(percentile_sorted(&durs, 0.99)),
            }
        })
        .collect();
    service_stats.sort_by(|a, b| {
        b.p95_ms
            .total_cmp(&a.p95_ms)
            .then_with(|| a.service_name.cmp(&b.service_name))
    });

    TraceAnalyticsReport {
        receiver,
        traces,
        service_stats,
        total_spans,
        total_traces,
        overall_error_rate_pct: round2(overall_error_rate_pct),
        p50_ms: round2(percentile_sorted(&trace_durations, 0.50)),
        p95_ms: round2(percentile_sorted(&trace_durations, 0.95)),
        p99_ms: round2(percentile_sorted(&trace_durations, 0.99)),
        services: all_services.into_iter().collect(),
    }
}

fn build_single_trace_summary(trace_id: &str, spans: &[&TraceSpan]) -> TraceSummary {
    let mut span_by_id: HashMap<&str, &TraceSpan> = HashMap::with_capacity(spans.len());
    for s in spans {
        span_by_id.insert(s.span_id.as_str(), *s);
    }

    let mut children_by_parent: HashMap<&str, Vec<&TraceSpan>> = HashMap::new();
    let mut roots: Vec<&TraceSpan> = Vec::new();
    let mut services_set: BTreeSet<String> = BTreeSet::new();
    let mut min_start = u64::MAX;
    let mut max_end = 0_u64;
    let mut error_span_count = 0_usize;

    for s in spans {
        services_set.insert(s.service_name.clone());
        min_start = min_start.min(s.start_time_ns);
        max_end = max_end.max(s.end_time_ns.max(s.start_time_ns));
        if s.status == TraceSpanStatus::Error {
            error_span_count += 1;
        }
        match s.parent_span_id.as_deref() {
            Some(pid) if pid != s.span_id && span_by_id.contains_key(pid) => {
                children_by_parent.entry(pid).or_default().push(*s);
            }
            _ => roots.push(*s),
        }
    }

    // Sort roots and every children list chronologically for deterministic waterfall layout.
    let cmp_spans = |a: &&TraceSpan, b: &&TraceSpan| {
        a.start_time_ns
            .cmp(&b.start_time_ns)
            .then_with(|| a.span_id.cmp(&b.span_id))
    };
    roots.sort_by(cmp_spans);
    for kids in children_by_parent.values_mut() {
        kids.sort_by(cmp_spans);
    }

    if min_start == u64::MAX {
        min_start = 0;
    }
    let total_ns = max_end.saturating_sub(min_start);
    let duration_ms = total_ns as f64 / 1_000_000.0;

    // Identify critical path (span IDs along the deepest end-time/duration chain from the root).
    let mut critical_ids: HashSet<String> = HashSet::new();
    if let Some(primary_root) = roots.first() {
        mark_critical_path(primary_root, &children_by_parent, &mut critical_ids, 0);
    }

    // Cycle-safe DFS flattening into TraceWaterfallRow list.
    let mut visited: HashSet<&str> = HashSet::with_capacity(spans.len());
    let mut waterfall: Vec<TraceWaterfallRow> = Vec::with_capacity(spans.len());

    for root in &roots {
        flatten_waterfall(
            root,
            0,
            min_start,
            total_ns,
            &children_by_parent,
            &critical_ids,
            &mut visited,
            &mut waterfall,
        );
    }
    // Include any cyclic / disconnected spans not reached from roots.
    let mut leftovers: Vec<&TraceSpan> = spans
        .iter()
        .copied()
        .filter(|s| !visited.contains(s.span_id.as_str()))
        .collect();
    leftovers.sort_by(cmp_spans);
    for orphan in leftovers {
        flatten_waterfall(
            orphan,
            0,
            min_start,
            total_ns,
            &children_by_parent,
            &critical_ids,
            &mut visited,
            &mut waterfall,
        );
    }

    let (root_service, root_operation) = roots
        .first()
        .or_else(|| spans.first())
        .map(|r| (r.service_name.clone(), r.operation_name.clone()))
        .unwrap_or_else(|| ("unknown-service".to_owned(), "unknown".to_owned()));

    TraceSummary {
        trace_id: trace_id.to_owned(),
        root_service,
        root_operation,
        services: services_set.into_iter().collect(),
        span_count: waterfall.len(),
        error_span_count,
        has_errors: error_span_count > 0,
        start_time_ns: min_start,
        end_time_ns: max_end,
        duration_ms: round2(duration_ms),
        waterfall,
    }
}

fn mark_critical_path(
    span: &TraceSpan,
    children_by_parent: &HashMap<&str, Vec<&TraceSpan>>,
    critical: &mut HashSet<String>,
    depth: usize,
) {
    if depth > 64 || !critical.insert(span.span_id.clone()) {
        return;
    }
    let Some(kids) = children_by_parent.get(span.span_id.as_str()) else {
        return;
    };
    if let Some(heaviest_child) = kids.iter().max_by(|a, b| {
        a.duration_ms
            .total_cmp(&b.duration_ms)
            .then_with(|| a.end_time_ns.cmp(&b.end_time_ns))
    }) {
        mark_critical_path(heaviest_child, children_by_parent, critical, depth + 1);
    }
}

#[allow(clippy::too_many_arguments)]
fn flatten_waterfall<'a>(
    span: &'a TraceSpan,
    depth: usize,
    trace_start_ns: u64,
    trace_total_ns: u64,
    children_by_parent: &HashMap<&'a str, Vec<&'a TraceSpan>>,
    critical_ids: &HashSet<String>,
    visited: &mut HashSet<&'a str>,
    out: &mut Vec<TraceWaterfallRow>,
) {
    if depth > 64 || !visited.insert(span.span_id.as_str()) {
        return;
    }

    let span_start = span.start_time_ns.max(trace_start_ns);
    let span_end = span.end_time_ns.max(span_start);
    let span_ns = span_end.saturating_sub(span_start);

    let (offset_pct, width_pct) = if trace_total_ns == 0 {
        (0.0, 100.0)
    } else {
        let offset =
            ((span_start.saturating_sub(trace_start_ns)) as f64 / trace_total_ns as f64) * 100.0;
        let width = ((span_ns as f64 / trace_total_ns as f64) * 100.0).max(0.8);
        (offset.clamp(0.0, 99.2), width.min(100.0 - offset.min(99.2)))
    };

    // Compute self duration (ms) by subtracting merged direct child intervals.
    let child_covered_ns = children_by_parent
        .get(span.span_id.as_str())
        .map(|kids| merged_interval_ns(kids, span_start, span_end))
        .unwrap_or(0);
    let self_duration_ms = span_ns.saturating_sub(child_covered_ns) as f64 / 1_000_000.0;

    out.push(TraceWaterfallRow {
        span: span.clone(),
        depth,
        offset_pct: round2(offset_pct),
        width_pct: round2(width_pct),
        self_duration_ms: round2(self_duration_ms),
        is_critical_path: critical_ids.contains(&span.span_id),
    });

    if let Some(kids) = children_by_parent.get(span.span_id.as_str()) {
        for child in kids {
            flatten_waterfall(
                child,
                depth + 1,
                trace_start_ns,
                trace_total_ns,
                children_by_parent,
                critical_ids,
                visited,
                out,
            );
        }
    }
}

fn merged_interval_ns(kids: &[&TraceSpan], parent_start: u64, parent_end: u64) -> u64 {
    let mut intervals: Vec<(u64, u64)> = kids
        .iter()
        .filter_map(|k| {
            let s = k.start_time_ns.max(parent_start).min(parent_end);
            let e = k.end_time_ns.max(s).min(parent_end);
            (e > s).then_some((s, e))
        })
        .collect();
    if intervals.is_empty() {
        return 0;
    }
    intervals.sort_unstable();
    let mut total = 0_u64;
    let mut cur_s = intervals[0].0;
    let mut cur_e = intervals[0].1;
    for (s, e) in intervals.into_iter().skip(1) {
        if s <= cur_e {
            cur_e = cur_e.max(e);
        } else {
            total = total.saturating_add(cur_e.saturating_sub(cur_s));
            cur_s = s;
            cur_e = e;
        }
    }
    total.saturating_add(cur_e.saturating_sub(cur_s))
}

/// High-signal anomaly detected in a single [`TraceSummary`].
#[derive(Clone, Debug, PartialEq)]
pub struct TraceAnomalyFinding {
    pub kind: &'static str,
    pub service_name: String,
    pub operation_name: String,
    pub count: usize,
    pub summary: String,
}

/// Returns total exclusive self-time (ms) across spans marked on the trace critical path.
#[must_use]
pub fn critical_path_duration_ms(trace: &TraceSummary) -> f64 {
    let sum: f64 = trace
        .waterfall
        .iter()
        .filter(|r| r.is_critical_path)
        .map(|r| r.self_duration_ms.max(0.0))
        .sum();
    round2(sum)
}

/// Detects retry storms, N+1 sibling call loops, and high exclusive self-time bottlenecks.
#[must_use]
pub fn detect_trace_anomalies(trace: &TraceSummary) -> Vec<TraceAnomalyFinding> {
    let mut out = Vec::new();
    let mut sibling_counts: BTreeMap<(Option<String>, String, String), (usize, usize)> =
        BTreeMap::new();

    for row in &trace.waterfall {
        let key = (
            row.span.parent_span_id.clone(),
            row.span.service_name.clone(),
            row.span.operation_name.clone(),
        );
        let entry = sibling_counts.entry(key).or_insert((0, 0));
        entry.0 += 1;
        if row.span.status == TraceSpanStatus::Error {
            entry.1 += 1;
        }

        if trace.duration_ms >= 10.0 && row.self_duration_ms >= trace.duration_ms * 0.50 {
            let pct = (row.self_duration_ms / trace.duration_ms) * 100.0;
            out.push(TraceAnomalyFinding {
                kind: "self-time-bottleneck",
                service_name: row.span.service_name.clone(),
                operation_name: row.span.operation_name.clone(),
                count: 1,
                summary: format!(
                    "{}::{} consumed {:.1}ms exclusive self-time ({pct:.0}% of trace)",
                    row.span.service_name, row.span.operation_name, row.self_duration_ms
                ),
            });
        }
    }

    for ((_, svc, op), (count, errs)) in sibling_counts {
        if (count >= 3 && errs > 0) || count >= 4 && errs >= 2 {
            out.push(TraceAnomalyFinding {
                kind: "retry-storm",
                service_name: svc.clone(),
                operation_name: op.clone(),
                count,
                summary: format!(
                    "Possible retry storm: {svc}::{op} called {count}x ({errs} error(s)) under same parent"
                ),
            });
        } else if count >= 5 {
            out.push(TraceAnomalyFinding {
                kind: "n-plus-one",
                service_name: svc.clone(),
                operation_name: op.clone(),
                count,
                summary: format!(
                    "Possible N+1 loop: {svc}::{op} repeated {count}x under same parent"
                ),
            });
        }
    }
    out
}

/// Filters traces by search text, service name, error status, and minimum duration.
#[must_use]
pub fn filter_traces<'a>(
    traces: &'a [TraceSummary],
    opts: &TraceFilterOptions<'_>,
) -> Vec<&'a TraceSummary> {
    let q = opts.search.trim().to_ascii_lowercase();
    let svc_filter = opts.service.map(str::trim).filter(|s| !s.is_empty());

    traces
        .iter()
        .filter(|t| {
            if opts.errors_only && !t.has_errors {
                return false;
            }
            if let Some(min_ms) = opts.min_duration_ms
                && t.duration_ms < min_ms
            {
                return false;
            }
            if let Some(svc) = svc_filter
                && !t.services.iter().any(|s| s == svc)
            {
                return false;
            }
            if !q.is_empty() {
                let matched_summary = t.trace_id.to_ascii_lowercase().contains(&q)
                    || t.root_service.to_ascii_lowercase().contains(&q)
                    || t.root_operation.to_ascii_lowercase().contains(&q)
                    || t.services
                        .iter()
                        .any(|s| s.to_ascii_lowercase().contains(&q));
                if matched_summary {
                    return true;
                }
                return t.waterfall.iter().any(|row| {
                    row.span.operation_name.to_ascii_lowercase().contains(&q)
                        || row
                            .span
                            .k8s_pod_name
                            .as_deref()
                            .is_some_and(|p| p.to_ascii_lowercase().contains(&q))
                        || row
                            .span
                            .k8s_service_name
                            .as_deref()
                            .is_some_and(|s| s.to_ascii_lowercase().contains(&q))
                        || row.span.attributes.iter().any(|(k, v)| {
                            k.to_ascii_lowercase().contains(&q)
                                || v.to_ascii_lowercase().contains(&q)
                        })
                });
            }
            true
        })
        .collect()
}

/// Serializes a [`TraceAnalyticsReport`] to pretty JSON for local export.
pub fn export_traces_to_json(report: &TraceAnalyticsReport) -> Result<String, String> {
    serde_json::to_string_pretty(report).map_err(|e| format!("failed serializing traces JSON: {e}"))
}

/// Computes linear-interpolated percentile (`0.0..=1.0`) on a pre-sorted ascending slice.
#[must_use]
pub fn percentile_sorted(sorted: &[f64], q: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    if sorted.len() == 1 {
        return sorted[0];
    }
    let idx = ((sorted.len() - 1) as f64 * q.clamp(0.0, 1.0)).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn encode_ld(field: u32, payload: &[u8], out: &mut Vec<u8>) {
        encode_varint(((field as u64) << 3) | 2, out);
        encode_varint(payload.len() as u64, out);
        out.extend_from_slice(payload);
    }

    fn encode_fixed64(field: u32, v: u64, out: &mut Vec<u8>) {
        encode_varint(((field as u64) << 3) | 1, out);
        out.extend_from_slice(&v.to_le_bytes());
    }

    fn encode_varint_field(field: u32, v: u64, out: &mut Vec<u8>) {
        encode_varint((field as u64) << 3, out);
        encode_varint(v, out);
    }

    fn encode_kv_str(key: &str, val: &str) -> Vec<u8> {
        let mut av = Vec::new();
        encode_ld(1, val.as_bytes(), &mut av);
        let mut kv = Vec::new();
        encode_ld(1, key.as_bytes(), &mut kv);
        encode_ld(2, &av, &mut kv);
        kv
    }

    #[test]
    fn parses_otlp_json_and_builds_waterfall_critical_path_and_percentiles() {
        let json = r#"{
            "resourceSpans": [
                {
                    "resource": {
                        "attributes": [
                            {"key": "service.name", "value": {"stringValue": "api-gateway"}},
                            {"key": "k8s.namespace.name", "value": {"stringValue": "production"}},
                            {"key": "k8s.pod.name", "value": {"stringValue": "api-gateway-7f8b"}}
                        ]
                    },
                    "scopeSpans": [{
                        "spans": [{
                            "traceId": "4bf92f3577b34da6a3ce929d0e0e4736",
                            "spanId": "00f067aa0ba902b7",
                            "name": "POST /api/v1/checkout",
                            "kind": "SPAN_KIND_SERVER",
                            "startTimeUnixNano": "1735000000000000000",
                            "endTimeUnixNano": "1735000000250000000",
                            "attributes": [
                                {"key": "http.method", "value": {"stringValue": "POST"}},
                                {"key": "http.status_code", "value": {"intValue": "502"}}
                            ],
                            "status": {"code": "STATUS_CODE_ERROR", "message": "upstream payment timeout"}
                        }]
                    }]
                },
                {
                    "resource": {
                        "attributes": [
                            {"key": "service.name", "value": {"stringValue": "payment-svc"}},
                            {"key": "k8s.namespace.name", "value": {"stringValue": "production"}},
                            {"key": "k8s.pod.name", "value": {"stringValue": "payment-svc-5c9d"}}
                        ]
                    },
                    "scopeSpans": [{
                        "spans": [{
                            "traceId": "4bf92f3577b34da6a3ce929d0e0e4736",
                            "spanId": "b7ad6b7169203331",
                            "parentSpanId": "00f067aa0ba902b7",
                            "name": "grpc.ChargeCard",
                            "kind": 3,
                            "startTimeUnixNano": "1735000000020000000",
                            "endTimeUnixNano": "1735000000240000000",
                            "events": [{
                                "timeUnixNano": "1735000000239000000",
                                "name": "exception",
                                "attributes": [
                                    {"key": "exception.message", "value": {"stringValue": "deadline exceeded"}}
                                ]
                            }],
                            "status": {"code": 2, "message": "DeadlineExceeded"}
                        }]
                    }]
                }
            ]
        }"#;

        let spans = parse_otlp_trace_json(json.as_bytes()).expect("valid OTLP JSON");
        assert_eq!(spans.len(), 2);
        assert_eq!(spans[0].k8s_pod_name.as_deref(), Some("api-gateway-7f8b"));
        assert_eq!(spans[1].events.len(), 1);

        let report = build_trace_analytics_report(&spans, OtlpReceiverStatus::default());
        assert_eq!(report.total_traces, 1);
        assert_eq!(report.total_spans, 2);
        assert_eq!(report.overall_error_rate_pct, 100.0);
        assert_eq!(report.p95_ms, 250.0);

        let trace = &report.traces[0];
        assert_eq!(trace.waterfall.len(), 2);
        assert_eq!(trace.waterfall[0].depth, 0);
        assert_eq!(trace.waterfall[0].offset_pct, 0.0);
        assert_eq!(trace.waterfall[0].width_pct, 100.0);
        assert_eq!(trace.waterfall[0].self_duration_ms, 30.0);
        assert!(trace.waterfall[0].is_critical_path);

        assert_eq!(trace.waterfall[1].depth, 1);
        assert_eq!(trace.waterfall[1].offset_pct, 8.0);
        assert_eq!(trace.waterfall[1].width_pct, 88.0);
        assert!(trace.waterfall[1].is_critical_path);
    }

    #[test]
    fn decodes_otlp_protobuf_export_trace_service_request() {
        let mut span_buf = Vec::new();
        encode_ld(
            1,
            &[
                0x4b, 0xf9, 0x2f, 0x35, 0x77, 0xb3, 0x4d, 0xa6, 0xa3, 0xce, 0x92, 0x9d, 0x0e, 0x0e,
                0x47, 0x36,
            ],
            &mut span_buf,
        );
        encode_ld(
            2,
            &[0x00, 0xf0, 0x67, 0xaa, 0x0b, 0xa9, 0x02, 0xb7],
            &mut span_buf,
        );
        encode_ld(5, b"GET /healthz", &mut span_buf);
        encode_varint_field(6, 2, &mut span_buf); // SERVER
        encode_fixed64(7, 1_735_000_000_000_000_000, &mut span_buf);
        encode_fixed64(8, 1_735_000_000_045_000_000, &mut span_buf);
        encode_ld(9, &encode_kv_str("http.status_code", "200"), &mut span_buf);
        let mut status_buf = Vec::new();
        encode_varint_field(3, 1, &mut status_buf); // OK
        encode_ld(15, &status_buf, &mut span_buf);

        let mut scope_buf = Vec::new();
        encode_ld(2, &span_buf, &mut scope_buf);

        let mut res_buf = Vec::new();
        encode_ld(
            1,
            &encode_kv_str("service.name", "checkout-svc"),
            &mut res_buf,
        );
        encode_ld(
            1,
            &encode_kv_str("k8s.pod.name", "checkout-svc-abc"),
            &mut res_buf,
        );

        let mut rs_buf = Vec::new();
        encode_ld(1, &res_buf, &mut rs_buf);
        encode_ld(2, &scope_buf, &mut rs_buf);

        let mut req_buf = Vec::new();
        encode_ld(1, &rs_buf, &mut req_buf);

        let spans = decode_otlp_trace_protobuf(&req_buf).expect("valid protobuf");
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(spans[0].span_id, "00f067aa0ba902b7");
        assert_eq!(spans[0].service_name, "checkout-svc");
        assert_eq!(spans[0].operation_name, "GET /healthz");
        assert_eq!(spans[0].k8s_pod_name.as_deref(), Some("checkout-svc-abc"));
        assert_eq!(spans[0].status, TraceSpanStatus::Ok);
        assert_eq!(spans[0].duration_ms, 45.0);
    }

    #[test]
    fn filter_traces_applies_service_status_duration_and_search() {
        let spans = vec![
            TraceSpan {
                trace_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
                span_id: "1111111111111111".to_owned(),
                service_name: "auth-svc".to_owned(),
                operation_name: "POST /login".to_owned(),
                start_time_ns: 1_000_000_000,
                end_time_ns: 1_015_000_000,
                duration_ms: 15.0,
                status: TraceSpanStatus::Ok,
                ..TraceSpan::default()
            },
            TraceSpan {
                trace_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
                span_id: "2222222222222222".to_owned(),
                service_name: "payment-svc".to_owned(),
                operation_name: "POST /charge".to_owned(),
                start_time_ns: 2_000_000_000,
                end_time_ns: 2_320_000_000,
                duration_ms: 320.0,
                status: TraceSpanStatus::Error,
                k8s_pod_name: Some("payment-0".to_owned()),
                ..TraceSpan::default()
            },
        ];
        let report = build_trace_analytics_report(&spans, OtlpReceiverStatus::default());

        let errs = filter_traces(
            &report.traces,
            &TraceFilterOptions {
                errors_only: true,
                ..Default::default()
            },
        );
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].root_service, "payment-svc");

        let slow = filter_traces(
            &report.traces,
            &TraceFilterOptions {
                min_duration_ms: Some(100.0),
                ..Default::default()
            },
        );
        assert_eq!(slow.len(), 1);

        let pod_hit = filter_traces(
            &report.traces,
            &TraceFilterOptions {
                search: "payment-0",
                ..Default::default()
            },
        );
        assert_eq!(pod_hit.len(), 1);
    }

    #[test]
    fn trace_anomalies_detect_retry_storm_and_self_time_bottleneck() {
        let mk_span = |id: &str, start_ms: u64, dur_ms: u64, status: TraceSpanStatus| TraceSpan {
            trace_id: "t1".to_owned(),
            span_id: id.to_owned(),
            parent_span_id: (id != "root").then(|| "root".to_owned()),
            service_name: if id == "root" { "api" } else { "db" }.to_owned(),
            operation_name: if id == "root" { "GET /" } else { "SELECT" }.to_owned(),
            kind: TraceSpanKind::Client,
            start_time_ns: start_ms * 1_000_000,
            end_time_ns: (start_ms + dur_ms) * 1_000_000,
            duration_ms: dur_ms as f64,
            status,
            status_message: None,
            attributes: BTreeMap::new(),
            resource_attributes: BTreeMap::new(),
            events: Vec::new(),
            k8s_namespace: None,
            k8s_pod_name: None,
            k8s_service_name: None,
        };
        let spans = vec![
            mk_span("root", 0, 100, TraceSpanStatus::Ok),
            mk_span("c1", 10, 10, TraceSpanStatus::Error),
            mk_span("c2", 25, 10, TraceSpanStatus::Error),
            mk_span("c3", 40, 10, TraceSpanStatus::Ok),
        ];
        let report = build_trace_analytics_report(&spans, OtlpReceiverStatus::default());
        let trace = &report.traces[0];
        let anomalies = detect_trace_anomalies(trace);
        assert!(anomalies.iter().any(|a| a.kind == "retry-storm"));
        assert!(anomalies.iter().any(|a| a.kind == "self-time-bottleneck"));
        assert!(critical_path_duration_ms(trace) > 0.0);
    }
}

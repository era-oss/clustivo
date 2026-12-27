//! Multi-pod Stern-style streaming log DTOs.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::identity::ClusterId;

/// Unique identifier for an active or paused log stream.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct LogStreamId(pub String);

impl LogStreamId {
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }
}

/// Target workload/pod/selector for a log stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum LogTarget {
    Pod {
        name: String,
        container: Option<String>,
    },
    Workload {
        kind: String,
        name: String,
    },
    LabelSelector(String),
}

/// Heuristic severity inferred from log lines or JSON payloads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogSeverity {
    Trace,
    Debug,
    #[default]
    Info,
    Warn,
    Error,
    Fatal,
}

/// Styled ANSI SGR span within a single log line, bit-packed into exactly `16` bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LogSpan {
    pub start: u32,
    pub end: u32,
    /// Bits `0..24` = RGB, bit `24` = `fg_rgb.is_some()`, bit `25` = `bold`, bit `26` = `dim`.
    fg_packed: u32,
    /// Bits `0..24` = RGB, bit `24` = `bg_rgb.is_some()`.
    bg_packed: u32,
}

impl LogSpan {
    const PRESENT_BIT: u32 = 1 << 24;
    const BOLD_BIT: u32 = 1 << 25;
    const DIM_BIT: u32 = 1 << 26;

    #[must_use]
    pub const fn new(
        start: u32,
        end: u32,
        fg_rgb: Option<[u8; 3]>,
        bg_rgb: Option<[u8; 3]>,
        bold: bool,
        dim: bool,
    ) -> Self {
        let mut fg_packed = 0u32;
        if let Some([r, g, b]) = fg_rgb {
            fg_packed |= Self::PRESENT_BIT | (r as u32) | ((g as u32) << 8) | ((b as u32) << 16);
        }
        if bold {
            fg_packed |= Self::BOLD_BIT;
        }
        if dim {
            fg_packed |= Self::DIM_BIT;
        }
        let bg_packed = match bg_rgb {
            Some([r, g, b]) => {
                Self::PRESENT_BIT | (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
            }
            None => 0,
        };
        Self {
            start,
            end,
            fg_packed,
            bg_packed,
        }
    }

    #[must_use]
    pub const fn start_usize(self) -> usize {
        self.start as usize
    }

    #[must_use]
    pub const fn end_usize(self) -> usize {
        self.end as usize
    }

    #[must_use]
    pub const fn fg_rgb(self) -> Option<[u8; 3]> {
        if (self.fg_packed & Self::PRESENT_BIT) != 0 {
            Some([
                (self.fg_packed & 0xff) as u8,
                ((self.fg_packed >> 8) & 0xff) as u8,
                ((self.fg_packed >> 16) & 0xff) as u8,
            ])
        } else {
            None
        }
    }

    #[must_use]
    pub const fn bg_rgb(self) -> Option<[u8; 3]> {
        if (self.bg_packed & Self::PRESENT_BIT) != 0 {
            Some([
                (self.bg_packed & 0xff) as u8,
                ((self.bg_packed >> 8) & 0xff) as u8,
                ((self.bg_packed >> 16) & 0xff) as u8,
            ])
        } else {
            None
        }
    }

    #[must_use]
    pub const fn bold(self) -> bool {
        (self.fg_packed & Self::BOLD_BIT) != 0
    }

    #[must_use]
    pub const fn dim(self) -> bool {
        (self.fg_packed & Self::DIM_BIT) != 0
    }
}

#[derive(Serialize, Deserialize)]
struct LogSpanWire {
    start: u32,
    end: u32,
    #[serde(default)]
    fg_rgb: Option<[u8; 3]>,
    #[serde(default)]
    bg_rgb: Option<[u8; 3]>,
    #[serde(default)]
    bold: bool,
    #[serde(default)]
    dim: bool,
}

impl Serialize for LogSpan {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        LogSpanWire {
            start: self.start,
            end: self.end,
            fg_rgb: self.fg_rgb(),
            bg_rgb: self.bg_rgb(),
            bold: self.bold(),
            dim: self.dim(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for LogSpan {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let w = LogSpanWire::deserialize(deserializer)?;
        Ok(Self::new(w.start, w.end, w.fg_rgb, w.bg_rgb, w.bold, w.dim))
    }
}

/// Single parsed log line stored inside the bounded log ring buffer.
///
/// Shares `pod_name`/`container_name` via `Arc<str>` and stores `raw_text` only when it
/// differs from `plain_text` (`None` on plain lines without ANSI escapes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogLine {
    pub seq: u64,
    pub timestamp_rfc3339: Option<String>,
    pub pod_name: Arc<str>,
    pub container_name: Arc<str>,
    pub pod_color_index: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_text: Option<Box<str>>,
    pub plain_text: String,
    pub severity: LogSeverity,
    pub is_json: bool,
    pub pod_terminated: bool,
    #[serde(default)]
    pub spans: Vec<LogSpan>,
    /// Optional promoted JSON `trace_id` / `traceId` / `trace` field (`UPG-2`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<Box<str>>,
    /// Optional promoted JSON `span_id` / `spanId` / `spanID` field (`UPG-2`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span_id: Option<Box<str>>,
    /// Optional promoted JSON `level` / `severity` / `lvl` field (`UPG-2`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub json_level: Option<Box<str>>,
}

/// Aggregated error/warn density bucket for the log minimap strip (`UPG-2`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogDensityBucket {
    pub bucket_index: usize,
    pub start_seq: u64,
    pub end_seq: u64,
    pub total_lines: u32,
    pub warn_count: u32,
    /// Combined count of `Error` and `Fatal` lines.
    pub error_count: u32,
}

/// Maximum line length parsed by [`extract_json_log_fields`] (`16 KiB`).
pub const MAX_JSON_LOG_EXTRACT_BYTES: usize = 16 * 1024;
const MAX_TRACE_ID_LEN: usize = 128;
const MAX_SPAN_ID_LEN: usize = 64;
const MAX_JSON_LEVEL_LEN: usize = 24;

fn sanitize_id_token(raw: &str, max_len: usize) -> Option<Box<str>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > max_len {
        return None;
    }
    if trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        Some(trimmed.into())
    } else {
        None
    }
}

fn sanitize_level_token(raw: &str) -> Option<Box<str>> {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect::<String>();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    let end = trimmed
        .char_indices()
        .nth(MAX_JSON_LEVEL_LEN)
        .map_or(trimmed.len(), |(idx, _)| idx);
    let slice = trimmed[..end].trim();
    if slice.is_empty() {
        None
    } else {
        Some(slice.into())
    }
}

/// Extracts promoted `(trace_id, span_id, json_level)` fields from a JSON log line (`UPG-2`).
///
/// Placed in Layer 0 because `clustivo-terminal` does not depend on `serde_json`.
/// Safely ignores non-JSON lines and lines exceeding [`MAX_JSON_LOG_EXTRACT_BYTES`].
#[must_use]
#[allow(clippy::type_complexity)]
pub fn extract_json_log_fields(
    line: &str,
) -> (Option<Box<str>>, Option<Box<str>>, Option<Box<str>>) {
    if line.len() > MAX_JSON_LOG_EXTRACT_BYTES {
        return (None, None, None);
    }
    let trimmed = line.trim_start();
    if !trimmed.starts_with('{') {
        return (None, None, None);
    }
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(trimmed)
    else {
        return (None, None, None);
    };

    let mut trace_id = None;
    for key in ["trace_id", "traceId", "trace", "traceID", "otel.trace_id"] {
        if let Some(val) = map.get(key).and_then(serde_json::Value::as_str)
            && let Some(clean) = sanitize_id_token(val, MAX_TRACE_ID_LEN)
        {
            trace_id = Some(clean);
            break;
        }
    }
    if trace_id.is_none()
        && let Some(gcp_trace) = map
            .get("logging.googleapis.com/trace")
            .and_then(serde_json::Value::as_str)
        && let Some((_, suffix)) = gcp_trace.rsplit_once("/traces/")
    {
        trace_id = sanitize_id_token(suffix, MAX_TRACE_ID_LEN);
    }

    let mut span_id = None;
    for key in ["span_id", "spanId", "spanID", "otel.span_id"] {
        if let Some(val) = map.get(key).and_then(serde_json::Value::as_str)
            && let Some(clean) = sanitize_id_token(val, MAX_SPAN_ID_LEN)
        {
            span_id = Some(clean);
            break;
        }
    }

    let mut json_level = None;
    for key in ["level", "severity", "lvl"] {
        if let Some(val) = map.get(key).and_then(serde_json::Value::as_str)
            && let Some(clean) = sanitize_level_token(val)
        {
            json_level = Some(clean);
            break;
        }
    }

    (trace_id, span_id, json_level)
}

impl LogLine {
    /// Returns the original raw log text when ANSI escapes were present, otherwise `plain_text`.
    #[must_use]
    pub fn raw_or_plain(&self) -> &str {
        self.raw_text.as_deref().unwrap_or(&self.plain_text)
    }
}

const fn default_true() -> bool {
    true
}

/// Parameters controlling a single or multi-pod log stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogStreamSpec {
    pub stream_id: LogStreamId,
    pub cluster_id: ClusterId,
    pub namespace: String,
    pub target: LogTarget,
    pub follow: bool,
    pub previous: bool,
    pub timestamps: bool,
    pub tail_lines: Option<i64>,
    pub since_seconds: Option<i64>,
    /// Defaults to 20 concurrent pod log streams to prevent API server overload.
    pub max_concurrent_streams: usize,
    /// Include init containers alongside main containers (`F-07.1`).
    #[serde(default)]
    pub include_init_containers: bool,
    /// Automatically follow replacement pods during rolling updates (`F-07.1`).
    #[serde(default = "default_true")]
    pub watch_rollout: bool,
    /// Optional additional namespaces aggregated into the same log stream (`F-07.1`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub additional_namespaces: Vec<String>,
    /// Optional additional clusters fanned out by `CoreBackend` into the same stream (`F-07.1`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub additional_cluster_ids: Vec<ClusterId>,
}

/// Lifecycle state for a log stream.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogStreamStatus {
    #[default]
    Starting,
    Streaming,
    Paused,
    Ended,
    Error(String),
}

/// Batched log chunk pushed from `clustivo-core` to UI every ~60 ms.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogChunk {
    pub stream_id: LogStreamId,
    pub lines: Vec<LogLine>,
    pub active_pod_count: usize,
    /// Total pods matching the selector (renders `"20 of 47"` when capped).
    pub total_matching_pods: usize,
    #[serde(default)]
    pub notices: Vec<String>,
    /// Pod names observed terminating so the UI can flag `[term]` markers (`F-07.1`).
    #[serde(default)]
    pub terminated_pods: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_json_log_fields_variants_and_bounds() {
        assert_eq!(
            extract_json_log_fields(
                r#"{"level":"error","trace_id":"abc123def456","span_id":"span-01","msg":"boom"}"#
            ),
            (
                Some("abc123def456".into()),
                Some("span-01".into()),
                Some("error".into())
            )
        );
        assert_eq!(
            extract_json_log_fields(
                r#"{"severity":"WARNING","logging.googleapis.com/trace":"projects/p/traces/deadbeef01","spanID":"0011"}"#
            ),
            (
                Some("deadbeef01".into()),
                Some("0011".into()),
                Some("WARNING".into())
            )
        );
        assert_eq!(
            extract_json_log_fields(r#"{"lvl":"info","otel.trace_id":"t_1","otel.span_id":"s_2"}"#),
            (Some("t_1".into()), Some("s_2".into()), Some("info".into()))
        );
        assert_eq!(
            extract_json_log_fields("plain text line trace_id=123"),
            (None, None, None)
        );
        assert_eq!(
            extract_json_log_fields(r#"{"trace_id":"bad space;id","level":"ok\n\r"}"#),
            (None, None, Some("ok".into()))
        );
        let huge = format!(
            r#"{{"trace_id":"abc","msg":"{}"}}"#,
            "x".repeat(MAX_JSON_LOG_EXTRACT_BYTES)
        );
        assert_eq!(extract_json_log_fields(&huge), (None, None, None));
    }

    #[test]
    fn log_line_legacy_json_deserializes_with_none_promoted_fields() {
        let legacy = r#"{"seq":1,"timestamp_rfc3339":null,"pod_name":"p","container_name":"c","pod_color_index":0,"plain_text":"hi","severity":"info","is_json":false,"pod_terminated":false}"#;
        let line: LogLine = serde_json::from_str(legacy).expect("legacy LogLine");
        assert_eq!(line.trace_id, None);
        assert_eq!(line.span_id, None);
        assert_eq!(line.json_level, None);
    }
}

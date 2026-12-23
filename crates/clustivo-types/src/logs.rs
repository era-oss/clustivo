//! Multi-pod Stern-style streaming log DTOs.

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

/// Styled ANSI SGR span within a single log line.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogSpan {
    pub start: usize,
    pub end: usize,
    pub fg_rgb: Option<[u8; 3]>,
    pub bg_rgb: Option<[u8; 3]>,
    pub bold: bool,
    pub dim: bool,
}

/// Single parsed log line stored inside the bounded log ring buffer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogLine {
    pub seq: u64,
    pub timestamp_rfc3339: Option<String>,
    pub pod_name: String,
    pub container_name: String,
    pub pod_color_index: u8,
    pub raw_text: String,
    pub plain_text: String,
    pub severity: LogSeverity,
    pub is_json: bool,
    pub pod_terminated: bool,
    #[serde(default)]
    pub spans: Vec<LogSpan>,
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

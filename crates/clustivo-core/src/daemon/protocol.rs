//! Versioned 16 MiB NDJSON IPC wire protocol and Kubernetes secret-safe error diagnostics.

use clustivo_platform::StandardPaths;
use std::sync::Arc;

use clustivo_types::{
    AppConfig, AppError, AppErrorLogEntry, BreakGlassUnlockState, ClusterCatalogEntry,
    ClusterConnectionState, ClusterId, CoreCommand, CoreEvent, DaemonStatusInfo, ErrorKind,
    McpServerState, PlatformProfile, PortForwardStatus, RuntimeSecurityAlert, WebServerState,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

pub use clustivo_types::DaemonClientKind;

use crate::safety::SafetyGuard;

/// Convenience alias for [`DaemonClientKind`].
pub type ClientKind = DaemonClientKind;

/// Current wire protocol version for Clustivo's User-Space Daemon NDJSON IPC channel.
pub const DAEMON_PROTOCOL_VERSION: u32 = 1;

/// Maximum permitted size of a single NDJSON IPC frame (16 MiB).
///
/// Accommodates large Kubernetes `ResourceBatch` snapshots, multi-document Helm manifests, and
/// OpenAPI schemas while strictly bounding per-frame memory allocation before buffering.
pub const MAX_DAEMON_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Stable detail marker tagging `ErrorKind::Conflict` errors when a daemon refuses shutdown
/// because active work is in progress (`force == false`).
pub const DAEMON_BUSY_TAG: &str = "DAEMON_BUSY";

/// Stable detail marker tagging `ErrorKind::Conflict` errors when a client encounters a daemon
/// with an incompatible build fingerprint or newer storage schema.
pub const DAEMON_BUILD_MISMATCH_TAG: &str = "DAEMON_BUILD_MISMATCH";

/// Builds a typed `AppError` representing a busy daemon that declined non-forced shutdown.
#[must_use]
pub fn daemon_busy_error(message: impl Into<String>) -> AppError {
    AppError::new(ErrorKind::Conflict, message).with_detail(DAEMON_BUSY_TAG)
}

/// Builds a typed `AppError` representing a daemon build or schema mismatch.
#[must_use]
pub fn daemon_build_mismatch_error(message: impl Into<String>) -> AppError {
    AppError::new(ErrorKind::Conflict, message).with_detail(DAEMON_BUILD_MISMATCH_TAG)
}

/// Returns `true` when `err` indicates a busy daemon declined graceful shutdown.
#[must_use]
pub fn is_daemon_busy_error(err: &AppError) -> bool {
    err.kind == ErrorKind::Conflict
        && err
            .detail
            .as_deref()
            .is_some_and(|d| d.contains(DAEMON_BUSY_TAG))
}

/// Returns `true` when `err` indicates a daemon build or schema version mismatch.
#[must_use]
pub fn is_daemon_build_mismatch_error(err: &AppError) -> bool {
    err.kind == ErrorKind::Conflict
        && err
            .detail
            .as_deref()
            .is_some_and(|d| d.contains(DAEMON_BUILD_MISMATCH_TAG))
}

/// Typed write error separating pre-wire framing rejections (stream stays synchronized!) from
/// transport I/O failures (stream must be torn down).
#[derive(Debug)]
pub enum FrameWriteError {
    /// Serialization failed or encoded length `>= MAX_DAEMON_FRAME_BYTES` before any byte hit the
    /// underlying socket/pipe.
    RejectedBeforeWrite(String),
    /// Transport write or flush failed on the underlying socket/pipe.
    Transport(std::io::Error),
}

impl std::fmt::Display for FrameWriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RejectedBeforeWrite(msg) => f.write_str(msg),
            Self::Transport(err) => write!(f, "daemon IPC transport write error: {err}"),
        }
    }
}

impl std::error::Error for FrameWriteError {}

impl From<FrameWriteError> for AppError {
    fn from(err: FrameWriteError) -> Self {
        match err {
            FrameWriteError::RejectedBeforeWrite(msg) => Self::validation(msg),
            FrameWriteError::Transport(io_err) => Self::new(
                ErrorKind::Network,
                format!("daemon IPC transport write error: {io_err}"),
            ),
        }
    }
}

/// Push topic a client can subscribe to over the daemon Pub/Sub stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DaemonTopic {
    /// Live daemon diagnostics (`DaemonStatusInfo`), retained.
    DaemonStatus,
    /// Per-cluster connection state changes, retained per cluster.
    ClusterState,
    /// Latest kubeconfig cluster catalog snapshot, retained.
    CatalogUpdated,
    /// Active daemon-owned port-forward snapshots & live updates, retained.
    #[serde(alias = "port_forward_status")]
    PortForwards,
    /// Opt-in localhost MCP listener status, retained.
    McpStatus,
    /// Live structured application error logs (`F-18`), non-retained stream.
    #[serde(alias = "app_error_log")]
    ErrorLogs,
    /// Active temporary Break-Glass Prod unlock states (`F-20.8`), retained.
    BreakGlassState,
    /// Opt-in self-hosted multi-tenant web server status (`F-23.2`), retained.
    WebServerStatus,
    /// Live Falco/Tetragon runtime security alert fan-out (`F-23.8`), non-retained stream.
    RuntimeSecurity,
}

impl DaemonTopic {
    /// Every supported topic, in stable wire order.
    pub const ALL: [Self; 9] = [
        Self::DaemonStatus,
        Self::ClusterState,
        Self::CatalogUpdated,
        Self::PortForwards,
        Self::McpStatus,
        Self::ErrorLogs,
        Self::BreakGlassState,
        Self::WebServerStatus,
        Self::RuntimeSecurity,
    ];

    /// Stable zero-based index for per-topic atomic subscriber counters.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::DaemonStatus => 0,
            Self::ClusterState => 1,
            Self::CatalogUpdated => 2,
            Self::PortForwards => 3,
            Self::McpStatus => 4,
            Self::ErrorLogs => 5,
            Self::BreakGlassState => 6,
            Self::WebServerStatus => 7,
            Self::RuntimeSecurity => 8,
        }
    }

    /// Single-bit mask inside [`DaemonTopicSet`].
    #[must_use]
    pub const fn bit(self) -> u16 {
        1u16 << self.index()
    }

    /// Canonical `snake_case` wire label for this topic.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DaemonStatus => "daemon_status",
            Self::ClusterState => "cluster_state",
            Self::CatalogUpdated => "catalog_updated",
            Self::PortForwards => "port_forwards",
            Self::McpStatus => "mcp_status",
            Self::ErrorLogs => "error_logs",
            Self::BreakGlassState => "break_glass_state",
            Self::WebServerStatus => "web_server_status",
            Self::RuntimeSecurity => "runtime_security",
        }
    }
}

/// Compact `u16` bitmask representing a set of subscribed [`DaemonTopic`]s.
///
/// Serializes on the wire as `Vec<DaemonTopic>`, preserving 100% wire compatibility with
/// `DAEMON_PROTOCOL_VERSION = 1`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DaemonTopicSet(u16);

impl DaemonTopicSet {
    /// Empty topic set.
    pub const EMPTY: Self = Self(0);

    /// Builds a topic set from an explicit slice (empty slice stays empty).
    #[must_use]
    pub fn from_topics(topics: &[DaemonTopic]) -> Self {
        let mask = topics.iter().fold(0u16, |acc, t| acc | t.bit());
        Self(mask)
    }

    /// Builds a topic set from a slice, interpreting an empty slice as [`Self::all`].
    #[must_use]
    pub fn from_topics_or_all(topics: &[DaemonTopic]) -> Self {
        if topics.is_empty() {
            Self::all()
        } else {
            Self::from_topics(topics)
        }
    }

    /// Set containing every [`DaemonTopic`].
    #[must_use]
    pub fn all() -> Self {
        Self::from_topics(&DaemonTopic::ALL)
    }

    /// Raw underlying bitmask.
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Returns `true` when `topic` is present in this set.
    #[must_use]
    pub const fn contains(self, topic: DaemonTopic) -> bool {
        (self.0 & topic.bit()) != 0
    }

    /// Returns `true` when no topics are selected.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns the union of `self` and `other`.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns the topics in `self` that are not in `other`.
    #[must_use]
    pub const fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// Returns selected topics in deterministic wire order.
    #[must_use]
    pub fn topics(self) -> Vec<DaemonTopic> {
        DaemonTopic::ALL
            .into_iter()
            .filter(|t| self.contains(*t))
            .collect()
    }
}

impl From<DaemonTopic> for DaemonTopicSet {
    fn from(topic: DaemonTopic) -> Self {
        Self(topic.bit())
    }
}

impl Serialize for DaemonTopicSet {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.topics().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for DaemonTopicSet {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let topics = Vec::<DaemonTopic>::deserialize(deserializer)?;
        Ok(Self::from_topics(&topics))
    }
}

/// Typed daemon push payload delivered inside [`ServerFrame::PushEvent`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "topic", content = "data", rename_all = "snake_case")]
pub enum DaemonPushPayload {
    DaemonStatus(DaemonStatusInfo),
    ClusterState {
        cluster_id: ClusterId,
        state: ClusterConnectionState,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        version: Option<String>,
    },
    CatalogUpdated(Vec<ClusterCatalogEntry>),
    PortForwardSnapshot(Vec<PortForwardStatus>),
    PortForwardUpdated(PortForwardStatus),
    McpStatus(McpServerState),
    ErrorLog(AppErrorLogEntry),
    BreakGlassState(Vec<BreakGlassUnlockState>),
    WebServerStatus(WebServerState),
    RuntimeSecurityAlerts {
        cluster_id: ClusterId,
        alerts: Vec<RuntimeSecurityAlert>,
    },
}

impl DaemonPushPayload {
    /// Returns the [`DaemonTopic`] under which this payload is routed.
    #[must_use]
    pub const fn topic(&self) -> DaemonTopic {
        match self {
            Self::DaemonStatus(_) => DaemonTopic::DaemonStatus,
            Self::ClusterState { .. } => DaemonTopic::ClusterState,
            Self::CatalogUpdated(_) => DaemonTopic::CatalogUpdated,
            Self::PortForwardSnapshot(_) | Self::PortForwardUpdated(_) => DaemonTopic::PortForwards,
            Self::McpStatus(_) => DaemonTopic::McpStatus,
            Self::ErrorLog(_) => DaemonTopic::ErrorLogs,
            Self::BreakGlassState(_) => DaemonTopic::BreakGlassState,
            Self::WebServerStatus(_) => DaemonTopic::WebServerStatus,
            Self::RuntimeSecurityAlerts { .. } => DaemonTopic::RuntimeSecurity,
        }
    }
}

/// Received push event carrying its monotonic sequence number and drop-oldest lag count.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DaemonPushEvent {
    pub seq: u64,
    pub dropped: u64,
    pub payload: DaemonPushPayload,
}

const fn default_true() -> bool {
    true
}

/// Client-to-daemon NDJSON frame.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientFrame {
    Hello {
        protocol_version: u32,
        client_kind: DaemonClientKind,
        app_version: String,
        build_id: String,
        schema_version: u32,
        /// Opt-in flag set by management clients (e.g. `prepare_daemon_for_self_update` /
        /// `daemon stop`) so they can inspect or gracefully stop an older daemon build.
        #[serde(default)]
        allow_build_mismatch: bool,
    },
    Execute {
        req_id: u64,
        command: Box<CoreCommand>,
    },
    Cancel {
        req_id: u64,
    },
    WatchCatalog {
        req_id: u64,
    },
    SubscribeEvents {
        #[serde(default)]
        req_id: u64,
        topics: DaemonTopicSet,
    },
    UnsubscribeEvents {
        #[serde(default)]
        req_id: u64,
        /// Specific topics to remove; empty unsubscribes from all topics.
        #[serde(default)]
        topics: DaemonTopicSet,
    },
    Ping {
        #[serde(default)]
        req_id: u64,
    },
    GetStatus {
        #[serde(default)]
        req_id: u64,
    },
    DaemonShutdown {
        #[serde(default)]
        req_id: u64,
        #[serde(default)]
        force: bool,
    },
}

impl ClientFrame {
    /// Returns the request ID associated with this client frame, if any.
    #[must_use]
    pub const fn req_id(&self) -> Option<u64> {
        match self {
            Self::Hello { .. } => None,
            Self::Execute { req_id, .. }
            | Self::Cancel { req_id }
            | Self::WatchCatalog { req_id }
            | Self::SubscribeEvents { req_id, .. }
            | Self::UnsubscribeEvents { req_id, .. }
            | Self::Ping { req_id }
            | Self::GetStatus { req_id }
            | Self::DaemonShutdown { req_id, .. } => Some(*req_id),
        }
    }
}

/// Daemon-to-client NDJSON frame.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerFrame {
    HelloAck {
        protocol_version: u32,
        app_version: String,
        build_id: String,
        schema_version: u32,
        pid: u32,
        endpoint: String,
        status: DaemonStatusInfo,
        profile: Box<PlatformProfile>,
        config: Box<AppConfig>,
        paths: Box<StandardPaths>,
    },
    HelloReject {
        reason: String,
        build_mismatch: bool,
        daemon_version: String,
        #[serde(default)]
        daemon_build_id: String,
        daemon_schema_version: u32,
        #[serde(default)]
        pid: u32,
        #[serde(default)]
        active_commands: usize,
        #[serde(default)]
        active_port_forwards: usize,
    },
    CommandEvent {
        req_id: u64,
        event: Box<CoreEvent>,
    },
    CommandDone {
        req_id: u64,
        ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<AppError>,
    },
    PushEvent {
        seq: u64,
        dropped: u64,
        #[serde(with = "serde_arc_payload")]
        payload: Arc<DaemonPushPayload>,
    },
    SubscriptionAck {
        #[serde(default)]
        req_id: u64,
        topics: DaemonTopicSet,
    },
    Pong {
        #[serde(default)]
        req_id: u64,
    },
    Status {
        #[serde(default)]
        req_id: u64,
        status: DaemonStatusInfo,
    },
    ShutdownAck {
        #[serde(default)]
        req_id: u64,
        pid: u32,
        #[serde(default = "default_true")]
        accepted: bool,
        #[serde(default)]
        reason: String,
    },
    Error {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        req_id: Option<u64>,
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<AppError>,
    },
}

impl ServerFrame {
    /// Returns the request ID associated with this server frame, if any.
    #[must_use]
    pub const fn req_id(&self) -> Option<u64> {
        match self {
            Self::HelloAck { .. } | Self::HelloReject { .. } | Self::PushEvent { .. } => None,
            Self::Error { req_id, .. } => *req_id,
            Self::CommandEvent { req_id, .. }
            | Self::CommandDone { req_id, .. }
            | Self::SubscriptionAck { req_id, .. }
            | Self::Pong { req_id }
            | Self::Status { req_id, .. }
            | Self::ShutdownAck { req_id, .. } => Some(*req_id),
        }
    }
}

mod serde_arc_payload {
    use std::sync::Arc;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::DaemonPushPayload;

    pub(super) fn serialize<S>(
        payload: &Arc<DaemonPushPayload>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        DaemonPushPayload::serialize(payload.as_ref(), serializer)
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<Arc<DaemonPushPayload>, D::Error>
    where
        D: Deserializer<'de>,
    {
        DaemonPushPayload::deserialize(deserializer).map(Arc::new)
    }
}

/// Writes one newline-terminated NDJSON frame reusing caller-provided `buf` to avoid allocating
/// a fresh `Vec<u8>` per frame.
pub async fn write_frame_typed_with_buf<W, T>(
    writer: &mut W,
    frame: &T,
    buf: &mut Vec<u8>,
) -> Result<(), FrameWriteError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    buf.clear();
    serde_json::to_writer(&mut *buf, frame).map_err(|err| {
        FrameWriteError::RejectedBeforeWrite(format!(
            "failed to serialize daemon frame: {}",
            sanitize_serde_json_error(&err)
        ))
    })?;
    if buf.len() >= MAX_DAEMON_FRAME_BYTES {
        let len = buf.len();
        buf.clear();
        return Err(FrameWriteError::RejectedBeforeWrite(format!(
            "daemon frame exceeds {MAX_DAEMON_FRAME_BYTES} byte limit ({len} bytes)"
        )));
    }
    buf.push(b'\n');
    writer
        .write_all(buf)
        .await
        .map_err(FrameWriteError::Transport)?;
    writer.flush().await.map_err(FrameWriteError::Transport)?;
    Ok(())
}

/// Writes one newline-terminated NDJSON frame, distinguishing pre-write framing rejection from
/// transport I/O errors so callers can isolate oversized responses per `req_id`.
pub async fn write_frame_typed<W, T>(writer: &mut W, frame: &T) -> Result<(), FrameWriteError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let mut line = Vec::new();
    write_frame_typed_with_buf(writer, frame, &mut line).await
}

/// Writes one newline-terminated NDJSON frame bounded by [`MAX_DAEMON_FRAME_BYTES`].
pub async fn write_frame<W, T>(writer: &mut W, frame: &T) -> Result<(), AppError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    write_frame_typed(writer, frame)
        .await
        .map_err(AppError::from)
}

/// Safe structural metadata extracted from a raw NDJSON frame without retaining field values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafeNdjsonEnvelope {
    pub frame_bytes: usize,
    pub frame_type: Option<String>,
    pub variant: Option<String>,
    pub req_id: Option<u64>,
    pub top_level_keys: Vec<String>,
}

fn sanitize_envelope_tag(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    if trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        Some(trimmed.to_owned())
    } else {
        None
    }
}

fn extract_variant_from_value(val: &serde_json::Value) -> Option<String> {
    match val {
        serde_json::Value::Object(map) => {
            if let Some(tag) = map
                .get("cmd")
                .or_else(|| map.get("event"))
                .or_else(|| map.get("topic"))
                .and_then(serde_json::Value::as_str)
                .and_then(sanitize_envelope_tag)
            {
                return Some(tag);
            }
            map.keys().next().and_then(|k| sanitize_envelope_tag(k))
        }
        serde_json::Value::String(s) => sanitize_envelope_tag(s),
        _ => None,
    }
}

fn find_json_object_field_value_start<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let mut search_from = 0usize;
    while let Some(rel) = line[search_from..].find(&needle) {
        let idx = search_from + rel;
        search_from = idx + needle.len();
        let rest = line[search_from..].trim_start();
        if let Some(after_colon) = rest.strip_prefix(':') {
            return Some(after_colon.trim_start());
        }
    }
    None
}

fn scan_json_string_field_tag(line: &str, key: &str) -> Option<String> {
    let rest = find_json_object_field_value_start(line, key)?;
    if let Some(after_quote) = rest.strip_prefix('"') {
        let end = after_quote.find('"')?;
        return sanitize_envelope_tag(&after_quote[..end]);
    }
    if let Some(after_brace) = rest.strip_prefix('{') {
        let inner = after_brace.trim_start();
        if let Some(nested_tag) = scan_json_string_field_tag(inner, "cmd")
            .or_else(|| scan_json_string_field_tag(inner, "event"))
            .or_else(|| scan_json_string_field_tag(inner, "topic"))
        {
            return Some(nested_tag);
        }
        let after_q = inner.strip_prefix('"')?;
        let end = after_q.find('"')?;
        return sanitize_envelope_tag(&after_q[..end]);
    }
    None
}

fn scan_json_u64_field(line: &str, key: &str) -> Option<u64> {
    let rest = find_json_object_field_value_start(line, key)?;
    let digits_len = rest.bytes().take_while(u8::is_ascii_digit).count();
    if digits_len == 0 {
        return None;
    }
    rest[..digits_len].parse::<u64>().ok()
}

/// Extracts ONLY safe structural metadata (`bytes`, `"type"`, nested `"command"`/`"event"` tag,
/// `"req_id"`, and sanitized top-level keys) from a raw NDJSON frame — never copying payload
/// values or Kubernetes secrets.
#[must_use]
pub fn extract_safe_ndjson_envelope(line: &str) -> SafeNdjsonEnvelope {
    let frame_bytes = line.len();
    if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(line) {
        let frame_type = map
            .get("type")
            .and_then(serde_json::Value::as_str)
            .and_then(sanitize_envelope_tag);
        let req_id = map.get("req_id").and_then(serde_json::Value::as_u64);
        let variant = map
            .get("command")
            .or_else(|| map.get("event"))
            .or_else(|| map.get("payload"))
            .or_else(|| map.get("cmd"))
            .and_then(extract_variant_from_value);
        let top_level_keys = map
            .keys()
            .take(12)
            .filter_map(|k| sanitize_envelope_tag(k))
            .collect();
        return SafeNdjsonEnvelope {
            frame_bytes,
            frame_type,
            variant,
            req_id,
            top_level_keys,
        };
    }

    let frame_type = scan_json_string_field_tag(line, "type");
    let req_id = scan_json_u64_field(line, "req_id");
    let variant = scan_json_string_field_tag(line, "command")
        .or_else(|| scan_json_string_field_tag(line, "event"))
        .or_else(|| scan_json_string_field_tag(line, "payload"))
        .or_else(|| scan_json_string_field_tag(line, "cmd"));
    SafeNdjsonEnvelope {
        frame_bytes,
        frame_type,
        variant,
        req_id,
        top_level_keys: Vec::new(),
    }
}

/// Sanitizes a [`serde_json::Error`] so malformed Kubernetes `Secret` frames (`SecretRevealed`,
/// `PatchSecretData`, `ServiceAccountKubeconfigExported`) never leak quoted or backtick-delimited
/// secret literals into logs or `app_error_logs`.
#[must_use]
pub fn sanitize_serde_json_error(err: &serde_json::Error) -> String {
    let raw = err.to_string();
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.char_indices();
    while let Some((_, ch)) = chars.next() {
        if ch == '"' {
            out.push_str("\"[REDACTED]\"");
            let mut escaped = false;
            for (_, inner) in chars.by_ref() {
                if escaped {
                    escaped = false;
                } else if inner == '\\' {
                    escaped = true;
                } else if inner == '"' {
                    break;
                }
            }
        } else if ch == '`' {
            out.push_str("`[REDACTED]`");
            for (_, inner) in chars.by_ref() {
                if inner == '`' {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    let k8s_scrubbed = SafetyGuard::redact_text_secrets(&out);
    clustivo_platform::scrub_platform_secrets(&k8s_scrubbed)
}

/// Reads a single newline-delimited UTF-8 line, rejecting payloads `>= max_bytes` **before**
/// buffering beyond the ceiling.
///
/// Returns `Ok(None)` on clean EOF with zero buffered bytes.
pub async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, AppError> {
    let mut buf = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|io_err| AppError::new(ErrorKind::Network, io_err.to_string()))?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            if buf.len().saturating_add(nl_pos) >= max_bytes {
                return Err(AppError::validation(format!(
                    "daemon frame exceeded {max_bytes} byte limit"
                )));
            }
            buf.extend_from_slice(&available[..nl_pos]);
            reader.consume(nl_pos + 1);
            break;
        }
        let avail_len = available.len();
        if buf.len().saturating_add(avail_len) >= max_bytes {
            return Err(AppError::validation(format!(
                "daemon frame exceeded {max_bytes} byte limit"
            )));
        }
        buf.extend_from_slice(available);
        reader.consume(avail_len);
    }

    while buf.last() == Some(&b'\r') {
        buf.pop();
    }
    if buf.is_empty() {
        return Err(AppError::validation("empty NDJSON daemon frame received"));
    }
    String::from_utf8(buf).map(Some).map_err(|err| {
        AppError::validation(format!("daemon NDJSON frame is not valid UTF-8: {err}"))
    })
}

/// Reads and deserializes one NDJSON frame, enforcing [`MAX_DAEMON_FRAME_BYTES`] before buffering
/// and scrubbing all secret values from parse diagnostics.
///
/// Returns `Ok(None)` on clean EOF.
pub async fn read_frame<R, T>(reader: &mut R) -> Result<Option<T>, AppError>
where
    R: AsyncBufRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let Some(line) = read_bounded_line(reader, MAX_DAEMON_FRAME_BYTES).await? else {
        return Ok(None);
    };
    let parsed = serde_json::from_str::<T>(&line).map_err(|err| {
        let env = extract_safe_ndjson_envelope(&line);
        let err_msg = sanitize_serde_json_error(&err);
        AppError::validation(format!(
            "invalid daemon NDJSON frame (bytes={}, type={}, variant={}, req_id={}, line={}, col={}): {err_msg}",
            env.frame_bytes,
            env.frame_type.as_deref().unwrap_or("unknown"),
            env.variant.as_deref().unwrap_or("none"),
            env.req_id
                .map_or_else(|| "none".to_owned(), |id| id.to_string()),
            err.line(),
            err.column(),
        ))
    })?;
    Ok(Some(parsed))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use tokio::io::BufReader;

    use super::*;

    #[test]
    fn client_and_server_frames_round_trip_serde() {
        let client_frame = ClientFrame::Execute {
            req_id: 42,
            command: Box::new(CoreCommand::GetDaemonStatus),
        };
        let raw = serde_json::to_string(&client_frame).expect("serialize ClientFrame");
        let decoded: ClientFrame = serde_json::from_str(&raw).expect("deserialize ClientFrame");
        assert_eq!(decoded.req_id(), Some(42));
        assert!(matches!(
            decoded,
            ClientFrame::Execute {
                req_id: 42,
                command
            } if *command == CoreCommand::GetDaemonStatus
        ));

        let topic_set =
            DaemonTopicSet::from_topics(&[DaemonTopic::PortForwards, DaemonTopic::BreakGlassState]);
        let sub = ClientFrame::SubscribeEvents {
            req_id: 7,
            topics: topic_set,
        };
        let sub_raw = serde_json::to_string(&sub).expect("serialize SubscribeEvents");
        let sub_dec: ClientFrame = serde_json::from_str(&sub_raw).expect("deserialize Subscribe");
        match sub_dec {
            ClientFrame::SubscribeEvents { req_id, topics } => {
                assert_eq!(req_id, 7);
                assert_eq!(topics, topic_set);
                assert!(topics.contains(DaemonTopic::PortForwards));
                assert!(topics.contains(DaemonTopic::BreakGlassState));
                assert!(!topics.contains(DaemonTopic::ErrorLogs));
            }
            other => panic!("unexpected frame: {other:?}"),
        }

        let reject = ServerFrame::HelloReject {
            reason: "build mismatch".to_owned(),
            build_mismatch: true,
            daemon_version: "0.2.0".to_owned(),
            daemon_build_id: "core:0.2.0-p1-abcd".to_owned(),
            daemon_schema_version: 4,
            pid: 9999,
            active_commands: 0,
            active_port_forwards: 1,
        };
        let rej_raw = serde_json::to_string(&reject).expect("serialize HelloReject");
        let rej_dec: ServerFrame = serde_json::from_str(&rej_raw).expect("deserialize HelloReject");
        assert!(matches!(
            rej_dec,
            ServerFrame::HelloReject {
                build_mismatch: true,
                daemon_schema_version: 4,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn read_bounded_line_rejects_oversized_frame_before_buffering() {
        let oversized = format!("{}\n", "x".repeat(64));
        let mut reader = BufReader::new(oversized.as_bytes());
        let err = read_bounded_line(&mut reader, 64)
            .await
            .expect_err("line == max_bytes must be rejected");
        assert_eq!(err.kind, ErrorKind::Validation);
        assert!(err.message.contains("exceeded 64 byte limit"));

        let fitting = format!("{}\n", "y".repeat(63));
        let mut ok_reader = BufReader::new(fitting.as_bytes());
        let line = read_bounded_line(&mut ok_reader, 64)
            .await
            .expect("line < max_bytes must succeed")
            .expect("expected Some(line)");
        assert_eq!(line.len(), 63);
    }

    #[tokio::test]
    async fn malformed_secret_frame_error_never_leaks_secret_values() {
        let secret = "sk-live-super-secret-k8s-token-9876543210";
        let malformed = format!(
            r#"{{"type":"command_event","req_id":11,"event":{{"event":"secret_revealed","data":{{"key":"{secret}","bad_type":123}}}}}}"#
        );
        let with_nl = format!("{malformed}\n");
        let mut reader = BufReader::new(with_nl.as_bytes());
        let err = read_frame::<_, ServerFrame>(&mut reader)
            .await
            .expect_err("malformed frame must fail deserialization");
        assert!(
            !err.message.contains(secret),
            "error message leaked raw secret: {}",
            err.message
        );
        assert!(err.message.contains("type=command_event"));
        assert!(err.message.contains("variant=secret_revealed"));
        assert!(err.message.contains("req_id=11"));
    }

    #[test]
    fn sanitize_serde_json_error_redacts_backtick_and_quoted_values() {
        let secret = "ultra_secret_variant_token_42";
        let payload = format!(r#"{{"type":"{secret}"}}"#);
        let raw_err =
            serde_json::from_str::<ClientFrame>(&payload).expect_err("unknown variant must fail");
        let sanitized = sanitize_serde_json_error(&raw_err);
        assert!(
            !sanitized.contains(secret),
            "sanitized serde error leaked backticked token: {sanitized}"
        );
    }

    #[test]
    fn push_event_all_payload_variants_round_trip_serde() {
        use std::sync::Arc;

        use clustivo_types::{
            AppErrorLogOrigin, AppErrorSeverity, AppErrorSource, BreakGlassDuration, PortForwardId,
            PortForwardSpec, PortForwardState, PortForwardTarget,
        };

        let sample_pf = PortForwardStatus {
            spec: PortForwardSpec {
                id: PortForwardId::new("pf-rt"),
                cluster_id: ClusterId::from("dev"),
                namespace: "default".to_owned(),
                target: PortForwardTarget::Pod {
                    name: "api-0".to_owned(),
                    remote_port: 8080,
                },
                local_host: "127.0.0.1".to_owned(),
                local_port: 18080,
                friendly_alias: None,
                auto_reconnect: true,
                allow_non_loopback: false,
            },
            bound_local_port: 18080,
            resolved_pod_name: Some("api-0".to_owned()),
            state: PortForwardState::Active,
            active_connections: 0,
            bytes_in: 0,
            bytes_out: 0,
            started_at_epoch_ms: 1_766_000_000_000,
            total_connections: 0,
            failed_dials: 0,
            tx_bytes_per_sec: 0,
            rx_bytes_per_sec: 0,
            last_error: None,
        };

        let payloads = vec![
            DaemonPushPayload::DaemonStatus(DaemonStatusInfo::default()),
            DaemonPushPayload::ClusterState {
                cluster_id: ClusterId::from("dev"),
                state: ClusterConnectionState::Connected,
                version: Some("v1.35.0".to_owned()),
            },
            DaemonPushPayload::CatalogUpdated(Vec::new()),
            DaemonPushPayload::PortForwardSnapshot(vec![sample_pf.clone()]),
            DaemonPushPayload::PortForwardUpdated(sample_pf),
            DaemonPushPayload::McpStatus(McpServerState::default()),
            DaemonPushPayload::ErrorLog(AppErrorLogEntry {
                id: 1,
                timestamp_epoch_ms: 1_766_000_000_000,
                severity: AppErrorSeverity::Error,
                source: AppErrorSource::Core,
                target: "clustivo_core::daemon".to_owned(),
                error_kind: None,
                error_code: None,
                os_errno: None,
                cluster_id: None,
                message: "sample".to_owned(),
                detail: None,
                callsite: None,
                thread_name: None,
                span_trace: Vec::new(),
                session_id: None,
                app_version: None,
                schema_version: None,
                origin: AppErrorLogOrigin::Live,
                occurrence_count: 1,
                first_seen_epoch_ms: None,
                last_seen_epoch_ms: None,
            }),
            DaemonPushPayload::BreakGlassState(vec![BreakGlassUnlockState {
                cluster_id: ClusterId::from("prod"),
                cluster_name: "Prod".to_owned(),
                unlocked_at_epoch_ms: 1_766_000_000_000,
                expires_at_epoch_ms: 1_766_000_900_000,
                duration: BreakGlassDuration::Minutes15,
                reason: Some("incident".to_owned()),
            }]),
            DaemonPushPayload::WebServerStatus(WebServerState {
                running: true,
                bind_address: "127.0.0.1:8787".to_owned(),
                read_only: true,
                listen_url: Some("http://127.0.0.1:8787".to_owned()),
                ..WebServerState::default()
            }),
            DaemonPushPayload::RuntimeSecurityAlerts {
                cluster_id: ClusterId::from("prod"),
                alerts: vec![RuntimeSecurityAlert {
                    id: "rt-1".to_owned(),
                    cluster_id: ClusterId::from("prod"),
                    rule_name: "Terminal shell in container".to_owned(),
                    message: "shell spawned".to_owned(),
                    timestamp_epoch_ms: 1_766_000_000_000,
                    occurrence_count: 1,
                    ..RuntimeSecurityAlert::default()
                }],
            },
        ];

        for (idx, payload) in payloads.into_iter().enumerate() {
            let frame = ServerFrame::PushEvent {
                seq: (idx as u64) + 1,
                dropped: 0,
                payload: Arc::new(payload.clone()),
            };
            let raw = serde_json::to_string(&frame)
                .unwrap_or_else(|e| panic!("failed to serialize push payload #{idx}: {e}"));
            let decoded: ServerFrame = serde_json::from_str(&raw)
                .unwrap_or_else(|e| panic!("failed to deserialize push payload #{idx}: {e}"));
            match decoded {
                ServerFrame::PushEvent {
                    payload: decoded_payload,
                    ..
                } => assert_eq!(*decoded_payload, payload),
                other => panic!("unexpected frame: {other:?}"),
            }
        }
    }
}

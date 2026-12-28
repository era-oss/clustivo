//! Opt-In Local-First OTLP gRPC (`:4317`) + OTLP HTTP/JSON & Protobuf (`:4318`) Receiver
//! (`:traces`).
//!
//! Strict safety & privacy invariants:
//! - **OFF by default**: ZERO listening sockets are created at app startup.
//! - **Strict Loopback Only**: ALWAYS binds `127.0.0.1` (`Ipv4Addr::LOCALHOST`), NEVER `0.0.0.0`.
//! - **Bounded In-Memory Ring Buffer**: configurable `max_spans` & `max_traces` caps with FIFO
//!   eviction, secret redaction (`SafetyGuard::redact_text_secrets`), `Clear`, and atomic `0o600`
//!   JSON export.
//! - **Hardened Listeners**: DNS-rebinding `Host` header validation on HTTP, 4 MiB request body
//!   cap, 32-connection semaphore, 5s per-connection I/O timeout, bounded gzip decompression, and
//!   clean `CancellationToken` teardown releasing both ports immediately on Stop.

use std::collections::{BTreeMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use clustivo_analysis::traces::{
    build_trace_analytics_report, decode_otlp_trace_protobuf, export_traces_to_json,
    parse_otlp_trace_json,
};
use clustivo_platform::{gunzip_bounded, write_export_file_atomic};
use clustivo_types::{
    AppError, DEFAULT_OTLP_GRPC_PORT, DEFAULT_OTLP_HTTP_PORT, ErrorKind, OtlpReceiverConfig,
    OtlpReceiverStatus, TraceAnalyticsReport, TraceSpan,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore, mpsc};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::safety::SafetyGuard;

/// Strict loopback IPv4 bind address (never `0.0.0.0`).
pub const OTLP_BIND_ADDR: &str = "127.0.0.1";
/// Maximum OTLP HTTP/gRPC payload accepted per request (4 MiB).
pub const MAX_OTLP_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Maximum HTTP header block accepted per request (16 KiB).
const MAX_OTLP_HEADER_BYTES: usize = 16 * 1024;
/// Maximum concurrent HTTP/2 streams tracked per OTLP/gRPC connection.
const MAX_H2_CONCURRENT_STREAMS: usize = 64;
/// Maximum buffered HTTP/2 header+data bytes per connection (8 MiB).
const MAX_H2_CONNECTION_BUFFERED_BYTES: usize = 8 * 1024 * 1024;
/// Maximum buffered HTTP/2 header+data bytes across all connections (32 MiB).
const MAX_H2_GLOBAL_BUFFERED_BYTES: usize = 32 * 1024 * 1024;
/// RFC 7541 default/maximum HPACK dynamic table size in octets (4 KiB).
const HPACK_DEFAULT_MAX_TABLE_SIZE: usize = 4096;
/// RFC 7541 §4.1 per-entry overhead added to `name.len() + value.len()`.
const HPACK_ENTRY_OVERHEAD_BYTES: usize = 32;
/// Maximum concurrent connections per listener.
pub const MAX_OTLP_CONNECTIONS: usize = 32;
/// Per-connection I/O timeout.
pub const DEFAULT_OTLP_IO_TIMEOUT: Duration = Duration::from_secs(5);
const OTLP_SHUTDOWN_WAIT: Duration = Duration::from_secs(2);
const HTTP2_CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const OTLP_GRPC_TRACE_EXPORT_PATH: &str =
    "/opentelemetry.proto.collector.trace.v1.TraceService/Export";

// ============================================================================
// Bounded Secret-Redacted In-Memory Trace Ring Buffer
// ============================================================================

#[derive(Debug)]
struct RingInner {
    max_spans: usize,
    max_traces: usize,
    /// FIFO order of trace IDs (oldest at front).
    trace_order: VecDeque<String>,
    /// Spans grouped by trace ID.
    spans_by_trace: BTreeMap<String, Vec<TraceSpan>>,
    total_spans: usize,
    namespace_counts: BTreeMap<String, usize>,
    pod_counts: BTreeMap<String, usize>,
}

fn decrement_index_count(map: &mut BTreeMap<String, usize>, key: &str) {
    if let Some(cnt) = map.get_mut(key) {
        if *cnt <= 1 {
            map.remove(key);
        } else {
            *cnt -= 1;
        }
    }
}

fn span_ns_attr(span: &TraceSpan) -> Option<&str> {
    span.attributes
        .get("service.namespace")
        .or_else(|| span.attributes.get("k8s.namespace.name"))
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
}

fn span_pod_attr(span: &TraceSpan) -> Option<&str> {
    span.attributes
        .get("k8s.pod.name")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
}

impl RingInner {
    fn new(max_spans: usize, max_traces: usize) -> Self {
        Self {
            max_spans,
            max_traces,
            trace_order: VecDeque::new(),
            spans_by_trace: BTreeMap::new(),
            total_spans: 0,
            namespace_counts: BTreeMap::new(),
            pod_counts: BTreeMap::new(),
        }
    }

    fn record_span_indices(&mut self, span: &TraceSpan) {
        if let Some(ns) = span_ns_attr(span) {
            let ns_t = ns.trim();
            if self.namespace_counts.contains_key(ns_t) || self.namespace_counts.len() < 256 {
                *self.namespace_counts.entry(ns_t.to_owned()).or_insert(0) += 1;
            }
        }
        if let Some(pod) = span_pod_attr(span) {
            let pod_t = pod.trim();
            if self.pod_counts.contains_key(pod_t) || self.pod_counts.len() < 512 {
                *self.pod_counts.entry(pod_t.to_owned()).or_insert(0) += 1;
            }
        }
    }

    fn unrecord_span_indices(&mut self, span: &TraceSpan) {
        if let Some(ns) = span_ns_attr(span) {
            decrement_index_count(&mut self.namespace_counts, ns.trim());
        }
        if let Some(pod) = span_pod_attr(span) {
            decrement_index_count(&mut self.pod_counts, pod.trim());
        }
    }

    fn enforce_caps(&mut self) -> u64 {
        let mut dropped = 0_u64;
        while self.spans_by_trace.len() > self.max_traces || self.total_spans > self.max_spans {
            if let Some(oldest_tid) = self.trace_order.pop_front() {
                if let Some(removed) = self.spans_by_trace.remove(&oldest_tid) {
                    let n = removed.len();
                    self.total_spans = self.total_spans.saturating_sub(n);
                    dropped = dropped.saturating_add(n as u64);
                    for span in &removed {
                        self.unrecord_span_indices(span);
                    }
                }
            } else {
                break;
            }
        }
        // Edge case: a single trace has more spans than max_spans -> trim oldest spans in that trace.
        if self.total_spans > self.max_spans
            && let Some(only_tid) = self.trace_order.front().cloned()
            && let Some(mut vec) = self.spans_by_trace.remove(&only_tid)
        {
            if vec.len() > self.max_spans {
                let excess = vec.len() - self.max_spans;
                for span in vec.drain(..excess) {
                    self.unrecord_span_indices(&span);
                }
                self.total_spans = self.total_spans.saturating_sub(excess);
                dropped = dropped.saturating_add(excess as u64);
            }
            self.spans_by_trace.insert(only_tid, vec);
        }
        dropped
    }
}

/// Thread-safe bounded in-memory ring buffer storing secret-redacted OpenTelemetry spans.
#[derive(Debug)]
pub struct OtlpTraceRing {
    inner: RwLock<RingInner>,
    generation: AtomicU64,
    ingested_spans: AtomicU64,
    dropped_spans: AtomicU64,
    grpc_requests: AtomicU64,
    http_requests: AtomicU64,
    grpc_errors: AtomicU64,
    http_errors: AtomicU64,
    last_span_epoch_ms: std::sync::atomic::AtomicI64,
}

impl Default for OtlpTraceRing {
    fn default() -> Self {
        let cfg = OtlpReceiverConfig::default();
        Self::with_caps(cfg.max_spans, cfg.max_traces)
    }
}

impl OtlpTraceRing {
    /// Creates a new ring buffer with explicit bounded caps.
    #[must_use]
    pub fn with_caps(max_spans: usize, max_traces: usize) -> Self {
        let clamped_spans = max_spans.clamp(10, 100_000);
        let clamped_traces = max_traces.clamp(2, 10_000);
        Self {
            inner: RwLock::new(RingInner::new(clamped_spans, clamped_traces)),
            generation: AtomicU64::new(0),
            ingested_spans: AtomicU64::new(0),
            dropped_spans: AtomicU64::new(0),
            grpc_requests: AtomicU64::new(0),
            http_requests: AtomicU64::new(0),
            grpc_errors: AtomicU64::new(0),
            http_errors: AtomicU64::new(0),
            last_span_epoch_ms: std::sync::atomic::AtomicI64::new(0),
        }
    }

    /// Updates caps on the ring buffer and immediately evicts excess entries if lowered.
    pub fn reconfigure(&self, max_spans: usize, max_traces: usize) {
        let clamped_spans = max_spans.clamp(10, 100_000);
        let clamped_traces = max_traces.clamp(2, 10_000);
        if let Ok(mut guard) = self.inner.write() {
            guard.max_spans = clamped_spans;
            guard.max_traces = clamped_traces;
            let dropped = guard.enforce_caps();
            if dropped > 0 {
                self.dropped_spans.fetch_add(dropped, Ordering::Relaxed);
                self.generation.fetch_add(1, Ordering::Release);
            }
        }
    }

    /// Returns the configured maximum number of retained spans.
    #[must_use]
    pub fn max_spans(&self) -> usize {
        self.inner
            .read()
            .map(|g| g.max_spans)
            .unwrap_or_else(|_| OtlpReceiverConfig::default().max_spans)
    }

    /// Secret-redacts and ingests spans into the bounded ring buffer.
    pub fn push_spans(&self, spans: Vec<TraceSpan>, via_grpc: bool) -> usize {
        if via_grpc {
            self.grpc_requests.fetch_add(1, Ordering::Relaxed);
        } else {
            self.http_requests.fetch_add(1, Ordering::Relaxed);
        }
        if spans.is_empty() {
            return 0;
        }
        let count = spans.len();
        self.ingested_spans
            .fetch_add(count as u64, Ordering::Relaxed);

        let redacted: Vec<TraceSpan> = spans.into_iter().map(redact_span_secrets).collect();
        let now_ms = crate::real_helpers::current_epoch_ms();
        self.last_span_epoch_ms.store(now_ms, Ordering::Relaxed);

        if let Ok(mut guard) = self.inner.write() {
            for span in redacted {
                guard.record_span_indices(&span);
                let tid = span.trace_id.clone();
                if !guard.spans_by_trace.contains_key(&tid) {
                    guard.trace_order.push_back(tid.clone());
                }
                guard.spans_by_trace.entry(tid).or_default().push(span);
                guard.total_spans += 1;
            }
            let dropped = guard.enforce_caps();
            if dropped > 0 {
                self.dropped_spans.fetch_add(dropped, Ordering::Relaxed);
            }
            self.generation.fetch_add(1, Ordering::Release);
        }
        count
    }

    /// Empties all buffered spans and traces atomically with their indices.
    pub fn clear(&self) {
        if let Ok(mut guard) = self.inner.write() {
            guard.trace_order.clear();
            guard.spans_by_trace.clear();
            guard.namespace_counts.clear();
            guard.pod_counts.clear();
            guard.total_spans = 0;
            self.generation.fetch_add(1, Ordering::Release);
        }
    }

    /// Monotonic generation bumped on every ring mutation.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Returns a cloned snapshot of all currently retained spans.
    #[must_use]
    pub fn all_spans(&self) -> Vec<TraceSpan> {
        let Ok(guard) = self.inner.read() else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(guard.total_spans);
        for spans in guard.spans_by_trace.values() {
            out.extend(spans.iter().cloned());
        }
        out
    }

    /// Returns `(buffered_spans, buffered_traces, max_spans, max_traces)`.
    #[must_use]
    pub fn counts(&self) -> (usize, usize, usize, usize) {
        self.inner.read().map_or((0, 0, 0, 0), |g| {
            (
                g.total_spans,
                g.spans_by_trace.len(),
                g.max_spans,
                g.max_traces,
            )
        })
    }

    #[must_use]
    pub fn ingested_spans(&self) -> u64 {
        self.ingested_spans.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn dropped_spans(&self) -> u64 {
        self.dropped_spans.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn grpc_requests(&self) -> u64 {
        self.grpc_requests.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn http_requests(&self) -> u64 {
        self.http_requests.load(Ordering::Relaxed)
    }

    pub fn record_grpc_error(&self) {
        self.grpc_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_http_error(&self) {
        self.http_errors.fetch_add(1, Ordering::Relaxed);
    }

    #[must_use]
    pub fn grpc_errors(&self) -> u64 {
        self.grpc_errors.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn http_errors(&self) -> u64 {
        self.http_errors.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn last_span_epoch_ms(&self) -> Option<i64> {
        let v = self.last_span_epoch_ms.load(Ordering::Relaxed);
        (v > 0).then_some(v)
    }

    #[must_use]
    pub fn namespace_span_counts(&self) -> BTreeMap<String, usize> {
        self.inner
            .read()
            .map(|g| g.namespace_counts.clone())
            .unwrap_or_default()
    }

    #[must_use]
    pub fn pod_span_counts(&self) -> BTreeMap<String, usize> {
        self.inner
            .read()
            .map(|g| g.pod_counts.clone())
            .unwrap_or_default()
    }
}

fn redact_span_secrets(mut span: TraceSpan) -> TraceSpan {
    span.operation_name = SafetyGuard::redact_text_secrets(&span.operation_name);
    span.status_message = span
        .status_message
        .take()
        .map(|m| SafetyGuard::redact_text_secrets(&m));
    for (k, v) in &mut span.attributes {
        if is_sensitive_attr_key(k) {
            *v = "[REDACTED]".to_owned();
        } else {
            *v = SafetyGuard::redact_text_secrets(v);
        }
    }
    for (k, v) in &mut span.resource_attributes {
        if is_sensitive_attr_key(k) {
            *v = "[REDACTED]".to_owned();
        } else {
            *v = SafetyGuard::redact_text_secrets(v);
        }
    }
    for ev in &mut span.events {
        ev.name = SafetyGuard::redact_text_secrets(&ev.name);
        for (k, v) in &mut ev.attributes {
            if is_sensitive_attr_key(k) {
                *v = "[REDACTED]".to_owned();
            } else {
                *v = SafetyGuard::redact_text_secrets(v);
            }
        }
    }
    span
}

fn is_sensitive_attr_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("authorization")
        || lower.contains("password")
        || lower.contains("secret")
        || lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("cookie")
        || lower.contains("token")
}

// ============================================================================
// Opt-In Loopback OTLP gRPC + HTTP Receiver Handle
// ============================================================================

struct ActiveOtlpServer {
    cancel: CancellationToken,
    grpc_task: JoinHandle<()>,
    http_task: JoinHandle<()>,
}

/// Opt-in local OTLP receiver managing loopback gRPC (`:4317`) and HTTP (`:4318`) listeners.
///
/// Created in the **STOPPED** state (ZERO listening sockets at startup!).
pub struct OtlpLocalReceiver {
    ring: Arc<OtlpTraceRing>,
    running: Arc<AtomicBool>,
    grpc_port: Arc<AtomicU16>,
    http_port: Arc<AtomicU16>,
    last_error: Arc<RwLock<Option<String>>>,
    cached_report: RwLock<Option<(u64, TraceAnalyticsReport)>>,
    active: Mutex<Option<ActiveOtlpServer>>,
}

impl Default for OtlpLocalReceiver {
    fn default() -> Self {
        Self::new()
    }
}

impl OtlpLocalReceiver {
    /// Creates a new stopped receiver with zero open sockets.
    #[must_use]
    pub fn new() -> Self {
        Self {
            ring: Arc::new(OtlpTraceRing::default()),
            running: Arc::new(AtomicBool::new(false)),
            grpc_port: Arc::new(AtomicU16::new(DEFAULT_OTLP_GRPC_PORT)),
            http_port: Arc::new(AtomicU16::new(DEFAULT_OTLP_HTTP_PORT)),
            last_error: Arc::new(RwLock::new(None)),
            cached_report: RwLock::new(None),
            active: Mutex::new(None),
        }
    }

    /// Direct access to the underlying bounded trace ring buffer.
    #[must_use]
    pub fn ring(&self) -> Arc<OtlpTraceRing> {
        Arc::clone(&self.ring)
    }

    /// Returns `true` ONLY when loopback listeners are currently bound and serving.
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    /// Builds a current [`OtlpReceiverStatus`] snapshot.
    #[must_use]
    pub fn status(&self) -> OtlpReceiverStatus {
        let (buffered_spans, buffered_traces, max_spans, max_traces) = self.ring.counts();
        let last_error = self.last_error.read().ok().and_then(|g| g.clone());
        OtlpReceiverStatus {
            running: self.running.load(Ordering::Acquire),
            bind_address: OTLP_BIND_ADDR.to_owned(),
            grpc_port: self.grpc_port.load(Ordering::Acquire),
            http_port: self.http_port.load(Ordering::Acquire),
            max_spans,
            max_traces,
            buffered_spans,
            buffered_traces,
            dropped_spans: self.ring.dropped_spans(),
            ingested_spans: self.ring.ingested_spans(),
            grpc_requests: self.ring.grpc_requests(),
            http_requests: self.ring.http_requests(),
            last_error,
        }
    }

    /// Builds a complete [`TraceAnalyticsReport`] from currently buffered spans + status,
    /// reusing the cached report when the ring buffer generation has not changed.
    #[must_use]
    pub fn snapshot_report(&self) -> TraceAnalyticsReport {
        let ring_gen = self.ring.generation();
        let status = self.status();
        if let Ok(guard) = self.cached_report.read()
            && let Some((cached_gen, ref cached)) = *guard
            && cached_gen == ring_gen
        {
            let mut report = cached.clone();
            report.receiver = status;
            return report;
        }
        let spans = self.ring.all_spans();
        let report = build_trace_analytics_report(&spans, status);
        if let Ok(mut guard) = self.cached_report.write() {
            *guard = Some((ring_gen, report.clone()));
        }
        report
    }

    /// Best-effort synchronous stop for `Drop` paths where awaiting is unavailable.
    pub fn stop_sync(&self) {
        if let Ok(mut guard) = self.active.try_lock()
            && let Some(srv) = guard.take()
        {
            srv.cancel.cancel();
            srv.grpc_task.abort();
            srv.http_task.abort();
        }
        self.running.store(false, Ordering::Release);
    }

    /// Clears all buffered traces and returns the updated report.
    #[must_use]
    pub fn clear_traces(&self) -> TraceAnalyticsReport {
        self.ring.clear();
        self.snapshot_report()
    }

    /// Exports the current trace analytics report atomically to `path` (`0o600` private file).
    pub fn export_json(&self, path: &Path) -> Result<(usize, usize), AppError> {
        let report = self.snapshot_report();
        let json = export_traces_to_json(&report)
            .map_err(|e| AppError::internal(format!("OTLP JSON export failed: {e}")))?;
        write_export_file_atomic(path, json.as_bytes())?;
        Ok((report.total_traces, report.total_spans))
    }

    /// Starts the local loopback OTLP gRPC & HTTP listeners on `127.0.0.1`.
    ///
    /// If already running, cleanly stops the previous listeners first before rebinding.
    pub async fn start(
        &self,
        config: OtlpReceiverConfig,
        notify_tx: Option<mpsc::Sender<()>>,
    ) -> Result<OtlpReceiverStatus, AppError> {
        if config.grpc_port != 0 && config.grpc_port == config.http_port {
            return Err(AppError::validation(
                "OTLP gRPC port and HTTP port must be distinct",
            ));
        }

        // Stop any existing listeners cleanly first.
        self.stop().await;

        let clamped = config.clamped();
        self.ring.reconfigure(clamped.max_spans, clamped.max_traces);

        // STRICT LOOPBACK ONLY: Ipv4Addr::LOCALHOST (127.0.0.1) — NEVER 0.0.0.0!
        let grpc_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, clamped.grpc_port));
        let http_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, clamped.http_port));

        let grpc_listener = TcpListener::bind(grpc_addr).await.map_err(|e| {
            let msg = format!("failed binding OTLP gRPC listener on {grpc_addr}: {e}");
            if let Ok(mut err_guard) = self.last_error.write() {
                *err_guard = Some(msg.clone());
            }
            AppError::new(ErrorKind::Network, msg)
        })?;
        let http_listener = TcpListener::bind(http_addr).await.map_err(|e| {
            let msg = format!("failed binding OTLP HTTP listener on {http_addr}: {e}");
            if let Ok(mut err_guard) = self.last_error.write() {
                *err_guard = Some(msg.clone());
            }
            AppError::new(ErrorKind::Network, msg)
        })?;

        let actual_grpc_port = grpc_listener
            .local_addr()
            .map_or(clamped.grpc_port, |a| a.port());
        let actual_http_port = http_listener
            .local_addr()
            .map_or(clamped.http_port, |a| a.port());

        if let Ok(mut err_guard) = self.last_error.write() {
            *err_guard = None;
        }
        self.grpc_port.store(actual_grpc_port, Ordering::Release);
        self.http_port.store(actual_http_port, Ordering::Release);
        self.running.store(true, Ordering::Release);

        let cancel = CancellationToken::new();
        let grpc_cancel = cancel.clone();
        let http_cancel = cancel.clone();
        let grpc_ring = Arc::clone(&self.ring);
        let http_ring = Arc::clone(&self.ring);
        let grpc_notify = notify_tx.clone();
        let http_notify = notify_tx;

        let grpc_task = tokio::spawn(async move {
            run_grpc_accept_loop(grpc_listener, grpc_ring, grpc_notify, grpc_cancel).await;
        });
        let http_task = tokio::spawn(async move {
            run_http_accept_loop(http_listener, http_ring, http_notify, http_cancel).await;
        });

        let mut active = self.active.lock().await;
        *active = Some(ActiveOtlpServer {
            cancel,
            grpc_task,
            http_task,
        });
        drop(active);

        Ok(self.status())
    }

    /// Cleanly stops both loopback listeners and awaits socket release.
    pub async fn stop(&self) -> OtlpReceiverStatus {
        let taken = {
            let mut active = self.active.lock().await;
            active.take()
        };
        if let Some(srv) = taken {
            srv.cancel.cancel();
            drop(
                tokio::time::timeout(OTLP_SHUTDOWN_WAIT, async {
                    drop(srv.grpc_task.await);
                    drop(srv.http_task.await);
                })
                .await,
            );
        }
        self.running.store(false, Ordering::Release);
        self.status()
    }
}

impl Drop for OtlpLocalReceiver {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.active.try_lock()
            && let Some(srv) = guard.take()
        {
            srv.cancel.cancel();
            srv.grpc_task.abort();
            srv.http_task.abort();
        }
        self.running.store(false, Ordering::Release);
    }
}

// ============================================================================
// Loopback OTLP/HTTP Server (`POST /v1/traces` JSON + Protobuf)
// ============================================================================

async fn run_http_accept_loop(
    listener: TcpListener,
    ring: Arc<OtlpTraceRing>,
    notify_tx: Option<mpsc::Sender<()>>,
    cancel: CancellationToken,
) {
    let sem = Arc::new(Semaphore::new(MAX_OTLP_CONNECTIONS));
    loop {
        tokio::select! {
            () = cancel.cancelled() => break,
            accept_res = listener.accept() => {
                let Ok((mut stream, _peer)) = accept_res else {
                    continue;
                };
                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                    drop(
                        tokio::time::timeout(
                            Duration::from_millis(200),
                            stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
                        )
                        .await,
                    );
                    continue;
                };
                let conn_ring = Arc::clone(&ring);
                let conn_notify = notify_tx.clone();
                let conn_cancel = cancel.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    tokio::select! {
                        () = conn_cancel.cancelled() => {}
                        () = handle_http_connection(stream, conn_ring, conn_notify) => {}
                    }
                });
            }
        }
    }
}

async fn handle_http_connection(
    mut stream: TcpStream,
    ring: Arc<OtlpTraceRing>,
    notify_tx: Option<mpsc::Sender<()>>,
) {
    let Ok(req_res) =
        tokio::time::timeout(DEFAULT_OTLP_IO_TIMEOUT, read_http_request(&mut stream)).await
    else {
        drop(
            write_http_response(
                &mut stream,
                408,
                "application/json",
                b"{\"error\":\"timeout\"}",
            )
            .await,
        );
        return;
    };

    let req = match req_res {
        Ok(r) => r,
        Err((status, msg)) => {
            let body = format!("{{\"error\":\"{msg}\"}}");
            drop(
                write_http_response(&mut stream, status, "application/json", body.as_bytes()).await,
            );
            return;
        }
    };

    // DNS-rebinding guard: reject non-loopback Host headers.
    if let Some(host) = req.headers.get("host")
        && !is_loopback_host_header(host)
    {
        drop(
            write_http_response(
                &mut stream,
                403,
                "application/json",
                b"{\"error\":\"non-loopback Host header rejected\"}",
            )
            .await,
        );
        return;
    }

    let path = req.path.split('?').next().unwrap_or(req.path.as_str());
    if req.method.eq_ignore_ascii_case("GET") && (path == "/healthz" || path == "/") {
        drop(
            write_http_response(&mut stream, 200, "application/json", b"{\"status\":\"ok\"}").await,
        );
        return;
    }
    if req.method.eq_ignore_ascii_case("OPTIONS") {
        drop(write_http_response(&mut stream, 204, "text/plain", b"").await);
        return;
    }
    if !req.method.eq_ignore_ascii_case("POST") || path != "/v1/traces" {
        drop(
            write_http_response(
                &mut stream,
                404,
                "application/json",
                b"{\"error\":\"expected POST /v1/traces\"}",
            )
            .await,
        );
        return;
    }

    // Optional gzip decompression (zip-bomb bounded).
    let payload = if req
        .headers
        .get("content-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("gzip"))
    {
        match gunzip_bounded(&req.body, MAX_OTLP_BODY_BYTES) {
            Ok(b) => b,
            Err(e) => {
                let msg = format!("{{\"error\":\"{}\"}}", e.message.replace('"', "'"));
                drop(
                    write_http_response(&mut stream, 400, "application/json", msg.as_bytes()).await,
                );
                return;
            }
        }
    } else {
        req.body
    };

    let content_type = req
        .headers
        .get("content-type")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let is_protobuf = content_type.contains("application/x-protobuf")
        || content_type.contains("application/protobuf");

    let decoded = if is_protobuf {
        decode_otlp_trace_protobuf(&payload)
    } else {
        parse_otlp_trace_json(&payload)
    };

    match decoded {
        Ok(spans) => {
            ring.push_spans(spans, false);
            if let Some(tx) = notify_tx {
                let _res = tx.try_send(());
            }
            if is_protobuf {
                drop(write_http_response(&mut stream, 200, "application/x-protobuf", b"").await);
            } else {
                drop(
                    write_http_response(
                        &mut stream,
                        200,
                        "application/json",
                        b"{\"partialSuccess\":{}}",
                    )
                    .await,
                );
            }
        }
        Err(err) => {
            ring.record_http_error();
            let body = format!("{{\"error\":\"{}\"}}", err.replace('"', "'"));
            drop(write_http_response(&mut stream, 400, "application/json", body.as_bytes()).await);
        }
    }
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

async fn read_http_request(stream: &mut TcpStream) -> Result<ParsedHttpRequest, (u16, String)> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0_u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_OTLP_HEADER_BYTES {
            return Err((431, "HTTP headers too large".to_owned()));
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|_| (400, "failed reading HTTP headers".to_owned()))?;
        if n == 0 {
            return Err((400, "unexpected EOF while reading headers".to_owned()));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_text = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| (400, "non-UTF8 HTTP headers".to_owned()))?;
    let mut lines = header_text.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| (400, "missing HTTP request line".to_owned()))?;
    let mut req_parts = request_line.split_whitespace();
    let method = req_parts
        .next()
        .ok_or_else(|| (400, "missing HTTP method".to_owned()))?
        .to_owned();
    let path = req_parts
        .next()
        .ok_or_else(|| (400, "missing HTTP path".to_owned()))?
        .to_owned();

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    let mut body = buf[header_end + 4..].to_vec();
    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));

    if is_chunked {
        while !body.windows(5).any(|w| w == b"0\r\n\r\n") {
            if body.len() > MAX_OTLP_BODY_BYTES + 4096 {
                return Err((413, "OTLP payload too large".to_owned()));
            }
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|_| (400, "failed reading chunked body".to_owned()))?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body = decode_http_chunked(&body)?;
    } else if let Some(cl_raw) = headers.get("content-length") {
        let content_len = cl_raw
            .parse::<usize>()
            .map_err(|_| (400, "invalid Content-Length".to_owned()))?;
        if content_len > MAX_OTLP_BODY_BYTES {
            return Err((413, "OTLP payload exceeds 4 MiB limit".to_owned()));
        }
        while body.len() < content_len {
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|_| (400, "failed reading HTTP body".to_owned()))?;
            if n == 0 {
                return Err((400, "truncated HTTP body".to_owned()));
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(content_len);
    }

    Ok(ParsedHttpRequest {
        method,
        path,
        headers,
        body,
    })
}

fn decode_http_chunked(raw: &[u8]) -> Result<Vec<u8>, (u16, String)> {
    let mut out = Vec::new();
    let mut pos = 0_usize;
    while pos < raw.len() {
        let Some(crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let len_str = std::str::from_utf8(&raw[pos..pos + crlf])
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(len_str, 16)
            .map_err(|_| (400, "invalid HTTP chunk size".to_owned()))?;
        pos += crlf + 2;
        if chunk_len == 0 {
            break;
        }
        if out.len().saturating_add(chunk_len) > MAX_OTLP_BODY_BYTES {
            return Err((413, "OTLP chunked payload exceeds 4 MiB limit".to_owned()));
        }
        let end = pos.saturating_add(chunk_len).min(raw.len());
        out.extend_from_slice(&raw[pos..end]);
        pos = end.saturating_add(2);
    }
    Ok(out)
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let hdr = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(hdr.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await
}

fn is_loopback_host_header(host: &str) -> bool {
    let trimmed = host.trim();
    let bare = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        trimmed.split(':').next().unwrap_or("")
    };
    bare.eq_ignore_ascii_case("localhost")
        || bare == "127.0.0.1"
        || bare == "::1"
        || bare
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

// ============================================================================
// Loopback OTLP/gRPC Server (HTTP/2 h2c `TraceService/Export`)
// ============================================================================

async fn run_grpc_accept_loop(
    listener: TcpListener,
    ring: Arc<OtlpTraceRing>,
    notify_tx: Option<mpsc::Sender<()>>,
    cancel: CancellationToken,
) {
    let sem = Arc::new(Semaphore::new(MAX_OTLP_CONNECTIONS));
    let global_buffered = Arc::new(AtomicUsize::new(0));
    loop {
        tokio::select! {
            () = cancel.cancelled() => break,
            accept_res = listener.accept() => {
                let Ok((stream, _peer)) = accept_res else {
                    continue;
                };
                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let conn_ring = Arc::clone(&ring);
                let conn_notify = notify_tx.clone();
                let conn_cancel = cancel.clone();
                let conn_global_buffered = Arc::clone(&global_buffered);
                tokio::spawn(async move {
                    let _permit = permit;
                    tokio::select! {
                        () = conn_cancel.cancelled() => {}
                        () = handle_grpc_http2_connection(
                            stream,
                            conn_ring,
                            conn_notify,
                            conn_global_buffered,
                        ) => {}
                    }
                });
            }
        }
    }
}

struct H2BufferedAccount {
    conn_bytes: usize,
    global_bytes: Arc<AtomicUsize>,
}

impl H2BufferedAccount {
    fn new(global_bytes: Arc<AtomicUsize>) -> Self {
        Self {
            conn_bytes: 0,
            global_bytes,
        }
    }

    fn try_reserve(&mut self, amount: usize) -> bool {
        if amount == 0 {
            return true;
        }
        let Some(next_conn) = self.conn_bytes.checked_add(amount) else {
            return false;
        };
        if next_conn > MAX_H2_CONNECTION_BUFFERED_BYTES {
            return false;
        }
        let mut cur = self.global_bytes.load(Ordering::Relaxed);
        loop {
            let Some(next_global) = cur.checked_add(amount) else {
                return false;
            };
            if next_global > MAX_H2_GLOBAL_BUFFERED_BYTES {
                return false;
            }
            match self.global_bytes.compare_exchange_weak(
                cur,
                next_global,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    self.conn_bytes = next_conn;
                    return true;
                }
                Err(actual) => cur = actual,
            }
        }
    }

    fn release(&mut self, amount: usize) {
        if amount == 0 {
            return;
        }
        let actual = amount.min(self.conn_bytes);
        self.conn_bytes -= actual;
        self.global_bytes.fetch_sub(actual, Ordering::AcqRel);
    }

    fn release_stream(&mut self, st: &H2StreamState) {
        self.release(st.buffered_bytes());
    }
}

impl Drop for H2BufferedAccount {
    fn drop(&mut self) {
        if self.conn_bytes > 0 {
            self.global_bytes
                .fetch_sub(self.conn_bytes, Ordering::AcqRel);
            self.conn_bytes = 0;
        }
    }
}

#[derive(Default)]
struct H2StreamState {
    headers_block: Vec<u8>,
    headers_complete: bool,
    path: Option<String>,
    grpc_encoding: Option<String>,
    data: Vec<u8>,
}

impl H2StreamState {
    fn buffered_bytes(&self) -> usize {
        self.headers_block.len().saturating_add(self.data.len())
    }
}

async fn handle_grpc_http2_connection(
    mut stream: TcpStream,
    ring: Arc<OtlpTraceRing>,
    notify_tx: Option<mpsc::Sender<()>>,
    global_buffered: Arc<AtomicUsize>,
) {
    // 1. Verify 24-byte HTTP/2 cleartext preface (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`).
    let mut preface = [0_u8; 24];
    let Ok(Ok(_)) =
        tokio::time::timeout(DEFAULT_OTLP_IO_TIMEOUT, stream.read_exact(&mut preface)).await
    else {
        return;
    };
    if &preface != HTTP2_CLIENT_PREFACE {
        return;
    }

    // 2. Send server SETTINGS frame advertising SETTINGS_MAX_CONCURRENT_STREAMS.
    let mut settings_payload = [0_u8; 6];
    settings_payload[0..2].copy_from_slice(&0x0003_u16.to_be_bytes());
    settings_payload[2..6].copy_from_slice(&(MAX_H2_CONCURRENT_STREAMS as u32).to_be_bytes());
    if write_h2_frame(&mut stream, 0x04, 0x00, 0, &settings_payload)
        .await
        .is_err()
    {
        return;
    }

    let mut dyn_table: Vec<(String, String)> = Vec::new();
    let mut dyn_max_size: usize = HPACK_DEFAULT_MAX_TABLE_SIZE;
    let mut streams: BTreeMap<u32, H2StreamState> = BTreeMap::new();
    let mut buf_account = H2BufferedAccount::new(global_buffered);

    loop {
        let mut hdr = [0_u8; 9];
        let Ok(read_res) =
            tokio::time::timeout(Duration::from_secs(30), stream.read_exact(&mut hdr)).await
        else {
            break;
        };
        if read_res.is_err() {
            break;
        }

        let length =
            ((usize::from(hdr[0])) << 16) | ((usize::from(hdr[1])) << 8) | usize::from(hdr[2]);
        let frame_type = hdr[3];
        let flags = hdr[4];
        let stream_id = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);

        if length > MAX_OTLP_BODY_BYTES {
            drop(send_h2_goaway(&mut stream, 0, 0x06).await); // FRAME_SIZE_ERROR
            break;
        }

        let mut payload = vec![0_u8; length];
        if length > 0 {
            let Ok(Ok(_)) =
                tokio::time::timeout(DEFAULT_OTLP_IO_TIMEOUT, stream.read_exact(&mut payload))
                    .await
            else {
                break;
            };
        }

        match frame_type {
            // SETTINGS
            0x04 => {
                if flags & 0x01 == 0
                    && write_h2_frame(&mut stream, 0x04, 0x01, 0, &[])
                        .await
                        .is_err()
                {
                    break;
                }
            }
            // PING
            0x06 => {
                if flags & 0x01 == 0 && payload.len() == 8 {
                    drop(write_h2_frame(&mut stream, 0x06, 0x01, 0, &payload).await);
                }
            }
            // GOAWAY
            0x07 => break,
            // RST_STREAM
            0x03 => {
                if let Some(removed) = streams.remove(&stream_id) {
                    buf_account.release_stream(&removed);
                }
            }
            // WINDOW_UPDATE / PRIORITY
            0x08 | 0x02 => {}
            // HEADERS / CONTINUATION
            0x01 | 0x09 => {
                if stream_id == 0 {
                    break;
                }
                let frag = extract_h2_header_fragment(frame_type, flags, &payload);
                if !streams.contains_key(&stream_id) && streams.len() >= MAX_H2_CONCURRENT_STREAMS {
                    // Keep HPACK `dyn_table` synchronized before dropping the stream!
                    // Multi-frame CONTINUATION headers past the cap close the connection via
                    // `GOAWAY(ENHANCE_YOUR_CALM)` instead of corrupting dynamic table state.
                    if flags & 0x04 != 0 {
                        let _ =
                            decode_hpack_block_with_limit(frag, &mut dyn_table, &mut dyn_max_size);
                        let err_code = 0x07_u32.to_be_bytes(); // REFUSED_STREAM
                        drop(write_h2_frame(&mut stream, 0x03, 0x00, stream_id, &err_code).await);
                        continue;
                    }
                    let mut goaway = Vec::with_capacity(8);
                    goaway.extend_from_slice(&0_u32.to_be_bytes());
                    goaway.extend_from_slice(&0x0b_u32.to_be_bytes()); // ENHANCE_YOUR_CALM
                    drop(write_h2_frame(&mut stream, 0x07, 0x00, 0, &goaway).await);
                    break;
                }
                if !buf_account.try_reserve(frag.len()) {
                    if let Some(removed) = streams.remove(&stream_id) {
                        buf_account.release_stream(&removed);
                    }
                    drop(send_grpc_response(&mut stream, stream_id, 8, false).await);
                    continue;
                }
                let st = streams.entry(stream_id).or_default();
                if st.headers_block.len().saturating_add(frag.len()) > MAX_OTLP_HEADER_BYTES {
                    buf_account.release(frag.len());
                    if let Some(removed) = streams.remove(&stream_id) {
                        buf_account.release_stream(&removed);
                    }
                    continue;
                }
                st.headers_block.extend_from_slice(frag);
                if flags & 0x04 != 0 {
                    // END_HEADERS
                    st.headers_complete = true;
                    let decoded_hdrs = decode_hpack_block_with_limit(
                        &st.headers_block,
                        &mut dyn_table,
                        &mut dyn_max_size,
                    );
                    for (k, v) in decoded_hdrs {
                        if k == ":path" {
                            st.path = Some(v);
                        } else if k == "grpc-encoding" {
                            st.grpc_encoding = Some(v);
                        }
                    }
                }
                if frame_type == 0x01 && flags & 0x01 != 0 {
                    // END_STREAM on HEADERS (empty body)
                    if let Some(done) = streams.remove(&stream_id) {
                        buf_account.release_stream(&done);
                        if finish_grpc_stream(&mut stream, stream_id, done, &ring, &notify_tx)
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            // DATA
            0x00 => {
                if stream_id == 0 {
                    break;
                }
                let data_slice = extract_h2_data_slice(flags, &payload);
                let mut overflow = false;
                if streams.contains_key(&stream_id) {
                    if !buf_account.try_reserve(data_slice.len()) {
                        overflow = true;
                    } else if let Some(st) = streams.get_mut(&stream_id) {
                        if st.data.len().saturating_add(data_slice.len()) > MAX_OTLP_BODY_BYTES {
                            buf_account.release(data_slice.len());
                            overflow = true;
                        } else {
                            st.data.extend_from_slice(data_slice);
                        }
                    } else {
                        buf_account.release(data_slice.len());
                    }
                }
                if overflow {
                    if let Some(removed) = streams.remove(&stream_id) {
                        buf_account.release_stream(&removed);
                    }
                    drop(send_grpc_response(&mut stream, stream_id, 8, false).await); // RESOURCE_EXHAUSTED
                    continue;
                }
                if !data_slice.is_empty() {
                    let inc = (data_slice.len() as u32).to_be_bytes();
                    drop(write_h2_frame(&mut stream, 0x08, 0x00, 0, &inc).await);
                    drop(write_h2_frame(&mut stream, 0x08, 0x00, stream_id, &inc).await);
                }
                if flags & 0x01 != 0
                    && let Some(done) = streams.remove(&stream_id)
                {
                    buf_account.release_stream(&done);
                    if finish_grpc_stream(&mut stream, stream_id, done, &ring, &notify_tx)
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
            _ => {}
        }
    }
}

async fn finish_grpc_stream(
    stream: &mut TcpStream,
    stream_id: u32,
    st: H2StreamState,
    ring: &Arc<OtlpTraceRing>,
    notify_tx: &Option<mpsc::Sender<()>>,
) -> std::io::Result<()> {
    let path_ok = st
        .path
        .as_deref()
        .is_some_and(|p| p == OTLP_GRPC_TRACE_EXPORT_PATH);
    if !path_ok {
        return send_grpc_response(stream, stream_id, 12, false).await; // UNIMPLEMENTED
    }

    let is_gzip = st
        .grpc_encoding
        .as_deref()
        .is_some_and(|e| e.eq_ignore_ascii_case("gzip"));

    let messages = match parse_grpc_frames(&st.data, is_gzip) {
        Ok(m) => m,
        Err(_) => {
            ring.record_grpc_error();
            return send_grpc_response(stream, stream_id, 3, false).await; // INVALID_ARGUMENT
        }
    };

    let max_spans = ring.max_spans();
    let mut all_spans = Vec::new();
    for msg in messages {
        match decode_otlp_trace_protobuf(&msg) {
            Ok(spans) => {
                if all_spans.len() >= max_spans {
                    continue;
                }
                let remaining = max_spans - all_spans.len();
                all_spans.extend(spans.into_iter().take(remaining));
            }
            Err(_) => {
                ring.record_grpc_error();
                return send_grpc_response(stream, stream_id, 3, false).await;
            }
        }
    }

    ring.push_spans(all_spans, true);
    if let Some(tx) = notify_tx {
        let _res = tx.try_send(());
    }
    send_grpc_response(stream, stream_id, 0, true).await
}

fn parse_grpc_frames(raw: &[u8], gzip_allowed: bool) -> Result<Vec<Vec<u8>>, String> {
    let mut out = Vec::new();
    let mut pos = 0_usize;
    let mut remaining_budget = MAX_OTLP_BODY_BYTES;
    while pos < raw.len() {
        if pos + 5 > raw.len() {
            return Err("truncated gRPC frame header".to_owned());
        }
        let compressed = raw[pos];
        let msg_len =
            u32::from_be_bytes([raw[pos + 1], raw[pos + 2], raw[pos + 3], raw[pos + 4]]) as usize;
        pos += 5;
        let end = pos
            .checked_add(msg_len)
            .ok_or_else(|| "gRPC frame length overflow".to_owned())?;
        if end > raw.len() || msg_len > MAX_OTLP_BODY_BYTES {
            return Err("truncated or oversized gRPC frame".to_owned());
        }
        let slice = &raw[pos..end];
        pos = end;
        if compressed == 1 {
            if !gzip_allowed {
                return Err("compressed gRPC frame without gzip encoding".to_owned());
            }
            let decompressed = gunzip_bounded(slice, remaining_budget).map_err(|e| e.message)?;
            if decompressed.len() > remaining_budget {
                return Err("cumulative decompressed gRPC payload exceeds limit".to_owned());
            }
            remaining_budget -= decompressed.len();
            out.push(decompressed);
        } else if compressed == 0 {
            if slice.len() > remaining_budget {
                return Err("cumulative gRPC payload exceeds limit".to_owned());
            }
            remaining_budget -= slice.len();
            out.push(slice.to_vec());
        } else {
            return Err("invalid gRPC compression flag".to_owned());
        }
    }
    Ok(out)
}

async fn send_grpc_response(
    stream: &mut TcpStream,
    stream_id: u32,
    grpc_status: u8,
    include_empty_body: bool,
) -> std::io::Result<()> {
    // Response HEADERS: :status = 200 (indexed 8), content-type = application/grpc (literal)
    let mut resp_hdrs = vec![0x88]; // :status: 200
    encode_hpack_literal(&mut resp_hdrs, "content-type", "application/grpc");
    write_h2_frame(stream, 0x01, 0x04, stream_id, &resp_hdrs).await?; // END_HEADERS

    if include_empty_body {
        // 5-byte gRPC frame with empty ExportTraceServiceResponse protobuf payload.
        write_h2_frame(stream, 0x00, 0x00, stream_id, &[0, 0, 0, 0, 0]).await?;
    }

    // Trailers HEADERS: grpc-status: <code> with END_STREAM | END_HEADERS (0x05)
    let mut trailers = Vec::new();
    let code_str = grpc_status.to_string();
    encode_hpack_literal(&mut trailers, "grpc-status", &code_str);
    write_h2_frame(stream, 0x01, 0x05, stream_id, &trailers).await?;
    stream.flush().await
}

async fn send_h2_goaway(
    stream: &mut TcpStream,
    last_stream_id: u32,
    error_code: u32,
) -> std::io::Result<()> {
    let mut payload = [0_u8; 8];
    payload[0..4].copy_from_slice(&(last_stream_id & 0x7fff_ffff).to_be_bytes());
    payload[4..8].copy_from_slice(&error_code.to_be_bytes());
    write_h2_frame(stream, 0x07, 0x00, 0, &payload).await
}

async fn write_h2_frame(
    stream: &mut TcpStream,
    frame_type: u8,
    flags: u8,
    stream_id: u32,
    payload: &[u8],
) -> std::io::Result<()> {
    let len = payload.len();
    let mut hdr = [0_u8; 9];
    hdr[0] = ((len >> 16) & 0xff) as u8;
    hdr[1] = ((len >> 8) & 0xff) as u8;
    hdr[2] = (len & 0xff) as u8;
    hdr[3] = frame_type;
    hdr[4] = flags;
    hdr[5..9].copy_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
    stream.write_all(&hdr).await?;
    if !payload.is_empty() {
        stream.write_all(payload).await?;
    }
    Ok(())
}

fn extract_h2_header_fragment(frame_type: u8, flags: u8, payload: &[u8]) -> &[u8] {
    let mut start = 0_usize;
    let mut end = payload.len();
    if frame_type == 0x01 {
        if flags & 0x08 != 0 && !payload.is_empty() {
            let pad = usize::from(payload[0]);
            start += 1;
            end = end.saturating_sub(pad);
        }
        if flags & 0x20 != 0 {
            start = start.saturating_add(5);
        }
    }
    if start >= end {
        &[]
    } else {
        &payload[start..end]
    }
}

fn extract_h2_data_slice(flags: u8, payload: &[u8]) -> &[u8] {
    if flags & 0x08 != 0 && !payload.is_empty() {
        let pad = usize::from(payload[0]);
        let end = payload.len().saturating_sub(pad);
        if end > 1 {
            return &payload[1..end];
        }
        return &[];
    }
    payload
}

// ============================================================================
// Minimal RFC 7541 HPACK Encoder & Decoder (Static + Dynamic + Literal/Huffman)
// ============================================================================

fn encode_hpack_literal(out: &mut Vec<u8>, name: &str, value: &str) {
    out.push(0x00); // Literal Header Field without Indexing — New Name
    encode_hpack_int(out, 7, 0x00, name.len());
    out.extend_from_slice(name.as_bytes());
    encode_hpack_int(out, 7, 0x00, value.len());
    out.extend_from_slice(value.as_bytes());
}

fn encode_hpack_int(out: &mut Vec<u8>, prefix_bits: u8, prefix_mask: u8, mut val: usize) {
    let max_prefix = (1_usize << prefix_bits) - 1;
    if val < max_prefix {
        out.push(prefix_mask | (val as u8));
    } else {
        out.push(prefix_mask | (max_prefix as u8));
        val -= max_prefix;
        while val >= 128 {
            out.push(((val & 0x7f) as u8) | 0x80);
            val >>= 7;
        }
        out.push(val as u8);
    }
}

fn hpack_entry_size(k: &str, v: &str) -> usize {
    k.len()
        .saturating_add(v.len())
        .saturating_add(HPACK_ENTRY_OVERHEAD_BYTES)
}

fn hpack_evict_to_fit(dyn_table: &mut Vec<(String, String)>, max_bytes: usize) {
    let mut total: usize = dyn_table.iter().fold(0_usize, |acc, (k, v)| {
        acc.saturating_add(hpack_entry_size(k, v))
    });
    while total > max_bytes {
        let Some((k, v)) = dyn_table.pop() else {
            break;
        };
        total = total.saturating_sub(hpack_entry_size(&k, &v));
    }
}

#[cfg(test)]
fn decode_hpack_block(
    block: &[u8],
    dyn_table: &mut Vec<(String, String)>,
) -> Vec<(String, String)> {
    let mut max_size = HPACK_DEFAULT_MAX_TABLE_SIZE;
    decode_hpack_block_with_limit(block, dyn_table, &mut max_size)
}

fn decode_hpack_block_with_limit(
    block: &[u8],
    dyn_table: &mut Vec<(String, String)>,
    dyn_max_size: &mut usize,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut pos = 0_usize;

    while pos < block.len() {
        let first = block[pos];
        if first & 0x80 != 0 {
            // Indexed Header Field
            let Some(idx) = decode_hpack_int(block, &mut pos, 7) else {
                break;
            };
            if let Some((k, v)) = lookup_hpack_index(idx, dyn_table) {
                out.push((k, v));
            }
        } else if first & 0x40 != 0 {
            // Literal Header Field with Incremental Indexing
            let Some(name_idx) = decode_hpack_int(block, &mut pos, 6) else {
                break;
            };
            let Some((k, v)) = decode_hpack_name_val(block, &mut pos, name_idx, dyn_table) else {
                break;
            };
            let entry_size = hpack_entry_size(&k, &v);
            if entry_size > *dyn_max_size {
                // RFC 7541 §4.4: entry larger than max table size clears the table.
                dyn_table.clear();
            } else {
                dyn_table.insert(0, (k.clone(), v.clone()));
                hpack_evict_to_fit(dyn_table, *dyn_max_size);
                if dyn_table.len() > 128 {
                    dyn_table.truncate(128);
                }
            }
            out.push((k, v));
        } else if first & 0x20 != 0 {
            // Dynamic Table Size Update
            let Some(new_size) = decode_hpack_int(block, &mut pos, 5) else {
                break;
            };
            *dyn_max_size = new_size.min(HPACK_DEFAULT_MAX_TABLE_SIZE);
            hpack_evict_to_fit(dyn_table, *dyn_max_size);
        } else {
            // Literal Header Field without Indexing (0x00) or Never Indexed (0x10)
            let Some(name_idx) = decode_hpack_int(block, &mut pos, 4) else {
                break;
            };
            let Some((k, v)) = decode_hpack_name_val(block, &mut pos, name_idx, dyn_table) else {
                break;
            };
            out.push((k, v));
        }
    }
    out
}

fn decode_hpack_name_val(
    block: &[u8],
    pos: &mut usize,
    name_idx: usize,
    dyn_table: &[(String, String)],
) -> Option<(String, String)> {
    let name = if name_idx == 0 {
        decode_hpack_string(block, pos)?
    } else {
        lookup_hpack_index(name_idx, dyn_table)?.0
    };
    let val = decode_hpack_string(block, pos)?;
    Some((name, val))
}

fn decode_hpack_int(block: &[u8], pos: &mut usize, prefix_bits: u8) -> Option<usize> {
    if *pos >= block.len() {
        return None;
    }
    let mask = ((1_u16 << prefix_bits) - 1) as u8;
    let mut val = usize::from(block[*pos] & mask);
    *pos += 1;
    if val < usize::from(mask) {
        return Some(val);
    }
    let mut m = 0_u32;
    loop {
        if *pos >= block.len() || m > 28 {
            return None;
        }
        let b = block[*pos];
        *pos += 1;
        val = val.checked_add(usize::from(b & 0x7f).checked_shl(m)?)?;
        if b & 0x80 == 0 {
            return Some(val);
        }
        m += 7;
    }
}

fn decode_hpack_string(block: &[u8], pos: &mut usize) -> Option<String> {
    if *pos >= block.len() {
        return None;
    }
    let huffman = block[*pos] & 0x80 != 0;
    let len = decode_hpack_int(block, pos, 7)?;
    let end = pos.checked_add(len)?;
    if end > block.len() {
        return None;
    }
    let slice = &block[*pos..end];
    *pos = end;
    if huffman {
        decode_hpack_huffman(slice)
    } else {
        Some(String::from_utf8_lossy(slice).into_owned())
    }
}

fn lookup_hpack_index(idx: usize, dyn_table: &[(String, String)]) -> Option<(String, String)> {
    if idx == 0 {
        return None;
    }
    if idx <= HPACK_STATIC_TABLE.len() {
        let (k, v) = HPACK_STATIC_TABLE[idx - 1];
        return Some((k.to_owned(), v.to_owned()));
    }
    dyn_table.get(idx - HPACK_STATIC_TABLE.len() - 1).cloned()
}

const HPACK_STATIC_TABLE: &[(&str, &str)] = &[
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

/// RFC 7541 Appendix B Huffman codes for printable ASCII (0x20..=0x7e) so standard HTTP/2
/// gRPC clients (`tonic`, `grpc-go`, `grpc-python`, `opentelemetry-otlp`, `grpcurl`) decode cleanly.
const RFC7541_ASCII_HUFFMAN: &[(u8, u32, u8)] = &[
    (b' ', 0x14, 6),
    (b'!', 0x3f8, 10),
    (b'"', 0x3f9, 10),
    (b'#', 0xffa, 12),
    (b'$', 0x1ff9, 13),
    (b'%', 0x15, 6),
    (b'&', 0xf8, 8),
    (b'\'', 0x7fa, 11),
    (b'(', 0x3fa, 10),
    (b')', 0x3fb, 10),
    (b'*', 0xf9, 8),
    (b'+', 0x7fb, 11),
    (b',', 0xfa, 8),
    (b'-', 0x16, 6),
    (b'.', 0x17, 6),
    (b'/', 0x18, 6),
    (b'0', 0x00, 5),
    (b'1', 0x01, 5),
    (b'2', 0x02, 5),
    (b'3', 0x19, 6),
    (b'4', 0x1a, 6),
    (b'5', 0x1b, 6),
    (b'6', 0x1c, 6),
    (b'7', 0x1d, 6),
    (b'8', 0x1e, 6),
    (b'9', 0x1f, 6),
    (b':', 0x5c, 7),
    (b';', 0xfb, 8),
    (b'<', 0x7ffc, 15),
    (b'=', 0x20, 6),
    (b'>', 0xffb, 12),
    (b'?', 0x3fc, 10),
    (b'@', 0x1ffa, 13),
    (b'A', 0x21, 6),
    (b'B', 0x5d, 7),
    (b'C', 0x5e, 7),
    (b'D', 0x5f, 7),
    (b'E', 0x60, 7),
    (b'F', 0x61, 7),
    (b'G', 0x62, 7),
    (b'H', 0x63, 7),
    (b'I', 0x64, 7),
    (b'J', 0x65, 7),
    (b'K', 0x66, 7),
    (b'L', 0x67, 7),
    (b'M', 0x68, 7),
    (b'N', 0x69, 7),
    (b'O', 0x6a, 7),
    (b'P', 0x6b, 7),
    (b'Q', 0x6c, 7),
    (b'R', 0x6d, 7),
    (b'S', 0x6e, 7),
    (b'T', 0x6f, 7),
    (b'U', 0x70, 7),
    (b'V', 0x71, 7),
    (b'W', 0x72, 7),
    (b'X', 0xfc, 8),
    (b'Y', 0x73, 7),
    (b'Z', 0xfd, 8),
    (b'[', 0x1ffb, 13),
    (b'\\', 0x7fff0, 19),
    (b']', 0x1ffc, 13),
    (b'^', 0x3ffc, 14),
    (b'_', 0x22, 6),
    (b'`', 0x7ffd, 15),
    (b'a', 0x03, 5),
    (b'b', 0x23, 6),
    (b'c', 0x04, 5),
    (b'd', 0x24, 6),
    (b'e', 0x05, 5),
    (b'f', 0x25, 6),
    (b'g', 0x26, 6),
    (b'h', 0x27, 6),
    (b'i', 0x06, 5),
    (b'j', 0x74, 7),
    (b'k', 0x75, 7),
    (b'l', 0x28, 6),
    (b'm', 0x29, 6),
    (b'n', 0x2a, 6),
    (b'o', 0x07, 5),
    (b'p', 0x2b, 6),
    (b'q', 0x76, 7),
    (b'r', 0x2c, 6),
    (b's', 0x08, 5),
    (b't', 0x09, 5),
    (b'u', 0x2d, 6),
    (b'v', 0x77, 7),
    (b'w', 0x78, 7),
    (b'x', 0x79, 7),
    (b'y', 0x7a, 7),
    (b'z', 0x7b, 7),
    (b'{', 0x7ffe, 15),
    (b'|', 0x7fc, 11),
    (b'}', 0x3ffd, 14),
    (b'~', 0x1ffd, 13),
];

fn decode_hpack_huffman(input: &[u8]) -> Option<String> {
    let mut out = Vec::with_capacity(input.len() * 2);
    let mut acc: u64 = 0;
    let mut bits: u8 = 0;

    for &byte in input {
        acc = (acc << 8) | u64::from(byte);
        bits += 8;
        while bits >= 5 {
            let mut matched = None;
            for &(ch, code, len) in RFC7541_ASCII_HUFFMAN {
                if bits >= len {
                    let top = ((acc >> (bits - len)) & ((1_u64 << len) - 1)) as u32;
                    if top == code {
                        matched = Some((ch, len));
                        break;
                    }
                }
            }
            if let Some((ch, len)) = matched {
                out.push(ch);
                bits -= len;
                acc &= (1_u64 << bits) - 1;
            } else {
                break;
            }
        }
    }
    // Remaining padding bits must be <= 7 all-1s EOS prefix.
    if bits > 7 {
        return None;
    }
    let pad_mask = (1_u64 << bits) - 1;
    if (acc & pad_mask) != pad_mask {
        return None;
    }
    Some(String::from_utf8_lossy(&out).into_owned())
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

    fn build_sample_otlp_protobuf(service: &str, op: &str, trace_byte: u8) -> Vec<u8> {
        let mut av = Vec::new();
        encode_ld(1, service.as_bytes(), &mut av);
        let mut kv = Vec::new();
        encode_ld(1, b"service.name", &mut kv);
        encode_ld(2, &av, &mut kv);

        let mut res = Vec::new();
        encode_ld(1, &kv, &mut res);

        let mut span = Vec::new();
        encode_ld(1, &[trace_byte; 16], &mut span);
        encode_ld(2, &[trace_byte; 8], &mut span);
        encode_ld(5, op.as_bytes(), &mut span);
        encode_fixed64(7, 1_735_000_000_000_000_000, &mut span);
        encode_fixed64(8, 1_735_000_000_035_000_000, &mut span);

        let mut scope = Vec::new();
        encode_ld(2, &span, &mut scope);

        let mut rs = Vec::new();
        encode_ld(1, &res, &mut rs);
        encode_ld(2, &scope, &mut rs);

        let mut req = Vec::new();
        encode_ld(1, &rs, &mut req);
        req
    }

    #[tokio::test]
    async fn receiver_is_off_by_default_and_releases_ports_on_stop() {
        let receiver = OtlpLocalReceiver::new();
        assert!(!receiver.is_running());
        let st = receiver.status();
        assert!(!st.running);
        assert_eq!(st.bind_address, "127.0.0.1");

        let started = receiver
            .start(
                OtlpReceiverConfig {
                    grpc_port: 0,
                    http_port: 0,
                    max_spans: 200,
                    max_traces: 50,
                },
                None,
            )
            .await
            .expect("start loopback receiver");
        assert!(started.running);
        assert_eq!(started.bind_address, "127.0.0.1");
        assert!(started.grpc_port > 0);
        assert!(started.http_port > 0);

        let stopped = receiver.stop().await;
        assert!(!stopped.running);

        // Ports must be closed & refused once stopped.
        assert!(
            TcpStream::connect(("127.0.0.1", started.http_port))
                .await
                .is_err(),
            "HTTP port must have zero listener after stop"
        );
        assert!(
            TcpStream::connect(("127.0.0.1", started.grpc_port))
                .await
                .is_err(),
            "gRPC port must have zero listener after stop"
        );
    }

    #[tokio::test]
    async fn loopback_http_json_and_ring_buffer_cap_and_dns_rebind_guard() {
        let receiver = OtlpLocalReceiver::new();
        let (tx, mut rx) = mpsc::channel(8);
        let st = receiver
            .start(
                OtlpReceiverConfig {
                    grpc_port: 0,
                    http_port: 0,
                    max_spans: 100,
                    max_traces: 10,
                },
                Some(tx),
            )
            .await
            .expect("start");
        // Lower cap for eviction test directly on ring.
        receiver.ring().reconfigure(10, 2);

        // 1. Reject non-loopback Host header (DNS rebinding protection)
        {
            let mut s = TcpStream::connect(("127.0.0.1", st.http_port))
                .await
                .expect("connect");
            let req = "POST /v1/traces HTTP/1.1\r\nHost: evil.attacker.example\r\nContent-Length: 2\r\n\r\n{}";
            s.write_all(req.as_bytes()).await.expect("write");
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).await.expect("read");
            let text = String::from_utf8_lossy(&resp);
            assert!(text.contains("403 Forbidden"), "got: {text}");
        }

        // 2. Post 3 distinct traces via OTLP/HTTP JSON -> ring cap max_traces=2 evicts oldest!
        for idx in 1..=3_u8 {
            let body = format!(
                r#"{{"resourceSpans":[{{"resource":{{"attributes":[{{"key":"service.name","value":{{"stringValue":"svc-{idx}"}}}}]}},"scopeSpans":[{{"spans":[{{"traceId":"{:032x}","spanId":"{:016x}","name":"GET /item/{idx}","startTimeUnixNano":"1735000000000000000","endTimeUnixNano":"1735000000025000000","attributes":[{{"key":"authorization","value":{{"stringValue":"Bearer topsecret"}}}}]}}]}}]}}]}}"#,
                idx, idx
            );
            let mut s = TcpStream::connect(("127.0.0.1", st.http_port))
                .await
                .expect("connect");
            let req = format!(
                "POST /v1/traces HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                st.http_port,
                body.len(),
                body
            );
            s.write_all(req.as_bytes()).await.expect("write");
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).await.expect("read");
            let text = String::from_utf8_lossy(&resp);
            assert!(text.contains("200 OK"), "got: {text}");
            let _notified = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .expect("notify received");
        }

        let report = receiver.snapshot_report();
        assert_eq!(report.total_traces, 2, "ring cap max_traces=2 enforced");
        assert_eq!(report.receiver.ingested_spans, 3);
        assert_eq!(report.receiver.dropped_spans, 1);
        assert_eq!(report.receiver.http_requests, 3);
        // Secret attribute must be redacted!
        for t in &report.traces {
            for row in &t.waterfall {
                assert_eq!(
                    row.span.attributes.get("authorization").map(String::as_str),
                    Some("[REDACTED]")
                );
            }
        }

        // 3. Export JSON atomically & Clear
        let tmp = tempfile::tempdir().expect("tmp");
        let export_path = tmp.path().join("traces.json");
        let (tc, sc) = receiver.export_json(&export_path).expect("export");
        assert_eq!(tc, 2);
        assert_eq!(sc, 2);
        assert!(export_path.is_file());

        let cleared = receiver.clear_traces();
        assert_eq!(cleared.total_traces, 0);
        assert_eq!(cleared.total_spans, 0);

        receiver.stop().await;
    }

    #[tokio::test]
    async fn loopback_grpc_http2_trace_service_export_works() {
        let receiver = OtlpLocalReceiver::new();
        let (tx, mut rx) = mpsc::channel(4);
        let st = receiver
            .start(
                OtlpReceiverConfig {
                    grpc_port: 0,
                    http_port: 0,
                    max_spans: 100,
                    max_traces: 50,
                },
                Some(tx),
            )
            .await
            .expect("start");

        let mut client = TcpStream::connect(("127.0.0.1", st.grpc_port))
            .await
            .expect("connect grpc");
        client
            .write_all(HTTP2_CLIENT_PREFACE)
            .await
            .expect("preface");
        // Client empty SETTINGS
        write_h2_frame(&mut client, 0x04, 0x00, 0, &[])
            .await
            .expect("settings");

        // Send HEADERS on stream 1 for /opentelemetry.proto.collector.trace.v1.TraceService/Export
        let mut req_hdrs = vec![0x83, 0x86]; // :method POST, :scheme http
        encode_hpack_literal(&mut req_hdrs, ":path", OTLP_GRPC_TRACE_EXPORT_PATH);
        encode_hpack_literal(&mut req_hdrs, "content-type", "application/grpc");
        write_h2_frame(&mut client, 0x01, 0x04, 1, &req_hdrs)
            .await
            .expect("headers");

        // Send DATA on stream 1 with 5-byte gRPC frame + protobuf ExportTraceServiceRequest
        let proto = build_sample_otlp_protobuf("grpc-billing", "Charge", 0xab);
        let mut grpc_body = Vec::with_capacity(5 + proto.len());
        grpc_body.push(0); // uncompressed
        grpc_body.extend_from_slice(&(proto.len() as u32).to_be_bytes());
        grpc_body.extend_from_slice(&proto);
        write_h2_frame(&mut client, 0x00, 0x01, 1, &grpc_body)
            .await
            .expect("data");
        client.flush().await.expect("flush");

        // Wait for notification that span was ingested
        tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("grpc notify");

        // Verify server returned HTTP/2 response frames with grpc-status: 0
        let mut got_trailers = false;
        let mut dyn_tbl = Vec::new();
        for _ in 0..8 {
            let mut fhdr = [0_u8; 9];
            let Ok(Ok(_)) =
                tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut fhdr)).await
            else {
                break;
            };
            let flen = ((usize::from(fhdr[0])) << 16)
                | ((usize::from(fhdr[1])) << 8)
                | usize::from(fhdr[2]);
            let ftype = fhdr[3];
            let fflags = fhdr[4];
            let mut fpay = vec![0_u8; flen];
            if flen > 0 {
                client.read_exact(&mut fpay).await.expect("frame payload");
            }
            if ftype == 0x01 && fflags & 0x01 != 0 {
                let hdrs = decode_hpack_block(&fpay, &mut dyn_tbl);
                if hdrs.iter().any(|(k, v)| k == "grpc-status" && v == "0") {
                    got_trailers = true;
                    break;
                }
            }
        }
        assert!(got_trailers, "expected HTTP/2 trailers with grpc-status: 0");

        let report = receiver.snapshot_report();
        assert_eq!(report.total_traces, 1);
        assert_eq!(report.total_spans, 1);
        assert_eq!(report.receiver.grpc_requests, 1);
        assert_eq!(report.traces[0].root_service, "grpc-billing");
        assert_eq!(report.traces[0].root_operation, "Charge");

        receiver.stop().await;
    }

    #[test]
    fn huffman_decodes_otlp_grpc_path() {
        // Encode "/opentelemetry.proto.collector.trace.v1.TraceService/Export" with RFC 7541 Huffman
        let mut bits_buf: u64 = 0;
        let mut bit_cnt: u8 = 0;
        let mut encoded = Vec::new();
        for ch in OTLP_GRPC_TRACE_EXPORT_PATH.bytes() {
            let (_, code, len) = RFC7541_ASCII_HUFFMAN
                .iter()
                .copied()
                .find(|(c, _, _)| *c == ch)
                .expect("ascii char in huffman table");
            bits_buf = (bits_buf << len) | u64::from(code);
            bit_cnt += len;
            while bit_cnt >= 8 {
                bit_cnt -= 8;
                encoded.push(((bits_buf >> bit_cnt) & 0xff) as u8);
            }
        }
        if bit_cnt > 0 {
            let pad = 8 - bit_cnt;
            encoded.push((((bits_buf << pad) | ((1_u64 << pad) - 1)) & 0xff) as u8);
        }
        let decoded = decode_hpack_huffman(&encoded).expect("huffman decode");
        assert_eq!(decoded, OTLP_GRPC_TRACE_EXPORT_PATH);
    }

    #[test]
    fn otlp_ring_tracks_last_span_errors_and_namespace_pod_indices() {
        let ring = OtlpTraceRing::with_caps(50, 10);
        assert!(ring.last_span_epoch_ms().is_none());
        let span = TraceSpan {
            trace_id: "t1".to_owned(),
            span_id: "s1".to_owned(),
            service_name: "api".to_owned(),
            operation_name: "GET /pay".to_owned(),
            attributes: BTreeMap::from([
                ("service.namespace".to_owned(), "payments".to_owned()),
                ("k8s.pod.name".to_owned(), "api-0".to_owned()),
            ]),
            ..TraceSpan::default()
        };
        assert_eq!(ring.push_spans(vec![span], false), 1);
        ring.record_http_error();
        ring.record_grpc_error();
        assert!(ring.last_span_epoch_ms().is_some());
        assert_eq!(ring.http_errors(), 1);
        assert_eq!(ring.grpc_errors(), 1);
        assert_eq!(ring.namespace_span_counts().get("payments"), Some(&1));
        assert_eq!(ring.pod_span_counts().get("api-0"), Some(&1));
        ring.clear();
        assert!(ring.namespace_span_counts().is_empty());
        assert!(ring.pod_span_counts().is_empty());

        // Eviction must decrement namespace_counts and pod_counts accurately.
        let evict_ring = OtlpTraceRing::with_caps(10, 2);
        let mk_span = |tid: &str, ns: &str, pod: &str| TraceSpan {
            trace_id: tid.to_owned(),
            span_id: format!("s-{tid}"),
            service_name: "svc".to_owned(),
            operation_name: "op".to_owned(),
            attributes: BTreeMap::from([
                ("service.namespace".to_owned(), ns.to_owned()),
                ("k8s.pod.name".to_owned(), pod.to_owned()),
            ]),
            ..TraceSpan::default()
        };
        evict_ring.push_spans(vec![mk_span("t1", "old-ns", "old-pod")], false);
        evict_ring.push_spans(vec![mk_span("t2", "keep-ns", "keep-pod")], false);
        evict_ring.push_spans(vec![mk_span("t3", "new-ns", "new-pod")], false);
        assert_eq!(evict_ring.namespace_span_counts().get("old-ns"), None);
        assert_eq!(evict_ring.pod_span_counts().get("old-pod"), None);
        assert_eq!(evict_ring.namespace_span_counts().get("keep-ns"), Some(&1));
        assert_eq!(evict_ring.namespace_span_counts().get("new-ns"), Some(&1));
    }

    #[test]
    fn h2_account_hpack_eviction_and_grpc_budget_are_bounded() {
        let global = Arc::new(AtomicUsize::new(0));
        let mut acct = H2BufferedAccount::new(Arc::clone(&global));
        assert!(acct.try_reserve(MAX_H2_CONNECTION_BUFFERED_BYTES));
        assert!(!acct.try_reserve(1));
        assert_eq!(
            global.load(Ordering::Relaxed),
            MAX_H2_CONNECTION_BUFFERED_BYTES
        );
        drop(acct);
        assert_eq!(global.load(Ordering::Relaxed), 0);

        // RFC 7541 dynamic table eviction at 4096 bytes.
        let mut dyn_table = Vec::new();
        let mut max_size = HPACK_DEFAULT_MAX_TABLE_SIZE;
        let big_val = "x".repeat(2000);
        for _ in 0..4 {
            let mut block = Vec::new();
            block.push(0x40); // literal with incremental indexing, new name
            encode_hpack_int(&mut block, 7, 0x00, 1);
            block.push(b'k');
            encode_hpack_int(&mut block, 7, 0x00, big_val.len());
            block.extend_from_slice(big_val.as_bytes());
            let _ = decode_hpack_block_with_limit(&block, &mut dyn_table, &mut max_size);
        }
        let total_bytes: usize = dyn_table.iter().map(|(k, v)| hpack_entry_size(k, v)).sum();
        assert!(total_bytes <= HPACK_DEFAULT_MAX_TABLE_SIZE);
        assert_eq!(dyn_table.len(), 2);

        // Cumulative uncompressed gRPC frame budget rejects > MAX_OTLP_BODY_BYTES total.
        let half = MAX_OTLP_BODY_BYTES / 2 + 1;
        let mut framed = Vec::with_capacity((half + 5) * 2);
        for _ in 0..2 {
            framed.push(0);
            framed.extend_from_slice(&(half as u32).to_be_bytes());
            framed.resize(framed.len() + half, b'a');
        }
        assert!(parse_grpc_frames(&framed, false).is_err());
    }
}

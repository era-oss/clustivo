//! Opt-in Local Read-Only MCP Server (`F-15.3`).
//!
//! Security & architecture guarantees:
//! - Strictly binds to loopback `127.0.0.1` ONLY (rejects `0.0.0.0`, external IPs, or hostnames).
//! - Strictly read-only (`tools/list` exposes ONLY inspection tools; zero write/mutate tools).
//! - Enforces `McpConfig.allowed_clusters` and `McpConfig.allowed_namespaces`.
//! - Unconditionally redacts all Kubernetes `Secret` payloads and inline credentials via
//!   [`SafetyGuard`] before serializing any JSON-RPC response.
//! - Cleanly shuts down all listeners and connections via [`CancellationToken`].

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clustivo_analysis::{
    CrossplaneAnalysisInput, DiagnosticBundleInput, TopologyOptions, analyze_attack_paths,
    analyze_cloud_iam, analyze_crossplane_raw, analyze_dns_and_connectivity,
    build_correlated_incidents, build_diagnostic_bundle, build_rbac_subject_tree, build_topology,
    build_xray_tree, compute_blast_radius, compute_capacity_matrix, compute_reachability,
    detect_rbac_escalation_risks, evaluate_compliance_scorecard, run_sanitizer,
    scan_orphaned_resources, scan_upgrade_readiness, triage_pod_with_events,
};
use clustivo_platform::updater::crypto::Sha256Hasher;
use clustivo_types::{
    AppError, ClusterId, ClusterSnapshot, ComplianceFramework, ErrorKind,
    FalcoWebhookReceiverState, HelmReleaseSummary, HubbleFlowRecord, KubeconfigAuthHealthReport,
    LocalPricingConfig, McpConfig, McpServerState, RedactedSecret, ResourceRecord,
    RuntimeSecurityReport, TopologyLayoutKind, TraceSpan,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use crate::k8s_ro_proxy::{percent_decode_strict, redact_k8s_json_for_ro_proxy};
use crate::safety::SafetyGuard;

const MAX_MCP_REQUEST_BYTES: usize = 512 * 1024;
const MAX_MCP_CONCURRENT_CONNECTIONS: usize = 64;
const DEFAULT_MCP_IO_TIMEOUT: Duration = Duration::from_secs(10);
const MCP_REJECT_WRITE_TIMEOUT: Duration = Duration::from_millis(250);
const MCP_SHUTDOWN_WAIT_TIMEOUT: Duration = Duration::from_secs(2);
static MCP_TOKEN_SEQ: AtomicU64 = AtomicU64::new(1);

struct McpRunningHandle {
    cancel: CancellationToken,
    accept_task: tokio::task::JoinHandle<()>,
}

struct ListenerCountGuard(Arc<AtomicUsize>);

impl Drop for ListenerCountGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Read-only data provider supplying snapshots & logs to the loopback MCP server.
pub trait McpDataSource: Send + Sync {
    fn list_cluster_ids(&self) -> Vec<ClusterId>;
    fn get_snapshot(&self, cluster_id: &ClusterId) -> Option<ClusterSnapshot>;
    fn get_recent_logs(&self, cluster_id: &ClusterId, namespace: &str, pod: &str) -> Vec<String>;

    /// Optional read-only OTLP trace spans for `get_otlp_traces` (defaults to empty).
    fn get_otlp_traces(&self, _cluster_id: &ClusterId, _namespace: Option<&str>) -> Vec<TraceSpan> {
        Vec::new()
    }

    /// Optional read-only kubeconfig auth/exec/TLS health report for `get_auth_health`.
    fn get_auth_health(&self) -> Option<KubeconfigAuthHealthReport> {
        None
    }

    /// Optional read-only runtime security report for `get_runtime_security`.
    /// Defaults to inspecting Tetragon `TracingPolicy` CRDs & detector pods from `get_snapshot`.
    fn get_runtime_security(
        &self,
        cluster_id: &ClusterId,
        namespace: Option<&str>,
    ) -> RuntimeSecurityReport {
        let snap = self.get_snapshot(cluster_id);
        let empty_ring = crate::runtime_sec::RuntimeAlertRing::new();
        crate::runtime_sec::build_runtime_security_report(
            cluster_id,
            snap.as_ref(),
            &empty_ring,
            FalcoWebhookReceiverState::default(),
            namespace,
            crate::real_helpers::current_epoch_ms(),
        )
    }

    /// Optional read-only Hubble flow ring for `get_hubble_flows` (defaults to empty).
    fn get_hubble_flows(
        &self,
        _cluster_id: &ClusterId,
        _namespace: Option<&str>,
    ) -> Vec<HubbleFlowRecord> {
        Vec::new()
    }

    /// Optional read-only Helm release summaries for `list_helm_releases` (defaults to empty;
    /// MCP tool falls back to Helm provenance labels/annotations on cached snapshot resources).
    fn list_helm_releases(
        &self,
        _cluster_id: &ClusterId,
        _namespace: Option<&str>,
    ) -> Vec<HelmReleaseSummary> {
        Vec::new()
    }
}

/// Runtime controller for the opt-in localhost-only read-only MCP JSON-RPC 2.0 server.
pub struct LocalMcpServer {
    running: AtomicBool,
    bind_address: RwLock<String>,
    bound_port: AtomicU32,
    active_clients: Arc<AtomicU32>,
    request_count: Arc<AtomicU64>,
    last_error: RwLock<Option<String>>,
    auth_token: RwLock<Option<RedactedSecret>>,
    cancel: RwLock<Option<CancellationToken>>,
    active_listeners: Arc<AtomicUsize>,
    lifecycle: tokio::sync::Mutex<Option<McpRunningHandle>>,
}

impl Drop for LocalMcpServer {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

impl std::fmt::Debug for LocalMcpServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalMcpServer")
            .field("running", &self.running.load(Ordering::Relaxed))
            .field("port", &self.bound_port.load(Ordering::Relaxed))
            .finish()
    }
}

impl Default for LocalMcpServer {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalMcpServer {
    #[must_use]
    pub fn new() -> Self {
        Self {
            running: AtomicBool::new(false),
            bind_address: RwLock::new("127.0.0.1".to_owned()),
            bound_port: AtomicU32::new(0),
            active_clients: Arc::new(AtomicU32::new(0)),
            request_count: Arc::new(AtomicU64::new(0)),
            last_error: RwLock::new(None),
            auth_token: RwLock::new(None),
            cancel: RwLock::new(None),
            active_listeners: Arc::new(AtomicUsize::new(0)),
            lifecycle: tokio::sync::Mutex::new(None),
        }
    }

    /// Returns the number of currently active MCP accept-loop listeners (used for lifecycle
    /// assertions in concurrency regression tests, `CONC-15`).
    #[must_use]
    pub fn active_listener_count(&self) -> usize {
        self.active_listeners.load(Ordering::Acquire)
    }

    /// Returns the active bearer authentication token required on MCP HTTP requests (`SEC-13`).
    #[must_use]
    pub fn active_auth_token(&self) -> Option<String> {
        self.auth_token
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.expose_secret().to_owned()))
    }

    /// Returns the current [`McpServerState`].
    #[must_use]
    pub fn status(&self) -> McpServerState {
        McpServerState {
            running: self.running.load(Ordering::SeqCst),
            bind_address: self
                .bind_address
                .read()
                .map(|g| g.clone())
                .unwrap_or_else(|_| "127.0.0.1".to_owned()),
            port: u16::try_from(self.bound_port.load(Ordering::SeqCst)).unwrap_or(0),
            read_only: true,
            active_clients: self.active_clients.load(Ordering::SeqCst),
            request_count: self.request_count.load(Ordering::SeqCst),
            last_error: self.last_error.read().ok().and_then(|g| g.clone()),
        }
    }

    /// Starts the localhost-only MCP JSON-RPC 2.0 server bound strictly to `127.0.0.1`.
    pub async fn start(
        &self,
        config: McpConfig,
        data_source: Arc<dyn McpDataSource>,
    ) -> Result<McpServerState, AppError> {
        self.start_with_io_timeout(config, data_source, DEFAULT_MCP_IO_TIMEOUT)
            .await
    }

    /// Starts the localhost-only MCP JSON-RPC 2.0 server with a custom per-connection I/O timeout
    /// (defaults to 10 seconds in [`Self::start`]; configurable for deterministic timeout tests).
    pub async fn start_with_io_timeout(
        &self,
        config: McpConfig,
        data_source: Arc<dyn McpDataSource>,
        io_timeout: Duration,
    ) -> Result<McpServerState, AppError> {
        let bind = config.bind_address.trim();
        if bind != "127.0.0.1" {
            let err = AppError::validation(format!(
                "MCP server refuses non-loopback bind_address `{bind}`; only `127.0.0.1` is permitted"
            ));
            if let Ok(mut g) = self.last_error.write() {
                *g = Some(err.message.clone());
            }
            return Err(err);
        }
        if !config.read_only {
            return Err(AppError::validation(
                "MCP server only supports strict read_only=true mode",
            ));
        }

        // Serialize start/stop transitions and await prior accept-loop exit so TcpListener is
        // guaranteed dropped before rebinding a fixed port (`CONC-15`).
        let mut life = self.lifecycle.lock().await;
        let was_restarting = if let Some(mut prev) = life.take() {
            prev.cancel.cancel();
            if tokio::time::timeout(MCP_SHUTDOWN_WAIT_TIMEOUT, &mut prev.accept_task)
                .await
                .is_err()
            {
                prev.accept_task.abort();
            }
            true
        } else {
            false
        };
        self.clear_runtime_state();

        // When rebinding a fixed port immediately after stop, tolerate a brief kernel FD-release
        // window (e.g. concurrent `fork()`-before-`execve()` holding a transient refcount).
        let mut bind_attempts = 0u8;
        let listener = loop {
            match TcpListener::bind(("127.0.0.1", config.port)).await {
                Ok(l) => break l,
                Err(e)
                    if was_restarting
                        && config.port != 0
                        && e.kind() == std::io::ErrorKind::AddrInUse
                        && bind_attempts < 8 =>
                {
                    bind_attempts += 1;
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
                Err(e) => {
                    let msg = format!(
                        "failed binding MCP server on 127.0.0.1:{}: {e}",
                        config.port
                    );
                    if let Ok(mut g) = self.last_error.write() {
                        *g = Some(msg.clone());
                    }
                    return Err(AppError::new(ErrorKind::Network, msg));
                }
            }
        };
        let local_port = listener
            .local_addr()
            .map(|a| a.port())
            .unwrap_or(config.port);

        let effective_token = match config
            .auth_token
            .as_ref()
            .map(|s| s.expose_secret().trim().to_owned())
            .filter(|s| !s.is_empty())
        {
            Some(configured) => configured,
            None => generate_session_bearer_token()?,
        };
        let auth_secret = Arc::new(RedactedSecret::new(effective_token));

        let token = CancellationToken::new();
        if let Ok(mut g) = self.cancel.write() {
            *g = Some(token.clone());
        }
        if let Ok(mut g) = self.bind_address.write() {
            *g = "127.0.0.1".to_owned();
        }
        if let Ok(mut g) = self.last_error.write() {
            *g = None;
        }
        if let Ok(mut g) = self.auth_token.write() {
            *g = Some((*auth_secret).clone());
        }
        self.bound_port
            .store(u32::from(local_port), Ordering::SeqCst);
        self.running.store(true, Ordering::SeqCst);

        let active_clients = Arc::clone(&self.active_clients);
        let request_count = Arc::clone(&self.request_count);
        let cfg_arc = Arc::new(config);
        let conn_semaphore = Arc::new(Semaphore::new(MAX_MCP_CONCURRENT_CONNECTIONS));
        let loop_token = token.clone();
        self.active_listeners.fetch_add(1, Ordering::AcqRel);
        let listener_guard = ListenerCountGuard(Arc::clone(&self.active_listeners));

        let accept_task = tokio::spawn(async move {
            let _listener_guard = listener_guard;
            let mut conn_tasks: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
            loop {
                while conn_tasks.try_join_next().is_some() {}
                tokio::select! {
                    biased;
                    () = loop_token.cancelled() => break,
                    accepted = listener.accept() => {
                        let Ok((mut stream, _peer)) = accepted else {
                            continue;
                        };
                        let Ok(permit) = Arc::clone(&conn_semaphore).try_acquire_owned() else {
                            tokio::select! {
                                biased;
                                () = loop_token.cancelled() => break,
                                _ = tokio::time::timeout(
                                    MCP_REJECT_WRITE_TIMEOUT,
                                    write_http_status_response(
                                        &mut stream,
                                        "503 Service Unavailable",
                                        "{\"error\":\"too many concurrent MCP connections\"}",
                                    ),
                                ) => {}
                            }
                            continue;
                        };
                        let ds = Arc::clone(&data_source);
                        let cfg = Arc::clone(&cfg_arc);
                        let clients = Arc::clone(&active_clients);
                        let reqs = Arc::clone(&request_count);
                        let conn_cancel = loop_token.child_token();
                        let auth = Arc::clone(&auth_secret);
                        conn_tasks.spawn(async move {
                            struct ClientCountGuard(Arc<AtomicU32>);
                            impl Drop for ClientCountGuard {
                                fn drop(&mut self) {
                                    self.0.fetch_sub(1, Ordering::SeqCst);
                                }
                            }
                            let _permit = permit;
                            clients.fetch_add(1, Ordering::SeqCst);
                            let _count_guard = ClientCountGuard(clients);
                            drop(
                                handle_connection(
                                    stream,
                                    local_port,
                                    auth,
                                    ds,
                                    cfg,
                                    reqs,
                                    conn_cancel,
                                    io_timeout,
                                )
                                .await,
                            );
                        });
                    }
                }
            }
            drop(listener);
            // Bound graceful connection drain on shutdown so active tasks never linger indefinitely.
            if tokio::time::timeout(MCP_SHUTDOWN_WAIT_TIMEOUT, async {
                while conn_tasks.join_next().await.is_some() {}
            })
            .await
            .is_err()
            {
                conn_tasks.abort_all();
            }
        });

        *life = Some(McpRunningHandle {
            cancel: token,
            accept_task,
        });
        drop(life);

        Ok(self.status())
    }

    fn clear_runtime_state(&self) {
        if let Ok(mut g) = self.cancel.write()
            && let Some(tok) = g.take()
        {
            tok.cancel();
        }
        if let Ok(mut g) = self.auth_token.write() {
            *g = None;
        }
        self.running.store(false, Ordering::SeqCst);
        self.bound_port.store(0, Ordering::SeqCst);
    }

    /// Stops the running MCP server listener asynchronously and awaits accept-loop exit so
    /// the bound TCP port is released before returning (`CONC-15`).
    pub async fn stop_async(&self) -> McpServerState {
        let mut life = self.lifecycle.lock().await;
        if let Some(mut prev) = life.take() {
            prev.cancel.cancel();
            if tokio::time::timeout(MCP_SHUTDOWN_WAIT_TIMEOUT, &mut prev.accept_task)
                .await
                .is_err()
            {
                prev.accept_task.abort();
            }
        }
        self.clear_runtime_state();
        self.status()
    }

    /// Stops the running MCP server listener and cancels active connections synchronously.
    pub fn stop(&self) -> McpServerState {
        self.clear_runtime_state();
        self.status()
    }
}

fn generate_session_bearer_token() -> Result<String, AppError> {
    let mut entropy = [0_u8; 32];
    clustivo_platform::fill_os_random(&mut entropy)?;
    let mut hasher = Sha256Hasher::new();
    hasher.update(&entropy);
    let seq = MCP_TOKEN_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    hasher.update(&seq.to_le_bytes());
    hasher.update(&pid.to_le_bytes());
    hasher.update(&nanos.to_le_bytes());
    let ptr_addr = (&seq as *const u64) as usize;
    hasher.update(&ptr_addr.to_le_bytes());
    Ok(hasher.finalize_hex())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn write_http_status_response(
    stream: &mut TcpStream,
    status: &str,
    body: &str,
) -> Result<(), std::io::Error> {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}

fn is_allowed_mcp_host(host: &str, bound_port: u16) -> bool {
    let h = host.trim().to_ascii_lowercase();
    h == "127.0.0.1"
        || h == "localhost"
        || h == format!("127.0.0.1:{bound_port}")
        || h == format!("localhost:{bound_port}")
}

fn is_allowed_mcp_origin(origin: &str, bound_port: u16) -> bool {
    let o = origin.trim().to_ascii_lowercase();
    o == format!("http://127.0.0.1:{bound_port}") || o == format!("http://localhost:{bound_port}")
}

enum HttpReadStatus {
    Incomplete,
    Complete,
    TooLarge,
}

fn inspect_http_buffer(buf: &[u8]) -> Option<HttpReadStatus> {
    if !buf.starts_with(b"POST ") && !buf.starts_with(b"GET ") {
        return None;
    }
    let Some(header_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Some(if buf.len() > MAX_MCP_REQUEST_BYTES {
            HttpReadStatus::TooLarge
        } else {
            HttpReadStatus::Incomplete
        });
    };
    let headers = std::str::from_utf8(&buf[..header_end]).ok()?;
    let content_len = headers
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    if content_len > MAX_MCP_REQUEST_BYTES || header_end + 4 + content_len > MAX_MCP_REQUEST_BYTES {
        return Some(HttpReadStatus::TooLarge);
    }
    let received_body = buf.len().saturating_sub(header_end + 4);
    if received_body >= content_len {
        Some(HttpReadStatus::Complete)
    } else {
        Some(HttpReadStatus::Incomplete)
    }
}

async fn write_http_status_cancellable(
    stream: &mut TcpStream,
    status: &str,
    body: &str,
    io_timeout: Duration,
    cancel: &CancellationToken,
) {
    tokio::select! {
        biased;
        () = cancel.cancelled() => {}
        _ = tokio::time::timeout(
            io_timeout,
            write_http_status_response(stream, status, body),
        ) => {}
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_connection(
    mut stream: TcpStream,
    bound_port: u16,
    expected_token: Arc<RedactedSecret>,
    data_source: Arc<dyn McpDataSource>,
    config: Arc<McpConfig>,
    request_count: Arc<AtomicU64>,
    cancel: CancellationToken,
    io_timeout: Duration,
) -> Result<(), std::io::Error> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0_u8; 4096];
    let mut too_large = false;

    let read_outcome = tokio::select! {
        biased;
        () = cancel.cancelled() => return Ok(()),
        res = tokio::time::timeout(io_timeout, async {
            loop {
                let n = stream.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if let Some(status) = inspect_http_buffer(&buf) {
                    match status {
                        HttpReadStatus::Complete => break,
                        HttpReadStatus::TooLarge => {
                            too_large = true;
                            break;
                        }
                        HttpReadStatus::Incomplete => {}
                    }
                } else {
                    if buf.len() > MAX_MCP_REQUEST_BYTES {
                        too_large = true;
                        break;
                    }
                    // Reject non-HTTP raw TCP streams immediately instead of waiting for EOF/timeout (T3-01).
                    let could_be_http = b"POST ".starts_with(&buf)
                        || b"GET ".starts_with(&buf)
                        || buf.starts_with(b"POST ")
                        || buf.starts_with(b"GET ");
                    if !could_be_http || buf.contains(&b'\n') {
                        break;
                    }
                }
            }
            Ok::<(), std::io::Error>(())
        }) => res,
    };

    match read_outcome {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return Err(err),
        Err(_) => {
            write_http_status_cancellable(
                &mut stream,
                "408 Request Timeout",
                "{\"error\":\"MCP request timed out\"}",
                io_timeout,
                &cancel,
            )
            .await;
            return Ok(());
        }
    }

    if too_large {
        write_http_status_cancellable(
            &mut stream,
            "413 Payload Too Large",
            "{\"error\":\"MCP request exceeds maximum allowed size\"}",
            io_timeout,
            &cancel,
        )
        .await;
        return Ok(());
    }

    if buf.is_empty() {
        return Ok(());
    }

    // Fail closed on non-HTTP raw TCP connections so unauthenticated JSON-RPC frames can never
    // bypass Host, Origin, or Bearer token verification (T3-01).
    let is_http = buf.starts_with(b"POST ") || buf.starts_with(b"GET ");
    if !is_http {
        write_http_status_cancellable(
            &mut stream,
            "400 Bad Request",
            "{\"error\":\"raw TCP connections are rejected; send HTTP/1.1 POST with Host and Authorization: Bearer\"}",
            io_timeout,
            &cancel,
        )
        .await;
        return Ok(());
    }

    let Some(header_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        write_http_status_cancellable(
            &mut stream,
            "400 Bad Request",
            "{\"error\":\"malformed HTTP headers\"}",
            io_timeout,
            &cancel,
        )
        .await;
        return Ok(());
    };
    let header_text = String::from_utf8_lossy(&buf[..header_end]);
    let mut host_header: Option<&str> = None;
    let mut origin_header: Option<&str> = None;
    let mut auth_header: Option<&str> = None;
    for line in header_text.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let k_trim = k.trim();
            let v_trim = v.trim();
            if k_trim.eq_ignore_ascii_case("host") {
                host_header = Some(v_trim);
            } else if k_trim.eq_ignore_ascii_case("origin") {
                origin_header = Some(v_trim);
            } else if k_trim.eq_ignore_ascii_case("authorization") {
                auth_header = Some(v_trim);
            }
        }
    }

    // Anti-DNS-rebinding & CSRF checks (`SEC-13`)
    if !host_header.is_some_and(|h| is_allowed_mcp_host(h, bound_port)) {
        write_http_status_cancellable(
            &mut stream,
            "403 Forbidden",
            "{\"error\":\"disallowed or missing Host header\"}",
            io_timeout,
            &cancel,
        )
        .await;
        return Ok(());
    }
    if let Some(origin) = origin_header
        && !is_allowed_mcp_origin(origin, bound_port)
    {
        write_http_status_cancellable(
            &mut stream,
            "403 Forbidden",
            "{\"error\":\"cross-origin MCP requests are forbidden\"}",
            io_timeout,
            &cancel,
        )
        .await;
        return Ok(());
    }

    // Constant-time Bearer authentication check (`SEC-13`)
    let provided_token = auth_header.and_then(|val| {
        let mut parts = val.splitn(2, ' ');
        let scheme = parts.next()?;
        let tok = parts.next()?.trim();
        scheme.eq_ignore_ascii_case("bearer").then_some(tok)
    });
    let expected_bytes = expected_token.expose_secret().as_bytes();
    let authorized =
        provided_token.is_some_and(|tok| constant_time_eq(tok.as_bytes(), expected_bytes));
    if !authorized {
        write_http_status_cancellable(
            &mut stream,
            "401 Unauthorized",
            "{\"error\":\"missing or invalid MCP bearer token\"}",
            io_timeout,
            &cancel,
        )
        .await;
        return Ok(());
    }

    // Authenticated HTTP `GET` returns clean server capability metadata instead of JSON-RPC
    // `-32700 Parse error` on an empty request body (`BUG-21`).
    if buf.starts_with(b"GET ") {
        request_count.fetch_add(1, Ordering::SeqCst);
        let meta = json!({
            "server": "clustivo-mcp",
            "version": env!("CARGO_PKG_VERSION"),
            "protocolVersion": "2024-11-05",
            "transport": "http-jsonrpc",
            "readOnly": true,
            "methods": [
                "initialize",
                "tools/list",
                "tools/call",
                "resources/list",
                "resources/read",
                "prompts/list",
                "prompts/get"
            ]
        })
        .to_string();
        write_http_status_cancellable(&mut stream, "200 OK", &meta, io_timeout, &cancel).await;
        return Ok(());
    }

    let body_str = String::from_utf8_lossy(&buf[header_end + 4..]).into_owned();

    request_count.fetch_add(1, Ordering::SeqCst);

    // Offload snapshot reads + heavy CPU analysis (`run_sanitizer`, `build_topology`) off Tokio
    // async worker threads (`CONC-15`). Skip spawning if already cancelled.
    if cancel.is_cancelled() {
        return Ok(());
    }
    let ds_bg = Arc::clone(&data_source);
    let cfg_bg = Arc::clone(&config);
    let response_json = tokio::select! {
        biased;
        () = cancel.cancelled() => return Ok(()),
        res = tokio::task::spawn_blocking(move || {
            dispatch_jsonrpc_message(&body_str, ds_bg.as_ref(), &cfg_bg)
        }) => match res {
            Ok(v) => v,
            Err(err) => jsonrpc_error(Value::Null, -32603, &format!("MCP worker error: {err}")),
        },
    };
    let response_body = response_json.to_string();

    let write_res = tokio::select! {
        biased;
        () = cancel.cancelled() => return Ok(()),
        res = tokio::time::timeout(
            io_timeout,
            write_http_status_response(&mut stream, "200 OK", &response_body),
        ) => res,
    };

    match write_res {
        Ok(res) => res,
        Err(_) => Ok(()),
    }
}

/// Pure JSON-RPC 2.0 MCP dispatcher (testable both directly and over loopback TCP).
#[must_use]
pub fn dispatch_jsonrpc_message(
    raw_body: &str,
    data_source: &dyn McpDataSource,
    config: &McpConfig,
) -> Value {
    let parsed: Value = match serde_json::from_str(raw_body.trim()) {
        Ok(v) => v,
        Err(err) => {
            return jsonrpc_error(Value::Null, -32700, &format!("Parse error: {err}"));
        }
    };

    let id = parsed.get("id").cloned().unwrap_or(Value::Null);
    let method = parsed.get("method").and_then(Value::as_str).unwrap_or("");
    let params = parsed.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "initialize" => {
            let requested_ver = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or("2024-11-05");
            let negotiated = if requested_ver == "2025-03-26" {
                "2025-03-26"
            } else {
                "2024-11-05"
            };
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": negotiated,
                    "serverInfo": {
                        "name": "clustivo-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "capabilities": {
                        "tools": { "listChanged": false },
                        "resources": { "subscribe": false, "listChanged": false },
                        "prompts": { "listChanged": false }
                    }
                }
            })
        }
        "ping" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": mcp_read_only_tools_list()
            }
        }),
        "tools/call" => {
            let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match handle_tool_call(tool_name, &args, data_source, config) {
                Ok(payload) => {
                    let (ro_redacted, _) = redact_k8s_json_for_ro_proxy(&payload);
                    let safe_payload = SafetyGuard::redact_json_secrets(&ro_redacted);
                    let text = SafetyGuard::redact_text_secrets(&safe_payload.to_string());
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [
                                {
                                    "type": "text",
                                    "text": text
                                }
                            ],
                            "isError": false
                        }
                    })
                }
                Err((code, msg)) => jsonrpc_error(id, code, &msg),
            }
        }
        "resources/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "resources": mcp_read_only_resources_list(data_source, config)
            }
        }),
        "resources/read" => {
            let uri = params
                .get("uri")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            match handle_resource_read(uri, data_source, config) {
                Ok(payload) => {
                    let (ro_redacted, _) = redact_k8s_json_for_ro_proxy(&payload);
                    let safe_payload = SafetyGuard::redact_json_secrets(&ro_redacted);
                    let text = SafetyGuard::redact_text_secrets(&safe_payload.to_string());
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "contents": [
                                {
                                    "uri": uri,
                                    "mimeType": "application/json",
                                    "text": text
                                }
                            ]
                        }
                    })
                }
                Err((code, msg)) => jsonrpc_error(id, code, &msg),
            }
        }
        "prompts/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "prompts": mcp_read_only_prompts_list()
            }
        }),
        "prompts/get" => {
            let prompt_name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match handle_prompt_get(prompt_name, &args, data_source, config) {
                Ok((description, text)) => {
                    let safe_text = SafetyGuard::redact_text_secrets(&text);
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "description": description,
                            "messages": [
                                {
                                    "role": "user",
                                    "content": {
                                        "type": "text",
                                        "text": safe_text
                                    }
                                }
                            ]
                        }
                    })
                }
                Err((code, msg)) => jsonrpc_error(id, code, &msg),
            }
        }
        other => jsonrpc_error(id, -32601, &format!("Method not found: {other}")),
    }
}

fn mcp_read_only_tools_list() -> Value {
    json!([
        {
            "name": "list_clusters",
            "description": "List allowed Kubernetes clusters visible in Clustivo (read-only)",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "list_resources",
            "description": "List cached Kubernetes resources for a cluster/kind/namespace (read-only, secrets redacted)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cluster_id": { "type": "string" },
                    "kind": { "type": "string" },
                    "namespace": { "type": "string" }
                },
                "required": ["cluster_id"]
            }
        },
        {
            "name": "get_resource",
            "description": "Fetch a single cached resource by cluster/kind/namespace/name with mandatory Secret redaction",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cluster_id": { "type": "string" },
                    "kind": { "type": "string" },
                    "namespace": { "type": "string" },
                    "name": { "type": "string" }
                },
                "required": ["cluster_id", "kind", "name"]
            }
        },
        {
            "name": "get_pod_logs",
            "description": "Return recent buffered pod log lines with secrets scrubbed (read-only)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cluster_id": { "type": "string" },
                    "namespace": { "type": "string" },
                    "pod": { "type": "string" }
                },
                "required": ["cluster_id", "namespace", "pod"]
            }
        },
        {
            "name": "run_sanitizer",
            "description": "Run Clustivo's agentless cluster sanitizer report (read-only)",
            "inputSchema": {
                "type": "object",
                "properties": { "cluster_id": { "type": "string" } },
                "required": ["cluster_id"]
            }
        },
        {
            "name": "get_topology",
            "description": "Return topology nodes and edges for a cluster/namespace (read-only)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cluster_id": { "type": "string" },
                    "namespace": { "type": "string" }
                },
                "required": ["cluster_id"]
            }
        },
        {
            "name": "get_diagnostic_bundle",
            "description": "Assemble a token-budgeted, secret-redacted diagnostic bundle (Pod status, triage, events, owner chain, related refs, logs, sanitizer) (read-only)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cluster_id": { "type": "string" },
                    "kind": { "type": "string" },
                    "namespace": { "type": "string" },
                    "name": { "type": "string" },
                    "max_bytes": { "type": "integer" }
                },
                "required": ["cluster_id"]
            }
        },
        {
            "name": "get_events",
            "description": "List correlated Kubernetes Events filtered by cluster, namespace, involved object, or type (Warning/Normal) (read-only)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cluster_id": { "type": "string" },
                    "namespace": { "type": "string" },
                    "involved_name": { "type": "string" },
                    "warnings_only": { "type": "boolean" }
                },
                "required": ["cluster_id"]
            }
        },
        {
            "name": "get_pod_triage",
            "description": "Run deterministic zero-LLM Pod triage (OOMKilled, CrashLoopBackOff, ImagePullBackOff, Unschedulable, exit codes) (read-only)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cluster_id": { "type": "string" },
                    "namespace": { "type": "string" },
                    "pod": { "type": "string" }
                },
                "required": ["cluster_id", "namespace", "pod"]
            }
        },
        {
            "name": "get_owner_chain",
            "description": "Build the XRay ownership and selector hierarchy tree for a cluster/namespace/object (read-only)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cluster_id": { "type": "string" },
                    "namespace": { "type": "string" },
                    "kind": { "type": "string" },
                    "name": { "type": "string" }
                },
                "required": ["cluster_id"]
            }
        },
        {
            "name": "get_blast_radius",
            "description": "Compute transitive dependency blast radius for a target Kubernetes resource (read-only)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cluster_id": { "type": "string" },
                    "kind": { "type": "string" },
                    "namespace": { "type": "string" },
                    "name": { "type": "string" }
                },
                "required": ["cluster_id", "kind", "name"]
            }
        },
        {
            "name": "get_reachability",
            "description": "Evaluate static NetworkPolicy & CiliumNetworkPolicy L3/L4/L7 reachability matrix for a namespace (read-only)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cluster_id": { "type": "string" },
                    "namespace": { "type": "string" }
                },
                "required": ["cluster_id", "namespace"]
            }
        },
        {
            "name": "get_rbac_tree",
            "description": "Build effective RBAC subject tree and privilege escalation risk findings (read-only)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cluster_id": { "type": "string" }
                },
                "required": ["cluster_id"]
            }
        },
        {
            "name": "get_orphans",
            "description": "Sweep 25 kinds for orphaned or unused Kubernetes resources (read-only)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cluster_id": { "type": "string" },
                    "namespace": { "type": "string" }
                },
                "required": ["cluster_id"]
            }
        },
        {
            "name": "get_capacity",
            "description": "Compute Cluster -> Node -> Pod CPU/memory capacity and allocation matrix (read-only)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cluster_id": { "type": "string" }
                },
                "required": ["cluster_id"]
            }
        },
        {
            "name": "get_attack_paths",
            "description": "Run multi-hop DevSec toxic-combination attack-path analysis (read-only)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cluster_id": { "type": "string" },
                    "namespace": { "type": "string" }
                },
                "required": ["cluster_id"]
            }
        },
        {
            "name": "get_incidents",
            "description": "Correlate warning events and failing workloads into grouped cluster incidents (read-only)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cluster_id": { "type": "string" },
                    "namespace": { "type": "string" }
                },
                "required": ["cluster_id"]
            }
        },
        {
            "name": "get_upgrade_readiness",
            "description": "Scan cached manifests against the offline Kubernetes API deprecation matrix for a target version (read-only)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cluster_id": { "type": "string" },
                    "target_version": { "type": "string" }
                },
                "required": ["cluster_id"]
            }
        },
        {
            "name": "get_gitops_provenance",
            "description": "Inspect Argo CD, Flux CD, and Helm chart provenance labels/annotations for workloads (read-only)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cluster_id": { "type": "string" },
                    "namespace": { "type": "string" },
                    "name": { "type": "string" }
                },
                "required": ["cluster_id"]
            }
        },
        {
            "name": "get_crossplane",
            "description": "Analyze Crossplane XRDs, Compositions, Providers, Functions, Claims, XRs, and Managed Resources DAG (read-only)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cluster_id": { "type": "string" },
                    "namespace": { "type": "string" }
                },
                "required": ["cluster_id"]
            }
        },
        {
            "name": "get_otlp_traces",
            "description": "List recent secret-redacted OpenTelemetry trace spans captured by the local OTLP receiver (read-only)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cluster_id": { "type": "string" },
                    "namespace": { "type": "string" },
                    "service_name": { "type": "string" },
                    "trace_id": { "type": "string" },
                    "limit": { "type": "integer" }
                },
                "required": ["cluster_id"]
            }
        },
        {
            "name": "get_dns_health",
            "description": "Run static read-only CoreDNS, Service/Endpoints/EndpointSlice, NetworkPolicy, and ndots DNS diagnostics (read-only)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cluster_id": { "type": "string" },
                    "namespace": { "type": "string" }
                },
                "required": ["cluster_id"]
            }
        },
        {
            "name": "get_auth_health",
            "description": "Inspect kubeconfig exec-plugin, certificate expiry, and authentication health report (read-only)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cluster_id": { "type": "string" }
                }
            }
        },
        {
            "name": "get_compliance_scorecard",
            "description": "Evaluate offline Kubernetes compliance scorecard (nsa-cisa, cis-k8s, mitre-attack) (read-only)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cluster_id": { "type": "string" },
                    "namespace": { "type": "string" },
                    "framework": { "type": "string" }
                },
                "required": ["cluster_id"]
            }
        },
        {
            "name": "get_runtime_security",
            "description": "Inspect Tetragon TracingPolicies, Falco/Tetragon detector pods, and buffered runtime alerts (read-only)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cluster_id": { "type": "string" },
                    "namespace": { "type": "string" }
                },
                "required": ["cluster_id"]
            }
        },
        {
            "name": "get_hubble_flows",
            "description": "List recent Hubble L4/L7 network flows along with DNS NXDOMAIN, HTTP 5xx, and drop-surge anomaly counts (read-only)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cluster_id": { "type": "string" },
                    "namespace": { "type": "string" },
                    "limit": { "type": "integer" }
                },
                "required": ["cluster_id"]
            }
        },
        {
            "name": "get_cost_allocation",
            "description": "Estimate local namespace CPU/memory/GPU cost allocations from cached Pod requests (read-only)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cluster_id": { "type": "string" },
                    "namespace": { "type": "string" },
                    "window": { "type": "string" }
                },
                "required": ["cluster_id"]
            }
        },
        {
            "name": "list_helm_releases",
            "description": "List Helm v3 releases (or Helm release provenance metadata from cached resources) (read-only)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cluster_id": { "type": "string" },
                    "namespace": { "type": "string" }
                },
                "required": ["cluster_id"]
            }
        }
    ])
}

fn handle_tool_call(
    tool_name: &str,
    args: &Value,
    data_source: &dyn McpDataSource,
    config: &McpConfig,
) -> Result<Value, (i32, String)> {
    match tool_name {
        "list_clusters" => {
            let clusters: Vec<String> = data_source
                .list_cluster_ids()
                .into_iter()
                .filter(|cid| cluster_allowed(cid, config))
                .map(|c| c.0)
                .collect();
            Ok(json!({ "clusters": clusters }))
        }
        "list_resources" => {
            let cid = require_allowed_cluster(args, config)?;
            let kind_filter = args.get("kind").and_then(Value::as_str);
            let ns_filter = args.get("namespace").and_then(Value::as_str);
            if let Some(ns) = ns_filter
                && !namespace_allowed(ns, config)
            {
                return Err((
                    -32602,
                    format!("namespace `{ns}` is not in MCP allowed_namespaces"),
                ));
            }
            let snap = data_source
                .get_snapshot(&cid)
                .ok_or_else(|| (-32602, format!("cluster `{cid}` snapshot not available")))?;
            let mut rows = Vec::new();
            for records in snap.resources_by_kind.values() {
                for rec in records.iter() {
                    if !record_allowed(rec, config) {
                        continue;
                    }
                    if let Some(kf) = kind_filter
                        && !rec.key.kind.kind.eq_ignore_ascii_case(kf)
                    {
                        continue;
                    }
                    if let Some(ns) = ns_filter
                        && rec.key.namespace.as_deref() != Some(ns)
                    {
                        continue;
                    }
                    rows.push(json!({
                        "kind": rec.key.kind.kind,
                        "namespace": rec.key.namespace,
                        "name": rec.key.name,
                        "status": rec.status_phase,
                        "health": rec.health,
                    }));
                }
            }
            Ok(json!({ "cluster_id": cid.0, "count": rows.len(), "resources": rows }))
        }
        "get_resource" => {
            let cid = require_allowed_cluster(args, config)?;
            let kind = args
                .get("kind")
                .and_then(Value::as_str)
                .ok_or_else(|| (-32602, "missing required argument `kind`".to_owned()))?;
            let name = args
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| (-32602, "missing required argument `name`".to_owned()))?;
            let ns = args.get("namespace").and_then(Value::as_str);
            if let Some(ns_val) = ns
                && !namespace_allowed(ns_val, config)
            {
                return Err((
                    -32602,
                    format!("namespace `{ns_val}` is not in MCP allowed_namespaces"),
                ));
            }
            let snap = data_source
                .get_snapshot(&cid)
                .ok_or_else(|| (-32602, format!("cluster `{cid}` snapshot not available")))?;
            // Filter by namespace/cluster-scope/kind policy BEFORE matching so restricted
            // namespaces and hidden kinds return the exact same generic `not found` error
            // (preventing existence/namespace-name oracle leaks, `SEC-13`).
            let found = snap
                .resources_by_kind
                .values()
                .flat_map(|v| v.iter())
                .filter(|r| record_allowed(r, config))
                .find(|r| {
                    r.key.kind.kind.eq_ignore_ascii_case(kind)
                        && r.key.name == name
                        && (ns.is_none() || r.key.namespace.as_deref() == ns)
                })
                .ok_or_else(|| (-32602, format!("resource `{kind}/{name}` not found")))?;
            let raw = found.summary_json.as_deref().cloned().unwrap_or_else(|| {
                json!({
                    "kind": found.key.kind.kind,
                    "metadata": {
                        "name": found.key.name,
                        "namespace": found.key.namespace,
                        "labels": found.labels,
                    },
                    "status": { "phase": found.status_phase }
                })
            });
            // Unconditionally redact Secret data even if config.redact_secrets were tampered with.
            Ok(SafetyGuard::redact_json_secrets(&raw))
        }
        "get_pod_logs" => {
            let cid = require_allowed_cluster(args, config)?;
            let ns = args
                .get("namespace")
                .and_then(Value::as_str)
                .ok_or_else(|| (-32602, "missing required argument `namespace`".to_owned()))?;
            let pod = args
                .get("pod")
                .and_then(Value::as_str)
                .ok_or_else(|| (-32602, "missing required argument `pod`".to_owned()))?;
            if !namespace_allowed(ns, config) {
                return Err((
                    -32602,
                    format!("namespace `{ns}` is not in MCP allowed_namespaces"),
                ));
            }
            let lines: Vec<String> = data_source
                .get_recent_logs(&cid, ns, pod)
                .into_iter()
                .map(|l| SafetyGuard::redact_text_secrets(&l))
                .collect();
            Ok(json!({ "cluster_id": cid.0, "namespace": ns, "pod": pod, "lines": lines }))
        }
        "run_sanitizer" => {
            let cid = require_allowed_cluster(args, config)?;
            let raw_snap = data_source
                .get_snapshot(&cid)
                .ok_or_else(|| (-32602, format!("cluster `{cid}` snapshot not available")))?;
            let scoped_snap = scope_snapshot_to_allowed_namespaces(raw_snap, config);
            let mut report = run_sanitizer(&scoped_snap, crate::real_helpers::current_epoch_ms());
            report.findings.retain(|f| {
                kind_allowed(&f.target.kind.kind, config)
                    && namespace_opt_allowed(f.target.namespace.as_deref(), config)
            });
            serde_json::to_value(report).map_err(|e| (-32603, e.to_string()))
        }
        "get_topology" => {
            let cid = require_allowed_cluster(args, config)?;
            let ns = args.get("namespace").and_then(Value::as_str);
            if let Some(ns_val) = ns
                && !namespace_allowed(ns_val, config)
            {
                return Err((
                    -32602,
                    format!("namespace `{ns_val}` is not in MCP allowed_namespaces"),
                ));
            }
            let raw_snap = data_source
                .get_snapshot(&cid)
                .ok_or_else(|| (-32602, format!("cluster `{cid}` snapshot not available")))?;
            let scoped_snap = scope_snapshot_to_allowed_namespaces(raw_snap, config);
            let mut graph = build_topology(
                &scoped_snap,
                &TopologyOptions {
                    namespace: ns.map(str::to_owned),
                    layout: TopologyLayoutKind::Architecture,
                    ..TopologyOptions::default()
                },
            );
            graph.nodes.retain(|n| {
                kind_allowed(&n.key.kind.kind, config)
                    && namespace_opt_allowed(n.key.namespace.as_deref(), config)
            });
            let kept_ids: std::collections::HashSet<&str> =
                graph.nodes.iter().map(|n| n.id.as_str()).collect();
            graph
                .edges
                .retain(|e| kept_ids.contains(e.from.as_str()) && kept_ids.contains(e.to.as_str()));
            Ok(json!({
                "cluster_id": cid.0,
                "node_count": graph.nodes.len(),
                "edge_count": graph.edges.len(),
                "nodes": graph.nodes.iter().map(|n| json!({
                    "id": n.id,
                    "kind": n.key.kind.kind,
                    "namespace": n.key.namespace,
                    "name": n.key.name,
                    "health": n.health,
                })).collect::<Vec<_>>(),
            }))
        }
        "get_diagnostic_bundle" => {
            let cid = require_allowed_cluster(args, config)?;
            let ns = args.get("namespace").and_then(Value::as_str);
            if let Some(ns_val) = ns
                && !namespace_allowed(ns_val, config)
            {
                return Err((
                    -32602,
                    format!("namespace `{ns_val}` is not in MCP allowed_namespaces"),
                ));
            }
            let kind = args.get("kind").and_then(Value::as_str);
            let name = args.get("name").and_then(Value::as_str);
            let raw_snap = data_source
                .get_snapshot(&cid)
                .ok_or_else(|| (-32602, format!("cluster `{cid}` snapshot not available")))?;
            let scoped_snap = scope_snapshot_to_allowed_namespaces(raw_snap, config);
            let target_key = match (kind, name) {
                (Some(k), Some(n)) => scoped_snap
                    .resources_by_kind
                    .values()
                    .flat_map(|v| v.iter())
                    .find(|r| {
                        r.key.kind.kind.eq_ignore_ascii_case(k)
                            && r.key.name == n
                            && (ns.is_none() || r.key.namespace.as_deref() == ns)
                    })
                    .map(|r| r.key.clone()),
                _ => None,
            };
            let pod_logs = match (&target_key, ns) {
                (Some(tk), _) if tk.kind.kind.eq_ignore_ascii_case("Pod") => {
                    if let Some(ref pns) = tk.namespace {
                        data_source.get_recent_logs(&cid, pns, &tk.name)
                    } else {
                        Vec::new()
                    }
                }
                _ => Vec::new(),
            };
            let max_bytes = args
                .get("max_bytes")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(clustivo_analysis::DEFAULT_DIAGNOSTIC_BUNDLE_MAX_BYTES)
                .clamp(1024, 65_536);
            let mut input =
                DiagnosticBundleInput::new(&scoped_snap, crate::real_helpers::current_epoch_ms());
            input.target = target_key.as_ref();
            input.current_logs = &pod_logs;
            input.allowed_namespaces = &config.allowed_namespaces;
            input.max_bytes = max_bytes;
            let bundle = build_diagnostic_bundle(&input);
            serde_json::to_value(bundle).map_err(|e| (-32603, e.to_string()))
        }
        "get_events" => {
            let cid = require_allowed_cluster(args, config)?;
            let ns = args.get("namespace").and_then(Value::as_str);
            if let Some(ns_val) = ns
                && !namespace_allowed(ns_val, config)
            {
                return Err((
                    -32602,
                    format!("namespace `{ns_val}` is not in MCP allowed_namespaces"),
                ));
            }
            let involved = args.get("involved_name").and_then(Value::as_str);
            let warnings_only = args
                .get("warnings_only")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let raw_snap = data_source
                .get_snapshot(&cid)
                .ok_or_else(|| (-32602, format!("cluster `{cid}` snapshot not available")))?;
            let scoped_snap = scope_snapshot_to_allowed_namespaces(raw_snap, config);
            let mut events = Vec::new();
            for rec in scoped_snap
                .resources_by_kind
                .values()
                .flat_map(|v| v.iter())
                .filter(|r| r.key.kind.kind.eq_ignore_ascii_case("Event"))
            {
                if let Some(ns_f) = ns
                    && rec.key.namespace.as_deref() != Some(ns_f)
                {
                    continue;
                }
                let json_body = rec.summary_json.as_deref();
                let ev_type = json_body
                    .and_then(|j| j.get("type"))
                    .and_then(Value::as_str)
                    .unwrap_or("Normal");
                if warnings_only && !ev_type.eq_ignore_ascii_case("Warning") {
                    continue;
                }
                let inv_name = json_body
                    .and_then(|j| j.pointer("/involvedObject/name"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if let Some(target_inv) = involved
                    && !inv_name.eq_ignore_ascii_case(target_inv)
                {
                    continue;
                }
                events.push(json!({
                    "namespace": rec.key.namespace,
                    "name": rec.key.name,
                    "type": ev_type,
                    "reason": json_body.and_then(|j| j.get("reason")).and_then(Value::as_str).unwrap_or(""),
                    "involved_object": inv_name,
                    "message": json_body.and_then(|j| j.get("message")).and_then(Value::as_str).unwrap_or(""),
                    "count": json_body.and_then(|j| j.get("count")).and_then(Value::as_u64).unwrap_or(1),
                }));
            }
            Ok(json!({ "cluster_id": cid.0, "count": events.len(), "events": events }))
        }
        "get_pod_triage" => {
            let cid = require_allowed_cluster(args, config)?;
            let ns = args
                .get("namespace")
                .and_then(Value::as_str)
                .ok_or_else(|| (-32602, "missing required argument `namespace`".to_owned()))?;
            let pod_name = args
                .get("pod")
                .and_then(Value::as_str)
                .ok_or_else(|| (-32602, "missing required argument `pod`".to_owned()))?;
            if !namespace_allowed(ns, config) {
                return Err((
                    -32602,
                    format!("namespace `{ns}` is not in MCP allowed_namespaces"),
                ));
            }
            let raw_snap = data_source
                .get_snapshot(&cid)
                .ok_or_else(|| (-32602, format!("cluster `{cid}` snapshot not available")))?;
            let scoped_snap = scope_snapshot_to_allowed_namespaces(raw_snap, config);
            let pod = scoped_snap
                .resources_by_kind
                .values()
                .flat_map(|v| v.iter())
                .find(|r| {
                    r.key.kind.kind.eq_ignore_ascii_case("Pod")
                        && r.key.namespace.as_deref() == Some(ns)
                        && r.key.name == pod_name
                })
                .ok_or_else(|| (-32602, format!("Pod `{ns}/{pod_name}` not found")))?;
            let ev_recs: Vec<&ResourceRecord> = scoped_snap
                .resources_by_kind
                .values()
                .flat_map(|v| v.iter())
                .filter(|r| {
                    r.key.kind.kind.eq_ignore_ascii_case("Event")
                        && r.key.namespace.as_deref() == Some(ns)
                })
                .collect();
            let card = triage_pod_with_events(pod, &ev_recs).unwrap_or_else(|| {
                clustivo_types::PodTriageCard {
                    cause: clustivo_types::PodTriageCause::Healthy,
                    headline: format!("Pod `{ns}/{pod_name}` appears healthy"),
                    explanation: "No active waiting or crash conditions detected.".to_owned(),
                    exit_code: None,
                    container_name: None,
                    suggested_actions: Vec::new(),
                }
            });
            serde_json::to_value(card).map_err(|e| (-32603, e.to_string()))
        }
        "get_owner_chain" => {
            let cid = require_allowed_cluster(args, config)?;
            let ns = args.get("namespace").and_then(Value::as_str);
            if let Some(ns_val) = ns
                && !namespace_allowed(ns_val, config)
            {
                return Err((
                    -32602,
                    format!("namespace `{ns_val}` is not in MCP allowed_namespaces"),
                ));
            }
            let kind = args.get("kind").and_then(Value::as_str);
            let name = args.get("name").and_then(Value::as_str);
            let raw_snap = data_source
                .get_snapshot(&cid)
                .ok_or_else(|| (-32602, format!("cluster `{cid}` snapshot not available")))?;
            let scoped_snap = scope_snapshot_to_allowed_namespaces(raw_snap, config);
            let root_key = match (kind, name) {
                (Some(k), Some(n)) => scoped_snap
                    .resources_by_kind
                    .values()
                    .flat_map(|v| v.iter())
                    .find(|r| {
                        r.key.kind.kind.eq_ignore_ascii_case(k)
                            && r.key.name == n
                            && (ns.is_none() || r.key.namespace.as_deref() == ns)
                    })
                    .map(|r| r.key.clone()),
                _ => None,
            };
            let tree = build_xray_tree(&scoped_snap, ns, root_key.as_ref());
            serde_json::to_value(tree).map_err(|e| (-32603, e.to_string()))
        }
        "get_blast_radius" => {
            let cid = require_allowed_cluster(args, config)?;
            let kind = args
                .get("kind")
                .and_then(Value::as_str)
                .ok_or_else(|| (-32602, "missing required argument `kind`".to_owned()))?;
            let name = args
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| (-32602, "missing required argument `name`".to_owned()))?;
            let ns = args.get("namespace").and_then(Value::as_str);
            if let Some(ns_val) = ns
                && !namespace_allowed(ns_val, config)
            {
                return Err((
                    -32602,
                    format!("namespace `{ns_val}` is not in MCP allowed_namespaces"),
                ));
            }
            let raw_snap = data_source
                .get_snapshot(&cid)
                .ok_or_else(|| (-32602, format!("cluster `{cid}` snapshot not available")))?;
            let scoped_snap = scope_snapshot_to_allowed_namespaces(raw_snap, config);
            let found = scoped_snap
                .resources_by_kind
                .values()
                .flat_map(|v| v.iter())
                .find(|r| {
                    r.key.kind.kind.eq_ignore_ascii_case(kind)
                        && r.key.name == name
                        && (ns.is_none() || r.key.namespace.as_deref() == ns)
                })
                .ok_or_else(|| (-32602, format!("resource `{kind}/{name}` not found")))?;
            let mut impacted: Vec<String> = compute_blast_radius(&scoped_snap, &found.key)
                .into_iter()
                .collect();
            impacted.sort();
            Ok(json!({
                "cluster_id": cid.0,
                "target": found.key.display_qualified(),
                "impacted_count": impacted.len(),
                "impacted_nodes": impacted,
            }))
        }
        "get_reachability" => {
            let cid = require_allowed_cluster(args, config)?;
            let ns = args
                .get("namespace")
                .and_then(Value::as_str)
                .ok_or_else(|| (-32602, "missing required argument `namespace`".to_owned()))?;
            if !namespace_allowed(ns, config) {
                return Err((
                    -32602,
                    format!("namespace `{ns}` is not in MCP allowed_namespaces"),
                ));
            }
            let raw_snap = data_source
                .get_snapshot(&cid)
                .ok_or_else(|| (-32602, format!("cluster `{cid}` snapshot not available")))?;
            let scoped_snap = scope_snapshot_to_allowed_namespaces(raw_snap, config);
            let matrix = compute_reachability(&scoped_snap, ns);
            serde_json::to_value(matrix).map_err(|e| (-32603, e.to_string()))
        }
        "get_rbac_tree" => {
            let cid = require_allowed_cluster(args, config)?;
            let raw_snap = data_source
                .get_snapshot(&cid)
                .ok_or_else(|| (-32602, format!("cluster `{cid}` snapshot not available")))?;
            let scoped_snap = scope_snapshot_to_allowed_namespaces(raw_snap, config);
            let tree = build_rbac_subject_tree(&scoped_snap);
            let risks: Vec<Value> = detect_rbac_escalation_risks(&tree)
                .into_iter()
                .map(|r| {
                    json!({
                        "subject_kind": r.subject_kind,
                        "subject_name": r.subject_name,
                        "subject_namespace": r.subject_namespace,
                        "risk_code": r.risk_code,
                        "summary": r.summary,
                    })
                })
                .collect();
            Ok(json!({
                "cluster_id": cid.0,
                "subject_count": tree.subjects.len(),
                "subjects": tree.subjects,
                "escalation_risks": risks,
            }))
        }
        "get_orphans" => {
            let cid = require_allowed_cluster(args, config)?;
            let ns = args.get("namespace").and_then(Value::as_str);
            if let Some(ns_val) = ns
                && !namespace_allowed(ns_val, config)
            {
                return Err((
                    -32602,
                    format!("namespace `{ns_val}` is not in MCP allowed_namespaces"),
                ));
            }
            let raw_snap = data_source
                .get_snapshot(&cid)
                .ok_or_else(|| (-32602, format!("cluster `{cid}` snapshot not available")))?;
            let scoped_snap = scope_snapshot_to_allowed_namespaces(raw_snap, config);
            let report = scan_orphaned_resources(
                &scoped_snap,
                ns,
                &[],
                crate::real_helpers::current_epoch_ms(),
            );
            serde_json::to_value(report).map_err(|e| (-32603, e.to_string()))
        }
        "get_capacity" => {
            let cid = require_allowed_cluster(args, config)?;
            let raw_snap = data_source
                .get_snapshot(&cid)
                .ok_or_else(|| (-32602, format!("cluster `{cid}` snapshot not available")))?;
            let scoped_snap = scope_snapshot_to_allowed_namespaces(raw_snap, config);
            let rows = compute_capacity_matrix(&[&scoped_snap]);
            Ok(json!({
                "cluster_id": cid.0,
                "row_count": rows.len(),
                "rows": rows,
            }))
        }
        "get_attack_paths" => {
            let cid = require_allowed_cluster(args, config)?;
            let ns = args.get("namespace").and_then(Value::as_str);
            if let Some(ns_val) = ns
                && !namespace_allowed(ns_val, config)
            {
                return Err((
                    -32602,
                    format!("namespace `{ns_val}` is not in MCP allowed_namespaces"),
                ));
            }
            let raw_snap = data_source
                .get_snapshot(&cid)
                .ok_or_else(|| (-32602, format!("cluster `{cid}` snapshot not available")))?;
            let scoped_snap = scope_snapshot_to_allowed_namespaces(raw_snap, config);
            let now_ms = crate::real_helpers::current_epoch_ms();
            let topo = build_topology(
                &scoped_snap,
                &TopologyOptions {
                    namespace: ns.map(str::to_owned),
                    layout: TopologyLayoutKind::Architecture,
                    ..TopologyOptions::default()
                },
            );
            let reach_ns = ns
                .or_else(|| scoped_snap.namespaces.first().map(String::as_str))
                .unwrap_or("default");
            let reach = compute_reachability(&scoped_snap, reach_ns);
            let rbac = build_rbac_subject_tree(&scoped_snap);
            let iam = analyze_cloud_iam(&scoped_snap, now_ms);
            let report =
                analyze_attack_paths(&scoped_snap, &topo, &reach, &rbac, &iam, &[], now_ms);
            serde_json::to_value(report).map_err(|e| (-32603, e.to_string()))
        }
        "get_incidents" => {
            let cid = require_allowed_cluster(args, config)?;
            let ns = args.get("namespace").and_then(Value::as_str);
            if let Some(ns_val) = ns
                && !namespace_allowed(ns_val, config)
            {
                return Err((
                    -32602,
                    format!("namespace `{ns_val}` is not in MCP allowed_namespaces"),
                ));
            }
            let raw_snap = data_source
                .get_snapshot(&cid)
                .ok_or_else(|| (-32602, format!("cluster `{cid}` snapshot not available")))?;
            let scoped_snap = scope_snapshot_to_allowed_namespaces(raw_snap, config);
            let topo = build_topology(
                &scoped_snap,
                &TopologyOptions {
                    namespace: ns.map(str::to_owned),
                    layout: TopologyLayoutKind::Architecture,
                    ..TopologyOptions::default()
                },
            );
            let event_vals: Vec<Value> = scoped_snap
                .resources_by_kind
                .values()
                .flat_map(|v| v.iter())
                .filter(|r| r.key.kind.kind.eq_ignore_ascii_case("Event"))
                .filter_map(|r| r.summary_json.as_deref().cloned())
                .collect();
            let incidents = build_correlated_incidents(
                &scoped_snap,
                &topo,
                &[],
                &event_vals,
                crate::real_helpers::current_epoch_ms(),
            );
            Ok(json!({
                "cluster_id": cid.0,
                "incident_count": incidents.len(),
                "incidents": incidents,
            }))
        }
        "get_upgrade_readiness" => {
            let cid = require_allowed_cluster(args, config)?;
            let target_ver = args
                .get("target_version")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("1.35");
            let raw_snap = data_source
                .get_snapshot(&cid)
                .ok_or_else(|| (-32602, format!("cluster `{cid}` snapshot not available")))?;
            let scoped_snap = scope_snapshot_to_allowed_namespaces(raw_snap, config);
            let report = scan_upgrade_readiness(
                &scoped_snap,
                target_ver,
                crate::real_helpers::current_epoch_ms(),
            );
            serde_json::to_value(report).map_err(|e| (-32603, e.to_string()))
        }
        "get_gitops_provenance" => {
            let cid = require_allowed_cluster(args, config)?;
            let ns = args.get("namespace").and_then(Value::as_str);
            if let Some(ns_val) = ns
                && !namespace_allowed(ns_val, config)
            {
                return Err((
                    -32602,
                    format!("namespace `{ns_val}` is not in MCP allowed_namespaces"),
                ));
            }
            let name_filter = args.get("name").and_then(Value::as_str);
            let raw_snap = data_source
                .get_snapshot(&cid)
                .ok_or_else(|| (-32602, format!("cluster `{cid}` snapshot not available")))?;
            let scoped_snap = scope_snapshot_to_allowed_namespaces(raw_snap, config);
            let mut entries = Vec::new();
            for rec in scoped_snap
                .resources_by_kind
                .values()
                .flat_map(|v| v.iter())
            {
                if let Some(ns_f) = ns
                    && rec.key.namespace.as_deref() != Some(ns_f)
                {
                    continue;
                }
                if let Some(nf) = name_filter
                    && rec.key.name != nf
                {
                    continue;
                }
                let argo_app = rec
                    .labels
                    .get("argocd.argoproj.io/instance")
                    .or_else(|| rec.annotations.get("argocd.argoproj.io/tracking-id"))
                    .cloned();
                let flux_ks = rec
                    .labels
                    .get("kustomize.toolkit.fluxcd.io/name")
                    .or_else(|| rec.labels.get("helm.toolkit.fluxcd.io/name"))
                    .cloned();
                let helm_release = rec
                    .annotations
                    .get("meta.helm.sh/release-name")
                    .or_else(|| rec.labels.get("app.kubernetes.io/instance"))
                    .cloned();
                let helm_chart = rec.labels.get("helm.sh/chart").cloned();
                let managed_by = rec.labels.get("app.kubernetes.io/managed-by").cloned();
                if argo_app.is_some()
                    || flux_ks.is_some()
                    || helm_release.is_some()
                    || helm_chart.is_some()
                {
                    entries.push(json!({
                        "kind": rec.key.kind.kind,
                        "namespace": rec.key.namespace,
                        "name": rec.key.name,
                        "managed_by": managed_by,
                        "argocd_app": argo_app,
                        "flux_owner": flux_ks,
                        "helm_release": helm_release,
                        "helm_chart": helm_chart,
                    }));
                }
            }
            Ok(json!({
                "cluster_id": cid.0,
                "count": entries.len(),
                "provenance": entries,
            }))
        }
        "get_crossplane" => {
            let cid = require_allowed_cluster(args, config)?;
            let ns = args.get("namespace").and_then(Value::as_str);
            if let Some(ns_val) = ns
                && !namespace_allowed(ns_val, config)
            {
                return Err((
                    -32602,
                    format!("namespace `{ns_val}` is not in MCP allowed_namespaces"),
                ));
            }
            let raw_snap = data_source
                .get_snapshot(&cid)
                .ok_or_else(|| (-32602, format!("cluster `{cid}` snapshot not available")))?;
            let scoped_snap = scope_snapshot_to_allowed_namespaces(raw_snap, config);
            let mut xrds = Vec::new();
            let mut compositions = Vec::new();
            let mut providers = Vec::new();
            let mut functions = Vec::new();
            let mut provider_configs = Vec::new();
            let mut claims = Vec::new();
            let mut xrs = Vec::new();
            let mut managed_resources = Vec::new();
            let mut events = Vec::new();
            for rec in scoped_snap
                .resources_by_kind
                .values()
                .flat_map(|v| v.iter())
            {
                let group = rec.key.kind.group.to_ascii_lowercase();
                let kind = rec.key.kind.kind.as_str();
                let Some(val) = rec.summary_json.as_deref() else {
                    continue;
                };
                if kind == "Event" && group.is_empty() {
                    events.push(val.clone());
                } else if kind == "CompositeResourceDefinition" && group.contains("crossplane.io") {
                    xrds.push(val.clone());
                } else if kind == "Composition" && group.contains("crossplane.io") {
                    compositions.push(val.clone());
                } else if kind == "Provider" && group.contains("pkg.crossplane.io") {
                    providers.push(val.clone());
                } else if kind == "Function" && group.contains("pkg.crossplane.io") {
                    functions.push(val.clone());
                } else if kind == "ProviderConfig" && group.contains("crossplane.io") {
                    provider_configs.push(val.clone());
                } else if group.contains("crossplane.io") {
                    if rec.key.namespace.is_some() {
                        claims.push(val.clone());
                    } else if kind.starts_with('X') {
                        xrs.push(val.clone());
                    } else {
                        managed_resources.push(val.clone());
                    }
                }
            }
            let installed = !xrds.is_empty()
                || !compositions.is_empty()
                || !providers.is_empty()
                || !functions.is_empty()
                || !provider_configs.is_empty()
                || !claims.is_empty()
                || !xrs.is_empty()
                || !managed_resources.is_empty()
                || scoped_snap
                    .discovered_kinds
                    .iter()
                    .any(|k| k.group.to_ascii_lowercase().contains("crossplane.io"));
            let report = analyze_crossplane_raw(&CrossplaneAnalysisInput {
                cluster_id: &cid,
                installed,
                namespace: ns,
                now_epoch_ms: crate::real_helpers::current_epoch_ms(),
                xrds: &xrds,
                compositions: &compositions,
                providers: &providers,
                functions: &functions,
                provider_configs: &provider_configs,
                claims: &claims,
                xrs: &xrs,
                managed_resources: &managed_resources,
                events: &events,
            });
            serde_json::to_value(report).map_err(|e| (-32603, e.to_string()))
        }
        "get_otlp_traces" => {
            let cid = require_allowed_cluster(args, config)?;
            let ns = args.get("namespace").and_then(Value::as_str);
            if let Some(ns_val) = ns
                && !namespace_allowed(ns_val, config)
            {
                return Err((
                    -32602,
                    format!("namespace `{ns_val}` is not in MCP allowed_namespaces"),
                ));
            }
            let service_filter = args.get("service_name").and_then(Value::as_str);
            let trace_id_filter = args.get("trace_id").and_then(Value::as_str);
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .map_or(100usize, |n| (n as usize).clamp(1, 200));
            let spans: Vec<TraceSpan> = data_source
                .get_otlp_traces(&cid, ns)
                .into_iter()
                .filter(|s| {
                    let span_ns = s
                        .k8s_namespace
                        .as_deref()
                        .or_else(|| {
                            s.attributes
                                .get("k8s.namespace.name")
                                .or_else(|| s.attributes.get("service.namespace"))
                                .map(String::as_str)
                        })
                        .filter(|v| !v.is_empty());
                    match span_ns {
                        Some(ns_val) if !namespace_allowed(ns_val, config) => return false,
                        None if !config.allowed_namespaces.is_empty()
                            && !config.allow_cluster_scoped =>
                        {
                            return false;
                        }
                        _ => {}
                    }
                    if let Some(svc) = service_filter
                        && !s.service_name.eq_ignore_ascii_case(svc)
                    {
                        return false;
                    }
                    if let Some(tid) = trace_id_filter
                        && s.trace_id != tid
                    {
                        return false;
                    }
                    true
                })
                .take(limit)
                .collect();
            Ok(json!({
                "cluster_id": cid.0,
                "count": spans.len(),
                "spans": spans,
            }))
        }
        "get_dns_health" => {
            let cid = require_allowed_cluster(args, config)?;
            let ns = args.get("namespace").and_then(Value::as_str);
            if let Some(ns_val) = ns
                && !namespace_allowed(ns_val, config)
            {
                return Err((
                    -32602,
                    format!("namespace `{ns_val}` is not in MCP allowed_namespaces"),
                ));
            }
            let raw_snap = data_source
                .get_snapshot(&cid)
                .ok_or_else(|| (-32602, format!("cluster `{cid}` snapshot not available")))?;
            let scoped_snap = scope_snapshot_to_allowed_namespaces(raw_snap, config);
            let report = analyze_dns_and_connectivity(
                &scoped_snap,
                ns,
                crate::real_helpers::current_epoch_ms(),
            );
            serde_json::to_value(report).map_err(|e| (-32603, e.to_string()))
        }
        "get_auth_health" => {
            let requested_cid = args.get("cluster_id").and_then(Value::as_str);
            if let Some(cid_raw) = requested_cid {
                let cid = ClusterId::from(cid_raw);
                if !cluster_allowed(&cid, config) {
                    return Err((
                        -32602,
                        format!("cluster `{cid}` is not in MCP allowed_clusters"),
                    ));
                }
            }
            match data_source.get_auth_health() {
                Some(mut report) => {
                    if !config.allowed_clusters.is_empty() || requested_cid.is_some() {
                        report.contexts.retain(|row| {
                            let ctx_cid = ClusterId::from(row.context_name.as_str());
                            let cls_cid = ClusterId::from(row.cluster_name.as_str());
                            let allowed = cluster_allowed(&ctx_cid, config)
                                || cluster_allowed(&cls_cid, config);
                            let matches_req = requested_cid.is_none_or(|req| {
                                row.context_name == req || row.cluster_name == req
                            });
                            allowed && matches_req
                        });
                        report.total_contexts = report.contexts.len();
                        report.scanned_files.clear();
                    }
                    serde_json::to_value(report).map_err(|e| (-32603, e.to_string()))
                }
                None => Ok(json!({
                    "available": false,
                    "entries": [],
                    "note": "kubeconfig auth health report not attached to this MCP data source"
                })),
            }
        }
        "get_compliance_scorecard" => {
            let cid = require_allowed_cluster(args, config)?;
            let ns = args.get("namespace").and_then(Value::as_str);
            if let Some(ns_val) = ns
                && !namespace_allowed(ns_val, config)
            {
                return Err((
                    -32602,
                    format!("namespace `{ns_val}` is not in MCP allowed_namespaces"),
                ));
            }
            let framework = match args
                .get("framework")
                .and_then(Value::as_str)
                .map(|s| s.to_ascii_lowercase())
                .as_deref()
            {
                None | Some("nsa-cisa") | Some("nsa_cisa") => ComplianceFramework::NsaCisa,
                Some("cis-k8s") | Some("cis_k8s") | Some("cis") => ComplianceFramework::CisK8sApi,
                Some("mitre-attack") | Some("mitre_attack") | Some("mitre") => {
                    ComplianceFramework::MitreAttackContainers
                }
                Some(other) => {
                    return Err((
                        -32602,
                        format!(
                            "unknown compliance framework `{other}`; expected nsa-cisa, cis-k8s, or mitre-attack"
                        ),
                    ));
                }
            };
            let raw_snap = data_source
                .get_snapshot(&cid)
                .ok_or_else(|| (-32602, format!("cluster `{cid}` snapshot not available")))?;
            let scoped_snap = scope_snapshot_to_allowed_namespaces(raw_snap, config);
            let scorecard = evaluate_compliance_scorecard(&scoped_snap, framework, ns);
            serde_json::to_value(scorecard).map_err(|e| (-32603, e.to_string()))
        }
        "get_runtime_security" => {
            let cid = require_allowed_cluster(args, config)?;
            let ns = args.get("namespace").and_then(Value::as_str);
            if let Some(ns_val) = ns
                && !namespace_allowed(ns_val, config)
            {
                return Err((
                    -32602,
                    format!("namespace `{ns_val}` is not in MCP allowed_namespaces"),
                ));
            }
            let mut report = data_source.get_runtime_security(&cid, ns);
            // Enforce MCP namespace & cluster-scoped policy on both policies and alerts!
            if !config.allowed_namespaces.is_empty() || !config.allow_cluster_scoped {
                report.tracing_policies.retain(|pol| {
                    if pol.namespaced {
                        pol.key
                            .namespace
                            .as_deref()
                            .is_some_and(|n| namespace_allowed(n, config))
                    } else {
                        config.allow_cluster_scoped
                    }
                });
                report
                    .alerts
                    .retain(|alert| match alert.namespace.as_deref() {
                        Some(n) => namespace_allowed(n, config),
                        None => config.allow_cluster_scoped,
                    });
            }
            serde_json::to_value(report).map_err(|e| (-32603, e.to_string()))
        }
        "get_hubble_flows" => {
            let cid = require_allowed_cluster(args, config)?;
            let ns = args.get("namespace").and_then(Value::as_str);
            if let Some(ns_val) = ns
                && !namespace_allowed(ns_val, config)
            {
                return Err((
                    -32602,
                    format!("namespace `{ns_val}` is not in MCP allowed_namespaces"),
                ));
            }
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .map_or(100usize, |n| (n as usize).clamp(1, 500));
            let flows: Vec<HubbleFlowRecord> = data_source
                .get_hubble_flows(&cid, ns)
                .into_iter()
                .filter(|f| {
                    (f.source_namespace.is_empty()
                        || namespace_allowed(&f.source_namespace, config))
                        && (f.dest_namespace.is_empty()
                            || namespace_allowed(&f.dest_namespace, config))
                })
                .take(limit)
                .collect();
            let anomalies = crate::hubble_bridge::summarize_hubble_anomalies(&flows);
            Ok(json!({
                "cluster_id": cid.0,
                "count": flows.len(),
                "anomalies": {
                    "total_flows": anomalies.total_flows,
                    "dropped_flows": anomalies.dropped_flows,
                    "dns_nxdomain_count": anomalies.dns_nxdomain_count,
                    "http_5xx_count": anomalies.http_5xx_count,
                    "top_drop_reasons": anomalies.top_drop_reasons,
                    "drop_surge_warning": anomalies.drop_surge_warning,
                },
                "flows": flows,
            }))
        }
        "get_cost_allocation" => {
            let cid = require_allowed_cluster(args, config)?;
            let ns = args.get("namespace").and_then(Value::as_str);
            if let Some(ns_val) = ns
                && !namespace_allowed(ns_val, config)
            {
                return Err((
                    -32602,
                    format!("namespace `{ns_val}` is not in MCP allowed_namespaces"),
                ));
            }
            let window = args.get("window").and_then(Value::as_str).unwrap_or("24h");
            let raw_snap = data_source
                .get_snapshot(&cid)
                .ok_or_else(|| (-32602, format!("cluster `{cid}` snapshot not available")))?;
            let scoped_snap = scope_snapshot_to_allowed_namespaces(raw_snap, config);
            let mut allocations = crate::opencost::estimate_local_allocations(
                &cid,
                window,
                &scoped_snap,
                &LocalPricingConfig::default(),
            );
            if let Some(ns_f) = ns {
                allocations.retain(|a| a.namespace.as_deref() == Some(ns_f));
            }
            let total_cost_usd: f64 = allocations.iter().map(|a| a.total_cost_usd).sum();
            Ok(json!({
                "cluster_id": cid.0,
                "window": window,
                "estimated": true,
                "total_cost_usd": (total_cost_usd * 100.0).round() / 100.0,
                "allocations": allocations,
            }))
        }
        "list_helm_releases" => {
            let cid = require_allowed_cluster(args, config)?;
            let ns = args.get("namespace").and_then(Value::as_str);
            if let Some(ns_val) = ns
                && !namespace_allowed(ns_val, config)
            {
                return Err((
                    -32602,
                    format!("namespace `{ns_val}` is not in MCP allowed_namespaces"),
                ));
            }
            let live_releases: Vec<HelmReleaseSummary> = data_source
                .list_helm_releases(&cid, ns)
                .into_iter()
                .filter(|r| namespace_allowed(&r.namespace, config))
                .collect();
            if !live_releases.is_empty() {
                return Ok(json!({
                    "cluster_id": cid.0,
                    "source": "helm_storage",
                    "count": live_releases.len(),
                    "releases": live_releases,
                }));
            }
            // Fallback: surface Helm release metadata inferred from cached snapshot annotations/labels.
            let mut inferred: BTreeMap<(String, String), Option<String>> = BTreeMap::new();
            if let Some(raw_snap) = data_source.get_snapshot(&cid) {
                let scoped_snap = scope_snapshot_to_allowed_namespaces(raw_snap, config);
                for rec in scoped_snap
                    .resources_by_kind
                    .values()
                    .flat_map(|v| v.iter())
                {
                    let Some(rec_ns) = rec.key.namespace.as_deref() else {
                        continue;
                    };
                    if let Some(ns_f) = ns
                        && rec_ns != ns_f
                    {
                        continue;
                    }
                    let Some(rel_name) = rec.annotations.get("meta.helm.sh/release-name") else {
                        continue;
                    };
                    let chart = rec.labels.get("helm.sh/chart").cloned();
                    inferred
                        .entry((rec_ns.to_owned(), rel_name.clone()))
                        .or_insert(chart);
                }
            }
            let releases: Vec<Value> = inferred
                .into_iter()
                .map(|((namespace, name), chart)| {
                    json!({
                        "namespace": namespace,
                        "name": name,
                        "chart": chart,
                    })
                })
                .collect();
            Ok(json!({
                "cluster_id": cid.0,
                "source": "snapshot_labels",
                "count": releases.len(),
                "releases": releases,
            }))
        }
        other => Err((
            -32601,
            format!("read-only MCP server does not expose tool `{other}`"),
        )),
    }
}

/// Runs the Read-Only MCP JSON-RPC 2.0 server over `stdio` (newline-delimited JSON-RPC) for
/// `clustivo --mcp-stdio` integration with Claude Desktop, Codex, Pi, OpenCode, and Zed.
///
/// Strictly read-only, ignores JSON-RPC notifications (messages without an `id`), and exits
/// cleanly on EOF.
pub async fn serve_mcp_stdio<R, W>(
    mut reader: R,
    mut writer: W,
    data_source: Arc<dyn McpDataSource>,
    config: McpConfig,
) -> Result<(), AppError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    if !config.read_only {
        return Err(AppError::validation(
            "MCP stdio server only supports strict read_only=true mode",
        ));
    }

    let cfg_arc = Arc::new(config);
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .await
            .map_err(|e| AppError::internal(format!("MCP stdio read failed: {e}")))?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.len() > MAX_MCP_REQUEST_BYTES {
            let err_resp = jsonrpc_error(Value::Null, -32600, "MCP stdio message exceeds 512 KiB");
            let mut out = err_resp.to_string();
            out.push('\n');
            writer
                .write_all(out.as_bytes())
                .await
                .map_err(|e| AppError::internal(format!("MCP stdio write failed: {e}")))?;
            writer
                .flush()
                .await
                .map_err(|e| AppError::internal(format!("MCP stdio flush failed: {e}")))?;
            continue;
        }

        // JSON-RPC notifications (e.g. `notifications/initialized`) have no `id` and expect no reply.
        if let Ok(val) = serde_json::from_str::<Value>(trimmed)
            && val.get("id").is_none()
            && val
                .get("method")
                .and_then(Value::as_str)
                .is_some_and(|m| m.starts_with("notifications/"))
        {
            continue;
        }

        let body_owned = trimmed.to_owned();
        let ds_bg = Arc::clone(&data_source);
        let cfg_bg = Arc::clone(&cfg_arc);
        let resp = tokio::task::spawn_blocking(move || {
            dispatch_jsonrpc_message(&body_owned, ds_bg.as_ref(), &cfg_bg)
        })
        .await
        .map_err(|e| AppError::internal(format!("MCP stdio dispatch worker failed: {e}")))?;

        let mut out = resp.to_string();
        out.push('\n');
        writer
            .write_all(out.as_bytes())
            .await
            .map_err(|e| AppError::internal(format!("MCP stdio write failed: {e}")))?;
        writer
            .flush()
            .await
            .map_err(|e| AppError::internal(format!("MCP stdio flush failed: {e}")))?;
    }
    Ok(())
}

/// Blocking `std::io` counterpart of [`serve_mcp_stdio`] for CLI `--mcp-stdio` entrypoints
/// without requiring Tokio's `io-std` feature.
pub fn serve_mcp_stdio_sync<R, W>(
    mut reader: R,
    mut writer: W,
    data_source: &dyn McpDataSource,
    config: &McpConfig,
) -> Result<(), AppError>
where
    R: std::io::BufRead,
    W: std::io::Write,
{
    if !config.read_only {
        return Err(AppError::validation(
            "MCP stdio server only supports strict read_only=true mode",
        ));
    }
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| AppError::internal(format!("MCP stdio read failed: {e}")))?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.len() > MAX_MCP_REQUEST_BYTES {
            let err_resp = jsonrpc_error(Value::Null, -32600, "MCP stdio message exceeds 512 KiB");
            writeln!(writer, "{err_resp}")
                .and_then(|()| writer.flush())
                .map_err(|e| AppError::internal(format!("MCP stdio write failed: {e}")))?;
            continue;
        }
        if let Ok(val) = serde_json::from_str::<Value>(trimmed)
            && val.get("id").is_none()
            && val
                .get("method")
                .and_then(Value::as_str)
                .is_some_and(|m| m.starts_with("notifications/"))
        {
            continue;
        }
        let resp = dispatch_jsonrpc_message(trimmed, data_source, config);
        writeln!(writer, "{resp}")
            .and_then(|()| writer.flush())
            .map_err(|e| AppError::internal(format!("MCP stdio write failed: {e}")))?;
    }
    Ok(())
}

fn mcp_read_only_resources_list(data_source: &dyn McpDataSource, config: &McpConfig) -> Value {
    let mut resources = vec![json!({
        "uri": "clustivo://clusters",
        "name": "Allowed Clusters",
        "description": "Catalog of Kubernetes clusters permitted by this MCP configuration (read-only)",
        "mimeType": "application/json"
    })];
    for cid in data_source.list_cluster_ids() {
        if !cluster_allowed(&cid, config) {
            continue;
        }
        resources.push(json!({
            "uri": format!("clustivo://cluster/{}/snapshot", cid.0),
            "name": format!("{} snapshot", cid.0),
            "description": "Scoped namespace list, resource kinds, and control-plane health (read-only)",
            "mimeType": "application/json"
        }));
        resources.push(json!({
            "uri": format!("clustivo://cluster/{}/sanitizer", cid.0),
            "name": format!("{} sanitizer", cid.0),
            "description": "Popeye-style sanitizer score and findings (read-only, scoped)",
            "mimeType": "application/json"
        }));
        resources.push(json!({
            "uri": format!("clustivo://cluster/{}/helm", cid.0),
            "name": format!("{} Helm releases", cid.0),
            "description": "Scoped Helm release summaries (read-only, secrets redacted)",
            "mimeType": "application/json"
        }));
        if let Some(snap) = data_source.get_snapshot(&cid) {
            let scoped = scope_snapshot_to_allowed_namespaces(snap, config);
            for ns in scoped.namespaces.into_iter().take(16) {
                if !namespace_allowed(&ns, config) {
                    continue;
                }
                resources.push(json!({
                    "uri": format!("clustivo://cluster/{}/namespaces/{}/workloads", cid.0, ns),
                    "name": format!("{} / {} workloads", cid.0, ns),
                    "description": "Redacted workload summaries in allowed namespace",
                    "mimeType": "application/json"
                }));
                resources.push(json!({
                    "uri": format!("clustivo://cluster/{}/namespaces/{}/events", cid.0, ns),
                    "name": format!("{} / {} events", cid.0, ns),
                    "description": "Redacted Kubernetes warning events in allowed namespace",
                    "mimeType": "application/json"
                }));
            }
        }
    }
    Value::Array(resources)
}

fn validate_and_parse_resource_uri(raw_uri: &str) -> Result<Vec<String>, (i32, String)> {
    let trimmed = raw_uri.trim();
    if trimmed.is_empty() {
        return Err((-32602, "missing required parameter `uri`".to_owned()));
    }
    let Some(after_scheme) = trimmed.strip_prefix("clustivo://") else {
        return Err((
            -32602,
            "unsupported MCP resource URI scheme; expected `clustivo://`".to_owned(),
        ));
    };
    if after_scheme.contains('?') || after_scheme.contains('#') {
        return Err((
            -32602,
            "query strings and fragments are forbidden in MCP resource URIs".to_owned(),
        ));
    }
    let decoded = percent_decode_strict(after_scheme).map_err(|e| (-32602, e))?;
    if decoded.contains('\0')
        || decoded.contains('\\')
        || decoded.chars().any(char::is_control)
        || decoded.contains('?')
        || decoded.contains('#')
    {
        return Err((
            -32602,
            "illegal control, backslash, or query/fragment character in MCP resource URI"
                .to_owned(),
        ));
    }

    let segments: Vec<String> = decoded
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    if segments.is_empty() {
        return Err((-32602, "empty MCP resource URI path".to_owned()));
    }

    let lower: Vec<String> = segments.iter().map(|s| s.to_ascii_lowercase()).collect();
    if lower.iter().any(|s| s == ".." || s == ".") {
        return Err((
            -32602,
            "path traversal segment is forbidden in MCP resource URI".to_owned(),
        ));
    }
    for seg in &lower {
        if matches!(
            seg.as_str(),
            "secrets" | "podcertificaterequests" | "tokenreviews" | "certificatesigningrequests"
        ) {
            return Err((
                -32602,
                format!("MCP resource segment `/{seg}` is forbidden"),
            ));
        }
    }
    for win in lower.windows(3) {
        if win[0] == "serviceaccounts" && win[2] == "token" {
            return Err((
                -32602,
                "serviceaccount token resources are forbidden in MCP".to_owned(),
            ));
        }
    }
    Ok(segments)
}

fn require_allowed_cluster_id(raw: &str, config: &McpConfig) -> Result<ClusterId, (i32, String)> {
    if raw.trim().is_empty() {
        return Err((-32602, "missing required cluster_id".to_owned()));
    }
    let cid = ClusterId::from(raw);
    if !cluster_allowed(&cid, config) {
        return Err((
            -32602,
            format!("cluster `{cid}` is not permitted by MCP allowed_clusters"),
        ));
    }
    Ok(cid)
}

fn collect_helm_releases_json(
    cid: &ClusterId,
    ns: Option<&str>,
    data_source: &dyn McpDataSource,
    config: &McpConfig,
) -> Value {
    let live_releases: Vec<HelmReleaseSummary> = data_source
        .list_helm_releases(cid, ns)
        .into_iter()
        .filter(|r| namespace_allowed(&r.namespace, config))
        .collect();
    if !live_releases.is_empty() {
        return json!({
            "cluster_id": cid.0,
            "source": "helm_storage",
            "count": live_releases.len(),
            "releases": live_releases,
        });
    }
    let mut inferred: BTreeMap<(String, String), Option<String>> = BTreeMap::new();
    if let Some(raw_snap) = data_source.get_snapshot(cid) {
        let scoped_snap = scope_snapshot_to_allowed_namespaces(raw_snap, config);
        for rec in scoped_snap
            .resources_by_kind
            .values()
            .flat_map(|v| v.iter())
        {
            let Some(rec_ns) = rec.key.namespace.as_deref() else {
                continue;
            };
            if let Some(ns_f) = ns
                && rec_ns != ns_f
            {
                continue;
            }
            let Some(rel_name) = rec.annotations.get("meta.helm.sh/release-name") else {
                continue;
            };
            let chart = rec.labels.get("helm.sh/chart").cloned();
            inferred
                .entry((rec_ns.to_owned(), rel_name.clone()))
                .or_insert(chart);
        }
    }
    let releases: Vec<Value> = inferred
        .into_iter()
        .map(|((namespace, name), chart)| {
            json!({
                "namespace": namespace,
                "name": name,
                "chart": chart,
            })
        })
        .collect();
    json!({
        "cluster_id": cid.0,
        "source": "snapshot_annotations",
        "count": releases.len(),
        "releases": releases,
    })
}

fn handle_resource_read(
    raw_uri: &str,
    data_source: &dyn McpDataSource,
    config: &McpConfig,
) -> Result<Value, (i32, String)> {
    let segs = validate_and_parse_resource_uri(raw_uri)?;
    let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    match refs.as_slice() {
        ["clusters"] => {
            let clusters: Vec<String> = data_source
                .list_cluster_ids()
                .into_iter()
                .filter(|cid| cluster_allowed(cid, config))
                .map(|cid| cid.0)
                .collect();
            Ok(json!({ "clusters": clusters }))
        }
        ["cluster", cid_raw, "snapshot"] => {
            let cid = require_allowed_cluster_id(cid_raw, config)?;
            let snap = data_source
                .get_snapshot(&cid)
                .ok_or_else(|| (-32602, format!("snapshot not available for `{cid}`")))?;
            let scoped = scope_snapshot_to_allowed_namespaces(snap, config);
            let kind_counts: BTreeMap<String, usize> = scoped
                .resources_by_kind
                .iter()
                .map(|(k, v)| (k.clone(), v.len()))
                .collect();
            Ok(json!({
                "cluster_id": cid.0,
                "cluster_name": scoped.cluster_name,
                "connection_state": scoped.connection_state,
                "read_only": scoped.read_only,
                "namespaces": scoped.namespaces,
                "discovered_kinds": scoped.discovered_kinds,
                "resource_counts": kind_counts,
                "control_plane": scoped.control_plane,
            }))
        }
        ["cluster", cid_raw, "sanitizer"] => {
            let cid = require_allowed_cluster_id(cid_raw, config)?;
            let snap = data_source
                .get_snapshot(&cid)
                .ok_or_else(|| (-32602, format!("snapshot not available for `{cid}`")))?;
            let scoped = scope_snapshot_to_allowed_namespaces(snap, config);
            let report = run_sanitizer(&scoped, crate::real_helpers::current_epoch_ms());
            Ok(json!({
                "cluster_id": cid.0,
                "report": report,
            }))
        }
        ["cluster", cid_raw, "helm"] => {
            let cid = require_allowed_cluster_id(cid_raw, config)?;
            Ok(collect_helm_releases_json(&cid, None, data_source, config))
        }
        ["cluster", cid_raw, "namespaces", ns, "workloads"] => {
            let cid = require_allowed_cluster_id(cid_raw, config)?;
            if !namespace_allowed(ns, config) {
                return Err((
                    -32602,
                    format!("namespace `{ns}` is not in MCP allowed_namespaces"),
                ));
            }
            let snap = data_source
                .get_snapshot(&cid)
                .ok_or_else(|| (-32602, format!("snapshot not available for `{cid}`")))?;
            let scoped = scope_snapshot_to_allowed_namespaces(snap, config);
            let workloads: Vec<Value> = scoped
                .resources_by_kind
                .values()
                .flat_map(|v| v.iter())
                .filter(|rec| rec.key.namespace.as_deref() == Some(*ns))
                .filter(|rec| record_allowed(rec, config))
                .filter(|rec| {
                    matches!(
                        rec.key.kind.kind.to_ascii_lowercase().as_str(),
                        "pod"
                            | "deployment"
                            | "statefulset"
                            | "daemonset"
                            | "replicaset"
                            | "job"
                            | "cronjob"
                    )
                })
                .map(|rec| {
                    json!({
                        "kind": rec.key.kind.kind,
                        "name": rec.key.name,
                        "namespace": rec.key.namespace,
                        "status_phase": rec.status_phase,
                        "health": rec.health,
                        "labels": rec.labels,
                        "annotations": rec.annotations,
                        "summary_json": rec.summary_json,
                    })
                })
                .collect();
            Ok(json!({
                "cluster_id": cid.0,
                "namespace": ns,
                "count": workloads.len(),
                "workloads": workloads,
            }))
        }
        ["cluster", cid_raw, "namespaces", ns, "events"] => {
            let cid = require_allowed_cluster_id(cid_raw, config)?;
            if !namespace_allowed(ns, config) {
                return Err((
                    -32602,
                    format!("namespace `{ns}` is not in MCP allowed_namespaces"),
                ));
            }
            let snap = data_source
                .get_snapshot(&cid)
                .ok_or_else(|| (-32602, format!("snapshot not available for `{cid}`")))?;
            let scoped = scope_snapshot_to_allowed_namespaces(snap, config);
            let events: Vec<Value> = scoped
                .resources_by_kind
                .values()
                .flat_map(|v| v.iter())
                .filter(|rec| rec.key.kind.kind.eq_ignore_ascii_case("Event"))
                .filter(|rec| rec.key.namespace.as_deref() == Some(*ns))
                .filter(|rec| record_allowed(rec, config))
                .map(|rec| {
                    json!({
                        "name": rec.key.name,
                        "namespace": rec.key.namespace,
                        "status_phase": rec.status_phase,
                        "health": rec.health,
                        "annotations": rec.annotations,
                        "summary_json": rec.summary_json,
                    })
                })
                .collect();
            Ok(json!({
                "cluster_id": cid.0,
                "namespace": ns,
                "count": events.len(),
                "events": events,
            }))
        }
        _ => Err((-32602, format!("unsupported MCP resource URI: `{raw_uri}`"))),
    }
}

fn mcp_read_only_prompts_list() -> Value {
    json!([
        {
            "name": "triage-pod",
            "description": "Triage a failing Pod using redacted status, events, and recent logs (read-only)",
            "arguments": [
                { "name": "cluster_id", "description": "Target cluster ID", "required": true },
                { "name": "namespace", "description": "Pod namespace", "required": true },
                { "name": "pod", "description": "Pod name", "required": true }
            ]
        },
        {
            "name": "explain-rollout-failure",
            "description": "Explain a stalled or failing workload rollout from ReplicaSets and events (read-only)",
            "arguments": [
                { "name": "cluster_id", "description": "Target cluster ID", "required": true },
                { "name": "namespace", "description": "Workload namespace", "required": true },
                { "name": "workload", "description": "Deployment/StatefulSet/DaemonSet name", "required": true }
            ]
        },
        {
            "name": "audit-namespace",
            "description": "Summarize sanitizer findings, warning events, and resource counts for a namespace (read-only)",
            "arguments": [
                { "name": "cluster_id", "description": "Target cluster ID", "required": true },
                { "name": "namespace", "description": "Target namespace", "required": false }
            ]
        },
        {
            "name": "review-network-policy",
            "description": "Review NetworkPolicy reachability and exposed services in a namespace (read-only)",
            "arguments": [
                { "name": "cluster_id", "description": "Target cluster ID", "required": true },
                { "name": "namespace", "description": "Target namespace", "required": false }
            ]
        }
    ])
}

fn require_prompt_namespace(
    args: &Value,
    config: &McpConfig,
    required: bool,
) -> Result<Option<String>, (i32, String)> {
    let raw_ns = args
        .get("namespace")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match raw_ns {
        Some(ns) => {
            if !namespace_allowed(ns, config) {
                return Err((
                    -32602,
                    format!("namespace `{ns}` is not in MCP allowed_namespaces"),
                ));
            }
            Ok(Some(ns.to_owned()))
        }
        None if required => Err((-32602, "missing required argument `namespace`".to_owned())),
        None => {
            if !config.allow_cluster_scoped {
                return Err((
                    -32602,
                    "cluster-scoped prompts are forbidden unless allow_cluster_scoped=true; provide `namespace`"
                        .to_owned(),
                ));
            }
            Ok(None)
        }
    }
}

fn handle_prompt_get(
    name: &str,
    args: &Value,
    data_source: &dyn McpDataSource,
    config: &McpConfig,
) -> Result<(String, String), (i32, String)> {
    let cid = require_allowed_cluster(args, config)?;
    let scoped_snap = data_source
        .get_snapshot(&cid)
        .map(|s| scope_snapshot_to_allowed_namespaces(s, config));
    match name {
        "triage-pod" => {
            let ns = require_prompt_namespace(args, config, true)?.unwrap_or_default();
            let pod = args
                .get("pod")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| (-32602, "missing required argument `pod`".to_owned()))?;
            let logs: Vec<String> = data_source
                .get_recent_logs(&cid, &ns, pod)
                .into_iter()
                .rev()
                .take(40)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .map(|l| SafetyGuard::redact_text_secrets(&l))
                .collect();
            let triage = scoped_snap.as_ref().and_then(|snap| {
                let events: Vec<&ResourceRecord> = snap
                    .resources_by_kind
                    .values()
                    .flat_map(|v| v.iter())
                    .filter(|r| {
                        r.key.kind.kind.eq_ignore_ascii_case("Event")
                            && r.key.namespace.as_deref() == Some(ns.as_str())
                    })
                    .collect();
                snap.resources_by_kind
                    .values()
                    .flat_map(|v| v.iter())
                    .find(|r| {
                        r.key.kind.kind.eq_ignore_ascii_case("Pod")
                            && r.key.namespace.as_deref() == Some(ns.as_str())
                            && r.key.name == pod
                    })
                    .map(|rec| triage_pod_with_events(rec, &events))
            });
            let context = redact_k8s_json_for_ro_proxy(&json!({
                "cluster_id": cid.0,
                "namespace": ns,
                "pod": pod,
                "triage": triage,
                "recent_logs": logs,
            }))
            .0;
            Ok((
                format!("Triage Pod {ns}/{pod} on {}", cid.0),
                format!(
                    "Analyze why Pod `{ns}/{pod}` in cluster `{}` may be unhealthy. Propose read-only verification steps and minimal safe remediation (do not assume write access).\n\nRedacted context:\n{}",
                    cid.0, context
                ),
            ))
        }
        "explain-rollout-failure" => {
            let ns = require_prompt_namespace(args, config, true)?.unwrap_or_default();
            let workload = args
                .get("workload")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| (-32602, "missing required argument `workload`".to_owned()))?;
            let related: Vec<Value> = scoped_snap
                .as_ref()
                .map(|snap| {
                    snap.resources_by_kind
                        .values()
                        .flat_map(|v| v.iter())
                        .filter(|r| r.key.namespace.as_deref() == Some(ns.as_str()))
                        .filter(|r| r.key.name.starts_with(workload))
                        .take(12)
                        .map(|r| {
                            json!({
                                "kind": r.key.kind.kind,
                                "name": r.key.name,
                                "status_phase": r.status_phase,
                                "health": r.health,
                                "summary_json": r.summary_json,
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            let context = redact_k8s_json_for_ro_proxy(&json!({
                "cluster_id": cid.0,
                "namespace": ns,
                "workload": workload,
                "related_objects": related,
            }))
            .0;
            Ok((
                format!("Explain rollout failure for {ns}/{workload} on {}", cid.0),
                format!(
                    "Explain why rollout of `{ns}/{workload}` in cluster `{}` stalled or failed based on the redacted objects below.\n\nRedacted context:\n{}",
                    cid.0, context
                ),
            ))
        }
        "audit-namespace" => {
            let ns = require_prompt_namespace(args, config, false)?;
            let sanitizer = scoped_snap.as_ref().map(|snap| {
                let mut filtered = snap.clone();
                if let Some(ref target_ns) = ns {
                    filtered.namespaces.retain(|n| n == target_ns);
                    for recs in filtered.resources_by_kind.values_mut() {
                        Arc::make_mut(recs)
                            .retain(|r| r.key.namespace.as_deref() == Some(target_ns.as_str()));
                    }
                }
                run_sanitizer(&filtered, crate::real_helpers::current_epoch_ms())
            });
            let scope_label = ns.as_deref().unwrap_or("<cluster-scoped>");
            let context = redact_k8s_json_for_ro_proxy(&json!({
                "cluster_id": cid.0,
                "scope": scope_label,
                "sanitizer": sanitizer,
            }))
            .0;
            Ok((
                format!("Audit {scope_label} on {}", cid.0),
                format!(
                    "Summarize key reliability, security, and hygiene risks for `{scope_label}` in cluster `{}`.\n\nRedacted context:\n{}",
                    cid.0, context
                ),
            ))
        }
        "review-network-policy" => {
            let ns = require_prompt_namespace(args, config, false)?;
            let reachability = scoped_snap.as_ref().map(|snap| match ns.as_deref() {
                Some(target_ns) => json!(compute_reachability(snap, target_ns)),
                None => {
                    let per_ns: BTreeMap<String, Value> = snap
                        .namespaces
                        .iter()
                        .take(16)
                        .map(|n| (n.clone(), json!(compute_reachability(snap, n))))
                        .collect();
                    json!(per_ns)
                }
            });
            let scope_label = ns.as_deref().unwrap_or("<cluster-scoped>");
            let context = redact_k8s_json_for_ro_proxy(&json!({
                "cluster_id": cid.0,
                "scope": scope_label,
                "reachability": reachability,
            }))
            .0;
            Ok((
                format!("Review NetworkPolicies for {scope_label} on {}", cid.0),
                format!(
                    "Review NetworkPolicy posture and overly permissive ingress/egress paths for `{scope_label}` in cluster `{}`.\n\nRedacted context:\n{}",
                    cid.0, context
                ),
            ))
        }
        other => Err((-32602, format!("Unknown MCP prompt: {other}"))),
    }
}

fn require_allowed_cluster(args: &Value, config: &McpConfig) -> Result<ClusterId, (i32, String)> {
    let raw = args
        .get("cluster_id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| (-32602, "missing required argument `cluster_id`".to_owned()))?;
    let cid = ClusterId::from(raw);
    if !cluster_allowed(&cid, config) {
        return Err((
            -32602,
            format!("cluster `{cid}` is not permitted by MCP allowed_clusters"),
        ));
    }
    Ok(cid)
}

fn cluster_allowed(cid: &ClusterId, config: &McpConfig) -> bool {
    config.allowed_clusters.is_empty() || config.allowed_clusters.contains(cid)
}

fn namespace_allowed(ns: &str, config: &McpConfig) -> bool {
    config.allowed_namespaces.is_empty() || config.allowed_namespaces.iter().any(|a| a == ns)
}

fn namespace_opt_allowed(ns: Option<&str>, config: &McpConfig) -> bool {
    match ns {
        Some(n) => namespace_allowed(n, config),
        // Never leak cluster-scoped resources (Nodes, ClusterRoles, PVs) unless explicitly enabled (T3-02).
        None => config.allow_cluster_scoped,
    }
}

fn kind_allowed(kind: &str, config: &McpConfig) -> bool {
    if config
        .denied_kinds
        .iter()
        .any(|d| d.eq_ignore_ascii_case(kind))
    {
        return false;
    }
    config.allowed_kinds.is_empty()
        || config
            .allowed_kinds
            .iter()
            .any(|a| a.eq_ignore_ascii_case(kind))
}

fn record_allowed(rec: &ResourceRecord, config: &McpConfig) -> bool {
    kind_allowed(&rec.key.kind.kind, config)
        && namespace_opt_allowed(rec.key.namespace.as_deref(), config)
}

fn scope_snapshot_to_allowed_namespaces(
    mut snap: ClusterSnapshot,
    config: &McpConfig,
) -> ClusterSnapshot {
    if !config.allowed_namespaces.is_empty() {
        snap.namespaces.retain(|ns| namespace_allowed(ns, config));
    }
    for records in snap.resources_by_kind.values_mut() {
        std::sync::Arc::make_mut(records).retain(|rec| record_allowed(rec, config));
    }
    snap
}

fn jsonrpc_error(id: Value, code: i32, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

/// Simple in-memory [`McpDataSource`] useful for deterministic `MockCoreBackend` and unit tests.
#[derive(Default)]
pub struct StaticMcpDataSource {
    pub snapshots: BTreeMap<ClusterId, ClusterSnapshot>,
    pub logs: BTreeMap<(ClusterId, String, String), Vec<String>>,
}

impl McpDataSource for StaticMcpDataSource {
    fn list_cluster_ids(&self) -> Vec<ClusterId> {
        self.snapshots.keys().cloned().collect()
    }

    fn get_snapshot(&self, cluster_id: &ClusterId) -> Option<ClusterSnapshot> {
        self.snapshots.get(cluster_id).cloned()
    }

    fn get_recent_logs(&self, cluster_id: &ClusterId, namespace: &str, pod: &str) -> Vec<String> {
        self.logs
            .get(&(cluster_id.clone(), namespace.to_owned(), pod.to_owned()))
            .cloned()
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use clustivo_types::{
        ClusterId, ClusterSnapshot, McpConfig, ObjectKey, ResourceKindRef, ResourceRecord,
        ResourceUid,
    };
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use super::{
        LocalMcpServer, StaticMcpDataSource, dispatch_jsonrpc_message,
        generate_session_bearer_token,
    };

    #[test]
    fn generate_session_bearer_token_returns_unique_nonzero_hex() {
        let tok_a = generate_session_bearer_token().unwrap();
        let tok_b = generate_session_bearer_token().unwrap();
        assert_eq!(tok_a.len(), 64);
        assert_eq!(tok_b.len(), 64);
        assert!(tok_a.bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(tok_b.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(tok_a, "0".repeat(64));
        assert_ne!(tok_b, "0".repeat(64));
        assert_ne!(tok_a, tok_b);
    }

    #[tokio::test]
    async fn t3_01_raw_tcp_jsonrpc_without_http_is_rejected_with_400() {
        let server = LocalMcpServer::new();
        let ds = Arc::new(StaticMcpDataSource::default());
        let state = server
            .start(
                McpConfig {
                    enabled: true,
                    bind_address: "127.0.0.1".to_owned(),
                    port: 0,
                    read_only: true,
                    ..McpConfig::default()
                },
                ds,
            )
            .await
            .unwrap();

        let mut stream = TcpStream::connect(("127.0.0.1", state.port)).await.unwrap();
        stream
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 400 Bad Request"),
            "raw unauthenticated TCP must be rejected with 400 Bad Request, got: {resp_str}"
        );
        assert_eq!(server.status().request_count, 0);
        server.stop_async().await;
    }

    #[test]
    fn t3_02_default_mcp_config_denies_cluster_scoped_resources_when_namespaces_empty() {
        let cid = ClusterId::from("default-cluster");
        let mut snap = ClusterSnapshot {
            cluster_id: cid.clone(),
            ..ClusterSnapshot::default()
        };
        snap.resources_by_kind.insert(
            ResourceKindRef::node().canonical_key(),
            std::sync::Arc::new(vec![ResourceRecord {
                key: ObjectKey {
                    cluster_id: cid.clone(),
                    kind: ResourceKindRef::node(),
                    namespace: None,
                    name: "worker-node-01".to_owned(),
                    uid: ResourceUid::from("node-uid-1"),
                },
                ..ResourceRecord::default()
            }]),
        );
        snap.resources_by_kind.insert(
            ResourceKindRef::pod().canonical_key(),
            std::sync::Arc::new(vec![ResourceRecord {
                key: ObjectKey {
                    cluster_id: cid.clone(),
                    kind: ResourceKindRef::pod(),
                    namespace: Some("default".to_owned()),
                    name: "web-0".to_owned(),
                    uid: ResourceUid::from("pod-uid-1"),
                },
                ..ResourceRecord::default()
            }]),
        );
        let mut ds = StaticMcpDataSource::default();
        ds.snapshots.insert(cid, snap);

        let default_cfg = McpConfig {
            enabled: true,
            read_only: true,
            ..McpConfig::default()
        };
        assert!(default_cfg.allowed_namespaces.is_empty());
        assert!(!default_cfg.allow_cluster_scoped);

        let res = dispatch_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "list_resources",
                    "arguments": { "cluster_id": "default-cluster" }
                }
            })
            .to_string(),
            &ds,
            &default_cfg,
        );
        let text = res["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("web-0"));
        assert!(
            !text.contains("worker-node-01"),
            "cluster-scoped Node must not leak under default McpConfig: {text}"
        );

        let mut allowed_cfg = default_cfg;
        allowed_cfg.allow_cluster_scoped = true;
        let res_allowed = dispatch_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "list_resources",
                    "arguments": { "cluster_id": "default-cluster" }
                }
            })
            .to_string(),
            &ds,
            &allowed_cfg,
        );
        let text_allowed = res_allowed["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert!(text_allowed.contains("worker-node-01"));
    }

    #[tokio::test]
    async fn mcp_exposes_19_readonly_tools_and_supports_stdio_roundtrip() {
        use std::collections::BTreeMap;

        use clustivo_types::HealthLevel;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let cid = ClusterId::from("mcp-full");
        let mut snap = ClusterSnapshot {
            cluster_id: cid.clone(),
            server_version: Some("v1.34.0".to_owned()),
            namespaces: vec!["payments".to_owned()],
            ..ClusterSnapshot::default()
        };
        let mut labels = BTreeMap::new();
        labels.insert("app".to_owned(), "api".to_owned());
        labels.insert(
            "argocd.argoproj.io/instance".to_owned(),
            "payments-argo".to_owned(),
        );
        snap.resources_by_kind.insert(
            ResourceKindRef::pod().canonical_key(),
            std::sync::Arc::new(vec![ResourceRecord {
                key: ObjectKey {
                    cluster_id: cid.clone(),
                    kind: ResourceKindRef::pod(),
                    namespace: Some("payments".to_owned()),
                    name: "api-0".to_owned(),
                    uid: ResourceUid::from("pod-1"),
                },
                status_phase: "CrashLoopBackOff".to_owned(),
                health: HealthLevel::Error,
                labels,
                summary_json: Some(std::sync::Arc::new(json!({
                    "kind": "Pod",
                    "metadata": { "name": "api-0", "namespace": "payments" },
                    "spec": { "containers": [{ "name": "app", "image": "nginx:latest" }] },
                    "status": {
                        "containerStatuses": [{
                            "name": "app",
                            "restartCount": 4,
                            "state": { "waiting": { "reason": "CrashLoopBackOff" } },
                            "lastState": { "terminated": { "reason": "OOMKilled", "exitCode": 137 } }
                        }]
                    }
                }))),
                ..ResourceRecord::default()
            }]),
        );
        snap.resources_by_kind.insert(
            ResourceKindRef::event().canonical_key(),
            std::sync::Arc::new(vec![ResourceRecord {
                key: ObjectKey {
                    cluster_id: cid.clone(),
                    kind: ResourceKindRef::event(),
                    namespace: Some("payments".to_owned()),
                    name: "ev-1".to_owned(),
                    uid: ResourceUid::from("ev-1"),
                },
                summary_json: Some(std::sync::Arc::new(json!({
                    "type": "Warning",
                    "reason": "BackOff",
                    "count": 3,
                    "involvedObject": { "name": "api-0", "kind": "Pod" },
                    "message": "Back-off restarting failed container"
                }))),
                ..ResourceRecord::default()
            }]),
        );

        let mut ds = StaticMcpDataSource::default();
        ds.snapshots.insert(cid.clone(), snap);
        ds.logs.insert(
            (cid.clone(), "payments".to_owned(), "api-0".to_owned()),
            vec!["FATAL OOM with Bearer sk-secret-123456".to_owned()],
        );
        let ds = Arc::new(ds);
        let cfg = McpConfig {
            enabled: true,
            read_only: true,
            ..McpConfig::default()
        };

        // 1. Verify tools/list exposes 28 strictly read-only tools
        let list_res = dispatch_jsonrpc_message(
            &json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}).to_string(),
            ds.as_ref(),
            &cfg,
        );
        let tools = list_res["result"]["tools"].as_array().unwrap();
        assert!(
            tools.len() >= 28,
            "expected >=28 read-only tools, got {}",
            tools.len()
        );
        for t in tools {
            let name = t["name"].as_str().unwrap();
            assert!(!name.contains("delete") && !name.contains("apply") && !name.contains("scale"));
        }

        // 2. Exercise all new analysis tools
        for (tool, args) in [
            (
                "get_diagnostic_bundle",
                json!({"cluster_id":"mcp-full","kind":"Pod","namespace":"payments","name":"api-0"}),
            ),
            (
                "get_events",
                json!({"cluster_id":"mcp-full","namespace":"payments","warnings_only":true}),
            ),
            (
                "get_pod_triage",
                json!({"cluster_id":"mcp-full","namespace":"payments","pod":"api-0"}),
            ),
            (
                "get_owner_chain",
                json!({"cluster_id":"mcp-full","namespace":"payments"}),
            ),
            (
                "get_blast_radius",
                json!({"cluster_id":"mcp-full","kind":"Pod","namespace":"payments","name":"api-0"}),
            ),
            (
                "get_reachability",
                json!({"cluster_id":"mcp-full","namespace":"payments"}),
            ),
            ("get_rbac_tree", json!({"cluster_id":"mcp-full"})),
            (
                "get_orphans",
                json!({"cluster_id":"mcp-full","namespace":"payments"}),
            ),
            ("get_capacity", json!({"cluster_id":"mcp-full"})),
            (
                "get_attack_paths",
                json!({"cluster_id":"mcp-full","namespace":"payments"}),
            ),
            (
                "get_incidents",
                json!({"cluster_id":"mcp-full","namespace":"payments"}),
            ),
            (
                "get_upgrade_readiness",
                json!({"cluster_id":"mcp-full","target_version":"1.35"}),
            ),
            (
                "get_gitops_provenance",
                json!({"cluster_id":"mcp-full","namespace":"payments"}),
            ),
            (
                "get_crossplane",
                json!({"cluster_id":"mcp-full","namespace":"payments"}),
            ),
            (
                "get_otlp_traces",
                json!({"cluster_id":"mcp-full","namespace":"payments"}),
            ),
            (
                "get_dns_health",
                json!({"cluster_id":"mcp-full","namespace":"payments"}),
            ),
            ("get_auth_health", json!({"cluster_id":"mcp-full"})),
            (
                "get_compliance_scorecard",
                json!({"cluster_id":"mcp-full","namespace":"payments","framework":"nsa-cisa"}),
            ),
            (
                "get_runtime_security",
                json!({"cluster_id":"mcp-full","namespace":"payments"}),
            ),
            (
                "get_hubble_flows",
                json!({"cluster_id":"mcp-full","namespace":"payments"}),
            ),
            (
                "get_cost_allocation",
                json!({"cluster_id":"mcp-full","namespace":"payments","window":"24h"}),
            ),
            (
                "list_helm_releases",
                json!({"cluster_id":"mcp-full","namespace":"payments"}),
            ),
        ] {
            let resp = dispatch_jsonrpc_message(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 99,
                    "method": "tools/call",
                    "params": { "name": tool, "arguments": args }
                })
                .to_string(),
                ds.as_ref(),
                &cfg,
            );
            assert!(
                resp.get("error").is_none(),
                "tool `{tool}` failed unexpectedly: {resp}"
            );
            let txt = resp["result"]["content"][0]["text"].as_str().unwrap();
            assert!(
                !txt.contains("sk-secret-123456"),
                "tool `{tool}` leaked secret"
            );
            if tool == "get_gitops_provenance" {
                assert!(txt.contains("payments-argo"));
            }
        }

        // 3. Full serve_mcp_stdio roundtrip over duplex pipes
        let (client_in, server_in) = tokio::io::duplex(16 * 1024);
        let (server_out, client_out) = tokio::io::duplex(16 * 1024);
        let ds_srv = Arc::clone(&ds);
        let cfg_srv = cfg.clone();
        let srv_task = tokio::spawn(async move {
            super::serve_mcp_stdio(BufReader::new(server_in), server_out, ds_srv, cfg_srv).await
        });

        let mut writer = client_in;
        let mut reader = BufReader::new(client_out);
        writer
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-03-26\"}}\n")
            .await
            .unwrap();
        writer
            .write_all(
                b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\",\"params\":{}}\n",
            )
            .await
            .unwrap();
        writer
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"get_pod_triage\",\"arguments\":{\"cluster_id\":\"mcp-full\",\"namespace\":\"payments\",\"pod\":\"api-0\"}}}\n")
            .await
            .unwrap();
        drop(writer);

        let mut line1 = String::new();
        reader.read_line(&mut line1).await.unwrap();
        let v1: serde_json::Value = serde_json::from_str(line1.trim()).unwrap();
        assert_eq!(v1["id"], 1);
        assert_eq!(v1["result"]["protocolVersion"], "2025-03-26");

        let mut line2 = String::new();
        reader.read_line(&mut line2).await.unwrap();
        let v2: serde_json::Value = serde_json::from_str(line2.trim()).unwrap();
        assert_eq!(v2["id"], 2);
        assert!(
            v2["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("oom_killed")
        );

        srv_task.await.unwrap().unwrap();
    }

    #[test]
    fn mcp_new_tools_enforce_allowed_clusters_namespaces_and_cluster_scoped_policy() {
        use clustivo_types::{
            AuthContextHealthRow, KubeconfigAuthHealthReport, RuntimeSecurityAlert,
            RuntimeSecurityReport, TetragonPolicySummary, TraceSpan,
        };
        use serde_json::Value;

        use super::McpDataSource;

        struct ScopedDs;
        impl McpDataSource for ScopedDs {
            fn list_cluster_ids(&self) -> Vec<ClusterId> {
                vec![ClusterId::from("allowed-c"), ClusterId::from("secret-c")]
            }
            fn get_snapshot(&self, _cid: &ClusterId) -> Option<ClusterSnapshot> {
                Some(ClusterSnapshot::default())
            }
            fn get_recent_logs(&self, _cid: &ClusterId, _ns: &str, _pod: &str) -> Vec<String> {
                Vec::new()
            }
            fn get_otlp_traces(&self, _cid: &ClusterId, _ns: Option<&str>) -> Vec<TraceSpan> {
                vec![
                    TraceSpan {
                        trace_id: "t-ok".to_owned(),
                        k8s_namespace: Some("payments".to_owned()),
                        ..TraceSpan::default()
                    },
                    TraceSpan {
                        trace_id: "t-deny".to_owned(),
                        k8s_namespace: Some("kube-system".to_owned()),
                        ..TraceSpan::default()
                    },
                ]
            }
            fn get_auth_health(&self) -> Option<KubeconfigAuthHealthReport> {
                Some(KubeconfigAuthHealthReport {
                    contexts: vec![
                        AuthContextHealthRow {
                            context_name: "allowed-c".to_owned(),
                            cluster_name: "allowed-c".to_owned(),
                            ..AuthContextHealthRow::default()
                        },
                        AuthContextHealthRow {
                            context_name: "secret-c".to_owned(),
                            cluster_name: "secret-c".to_owned(),
                            ..AuthContextHealthRow::default()
                        },
                    ],
                    ..KubeconfigAuthHealthReport::default()
                })
            }
            fn get_runtime_security(
                &self,
                cid: &ClusterId,
                _ns: Option<&str>,
            ) -> RuntimeSecurityReport {
                RuntimeSecurityReport {
                    cluster_id: cid.clone(),
                    alerts: vec![
                        RuntimeSecurityAlert {
                            id: "a-ok".to_owned(),
                            namespace: Some("payments".to_owned()),
                            ..RuntimeSecurityAlert::default()
                        },
                        RuntimeSecurityAlert {
                            id: "a-ns-deny".to_owned(),
                            namespace: Some("kube-system".to_owned()),
                            ..RuntimeSecurityAlert::default()
                        },
                        RuntimeSecurityAlert {
                            id: "a-cluster".to_owned(),
                            namespace: None,
                            ..RuntimeSecurityAlert::default()
                        },
                    ],
                    tracing_policies: vec![TetragonPolicySummary {
                        namespaced: false,
                        ..TetragonPolicySummary::default()
                    }],
                    ..RuntimeSecurityReport::default()
                }
            }
        }

        let ds = ScopedDs;
        let cfg = McpConfig {
            enabled: true,
            read_only: true,
            allowed_clusters: vec![ClusterId::from("allowed-c")],
            allowed_namespaces: vec!["payments".to_owned()],
            allow_cluster_scoped: false,
            ..McpConfig::default()
        };

        // 1. get_otlp_traces post-filters by allowed_namespaces when ns arg is omitted
        let tr = dispatch_jsonrpc_message(
            &json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_otlp_traces","arguments":{"cluster_id":"allowed-c"}}}).to_string(),
            &ds,
            &cfg,
        );
        let tr_txt = tr["result"]["content"][0]["text"].as_str().unwrap();
        assert!(tr_txt.contains("t-ok"));
        assert!(!tr_txt.contains("t-deny"));

        // 2. get_auth_health enforces allowed_clusters when cluster_id is omitted
        let ah = dispatch_jsonrpc_message(
            &json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_auth_health","arguments":{}}}).to_string(),
            &ds,
            &cfg,
        );
        let ah_txt = ah["result"]["content"][0]["text"].as_str().unwrap();
        assert!(ah_txt.contains("allowed-c"));
        assert!(!ah_txt.contains("secret-c"));

        // 3. get_runtime_security filters disallowed namespaces & cluster-scoped policies/alerts
        let rs = dispatch_jsonrpc_message(
            &json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_runtime_security","arguments":{"cluster_id":"allowed-c"}}}).to_string(),
            &ds,
            &cfg,
        );
        let rs_val: Value =
            serde_json::from_str(rs["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        let alert_ids: Vec<&str> = rs_val["alerts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["id"].as_str().unwrap())
            .collect();
        assert_eq!(alert_ids, vec!["a-ok"]);
        assert!(rs_val["tracing_policies"].as_array().unwrap().is_empty());
    }
}

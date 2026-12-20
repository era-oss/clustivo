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

use clustivo_analysis::{TopologyOptions, build_topology, run_sanitizer};
use clustivo_platform::updater::crypto::Sha256Hasher;
use clustivo_types::{
    AppError, ClusterId, ClusterSnapshot, ErrorKind, McpConfig, McpServerState, RedactedSecret,
    ResourceRecord, TopologyLayoutKind,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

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
            loop {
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
                        tokio::spawn(async move {
                            let _permit = permit;
                            clients.fetch_add(1, Ordering::SeqCst);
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
                            clients.fetch_sub(1, Ordering::SeqCst);
                        });
                    }
                }
            }
            drop(listener);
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
                "resources/read"
            ]
        })
        .to_string();
        write_http_status_cancellable(&mut stream, "200 OK", &meta, io_timeout, &cancel).await;
        return Ok(());
    }

    let body_str = String::from_utf8_lossy(&buf[header_end + 4..]).into_owned();

    request_count.fetch_add(1, Ordering::SeqCst);

    // Offload snapshot reads + heavy CPU analysis (`run_sanitizer`, `build_topology`) off Tokio
    // async worker threads (`CONC-15`).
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
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": {
                    "name": "clustivo-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "capabilities": {
                    "tools": { "listChanged": false }
                }
            }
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
                    let safe_payload = SafetyGuard::redact_json_secrets(&payload);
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
                for rec in records {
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
                .flatten()
                .filter(|r| record_allowed(r, config))
                .find(|r| {
                    r.key.kind.kind.eq_ignore_ascii_case(kind)
                        && r.key.name == name
                        && (ns.is_none() || r.key.namespace.as_deref() == ns)
                })
                .ok_or_else(|| (-32602, format!("resource `{kind}/{name}` not found")))?;
            let raw = found.summary_json.clone().unwrap_or_else(|| {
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
        other => Err((
            -32601,
            format!("read-only MCP server does not expose tool `{other}`"),
        )),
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
        records.retain(|rec| record_allowed(rec, config));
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
            vec![ResourceRecord {
                key: ObjectKey {
                    cluster_id: cid.clone(),
                    kind: ResourceKindRef::node(),
                    namespace: None,
                    name: "worker-node-01".to_owned(),
                    uid: ResourceUid::from("node-uid-1"),
                },
                ..ResourceRecord::default()
            }],
        );
        snap.resources_by_kind.insert(
            ResourceKindRef::pod().canonical_key(),
            vec![ResourceRecord {
                key: ObjectKey {
                    cluster_id: cid.clone(),
                    kind: ResourceKindRef::pod(),
                    namespace: Some("default".to_owned()),
                    name: "web-0".to_owned(),
                    uid: ResourceUid::from("pod-uid-1"),
                },
                ..ResourceRecord::default()
            }],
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
}

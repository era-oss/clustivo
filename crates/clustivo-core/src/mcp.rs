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
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use clustivo_analysis::{TopologyOptions, build_topology, run_sanitizer};
use clustivo_types::{
    AppError, ClusterId, ClusterSnapshot, ErrorKind, McpConfig, McpServerState, TopologyLayoutKind,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

use crate::safety::SafetyGuard;

const MAX_MCP_REQUEST_BYTES: usize = 512 * 1024;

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
    cancel: RwLock<Option<CancellationToken>>,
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
            cancel: RwLock::new(None),
        }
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

        // Stop any existing listener cleanly first.
        self.stop();

        let listener = TcpListener::bind(("127.0.0.1", config.port))
            .await
            .map_err(|e| {
                let msg = format!(
                    "failed binding MCP server on 127.0.0.1:{}: {e}",
                    config.port
                );
                if let Ok(mut g) = self.last_error.write() {
                    *g = Some(msg.clone());
                }
                AppError::new(ErrorKind::Network, msg)
            })?;
        let local_port = listener
            .local_addr()
            .map(|a| a.port())
            .unwrap_or(config.port);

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
        self.bound_port
            .store(u32::from(local_port), Ordering::SeqCst);
        self.running.store(true, Ordering::SeqCst);

        let active_clients = Arc::clone(&self.active_clients);
        let request_count = Arc::clone(&self.request_count);
        let cfg_arc = Arc::new(config);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = token.cancelled() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else {
                            continue;
                        };
                        let ds = Arc::clone(&data_source);
                        let cfg = Arc::clone(&cfg_arc);
                        let clients = Arc::clone(&active_clients);
                        let reqs = Arc::clone(&request_count);
                        let conn_cancel = token.child_token();
                        tokio::spawn(async move {
                            clients.fetch_add(1, Ordering::SeqCst);
                            drop(handle_connection(stream, ds, cfg, reqs, conn_cancel).await);
                            clients.fetch_sub(1, Ordering::SeqCst);
                        });
                    }
                }
            }
        });

        Ok(self.status())
    }

    /// Stops the running MCP server listener and cancels active connections.
    pub fn stop(&self) -> McpServerState {
        if let Ok(mut g) = self.cancel.write()
            && let Some(tok) = g.take()
        {
            tok.cancel();
        }
        self.running.store(false, Ordering::SeqCst);
        self.bound_port.store(0, Ordering::SeqCst);
        self.status()
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    data_source: Arc<dyn McpDataSource>,
    config: Arc<McpConfig>,
    request_count: Arc<AtomicU64>,
    cancel: CancellationToken,
) -> Result<(), std::io::Error> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0_u8; 4096];

    let read_res = tokio::select! {
        () = cancel.cancelled() => return Ok(()),
        res = async {
            loop {
                let n = stream.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() >= MAX_MCP_REQUEST_BYTES {
                    break;
                }
                if let Some(body_done) = http_request_complete(&buf)
                    && body_done
                {
                    break;
                }
                // Also support raw newline-delimited JSON-RPC framing if not HTTP.
                if !buf.starts_with(b"POST ") && !buf.starts_with(b"GET ") && buf.contains(&b'\n') {
                    break;
                }
            }
            Ok::<(), std::io::Error>(())
        } => res,
    };
    read_res?;

    if buf.is_empty() {
        return Ok(());
    }

    request_count.fetch_add(1, Ordering::SeqCst);

    let is_http = buf.starts_with(b"POST ") || buf.starts_with(b"GET ");
    let body_str = if is_http {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            String::from_utf8_lossy(&buf[pos + 4..]).into_owned()
        } else {
            String::new()
        }
    } else {
        String::from_utf8_lossy(&buf).into_owned()
    };

    let response_json = dispatch_jsonrpc_message(&body_str, data_source.as_ref(), &config);
    let response_body = response_json.to_string();

    if is_http {
        let http_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            response_body.len(),
            response_body
        );
        stream.write_all(http_resp.as_bytes()).await?;
    } else {
        stream.write_all(response_body.as_bytes()).await?;
        stream.write_all(b"\n").await?;
    }
    stream.flush().await
}

fn http_request_complete(buf: &[u8]) -> Option<bool> {
    if !buf.starts_with(b"POST ") && !buf.starts_with(b"GET ") {
        return None;
    }
    let header_end = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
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
    let received_body = buf.len().saturating_sub(header_end + 4);
    Some(received_body >= content_len)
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
                    if let Some(ref rec_ns) = rec.key.namespace
                        && !namespace_allowed(rec_ns, config)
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
            let found = snap
                .resources_by_kind
                .values()
                .flatten()
                .find(|r| {
                    r.key.kind.kind.eq_ignore_ascii_case(kind)
                        && r.key.name == name
                        && (ns.is_none() || r.key.namespace.as_deref() == ns)
                })
                .ok_or_else(|| (-32602, format!("resource `{kind}/{name}` not found")))?;
            if let Some(ref rec_ns) = found.key.namespace
                && !namespace_allowed(rec_ns, config)
            {
                return Err((
                    -32602,
                    format!("namespace `{rec_ns}` is not in MCP allowed_namespaces"),
                ));
            }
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
            if !config.allowed_namespaces.is_empty() {
                report.findings.retain(|f| {
                    f.target
                        .namespace
                        .as_deref()
                        .is_none_or(|ns| namespace_allowed(ns, config))
                });
            }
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
            if !config.allowed_namespaces.is_empty() {
                graph.nodes.retain(|n| {
                    n.key
                        .namespace
                        .as_deref()
                        .is_none_or(|node_ns| namespace_allowed(node_ns, config))
                });
                let kept_ids: std::collections::HashSet<&str> =
                    graph.nodes.iter().map(|n| n.id.as_str()).collect();
                graph.edges.retain(|e| {
                    kept_ids.contains(e.from.as_str()) && kept_ids.contains(e.to.as_str())
                });
            }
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

fn scope_snapshot_to_allowed_namespaces(
    mut snap: ClusterSnapshot,
    config: &McpConfig,
) -> ClusterSnapshot {
    if config.allowed_namespaces.is_empty() {
        return snap;
    }
    snap.namespaces.retain(|ns| namespace_allowed(ns, config));
    for records in snap.resources_by_kind.values_mut() {
        records.retain(|rec| {
            rec.key
                .namespace
                .as_deref()
                .is_none_or(|ns| namespace_allowed(ns, config))
        });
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

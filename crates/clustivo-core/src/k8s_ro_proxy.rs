//! Strictly Read-Only Loopback Kubernetes API Proxy (`127.0.0.1:0`) for local AI CLI agents.
//!
//! Security guarantees (defense-in-depth, fail-closed):
//! - Binds **strictly to `127.0.0.1:0`** (ephemeral loopback port).
//! - Generates a per-session 256-bit OS-CSPRNG bearer token compared in constant time (`401`).
//! - Verifies loopback `Host` header to block DNS rebinding (`403`).
//! - Allows **ONLY** `GET`, `HEAD`, and `OPTIONS`; every `POST`, `PUT`, `PATCH`, `DELETE`, etc.
//!   is rejected with `403 Forbidden` before touching the upstream cluster.
//! - Hard-blocks sensitive paths/subresources even on `GET`:
//!   `/secrets`, `/exec`, `/attach`, `/portforward`, `/proxy`, `/pods/*/eviction`,
//!   `/serviceaccounts/*/token`, `/tokenreviews`, `/certificatesigningrequests`,
//!   `/podcertificaterequests`, and any `..` path traversal or percent-encoded bypass attempts.
//! - Redacts sensitive fields from HTTP response bodies (Pod/Workload `env` secrets and
//!   `secretKeyRef`, `kubectl.kubernetes.io/last-applied-configuration`, Helm release ConfigMaps
//!   and Secrets `sh.helm.release.v1.*`, Events with inline credentials/tokens, and
//!   `external-secrets.io` / `SealedSecret` sensitive fields) while preserving valid JSON.
//! - Enforces optional `allowed_namespaces` restriction on `/namespaces/<ns>/...` paths.
//! - Generates an RAII [`EphemeralKubeconfigGuard`] (`0o600`) pointing ONLY to
//!   `http://127.0.0.1:<port>` with the ephemeral session bearer token — **zero real cloud
//!   credentials, client keys, or exec plugin commands** are ever written to disk!

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use clustivo_k8s::ClusterSession;
use clustivo_platform::updater::crypto::Sha256Hasher;
use clustivo_terminal::{EphemeralKubeconfigGuard, EphemeralKubeconfigSpec};
use clustivo_types::{
    AppError, ClusterId, ErrorKind, RedactedSecret, RoProxyAuditEntryDto, RoProxyAuditSummary,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

const MAX_RO_PROXY_REQUEST_BYTES: usize = 64 * 1024;
const MAX_RO_PROXY_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_RO_PROXY_CONCURRENT_CONNS: usize = 32;
const DEFAULT_RO_PROXY_IO_TIMEOUT: Duration = Duration::from_secs(15);
/// Maximum number of recent allowed/blocked proxy requests retained for audit inspection.
pub const MAX_RO_PROXY_AUDIT_ENTRIES: usize = 128;
/// Maximum number of characters retained for each audited request path (post query/fragment strip).
pub const MAX_RO_PROXY_AUDIT_PATH_CHARS: usize = 256;
static RO_PROXY_TOKEN_SEQ: AtomicU64 = AtomicU64::new(1);

/// Single bounded audit record capturing an allowed or blocked Read-Only K8s proxy request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoProxyAuditEntry {
    pub timestamp_epoch_ms: i64,
    pub method: String,
    pub path: String,
    pub allowed: bool,
    pub status_code: Option<u16>,
    pub status_or_reason: String,
    pub redacted_count: u32,
}

/// Strips `?query` and `#fragment`, redacts secret patterns, and caps length at
/// [`MAX_RO_PROXY_AUDIT_PATH_CHARS`] (UTF-8 boundary safe) so audit records never retain
/// query tokens, fragments, or oversized payloads.
#[must_use]
pub fn sanitize_ro_proxy_audit_path(target: &str) -> String {
    let without_query_or_frag = target.split(['?', '#']).next().unwrap_or(target);
    let redacted = crate::safety::SafetyGuard::redact_text_secrets(without_query_or_frag);
    if redacted.chars().count() <= MAX_RO_PROXY_AUDIT_PATH_CHARS {
        redacted
    } else {
        redacted
            .chars()
            .take(MAX_RO_PROXY_AUDIT_PATH_CHARS)
            .collect()
    }
}

/// Thread-safe bounded audit sink aggregating Read-Only K8s API Proxy traffic across AI CLI
/// prompts and interactive AI terminal shells (`UPG-3`).
///
/// Stores strictly redacted metadata (never query strings, fragments, bearer tokens, or bodies).
#[derive(Debug, Default)]
pub struct SharedRoProxyAuditSink {
    total_requests: AtomicU64,
    allowed_count: AtomicU64,
    blocked_403_count: AtomicU64,
    blocked_406_count: AtomicU64,
    total_redacted_fields: AtomicU64,
    recent_entries: StdMutex<VecDeque<RoProxyAuditEntryDto>>,
}

impl SharedRoProxyAuditSink {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn record(&self, entry: &RoProxyAuditEntry) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        if entry.allowed {
            self.allowed_count.fetch_add(1, Ordering::Relaxed);
        }
        if entry.status_code == Some(403) {
            self.blocked_403_count.fetch_add(1, Ordering::Relaxed);
        } else if entry.status_code == Some(406) {
            self.blocked_406_count.fetch_add(1, Ordering::Relaxed);
        }
        if entry.redacted_count > 0 {
            self.total_redacted_fields
                .fetch_add(u64::from(entry.redacted_count), Ordering::Relaxed);
        }
        let dto = RoProxyAuditEntryDto {
            timestamp_epoch_ms: entry.timestamp_epoch_ms,
            method: entry.method.clone(),
            path: sanitize_ro_proxy_audit_path(&entry.path),
            allowed: entry.allowed,
            status_code: entry.status_code,
            status_or_reason: crate::safety::SafetyGuard::redact_text_secrets(
                &entry.status_or_reason,
            ),
            redacted_count: entry.redacted_count,
        };
        if let Ok(mut guard) = self.recent_entries.lock() {
            while guard.len() >= MAX_RO_PROXY_AUDIT_ENTRIES {
                drop(guard.pop_front());
            }
            guard.push_back(dto);
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> RoProxyAuditSummary {
        let recent_entries = self
            .recent_entries
            .lock()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default();
        RoProxyAuditSummary {
            total_requests: self.total_requests.load(Ordering::Relaxed),
            allowed_count: self.allowed_count.load(Ordering::Relaxed),
            blocked_403_count: self.blocked_403_count.load(Ordering::Relaxed),
            blocked_406_count: self.blocked_406_count.load(Ordering::Relaxed),
            total_redacted_fields: self.total_redacted_fields.load(Ordering::Relaxed),
            recent_entries,
        }
    }
}

fn push_ro_proxy_audit(
    audit_log: &StdMutex<VecDeque<RoProxyAuditEntry>>,
    audit_sink: Option<&SharedRoProxyAuditSink>,
    method: &str,
    target: &str,
    allowed: bool,
    status_code: Option<u16>,
    status_or_reason: String,
    redacted_count: u32,
) {
    let path = sanitize_ro_proxy_audit_path(target);
    let safe_reason = crate::safety::SafetyGuard::redact_text_secrets(&status_or_reason);
    let entry = RoProxyAuditEntry {
        timestamp_epoch_ms: crate::real_helpers::current_epoch_ms(),
        method: method.to_owned(),
        path,
        allowed,
        status_code,
        status_or_reason: safe_reason,
        redacted_count,
    };
    if let Some(sink) = audit_sink {
        sink.record(&entry);
    }
    if let Ok(mut guard) = audit_log.lock() {
        while guard.len() >= MAX_RO_PROXY_AUDIT_ENTRIES {
            drop(guard.pop_front());
        }
        guard.push_back(entry);
    }
}

/// Upstream Kubernetes API forwarder backing [`K8sReadOnlyProxyHandle`].
#[async_trait]
pub trait K8sReadOnlyUpstream: Send + Sync {
    async fn forward_readonly(
        &self,
        method: &str,
        path_and_query: &str,
        accept: Option<&str>,
        max_response_bytes: usize,
    ) -> Result<(u16, String, Vec<u8>), AppError>;
}

/// Live upstream forwarder delegating through a connected [`ClusterSession`]'s `kube::Client`
/// (inheriting `NetworkProfile`, TLS CA, exec-plugin auth, and client-side rate limiting).
pub struct ClusterSessionUpstream {
    session: Arc<ClusterSession>,
}

impl ClusterSessionUpstream {
    #[must_use]
    pub fn new(session: Arc<ClusterSession>) -> Self {
        Self { session }
    }
}

#[async_trait]
impl K8sReadOnlyUpstream for ClusterSessionUpstream {
    async fn forward_readonly(
        &self,
        method: &str,
        path_and_query: &str,
        accept: Option<&str>,
        max_response_bytes: usize,
    ) -> Result<(u16, String, Vec<u8>), AppError> {
        self.session
            .forward_readonly_http(method, path_and_query, accept, max_response_bytes)
            .await
    }
}

/// Configuration for [`K8sReadOnlyProxyHandle::start`].
#[derive(Clone, Debug, Default)]
pub struct K8sReadOnlyProxyConfig {
    pub cluster_id: ClusterId,
    pub default_namespace: Option<String>,
    pub allowed_namespaces: Vec<String>,
    pub io_timeout: Option<Duration>,
    pub audit_sink: Option<Arc<SharedRoProxyAuditSink>>,
}

/// Running loopback Read-Only K8s API Proxy with an RAII ephemeral kubeconfig guard.
///
/// Dropping this handle cancels the accept loop and removes the temporary kubeconfig file.
pub struct K8sReadOnlyProxyHandle {
    port: u16,
    bearer_token: RedactedSecret,
    kubeconfig_guard: Arc<EphemeralKubeconfigGuard>,
    cancel: CancellationToken,
    request_count: Arc<AtomicU64>,
    blocked_count: Arc<AtomicU64>,
    audit_log: Arc<StdMutex<VecDeque<RoProxyAuditEntry>>>,
    accept_task: Option<tokio::task::JoinHandle<()>>,
}

impl std::fmt::Debug for K8sReadOnlyProxyHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("K8sReadOnlyProxyHandle")
            .field("port", &self.port)
            .field("kubeconfig_path", &self.kubeconfig_guard.path())
            .field("request_count", &self.request_count.load(Ordering::Relaxed))
            .field("blocked_count", &self.blocked_count.load(Ordering::Relaxed))
            .finish()
    }
}

impl Drop for K8sReadOnlyProxyHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl K8sReadOnlyProxyHandle {
    /// Starts a new Read-Only Loopback K8s API Proxy bound to `127.0.0.1:0` with a fresh
    /// CSPRNG bearer token and an isolated temporary kubeconfig containing zero real credentials.
    pub async fn start(
        config: K8sReadOnlyProxyConfig,
        upstream: Arc<dyn K8sReadOnlyUpstream>,
    ) -> Result<Self, AppError> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.map_err(|e| {
            AppError::new(
                ErrorKind::Network,
                format!("failed binding read-only K8s loopback proxy: {e}"),
            )
        })?;
        let port = listener
            .local_addr()
            .map_err(|e| AppError::internal(format!("ro-proxy local_addr failed: {e}")))?
            .port();

        let token_str = generate_ro_proxy_token()?;
        let bearer_token = RedactedSecret::new(token_str.clone());

        let kc_spec = EphemeralKubeconfigSpec {
            context_name: format!("clustivo-ro-proxy-{}", config.cluster_id.0),
            cluster_name: Some(config.cluster_id.0.clone()),
            server: format!("http://127.0.0.1:{port}"),
            namespace: config.default_namespace.clone(),
            ca_data_b64: None,
            insecure_skip_tls_verify: false,
            client_cert_data_b64: None,
            client_key_data_b64: None,
            token: Some(token_str),
            ..EphemeralKubeconfigSpec::default()
        };
        let kubeconfig_guard = tokio::task::spawn_blocking(move || {
            EphemeralKubeconfigGuard::for_context(&kc_spec).map(Arc::new)
        })
        .await
        .map_err(|e| AppError::internal(format!("ro-proxy kubeconfig task failed: {e}")))??;

        let cancel = CancellationToken::new();
        let request_count = Arc::new(AtomicU64::new(0));
        let blocked_count = Arc::new(AtomicU64::new(0));
        let audit_log = Arc::new(StdMutex::new(VecDeque::with_capacity(
            MAX_RO_PROXY_AUDIT_ENTRIES.min(32),
        )));
        let io_timeout = config.io_timeout.unwrap_or(DEFAULT_RO_PROXY_IO_TIMEOUT);
        let allowed_namespaces = Arc::new(config.allowed_namespaces);
        let audit_sink = config.audit_sink;
        let expected_token = Arc::new(bearer_token.clone());
        let conn_sem = Arc::new(Semaphore::new(MAX_RO_PROXY_CONCURRENT_CONNS));

        let loop_cancel = cancel.clone();
        let req_ctr = Arc::clone(&request_count);
        let blk_ctr = Arc::clone(&blocked_count);
        let audit_c_outer = Arc::clone(&audit_log);
        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = loop_cancel.cancelled() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else {
                            continue;
                        };
                        let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                            continue;
                        };
                        let upstream_c = Arc::clone(&upstream);
                        let tok_c = Arc::clone(&expected_token);
                        let ns_c = Arc::clone(&allowed_namespaces);
                        let req_c = Arc::clone(&req_ctr);
                        let blk_c = Arc::clone(&blk_ctr);
                        let audit_c = Arc::clone(&audit_c_outer);
                        let sink_c = audit_sink.clone();
                        let conn_cancel = loop_cancel.child_token();
                        tokio::spawn(async move {
                            let _permit = permit;
                            drop(
                                handle_ro_proxy_connection(
                                    stream,
                                    port,
                                    tok_c,
                                    ns_c,
                                    upstream_c,
                                    req_c,
                                    blk_c,
                                    audit_c,
                                    sink_c,
                                    io_timeout,
                                    conn_cancel,
                                )
                                .await,
                            );
                        });
                    }
                }
            }
            drop(listener);
        });

        Ok(Self {
            port,
            bearer_token,
            kubeconfig_guard,
            cancel,
            request_count,
            blocked_count,
            audit_log,
            accept_task: Some(accept_task),
        })
    }

    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    #[must_use]
    pub fn server_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    #[must_use]
    pub fn bearer_token(&self) -> &str {
        self.bearer_token.expose_secret()
    }

    #[must_use]
    pub fn kubeconfig_guard(&self) -> &Arc<EphemeralKubeconfigGuard> {
        &self.kubeconfig_guard
    }

    #[must_use]
    pub fn request_count(&self) -> u64 {
        self.request_count.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn blocked_count(&self) -> u64 {
        self.blocked_count.load(Ordering::Relaxed)
    }

    /// Returns a snapshot of the bounded recent allowed/blocked proxy request audit ring
    /// (oldest first, capped at [`MAX_RO_PROXY_AUDIT_ENTRIES`], query strings stripped).
    #[must_use]
    pub fn recent_requests(&self) -> Vec<RoProxyAuditEntry> {
        self.audit_log
            .lock()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Gracefully stops the proxy listener and awaits task completion.
    pub async fn stop_async(mut self) {
        self.cancel.cancel();
        if let Some(mut task) = self.accept_task.take()
            && tokio::time::timeout(Duration::from_secs(2), &mut task)
                .await
                .is_err()
        {
            task.abort();
        }
    }
}

/// Validates an incoming HTTP method and request target against the strict Read-Only Proxy policy.
///
/// Returns `Ok(())` only for safe `GET`/`HEAD`/`OPTIONS` requests targeting allowed non-sensitive
/// paths; returns `Err(reason)` (`403 Forbidden`) for any mutating verb, sensitive resource/subresource,
/// traversal attempt, or disallowed namespace.
pub fn validate_ro_proxy_request(
    method: &str,
    path_and_query: &str,
    allowed_namespaces: &[String],
) -> Result<(), String> {
    let upper_method = method.trim().to_ascii_uppercase();
    if !matches!(upper_method.as_str(), "GET" | "HEAD" | "OPTIONS") {
        return Err(format!(
            "method `{upper_method}` is forbidden by Clustivo Read-Only Proxy (only GET/HEAD/OPTIONS allowed)"
        ));
    }

    let trimmed = path_and_query.trim();
    if !trimmed.starts_with('/') {
        return Err("request target must start with `/`".to_owned());
    }
    if trimmed.contains('#') {
        return Err("request target must not contain a `#` fragment".to_owned());
    }

    let raw_path = trimmed.split('?').next().unwrap_or(trimmed);
    let decoded_path = percent_decode_strict(raw_path)?;

    // Reject path traversal, NUL bytes, fragments, or backslashes.
    if decoded_path.contains('\0') || decoded_path.contains('\\') || decoded_path.contains('#') {
        return Err("illegal control, fragment, or backslash character in request path".to_owned());
    }

    let segments: Vec<String> = decoded_path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();

    if segments.iter().any(|s| s == ".." || s == ".") {
        return Err("path traversal segment is forbidden".to_owned());
    }

    // Hard-denied resources and subresources (even on GET/HEAD/OPTIONS)
    for seg in &segments {
        if matches!(
            seg.as_str(),
            "secrets"
                | "exec"
                | "attach"
                | "portforward"
                | "proxy"
                | "eviction"
                | "tokenreviews"
                | "certificatesigningrequests"
                | "podcertificaterequests"
        ) {
            return Err(format!(
                "path segment `/{seg}` is forbidden by Clustivo Read-Only Proxy"
            ));
        }
    }

    // Block `/serviceaccounts/<name>/token`
    for window in segments.windows(3) {
        if window[0] == "serviceaccounts" && window[2] == "token" {
            return Err("serviceaccount token endpoint is forbidden".to_owned());
        }
    }

    // Enforce optional `allowed_namespaces` scope (fail closed on cluster-wide list/watch paths!).
    if !allowed_namespaces.is_empty() && !segments.is_empty() {
        let is_discovery = matches!(
            segments[0].as_str(),
            "version" | "openapi" | "healthz" | "livez" | "readyz"
        ) || (segments[0] == "api" && segments.len() <= 2)
            || (segments[0] == "apis" && segments.len() <= 3);

        if !is_discovery {
            let ns_idx = if segments[0] == "api"
                && segments.len() >= 4
                && segments[2] == "namespaces"
            {
                Some(3)
            } else if segments[0] == "apis" && segments.len() >= 5 && segments[3] == "namespaces" {
                Some(4)
            } else {
                None
            };

            let Some(idx) = ns_idx else {
                return Err(
                    "cluster-wide endpoint is forbidden when allowed_namespaces policy is active"
                        .to_owned(),
                );
            };
            let target_ns = &segments[idx];
            if !allowed_namespaces
                .iter()
                .any(|a| a.eq_ignore_ascii_case(target_ns))
            {
                return Err(format!(
                    "namespace `{target_ns}` is not in allowed_namespaces policy"
                ));
            }
            for pair in segments.windows(2) {
                if pair[0] == "namespaces"
                    && !allowed_namespaces
                        .iter()
                        .any(|a| a.eq_ignore_ascii_case(&pair[1]))
                {
                    return Err(format!(
                        "namespace `{}` is not in allowed_namespaces policy",
                        pair[1]
                    ));
                }
            }
        }
    }

    Ok(())
}

/// Redacts sensitive Kubernetes values from an upstream HTTP response body before returning it
/// to a Read-Only Proxy AI caller, preserving valid JSON structure whenever possible.
#[must_use]
pub fn redact_ro_proxy_response(content_type: &str, body: &[u8]) -> Vec<u8> {
    redact_ro_proxy_response_with_count(content_type, body).0
}

/// Same as [`redact_ro_proxy_response`], returning `(redacted_bytes, redacted_field_count)`.
#[must_use]
pub fn redact_ro_proxy_response_with_count(content_type: &str, body: &[u8]) -> (Vec<u8>, u32) {
    if body.is_empty() {
        return (Vec::new(), 0);
    }
    let ct_lower = content_type.to_ascii_lowercase();
    let trimmed = body
        .iter()
        .copied()
        .find(|b| !b.is_ascii_whitespace())
        .unwrap_or(0);
    let looks_json = ct_lower.contains("json") || matches!(trimmed, b'{' | b'[');

    if looks_json {
        if let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(body) {
            let (redacted, count) = redact_k8s_json_for_ro_proxy(&parsed);
            if let Ok(bytes) = serde_json::to_vec(&redacted) {
                return (bytes, count);
            }
        }
        // Handle NDJSON / watch streams (`application/json;stream=watch`) line by line.
        let text = String::from_utf8_lossy(body);
        let mut out_lines = Vec::new();
        let mut total_count = 0_u32;
        let mut all_valid_or_empty = true;
        for line in text.lines() {
            let t = line.trim();
            if t.is_empty() {
                out_lines.push(String::new());
                continue;
            }
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(t) {
                let (redacted, count) = redact_k8s_json_for_ro_proxy(&val);
                total_count = total_count.saturating_add(count);
                if let Ok(serialized) = serde_json::to_string(&redacted) {
                    out_lines.push(serialized);
                } else {
                    all_valid_or_empty = false;
                    let (s, c) = redact_ro_proxy_free_text_with_count(line);
                    total_count = total_count.saturating_add(c);
                    out_lines.push(s);
                }
            } else {
                all_valid_or_empty = false;
                let (s, c) = redact_ro_proxy_free_text_with_count(line);
                total_count = total_count.saturating_add(c);
                out_lines.push(s);
            }
        }
        if !all_valid_or_empty || !out_lines.is_empty() {
            let mut joined = out_lines.join("\n");
            if text.ends_with('\n') {
                joined.push('\n');
            }
            return (joined.into_bytes(), total_count);
        }
    }

    let text = String::from_utf8_lossy(body);
    let (redacted, count) = redact_ro_proxy_free_text_with_count(&text);
    (redacted.into_bytes(), count)
}

fn redact_ro_proxy_free_text_with_count(text: &str) -> (String, u32) {
    let base = crate::safety::SafetyGuard::redact_text_secrets(text);
    // Also scrub inline `secret=<val>`, `token=<val>`, `auth=<val>`, `credential=<val>` in Events/logs.
    let mut out_lines = Vec::with_capacity(base.lines().count().max(1));
    let mut kv_redacted = 0_u32;
    for line in base.lines() {
        let (scrubbed, count) = scrub_event_inline_kv(line);
        kv_redacted = kv_redacted.saturating_add(count);
        out_lines.push(scrubbed);
    }
    let mut joined = out_lines.join("\n");
    if text.ends_with('\n') {
        joined.push('\n');
    }
    let base_delta = joined
        .matches(crate::safety::REDACTED_MARKER)
        .count()
        .saturating_sub(text.matches(crate::safety::REDACTED_MARKER).count());
    let total = u32::try_from(base_delta)
        .unwrap_or(u32::MAX)
        .max(kv_redacted);
    (joined, total)
}

fn scrub_event_inline_kv(line: &str) -> (String, u32) {
    let mut out = String::with_capacity(line.len());
    let mut idx = 0_usize;
    let mut last_key: Option<String> = None;
    let mut saw_assign = false;
    let mut redacted_count = 0_u32;

    while idx < line.len() {
        let Some(ch) = line[idx..].chars().next() else {
            break;
        };
        if ch.is_whitespace()
            || matches!(
                ch,
                '=' | ':'
                    | '"'
                    | '\''
                    | ','
                    | ';'
                    | '('
                    | ')'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | '<'
                    | '>'
                    | '&'
                    | '?'
            )
        {
            out.push(ch);
            if matches!(ch, '=' | ':') {
                saw_assign = true;
            } else if !ch.is_whitespace() && !matches!(ch, '"' | '\'') {
                last_key = None;
                saw_assign = false;
            }
            idx += ch.len_utf8();
            continue;
        }
        let start = idx;
        while let Some(c) = line[idx..].chars().next() {
            if c.is_whitespace()
                || matches!(
                    c,
                    '=' | ':'
                        | '"'
                        | '\''
                        | ','
                        | ';'
                        | '('
                        | ')'
                        | '['
                        | ']'
                        | '{'
                        | '}'
                        | '<'
                        | '>'
                        | '&'
                        | '?'
                )
            {
                break;
            }
            idx += c.len_utf8();
        }
        let tok = &line[start..idx];
        let redact_val = saw_assign
            && last_key
                .as_deref()
                .is_some_and(is_ro_proxy_sensitive_env_name)
            && !tok.is_empty()
            && tok != crate::safety::REDACTED_MARKER
            && !matches!(tok, "null" | "true" | "false" | "not" | "found" | "missing");
        if redact_val {
            out.push_str(crate::safety::REDACTED_MARKER);
            redacted_count = redacted_count.saturating_add(1);
            last_key = None;
            saw_assign = false;
        } else {
            out.push_str(tok);
            last_key = Some(tok.to_owned());
            saw_assign = false;
        }
    }
    (out, redacted_count)
}

fn redact_object_leaves_marker(value: &serde_json::Value, count: &mut u32) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => serde_json::Value::Object(
            map.keys()
                .map(|k| {
                    *count = count.saturating_add(1);
                    (
                        k.clone(),
                        serde_json::Value::String(crate::safety::REDACTED_MARKER.to_owned()),
                    )
                })
                .collect(),
        ),
        serde_json::Value::Array(items) => serde_json::Value::Array(
            items
                .iter()
                .map(|i| redact_object_leaves_marker(i, count))
                .collect(),
        ),
        serde_json::Value::Null => serde_json::Value::Null,
        _ => {
            *count = count.saturating_add(1);
            serde_json::Value::String(crate::safety::REDACTED_MARKER.to_owned())
        }
    }
}

fn is_helm_release_object(map: &serde_json::Map<String, serde_json::Value>) -> bool {
    let meta = map.get("metadata").and_then(serde_json::Value::as_object);
    let name_matches = meta
        .and_then(|m| m.get("name"))
        .and_then(serde_json::Value::as_str)
        .is_some_and(|n| n.to_ascii_lowercase().starts_with("sh.helm.release.v1."));
    if name_matches {
        return true;
    }
    let owner_is_helm = meta
        .and_then(|m| m.get("labels"))
        .and_then(serde_json::Value::as_object)
        .and_then(|l| l.get("owner"))
        .and_then(serde_json::Value::as_str)
        .is_some_and(|o| o.eq_ignore_ascii_case("helm"));
    let has_release_data = map
        .get("data")
        .and_then(serde_json::Value::as_object)
        .is_some_and(|d| d.contains_key("release"));
    owner_is_helm && has_release_data
}

fn is_external_secrets_object(map: &serde_json::Map<String, serde_json::Value>) -> bool {
    let api_ver = map
        .get("apiVersion")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let kind = map
        .get("kind")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    api_ver.contains("external-secrets.io")
        || api_ver.contains("bitnami.com")
        || matches!(
            kind,
            "ExternalSecret"
                | "ClusterExternalSecret"
                | "SecretStore"
                | "ClusterSecretStore"
                | "PushSecret"
                | "SealedSecret"
        )
}

fn is_ro_proxy_sensitive_env_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    if matches!(
        lower.as_str(),
        "password"
            | "passwd"
            | "secret"
            | "token"
            | "auth"
            | "credential"
            | "credentials"
            | "passphrase"
            | "api_key"
            | "apikey"
            | "private_key"
            | "privatekey"
            | "cookie"
            | "dsn"
            | "database_url"
            | "connection_string"
    ) {
        return true;
    }
    lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("secret")
        || lower.contains("token")
        || lower.contains("api_key")
        || lower.contains("api-key")
        || lower.contains("apikey")
        || lower.contains("private_key")
        || lower.contains("private-key")
        || lower.contains("privatekey")
        || lower.contains("credential")
        || lower.contains("passphrase")
        || lower.contains("database_url")
        || lower.contains("connection_string")
        || lower.contains("auth")
}

fn is_ro_proxy_sensitive_field_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    // Preserve structural Kubernetes field names that hold metadata/references rather than values
    // (note: `secretKeyRef` and `secretRef` are explicitly redacted by dedicated branches).
    if matches!(
        lower.as_str(),
        "secretkeyref"
            | "secretref"
            | "secretname"
            | "secretstoreref"
            | "externalsecretspec"
            | "externalsecretmetadata"
            | "serviceaccountname"
            | "author"
            | "authors"
            | "authority"
            | "authorities"
            | "authorizationmode"
            | "authprovider"
            | "authpolicy"
            | "tokenname"
            | "tokenexpirationseconds"
    ) {
        return false;
    }
    if crate::safety::is_sensitive_key(key) {
        return true;
    }
    matches!(
        lower.as_str(),
        "credential"
            | "credentials"
            | "secret"
            | "token"
            | "auth"
            | "cabundle"
            | "passphrase"
            | "tlskey"
            | "clientsecret"
            | "secretaccesskey"
            | "accesskey"
            | "accesskeyid"
            | "signingkey"
            | "apikey"
            | "privatekey"
    ) || lower.contains("credential")
        || lower.contains("passphrase")
        || lower.contains("secretaccesskey")
        || lower.contains("clientsecret")
        || lower.ends_with("password")
        || lower.ends_with("passwd")
        || lower.ends_with("token")
        || lower.ends_with("apikey")
        || lower.ends_with("privatekey")
        || lower.ends_with("_auth")
        || lower.ends_with("-auth")
        || lower.ends_with("_secret")
        || lower.ends_with("-secret")
}

fn redact_env_entry(item: &serde_json::Value, count: &mut u32) -> serde_json::Value {
    let Some(obj) = item.as_object() else {
        return redact_k8s_json_for_ro_proxy_inner(item, count);
    };
    let env_name = obj
        .get("name")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let is_sensitive_name = is_ro_proxy_sensitive_env_name(env_name);
    let mut out = serde_json::Map::with_capacity(obj.len());
    for (k, v) in obj {
        if k == "value" {
            if is_sensitive_name && v.is_string() {
                *count = count.saturating_add(1);
                out.insert(
                    k.clone(),
                    serde_json::Value::String(crate::safety::REDACTED_MARKER.to_owned()),
                );
            } else {
                out.insert(k.clone(), redact_k8s_json_for_ro_proxy_inner(v, count));
            }
        } else if k == "valueFrom"
            && let Some(vf) = v.as_object()
        {
            let mut vf_out = serde_json::Map::with_capacity(vf.len());
            for (vfk, vfv) in vf {
                if vfk == "secretKeyRef" {
                    vf_out.insert(vfk.clone(), redact_object_leaves_marker(vfv, count));
                } else {
                    vf_out.insert(vfk.clone(), redact_k8s_json_for_ro_proxy_inner(vfv, count));
                }
            }
            out.insert(k.clone(), serde_json::Value::Object(vf_out));
        } else {
            out.insert(k.clone(), redact_k8s_json_for_ro_proxy_inner(v, count));
        }
    }
    serde_json::Value::Object(out)
}

fn redact_env_from_entry(item: &serde_json::Value, count: &mut u32) -> serde_json::Value {
    let Some(obj) = item.as_object() else {
        return redact_k8s_json_for_ro_proxy_inner(item, count);
    };
    let mut out = serde_json::Map::with_capacity(obj.len());
    for (k, v) in obj {
        if k == "secretRef" {
            if let Some(sr) = v.as_object() {
                let mut sr_out = serde_json::Map::with_capacity(sr.len());
                for (srk, srv) in sr {
                    if srk == "name" && srv.is_string() {
                        *count = count.saturating_add(1);
                        sr_out.insert(
                            srk.clone(),
                            serde_json::Value::String(crate::safety::REDACTED_MARKER.to_owned()),
                        );
                    } else {
                        sr_out.insert(srk.clone(), redact_k8s_json_for_ro_proxy_inner(srv, count));
                    }
                }
                out.insert(k.clone(), serde_json::Value::Object(sr_out));
            } else {
                out.insert(k.clone(), redact_object_leaves_marker(v, count));
            }
        } else {
            out.insert(k.clone(), redact_k8s_json_for_ro_proxy_inner(v, count));
        }
    }
    serde_json::Value::Object(out)
}

fn redact_external_secrets_spec(spec: &serde_json::Value, count: &mut u32) -> serde_json::Value {
    let Some(map) = spec.as_object() else {
        return redact_k8s_json_for_ro_proxy_inner(spec, count);
    };
    let mut out = serde_json::Map::with_capacity(map.len());
    for (k, v) in map {
        match k.as_str() {
            "encryptedData" | "data" if v.is_object() => {
                out.insert(k.clone(), redact_object_leaves_marker(v, count));
            }
            "target" | "template" | "externalSecretSpec" => {
                out.insert(k.clone(), redact_external_secrets_spec(v, count));
            }
            "data" if v.is_array() => {
                let items = v
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .map(|entry| {
                                if let Some(em) = entry.as_object() {
                                    let mut eo = serde_json::Map::with_capacity(em.len());
                                    for (ek, ev) in em {
                                        if ek == "remoteRef" || ek == "secretKey" {
                                            eo.insert(
                                                ek.clone(),
                                                redact_object_leaves_marker(ev, count),
                                            );
                                        } else {
                                            eo.insert(
                                                ek.clone(),
                                                redact_k8s_json_for_ro_proxy_inner(ev, count),
                                            );
                                        }
                                    }
                                    serde_json::Value::Object(eo)
                                } else {
                                    redact_k8s_json_for_ro_proxy_inner(entry, count)
                                }
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                out.insert(k.clone(), serde_json::Value::Array(items));
            }
            "dataFrom" if v.is_array() => {
                out.insert(k.clone(), redact_object_leaves_marker(v, count));
            }
            "provider" => {
                out.insert(k.clone(), redact_eso_provider(v, count));
            }
            _ => {
                out.insert(k.clone(), redact_k8s_json_for_ro_proxy_inner(v, count));
            }
        }
    }
    serde_json::Value::Object(out)
}

fn redact_eso_provider(value: &serde_json::Value, count: &mut u32) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let kl = k.to_ascii_lowercase();
                if matches!(kl.as_str(), "auth" | "tls" | "cabundle" | "secrets")
                    || is_ro_proxy_sensitive_field_key(k)
                {
                    out.insert(k.clone(), redact_object_leaves_marker(v, count));
                } else {
                    out.insert(k.clone(), redact_eso_provider(v, count));
                }
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => serde_json::Value::Array(
            items
                .iter()
                .map(|i| redact_eso_provider(i, count))
                .collect(),
        ),
        serde_json::Value::String(s) => {
            let (r, c) = redact_ro_proxy_free_text_with_count(s);
            *count = count.saturating_add(c);
            serde_json::Value::String(r)
        }
        other => other.clone(),
    }
}

/// Redacts sensitive fields from a Kubernetes JSON object for Read-Only Proxy and MCP responses,
/// returning `(redacted_json, redacted_field_count)`.
#[must_use]
pub(crate) fn redact_k8s_json_for_ro_proxy(value: &serde_json::Value) -> (serde_json::Value, u32) {
    let mut count = 0_u32;
    let out = redact_k8s_json_for_ro_proxy_inner(value, &mut count);
    (out, count)
}

fn redact_k8s_json_for_ro_proxy_inner(
    value: &serde_json::Value,
    count: &mut u32,
) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let is_secret = map
                .get("kind")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|k| k.eq_ignore_ascii_case("Secret"));
            let is_helm_release = is_helm_release_object(map);
            let is_eso = is_external_secrets_object(map);

            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                if (is_secret || is_helm_release)
                    && matches!(k.as_str(), "data" | "stringData" | "binaryData")
                {
                    out.insert(k.clone(), redact_object_leaves_marker(v, count));
                } else if is_eso && k == "spec" {
                    out.insert(k.clone(), redact_external_secrets_spec(v, count));
                } else if is_eso && matches!(k.as_str(), "data" | "stringData" | "encryptedData") {
                    out.insert(k.clone(), redact_object_leaves_marker(v, count));
                } else if k == "kubectl.kubernetes.io/last-applied-configuration" {
                    if let Some(raw_str) = v.as_str() {
                        if let Ok(inner) = serde_json::from_str::<serde_json::Value>(raw_str) {
                            let redacted = redact_k8s_json_for_ro_proxy_inner(&inner, count);
                            out.insert(k.clone(), serde_json::Value::String(redacted.to_string()));
                        } else {
                            *count = count.saturating_add(1);
                            out.insert(
                                k.clone(),
                                serde_json::Value::String(
                                    crate::safety::REDACTED_MARKER.to_owned(),
                                ),
                            );
                        }
                    } else {
                        out.insert(k.clone(), redact_object_leaves_marker(v, count));
                    }
                } else if k == "env"
                    && let Some(items) = v.as_array()
                {
                    out.insert(
                        k.clone(),
                        serde_json::Value::Array(
                            items.iter().map(|i| redact_env_entry(i, count)).collect(),
                        ),
                    );
                } else if k == "envFrom"
                    && let Some(items) = v.as_array()
                {
                    out.insert(
                        k.clone(),
                        serde_json::Value::Array(
                            items
                                .iter()
                                .map(|i| redact_env_from_entry(i, count))
                                .collect(),
                        ),
                    );
                } else if is_ro_proxy_sensitive_field_key(k) && v.is_string() {
                    *count = count.saturating_add(1);
                    out.insert(
                        k.clone(),
                        serde_json::Value::String(crate::safety::REDACTED_MARKER.to_owned()),
                    );
                } else {
                    out.insert(k.clone(), redact_k8s_json_for_ro_proxy_inner(v, count));
                }
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => serde_json::Value::Array(
            items
                .iter()
                .map(|i| redact_k8s_json_for_ro_proxy_inner(i, count))
                .collect(),
        ),
        serde_json::Value::String(s) => {
            let (r, c) = redact_ro_proxy_free_text_with_count(s);
            *count = count.saturating_add(c);
            serde_json::Value::String(r)
        }
        other => other.clone(),
    }
}

/// Sanitizes an incoming HTTP `Accept` header for the Read-Only Proxy so upstream Kubernetes
/// always returns redactable JSON (preserving JSON parameters like `;as=Table...` and allowing
/// `text/plain` only for `/log` and health probe endpoints).
///
/// Strips `protobuf`, `yaml`, `octet-stream`, and wildcard `*/*` so `kubectl`'s default
/// `Accept: application/vnd.kubernetes.protobuf,application/json;q=0.9,*/*;q=0.8` cleanly
/// negotiates JSON instead of triggering `406 Not Acceptable`.
#[must_use]
pub fn sanitize_ro_proxy_accept(accept: Option<&str>, path_and_query: &str) -> String {
    let is_text_endpoint = is_ro_proxy_plain_text_path(path_and_query);
    let Some(raw) = accept else {
        return if is_text_endpoint {
            "text/plain, application/json".to_owned()
        } else {
            "application/json".to_owned()
        };
    };

    let mut kept: Vec<String> = Vec::new();
    let mut saw_plain_or_wildcard = false;
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let base = trimmed
            .split(';')
            .next()
            .unwrap_or(trimmed)
            .trim()
            .to_ascii_lowercase();
        if base == "application/json"
            || (base.starts_with("application/") && base.ends_with("+json"))
            || (is_text_endpoint && base == "text/plain")
        {
            kept.push(trimmed.to_owned());
        } else if is_text_endpoint && base == "*/*" {
            saw_plain_or_wildcard = true;
        }
    }

    if !kept.is_empty() {
        kept.join(", ")
    } else if is_text_endpoint && saw_plain_or_wildcard {
        "text/plain, application/json".to_owned()
    } else {
        "application/json".to_owned()
    }
}

/// Returns `true` when an upstream HTTP response `Content-Type` may be safely inspected,
/// redacted, and returned by the Read-Only Proxy (fail-closed against `protobuf`, `yaml`,
/// `octet-stream`, etc.).
#[must_use]
pub fn is_allowed_ro_proxy_response_content_type(content_type: &str, path_and_query: &str) -> bool {
    let base = content_type
        .split(';')
        .next()
        .unwrap_or(content_type)
        .trim()
        .to_ascii_lowercase();
    if base == "application/json" || (base.starts_with("application/") && base.ends_with("+json")) {
        return true;
    }
    base == "text/plain" && is_ro_proxy_plain_text_path(path_and_query)
}

fn is_ro_proxy_plain_text_path(path_and_query: &str) -> bool {
    let raw_path = path_and_query.split('?').next().unwrap_or(path_and_query);
    let Ok(decoded) = percent_decode_strict(raw_path) else {
        return false;
    };
    let lower_segs: Vec<String> = decoded
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();
    if lower_segs.is_empty() {
        return false;
    }
    if matches!(lower_segs[0].as_str(), "healthz" | "livez" | "readyz") {
        return true;
    }
    lower_segs.last().is_some_and(|s| s == "log") && lower_segs.iter().any(|s| s == "pods")
}

pub(crate) fn percent_decode_strict(input: &str) -> Result<String, String> {
    const MAX_PASSES: usize = 3;
    let mut current = input.to_owned();
    for _ in 0..MAX_PASSES {
        if !current.contains('%') {
            return Ok(current);
        }
        let next = percent_decode_once(&current);
        if next == current {
            return Err("malformed or invalid percent-encoding in request path".to_owned());
        }
        current = next;
    }
    if current.contains('%') {
        return Err("nested percent-encoding in request path is forbidden".to_owned());
    }
    Ok(current)
}

fn percent_decode_once(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn generate_ro_proxy_token() -> Result<String, AppError> {
    let mut entropy = [0_u8; 32];
    clustivo_platform::fill_os_random(&mut entropy)?;
    let mut hasher = Sha256Hasher::new();
    hasher.update(&entropy);
    let seq = RO_PROXY_TOKEN_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    hasher.update(&seq.to_le_bytes());
    hasher.update(&pid.to_le_bytes());
    hasher.update(&nanos.to_le_bytes());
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

fn is_allowed_loopback_host(host: &str, port: u16) -> bool {
    let h = host.trim().to_ascii_lowercase();
    h == "127.0.0.1"
        || h == "localhost"
        || h == format!("127.0.0.1:{port}")
        || h == format!("localhost:{port}")
}

async fn write_http_response(
    stream: &mut TcpStream,
    status_code: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    is_head: bool,
) -> std::io::Result<()> {
    let safe_ct: String = content_type
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
        .collect();
    let header = format!(
        "HTTP/1.1 {status_code} {reason}\r\nContent-Type: {safe_ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    if !is_head && !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await
}

fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        502 => "Bad Gateway",
        _ => "Status",
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_ro_proxy_connection(
    mut stream: TcpStream,
    bound_port: u16,
    expected_token: Arc<RedactedSecret>,
    allowed_namespaces: Arc<Vec<String>>,
    upstream: Arc<dyn K8sReadOnlyUpstream>,
    request_count: Arc<AtomicU64>,
    blocked_count: Arc<AtomicU64>,
    audit_log: Arc<StdMutex<VecDeque<RoProxyAuditEntry>>>,
    audit_sink: Option<Arc<SharedRoProxyAuditSink>>,
    io_timeout: Duration,
    cancel: CancellationToken,
) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0_u8; 4096];
    let mut header_end: Option<usize> = None;

    let read_res = tokio::select! {
        biased;
        () = cancel.cancelled() => return Ok(()),
        res = tokio::time::timeout(io_timeout, async {
            loop {
                let n = stream.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = Some(pos);
                    break;
                }
                if buf.len() > MAX_RO_PROXY_REQUEST_BYTES {
                    break;
                }
            }
            Ok::<(), std::io::Error>(())
        }) => res,
    };

    if read_res.is_err() {
        let body = b"{\"kind\":\"Status\",\"status\":\"Failure\",\"message\":\"read-only proxy timeout\",\"code\":408}";
        drop(
            write_http_response(
                &mut stream,
                408,
                "Request Timeout",
                "application/json",
                body,
                false,
            )
            .await,
        );
        return Ok(());
    }
    if buf.len() > MAX_RO_PROXY_REQUEST_BYTES {
        let body = b"{\"kind\":\"Status\",\"status\":\"Failure\",\"message\":\"request too large\",\"code\":413}";
        drop(
            write_http_response(
                &mut stream,
                413,
                "Payload Too Large",
                "application/json",
                body,
                false,
            )
            .await,
        );
        return Ok(());
    }
    let Some(hend) = header_end else {
        if !buf.is_empty() {
            let body = b"{\"kind\":\"Status\",\"status\":\"Failure\",\"message\":\"malformed HTTP request\",\"code\":400}";
            drop(
                write_http_response(
                    &mut stream,
                    400,
                    "Bad Request",
                    "application/json",
                    body,
                    false,
                )
                .await,
            );
        }
        return Ok(());
    };

    let header_text = String::from_utf8_lossy(&buf[..hend]);
    let mut lines = header_text.lines();
    let Some(request_line) = lines.next() else {
        return Ok(());
    };
    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
        let body = b"{\"kind\":\"Status\",\"status\":\"Failure\",\"message\":\"invalid request line\",\"code\":400}";
        drop(
            write_http_response(
                &mut stream,
                400,
                "Bad Request",
                "application/json",
                body,
                false,
            )
            .await,
        );
        return Ok(());
    };

    let mut host_header: Option<&str> = None;
    let mut auth_header: Option<&str> = None;
    let mut accept_header: Option<&str> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k_t = k.trim();
            let v_t = v.trim();
            if k_t.eq_ignore_ascii_case("host") {
                host_header = Some(v_t);
            } else if k_t.eq_ignore_ascii_case("authorization") {
                auth_header = Some(v_t);
            } else if k_t.eq_ignore_ascii_case("accept") {
                accept_header = Some(v_t);
            }
        }
    }

    // 1. Anti-DNS-rebinding Host check
    if !host_header.is_some_and(|h| is_allowed_loopback_host(h, bound_port)) {
        blocked_count.fetch_add(1, Ordering::Relaxed);
        push_ro_proxy_audit(
            &audit_log,
            audit_sink.as_deref(),
            method,
            target,
            false,
            Some(403),
            "403 disallowed Host header".to_owned(),
            0,
        );
        let body = b"{\"kind\":\"Status\",\"status\":\"Failure\",\"reason\":\"Forbidden\",\"message\":\"disallowed Host header\",\"code\":403}";
        drop(
            write_http_response(
                &mut stream,
                403,
                "Forbidden",
                "application/json",
                body,
                false,
            )
            .await,
        );
        return Ok(());
    }

    // 2. Per-session CSPRNG Bearer token check
    let provided = auth_header.and_then(|val| {
        let mut sp = val.splitn(2, ' ');
        let scheme = sp.next()?;
        let tok = sp.next()?.trim();
        scheme.eq_ignore_ascii_case("bearer").then_some(tok)
    });
    let expected_bytes = expected_token.expose_secret().as_bytes();
    if !provided.is_some_and(|tok| constant_time_eq(tok.as_bytes(), expected_bytes)) {
        blocked_count.fetch_add(1, Ordering::Relaxed);
        push_ro_proxy_audit(
            &audit_log,
            audit_sink.as_deref(),
            method,
            target,
            false,
            Some(401),
            "401 missing or invalid bearer token".to_owned(),
            0,
        );
        let body = b"{\"kind\":\"Status\",\"status\":\"Failure\",\"reason\":\"Unauthorized\",\"message\":\"missing or invalid read-only proxy session token\",\"code\":401}";
        drop(
            write_http_response(
                &mut stream,
                401,
                "Unauthorized",
                "application/json",
                body,
                false,
            )
            .await,
        );
        return Ok(());
    }

    // 3. Strict Read-Only Method + Path Allow/Deny validation
    if let Err(reason) = validate_ro_proxy_request(method, target, &allowed_namespaces) {
        blocked_count.fetch_add(1, Ordering::Relaxed);
        push_ro_proxy_audit(
            &audit_log,
            audit_sink.as_deref(),
            method,
            target,
            false,
            Some(403),
            format!("403 {reason}"),
            0,
        );
        let body = serde_json::json!({
            "kind": "Status",
            "apiVersion": "v1",
            "status": "Failure",
            "reason": "Forbidden",
            "message": reason,
            "code": 403
        })
        .to_string();
        drop(
            write_http_response(
                &mut stream,
                403,
                "Forbidden",
                "application/json",
                body.as_bytes(),
                false,
            )
            .await,
        );
        return Ok(());
    }

    // 4. Forward safe read-only request upstream (force redactable JSON; never accept
    // unredactable binary protobuf or structured YAML that would bypass JSON redaction).
    let effective_accept = sanitize_ro_proxy_accept(accept_header, target);
    request_count.fetch_add(1, Ordering::Relaxed);
    let is_head = method.eq_ignore_ascii_case("HEAD");
    match tokio::select! {
        biased;
        () = cancel.cancelled() => return Ok(()),
        res = tokio::time::timeout(
            io_timeout,
            upstream.forward_readonly(
                method,
                target,
                Some(effective_accept.as_str()),
                MAX_RO_PROXY_RESPONSE_BYTES,
            ),
        ) => res,
    } {
        Ok(Ok((status, content_type, body))) => {
            let allow_empty = (status == 204 || is_head) && body.is_empty();
            if !allow_empty && !is_allowed_ro_proxy_response_content_type(&content_type, target) {
                blocked_count.fetch_add(1, Ordering::Relaxed);
                push_ro_proxy_audit(
                    &audit_log,
                    audit_sink.as_deref(),
                    method,
                    target,
                    false,
                    Some(406),
                    format!("406 unsupported Content-Type `{content_type}` blocked"),
                    0,
                );
                let body = b"{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Failure\",\"reason\":\"NotAcceptable\",\"message\":\"unsupported upstream Content-Type blocked by Clustivo Read-Only Proxy; only redacted application/json (and text/plain on /log or health probes) is permitted\",\"code\":406}";
                drop(
                    write_http_response(
                        &mut stream,
                        406,
                        "Not Acceptable",
                        "application/json",
                        body,
                        is_head,
                    )
                    .await,
                );
            } else {
                let (redacted_body, redacted_count) =
                    redact_ro_proxy_response_with_count(&content_type, &body);
                push_ro_proxy_audit(
                    &audit_log,
                    audit_sink.as_deref(),
                    method,
                    target,
                    true,
                    Some(status),
                    status.to_string(),
                    redacted_count,
                );
                drop(
                    write_http_response(
                        &mut stream,
                        status,
                        status_reason(status),
                        &content_type,
                        &redacted_body,
                        is_head,
                    )
                    .await,
                );
            }
        }
        Ok(Err(err)) => {
            let safe_msg = crate::safety::SafetyGuard::redact_text_secrets(&err.message);
            push_ro_proxy_audit(
                &audit_log,
                audit_sink.as_deref(),
                method,
                target,
                true,
                Some(502),
                format!("502 {safe_msg}"),
                0,
            );
            let body = serde_json::json!({
                "kind": "Status",
                "apiVersion": "v1",
                "status": "Failure",
                "reason": "BadGateway",
                "message": safe_msg,
                "code": 502
            })
            .to_string();
            drop(
                write_http_response(
                    &mut stream,
                    502,
                    "Bad Gateway",
                    "application/json",
                    body.as_bytes(),
                    false,
                )
                .await,
            );
        }
        Err(_) => {
            let body = b"{\"kind\":\"Status\",\"status\":\"Failure\",\"message\":\"upstream K8s request timed out\",\"code\":408}";
            drop(
                write_http_response(
                    &mut stream,
                    408,
                    "Request Timeout",
                    "application/json",
                    body,
                    false,
                )
                .await,
            );
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;
    use clustivo_types::{AppError, ClusterId};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::{
        K8sReadOnlyProxyConfig, K8sReadOnlyProxyHandle, K8sReadOnlyUpstream,
        validate_ro_proxy_request,
    };

    /// Mock upstream connecting to a real loopback HTTP K8s stub server on `127.0.0.1:port`.
    struct LoopbackStubUpstream {
        addr: std::net::SocketAddr,
        forwarded_hits: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl K8sReadOnlyUpstream for LoopbackStubUpstream {
        async fn forward_readonly(
            &self,
            method: &str,
            path_and_query: &str,
            _accept: Option<&str>,
            _max_response_bytes: usize,
        ) -> Result<(u16, String, Vec<u8>), AppError> {
            self.forwarded_hits.fetch_add(1, Ordering::SeqCst);
            let mut s = TcpStream::connect(self.addr)
                .await
                .map_err(|e| AppError::internal(e.to_string()))?;
            let req = format!(
                "{method} {path_and_query} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
            );
            s.write_all(req.as_bytes())
                .await
                .map_err(|e| AppError::internal(e.to_string()))?;
            let mut resp = Vec::new();
            s.read_to_end(&mut resp)
                .await
                .map_err(|e| AppError::internal(e.to_string()))?;
            let text = String::from_utf8_lossy(&resp);
            let body = text
                .split_once("\r\n\r\n")
                .map(|(_, b)| b.as_bytes().to_vec())
                .unwrap_or_default();
            Ok((200, "application/json".to_owned(), body))
        }
    }

    async fn send_raw_http(port: u16, req: &str) -> String {
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        String::from_utf8_lossy(&out).into_owned()
    }

    #[test]
    fn validate_ro_proxy_policy_enforces_strict_allow_and_deny_lists() {
        // Safe reads allowed
        assert!(validate_ro_proxy_request("GET", "/version", &[]).is_ok());
        assert!(validate_ro_proxy_request("HEAD", "/api/v1/namespaces/default/pods", &[]).is_ok());
        assert!(validate_ro_proxy_request("OPTIONS", "/apis", &[]).is_ok());
        assert!(
            validate_ro_proxy_request(
                "GET",
                "/api/v1/namespaces/default/pods/api-0/log?tailLines=50",
                &[]
            )
            .is_ok()
        );

        // Mutating verbs rejected
        for verb in ["POST", "PUT", "PATCH", "DELETE", "CONNECT", "TRACE"] {
            assert!(
                validate_ro_proxy_request(verb, "/api/v1/namespaces/default/pods", &[]).is_err(),
                "{verb} must be rejected"
            );
        }

        // Sensitive paths rejected even on GET
        for blocked in [
            "/api/v1/secrets",
            "/api/v1/namespaces/default/secrets",
            "/api/v1/namespaces/default/secrets/db-pass",
            "/api/v1/namespaces/default/%73ecrets/db-pass",
            "/api/v1/namespaces/default/pods/p1/exec",
            "/api/v1/namespaces/default/pods/p1/attach",
            "/api/v1/namespaces/default/pods/p1/portforward",
            "/api/v1/namespaces/default/services/svc/proxy",
            "/api/v1/namespaces/default/pods/p1/eviction",
            "/api/v1/namespaces/default/serviceaccounts/sa/token",
            "/apis/authentication.k8s.io/v1/tokenreviews",
            "/apis/certificates.k8s.io/v1/certificatesigningrequests",
            "/api/v1/namespaces/default/../kube-system/pods",
        ] {
            assert!(
                validate_ro_proxy_request("GET", blocked, &[]).is_err(),
                "GET {blocked} must be blocked"
            );
        }

        // Namespace allowlist enforcement
        let allowed = vec!["payments".to_owned()];
        assert!(
            validate_ro_proxy_request("GET", "/api/v1/namespaces/payments/pods", &allowed).is_ok()
        );
        assert!(
            validate_ro_proxy_request("GET", "/api/v1/namespaces/kube-system/pods", &allowed)
                .is_err()
        );
    }

    #[tokio::test]
    async fn ro_proxy_forwards_get_and_blocks_mutations_secrets_exec_and_bad_auth() {
        // Start mock loopback K8s API server
        let stub_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stub_addr = stub_listener.local_addr().unwrap();
        let stub_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = stub_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0_u8; 2048];
                    drop(sock.read(&mut buf).await);
                    let body = r#"{"kind":"PodList","items":[{"metadata":{"name":"web-0"}}]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    drop(sock.write_all(resp.as_bytes()).await);
                });
            }
        });

        let hits = Arc::new(AtomicUsize::new(0));
        let upstream = Arc::new(LoopbackStubUpstream {
            addr: stub_addr,
            forwarded_hits: Arc::clone(&hits),
        });
        let proxy = K8sReadOnlyProxyHandle::start(
            K8sReadOnlyProxyConfig {
                cluster_id: ClusterId::from("prod-eks"),
                default_namespace: Some("payments".to_owned()),
                allowed_namespaces: vec!["payments".to_owned()],
                io_timeout: None,
                audit_sink: None,
            },
            upstream,
        )
        .await
        .unwrap();

        let port = proxy.port();
        let tok = proxy.bearer_token().to_owned();

        // 1. Ephemeral kubeconfig points strictly to loopback proxy & has zero real cloud creds
        let kc_yaml = std::fs::read_to_string(proxy.kubeconfig_guard().path()).unwrap();
        assert!(kc_yaml.contains(&format!("http://127.0.0.1:{port}")));
        assert!(kc_yaml.contains(&tok));
        assert!(!kc_yaml.contains("exec:"));
        assert!(!kc_yaml.contains("client-key-data"));

        // 2. Valid GET forwards upstream and returns 200 OK
        let ok_resp = send_raw_http(
            port,
            &format!(
                "GET /api/v1/namespaces/payments/pods HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {tok}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(ok_resp.starts_with("HTTP/1.1 200 OK"), "{ok_resp}");
        assert!(ok_resp.contains("web-0"), "{ok_resp}");
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // 3. Missing / wrong bearer token returns 401 Unauthorized
        let unauth = send_raw_http(
            port,
            &format!(
                "GET /api/v1/namespaces/payments/pods HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer wrong-token\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(unauth.starts_with("HTTP/1.1 401 Unauthorized"), "{unauth}");

        // 4. POST / DELETE / PUT / PATCH return 403 Forbidden and NEVER hit upstream
        for method in ["POST", "DELETE", "PUT", "PATCH"] {
            let resp = send_raw_http(
                port,
                &format!(
                    "{method} /api/v1/namespaces/payments/pods HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {tok}\r\nConnection: close\r\n\r\n"
                ),
            )
            .await;
            assert!(
                resp.starts_with("HTTP/1.1 403 Forbidden"),
                "{method} expected 403, got: {resp}"
            );
        }

        // 5. /secrets, /exec, /attach, /portforward, /proxy, /eviction return 403 Forbidden
        for path in [
            "/api/v1/namespaces/payments/secrets",
            "/api/v1/namespaces/payments/secrets/db-pass",
            "/api/v1/namespaces/payments/pods/web-0/exec",
            "/api/v1/namespaces/payments/pods/web-0/attach",
            "/api/v1/namespaces/payments/pods/web-0/portforward",
            "/api/v1/namespaces/payments/services/web/proxy",
            "/api/v1/namespaces/payments/pods/web-0/eviction",
        ] {
            let resp = send_raw_http(
                port,
                &format!(
                    "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {tok}\r\nConnection: close\r\n\r\n"
                ),
            )
            .await;
            assert!(
                resp.starts_with("HTTP/1.1 403 Forbidden"),
                "GET {path} expected 403, got: {resp}"
            );
        }

        // Upstream hit count must STILL be 1 (zero blocked requests reached upstream)!
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert!(proxy.blocked_count() >= 11);

        let audit = proxy.recent_requests();
        assert!(!audit.is_empty());
        assert!(audit.len() <= super::MAX_RO_PROXY_AUDIT_ENTRIES);
        assert!(
            audit
                .iter()
                .any(|e| e.allowed && e.method == "GET" && e.status_or_reason == "200"),
            "expected allowed GET 200 in audit ring: {audit:?}"
        );
        assert!(
            audit.iter().any(|e| !e.allowed
                && e.method == "DELETE"
                && e.status_or_reason.starts_with("403")),
            "expected blocked DELETE 403 in audit ring: {audit:?}"
        );
        assert!(
            audit
                .iter()
                .any(|e| !e.allowed && e.path.contains("/secrets")),
            "expected blocked /secrets entry in audit ring: {audit:?}"
        );

        proxy.stop_async().await;
        stub_task.abort();
    }

    #[test]
    fn push_ro_proxy_audit_strips_query_and_enforces_cap() {
        let ring = super::StdMutex::new(super::VecDeque::new());
        for i in 0..(super::MAX_RO_PROXY_AUDIT_ENTRIES + 10) {
            super::push_ro_proxy_audit(
                &ring,
                None,
                "GET",
                &format!("/api/v1/pods/{i}?token=secret-value"),
                true,
                Some(200),
                "200".to_owned(),
                0,
            );
        }
        let guard = ring.lock().unwrap();
        assert_eq!(guard.len(), super::MAX_RO_PROXY_AUDIT_ENTRIES);
        assert_eq!(guard.front().unwrap().path, "/api/v1/pods/10");
        assert!(guard.iter().all(|e| !e.path.contains("secret-value")));
    }

    #[test]
    fn allowed_namespaces_denies_cluster_wide_lists_but_allows_discovery_and_scoped_ns() {
        let allowed = vec!["payments".to_owned()];
        for denied in [
            "/api/v1/pods",
            "/api/v1/events",
            "/api/v1/namespaces",
            "/api/v1/nodes",
            "/apis/apps/v1/deployments",
            "/apis/rbac.authorization.k8s.io/v1/clusterroles",
            "/api/v1/namespaces/kube-system/pods",
        ] {
            assert!(
                validate_ro_proxy_request("GET", denied, &allowed).is_err(),
                "expected `{denied}` to be denied under allowed_namespaces={allowed:?}"
            );
        }
        for permitted in [
            "/version",
            "/api",
            "/api/v1",
            "/apis",
            "/apis/apps/v1",
            "/openapi/v2",
            "/api/v1/namespaces/payments/pods",
            "/apis/apps/v1/namespaces/payments/deployments",
        ] {
            assert!(
                validate_ro_proxy_request("GET", permitted, &allowed).is_ok(),
                "expected `{permitted}` to be allowed under allowed_namespaces={allowed:?}"
            );
        }
    }
}

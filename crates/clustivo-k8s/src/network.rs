//! Named HTTP/HTTPS/SOCKS5 proxy, managed SSH bastion tunnel lifecycle, client-side QPS/burst
//! rate limiting, and per-cluster TLS CA override helpers for `kube::Config`.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clustivo_platform::{command_no_window, read_bounded_local_file};
use clustivo_types::{AppError, ErrorKind, NetworkProfile, NetworkTransport};
use http::Uri;
use kube::config::AuthInfo;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::codec::base64_decode;
use crate::error::{detect_encrypted_client_key, encrypted_client_key_error, parse_pem_ca_bundle};

const MAX_LOCAL_TLS_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_RATE_LIMIT_WAIT_SECS: f64 = 30.0;
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedNetworkEndpoint {
    /// Proxy URI to configure on `kube::Config::proxy_url` (`None` for Direct or `NO_PROXY` bypass).
    pub proxy_uri: Option<Uri>,
    /// Optional SSH bastion command arguments if an on-demand local SOCKS tunnel should be spawned.
    pub ssh_tunnel_spec: Option<SshTunnelSpec>,
    /// Whether `NO_PROXY` bypassed the profile's transport for this target cluster host.
    pub bypassed_by_no_proxy: bool,
}

impl std::fmt::Debug for ResolvedNetworkEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redacted_proxy = self.proxy_uri.as_ref().map(redact_uri_credentials);
        f.debug_struct("ResolvedNetworkEndpoint")
            .field("proxy_uri", &redacted_proxy)
            .field("ssh_tunnel_spec", &self.ssh_tunnel_spec)
            .field("bypassed_by_no_proxy", &self.bypassed_by_no_proxy)
            .finish()
    }
}

fn redact_uri_credentials(uri: &Uri) -> String {
    let raw = uri.to_string();
    if let Ok(parsed) = Url::parse(&raw) {
        if !parsed.username().is_empty() || parsed.password().is_some() {
            let host = parsed.host_str().unwrap_or_default();
            let port = parsed.port().map_or_else(String::new, |p| format!(":{p}"));
            let query = parsed.query().map_or_else(String::new, |q| format!("?{q}"));
            return format!(
                "{}://[REDACTED]@{host}{port}{}{query}",
                parsed.scheme(),
                parsed.path()
            );
        }
        return raw;
    }
    if raw.contains('@') {
        "[REDACTED]".to_owned()
    } else {
        raw
    }
}

/// Optional per-cluster TLS CA / verification override applied on top of kubeconfig TLS settings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TlsOverrideOptions {
    /// Inline PEM-encoded X.509 CA bundle bytes.
    pub custom_ca_pem: Option<Vec<u8>>,
    /// Per-cluster custom CA bundle file path override (`F-01.8`). Takes precedence over
    /// `custom_ca_path` when both are set.
    pub ca_bundle_path: Option<PathBuf>,
    /// Legacy alias for a PEM-encoded X.509 CA bundle file on disk.
    pub custom_ca_path: Option<PathBuf>,
    /// Explicit override for `accept_invalid_certs` (`None` keeps kubeconfig setting).
    pub insecure_skip_tls_verify: Option<bool>,
    /// When `true`, appends custom CA certs to existing kubeconfig roots instead of replacing them.
    pub merge_with_existing_roots: bool,
    /// Optional explicit TLS SNI server name override (`F-21.8`, honoring kubeconfig
    /// `cluster.tls-server-name` or per-cluster `tls_server_name_override`).
    pub tls_server_name: Option<String>,
}

impl TlsOverrideOptions {
    /// Constructs a [`TlsOverrideOptions`] overriding TLS roots from a custom CA bundle file path.
    #[must_use]
    pub fn from_ca_bundle_path(path: impl Into<PathBuf>) -> Self {
        Self {
            ca_bundle_path: Some(path.into()),
            ..Self::default()
        }
    }

    /// Returns the effective custom CA bundle file path (`ca_bundle_path` preferred over
    /// `custom_ca_path`), ignoring empty/whitespace-only paths.
    #[must_use]
    pub fn effective_ca_path(&self) -> Option<&Path> {
        self.ca_bundle_path
            .as_deref()
            .or(self.custom_ca_path.as_deref())
            .filter(|p| !p.as_os_str().is_empty() && !p.to_string_lossy().trim().is_empty())
    }

    /// Returns the trimmed explicit TLS SNI server name override, if non-empty.
    #[must_use]
    pub fn effective_tls_server_name(&self) -> Option<&str> {
        self.tls_server_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }
}

/// Validates that any kubeconfig client private key (`client-key-data` or `client-key` file) is
/// not passphrase-encrypted, returning actionable guidance instead of a generic TLS parse failure.
pub fn validate_client_key_not_encrypted(auth: &AuthInfo) -> Result<(), AppError> {
    validate_client_key_not_encrypted_with_base_dir(auth, None)
}

/// Validates that any kubeconfig client private key (`client-key-data` or `client-key` file,
/// resolving relative paths against `base_dir` when provided) is not PEM/PKCS#8 passphrase-encrypted.
pub fn validate_client_key_not_encrypted_with_base_dir(
    auth: &AuthInfo,
    base_dir: Option<&Path>,
) -> Result<(), AppError> {
    if auth.client_key_data.is_some()
        && let Ok(val) = serde_json::to_value(auth)
        && let Some(b64_key) = val
            .get("client-key-data")
            .and_then(serde_json::Value::as_str)
    {
        if detect_encrypted_client_key(b64_key.as_bytes()) {
            return Err(encrypted_client_key_error("client-key-data"));
        }
        if let Ok(raw) = base64_decode(b64_key)
            && detect_encrypted_client_key(&raw)
        {
            return Err(encrypted_client_key_error("client-key-data"));
        }
    }

    if let Some(ref key_path) = auth.client_key {
        let trimmed = key_path.trim();
        if !trimmed.is_empty() {
            let candidate = Path::new(trimmed);
            let resolved = if candidate.is_relative() {
                base_dir.map_or_else(|| candidate.to_path_buf(), |dir| dir.join(candidate))
            } else {
                candidate.to_path_buf()
            };
            if let Ok(bytes) = read_bounded_local_file(&resolved, MAX_LOCAL_TLS_FILE_BYTES)
                && detect_encrypted_client_key(&bytes)
            {
                return Err(encrypted_client_key_error(&format!(
                    "client-key `{}`",
                    resolved.display()
                )));
            }
        }
    }

    Ok(())
}

/// Applies per-cluster custom CA PEM / TLS overrides onto a mutable [`kube::Config`].
/// When no custom CA is supplied and kubeconfig specifies no CA, `kube` automatically delegates
/// server certificate verification to `rustls-platform-verifier` (OS trust roots).
pub fn apply_tls_override_to_kube_config(
    kube_config: &mut kube::Config,
    tls: &TlsOverrideOptions,
) -> Result<(), AppError> {
    validate_client_key_not_encrypted(&kube_config.auth_info)?;

    let pem_bytes = if let Some(ref pem) = tls.custom_ca_pem {
        Some(pem.clone())
    } else if let Some(path) = tls.effective_ca_path() {
        let bytes = read_bounded_local_file(path, MAX_LOCAL_TLS_FILE_BYTES).map_err(|err| {
            AppError::new(
                ErrorKind::Kubeconfig,
                format!(
                    "failed to read custom CA bundle `{}`: {}",
                    path.display(),
                    err.message
                ),
            )
        })?;
        Some(bytes)
    } else {
        None
    };

    if let Some(pem) = pem_bytes {
        let parsed = parse_pem_ca_bundle(&pem)?;
        let mut der_certs: Vec<Vec<u8>> = parsed.into_iter().map(|c| c.to_vec()).collect();
        if tls.merge_with_existing_roots
            && let Some(existing) = kube_config.root_cert.as_mut()
        {
            existing.append(&mut der_certs);
        } else {
            kube_config.root_cert = Some(der_certs);
        }
    }

    if let Some(insecure) = tls.insecure_skip_tls_verify {
        kube_config.accept_invalid_certs = insecure;
    }
    if let Some(sni) = tls.effective_tls_server_name() {
        kube_config.tls_server_name = Some(sni.to_owned());
    }
    Ok(())
}

#[derive(Debug)]
struct TokenBucketState {
    qps: f64,
    burst: f64,
    tokens: f64,
    last_refill: Instant,
}

/// Async client-side token-bucket rate limiter enforcing `AppConfig.api_qps` and `api_burst`
/// across Kubernetes API calls without busy-spinning or blocking threads.
#[derive(Debug)]
pub struct ApiRateLimiter {
    state: Mutex<TokenBucketState>,
    acquired_count: AtomicU64,
    throttled_count: AtomicU64,
}

impl ApiRateLimiter {
    /// Creates a new token-bucket limiter. Non-positive `qps` or `burst == 0` disables throttling.
    #[must_use]
    pub fn new(qps: f32, burst: u32) -> Self {
        let clean_qps = if qps.is_finite() && qps > 0.0 {
            f64::from(qps)
        } else {
            0.0
        };
        let clean_burst = f64::from(burst.max(1));
        Self {
            state: Mutex::new(TokenBucketState {
                qps: clean_qps,
                burst: clean_burst,
                tokens: clean_burst,
                last_refill: Instant::now(),
            }),
            acquired_count: AtomicU64::new(0),
            throttled_count: AtomicU64::new(0),
        }
    }

    /// Updates the live QPS and burst capacity cleanly (e.g. when `AppConfig` changes).
    pub fn update(&self, qps: f32, burst: u32) {
        if let Ok(mut guard) = self.state.lock() {
            let now = Instant::now();
            refill_bucket(&mut guard, now);
            guard.qps = if qps.is_finite() && qps > 0.0 {
                f64::from(qps)
            } else {
                0.0
            };
            guard.burst = f64::from(burst.max(1));
            if guard.tokens > guard.burst {
                guard.tokens = guard.burst;
            }
        }
    }

    /// Attempts to acquire one request token immediately without sleeping.
    #[must_use]
    pub fn try_acquire(&self) -> bool {
        let Ok(mut guard) = self.state.lock() else {
            return true;
        };
        if guard.qps <= 0.0 {
            self.acquired_count.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        refill_bucket(&mut guard, Instant::now());
        if guard.tokens >= 1.0 {
            guard.tokens -= 1.0;
            self.acquired_count.fetch_add(1, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    /// Asynchronously waits until one token is available and consumes it.
    ///
    /// Caps negative token debt consistently with [`MAX_RATE_LIMIT_WAIT_SECS`] and refunds the
    /// reserved token if the future is cancelled while waiting.
    pub async fn acquire(&self) {
        let (wait_duration, reserved) = {
            let Ok(mut guard) = self.state.lock() else {
                return;
            };
            if guard.qps <= 0.0 {
                self.acquired_count.fetch_add(1, Ordering::Relaxed);
                return;
            }
            refill_bucket(&mut guard, Instant::now());
            if guard.tokens >= 1.0 {
                guard.tokens -= 1.0;
                self.acquired_count.fetch_add(1, Ordering::Relaxed);
                (Duration::ZERO, 0.0)
            } else {
                // Reserve token debt smoothly while capping debt at MAX_RATE_LIMIT_WAIT_SECS worth
                // of tokens so debt stays consistent with the sleep ceiling.
                let min_tokens = -(guard.qps * MAX_RATE_LIMIT_WAIT_SECS);
                let prev_tokens = guard.tokens;
                let next_tokens = (prev_tokens - 1.0).max(min_tokens);
                let reserved = (prev_tokens - next_tokens).max(0.0);
                guard.tokens = next_tokens;
                let deficit = -guard.tokens;
                let secs = (deficit / guard.qps).clamp(0.001, MAX_RATE_LIMIT_WAIT_SECS);
                self.throttled_count.fetch_add(1, Ordering::Relaxed);
                (Duration::from_secs_f64(secs), reserved)
            }
        };

        if !wait_duration.is_zero() {
            struct TokenRefundGuard<'a> {
                limiter: &'a ApiRateLimiter,
                amount: f64,
                armed: bool,
            }
            impl Drop for TokenRefundGuard<'_> {
                fn drop(&mut self) {
                    if self.armed
                        && self.amount > 0.0
                        && let Ok(mut guard) = self.limiter.state.lock()
                    {
                        refill_bucket(&mut guard, Instant::now());
                        guard.tokens = (guard.tokens + self.amount).min(guard.burst);
                    }
                }
            }

            let mut refund = TokenRefundGuard {
                limiter: self,
                amount: reserved,
                armed: true,
            };
            tokio::time::sleep(wait_duration).await;
            refund.armed = false;
            self.acquired_count.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[must_use]
    pub fn qps(&self) -> f32 {
        self.state.lock().map(|g| g.qps as f32).unwrap_or(0.0)
    }

    #[must_use]
    pub fn burst(&self) -> u32 {
        self.state.lock().map(|g| g.burst as u32).unwrap_or(0)
    }

    #[must_use]
    pub fn total_acquired(&self) -> u64 {
        self.acquired_count.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn total_throttled(&self) -> u64 {
        self.throttled_count.load(Ordering::Relaxed)
    }
}

impl Default for ApiRateLimiter {
    fn default() -> Self {
        Self::new(50.0, 100)
    }
}

fn refill_bucket(bucket: &mut TokenBucketState, now: Instant) {
    let elapsed = now.saturating_duration_since(bucket.last_refill);
    if elapsed.is_zero() {
        return;
    }
    bucket.last_refill = now;
    if bucket.qps > 0.0 {
        bucket.tokens = (bucket.tokens + elapsed.as_secs_f64() * bucket.qps).min(bucket.burst);
    }
}

/// Specification for launching a local dynamic SOCKS5 SSH bastion tunnel (`ssh -N -D`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshTunnelSpec {
    pub host_alias: String,
    pub ssh_config_path: Option<String>,
    pub dynamic_socks_port: u16,
}

impl SshTunnelSpec {
    /// Validates that `host_alias`, optional `ssh_config_path`, and `dynamic_socks_port` are safe
    /// to pass to OpenSSH (rejecting empty/whitespace/control/leading-`-` host aliases).
    pub fn validate(&self) -> Result<(), AppError> {
        if self.host_alias.is_empty()
            || self.host_alias.starts_with('-')
            || self
                .host_alias
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(AppError::validation(format!(
                "invalid SSH bastion host_alias `{}`: must be non-empty, must not start with `-`, and must not contain whitespace or control characters",
                self.host_alias
            )));
        }
        if self.dynamic_socks_port == 0 {
            return Err(AppError::config(
                "SSH bastion profile requires a non-zero dynamic_socks_port",
            ));
        }
        if let Some(cfg) = &self.ssh_config_path {
            let trimmed = cfg.trim();
            if !trimmed.is_empty()
                && (trimmed.starts_with('-') || cfg.chars().any(char::is_control))
            {
                return Err(AppError::validation(
                    "invalid SSH config path: must not start with `-` or contain control characters",
                ));
            }
        }
        Ok(())
    }

    /// Local SOCKS5h endpoint URI routed through the SSH tunnel.
    pub fn socks_uri(&self) -> Result<Uri, AppError> {
        let raw = format!("socks5h://127.0.0.1:{}", self.dynamic_socks_port);
        raw.parse::<Uri>()
            .map_err(|err| AppError::config(format!("invalid SSH SOCKS URI `{raw}`: {err}")))
    }

    /// Builds the `ssh` command arguments (`-N -D 127.0.0.1:<port> -o ExitOnForwardFailure=yes ... -- <host>`).
    #[must_use]
    pub fn ssh_args(&self) -> Vec<String> {
        let mut args = vec![
            "-N".to_owned(),
            "-D".to_owned(),
            format!("127.0.0.1:{}", self.dynamic_socks_port),
            "-o".to_owned(),
            "ExitOnForwardFailure=yes".to_owned(),
            "-o".to_owned(),
            "ServerAliveInterval=30".to_owned(),
            "-o".to_owned(),
            "ServerAliveCountMax=3".to_owned(),
        ];
        if let Some(cfg) = &self.ssh_config_path
            && !cfg.trim().is_empty()
        {
            args.push("-F".to_owned());
            args.push(cfg.clone());
        }
        args.push("--".to_owned());
        args.push(self.host_alias.clone());
        args
    }

    /// Validates this specification and returns the hardened `ssh` argument vector.
    pub fn checked_ssh_args(&self) -> Result<Vec<String>, AppError> {
        self.validate()?;
        Ok(self.ssh_args())
    }

    /// Spawns the managed OpenSSH dynamic tunnel child process with `CREATE_NO_WINDOW` on Windows.
    pub fn spawn(&self) -> Result<SshTunnelHandle, AppError> {
        self.spawn_with_path(None)
    }

    /// Resolves the macOS login-shell `PATH` (for Homebrew `ProxyCommand` helpers such as `coder`,
    /// `cloudflared`, or `aws ssm`) and spawns the managed OpenSSH dynamic tunnel (`XPLAT-07`).
    pub async fn spawn_with_login_path(&self) -> Result<SshTunnelHandle, AppError> {
        let login_path = clustivo_platform::resolve_login_shell_path().await;
        self.spawn_with_path(login_path.as_deref())
    }

    /// Spawns the managed OpenSSH dynamic tunnel child process, optionally overriding `PATH`.
    pub fn spawn_with_path(
        &self,
        path_override: Option<&str>,
    ) -> Result<SshTunnelHandle, AppError> {
        let args = self.checked_ssh_args()?;
        let mut cmd = command_no_window("ssh");
        if let Some(path_val) = path_override.filter(|p| !p.is_empty()) {
            cmd.env("PATH", path_val);
        }
        cmd.args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let child = cmd.spawn().map_err(|err| {
            AppError::new(
                ErrorKind::Network,
                format!("failed to spawn SSH tunnel to `{}`: {err}", self.host_alias),
            )
        })?;
        Ok(SshTunnelHandle::from_process(self.clone(), child))
    }
}

/// Optional hook allowing callers (e.g. `clustivo-core` or tests) to supply or override how an
/// SSH bastion tunnel endpoint is prepared and spawned before connecting a `kube::Client`.
pub trait SshTunnelEndpointHook: Send + Sync {
    /// Returns the SOCKS5/HTTP proxy URI to use for `spec` (default: `socks5h://127.0.0.1:<port>`).
    fn resolve_endpoint(&self, spec: &SshTunnelSpec) -> Result<Uri, AppError> {
        spec.socks_uri()
    }

    /// Prepares and spawns the SSH tunnel, returning `(proxy_uri, managed_handle)`.
    /// Default implementation resolves the endpoint URI and spawns `ssh -N -D`.
    fn open_tunnel(
        &self,
        spec: &SshTunnelSpec,
    ) -> Result<(Uri, Option<SshTunnelHandle>), AppError> {
        let uri = self.resolve_endpoint(spec)?;
        let handle = spec.spawn()?;
        Ok((uri, Some(handle)))
    }
}

/// Default SSH tunnel hook returning `socks5h://127.0.0.1:<dynamic_socks_port>` and spawning `ssh`.
#[derive(Clone, Debug, Default)]
pub struct DefaultSshTunnelHook;

impl SshTunnelEndpointHook for DefaultSshTunnelHook {}

/// Maximum retained tail of OpenSSH `stderr` output kept in memory for diagnostics (8 KiB).
pub const SSH_TUNNEL_STDERR_RING_BYTES: usize = 8 * 1024;
/// Default bounded wait for OpenSSH dynamic SOCKS5 port readiness before running API discovery.
pub const DEFAULT_SSH_TUNNEL_READY_TIMEOUT: Duration = Duration::from_secs(10);

/// Running child handle for a managed OpenSSH dynamic tunnel (`kill_on_drop(true)`).
/// Dropping this handle synchronously terminates the tunnel subprocess, cancels its stderr
/// draining task, and triggers any stop hook.
pub struct SshTunnelHandle {
    spec: SshTunnelSpec,
    child: Mutex<Option<tokio::process::Child>>,
    active: AtomicBool,
    on_stop: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    stderr_buf: Arc<Mutex<VecDeque<u8>>>,
    stderr_cancel: CancellationToken,
    stderr_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl std::fmt::Debug for SshTunnelHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshTunnelHandle")
            .field("spec", &self.spec)
            .field("active", &self.active.load(Ordering::SeqCst))
            .finish()
    }
}

impl Drop for SshTunnelHandle {
    fn drop(&mut self) {
        self.stop_sync();
    }
}

impl SshTunnelHandle {
    /// Wraps an already-spawned child process in a managed [`SshTunnelHandle`], taking
    /// `child.stderr` and draining it continuously into a bounded ~8 KiB ring buffer so OpenSSH
    /// can never block on a full OS stderr pipe.
    #[must_use]
    pub fn from_process(spec: SshTunnelSpec, mut child: tokio::process::Child) -> Self {
        let stderr_pipe = child.stderr.take();
        let stderr_buf = Arc::new(Mutex::new(VecDeque::with_capacity(
            SSH_TUNNEL_STDERR_RING_BYTES,
        )));
        let stderr_cancel = CancellationToken::new();

        let stderr_task = if let Some(mut pipe) = stderr_pipe
            && tokio::runtime::Handle::try_current().is_ok()
        {
            let buf_ref = Arc::clone(&stderr_buf);
            let tok = stderr_cancel.clone();
            Some(tokio::spawn(async move {
                let mut chunk = [0u8; 2048];
                loop {
                    let read_res = tokio::select! {
                        biased;
                        () = tok.cancelled() => break,
                        res = pipe.read(&mut chunk) => res,
                    };
                    match read_res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if let Ok(mut ring) = buf_ref.lock() {
                                let bytes = &chunk[..n];
                                if bytes.len() >= SSH_TUNNEL_STDERR_RING_BYTES {
                                    ring.clear();
                                    ring.extend(
                                        &bytes[bytes.len() - SSH_TUNNEL_STDERR_RING_BYTES..],
                                    );
                                } else {
                                    let overflow = (ring.len() + bytes.len())
                                        .saturating_sub(SSH_TUNNEL_STDERR_RING_BYTES);
                                    if overflow > 0 {
                                        ring.drain(..overflow);
                                    }
                                    ring.extend(bytes);
                                }
                            }
                        }
                    }
                }
            }))
        } else {
            None
        };

        Self {
            spec,
            child: Mutex::new(Some(child)),
            active: AtomicBool::new(true),
            on_stop: Mutex::new(None),
            stderr_buf,
            stderr_cancel,
            stderr_task: Mutex::new(stderr_task),
        }
    }

    /// Creates a virtual handle (used in deterministic tests or custom tunnel managers) that
    /// invokes `on_stop` cleanly when stopped or dropped.
    #[must_use]
    pub fn from_virtual<F>(spec: SshTunnelSpec, on_stop: F) -> Self
    where
        F: FnOnce() + Send + 'static,
    {
        Self {
            spec,
            child: Mutex::new(None),
            active: AtomicBool::new(true),
            on_stop: Mutex::new(Some(Box::new(on_stop))),
            stderr_buf: Arc::new(Mutex::new(VecDeque::new())),
            stderr_cancel: CancellationToken::new(),
            stderr_task: Mutex::new(None),
        }
    }

    #[must_use]
    pub fn spec(&self) -> &SshTunnelSpec {
        &self.spec
    }

    #[must_use]
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::SeqCst)
    }

    /// Returns the bounded tail (~8 KiB) of captured tunnel `stderr` diagnostics.
    #[must_use]
    pub fn recent_stderr(&self) -> String {
        self.stderr_buf
            .lock()
            .ok()
            .map(|ring| {
                let bytes: Vec<u8> = ring.iter().copied().collect();
                String::from_utf8_lossy(&bytes).trim().to_owned()
            })
            .unwrap_or_default()
    }

    /// Waits asynchronously until `127.0.0.1:<dynamic_socks_port>` accepts TCP connections,
    /// racing against early child process exit (`try_wait`), `timeout`, and `cancel`.
    /// Virtual handles (with no child process) return `Ok(())` immediately.
    pub async fn wait_until_ready(
        &self,
        timeout: Duration,
        cancel: CancellationToken,
    ) -> Result<(), AppError> {
        let has_child = self.child.lock().ok().is_some_and(|g| g.is_some());
        if !has_child {
            return Ok(());
        }

        let port = self.spec.dynamic_socks_port;
        let deadline = Instant::now() + timeout;

        loop {
            if cancel.is_cancelled() {
                return Err(AppError::cancelled());
            }

            // Check whether the tunnel process exited prematurely before opening the SOCKS port.
            let early_exit = self
                .child
                .lock()
                .ok()
                .and_then(|mut g| g.as_mut().and_then(|c| c.try_wait().transpose()));
            if let Some(wait_res) = early_exit {
                self.active.store(false, Ordering::SeqCst);
                let stderr_tail = self.recent_stderr();
                let detail = if stderr_tail.is_empty() {
                    String::new()
                } else {
                    format!(": {stderr_tail}")
                };
                return match wait_res {
                    Ok(status) => Err(AppError::new(
                        ErrorKind::Network,
                        format!(
                            "SSH tunnel to `{}` exited prematurely ({status}) before opening 127.0.0.1:{port}{detail}",
                            self.spec.host_alias
                        ),
                    )),
                    Err(err) => Err(AppError::new(
                        ErrorKind::Network,
                        format!(
                            "failed checking SSH tunnel process for `{}`: {err}{detail}",
                            self.spec.host_alias
                        ),
                    )),
                };
            }

            let now = Instant::now();
            if now >= deadline {
                let stderr_tail = self.recent_stderr();
                let detail = if stderr_tail.is_empty() {
                    String::new()
                } else {
                    format!(": {stderr_tail}")
                };
                return Err(AppError::new(
                    ErrorKind::Network,
                    format!(
                        "SSH tunnel to `{}` did not become ready on 127.0.0.1:{port} within {}ms{detail}",
                        self.spec.host_alias,
                        timeout.as_millis()
                    ),
                ));
            }

            let probe_budget = deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(150));
            let connect_res = tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(AppError::cancelled()),
                res = tokio::time::timeout(probe_budget, TcpStream::connect(("127.0.0.1", port))) => res,
            };
            if let Ok(Ok(_stream)) = connect_res {
                return Ok(());
            }

            let sleep_budget = deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(25));
            if sleep_budget.is_zero() {
                continue;
            }
            tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(AppError::cancelled()),
                () = tokio::time::sleep(sleep_budget) => {}
            }
        }
    }

    /// Synchronously initiates child termination (safe to invoke from `Drop` or non-async teardown).
    pub fn stop_sync(&self) {
        self.active.store(false, Ordering::SeqCst);
        self.stderr_cancel.cancel();
        if let Ok(mut guard) = self.stderr_task.lock()
            && let Some(handle) = guard.take()
        {
            handle.abort();
        }
        if let Ok(mut guard) = self.child.lock()
            && let Some(mut child) = guard.take()
        {
            drop(child.start_kill());
        }
        if let Ok(mut hook) = self.on_stop.lock()
            && let Some(cb) = hook.take()
        {
            cb();
        }
    }

    /// Cleanly terminates the tunnel process and awaits process exit and stderr drainer teardown.
    pub async fn stop(&self) {
        self.active.store(false, Ordering::SeqCst);
        self.stderr_cancel.cancel();
        let child_opt = self.child.lock().ok().and_then(|mut guard| guard.take());
        if let Some(mut child) = child_opt {
            drop(child.kill().await);
            drop(child.wait().await);
        }
        let task_opt = self
            .stderr_task
            .lock()
            .ok()
            .and_then(|mut guard| guard.take());
        if let Some(mut task) = task_opt
            && tokio::time::timeout(Duration::from_millis(100), &mut task)
                .await
                .is_err()
        {
            task.abort();
        }
        let hook_opt = self.on_stop.lock().ok().and_then(|mut guard| guard.take());
        if let Some(cb) = hook_opt {
            cb();
        }
    }
}

/// Evaluates `NO_PROXY` rules against a cluster server URL host (case-insensitive exact host,
/// leading-dot / suffix domain match, wildcard `*`, IPv6 bracket normalization, IPv4/IPv6 CIDR
/// ranges, and optional `:port`).
#[must_use]
pub fn matches_no_proxy(cluster_url: &str, no_proxy_entries: &[String]) -> bool {
    let Ok(parsed) = Url::parse(cluster_url) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let host_lower = host.to_ascii_lowercase();
    let host_clean = strip_ipv6_brackets(&host_lower);
    let host_ip: Option<IpAddr> = host_clean.parse().ok();
    let port = parsed.port_or_known_default();

    for raw in no_proxy_entries {
        let entry = raw.trim().to_ascii_lowercase();
        if entry.is_empty() {
            continue;
        }
        if entry == "*" {
            return true;
        }
        let (pattern_host, pattern_port) = split_no_proxy_host_port(&entry);
        if let Some(expected_port) = pattern_port
            && port != Some(expected_port)
        {
            continue;
        }
        if let Some((net_str, prefix_str)) = pattern_host.split_once('/') {
            if let Some(ip) = host_ip
                && ip_in_cidr(ip, strip_ipv6_brackets(net_str), prefix_str)
            {
                return true;
            }
            continue;
        }
        let pattern_unbracketed = strip_ipv6_brackets(pattern_host);
        if let (Some(h_ip), Ok(p_ip)) = (host_ip, pattern_unbracketed.parse::<IpAddr>()) {
            if h_ip == p_ip {
                return true;
            }
            continue;
        }
        let clean = pattern_unbracketed.trim_start_matches('.');
        if !clean.is_empty() && (host_clean == clean || host_clean.ends_with(&format!(".{clean}")))
        {
            return true;
        }
    }
    false
}

fn strip_ipv6_brackets(s: &str) -> &str {
    s.strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(s)
}

fn split_no_proxy_host_port(entry: &str) -> (&str, Option<u16>) {
    if let Some(rest) = entry.strip_prefix('[')
        && let Some((inside, after)) = rest.split_once(']')
    {
        if let Some(port_str) = after.strip_prefix(':')
            && let Ok(port) = port_str.parse::<u16>()
        {
            return (inside, Some(port));
        }
        return (inside, None);
    }
    if entry.contains('/') {
        return (entry, None);
    }
    match entry.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') && p.parse::<u16>().is_ok() => (h, p.parse::<u16>().ok()),
        _ => (entry, None),
    }
}

fn ip_in_cidr(host_ip: IpAddr, net_str: &str, prefix_str: &str) -> bool {
    let Ok(net_ip) = net_str.parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix_len) = prefix_str.parse::<u8>() else {
        return false;
    };
    match (host_ip, net_ip) {
        (IpAddr::V4(h), IpAddr::V4(n)) if prefix_len <= 32 => {
            let mask = if prefix_len == 0 {
                0_u32
            } else {
                !0_u32 << (32 - prefix_len)
            };
            (u32::from(h) & mask) == (u32::from(n) & mask)
        }
        (IpAddr::V6(h), IpAddr::V6(n)) if prefix_len <= 128 => {
            let mask = if prefix_len == 0 {
                0_u128
            } else {
                !0_u128 << (128 - prefix_len)
            };
            (u128::from(h) & mask) == (u128::from(n) & mask)
        }
        _ => false,
    }
}

/// Resolves a [`NetworkProfile`] into a proxy URI + optional SSH tunnel spec for `cluster_url`,
/// injecting optional keychain credentials only into the in-memory proxy URI (never logged/saved).
pub fn resolve_network_endpoint(
    cluster_url: &str,
    profile: &NetworkProfile,
    secret_password: Option<&str>,
    ssh_hook: Option<&Arc<dyn SshTunnelEndpointHook>>,
) -> Result<ResolvedNetworkEndpoint, AppError> {
    if matches_no_proxy(cluster_url, &profile.no_proxy) {
        return Ok(ResolvedNetworkEndpoint {
            proxy_uri: None,
            ssh_tunnel_spec: None,
            bypassed_by_no_proxy: true,
        });
    }

    match &profile.transport {
        NetworkTransport::Direct => Ok(ResolvedNetworkEndpoint {
            proxy_uri: None,
            ssh_tunnel_spec: None,
            bypassed_by_no_proxy: false,
        }),
        NetworkTransport::HttpProxy { url, username } => {
            let uri = build_proxy_uri(
                url,
                &["http", "https"],
                username.as_deref(),
                secret_password,
            )?;
            Ok(ResolvedNetworkEndpoint {
                proxy_uri: Some(uri),
                ssh_tunnel_spec: None,
                bypassed_by_no_proxy: false,
            })
        }
        NetworkTransport::Socks5 { url, username } => {
            let uri = build_proxy_uri(
                url,
                &["socks5", "socks5h"],
                username.as_deref(),
                secret_password,
            )?;
            Ok(ResolvedNetworkEndpoint {
                proxy_uri: Some(uri),
                ssh_tunnel_spec: None,
                bypassed_by_no_proxy: false,
            })
        }
        NetworkTransport::SshBastion {
            host_alias,
            ssh_config_path,
            dynamic_socks_port,
        } => {
            if host_alias.trim().is_empty() {
                return Err(AppError::config(
                    "SSH bastion profile requires a non-empty host_alias",
                ));
            }
            if *dynamic_socks_port == 0 {
                return Err(AppError::config(
                    "SSH bastion profile requires a non-zero dynamic_socks_port",
                ));
            }
            let spec = SshTunnelSpec {
                host_alias: host_alias.clone(),
                ssh_config_path: ssh_config_path.clone(),
                dynamic_socks_port: *dynamic_socks_port,
            };
            spec.validate()?;
            let uri = match ssh_hook {
                Some(hook) => hook.resolve_endpoint(&spec)?,
                None => spec.socks_uri()?,
            };
            Ok(ResolvedNetworkEndpoint {
                proxy_uri: Some(uri),
                ssh_tunnel_spec: Some(spec),
                bypassed_by_no_proxy: false,
            })
        }
    }
}

/// Applies a resolved [`NetworkProfile`] onto a mutable [`kube::Config`].
pub fn apply_network_profile_to_kube_config(
    kube_config: &mut kube::Config,
    profile: &NetworkProfile,
    secret_password: Option<&str>,
    ssh_hook: Option<&Arc<dyn SshTunnelEndpointHook>>,
) -> Result<ResolvedNetworkEndpoint, AppError> {
    let cluster_url = kube_config.cluster_url.to_string();
    let resolved = resolve_network_endpoint(&cluster_url, profile, secret_password, ssh_hook)?;
    if let Some(proxy_uri) = &resolved.proxy_uri {
        kube_config.proxy_url = Some(proxy_uri.clone());
    } else if resolved.bypassed_by_no_proxy || matches!(profile.transport, NetworkTransport::Direct)
    {
        kube_config.proxy_url = None;
    }
    Ok(resolved)
}

fn build_proxy_uri(
    raw_url: &str,
    allowed_schemes: &[&str],
    username: Option<&str>,
    password: Option<&str>,
) -> Result<Uri, AppError> {
    let mut parsed = Url::parse(raw_url.trim())
        .map_err(|err| AppError::config(format!("invalid proxy URL `{raw_url}`: {err}")))?;
    if !allowed_schemes.contains(&parsed.scheme()) {
        return Err(AppError::config(format!(
            "unsupported proxy scheme `{}` (expected one of {})",
            parsed.scheme(),
            allowed_schemes.join(", ")
        )));
    }
    if let Some(user) = username
        && !user.is_empty()
    {
        parsed
            .set_username(user)
            .map_err(|()| AppError::config("failed to encode proxy username into URI"))?;
        if let Some(pass) = password {
            parsed
                .set_password(Some(pass))
                .map_err(|()| AppError::config("failed to encode proxy password into URI"))?;
        }
    }
    parsed
        .as_str()
        .parse::<Uri>()
        .map_err(|err| AppError::config(format!("proxy URL is not a valid HTTP URI: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct CustomHook;
    impl SshTunnelEndpointHook for CustomHook {
        fn resolve_endpoint(&self, spec: &SshTunnelSpec) -> Result<Uri, AppError> {
            format!("socks5://127.0.0.1:{}", spec.dynamic_socks_port + 100)
                .parse()
                .map_err(|e| AppError::config(format!("{e}")))
        }
    }

    #[test]
    fn no_proxy_matching_handles_domains_ports_and_wildcards() {
        let rules = vec![
            "localhost".to_owned(),
            ".internal.corp".to_owned(),
            "10.0.0.5:6443".to_owned(),
        ];
        assert!(matches_no_proxy("https://localhost:6443", &rules));
        assert!(matches_no_proxy("https://api.internal.corp:6443", &rules));
        assert!(matches_no_proxy("https://10.0.0.5:6443", &rules));
        assert!(!matches_no_proxy("https://10.0.0.5:8443", &rules));
        assert!(!matches_no_proxy("https://eks.amazonaws.com", &rules));
        assert!(matches_no_proxy(
            "https://anything.example",
            &["*".to_owned()]
        ));
    }

    #[test]
    fn resolves_http_socks5_and_ssh_bastion_profiles() {
        let http_profile = NetworkProfile {
            id: "corp-http".to_owned(),
            name: "Corp Proxy".to_owned(),
            transport: NetworkTransport::HttpProxy {
                url: "http://proxy.corp.local:8080".to_owned(),
                username: Some("alice".to_owned()),
            },
            no_proxy: vec![".local-dev".to_owned()],
            keychain_secret_ref: None,
        };
        let resolved = resolve_network_endpoint(
            "https://api.prod.example:6443",
            &http_profile,
            Some("pw"),
            None,
        )
        .unwrap();
        assert_eq!(
            resolved.proxy_uri.unwrap().to_string(),
            "http://alice:pw@proxy.corp.local:8080/"
        );

        let bypassed = resolve_network_endpoint(
            "https://k3d.local-dev:6443",
            &http_profile,
            Some("pw"),
            None,
        )
        .unwrap();
        assert!(bypassed.bypassed_by_no_proxy);
        assert!(bypassed.proxy_uri.is_none());

        let socks_profile = NetworkProfile {
            id: "socks".to_owned(),
            name: "SOCKS5".to_owned(),
            transport: NetworkTransport::Socks5 {
                url: "socks5h://127.0.0.1:1080".to_owned(),
                username: None,
            },
            no_proxy: Vec::new(),
            keychain_secret_ref: None,
        };
        let socks_res =
            resolve_network_endpoint("https://api.prod.example:6443", &socks_profile, None, None)
                .unwrap();
        assert_eq!(
            socks_res.proxy_uri.unwrap().to_string(),
            "socks5h://127.0.0.1:1080/"
        );

        let ssh_profile = NetworkProfile {
            id: "bastion".to_owned(),
            name: "Prod Bastion".to_owned(),
            transport: NetworkTransport::SshBastion {
                host_alias: "prod-jump".to_owned(),
                ssh_config_path: Some("/tmp/ssh_config".to_owned()),
                dynamic_socks_port: 10810,
            },
            no_proxy: Vec::new(),
            keychain_secret_ref: None,
        };
        let hook: Arc<dyn SshTunnelEndpointHook> = Arc::new(CustomHook);
        let ssh_res = resolve_network_endpoint(
            "https://api.private.eks:6443",
            &ssh_profile,
            None,
            Some(&hook),
        )
        .unwrap();
        assert_eq!(
            ssh_res.proxy_uri.unwrap().to_string(),
            "socks5://127.0.0.1:10910/"
        );
        let args = ssh_res.ssh_tunnel_spec.unwrap().ssh_args();
        assert!(args.contains(&"-D".to_owned()));
        assert!(args.contains(&"127.0.0.1:10810".to_owned()));
        assert!(args.contains(&"-F".to_owned()));
        assert!(args.contains(&"prod-jump".to_owned()));
    }

    #[tokio::test]
    async fn api_rate_limiter_enforces_burst_and_throttles_excess() {
        let limiter = ApiRateLimiter::new(50.0, 2);
        assert!(limiter.try_acquire());
        assert!(limiter.try_acquire());
        assert!(!limiter.try_acquire());
        limiter.acquire().await;
        assert_eq!(limiter.total_acquired(), 3);
        assert_eq!(limiter.total_throttled(), 1);
    }

    #[tokio::test]
    async fn api_rate_limiter_refunds_token_on_cancel_and_caps_debt() {
        let limiter = ApiRateLimiter::new(1.0, 1);
        assert!(limiter.try_acquire());

        // Cancel a waiter mid-sleep; reserved token must be refunded.
        let cancelled = tokio::time::timeout(Duration::from_millis(10), limiter.acquire()).await;
        assert!(cancelled.is_err());
        assert_eq!(limiter.total_acquired(), 1);
        let tokens_after_cancel = limiter.state.lock().unwrap().tokens;
        assert!(
            tokens_after_cancel > -0.5,
            "expected cancelled token to be refunded, got {tokens_after_cancel}"
        );

        // Debt must never go below -(qps * MAX_RATE_LIMIT_WAIT_SECS).
        {
            let mut guard = limiter.state.lock().unwrap();
            guard.tokens = -(guard.qps * MAX_RATE_LIMIT_WAIT_SECS);
        }
        let cancelled_capped =
            tokio::time::timeout(Duration::from_millis(10), limiter.acquire()).await;
        assert!(cancelled_capped.is_err());
        let tokens_after_cap = limiter.state.lock().unwrap().tokens;
        assert!(
            tokens_after_cap >= -(MAX_RATE_LIMIT_WAIT_SECS + 1e-6),
            "expected debt capped at -30 tokens, got {tokens_after_cap}"
        );
    }

    #[test]
    fn ssh_tunnel_handle_stops_cleanly_on_drop() {
        let stopped = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stopped);
        let spec = SshTunnelSpec {
            host_alias: "bastion".to_owned(),
            ssh_config_path: None,
            dynamic_socks_port: 10811,
        };
        {
            let handle = SshTunnelHandle::from_virtual(spec, move || {
                flag.store(true, Ordering::SeqCst);
            });
            assert!(handle.is_active());
        }
        assert!(stopped.load(Ordering::SeqCst));
    }

    #[test]
    fn rejects_encrypted_kubeconfig_client_key_with_clear_error() {
        let auth = AuthInfo {
            client_key_data: Some(
                crate::codec::base64_encode(
                    b"-----BEGIN ENCRYPTED PRIVATE KEY-----\nMII...\n-----END ENCRYPTED PRIVATE KEY-----",
                )
                .into(),
            ),
            ..AuthInfo::default()
        };
        let err = validate_client_key_not_encrypted(&auth).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Auth);
        assert!(err.message.contains("passphrase-encrypted"));
        assert!(err.detail.unwrap_or_default().contains("openssl pkey"));

        // Also validate Proc-Type: 4,ENCRYPTED referenced via relative client-key file path.
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("encrypted.key");
        std::fs::write(
            &key_path,
            "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,AABB\n...\n-----END RSA PRIVATE KEY-----\n",
        )
        .unwrap();
        let file_auth = AuthInfo {
            client_key: Some("encrypted.key".to_owned()),
            ..AuthInfo::default()
        };
        let file_err =
            validate_client_key_not_encrypted_with_base_dir(&file_auth, Some(dir.path()))
                .unwrap_err();
        assert_eq!(file_err.kind, ErrorKind::Auth);
        assert!(file_err.message.contains("Proc-Type: 4,ENCRYPTED"));
    }

    #[test]
    fn applies_per_cluster_ca_bundle_path_override_and_rejects_missing_file() {
        const TEST_CA_PEM: &str = concat!(
            "-----BEGIN CERTIFICATE-----\n",
            "MIIBdjCCARygAwIBAgIUA9lca8hM/BVf4JROvpeknZvWj7cwCgYIKoZIzj0EAwIw\n",
            "IDEeMBwGA1U",
            "EAwwVY2x1c3Rpdm8tdW5pdC10ZXN0LWNhMCAXDTI2MTIxO",
            "TIwNDY0\n",
            "MVoYDzIxMjYxMTI1MjA0NjQxWjAgMR4wHAYDVQQDDBVjbHVzdGl2by11bml0LXRl\n",
            "c3QtY2EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQNxX7djcJOCXJ3Gd9JlcH3\n",
            "62BXV8qCjXhJoY9QWsaA/5g6vAKSW8kW1CEZUVCjGqWkXKFGQ3WAUYi1tW6CQUyV\n",
            "ozIwMDAdBgNVHQ4EFgQUpWnVsssF+OHlxGVzIVUlbRvWJ60wDwYDVR0TAQH/BAUw\n",
            "AwEB/zAKBggqhkjOPQQDAgNIADBFAiEAxbnmFJxVUyfx6DdskJWECeIuw78JOYxT\n",
            "yILcCqqcG9MCIA9sBJGlU7XBP8WWkbvWvCDWRSG+N7jo9JF5VTfkoZB0\n",
            "-----END CERTIFICATE-----\n",
        );

        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("corp-ca.pem");
        std::fs::write(&ca_path, TEST_CA_PEM).unwrap();

        let uri: Uri = "https://k8s.corp.local:6443".parse().unwrap();
        let mut cfg = kube::Config::new(uri);
        assert!(cfg.root_cert.is_none());

        let opts = TlsOverrideOptions::from_ca_bundle_path(&ca_path);
        assert_eq!(opts.effective_ca_path(), Some(ca_path.as_path()));
        apply_tls_override_to_kube_config(&mut cfg, &opts).unwrap();
        assert_eq!(cfg.root_cert.as_ref().map(Vec::len), Some(1));

        // Merge appends a second cert onto existing roots.
        let merge_opts = TlsOverrideOptions {
            ca_bundle_path: Some(ca_path.clone()),
            merge_with_existing_roots: true,
            ..TlsOverrideOptions::default()
        };
        apply_tls_override_to_kube_config(&mut cfg, &merge_opts).unwrap();
        assert_eq!(cfg.root_cert.as_ref().map(Vec::len), Some(2));

        // Missing file surfaces a clear Kubeconfig error.
        let missing_opts = TlsOverrideOptions::from_ca_bundle_path(dir.path().join("nope.pem"));
        let err = apply_tls_override_to_kube_config(&mut cfg, &missing_opts).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Kubeconfig);
        assert!(err.message.contains("custom CA bundle"));
    }

    #[test]
    fn ssh_args_rejects_leading_dash_host_alias_and_includes_double_dash_separator() {
        let good = SshTunnelSpec {
            host_alias: "prod-bastion".to_owned(),
            ssh_config_path: Some("/tmp/ssh_config".to_owned()),
            dynamic_socks_port: 10812,
        };
        good.validate().unwrap();
        let args = good.ssh_args();
        let len = args.len();
        assert_eq!(args[len - 2], "--");
        assert_eq!(args[len - 1], "prod-bastion");

        for bad_alias in [
            "-oProxyCommand=id",
            "-F/etc/passwd",
            "",
            "   ",
            "host with spaces",
            "host\n-oProxyCommand=id",
            "host\0evil",
        ] {
            let bad = SshTunnelSpec {
                host_alias: bad_alias.to_owned(),
                ssh_config_path: None,
                dynamic_socks_port: 10812,
            };
            assert!(
                bad.validate().is_err(),
                "expected validate() to reject `{bad_alias:?}`"
            );
            assert!(
                bad.spawn().is_err(),
                "expected spawn() to reject `{bad_alias:?}`"
            );

            let profile = NetworkProfile {
                id: "bad-ssh".to_owned(),
                name: "Bad SSH".to_owned(),
                transport: NetworkTransport::SshBastion {
                    host_alias: bad_alias.to_owned(),
                    ssh_config_path: None,
                    dynamic_socks_port: 10812,
                },
                no_proxy: Vec::new(),
                keychain_secret_ref: None,
            };
            assert!(
                resolve_network_endpoint("https://api.example:6443", &profile, None, None).is_err(),
                "expected resolve_network_endpoint to reject `{bad_alias:?}`"
            );
        }
    }

    #[test]
    fn matches_no_proxy_supports_ipv6_brackets_and_v4_v6_cidr_ranges() {
        let rules = vec![
            "::1".to_owned(),
            "[fd00::1]:6443".to_owned(),
            "10.0.0.0/8".to_owned(),
            "192.168.0.0/16".to_owned(),
            "127.0.0.0/8".to_owned(),
            "fd00::/8".to_owned(),
            "2001:db8::/32".to_owned(),
        ];

        assert!(matches_no_proxy("https://[::1]:6443", &rules));
        assert!(matches_no_proxy("https://[0:0:0:0:0:0:0:1]:6443", &rules));
        assert!(matches_no_proxy("https://[fd00::1]:6443", &rules));
        assert!(matches_no_proxy("https://[fd12:3456::9]:8443", &rules));
        assert!(matches_no_proxy("https://[2001:db8:abcd::1]:443", &rules));
        assert!(!matches_no_proxy("https://[2001:db9::1]:443", &rules));

        assert!(matches_no_proxy("https://10.42.1.7:6443", &rules));
        assert!(matches_no_proxy("https://192.168.99.5:6443", &rules));
        assert!(matches_no_proxy("https://127.0.0.2:6443", &rules));
        assert!(!matches_no_proxy("https://172.16.0.1:6443", &rules));

        // Bracketed IPv6 with port rule must enforce port matching.
        let port_only_rules = vec!["[fe80::1]:6443".to_owned()];
        assert!(matches_no_proxy("https://[fe80::1]:6443", &port_only_rules));
        assert!(!matches_no_proxy(
            "https://[fe80::1]:8443",
            &port_only_rules
        ));
    }

    #[test]
    fn debug_format_redacts_resolved_network_endpoint_proxy_credentials() {
        let endpoint = ResolvedNetworkEndpoint {
            proxy_uri: Some(
                "http://alice:super-secret-proxy-pass@proxy.corp.local:8080/"
                    .parse()
                    .unwrap(),
            ),
            ssh_tunnel_spec: None,
            bypassed_by_no_proxy: false,
        };
        let dbg_str = format!("{endpoint:?}");
        assert!(!dbg_str.contains("super-secret-proxy-pass"));
        assert!(!dbg_str.contains("alice:"));
        assert!(dbg_str.contains("[REDACTED]"));
        assert!(dbg_str.contains("proxy.corp.local:8080"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn ssh_tunnel_drains_stderr_without_blocking_child_past_pipe_capacity() {
        // Emit >256 KiB to stderr (far exceeding Linux/macOS/Windows 16–64 KiB pipe buffers),
        // then print a marker to stdout (which we inspect via a sentinel file) and keep running
        // until `handle.stop().await` terminates it cleanly.
        let dir = tempfile::tempdir().unwrap();
        let sentinel = dir.path().join("done.marker");
        let sentinel_str = sentinel.to_string_lossy().replace('\'', "'\\''");
        let script = format!(
            "head -c 262144 /dev/zero | tr '\\0' 'X' >&2; printf 'TAIL-MARKER\\n' >&2; touch '{sentinel_str}'; sleep 30"
        );

        let mut cmd = command_no_window("sh");
        cmd.args(["-c", &script])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let child = cmd.spawn().unwrap();
        let spec = SshTunnelSpec {
            host_alias: "bastion-stderr".to_owned(),
            ssh_config_path: None,
            dynamic_socks_port: 10820,
        };
        let handle = SshTunnelHandle::from_process(spec, child);

        // Wait via bounded async poll for the sentinel file proving the child finished writing
        // 256 KiB to stderr without blocking on a full pipe.
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !sentinel.exists() {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(
            sentinel.exists(),
            "child blocked writing >256 KiB to stderr pipe"
        );

        // Wait briefly for the drainer task to observe TAIL-MARKER, then verify ring cap.
        let marker_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < marker_deadline && !handle.recent_stderr().contains("TAIL-MARKER") {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let tail = handle.recent_stderr();
        assert!(
            tail.contains("TAIL-MARKER"),
            "expected recent_stderr to retain latest tail"
        );
        assert!(
            tail.len() <= SSH_TUNNEL_STDERR_RING_BYTES,
            "stderr ring buffer exceeded 8 KiB cap: {}",
            tail.len()
        );

        tokio::time::timeout(Duration::from_secs(2), handle.stop())
            .await
            .expect("SshTunnelHandle::stop must terminate cleanly");
        assert!(!handle.is_active());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn ssh_tunnel_waits_for_socks_port_readiness_or_early_exit() {
        // Case 1: Child exits immediately with failure -> wait_until_ready detects early exit
        // promptly without waiting the full 5s timeout.
        let mut fail_cmd = command_no_window("sh");
        fail_cmd
            .args(["-c", "echo 'permission denied' >&2; exit 255"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let fail_child = fail_cmd.spawn().unwrap();
        let fail_spec = SshTunnelSpec {
            host_alias: "bastion-fail".to_owned(),
            ssh_config_path: None,
            dynamic_socks_port: 1,
        };
        let fail_handle = SshTunnelHandle::from_process(fail_spec, fail_child);
        let t0 = Instant::now();
        let err = fail_handle
            .wait_until_ready(Duration::from_secs(5), CancellationToken::new())
            .await
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Network);
        assert!(err.message.contains("exited prematurely"));
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "early exit took too long: {:?}",
            t0.elapsed()
        );

        // Case 2: Child stays alive and local TCP listener accepts on dynamic_socks_port ->
        // wait_until_ready succeeds promptly.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept_task = tokio::spawn(async move {
            drop(listener.accept().await);
        });

        let mut ok_cmd = command_no_window("sh");
        ok_cmd
            .args(["-c", "sleep 30"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let ok_child = ok_cmd.spawn().unwrap();
        let ok_spec = SshTunnelSpec {
            host_alias: "bastion-ok".to_owned(),
            ssh_config_path: None,
            dynamic_socks_port: port,
        };
        let ok_handle = SshTunnelHandle::from_process(ok_spec, ok_child);
        tokio::time::timeout(
            Duration::from_secs(2),
            ok_handle.wait_until_ready(Duration::from_secs(5), CancellationToken::new()),
        )
        .await
        .expect("readiness wait should succeed promptly")
        .unwrap();
        ok_handle.stop().await;
        drop(accept_task.await);
    }
}

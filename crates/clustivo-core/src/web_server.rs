//! Hardened Self-Hosted Multi-Tenant Web Server (`clustivo --web-server`, `F-23.2`).
//!
//! Security & architecture guarantees:
//! - Opt-in only; defaults to `127.0.0.1:8787`, `allow_remote = false`, `read_only = true`.
//! - Fail-closed remote binding: refuses non-loopback bind unless `allow_remote == true`, and
//!   when `allow_remote == true` refuses startup unless strong authentication is configured
//!   (`BearerToken` >= 24 chars or `OidcProxyHeader` with non-empty `oidc_user_header` + valid
//!   `trusted_proxy_cidrs`).
//! - On loopback without an explicit token, auto-generates a 256-bit OS-CSPRNG session token
//!   exposed strictly via [`WebConsoleServer::active_auth_token`] (never written to `clustivo.log`).
//! - Optional native TLS 1.2/1.3 via `rustls::ServerConnection` + `rustls_pki_types::pem::PemObject`
//!   directly over `tokio::net::TcpStream` (`RustlsServerStream`, zero `tokio-rustls` crate).
//! - DNS-rebinding `Host` allowlist (`403`), cross-site `Origin`/`Sec-Fetch-Site` rejection (`403`),
//!   CSRF check on `POST`/`DELETE` (`403`), constant-time Bearer token comparison, trusted proxy
//!   CIDR enforcement for OIDC headers, strict CSP/`nosniff`/`no-referrer`/`no-store` headers.
//! - Resource bounds: `Semaphore(128)`, `15s` I/O timeout (`408`), `1 MiB` request body cap (`413`),
//!   and graceful [`CancellationToken`] shutdown (`stop_async` awaits accept-loop exit).
//! - Backed directly by `Arc<dyn CoreBackend>` (works identically on `RealCoreBackend`,
//!   `MockCoreBackend`, and `DaemonCoreBackend` in both GUI and `--no-default-features` headless builds).

use std::collections::{BTreeMap, HashSet};
use std::io::{Cursor, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clustivo_platform::sync_crypto::constant_time_eq;
use clustivo_platform::updater::crypto::Sha256Hasher;
use clustivo_types::{
    AppError, AppErrorLogFilter, ClusterCatalogEntry, ClusterId, CoreCommand, CoreEvent, ErrorKind,
    LogStreamId, LogStreamSpec, LogTarget, ObjectKey, RedactedSecret, ResourceCategory,
    ResourceKindRef, ResourceUid, SweepAllFilter, WebAuthMode, WebServerConfig, WebServerState,
};
use rustls::ServerConnection;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex as AsyncMutex, Semaphore, mpsc};
use tokio_util::sync::CancellationToken;

use crate::CoreBackend;
use crate::safety::SafetyGuard;
use crate::web_assets::{APP_CSS, APP_JS, INDEX_HTML};

/// Maximum HTTP request body size accepted by the web console (`1 MiB`).
pub const MAX_WEB_REQUEST_BODY_BYTES: usize = 1024 * 1024;

/// Maximum HTTP request header block size (`32 KiB`).
pub const MAX_WEB_HEADER_BYTES: usize = 32 * 1024;

/// Maximum simultaneous HTTP/SSE client connections (`128`).
pub const MAX_WEB_CONCURRENT_CONNECTIONS: usize = 128;

/// Default per-connection I/O timeout (`15s`).
pub const DEFAULT_WEB_IO_TIMEOUT: Duration = Duration::from_secs(15);

/// Minimum bearer token length required when `allow_remote == true` (`24` characters).
pub const MIN_REMOTE_BEARER_TOKEN_LEN: usize = 24;

const WEB_REJECT_WRITE_TIMEOUT: Duration = Duration::from_millis(250);
const WEB_SHUTDOWN_WAIT_TIMEOUT: Duration = Duration::from_secs(2);
const WEB_BACKEND_CMD_TIMEOUT: Duration = Duration::from_secs(12);
const WEB_SSE_MAX_DURATION: Duration = Duration::from_secs(300);

const SECURITY_CSP_HEADER: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'";

static WEB_TOKEN_SEQ: AtomicU64 = AtomicU64::new(1);
static WEB_STREAM_SEQ: AtomicU64 = AtomicU64::new(1);

// ============================================================================
// Pure-Rust IPv4 / IPv6 CIDR Matcher (Trusted OIDC Reverse Proxy Guard)
// ============================================================================

/// Parsed IPv4 or IPv6 CIDR subnet used to gate OIDC proxy headers (`F-23.2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CidrNet {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl CidrNet {
    /// Parses a CIDR string such as `"127.0.0.1/32"`, `"10.0.0.0/8"`, or `"::1/128"`.
    pub fn parse(raw: &str) -> Result<Self, AppError> {
        let trimmed = raw.trim();
        let (ip_str, prefix_opt) = match trimmed.split_once('/') {
            Some((ip, p)) => (ip.trim(), Some(p.trim())),
            None => (trimmed, None),
        };
        let ip: IpAddr = ip_str
            .parse()
            .map_err(|e| AppError::validation(format!("invalid CIDR IP address `{raw}`: {e}")))?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix = match prefix_opt {
                    Some(p) => p.parse::<u32>().map_err(|_| {
                        AppError::validation(format!("invalid IPv4 CIDR prefix in `{raw}`"))
                    })?,
                    None => 32,
                };
                if prefix > 32 {
                    return Err(AppError::validation(format!(
                        "IPv4 CIDR prefix `{prefix}` exceeds 32 in `{raw}`"
                    )));
                }
                let mask = if prefix == 0 {
                    0_u32
                } else {
                    !0_u32 << (32 - prefix)
                };
                let network = u32::from(v4) & mask;
                Ok(Self::V4 { network, mask })
            }
            IpAddr::V6(v6) => {
                let prefix = match prefix_opt {
                    Some(p) => p.parse::<u32>().map_err(|_| {
                        AppError::validation(format!("invalid IPv6 CIDR prefix in `{raw}`"))
                    })?,
                    None => 128,
                };
                if prefix > 128 {
                    return Err(AppError::validation(format!(
                        "IPv6 CIDR prefix `{prefix}` exceeds 128 in `{raw}`"
                    )));
                }
                let mask = if prefix == 0 {
                    0_u128
                } else {
                    !0_u128 << (128 - prefix)
                };
                let network = u128::from(v6) & mask;
                Ok(Self::V6 { network, mask })
            }
        }
    }

    /// Returns `true` when `ip` falls inside this CIDR subnet (also matching IPv4-mapped IPv6
    /// addresses such as `::ffff:127.0.0.1` against IPv4 CIDRs).
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (Self::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == network,
            (Self::V4 { network, mask }, IpAddr::V6(v6)) => v6
                .to_ipv4_mapped()
                .is_some_and(|v4| (u32::from(v4) & mask) == network),
            (Self::V6 { network, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == network,
            (Self::V6 { network, mask }, IpAddr::V4(v4)) => {
                (u128::from(v4.to_ipv6_mapped()) & mask) == network
            }
        }
    }
}

/// Returns `true` when `ip` matches any CIDR in `trusted`.
#[must_use]
pub fn ip_matches_trusted_cidrs(ip: IpAddr, trusted: &[CidrNet]) -> bool {
    trusted.iter().any(|net| net.contains(ip))
}

// ============================================================================
// Native Rustls Server Stream Adapter (Zero `tokio-rustls` Crate!)
// ============================================================================

/// Loads PEM certificates and private key into an `Arc<rustls::ServerConfig>` supporting
/// TLS 1.2 and TLS 1.3 via the workspace's `aws-lc-rs` crypto provider.
pub fn load_rustls_server_config(
    cert_path: &Path,
    key_path: &Path,
) -> Result<Arc<rustls::ServerConfig>, AppError> {
    let cert_meta = std::fs::symlink_metadata(cert_path).map_err(|e| {
        AppError::config(format!(
            "failed inspecting TLS cert `{}`: {e}",
            cert_path.display()
        ))
    })?;
    if cert_meta.file_type().is_symlink() || !cert_meta.file_type().is_file() {
        return Err(AppError::validation(format!(
            "TLS certificate `{}` must be a regular non-symlink file",
            cert_path.display()
        )));
    }
    let key_meta = std::fs::symlink_metadata(key_path).map_err(|e| {
        AppError::config(format!(
            "failed inspecting TLS key `{}`: {e}",
            key_path.display()
        ))
    })?;
    if key_meta.file_type().is_symlink() || !key_meta.file_type().is_file() {
        return Err(AppError::validation(format!(
            "TLS private key `{}` must be a regular non-symlink file",
            key_path.display()
        )));
    }

    let cert_iter = CertificateDer::pem_file_iter(cert_path).map_err(|e| {
        AppError::config(format!(
            "failed opening TLS certificate PEM `{}`: {e}",
            cert_path.display()
        ))
    })?;
    let mut certs = Vec::new();
    for item in cert_iter {
        let cert = item.map_err(|e| {
            AppError::config(format!(
                "failed parsing TLS certificate PEM `{}`: {e}",
                cert_path.display()
            ))
        })?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(AppError::config(format!(
            "TLS certificate PEM `{}` contains zero certificates",
            cert_path.display()
        )));
    }

    let key = PrivateKeyDer::from_pem_file(key_path).map_err(|e| {
        AppError::config(format!(
            "failed loading TLS private key PEM `{}`: {e}",
            key_path.display()
        ))
    })?;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| AppError::config(format!("TLS protocol version setup failed: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| AppError::config(format!("invalid TLS cert/key pair: {e}")))?;

    Ok(Arc::new(server_cfg))
}

/// Async stream wrapper driving `rustls::ServerConnection` directly over `tokio::net::TcpStream`.
pub struct RustlsServerStream {
    tcp: TcpStream,
    conn: ServerConnection,
}

impl RustlsServerStream {
    /// Performs the server-side TLS 1.2/1.3 handshake asynchronously over `tcp`.
    pub async fn accept(
        tcp: TcpStream,
        tls_config: Arc<rustls::ServerConfig>,
    ) -> Result<Self, std::io::Error> {
        let conn = ServerConnection::new(tls_config)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        let mut stream = Self { tcp, conn };
        stream.complete_handshake().await?;
        Ok(stream)
    }

    async fn flush_tls_writes(&mut self) -> Result<(), std::io::Error> {
        let mut out = Vec::new();
        while self.conn.wants_write() {
            out.clear();
            let _ = self.conn.write_tls(&mut out)?;
            if !out.is_empty() {
                self.tcp.write_all(&out).await?;
            }
        }
        self.tcp.flush().await
    }

    async fn feed_tls_read(&mut self) -> Result<usize, std::io::Error> {
        let mut enc = [0_u8; 8192];
        let n = self.tcp.read(&mut enc).await?;
        if n == 0 {
            return Ok(0);
        }
        let mut cursor = Cursor::new(&enc[..n]);
        while (cursor.position() as usize) < n {
            let consumed = self.conn.read_tls(&mut cursor)?;
            if consumed == 0 {
                break;
            }
            if let Err(err) = self.conn.process_new_packets() {
                // Best-effort flush TLS alert back to client before failing.
                drop(self.flush_tls_writes().await);
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, err));
            }
        }
        Ok(n)
    }

    async fn complete_handshake(&mut self) -> Result<(), std::io::Error> {
        while self.conn.is_handshaking() {
            if self.conn.wants_write() {
                self.flush_tls_writes().await?;
            }
            if self.conn.wants_read() {
                let n = self.feed_tls_read().await?;
                if n == 0 && self.conn.is_handshaking() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "client closed connection during TLS handshake",
                    ));
                }
            }
        }
        if self.conn.wants_write() {
            self.flush_tls_writes().await?;
        }
        Ok(())
    }

    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, std::io::Error> {
        loop {
            match self.conn.reader().read(buf) {
                Ok(n) if n > 0 => return Ok(n),
                Ok(_) => return Ok(0),
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    let n = self.feed_tls_read().await?;
                    if self.conn.wants_write() {
                        self.flush_tls_writes().await?;
                    }
                    if n == 0 {
                        match self.conn.reader().read(buf) {
                            Ok(m) => return Ok(m),
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(0),
                            Err(e) => return Err(e),
                        }
                    }
                }
                Err(err) => return Err(err),
            }
        }
    }

    async fn write_all(&mut self, mut data: &[u8]) -> Result<(), std::io::Error> {
        while !data.is_empty() {
            let written = self.conn.writer().write(data)?;
            if written == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "failed writing plaintext to rustls writer",
                ));
            }
            data = &data[written..];
            self.flush_tls_writes().await?;
        }
        Ok(())
    }

    async fn flush(&mut self) -> Result<(), std::io::Error> {
        self.conn.writer().flush()?;
        self.flush_tls_writes().await
    }
}

enum WebStream {
    Plain(TcpStream),
    Tls(Box<RustlsServerStream>),
}

impl WebStream {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, std::io::Error> {
        match self {
            Self::Plain(s) => s.read(buf).await,
            Self::Tls(s) => s.read(buf).await,
        }
    }

    async fn write_all(&mut self, buf: &[u8]) -> Result<(), std::io::Error> {
        match self {
            Self::Plain(s) => s.write_all(buf).await,
            Self::Tls(s) => s.write_all(buf).await,
        }
    }

    async fn flush(&mut self) -> Result<(), std::io::Error> {
        match self {
            Self::Plain(s) => s.flush().await,
            Self::Tls(s) => s.flush().await,
        }
    }
}

// ============================================================================
// Configuration Validation & Server Lifecycle
// ============================================================================

/// Validates a [`WebServerConfig`] fail-closed before binding any TCP socket (`F-23.2`).
///
/// Enforces:
/// - Non-loopback bind addresses require `allow_remote == true`.
/// - `allow_remote == true` requires explicit strong auth (`BearerToken` >= 24 chars or
///   `OidcProxyHeader` with non-empty `oidc_user_header` + non-empty valid `trusted_proxy_cidrs`).
/// - TLS cert & key paths must either both be set or both be `None`.
pub fn validate_web_server_config(
    cfg: &WebServerConfig,
) -> Result<(SocketAddr, Vec<CidrNet>), AppError> {
    let bind_raw = cfg.bind_address.trim();
    if bind_raw.is_empty() {
        return Err(AppError::validation(
            "web server `bind_address` must not be empty",
        ));
    }
    let addr: SocketAddr = bind_raw.parse().map_err(|e| {
        AppError::validation(format!(
            "invalid web server `bind_address` `{bind_raw}` (expected IP:PORT): {e}"
        ))
    })?;

    let is_loopback = addr.ip().is_loopback();
    if !is_loopback && !cfg.allow_remote {
        return Err(AppError::validation(format!(
            "refusing non-loopback bind `{bind_raw}` without `allow_remote = true`"
        )));
    }

    let mut trusted_cidrs = Vec::with_capacity(cfg.trusted_proxy_cidrs.len());
    for raw_cidr in &cfg.trusted_proxy_cidrs {
        if !raw_cidr.trim().is_empty() {
            trusted_cidrs.push(CidrNet::parse(raw_cidr)?);
        }
    }

    let non_empty_bearer_len = cfg
        .auth_token
        .as_ref()
        .map(|s| s.expose_secret().trim().len())
        .filter(|&len| len > 0);
    let has_strong_bearer =
        non_empty_bearer_len.is_some_and(|len| len >= MIN_REMOTE_BEARER_TOKEN_LEN);
    let has_weak_bearer = non_empty_bearer_len.is_some_and(|len| len < MIN_REMOTE_BEARER_TOKEN_LEN);
    let has_oidc_proxy = cfg
        .oidc_user_header
        .as_deref()
        .is_some_and(|h| !h.trim().is_empty())
        && !trusted_cidrs.is_empty();

    if cfg.allow_remote {
        if matches!(
            cfg.auth_mode,
            WebAuthMode::BearerToken | WebAuthMode::BearerOrOidcProxy
        ) && has_weak_bearer
        {
            return Err(AppError::validation(format!(
                "refusing `--allow-remote` web server with weak auth_token (must be at least {MIN_REMOTE_BEARER_TOKEN_LEN} characters)"
            )));
        }
        let auth_ok = match cfg.auth_mode {
            WebAuthMode::BearerToken => has_strong_bearer,
            WebAuthMode::OidcProxyHeader => has_oidc_proxy,
            WebAuthMode::BearerOrOidcProxy => has_strong_bearer || has_oidc_proxy,
        };
        if !auth_ok {
            return Err(AppError::validation(format!(
                "refusing `--allow-remote` web server without strong auth (configure BearerToken >= {MIN_REMOTE_BEARER_TOKEN_LEN} chars or OidcProxyHeader with non-empty oidc_user_header and trusted_proxy_cidrs)"
            )));
        }
    }

    let has_cert = cfg
        .tls_cert_path
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let has_key = cfg
        .tls_key_path
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    if has_cert != has_key {
        return Err(AppError::validation(
            "both `tls_cert_path` and `tls_key_path` must be provided together to enable TLS",
        ));
    }

    Ok((addr, trusted_cidrs))
}

struct WebRunningHandle {
    cancel: CancellationToken,
    accept_task: tokio::task::JoinHandle<()>,
}

struct ListenerCountGuard(Arc<AtomicUsize>);

impl Drop for ListenerCountGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Hardened self-hosted multi-tenant Web Console server (`F-23.2`).
pub struct WebConsoleServer {
    running: AtomicBool,
    tls_enabled: AtomicBool,
    allow_remote: AtomicBool,
    read_only: AtomicBool,
    auth_mode: RwLock<WebAuthMode>,
    bind_address: RwLock<String>,
    listen_url: RwLock<Option<String>>,
    active_connections: Arc<AtomicU32>,
    request_count: Arc<AtomicU64>,
    auth_reject_count: Arc<AtomicU64>,
    last_error: RwLock<Option<String>>,
    auth_token: RwLock<Option<RedactedSecret>>,
    cancel: RwLock<Option<CancellationToken>>,
    active_listeners: Arc<AtomicUsize>,
    lifecycle: tokio::sync::Mutex<Option<WebRunningHandle>>,
}

impl Drop for WebConsoleServer {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

impl std::fmt::Debug for WebConsoleServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebConsoleServer")
            .field("running", &self.running.load(Ordering::Relaxed))
            .field("tls_enabled", &self.tls_enabled.load(Ordering::Relaxed))
            .field("read_only", &self.read_only.load(Ordering::Relaxed))
            .finish()
    }
}

impl Default for WebConsoleServer {
    fn default() -> Self {
        Self::new()
    }
}

impl WebConsoleServer {
    #[must_use]
    pub fn new() -> Self {
        Self {
            running: AtomicBool::new(false),
            tls_enabled: AtomicBool::new(false),
            allow_remote: AtomicBool::new(false),
            read_only: AtomicBool::new(true),
            auth_mode: RwLock::new(WebAuthMode::BearerToken),
            bind_address: RwLock::new("127.0.0.1:8787".to_owned()),
            listen_url: RwLock::new(None),
            active_connections: Arc::new(AtomicU32::new(0)),
            request_count: Arc::new(AtomicU64::new(0)),
            auth_reject_count: Arc::new(AtomicU64::new(0)),
            last_error: RwLock::new(None),
            auth_token: RwLock::new(None),
            cancel: RwLock::new(None),
            active_listeners: Arc::new(AtomicUsize::new(0)),
            lifecycle: tokio::sync::Mutex::new(None),
        }
    }

    /// Returns the active accept-loop count (useful for lifecycle/concurrency assertions).
    #[must_use]
    pub fn active_listener_count(&self) -> usize {
        self.active_listeners.load(Ordering::Acquire)
    }

    /// Returns the number of currently active HTTP/HTTPS client connections.
    #[must_use]
    pub fn active_connection_count(&self) -> u32 {
        self.active_connections.load(Ordering::Relaxed)
    }

    /// Returns the cumulative count of rejected authentication attempts (`401`/`403`).
    #[must_use]
    pub fn auth_reject_count(&self) -> u64 {
        self.auth_reject_count.load(Ordering::Relaxed)
    }

    /// Returns the active Bearer authentication token (never emitted to `clustivo.log`).
    #[must_use]
    pub fn active_auth_token(&self) -> Option<String> {
        self.auth_token
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.expose_secret().to_owned()))
    }

    /// Returns the current [`WebServerState`].
    #[must_use]
    pub fn status(&self) -> WebServerState {
        WebServerState {
            running: self.running.load(Ordering::SeqCst),
            bind_address: self
                .bind_address
                .read()
                .map(|g| g.clone())
                .unwrap_or_else(|_| "127.0.0.1:8787".to_owned()),
            tls_enabled: self.tls_enabled.load(Ordering::SeqCst),
            allow_remote: self.allow_remote.load(Ordering::SeqCst),
            read_only: self.read_only.load(Ordering::SeqCst),
            auth_mode: self
                .auth_mode
                .read()
                .map(|g| *g)
                .unwrap_or(WebAuthMode::BearerToken),
            active_connections: self.active_connections.load(Ordering::SeqCst),
            request_count: self.request_count.load(Ordering::SeqCst),
            listen_url: self.listen_url.read().ok().and_then(|g| g.clone()),
            last_error: self.last_error.read().ok().and_then(|g| g.clone()),
        }
    }

    /// Starts the web console server using the default 15-second per-connection I/O timeout.
    pub async fn start(
        &self,
        config: WebServerConfig,
        backend: Arc<dyn CoreBackend>,
    ) -> Result<WebServerState, AppError> {
        self.start_with_io_timeout(config, backend, DEFAULT_WEB_IO_TIMEOUT)
            .await
    }

    /// Starts the web console server with a custom per-connection I/O timeout.
    pub async fn start_with_io_timeout(
        &self,
        config: WebServerConfig,
        backend: Arc<dyn CoreBackend>,
        io_timeout: Duration,
    ) -> Result<WebServerState, AppError> {
        let (addr, trusted_cidrs) = match validate_web_server_config(&config) {
            Ok(v) => v,
            Err(err) => {
                if let Ok(mut g) = self.last_error.write() {
                    *g = Some(err.message.clone());
                }
                return Err(err);
            }
        };

        let tls_config = match (&config.tls_cert_path, &config.tls_key_path) {
            (Some(cert), Some(key)) if !cert.trim().is_empty() && !key.trim().is_empty() => {
                let cert_path = PathBuf::from(cert);
                let key_path = PathBuf::from(key);
                let loaded = tokio::task::spawn_blocking(move || {
                    load_rustls_server_config(&cert_path, &key_path)
                })
                .await
                .map_err(|e| AppError::internal(format!("TLS config load task failed: {e}")))??;
                Some(loaded)
            }
            _ => None,
        };
        let tls_enabled = tls_config.is_some();

        let effective_token = match config.auth_mode {
            WebAuthMode::OidcProxyHeader => None,
            WebAuthMode::BearerToken | WebAuthMode::BearerOrOidcProxy => {
                match config
                    .auth_token
                    .as_ref()
                    .map(|s| s.expose_secret().trim().to_owned())
                    .filter(|s| !s.is_empty())
                {
                    Some(tok) => Some(Arc::new(RedactedSecret::new(tok))),
                    None => Some(Arc::new(RedactedSecret::new(generate_web_session_token()?))),
                }
            }
        };

        let mut life = self.lifecycle.lock().await;
        if let Some(mut prev) = life.take() {
            prev.cancel.cancel();
            if tokio::time::timeout(WEB_SHUTDOWN_WAIT_TIMEOUT, &mut prev.accept_task)
                .await
                .is_err()
            {
                prev.accept_task.abort();
            }
        }
        self.clear_runtime_state();

        let listener = TcpListener::bind(addr).await.map_err(|e| {
            let msg = format!("failed binding web server on {addr}: {e}");
            if let Ok(mut g) = self.last_error.write() {
                *g = Some(msg.clone());
            }
            AppError::new(ErrorKind::Network, msg)
        })?;
        let bound_addr = listener.local_addr().unwrap_or(addr);
        let scheme = if tls_enabled { "https" } else { "http" };
        let url_host = match bound_addr.ip() {
            IpAddr::V6(v6) if v6 == Ipv6Addr::UNSPECIFIED => "[::1]".to_owned(),
            IpAddr::V6(v6) => format!("[{v6}]"),
            IpAddr::V4(v4) if v4 == Ipv4Addr::UNSPECIFIED => "127.0.0.1".to_owned(),
            IpAddr::V4(v4) => v4.to_string(),
        };
        let listen_url = format!("{scheme}://{url_host}:{}", bound_addr.port());

        let token = CancellationToken::new();
        if let Ok(mut g) = self.cancel.write() {
            *g = Some(token.clone());
        }
        if let Ok(mut g) = self.bind_address.write() {
            *g = bound_addr.to_string();
        }
        if let Ok(mut g) = self.listen_url.write() {
            *g = Some(listen_url);
        }
        if let Ok(mut g) = self.auth_mode.write() {
            *g = config.auth_mode;
        }
        if let Ok(mut g) = self.auth_token.write() {
            *g = effective_token.as_deref().cloned();
        }
        if let Ok(mut g) = self.last_error.write() {
            *g = None;
        }
        self.tls_enabled.store(tls_enabled, Ordering::SeqCst);
        self.allow_remote
            .store(config.allow_remote, Ordering::SeqCst);
        self.read_only.store(config.read_only, Ordering::SeqCst);
        self.running.store(true, Ordering::SeqCst);

        let ctx = Arc::new(WebRequestContext {
            config,
            bound_addr,
            tls_enabled,
            expected_bearer: effective_token,
            trusted_cidrs,
            backend,
            request_count: Arc::clone(&self.request_count),
            auth_reject_count: Arc::clone(&self.auth_reject_count),
            catalog_loaded: Arc::new(AtomicBool::new(false)),
            catalog_load_lock: Arc::new(AsyncMutex::new(())),
            connected_clusters: Arc::new(RwLock::new(HashSet::new())),
            cluster_connect_locks: Arc::new(RwLock::new(BTreeMap::new())),
        });
        let active_conns = Arc::clone(&self.active_connections);
        let conn_semaphore = Arc::new(Semaphore::new(MAX_WEB_CONCURRENT_CONNECTIONS));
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
                        let Ok((tcp, peer_addr)) = accepted else {
                            continue;
                        };
                        let Ok(permit) = Arc::clone(&conn_semaphore).try_acquire_owned() else {
                            if tls_config.is_none() {
                                let mut plain = WebStream::Plain(tcp);
                                drop(
                                    write_http_response(
                                        &mut plain,
                                        "503 Service Unavailable",
                                        "application/json",
                                        b"{\"error\":\"too many concurrent web connections\"}",
                                        true,
                                        WEB_REJECT_WRITE_TIMEOUT,
                                        &loop_token,
                                    )
                                    .await,
                                );
                            }
                            continue;
                        };
                        let req_ctx = Arc::clone(&ctx);
                        let tls_cfg = tls_config.clone();
                        let conns = Arc::clone(&active_conns);
                        let conn_cancel = loop_token.child_token();
                        tokio::spawn(async move {
                            struct ConnCountGuard(Arc<AtomicU32>);
                            impl Drop for ConnCountGuard {
                                fn drop(&mut self) {
                                    self.0.fetch_sub(1, Ordering::SeqCst);
                                }
                            }
                            let _permit = permit;
                            conns.fetch_add(1, Ordering::SeqCst);
                            let _conn_guard = ConnCountGuard(conns);
                            let stream_res = match tls_cfg {
                                Some(cfg) => {
                                    match tokio::time::timeout(
                                        io_timeout,
                                        RustlsServerStream::accept(tcp, cfg),
                                    )
                                    .await
                                    {
                                        Ok(Ok(tls)) => Ok(WebStream::Tls(Box::new(tls))),
                                        Ok(Err(e)) => Err(e),
                                        Err(_) => Err(std::io::Error::new(
                                            std::io::ErrorKind::TimedOut,
                                            "TLS handshake timed out",
                                        )),
                                    }
                                }
                                None => Ok(WebStream::Plain(tcp)),
                            };
                            if let Ok(stream) = stream_res {
                                drop(
                                    handle_web_connection(
                                        stream,
                                        peer_addr,
                                        req_ctx,
                                        conn_cancel,
                                        io_timeout,
                                    )
                                    .await,
                                );
                            }
                        });
                    }
                }
            }
            drop(listener);
        });

        *life = Some(WebRunningHandle {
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
        if let Ok(mut g) = self.listen_url.write() {
            *g = None;
        }
        self.running.store(false, Ordering::SeqCst);
        self.tls_enabled.store(false, Ordering::SeqCst);
    }

    /// Gracefully stops the web server and awaits listener release.
    pub async fn stop_async(&self) -> WebServerState {
        let mut life = self.lifecycle.lock().await;
        if let Some(mut prev) = life.take() {
            prev.cancel.cancel();
            if tokio::time::timeout(WEB_SHUTDOWN_WAIT_TIMEOUT, &mut prev.accept_task)
                .await
                .is_err()
            {
                prev.accept_task.abort();
            }
        }
        self.clear_runtime_state();
        self.status()
    }

    /// Cancels active connections synchronously.
    pub fn stop(&self) -> WebServerState {
        self.clear_runtime_state();
        self.status()
    }
}

fn generate_web_session_token() -> Result<String, AppError> {
    let mut entropy = [0_u8; 32];
    clustivo_platform::fill_os_random(&mut entropy)?;
    let mut hasher = Sha256Hasher::new();
    hasher.update(&entropy);
    let seq = WEB_TOKEN_SEQ.fetch_add(1, Ordering::Relaxed);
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

// ============================================================================
// HTTP/1.1 Parsing, Security Guards & Multi-Tenant Router
// ============================================================================

struct WebRequestContext {
    config: WebServerConfig,
    bound_addr: SocketAddr,
    tls_enabled: bool,
    expected_bearer: Option<Arc<RedactedSecret>>,
    trusted_cidrs: Vec<CidrNet>,
    backend: Arc<dyn CoreBackend>,
    request_count: Arc<AtomicU64>,
    auth_reject_count: Arc<AtomicU64>,
    catalog_loaded: Arc<AtomicBool>,
    catalog_load_lock: Arc<AsyncMutex<()>>,
    connected_clusters: Arc<RwLock<HashSet<ClusterId>>>,
    cluster_connect_locks: Arc<RwLock<BTreeMap<ClusterId, Arc<AsyncMutex<()>>>>>,
}

#[derive(Debug)]
struct ParsedHttpRequest {
    method: String,
    path: String,
    query: BTreeMap<String, String>,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

#[derive(Clone, Debug)]
struct TenantIdentity {
    subject: String,
    groups: Vec<String>,
}

enum AuthVerdict {
    Authenticated(TenantIdentity),
    UntrustedProxyHeader,
    Unauthorized,
}

fn normalize_host_without_port(host: &str) -> String {
    let trimmed = host.trim().to_ascii_lowercase();
    if let Some(after_open) = trimmed.strip_prefix('[') {
        if let Some((ipv6, _)) = after_open.split_once(']') {
            return format!("[{ipv6}]");
        }
        return trimmed;
    }
    trimmed
        .split_once(':')
        .map_or(trimmed.as_str(), |(h, _)| h)
        .to_owned()
}

/// Validates the HTTP `Host` header against loopback hosts, the bound socket IP, and configured
/// `allowed_hosts` to block DNS-rebinding attacks (`403 Forbidden`).
#[must_use]
pub fn is_allowed_web_host(host: &str, bound_addr: SocketAddr, allowed_hosts: &[String]) -> bool {
    let h = host.trim().to_ascii_lowercase();
    if h.is_empty() || h.contains('/') || h.contains('@') || h.chars().any(char::is_whitespace) {
        return false;
    }
    let port = bound_addr.port();
    let base_host = normalize_host_without_port(&h);
    if matches!(base_host.as_str(), "127.0.0.1" | "localhost" | "[::1]") {
        return h == base_host || h == format!("{base_host}:{port}");
    }
    let bound_ip_str = match bound_addr.ip() {
        IpAddr::V6(v6) => format!("[{v6}]"),
        IpAddr::V4(v4) => v4.to_string(),
    };
    if !bound_addr.ip().is_unspecified()
        && (h == bound_ip_str || h == format!("{bound_ip_str}:{port}"))
    {
        return true;
    }
    for allowed in allowed_hosts {
        let a = allowed.trim().to_ascii_lowercase();
        if a.is_empty() {
            continue;
        }
        if h == a || h == format!("{a}:{port}") {
            return true;
        }
    }
    false
}

fn split_host_and_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let trimmed = authority.trim().to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('@')
        || trimmed.chars().any(char::is_whitespace)
    {
        return None;
    }
    if let Some(after_open) = trimmed.strip_prefix('[') {
        let (ipv6, rest) = after_open.split_once(']')?;
        let host = format!("[{ipv6}]");
        if rest.is_empty() {
            return Some((host, default_port));
        }
        let port_str = rest.strip_prefix(':')?;
        let port = port_str.parse::<u16>().ok()?;
        return Some((host, port));
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return None;
        }
        let port = port_str.parse::<u16>().ok()?;
        return Some((host.to_owned(), port));
    }
    Some((trimmed, default_port))
}

/// Validates the HTTP `Origin` header against the request's `Host` header requiring an exact
/// `(scheme, host, port)` match (`DR-13`).
fn origin_matches_host(origin: &str, host_header: &str, tls_enabled: bool) -> bool {
    let trimmed = origin.trim().to_ascii_lowercase();
    let (origin_scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http", r)
    } else {
        return false;
    };
    let expected_scheme = if tls_enabled { "https" } else { "http" };
    if origin_scheme != expected_scheme {
        return false;
    }
    let default_port = if tls_enabled { 443 } else { 80 };
    let Some((origin_host, origin_port)) = split_host_and_port(rest, default_port) else {
        return false;
    };
    let Some((hdr_host, hdr_port)) = split_host_and_port(host_header, default_port) else {
        return false;
    };
    origin_host == hdr_host && origin_port == hdr_port
}

fn evaluate_auth(req: &ParsedHttpRequest, peer_ip: IpAddr, ctx: &WebRequestContext) -> AuthVerdict {
    let bearer_ok = matches!(
        ctx.config.auth_mode,
        WebAuthMode::BearerToken | WebAuthMode::BearerOrOidcProxy
    ) && ctx.expected_bearer.as_ref().is_some_and(|expected| {
        req.headers
            .get("authorization")
            .and_then(|val| {
                let mut parts = val.splitn(2, ' ');
                let scheme = parts.next()?;
                let tok = parts.next()?.trim();
                scheme.eq_ignore_ascii_case("bearer").then_some(tok)
            })
            .is_some_and(|tok| {
                constant_time_eq(tok.as_bytes(), expected.expose_secret().as_bytes())
            })
    });

    if bearer_ok {
        return AuthVerdict::Authenticated(TenantIdentity {
            subject: "bearer-session".to_owned(),
            groups: Vec::new(),
        });
    }

    if matches!(
        ctx.config.auth_mode,
        WebAuthMode::OidcProxyHeader | WebAuthMode::BearerOrOidcProxy
    ) && let Some(user_hdr_name) = ctx
        .config
        .oidc_user_header
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        && let Some(user_val) = req
            .headers
            .get(&user_hdr_name)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
    {
        if !ip_matches_trusted_cidrs(peer_ip, &ctx.trusted_cidrs) {
            return AuthVerdict::UntrustedProxyHeader;
        }
        let groups = ctx
            .config
            .oidc_groups_header
            .as_deref()
            .map(|h| h.trim().to_ascii_lowercase())
            .and_then(|h| req.headers.get(&h))
            .map(|g| {
                g.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        return AuthVerdict::Authenticated(TenantIdentity {
            subject: user_val.to_owned(),
            groups,
        });
    }

    AuthVerdict::Unauthorized
}

async fn write_all_bounded(
    stream: &mut WebStream,
    data: &[u8],
    io_timeout: Duration,
    cancel: &CancellationToken,
) -> Result<(), std::io::Error> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "cancelled")),
        res = tokio::time::timeout(io_timeout, stream.write_all(data)) => match res {
            Ok(inner) => inner,
            Err(_) => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "HTTP write timed out")),
        }
    }
}

async fn flush_bounded(
    stream: &mut WebStream,
    io_timeout: Duration,
    cancel: &CancellationToken,
) -> Result<(), std::io::Error> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "cancelled")),
        res = tokio::time::timeout(io_timeout, stream.flush()) => match res {
            Ok(inner) => inner,
            Err(_) => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "HTTP flush timed out")),
        }
    }
}

async fn write_http_response(
    stream: &mut WebStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    is_api: bool,
    io_timeout: Duration,
    cancel: &CancellationToken,
) -> Result<(), std::io::Error> {
    let cache_hdr = if is_api {
        "Cache-Control: no-store\r\n"
    } else {
        "Cache-Control: no-cache\r\n"
    };
    let head = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Content-Security-Policy: {SECURITY_CSP_HEADER}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: no-referrer\r\n\
         X-Frame-Options: DENY\r\n\
         {cache_hdr}\
         Connection: close\r\n\r\n",
        body.len()
    );
    write_all_bounded(stream, head.as_bytes(), io_timeout, cancel).await?;
    if !body.is_empty() {
        write_all_bounded(stream, body, io_timeout, cancel).await?;
    }
    flush_bounded(stream, io_timeout, cancel).await
}

async fn write_json_response(
    stream: &mut WebStream,
    status: &str,
    payload: &Value,
    io_timeout: Duration,
    cancel: &CancellationToken,
) -> Result<(), std::io::Error> {
    let body = payload.to_string();
    write_http_response(
        stream,
        status,
        "application/json; charset=utf-8",
        body.as_bytes(),
        true,
        io_timeout,
        cancel,
    )
    .await
}

fn configured_oidc_header_names(cfg: &WebServerConfig) -> Vec<String> {
    [
        cfg.oidc_user_header.as_deref(),
        cfg.oidc_groups_header.as_deref(),
        cfg.oidc_token_header.as_deref(),
    ]
    .into_iter()
    .flatten()
    .map(|h| h.trim().to_ascii_lowercase())
    .filter(|h| !h.is_empty())
    .collect()
}

async fn read_http_request(
    stream: &mut WebStream,
    io_timeout: Duration,
    cancel: &CancellationToken,
    oidc_headers: &[String],
) -> Result<Result<ParsedHttpRequest, (&'static str, &'static str)>, std::io::Error> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0_u8; 4096];

    let read_res = tokio::select! {
        biased;
        () = cancel.cancelled() => return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "cancelled")),
        res = tokio::time::timeout(io_timeout, async {
            let header_end = loop {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos;
                }
                if buf.len() > MAX_WEB_HEADER_BYTES {
                    return Ok(Err(("413 Payload Too Large", "HTTP headers exceed limit")));
                }
                let n = stream.read(&mut chunk).await?;
                if n == 0 {
                    return Ok(Err(("400 Bad Request", "empty or truncated HTTP request")));
                }
                buf.extend_from_slice(&chunk[..n]);
            };

            let (method_owned, raw_target_owned, headers) = {
                let head_str = match std::str::from_utf8(&buf[..header_end]) {
                    Ok(s) => s,
                    Err(_) => return Ok(Err(("400 Bad Request", "non-UTF-8 HTTP headers"))),
                };
                let mut lines = head_str.split("\r\n");
                let Some(request_line) = lines.next() else {
                    return Ok(Err(("400 Bad Request", "missing HTTP request line")));
                };
                let mut rl_parts = request_line.split_whitespace();
                let (Some(method), Some(raw_target), Some(version)) =
                    (rl_parts.next(), rl_parts.next(), rl_parts.next())
                else {
                    return Ok(Err(("400 Bad Request", "malformed HTTP request line")));
                };
                if !version.starts_with("HTTP/1.") {
                    return Ok(Err(("400 Bad Request", "unsupported HTTP version")));
                }

                let mut headers = BTreeMap::new();
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        let key = k.trim().to_ascii_lowercase();
                        let val = v.trim().to_owned();
                        if headers.contains_key(&key)
                            && (key == "host"
                                || key == "content-length"
                                || oidc_headers.iter().any(|h| h == &key))
                        {
                            return Ok(Err((
                                "400 Bad Request",
                                "duplicate Host, Content-Length, or OIDC identity header",
                            )));
                        }
                        headers.insert(key, val);
                    }
                }
                (method.to_ascii_uppercase(), raw_target.to_owned(), headers)
            };

            let content_len = match headers.get("content-length") {
                Some(raw) => match raw.parse::<usize>() {
                    Ok(n) => n,
                    Err(_) => return Ok(Err(("400 Bad Request", "invalid Content-Length"))),
                },
                None => 0,
            };
            if content_len > MAX_WEB_REQUEST_BODY_BYTES {
                return Ok(Err(("413 Payload Too Large", "request body exceeds 1 MiB limit")));
            }

            let body_start = header_end + 4;
            while buf.len().saturating_sub(body_start) < content_len {
                let n = stream.read(&mut chunk).await?;
                if n == 0 {
                    return Ok(Err(("400 Bad Request", "truncated HTTP request body")));
                }
                buf.extend_from_slice(&chunk[..n]);
                if buf.len().saturating_sub(body_start) > MAX_WEB_REQUEST_BODY_BYTES {
                    return Ok(Err(("413 Payload Too Large", "request body exceeds 1 MiB limit")));
                }
            }

            let (path_raw, query_raw) = match raw_target_owned.split_once('?') {
                Some((p, q)) => (p, Some(q)),
                None => (raw_target_owned.as_str(), None),
            };
            let mut query = BTreeMap::new();
            if let Some(q) = query_raw {
                for pair in q.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        query.insert(percent_decode(k), percent_decode(v));
                    } else if !pair.is_empty() {
                        query.insert(percent_decode(pair), String::new());
                    }
                }
            }

            let body_end = body_start + content_len;
            let body = buf[body_start..body_end.min(buf.len())].to_vec();

            Ok::<_, std::io::Error>(Ok(ParsedHttpRequest {
                method: method_owned,
                path: path_raw.to_owned(),
                query,
                headers,
                body,
            }))
        }) => res,
    };

    match read_res {
        Ok(Ok(parsed)) => Ok(parsed),
        Ok(Err(io_err)) => Err(io_err),
        Err(_) => Ok(Err(("408 Request Timeout", "HTTP request timed out"))),
    }
}

async fn handle_web_connection(
    mut stream: WebStream,
    peer_addr: SocketAddr,
    ctx: Arc<WebRequestContext>,
    cancel: CancellationToken,
    io_timeout: Duration,
) -> Result<(), std::io::Error> {
    let oidc_headers = configured_oidc_header_names(&ctx.config);
    let req = match read_http_request(&mut stream, io_timeout, &cancel, &oidc_headers).await? {
        Ok(r) => r,
        Err((status, msg)) => {
            drop(
                write_json_response(
                    &mut stream,
                    status,
                    &json!({ "error": msg }),
                    io_timeout,
                    &cancel,
                )
                .await,
            );
            return Ok(());
        }
    };

    // 1. DNS-rebinding Host allowlist (`403 Forbidden`)
    let Some(host_hdr) = req.headers.get("host").map(String::as_str) else {
        return write_json_response(
            &mut stream,
            "403 Forbidden",
            &json!({ "error": "missing Host header" }),
            io_timeout,
            &cancel,
        )
        .await;
    };
    if !is_allowed_web_host(host_hdr, ctx.bound_addr, &ctx.config.allowed_hosts) {
        return write_json_response(
            &mut stream,
            "403 Forbidden",
            &json!({ "error": "disallowed Host header" }),
            io_timeout,
            &cancel,
        )
        .await;
    }

    let is_api = req.path.starts_with("/api/");

    // 2. Cross-site Origin & Sec-Fetch-Site rejection on `/api/*` (`403 Forbidden`)
    if is_api {
        if let Some(sfs) = req.headers.get("sec-fetch-site")
            && sfs.eq_ignore_ascii_case("cross-site")
        {
            return write_json_response(
                &mut stream,
                "403 Forbidden",
                &json!({ "error": "cross-site API request rejected" }),
                io_timeout,
                &cancel,
            )
            .await;
        }
        if let Some(origin) = req.headers.get("origin")
            && !origin_matches_host(origin, host_hdr, ctx.tls_enabled)
        {
            return write_json_response(
                &mut stream,
                "403 Forbidden",
                &json!({ "error": "cross-origin API request rejected" }),
                io_timeout,
                &cancel,
            )
            .await;
        }
    }

    // 3. CSRF guard on state-changing HTTP methods (`POST`/`DELETE`/`PUT`/`PATCH`)
    if matches!(req.method.as_str(), "POST" | "DELETE" | "PUT" | "PATCH") {
        let has_csrf = req
            .headers
            .get("x-clustivo-csrf")
            .is_some_and(|v| v.trim() == "1");
        let has_bearer = req
            .headers
            .get("authorization")
            .is_some_and(|v| v.to_ascii_lowercase().starts_with("bearer "));
        if !has_csrf && !has_bearer {
            return write_json_response(
                &mut stream,
                "403 Forbidden",
                &json!({ "error": "CSRF protection: missing X-Clustivo-CSRF: 1 or Bearer Authorization header" }),
                io_timeout,
                &cancel,
            )
            .await;
        }
    }

    ctx.request_count.fetch_add(1, Ordering::SeqCst);

    // 4. Embedded static web assets (`GET /`, `/app.css`, `/app.js`)
    if req.method == "GET" {
        match req.path.as_str() {
            "/" | "/index.html" => {
                return write_http_response(
                    &mut stream,
                    "200 OK",
                    "text/html; charset=utf-8",
                    INDEX_HTML.as_bytes(),
                    false,
                    io_timeout,
                    &cancel,
                )
                .await;
            }
            "/app.css" => {
                return write_http_response(
                    &mut stream,
                    "200 OK",
                    "text/css; charset=utf-8",
                    APP_CSS.as_bytes(),
                    false,
                    io_timeout,
                    &cancel,
                )
                .await;
            }
            "/app.js" => {
                return write_http_response(
                    &mut stream,
                    "200 OK",
                    "application/javascript; charset=utf-8",
                    APP_JS.as_bytes(),
                    false,
                    io_timeout,
                    &cancel,
                )
                .await;
            }
            "/api/v1/health" => {
                return write_json_response(
                    &mut stream,
                    "200 OK",
                    &json!({
                        "status": "ok",
                        "read_only": ctx.config.read_only,
                        "tls_enabled": ctx.tls_enabled,
                        "allow_remote": ctx.config.allow_remote,
                    }),
                    io_timeout,
                    &cancel,
                )
                .await;
            }
            _ => {}
        }
    }

    if !is_api {
        return write_json_response(
            &mut stream,
            "404 Not Found",
            &json!({ "error": "not found" }),
            io_timeout,
            &cancel,
        )
        .await;
    }

    // 5. Authenticate all data/action `/api/v1/*` endpoints
    let identity = match evaluate_auth(&req, peer_addr.ip(), &ctx) {
        AuthVerdict::Authenticated(id) => id,
        AuthVerdict::UntrustedProxyHeader => {
            ctx.auth_reject_count.fetch_add(1, Ordering::Relaxed);
            return write_json_response(
                &mut stream,
                "403 Forbidden",
                &json!({ "error": "OIDC proxy header rejected from untrusted peer IP" }),
                io_timeout,
                &cancel,
            )
            .await;
        }
        AuthVerdict::Unauthorized => {
            ctx.auth_reject_count.fetch_add(1, Ordering::Relaxed);
            return write_json_response(
                &mut stream,
                "401 Unauthorized",
                &json!({ "error": "missing or invalid authentication credentials" }),
                io_timeout,
                &cancel,
            )
            .await;
        }
    };

    // 6. Dispatch authenticated API routes
    let segments: Vec<String> = req
        .path
        .trim_matches('/')
        .split('/')
        .map(percent_decode)
        .collect();

    // SSE Logs endpoint: GET /api/v1/clusters/{id}/logs/{ns}/{pod}
    if req.method == "GET"
        && segments.len() == 7
        && segments[0] == "api"
        && segments[1] == "v1"
        && segments[2] == "clusters"
        && segments[4] == "logs"
    {
        return handle_sse_pod_logs(
            &mut stream,
            &ctx,
            &segments[3],
            &segments[5],
            &segments[6],
            &req.query,
            io_timeout,
            &cancel,
        )
        .await;
    }

    let (status, payload) = route_api_json(&req, &segments, &identity, &ctx, &cancel).await;
    write_json_response(&mut stream, status, &payload, io_timeout, &cancel).await
}

fn cluster_allowed(cid: &ClusterId, cfg: &WebServerConfig) -> bool {
    cfg.allowed_clusters.is_empty() || cfg.allowed_clusters.contains(cid)
}

fn namespace_allowed(ns: &str, cfg: &WebServerConfig) -> bool {
    cfg.allowed_namespaces.is_empty() || cfg.allowed_namespaces.iter().any(|a| a == ns)
}

const WEB_MAX_COLLECTED_EVENTS: usize = 1024;

async fn run_backend_collect_events(
    backend: &Arc<dyn CoreBackend>,
    cmd: CoreCommand,
    cancel: &CancellationToken,
) -> Result<Vec<CoreEvent>, AppError> {
    run_backend_collect_events_with_truncation(backend, cmd, cancel)
        .await
        .map(|(events, _truncated)| events)
}

async fn run_backend_collect_events_with_truncation(
    backend: &Arc<dyn CoreBackend>,
    cmd: CoreCommand,
    cancel: &CancellationToken,
) -> Result<(Vec<CoreEvent>, bool), AppError> {
    let (tx, mut rx) = mpsc::channel(128);
    let collector = tokio::spawn(async move {
        let mut events = Vec::new();
        let mut dropped: usize = 0;
        while let Some(ev) = rx.recv().await {
            if events.len() < WEB_MAX_COLLECTED_EVENTS {
                events.push(ev);
            } else if matches!(ev, CoreEvent::Error(_)) {
                // Never silently discard errors past the soft collection cap.
                events.push(ev);
            } else {
                dropped = dropped.saturating_add(1);
            }
        }
        if dropped > 0 {
            tracing::warn!(
                dropped,
                cap = WEB_MAX_COLLECTED_EVENTS,
                "web backend event collector truncated excess events"
            );
        }
        (events, dropped > 0)
    });
    let child_cancel = cancel.child_token();
    let exec_res = match tokio::time::timeout(
        WEB_BACKEND_CMD_TIMEOUT,
        backend.execute(cmd, tx, child_cancel.clone()),
    )
    .await
    {
        Ok(res) => res,
        Err(_) => {
            child_cancel.cancel();
            collector.abort();
            return Err(AppError::internal("web backend command timed out"));
        }
    };
    let (events, truncated) = collector
        .await
        .map_err(|e| AppError::internal(format!("web backend event collector failed: {e}")))?;
    exec_res?;
    Ok((events, truncated))
}

/// Ensures the requested cluster has an active session in `ctx.backend` before live cluster
/// endpoints execute (`SweepAllResources`, `FetchResourceFull`, `ProbeControlPlane`, logs, or
/// actions). Lazily reloads kubeconfigs once if needed and deduplicates concurrent connects
/// per-cluster so connecting one cluster never blocks already-connected clusters.
async fn ensure_cluster_connected(
    ctx: &WebRequestContext,
    cid: &ClusterId,
    cancel: &CancellationToken,
) -> Result<(), AppError> {
    if ctx
        .connected_clusters
        .read()
        .ok()
        .is_some_and(|g| g.contains(cid))
    {
        return Ok(());
    }
    let cluster_lock = {
        let mut map = ctx
            .cluster_connect_locks
            .write()
            .unwrap_or_else(|e| e.into_inner());
        Arc::clone(
            map.entry(cid.clone())
                .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
        )
    };
    let _cluster_guard = cluster_lock.lock().await;
    if ctx
        .connected_clusters
        .read()
        .ok()
        .is_some_and(|g| g.contains(cid))
    {
        return Ok(());
    }
    if !ctx.catalog_loaded.load(Ordering::Acquire) {
        let _cat_guard = ctx.catalog_load_lock.lock().await;
        if !ctx.catalog_loaded.load(Ordering::Acquire) {
            let _ =
                run_backend_collect_events(&ctx.backend, CoreCommand::ReloadKubeconfigs, cancel)
                    .await?;
            ctx.catalog_loaded.store(true, Ordering::Release);
        }
    }
    run_backend_collect_events(
        &ctx.backend,
        CoreCommand::ConnectCluster {
            cluster_id: cid.clone(),
        },
        cancel,
    )
    .await?;
    if let Ok(mut guard) = ctx.connected_clusters.write() {
        guard.insert(cid.clone());
    }
    if let Ok(mut locks) = ctx.cluster_connect_locks.write()
        && locks.len() > 32
    {
        let connected = ctx.connected_clusters.read().ok();
        locks.retain(|k, lock| {
            Arc::strong_count(lock) > 1 || connected.as_ref().is_some_and(|set| set.contains(k))
        });
    }
    Ok(())
}

fn map_connect_error_status(err: &AppError) -> (&'static str, Value) {
    let status = match err.kind {
        ErrorKind::NotFound => "404 Not Found",
        ErrorKind::Forbidden => "403 Forbidden",
        ErrorKind::Auth | ErrorKind::SignInNeeded => "401 Unauthorized",
        _ => "502 Bad Gateway",
    };
    (
        status,
        json!({ "error": SafetyGuard::redact_text_secrets(&err.message) }),
    )
}

async fn cluster_effective_read_only(
    ctx: &WebRequestContext,
    cid: &ClusterId,
    app_cfg: &clustivo_types::AppConfig,
    cancel: &CancellationToken,
) -> bool {
    if ctx.config.read_only || SafetyGuard::is_replay_cluster_id(cid) || app_cfg.global_read_only {
        return true;
    }
    if let Ok(events) =
        run_backend_collect_events(&ctx.backend, CoreCommand::ReloadKubeconfigs, cancel).await
        && let Some(entry) = events.into_iter().find_map(|ev| match ev {
            CoreEvent::CatalogUpdated(list) => list.into_iter().find(|e| &e.cluster_id == cid),
            _ => None,
        })
    {
        return entry.read_only;
    }
    SafetyGuard::is_effective_read_only(cid, app_cfg)
}

async fn route_api_json(
    req: &ParsedHttpRequest,
    segments: &[String],
    identity: &TenantIdentity,
    ctx: &WebRequestContext,
    cancel: &CancellationToken,
) -> (&'static str, Value) {
    let app_cfg = ctx.backend.config();

    // GET /api/v1/clusters
    if req.method == "GET" && segments == ["api", "v1", "clusters"] {
        let events =
            match run_backend_collect_events(&ctx.backend, CoreCommand::ReloadKubeconfigs, cancel)
                .await
            {
                Ok(evs) => {
                    ctx.catalog_loaded.store(true, Ordering::Release);
                    evs
                }
                Err(err) => {
                    return (
                        "500 Internal Server Error",
                        json!({ "error": SafetyGuard::redact_text_secrets(&err.message) }),
                    );
                }
            };
        let entries: Vec<ClusterCatalogEntry> = events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::CatalogUpdated(list) => Some(list),
                _ => None,
            })
            .unwrap_or_default();
        let clusters: Vec<Value> = entries
            .into_iter()
            .filter(|e| cluster_allowed(&e.cluster_id, &ctx.config))
            .map(|e| {
                let effective_ro = ctx.config.read_only
                    || e.read_only
                    || SafetyGuard::is_effective_read_only(&e.cluster_id, &app_cfg);
                let is_prod = SafetyGuard::is_effective_production(&e.cluster_id, &app_cfg);
                json!({
                    "cluster_id": e.cluster_id.as_str(),
                    "display_name": e.display_name,
                    "context_name": e.context_name,
                    "effective_read_only": effective_ro,
                    "is_production": is_prod,
                })
            })
            .collect();
        return (
            "200 OK",
            json!({
                "tenant": { "subject": identity.subject, "groups": identity.groups },
                "clusters": clusters,
            }),
        );
    }

    // GET /api/v1/error-logs
    if req.method == "GET" && segments == ["api", "v1", "error-logs"] {
        if !ctx.config.allowed_namespaces.is_empty() {
            return (
                "403 Forbidden",
                json!({ "error": "error-logs endpoint is restricted when allowed_namespaces is set" }),
            );
        }
        let events = match run_backend_collect_events(
            &ctx.backend,
            CoreCommand::ListAppErrorLogs {
                filter: AppErrorLogFilter::default(),
            },
            cancel,
        )
        .await
        {
            Ok(evs) => evs,
            Err(err) => {
                return (
                    "500 Internal Server Error",
                    json!({ "error": SafetyGuard::redact_text_secrets(&err.message) }),
                );
            }
        };
        let entries = events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::AppErrorLogsLoaded { entries, .. } => Some(entries),
                _ => None,
            })
            .unwrap_or_default();
        let tenant_cluster_scoped = !ctx.config.allowed_clusters.is_empty();
        let safe_entries: Vec<Value> = entries
            .into_iter()
            .filter(|e| {
                if tenant_cluster_scoped {
                    e.cluster_id
                        .as_ref()
                        .is_some_and(|cid| cluster_allowed(cid, &ctx.config))
                } else {
                    true
                }
            })
            .map(|mut e| {
                e.message = SafetyGuard::redact_text_secrets(&e.message);
                e.detail = e.detail.map(|d| SafetyGuard::redact_text_secrets(&d));
                serde_json::to_value(e).unwrap_or_else(|_| json!({}))
            })
            .collect();
        return ("200 OK", json!({ "entries": safe_entries }));
    }

    // GET /api/v1/clusters/{id}/resources/{kind}
    if req.method == "GET"
        && segments.len() == 6
        && segments[0] == "api"
        && segments[1] == "v1"
        && segments[2] == "clusters"
        && segments[4] == "resources"
    {
        let cid = ClusterId::from(segments[3].as_str());
        if !cluster_allowed(&cid, &ctx.config) {
            return (
                "403 Forbidden",
                json!({ "error": "cluster is not permitted by allowed_clusters" }),
            );
        }
        let kind_filter = segments[5].as_str();
        let ns_query = req
            .query
            .get("namespace")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        if let Some(ref ns) = ns_query
            && !namespace_allowed(ns, &ctx.config)
        {
            return (
                "403 Forbidden",
                json!({ "error": "namespace is not permitted by allowed_namespaces" }),
            );
        }

        if let Err(err) = ensure_cluster_connected(ctx, &cid, cancel).await {
            return map_connect_error_status(&err);
        }

        let (events, truncated) = match run_backend_collect_events_with_truncation(
            &ctx.backend,
            CoreCommand::SweepAllResources {
                filter: SweepAllFilter {
                    cluster_ids: vec![cid.clone()],
                    namespace: ns_query.clone(),
                    ..SweepAllFilter::default()
                },
            },
            cancel,
        )
        .await
        {
            Ok(res) => res,
            Err(err) => {
                return (
                    "500 Internal Server Error",
                    json!({ "error": SafetyGuard::redact_text_secrets(&err.message) }),
                );
            }
        };
        let sweep = events.into_iter().find_map(|ev| match ev {
            CoreEvent::SweepAllResourcesReady(r) => Some(r),
            _ => None,
        });
        let mut rows = Vec::new();
        if let Some(res) = sweep {
            for rec in res.records {
                if !rec.key.kind.kind.eq_ignore_ascii_case(kind_filter)
                    && !rec.key.kind.plural.eq_ignore_ascii_case(kind_filter)
                {
                    continue;
                }
                if let Some(ref ns) = rec.key.namespace {
                    if !namespace_allowed(ns, &ctx.config) {
                        continue;
                    }
                } else if !ctx.config.allowed_namespaces.is_empty() {
                    continue;
                }
                let safe_summary = rec.summary_json.as_ref().map(|val| {
                    let (ro_redacted, _) = crate::k8s_ro_proxy::redact_k8s_json_for_ro_proxy(val);
                    SafetyGuard::redact_json_secrets(&ro_redacted)
                });
                rows.push(json!({
                    "kind": rec.key.kind.kind,
                    "namespace": rec.key.namespace,
                    "name": rec.key.name,
                    "uid": rec.key.uid.as_str(),
                    "status": rec.status_phase,
                    "health": rec.health,
                    "summary": safe_summary,
                }));
            }
        }
        return (
            "200 OK",
            json!({
                "cluster_id": cid.as_str(),
                "kind": kind_filter,
                "count": rows.len(),
                "truncated": truncated,
                "resources": rows,
            }),
        );
    }

    // GET /api/v1/clusters/{id}/yaml/{kind}/{ns}/{name}
    if req.method == "GET"
        && segments.len() == 8
        && segments[0] == "api"
        && segments[1] == "v1"
        && segments[2] == "clusters"
        && segments[4] == "yaml"
    {
        let cid = ClusterId::from(segments[3].as_str());
        if !cluster_allowed(&cid, &ctx.config) {
            return (
                "403 Forbidden",
                json!({ "error": "cluster is not permitted by allowed_clusters" }),
            );
        }
        let kind_name = segments[5].as_str();
        let ns_seg = segments[6].as_str();
        let res_name = segments[7].as_str();
        let ns_opt = if ns_seg == "_cluster" || ns_seg == "-" || ns_seg.is_empty() {
            if !ctx.config.allowed_namespaces.is_empty() {
                return (
                    "403 Forbidden",
                    json!({ "error": "cluster-scoped resource access restricted when allowed_namespaces is set" }),
                );
            }
            None
        } else {
            if !namespace_allowed(ns_seg, &ctx.config) {
                return (
                    "403 Forbidden",
                    json!({ "error": "namespace is not permitted by allowed_namespaces" }),
                );
            }
            Some(ns_seg.to_owned())
        };

        if let Err(err) = ensure_cluster_connected(ctx, &cid, cancel).await {
            return map_connect_error_status(&err);
        }

        let key = ObjectKey {
            cluster_id: cid.clone(),
            kind: kind_ref_for_name(kind_name),
            namespace: ns_opt,
            name: res_name.to_owned(),
            uid: ResourceUid::default(),
        };
        let events = match run_backend_collect_events(
            &ctx.backend,
            CoreCommand::FetchResourceFull {
                key,
                strip_managed_fields: true,
            },
            cancel,
        )
        .await
        {
            Ok(evs) => evs,
            Err(err) => {
                let status = if err.kind == ErrorKind::NotFound {
                    "404 Not Found"
                } else {
                    "500 Internal Server Error"
                };
                return (
                    status,
                    json!({ "error": SafetyGuard::redact_text_secrets(&err.message) }),
                );
            }
        };

        let loaded = events.into_iter().find_map(|ev| match ev {
            CoreEvent::ResourceFullLoaded { yaml, raw_json, .. } => Some((yaml, raw_json)),
            _ => None,
        });
        let Some((yaml, raw_json)) = loaded else {
            return (
                "404 Not Found",
                json!({ "error": format!("resource `{kind_name}/{res_name}` not found") }),
            );
        };
        // Unconditionally redact Kubernetes Secrets, Pod env values, Helm release ConfigMaps,
        // ExternalSecret/SealedSecret payloads, caBundle, and inline credentials consistently
        // across both `object` and `yaml`.
        let (ro_json, _) = crate::k8s_ro_proxy::redact_k8s_json_for_ro_proxy(&raw_json);
        let safe_json = SafetyGuard::redact_json_secrets(&ro_json);
        let rendered_yaml = if safe_json.is_object() {
            clustivo_k8s::codec::json_to_yaml(&safe_json).unwrap_or_else(|_| yaml.clone())
        } else {
            yaml.clone()
        };
        let safe_yaml =
            SafetyGuard::redact_text_secrets(&SafetyGuard::redact_yaml_secrets(&rendered_yaml));
        return (
            "200 OK",
            json!({
                "cluster_id": cid.as_str(),
                "kind": kind_name,
                "name": res_name,
                "yaml": safe_yaml,
                "object": safe_json,
            }),
        );
    }

    // GET /api/v1/clusters/{id}/pulse
    if req.method == "GET"
        && segments.len() == 5
        && segments[0] == "api"
        && segments[1] == "v1"
        && segments[2] == "clusters"
        && segments[4] == "pulse"
    {
        let cid = ClusterId::from(segments[3].as_str());
        if !cluster_allowed(&cid, &ctx.config) {
            return (
                "403 Forbidden",
                json!({ "error": "cluster is not permitted by allowed_clusters" }),
            );
        }
        if let Err(err) = ensure_cluster_connected(ctx, &cid, cancel).await {
            return map_connect_error_status(&err);
        }
        let cp_evs = run_backend_collect_events(
            &ctx.backend,
            CoreCommand::ProbeControlPlane {
                cluster_id: cid.clone(),
            },
            cancel,
        )
        .await
        .unwrap_or_default();
        let single_allowed_ns = (ctx.config.allowed_namespaces.len() == 1)
            .then(|| ctx.config.allowed_namespaces[0].clone());
        let inc_evs = run_backend_collect_events(
            &ctx.backend,
            CoreCommand::BuildIncidents {
                cluster_id: cid.clone(),
                namespace: single_allowed_ns,
            },
            cancel,
        )
        .await
        .unwrap_or_default();
        let san_evs = run_backend_collect_events(
            &ctx.backend,
            CoreCommand::RunSanitizer {
                cluster_id: cid.clone(),
            },
            cancel,
        )
        .await
        .unwrap_or_default();

        let cp = cp_evs.into_iter().find_map(|e| match e {
            CoreEvent::ControlPlaneUpdated { health, .. } => Some(health),
            _ => None,
        });
        let mut incidents = inc_evs
            .into_iter()
            .find_map(|e| match e {
                CoreEvent::IncidentsReady(list) => Some(list),
                _ => None,
            })
            .unwrap_or_default();
        let mut sanitizer = san_evs.into_iter().find_map(|e| match e {
            CoreEvent::SanitizerCompleted(rep) => Some(rep),
            _ => None,
        });
        if !ctx.config.allowed_namespaces.is_empty() {
            for inc in &mut incidents {
                if inc.root_candidate.as_ref().is_some_and(|rc| {
                    !rc.namespace
                        .as_deref()
                        .is_some_and(|ns| namespace_allowed(ns, &ctx.config))
                }) {
                    inc.root_candidate = None;
                }
                inc.affected_resources.retain(|k| {
                    k.namespace
                        .as_deref()
                        .is_some_and(|ns| namespace_allowed(ns, &ctx.config))
                });
            }
            incidents
                .retain(|inc| inc.root_candidate.is_some() || !inc.affected_resources.is_empty());
            if let Some(ref mut rep) = sanitizer {
                rep.findings.retain(|f| {
                    f.target
                        .namespace
                        .as_deref()
                        .is_some_and(|ns| namespace_allowed(ns, &ctx.config))
                });
            }
        }
        let effective_ro = cluster_effective_read_only(ctx, &cid, &app_cfg, cancel).await;

        return (
            "200 OK",
            json!({
                "cluster_id": cid.as_str(),
                "effective_read_only": effective_ro,
                "control_plane_ready": cp.as_ref().is_some_and(|h| h.readyz_ok),
                "control_plane": cp,
                "sanitizer_score": sanitizer.as_ref().map(|s| s.score),
                "sanitizer_findings_count": sanitizer.as_ref().map_or(0, |s| s.findings.len()),
                "incidents": incidents,
            }),
        );
    }

    // POST /api/v1/clusters/{id}/actions/{action} (strictly gated by effective_read_only!)
    if req.method == "POST"
        && segments.len() == 6
        && segments[0] == "api"
        && segments[1] == "v1"
        && segments[2] == "clusters"
        && segments[4] == "actions"
    {
        let cid = ClusterId::from(segments[3].as_str());
        if !cluster_allowed(&cid, &ctx.config) {
            return (
                "403 Forbidden",
                json!({ "error": "cluster is not permitted by allowed_clusters" }),
            );
        }
        let effective_ro = cluster_effective_read_only(ctx, &cid, &app_cfg, cancel).await;
        if effective_ro {
            return (
                "403 Forbidden",
                json!({ "error": "mutation blocked: web console or cluster is in read-only mode" }),
            );
        }
        let action = segments[5].as_str();
        let body_json: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => {
                return (
                    "400 Bad Request",
                    json!({ "error": format!("invalid action JSON payload: {e}") }),
                );
            }
        };
        let ns = body_json
            .get("namespace")
            .and_then(Value::as_str)
            .unwrap_or("default");
        if !namespace_allowed(ns, &ctx.config) {
            return (
                "403 Forbidden",
                json!({ "error": "namespace is not permitted by allowed_namespaces" }),
            );
        }
        let name = body_json
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let kind_str = body_json
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("Deployment");
        if name.is_empty() {
            return (
                "400 Bad Request",
                json!({ "error": "missing required field `name`" }),
            );
        }
        let key = ObjectKey {
            cluster_id: cid.clone(),
            kind: kind_ref_for_name(kind_str),
            namespace: Some(ns.to_owned()),
            name: name.to_owned(),
            uid: ResourceUid::default(),
        };
        let cmd = match action {
            "restart" => CoreCommand::RolloutRestart { key },
            "scale" => {
                let Some(replicas) = body_json
                    .get("replicas")
                    .and_then(Value::as_i64)
                    .and_then(|n| i32::try_from(n).ok())
                else {
                    return (
                        "400 Bad Request",
                        json!({ "error": "missing integer field `replicas`" }),
                    );
                };
                if replicas < 0 {
                    return (
                        "400 Bad Request",
                        json!({ "error": "`replicas` must be a non-negative integer" }),
                    );
                }
                CoreCommand::ScaleWorkload { key, replicas }
            }
            _ => {
                return (
                    "404 Not Found",
                    json!({ "error": format!("unsupported web action `{action}`") }),
                );
            }
        };
        if let Err(err) = SafetyGuard::check_command(&cmd, &app_cfg) {
            return (
                "403 Forbidden",
                json!({ "error": SafetyGuard::redact_text_secrets(&err.message) }),
            );
        }
        if let Err(err) = ensure_cluster_connected(ctx, &cid, cancel).await {
            return map_connect_error_status(&err);
        }
        return match run_backend_collect_events(&ctx.backend, cmd, cancel).await {
            Ok(_) => (
                "200 OK",
                json!({ "ok": true, "action": action, "target": format!("{ns}/{name}") }),
            ),
            Err(err) => {
                let status =
                    if matches!(err.kind, ErrorKind::ReadOnlyBlocked | ErrorKind::Forbidden) {
                        "403 Forbidden"
                    } else {
                        "400 Bad Request"
                    };
                (
                    status,
                    json!({ "error": SafetyGuard::redact_text_secrets(&err.message) }),
                )
            }
        };
    }

    ("404 Not Found", json!({ "error": "endpoint not found" }))
}

#[allow(clippy::too_many_arguments)]
async fn handle_sse_pod_logs(
    stream: &mut WebStream,
    ctx: &Arc<WebRequestContext>,
    cluster_raw: &str,
    ns: &str,
    pod: &str,
    query: &BTreeMap<String, String>,
    io_timeout: Duration,
    cancel: &CancellationToken,
) -> Result<(), std::io::Error> {
    let cid = ClusterId::from(cluster_raw);
    if !cluster_allowed(&cid, &ctx.config) {
        return write_json_response(
            stream,
            "403 Forbidden",
            &json!({ "error": "cluster is not permitted by allowed_clusters" }),
            io_timeout,
            cancel,
        )
        .await;
    }
    if !namespace_allowed(ns, &ctx.config) {
        return write_json_response(
            stream,
            "403 Forbidden",
            &json!({ "error": "namespace is not permitted by allowed_namespaces" }),
            io_timeout,
            cancel,
        )
        .await;
    }
    if let Err(err) = ensure_cluster_connected(ctx, &cid, cancel).await {
        let (status, payload) = map_connect_error_status(&err);
        return write_json_response(stream, status, &payload, io_timeout, cancel).await;
    }

    let sse_head = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: text/event-stream; charset=utf-8\r\n\
         Cache-Control: no-store\r\n\
         Content-Security-Policy: {SECURITY_CSP_HEADER}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: no-referrer\r\n\
         X-Frame-Options: DENY\r\n\
         Connection: close\r\n\r\n"
    );
    write_all_bounded(stream, sse_head.as_bytes(), io_timeout, cancel).await?;
    flush_bounded(stream, io_timeout, cancel).await?;

    let parse_bool_query = |key: &str, default_val: bool| -> bool {
        query
            .get(key)
            .map(|v| match v.trim().to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" | "on" => true,
                "0" | "false" | "no" | "off" => false,
                _ => default_val,
            })
            .unwrap_or(default_val)
    };
    let follow = parse_bool_query("follow", true);
    let previous = parse_bool_query("previous", false);
    let container = query
        .get("container")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let tail_lines = query
        .get("tail")
        .and_then(|v| v.trim().parse::<i64>().ok())
        .map(|n| n.clamp(1, 10_000))
        .unwrap_or(200);

    let stream_id = LogStreamId::new(format!(
        "web-sse-{}",
        WEB_STREAM_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let spec = LogStreamSpec {
        stream_id: stream_id.clone(),
        cluster_id: cid,
        namespace: ns.to_owned(),
        target: LogTarget::Pod {
            name: pod.to_owned(),
            container,
        },
        follow,
        previous,
        timestamps: true,
        tail_lines: Some(tail_lines),
        since_seconds: None,
        max_concurrent_streams: 4,
        include_init_containers: false,
        watch_rollout: false,
        additional_namespaces: Vec::new(),
        additional_cluster_ids: Vec::new(),
    };

    let (tx, mut rx) = mpsc::channel(64);
    let backend = Arc::clone(&ctx.backend);
    let stream_cancel = cancel.child_token();
    let exec_cancel = stream_cancel.clone();
    let exec_task = tokio::spawn(async move {
        drop(
            backend
                .execute(CoreCommand::StartLogStream(Box::new(spec)), tx, exec_cancel)
                .await,
        );
    });

    let deadline = tokio::time::sleep(WEB_SSE_MAX_DURATION);
    tokio::pin!(deadline);
    let mut keepalive = tokio::time::interval(Duration::from_secs(15));
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Consume the immediate first tick so heartbeats fire after 15s of inactivity.
    keepalive.tick().await;

    'sse: loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break 'sse,
            () = &mut deadline => break 'sse,
            ev = rx.recv() => {
                let Some(event) = ev else { break 'sse; };
                if let CoreEvent::LogChunkReceived(chunk) = event {
                    for line in chunk.lines {
                        let safe_text = SafetyGuard::redact_text_secrets(&line.plain_text);
                        let frame = json!({
                            "pod": line.pod_name,
                            "container": line.container_name,
                            "timestamp": line.timestamp_rfc3339,
                            "text": safe_text,
                        });
                        let payload = format!("data: {frame}\n\n");
                        if write_all_bounded(stream, payload.as_bytes(), io_timeout, cancel).await.is_err() {
                            break 'sse;
                        }
                    }
                    if flush_bounded(stream, io_timeout, cancel).await.is_err() {
                        break 'sse;
                    }
                }
            }
            _ = keepalive.tick() => {
                if write_all_bounded(stream, b": keepalive\n\n", io_timeout, cancel).await.is_err()
                    || flush_bounded(stream, io_timeout, cancel).await.is_err()
                {
                    break 'sse;
                }
            }
        }
    }

    stream_cancel.cancel();
    drop(exec_task.await);
    let (stop_tx, _) = mpsc::channel(4);
    drop(
        ctx.backend
            .execute(
                CoreCommand::StopLogStream { stream_id },
                stop_tx,
                CancellationToken::new(),
            )
            .await,
    );
    Ok(())
}

fn kind_ref_for_name(raw_kind: &str) -> ResourceKindRef {
    match raw_kind.trim().to_ascii_lowercase().as_str() {
        "pod" | "pods" => ResourceKindRef::pod(),
        "deployment" | "deployments" => ResourceKindRef::deployment(),
        "service" | "services" => ResourceKindRef::service(),
        "node" | "nodes" => ResourceKindRef::node(),
        "event" | "events" => ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "Event".to_owned(),
            plural: "events".to_owned(),
            namespaced: true,
            short_names: vec!["ev".to_owned()],
            category: ResourceCategory::Cluster,
        },
        "secret" | "secrets" => ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "Secret".to_owned(),
            plural: "secrets".to_owned(),
            namespaced: true,
            short_names: vec!["sec".to_owned()],
            category: ResourceCategory::Config,
        },
        "configmap" | "configmaps" => ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "ConfigMap".to_owned(),
            plural: "configmaps".to_owned(),
            namespaced: true,
            short_names: vec!["cm".to_owned()],
            category: ResourceCategory::Config,
        },
        "ingress" | "ingresses" => ResourceKindRef {
            group: "networking.k8s.io".to_owned(),
            version: "v1".to_owned(),
            kind: "Ingress".to_owned(),
            plural: "ingresses".to_owned(),
            namespaced: true,
            short_names: vec!["ing".to_owned()],
            category: ResourceCategory::Networking,
        },
        "statefulset" | "statefulsets" | "sts" => ResourceKindRef {
            group: "apps".to_owned(),
            version: "v1".to_owned(),
            kind: "StatefulSet".to_owned(),
            plural: "statefulsets".to_owned(),
            namespaced: true,
            short_names: vec!["sts".to_owned()],
            category: ResourceCategory::Workloads,
        },
        "daemonset" | "daemonsets" | "ds" => ResourceKindRef {
            group: "apps".to_owned(),
            version: "v1".to_owned(),
            kind: "DaemonSet".to_owned(),
            plural: "daemonsets".to_owned(),
            namespaced: true,
            short_names: vec!["ds".to_owned()],
            category: ResourceCategory::Workloads,
        },
        "replicaset" | "replicasets" | "rs" => ResourceKindRef {
            group: "apps".to_owned(),
            version: "v1".to_owned(),
            kind: "ReplicaSet".to_owned(),
            plural: "replicasets".to_owned(),
            namespaced: true,
            short_names: vec!["rs".to_owned()],
            category: ResourceCategory::Workloads,
        },
        "job" | "jobs" => ResourceKindRef {
            group: "batch".to_owned(),
            version: "v1".to_owned(),
            kind: "Job".to_owned(),
            plural: "jobs".to_owned(),
            namespaced: true,
            short_names: Vec::new(),
            category: ResourceCategory::Workloads,
        },
        "cronjob" | "cronjobs" | "cj" => ResourceKindRef {
            group: "batch".to_owned(),
            version: "v1".to_owned(),
            kind: "CronJob".to_owned(),
            plural: "cronjobs".to_owned(),
            namespaced: true,
            short_names: vec!["cj".to_owned()],
            category: ResourceCategory::Workloads,
        },
        "role" | "roles" => ResourceKindRef {
            group: "rbac.authorization.k8s.io".to_owned(),
            version: "v1".to_owned(),
            kind: "Role".to_owned(),
            plural: "roles".to_owned(),
            namespaced: true,
            short_names: Vec::new(),
            category: ResourceCategory::Rbac,
        },
        "rolebinding" | "rolebindings" => ResourceKindRef {
            group: "rbac.authorization.k8s.io".to_owned(),
            version: "v1".to_owned(),
            kind: "RoleBinding".to_owned(),
            plural: "rolebindings".to_owned(),
            namespaced: true,
            short_names: Vec::new(),
            category: ResourceCategory::Rbac,
        },
        "clusterrole" | "clusterroles" => ResourceKindRef {
            group: "rbac.authorization.k8s.io".to_owned(),
            version: "v1".to_owned(),
            kind: "ClusterRole".to_owned(),
            plural: "clusterroles".to_owned(),
            namespaced: false,
            short_names: Vec::new(),
            category: ResourceCategory::Rbac,
        },
        "clusterrolebinding" | "clusterrolebindings" => ResourceKindRef {
            group: "rbac.authorization.k8s.io".to_owned(),
            version: "v1".to_owned(),
            kind: "ClusterRoleBinding".to_owned(),
            plural: "clusterrolebindings".to_owned(),
            namespaced: false,
            short_names: Vec::new(),
            category: ResourceCategory::Rbac,
        },
        "namespace" | "namespaces" | "ns" => ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "Namespace".to_owned(),
            plural: "namespaces".to_owned(),
            namespaced: false,
            short_names: vec!["ns".to_owned()],
            category: ResourceCategory::Cluster,
        },
        "serviceaccount" | "serviceaccounts" | "sa" => ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "ServiceAccount".to_owned(),
            plural: "serviceaccounts".to_owned(),
            namespaced: true,
            short_names: vec!["sa".to_owned()],
            category: ResourceCategory::Rbac,
        },
        "persistentvolumeclaim" | "persistentvolumeclaims" | "pvc" => ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "PersistentVolumeClaim".to_owned(),
            plural: "persistentvolumeclaims".to_owned(),
            namespaced: true,
            short_names: vec!["pvc".to_owned()],
            category: ResourceCategory::Storage,
        },
        "networkpolicy" | "networkpolicies" | "netpol" => ResourceKindRef {
            group: "networking.k8s.io".to_owned(),
            version: "v1".to_owned(),
            kind: "NetworkPolicy".to_owned(),
            plural: "networkpolicies".to_owned(),
            namespaced: true,
            short_names: vec!["netpol".to_owned()],
            category: ResourceCategory::Networking,
        },
        "horizontalpodautoscaler" | "horizontalpodautoscalers" | "hpa" => ResourceKindRef {
            group: "autoscaling".to_owned(),
            version: "v2".to_owned(),
            kind: "HorizontalPodAutoscaler".to_owned(),
            plural: "horizontalpodautoscalers".to_owned(),
            namespaced: true,
            short_names: vec!["hpa".to_owned()],
            category: ResourceCategory::Workloads,
        },
        other => ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: raw_kind.trim().to_owned(),
            plural: format!("{other}s"),
            namespaced: true,
            short_names: Vec::new(),
            category: ResourceCategory::Custom,
        },
    }
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
                && let Ok(val) = u8::from_str_radix(hex_str, 16)
            {
                out.push(val);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;

    use clustivo_types::{RedactedSecret, WebAuthMode, WebServerConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use super::{CidrNet, WebConsoleServer, ip_matches_trusted_cidrs, validate_web_server_config};
    use crate::MockCoreBackend;

    #[test]
    fn cidr_matcher_handles_ipv4_ipv6_and_mapped_addresses() {
        let cidrs = vec![
            CidrNet::parse("127.0.0.1/32").unwrap(),
            CidrNet::parse("10.24.0.0/16").unwrap(),
            CidrNet::parse("::1/128").unwrap(),
        ];
        assert!(ip_matches_trusted_cidrs(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            &cidrs
        ));
        assert!(ip_matches_trusted_cidrs(
            IpAddr::V4(Ipv4Addr::new(10, 24, 9, 42)),
            &cidrs
        ));
        assert!(!ip_matches_trusted_cidrs(
            IpAddr::V4(Ipv4Addr::new(10, 25, 0, 1)),
            &cidrs
        ));
        assert!(ip_matches_trusted_cidrs(
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            &cidrs
        ));
        assert!(ip_matches_trusted_cidrs(
            IpAddr::V6(Ipv4Addr::new(127, 0, 0, 1).to_ipv6_mapped()),
            &cidrs
        ));
        assert!(CidrNet::parse("10.0.0.0/33").is_err());
    }

    #[test]
    fn fail_closed_validation_rejects_remote_bind_and_weak_auth() {
        // Non-loopback without allow_remote fails closed.
        let cfg = WebServerConfig {
            bind_address: "0.0.0.0:8787".to_owned(),
            allow_remote: false,
            ..WebServerConfig::default()
        };
        assert!(validate_web_server_config(&cfg).is_err());

        // allow_remote with short or missing bearer token fails closed.
        let cfg_no_auth = WebServerConfig {
            bind_address: "0.0.0.0:8787".to_owned(),
            allow_remote: true,
            auth_mode: WebAuthMode::BearerToken,
            auth_token: Some(RedactedSecret::new("short-token")),
            ..WebServerConfig::default()
        };
        assert!(validate_web_server_config(&cfg_no_auth).is_err());

        // allow_remote with >=24 char token succeeds.
        let cfg_ok = WebServerConfig {
            bind_address: "0.0.0.0:8787".to_owned(),
            allow_remote: true,
            auth_mode: WebAuthMode::BearerToken,
            auth_token: Some(RedactedSecret::new("this-is-a-strong-24-plus-char-token")),
            ..WebServerConfig::default()
        };
        assert!(validate_web_server_config(&cfg_ok).is_ok());

        // allow_remote with OidcProxyHeader requires non-empty oidc_user_header + trusted CIDRs.
        let cfg_oidc_bad = WebServerConfig {
            bind_address: "0.0.0.0:8787".to_owned(),
            allow_remote: true,
            auth_mode: WebAuthMode::OidcProxyHeader,
            oidc_user_header: Some("X-Forwarded-User".to_owned()),
            trusted_proxy_cidrs: Vec::new(),
            ..WebServerConfig::default()
        };
        assert!(validate_web_server_config(&cfg_oidc_bad).is_err());
    }

    #[tokio::test]
    async fn web_server_enforces_host_csrf_auth_read_only_and_serves_assets() {
        let server = WebConsoleServer::new();
        let backend = Arc::new(MockCoreBackend::new());
        let state = server
            .start(
                WebServerConfig {
                    enabled: true,
                    bind_address: "127.0.0.1:0".to_owned(),
                    allow_remote: false,
                    read_only: true,
                    auth_mode: WebAuthMode::BearerToken,
                    ..WebServerConfig::default()
                },
                backend,
            )
            .await
            .unwrap();
        assert!(state.running);
        let addr = state.bind_address.clone();
        let token = server.active_auth_token().unwrap();
        assert_eq!(token.len(), 64);

        async fn send_http(addr: &str, raw: &str) -> String {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(raw.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            String::from_utf8_lossy(&buf).into_owned()
        }

        // 1. Embedded index asset served with strict CSP & nosniff headers.
        let idx = send_http(
            &addr,
            &format!("GET / HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(idx.starts_with("HTTP/1.1 200 OK"), "{idx}");
        assert!(idx.contains("Content-Security-Policy: default-src 'self'"));
        assert!(idx.contains("X-Content-Type-Options: nosniff"));
        assert!(idx.contains("Clustivo Web Console"));

        // 2. DNS-rebinding Host rejected with 403.
        let rebind = send_http(
            &addr,
            &format!(
                "GET /api/v1/clusters HTTP/1.1\r\nHost: evil.attacker.example\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(rebind.starts_with("HTTP/1.1 403 Forbidden"), "{rebind}");

        // 3. Authenticated clusters query succeeds with Cache-Control: no-store.
        let clusters = send_http(
            &addr,
            &format!(
                "GET /api/v1/clusters HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(clusters.starts_with("HTTP/1.1 200 OK"), "{clusters}");
        assert!(clusters.contains("Cache-Control: no-store"));

        // 4. POST action blocked in read_only mode with 403.
        let body = r#"{"namespace":"default","name":"web","kind":"Deployment"}"#;
        let ro_post = send_http(
            &addr,
            &format!(
                "POST /api/v1/clusters/dev-local/actions/restart HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nX-Clustivo-CSRF: 1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(ro_post.starts_with("HTTP/1.1 403 Forbidden"), "{ro_post}");

        // 5. DR-13: Cross-port and cross-scheme Origin rejected with 403, exact same origin allowed.
        let cross_port = send_http(
            &addr,
            &format!(
                "GET /api/v1/clusters HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://127.0.0.1:3000\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(
            cross_port.starts_with("HTTP/1.1 403 Forbidden"),
            "cross-port Origin must be rejected: {cross_port}"
        );
        let cross_scheme = send_http(
            &addr,
            &format!(
                "GET /api/v1/clusters HTTP/1.1\r\nHost: {addr}\r\nOrigin: https://{addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(
            cross_scheme.starts_with("HTTP/1.1 403 Forbidden"),
            "cross-scheme Origin must be rejected: {cross_scheme}"
        );
        let same_origin = send_http(
            &addr,
            &format!(
                "GET /api/v1/clusters HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(
            same_origin.starts_with("HTTP/1.1 200 OK"),
            "exact same-origin must succeed: {same_origin}"
        );

        // 6. DR-13: Duplicate Host or Content-Length rejected with 400 Bad Request.
        let dup_host = send_http(
            &addr,
            &format!(
                "GET /api/v1/clusters HTTP/1.1\r\nHost: {addr}\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(
            dup_host.starts_with("HTTP/1.1 400 Bad Request"),
            "duplicate Host must return 400: {dup_host}"
        );
        let dup_cl = send_http(
            &addr,
            &format!(
                "POST /api/v1/clusters/dev-local/actions/restart HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 2\r\nContent-Length: 2\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n{{}}"
            ),
        )
        .await;
        assert!(
            dup_cl.starts_with("HTTP/1.1 400 Bad Request"),
            "duplicate Content-Length must return 400: {dup_cl}"
        );

        server.stop_async().await;
    }

    #[test]
    fn dr08_and_dr37_bearer_or_oidc_weak_token_and_kind_ref_mappings() {
        // DR-08: BearerOrOidcProxy with allow_remote=true must reject short auth_token even when OIDC is configured.
        let weak_hybrid = WebServerConfig {
            bind_address: "0.0.0.0:8787".to_owned(),
            allow_remote: true,
            auth_mode: WebAuthMode::BearerOrOidcProxy,
            auth_token: Some(RedactedSecret::new("short")),
            oidc_user_header: Some("X-Forwarded-User".to_owned()),
            trusted_proxy_cidrs: vec!["127.0.0.1/32".to_owned()],
            ..WebServerConfig::default()
        };
        assert!(validate_web_server_config(&weak_hybrid).is_err());

        // DR-08: BearerOrOidcProxy with allow_remote=true and None auth_token + valid OIDC succeeds.
        let oidc_only_hybrid = WebServerConfig {
            auth_token: None,
            ..weak_hybrid
        };
        assert!(validate_web_server_config(&oidc_only_hybrid).is_ok());

        // DR-37: apps/v1, batch/v1, and rbac.authorization.k8s.io/v1 mappings in kind_ref_for_name.
        let sts = super::kind_ref_for_name("StatefulSet");
        assert_eq!(sts.group, "apps");
        assert_eq!(sts.version, "v1");
        assert_eq!(sts.plural, "statefulsets");
        let ds = super::kind_ref_for_name("DaemonSet");
        assert_eq!(ds.group, "apps");
        let job = super::kind_ref_for_name("Job");
        assert_eq!(job.group, "batch");
        let cj = super::kind_ref_for_name("CronJob");
        assert_eq!(cj.group, "batch");
        let cr = super::kind_ref_for_name("ClusterRole");
        assert_eq!(cr.group, "rbac.authorization.k8s.io");
        assert!(!cr.namespaced);
    }

    #[tokio::test]
    async fn dr08_and_dr37_tenant_scoping_and_negative_replicas_rejection() {
        use crate::CoreBackend;
        use clustivo_types::{
            AppErrorLogEntry, AppErrorLogOrigin, AppErrorSeverity, AppErrorSource, ClusterId,
            CoreCommand,
        };
        use tokio::sync::mpsc;
        use tokio_util::sync::CancellationToken;

        let backend = Arc::new(MockCoreBackend::new());
        // Record two error logs: one for allowed cluster `dev-local` and one for `prod-cluster`.
        for (cid, msg) in [
            ("dev-local", "dev error"),
            ("prod-cluster", "prod secret error"),
        ] {
            let (tx, _rx) = mpsc::channel(8);
            backend
                .execute(
                    CoreCommand::RecordAppErrorLog {
                        entry: Box::new(AppErrorLogEntry {
                            id: 0,
                            timestamp_epoch_ms: 1_750_000_000_000,
                            severity: AppErrorSeverity::Error,
                            source: AppErrorSource::Core,
                            target: "test".to_owned(),
                            error_kind: None,
                            error_code: None,
                            os_errno: None,
                            cluster_id: Some(ClusterId::new(cid)),
                            message: msg.to_owned(),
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
                    },
                    tx,
                    CancellationToken::new(),
                )
                .await
                .unwrap();
        }

        let server = WebConsoleServer::new();
        let state = server
            .start(
                WebServerConfig {
                    enabled: true,
                    bind_address: "127.0.0.1:0".to_owned(),
                    allow_remote: false,
                    read_only: false,
                    auth_mode: WebAuthMode::BearerToken,
                    allowed_clusters: vec![ClusterId::new("dev-local")],
                    ..WebServerConfig::default()
                },
                backend.clone(),
            )
            .await
            .unwrap();
        let addr = state.bind_address.clone();
        let token = server.active_auth_token().unwrap();

        async fn send_http(addr: &str, raw: &str) -> String {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(raw.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            String::from_utf8_lossy(&buf).into_owned()
        }

        // DR-08: error-logs must filter out prod-cluster when allowed_clusters = [dev-local].
        let logs = send_http(
            &addr,
            &format!(
                "GET /api/v1/error-logs HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(logs.starts_with("HTTP/1.1 200 OK"), "{logs}");
        assert!(logs.contains("dev error"), "{logs}");
        assert!(!logs.contains("prod secret error"), "{logs}");

        // DR-37: negative replicas must be rejected with 400 Bad Request.
        let neg_body = r#"{"namespace":"default","name":"web","kind":"Deployment","replicas":-5}"#;
        let neg_resp = send_http(
            &addr,
            &format!(
                "POST /api/v1/clusters/dev-local/actions/scale HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nX-Clustivo-CSRF: 1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{neg_body}",
                neg_body.len()
            ),
        )
        .await;
        assert!(
            neg_resp.starts_with("HTTP/1.1 400 Bad Request"),
            "negative replicas must return 400: {neg_resp}"
        );

        server.stop_async().await;
    }

    #[tokio::test]
    async fn web_server_auto_connects_disconnected_cluster_before_resource_and_yaml_queries() {
        use std::collections::HashSet;
        use std::sync::RwLock;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use async_trait::async_trait;
        use clustivo_platform::StandardPaths;
        use clustivo_types::{
            AppConfig, AppError, ClusterId, CoreCommand, CoreEvent, ErrorKind, PlatformProfile,
        };
        use tokio::sync::mpsc;
        use tokio_util::sync::CancellationToken;

        use crate::CoreBackend;

        struct RequireConnectBackend {
            inner: MockCoreBackend,
            connected: RwLock<HashSet<ClusterId>>,
            connect_calls: AtomicUsize,
        }

        #[async_trait]
        impl CoreBackend for RequireConnectBackend {
            async fn execute(
                &self,
                cmd: CoreCommand,
                events: mpsc::Sender<CoreEvent>,
                cancel: CancellationToken,
            ) -> Result<(), AppError> {
                match &cmd {
                    CoreCommand::ConnectCluster { cluster_id } => {
                        let cid = cluster_id.clone();
                        self.connect_calls.fetch_add(1, Ordering::SeqCst);
                        self.inner.execute(cmd, events, cancel).await?;
                        if let Ok(mut guard) = self.connected.write() {
                            guard.insert(cid);
                        }
                        Ok(())
                    }
                    CoreCommand::SweepAllResources { filter } => {
                        for cid in &filter.cluster_ids {
                            let is_conn = self
                                .connected
                                .read()
                                .map(|g| g.contains(cid))
                                .unwrap_or(false);
                            if !is_conn {
                                return Err(AppError::new(
                                    ErrorKind::Network,
                                    format!("cluster `{cid}` is not connected"),
                                ));
                            }
                        }
                        self.inner.execute(cmd, events, cancel).await
                    }
                    CoreCommand::FetchResourceFull { key, .. } => {
                        let is_conn = self
                            .connected
                            .read()
                            .map(|g| g.contains(&key.cluster_id))
                            .unwrap_or(false);
                        if !is_conn {
                            return Err(AppError::new(
                                ErrorKind::Network,
                                format!("cluster `{}` is not connected", key.cluster_id),
                            ));
                        }
                        self.inner.execute(cmd, events, cancel).await
                    }
                    _ => self.inner.execute(cmd, events, cancel).await,
                }
            }

            fn profile(&self) -> PlatformProfile {
                self.inner.profile()
            }

            fn config(&self) -> AppConfig {
                self.inner.config()
            }

            fn paths(&self) -> StandardPaths {
                self.inner.paths()
            }
        }

        let backend = Arc::new(RequireConnectBackend {
            inner: MockCoreBackend::new(),
            connected: RwLock::new(HashSet::new()),
            connect_calls: AtomicUsize::new(0),
        });

        let server = WebConsoleServer::new();
        let state = server
            .start(
                WebServerConfig {
                    enabled: true,
                    bind_address: "127.0.0.1:0".to_owned(),
                    allow_remote: false,
                    read_only: true,
                    auth_mode: WebAuthMode::BearerToken,
                    ..WebServerConfig::default()
                },
                backend.clone(),
            )
            .await
            .unwrap();
        let addr = state.bind_address.clone();
        let token = server.active_auth_token().unwrap();

        async fn send_http(addr: &str, raw: &str) -> String {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(raw.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            String::from_utf8_lossy(&buf).into_owned()
        }

        // Direct query to /resources/Pod on a freshly started backend MUST auto-connect once!
        let cid = crate::DEV_CLUSTER_ID;
        let pods_resp = send_http(
            &addr,
            &format!(
                "GET /api/v1/clusters/{cid}/resources/Pod HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(
            pods_resp.starts_with("HTTP/1.1 200 OK"),
            "expected 200 OK after auto-connect: {pods_resp}"
        );
        assert_eq!(backend.connect_calls.load(Ordering::SeqCst), 1);

        // Subsequent query must reuse the connected session without re-connecting.
        let pods_resp2 = send_http(
            &addr,
            &format!(
                "GET /api/v1/clusters/{cid}/resources/Pod HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(pods_resp2.starts_with("HTTP/1.1 200 OK"), "{pods_resp2}");
        assert_eq!(backend.connect_calls.load(Ordering::SeqCst), 1);

        server.stop_async().await;
    }

    #[tokio::test]
    async fn web_event_collector_reports_truncated_when_cap_exceeded() {
        use async_trait::async_trait;
        use clustivo_types::{AppError, CoreCommand, CoreEvent};
        use tokio::sync::mpsc;
        use tokio_util::sync::CancellationToken;

        use crate::CoreBackend;

        struct FloodBackend;

        #[async_trait]
        impl CoreBackend for FloodBackend {
            async fn execute(
                &self,
                _cmd: CoreCommand,
                events: mpsc::Sender<CoreEvent>,
                _cancel: CancellationToken,
            ) -> Result<(), AppError> {
                for _ in 0..(super::WEB_MAX_COLLECTED_EVENTS + 5) {
                    drop(events.send(CoreEvent::CatalogUpdated(Vec::new())).await);
                }
                Ok(())
            }

            fn profile(&self) -> clustivo_types::PlatformProfile {
                clustivo_types::PlatformProfile::default()
            }

            fn config(&self) -> clustivo_types::AppConfig {
                clustivo_types::AppConfig::default()
            }

            fn paths(&self) -> clustivo_platform::StandardPaths {
                clustivo_platform::StandardPaths::for_home(std::env::temp_dir())
            }
        }

        let backend: Arc<dyn CoreBackend> = Arc::new(FloodBackend);
        let (evs, truncated) = super::run_backend_collect_events_with_truncation(
            &backend,
            CoreCommand::ReloadKubeconfigs,
            &CancellationToken::new(),
        )
        .await
        .unwrap();
        assert!(truncated);
        assert_eq!(evs.len(), super::WEB_MAX_COLLECTED_EVENTS);
    }

    #[tokio::test]
    async fn web_resources_and_yaml_redact_pod_env_and_cabundle_consistently() {
        use async_trait::async_trait;
        use clustivo_types::{
            AppError, ClusterCatalogEntry, ClusterId, CoreCommand, CoreEvent, HealthLevel,
            ObjectKey, ResourceKindRef, ResourceRecord, ResourceUid, SweepAllResult,
            WebServerConfig,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;
        use tokio::sync::mpsc;
        use tokio_util::sync::CancellationToken;

        use crate::CoreBackend;

        struct RedactCheckBackend;

        #[async_trait]
        impl CoreBackend for RedactCheckBackend {
            async fn execute(
                &self,
                cmd: CoreCommand,
                events: mpsc::Sender<CoreEvent>,
                _cancel: CancellationToken,
            ) -> Result<(), AppError> {
                let cid = ClusterId::from(crate::DEV_CLUSTER_ID);
                let pod_json = serde_json::json!({
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "metadata": { "name": "api-pod", "namespace": "default" },
                    "spec": {
                        "containers": [{
                            "name": "app",
                            "env": [{ "name": "DB_PASSWORD", "value": "super-secret-db-pass" }]
                        }]
                    },
                    "webhooks": [{ "clientConfig": { "caBundle": "BASE64CASECRET==" } }]
                });
                match cmd {
                    CoreCommand::ReloadKubeconfigs => {
                        drop(
                            events
                                .send(CoreEvent::CatalogUpdated(vec![ClusterCatalogEntry {
                                    cluster_id: cid,
                                    context_name: "dev".to_owned(),
                                    ..ClusterCatalogEntry::default()
                                }]))
                                .await,
                        );
                    }
                    CoreCommand::ConnectCluster { cluster_id } => {
                        drop(
                            events
                                .send(CoreEvent::ClusterStateChanged {
                                    cluster_id,
                                    state: clustivo_types::ClusterConnectionState::Connected,
                                    version: None,
                                })
                                .await,
                        );
                    }
                    CoreCommand::SweepAllResources { .. } => {
                        let rec = ResourceRecord {
                            key: ObjectKey {
                                cluster_id: cid,
                                kind: ResourceKindRef {
                                    version: "v1".to_owned(),
                                    kind: "Pod".to_owned(),
                                    plural: "pods".to_owned(),
                                    namespaced: true,
                                    ..ResourceKindRef::default()
                                },
                                namespace: Some("default".to_owned()),
                                name: "api-pod".to_owned(),
                                uid: ResourceUid::new("uid-1"),
                            },
                            health: HealthLevel::Healthy,
                            summary_json: Some(Arc::new(pod_json)),
                            ..ResourceRecord::default()
                        };
                        drop(
                            events
                                .send(CoreEvent::SweepAllResourcesReady(SweepAllResult {
                                    records: vec![rec],
                                    scanned_kinds: 1,
                                    truncated: false,
                                }))
                                .await,
                        );
                    }
                    CoreCommand::FetchResourceFull { key, .. } => {
                        let raw_yaml = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api-pod\n  namespace: default\nspec:\n  containers:\n  - name: app\n    env:\n    - name: DB_PASSWORD\n      value: super-secret-db-pass\nwebhooks:\n- clientConfig:\n    caBundle: BASE64CASECRET==\n".to_owned();
                        drop(
                            events
                                .send(CoreEvent::ResourceFullLoaded {
                                    key: Box::new(key),
                                    yaml: raw_yaml,
                                    triage: None,
                                    used_by: Vec::new(),
                                    raw_json: pod_json,
                                })
                                .await,
                        );
                    }
                    _ => {}
                }
                Ok(())
            }

            fn profile(&self) -> clustivo_types::PlatformProfile {
                clustivo_types::PlatformProfile::default()
            }

            fn config(&self) -> clustivo_types::AppConfig {
                clustivo_types::AppConfig::default()
            }

            fn paths(&self) -> clustivo_platform::StandardPaths {
                clustivo_platform::StandardPaths::for_home(std::env::temp_dir())
            }
        }

        let server = super::WebConsoleServer::new();
        let backend: Arc<dyn CoreBackend> = Arc::new(RedactCheckBackend);
        let state = server
            .start(
                WebServerConfig {
                    enabled: true,
                    bind_address: "127.0.0.1:0".to_owned(),
                    allow_remote: false,
                    ..WebServerConfig::default()
                },
                backend,
            )
            .await
            .unwrap();
        let addr = state.bind_address.clone();
        let token = server.active_auth_token().unwrap();
        let cid = crate::DEV_CLUSTER_ID;

        async fn send_http(addr: &str, raw: &str) -> String {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(raw.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            String::from_utf8_lossy(&buf).into_owned()
        }

        let res_resp = send_http(
            &addr,
            &format!(
                "GET /api/v1/clusters/{cid}/resources/Pod HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(res_resp.starts_with("HTTP/1.1 200 OK"), "{res_resp}");
        assert!(!res_resp.contains("super-secret-db-pass"), "{res_resp}");
        assert!(!res_resp.contains("BASE64CASECRET=="), "{res_resp}");

        let yaml_resp = send_http(
            &addr,
            &format!(
                "GET /api/v1/clusters/{cid}/yaml/Pod/default/api-pod HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(yaml_resp.starts_with("HTTP/1.1 200 OK"), "{yaml_resp}");
        assert!(!yaml_resp.contains("super-secret-db-pass"), "{yaml_resp}");
        assert!(!yaml_resp.contains("BASE64CASECRET=="), "{yaml_resp}");

        server.stop_async().await;
    }
}

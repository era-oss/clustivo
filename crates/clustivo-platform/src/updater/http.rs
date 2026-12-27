//! Hardened pure-Rust HTTP/TLS client built on `ureq` (`rustls` + `rustls-platform-verifier`),
//! featuring DNS-rebinding-proof SSRF IP pinning, `ALLOWED_UPDATE_HOSTS` redirect pinning,
//! streaming byte caps, and cooperative [`CancellationToken`] abort.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::Duration;

use thiserror::Error;
use tokio_util::sync::CancellationToken;
use ureq::Agent;
use ureq::config::{Config, RedirectAuthHeaders};
use ureq::http::Uri;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{ConnectionDetails, Connector, DefaultConnector, NextTimeout};

/// Allowlisted GitHub Releases & CDN hosts permitted on every update API or download hop.
pub const ALLOWED_UPDATE_HOSTS: &[&str] = &[
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "codeload.github.com",
];

const STREAM_CHUNK_BYTES: usize = 16 * 1024;
const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Validates that `url` is a clean `https://` URL targeting one of [`ALLOWED_UPDATE_HOSTS`].
pub fn validate_https_update_url(url: &str, label: &str) -> Result<(), HttpClientError> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(HttpClientError::InvalidUrl(format!(
            "invalid or empty {label} URL"
        )));
    }
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err(HttpClientError::HttpsRequired(trimmed.to_owned()));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains(':') {
        return Err(HttpClientError::InvalidUrl(format!(
            "invalid {label} URL authority"
        )));
    }
    let host_lower = authority.to_ascii_lowercase();
    if !ALLOWED_UPDATE_HOSTS.contains(&host_lower.as_str()) {
        return Err(HttpClientError::RedirectHostNotAllowed { host: host_lower });
    }
    Ok(())
}

/// Outbound SSRF protection policy checked against all resolved destination IPs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SsrfPolicy {
    pub block_loopback: bool,
    pub block_private: bool,
    pub block_link_local: bool,
}

impl Default for SsrfPolicy {
    fn default() -> Self {
        Self::public_only()
    }
}

impl SsrfPolicy {
    /// Strict default policy permitting only globally routable public IPs.
    #[must_use]
    pub const fn public_only() -> Self {
        Self {
            block_loopback: true,
            block_private: true,
            block_link_local: true,
        }
    }

    /// Validates a single resolved destination IP address against this policy.
    pub fn check_ip(&self, ip: IpAddr) -> Result<(), &'static str> {
        let normalized = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
            v4 => v4,
        };
        if is_always_blocked_ip(normalized) {
            return Err(
                "non-routable, unspecified, multicast, or cloud-metadata IP blocked by SSRF policy",
            );
        }
        if is_link_local_ip(normalized) && self.block_link_local {
            return Err("link-local IP blocked by SSRF policy");
        }
        if is_loopback_ip(normalized) && self.block_loopback {
            return Err("loopback IP blocked by SSRF policy");
        }
        if is_private_or_shared_ip(normalized) && self.block_private {
            return Err("private or non-public IP blocked by SSRF policy");
        }
        Ok(())
    }
}

pub(crate) fn is_always_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let u = u32::from(v4);
            octets[0] == 0
                || v4.is_broadcast()
                || v4.is_multicast()
                || (octets[0] == 169 && octets[1] == 254)
                || v4 == Ipv4Addr::new(100, 100, 100, 200)
                || (u & 0xFFFF_FF00) == 0xC000_0000
                || v4.is_documentation()
                || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
                || octets[0] >= 240
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            v6.is_unspecified()
                || v6.is_multicast()
                || v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
                // RFC 3849 documentation (2001:db8::/32)
                || (segs[0] == 0x2001 && segs[1] == 0x0db8)
                // NAT64 well-known prefix (64:ff9b::/96)
                || (segs[0] == 0x0064
                    && segs[1] == 0xff9b
                    && segs[2] == 0
                    && segs[3] == 0
                    && segs[4] == 0
                    && segs[5] == 0)
                // NAT64 local-use prefix (64:ff9b:1::/48)
                || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001)
                // 6to4 (2002::/16)
                || segs[0] == 0x2002
                // Teredo (2001:0000::/32)
                || (segs[0] == 0x2001 && segs[1] == 0x0000)
                // Deprecated IPv4-compatible IPv6 (::/96, excluding ::1 loopback)
                || (segs[0..6] == [0; 6] && !v6.is_loopback())
                // RFC 6666 discard-only prefix (100::/64)
                || (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0)
                // RFC 5180 benchmarking (2001:2::/48)
                || (segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0x0000)
        }
    }
}

pub(crate) fn is_link_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    }
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

fn is_private_or_shared_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            v4.is_private() || (octets[0] == 100 && (octets[1] & 0xC0) == 64)
        }
        IpAddr::V6(v6) => (v6.segments()[0] & 0xFE00) == 0xFC00,
    }
}

/// Request options for [`execute`] and [`stream_to_writer`].
#[derive(Clone, Debug)]
pub struct HttpRequestOptions {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub timeout: Duration,
    pub connect_timeout: Option<Duration>,
    pub max_response_bytes: u64,
    pub max_redirects: u32,
    pub https_only: bool,
    pub ssrf_policy: SsrfPolicy,
    pub user_agent: String,
    pub allowed_redirect_hosts: Option<Vec<String>>,
    /// Optional explicit corporate proxy URL (`http://`, `https://`, `socks5://`, `socks5h://`).
    /// When `None`, direct connections are used without reading ambient proxy env vars.
    pub proxy_url: Option<String>,
}

impl HttpRequestOptions {
    /// Hardened defaults for GitHub Releases updater requests.
    #[must_use]
    pub fn updater_get(url: impl Into<String>, max_response_bytes: u64) -> Self {
        Self {
            url: url.into(),
            headers: Vec::new(),
            timeout: Duration::from_secs(30),
            connect_timeout: Some(Duration::from_secs(10)),
            max_response_bytes,
            max_redirects: 5,
            https_only: true,
            ssrf_policy: SsrfPolicy::public_only(),
            user_agent: concat!("clustivo/", env!("CARGO_PKG_VERSION")).to_owned(),
            allowed_redirect_hosts: Some(
                ALLOWED_UPDATE_HOSTS
                    .iter()
                    .map(|h| (*h).to_owned())
                    .collect(),
            ),
            proxy_url: None,
        }
    }

    /// Configures an optional explicit corporate proxy URL (`http://`, `https://`, `socks5://`,
    /// `socks5h://`) on these request options.
    #[must_use]
    pub fn with_proxy_url(mut self, proxy_url: Option<String>) -> Self {
        self.proxy_url = proxy_url;
        self
    }
}

/// Validates an explicit corporate proxy URL (`http://`, `https://`, `socks5://`, `socks5h://`)
/// without control characters or whitespace.
pub fn validate_proxy_url(raw: &str) -> Result<String, HttpClientError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(HttpClientError::InvalidUrl(
            "proxy URL must be non-empty without whitespace or control characters".to_owned(),
        ));
    }
    let uri: Uri = trimmed
        .parse()
        .map_err(|e| HttpClientError::InvalidUrl(format!("invalid proxy URL: {e}")))?;
    let Some(scheme) = uri.scheme_str() else {
        return Err(HttpClientError::InvalidUrl(
            "proxy URL missing scheme (expected http://, https://, socks5://, or socks5h://)"
                .to_owned(),
        ));
    };
    if !matches!(
        scheme.to_ascii_lowercase().as_str(),
        "http" | "https" | "socks5" | "socks5h"
    ) {
        return Err(HttpClientError::InvalidUrl(format!(
            "unsupported proxy URL scheme `{scheme}` (expected http, https, socks5, or socks5h)"
        )));
    }
    if uri.authority().is_none() || uri.host().is_none_or(str::is_empty) {
        return Err(HttpClientError::InvalidUrl(
            "proxy URL missing host".to_owned(),
        ));
    }
    let _ = ureq::Proxy::new(trimmed)
        .map_err(|e| HttpClientError::InvalidUrl(format!("invalid proxy URL: {e}")))?;
    Ok(trimmed.to_owned())
}

/// Buffered HTTP response returned by [`execute`].
#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Streaming HTTP response metadata returned by [`stream_to_writer`].
#[derive(Clone, Debug)]
pub struct HttpStreamSummary {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub bytes_written: u64,
}

/// Errors produced by the pure-Rust updater HTTP/TLS client.
#[derive(Debug, Error)]
pub enum HttpClientError {
    #[error("invalid HTTP URL: {0}")]
    InvalidUrl(String),
    #[error("HTTPS is required by policy for URL `{0}`")]
    HttpsRequired(String),
    #[error("SSRF policy blocked request to `{host}` ({ip}): {reason}")]
    SsrfBlocked {
        host: String,
        ip: IpAddr,
        reason: String,
    },
    #[error("HTTP redirect target host `{host}` is not allowed by redirect host policy")]
    RedirectHostNotAllowed { host: String },
    #[error("DNS resolution failed: {0}")]
    DnsResolutionFailed(String),
    #[error("HTTP request cancelled")]
    Cancelled,
    #[error("HTTP request timed out: {0}")]
    Timeout(String),
    #[error("too many HTTP redirects")]
    TooManyRedirects,
    #[error("HTTP response exceeded maximum size of {limit} bytes")]
    ResponseTooLarge { limit: u64 },
    #[error("TLS error: {0}")]
    Tls(String),
    #[error("HTTP status {status} from `{url}`")]
    HttpStatus {
        status: u16,
        url: String,
        retry_after_secs: Option<u64>,
    },
    #[error("HTTP transport error: {0}")]
    Transport(String),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

impl HttpClientError {
    /// Returns `true` when this error represents an offline / unreachable network condition.
    #[must_use]
    pub fn is_network_unavailable(&self) -> bool {
        match self {
            Self::DnsResolutionFailed(_) => true,
            Self::Io(io_err) => matches!(
                io_err.kind(),
                io::ErrorKind::NetworkDown
                    | io::ErrorKind::NetworkUnreachable
                    | io::ErrorKind::HostUnreachable
                    | io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::NotConnected
                    | io::ErrorKind::TimedOut
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::UnexpectedEof
            ),
            _ => false,
        }
    }

    /// Returns `true` when an idempotent GET request may safely be retried with backoff.
    ///
    /// Security/policy failures (SSRF, redirect host pinning, HTTPS-only, TLS, response size,
    /// cancellation) and permanent 4xx statuses are NEVER retryable.
    #[must_use]
    pub fn is_transient_retryable(&self) -> bool {
        match self {
            Self::Timeout(_) | Self::Transport(_) => true,
            Self::HttpStatus { status, .. } => matches!(*status, 408 | 500 | 502 | 503 | 504),
            Self::Io(io_err) => matches!(
                io_err.kind(),
                io::ErrorKind::TimedOut
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::Interrupted
            ),
            Self::InvalidUrl(_)
            | Self::HttpsRequired(_)
            | Self::SsrfBlocked { .. }
            | Self::RedirectHostNotAllowed { .. }
            | Self::DnsResolutionFailed(_)
            | Self::Cancelled
            | Self::TooManyRedirects
            | Self::ResponseTooLarge { .. }
            | Self::Tls(_) => false,
        }
    }
}

/// Parses an integer `Retry-After` response header (in seconds) if present and positive.
#[must_use]
pub fn parse_retry_after_secs(headers: &[(String, String)]) -> Option<u64> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("retry-after"))
        .and_then(|(_, v)| v.trim().parse::<u64>().ok())
        .filter(|secs| *secs > 0)
}

fn check_content_length_cap(
    headers: &[(String, String)],
    limit: u64,
) -> Result<(), HttpClientError> {
    if let Some(len) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse::<u64>().ok())
        && len > limit
    {
        return Err(HttpClientError::ResponseTooLarge { limit });
    }
    Ok(())
}

#[derive(Clone, Debug)]
enum ResolverRejection {
    Ssrf {
        host: String,
        ip: IpAddr,
        reason: String,
    },
    RedirectHostNotAllowed {
        host: String,
    },
}

#[derive(Debug)]
struct PolicyBlockedMarker(String);

impl fmt::Display for PolicyBlockedMarker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PolicyBlockedMarker {}

fn normalize_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return None;
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let no_dot = unbracketed.strip_suffix('.').unwrap_or(unbracketed);
    if no_dot.is_empty()
        || no_dot.starts_with('.')
        || no_dot.ends_with('.')
        || no_dot.contains("..")
    {
        return None;
    }
    Some(no_dot.to_ascii_lowercase())
}

/// Checks whether a redirect target `host` matches at least one entry in `allowed_hosts`.
#[must_use]
pub fn is_redirect_host_allowed(host: &str, allowed_hosts: &[String]) -> bool {
    let Some(host_lower) = normalize_host(host) else {
        return false;
    };
    allowed_hosts.iter().any(|pattern| {
        let trimmed = pattern.trim();
        if let Some(tail) = trimmed.strip_prefix('.') {
            let tail = tail.strip_suffix('.').unwrap_or(tail);
            if tail.is_empty() || tail.starts_with('.') || tail.contains("..") {
                return false;
            }
            let suffix = format!(".{}", tail.to_ascii_lowercase());
            host_lower.len() > suffix.len() && host_lower.ends_with(&suffix)
        } else {
            normalize_host(trimmed).is_some_and(|pat| pat == host_lower)
        }
    })
}

fn default_port_for_scheme(scheme: Option<&str>) -> u16 {
    match scheme.map(str::to_ascii_lowercase).as_deref() {
        Some("https") => 443,
        Some("socks5" | "socks5h") => 1080,
        _ => 80,
    }
}

fn check_redirect_uri_policy(
    uri: &Uri,
    https_only: bool,
    allowed_redirect_hosts: Option<&[String]>,
    rejection: &Arc<Mutex<Option<ResolverRejection>>>,
) -> Result<(), ureq::Error> {
    let host = uri.host().unwrap_or_default().to_owned();
    let is_https = https_only
        || uri
            .scheme_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("https"));
    if is_https
        && let Some(port) = uri.port_u16()
        && port != 443
    {
        let target = format!("{host}:{port}");
        let msg = format!("HTTPS redirect to non-443 port `{target}` is not allowed");
        if let Ok(mut guard) = rejection.lock() {
            *guard = Some(ResolverRejection::RedirectHostNotAllowed { host: target });
        }
        return Err(ureq::Error::Other(Box::new(PolicyBlockedMarker(msg))));
    }
    if let Some(allowed_hosts) = allowed_redirect_hosts
        && !is_redirect_host_allowed(&host, allowed_hosts)
    {
        let msg = format!("redirect host `{host}` is not allowed");
        if let Ok(mut guard) = rejection.lock() {
            *guard = Some(ResolverRejection::RedirectHostNotAllowed { host });
        }
        return Err(ureq::Error::Other(Box::new(PolicyBlockedMarker(msg))));
    }
    Ok(())
}

#[derive(Debug)]
struct SsrfSafeResolver {
    policy: SsrfPolicy,
    https_only: bool,
    allowed_redirect_hosts: Option<Vec<String>>,
    configured_proxy: Option<(String, u16)>,
    resolve_count: AtomicUsize,
    inner: DefaultResolver,
    rejection: Arc<Mutex<Option<ResolverRejection>>>,
}

impl SsrfSafeResolver {
    fn is_configured_proxy(&self, uri: &Uri) -> bool {
        let Some((ref proxy_host, proxy_port)) = self.configured_proxy else {
            return false;
        };
        let Some(host) = uri.host().and_then(normalize_host) else {
            return false;
        };
        let port = uri
            .port_u16()
            .unwrap_or_else(|| default_port_for_scheme(uri.scheme_str()));
        host == *proxy_host && port == proxy_port
    }
}

impl Resolver for SsrfSafeResolver {
    fn resolve(
        &self,
        uri: &Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let host = uri.host().unwrap_or_default().to_owned();
        if self.is_configured_proxy(uri) {
            let resolved = self.inner.resolve(uri, config, timeout)?;
            // Corporate proxies commonly sit on RFC1918 or loopback addresses, so allow
            // private/loopback IPs for the explicitly configured proxy host while still
            // blocking cloud-metadata, unspecified, multicast, and reserved ranges.
            for addr in &resolved {
                let normalized = match addr.ip() {
                    IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
                    v4 => v4,
                };
                if is_always_blocked_ip(normalized) {
                    let reason = "non-routable, unspecified, multicast, or cloud-metadata IP blocked by SSRF policy";
                    let msg = format!("SSRF blocked proxy `{host}` ({}): {reason}", addr.ip());
                    if let Ok(mut guard) = self.rejection.lock() {
                        *guard = Some(ResolverRejection::Ssrf {
                            host,
                            ip: addr.ip(),
                            reason: reason.to_owned(),
                        });
                    }
                    return Err(ureq::Error::Other(Box::new(PolicyBlockedMarker(msg))));
                }
            }
            return Ok(resolved);
        }

        let hop_index = self.resolve_count.fetch_add(1, Ordering::SeqCst);
        if hop_index > 0 {
            check_redirect_uri_policy(
                uri,
                self.https_only,
                self.allowed_redirect_hosts.as_deref(),
                &self.rejection,
            )?;
        }

        let resolved = self.inner.resolve(uri, config, timeout)?;
        for addr in &resolved {
            if let Err(reason) = self.policy.check_ip(addr.ip()) {
                let msg = format!("SSRF blocked `{host}` ({}): {reason}", addr.ip());
                if let Ok(mut guard) = self.rejection.lock() {
                    *guard = Some(ResolverRejection::Ssrf {
                        host,
                        ip: addr.ip(),
                        reason: reason.to_owned(),
                    });
                }
                return Err(ureq::Error::Other(Box::new(PolicyBlockedMarker(msg))));
            }
        }
        Ok(resolved)
    }
}

#[derive(Clone, Debug)]
struct SharedConnector(Arc<DefaultConnector>);

impl Connector<()> for SharedConnector {
    type Out = <DefaultConnector as Connector<()>>::Out;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<()>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        self.0.connect(details, chained)
    }
}

/// Wraps [`SharedConnector`] to enforce redirect host/port pinning and literal-IP SSRF checks
/// even when requests tunnel through an explicit HTTP/HTTPS/SOCKS5 proxy (where `ureq` skips
/// local target DNS resolution).
#[derive(Debug)]
struct PolicyEnforcingConnector {
    inner: SharedConnector,
    policy: SsrfPolicy,
    https_only: bool,
    allowed_redirect_hosts: Option<Vec<String>>,
    proxied_target_hops: AtomicUsize,
    rejection: Arc<Mutex<Option<ResolverRejection>>>,
}

impl Connector<()> for PolicyEnforcingConnector {
    type Out = <SharedConnector as Connector<()>>::Out;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<()>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        if details.config.proxy().is_some() {
            let hop_index = self.proxied_target_hops.fetch_add(1, Ordering::SeqCst);
            if hop_index > 0 {
                check_redirect_uri_policy(
                    details.uri,
                    self.https_only,
                    self.allowed_redirect_hosts.as_deref(),
                    &self.rejection,
                )?;
            }
            if let Some(raw_host) = details.uri.host() {
                let unbracketed = raw_host
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or(raw_host);
                if let Ok(ip) = unbracketed.parse::<IpAddr>()
                    && let Err(reason) = self.policy.check_ip(ip)
                {
                    let msg = format!("SSRF blocked `{raw_host}` ({ip}): {reason}");
                    if let Ok(mut guard) = self.rejection.lock() {
                        *guard = Some(ResolverRejection::Ssrf {
                            host: raw_host.to_owned(),
                            ip,
                            reason: reason.to_owned(),
                        });
                    }
                    return Err(ureq::Error::Other(Box::new(PolicyBlockedMarker(msg))));
                }
            }
        }
        self.inner.connect(details, chained)
    }
}

fn shared_tls_config() -> &'static TlsConfig {
    static TLS_CONFIG: OnceLock<TlsConfig> = OnceLock::new();
    TLS_CONFIG.get_or_init(|| {
        TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .root_certs(RootCerts::PlatformVerifier)
            .build()
    })
}

fn shared_connector() -> SharedConnector {
    static CONNECTOR: OnceLock<Arc<DefaultConnector>> = OnceLock::new();
    SharedConnector(Arc::clone(
        CONNECTOR.get_or_init(|| Arc::new(DefaultConnector::default())),
    ))
}

struct CancelEntry {
    id: u64,
    cancel: CancellationToken,
    agent: Agent,
}

struct CancelWatcherState {
    entries: Vec<CancelEntry>,
    next_id: u64,
    thread_started: bool,
}

struct CancelWatcher {
    state: Mutex<CancelWatcherState>,
    cvar: Condvar,
}

impl CancelWatcher {
    fn shared() -> &'static Self {
        static WATCHER: OnceLock<CancelWatcher> = OnceLock::new();
        WATCHER.get_or_init(|| Self {
            state: Mutex::new(CancelWatcherState {
                entries: Vec::new(),
                next_id: 1,
                thread_started: false,
            }),
            cvar: Condvar::new(),
        })
    }

    fn run(&self) {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        loop {
            if guard.entries.is_empty() {
                guard = match self.cvar.wait(guard) {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
                continue;
            }
            let mut to_shutdown = Vec::new();
            let mut idx = 0;
            while idx < guard.entries.len() {
                if guard.entries[idx].cancel.is_cancelled() {
                    to_shutdown.push(guard.entries.swap_remove(idx).agent);
                } else {
                    idx += 1;
                }
            }
            if !to_shutdown.is_empty() {
                drop(guard);
                for agent in to_shutdown {
                    agent.shutdown();
                }
                guard = match self.state.lock() {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
                continue;
            }
            let (next_guard, _) = match self.cvar.wait_timeout(guard, CANCEL_POLL_INTERVAL) {
                Ok(res) => res,
                Err(p) => p.into_inner(),
            };
            guard = next_guard;
        }
    }

    fn register(&'static self, agent: &Agent, cancel: &CancellationToken) -> Option<u64> {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if !guard.thread_started {
            if std::thread::Builder::new()
                .name("clustivo-http-cancel".to_owned())
                .spawn(move || self.run())
                .is_ok()
            {
                guard.thread_started = true;
            } else {
                return None;
            }
        }
        let was_empty = guard.entries.is_empty();
        let id = guard.next_id;
        guard.next_id = guard.next_id.wrapping_add(1).max(1);
        guard.entries.push(CancelEntry {
            id,
            cancel: cancel.clone(),
            agent: agent.clone(),
        });
        if was_empty {
            self.cvar.notify_one();
        }
        Some(id)
    }

    fn unregister(&self, id: u64) {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if let Some(pos) = guard.entries.iter().position(|e| e.id == id) {
            guard.entries.swap_remove(pos);
        }
    }
}

struct CancelGuard {
    watcher: &'static CancelWatcher,
    id: Option<u64>,
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        if let Some(id) = self.id {
            self.watcher.unregister(id);
        }
    }
}

fn validate_request_url(url: &str, https_only: bool) -> Result<(), HttpClientError> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(HttpClientError::InvalidUrl(
            "URL must be non-empty without control characters".to_owned(),
        ));
    }
    let uri: Uri = trimmed
        .parse()
        .map_err(|e| HttpClientError::InvalidUrl(format!("{e}")))?;
    let Some(scheme) = uri.scheme_str() else {
        return Err(HttpClientError::InvalidUrl("URL missing scheme".to_owned()));
    };
    if uri.authority().is_none() || uri.host().is_none_or(str::is_empty) {
        return Err(HttpClientError::InvalidUrl("URL missing host".to_owned()));
    }
    if scheme.eq_ignore_ascii_case("https") {
        return Ok(());
    }
    if scheme.eq_ignore_ascii_case("http") {
        if https_only {
            return Err(HttpClientError::HttpsRequired(trimmed.to_owned()));
        }
        return Ok(());
    }
    Err(HttpClientError::InvalidUrl(format!(
        "unsupported URL scheme `{scheme}`"
    )))
}

fn build_agent(
    opts: &HttpRequestOptions,
    rejection: Arc<Mutex<Option<ResolverRejection>>>,
) -> Result<Agent, HttpClientError> {
    let (proxy, configured_proxy) = match opts.proxy_url.as_deref() {
        Some(raw) => {
            let validated = validate_proxy_url(raw)?;
            let parsed_uri: Uri = validated
                .parse()
                .map_err(|e| HttpClientError::InvalidUrl(format!("invalid proxy URL: {e}")))?;
            let proxy_host = parsed_uri
                .host()
                .and_then(normalize_host)
                .ok_or_else(|| HttpClientError::InvalidUrl("proxy URL missing host".to_owned()))?;
            let proxy_port = parsed_uri
                .port_u16()
                .unwrap_or_else(|| default_port_for_scheme(parsed_uri.scheme_str()));
            let ureq_proxy = ureq::Proxy::new(&validated)
                .map_err(|e| HttpClientError::InvalidUrl(format!("invalid proxy URL: {e}")))?;
            (Some(ureq_proxy), Some((proxy_host, proxy_port)))
        }
        None => (None, None),
    };

    let config = Config::builder()
        .https_only(opts.https_only)
        .http_status_as_error(false)
        .max_redirects(opts.max_redirects)
        .redirect_auth_headers(RedirectAuthHeaders::Never)
        .timeout_global(Some(opts.timeout))
        .timeout_connect(opts.connect_timeout)
        .proxy(proxy)
        .user_agent(opts.user_agent.as_str())
        .tls_config(shared_tls_config().clone())
        .build();
    let resolver = SsrfSafeResolver {
        policy: opts.ssrf_policy.clone(),
        https_only: opts.https_only,
        allowed_redirect_hosts: opts.allowed_redirect_hosts.clone(),
        configured_proxy,
        resolve_count: AtomicUsize::new(0),
        inner: DefaultResolver::default(),
        rejection: Arc::clone(&rejection),
    };
    let connector = PolicyEnforcingConnector {
        inner: shared_connector(),
        policy: opts.ssrf_policy.clone(),
        https_only: opts.https_only,
        allowed_redirect_hosts: opts.allowed_redirect_hosts.clone(),
        proxied_target_hops: AtomicUsize::new(0),
        rejection,
    };
    Ok(Agent::with_parts(config, connector, resolver))
}

fn map_ureq_error(
    err: ureq::Error,
    rejection: &Arc<Mutex<Option<ResolverRejection>>>,
    cancel: &CancellationToken,
) -> HttpClientError {
    if cancel.is_cancelled() {
        return HttpClientError::Cancelled;
    }
    if let Ok(mut guard) = rejection.lock()
        && let Some(rej) = guard.take()
    {
        return match rej {
            ResolverRejection::Ssrf { host, ip, reason } => {
                HttpClientError::SsrfBlocked { host, ip, reason }
            }
            ResolverRejection::RedirectHostNotAllowed { host } => {
                HttpClientError::RedirectHostNotAllowed { host }
            }
        };
    }
    match err {
        ureq::Error::HostNotFound => HttpClientError::DnsResolutionFailed(err.to_string()),
        ureq::Error::Timeout(_) => HttpClientError::Timeout(err.to_string()),
        ureq::Error::TooManyRedirects => HttpClientError::TooManyRedirects,
        ureq::Error::Tls(_) | ureq::Error::Rustls(_) => HttpClientError::Tls(err.to_string()),
        ureq::Error::Io(io_err) => HttpClientError::Io(io_err),
        other => HttpClientError::Transport(other.to_string()),
    }
}

fn collect_headers(resp: &ureq::http::Response<ureq::Body>) -> Vec<(String, String)> {
    resp.headers()
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|val| (k.as_str().to_owned(), val.to_owned()))
        })
        .collect()
}

/// Executes a bounded HTTP GET request and buffers up to `opts.max_response_bytes`.
pub fn execute(
    opts: &HttpRequestOptions,
    cancel: &CancellationToken,
) -> Result<HttpResponse, HttpClientError> {
    if cancel.is_cancelled() {
        return Err(HttpClientError::Cancelled);
    }
    validate_request_url(&opts.url, opts.https_only)?;

    let rejection = Arc::new(Mutex::new(None));
    let agent = build_agent(opts, Arc::clone(&rejection))?;
    let watcher = CancelWatcher::shared();
    let _guard = CancelGuard {
        watcher,
        id: watcher.register(&agent, cancel),
    };

    let mut req = agent.get(&opts.url);
    for (k, v) in &opts.headers {
        req = req.header(k.as_str(), v.as_str());
    }
    let mut resp = req
        .call()
        .map_err(|e| map_ureq_error(e, &rejection, cancel))?;
    let status = resp.status().as_u16();
    let headers = collect_headers(&resp);
    check_content_length_cap(&headers, opts.max_response_bytes)?;
    let mut body = Vec::new();
    let mut reader = resp.body_mut().as_reader();
    let mut chunk = [0u8; STREAM_CHUNK_BYTES];
    loop {
        if cancel.is_cancelled() {
            return Err(HttpClientError::Cancelled);
        }
        let n = match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(HttpClientError::Io(e)),
        };
        if (body.len() as u64).saturating_add(n as u64) > opts.max_response_bytes {
            return Err(HttpClientError::ResponseTooLarge {
                limit: opts.max_response_bytes,
            });
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

/// Streams an HTTP GET response directly into `writer` enforcing `opts.max_response_bytes` and `cancel`.
pub fn stream_to_writer<W: Write>(
    opts: &HttpRequestOptions,
    writer: &mut W,
    cancel: &CancellationToken,
) -> Result<HttpStreamSummary, HttpClientError> {
    if cancel.is_cancelled() {
        return Err(HttpClientError::Cancelled);
    }
    validate_request_url(&opts.url, opts.https_only)?;

    let rejection = Arc::new(Mutex::new(None));
    let agent = build_agent(opts, Arc::clone(&rejection))?;
    let watcher = CancelWatcher::shared();
    let _guard = CancelGuard {
        watcher,
        id: watcher.register(&agent, cancel),
    };

    let mut req = agent.get(&opts.url);
    for (k, v) in &opts.headers {
        req = req.header(k.as_str(), v.as_str());
    }
    let mut resp = req
        .call()
        .map_err(|e| map_ureq_error(e, &rejection, cancel))?;
    let status = resp.status().as_u16();
    let headers = collect_headers(&resp);
    if !(200..300).contains(&status) {
        return Err(HttpClientError::HttpStatus {
            status,
            url: opts.url.clone(),
            retry_after_secs: parse_retry_after_secs(&headers),
        });
    }
    check_content_length_cap(&headers, opts.max_response_bytes)?;
    let mut reader = resp.body_mut().as_reader();
    let mut chunk = [0u8; STREAM_CHUNK_BYTES];
    let mut bytes_written: u64 = 0;
    loop {
        if cancel.is_cancelled() {
            return Err(HttpClientError::Cancelled);
        }
        let n = match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(HttpClientError::Io(e)),
        };
        bytes_written = bytes_written.saturating_add(n as u64);
        if bytes_written > opts.max_response_bytes {
            return Err(HttpClientError::ResponseTooLarge {
                limit: opts.max_response_bytes,
            });
        }
        writer.write_all(&chunk[..n])?;
    }
    writer.flush()?;
    Ok(HttpStreamSummary {
        status,
        headers,
        bytes_written,
    })
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use super::*;

    #[test]
    fn ssrf_policy_blocks_loopback_private_metadata_and_v4_mapped_v6() {
        let policy = SsrfPolicy::public_only();
        assert!(policy.check_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)).is_err());
        assert!(policy.check_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)).is_err());
        assert!(
            policy
                .check_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
                .is_err()
        );
        assert!(
            policy
                .check_ip(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)))
                .is_err()
        );
        assert!(
            policy
                .check_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))
                .is_err()
        );
        assert!(
            policy
                .check_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)))
                .is_err()
        );
        assert!(
            policy
                .check_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)))
                .is_err()
        );
        assert!(
            policy
                .check_ip(IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)))
                .is_err()
        );
        // IPv4-mapped IPv6 loopback must also be blocked
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert!(policy.check_ip(mapped).is_err());
        // AWS IPv6 metadata
        let aws_v6: IpAddr = "fd00:ec2::254".parse().unwrap();
        assert!(policy.check_ip(aws_v6).is_err());
        // Public IP passes
        assert!(
            policy
                .check_ip(IpAddr::V4(Ipv4Addr::new(140, 82, 121, 4)))
                .is_ok()
        );
    }

    #[test]
    fn validate_update_url_and_redirect_host_allowlist() {
        assert!(
            validate_https_update_url(
                "https://api.github.com/repos/era-oss/clustivo/releases/latest",
                "api"
            )
            .is_ok()
        );
        assert!(
            validate_https_update_url("http://api.github.com/repos/era-oss/clustivo", "api")
                .is_err()
        );
        assert!(validate_https_update_url("https://evil.example/payload.tar.xz", "asset").is_err());
        assert!(validate_https_update_url("https://user@api.github.com/x", "api").is_err());
        assert!(validate_https_update_url("https://api.github.com:8443/x", "api").is_err());

        let allowed: Vec<String> = ALLOWED_UPDATE_HOSTS
            .iter()
            .map(|h| (*h).to_owned())
            .collect();
        assert!(is_redirect_host_allowed(
            "objects.githubusercontent.com",
            &allowed
        ));
        assert!(is_redirect_host_allowed("API.GITHUB.COM.", &allowed));
        assert!(!is_redirect_host_allowed(
            "evil.github.com.attacker.tld",
            &allowed
        ));
    }

    #[test]
    fn live_loopback_blocked_by_public_only_ssrf_and_disallowed_redirect_host_blocked() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                drop(stream.read(&mut buf));
                let resp = "HTTP/1.1 302 Found\r\nLocation: http://evil.invalid/payload\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                drop(stream.write_all(resp.as_bytes()));
            }
        });

        // 1. Default public_only blocks loopback before connecting
        let mut blocked_opts = HttpRequestOptions::updater_get(format!("http://{addr}/test"), 1024);
        blocked_opts.https_only = false;
        let err = execute(&blocked_opts, &CancellationToken::new()).unwrap_err();
        assert!(
            matches!(err, HttpClientError::SsrfBlocked { .. }),
            "got {err:?}"
        );

        // 2. Even with loopback permitted, redirecting to an unallowlisted host is rejected
        let mut redir_opts = HttpRequestOptions::updater_get(format!("http://{addr}/test"), 1024);
        redir_opts.https_only = false;
        redir_opts.ssrf_policy.block_loopback = false;
        let err = execute(&redir_opts, &CancellationToken::new()).unwrap_err();
        assert!(
            matches!(err, HttpClientError::RedirectHostNotAllowed { .. }),
            "got {err:?}"
        );
        drop(handle.join());
    }

    #[test]
    fn ssrf_policy_blocks_nat64_6to4_teredo_ipv4_compatible_and_non_443_redirect() {
        let policy = SsrfPolicy::public_only();
        for addr_str in [
            "64:ff9b::127.0.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::10.0.0.1",
            "2002:7f00:0001::1",
            "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
            "::127.0.0.1",
            "::169.254.169.254",
            "100::1",
            "2001:2::1",
        ] {
            let ip: IpAddr = addr_str.parse().unwrap();
            assert!(
                policy.check_ip(ip).is_err(),
                "expected SSRF policy to block {addr_str}"
            );
        }

        // Public IPv6 remains allowed
        let public_v6: IpAddr = "2606:4700:4700::1111".parse().unwrap();
        assert!(policy.check_ip(public_v6).is_ok());

        // HTTPS redirect to allowlisted host on non-443 port must be blocked
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                drop(stream.read(&mut buf));
                let resp = "HTTP/1.1 302 Found\r\nLocation: https://objects.githubusercontent.com:8443/payload\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                drop(stream.write_all(resp.as_bytes()));
            }
        });

        let mut opts = HttpRequestOptions::updater_get(format!("http://{addr}/start"), 1024);
        opts.https_only = false;
        opts.ssrf_policy.block_loopback = false;
        let err = execute(&opts, &CancellationToken::new()).unwrap_err();
        assert!(
            matches!(
                err,
                HttpClientError::RedirectHostNotAllowed { ref host } if host.contains("8443")
            ),
            "expected non-443 HTTPS redirect rejection, got {err:?}"
        );
        drop(handle.join());
    }

    #[test]
    fn proxy_url_validation_and_agent_configuration() {
        for valid in [
            "http://proxy.corp.local:8080",
            "https://user:pass@proxy.corp.local:8443",
            "socks5://127.0.0.1:1080",
            "socks5h://proxy.corp.local:1080",
            "http://[::1]:3128",
        ] {
            assert_eq!(
                validate_proxy_url(valid).unwrap(),
                valid,
                "expected valid proxy URL: {valid}"
            );
        }

        for invalid in [
            "",
            "   ",
            "proxy.corp.local:8080",
            "ftp://proxy.corp.local:21",
            "file:///etc/passwd",
            "socks4://127.0.0.1:1080",
            "http://",
            "http://proxy.corp.local:8080\r\nX-Injected: 1",
            "http://proxy corp.local:8080",
        ] {
            assert!(
                matches!(
                    validate_proxy_url(invalid),
                    Err(HttpClientError::InvalidUrl(_))
                ),
                "expected InvalidUrl for proxy `{invalid}`"
            );
        }

        // Invalid proxy_url fails fast inside execute() before any network call
        let mut opts = HttpRequestOptions::updater_get("https://api.github.com/repos", 1024)
            .with_proxy_url(Some("ftp://bad-proxy.local:21".to_owned()));
        let err = execute(&opts, &CancellationToken::new()).unwrap_err();
        assert!(
            matches!(err, HttpClientError::InvalidUrl(_)),
            "expected InvalidUrl, got {err:?}"
        );

        // Valid corporate proxy builds agent cleanly with redirect & SSRF guards intact
        opts.proxy_url = Some("http://127.0.0.1:8080".to_owned());
        let rejection = Arc::new(Mutex::new(None));
        assert!(build_agent(&opts, rejection).is_ok());
    }

    #[test]
    fn content_length_cap_and_http_status_retry_classification() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            for idx in 0..2 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0u8; 1024];
                    drop(stream.read(&mut buf));
                    let resp = if idx == 0 {
                        "HTTP/1.1 200 OK\r\nContent-Length: 999999\r\nConnection: close\r\n\r\nhi"
                    } else {
                        "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 5\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    };
                    drop(stream.write_all(resp.as_bytes()));
                }
            }
        });

        // 1. Oversized Content-Length fails fast before reading body
        let mut opts = HttpRequestOptions::updater_get(format!("http://{addr}/big"), 128);
        opts.https_only = false;
        opts.ssrf_policy.block_loopback = false;
        let err = execute(&opts, &CancellationToken::new()).unwrap_err();
        assert!(
            matches!(err, HttpClientError::ResponseTooLarge { limit: 128 }),
            "expected ResponseTooLarge, got {err:?}"
        );

        // 2. Non-2xx streaming response yields structured HttpStatus with Retry-After
        let mut sink = Vec::new();
        let err = stream_to_writer(&opts, &mut sink, &CancellationToken::new()).unwrap_err();
        assert!(
            matches!(
                err,
                HttpClientError::HttpStatus {
                    status: 503,
                    retry_after_secs: Some(5),
                    ..
                }
            ),
            "expected HttpStatus 503 with Retry-After, got {err:?}"
        );
        assert!(err.is_transient_retryable());
        assert!(
            !HttpClientError::HttpStatus {
                status: 404,
                url: "https://github.com/missing".to_owned(),
                retry_after_secs: None,
            }
            .is_transient_retryable()
        );
        assert!(!HttpClientError::Tls("cert invalid".to_owned()).is_transient_retryable());
        assert!(
            HttpClientError::Io(io::Error::from(io::ErrorKind::TimedOut)).is_network_unavailable()
        );
        drop(handle.join());
    }
}

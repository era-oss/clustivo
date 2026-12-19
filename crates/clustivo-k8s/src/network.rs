//! Named HTTP/HTTPS/SOCKS5 proxy, managed SSH bastion tunnel lifecycle, client-side QPS/burst
//! rate limiting, and per-cluster TLS CA override helpers for `kube::Config`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clustivo_platform::command_no_window;
use clustivo_types::{AppError, ErrorKind, NetworkProfile, NetworkTransport};
use http::Uri;
use kube::config::AuthInfo;
use tokio::time::Instant;
use url::Url;

use crate::codec::base64_decode;
use crate::error::{detect_encrypted_client_key, encrypted_client_key_error, parse_pem_ca_bundle};

/// Endpoint resolution result produced when applying a [`NetworkProfile`] to a target cluster URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedNetworkEndpoint {
    /// Proxy URI to configure on `kube::Config::proxy_url` (`None` for Direct or `NO_PROXY` bypass).
    pub proxy_uri: Option<Uri>,
    /// Optional SSH bastion command arguments if an on-demand local SOCKS tunnel should be spawned.
    pub ssh_tunnel_spec: Option<SshTunnelSpec>,
    /// Whether `NO_PROXY` bypassed the profile's transport for this target cluster host.
    pub bypassed_by_no_proxy: bool,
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
            if let Ok(bytes) = std::fs::read(&resolved)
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
        let bytes = std::fs::read(path).map_err(|err| {
            AppError::new(
                ErrorKind::Kubeconfig,
                format!(
                    "failed to read custom CA bundle `{}`: {err}",
                    path.display()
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
    pub async fn acquire(&self) {
        let wait_duration = {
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
                Duration::ZERO
            } else {
                // Reserve token debt smoothly so concurrent callers serialize cleanly without thundering herds.
                guard.tokens -= 1.0;
                let deficit = -guard.tokens;
                let secs = (deficit / guard.qps).clamp(0.001, 30.0);
                self.acquired_count.fetch_add(1, Ordering::Relaxed);
                self.throttled_count.fetch_add(1, Ordering::Relaxed);
                Duration::from_secs_f64(secs)
            }
        };

        if !wait_duration.is_zero() {
            tokio::time::sleep(wait_duration).await;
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
    /// Local SOCKS5h endpoint URI routed through the SSH tunnel.
    pub fn socks_uri(&self) -> Result<Uri, AppError> {
        let raw = format!("socks5h://127.0.0.1:{}", self.dynamic_socks_port);
        raw.parse::<Uri>()
            .map_err(|err| AppError::config(format!("invalid SSH SOCKS URI `{raw}`: {err}")))
    }

    /// Builds the `ssh` command arguments (`-N -D 127.0.0.1:<port> -o ExitOnForwardFailure=yes ...`).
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
        args.push(self.host_alias.clone());
        args
    }

    /// Spawns the managed OpenSSH dynamic tunnel child process with `CREATE_NO_WINDOW` on Windows.
    pub fn spawn(&self) -> Result<SshTunnelHandle, AppError> {
        let mut cmd = command_no_window("ssh");
        cmd.args(self.ssh_args())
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

/// Running child handle for a managed OpenSSH dynamic tunnel (`kill_on_drop(true)`).
/// Dropping this handle synchronously terminates the tunnel subprocess and triggers any stop hook.
pub struct SshTunnelHandle {
    spec: SshTunnelSpec,
    child: Mutex<Option<tokio::process::Child>>,
    active: AtomicBool,
    on_stop: Mutex<Option<Box<dyn FnOnce() + Send>>>,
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
    /// Wraps an already-spawned child process in a managed [`SshTunnelHandle`].
    #[must_use]
    pub fn from_process(spec: SshTunnelSpec, child: tokio::process::Child) -> Self {
        Self {
            spec,
            child: Mutex::new(Some(child)),
            active: AtomicBool::new(true),
            on_stop: Mutex::new(None),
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

    /// Synchronously initiates child termination (safe to invoke from `Drop` or non-async teardown).
    pub fn stop_sync(&self) {
        self.active.store(false, Ordering::SeqCst);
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

    /// Cleanly terminates the tunnel process and awaits process exit.
    pub async fn stop(&self) {
        self.active.store(false, Ordering::SeqCst);
        let child_opt = self.child.lock().ok().and_then(|mut guard| guard.take());
        if let Some(mut child) = child_opt {
            drop(child.kill().await);
            drop(child.wait().await);
        }
        let hook_opt = self.on_stop.lock().ok().and_then(|mut guard| guard.take());
        if let Some(cb) = hook_opt {
            cb();
        }
    }
}

/// Evaluates `NO_PROXY` rules against a cluster server URL host (case-insensitive exact host,
/// leading-dot / suffix domain match, wildcard `*`, and optional `:port`).
#[must_use]
pub fn matches_no_proxy(cluster_url: &str, no_proxy_entries: &[String]) -> bool {
    let Ok(parsed) = Url::parse(cluster_url) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let host_lower = host.to_ascii_lowercase();
    let port = parsed.port_or_known_default();

    for raw in no_proxy_entries {
        let entry = raw.trim().to_ascii_lowercase();
        if entry.is_empty() {
            continue;
        }
        if entry == "*" {
            return true;
        }
        let (pattern_host, pattern_port) = match entry.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') && p.parse::<u16>().is_ok() => {
                (h, p.parse::<u16>().ok())
            }
            _ => (entry.as_str(), None),
        };
        if let Some(expected_port) = pattern_port
            && port != Some(expected_port)
        {
            continue;
        }
        let clean = pattern_host.trim_start_matches('.');
        if host_lower == clean || host_lower.ends_with(&format!(".{clean}")) {
            return true;
        }
    }
    false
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
        const TEST_CA_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBdjCCARygAwIBAgIUA9lca8hM/BVf4JROvpeknZvWj7cwCgYIKoZIzj0EAwIw\n\
IDEeMBwGA1UEAwwVY2x1c3Rpdm8tdW5pdC10ZXN0LWNhMCAXDTI2MTIxOTIwNDY0\n\
MVoYDzIxMjYxMTI1MjA0NjQxWjAgMR4wHAYDVQQDDBVjbHVzdGl2by11bml0LXRl\n\
c3QtY2EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQNxX7djcJOCXJ3Gd9JlcH3\n\
62BXV8qCjXhJoY9QWsaA/5g6vAKSW8kW1CEZUVCjGqWkXKFGQ3WAUYi1tW6CQUyV\n\
ozIwMDAdBgNVHQ4EFgQUpWnVsssF+OHlxGVzIVUlbRvWJ60wDwYDVR0TAQH/BAUw\n\
AwEB/zAKBggqhkjOPQQDAgNIADBFAiEAxbnmFJxVUyfx6DdskJWECeIuw78JOYxT\n\
yILcCqqcG9MCIA9sBJGlU7XBP8WWkbvWvCDWRSG+N7jo9JF5VTfkoZB0\n\
-----END CERTIFICATE-----\n";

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
}

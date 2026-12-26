//! Kubernetes error classification, explicit `SignInRequired` detection, and TLS/PEM helpers.

use std::fmt;
use std::io::Cursor;

use clustivo_types::{AppError, ErrorKind};
use rustls::RootCertStore;
use rustls_pki_types::CertificateDer;

/// Parsed interactive device-code / browser SSO guidance extracted from exec-plugin output
/// (`aws sso`, `az login`, `kubelogin`, `gcloud`, OIDC).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceCodeHint {
    pub verification_url: String,
    pub user_code: Option<String>,
    pub provider_hint: Option<String>,
}

/// Explicit auth error indicating an exec credential plugin or OIDC session requires interactive
/// sign-in. Returning this stops background reconnect/watch retry loops immediately.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignInRequired {
    pub provider: String,
    pub stderr: String,
    pub exit_code: Option<i32>,
    pub device_code: Option<DeviceCodeHint>,
}

impl fmt::Display for SignInRequired {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(hint) = &self.device_code {
            match &hint.user_code {
                Some(code) => write!(
                    f,
                    "sign-in required for `{}`: open {} and enter code {}",
                    self.provider, hint.verification_url, code
                ),
                None => write!(
                    f,
                    "sign-in required for `{}`: open {} to authenticate",
                    self.provider, hint.verification_url
                ),
            }
        } else {
            write!(
                f,
                "sign-in required for `{}`: {}",
                self.provider, self.stderr
            )
        }
    }
}

impl std::error::Error for SignInRequired {}

impl SignInRequired {
    #[must_use]
    pub fn new(provider: impl Into<String>, stderr: impl Into<String>) -> Self {
        let stderr = stderr.into();
        let device_code = parse_device_code_hint(&stderr);
        Self {
            provider: provider.into(),
            stderr,
            exit_code: None,
            device_code,
        }
    }

    #[must_use]
    pub fn with_exit_code(mut self, exit_code: Option<i32>) -> Self {
        self.exit_code = exit_code;
        self
    }

    #[must_use]
    pub fn with_device_code(mut self, device_code: Option<DeviceCodeHint>) -> Self {
        self.device_code = device_code;
        self
    }

    #[must_use]
    pub fn into_app_error(self) -> AppError {
        let mut detail_parts = Vec::new();
        if let Some(hint) = &self.device_code {
            detail_parts.push(format!("Verification URL: {}", hint.verification_url));
            if let Some(code) = &hint.user_code {
                detail_parts.push(format!("User Code: {code}"));
            }
            if let Some(prov) = &hint.provider_hint {
                detail_parts.push(format!("Provider: {prov}"));
            }
        }
        if let Some(code) = self.exit_code {
            detail_parts.push(format!("Exit Code: {code}"));
        }
        if !self.stderr.trim().is_empty() {
            let quoted = quote_stderr_for_display(&self.stderr, 1024);
            detail_parts.push(format!("Plugin stderr: \"{quoted}\""));
        }

        let mut err = AppError::new(ErrorKind::SignInNeeded, self.to_string());
        if !detail_parts.is_empty() {
            err = err.with_detail(detail_parts.join("\n"));
        }
        err
    }
}

/// Formats bounded, safely quoted stderr output for sign-in diagnostic banners.
#[must_use]
pub fn quote_stderr_for_display(raw: &str, max_chars: usize) -> String {
    let trimmed = raw.trim();
    let mut out = String::new();
    for (idx, ch) in trimmed.chars().enumerate() {
        if idx >= max_chars {
            out.push_str("...");
            break;
        }
        match ch {
            '"' => out.push_str("\\\""),
            '\r' => {}
            '\n' => out.push_str("\\n"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Parses interactive SSO / device-code verification URL and user code from exec-plugin output
/// (`aws sso`, `az login`, `kubelogin`, `gcloud`, generic OIDC).
#[must_use]
pub fn parse_device_code_hint(text: &str) -> Option<DeviceCodeHint> {
    let url = extract_verification_url(text)?;
    let user_code = extract_user_code_from_url(&url).or_else(|| extract_user_code_from_text(text));
    let provider_hint = infer_device_code_provider(&url, text);
    Some(DeviceCodeHint {
        verification_url: url,
        user_code,
        provider_hint,
    })
}

fn extract_verification_url(text: &str) -> Option<String> {
    for token in text.split_whitespace() {
        let cleaned = token.trim_matches(|c: char| {
            matches!(
                c,
                '"' | '\'' | '(' | ')' | '[' | ']' | '<' | '>' | ',' | ';' | '.'
            )
        });
        let lower = cleaned.to_ascii_lowercase();
        if (lower.starts_with("https://")
            || lower.starts_with("http://localhost")
            || lower.starts_with("http://127.0.0.1"))
            && url::Url::parse(cleaned).is_ok()
        {
            return Some(cleaned.to_owned());
        }
    }
    None
}

fn extract_user_code_from_url(raw_url: &str) -> Option<String> {
    let parsed = url::Url::parse(raw_url).ok()?;
    for (k, v) in parsed.query_pairs() {
        if k.eq_ignore_ascii_case("user_code")
            || k.eq_ignore_ascii_case("code")
            || k.eq_ignore_ascii_case("otc")
        {
            let trimmed = v.trim();
            if is_plausible_device_code(trimmed) {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn extract_user_code_from_text(text: &str) -> Option<String> {
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    for (idx, line) in lines.iter().enumerate() {
        let lower = line.to_ascii_lowercase();
        // Match inline phrases like "enter the code A1B2C3D4E to authenticate"
        for marker in [
            "enter the code:",
            "enter the code ",
            "enter code:",
            "enter code ",
            "user code:",
            "user code ",
            "verification code:",
            "verification code ",
            "device code:",
            "device code ",
            "one-time code:",
            "one-time code ",
        ] {
            if let Some(pos) = lower.find(marker) {
                let after = line[pos + marker.len()..].trim();
                if let Some(tok) = after.split_whitespace().next() {
                    let candidate = trim_code_token(tok);
                    if is_plausible_device_code(candidate) {
                        return Some(candidate.to_owned());
                    }
                }
                // Handle multi-line AWS SSO format:
                // "Then enter the code:\n\nABCD-EFGH"
                for next_line in lines.iter().skip(idx + 1).take(3) {
                    if next_line.is_empty() {
                        continue;
                    }
                    let candidate = trim_code_token(next_line);
                    if is_plausible_device_code(candidate) {
                        return Some(candidate.to_owned());
                    }
                    break;
                }
            }
        }
    }
    None
}

fn trim_code_token(token: &str) -> &str {
    token.trim_matches(|c: char| {
        matches!(
            c,
            '"' | '\'' | '`' | '(' | ')' | '[' | ']' | ',' | '.' | ';' | ':'
        )
    })
}

fn is_plausible_device_code(s: &str) -> bool {
    let len = s.len();
    if !(4..=32).contains(&len) {
        return false;
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return false;
    }
    let has_upper_or_digit = s
        .chars()
        .any(|c| c.is_ascii_uppercase() || c.is_ascii_digit());
    let has_non_lower = s
        .chars()
        .all(|c| !c.is_ascii_lowercase() || s.contains('-'));
    has_upper_or_digit && (has_non_lower || s.chars().any(|c| c.is_ascii_digit()))
}

fn infer_device_code_provider(url: &str, text: &str) -> Option<String> {
    let lower_url = url.to_ascii_lowercase();
    let lower_text = text.to_ascii_lowercase();
    if lower_url.contains("amazonaws.com")
        || lower_url.contains("awsapps.com")
        || lower_text.contains("aws sso")
    {
        Some("AWS SSO".to_owned())
    } else if lower_url.contains("microsoft.com/devicelogin")
        || lower_url.contains("login.microsoftonline.com")
        || lower_text.contains("kubelogin")
        || lower_text.contains("az login")
    {
        Some("Azure / Entra ID".to_owned())
    } else if lower_url.contains("accounts.google.com") || lower_text.contains("gcloud") {
        Some("Google Cloud".to_owned())
    } else if lower_text.contains("oidc")
        || lower_text.contains("okta")
        || lower_text.contains("dex")
    {
        Some("OIDC".to_owned())
    } else {
        None
    }
}

/// Detects passphrase-encrypted PEM private keys (PKCS#8 `ENCRYPTED PRIVATE KEY` or legacy
/// RFC 1421 `Proc-Type: 4,ENCRYPTED` / `DEK-Info:`) so Clustivo can emit clear guidance instead
/// of a cryptic TLS parser error.
#[must_use]
pub fn detect_encrypted_client_key(pem_bytes: &[u8]) -> bool {
    let text = String::from_utf8_lossy(pem_bytes);
    text.contains("ENCRYPTED PRIVATE KEY")
        || text.contains("Proc-Type: 4,ENCRYPTED")
        || text.contains("Proc-Type: 4, ENCRYPTED")
        || text.contains("DEK-Info:")
}

/// Builds a clear, user-facing authentication error when a kubeconfig client private key is
/// PEM/PKCS#8 passphrase-encrypted (`F-01.8`).
#[must_use]
pub fn encrypted_client_key_error(source_label: &str) -> AppError {
    AppError::new(
        ErrorKind::Auth,
        format!(
            "client private key ({source_label}) is passphrase-encrypted (PEM ENCRYPTED PRIVATE KEY / Proc-Type: 4,ENCRYPTED) and cannot be loaded directly"
        ),
    )
    .with_detail(
        "Decrypt a local copy with `openssl pkey -in <key.pem> -out <key.unencrypted.pem>` (or `openssl pkcs8` / `openssl rsa`) and point your kubeconfig context to it, or switch to an exec credential plugin (OIDC / cloud SSO). Clustivo never mutates kubeconfig files or prompts for raw key passphrases in plaintext.",
    )
}

impl From<SignInRequired> for AppError {
    fn from(value: SignInRequired) -> Self {
        value.into_app_error()
    }
}

/// Returns `true` if `err` indicates an authentication / SSO sign-in expiration that must halt
/// background watch or reconnect retry loops.
#[must_use]
pub fn is_sign_in_error(err: &AppError) -> bool {
    matches!(err.kind, ErrorKind::SignInNeeded | ErrorKind::Auth)
}

/// Returns `true` when `err` represents a transient dropped-stream / reset transport error
/// (e.g. idle HTTP/2 `SendRequest`, `GOAWAY`, `connection reset`, `broken pipe`, `UnexpectedEof`)
/// where a bounded retry over a fresh connection is safe.
///
/// Never matches `ConnectionRefused`, DNS failures, TLS certificate errors, auth/SSO errors,
/// `403 Forbidden`, or `404 NotFound`.
#[must_use]
pub(crate) fn is_transient_transport_error(err: &AppError) -> bool {
    if err.kind != ErrorKind::Network {
        return false;
    }
    let lower = err.message.to_ascii_lowercase();
    [
        "sendrequest",
        "connection closed",
        "connection reset",
        "broken pipe",
        "h2 protocol error",
        "goaway",
        "timed out",
        "timeout",
        "deadline has elapsed",
        "network is unreachable",
        "unexpected eof",
        "eof in poll",
        "incomplete message",
        "error reading a body from connection",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// Returns `true` when `err` is a network timeout (surfaced immediately on initial watch load
/// so unreachable/firewalled clusters don't sit silent for 21–30 s).
#[must_use]
pub(crate) fn is_timeout_error(err: &AppError) -> bool {
    if err.kind != ErrorKind::Network {
        return false;
    }
    let lower = err.message.to_ascii_lowercase();
    lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("deadline has elapsed")
}

/// Walks the full [`std::error::Error::source`] chain of `err`, joining distinct non-empty
/// segments with `": "` while skipping consecutive duplicates or redundant substrings.
///
/// This surfaces root causes hidden beneath opaque wrappers such as
/// `hyper_util::client::legacy::Error`'s `"client error (Connect)"` (DNS lookup failures,
/// TLS handshake / certificate errors, connection refused, timeouts, proxy errors).
#[must_use]
pub fn format_error_chain(err: &(dyn std::error::Error + 'static)) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(err);
    let mut depth = 0usize;
    while let Some(e) = current {
        if depth >= 16 {
            break;
        }
        depth += 1;
        let msg = e.to_string();
        let trimmed = msg.trim();
        if !trimmed.is_empty() {
            if let Some(prev) = parts.last_mut() {
                if prev.contains(trimmed) {
                    // Already contained in parent message.
                } else if trimmed.contains(prev.as_str()) {
                    // Child message is strictly more informative superset of parent.
                    *prev = trimmed.to_owned();
                } else {
                    parts.push(trimmed.to_owned());
                }
            } else {
                parts.push(trimmed.to_owned());
            }
        }
        current = e.source();
    }
    if parts.is_empty() {
        err.to_string()
    } else {
        parts.join(": ")
    }
}

/// Returns an actionable troubleshooting hint for common Kubernetes transport/connect error
/// chains (DNS, TLS/certificates, proxy/bastion tunnels, timeouts, connection refused).
#[must_use]
pub fn network_troubleshooting_hint(error_chain: &str) -> Option<&'static str> {
    let lower = error_chain.to_ascii_lowercase();
    if lower.contains("dns error")
        || lower.contains("failed to lookup address")
        || lower.contains("nodename nor servname")
        || lower.contains("name or service not known")
        || lower.contains("no such host")
        || lower.contains("temporary failure in name resolution")
        || lower.contains("os error 11001")
        || lower.contains("os error 11002")
        || lower.contains("os error 11004")
    {
        return Some(
            "DNS resolution failed. Check your VPN connection, corporate DNS resolver, or the cluster server hostname in your kubeconfig.",
        );
    }
    if lower.contains("invalid peer certificate")
        || lower.contains("unknownissuer")
        || lower.contains("badcertificate")
        || lower.contains("notvalidforname")
        || lower.contains("self-signed")
        || lower.contains("certificate")
        || lower.contains("tls")
        || lower.contains("handshake")
    {
        return Some(
            "TLS handshake or certificate verification failed. Verify your cluster CA bundle, or configure a custom CA Bundle / TLS Server Name (SNI) override in Cluster Settings.",
        );
    }
    if lower.contains("proxy")
        || lower.contains("socks")
        || lower.contains("tunnel")
        || lower.contains("407")
    {
        return Some(
            "Proxy or bastion tunnel connection failed. Verify your Network Profile proxy URL, credentials, SSH bastion host, or NO_PROXY rules.",
        );
    }
    if lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("deadline has elapsed")
        || lower.contains("os error 10060")
    {
        return Some(
            "Connection timed out. Check VPN connectivity, firewall rules, or cluster API server reachability.",
        );
    }
    if lower.contains("connection refused")
        || lower.contains("actively refused")
        || lower.contains("forcibly closed")
        || lower.contains("os error 61")
        || lower.contains("os error 111")
        || lower.contains("os error 10061")
        || lower.contains("os error 10054")
        || lower.contains("os error 10051")
        || lower.contains("os error 10065")
        || lower.contains("network is unreachable")
        || lower.contains("host is unreachable")
        || lower.contains("no route to host")
        || lower.contains("connection reset")
        || lower.contains("connection closed")
        || lower.contains("broken pipe")
        || lower.contains("unexpected eof")
        || lower.contains("incomplete message")
        || lower.contains("sendrequest")
        || lower.contains("h2 protocol error")
        || lower.contains("goaway")
    {
        return Some(
            "Cluster API server refused or dropped the connection. Verify the cluster is running, your VPN/SSH tunnel is active, and the kubeconfig server URL/port is reachable.",
        );
    }
    None
}

/// Returns `true` when a Kubernetes API `Status` represents a missing/invalid container error
/// (kubelet `/exec` and `/attach` frequently return plain-text HTTP `500` with synthetic reason
/// `"Failed to parse error data"` and message `container not found ("...")`).
pub(crate) fn is_container_not_found_message(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("container not found") || lower.contains("is not valid for pod")
}

/// Formats a clean error detail for a Kubernetes API `Status`, suppressing `kube-client`'s
/// synthetic `"Failed to parse error data"` reason emitted for plain-text error bodies.
fn format_api_status_detail(status: &kube::core::Status) -> String {
    let reason = status.reason.trim();
    let msg = status.message.trim();
    if reason.is_empty() || reason.eq_ignore_ascii_case("Failed to parse error data") {
        msg.to_owned()
    } else if msg.is_empty() {
        reason.to_owned()
    } else {
        format!("{reason}: {msg}")
    }
}

/// Classifies a [`kube::Error`] into a structured [`AppError`] preserving HTTP status semantics,
/// full underlying error source chains, and surfacing `401` / exec-plugin failures as
/// [`ErrorKind::SignInNeeded`].
#[must_use]
pub fn map_kube_error(context: &str, err: &kube::Error) -> AppError {
    match err {
        kube::Error::Api(status) => {
            let msg = format!("{context}: {} ({})", status.message, status.code);
            let kind = if matches!(status.code, 400 | 404 | 500)
                && is_container_not_found_message(&status.message)
            {
                ErrorKind::NotFound
            } else {
                match status.code {
                    401 => ErrorKind::SignInNeeded,
                    403 => ErrorKind::Forbidden,
                    404 => ErrorKind::NotFound,
                    409 => ErrorKind::Conflict,
                    422 | 400 => ErrorKind::Validation,
                    429 => ErrorKind::Conflict,
                    _ => ErrorKind::Internal,
                }
            };
            AppError::new(kind, msg).with_detail(format_api_status_detail(status))
        }
        kube::Error::Auth(auth_err) => {
            let chain = format_error_chain(auth_err);
            let lower = chain.to_ascii_lowercase();
            let kind = if looks_like_sign_in_failure(&lower) {
                ErrorKind::SignInNeeded
            } else {
                ErrorKind::Auth
            };
            AppError::new(kind, format!("{context}: authentication failed")).with_detail(chain)
        }
        kube::Error::InferConfig(inf_err) => {
            let chain = format_error_chain(inf_err);
            AppError::new(ErrorKind::Kubeconfig, format!("{context}: {chain}"))
        }
        kube::Error::HyperError(hyper_err) => {
            let chain = format_error_chain(hyper_err);
            let mut mapped = AppError::new(ErrorKind::Network, format!("{context}: {chain}"));
            if let Some(hint) = network_troubleshooting_hint(&chain) {
                mapped = mapped.with_detail(format!("{chain}\nHint: {hint}"));
            } else {
                mapped = mapped.with_detail(chain);
            }
            mapped
        }
        kube::Error::Service(svc_err) => {
            let chain = format_error_chain(svc_err.as_ref());
            let lower = chain.to_ascii_lowercase();
            let kind = if looks_like_sign_in_failure(&lower) {
                ErrorKind::SignInNeeded
            } else {
                ErrorKind::Network
            };
            let mut mapped = AppError::new(kind, format!("{context}: {chain}"));
            if kind == ErrorKind::Network
                && let Some(hint) = network_troubleshooting_hint(&chain)
            {
                mapped = mapped.with_detail(format!("{chain}\nHint: {hint}"));
            } else {
                mapped = mapped.with_detail(chain);
            }
            mapped
        }
        kube::Error::ReadEvents(read_err) => {
            let chain = format_error_chain(read_err);
            let mut mapped = AppError::new(
                ErrorKind::Network,
                format!("{context}: Error reading events stream: {chain}"),
            );
            if let Some(hint) = network_troubleshooting_hint(&chain) {
                mapped = mapped.with_detail(format!("{chain}\nHint: {hint}"));
            } else {
                mapped = mapped.with_detail(chain);
            }
            mapped
        }
        kube::Error::SerdeError(serde_err) => {
            let chain = format_error_chain(serde_err);
            AppError::new(ErrorKind::Validation, format!("{context}: {chain}"))
        }
        other => {
            let chain = format_error_chain(other);
            AppError::new(ErrorKind::Internal, format!("{context}: {chain}"))
        }
    }
}

/// Heuristic detector for exec-plugin / SSO / token-expiry error messages.
#[must_use]
pub fn looks_like_sign_in_failure(lower_message: &str) -> bool {
    const MARKERS: &[&str] = &[
        "unauthorized",
        "token has expired",
        "expired token",
        "sso",
        "login",
        "sign in",
        "sign-in",
        "re-authenticate",
        "reauthenticate",
        "credential",
        "exec plugin",
        "aws sso",
        "gcloud auth",
        "az login",
        "kubelogin",
        "oidc",
        "refresh token",
        "401",
    ];
    MARKERS.iter().any(|marker| lower_message.contains(marker))
}

/// Ensures the process-wide `rustls` `aws-lc-rs` crypto provider is installed (idempotent).
pub fn ensure_rustls_provider() {
    drop(rustls::crypto::aws_lc_rs::default_provider().install_default());
}

/// Validates PEM-encoded X.509 certificate authority bytes using `rustls-pki-types` and `rustls`,
/// returning the parsed DER certificates without bypassing `rustls` verification.
pub fn parse_pem_ca_bundle(pem_bytes: &[u8]) -> Result<Vec<CertificateDer<'static>>, AppError> {
    let mut cursor = Cursor::new(pem_bytes);
    let certs: Vec<CertificateDer<'static>> =
        rustls_pki_types::pem::PemObject::pem_reader_iter(&mut cursor)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| {
                AppError::new(
                    ErrorKind::Kubeconfig,
                    format!("failed to parse CA PEM bundle: {err}"),
                )
            })?;

    if certs.is_empty() {
        return Err(AppError::new(
            ErrorKind::Kubeconfig,
            "CA PEM bundle contained no certificates",
        ));
    }

    let mut store = RootCertStore::empty();
    let (added, _) = store.add_parsable_certificates(certs.clone());
    if added == 0 {
        return Err(AppError::new(
            ErrorKind::Kubeconfig,
            "CA PEM bundle contained no valid X.509 certificates",
        ));
    }

    Ok(certs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_in_required_maps_to_sign_in_needed_error_kind() {
        let err = SignInRequired::new("aws", "SSO session expired; run `aws sso login`")
            .with_exit_code(Some(255));
        let app_err = err.into_app_error();
        assert_eq!(app_err.kind, ErrorKind::SignInNeeded);
        assert!(is_sign_in_error(&app_err));
        assert!(app_err.message.contains("aws"));
        assert!(app_err.detail.unwrap().contains("aws sso login"));
    }

    #[test]
    fn detects_cloud_sign_in_messages() {
        assert!(looks_like_sign_in_failure(
            "error: your aws sso token has expired"
        ));
        assert!(looks_like_sign_in_failure(
            "please run az login to reauthenticate"
        ));
        assert!(looks_like_sign_in_failure(
            "gcloud auth login required for gke-gcloud-auth-plugin"
        ));
        assert!(!looks_like_sign_in_failure("connection refused"));
    }

    #[test]
    fn rejects_empty_ca_pem_bundle() {
        let err = parse_pem_ca_bundle(b"not a pem").unwrap_err();
        assert_eq!(err.kind, ErrorKind::Kubeconfig);
    }

    #[test]
    fn parses_aws_azure_and_gcloud_device_code_prompts() {
        let aws = "If the browser does not open, open the following URL:\n\
                   https://device.sso.us-east-1.amazonaws.com/\n\
                   Then enter the code:\n\n\
                   ABCD-EFGH\n";
        let aws_hint = parse_device_code_hint(aws).unwrap();
        assert_eq!(
            aws_hint.verification_url,
            "https://device.sso.us-east-1.amazonaws.com/"
        );
        assert_eq!(aws_hint.user_code.as_deref(), Some("ABCD-EFGH"));
        assert_eq!(aws_hint.provider_hint.as_deref(), Some("AWS SSO"));

        let az = "To sign in, use a web browser to open the page https://microsoft.com/devicelogin and enter the code A1B2C3D4E to authenticate.";
        let az_hint = parse_device_code_hint(az).unwrap();
        assert_eq!(
            az_hint.verification_url,
            "https://microsoft.com/devicelogin"
        );
        assert_eq!(az_hint.user_code.as_deref(), Some("A1B2C3D4E"));
        assert_eq!(az_hint.provider_hint.as_deref(), Some("Azure / Entra ID"));

        let gcloud = "Go to the following link in your browser:\n    https://accounts.google.com/o/oauth2/auth?response_type=code&client_id=123\nEnter authorization code:";
        let gcloud_hint = parse_device_code_hint(gcloud).unwrap();
        assert!(
            gcloud_hint
                .verification_url
                .starts_with("https://accounts.google.com/o/oauth2/auth")
        );
        assert_eq!(gcloud_hint.provider_hint.as_deref(), Some("Google Cloud"));

        let sign_in = SignInRequired::new("kubelogin", az);
        assert!(sign_in.device_code.is_some());
        let app_err = sign_in.into_app_error();
        assert_eq!(app_err.kind, ErrorKind::SignInNeeded);
        let detail = app_err.detail.unwrap();
        assert!(detail.contains("Verification URL: https://microsoft.com/devicelogin"));
        assert!(detail.contains("User Code: A1B2C3D4E"));
        assert!(detail.contains("Plugin stderr: \""));
    }

    #[test]
    fn detects_encrypted_private_keys() {
        assert!(detect_encrypted_client_key(
            b"-----BEGIN ENCRYPTED PRIVATE KEY-----\nMII...\n-----END ENCRYPTED PRIVATE KEY-----"
        ));
        assert!(detect_encrypted_client_key(
            b"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,1234\n"
        ));
        assert!(!detect_encrypted_client_key(
            b"-----BEGIN PRIVATE KEY-----\nMII...\n-----END PRIVATE KEY-----"
        ));
    }

    #[derive(Debug)]
    struct LayeredTestError {
        msg: &'static str,
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    }

    impl fmt::Display for LayeredTestError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.msg)
        }
    }

    impl std::error::Error for LayeredTestError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            self.source
                .as_deref()
                .map(|e| e as &(dyn std::error::Error + 'static))
        }
    }

    #[test]
    fn map_kube_error_surfaces_full_source_chain_and_actionable_hint_for_connect_errors() {
        let leaf = LayeredTestError {
            msg: "failed to lookup address information: nodename nor servname provided",
            source: None,
        };
        let mid = LayeredTestError {
            msg: "dns error",
            source: Some(Box::new(leaf)),
        };
        let outer = LayeredTestError {
            msg: "client error (Connect)",
            source: Some(Box::new(mid)),
        };
        let kube_err = kube::Error::Service(Box::new(outer));
        let mapped = map_kube_error("API discovery", &kube_err);

        assert_eq!(mapped.kind, ErrorKind::Network);
        assert!(
            mapped.message.contains("client error (Connect)"),
            "expected outer wrapper in message: {}",
            mapped.message
        );
        assert!(
            mapped
                .message
                .contains("dns error: failed to lookup address information"),
            "expected root cause source chain in message: {}",
            mapped.message
        );
        let detail = mapped.detail.as_deref().unwrap_or_default();
        assert!(
            detail.contains("DNS resolution failed"),
            "expected DNS troubleshooting hint in detail: {detail}"
        );
    }

    #[test]
    fn map_kube_error_classifies_nested_tls_and_sign_in_causes() {
        let tls_leaf = LayeredTestError {
            msg: "invalid peer certificate: UnknownIssuer",
            source: None,
        };
        let tls_outer = LayeredTestError {
            msg: "client error (Connect)",
            source: Some(Box::new(tls_leaf)),
        };
        let mapped_tls =
            map_kube_error("API discovery", &kube::Error::Service(Box::new(tls_outer)));
        assert_eq!(mapped_tls.kind, ErrorKind::Network);
        assert!(mapped_tls.message.contains("UnknownIssuer"));
        assert!(
            mapped_tls
                .detail
                .as_deref()
                .unwrap_or_default()
                .contains("TLS handshake or certificate verification failed")
        );

        let auth_leaf = LayeredTestError {
            msg: "exec plugin failed: your aws sso token has expired",
            source: None,
        };
        let auth_outer = LayeredTestError {
            msg: "client error (Connect)",
            source: Some(Box::new(auth_leaf)),
        };
        let mapped_auth =
            map_kube_error("API discovery", &kube::Error::Service(Box::new(auth_outer)));
        assert_eq!(mapped_auth.kind, ErrorKind::SignInNeeded);
        assert!(mapped_auth.message.contains("aws sso token has expired"));
    }

    #[test]
    fn map_kube_error_classifies_read_events_and_transient_network_markers() {
        let reset = LayeredTestError {
            msg: "ServiceError: error reading a body from connection: Connection reset by peer (os error 54)",
            source: None,
        };
        let io_err = std::io::Error::new(std::io::ErrorKind::ConnectionReset, reset);
        let mapped = map_kube_error("watch deployments", &kube::Error::ReadEvents(io_err));
        assert_eq!(mapped.kind, ErrorKind::Network);
        assert!(mapped.message.contains("Error reading events stream"));
        assert!(mapped.message.contains("Connection reset by peer"));
        assert!(is_transient_transport_error(&mapped));
        assert!(
            mapped
                .detail
                .as_deref()
                .unwrap_or_default()
                .contains("dropped the connection")
        );

        let deadline = AppError::new(
            ErrorKind::Network,
            "watch pods: client error (Connect): deadline has elapsed",
        );
        assert!(is_transient_transport_error(&deadline));
        assert!(is_timeout_error(&deadline));

        let unreachable = AppError::new(
            ErrorKind::Network,
            "watch nodes: client error (Connect): tcp connect error: Network is unreachable (os error 51)",
        );
        assert!(is_transient_transport_error(&unreachable));
        assert!(!is_timeout_error(&unreachable));
    }

    #[test]
    fn format_error_chain_deduplicates_nested_messages() {
        let leaf = LayeredTestError {
            msg: "Connection refused (os error 61)",
            source: None,
        };
        let mid = LayeredTestError {
            msg: "tcp connect error: Connection refused (os error 61)",
            source: Some(Box::new(leaf)),
        };
        let outer = LayeredTestError {
            msg: "client error (Connect)",
            source: Some(Box::new(mid)),
        };
        let chain = format_error_chain(&outer);
        assert_eq!(
            chain,
            "client error (Connect): tcp connect error: Connection refused (os error 61)"
        );
        assert!(
            network_troubleshooting_hint(&chain)
                .unwrap_or_default()
                .contains("refused or dropped")
        );
    }

    #[test]
    fn network_troubleshooting_hint_handles_windows_winsock_errors() {
        let refused = network_troubleshooting_hint(
            "tcp connect error: No connection could be made because the target machine actively refused it. (os error 10061)",
        );
        assert!(refused.is_some_and(|h| h.contains("refused")));

        let timeout = network_troubleshooting_hint(
            "A connection attempt failed because the connected party did not properly respond after a period of time (os error 10060)",
        );
        assert!(timeout.is_some_and(|h| h.contains("timed out")));

        let dns = network_troubleshooting_hint("No such host is known. (os error 11001)");
        assert!(dns.is_some_and(|h| h.contains("DNS")));

        let send_req = network_troubleshooting_hint("client error (SendRequest)");
        assert!(send_req.is_some_and(|h| h.contains("refused or dropped")));

        let h2 = network_troubleshooting_hint("h2 protocol error: GOAWAY received");
        assert!(h2.is_some_and(|h| h.contains("refused or dropped")));
    }

    #[test]
    fn map_kube_error_classifies_exec_container_not_found_and_strips_parse_reason() {
        let status = kube::core::Status::failure(
            r#"container not found ("passiontech-conductor-worker")"#,
            "Failed to parse error data",
        )
        .with_code(500);
        let mapped = map_kube_error(
            "exec passiontech-dev/passiontech-conductor-worker-6d56db978d-k64rx",
            &kube::Error::Api(status.boxed()),
        );
        assert_eq!(mapped.kind, ErrorKind::NotFound);
        assert!(mapped.message.contains("container not found"));
        let detail = mapped.detail.as_deref().unwrap_or_default();
        assert!(
            !detail.contains("Failed to parse error data"),
            "synthetic kube-client reason must not leak into detail: {detail}"
        );
        assert!(detail.contains("container not found"));

        // Plain-text 500 that is NOT container-not-found stays Internal, still stripping reason.
        let other_500 =
            kube::core::Status::failure("upstream gateway crash", "Failed to parse error data")
                .with_code(500);
        let mapped_other = map_kube_error("exec ns/pod", &kube::Error::Api(other_500.boxed()));
        assert_eq!(mapped_other.kind, ErrorKind::Internal);
        assert_eq!(
            mapped_other.detail.as_deref(),
            Some("upstream gateway crash")
        );

        // Pod-validation variant ("container X is not valid for pod Y") also maps to NotFound.
        let invalid_container = kube::core::Status::failure(
            "container missing is not valid for pod api-0",
            "BadRequest",
        )
        .with_code(400);
        let mapped_invalid = map_kube_error(
            "exec default/api-0",
            &kube::Error::Api(invalid_container.boxed()),
        );
        assert_eq!(mapped_invalid.kind, ErrorKind::NotFound);
        assert!(
            mapped_invalid
                .detail
                .as_deref()
                .is_some_and(|d| d.starts_with("BadRequest: "))
        );
    }
}

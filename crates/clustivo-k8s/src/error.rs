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

/// Classifies a [`kube::Error`] into a structured [`AppError`] preserving HTTP status semantics
/// and surfacing `401` / exec-plugin failures as [`ErrorKind::SignInNeeded`].
#[must_use]
pub fn map_kube_error(context: &str, err: &kube::Error) -> AppError {
    match err {
        kube::Error::Api(status) => {
            let msg = format!("{context}: {} ({})", status.message, status.code);
            let kind = match status.code {
                401 => ErrorKind::SignInNeeded,
                403 => ErrorKind::Forbidden,
                404 => ErrorKind::NotFound,
                409 => ErrorKind::Conflict,
                422 | 400 => ErrorKind::Validation,
                429 => ErrorKind::Conflict,
                _ => ErrorKind::Internal,
            };
            AppError::new(kind, msg).with_detail(format!("{}: {}", status.reason, status.message))
        }
        kube::Error::Auth(auth_err) => {
            let text = auth_err.to_string();
            let lower = text.to_ascii_lowercase();
            let kind = if looks_like_sign_in_failure(&lower) {
                ErrorKind::SignInNeeded
            } else {
                ErrorKind::Auth
            };
            AppError::new(kind, format!("{context}: authentication failed")).with_detail(text)
        }
        kube::Error::InferConfig(inf_err) => {
            AppError::new(ErrorKind::Kubeconfig, format!("{context}: {inf_err}"))
        }
        kube::Error::HyperError(hyper_err) => {
            AppError::new(ErrorKind::Network, format!("{context}: {hyper_err}"))
        }
        kube::Error::Service(svc_err) => {
            let text = svc_err.to_string();
            let lower = text.to_ascii_lowercase();
            let kind = if looks_like_sign_in_failure(&lower) {
                ErrorKind::SignInNeeded
            } else {
                ErrorKind::Network
            };
            AppError::new(kind, format!("{context}: {text}"))
        }
        kube::Error::SerdeError(serde_err) => {
            AppError::new(ErrorKind::Validation, format!("{context}: {serde_err}"))
        }
        other => AppError::new(ErrorKind::Internal, format!("{context}: {other}")),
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
}

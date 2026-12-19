//! Kubernetes error classification, explicit `SignInRequired` detection, and TLS/PEM helpers.

use std::fmt;
use std::io::Cursor;

use clustivo_types::{AppError, ErrorKind};
use rustls::RootCertStore;
use rustls_pki_types::CertificateDer;

/// Explicit auth error indicating an exec credential plugin or OIDC session requires interactive
/// sign-in. Returning this stops background reconnect/watch retry loops immediately.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignInRequired {
    pub provider: String,
    pub stderr: String,
    pub exit_code: Option<i32>,
}

impl fmt::Display for SignInRequired {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "sign-in required for `{}`: {}",
            self.provider, self.stderr
        )
    }
}

impl std::error::Error for SignInRequired {}

impl SignInRequired {
    #[must_use]
    pub fn new(provider: impl Into<String>, stderr: impl Into<String>) -> Self {
        Self {
            provider: provider.into(),
            stderr: stderr.into(),
            exit_code: None,
        }
    }

    #[must_use]
    pub fn with_exit_code(mut self, exit_code: Option<i32>) -> Self {
        self.exit_code = exit_code;
        self
    }

    #[must_use]
    pub fn into_app_error(self) -> AppError {
        let detail = self.stderr.clone();
        let mut err = AppError::new(ErrorKind::SignInNeeded, self.to_string());
        if !detail.is_empty() {
            err = err.with_detail(detail);
        }
        err
    }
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
}

//! Pure error types shared across all Clustivo crates.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Broad classification for [`AppError`] so UI surfaces can render targeted guidance.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    Config,
    Kubeconfig,
    Auth,
    SignInNeeded,
    Network,
    Forbidden,
    NotFound,
    Conflict,
    ReadOnlyBlocked,
    ConfirmationRequired,
    Validation,
    Helm,
    Terminal,
    Storage,
    Keychain,
    UpdateCheckUnavailable,
    Cancelled,
    Unsupported,
    #[default]
    Internal,
}

/// Serializable, UI-agnostic application error crossing [`CoreCommand`]/[`CoreEvent`] boundaries.
#[derive(Clone, Debug, PartialEq, Eq, Error, Serialize, Deserialize)]
#[error("{message}")]
pub struct AppError {
    pub kind: ErrorKind,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl AppError {
    #[must_use]
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            detail: None,
        }
    }

    #[must_use]
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    #[must_use]
    pub fn config(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Config, msg)
    }

    #[must_use]
    pub fn read_only_blocked(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::ReadOnlyBlocked, msg)
    }

    #[must_use]
    pub fn confirmation_required(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::ConfirmationRequired, msg)
    }

    #[must_use]
    pub fn validation(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Validation, msg)
    }

    #[must_use]
    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::NotFound, msg)
    }

    #[must_use]
    pub fn forbidden(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Forbidden, msg)
    }

    #[must_use]
    pub fn storage(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Storage, msg)
    }

    #[must_use]
    pub fn keychain(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Keychain, msg)
    }

    #[must_use]
    pub fn update_check_unavailable(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::UpdateCheckUnavailable, msg)
    }

    #[must_use]
    pub fn cancelled() -> Self {
        Self::new(ErrorKind::Cancelled, "operation cancelled")
    }

    #[must_use]
    pub fn unsupported(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Unsupported, msg)
    }

    #[must_use]
    pub fn internal(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Internal, msg)
    }
}

impl From<std::io::Error> for AppError {
    fn from(err: std::io::Error) -> Self {
        Self::new(ErrorKind::Internal, err.to_string())
    }
}

impl From<serde_json::Error> for AppError {
    fn from(err: serde_json::Error) -> Self {
        Self::new(ErrorKind::Validation, err.to_string())
    }
}

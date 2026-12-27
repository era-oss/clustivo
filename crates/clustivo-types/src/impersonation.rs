//! Ephemeral session-scoped Kubernetes RBAC impersonation DTOs (`P0-1`).
//!
//! Impersonation specs are strictly RAM-only for an active cluster session and are
//! never written to kubeconfig or persisted to `config.toml`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::identity::ClusterId;

/// Ephemeral session-scoped RBAC impersonation specification (`P0-1`).
/// Never written to kubeconfig or persisted to `config.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpersonationSpec {
    /// Required K8s `Impersonate-User` header (e.g. `alice@corp.com` or `system:serviceaccount:ci:deployer`).
    pub user: String,
    /// Optional K8s `Impersonate-Group` headers (repeatable).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// Optional K8s `Impersonate-Uid` header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<String>,
    /// Optional K8s `Impersonate-Extra-<key>` multi-valued headers.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, Vec<String>>,
    /// Defaults to `false` (forces Read-Only on the session even on non-Prod clusters).
    /// Must be explicitly opted-in to attempt mutations while impersonating.
    #[serde(default)]
    pub allow_mutations: bool,
}

impl ImpersonationSpec {
    /// Convenience constructor for impersonating a Kubernetes `ServiceAccount`.
    #[must_use]
    pub fn service_account(namespace: &str, name: &str) -> Self {
        Self {
            user: format!("system:serviceaccount:{namespace}:{name}"),
            groups: vec![
                "system:serviceaccounts".to_owned(),
                format!("system:serviceaccounts:{namespace}"),
                "system:authenticated".to_owned(),
            ],
            uid: None,
            extra: BTreeMap::new(),
            allow_mutations: false,
        }
    }

    /// Compact single-line summary for `impersonation_banner` and SQLite audit logs.
    #[must_use]
    pub fn display_summary(&self) -> String {
        if self.groups.is_empty() {
            self.user.clone()
        } else {
            format!("{} [{}]", self.user, self.groups.join(", "))
        }
    }
}

/// Active impersonation state reported back to the UI for a connected cluster (`P0-1`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionImpersonationState {
    pub cluster_id: ClusterId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec: Option<ImpersonationSpec>,
    /// True whenever `spec.is_some()` and `!spec.allow_mutations`.
    #[serde(default)]
    pub forced_read_only: bool,
    /// Original context user label for audit visibility.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_identity: Option<String>,
    #[serde(default)]
    pub activated_at_epoch_ms: i64,
}

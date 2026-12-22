//! Pure DTOs for the auto-detected `External Secrets` (ESO) module.

use serde::{Deserialize, Serialize};

use crate::identity::{ClusterId, ObjectKey};
use crate::resource::HealthLevel;

/// Top-level KPI counters for the External Secrets Dashboard.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EsoKpis {
    pub external_secrets_synced: usize,
    pub external_secrets_error: usize,
    pub external_secrets_pending: usize,
    pub external_secrets_total: usize,
    pub stores_valid: usize,
    pub stores_invalid: usize,
    pub stores_total: usize,
    pub cluster_external_secrets_ready: usize,
    pub cluster_external_secrets_error: usize,
    pub cluster_external_secrets_total: usize,
    pub push_secrets_synced: usize,
    pub push_secrets_error: usize,
    pub push_secrets_total: usize,
    pub generators_total: usize,
}

/// Summary row for an `ExternalSecret` (`external-secrets.io/{v1,v1beta1}`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EsoExternalSecretRow {
    pub key: ObjectKey,
    pub namespace: String,
    pub name: String,
    pub store_name: String,
    pub store_kind: String,
    pub target_secret_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_interval: Option<String>,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sync_time: Option<String>,
    #[serde(default)]
    pub health: HealthLevel,
}

/// Unified summary row for `SecretStore` and `ClusterSecretStore`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EsoStoreSummary {
    pub key: ObjectKey,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default)]
    pub is_cluster_scope: bool,
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_method: Option<String>,
    pub connectivity_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default)]
    pub consumer_count: usize,
    #[serde(default)]
    pub health: HealthLevel,
}

/// Summary row for a `ClusterExternalSecret`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EsoClusterExternalSecretRow {
    pub key: ObjectKey,
    pub name: String,
    pub external_secret_name: String,
    #[serde(default)]
    pub provisioned_namespaces: usize,
    #[serde(default)]
    pub failed_namespaces: usize,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default)]
    pub health: HealthLevel,
}

/// Summary row for a `PushSecret` (`external-secrets.io/v1alpha1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EsoPushSecretRow {
    pub key: ObjectKey,
    pub namespace: String,
    pub name: String,
    pub secret_source_name: String,
    #[serde(default)]
    pub store_names: Vec<String>,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default)]
    pub health: HealthLevel,
}

/// Summary row for any `generators.external-secrets.io/v1alpha1` resource (with secrets redacted).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EsoGeneratorSummary {
    pub key: ObjectKey,
    pub kind: String,
    pub api_version: String,
    pub namespace: String,
    pub name: String,
    pub summary: String,
    #[serde(default)]
    pub health: HealthLevel,
}

/// Complete report emitted for the dedicated `External Secrets` module.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EsoDashboardReport {
    pub cluster_id: ClusterId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eso_api_version: Option<String>,
    #[serde(default)]
    pub kpis: EsoKpis,
    #[serde(default)]
    pub external_secrets: Vec<EsoExternalSecretRow>,
    #[serde(default)]
    pub stores: Vec<EsoStoreSummary>,
    #[serde(default)]
    pub cluster_external_secrets: Vec<EsoClusterExternalSecretRow>,
    #[serde(default)]
    pub push_secrets: Vec<EsoPushSecretRow>,
    #[serde(default)]
    pub generators: Vec<EsoGeneratorSummary>,
}

//! Pure DTOs for the auto-detected `OpenEverest v2` module (`core.openeverest.io/*`,
//! `backup.openeverest.io/*`, `monitoring.openeverest.io/*`, `extensions.openeverest.io/*`),
//! with seamless fallback mapping for legacy v1 `everest.percona.com/v1alpha1` resources.

use serde::{Deserialize, Serialize};

use crate::identity::{ClusterId, ObjectKey};
use crate::resource::HealthLevel;

/// Top-level KPI counters for the OpenEverest Dashboard.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenEverestKpis {
    pub instances_ready: usize,
    pub instances_degraded: usize,
    pub instances_total: usize,
    pub providers_ready: usize,
    pub providers_total: usize,
    pub backups_succeeded: usize,
    pub backups_failed: usize,
    pub backups_running: usize,
    pub backups_total: usize,
    pub restores_succeeded: usize,
    pub restores_failed: usize,
    pub restores_total: usize,
    pub backup_storages_total: usize,
    pub monitoring_bindings_total: usize,
    pub extensions_total: usize,
}

/// Compact per-component status summary inside an OpenEverest v2 `Instance`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenEverestComponentSummary {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replicas: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_replicas: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_size: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<String>,
}

/// Unified summary row for an OpenEverest v2 `Instance` (`core.openeverest.io/v1alpha1`)
/// or legacy v1 `DatabaseCluster` (`everest.percona.com/v1alpha1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenEverestInstanceRow {
    pub key: ObjectKey,
    pub namespace: String,
    pub name: String,
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topology: Option<String>,
    pub phase: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available: Option<bool>,
    #[serde(default)]
    pub stalled: bool,
    #[serde(default)]
    pub pending_maintenance: bool,
    #[serde(default)]
    pub is_v1: bool,
    #[serde(default)]
    pub components: Vec<OpenEverestComponentSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default)]
    pub health: HealthLevel,
}

/// Summary row for an OpenEverest v2 `Provider` (`core.openeverest.io/v1alpha1`)
/// or legacy v1 `DatabaseEngine` (`everest.percona.com/v1alpha1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenEverestProviderRow {
    pub key: ObjectKey,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_topology: Option<String>,
    #[serde(default)]
    pub versions_count: usize,
    #[serde(default)]
    pub topologies: Vec<String>,
    pub status: String,
    #[serde(default)]
    pub is_v1: bool,
    #[serde(default)]
    pub health: HealthLevel,
}

/// Summary row for an OpenEverest v2 `Backup` (`backup.openeverest.io/v1alpha1`)
/// or legacy v1 `DatabaseClusterBackup`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenEverestBackupRow {
    pub key: ObjectKey,
    pub namespace: String,
    pub name: String,
    pub instance_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_mode: Option<String>,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default)]
    pub health: HealthLevel,
}

/// Summary row for an OpenEverest v2 `Restore` (`backup.openeverest.io/v1alpha1`)
/// or legacy v1 `DatabaseClusterRestore`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenEverestRestoreRow {
    pub key: ObjectKey,
    pub namespace: String,
    pub name: String,
    pub instance_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_mode: Option<String>,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default)]
    pub health: HealthLevel,
}

/// Summary row for a `BackupStorage` / `BackupStorageClass` / `BackupClass`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenEverestStorageRow {
    pub key: ObjectKey,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bucket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    pub status: String,
    #[serde(default)]
    pub health: HealthLevel,
}

/// Summary row for OpenEverest v2 `monitoring.openeverest.io` and `extensions.openeverest.io` objects.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenEverestExtensionRow {
    pub key: ObjectKey,
    pub kind: String,
    pub api_group: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub name: String,
    pub summary: String,
    pub status: String,
    #[serde(default)]
    pub health: HealthLevel,
}

/// Complete report emitted for the dedicated `OpenEverest v2` module.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenEverestDashboardReport {
    pub cluster_id: ClusterId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_version: Option<String>,
    #[serde(default)]
    pub is_v2: bool,
    #[serde(default)]
    pub kpis: OpenEverestKpis,
    #[serde(default)]
    pub instances: Vec<OpenEverestInstanceRow>,
    #[serde(default)]
    pub providers: Vec<OpenEverestProviderRow>,
    #[serde(default)]
    pub backups: Vec<OpenEverestBackupRow>,
    #[serde(default)]
    pub restores: Vec<OpenEverestRestoreRow>,
    #[serde(default)]
    pub storages: Vec<OpenEverestStorageRow>,
    #[serde(default)]
    pub extensions: Vec<OpenEverestExtensionRow>,
}

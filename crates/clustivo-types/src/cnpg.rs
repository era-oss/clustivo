//! Pure DTOs for the auto-detected `CloudNativePG` (CNPG) module (`postgresql.cnpg.io/v1`).

use serde::{Deserialize, Serialize};

use crate::identity::{ClusterId, ObjectKey};
use crate::resource::HealthLevel;

/// Top-level KPI counters for the CloudNativePG Dashboard.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CnpgKpis {
    pub clusters_ready: usize,
    pub clusters_degraded: usize,
    pub clusters_total: usize,
    pub instances_ready: i64,
    pub instances_desired: i64,
    pub backups_completed: usize,
    pub backups_failed: usize,
    pub backups_running: usize,
    pub backups_total: usize,
    pub scheduled_backups_active: usize,
    pub scheduled_backups_suspended: usize,
    pub scheduled_backups_total: usize,
    pub poolers_ready: usize,
    pub poolers_total: usize,
    pub databases_applied: usize,
    pub databases_total: usize,
    pub catalogs_total: usize,
}

/// Summary row for a CNPG `Cluster` (`postgresql.cnpg.io/v1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CnpgClusterRow {
    pub key: ObjectKey,
    pub namespace: String,
    pub name: String,
    pub instances: i64,
    pub ready_instances: i64,
    pub phase: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_primary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_size: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_topology: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_successful_backup: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failed_backup: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_recoverability_point: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default)]
    pub health: HealthLevel,
}

/// Summary row for a CNPG `Backup` (`postgresql.cnpg.io/v1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CnpgBackupRow {
    pub key: ObjectKey,
    pub namespace: String,
    pub name: String,
    pub cluster_name: String,
    pub method: String,
    pub phase: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub health: HealthLevel,
}

/// Summary row for a CNPG `ScheduledBackup` (`postgresql.cnpg.io/v1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CnpgScheduledBackupRow {
    pub key: ObjectKey,
    pub namespace: String,
    pub name: String,
    pub cluster_name: String,
    pub schedule: String,
    pub method: String,
    #[serde(default)]
    pub suspended: bool,
    #[serde(default)]
    pub immediate: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_schedule_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_schedule_time: Option<String>,
    #[serde(default)]
    pub health: HealthLevel,
}

/// Summary row for a CNPG `Pooler` (`postgresql.cnpg.io/v1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CnpgPoolerRow {
    pub key: ObjectKey,
    pub namespace: String,
    pub name: String,
    pub cluster_name: String,
    pub pooler_type: String,
    pub instances: i64,
    pub ready_instances: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_name: Option<String>,
    pub status: String,
    #[serde(default)]
    pub health: HealthLevel,
}

/// Summary row for a CNPG `Database` (`postgresql.cnpg.io/v1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CnpgDatabaseRow {
    pub key: ObjectKey,
    pub namespace: String,
    pub name: String,
    pub cluster_name: String,
    pub db_name: String,
    pub owner: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reclaim_policy: Option<String>,
    #[serde(default)]
    pub applied: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default)]
    pub health: HealthLevel,
}

/// Summary row for a CNPG `ImageCatalog` or `ClusterImageCatalog`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CnpgCatalogRow {
    pub key: ObjectKey,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub name: String,
    pub image_count: usize,
    #[serde(default)]
    pub is_cluster_scope: bool,
}

/// Complete report emitted for the dedicated `CloudNativePG` module.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CnpgDashboardReport {
    pub cluster_id: ClusterId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_version: Option<String>,
    #[serde(default)]
    pub kpis: CnpgKpis,
    #[serde(default)]
    pub clusters: Vec<CnpgClusterRow>,
    #[serde(default)]
    pub backups: Vec<CnpgBackupRow>,
    #[serde(default)]
    pub scheduled_backups: Vec<CnpgScheduledBackupRow>,
    #[serde(default)]
    pub poolers: Vec<CnpgPoolerRow>,
    #[serde(default)]
    pub databases: Vec<CnpgDatabaseRow>,
    #[serde(default)]
    pub catalogs: Vec<CnpgCatalogRow>,
}

//! Pure DTOs for Multi-Cluster Environment Compare Matrix (`P0-3`).
//!
//! Security invariant: For `Secret` resources, ONLY sorted key names are represented in
//! [`CompareResourceCell::data_keys`]; Secret values are NEVER stored, hashed, or exposed.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::identity::{ClusterId, ObjectKey};
use crate::resource::HealthLevel;

/// Single environment column in a Multi-Cluster Compare Matrix (`Dev`, `Staging`, `Prod`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompareEnvironmentTarget {
    pub cluster_id: ClusterId,
    /// User-visible column label (e.g. `"dev-us"`, `"staging"`, `"prod-eu"`).
    pub label: String,
    /// Target namespace within `cluster_id` (`None` = match across namespaces by resource name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
}

/// Request specification for `CoreCommand::CompareEnvironments` (`P0-3`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiClusterCompareSpec {
    /// 2..=4 environment targets to compare left-to-right (index 0 is baseline).
    pub targets: Vec<CompareEnvironmentTarget>,
    /// Optional resource kind filter (empty = default workload/config/network set).
    #[serde(default)]
    pub kinds: Vec<String>,
    /// When true, return only rows with drift (hide `Synced` rows).
    #[serde(default)]
    pub only_drifted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_filter: Option<String>,
}

/// Categorized drift state across compared environments.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum EnvironmentDriftStatus {
    #[default]
    Synced,
    ImageSkew,
    ReplicaSkew,
    ResourceLimitsDrift,
    ConfigKeySkew,
    /// Secret key-name diff ONLY — values are NEVER inspected, hashed, or exposed.
    SecretKeySkew,
    MissingInTarget,
    ExtraInTarget,
    SpecDrift,
}

/// Per-cell summary for one `(Resource, EnvironmentTarget)` intersection.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompareResourceCell {
    pub present: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_key: Option<ObjectKey>,
    #[serde(default)]
    pub health: HealthLevel,
    /// Extracted container images (`repo:tag`), sorted deterministically.
    #[serde(default)]
    pub images: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replicas_desired: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replicas_ready: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_request_m: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_limit_m: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_request_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_limit_bytes: Option<u64>,
    /// Sorted key names for `ConfigMap` or `Secret` (STRICTLY key names only — NEVER Secret values!).
    #[serde(default)]
    pub data_keys: Vec<String>,
    /// Compact human-readable cell summary (e.g. `v2.4.1 · 3/3 · 250m/512Mi` or `4 keys`).
    #[serde(default)]
    pub summary: String,
    /// True when this cell differs from the baseline column.
    #[serde(default)]
    pub differs_from_baseline: bool,
}

/// One row in the Multi-Cluster Environment Compare Matrix.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentCompareRow {
    pub kind: String,
    pub name: String,
    pub status: EnvironmentDriftStatus,
    /// Additional secondary drift tags (e.g. both `ImageSkew` and `ReplicaSkew`).
    #[serde(default)]
    pub drift_tags: Vec<EnvironmentDriftStatus>,
    /// One cell per `targets[i]`, strictly aligned by index.
    pub cells: Vec<CompareResourceCell>,
    /// Secret/ConfigMap keys missing in at least one target relative to union of keys.
    #[serde(default)]
    pub missing_keys_by_target: BTreeMap<usize, Vec<String>>,
    /// Brief deterministic explanation of the drift.
    pub drift_summary: String,
}

/// Complete Multi-Cluster Environment Compare Matrix result (`P0-3`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentCompareMatrix {
    pub targets: Vec<CompareEnvironmentTarget>,
    pub total_resources: usize,
    pub synced_count: usize,
    pub drifted_count: usize,
    pub image_skew_count: usize,
    pub missing_count: usize,
    pub secret_key_skew_count: usize,
    #[serde(default)]
    pub rows: Vec<EnvironmentCompareRow>,
    pub generated_at_epoch_ms: i64,
}

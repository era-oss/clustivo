//! Pure-Rust Popeye-style cluster sanitizer and deterministic Pod triage DTOs.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::identity::{ClusterId, ObjectKey};
use crate::resource::HealthLevel;

/// Finding severity level emitted by `clustivo-analysis::sanitizer`.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SanitizerSeverity {
    #[default]
    Info,
    Warn,
    Error,
}

/// Single diagnostic finding produced by a `SanitizerRule`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizerFinding {
    /// Stable rule code (e.g. `"CLV-101"`).
    pub rule_id: String,
    pub category: String,
    pub severity: SanitizerSeverity,
    pub target: ObjectKey,
    pub message: String,
    pub remediation: String,
}

/// Weighted `0..=100` cluster health audit report.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizerReport {
    pub cluster_id: ClusterId,
    /// Weighted overall cluster score (`0..=100`).
    pub score: u8,
    /// Letter grade (`'A'`..=`'F'`).
    pub grade: char,
    #[serde(default)]
    pub category_scores: BTreeMap<String, u8>,
    #[serde(default)]
    pub findings: Vec<SanitizerFinding>,
    pub suppressed_count: usize,
    pub scanned_at_epoch_ms: i64,
}

/// Deterministic root-cause bucket for unhealthy Pods.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PodTriageCause {
    #[default]
    Healthy,
    CrashLoopBackOff,
    OomKilled,
    ImagePullBackOff,
    CreateContainerConfigError,
    Unschedulable,
    ProbeFailure,
    TerminatingStuck,
    UnknownFailure,
}

/// Actionable zero-LLM triage summary shown inside the Inspector Drawer for Pods.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PodTriageCard {
    pub cause: PodTriageCause,
    pub headline: String,
    pub explanation: String,
    pub exit_code: Option<i32>,
    pub container_name: Option<String>,
    #[serde(default)]
    pub suggested_actions: Vec<String>,
}

/// Single orphaned or unused Kubernetes resource detected by the Orphan Sweeper (`F-20.2`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanedResourceEntry {
    pub key: ObjectKey,
    pub category: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reclaimable_storage_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub age_ms: Option<i64>,
    #[serde(default)]
    pub suppressed_by_annotation: bool,
}

/// Complete report returned by a pure-Rust Orphan Sweeper scan (`F-20.2`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanSweepReport {
    pub cluster_id: ClusterId,
    #[serde(default)]
    pub entries: Vec<OrphanedResourceEntry>,
    #[serde(default)]
    pub counts_by_kind: BTreeMap<String, usize>,
    pub total_reclaimable_bytes: u64,
    pub scanned_at_epoch_ms: i64,
}

/// Outcome of a selective Orphan Sweeper deletion after mandatory local YAML backup (`F-20.2`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanDeleteResult {
    pub backup_bundle_path: String,
    #[serde(default)]
    pub deleted_keys: Vec<ObjectKey>,
    #[serde(default)]
    pub failed: Vec<(ObjectKey, String)>,
}

/// Ordered phase bar inside a Pod Startup Latency Waterfall (`F-20.6`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PodStartupPhase {
    /// `Scheduling` | `VolumeAttach` | `ImagePull` | `InitContainers` | `ContainerStart` | `ReadinessProbe` | `Ready`.
    pub phase_name: String,
    pub start_epoch_ms: i64,
    pub duration_ms: u64,
    pub detail: String,
    pub bottleneck: bool,
}

/// Complete Pod startup latency waterfall breakdown (`F-20.6`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PodStartupWaterfall {
    pub key: ObjectKey,
    pub total_duration_ms: u64,
    pub is_ready: bool,
    #[serde(default)]
    pub phases: Vec<PodStartupPhase>,
}

/// Correlated incident grouping related alerts, warning events, and unhealthy workloads (`F-20.6`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrelatedIncident {
    pub id: String,
    pub severity: HealthLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_candidate: Option<ObjectKey>,
    pub title: String,
    pub first_seen_epoch_ms: i64,
    pub last_seen_epoch_ms: i64,
    #[serde(default)]
    pub affected_resources: Vec<ObjectKey>,
    #[serde(default)]
    pub alert_names: Vec<String>,
    pub warning_event_count: usize,
    #[serde(default)]
    pub summary: String,
}

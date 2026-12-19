//! Pure-Rust Popeye-style cluster sanitizer and deterministic Pod triage DTOs.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::identity::{ClusterId, ObjectKey};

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

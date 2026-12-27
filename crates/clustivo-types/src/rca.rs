//! Pure DTOs for deterministic offline Root-Cause Analysis (RCA) playbooks & Incident Dossiers (`P0-4`).

use serde::{Deserialize, Serialize};

use crate::identity::{ClusterId, ObjectKey};
use crate::resource::HealthLevel;

/// Deterministic offline RCA playbook templates (`P0-4`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RcaPlaybookKind {
    #[default]
    AutoDetect,
    CrashLoopAndOom,
    PendingAndScheduling,
    ImagePullFailure,
    ServiceUnreachableAndDns,
    NodeNotReadyAndPressure,
    AdmissionWebhookFailure,
    GenericWorkloadTriage,
}

impl RcaPlaybookKind {
    pub const ALL: [Self; 8] = [
        Self::AutoDetect,
        Self::CrashLoopAndOom,
        Self::PendingAndScheduling,
        Self::ImagePullFailure,
        Self::ServiceUnreachableAndDns,
        Self::NodeNotReadyAndPressure,
        Self::AdmissionWebhookFailure,
        Self::GenericWorkloadTriage,
    ];
}

/// Request specification for `CoreCommand::RunRcaPlaybook` (`P0-4`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RcaPlaybookRequest {
    pub cluster_id: ClusterId,
    #[serde(default)]
    pub playbook: RcaPlaybookKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<ObjectKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incident_id: Option<String>,
    /// Max redacted log lines to capture per failing container (capped at 50).
    #[serde(default = "default_rca_log_lines")]
    pub max_log_lines: usize,
}

const fn default_rca_log_lines() -> usize {
    50
}

/// Outcome status of an individual deterministic RCA evidence step.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RcaStepStatus {
    #[default]
    Pass,
    Info,
    Warning,
    Critical,
    SkippedRbac,
    Unavailable,
}

/// Single deterministic evidence check inside an RCA playbook run.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RcaEvidenceStep {
    pub step_id: String,
    pub category: String,
    pub title: String,
    pub status: RcaStepStatus,
    pub summary: String,
    #[serde(default)]
    pub evidence_lines: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub related_key: Option<ObjectKey>,
}

/// Safe actionable follow-up linked from an RCA hypothesis.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RcaActionKind {
    #[default]
    OpenLogs,
    OpenPreviousLogs,
    OpenEvents,
    OpenYamlDiff,
    InspectImageLayers,
    OpenReachability,
    OpenDnsProbe,
    OpenRolloutRollback,
    OpenPodResize,
    OpenGitOpsPr,
    HandOffToAi,
}

/// Actionable remediation button metadata attached to an [`RcaHypothesis`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RcaNextAction {
    pub kind: RcaActionKind,
    pub label: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<ObjectKey>,
}

/// Ranked deterministic root-cause hypothesis backed by explicit `evidence_step_ids`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RcaHypothesis {
    pub rank: usize,
    /// `0..=100` deterministic confidence score derived from corroborating signals.
    pub confidence_pct: u8,
    pub severity: HealthLevel,
    pub title: String,
    pub explanation: String,
    #[serde(default)]
    pub evidence_step_ids: Vec<String>,
    #[serde(default)]
    pub next_actions: Vec<RcaNextAction>,
}

/// Export format for an Incident RCA Dossier (also reused for Compare matrix export).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RcaExportFormat {
    #[default]
    Markdown,
    Json,
}

/// Complete, 100% offline-deterministic, secret-redacted Incident RCA Dossier (`P0-4`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RcaDossier {
    pub id: String,
    pub cluster_id: ClusterId,
    pub resolved_playbook: RcaPlaybookKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<ObjectKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_name: Option<String>,
    pub headline: String,
    pub overall_health: HealthLevel,
    /// Always `true` — deterministic synthesis runs 100% offline with zero LLM dependency.
    pub deterministic_offline: bool,
    #[serde(default)]
    pub steps: Vec<RcaEvidenceStep>,
    #[serde(default)]
    pub hypotheses: Vec<RcaHypothesis>,
    /// Pre-redacted recent/previous container log excerpt (max 50 lines).
    #[serde(default)]
    pub redacted_log_excerpt: Vec<String>,
    /// Pre-rendered redacted Markdown postmortem dossier.
    #[serde(default)]
    pub markdown_summary: String,
    pub generated_at_epoch_ms: i64,
}

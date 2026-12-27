//! Encrypted offline `.clustivo-case` incident bundle & replay DTOs (`P2-3`).
//!
//! Pure Layer 0 data structures — zero crypto, filesystem, or network dependencies.
//! Passphrases are wrapped in [`RedactedSecret`] so `Debug` output always prints `[REDACTED]`
//! and buffers are scrubbed on drop.

use serde::{Deserialize, Serialize};

use crate::command::RedactedSecret;
use crate::helm::HelmLiveDriftReport;
use crate::identity::ClusterId;
use crate::intelligence::WebhookAuditReport;
use crate::rca::RcaDossier;
use crate::resource::{ClusterSnapshot, HealthLevel};
use crate::sanitizer::{PodTriageCard, SanitizerReport};
use crate::topology::ChangeTimelineEntry;

/// Canonical magic identifier inside decrypted `.clustivo-case` JSON payloads (`P2-3`).
pub const CASE_BUNDLE_FORMAT_MAGIC: &str = "CLUSTIVO_CASE_V1";
/// Current schema version for `.clustivo-case` JSON payloads (`P2-3`).
pub const CASE_BUNDLE_SCHEMA_VERSION: u32 = 1;
/// Synthetic [`ClusterId`] prefix identifying mounted read-only offline replay bundles (`P2-3`).
pub const REPLAY_CLUSTER_ID_PREFIX: &str = "replay:";

const fn default_true() -> bool {
    true
}

/// Provenance summary of mandatory Secret stripping & redaction performed before sealing (`P2-3`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseRedactionReport {
    /// Number of Kubernetes `Secret` objects completely omitted from the bundle.
    pub stripped_secret_objects: usize,
    /// Number of fields/lines redacted by `SafetyGuard` secret patterns.
    pub redacted_text_matches: usize,
    /// Always `true` — enforced before sealing and verified on open.
    pub secrets_excluded: bool,
}

/// Compact node triage summary embedded in a `.clustivo-case` bundle (`P2-3`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseNodeTriageSummary {
    pub node_name: String,
    pub status: String,
    pub health: HealthLevel,
    #[serde(default)]
    pub conditions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kubelet_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_usage_m: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_usage_bytes: Option<u64>,
}

/// Redacted container log excerpt stored inside a `.clustivo-case` bundle (`P2-3`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseRedactedLogExcerpt {
    pub namespace: String,
    pub pod_name: String,
    pub container_name: String,
    pub previous: bool,
    #[serde(default)]
    pub lines: Vec<String>,
}

/// Complete offline, redacted incident investigation bundle serialized inside `.clustivo-case` (`P2-3`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct IncidentCaseBundle {
    pub format_magic: String,
    pub schema_version: u32,
    pub case_id: String,
    pub title: String,
    #[serde(default)]
    pub notes: String,
    pub clustivo_version: String,
    pub exported_at_epoch_ms: i64,
    pub source_cluster_id: ClusterId,
    pub source_cluster_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace_scope: Option<String>,
    pub redaction_report: CaseRedactionReport,
    /// Sanitized `ClusterSnapshot` with ZERO `Secret` resources and `read_only = true`.
    pub snapshot: ClusterSnapshot,
    #[serde(default)]
    pub recent_events: Vec<ChangeTimelineEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rca_dossier: Option<RcaDossier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_audit: Option<WebhookAuditReport>,
    #[serde(default)]
    pub helm_live_drift: Vec<HelmLiveDriftReport>,
    #[serde(default)]
    pub pod_triage_cards: Vec<PodTriageCard>,
    #[serde(default)]
    pub node_summaries: Vec<CaseNodeTriageSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sanitizer_report: Option<SanitizerReport>,
    #[serde(default)]
    pub redacted_logs: Vec<CaseRedactedLogExcerpt>,
}

/// Lightweight UI summary of a mounted Offline Case Replay session (`P2-3`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenedCaseReplaySummary {
    /// Synthetic `ClusterId` (`replay:<case_id>`).
    pub replay_cluster_id: ClusterId,
    pub case_id: String,
    pub title: String,
    pub notes: String,
    pub source_cluster_name: String,
    pub source_file_display: String,
    pub exported_at_epoch_ms: i64,
    pub clustivo_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace_scope: Option<String>,
    pub redaction_report: CaseRedactionReport,
    pub resource_count: usize,
    pub event_count: usize,
    pub has_rca_dossier: bool,
    pub has_webhook_audit: bool,
    pub helm_drift_count: usize,
    pub pod_triage_count: usize,
    pub node_summary_count: usize,
    pub log_excerpt_count: usize,
}

/// Request to export an encrypted `.clustivo-case` bundle (`P2-3`).
///
/// Passphrase is NEVER persisted; wrapped in [`RedactedSecret`] (redacted `Debug`, scrubbed on drop).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportIncidentCaseRequest {
    pub cluster_id: ClusterId,
    pub title: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub output_path: String,
    pub passphrase: RedactedSecret,
    #[serde(default = "default_true")]
    pub include_rca: bool,
    #[serde(default = "default_true")]
    pub include_webhooks: bool,
    #[serde(default = "default_true")]
    pub include_helm_drift: bool,
    #[serde(default = "default_true")]
    pub include_logs: bool,
}

impl std::fmt::Debug for ExportIncidentCaseRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportIncidentCaseRequest")
            .field("cluster_id", &self.cluster_id)
            .field("title", &self.title)
            .field("notes", &self.notes)
            .field("namespace", &self.namespace)
            .field("output_path", &self.output_path)
            .field("passphrase", &"[REDACTED]")
            .field("include_rca", &self.include_rca)
            .field("include_webhooks", &self.include_webhooks)
            .field("include_helm_drift", &self.include_helm_drift)
            .field("include_logs", &self.include_logs)
            .finish()
    }
}

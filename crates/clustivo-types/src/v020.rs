//! Pure DTOs for `v0.2.0` features (`F-21.1`–`F-21.8`, `F-22.1`–`F-22.4` desktop notifications).
//!
//! Zero async runtime, zero I/O, zero UI dependencies.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::identity::{ClusterId, ObjectKey, ResourceKindRef};
use crate::resource::HealthLevel;

// ---------------------------------------------------------------------------
// F-21.1: Container Image & Helm Chart Inventory + Opt-In Freshness Audit
// ---------------------------------------------------------------------------

/// Container image role inside a Pod/workload spec.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageUsageRole {
    #[default]
    Container,
    InitContainer,
    EphemeralContainer,
    Sidecar,
}

/// Extracted container image inventory entry (`F-21.1`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageInventoryRow {
    pub image_raw: String,
    pub registry: String,
    pub repository: String,
    pub tag: Option<String>,
    pub digest: Option<String>,
    pub is_mutable_tag: bool,
    pub missing_digest: bool,
    pub pull_policies: Vec<String>,
    pub namespaces: Vec<String>,
    pub workloads: Vec<ObjectKey>,
    pub pod_count: usize,
    pub roles: Vec<ImageUsageRole>,
    /// True when the same `registry/repository` appears with >1 distinct tag across the cluster.
    pub has_tag_skew: bool,
    /// Optional upstream latest tag populated only on explicit opt-in online freshness check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_tag: Option<String>,
    /// Optional freshness status (`"up-to-date"`, `"outdated"`, `"unknown"`, `"error"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freshness_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freshness_note: Option<String>,
}

/// Helm chart freshness row correlated from installed Helm releases (`F-21.1`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelmChartInventoryRow {
    pub release_name: String,
    pub namespace: String,
    pub chart_name: String,
    pub installed_version: String,
    pub app_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freshness_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_name: Option<String>,
}

/// Aggregated offline/online image & Helm chart inventory report (`F-21.1`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageInventoryReport {
    pub cluster_id: ClusterId,
    pub unique_images: usize,
    pub total_pod_refs: usize,
    pub mutable_tag_count: usize,
    pub missing_digest_count: usize,
    pub skewed_repo_count: usize,
    pub outdated_count: usize,
    pub online_check_performed: bool,
    #[serde(default)]
    pub images: Vec<ImageInventoryRow>,
    #[serde(default)]
    pub skewed_repositories: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub charts: Vec<HelmChartInventoryRow>,
    #[serde(default)]
    pub notices: Vec<String>,
}

// ---------------------------------------------------------------------------
// F-21.2: NSA-CISA, CIS K8s Benchmark & MITRE ATT&CK Compliance Scorecard
// ---------------------------------------------------------------------------

/// Industry compliance benchmark framework (`F-21.2`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComplianceFramework {
    #[default]
    NsaCisa,
    CisK8sApi,
    MitreAttackContainers,
}

impl ComplianceFramework {
    pub const ALL: [Self; 3] = [Self::NsaCisa, Self::CisK8sApi, Self::MitreAttackContainers];

    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::NsaCisa => "nsa-cisa",
            Self::CisK8sApi => "cis-k8s",
            Self::MitreAttackContainers => "mitre-attack",
        }
    }

    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::NsaCisa => "NSA-CISA Hardening Guide",
            Self::CisK8sApi => "CIS Kubernetes Benchmark (API)",
            Self::MitreAttackContainers => "MITRE ATT&CK for Containers",
        }
    }
}

/// Severity level for compliance controls (`F-21.2`).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ComplianceSeverity {
    Low,
    #[default]
    Medium,
    High,
    Critical,
}

/// Per-control evaluation outcome (`F-21.2`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplianceControlResult {
    pub framework: ComplianceFramework,
    pub control_id: String,
    pub title: String,
    pub section: String,
    pub severity: ComplianceSeverity,
    pub passed_count: usize,
    pub failed_count: usize,
    #[serde(default)]
    pub failed_resources: Vec<ObjectKey>,
    pub remediation: String,
    /// Optional safe auto-fix rule ID when supported by `F-22.2`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autofix_rule_id: Option<String>,
}

/// Full offline compliance scorecard report (`F-21.2`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ComplianceScorecard {
    pub cluster_id: ClusterId,
    pub framework: ComplianceFramework,
    pub score_percent: f64,
    pub passed_controls: usize,
    pub failed_controls: usize,
    pub total_controls: usize,
    #[serde(default)]
    pub controls: Vec<ComplianceControlResult>,
    /// Optional SARIF 2.1.0 JSON rendered directly by `clustivo-analysis`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sarif_json: Option<String>,
}

// ---------------------------------------------------------------------------
// F-21.3: Stranded Capacity & Scheduling-Blocker Diagnostics
// ---------------------------------------------------------------------------

/// Classification of a node eviction / pod scheduling blocker (`F-21.3`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SchedulingBlockerKind {
    #[default]
    BlockingPdb,
    DoNotDisruptAnnotation,
    LocalStoragePin,
    RigidAntiAffinity,
    TaintMismatch,
    InsufficientCpuMemGpu,
    UnboundPvc,
}

/// Per-node / per-pod stranded capacity or eviction blocker finding (`F-21.3`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrandedCapacityFinding {
    pub kind: SchedulingBlockerKind,
    pub target: ObjectKey,
    pub node_name: Option<String>,
    pub reason: String,
    pub remediation: String,
    #[serde(default)]
    pub stranded_cpu_m: u64,
    #[serde(default)]
    pub stranded_mem_bytes: u64,
}

/// Node fit evaluation for a single unschedulable Pending Pod (`F-21.3`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingPodFitReport {
    pub pod_key: ObjectKey,
    pub nominated_node: Option<String>,
    pub blocker_reasons: Vec<SchedulingBlockerKind>,
    pub nodes_checked: usize,
    pub nodes_matching_taints: usize,
    pub nodes_with_cpu_mem: usize,
    pub detail: String,
}

/// Aggregated stranded capacity & scheduling-blocker report (`F-21.3`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrandedCapacityReport {
    pub cluster_id: ClusterId,
    pub blocked_node_count: usize,
    pub pending_pod_count: usize,
    pub total_stranded_cpu_m: u64,
    pub total_stranded_mem_bytes: u64,
    #[serde(default)]
    pub findings: Vec<StrandedCapacityFinding>,
    #[serde(default)]
    pub pending_fits: Vec<PendingPodFitReport>,
}

// ---------------------------------------------------------------------------
// F-21.4: Expanded Operator Actions (Velero / Flagger / SealedSecrets)
// ---------------------------------------------------------------------------

/// Progressive delivery action for Flagger Canaries / Argo Rollouts (`F-21.4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgressiveDeliveryAction {
    Promote,
    PromoteFull,
    Abort,
    Retry,
}

// ---------------------------------------------------------------------------
// F-21.5: Custom JSONPath Table Columns (`views.toml`) & Manual GVK Registration
// ---------------------------------------------------------------------------

/// Display formatting hint for custom JSONPath table columns (`F-21.5`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustomColumnFormatHint {
    #[default]
    Text,
    Number,
    Duration,
}

/// Single declarative JSONPath column persisted in `views.toml` (`F-21.5`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomViewColumnDef {
    pub header: String,
    pub jsonpath: String,
    #[serde(default)]
    pub format_hint: CustomColumnFormatHint,
    #[serde(default)]
    pub wide_only: bool,
}

/// Per-GVK custom column configuration persisted in `views.toml` (`F-21.5`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomGvkViewConfig {
    /// Canonical key: `group/version/Kind` (or `Kind` for core v1).
    pub gvk_key: String,
    #[serde(default)]
    pub columns: Vec<CustomViewColumnDef>,
}

// ---------------------------------------------------------------------------
// F-21.6: Container File Browser Enhancements & `kubectl-slice` GitOps Export
// ---------------------------------------------------------------------------

/// Result of slicing multi-document YAML into clean GitOps files (`F-21.6`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlicedExportResult {
    pub output_dir: String,
    pub files_written: usize,
    pub documents_skipped: usize,
    #[serde(default)]
    pub written_paths: Vec<String>,
}

/// Chunk streamed from `tail -F` inside a container (`F-21.6`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerTailChunk {
    pub key: ObjectKey,
    pub container: String,
    pub path: String,
    pub lines: Vec<String>,
    pub eof: bool,
}

// ---------------------------------------------------------------------------
// F-21.8: Community Theme Packs (`themes/*.toml`) & Custom Accent
// ---------------------------------------------------------------------------

/// User-importable community theme palette persisted in `<config_dir>/themes/*.toml` (`F-21.8`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomThemeSpec {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub is_dark: bool,
    pub bg_canvas: String,
    pub bg_surface: String,
    pub bg_elevated: String,
    pub border_base: String,
    pub text_primary: String,
    pub text_muted: String,
    pub accent_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warn_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub err_hex: Option<String>,
}

// ---------------------------------------------------------------------------
// F-22.1: AI/LLM Workload Micro-Views & Idle-GPU Waste Attribution
// ---------------------------------------------------------------------------

/// Summary row for an AI/LLM workload CRD (`InferencePool`, `LeaderWorkerSet`, `KubeRay`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiWorkloadRow {
    pub key: ObjectKey,
    pub workload_kind: String,
    pub status: String,
    pub health: HealthLevel,
    pub replicas_summary: String,
    pub gpu_count: u32,
    #[serde(default)]
    pub details: Vec<(String, String)>,
}

/// Idle-GPU waste attribution row (`F-22.1`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct IdleGpuWasteRow {
    pub node_or_pod: ObjectKey,
    pub allocated_gpus: u32,
    pub gpu_utilization_pct: Option<f64>,
    pub est_monthly_waste_usd: f64,
    pub is_idle: bool,
    pub note: String,
}

/// Combined AI/LLM workloads & idle-GPU waste report (`F-22.1`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct AiWorkloadsReport {
    pub cluster_id: ClusterId,
    pub total_allocated_gpus: u32,
    pub idle_gpu_count: u32,
    pub est_monthly_waste_usd: f64,
    pub has_dcgm_metrics: bool,
    #[serde(default)]
    pub workloads: Vec<AiWorkloadRow>,
    #[serde(default)]
    pub idle_waste_rows: Vec<IdleGpuWasteRow>,
}

// ---------------------------------------------------------------------------
// F-22.2: Diff-Gated Safe Auto-Fix Quick-Actions
// ---------------------------------------------------------------------------

/// Deterministic, minimal YAML strategic-merge patch for a Sanitizer / Compliance finding (`F-22.2`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoFixPatchProposal {
    pub rule_id: String,
    pub title: String,
    pub target: ObjectKey,
    pub patch_yaml: String,
    pub unified_diff_preview: String,
    pub rationale: String,
    pub requires_restart: bool,
}

// ---------------------------------------------------------------------------
// F-22.3: vCluster Host <-> Virtual Lineage
// ---------------------------------------------------------------------------

/// Lineage edge linking a host cluster `vcluster` StatefulSet/Pod to its virtual cluster context.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VClusterLineageEntry {
    pub host_cluster_id: ClusterId,
    pub host_namespace: String,
    pub vcluster_name: String,
    pub host_workload_key: Option<ObjectKey>,
    pub virtual_cluster_id: Option<ClusterId>,
    pub virtual_context_name: Option<String>,
    pub status: String,
    pub health: HealthLevel,
    pub synced_pod_count: usize,
}

/// Host↔Virtual cluster lineage report (`F-22.3`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VClusterLineageReport {
    pub host_cluster_id: ClusterId,
    #[serde(default)]
    pub entries: Vec<VClusterLineageEntry>,
}

// ---------------------------------------------------------------------------
// F-22.4: Opt-In Background Desktop OS Notification Preferences & Alert Event
// ---------------------------------------------------------------------------

/// Per-cluster / global opt-in background OS notification settings (`F-22.4`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopNotificationSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub notify_crashloop: bool,
    #[serde(default)]
    pub notify_node_not_ready: bool,
    #[serde(default)]
    pub notify_cert_expiry_days: Option<u32>,
    #[serde(default)]
    pub notify_firing_alerts: bool,
    /// Optional quiet-hours window in local 24h `HH` (e.g., `Some(22)`..`Some(7)`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quiet_hours_start_utc: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quiet_hours_end_utc: Option<u8>,
}

/// Emitted when a background threshold watcher detects a notable cluster alert (`F-22.4`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopAlertPayload {
    pub cluster_id: ClusterId,
    pub title: String,
    pub body: String,
    pub severity: HealthLevel,
    pub target: Option<ObjectKey>,
    pub created_at_epoch_ms: i64,
}

/// Explicit helper trait alias check keeping `ResourceKindRef` imported for pinned GVK docs.
pub type PinnedGvkRef = ResourceKindRef;

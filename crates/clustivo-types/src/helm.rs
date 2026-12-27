//! Native Helm v3 release inspection, revision diff, and GitOps (Argo CD / Flux) DTOs.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::identity::{ClusterId, ObjectKey};
use crate::ops::LocalDriftEntry;
use crate::resource::HealthLevel;

/// Storage driver used by Helm v3 for a release revision.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HelmStorageDriver {
    #[default]
    Secret,
    ConfigMap,
}

/// Compact summary row for a Helm v3 release.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelmReleaseSummary {
    pub cluster_id: ClusterId,
    pub namespace: String,
    pub name: String,
    pub revision: u32,
    pub status: String,
    pub chart_name: String,
    pub chart_version: String,
    pub app_version: String,
    pub updated_epoch_ms: i64,
    pub storage_driver: HelmStorageDriver,
}

/// Metadata for a Helm lifecycle hook inside a decoded release.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelmHookSummary {
    pub name: String,
    pub kind: String,
    pub path: String,
    pub events: Vec<String>,
    pub weight: i32,
}

/// Full decoded Helm v3 release payload (values, rendered manifest, notes, hooks, history).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct HelmReleaseDetail {
    pub summary: HelmReleaseSummary,
    pub description: String,
    pub notes: String,
    pub first_deployed: String,
    pub last_deployed: String,
    pub user_values_yaml: String,
    pub default_values_yaml: String,
    pub computed_values_yaml: String,
    pub manifest_yaml: String,
    #[serde(default)]
    pub hooks: Vec<HelmHookSummary>,
    #[serde(default)]
    pub available_revisions: Vec<u32>,
}

/// Line classification inside a [`HelmRevisionDiff`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HelmDiffLineKind {
    Context,
    Added,
    Removed,
}

/// Single line entry in a Helm revision diff.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelmDiffLine {
    pub kind: HelmDiffLineKind,
    pub old_line: Option<u32>,
    pub new_line: Option<u32>,
    pub text: String,
}

/// Structured diff comparing two revisions of a Helm v3 release.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelmRevisionDiff {
    pub cluster_id: ClusterId,
    pub namespace: String,
    pub release_name: String,
    pub from_revision: u32,
    pub to_revision: u32,
    pub values_diff: Vec<HelmDiffLine>,
    pub manifest_diff: Vec<HelmDiffLine>,
    pub values_added: usize,
    pub values_removed: usize,
    pub manifest_added: usize,
    pub manifest_removed: usize,
}

/// Supported GitOps controller platform.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitOpsTool {
    ArgoCd,
    FluxKustomization,
    FluxHelmRelease,
    FluxSource,
    FluxResourceSet,
    FluxImageAutomation,
}

/// Unified summary for an Argo CD Application or Flux Kustomization/HelmRelease.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitOpsAppSummary {
    pub cluster_id: ClusterId,
    pub tool: GitOpsTool,
    pub namespace: String,
    pub name: String,
    pub sync_status: String,
    pub health_status: String,
    pub revision: String,
    pub source_url: String,
    pub suspended: bool,
    pub message: Option<String>,
}

/// Configured Helm chart repository entry (`helm repo list` / `helm repo add`) (`F-12.2`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelmRepoEntry {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub is_oci: bool,
}

/// Search match returned by `helm search repo` (`F-12.2`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelmChartSearchHit {
    pub repo_name: String,
    pub chart_name: String,
    pub chart_version: String,
    pub app_version: String,
    pub description: String,
}

/// Fetched chart README, default values, and optional `values.schema.json` (`F-12.2`, `F-12.5`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct HelmChartReadme {
    pub chart_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub readme_markdown: String,
    pub default_values_yaml: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values_schema_json: Option<serde_json::Value>,
}

/// Parameters for installing a Helm chart via scoped local `helm` CLI (`F-12.2`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelmInstallSpec {
    pub cluster_id: ClusterId,
    pub namespace: String,
    pub release_name: String,
    pub chart_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default)]
    pub values_yaml: String,
    #[serde(default)]
    pub create_namespace: bool,
    #[serde(default)]
    pub dry_run: bool,
}

/// Parameters for upgrading an existing Helm release via scoped local `helm` CLI (`F-12.2`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelmUpgradeSpec {
    pub cluster_id: ClusterId,
    pub namespace: String,
    pub release_name: String,
    pub chart_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default)]
    pub values_yaml: String,
    #[serde(default)]
    pub atomic: bool,
    #[serde(default)]
    pub dry_run: bool,
}

/// Rendered manifest output from a local `helm template` dry-run preview (`F-12.2`, `F-06.9`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelmTemplateDryRunResult {
    pub release_name: String,
    pub rendered_yaml: String,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Options for triggering an Argo CD Application Sync (`F-12.3`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgoSyncOptions {
    #[serde(default)]
    pub prune: bool,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub apply_only: bool,
    #[serde(default)]
    pub force: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
}

/// Single `(app, cluster)` cell inside a multi-cluster GitOps Fleet matrix (`F-12.4`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitOpsFleetCell {
    pub cluster_id: ClusterId,
    pub app_name: String,
    pub namespace: String,
    pub tool: GitOpsTool,
    pub sync_status: String,
    pub health_status: String,
    pub revision: String,
    pub suspended: bool,
}

/// Cross-cluster Apps x Clusters GitOps sync status matrix (`F-12.4`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitOpsFleetMatrix {
    #[serde(default)]
    pub clusters: Vec<ClusterId>,
    #[serde(default)]
    pub apps: Vec<String>,
    #[serde(default)]
    pub cells: Vec<GitOpsFleetCell>,
}

// ============================================================================
// Lens 2026: Dedicated Argo CD (+ Rollouts & Settings) & Flux CD DTOs
// ============================================================================

/// Progressive delivery strategy for an `argoproj.io/v1alpha1` `Rollout`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArgoRolloutStrategy {
    Canary,
    BlueGreen,
    #[default]
    Unknown,
}

/// Supported mutation actions on an Argo `Rollout`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArgoRolloutAction {
    PromoteStep,
    PromoteFull,
    Abort,
    Retry,
    Restart,
}

impl ArgoRolloutAction {
    /// Returns `true` for high-risk actions requiring typed confirmation on Production clusters.
    #[must_use]
    pub const fn is_high_risk(self) -> bool {
        matches!(self, Self::PromoteFull | Self::Abort)
    }

    /// Stable lowercase action label for audit logging.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PromoteStep => "promote_step",
            Self::PromoteFull => "promote_full",
            Self::Abort => "abort",
            Self::Retry => "retry",
            Self::Restart => "restart",
        }
    }
}

/// Single step in an Argo Rollout canary pipeline.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgoRolloutStep {
    pub index: usize,
    pub kind: String,
    pub detail: String,
    #[serde(default)]
    pub completed: bool,
    #[serde(default)]
    pub current: bool,
    #[serde(default)]
    pub paused: bool,
}

/// Summary row and step pipeline for an `argoproj.io/v1alpha1` `Rollout`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgoRolloutSummary {
    pub key: ObjectKey,
    pub namespace: String,
    pub name: String,
    pub strategy: ArgoRolloutStrategy,
    pub phase: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default)]
    pub replicas_desired: u32,
    #[serde(default)]
    pub replicas_ready: u32,
    #[serde(default)]
    pub replicas_updated: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_step_index: Option<usize>,
    #[serde(default)]
    pub total_steps: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canary_weight: Option<u32>,
    #[serde(default)]
    pub paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stable_image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canary_image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_promotion_enabled: Option<bool>,
    #[serde(default)]
    pub steps: Vec<ArgoRolloutStep>,
    #[serde(default)]
    pub health: HealthLevel,
}

/// Summary row for `AnalysisTemplate`, `ClusterAnalysisTemplate`, or `AnalysisRun`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgoAnalysisSummary {
    pub key: ObjectKey,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub name: String,
    pub phase: String,
    #[serde(default)]
    pub providers: Vec<String>,
    #[serde(default)]
    pub metric_count: usize,
    #[serde(default)]
    pub pass_count: usize,
    #[serde(default)]
    pub fail_count: usize,
    #[serde(default)]
    pub health: HealthLevel,
}

/// Summary row for an `argoproj.io/v1alpha1` `Experiment`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgoExperimentSummary {
    pub key: ObjectKey,
    pub namespace: String,
    pub name: String,
    pub phase: String,
    #[serde(default)]
    pub template_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default)]
    pub health: HealthLevel,
}

/// Summary row for an `argoproj.io/v1alpha1` `ApplicationSet`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgoAppSetRow {
    pub key: ObjectKey,
    pub namespace: String,
    pub name: String,
    #[serde(default)]
    pub generators: Vec<String>,
    #[serde(default)]
    pub generated_app_count: usize,
    #[serde(default)]
    pub health: HealthLevel,
}

/// Summary row for an `argoproj.io/v1alpha1` `AppProject`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgoProjectRow {
    pub key: ObjectKey,
    pub namespace: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub source_repos: Vec<String>,
    #[serde(default)]
    pub destination_count: usize,
    #[serde(default)]
    pub app_count: usize,
    #[serde(default)]
    pub health: HealthLevel,
}

/// Redacted non-sensitive repository entry read from `argocd.argoproj.io/secret-type=repository|repo-creds`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgoRepoSettingRow {
    pub secret_name: String,
    pub namespace: String,
    pub url: String,
    pub repo_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(default)]
    pub enable_oci: bool,
    #[serde(default)]
    pub insecure: bool,
    #[serde(default)]
    pub is_creds_template: bool,
}

/// Redacted non-sensitive cluster entry read from `argocd.argoproj.io/secret-type=cluster`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgoClusterSettingRow {
    pub secret_name: String,
    pub namespace: String,
    pub name: String,
    pub server: String,
    #[serde(default)]
    pub namespaces: Vec<String>,
}

/// Safe non-sensitive key/value summary entry from `argocd-cm` or `argocd-rbac-cm`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgoConfigEntry {
    pub key: String,
    pub value_summary: String,
}

/// Read-only Argo CD configuration snapshot sourced strictly from K8s Secrets/ConfigMaps (zero login).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgoSettingsSnapshot {
    pub install_namespace: String,
    #[serde(default)]
    pub repositories: Vec<ArgoRepoSettingRow>,
    #[serde(default)]
    pub clusters: Vec<ArgoClusterSettingRow>,
    #[serde(default)]
    pub config_entries: Vec<ArgoConfigEntry>,
    #[serde(default)]
    pub rbac_entries: Vec<ArgoConfigEntry>,
    #[serde(default)]
    pub gpg_key_ids: Vec<String>,
}

/// Top-level KPI counters for the dedicated Argo CD module.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgoCdKpis {
    pub apps_total: usize,
    pub apps_synced: usize,
    pub apps_out_of_sync: usize,
    pub apps_unknown_sync: usize,
    pub apps_healthy: usize,
    pub apps_progressing: usize,
    pub apps_degraded: usize,
    pub apps_suspended: usize,
    pub apps_missing: usize,
    pub app_sets_total: usize,
    pub projects_total: usize,
    pub rollouts_total: usize,
    pub rollouts_healthy: usize,
    pub rollouts_paused: usize,
    pub rollouts_progressing: usize,
    pub rollouts_degraded: usize,
}

/// Complete report emitted for the dedicated `Argo CD` (+ Rollouts & Settings) module.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgoCdDashboardReport {
    pub cluster_id: ClusterId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub install_namespace: String,
    #[serde(default)]
    pub rollouts_installed: bool,
    #[serde(default)]
    pub kpis: ArgoCdKpis,
    #[serde(default)]
    pub apps: Vec<GitOpsAppSummary>,
    #[serde(default)]
    pub app_sets: Vec<ArgoAppSetRow>,
    #[serde(default)]
    pub projects: Vec<ArgoProjectRow>,
    #[serde(default)]
    pub rollouts: Vec<ArgoRolloutSummary>,
    #[serde(default)]
    pub analyses: Vec<ArgoAnalysisSummary>,
    #[serde(default)]
    pub experiments: Vec<ArgoExperimentSummary>,
    #[serde(default)]
    pub settings: ArgoSettingsSnapshot,
}

/// Flux CD Source resource family (`source.toolkit.fluxcd.io` & `source.extensions.fluxcd.io`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FluxSourceKind {
    #[default]
    GitRepository,
    HelmRepository,
    HelmChart,
    OciRepository,
    Bucket,
    ExternalArtifact,
    ArtifactGenerator,
}

impl FluxSourceKind {
    #[must_use]
    pub const fn as_kind_str(self) -> &'static str {
        match self {
            Self::GitRepository => "GitRepository",
            Self::HelmRepository => "HelmRepository",
            Self::HelmChart => "HelmChart",
            Self::OciRepository => "OCIRepository",
            Self::Bucket => "Bucket",
            Self::ExternalArtifact => "ExternalArtifact",
            Self::ArtifactGenerator => "ArtifactGenerator",
        }
    }
}

/// Summary row for a Flux CD Source object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FluxSourceSummary {
    pub key: ObjectKey,
    pub kind: FluxSourceKind,
    pub api_version: String,
    pub namespace: String,
    pub name: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub reference: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    #[serde(default)]
    pub ready: bool,
    #[serde(default)]
    pub suspended: bool,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default)]
    pub health: HealthLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_updated: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suspended_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suspended_at: Option<String>,
}

/// Flux CD Notification resource family (`notification.toolkit.fluxcd.io`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FluxNotificationKind {
    #[default]
    Alert,
    Provider,
    Receiver,
}

impl FluxNotificationKind {
    #[must_use]
    pub const fn as_kind_str(self) -> &'static str {
        match self {
            Self::Alert => "Alert",
            Self::Provider => "Provider",
            Self::Receiver => "Receiver",
        }
    }
}

/// Summary row for a Flux CD Notification object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FluxNotificationSummary {
    pub key: ObjectKey,
    pub kind: FluxNotificationKind,
    pub api_version: String,
    pub namespace: String,
    pub name: String,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub ready: bool,
    #[serde(default)]
    pub suspended: bool,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default)]
    pub health: HealthLevel,
}

/// Tier column for a node in the full-stack Flux GitOps DAG (`FL-04`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FluxLineageTier {
    Source,
    #[default]
    Reconciler,
    Workload,
    Pod,
}

/// Node in the Flux CD `Source -> Reconciler -> Workload -> Pod` lineage graph (`FL-04`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FluxLineageNode {
    pub id: String,
    pub key: ObjectKey,
    pub kind: String,
    pub namespace: String,
    pub name: String,
    #[serde(default)]
    pub detail: String,
    pub status: String,
    #[serde(default)]
    pub health: HealthLevel,
    #[serde(default)]
    pub suspended: bool,
    #[serde(default)]
    pub tier: FluxLineageTier,
    #[serde(default)]
    pub downstream_impacted: bool,
}

/// Directed edge inside the Flux CD lineage graph.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FluxLineageEdge {
    pub from_id: String,
    pub to_id: String,
    pub relation: String,
}

/// Source -> Reconciler -> Workload -> Pod lineage graph rendered on the Flux CD Dashboard.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FluxLineageGraph {
    #[serde(default)]
    pub nodes: Vec<FluxLineageNode>,
    #[serde(default)]
    pub edges: Vec<FluxLineageEdge>,
}

/// Recent Flux controller event row displayed on the Flux CD Dashboard.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FluxEventRow {
    pub timestamp_epoch_ms: i64,
    pub event_type: String,
    pub reason: String,
    pub involved_kind: String,
    pub involved_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub involved_namespace: Option<String>,
    pub message: String,
    #[serde(default)]
    pub count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
}

/// Health status of a single Flux controller (`FL-01`, from `FluxReport` or agentless Deployment fallback).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FluxControllerHealth {
    pub name: String,
    pub namespace: String,
    #[serde(default)]
    pub ready_replicas: u32,
    #[serde(default)]
    pub desired_replicas: u32,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub digest: String,
    pub status: String,
    #[serde(default)]
    pub health: HealthLevel,
    /// Data source tag (`"FluxReport"` or `"Deployment"`).
    #[serde(default)]
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_name: Option<String>,
}

/// Distribution and root-sync metadata extracted from `FluxReport` / `FluxInstance` or sources (`FL-01`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FluxDistributionInfo {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub managed_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_status: Option<String>,
    #[serde(default)]
    pub total_artifact_bytes: u64,
    #[serde(default)]
    pub artifact_summary: Vec<(String, u64)>,
}

/// Live-joined managed inventory entry for a Flux reconciler (`FL-03`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FluxManagedResourceStatus {
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub version: String,
    pub kind: String,
    #[serde(default)]
    pub namespace: String,
    pub name: String,
    /// `kstatus`-compatible label: `Current`, `InProgress`, `Failed`, `Terminating`, `NotFound`, `Unknown`.
    pub kstatus: String,
    #[serde(default)]
    pub health: HealthLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_key: Option<ObjectKey>,
}

/// Condition row extracted from `status.conditions[]` of a Flux object (`FL-06`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FluxConditionRow {
    pub condition_type: String,
    pub status: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_transition_time: Option<String>,
}

/// Reconciliation history entry from Flux `HelmRelease.status.history[]` (`FL-06`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FluxHelmHistoryEntry {
    pub version: u32,
    #[serde(default)]
    pub chart_name: String,
    #[serde(default)]
    pub chart_version: String,
    #[serde(default)]
    pub app_version: String,
    #[serde(default)]
    pub config_digest: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub first_deployed: String,
    #[serde(default)]
    pub last_deployed: String,
}

/// Redacted `spec.valuesFrom[]` reference for a Flux `HelmRelease` (`FL-06`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FluxValuesFromRef {
    pub kind: String,
    pub name: String,
    #[serde(default)]
    pub namespace: String,
    #[serde(default)]
    pub values_key: String,
    #[serde(default)]
    pub optional: bool,
    #[serde(default)]
    pub redacted_note: String,
}

/// Deep-dive diagnostics attached to each Flux `Kustomization` or `HelmRelease` (`FL-03`, `FL-06`, `FL-07`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FluxReconcilerDeepDive {
    pub object_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_account: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_applied_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_attempted_revision: Option<String>,
    #[serde(default)]
    pub has_revision_drift: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ref_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ref_namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ref_name: Option<String>,
    #[serde(default)]
    pub source_suspended: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suspended_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suspended_at: Option<String>,
    #[serde(default)]
    pub conditions: Vec<FluxConditionRow>,
    #[serde(default)]
    pub history: Vec<FluxHelmHistoryEntry>,
    #[serde(default)]
    pub values_from: Vec<FluxValuesFromRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_values_redacted: Option<String>,
    #[serde(default)]
    pub inventory: Vec<FluxManagedResourceStatus>,
}

/// Summary row for a Flux Operator `ResourceSet` (`fluxcd.controlplane.io/v1`) (`FL-02`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FluxResourceSetSummary {
    pub key: ObjectKey,
    pub namespace: String,
    pub name: String,
    #[serde(default)]
    pub ready: bool,
    #[serde(default)]
    pub suspended: bool,
    pub status: String,
    #[serde(default)]
    pub health: HealthLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default)]
    pub input_count: usize,
    #[serde(default)]
    pub providers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_applied_revision: Option<String>,
    #[serde(default)]
    pub inventory: Vec<FluxManagedResourceStatus>,
}

/// Summary row for a Flux Operator `ResourceSetInputProvider` (`FL-02`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FluxInputProviderSummary {
    pub key: ObjectKey,
    pub namespace: String,
    pub name: String,
    #[serde(default)]
    pub provider_type: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub ready: bool,
    #[serde(default)]
    pub suspended: bool,
    pub status: String,
    #[serde(default)]
    pub health: HealthLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default)]
    pub exported_count: usize,
}

/// Flux Image Automation resource kind (`image.toolkit.fluxcd.io/*`) (`FL-02`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FluxImageAutomationKind {
    #[default]
    ImageRepository,
    ImagePolicy,
    ImageUpdateAutomation,
}

impl FluxImageAutomationKind {
    #[must_use]
    pub const fn as_kind_str(self) -> &'static str {
        match self {
            Self::ImageRepository => "ImageRepository",
            Self::ImagePolicy => "ImagePolicy",
            Self::ImageUpdateAutomation => "ImageUpdateAutomation",
        }
    }
}

/// Summary row for `ImageRepository`, `ImagePolicy`, or `ImageUpdateAutomation` (`FL-02`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FluxImageAutomationSummary {
    pub key: ObjectKey,
    pub kind: FluxImageAutomationKind,
    pub api_version: String,
    pub namespace: String,
    pub name: String,
    #[serde(default)]
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_scan_or_push: Option<String>,
    #[serde(default)]
    pub ready: bool,
    #[serde(default)]
    pub suspended: bool,
    pub status: String,
    #[serde(default)]
    pub health: HealthLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// GitOps provenance origin classified by `clustivo_analysis::gitops_trace` (`FL-03`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitOpsProvenanceTool {
    FluxCd,
    ArgoCd,
    Helm,
    #[default]
    Unmanaged,
}

/// Single hop in a reverse GitOps provenance breadcrumb (`Source -> Reconciler -> Workload -> Pod`) (`FL-03`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitOpsProvenanceHop {
    pub kind: String,
    #[serde(default)]
    pub namespace: Option<String>,
    pub name: String,
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default)]
    pub health: HealthLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<ObjectKey>,
}

/// Full reverse GitOps provenance chain from upstream Source down to the inspected resource (`FL-03`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitOpsProvenanceChain {
    pub tool: GitOpsProvenanceTool,
    #[serde(default)]
    pub hops: Vec<GitOpsProvenanceHop>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconciler_key: Option<ObjectKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconciler_tool: Option<GitOpsTool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    #[serde(default)]
    pub unmanaged: bool,
}

/// Top-level KPI counters for the dedicated Flux CD module.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FluxKpis {
    pub sources_total: usize,
    pub sources_ready: usize,
    pub sources_failed: usize,
    pub sources_suspended: usize,
    pub kustomizations_total: usize,
    pub kustomizations_ready: usize,
    pub kustomizations_reconciling: usize,
    pub kustomizations_failed: usize,
    pub kustomizations_suspended: usize,
    pub helm_releases_total: usize,
    pub helm_releases_ready: usize,
    pub helm_releases_failed: usize,
    pub helm_releases_suspended: usize,
    pub notifications_total: usize,
    #[serde(default)]
    pub resource_sets_total: usize,
    #[serde(default)]
    pub resource_sets_ready: usize,
    #[serde(default)]
    pub resource_sets_failed: usize,
    #[serde(default)]
    pub image_automations_total: usize,
    #[serde(default)]
    pub image_automations_ready: usize,
    #[serde(default)]
    pub controllers_healthy: usize,
    #[serde(default)]
    pub controllers_total: usize,
}

/// Complete report emitted for the dedicated `Flux CD` module.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FluxDashboardReport {
    pub cluster_id: ClusterId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default)]
    pub kpis: FluxKpis,
    #[serde(default)]
    pub controllers: Vec<FluxControllerHealth>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distribution: Option<FluxDistributionInfo>,
    #[serde(default)]
    pub helm_releases: Vec<GitOpsAppSummary>,
    #[serde(default)]
    pub kustomizations: Vec<GitOpsAppSummary>,
    #[serde(default)]
    pub resource_sets: Vec<FluxResourceSetSummary>,
    #[serde(default)]
    pub input_providers: Vec<FluxInputProviderSummary>,
    #[serde(default)]
    pub image_automations: Vec<FluxImageAutomationSummary>,
    #[serde(default)]
    pub sources: Vec<FluxSourceSummary>,
    #[serde(default)]
    pub notifications: Vec<FluxNotificationSummary>,
    #[serde(default)]
    pub lineage: FluxLineageGraph,
    #[serde(default)]
    pub recent_events: Vec<FluxEventRow>,
    #[serde(default)]
    pub reconciler_details: BTreeMap<String, FluxReconcilerDeepDive>,
}

/// Live drift report comparing a decoded Helm release revision against live cluster objects (`UPG-1`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelmLiveDriftReport {
    pub cluster_id: ClusterId,
    pub namespace: String,
    pub release_name: String,
    pub revision: u32,
    #[serde(default)]
    pub entries: Vec<LocalDriftEntry>,
    pub in_sync_count: usize,
    pub drifted_count: usize,
    pub missing_in_cluster_count: usize,
    pub redacted_secret_count: usize,
    #[serde(default)]
    pub warnings: Vec<String>,
    pub checked_at_epoch_ms: i64,
}

//! Native Helm v3 release inspection, revision diff, and GitOps (Argo CD / Flux) DTOs.

use serde::{Deserialize, Serialize};

use crate::identity::ClusterId;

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

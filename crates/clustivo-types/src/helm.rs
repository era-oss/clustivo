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

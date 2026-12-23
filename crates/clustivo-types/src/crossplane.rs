//! Pure DTOs for Crossplane Composition / Claim / XR / Function / Managed Resource DAG
//! debugging (`:crossplane`).
//!
//! Zero async runtime, zero I/O, zero UI dependencies.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::identity::{ClusterId, ObjectKey};
use crate::resource::HealthLevel;

/// Semantic node category in a Crossplane Composition DAG.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum CrossplaneNodeKind {
    Claim,
    #[default]
    CompositeResource,
    Composition,
    PipelineStep,
    Function,
    ManagedResource,
    ProviderConfig,
    Provider,
    Xrd,
}

impl CrossplaneNodeKind {
    /// Human-readable short badge label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Claim => "Claim",
            Self::CompositeResource => "XR",
            Self::Composition => "Composition",
            Self::PipelineStep => "Step",
            Self::Function => "Function",
            Self::ManagedResource => "Managed",
            Self::ProviderConfig => "ProviderConfig",
            Self::Provider => "Provider",
            Self::Xrd => "XRD",
        }
    }

    /// Canonical left-to-right topological column layer index (`0..=5`).
    #[must_use]
    pub const fn default_layer(self) -> usize {
        match self {
            Self::Claim | Self::Xrd => 0,
            Self::CompositeResource => 1,
            Self::Composition => 2,
            Self::PipelineStep | Self::Function => 3,
            Self::ManagedResource => 4,
            Self::ProviderConfig | Self::Provider => 5,
        }
    }
}

/// Directed edge relation between two nodes in the Crossplane DAG.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrossplaneRelationKind {
    #[default]
    ClaimToXr,
    XrToComposition,
    CompositionToStep,
    StepToFunction,
    XrToManaged,
    StepToManaged,
    ManagedToProviderConfig,
    ProviderConfigToProvider,
    XrdDefinesXr,
}

impl CrossplaneRelationKind {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::ClaimToXr => "claims",
            Self::XrToComposition => "composed by",
            Self::CompositionToStep => "pipeline step",
            Self::StepToFunction => "runs function",
            Self::XrToManaged => "manages",
            Self::StepToManaged => "renders",
            Self::ManagedToProviderConfig => "uses config",
            Self::ProviderConfigToProvider => "provided by",
            Self::XrdDefinesXr => "defines",
        }
    }
}

/// Condition parsed from a Crossplane resource's `status.conditions[]`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossplaneCondition {
    pub condition_type: String,
    pub status: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_transition_time: Option<String>,
}

/// Single step in a Crossplane `Composition` (`spec.mode: Pipeline` or `Resources`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossplanePipelineStep {
    pub step_name: String,
    pub composition_name: String,
    #[serde(default)]
    pub function_ref: String,
    #[serde(default)]
    pub input_summary: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub health: HealthLevel,
}

/// Single positioned node in the Crossplane Composition DAG.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CrossplaneNode {
    pub id: String,
    pub kind: CrossplaneNodeKind,
    pub api_version: String,
    pub resource_kind: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xrd_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub composition_name: Option<String>,
    #[serde(default)]
    pub ready: Option<bool>,
    #[serde(default)]
    pub synced: Option<bool>,
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub orphaned: bool,
    #[serde(default)]
    pub stuck: bool,
    #[serde(default)]
    pub health: HealthLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub propagated_error: Option<String>,
    #[serde(default)]
    pub conditions: Vec<CrossplaneCondition>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<ObjectKey>,
    #[serde(default)]
    pub x: f32,
    #[serde(default)]
    pub y: f32,
    #[serde(default)]
    pub w: f32,
    #[serde(default)]
    pub h: f32,
    #[serde(default)]
    pub layer: usize,
}

/// Directed edge inside the Crossplane DAG.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossplaneEdge {
    pub from: String,
    pub to: String,
    pub relation: CrossplaneRelationKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default)]
    pub degraded: bool,
}

/// Summary row for a `Provider` or `Function` package (`pkg.crossplane.io`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossplanePackageSummary {
    pub kind: String,
    pub name: String,
    #[serde(default)]
    pub package_image: String,
    #[serde(default)]
    pub installed: bool,
    #[serde(default)]
    pub healthy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    #[serde(default)]
    pub health: HealthLevel,
    #[serde(default)]
    pub conditions: Vec<CrossplaneCondition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<ObjectKey>,
}

/// Summary row for a `CompositeResourceDefinition` (`apiextensions.crossplane.io`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossplaneXrdSummary {
    pub name: String,
    pub group: String,
    pub kind: String,
    pub plural: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_plural: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_composition: Option<String>,
    #[serde(default)]
    pub established: bool,
    #[serde(default)]
    pub offered: bool,
    #[serde(default)]
    pub xr_count: usize,
    #[serde(default)]
    pub claim_count: usize,
    #[serde(default)]
    pub health: HealthLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<ObjectKey>,
}

/// Summary row for a `Composition` (`apiextensions.crossplane.io`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossplaneCompositionSummary {
    pub name: String,
    pub composite_type_api_version: String,
    pub composite_type_kind: String,
    pub mode: String,
    #[serde(default)]
    pub pipeline_steps: Vec<CrossplanePipelineStep>,
    #[serde(default)]
    pub resource_templates_count: usize,
    #[serde(default)]
    pub xrs_using: usize,
    #[serde(default)]
    pub health: HealthLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<ObjectKey>,
}

/// Related Kubernetes Event row for a Crossplane resource.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossplaneEventRow {
    pub involved_kind: String,
    pub involved_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub reason: String,
    pub message: String,
    pub event_type: String,
    #[serde(default)]
    pub count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<String>,
}

/// Top-strip KPI counters for the Crossplane DAG view.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossplaneKpis {
    pub providers_total: usize,
    pub providers_healthy: usize,
    pub functions_total: usize,
    pub functions_healthy: usize,
    pub xrds_total: usize,
    pub compositions_total: usize,
    pub claims_total: usize,
    pub claims_ready: usize,
    pub xrs_total: usize,
    pub xrs_ready: usize,
    pub managed_total: usize,
    pub managed_ready: usize,
    pub managed_synced: usize,
    pub orphaned_count: usize,
    pub stuck_count: usize,
    pub paused_count: usize,
    pub cycle_warnings_count: usize,
}

/// Complete Crossplane Composition / Claim / XR / Function / Managed Resource DAG report.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CrossplaneReport {
    pub cluster_id: ClusterId,
    #[serde(default)]
    pub installed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default)]
    pub kpis: CrossplaneKpis,
    #[serde(default)]
    pub providers: Vec<CrossplanePackageSummary>,
    #[serde(default)]
    pub functions: Vec<CrossplanePackageSummary>,
    #[serde(default)]
    pub xrds: Vec<CrossplaneXrdSummary>,
    #[serde(default)]
    pub compositions: Vec<CrossplaneCompositionSummary>,
    #[serde(default)]
    pub nodes: Vec<CrossplaneNode>,
    #[serde(default)]
    pub edges: Vec<CrossplaneEdge>,
    #[serde(default)]
    pub orphaned_node_ids: Vec<String>,
    #[serde(default)]
    pub stuck_node_ids: Vec<String>,
    #[serde(default)]
    pub cycle_warnings: Vec<String>,
    #[serde(default)]
    pub events: Vec<CrossplaneEventRow>,
    #[serde(default)]
    pub captured_at_epoch_ms: i64,
}

/// SafetyGuard-gated Crossplane annotation mutation action (pause/resume or trigger reconcile).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrossplaneMutationAction {
    Pause,
    Resume,
    TriggerReconcile,
}

impl CrossplaneMutationAction {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pause => "pause",
            Self::Resume => "resume",
            Self::TriggerReconcile => "trigger_reconcile",
        }
    }
}

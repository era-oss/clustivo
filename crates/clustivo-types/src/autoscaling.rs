//! Pure DTOs for auto-detected ecosystem module visibility and the free local-first
//! Auto Scaling Dashboard (KEDA, HPA, Karpenter, VPA, Cluster Autoscaler, Pending Pods).

use serde::{Deserialize, Serialize};

use crate::identity::{ClusterId, ObjectKey};
use crate::resource::HealthLevel;

/// Per-cluster auto-detected ecosystem module flags controlling conditional sidebar sections.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedEcosystemModules {
    /// True when `argoproj.io` GitOps CRDs (`Application`, `ApplicationSet`, `AppProject`) exist.
    /// Strictly excludes Argo Workflows (`Workflow`, `CronWorkflow`, etc.).
    #[serde(default)]
    pub argo_cd: bool,
    /// True when `argoproj.io` Rollouts CRDs (`Rollout`, `AnalysisTemplate`, `AnalysisRun`, `Experiment`) exist.
    #[serde(default)]
    pub argo_rollouts: bool,
    /// True when any `*.toolkit.fluxcd.io` CRD exists.
    #[serde(default)]
    pub flux_cd: bool,
    /// True when any `external-secrets.io` or `generators.external-secrets.io` CRD exists.
    #[serde(default)]
    pub external_secrets: bool,
    /// True when `resource.k8s.io/*` DRA APIs exist OR any node reports extended accelerator capacity.
    #[serde(default)]
    pub dra_or_gpu: bool,
    /// True when `keda.sh` CRDs (`ScaledObject`, `ScaledJob`) exist.
    #[serde(default)]
    pub keda: bool,
    /// True when `karpenter.sh` CRDs (`NodePool`, `NodeClaim`) exist.
    #[serde(default)]
    pub karpenter: bool,
    /// True when `autoscaling.k8s.io` `VerticalPodAutoscaler` exists.
    #[serde(default)]
    pub vpa: bool,
    /// True when `cluster-autoscaler` status ConfigMap or controller pod is detected.
    #[serde(default)]
    pub cluster_autoscaler: bool,
    /// True when Crossplane CRDs (`apiextensions.crossplane.io`, `pkg.crossplane.io`) exist.
    #[serde(default)]
    pub crossplane: bool,
    /// True when CloudNativePG (`postgresql.cnpg.io`) CRDs exist.
    #[serde(default)]
    pub cnpg: bool,
    /// True when OpenEverest v2 (`*.openeverest.io`) or legacy v1 (`everest.percona.com`) CRDs exist.
    #[serde(default)]
    pub open_everest: bool,
    /// True when `kueue.x-k8s.io` CRDs (`ClusterQueue`, `LocalQueue`, `Workload`) exist (`P0-5`).
    #[serde(default)]
    pub kueue: bool,
    /// True when `jobset.x-k8s.io` `JobSet` CRDs exist (`P0-5`).
    #[serde(default)]
    pub jobset: bool,
}

impl DetectedEcosystemModules {
    /// True when the dedicated Argo CD sidebar section should be visible.
    #[must_use]
    pub const fn show_argo_cd_section(self) -> bool {
        self.argo_cd || self.argo_rollouts
    }

    /// True when the dedicated Kueue & JobSet GPU Queue sidebar section should be visible (`P0-5`).
    #[must_use]
    pub const fn show_kueue_section(self) -> bool {
        self.kueue || self.jobset
    }
}

/// Top-level health rollup banner on the Auto Scaling Dashboard.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoScalingOverallStatus {
    #[default]
    Healthy,
    Degraded,
    Blocked,
}

/// Detected operational state for an autoscaling operator/controller.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoScalingOperatorState {
    Running,
    Degraded,
    CrdsOnly,
    #[default]
    NotInstalled,
}

/// Single operator pill inside the Auto Scaling Dashboard header strip.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoScalingOperatorStatus {
    pub name: String,
    pub state: AutoScalingOperatorState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default)]
    pub pod_count: usize,
}

/// Diagnostic health state for a Karpenter `NodePool` or synthesized virtual node pool.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodePoolStatus {
    #[default]
    Ready,
    AtLimit,
    Drifted,
    Degraded,
}

/// Row rendered in the Auto Scaling `Node Pools` table.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct NodePoolScalingRow {
    pub name: String,
    pub status: NodePoolStatus,
    #[serde(default)]
    pub is_virtual: bool,
    #[serde(default)]
    pub nodes_ready: usize,
    #[serde(default)]
    pub nodes_total: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nodes_max: Option<usize>,
    #[serde(default)]
    pub cpu_used_cores: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_limit_cores: Option<f64>,
    #[serde(default)]
    pub cpu_requested_pct: f64,
    #[serde(default)]
    pub mem_used_gib: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_limit_gib: Option<f64>,
    #[serde(default)]
    pub spot_count: usize,
    #[serde(default)]
    pub expiring_soon_count: usize,
    #[serde(default)]
    pub drifted_count: usize,
    #[serde(default)]
    pub not_ready_count: usize,
    #[serde(default)]
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_key: Option<ObjectKey>,
}

/// Filterable category for the Auto Scaling `Needs Attention` queue.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScalingAttentionCategory {
    #[default]
    Failing,
    AtLimit,
    Pending,
    Drifted,
    Paused,
}

/// Prioritized item requiring operator attention on the Auto Scaling Dashboard.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScalingAttentionItem {
    pub severity: HealthLevel,
    pub category: ScalingAttentionCategory,
    pub kind: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub reason: String,
    pub message: String,
    pub key: ObjectKey,
    #[serde(default)]
    pub is_paused: bool,
    #[serde(default)]
    pub can_pause_keda: bool,
}

/// Scaling-filtered Kubernetes Event row shown in `Recent Scaling Activity`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScalingActivityEvent {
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
    pub involved_key: Option<ObjectKey>,
}

/// Top-row 5-card KPI counters for the Auto Scaling Dashboard.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoScalingKpis {
    pub scaled_objects_active: usize,
    pub scaled_objects_total: usize,
    pub scaled_objects_failing: usize,
    pub scaled_objects_paused: usize,
    pub hpas_scaling_freely: usize,
    pub hpas_total: usize,
    pub hpas_at_max: usize,
    pub pending_pods_total: usize,
    pub pending_pods_nominated: usize,
    pub node_pools_ready: usize,
    pub node_pools_total: usize,
    pub node_pools_at_limit: usize,
    pub node_claims_ready: usize,
    pub node_claims_total: usize,
    pub node_claims_launching: usize,
}

/// Complete report emitted for the free local-first Auto Scaling Dashboard.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct AutoScalingReport {
    pub cluster_id: ClusterId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub generated_epoch_ms: i64,
    pub overall_status: AutoScalingOverallStatus,
    #[serde(default)]
    pub operators: Vec<AutoScalingOperatorStatus>,
    #[serde(default)]
    pub kpis: AutoScalingKpis,
    #[serde(default)]
    pub node_pools: Vec<NodePoolScalingRow>,
    #[serde(default)]
    pub needs_attention: Vec<ScalingAttentionItem>,
    #[serde(default)]
    pub recent_activity: Vec<ScalingActivityEvent>,
    #[serde(default)]
    pub vpa_count: usize,
    #[serde(default)]
    pub keda_installed: bool,
    #[serde(default)]
    pub karpenter_installed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_autoscaler_summary: Option<String>,
}

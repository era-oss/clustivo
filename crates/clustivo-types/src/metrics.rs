//! Metrics time-series, PromQL explorer, Prometheus alerts, kubelet stats,
//! capacity matrix (`kube-capacity`), rightsizing, OpenCost, and control plane health DTOs.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::identity::{ClusterId, ObjectKey};

/// Display unit for a [`MetricsSeries`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricUnit {
    #[default]
    Millicores,
    Bytes,
    Percent,
    CountPerSec,
    /// Unscaled raw numeric sample (e.g. ad-hoc PromQL queries).
    Raw,
}

/// Data source backing a [`MetricsSeries`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricsSourceKind {
    PrometheusProxy,
    PrometheusExternal,
    #[default]
    MetricsServer,
    RequestsLimits,
    /// Kubelet `/stats/summary` node/volume metrics proxy (`F-20.7`).
    KubeletStats,
}

/// Single `(timestamp_epoch_ms, value)` observation.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct MetricPoint {
    pub timestamp_epoch_ms: i64,
    pub value: f64,
}

/// Named time-series rendered in `LineChart` / `BarChart` panels.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct MetricsSeries {
    pub id: String,
    pub label: String,
    pub unit: MetricUnit,
    pub source: MetricsSourceKind,
    pub points: Vec<MetricPoint>,
}

/// Hierarchy level inside the unified `kube-capacity` table (`Cluster -> NodePool -> Node -> Pod -> Container`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapacityRowLevel {
    #[default]
    Cluster,
    NodePool,
    Node,
    Pod,
    Container,
}

/// Unified resource capacity / requests / limits / actual usage row.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CapacityRow {
    pub id: String,
    pub parent_id: Option<String>,
    pub cluster_id: ClusterId,
    pub level: CapacityRowLevel,
    pub depth: u32,
    pub name: String,
    pub namespace: Option<String>,
    pub cpu_allocatable_m: Option<u64>,
    pub cpu_request_m: u64,
    pub cpu_limit_m: u64,
    pub cpu_usage_m: Option<u64>,
    pub mem_allocatable_bytes: Option<u64>,
    pub mem_request_bytes: u64,
    pub mem_limit_bytes: u64,
    pub mem_usage_bytes: Option<u64>,
    pub pod_count: u32,
    pub pod_capacity: Option<u32>,
    pub gpu_count: Option<u32>,
    pub overprovisioned_warning: bool,
    pub oom_risk_warning: bool,
}

/// Health status of an individual Kubernetes control-plane component.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlPlaneComponentStatus {
    Healthy,
    Degraded,
    Unhealthy,
    /// Explicitly distinguished for managed control planes (EKS/GKE/AKS) or RBAC-restricted clusters.
    #[default]
    NotVisible,
}

/// Single component inside [`ControlPlaneHealth`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlPlaneComponent {
    pub name: String,
    pub status: ControlPlaneComponentStatus,
    pub detail: Option<String>,
}

/// Tri-state probe result for `/livez` and `/readyz` distinguishing RBAC/managed hidden endpoints (`F-10.1`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlPlaneProbeState {
    Ok,
    Failing,
    #[default]
    NotVisible,
}

/// Aggregated control-plane probe results (`/version`, `/livez`, `/readyz`, system pods).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlPlaneHealth {
    pub api_server_url: String,
    pub version: String,
    pub livez_ok: bool,
    pub readyz_ok: bool,
    /// Optional explicit `/livez` probe state distinguishing `403`/`404` (`NotVisible`) from `Ok`/`Failing`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub livez_state: Option<ControlPlaneProbeState>,
    /// Optional explicit `/readyz` probe state distinguishing `403`/`404` (`NotVisible`) from `Ok`/`Failing`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readyz_state: Option<ControlPlaneProbeState>,
    #[serde(default)]
    pub failing_checks: Vec<String>,
    #[serde(default)]
    pub components: Vec<ControlPlaneComponent>,
}

impl ControlPlaneHealth {
    /// Returns the resolved `/livez` probe state, falling back to `livez_ok` when `livez_state` is unset.
    #[must_use]
    pub const fn effective_livez_state(&self) -> ControlPlaneProbeState {
        match self.livez_state {
            Some(state) => state,
            None => {
                if self.livez_ok {
                    ControlPlaneProbeState::Ok
                } else {
                    ControlPlaneProbeState::Failing
                }
            }
        }
    }

    /// Returns the resolved `/readyz` probe state, falling back to `readyz_ok` when `readyz_state` is unset.
    #[must_use]
    pub const fn effective_readyz_state(&self) -> ControlPlaneProbeState {
        match self.readyz_state {
            Some(state) => state,
            None => {
                if self.readyz_ok {
                    ControlPlaneProbeState::Ok
                } else {
                    ControlPlaneProbeState::Failing
                }
            }
        }
    }
}

/// PromQL execution mode (`instant` vs `range`) (`F-10.7`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromQlQueryKind {
    Instant,
    #[default]
    Range,
}

/// Request payload for executing an ad-hoc PromQL query (`F-10.7`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromQlQuerySpec {
    pub cluster_id: ClusterId,
    pub query: String,
    #[serde(default)]
    pub kind: PromQlQueryKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_epoch_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_epoch_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_secs: Option<u64>,
}

/// Result returned from an instant or range PromQL query (`F-10.5`, `F-10.7`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PromQlQueryResult {
    pub cluster_id: ClusterId,
    pub query: String,
    #[serde(default)]
    pub series: Vec<MetricsSeries>,
    /// Distinguishes an empty sample set from a transport/query error.
    pub empty_samples: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    pub executed_at_epoch_ms: i64,
}

/// User-editable PromQL snippet persisted in `promql.toml` (`F-10.7`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedPromQlSnippet {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub category: String,
    pub query: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub unit: MetricUnit,
}

/// Firing state of a Prometheus/Alertmanager alert (`F-10.5`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrometheusAlertState {
    #[default]
    Firing,
    Pending,
    Inactive,
}

/// Active alert returned by Prometheus `/api/v1/alerts` (`F-10.5`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrometheusAlert {
    pub name: String,
    pub severity: String,
    pub state: PrometheusAlertState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod: Option<String>,
    #[serde(default)]
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_at: Option<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

/// PVC byte/inode usage scraped from kubelet `nodes/proxy/stats/summary` (`F-10.5`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KubeletVolumeStat {
    pub pvc_name: String,
    pub namespace: String,
    pub pod_name: String,
    pub used_bytes: u64,
    pub capacity_bytes: u64,
    pub available_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inodes_used: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inodes_total: Option<u64>,
}

/// Node filesystem, CFS throttling, PSI contention, and PVC volume stats (`F-04.4`, `F-10.5`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct KubeletNodeStats {
    pub cluster_id: ClusterId,
    pub node_name: String,
    pub fs_used_bytes: u64,
    pub fs_capacity_bytes: u64,
    pub fs_available_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_fs_used_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_cfs_throttled_percent: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psi_cpu_some_avg10: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psi_memory_some_avg10: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psi_io_some_avg10: Option<f32>,
    #[serde(default)]
    pub volumes: Vec<KubeletVolumeStat>,
    pub collected_at_epoch_ms: i64,
}

/// Reason a workload/pod was flagged for rightsizing (`F-14.1`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RightsizingKind {
    Idle,
    #[default]
    Overprovisioned,
    OomRisk,
    MissingRequests,
}

/// Actionable rightsizing recommendation derived locally from requests vs usage/VPA (`F-14.1`, `F-14.3`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RightsizingRecommendation {
    pub cluster_id: ClusterId,
    pub namespace: String,
    pub pod_name: String,
    pub kind: RightsizingKind,
    pub current_cpu_request_m: u64,
    pub current_mem_request_bytes: u64,
    pub observed_cpu_usage_m: u64,
    pub observed_mem_usage_bytes: u64,
    pub suggested_cpu_request_m: u64,
    pub suggested_mem_request_bytes: u64,
    pub estimated_monthly_savings_usd: f64,
    /// `true` when derived from local pricing sheet rather than OpenCost cloud billing.
    pub estimated: bool,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpa_target_cpu_m: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpa_target_mem_bytes: Option<u64>,
    #[serde(default)]
    pub single_replica_risk: bool,
    #[serde(default)]
    pub pdb_protected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch_yaml: Option<String>,
}

/// Cost allocation row returned by optional in-cluster OpenCost `/allocation` proxy (`F-14.2`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct OpenCostAllocation {
    pub cluster_id: ClusterId,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub cpu_cost_usd: f64,
    pub ram_cost_usd: f64,
    pub gpu_cost_usd: f64,
    pub pv_cost_usd: f64,
    pub network_cost_usd: f64,
    pub total_cost_usd: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub efficiency: Option<f64>,
    pub window: String,
    #[serde(default)]
    pub estimated: bool,
}

/// Mounted PersistentVolumeClaim disk & inode utilization row (`df-pv`, `F-20.7`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PvcDiskUsageRow {
    pub pvc_key: ObjectKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_attributes_class: Option<String>,
    pub allow_expansion: bool,
    pub capacity_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_percent: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inodes_used_percent: Option<f64>,
    pub source: MetricsSourceKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

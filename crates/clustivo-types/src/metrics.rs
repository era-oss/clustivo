//! Metrics time-series, capacity matrix (`kube-capacity`), and control plane health DTOs.

use serde::{Deserialize, Serialize};

use crate::identity::ClusterId;

/// Display unit for a [`MetricsSeries`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricUnit {
    #[default]
    Millicores,
    Bytes,
    Percent,
    CountPerSec,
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

/// Aggregated control-plane probe results (`/version`, `/livez`, `/readyz`, system pods).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlPlaneHealth {
    pub api_server_url: String,
    pub version: String,
    pub livez_ok: bool,
    pub readyz_ok: bool,
    #[serde(default)]
    pub failing_checks: Vec<String>,
    #[serde(default)]
    pub components: Vec<ControlPlaneComponent>,
}

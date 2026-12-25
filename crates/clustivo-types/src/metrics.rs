//! Metrics time-series, PromQL explorer, Prometheus alerts, kubelet stats,
//! capacity matrix (`kube-capacity`), rightsizing, OpenCost, and control plane health DTOs.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::identity::{ClusterId, ObjectKey};
use crate::quantity::MemoryBytes;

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
    pub image_fs_capacity_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_fs_available_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_cfs_throttled_percent: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psi_cpu_some_avg10: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psi_memory_some_avg10: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psi_io_some_avg10: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inode_used: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inode_capacity: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rlimit_curproc: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rlimit_maxproc: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_rx_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_tx_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_rx_errors: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_tx_errors: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_psi_full_avg10: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_psi_full_avg10: Option<f64>,
    #[serde(default)]
    pub volumes: Vec<KubeletVolumeStat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stats_unavailable_reason: Option<String>,
    pub collected_at_epoch_ms: i64,
}

impl KubeletNodeStats {
    /// Returns node filesystem inode utilization percentage in `0.0..=100.0` when both
    /// `inode_used` and `inode_capacity > 0` are reported.
    #[must_use]
    pub fn inode_usage_percent(&self) -> Option<f64> {
        let used = self.inode_used?;
        let capacity = self.inode_capacity?;
        if capacity == 0 {
            return None;
        }
        Some(((used as f64 / capacity as f64) * 100.0).clamp(0.0, 100.0))
    }

    /// Returns node `rlimit` process utilization percentage in `0.0..=100.0` when both
    /// `rlimit_curproc` and `rlimit_maxproc > 0` are reported.
    #[must_use]
    pub fn rlimit_usage_percent(&self) -> Option<f64> {
        let cur = self.rlimit_curproc?;
        let max = self.rlimit_maxproc?;
        if max == 0 {
            return None;
        }
        Some(((cur as f64 / max as f64) * 100.0).clamp(0.0, 100.0))
    }
}

/// Resolved Node disk usage & capacity combining kubelet `/stats/summary` (`node.fs`)
/// with Kubernetes `Node.status.{capacity,allocatable}["ephemeral-storage"]` baselines.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct NodeDiskSummary {
    /// Total disk capacity in bytes: prefers `node.fs.capacityBytes` when live kubelet stats
    /// report it, otherwise falls back to `status.allocatable["ephemeral-storage"]` then
    /// `status.capacity["ephemeral-storage"]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    /// Live used bytes from kubelet `node.fs.usedBytes` (`None` when stats/summary is unavailable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_bytes: Option<u64>,
    /// Live available bytes from kubelet `node.fs.availableBytes` (`None` when unavailable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_bytes: Option<u64>,
    /// Disk utilization percentage in `0.0..=100.0` when both `used_bytes` and `total_bytes > 0` exist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_percent: Option<f32>,
    /// Baseline `status.capacity["ephemeral-storage"]` from the Node object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ephemeral_capacity_bytes: Option<u64>,
    /// Baseline `status.allocatable["ephemeral-storage"]` from the Node object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ephemeral_allocatable_bytes: Option<u64>,
    /// Live kubelet `node.fs.capacityBytes` when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fs_capacity_bytes: Option<u64>,
    /// Container runtime `node.runtime.imageFs.usedBytes` when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_fs_used_bytes: Option<u64>,
    /// Container runtime `node.runtime.imageFs.capacityBytes` when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_fs_capacity_bytes: Option<u64>,
    /// Container runtime `node.runtime.imageFs.availableBytes` when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_fs_available_bytes: Option<u64>,
    /// `true` when `used_bytes` was populated from live kubelet `/stats/summary`.
    pub from_kubelet_stats: bool,
    /// Optional reason why kubelet `/stats/summary` could not be queried (e.g. RBAC 403).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stats_unavailable_reason: Option<String>,
}

fn parse_k8s_storage_value(val: &serde_json::Value) -> Option<u64> {
    if let Some(s) = val.as_str() {
        MemoryBytes::parse_k8s(s).ok().map(MemoryBytes::as_bytes)
    } else {
        val.as_u64()
    }
}

/// Extracts `(capacity_bytes, allocatable_bytes)` from a Kubernetes Node JSON object's
/// `status.capacity["ephemeral-storage"]` and `status.allocatable["ephemeral-storage"]`.
#[must_use]
pub fn parse_node_ephemeral_storage(
    node_json: Option<&serde_json::Value>,
) -> (Option<u64>, Option<u64>) {
    let Some(v) = node_json else {
        return (None, None);
    };
    let cap = v
        .pointer("/status/capacity/ephemeral-storage")
        .and_then(parse_k8s_storage_value)
        .filter(|&b| b > 0);
    let alloc = v
        .pointer("/status/allocatable/ephemeral-storage")
        .and_then(parse_k8s_storage_value)
        .filter(|&b| b > 0);
    (cap, alloc)
}

/// Resolves a Node's disk summary by combining live kubelet `/stats/summary` metrics (when
/// available) with Kubernetes `Node.status.{capacity,allocatable}["ephemeral-storage"]` baselines.
#[must_use]
pub fn resolve_node_disk_summary(
    node_json: Option<&serde_json::Value>,
    stats: Option<&KubeletNodeStats>,
) -> Option<NodeDiskSummary> {
    let (ephemeral_capacity_bytes, ephemeral_allocatable_bytes) =
        parse_node_ephemeral_storage(node_json);
    let baseline_total = ephemeral_allocatable_bytes.or(ephemeral_capacity_bytes);

    let unavailable_reason = stats.and_then(|s| s.stats_unavailable_reason.clone());
    let live_stats = stats.filter(|s| {
        s.stats_unavailable_reason.is_none()
            && (s.fs_capacity_bytes > 0 || s.fs_used_bytes > 0 || s.fs_available_bytes > 0)
    });

    if let Some(st) = live_stats {
        let fs_capacity_bytes = (st.fs_capacity_bytes > 0).then_some(st.fs_capacity_bytes);
        let total_bytes = fs_capacity_bytes.or(baseline_total);
        let used_bytes = Some(st.fs_used_bytes);
        let available_bytes = if st.fs_available_bytes > 0 || st.fs_capacity_bytes > 0 {
            Some(st.fs_available_bytes)
        } else {
            total_bytes.map(|t| t.saturating_sub(st.fs_used_bytes))
        };
        let used_percent = total_bytes
            .filter(|&t| t > 0)
            .map(|t| ((st.fs_used_bytes as f64 / t as f64) * 100.0).clamp(0.0, 100.0) as f32);
        return Some(NodeDiskSummary {
            total_bytes,
            used_bytes,
            available_bytes,
            used_percent,
            ephemeral_capacity_bytes,
            ephemeral_allocatable_bytes,
            fs_capacity_bytes,
            image_fs_used_bytes: st.image_fs_used_bytes,
            image_fs_capacity_bytes: st.image_fs_capacity_bytes,
            image_fs_available_bytes: st.image_fs_available_bytes,
            from_kubelet_stats: true,
            stats_unavailable_reason: None,
        });
    }

    if baseline_total.is_none() && unavailable_reason.is_none() {
        return None;
    }

    Some(NodeDiskSummary {
        total_bytes: baseline_total,
        used_bytes: None,
        available_bytes: None,
        used_percent: None,
        ephemeral_capacity_bytes,
        ephemeral_allocatable_bytes,
        fs_capacity_bytes: None,
        image_fs_used_bytes: None,
        image_fs_capacity_bytes: None,
        image_fs_available_bytes: None,
        from_kubelet_stats: false,
        stats_unavailable_reason: unavailable_reason,
    })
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_node_disk_summary_combines_kubelet_stats_and_ephemeral_storage() {
        let gib = MemoryBytes::GIB;
        let node_json = serde_json::json!({
            "status": {
                "capacity": { "ephemeral-storage": "104857600Ki" },
                "allocatable": { "ephemeral-storage": "92Gi" }
            }
        });
        let stats = KubeletNodeStats {
            cluster_id: ClusterId::from("c1"),
            node_name: "worker-1".to_owned(),
            fs_used_bytes: 42 * gib,
            fs_capacity_bytes: 100 * gib,
            fs_available_bytes: 58 * gib,
            image_fs_used_bytes: Some(12 * gib),
            image_fs_capacity_bytes: Some(100 * gib),
            image_fs_available_bytes: Some(88 * gib),
            ..KubeletNodeStats::default()
        };

        let summary = resolve_node_disk_summary(Some(&node_json), Some(&stats))
            .expect("disk summary should resolve");
        assert!(summary.from_kubelet_stats);
        assert_eq!(summary.total_bytes, Some(100 * gib));
        assert_eq!(summary.used_bytes, Some(42 * gib));
        assert_eq!(summary.available_bytes, Some(58 * gib));
        assert!((summary.used_percent.expect("percent") - 42.0).abs() < 0.01);
        assert_eq!(summary.ephemeral_capacity_bytes, Some(100 * gib));
        assert_eq!(summary.ephemeral_allocatable_bytes, Some(92 * gib));
        assert_eq!(summary.image_fs_used_bytes, Some(12 * gib));
        assert_eq!(summary.image_fs_capacity_bytes, Some(100 * gib));
        assert_eq!(summary.stats_unavailable_reason, None);
        assert_eq!(stats.inode_usage_percent(), None);
        assert_eq!(stats.rlimit_usage_percent(), None);
    }

    #[test]
    fn kubelet_node_stats_inode_and_rlimit_percentages_handle_zero_capacity() {
        let stats = KubeletNodeStats {
            inode_used: Some(250),
            inode_capacity: Some(1_000),
            rlimit_curproc: Some(128),
            rlimit_maxproc: Some(512),
            ..KubeletNodeStats::default()
        };
        assert!((stats.inode_usage_percent().expect("inode %") - 25.0).abs() < 0.01);
        assert!((stats.rlimit_usage_percent().expect("rlimit %") - 25.0).abs() < 0.01);

        let zero_cap = KubeletNodeStats {
            inode_used: Some(1),
            inode_capacity: Some(0),
            rlimit_curproc: Some(1),
            rlimit_maxproc: Some(0),
            ..KubeletNodeStats::default()
        };
        assert_eq!(zero_cap.inode_usage_percent(), None);
        assert_eq!(zero_cap.rlimit_usage_percent(), None);

        let over_cap = KubeletNodeStats {
            inode_used: Some(1_500),
            inode_capacity: Some(1_000),
            rlimit_curproc: Some(600),
            rlimit_maxproc: Some(512),
            ..KubeletNodeStats::default()
        };
        assert_eq!(over_cap.inode_usage_percent(), Some(100.0));
        assert_eq!(over_cap.rlimit_usage_percent(), Some(100.0));
    }

    #[test]
    fn resolve_node_disk_summary_falls_back_to_ephemeral_storage_when_proxy_denied() {
        let gib = MemoryBytes::GIB;
        let node_json = serde_json::json!({
            "status": {
                "capacity": { "ephemeral-storage": "120Gi" },
                "allocatable": { "ephemeral-storage": "110Gi" }
            }
        });
        let denied = KubeletNodeStats {
            cluster_id: ClusterId::from("c1"),
            node_name: "worker-1".to_owned(),
            stats_unavailable_reason: Some("RBAC denied (nodes/proxy GET)".to_owned()),
            ..KubeletNodeStats::default()
        };

        let summary = resolve_node_disk_summary(Some(&node_json), Some(&denied))
            .expect("baseline fallback should resolve");
        assert!(!summary.from_kubelet_stats);
        assert_eq!(summary.total_bytes, Some(110 * gib));
        assert_eq!(summary.used_bytes, None);
        assert_eq!(summary.available_bytes, None);
        assert_eq!(summary.used_percent, None);
        assert_eq!(summary.ephemeral_capacity_bytes, Some(120 * gib));
        assert_eq!(summary.ephemeral_allocatable_bytes, Some(110 * gib));
        assert_eq!(
            summary.stats_unavailable_reason.as_deref(),
            Some("RBAC denied (nodes/proxy GET)")
        );

        // Without any stats object at all, still resolves from ephemeral-storage baseline.
        let no_stats = resolve_node_disk_summary(Some(&node_json), None)
            .expect("ephemeral-storage baseline without stats should resolve");
        assert!(!no_stats.from_kubelet_stats);
        assert_eq!(no_stats.total_bytes, Some(110 * gib));
        assert_eq!(no_stats.used_bytes, None);
    }

    #[test]
    fn resolve_node_disk_summary_uses_capacity_when_allocatable_absent() {
        let gib = MemoryBytes::GIB;
        let node_json = serde_json::json!({
            "status": {
                "capacity": { "ephemeral-storage": "80Gi" }
            }
        });
        let summary = resolve_node_disk_summary(Some(&node_json), None)
            .expect("capacity baseline should resolve");
        assert_eq!(summary.total_bytes, Some(80 * gib));
        assert_eq!(summary.ephemeral_capacity_bytes, Some(80 * gib));
        assert_eq!(summary.ephemeral_allocatable_bytes, None);
        assert_eq!(resolve_node_disk_summary(None, None), None);
    }
}

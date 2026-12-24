//! 4-Layout Topology Map, XRay Tree, Static Network Reachability, RBAC Tree & Change Timeline DTOs.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::identity::{ClusterId, ObjectKey, ResourceUid};
use crate::resource::HealthLevel;

/// Supported layout modes for Clustivo's GPU-rendered Topology Map.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TopologyLayoutKind {
    #[default]
    Architecture,
    Lanes,
    Grouped,
    Force,
}

/// Visual overlay mode applied onto Clustivo's Topology Map (`F-20.4`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TopologyOverlayMode {
    #[default]
    Standard,
    DevSecAttackSurface,
}

/// Semantic edge classification connecting two Kubernetes objects in the topology graph.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TopologyRelationKind {
    #[default]
    Owner,
    Selector,
    Route,
    Mount,
    Rbac,
    NetPol,
    /// Transitive synthetic edge created when an intermediate resource kind is hidden.
    Bridged,
}

/// Positioned node inside a [`TopologyGraph`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TopologyNode {
    pub id: String,
    pub key: ObjectKey,
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
    pub group_id: Option<String>,
    pub health: HealthLevel,
    #[serde(default)]
    pub badges: Vec<String>,
    pub in_blast_radius: bool,
}

/// Directed edge between two [`TopologyNode`]s.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyEdge {
    pub from: String,
    pub to: String,
    pub relation: TopologyRelationKind,
    pub label: Option<String>,
}

/// Outer grouping frame (Namespace card, Argo CD Application box, or Swimlane).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TopologyGroupBox {
    pub id: String,
    pub title: String,
    pub kind: String,
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

/// Complete laid-out topology graph ready for GPU `ZoomPan` + `canvas_with` rendering.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TopologyGraph {
    pub cluster_id: ClusterId,
    pub layout: TopologyLayoutKind,
    /// Actual layout used (`Force` automatically falls back to `Architecture` above 400 nodes).
    pub effective_layout: TopologyLayoutKind,
    #[serde(default)]
    pub nodes: Vec<TopologyNode>,
    #[serde(default)]
    pub edges: Vec<TopologyEdge>,
    #[serde(default)]
    pub groups: Vec<TopologyGroupBox>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_banner: Option<String>,
    /// Populated when the `>1,500` resources safeguard triggers so the UI prompts namespace filtering.
    #[serde(default)]
    pub over_limit_namespaces: Vec<(String, usize)>,
}

/// Recursive `ownerReferences` + reference hierarchy tree node (k9s XRay equivalent).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct XRayTreeNode {
    pub id: String,
    pub key: ObjectKey,
    pub label: String,
    pub status: String,
    pub health: HealthLevel,
    #[serde(default)]
    pub children: Vec<XRayTreeNode>,
}

/// Static network policy evaluation verdict between two workloads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReachabilityVerdict {
    #[default]
    Allow,
    Deny,
    Partial,
}

/// Single `(source, destination)` cell inside [`ReachabilityMatrix`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReachabilityCell {
    pub src_idx: usize,
    pub dst_idx: usize,
    pub verdict: ReachabilityVerdict,
    #[serde(default)]
    pub ports: Vec<String>,
    #[serde(default)]
    pub http_rules: Vec<String>,
    #[serde(default)]
    pub policies: Vec<String>,
}

/// Static NetworkPolicy + Cilium L3/L4/L7 workload-to-workload reachability matrix.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReachabilityMatrix {
    pub cluster_id: ClusterId,
    pub namespace: String,
    #[serde(default)]
    pub workloads: Vec<String>,
    #[serde(default)]
    pub cells: Vec<ReachabilityCell>,
}

/// Kind of RBAC subject (`User`, `Group`, `ServiceAccount`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RbacSubjectKind {
    User,
    Group,
    #[default]
    ServiceAccount,
}

/// Expanded permission rule granted via a Role or ClusterRole.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RbacRuleEntry {
    pub api_groups: Vec<String>,
    pub resources: Vec<String>,
    pub verbs: Vec<String>,
    pub resource_names: Vec<String>,
    pub is_wildcard: bool,
}

/// RoleBinding / ClusterRoleBinding linking a subject to a role.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RbacBindingEntry {
    pub binding_name: String,
    pub binding_namespace: Option<String>,
    pub role_kind: String,
    pub role_name: String,
    pub rules: Arc<[RbacRuleEntry]>,
}

/// Single subject entry inside [`RbacSubjectTree`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RbacSubjectNode {
    pub kind: RbacSubjectKind,
    pub name: String,
    pub namespace: Option<String>,
    pub has_cluster_admin: bool,
    pub bindings: Vec<RbacBindingEntry>,
}

/// Effective RBAC hierarchy grouped by subjects (`Users`, `Groups`, `ServiceAccounts`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RbacSubjectTree {
    pub cluster_id: ClusterId,
    #[serde(default)]
    pub subjects: Vec<RbacSubjectNode>,
}

/// Kind of event in the change timeline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeTimelineKind {
    Rollout,
    HelmRevision,
    ConfigChange,
    KubernetesEvent,
}

/// Chronological change entry correlating deploys, config edits, and cluster events.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeTimelineEntry {
    pub id: String,
    pub cluster_id: ClusterId,
    pub namespace: Option<String>,
    pub target_uid: Option<ResourceUid>,
    pub target_name: String,
    pub kind: ChangeTimelineKind,
    pub timestamp_epoch_ms: i64,
    pub summary: String,
    pub detail: Option<String>,
    pub health: HealthLevel,
}

/// Allocatable vs requested vs actual utilization ratio for a scalar resource (`F-11.5`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ResourceRatio {
    pub allocatable: u64,
    pub requested: u64,
    pub actual: Option<u64>,
    /// `requested / allocatable` (may exceed `1.0` if overcommitted).
    pub requested_ratio: f32,
    /// `actual / allocatable` when actual metrics are present.
    pub actual_ratio: Option<f32>,
}

/// Compact Pod representation inside a [`NodeTopologyCard`] (`F-11.5`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodePodSummary {
    pub key: ObjectKey,
    pub status: String,
    pub health: HealthLevel,
    pub cpu_request_m: u64,
    pub mem_request_bytes: u64,
    pub gpu_request: u32,
}

/// Aggregated Node card inside an availability Zone group (`F-11.5`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NodeTopologyCard {
    pub key: ObjectKey,
    pub node_name: String,
    pub node_pool: String,
    #[serde(default)]
    pub zone: String,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default)]
    pub is_spot: bool,
    #[serde(default)]
    pub kubelet_version: Option<String>,
    #[serde(default)]
    pub kubelet_version_skew: bool,
    pub health: HealthLevel,
    pub status: String,
    pub schedulable: bool,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub taints: Vec<String>,
    pub cpu: ResourceRatio,
    pub memory: ResourceRatio,
    pub pods_ratio: ResourceRatio,
    pub gpu_allocatable: u32,
    pub gpu_requested: u32,
    pub dra_slices: u32,
    pub dra_devices: u32,
    #[serde(default)]
    pub pods: Vec<NodePodSummary>,
}

/// Availability zone containing Node cards (`F-11.5`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ZoneTopologyGroup {
    pub zone: String,
    #[serde(default)]
    pub nodes: Vec<NodeTopologyCard>,
}

/// Cloud region containing availability Zone groups (`F-11.5`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RegionTopologyGroup {
    pub region: String,
    #[serde(default)]
    pub zones: Vec<ZoneTopologyGroup>,
}

/// Full `Region -> Zone -> Node -> Pods` hierarchy for a cluster (`F-11.5`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct NodeTopology {
    pub cluster_id: ClusterId,
    #[serde(default)]
    pub regions: Vec<RegionTopologyGroup>,
    pub total_nodes: usize,
    pub total_pods: usize,
    pub total_gpus: u32,
    pub total_dra_devices: u32,
}

/// Telemetry source supplying live L4/L7 traffic overlay metrics onto topology edges (`F-11.10`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficOverlaySource {
    Hubble,
    Istio,
    Combined,
    #[default]
    Unavailable,
}

/// Live RPS, error-rate, and p95 latency metric overlaid on a topology edge (`F-11.10`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TrafficEdgeMetric {
    pub source_workload: String,
    pub target_workload: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_namespace: Option<String>,
    pub requests_per_sec: f64,
    pub error_rate_percent: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p95_latency_ms: Option<f64>,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub source: TrafficOverlaySource,
}

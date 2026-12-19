//! Layer 1 pure-Rust, zero-I/O, zero-`tokio` computational analysis engine.
//!
//! Provides:
//! - [`sanitizer`]: Popeye-style cluster sanitizer rule engine (`CLV-101..CLV-555`, 0..=100 score)
//! - [`triage`]: Derived worst-pod workload status, exit-code diagnostics, and restart anomaly scoring
//! - [`topology`]: 4-layout `petgraph` resource map (`Architecture`, `Lanes`, `Grouped`, `Force`),
//!   kind bridging, 1/2-hop ego maps, blast radius, and 1,500-node safety guard
//! - [`xray`]: Cycle-safe `ownerReferences` + selector hierarchy tree with health rollups
//! - [`node_topology`]: `Region -> Zone -> Node -> Pods` grouping with CPU/Mem/Pod/GPU/DRA ratios
//! - [`reachability`]: Static zero-agent `NetworkPolicy` + `CiliumNetworkPolicy` L3/L4/L7 matrix
//! - [`rbac`]: Effective RBAC subject tree, reverse `who_can`, and escalation risk detection
//! - [`capacity`]: Unified `kube-capacity` matrix, namespace rollup, and rightsizing estimates
//! - [`timeline`]: Change timeline correlator with collision compaction and failure correlation

pub mod capacity;
mod helpers;
pub mod node_topology;
pub mod rbac;
pub mod reachability;
pub mod sanitizer;
pub mod timeline;
pub mod topology;
pub mod triage;
pub mod xray;

pub use capacity::{
    LocalPricingConfig, RightsizingKind, RightsizingRecommendation, compute_capacity_matrix,
    compute_namespace_capacity, compute_rightsizing_recommendations,
};
pub use node_topology::{
    NodePodSummary, NodeTopology, NodeTopologyCard, RegionTopologyGroup, ResourceRatio,
    ZoneTopologyGroup, build_node_topology,
};
pub use rbac::{
    RbacPermissionMatch, RbacRiskFinding, build_rbac_subject_tree, detect_rbac_escalation_risks,
    who_can,
};
pub use reachability::compute_reachability;
pub use sanitizer::{
    SanitizerContext, SanitizerOptions, SanitizerRule, run_sanitizer, run_sanitizer_with_options,
};
pub use timeline::{
    CorrelatedTimelineItem, build_change_timeline, compact_timeline_entries, correlate_timeline,
};
pub use topology::{
    FORCE_LAYOUT_MAX_NODES, MAX_TOPOLOGY_NODES, TopologyOptions, build_topology,
    compute_blast_radius, graph_namespaces,
};
pub use triage::{
    RestartAnomaly, classify_pod_state, derive_workload_status, restart_anomaly_score, triage_pod,
    triage_pod_with_events,
};
pub use xray::build_xray_tree;

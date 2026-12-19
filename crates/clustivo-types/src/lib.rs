//! Layer 0 pure DTOs, identifiers, Kubernetes `Quantity` math, Property Filter DSL, and
//! `CoreCommand`/`CoreEvent` contracts for Clustivo.
//!
//! This crate has zero async runtime, zero I/O, and zero UI dependencies.

pub mod command;
pub mod config;
pub mod error;
pub mod filter;
pub mod helm;
pub mod identity;
pub mod logs;
pub mod metrics;
pub mod portforward;
pub mod quantity;
pub mod resource;
pub mod sanitizer;
pub mod terminal;
pub mod topology;

pub use command::{CoreCommand, CoreEvent};
pub use config::{
    AliasRule, AppConfig, ClusterEnvironment, ClusterUserSettings, KeymapEntry, Language,
    NetworkProfile, NetworkTransport, OsKind, PlatformProfile, PrometheusConfig, ThemeKind,
};
pub use error::{AppError, ErrorKind};
pub use filter::{ColumnFilterExpr, FilterOp, FilterParseError, FilterToken, parse_duration_secs};
pub use helm::{
    GitOpsAppSummary, GitOpsTool, HelmDiffLine, HelmDiffLineKind, HelmHookSummary,
    HelmReleaseDetail, HelmReleaseSummary, HelmRevisionDiff, HelmStorageDriver,
};
pub use identity::{
    ClusterId, NamespaceScope, ObjectKey, ResourceCategory, ResourceKindRef, ResourceUid,
};
pub use logs::{
    LogChunk, LogLine, LogSeverity, LogSpan, LogStreamId, LogStreamSpec, LogStreamStatus, LogTarget,
};
pub use metrics::{
    CapacityRow, CapacityRowLevel, ControlPlaneComponent, ControlPlaneComponentStatus,
    ControlPlaneHealth, MetricPoint, MetricUnit, MetricsSeries, MetricsSourceKind,
};
pub use portforward::{
    PortForwardId, PortForwardSpec, PortForwardState, PortForwardStatus, PortForwardTarget,
};
pub use quantity::{CpuMillicores, MemoryBytes, Quantity, QuantityParseError};
pub use resource::{
    ClusterCatalogEntry, ClusterConnectionState, ClusterSnapshot, DerivedPodHealth, HealthLevel,
    PodStateBreakdown, RbacEffectiveSummary, ResourceColumnValue, ResourceRecord,
    WorkloadDerivedStatus,
};
pub use sanitizer::{
    PodTriageCard, PodTriageCause, SanitizerFinding, SanitizerReport, SanitizerSeverity,
};
pub use terminal::{
    TerminalSessionId, TerminalSize, TerminalTarget, VtCell, VtCellFlags, VtColor, VtCursor,
    VtGridSnapshot,
};
pub use topology::{
    ChangeTimelineEntry, ChangeTimelineKind, RbacBindingEntry, RbacRuleEntry, RbacSubjectKind,
    RbacSubjectNode, RbacSubjectTree, ReachabilityCell, ReachabilityMatrix, ReachabilityVerdict,
    TopologyEdge, TopologyGraph, TopologyGroupBox, TopologyLayoutKind, TopologyNode,
    TopologyRelationKind, XRayTreeNode,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_command_mutation_and_target_classification() {
        let cid = ClusterId::from("prod-1");
        let key = ObjectKey {
            cluster_id: cid.clone(),
            kind: ResourceKindRef::deployment(),
            namespace: Some("default".to_owned()),
            name: "web".to_owned(),
            uid: ResourceUid::from("uid-web"),
        };

        let scale = CoreCommand::ScaleWorkload {
            key: key.clone(),
            replicas: 3,
        };
        assert!(scale.is_cluster_mutation());
        assert_eq!(scale.target_cluster_id(), Some(&cid));

        let dry_run = CoreCommand::DryRunApplyYaml {
            cluster_id: cid.clone(),
            yaml: "kind: ConfigMap".to_owned(),
        };
        assert!(!dry_run.is_cluster_mutation());
        assert_eq!(dry_run.target_cluster_id(), Some(&cid));
    }

    #[test]
    fn app_config_serde_round_trip() {
        let cfg = AppConfig::default();
        let json = serde_json::to_string(&cfg).expect("serialize config");
        let decoded: AppConfig = serde_json::from_str(&json).expect("deserialize config");
        assert_eq!(cfg, decoded);
        assert_eq!(decoded.aliases.get("po").map(String::as_str), Some("pods"));
    }

    #[test]
    fn derived_pod_health_compact_label_formats_worst_and_others() {
        let health = DerivedPodHealth {
            worst_state: "CrashLoopBackOff".to_owned(),
            worst_count: 2,
            other_problem_count: 1,
            ready_pods: 1,
            total_pods: 4,
            total_restarts: 12,
            breakdown: Vec::new(),
        };
        assert_eq!(health.compact_label(), "CrashLoopBackOff (2) +1");
    }
}

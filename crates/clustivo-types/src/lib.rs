//! Layer 0 pure DTOs, identifiers, Kubernetes `Quantity` math, Property Filter DSL, and
//! `CoreCommand`/`CoreEvent` contracts for Clustivo.
//!
//! This crate has zero async runtime, zero I/O, and zero UI dependencies.

pub mod command;
pub mod config;
pub mod ecosystem;
pub mod error;
pub mod filter;
pub mod helm;
pub mod identity;
pub mod intelligence;
pub mod logs;
pub mod metrics;
pub mod ops;
pub mod portforward;
pub mod quantity;
pub mod resource;
pub mod sanitizer;
pub mod terminal;
pub mod topology;
pub mod update;

pub use command::{CoreCommand, CoreEvent};
pub use config::{
    AiConfig, AiProviderKind, AliasRule, AppConfig, ClusterEnvironment, ClusterUserSettings,
    ExternalLinkKind, ExternalLinkTemplate, ExternalPrometheusConfig, KeymapEntry,
    KubeBinaryOverride, Language, LocalPricingConfig, McpConfig, NetworkProfile, NetworkTransport,
    OsKind, PlatformProfile, PrometheusAuthKind, PrometheusConfig, SidebarPersona, ThemeKind,
};
pub use ecosystem::{
    AiActionProposal, AiAgentInfo, AiEvent, AiSessionId, CloudProviderKind, DiscoveredCloudCluster,
    McpServerState, PluginActionDef, PluginExecutionResult, PluginScope, SshConfigHost,
    SshConfigHostSource, WorkspacePresetBundle,
};
pub use error::{AppError, ErrorKind};
pub use filter::{ColumnFilterExpr, FilterOp, FilterParseError, FilterToken, parse_duration_secs};
pub use helm::{
    ArgoSyncOptions, GitOpsAppSummary, GitOpsFleetCell, GitOpsFleetMatrix, GitOpsTool,
    HelmChartReadme, HelmChartSearchHit, HelmDiffLine, HelmDiffLineKind, HelmHookSummary,
    HelmInstallSpec, HelmReleaseDetail, HelmReleaseSummary, HelmRepoEntry, HelmRevisionDiff,
    HelmStorageDriver, HelmTemplateDryRunResult, HelmUpgradeSpec,
};
pub use identity::{
    ClusterId, NamespaceScope, ObjectKey, ResourceCategory, ResourceKindRef, ResourceUid,
};
pub use intelligence::{
    CloudIamBinding, CloudIamProvider, CloudIamReport, OpenApiFieldDoc, OpenApiSchemaDoc,
    PolicyEvaluationReport, PolicyPack, PolicyRule, PolicyRuleKind, PolicyViolation,
    SecurityReportKind, SecurityReportSummary, SecuritySeverity, TlsCertInfo, TlsCertStatus,
    UpgradeFinding, UpgradeReadinessReport, UpgradeSeverity, VulnerabilityItem,
    YamlTemplateCategory, YamlTemplateEntry,
};
pub use logs::{
    LogChunk, LogLine, LogSeverity, LogSpan, LogStreamId, LogStreamSpec, LogStreamStatus, LogTarget,
};
pub use metrics::{
    CapacityRow, CapacityRowLevel, ControlPlaneComponent, ControlPlaneComponentStatus,
    ControlPlaneHealth, KubeletNodeStats, KubeletVolumeStat, MetricPoint, MetricUnit,
    MetricsSeries, MetricsSourceKind, OpenCostAllocation, PromQlQueryKind, PromQlQueryResult,
    PromQlQuerySpec, PrometheusAlert, PrometheusAlertState, RightsizingKind,
    RightsizingRecommendation, SavedPromQlSnippet,
};
pub use ops::{
    AppProject, AppProjectSelector, AuditHistoryItem, ConfigSnapshotDiff, ConfigSnapshotDiffEntry,
    ConfigSnapshotMeta, ContainerFileContent, ContainerFileEntry, DrainOptions, DrainPdbRisk,
    DrainReport, EphemeralContainerSpec, HttpBenchmarkResult, HttpBenchmarkSpec,
    JsonPathQueryResult, JsonPathQueryRow, LocalDevClusterInfo, LocalDevClusterKind,
    NodeTaintLabelPatch, NodeTaintSpec, SecretPatchEntry, SnapshotChangeKind, SweepAllFilter,
    SweepAllResult,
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
    ChangeTimelineEntry, ChangeTimelineKind, NodePodSummary, NodeTopology, NodeTopologyCard,
    RbacBindingEntry, RbacRuleEntry, RbacSubjectKind, RbacSubjectNode, RbacSubjectTree,
    ReachabilityCell, ReachabilityMatrix, ReachabilityVerdict, RegionTopologyGroup, ResourceRatio,
    TopologyEdge, TopologyGraph, TopologyGroupBox, TopologyLayoutKind, TopologyNode,
    TopologyRelationKind, XRayTreeNode, ZoneTopologyGroup,
};
pub use update::{
    CLUSTIVO_BUNDLE_ID, CLUSTIVO_NO_UPDATE_CHECK_ENV, DEFAULT_UPDATE_CHECK_INTERVAL_HOURS,
    DEFAULT_UPDATE_REPO, InstallOrigin, ReleaseAsset, RollbackState, UpdateChannel,
    UpdateHandoffManifest, UpdateProgress, UpdateReleaseInfo, UpdateSettings, UpdateStage,
    UpdateState,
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

        // Drain dry-run preview vs live drain
        let drain_preview = CoreCommand::DrainNode {
            cluster_id: cid.clone(),
            node_name: "node-1".to_owned(),
            options: DrainOptions {
                dry_run: true,
                ..DrainOptions::default()
            },
            confirmation_name: None,
        };
        assert!(!drain_preview.is_cluster_mutation());
        assert_eq!(drain_preview.target_cluster_id(), Some(&cid));

        let drain_live = CoreCommand::DrainNode {
            cluster_id: cid.clone(),
            node_name: "node-1".to_owned(),
            options: DrainOptions::default(),
            confirmation_name: Some("node-1".to_owned()),
        };
        assert!(drain_live.is_cluster_mutation());

        // Helm install dry-run vs live
        let helm_dry = CoreCommand::HelmInstall(HelmInstallSpec {
            cluster_id: cid.clone(),
            namespace: "default".to_owned(),
            release_name: "redis".to_owned(),
            chart_ref: "bitnami/redis".to_owned(),
            dry_run: true,
            ..HelmInstallSpec::default()
        });
        assert!(!helm_dry.is_cluster_mutation());
        assert_eq!(helm_dry.target_cluster_id(), Some(&cid));

        let helm_live = CoreCommand::HelmInstall(HelmInstallSpec {
            cluster_id: cid.clone(),
            namespace: "default".to_owned(),
            release_name: "redis".to_owned(),
            chart_ref: "bitnami/redis".to_owned(),
            dry_run: false,
            ..HelmInstallSpec::default()
        });
        assert!(helm_live.is_cluster_mutation());

        // Additional Round 1 mutations
        for cmd in [
            CoreCommand::CordonNode {
                cluster_id: cid.clone(),
                node_name: "node-1".to_owned(),
            },
            CoreCommand::UncordonNode {
                cluster_id: cid.clone(),
                node_name: "node-1".to_owned(),
            },
            CoreCommand::RolloutPause { key: key.clone() },
            CoreCommand::RolloutResume { key: key.clone() },
            CoreCommand::RolloutRollback {
                key: key.clone(),
                to_revision: Some(2),
            },
            CoreCommand::TriggerCronJob { key: key.clone() },
            CoreCommand::SuspendJobOrCronJob {
                key: key.clone(),
                suspend: true,
            },
            CoreCommand::EvictPod {
                key: key.clone(),
                grace_period_seconds: Some(30),
            },
            CoreCommand::ResizePvc {
                key: key.clone(),
                new_size: "50Gi".to_owned(),
            },
            CoreCommand::SetDefaultIngressClass { key: key.clone() },
            CoreCommand::PatchSecretData {
                key: key.clone(),
                entries: vec![SecretPatchEntry {
                    key: "API_KEY".to_owned(),
                    value_utf8: Some("v2".to_owned()),
                    value_base64: None,
                    delete: false,
                }],
            },
            CoreCommand::GitOpsReconcile {
                key: key.clone(),
                tool: GitOpsTool::FluxKustomization,
            },
            CoreCommand::GitOpsSuspend {
                key: key.clone(),
                tool: GitOpsTool::FluxHelmRelease,
                suspend: true,
            },
        ] {
            assert!(cmd.is_cluster_mutation(), "expected mutation: {cmd:?}");
            assert_eq!(cmd.target_cluster_id(), Some(&cid));
        }

        // Read-only commands
        for cmd in [
            CoreCommand::BuildChangeTimeline {
                cluster_id: cid.clone(),
                namespace: None,
                since_epoch_ms: None,
            },
            CoreCommand::BuildNodeTopology {
                cluster_id: cid.clone(),
            },
            CoreCommand::RunUpgradeReadinessScan {
                cluster_id: cid.clone(),
                target_version: "1.34".to_owned(),
            },
            CoreCommand::InspectTlsCerts {
                cluster_id: cid.clone(),
                namespace: None,
            },
            CoreCommand::ListSshConfigHosts,
            CoreCommand::McpServerStatus,
        ] {
            assert!(!cmd.is_cluster_mutation(), "expected read-only: {cmd:?}");
        }
    }

    #[test]
    fn app_config_serde_round_trip_and_legacy_backcompat() {
        let cfg = AppConfig::default();
        let json = serde_json::to_string(&cfg).expect("serialize config");
        let decoded: AppConfig = serde_json::from_str(&json).expect("deserialize config");
        assert_eq!(cfg, decoded);
        assert_eq!(decoded.aliases.get("po").map(String::as_str), Some("pods"));

        // Minimal legacy JSON with none of the Round 1 fields must deserialize cleanly.
        let legacy = r#"{"theme":"k9s_dense","global_read_only":true}"#;
        let parsed: AppConfig = serde_json::from_str(legacy).expect("legacy config deserialize");
        assert_eq!(parsed.theme, ThemeKind::K9sDense);
        assert!(parsed.global_read_only);
        assert_eq!(parsed.persona, SidebarPersona::Operator);
        assert!(!parsed.ai_config.enabled);
        assert!(parsed.ai_config.redact_secrets);
        assert!(parsed.ai_config.require_diff_approval);
        assert!(!parsed.mcp_config.enabled);
        assert!(parsed.mcp_config.read_only);
        assert_eq!(parsed.mcp_config.bind_address, "127.0.0.1");
        assert!(!parsed.tray_enabled);
        assert!(parsed.custom_label_columns.is_empty());
        assert!(parsed.external_links.is_empty());
        assert!(parsed.app_projects.is_empty());
        assert!((parsed.pricing.hours_per_month - 730.0).abs() < f64::EPSILON);
    }

    #[test]
    fn round1_command_and_event_json_round_trip() {
        let cid = ClusterId::from("staging-1");
        let cmd = CoreCommand::SendAiPrompt {
            session_id: AiSessionId::new("ai-1"),
            agent_id: "claude-code".to_owned(),
            cluster_id: Some(cid.clone()),
            context_key: None,
            prompt: "Why is checkout-api crashing?".to_owned(),
        };
        let cmd_json = serde_json::to_string(&cmd).expect("serialize cmd");
        let cmd_back: CoreCommand = serde_json::from_str(&cmd_json).expect("deserialize cmd");
        assert_eq!(cmd, cmd_back);

        let evt = CoreEvent::AiEvent(AiEvent::ApprovalRequired(AiActionProposal {
            proposal_id: "prop-1".to_owned(),
            session_id: AiSessionId::new("ai-1"),
            cluster_id: cid,
            title: "Scale deployment".to_owned(),
            description: "Scale checkout-api to 3 replicas".to_owned(),
            command_preview: "kubectl scale deploy/checkout-api --replicas=3".to_owned(),
            redacted_diff_before: "replicas: 1".to_owned(),
            redacted_diff_after: "replicas: 3".to_owned(),
            risk_tier: "standard".to_owned(),
        }));
        let evt_json = serde_json::to_string(&evt).expect("serialize evt");
        let evt_back: CoreEvent = serde_json::from_str(&evt_json).expect("deserialize evt");
        assert_eq!(evt, evt_back);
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

//! Layer 0 pure DTOs, identifiers, Kubernetes `Quantity` math, Property Filter DSL, and
//! `CoreCommand`/`CoreEvent` contracts for Clustivo.
//!
//! This crate has zero async runtime, zero I/O, and zero UI dependencies.

pub mod autoscaling;
pub mod billing;
pub mod case_bundle;
pub mod cnpg;
pub mod command;
pub mod compare;
pub mod config;
pub mod crossplane;
pub mod daemon;
pub mod dra;
pub mod ecosystem;
pub mod error;
pub mod error_logs;
pub mod eso;
pub mod expansion;
pub mod filter;
pub mod helm;
pub mod identity;
pub mod impersonation;
pub mod intelligence;
pub mod kubectl;
pub mod kueue;
pub mod logs;
pub mod metrics;
pub mod obs_net;
pub mod oci_layers;
pub mod openapi_form;
pub mod openeverest;
pub mod ops;
pub mod portforward;
pub mod quantity;
pub mod rca;
pub mod resource;
pub mod sanitizer;
pub mod terminal;
pub mod topology;
pub mod update;
pub mod v020;
pub mod wasm_catalog;
pub mod what_if;

pub use autoscaling::{
    AutoScalingKpis, AutoScalingOperatorState, AutoScalingOperatorStatus, AutoScalingOverallStatus,
    AutoScalingReport, DetectedEcosystemModules, NodePoolScalingRow, NodePoolStatus,
    ScalingActivityEvent, ScalingAttentionCategory, ScalingAttentionItem,
};
pub use billing::{
    BillingCapacityType, BillingCsvImportRequest, BillingEffectiveRate, BillingImportSummary,
    BillingNamespaceReconciliationRow, BillingOrphanSpendEntry, BillingProviderKind,
    BillingReconciliationReport, CostAttributionSource,
};
pub use case_bundle::{
    CASE_BUNDLE_FORMAT_MAGIC, CASE_BUNDLE_SCHEMA_VERSION, CaseNodeTriageSummary,
    CaseRedactedLogExcerpt, CaseRedactionReport, ExportIncidentCaseRequest, IncidentCaseBundle,
    OpenedCaseReplaySummary, REPLAY_CLUSTER_ID_PREFIX,
};
pub use cnpg::{
    CnpgBackupRow, CnpgCatalogRow, CnpgClusterRow, CnpgDashboardReport, CnpgDatabaseRow, CnpgKpis,
    CnpgPoolerRow, CnpgScheduledBackupRow,
};
pub use command::{CoreCommand, CoreEvent, RedactedSecret};
pub use compare::{
    CompareEnvironmentTarget, CompareResourceCell, EnvironmentCompareMatrix, EnvironmentCompareRow,
    EnvironmentDriftStatus, MultiClusterCompareSpec,
};
pub use config::{
    AiConfig, AiProviderKind, AliasRule, AppConfig, BreakGlassDuration, BreakGlassUnlockState,
    ClusterEnvironment, ClusterUserSettings, ClusterWorkspaceDef, ExternalLinkKind,
    ExternalLinkTemplate, ExternalPrometheusConfig, FavoriteResourceRef, KeymapBinding,
    KeymapEntry, KubeBinaryOverride, Language, LocalPricingConfig, McpConfig, NetworkProfile,
    NetworkTransport, OsKind, PlatformProfile, PrometheusAuthKind, PrometheusConfig,
    SidebarPersona, ThemeKind,
};
pub use crossplane::{
    CrossplaneCompositionSummary, CrossplaneCondition, CrossplaneEdge, CrossplaneEventRow,
    CrossplaneKpis, CrossplaneMutationAction, CrossplaneNode, CrossplaneNodeKind,
    CrossplanePackageSummary, CrossplanePipelineStep, CrossplaneRelationKind, CrossplaneReport,
    CrossplaneXrdSummary,
};
pub use daemon::{DaemonClientKind, DaemonStatusInfo};
pub use dra::{
    AcceleratorKindCount, DeviceResourcesReport, DraClaimConsumer, DraClaimState, DraClaimSummary,
    DraClaimTemplateSummary, DraClassSummary, DraDeviceEntry, DraDeviceHealth, DraDeviceTaint,
    DraMigPartitionSummary, DraSliceSummary, NodeAcceleratorRow,
};
pub use ecosystem::{
    AiActionProposal, AiAgentInfo, AiDiagnosticBundle, AiEvent, AiSessionId, CloudProviderKind,
    DiscoveredCloudCluster, McpServerState, PluginActionDef, PluginExecutionResult, PluginScope,
    RoProxyAuditEntryDto, RoProxyAuditSummary, SshConfigHost, SshConfigHostSource,
    WasmExtensionSummary, WorkspacePresetBundle,
};
pub use error::{AppError, ErrorKind};
pub use error_logs::{
    AppErrorLogEntry, AppErrorLogFilter, AppErrorLogOrigin, AppErrorSessionFilter,
    AppErrorSeverity, AppErrorSource, DEFAULT_ERROR_LOG_LIMIT, DiagnosticBreadcrumb,
    DiagnosticBreadcrumbKind, DiagnosticBundleSummary, DiagnosticExportFormat,
};
pub use eso::{
    EsoClusterExternalSecretRow, EsoDashboardReport, EsoExternalSecretRow, EsoGeneratorSummary,
    EsoKpis, EsoPushSecretRow, EsoStoreSummary,
};
pub use expansion::{
    CapiClusterSummary, CapiInventoryReport, CapiMachineRow, DevPodWorkspaceSummary,
    EncryptedSyncEnvelope, FalcoWebhookReceiverState, FederatedMemberCluster, FederationBindingRow,
    FederationControllerKind, FederationReport, GitForgeCliKind, GitOpsPrRequest, GitOpsPrResult,
    HubbleFlowBatch, HubbleFlowRecord, HubbleL7Protocol, HubbleServiceLatencySummary,
    HubbleStreamFilter, HubbleVerdict, IdpDeepLinkCard, LocalClusterActionKind,
    LocalClusterActionResult, LocalClusterActionSpec, LocalClusterProvider,
    LocalClusterProviderStatus, OptimizationCategory, OptimizationPlan, OptimizationProposal,
    PipelineEngineKind, PipelineHubReport, PipelineRunSummary, PipelineStepSpan,
    RenderedTemplateDoc, RuntimeAlertCategory, RuntimeSecurityAlert, RuntimeSecurityReport,
    RuntimeSecuritySource, SyncConflictResolution, TeamSpacePayload, TeamSyncBackendKind,
    TeamSyncConfig, TeamSyncSpaceSummary, TeamSyncStatusReport, TemplateDiagnostic,
    TemplatePreviewReport, TemplatePreviewRequest, TetragonPolicySummary,
    TrafficInterceptLaunchPreview, TrafficInterceptMode, TrafficInterceptSpec,
    TrafficInterceptTool, TrafficInterceptToolStatus, VClusterSleepSummary,
    WasmExtensionInstallSpec, WasmHostDispatchRequest, WasmHostDispatchResult, WebAuthMode,
    WebServerConfig, WebServerState,
};
pub use filter::{
    ColumnFilterExpr, CompiledColumnFilter, FilterOp, FilterParseError, FilterToken,
    parse_duration_secs,
};
pub use helm::{
    ArgoAnalysisSummary, ArgoAppSetRow, ArgoCdDashboardReport, ArgoCdKpis, ArgoClusterSettingRow,
    ArgoConfigEntry, ArgoExperimentSummary, ArgoProjectRow, ArgoRepoSettingRow, ArgoRolloutAction,
    ArgoRolloutStep, ArgoRolloutStrategy, ArgoRolloutSummary, ArgoSettingsSnapshot,
    ArgoSyncOptions, FluxConditionRow, FluxControllerHealth, FluxDashboardReport,
    FluxDistributionInfo, FluxEventRow, FluxHelmHistoryEntry, FluxImageAutomationKind,
    FluxImageAutomationSummary, FluxInputProviderSummary, FluxKpis, FluxLineageEdge,
    FluxLineageGraph, FluxLineageNode, FluxLineageTier, FluxManagedResourceStatus,
    FluxNotificationKind, FluxNotificationSummary, FluxReconcilerDeepDive, FluxResourceSetSummary,
    FluxSourceKind, FluxSourceSummary, FluxValuesFromRef, GitOpsAppSummary, GitOpsFleetCell,
    GitOpsFleetMatrix, GitOpsProvenanceChain, GitOpsProvenanceHop, GitOpsProvenanceTool,
    GitOpsTool, HelmChartReadme, HelmChartSearchHit, HelmDiffLine, HelmDiffLineKind,
    HelmHookSummary, HelmInstallSpec, HelmLiveDriftReport, HelmReleaseDetail, HelmReleaseSummary,
    HelmRepoEntry, HelmRevisionDiff, HelmStorageDriver, HelmTemplateDryRunResult, HelmUpgradeSpec,
};
pub use identity::{
    ClusterId, NamespaceScope, ObjectKey, ResourceCategory, ResourceKindRef, ResourceUid,
};
pub use impersonation::{ImpersonationSpec, SessionImpersonationState};
pub use intelligence::{
    AttackPathChain, AttackPathReport, AttackPathRiskTag, CloudIamBinding, CloudIamProvider,
    CloudIamReport, OpenApiFieldDoc, OpenApiSchemaDoc, OperatorKind, OperatorMicroViewSummary,
    OperatorResourceRow, PodCertRequestState, PodCertificateRequestInfo, PolicyEvaluationReport,
    PolicyPack, PolicyReportFinding, PolicyReportResult, PolicyReportSummary, PolicyRule,
    PolicyRuleKind, PolicyViolation, SecurityReportKind, SecurityReportSummary, SecuritySeverity,
    TlsCertInfo, TlsCertStatus, UpgradeFinding, UpgradeReadinessReport, UpgradeSeverity,
    VulnerabilityItem, WebhookAuditContext, WebhookAuditEntry, WebhookAuditReport, WebhookKind,
    WebhookNamespaceObjectProbe, WebhookObjectProbeStatus, WebhookResourceMeta,
    WebhookResourceObjectCount, WebhookRiskLevel, WebhookRuleSummary, WebhookScopeClass,
    YamlTemplateCategory, YamlTemplateEntry,
};
pub use kubectl::{
    KubectlCommandKind, KubectlCommandSpec, build_kubectl_argv, build_kubectl_command_for_object,
    format_chmod_600_command, format_chmod_600_command_many, format_kubectl_command,
    shell_quote_if_needed, shell_quote_posix,
};
pub use kueue::{
    JobSetReplicatedJobSummary, JobSetRow, KueueClusterQueueRow, KueueDashboardReport,
    KueueLocalQueueRow, KueueResourceQuotaRow, KueueWorkloadRow, KueueWorkloadState,
};
pub use logs::{
    LogChunk, LogDensityBucket, LogLine, LogSeverity, LogSpan, LogStreamId, LogStreamSpec,
    LogStreamStatus, LogTarget, MAX_JSON_LOG_EXTRACT_BYTES, extract_json_log_fields,
};
pub use metrics::{
    CapacityRow, CapacityRowLevel, ControlPlaneComponent, ControlPlaneComponentStatus,
    ControlPlaneHealth, ControlPlaneProbeState, KubeletNodeStats, KubeletVolumeStat, MetricPoint,
    MetricUnit, MetricsSeries, MetricsSourceKind, NodeDiskSummary, OpenCostAllocation,
    PromQlQueryKind, PromQlQueryResult, PromQlQuerySpec, PrometheusAlert, PrometheusAlertState,
    PvcDiskUsageRow, RightsizingKind, RightsizingRecommendation, SavedPromQlSnippet,
    parse_node_ephemeral_storage, resolve_node_disk_summary,
};
pub use obs_net::{
    ActiveDnsProbeResult, ActiveDnsProbeSpec, AuthContextHealthRow, AuthHealthSeverity,
    AuthHygieneIssue, AuthIssueKind, CoreDnsHealthSummary, DEFAULT_OTLP_GRPC_PORT,
    DEFAULT_OTLP_HTTP_PORT, DEFAULT_OTLP_MAX_SPANS, DEFAULT_OTLP_MAX_TRACES, DnsDiagnosticFinding,
    DnsProbeReport, DnsProbeSeverity, KubeconfigAuthHealthReport, KubeconfigPermissionFinding,
    KubeconfigPermissionStatus, NdotsDiagnostic, OtlpReceiverConfig, OtlpReceiverStatus,
    ServiceDnsMatrixRow, ServiceTraceStats, TraceAnalyticsReport, TraceSpan, TraceSpanEvent,
    TraceSpanKind, TraceSpanStatus, TraceSummary, TraceWaterfallRow,
};
pub use oci_layers::{
    DuplicateFileGroup, ImageFsChangeKind, ImageFsNode, ImageInspectSource,
    ImageLayerInspectionReport, OciImageParsedData, OciLayerRaw, OciLayerSummary, OciLayerTarEntry,
};
pub use openapi_form::{
    MAX_OPENAPI_REGEX_LEN, MAX_OPENAPI_REGEX_SIZE_BYTES, OpenApiFormFieldKind,
    OpenApiFormFieldNode, OpenApiFormSchema, validate_bounded_regex,
};
pub use openeverest::{
    OpenEverestBackupRow, OpenEverestComponentSummary, OpenEverestDashboardReport,
    OpenEverestExtensionRow, OpenEverestInstanceRow, OpenEverestKpis, OpenEverestProviderRow,
    OpenEverestRestoreRow, OpenEverestStorageRow,
};
pub use ops::{
    AppProject, AppProjectSelector, AuditHistoryItem, ConfigSnapshotDiff, ConfigSnapshotDiffEntry,
    ConfigSnapshotMeta, ContainerFileContent, ContainerFileEntry, ContainerResizePolicy,
    ContainerRoleKind, DrainOptions, DrainPdbRisk, DrainReport, EphemeralContainerSpec,
    ExportFormat, FieldManagerSummary, GlobalSearchHit, GlobalSearchQuery, HttpBenchmarkResult,
    HttpBenchmarkSpec, HttpDiagnosticBenchResult, JsonPathQueryResult, JsonPathQueryRow,
    LocalDevClusterInfo, LocalDevClusterKind, LocalDriftEntry, LocalDriftStatus,
    LocalManifestSourceKind, NodeTaintLabelPatch, NodeTaintSpec, PodContainerResizeSpec,
    PodResizePreview, PodResizeStatus, SecretPatchEntry, SnapshotChangeKind, SweepAllFilter,
    SweepAllResult, TlsDiagnosticSummary, YamlBlameLine, YamlBlameReport,
};
pub use portforward::{
    PortForwardId, PortForwardSpec, PortForwardState, PortForwardStatus, PortForwardTarget,
};
pub use quantity::{CpuMillicores, MemoryBytes, Quantity, QuantityParseError};
pub use rca::{
    RcaActionKind, RcaDossier, RcaEvidenceStep, RcaExportFormat, RcaHypothesis, RcaNextAction,
    RcaPlaybookKind, RcaPlaybookRequest, RcaStepStatus,
};
pub use resource::{
    ClusterCatalogEntry, ClusterConnectionState, ClusterSnapshot, DerivedPodHealth, HealthLevel,
    PodStateBreakdown, RbacEffectiveSummary, ResourceColumnValue, ResourceRecord,
    WorkloadDerivedStatus,
};
pub use sanitizer::{
    CorrelatedIncident, OrphanDeleteResult, OrphanSweepReport, OrphanedResourceEntry,
    PodStartupPhase, PodStartupWaterfall, PodTriageCard, PodTriageCause, SanitizerFinding,
    SanitizerReport, SanitizerSeverity,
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
    TopologyOverlayMode, TopologyRelationKind, TrafficEdgeMetric, TrafficOverlaySource,
    XRayTreeNode, ZoneTopologyGroup,
};
pub use update::{
    CLUSTIVO_BUNDLE_ID, CLUSTIVO_NO_UPDATE_CHECK_ENV, DEFAULT_UPDATE_CHECK_INTERVAL_HOURS,
    DEFAULT_UPDATE_REPO, InstallOrigin, ReleaseAsset, RollbackState, UpdateChannel,
    UpdateHandoffManifest, UpdateProgress, UpdateReleaseInfo, UpdateSettings, UpdateStage,
    UpdateState, UpdateStatusSnapshot,
};
pub use v020::{
    AiWorkloadRow, AiWorkloadsReport, AutoFixPatchProposal, ComplianceControlResult,
    ComplianceFramework, ComplianceScorecard, ComplianceSeverity, ContainerTailChunk,
    CustomColumnFormatHint, CustomGvkViewConfig, CustomThemeSpec, CustomViewColumnDef,
    DesktopAlertPayload, DesktopNotificationSettings, HelmChartInventoryRow, IdleGpuWasteRow,
    ImageInventoryReport, ImageInventoryRow, ImageUsageRole, PendingPodFitReport, PinnedGvkRef,
    ProgressiveDeliveryAction, SchedulingBlockerKind, SlicedExportResult, StrandedCapacityFinding,
    StrandedCapacityReport, VClusterLineageEntry, VClusterLineageReport,
};
pub use wasm_catalog::{
    TrustedWasmPublisherKey, WasmCatalogEntry, WasmCatalogInstallRequest, WasmCatalogSnapshot,
    WasmCatalogSource, WasmCatalogSourceKind,
};
pub use what_if::{
    WhatIfAction, WhatIfAffectedResource, WhatIfDimensionDelta, WhatIfDimensionKind,
    WhatIfImpactReport, WhatIfSimulationRequest, WhatIfVerdict,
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
        assert!(parsed.daemon_enabled);
        assert!(parsed.daemon_keep_alive_on_close);
        assert!(parsed.custom_label_columns.is_empty());
        assert!(parsed.external_links.is_empty());
        assert!(parsed.app_projects.is_empty());
        assert!(parsed.cluster_workspaces.is_empty());
        assert!(parsed.webhook_critical_namespaces.is_empty());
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

        let evt = CoreEvent::AiEvent(Box::new(AiEvent::ApprovalRequired(AiActionProposal {
            proposal_id: "prop-1".to_owned(),
            session_id: AiSessionId::new("ai-1"),
            cluster_id: cid,
            title: "Scale deployment".to_owned(),
            description: "Scale checkout-api to 3 replicas".to_owned(),
            command_preview: "kubectl scale deploy/checkout-api --replicas=3".to_owned(),
            redacted_diff_before: "replicas: 1".to_owned(),
            redacted_diff_after: "replicas: 3".to_owned(),
            risk_tier: "standard".to_owned(),
        })));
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

    #[test]
    fn round2_commands_events_and_dtos_round_trip_and_classify() {
        let cid = ClusterId::from("prod-eu");

        let commands = [
            CoreCommand::ListWasmExtensions,
            CoreCommand::SaveKeymaps {
                bindings: vec![KeymapBinding {
                    action: "open_palette".to_owned(),
                    chord: "ctrl+k".to_owned(),
                }],
            },
            CoreCommand::LoadKeymaps,
            CoreCommand::FetchTrafficOverlay {
                cluster_id: cid.clone(),
                namespace: Some("payments".to_owned()),
            },
            CoreCommand::DiffLocalManifests {
                cluster_id: cid.clone(),
                local_path: "./overlays/prod".to_owned(),
                namespace: Some("payments".to_owned()),
            },
            CoreCommand::InspectWebhooks {
                cluster_id: cid.clone(),
            },
            CoreCommand::InspectOperators {
                cluster_id: cid.clone(),
            },
            CoreCommand::CancelUpdate,
            CoreCommand::SaveUiWorkspaceState {
                cluster_id: cid.clone(),
                state_json: r#"{"tabs":["pods"],"col_widths":{"name":240}}"#.to_owned(),
            },
            CoreCommand::LoadUiWorkspaceState {
                cluster_id: cid.clone(),
            },
        ];

        for cmd in &commands {
            assert!(!cmd.is_cluster_mutation(), "expected read-only: {cmd:?}");
            let json = serde_json::to_string(cmd).expect("serialize r2 command");
            let back: CoreCommand = serde_json::from_str(&json).expect("deserialize r2 command");
            assert_eq!(cmd, &back);
        }

        assert_eq!(commands[0].target_cluster_id(), None);
        assert_eq!(commands[3].target_cluster_id(), Some(&cid));
        assert_eq!(commands[4].target_cluster_id(), Some(&cid));
        assert_eq!(commands[5].target_cluster_id(), Some(&cid));
        assert_eq!(commands[6].target_cluster_id(), Some(&cid));
        assert_eq!(commands[7].target_cluster_id(), None);
        assert_eq!(commands[8].target_cluster_id(), Some(&cid));
        assert_eq!(commands[9].target_cluster_id(), Some(&cid));

        assert!(ExportFormat::NeatYaml.strips_managed_fields());
        assert!(ExportFormat::NeatYaml.strips_neat_fields());
        assert!(!ExportFormat::CleanYaml.strips_neat_fields());
        assert!(!ExportFormat::RawYaml.strips_managed_fields());
        assert_eq!(ExportFormat::Json.file_extension(), "json");
        assert_eq!(ExportFormat::NeatYaml.file_extension(), "yaml");

        assert_eq!(OperatorKind::ALL.len(), 14);
        for op in OperatorKind::ALL {
            assert!(!op.display_name().is_empty());
            assert!(!op.primary_api_group().is_empty());
        }

        let events = [
            CoreEvent::WasmExtensionsListed {
                extensions: vec![WasmExtensionSummary {
                    id: "cost-guard".to_owned(),
                    name: "Cost Guard".to_owned(),
                    version: "0.1.0".to_owned(),
                    abi_version: 1,
                    description: "Checks missing requests".to_owned(),
                    author: Some("era-oss".to_owned()),
                    capabilities: vec!["read_resources".to_owned()],
                    entrypoint_wasm: "cost_guard.wasm".to_owned(),
                    wasm_bytes: 1024,
                    valid: true,
                    error: None,
                    ..WasmExtensionSummary::default()
                }],
            },
            CoreEvent::KeymapsLoaded {
                bindings: vec![KeymapBinding {
                    action: "error_zoom".to_owned(),
                    chord: "ctrl+z".to_owned(),
                }],
            },
            CoreEvent::TrafficOverlayReady {
                cluster_id: cid.clone(),
                edges: vec![TrafficEdgeMetric {
                    source_workload: "gateway".to_owned(),
                    target_workload: "checkout".to_owned(),
                    source_namespace: Some("edge".to_owned()),
                    target_namespace: Some("payments".to_owned()),
                    requests_per_sec: 142.5,
                    error_rate_percent: 0.4,
                    p95_latency_ms: Some(18.2),
                    protocol: "HTTP".to_owned(),
                    source: TrafficOverlaySource::Hubble,
                }],
            },
            CoreEvent::LocalDriftDiffReady {
                cluster_id: cid.clone(),
                entries: vec![LocalDriftEntry {
                    api_version: "apps/v1".to_owned(),
                    kind: "Deployment".to_owned(),
                    namespace: Some("payments".to_owned()),
                    name: "checkout".to_owned(),
                    status: LocalDriftStatus::Drifted,
                    source_kind: LocalManifestSourceKind::Kustomize,
                    source_file: "overlays/prod/kustomization.yaml".to_owned(),
                    local_yaml: "replicas: 4".to_owned(),
                    live_yaml: Some("replicas: 2".to_owned()),
                    summary: "spec.replicas differs (local 4 vs live 2)".to_owned(),
                }],
            },
            CoreEvent::WebhooksReady {
                cluster_id: cid.clone(),
                report: WebhookAuditReport {
                    cluster_id: cid.clone(),
                    entries: vec![WebhookAuditEntry {
                        config_name: "kyverno-resource-validating-webhook-cfg".to_owned(),
                        webhook_name: "validate.kyverno.svc-fail".to_owned(),
                        kind: WebhookKind::ValidatingWebhookConfiguration,
                        failure_policy: "Fail".to_owned(),
                        timeout_seconds: Some(10),
                        service_namespace: Some("kyverno".to_owned()),
                        service_name: Some("kyverno-svc".to_owned()),
                        service_port: Some(443),
                        service_exists: true,
                        ready_endpoints: 0,
                        rules: vec![WebhookRuleSummary {
                            api_groups: vec!["*".to_owned()],
                            api_versions: vec!["*".to_owned()],
                            resources: vec!["pods".to_owned()],
                            operations: vec!["CREATE".to_owned()],
                            scope: Some("Namespaced".to_owned()),
                        }],
                        risk: WebhookRiskLevel::Critical,
                        scope_class: WebhookScopeClass::CriticalCoreWildcard,
                        scope_summary: "Namespaced (core: pods)".to_owned(),
                        namespace_selector_summary: None,
                        object_selector_summary: None,
                        existing_objects_in_kube_system: Some(WebhookNamespaceObjectProbe {
                            namespace: "kube-system".to_owned(),
                            status: WebhookObjectProbeStatus::Counted,
                            total_count: 5,
                            counts_by_kind: vec![("Pod".to_owned(), 5)],
                            detail: None,
                        }),
                        cluster_scoped_note: None,
                        managed_by_hint: Some("Helm (kyverno)".to_owned()),
                        finding: "failurePolicy: Fail with 0 ready endpoints".to_owned(),
                        remediation: "Restore kyverno-svc pods or set failurePolicy: Ignore"
                            .to_owned(),
                        ..Default::default()
                    }],
                    critical_count: 1,
                    warning_count: 0,
                    info_count: 0,
                    healthy_count: 0,
                    fail_policy_count: 1,
                    ignore_policy_count: 0,
                    scanned_at_epoch_ms: 1_750_000_000,
                    ..Default::default()
                },
            },
            CoreEvent::OperatorsReady {
                cluster_id: cid.clone(),
                summaries: vec![OperatorMicroViewSummary {
                    operator: OperatorKind::CertManager,
                    display_name: OperatorKind::CertManager.display_name().to_owned(),
                    detected_crds: vec!["certificates.cert-manager.io".to_owned()],
                    total_resources: 3,
                    healthy_count: 2,
                    unhealthy_count: 1,
                    health: HealthLevel::Warning,
                    summary: "2/3 Certificates Ready".to_owned(),
                    rows: Vec::new(),
                }],
            },
            CoreEvent::UiWorkspaceStateLoaded {
                cluster_id: cid.clone(),
                state_json: Some(r#"{"active_ns":"payments"}"#.to_owned()),
            },
            CoreEvent::UpdateStatusSnapshot(Box::new(UpdateStatusSnapshot::from_state_and_origin(
                UpdateState::UpToDate {
                    current_version: "0.1.0".to_owned(),
                    checked_at_epoch_ms: Some(1_750_000_000),
                    from_cache: true,
                },
                InstallOrigin::MacAppBundle {
                    bundle_path: "/Applications/Clustivo.app".to_owned(),
                    exe_name: "clustivo".to_owned(),
                },
                Some("Signed with local certificate".to_owned()),
            ))),
        ];

        for evt in &events {
            let json = serde_json::to_string(evt).expect("serialize r2 event");
            let back: CoreEvent = serde_json::from_str(&json).expect("deserialize r2 event");
            assert_eq!(evt, &back);
        }

        // Legacy minimal UpdateStatusSnapshot JSON must deserialize cleanly via serde defaults.
        let minimal_snap: UpdateStatusSnapshot =
            serde_json::from_str("{}").expect("empty update snapshot json");
        assert_eq!(minimal_snap.state, UpdateState::Idle);
        assert_eq!(minimal_snap.last_checked_epoch_ms, None);
        assert_eq!(minimal_snap.next_check_epoch_ms, None);
        assert_eq!(minimal_snap.signing_warning, None);
    }

    #[test]
    fn debug_format_redacts_secret_command_event_and_cert_fields() {
        let cid = ClusterId::from("prod-payments");
        let key = ObjectKey {
            cluster_id: cid.clone(),
            kind: ResourceKindRef {
                group: String::new(),
                version: "v1".to_owned(),
                kind: "Secret".to_owned(),
                plural: "secrets".to_owned(),
                namespaced: true,
                short_names: vec!["sec".to_owned()],
                category: ResourceCategory::Config,
            },
            namespace: Some("payments".to_owned()),
            name: "stripe-creds".to_owned(),
            uid: ResourceUid::from("uid-sec-1"),
        };

        let prom_secret = "prom-super-secret-token-98765";
        let prom_cmd = CoreCommand::ConfigureExternalPrometheus {
            cluster_id: cid.clone(),
            config: Box::new(ExternalPrometheusConfig::default()),
            secret_token: Some(RedactedSecret::new(prom_secret)),
        };
        let prom_dbg = format!("{prom_cmd:?}");
        assert!(
            !prom_dbg.contains(prom_secret),
            "ConfigureExternalPrometheus Debug leaked secret: {prom_dbg}"
        );
        assert!(prom_dbg.contains("[REDACTED]"));

        let mut decoded_keys = std::collections::BTreeMap::new();
        decoded_keys.insert("password".to_owned(), "hunter2-plaintext-secret".to_owned());
        decoded_keys.insert("tls.key".to_owned(), "PRIVATE_KEY_MATERIAL_ABC".to_owned());
        let mut raw_base64 = std::collections::BTreeMap::new();
        raw_base64.insert(
            "password".to_owned(),
            "aHVudGVyMi1wbGFpbnRleHQtc2VjcmV0".to_owned(),
        );
        raw_base64.insert("keystore.p12".to_owned(), "MIIC/wIBADANBg==".to_owned());
        let revealed_evt = CoreEvent::SecretRevealed {
            key: Box::new(key.clone()),
            decoded_keys,
            raw_base64,
            binary_keys: vec!["keystore.p12".to_owned()],
        };
        let revealed_dbg = format!("{revealed_evt:?}");
        assert!(!revealed_dbg.contains("hunter2-plaintext-secret"));
        assert!(!revealed_dbg.contains("PRIVATE_KEY_MATERIAL_ABC"));
        assert!(!revealed_dbg.contains("aHVudGVyMi1wbGFpbnRleHQtc2VjcmV0"));
        assert!(!revealed_dbg.contains("MIIC/wIBADANBg=="));
        assert!(revealed_dbg.contains("[REDACTED]"));

        let eph_evt = CoreEvent::EphemeralAuthTokenReady {
            service: "mcp".to_owned(),
            token: Some(RedactedSecret::new("super-secret-ephemeral-token-xyz")),
        };
        let eph_dbg = format!("{eph_evt:?}");
        assert!(!eph_dbg.contains("super-secret-ephemeral-token-xyz"));
        assert!(eph_dbg.contains("[REDACTED]"));

        let sa_token = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.sa-secret-payload";
        let sa_evt = CoreEvent::ServiceAccountKubeconfigExported {
            cluster_id: cid,
            namespace: "payments".to_owned(),
            service_account: "deployer".to_owned(),
            kubeconfig_yaml: format!("users:\n- user:\n    token: {sa_token}\n"),
        };
        let sa_dbg = format!("{sa_evt:?}");
        assert!(!sa_dbg.contains(sa_token));
        assert!(sa_dbg.contains("[REDACTED]"));

        let patch_entry = SecretPatchEntry {
            key: "db_pass".to_owned(),
            value_utf8: Some("utf8-super-secret".to_owned()),
            value_base64: Some("YmFzZTY0LXNlY3JldA==".to_owned()),
            delete: false,
        };
        let patch_dbg = format!("{patch_entry:?}");
        assert!(!patch_dbg.contains("utf8-super-secret"));
        assert!(!patch_dbg.contains("YmFzZTY0LXNlY3JldA=="));
        assert!(patch_dbg.contains("[REDACTED]"));

        let patch_cmd = CoreCommand::PatchSecretData {
            key,
            entries: vec![patch_entry],
        };
        let patch_cmd_dbg = format!("{patch_cmd:?}");
        assert!(!patch_cmd_dbg.contains("utf8-super-secret"));
        assert!(!patch_cmd_dbg.contains("YmFzZTY0LXNlY3JldA=="));

        let mcp_cfg = McpConfig {
            auth_token: Some(RedactedSecret::new("mcp-bearer-secret-42")),
            ..McpConfig::default()
        };
        let mcp_dbg = format!("{mcp_cfg:?}");
        assert!(!mcp_dbg.contains("mcp-bearer-secret-42"));
        assert!(mcp_dbg.contains("[REDACTED]"));
    }

    #[test]
    fn app_config_prod_name_heuristic_and_inferred_override_preserves_read_only_lock() {
        assert!(AppConfig::is_production_cluster_name("prod-us-east-1"));
        assert!(AppConfig::is_production_cluster_name("eks/production/core"));
        assert!(AppConfig::is_production_cluster_name("gke_prd_eu"));
        assert!(AppConfig::is_production_cluster_name("live:payments"));
        assert!(!AppConfig::is_production_cluster_name("dev-local"));
        assert!(!AppConfig::is_production_cluster_name("staging-eu"));
        assert!(!AppConfig::is_production_cluster_name("reproduce-bug"));

        let mut cfg = AppConfig::default();
        let prod_id = ClusterId::from("prod-payments");
        let dev_id = ClusterId::from("dev-sandbox");

        // Unconfigured prod cluster infers production + read_only.
        assert!(cfg.is_cluster_production(&prod_id));
        assert!(cfg.is_cluster_read_only(&prod_id));
        assert!(!cfg.is_cluster_production(&dev_id));
        assert!(!cfg.is_cluster_read_only(&dev_id));

        // Mutating an unrelated setting via cluster_override_or_inferred_mut preserves prod lock.
        cfg.cluster_override_or_inferred_mut(&prod_id)
            .ca_bundle_path = Some("/etc/ssl/corp.pem".to_owned());
        let prod_ov = cfg.cluster_overrides.get(&prod_id).unwrap();
        assert_eq!(prod_ov.environment, ClusterEnvironment::Production);
        assert!(prod_ov.read_only);
        assert!(cfg.is_cluster_production(&prod_id));
        assert!(cfg.is_cluster_read_only(&prod_id));

        // Dev cluster remains writable + Development.
        cfg.cluster_override_or_inferred_mut(&dev_id)
            .network_profile_id = Some("corp-proxy".to_owned());
        let dev_ov = cfg.cluster_overrides.get(&dev_id).unwrap();
        assert_eq!(dev_ov.environment, ClusterEnvironment::Development);
        assert!(!dev_ov.read_only);
    }

    #[test]
    fn sec01_sec06_sec07_mutation_classification_and_new_security_fields_serde_defaults() {
        let cid = ClusterId::from("prod-eu");

        for cmd in [
            CoreCommand::OpenTerminal {
                session_id: TerminalSessionId::new("dbg-1"),
                target: TerminalTarget::NodeDebugShell {
                    cluster_id: cid.clone(),
                    node_name: "node-1".to_owned(),
                    image: "busybox".to_owned(),
                    confirmation_name: None,
                },
                size: TerminalSize::default(),
            },
            CoreCommand::OpenTerminal {
                session_id: TerminalSessionId::new("exec-1"),
                target: TerminalTarget::PodExec {
                    cluster_id: cid.clone(),
                    namespace: "default".to_owned(),
                    pod: "api-0".to_owned(),
                    container: "api".to_owned(),
                    command: vec!["/bin/sh".to_owned()],
                },
                size: TerminalSize::default(),
            },
            CoreCommand::OpenTerminal {
                session_id: TerminalSessionId::new("attach-1"),
                target: TerminalTarget::PodAttach {
                    cluster_id: cid.clone(),
                    namespace: "default".to_owned(),
                    pod: "api-0".to_owned(),
                    container: "api".to_owned(),
                },
                size: TerminalSize::default(),
            },
            CoreCommand::AttachPod {
                session_id: TerminalSessionId::new("attach-2"),
                cluster_id: cid.clone(),
                namespace: "default".to_owned(),
                pod: "api-0".to_owned(),
                container: "api".to_owned(),
                size: TerminalSize::default(),
            },
            CoreCommand::ExportServiceAccountKubeconfig {
                cluster_id: cid.clone(),
                namespace: "default".to_owned(),
                service_account: "deployer".to_owned(),
                expiration_seconds: 3600,
            },
            CoreCommand::RunPluginAction {
                plugin_id: "restart".to_owned(),
                cluster_id: Some(cid.clone()),
                target: None,
                container: None,
                confirmation_name: None,
            },
        ] {
            assert!(cmd.is_cluster_mutation(), "expected mutation: {cmd:?}");
            assert_eq!(cmd.target_cluster_id(), Some(&cid));
        }

        // LocalContextShell stays non-mutation.
        let local_shell = CoreCommand::OpenTerminal {
            session_id: TerminalSessionId::new("local-1"),
            target: TerminalTarget::LocalContextShell {
                cluster_id: cid.clone(),
                namespace: None,
                shell: None,
            },
            size: TerminalSize::default(),
        };
        assert!(!local_shell.is_cluster_mutation());
        assert_eq!(local_shell.target_cluster_id(), Some(&cid));

        // Legacy JSON without new security fields deserializes safely with fail-closed defaults.
        let legacy_pf: PortForwardSpec = serde_json::from_str(
            r#"{"id":"pf-1","cluster_id":"dev","namespace":"default","target":{"kind":"pod","name":"web","remote_port":80},"local_host":"127.0.0.1","local_port":8080,"friendly_alias":null,"auto_reconnect":true}"#,
        )
        .unwrap();
        assert!(!legacy_pf.allow_non_loopback);

        let legacy_mcp: McpConfig = serde_json::from_str("{}").unwrap();
        assert!(!legacy_mcp.allow_cluster_scoped);
        assert!(legacy_mcp.allowed_kinds.is_empty());
        assert!(legacy_mcp.denied_kinds.is_empty());
        assert!(legacy_mcp.auth_token.is_none());

        let legacy_prom: ExternalPrometheusConfig =
            serde_json::from_str(r#"{"external_url":"https://prom.example.com"}"#).unwrap();
        assert!(!legacy_prom.allow_insecure_http);

        let legacy_ai: AiConfig = serde_json::from_str("{}").unwrap();
        assert!(!legacy_ai.allow_insecure_http);

        let legacy_plugin: PluginActionDef =
            serde_json::from_str(r#"{"id":"p1","name":"P1","command":"kubectl"}"#).unwrap();
        assert!(!legacy_plugin.read_only_safe);
    }

    #[test]
    fn error_log_commands_and_events_serde_round_trip_and_non_mutating() {
        let entry = AppErrorLogEntry {
            id: 42,
            timestamp_epoch_ms: 1_750_000_000_000,
            severity: AppErrorSeverity::Error,
            source: AppErrorSource::K8s,
            target: "clustivo_k8s::watch".to_owned(),
            error_kind: Some(ErrorKind::Forbidden),
            error_code: Some("K8S_WATCH_403".to_owned()),
            os_errno: None,
            cluster_id: Some(ClusterId::from("prod-us-east")),
            message: "RBAC forbidden watching secrets".to_owned(),
            detail: Some("HTTP 403".to_owned()),
            callsite: Some("crates/clustivo-k8s/src/watch.rs:120".to_owned()),
            thread_name: Some("tokio-runtime-worker".to_owned()),
            span_trace: vec!["watch_pods".to_owned()],
            session_id: Some("gui-1234-abcdef".to_owned()),
            app_version: Some("0.1.0".to_owned()),
            schema_version: Some(3),
            origin: AppErrorLogOrigin::Live,
            occurrence_count: 3,
            first_seen_epoch_ms: Some(1_750_000_000_000),
            last_seen_epoch_ms: Some(1_750_000_020_000),
        };

        let commands = [
            CoreCommand::ListAppErrorLogs {
                filter: AppErrorLogFilter::default(),
            },
            CoreCommand::RecordAppErrorLog {
                entry: Box::new(entry.clone()),
            },
            CoreCommand::ClearAppErrorLogs {
                cleared_before_epoch_ms: Some(1_750_000_050_000),
            },
            CoreCommand::ExportDiagnosticReport {
                filter: AppErrorLogFilter {
                    min_severity: Some(AppErrorSeverity::Warn),
                    ..AppErrorLogFilter::default()
                },
                format: DiagnosticExportFormat::Markdown,
                output_path: None,
                active_view: Some("error_logs".to_owned()),
                breadcrumbs: vec![DiagnosticBreadcrumb {
                    timestamp_epoch_ms: 1_750_000_000_000,
                    kind: DiagnosticBreadcrumbKind::Nav,
                    summary: "Opened Error Logs".to_owned(),
                }],
            },
            CoreCommand::OpenAppLogFile,
        ];

        for cmd in &commands {
            assert!(
                !cmd.is_cluster_mutation(),
                "error log command must never be a cluster mutation: {cmd:?}"
            );
            let json = serde_json::to_string(cmd).expect("serialize error log cmd");
            let back: CoreCommand = serde_json::from_str(&json).expect("deserialize error log cmd");
            assert_eq!(cmd, &back);
        }

        let events = [
            CoreEvent::AppErrorLogsLoaded {
                entries: vec![entry.clone()],
                total_stored: 1,
                log_file_path: "/tmp/clustivo.log".to_owned(),
            },
            CoreEvent::AppErrorLogRecorded(Box::new(entry)),
            CoreEvent::AppErrorLogsCleared {
                deleted_rows: 5,
                cleared_at_epoch_ms: 1_750_000_100_000,
            },
            CoreEvent::DiagnosticReportExported(DiagnosticBundleSummary {
                saved_path: "/tmp/reports/diagnostic-report.md".to_owned(),
                format: DiagnosticExportFormat::Markdown,
                entry_count: 1,
                bytes_written: 512,
                redacted_lines: 2,
                generated_at_epoch_ms: 1_750_000_100_000,
                preview: "## Clustivo Diagnostic Report".to_owned(),
            }),
        ];

        for evt in &events {
            let json = serde_json::to_string(evt).expect("serialize error log evt");
            let back: CoreEvent = serde_json::from_str(&json).expect("deserialize error log evt");
            assert_eq!(evt, &back);
            assert!(!format!("{evt:?}").is_empty());
        }
    }

    #[test]
    fn f19_and_f20_commands_events_and_dtos_round_trip_and_classify() {
        let cid = ClusterId::from("prod-us-east");
        let pod_key = ObjectKey {
            cluster_id: cid.clone(),
            kind: ResourceKindRef::pod(),
            namespace: Some("payments".to_owned()),
            name: "checkout-0".to_owned(),
            uid: ResourceUid::from("uid-pod-0"),
        };
        let pvc_key = ObjectKey {
            cluster_id: cid.clone(),
            kind: ResourceKindRef {
                group: String::new(),
                version: "v1".to_owned(),
                kind: "PersistentVolumeClaim".to_owned(),
                plural: "persistentvolumeclaims".to_owned(),
                namespaced: true,
                short_names: vec!["pvc".to_owned()],
                category: ResourceCategory::Storage,
            },
            namespace: Some("payments".to_owned()),
            name: "pg-data-0".to_owned(),
            uid: ResourceUid::from("uid-pvc-0"),
        };

        let resize_spec = PodContainerResizeSpec {
            container_name: "app".to_owned(),
            cpu_request: Some("500m".to_owned()),
            cpu_limit: Some("2".to_owned()),
            memory_request: Some("512Mi".to_owned()),
            memory_limit: Some("1Gi".to_owned()),
            cpu_restart_policy: ContainerResizePolicy::NotRequired,
            memory_restart_policy: ContainerResizePolicy::RestartContainer,
        };
        let workspace = ClusterWorkspaceDef {
            id: "ws-prod".to_owned(),
            name: "Production EU/US".to_owned(),
            cluster_ids: vec![cid.clone()],
            default_namespaces: vec!["payments".to_owned()],
            color_hex: Some("#f59e0b".to_owned()),
        };

        // BreakGlassDuration helpers & serde
        assert_eq!(BreakGlassDuration::ALL.len(), 3);
        assert_eq!(BreakGlassDuration::Minutes5.as_secs(), 300);
        assert_eq!(BreakGlassDuration::Minutes5.label(), "5m");
        assert_eq!(BreakGlassDuration::Minutes15.as_secs(), 900);
        assert_eq!(BreakGlassDuration::Minutes15.label(), "15m");
        assert_eq!(BreakGlassDuration::Minutes30.as_secs(), 1_800);
        assert_eq!(BreakGlassDuration::Minutes30.label(), "30m");
        assert_eq!(BreakGlassDuration::default(), BreakGlassDuration::Minutes15);

        // Standalone enums serde round-trip
        for role in [
            ContainerRoleKind::Main,
            ContainerRoleKind::Init,
            ContainerRoleKind::Sidecar,
            ContainerRoleKind::Ephemeral,
        ] {
            let s = serde_json::to_string(&role).expect("serialize ContainerRoleKind");
            let d: ContainerRoleKind =
                serde_json::from_str(&s).expect("deserialize ContainerRoleKind");
            assert_eq!(role, d);
        }
        for mode in [
            TopologyOverlayMode::Standard,
            TopologyOverlayMode::DevSecAttackSurface,
        ] {
            let s = serde_json::to_string(&mode).expect("serialize TopologyOverlayMode");
            let d: TopologyOverlayMode =
                serde_json::from_str(&s).expect("deserialize TopologyOverlayMode");
            assert_eq!(mode, d);
        }
        for kind in [
            WebhookKind::MutatingAdmissionPolicy,
            WebhookKind::MutatingAdmissionPolicyBinding,
        ] {
            let s = serde_json::to_string(&kind).expect("serialize WebhookKind");
            let d: WebhookKind = serde_json::from_str(&s).expect("deserialize WebhookKind");
            assert_eq!(kind, d);
        }

        // Exact (command, is_cluster_mutation, target_cluster_id) matrix for all 3 F-19 + 16 F-20 commands
        let command_cases: Vec<(CoreCommand, bool, Option<&ClusterId>)> = vec![
            (CoreCommand::GetDaemonStatus, false, None),
            (CoreCommand::StopDaemon, false, None),
            (CoreCommand::RestartDaemon, false, None),
            (
                CoreCommand::ComputeYamlBlame {
                    key: pod_key.clone(),
                },
                false,
                Some(&cid),
            ),
            (
                CoreCommand::ScanOrphanedResources {
                    cluster_id: cid.clone(),
                    namespace: Some("payments".to_owned()),
                    include_kinds: vec!["ConfigMap".to_owned(), "Secret".to_owned()],
                },
                false,
                Some(&cid),
            ),
            (
                CoreCommand::DeleteOrphanedResources {
                    cluster_id: cid.clone(),
                    keys: vec![pod_key.clone()],
                    confirmation_name: Some("prod-us-east".to_owned()),
                },
                true,
                Some(&cid),
            ),
            (
                CoreCommand::InspectPolicyReports {
                    cluster_id: cid.clone(),
                    namespace: None,
                },
                false,
                Some(&cid),
            ),
            (
                CoreCommand::AnalyzeAttackPaths {
                    cluster_id: cid.clone(),
                    namespace: Some("payments".to_owned()),
                },
                false,
                Some(&cid),
            ),
            (
                CoreCommand::PreviewResizePodInPlace {
                    key: pod_key.clone(),
                    container_resizes: vec![resize_spec.clone()],
                },
                false,
                Some(&cid),
            ),
            (
                CoreCommand::ResizePodInPlace {
                    key: pod_key.clone(),
                    container_resizes: vec![resize_spec],
                    confirmation_name: Some("checkout-0".to_owned()),
                },
                true,
                Some(&cid),
            ),
            (
                CoreCommand::UpdatePvcVolumeAttributesClass {
                    key: pvc_key.clone(),
                    class_name: "fast-io".to_owned(),
                    confirmation_name: Some("pg-data-0".to_owned()),
                },
                true,
                Some(&cid),
            ),
            (
                CoreCommand::ComputePodStartupWaterfall {
                    key: pod_key.clone(),
                },
                false,
                Some(&cid),
            ),
            (
                CoreCommand::BuildIncidents {
                    cluster_id: cid.clone(),
                    namespace: None,
                },
                false,
                Some(&cid),
            ),
            (
                CoreCommand::ComputePvcDiskUsage {
                    cluster_id: cid.clone(),
                    namespace: Some("payments".to_owned()),
                },
                false,
                Some(&cid),
            ),
            (
                CoreCommand::SaveClusterWorkspace(workspace.clone()),
                false,
                None,
            ),
            (
                CoreCommand::DeleteClusterWorkspace {
                    workspace_id: "ws-prod".to_owned(),
                },
                false,
                None,
            ),
            (
                CoreCommand::GlobalSearchAcrossClusters(GlobalSearchQuery {
                    expr: "status = CrashLoopBackOff".to_owned(),
                    cluster_ids: vec![cid.clone()],
                    limit: 50,
                }),
                false,
                None,
            ),
            (
                CoreCommand::UnlockClusterTemporarily {
                    cluster_id: cid.clone(),
                    confirmation_name: "prod-us-east".to_owned(),
                    duration: BreakGlassDuration::Minutes15,
                    reason: Some("INC-4242 rollback".to_owned()),
                },
                false,
                Some(&cid),
            ),
            (
                CoreCommand::RelockCluster {
                    cluster_id: cid.clone(),
                },
                false,
                Some(&cid),
            ),
        ];

        assert_eq!(command_cases.len(), 19);
        for (cmd, expected_mutation, expected_target) in &command_cases {
            assert_eq!(
                cmd.is_cluster_mutation(),
                *expected_mutation,
                "mutation classification mismatch for {cmd:?}"
            );
            assert_eq!(
                cmd.target_cluster_id(),
                *expected_target,
                "target cluster mismatch for {cmd:?}"
            );
            let json = serde_json::to_string(cmd).expect("serialize f19/f20 command");
            let back: CoreCommand =
                serde_json::from_str(&json).expect("deserialize f19/f20 command");
            assert_eq!(cmd, &back);
        }

        // All 1 F-19 + 13 F-20 events serde round-trip and Debug formatting
        let mut counts_by_kind = std::collections::BTreeMap::new();
        counts_by_kind.insert("ConfigMap".to_owned(), 1);
        let mut tags_by_object = std::collections::BTreeMap::new();
        tags_by_object.insert(
            "payments/checkout-0".to_owned(),
            vec![
                AttackPathRiskTag::PublicEntrypoint,
                AttackPathRiskTag::SecretReadAccess,
                AttackPathRiskTag::CriticalCve,
            ],
        );
        let mut allocated = std::collections::BTreeMap::new();
        let mut app_res = std::collections::BTreeMap::new();
        app_res.insert("cpu".to_owned(), "500m".to_owned());
        app_res.insert("memory".to_owned(), "512Mi".to_owned());
        allocated.insert("app".to_owned(), app_res);

        let events = [
            CoreEvent::DaemonStatusUpdated(DaemonStatusInfo {
                running: true,
                pid: Some(9001),
                protocol_version: 1,
                app_version: "0.1.0".to_owned(),
                build_id: "core:0.1.0-p1-1234".to_owned(),
                endpoint: "/run/user/1000/clustivo/daemon.sock".to_owned(),
                uptime_secs: 420,
                connected_clients: 2,
                connected_clusters: 3,
                active_port_forwards: 1,
                active_ssh_tunnels: 1,
                mcp_running: false,
                keep_alive_on_gui_close: true,
                active_commands: 0,
                active_terminals: 1,
            }),
            CoreEvent::YamlBlameReady(Box::new(YamlBlameReport {
                key: pod_key.clone(),
                canonical_yaml: "apiVersion: v1\nkind: Pod\n".to_owned(),
                lines: vec![YamlBlameLine {
                    line_no: 1,
                    manager: "argocd-controller".to_owned(),
                    operation: "Apply".to_owned(),
                    subresource: None,
                    timestamp_epoch_ms: Some(1_750_000_000_000),
                    field_path: "spec.containers[name=app].image".to_owned(),
                    conflict: true,
                }],
                managers: vec![FieldManagerSummary {
                    manager: "argocd-controller".to_owned(),
                    operation: "Apply".to_owned(),
                    line_count: 12,
                    last_updated_epoch_ms: Some(1_750_000_000_000),
                }],
                conflict_paths: vec!["spec.containers[name=app].image".to_owned()],
            })),
            CoreEvent::OrphanedResourcesReady(OrphanSweepReport {
                cluster_id: cid.clone(),
                entries: vec![OrphanedResourceEntry {
                    key: pvc_key.clone(),
                    category: "Storage".to_owned(),
                    reason: "PVC not mounted by any active Pod".to_owned(),
                    reclaimable_storage_bytes: Some(10 * 1024 * 1024 * 1024),
                    age_ms: Some(86_400_000),
                    suppressed_by_annotation: false,
                }],
                counts_by_kind,
                total_reclaimable_bytes: 10 * 1024 * 1024 * 1024,
                scanned_at_epoch_ms: 1_750_000_000_000,
            }),
            CoreEvent::OrphanedResourcesDeleted(OrphanDeleteResult {
                backup_bundle_path: "/tmp/backups/orphans-prod-us-east-1750000000000.yaml"
                    .to_owned(),
                deleted_keys: vec![pvc_key.clone()],
                failed: Vec::new(),
            }),
            CoreEvent::PolicyReportsReady(PolicyReportSummary {
                cluster_id: cid.clone(),
                pass_count: 14,
                fail_count: 1,
                warn_count: 2,
                error_count: 0,
                skip_count: 1,
                findings: vec![PolicyReportFinding {
                    report_name: "polr-ns-payments".to_owned(),
                    policy: "disallow-privileged-containers".to_owned(),
                    rule: "privileged-containers".to_owned(),
                    source: "kyverno".to_owned(),
                    category: "Pod Security Standards (Baseline)".to_owned(),
                    severity: SecuritySeverity::High,
                    result: PolicyReportResult::Fail,
                    message: "Privileged mode is disallowed".to_owned(),
                    target: Some(pod_key.clone()),
                    timestamp_epoch_ms: Some(1_750_000_000_000),
                }],
                detected_sources: vec!["kyverno".to_owned()],
                scanned_at_epoch_ms: 1_750_000_000_000,
            }),
            CoreEvent::AttackPathsReady(AttackPathReport {
                cluster_id: cid.clone(),
                chains: vec![AttackPathChain {
                    id: "ap-1".to_owned(),
                    severity: SecuritySeverity::Critical,
                    score: 92,
                    hops: vec![pod_key.clone()],
                    risk_tags: vec![
                        AttackPathRiskTag::PublicEntrypoint,
                        AttackPathRiskTag::HostEscape,
                        AttackPathRiskTag::PrivilegedSa,
                        AttackPathRiskTag::ClusterEscalation,
                        AttackPathRiskTag::SecretReadAccess,
                        AttackPathRiskTag::CloudIamRole,
                        AttackPathRiskTag::NoEgressNetPol,
                        AttackPathRiskTag::CriticalCve,
                    ],
                    summary: "Ingress -> checkout-0 -> cluster-admin SA".to_owned(),
                    remediation: "Drop hostPath and restrict ServiceAccount RBAC".to_owned(),
                }],
                tags_by_object,
                scanned_at_epoch_ms: 1_750_000_000_000,
            }),
            CoreEvent::PodResizePreviewReady(Box::new(PodResizePreview {
                key: pod_key.clone(),
                supported: true,
                unsupported_reason: None,
                before_yaml: "cpu: 250m".to_owned(),
                after_yaml: "cpu: 500m".to_owned(),
                will_restart_containers: vec!["sidecar".to_owned()],
                no_restart_containers: vec!["app".to_owned()],
                server_status_resize: Some("Proposed".to_owned()),
            })),
            CoreEvent::PodResizeApplied(Box::new(PodResizeStatus {
                key: pod_key.clone(),
                status_resize: Some("InProgress".to_owned()),
                allocated_resources: allocated,
                conditions: vec!["PodResizeInProgress=True".to_owned()],
            })),
            CoreEvent::PodStartupWaterfallReady(Box::new(PodStartupWaterfall {
                key: pod_key.clone(),
                total_duration_ms: 14_500,
                is_ready: true,
                phases: vec![PodStartupPhase {
                    phase_name: "ImagePull".to_owned(),
                    start_epoch_ms: 1_750_000_001_000,
                    duration_ms: 11_200,
                    detail: "Pulled ghcr.io/acme/checkout:v2".to_owned(),
                    bottleneck: true,
                }],
            })),
            CoreEvent::IncidentsReady(vec![CorrelatedIncident {
                id: "inc-1".to_owned(),
                severity: HealthLevel::Error,
                root_candidate: Some(pod_key.clone()),
                title: "checkout-0 CrashLoopBackOff storm".to_owned(),
                first_seen_epoch_ms: 1_750_000_000_000,
                last_seen_epoch_ms: 1_750_000_300_000,
                affected_resources: vec![pod_key.clone()],
                alert_names: vec!["KubePodCrashLooping".to_owned()],
                warning_event_count: 7,
                summary: "7 warning events correlated with 1 firing alert".to_owned(),
            }]),
            CoreEvent::PvcDiskUsageReady(vec![PvcDiskUsageRow {
                pvc_key,
                pod_name: Some("checkout-0".to_owned()),
                node_name: Some("node-1".to_owned()),
                storage_class: Some("gp3".to_owned()),
                volume_attributes_class: Some("fast-io".to_owned()),
                allow_expansion: true,
                capacity_bytes: 20 * 1024 * 1024 * 1024,
                used_bytes: Some(15 * 1024 * 1024 * 1024),
                available_bytes: Some(5 * 1024 * 1024 * 1024),
                used_percent: Some(75.0),
                inodes_used_percent: Some(12.5),
                source: MetricsSourceKind::MetricsServer,
                note: None,
            }]),
            CoreEvent::ClusterWorkspacesUpdated(vec![workspace]),
            CoreEvent::GlobalSearchResults(vec![GlobalSearchHit {
                cluster_id: cid.clone(),
                key: pod_key,
                status: "CrashLoopBackOff".to_owned(),
                health: HealthLevel::Error,
                matched_fields: vec!["name".to_owned(), "status".to_owned()],
            }]),
            CoreEvent::BreakGlassStateUpdated(vec![BreakGlassUnlockState {
                cluster_id: cid,
                cluster_name: "prod-us-east".to_owned(),
                unlocked_at_epoch_ms: 1_750_000_000_000,
                expires_at_epoch_ms: 1_750_000_900_000,
                duration: BreakGlassDuration::Minutes15,
                reason: Some("Emergency fix".to_owned()),
            }]),
        ];

        assert_eq!(events.len(), 14);
        for evt in &events {
            let json = serde_json::to_string(evt).expect("serialize f19/f20 evt");
            let back: CoreEvent = serde_json::from_str(&json).expect("deserialize f19/f20 evt");
            assert_eq!(evt, &back);
            assert!(!format!("{evt:?}").is_empty());
        }
    }

    #[test]
    fn f23_commands_events_redaction_and_t1_backcompat_round_trip() {
        let cid = ClusterId::from("prod-eu");
        let pod_key = ObjectKey {
            cluster_id: cid.clone(),
            kind: ResourceKindRef::pod(),
            namespace: Some("payments".to_owned()),
            name: "checkout-0".to_owned(),
            uid: ResourceUid::from("uid-pod-0"),
        };

        // Verify fail-safe defaults on WebServerConfig and GitOpsPrRequest
        let web_default = WebServerConfig::default();
        assert!(!web_default.enabled);
        assert_eq!(web_default.bind_address, "127.0.0.1:8787");
        assert!(!web_default.allow_remote);
        assert!(web_default.read_only);
        assert_eq!(
            web_default.trusted_proxy_cidrs,
            vec!["127.0.0.1/32", "::1/128"]
        );

        let pr_default = GitOpsPrRequest::default();
        assert!(pr_default.draft);
        assert!(pr_default.dry_run);

        // Legacy JSON backcompat for T1-09, T1-17, T1-18, F-23 AppConfig & WasmExtensionSummary
        let legacy_vt: VtGridSnapshot = serde_json::from_str(
            r#"{"size":{"cols":80,"rows":24},"cursor":{"col":0,"row":0,"visible":true},"title":"","alt_screen":false,"rows":[]}"#,
        )
        .expect("legacy VtGridSnapshot");
        assert!(!legacy_vt.bracketed_paste);
        assert!(!legacy_vt.app_cursor);

        let legacy_log_spec: LogStreamSpec = serde_json::from_str(
            r#"{"stream_id":"s1","cluster_id":"dev","namespace":"default","target":{"type":"pod","data":{"name":"web","container":null}},"follow":true,"previous":false,"timestamps":true,"tail_lines":100,"since_seconds":null,"max_concurrent_streams":20}"#,
        )
        .expect("legacy LogStreamSpec");
        assert!(!legacy_log_spec.include_init_containers);
        assert!(legacy_log_spec.watch_rollout);

        let legacy_log_chunk: LogChunk = serde_json::from_str(
            r#"{"stream_id":"s1","lines":[],"active_pod_count":1,"total_matching_pods":1}"#,
        )
        .expect("legacy LogChunk");
        assert!(legacy_log_chunk.terminated_pods.is_empty());

        let legacy_cp: ControlPlaneHealth = serde_json::from_str(
            r#"{"api_server_url":"https://k8s","version":"v1.34.0","livez_ok":true,"readyz_ok":false}"#,
        )
        .expect("legacy ControlPlaneHealth");
        assert_eq!(
            legacy_cp.effective_livez_state(),
            ControlPlaneProbeState::Ok
        );
        assert_eq!(
            legacy_cp.effective_readyz_state(),
            ControlPlaneProbeState::Failing
        );
        let not_vis_cp = ControlPlaneHealth {
            livez_state: Some(ControlPlaneProbeState::NotVisible),
            readyz_state: Some(ControlPlaneProbeState::NotVisible),
            ..legacy_cp
        };
        assert_eq!(
            not_vis_cp.effective_livez_state(),
            ControlPlaneProbeState::NotVisible
        );
        assert_eq!(
            not_vis_cp.effective_readyz_state(),
            ControlPlaneProbeState::NotVisible
        );

        let legacy_cfg: AppConfig = serde_json::from_str("{}").expect("empty AppConfig");
        assert!(!legacy_cfg.team_sync.enabled);
        assert_eq!(legacy_cfg.web_server.bind_address, "127.0.0.1:8787");
        assert!(legacy_cfg.web_server.read_only);
        assert!(legacy_cfg.enabled_wasm_extensions.is_empty());

        // RedactedSecret Debug redaction across F-23 commands and configs
        let sync_pass = "super-secret-team-passphrase-123";
        let sync_backend_secret = "s3-secret-access-key-456";
        let web_bearer = "web-console-bearer-secret-789";
        let falco_bearer = "falco-webhook-bearer-secret-012";

        let cfg_sync_cmd = CoreCommand::ConfigureTeamSync {
            config: Box::new(TeamSyncConfig::default()),
            passphrase: Some(RedactedSecret::new(sync_pass)),
            backend_secret: Some(RedactedSecret::new(sync_backend_secret)),
        };
        let cfg_sync_dbg = format!("{cfg_sync_cmd:?}");
        assert!(!cfg_sync_dbg.contains(sync_pass));
        assert!(!cfg_sync_dbg.contains(sync_backend_secret));
        assert!(cfg_sync_dbg.contains("[REDACTED]"));

        let web_cmd = CoreCommand::StartWebServer(Box::new(WebServerConfig {
            auth_token: Some(RedactedSecret::new(web_bearer)),
            ..WebServerConfig::default()
        }));
        let web_dbg = format!("{web_cmd:?}");
        assert!(!web_dbg.contains(web_bearer));
        assert!(web_dbg.contains("[REDACTED]"));

        let falco_cmd = CoreCommand::StartFalcoWebhookReceiver {
            port: 9099,
            auth_token: Some(RedactedSecret::new(falco_bearer)),
            cluster_id: None,
        };
        let falco_dbg = format!("{falco_cmd:?}");
        assert!(!falco_dbg.contains(falco_bearer));
        assert!(falco_dbg.contains("[REDACTED]"));

        // Exact (command, is_cluster_mutation, target_cluster_id) matrix for all 32 F-23 commands
        let hubble_filter = HubbleStreamFilter {
            cluster_id: cid.clone(),
            namespace: Some("payments".to_owned()),
            ..HubbleStreamFilter::default()
        };
        let intercept_spec = TrafficInterceptSpec {
            tool: TrafficInterceptTool::MirrorD,
            mode: TrafficInterceptMode::Mirror,
            target: pod_key.clone(),
            ..TrafficInterceptSpec::default()
        };
        let vcluster_live = LocalClusterActionSpec {
            provider: LocalClusterProvider::VCluster,
            action: LocalClusterActionKind::Create,
            cluster_name: "dev-vc".to_owned(),
            host_cluster_id: Some(cid.clone()),
            host_namespace: Some("vcluster".to_owned()),
            ..LocalClusterActionSpec::default()
        };
        let k3d_local = LocalClusterActionSpec {
            provider: LocalClusterProvider::K3d,
            action: LocalClusterActionKind::Create,
            cluster_name: "local-dev".to_owned(),
            ..LocalClusterActionSpec::default()
        };

        let command_cases: Vec<(CoreCommand, bool, Option<&ClusterId>)> = vec![
            (cfg_sync_cmd, false, None),
            (CoreCommand::ListTeamSyncSpaces, false, None),
            (
                CoreCommand::PreviewTeamSyncDiff {
                    space_id: "platform".to_owned(),
                },
                false,
                None,
            ),
            (
                CoreCommand::PullTeamSyncSpace {
                    space_id: "platform".to_owned(),
                    allow_import_plugins: false,
                },
                false,
                None,
            ),
            (
                CoreCommand::PushTeamSyncSpace {
                    space_id: "platform".to_owned(),
                    force: false,
                },
                false,
                None,
            ),
            (
                CoreCommand::ResolveTeamSyncConflict {
                    space_id: "platform".to_owned(),
                    resolution: SyncConflictResolution::MergeNonConflicting,
                },
                false,
                None,
            ),
            (web_cmd, false, None),
            (CoreCommand::StopWebServer, false, None),
            (CoreCommand::GetWebServerStatus, false, None),
            (
                CoreCommand::FetchHubbleL7Flows(hubble_filter.clone()),
                false,
                Some(&cid),
            ),
            (
                CoreCommand::StartHubbleFlowStream(hubble_filter),
                false,
                Some(&cid),
            ),
            (
                CoreCommand::StopHubbleFlowStream {
                    cluster_id: cid.clone(),
                },
                false,
                Some(&cid),
            ),
            (
                CoreCommand::BuildOptimizationPlan {
                    cluster_id: cid.clone(),
                    namespace: Some("payments".to_owned()),
                },
                false,
                Some(&cid),
            ),
            (
                CoreCommand::CreateGitOpsPr(Box::new(GitOpsPrRequest {
                    cluster_id: cid.clone(),
                    repo_path: "/tmp/gitops".to_owned(),
                    branch_name: "clustivo/opt-1".to_owned(),
                    base_branch: "main".to_owned(),
                    ..GitOpsPrRequest::default()
                })),
                false,
                Some(&cid),
            ),
            (CoreCommand::ProbeLocalClusterProviders, false, None),
            (
                CoreCommand::RunLocalClusterAction(vcluster_live),
                true,
                Some(&cid),
            ),
            (
                CoreCommand::InspectClusterApi {
                    cluster_id: cid.clone(),
                    namespace: None,
                },
                false,
                Some(&cid),
            ),
            (CoreCommand::ProbeTrafficInterceptTools, false, None),
            (
                CoreCommand::PreviewTrafficIntercept(Box::new(intercept_spec.clone())),
                false,
                Some(&cid),
            ),
            (
                CoreCommand::LaunchTrafficIntercept {
                    session_id: TerminalSessionId::new("intercept-1"),
                    spec: Box::new(intercept_spec),
                    size: TerminalSize::default(),
                },
                true,
                Some(&cid),
            ),
            (
                CoreCommand::InspectPipelines {
                    cluster_id: cid.clone(),
                    namespace: None,
                },
                false,
                Some(&cid),
            ),
            (
                CoreCommand::InspectRuntimeSecurity {
                    cluster_id: cid.clone(),
                    namespace: None,
                },
                false,
                Some(&cid),
            ),
            (
                CoreCommand::StartRuntimeSecurityStream {
                    cluster_id: cid.clone(),
                    namespace: None,
                },
                false,
                Some(&cid),
            ),
            (
                CoreCommand::StopRuntimeSecurityStream {
                    cluster_id: cid.clone(),
                },
                false,
                Some(&cid),
            ),
            (falco_cmd, false, None),
            (CoreCommand::StopFalcoWebhookReceiver, false, None),
            (
                CoreCommand::InspectFederation {
                    cluster_id: cid.clone(),
                    namespace: None,
                },
                false,
                Some(&cid),
            ),
            (
                CoreCommand::RenderTemplatePreview(TemplatePreviewRequest {
                    local_path: "./charts/app".to_owned(),
                    cluster_id: Some(cid.clone()),
                    ..TemplatePreviewRequest::default()
                }),
                false,
                Some(&cid),
            ),
            (
                CoreCommand::InstallWasmExtension(WasmExtensionInstallSpec {
                    source_path: "./ext/demo".to_owned(),
                    ..WasmExtensionInstallSpec::default()
                }),
                false,
                None,
            ),
            (
                CoreCommand::SetWasmExtensionEnabled {
                    extension_id: "demo".to_owned(),
                    enabled: true,
                },
                false,
                None,
            ),
            (
                CoreCommand::RemoveWasmExtension {
                    extension_id: "demo".to_owned(),
                },
                false,
                None,
            ),
            (
                CoreCommand::DispatchWasmExtensionReadOnly(WasmHostDispatchRequest {
                    extension_id: "demo".to_owned(),
                    capability: "custom_column".to_owned(),
                    cluster_id: Some(cid.clone()),
                    input_json: "{}".to_owned(),
                }),
                false,
                Some(&cid),
            ),
        ];

        assert_eq!(command_cases.len(), 32);
        for (cmd, expected_mutation, expected_target) in &command_cases {
            assert_eq!(
                cmd.is_cluster_mutation(),
                *expected_mutation,
                "mutation classification mismatch for {cmd:?}"
            );
            assert_eq!(
                cmd.target_cluster_id(),
                *expected_target,
                "target cluster mismatch for {cmd:?}"
            );
            let json = serde_json::to_string(cmd).expect("serialize f23 command");
            let back: CoreCommand = serde_json::from_str(&json).expect("deserialize f23 command");
            assert_eq!(cmd, &back);
        }

        // Local non-vcluster action must not be classified as a live cluster mutation.
        let local_cmd = CoreCommand::RunLocalClusterAction(k3d_local);
        assert!(!local_cmd.is_cluster_mutation());
        assert_eq!(local_cmd.target_cluster_id(), None);

        // All 18 new F-23 events round-trip + Debug
        let events = [
            CoreEvent::TeamSyncStatusUpdated(TeamSyncStatusReport::default()),
            CoreEvent::TeamSyncSpacesListed(vec![TeamSyncSpaceSummary::default()]),
            CoreEvent::WebServerStatusUpdated(WebServerState::default()),
            CoreEvent::HubbleFlowBatchReady(HubbleFlowBatch {
                cluster_id: cid.clone(),
                flows: vec![HubbleFlowRecord::default()],
                service_summaries: vec![HubbleServiceLatencySummary::default()],
                topology_edges: Vec::new(),
            }),
            CoreEvent::OptimizationPlanReady(OptimizationPlan {
                cluster_id: cid.clone(),
                proposals: vec![OptimizationProposal::default()],
                ..OptimizationPlan::default()
            }),
            CoreEvent::GitOpsPrCompleted(GitOpsPrResult::default()),
            CoreEvent::LocalClusterProvidersReady(vec![LocalClusterProviderStatus::default()]),
            CoreEvent::LocalClusterActionCompleted(LocalClusterActionResult::default()),
            CoreEvent::ClusterApiReady(CapiInventoryReport {
                cluster_id: cid.clone(),
                detected: true,
                clusters: vec![CapiClusterSummary {
                    machines: vec![CapiMachineRow::default()],
                    ..CapiClusterSummary::default()
                }],
                scanned_at_epoch_ms: 1_750_000_000_000,
            }),
            CoreEvent::TrafficInterceptToolsReady(vec![TrafficInterceptToolStatus::default()]),
            CoreEvent::TrafficInterceptPreviewReady(TrafficInterceptLaunchPreview::default()),
            CoreEvent::PipelinesReady(PipelineHubReport {
                cluster_id: cid.clone(),
                detected_engines: vec![PipelineEngineKind::Tekton],
                runs: vec![PipelineRunSummary {
                    steps: vec![PipelineStepSpan::default()],
                    ..PipelineRunSummary::default()
                }],
                idp_cards: vec![IdpDeepLinkCard::default()],
                scanned_at_epoch_ms: 1_750_000_000_000,
            }),
            CoreEvent::RuntimeSecurityReady(Box::new(RuntimeSecurityReport {
                cluster_id: cid.clone(),
                detected_sources: vec![RuntimeSecuritySource::FalcoPodLogs],
                tracing_policies: vec![TetragonPolicySummary::default()],
                alerts: vec![RuntimeSecurityAlert::default()],
                webhook_state: FalcoWebhookReceiverState::default(),
                scanned_at_epoch_ms: 1_750_000_000_000,
            })),
            CoreEvent::RuntimeSecurityAlertsBatch {
                cluster_id: cid.clone(),
                alerts: vec![RuntimeSecurityAlert::default()],
            },
            CoreEvent::FalcoWebhookStatusUpdated(FalcoWebhookReceiverState::default()),
            CoreEvent::FederationReady(FederationReport {
                hub_cluster_id: cid,
                detected_controllers: vec![FederationControllerKind::Karmada],
                member_clusters: vec![FederatedMemberCluster::default()],
                bindings: vec![FederationBindingRow::default()],
                scanned_at_epoch_ms: 1_750_000_000_000,
            }),
            CoreEvent::TemplatePreviewReady(TemplatePreviewReport {
                documents: vec![RenderedTemplateDoc::default()],
                diagnostics: vec![TemplateDiagnostic::default()],
                ..TemplatePreviewReport::default()
            }),
            CoreEvent::WasmHostDispatchReady(WasmHostDispatchResult::default()),
        ];

        assert_eq!(events.len(), 18);
        for evt in &events {
            let json = serde_json::to_string(evt).expect("serialize f23 event");
            let back: CoreEvent = serde_json::from_str(&json).expect("deserialize f23 event");
            assert_eq!(evt, &back);
            assert!(!format!("{evt:?}").is_empty());
        }
    }

    #[test]
    fn post_v010_new_commands_events_and_serde_defaults() {
        use std::collections::BTreeMap;

        let cid = ClusterId::from("prod-east");
        let cmds = [
            CoreCommand::LoadAliases,
            CoreCommand::SaveAliases {
                aliases: BTreeMap::from([("pp".to_owned(), "pods".to_owned())]),
                cluster_aliases: BTreeMap::from([(
                    "prod-east".to_owned(),
                    BTreeMap::from([("gw".to_owned(), "gateways".to_owned())]),
                )]),
            },
            CoreCommand::LoadPromQlSnippets,
            CoreCommand::SavePromQlSnippets {
                snippets: vec![SavedPromQlSnippet {
                    id: "cpu-1".to_owned(),
                    name: "CPU".to_owned(),
                    category: "compute".to_owned(),
                    query: "sum(rate(container_cpu_usage_seconds_total[5m]))".to_owned(),
                    description: "Cluster CPU rate".to_owned(),
                    unit: MetricUnit::Millicores,
                }],
            },
            CoreCommand::DeletePortForwardPreset {
                id: PortForwardId::new("pf-1"),
            },
            CoreCommand::GetEphemeralAuthToken {
                service: "mcp".to_owned(),
            },
            CoreCommand::ApproveAiAction {
                proposal_id: "prop-1".to_owned(),
                confirmation_name: Some("web-0".to_owned()),
            },
            CoreCommand::RunTrivyScan {
                cluster_id: cid.clone(),
                target_image: Some("nginx:1.27".to_owned()),
                manifest_yaml: None,
                include_sbom: true,
                skip_cve: true,
            },
            CoreCommand::StartFalcoWebhookReceiver {
                port: 8765,
                auth_token: None,
                cluster_id: Some(cid.clone()),
            },
        ];

        for cmd in &cmds {
            assert!(!cmd.is_cluster_mutation());
            let json = serde_json::to_string(cmd).expect("serialize new command");
            let back: CoreCommand = serde_json::from_str(&json).expect("deserialize new command");
            assert_eq!(cmd, &back);
        }

        // Legacy JSON missing new #[serde(default)] fields must still deserialize cleanly.
        let legacy_approve: CoreCommand = serde_json::from_str(
            r#"{"cmd":"approve_ai_action","data":{"proposal_id":"p-legacy"}}"#,
        )
        .expect("legacy ApproveAiAction");
        assert_eq!(
            legacy_approve,
            CoreCommand::ApproveAiAction {
                proposal_id: "p-legacy".to_owned(),
                confirmation_name: None,
            }
        );

        let legacy_trivy: CoreCommand = serde_json::from_str(
            r#"{"cmd":"run_trivy_scan","data":{"cluster_id":"c1","target_image":"alpine","manifest_yaml":null,"include_sbom":false}}"#,
        )
        .expect("legacy RunTrivyScan");
        assert!(matches!(
            legacy_trivy,
            CoreCommand::RunTrivyScan {
                skip_cve: false,
                ..
            }
        ));

        let legacy_secret_ev: CoreEvent = serde_json::from_str(
            r#"{"event":"secret_revealed","data":{"key":{"cluster_id":"c1","kind":{"group":"","version":"v1","kind":"Secret","plural":"secrets","namespaced":true,"short_names":[],"category":"config"},"namespace":"default","name":"tls","uid":"u1"},"decoded_keys":{"a":"b"}}}"#,
        )
        .expect("legacy SecretRevealed");
        assert!(matches!(
            legacy_secret_ev,
            CoreEvent::SecretRevealed {
                raw_base64,
                binary_keys,
                ..
            } if raw_base64.is_empty() && binary_keys.is_empty()
        ));

        let new_events = [
            CoreEvent::AliasesLoaded {
                global: BTreeMap::from([("pp".to_owned(), "pods".to_owned())]),
                clusters: BTreeMap::new(),
            },
            CoreEvent::PromQlSnippetsLoaded(Vec::new()),
            CoreEvent::EphemeralAuthTokenReady {
                service: "web".to_owned(),
                token: Some(RedactedSecret::new("tok-secret-999")),
            },
            CoreEvent::ConfigLoaded(Box::default()),
            CoreEvent::RuntimeSecurityStreamStopped {
                cluster_id: cid,
                reason: "no Falco or Tetragon agent pods discovered".to_owned(),
            },
        ];
        for ev in &new_events {
            let json = serde_json::to_string(ev).expect("serialize new event");
            let back: CoreEvent = serde_json::from_str(&json).expect("deserialize new event");
            assert_eq!(ev, &back);
            let dbg = format!("{ev:?}");
            assert!(!dbg.contains("tok-secret-999"));
        }
    }

    #[test]
    fn compact_layout_sizes_and_vt_roundtrip() {
        assert_eq!(std::mem::size_of::<VtCell>(), 16);
        assert_eq!(std::mem::size_of::<LogSpan>(), 16);
        assert!(
            std::mem::size_of::<CoreCommand>() <= 352,
            "CoreCommand grew to {} bytes",
            std::mem::size_of::<CoreCommand>()
        );
        assert!(
            std::mem::size_of::<CoreEvent>() <= 224,
            "CoreEvent grew to {} bytes",
            std::mem::size_of::<CoreEvent>()
        );
        eprintln!(
            "AFTER sizes: VtCell={} LogSpan={} LogLine={} ResourceRecord={} CoreCommand={} CoreEvent={}",
            std::mem::size_of::<VtCell>(),
            std::mem::size_of::<LogSpan>(),
            std::mem::size_of::<LogLine>(),
            std::mem::size_of::<ResourceRecord>(),
            std::mem::size_of::<CoreCommand>(),
            std::mem::size_of::<CoreEvent>(),
        );

        let flags = VtCellFlags::from_bools(true, false, true, true, false);
        let flags_json = serde_json::to_string(&flags).expect("ser VtCellFlags");
        let flags_back: VtCellFlags = serde_json::from_str(&flags_json).expect("de VtCellFlags");
        assert_eq!(flags, flags_back);

        let span = LogSpan::new(3, 19, Some([12, 34, 56]), Some([78, 90, 123]), true, true);
        let span_json = serde_json::to_string(&span).expect("ser LogSpan");
        let span_back: LogSpan = serde_json::from_str(&span_json).expect("de LogSpan");
        assert_eq!(span, span_back);

        // Verify flat VtGridSnapshot helper methods & roundtrip.
        let snap = VtGridSnapshot::from_rows(
            TerminalSize { cols: 2, rows: 2 },
            vec![
                vec![
                    VtCell::default(),
                    VtCell {
                        ch: 'A',
                        ..VtCell::default()
                    },
                ],
                vec![
                    VtCell {
                        ch: 'B',
                        ..VtCell::default()
                    },
                    VtCell {
                        ch: 'C',
                        ..VtCell::default()
                    },
                ],
            ],
        );
        assert_eq!(snap.row_count(), 2);
        assert_eq!(snap.row(0)[1].ch, 'A');
        assert_eq!(snap.cell(1, 1).map(|c| c.ch), Some('C'));
        assert_eq!(snap.cell(1, 2), None);
        let snap_json = serde_json::to_string(&snap).expect("ser VtGridSnapshot");
        let snap_back: VtGridSnapshot =
            serde_json::from_str(&snap_json).expect("de VtGridSnapshot");
        assert_eq!(snap, snap_back);

        // Ragged rows are padded/truncated to `size.cols`, and `cols == 0` stays consistent.
        let ragged = VtGridSnapshot::from_rows(
            TerminalSize { cols: 3, rows: 2 },
            vec![
                vec![VtCell {
                    ch: 'X',
                    ..VtCell::default()
                }],
                vec![
                    VtCell {
                        ch: '1',
                        ..VtCell::default()
                    },
                    VtCell {
                        ch: '2',
                        ..VtCell::default()
                    },
                    VtCell {
                        ch: '3',
                        ..VtCell::default()
                    },
                    VtCell {
                        ch: '4',
                        ..VtCell::default()
                    },
                ],
            ],
        );
        assert_eq!(ragged.row_count(), 2);
        assert_eq!(ragged.cells.len(), 6);
        assert_eq!(ragged.row(0)[0].ch, 'X');
        assert_eq!(ragged.row(0)[2].ch, ' ');
        assert_eq!(ragged.row(1)[2].ch, '3');

        let zero_cols = VtGridSnapshot::from_rows(
            TerminalSize { cols: 0, rows: 2 },
            vec![vec![VtCell::default()]],
        );
        assert_eq!(zero_cols.row_count(), 0);
        assert_eq!(zero_cols.rows().count(), 0);
        assert!(zero_cols.row(0).is_empty());

        let wide_flags = flags.with_wide(true, false);
        assert!(wide_flags.wide_char());
        assert!(!wide_flags.wide_char_spacer());
        let wide_json = serde_json::to_string(&wide_flags).expect("ser wide");
        let wide_back: VtCellFlags = serde_json::from_str(&wide_json).expect("de wide");
        assert_eq!(wide_flags, wide_back);
    }

    #[test]
    fn p0_app_config_air_gapped_defaults_false_and_backcompat() {
        let default_cfg = AppConfig::default();
        assert!(!default_cfg.air_gapped);

        let legacy: AppConfig = serde_json::from_str("{}").expect("legacy config json");
        assert!(!legacy.air_gapped);

        let enabled = AppConfig {
            air_gapped: true,
            ..AppConfig::default()
        };
        let json = serde_json::to_string(&enabled).expect("ser config");
        let back: AppConfig = serde_json::from_str(&json).expect("de config");
        assert!(back.air_gapped);
    }

    #[test]
    fn p0_impersonation_spec_and_session_state_invariants() {
        let sa = ImpersonationSpec::service_account("ci", "deployer");
        assert_eq!(sa.user, "system:serviceaccount:ci:deployer");
        assert!(!sa.allow_mutations);
        assert_eq!(
            sa.groups,
            vec![
                "system:serviceaccounts",
                "system:serviceaccounts:ci",
                "system:authenticated",
            ]
        );
        assert_eq!(
            sa.display_summary(),
            "system:serviceaccount:ci:deployer [system:serviceaccounts, system:serviceaccounts:ci, system:authenticated]"
        );

        let minimal: ImpersonationSpec =
            serde_json::from_str(r#"{"user":"alice@corp.com"}"#).expect("minimal impersonation");
        assert!(!minimal.allow_mutations);
        assert!(minimal.groups.is_empty());
        assert_eq!(minimal.uid, None);
        assert!(minimal.extra.is_empty());
        assert_eq!(minimal.display_summary(), "alice@corp.com");

        let state = SessionImpersonationState {
            cluster_id: ClusterId::from("prod-1"),
            spec: Some(sa.clone()),
            forced_read_only: true,
            base_identity: Some("admin".to_owned()),
            activated_at_epoch_ms: 1_750_000_000,
        };
        let state_json = serde_json::to_string(&state).expect("ser session state");
        let state_back: SessionImpersonationState =
            serde_json::from_str(&state_json).expect("de session state");
        assert_eq!(state, state_back);
    }

    #[test]
    fn p0_oci_layer_dtos_serde_and_cluster_id() {
        let cid = ClusterId::from("dev-1");
        let reg = ImageInspectSource::Registry {
            image_ref: "ghcr.io/org/app:1.2.3".to_owned(),
            cluster_id: Some(cid.clone()),
            preferred_arch: Some("arm64".to_owned()),
        };
        assert_eq!(reg.cluster_id(), Some(&cid));
        let reg_json = serde_json::to_string(&reg).expect("ser reg source");
        assert!(reg_json.contains(r#""kind":"registry""#));
        assert_eq!(
            serde_json::from_str::<ImageInspectSource>(&reg_json).expect("de reg source"),
            reg
        );

        let local = ImageInspectSource::LocalArchive {
            path: "/var/tmp/app.tar".to_owned(),
        };
        assert_eq!(local.cluster_id(), None);
        let local_json = serde_json::to_string(&local).expect("ser local source");
        assert!(local_json.contains(r#""kind":"local_archive""#));

        let report = ImageLayerInspectionReport {
            image_ref: "ghcr.io/org/app:1.2.3".to_owned(),
            manifest_digest: "sha256:abc".to_owned(),
            efficiency_score_pct: 82.5,
            is_running_as_root: true,
            layers: vec![OciLayerSummary {
                index: 0,
                digest: "sha256:def".to_owned(),
                media_type: "application/vnd.oci.image.layer.v1.tar+gzip".to_owned(),
                created_by: "ADD rootfs /".to_owned(),
                compressed_bytes: 1024,
                uncompressed_bytes: 2048,
                added_bytes: 2048,
                ..OciLayerSummary::default()
            }],
            duplicate_files: vec![DuplicateFileGroup {
                content_sha256: "deadbeef".to_owned(),
                file_size_bytes: 4096,
                wasted_bytes: 4096,
                paths: vec!["/a.so".to_owned(), "/b.so".to_owned()],
            }],
            root_tree: vec![ImageFsNode {
                path: "/app".to_owned(),
                name: "app".to_owned(),
                is_dir: true,
                change_in_layer: ImageFsChangeKind::Added,
                ..ImageFsNode::default()
            }],
            ..ImageLayerInspectionReport::default()
        };
        let rjson = serde_json::to_string(&report).expect("ser oci report");
        let rback: ImageLayerInspectionReport =
            serde_json::from_str(&rjson).expect("de oci report");
        assert_eq!(report, rback);

        let raw = OciImageParsedData {
            image_ref: "alpine:latest".to_owned(),
            layers: vec![OciLayerRaw {
                entries: vec![OciLayerTarEntry {
                    path: "bin/sh".to_owned(),
                    size_bytes: 123,
                    ..OciLayerTarEntry::default()
                }],
                ..OciLayerRaw::default()
            }],
            ..OciImageParsedData::default()
        };
        let raw_json = serde_json::to_string(&raw).expect("ser raw oci");
        let raw_back: OciImageParsedData = serde_json::from_str(&raw_json).expect("de raw oci");
        assert_eq!(raw, raw_back);
    }

    #[test]
    fn p0_compare_secret_cell_has_no_value_field() {
        let cell = CompareResourceCell {
            present: true,
            data_keys: vec!["API_KEY".to_owned(), "DB_PASSWORD".to_owned()],
            summary: "2 keys".to_owned(),
            ..CompareResourceCell::default()
        };
        let json_val = serde_json::to_value(&cell).expect("ser cell value");
        let obj = json_val.as_object().expect("cell json object");
        assert!(obj.contains_key("data_keys"));
        for forbidden in [
            "data",
            "stringData",
            "string_data",
            "values",
            "data_values",
            "secret_values",
            "decoded_keys",
            "raw_base64",
        ] {
            assert!(
                !obj.contains_key(forbidden),
                "CompareResourceCell must never contain secret value field `{forbidden}`"
            );
        }

        let matrix = EnvironmentCompareMatrix {
            targets: vec![
                CompareEnvironmentTarget {
                    cluster_id: ClusterId::from("dev"),
                    label: "dev".to_owned(),
                    namespace: Some("app".to_owned()),
                },
                CompareEnvironmentTarget {
                    cluster_id: ClusterId::from("prod"),
                    label: "prod".to_owned(),
                    namespace: Some("app".to_owned()),
                },
            ],
            total_resources: 1,
            secret_key_skew_count: 1,
            drifted_count: 1,
            rows: vec![EnvironmentCompareRow {
                kind: "Secret".to_owned(),
                name: "app-secret".to_owned(),
                status: EnvironmentDriftStatus::SecretKeySkew,
                drift_tags: vec![EnvironmentDriftStatus::SecretKeySkew],
                cells: vec![cell.clone(), cell],
                missing_keys_by_target: [(1usize, vec!["WEBHOOK_SECRET".to_owned()])]
                    .into_iter()
                    .collect(),
                drift_summary: "Missing key WEBHOOK_SECRET in prod".to_owned(),
            }],
            ..EnvironmentCompareMatrix::default()
        };
        let mjson = serde_json::to_string(&matrix).expect("ser matrix");
        let mback: EnvironmentCompareMatrix = serde_json::from_str(&mjson).expect("de matrix");
        assert_eq!(matrix, mback);
    }

    #[test]
    fn p0_rca_dossier_dtos_and_defaults() {
        assert_eq!(RcaPlaybookKind::ALL.len(), 8);
        let req: RcaPlaybookRequest =
            serde_json::from_str(r#"{"cluster_id":"prod-1"}"#).expect("minimal rca req");
        assert_eq!(req.playbook, RcaPlaybookKind::AutoDetect);
        assert_eq!(req.max_log_lines, 50);

        let dossier = RcaDossier {
            id: "rca-1".to_owned(),
            cluster_id: ClusterId::from("prod-1"),
            resolved_playbook: RcaPlaybookKind::CrashLoopAndOom,
            headline: "Pod OOMKilled".to_owned(),
            overall_health: HealthLevel::Error,
            deterministic_offline: true,
            steps: vec![RcaEvidenceStep {
                step_id: "s1".to_owned(),
                category: "triage".to_owned(),
                title: "Exit code".to_owned(),
                status: RcaStepStatus::Critical,
                summary: "Exit 137".to_owned(),
                ..RcaEvidenceStep::default()
            }],
            hypotheses: vec![RcaHypothesis {
                rank: 1,
                confidence_pct: 92,
                severity: HealthLevel::Error,
                title: "Memory limit exceeded".to_owned(),
                explanation: "Container terminated with OOMKilled".to_owned(),
                evidence_step_ids: vec!["s1".to_owned()],
                next_actions: vec![RcaNextAction {
                    kind: RcaActionKind::OpenPodResize,
                    label: "Resize Pod".to_owned(),
                    detail: "Increase memory limit".to_owned(),
                    target: None,
                }],
            }],
            ..RcaDossier::default()
        };
        let json = serde_json::to_string(&dossier).expect("ser rca dossier");
        let back: RcaDossier = serde_json::from_str(&json).expect("de rca dossier");
        assert_eq!(dossier, back);
    }

    #[test]
    fn p0_k8s_135_136_dra_pcr_kueue_and_ecosystem_backcompat() {
        // Legacy DRA JSON without P0-5 fields deserializes cleanly.
        let legacy_device: DraDeviceEntry =
            serde_json::from_str(r#"{"name":"gpu-0"}"#).expect("legacy dra device");
        assert_eq!(legacy_device.health, DraDeviceHealth::Unknown);
        assert!(legacy_device.taints.is_empty());
        assert_eq!(legacy_device.mig_profile, None);

        let legacy_report: DeviceResourcesReport =
            serde_json::from_str(r#"{"cluster_id":"gpu-1"}"#).expect("legacy dra report");
        assert_eq!(legacy_report.unhealthy_devices_count, 0);
        assert_eq!(legacy_report.tainted_devices_count, 0);
        assert_eq!(legacy_report.mig_partition_count, 0);

        let dev = DraDeviceEntry {
            name: "gpu-1".to_owned(),
            health: DraDeviceHealth::Unhealthy,
            health_message: Some("ECC error".to_owned()),
            taints: vec![DraDeviceTaint {
                key: "nvidia.com/gpu-health".to_owned(),
                value: Some("unhealthy".to_owned()),
                effect: "NoSchedule".to_owned(),
                time_added: None,
            }],
            mig_profile: Some("1g.10gb".to_owned()),
            ..DraDeviceEntry::default()
        };
        let mig = DraMigPartitionSummary {
            profile: "1g.10gb".to_owned(),
            counter_set_name: "gpu-0-counters".to_owned(),
            node_name: Some("node-a".to_owned()),
            allocated_count: 2,
            total_count: 4,
        };
        let dev_json = serde_json::to_string(&dev).expect("ser dev");
        assert_eq!(
            serde_json::from_str::<DraDeviceEntry>(&dev_json).expect("de dev"),
            dev
        );
        let mig_json = serde_json::to_string(&mig).expect("ser mig");
        assert_eq!(
            serde_json::from_str::<DraMigPartitionSummary>(&mig_json).expect("de mig"),
            mig
        );

        let pcr = PodCertificateRequestInfo {
            key: ObjectKey {
                cluster_id: ClusterId::from("c1"),
                kind: ResourceKindRef::pod(),
                namespace: Some("payments".to_owned()),
                name: "pcr-1".to_owned(),
                uid: ResourceUid::from("uid-pcr"),
            },
            pod_name: "checkout-0".to_owned(),
            signer_name: "spiffe.example.com/workload".to_owned(),
            spiffe_id: Some("spiffe://cluster.local/ns/payments/sa/checkout".to_owned()),
            state: PodCertRequestState::Issued,
            days_remaining: Some(12),
            ..PodCertificateRequestInfo::default()
        };
        let pcr_json = serde_json::to_string(&pcr).expect("ser pcr");
        assert_eq!(
            serde_json::from_str::<PodCertificateRequestInfo>(&pcr_json).expect("de pcr"),
            pcr
        );

        let kueue = KueueDashboardReport {
            cluster_id: ClusterId::from("ml-1"),
            kueue_detected: true,
            jobset_detected: true,
            total_pending_workloads: 1,
            total_jobsets: 1,
            cluster_queues: vec![KueueClusterQueueRow {
                name: "gpu-cq".to_owned(),
                active: true,
                quotas: vec![KueueResourceQuotaRow {
                    resource_name: "nvidia.com/gpu".to_owned(),
                    flavor_name: "h100".to_owned(),
                    nominal_quota: "8".to_owned(),
                    used: "8".to_owned(),
                    utilization_pct: 100,
                    ..KueueResourceQuotaRow::default()
                }],
                ..KueueClusterQueueRow::default()
            }],
            local_queues: vec![KueueLocalQueueRow {
                name: "team-a".to_owned(),
                namespace: "ml".to_owned(),
                cluster_queue: "gpu-cq".to_owned(),
                ..KueueLocalQueueRow::default()
            }],
            workloads: vec![KueueWorkloadRow {
                name: "train-1".to_owned(),
                namespace: "ml".to_owned(),
                queue_name: "team-a".to_owned(),
                state: KueueWorkloadState::Pending,
                requested_gpus: 4,
                admission_explanation: "Insufficient nvidia.com/gpu quota".to_owned(),
                ..KueueWorkloadRow::default()
            }],
            jobsets: vec![JobSetRow {
                name: "llm-train".to_owned(),
                namespace: "ml".to_owned(),
                status: "Active".to_owned(),
                kueue_queue_name: Some("team-a".to_owned()),
                replicated_jobs: vec![JobSetReplicatedJobSummary {
                    name: "workers".to_owned(),
                    replicas: 4,
                    ready: 2,
                    active: 2,
                    ..JobSetReplicatedJobSummary::default()
                }],
                ..JobSetRow::default()
            }],
            ..KueueDashboardReport::default()
        };
        let kjson = serde_json::to_string(&kueue).expect("ser kueue");
        assert_eq!(
            serde_json::from_str::<KueueDashboardReport>(&kjson).expect("de kueue"),
            kueue
        );

        let mut mods = DetectedEcosystemModules::default();
        assert!(!mods.kueue);
        assert!(!mods.jobset);
        assert!(!mods.show_kueue_section());
        mods.kueue = true;
        assert!(mods.show_kueue_section());
        mods.kueue = false;
        mods.jobset = true;
        assert!(mods.show_kueue_section());

        let legacy_mods: DetectedEcosystemModules =
            serde_json::from_str(r#"{"argo_cd":true}"#).expect("legacy modules");
        assert!(!legacy_mods.kueue);
        assert!(!legacy_mods.jobset);
        assert!(!legacy_mods.show_kueue_section());
    }

    #[test]
    fn p0_core_commands_and_events_classification_and_debug() {
        let cid = ClusterId::from("prod-1");
        let cid2 = ClusterId::from("staging-1");
        let commands = [
            (
                CoreCommand::SetSessionImpersonation {
                    cluster_id: cid.clone(),
                    spec: ImpersonationSpec::service_account("ci", "bot"),
                },
                Some(&cid),
            ),
            (
                CoreCommand::ClearSessionImpersonation {
                    cluster_id: cid.clone(),
                },
                Some(&cid),
            ),
            (
                CoreCommand::InspectImageLayers {
                    source: ImageInspectSource::Registry {
                        image_ref: "nginx:1.27".to_owned(),
                        cluster_id: Some(cid.clone()),
                        preferred_arch: None,
                    },
                },
                Some(&cid),
            ),
            (
                CoreCommand::InspectImageLayers {
                    source: ImageInspectSource::LocalArchive {
                        path: "/var/tmp/img.tar".to_owned(),
                    },
                },
                None,
            ),
            (
                CoreCommand::CompareEnvironments(MultiClusterCompareSpec {
                    targets: vec![
                        CompareEnvironmentTarget {
                            cluster_id: cid2.clone(),
                            label: "staging".to_owned(),
                            namespace: None,
                        },
                        CompareEnvironmentTarget {
                            cluster_id: cid.clone(),
                            label: "prod".to_owned(),
                            namespace: None,
                        },
                    ],
                    ..MultiClusterCompareSpec::default()
                }),
                Some(&cid2),
            ),
            (
                CoreCommand::ExportCompareMatrix {
                    matrix: Box::new(EnvironmentCompareMatrix::default()),
                    format: RcaExportFormat::Markdown,
                    output_path: None,
                },
                None,
            ),
            (
                CoreCommand::RunRcaPlaybook(RcaPlaybookRequest {
                    cluster_id: cid.clone(),
                    ..RcaPlaybookRequest::default()
                }),
                Some(&cid),
            ),
            (
                CoreCommand::ExportRcaDossier {
                    dossier: Box::new(RcaDossier {
                        cluster_id: cid.clone(),
                        ..RcaDossier::default()
                    }),
                    format: RcaExportFormat::Json,
                    output_path: Some("/var/tmp/rca.json".to_owned()),
                },
                Some(&cid),
            ),
            (
                CoreCommand::InspectPodCertificateRequests {
                    cluster_id: cid.clone(),
                    namespace: None,
                },
                Some(&cid),
            ),
            (
                CoreCommand::InspectKueueAndJobSet {
                    cluster_id: cid.clone(),
                    namespace: Some("ml".to_owned()),
                },
                Some(&cid),
            ),
        ];

        for (cmd, expected_target) in commands {
            assert!(!cmd.is_cluster_mutation(), "expected non-mutation: {cmd:?}");
            assert_eq!(cmd.target_cluster_id(), expected_target);
            let json = serde_json::to_string(&cmd).expect("ser p0 cmd");
            let back: CoreCommand = serde_json::from_str(&json).expect("de p0 cmd");
            assert_eq!(cmd, back);
        }

        let events = [
            CoreEvent::SessionImpersonationUpdated(SessionImpersonationState::default()),
            CoreEvent::ImageLayersInspected(Box::default()),
            CoreEvent::EnvironmentCompareReady(Box::default()),
            CoreEvent::RcaDossierReady(Box::default()),
            CoreEvent::RcaDossierExported {
                path: "/var/tmp/rca.md".to_owned(),
                format: RcaExportFormat::Markdown,
                bytes_written: 128,
            },
            CoreEvent::PodCertificateRequestsReady {
                cluster_id: cid.clone(),
                items: Vec::new(),
            },
            CoreEvent::KueueDashboardReady(Box::default()),
        ];

        for ev in events {
            let dbg = format!("{ev:?}");
            assert!(!dbg.is_empty());
            let json = serde_json::to_string(&ev).expect("ser p0 event");
            let back: CoreEvent = serde_json::from_str(&json).expect("de p0 event");
            assert_eq!(ev, back);
        }
    }

    #[test]
    fn upgrades_p1_and_sec_kc_commands_events_and_legacy_serde() {
        let cid = ClusterId::from("staging-1");

        let read_only_cmds = [
            (
                CoreCommand::CheckHelmLiveDrift {
                    cluster_id: cid.clone(),
                    namespace: "default".to_owned(),
                    release_name: "api".to_owned(),
                    revision: 3,
                },
                Some(&cid),
            ),
            (CoreCommand::GetAiRoProxyAudit, None),
            (
                CoreCommand::RunHttpDiagnosticBench(HttpBenchmarkSpec {
                    port_forward_id: PortForwardId::new("pf-1"),
                    path: "/healthz".to_owned(),
                    method: "GET".to_owned(),
                    total_requests: 10,
                    concurrency: 2,
                    timeout_ms: 1000,
                    use_tls: true,
                    tls_server_name: Some("api.local".to_owned()),
                    insecure_skip_tls_verify: false,
                    ..HttpBenchmarkSpec::default()
                }),
                None,
            ),
            (CoreCommand::CheckKubeconfigPermissions, None),
        ];

        for (cmd, expected_target) in read_only_cmds {
            assert!(!cmd.is_cluster_mutation(), "expected read-only: {cmd:?}");
            assert_eq!(cmd.target_cluster_id(), expected_target);
            let json = serde_json::to_string(&cmd).expect("ser p1 cmd");
            let back: CoreCommand = serde_json::from_str(&json).expect("de p1 cmd");
            assert_eq!(cmd, back);
        }

        // DevPod & VCluster mutation classification
        for action in [
            LocalClusterActionKind::Sleep,
            LocalClusterActionKind::WakeUp,
            LocalClusterActionKind::DevPodSsh,
        ] {
            let vcluster_cmd = CoreCommand::RunLocalClusterAction(LocalClusterActionSpec {
                provider: LocalClusterProvider::VCluster,
                action,
                cluster_name: "vc-dev".to_owned(),
                host_cluster_id: Some(cid.clone()),
                ..LocalClusterActionSpec::default()
            });
            assert!(vcluster_cmd.is_cluster_mutation());

            let devpod_cmd = CoreCommand::RunLocalClusterAction(LocalClusterActionSpec {
                provider: LocalClusterProvider::DevPod,
                action,
                cluster_name: "ws-api".to_owned(),
                ..LocalClusterActionSpec::default()
            });
            assert!(devpod_cmd.is_cluster_mutation());
        }
        let devpod_import = CoreCommand::RunLocalClusterAction(LocalClusterActionSpec {
            provider: LocalClusterProvider::DevPod,
            action: LocalClusterActionKind::ImportKubeconfig,
            cluster_name: "ws-api".to_owned(),
            ..LocalClusterActionSpec::default()
        });
        assert!(!devpod_import.is_cluster_mutation());

        let events = [
            CoreEvent::HelmLiveDriftReady(Box::new(HelmLiveDriftReport {
                cluster_id: cid.clone(),
                namespace: "default".to_owned(),
                release_name: "api".to_owned(),
                revision: 2,
                in_sync_count: 1,
                drifted_count: 1,
                missing_in_cluster_count: 0,
                redacted_secret_count: 1,
                checked_at_epoch_ms: 1_750_000_000,
                ..HelmLiveDriftReport::default()
            })),
            CoreEvent::AiRoProxyAuditUpdated(RoProxyAuditSummary {
                total_requests: 5,
                allowed_count: 3,
                blocked_403_count: 1,
                blocked_406_count: 1,
                total_redacted_fields: 4,
                recent_entries: vec![RoProxyAuditEntryDto {
                    timestamp_epoch_ms: 1_750_000_000,
                    method: "GET".to_owned(),
                    path: "/api/v1/pods".to_owned(),
                    allowed: true,
                    status_code: Some(200),
                    status_or_reason: "OK".to_owned(),
                    redacted_count: 2,
                }],
            }),
            CoreEvent::HttpDiagnosticBenchCompleted(Box::new(HttpDiagnosticBenchResult {
                dns_ms: 0.4,
                tcp_connect_ms: 0.8,
                tls_handshake_ms: Some(2.1),
                ttfb_p50_ms: 3.0,
                ttfb_p95_ms: 5.5,
                ttfb_p99_ms: 7.2,
                tls: Some(TlsDiagnosticSummary {
                    protocol_version: "TLSv1.3".to_owned(),
                    cipher_suite: "TLS13_AES_256_GCM_SHA384".to_owned(),
                    verified: true,
                    chain_length: 2,
                    ..TlsDiagnosticSummary::default()
                }),
                response_headers_preview: vec![("set-cookie".to_owned(), "[REDACTED]".to_owned())],
                ..HttpDiagnosticBenchResult::default()
            })),
            CoreEvent::KubeconfigPermissionsChecked(vec![KubeconfigPermissionFinding {
                path: "/home/alice/.kube/config".to_owned(),
                display_path: "~/.kube/config".to_owned(),
                status: KubeconfigPermissionStatus::OverlyPermissive,
                mode_octal: Some("0644".to_owned()),
                reasons: vec!["group-readable".to_owned(), "world-readable".to_owned()],
                remediation_command: Some("chmod 600 ~/.kube/config".to_owned()),
            }]),
        ];

        for ev in events {
            assert!(!format!("{ev:?}").is_empty());
            let json = serde_json::to_string(&ev).expect("ser p1 event");
            let back: CoreEvent = serde_json::from_str(&json).expect("de p1 event");
            assert_eq!(ev, back);
        }

        // Legacy JSON backcompat checks for all modified structs
        let legacy_bench: HttpBenchmarkSpec = serde_json::from_str(
            r#"{"port_forward_id":"pf-1","path":"/","method":"GET","total_requests":1,"concurrency":1,"timeout_ms":500}"#,
        )
        .expect("legacy HttpBenchmarkSpec");
        assert!(!legacy_bench.use_tls);
        assert_eq!(legacy_bench.tls_server_name, None);
        assert!(!legacy_bench.insecure_skip_tls_verify);

        let legacy_local: LocalClusterProviderStatus =
            serde_json::from_str(r#"{"provider":"v_cluster","available":true}"#)
                .expect("legacy LocalClusterProviderStatus");
        assert!(legacy_local.sleep_statuses.is_empty());
        assert!(legacy_local.devpod_workspaces.is_empty());

        let legacy_health: KubeconfigAuthHealthReport = serde_json::from_str(
            r#"{"scanned_files":[],"contexts":[],"total_contexts":0,"healthy_count":0,"warning_count":0,"critical_count":0,"expired_certs_count":0,"expiring_soon_certs_count":0,"missing_exec_binaries_count":0,"insecure_tls_count":0,"duplicate_contexts_count":0,"scanned_at_epoch_ms":0}"#,
        )
        .expect("legacy KubeconfigAuthHealthReport");
        assert!(legacy_health.permission_findings.is_empty());

        let legacy_openapi: OpenApiSchemaDoc =
            serde_json::from_str(r#"{"cluster_id":"c1","api_version":"v1","kind":"Pod"}"#)
                .expect("legacy OpenApiSchemaDoc");
        assert_eq!(legacy_openapi.raw_schema_json, None);

        let bucket = LogDensityBucket {
            bucket_index: 0,
            start_seq: 1,
            end_seq: 100,
            total_lines: 50,
            warn_count: 3,
            error_count: 2,
        };
        let bjson = serde_json::to_string(&bucket).expect("ser bucket");
        assert_eq!(
            serde_json::from_str::<LogDensityBucket>(&bjson).expect("de bucket"),
            bucket
        );
    }

    #[test]
    fn p2_commands_events_classification_and_serde_round_trip() {
        let cid = ClusterId::from("prod-eu");
        let replay_cid = ClusterId::from(format!("{REPLAY_CLUSTER_ID_PREFIX}inc-42"));
        let report = BillingReconciliationReport {
            summary: BillingImportSummary {
                import_id: "imp-1".to_owned(),
                label: "AWS Oct".to_owned(),
                provider: BillingProviderKind::AwsCur,
                source_filename: "cur.csv".to_owned(),
                currency: "USD".to_owned(),
                total_rows_parsed: 10,
                total_billed_usd: 123.45,
                ..BillingImportSummary::default()
            },
            cluster_id: Some(cid.clone()),
            ..BillingReconciliationReport::default()
        };

        let commands_with_targets: Vec<(CoreCommand, Option<&ClusterId>)> = vec![
            (
                CoreCommand::RefreshWasmCatalog {
                    source_id: Some("local-1".to_owned()),
                },
                None,
            ),
            (
                CoreCommand::InstallWasmFromCatalog(WasmCatalogInstallRequest {
                    source_id: "local-1".to_owned(),
                    extension_id: "topo-hint".to_owned(),
                    enable_after_install: true,
                }),
                None,
            ),
            (
                CoreCommand::AddTrustedWasmPublisherKey {
                    label: "Platform Team".to_owned(),
                    minisign_pubkey: "RWT1234567890".to_owned(),
                },
                None,
            ),
            (
                CoreCommand::RemoveTrustedWasmPublisherKey {
                    key_id_hex: "0123456789abcdef".to_owned(),
                },
                None,
            ),
            (CoreCommand::ListTrustedWasmPublisherKeys, None),
            (
                CoreCommand::ImportCloudBillingCsv(BillingCsvImportRequest {
                    file_path: "/var/tmp/cur.csv".to_owned(),
                    provider_hint: BillingProviderKind::AwsCur,
                    label: Some("Oct".to_owned()),
                    cluster_id: Some(cid.clone()),
                }),
                Some(&cid),
            ),
            (CoreCommand::ListBillingImports, None),
            (
                CoreCommand::ReconcileBillingImport {
                    import_id: "imp-1".to_owned(),
                    cluster_id: Some(cid.clone()),
                },
                Some(&cid),
            ),
            (
                CoreCommand::DeleteBillingImport {
                    import_id: "imp-1".to_owned(),
                },
                None,
            ),
            (
                CoreCommand::ExportBillingReconciliationCsv {
                    report: Box::new(report.clone()),
                    output_path: "/var/tmp/out.csv".to_owned(),
                },
                Some(&cid),
            ),
            (
                CoreCommand::ExportIncidentCase(Box::new(ExportIncidentCaseRequest {
                    cluster_id: cid.clone(),
                    title: "API Outage".to_owned(),
                    notes: "Spike in 5xx".to_owned(),
                    namespace: Some("payments".to_owned()),
                    output_path: "/var/tmp/out.clustivo-case".to_owned(),
                    passphrase: RedactedSecret::new("case-export-secret-pass-99"),
                    include_rca: true,
                    include_webhooks: true,
                    include_helm_drift: false,
                    include_logs: true,
                })),
                Some(&cid),
            ),
            (
                CoreCommand::OpenIncidentCase {
                    file_path: "/var/tmp/out.clustivo-case".to_owned(),
                    passphrase: RedactedSecret::new("case-open-secret-pass-88"),
                },
                None,
            ),
            (
                CoreCommand::CloseIncidentCase {
                    replay_cluster_id: replay_cid.clone(),
                },
                Some(&replay_cid),
            ),
        ];

        assert_eq!(commands_with_targets.len(), 13);
        for (cmd, expected_target) in commands_with_targets {
            assert!(!cmd.is_cluster_mutation(), "expected read-only: {cmd:?}");
            assert_eq!(cmd.target_cluster_id(), expected_target);
            let json = serde_json::to_string(&cmd).expect("ser p2 cmd");
            let back: CoreCommand = serde_json::from_str(&json).expect("de p2 cmd");
            assert_eq!(cmd, back);
        }

        let events = [
            CoreEvent::WasmCatalogRefreshed {
                catalogs: vec![WasmCatalogSnapshot {
                    source_id: "local-1".to_owned(),
                    source_name: "Internal".to_owned(),
                    is_local: true,
                    catalog_version: 1,
                    verified_publisher_key_id: "0123456789abcdef".to_owned(),
                    verified_publisher_label: "Platform".to_owned(),
                    catalog_sha256: "a".repeat(64),
                    entries: vec![WasmCatalogEntry {
                        id: "topo-hint".to_owned(),
                        name: "Topo Hint".to_owned(),
                        version: "0.2.0".to_owned(),
                        abi_version: 1,
                        artifact_location: "topo-hint.wasm".to_owned(),
                        artifact_sha256: "b".repeat(64),
                        wasm_sha256: "b".repeat(64),
                        ..WasmCatalogEntry::default()
                    }],
                    refreshed_at_epoch_ms: 1_750_000_000,
                }],
            },
            CoreEvent::TrustedWasmPublisherKeysUpdated {
                keys: vec![TrustedWasmPublisherKey {
                    key_id_hex: "0123456789abcdef".to_owned(),
                    label: "Platform".to_owned(),
                    minisign_pubkey: "RWT1234567890".to_owned(),
                    added_at_epoch_ms: 1_750_000_000,
                }],
            },
            CoreEvent::BillingReconciliationReady(Box::new(report.clone())),
            CoreEvent::BillingImportsListed {
                imports: vec![report.summary],
            },
            CoreEvent::BillingReconciliationExported {
                output_path: "/var/tmp/out.csv".to_owned(),
                bytes_written: 512,
            },
            CoreEvent::IncidentCaseExported {
                output_path: "/var/tmp/out.clustivo-case".to_owned(),
                bytes_written: 4096,
                redaction_report: CaseRedactionReport {
                    stripped_secret_objects: 3,
                    redacted_text_matches: 7,
                    secrets_excluded: true,
                },
            },
            CoreEvent::IncidentCaseOpened(Box::new(OpenedCaseReplaySummary {
                replay_cluster_id: replay_cid.clone(),
                case_id: "inc-42".to_owned(),
                title: "API Outage".to_owned(),
                source_cluster_name: "prod-eu".to_owned(),
                redaction_report: CaseRedactionReport {
                    stripped_secret_objects: 3,
                    redacted_text_matches: 7,
                    secrets_excluded: true,
                },
                ..OpenedCaseReplaySummary::default()
            })),
            CoreEvent::IncidentCaseClosed {
                replay_cluster_id: replay_cid.clone(),
            },
            CoreEvent::IncidentCaseLogsLoaded {
                replay_cluster_id: replay_cid,
                excerpts: vec![CaseRedactedLogExcerpt {
                    namespace: "payments".to_owned(),
                    pod_name: "api-0".to_owned(),
                    container_name: "api".to_owned(),
                    previous: true,
                    lines: vec!["token=[REDACTED]".to_owned()],
                }],
            },
        ];

        assert_eq!(events.len(), 9);
        for ev in events {
            assert!(!format!("{ev:?}").is_empty());
            let json = serde_json::to_string(&ev).expect("ser p2 event");
            let back: CoreEvent = serde_json::from_str(&json).expect("de p2 event");
            assert_eq!(ev, back);
        }
    }

    #[test]
    fn p2_debug_redacts_case_passphrases_and_app_config_defaults_compat() {
        let export_secret = "ultra-secret-export-passphrase-1234";
        let open_secret = "ultra-secret-open-passphrase-5678";

        let export_req = ExportIncidentCaseRequest {
            cluster_id: ClusterId::from("prod-1"),
            title: "Outage".to_owned(),
            notes: String::new(),
            namespace: None,
            output_path: "/var/tmp/a.clustivo-case".to_owned(),
            passphrase: RedactedSecret::new(export_secret),
            include_rca: true,
            include_webhooks: true,
            include_helm_drift: true,
            include_logs: true,
        };
        let export_req_dbg = format!("{export_req:?}");
        assert!(!export_req_dbg.contains(export_secret));
        assert!(export_req_dbg.contains("[REDACTED]"));

        let export_cmd = CoreCommand::ExportIncidentCase(Box::new(export_req));
        let export_cmd_dbg = format!("{export_cmd:?}");
        assert!(!export_cmd_dbg.contains(export_secret));
        assert!(export_cmd_dbg.contains("[REDACTED]"));

        let open_cmd = CoreCommand::OpenIncidentCase {
            file_path: "/var/tmp/a.clustivo-case".to_owned(),
            passphrase: RedactedSecret::new(open_secret),
        };
        let open_cmd_dbg = format!("{open_cmd:?}");
        assert!(!open_cmd_dbg.contains(open_secret));
        assert!(open_cmd_dbg.contains("[REDACTED]"));

        // Minimal legacy AppConfig JSON without P2 fields must deserialize cleanly.
        let legacy: AppConfig = serde_json::from_str(r#"{"theme":"adaptive"}"#)
            .expect("legacy AppConfig deserialize with P2 defaults");
        assert!(legacy.wasm_catalog_sources.is_empty());
        assert!(legacy.trusted_wasm_publishers.is_empty());

        // WasmCatalogSource defaults enabled=true when omitted.
        let src: WasmCatalogSource = serde_json::from_str(
            r#"{"id":"s1","name":"Local","source":{"kind":"local_path","path":"/opt/wasm"}}"#,
        )
        .expect("minimal WasmCatalogSource deserialize");
        assert!(src.enabled);
        assert_eq!(
            src.source,
            WasmCatalogSourceKind::LocalPath {
                path: "/opt/wasm".to_owned()
            }
        );

        // ExportIncidentCaseRequest defaults all include_* flags to true when omitted.
        let req_min: ExportIncidentCaseRequest = serde_json::from_str(
            r#"{"cluster_id":"c1","title":"t","output_path":"/tmp/x.clustivo-case","passphrase":"password123"}"#,
        )
        .expect("minimal ExportIncidentCaseRequest deserialize");
        assert!(req_min.include_rca);
        assert!(req_min.include_webhooks);
        assert!(req_min.include_helm_drift);
        assert!(req_min.include_logs);

        // Minimal BillingCsvImportRequest defaults provider_hint to AutoDetect.
        let bill_min: BillingCsvImportRequest =
            serde_json::from_str(r#"{"file_path":"/tmp/bill.csv"}"#)
                .expect("minimal BillingCsvImportRequest deserialize");
        assert_eq!(bill_min.provider_hint, BillingProviderKind::AutoDetect);
        assert_eq!(bill_min.cluster_id, None);

        // IncidentCaseBundle minimal round-trip with constants.
        let bundle = IncidentCaseBundle {
            format_magic: CASE_BUNDLE_FORMAT_MAGIC.to_owned(),
            schema_version: CASE_BUNDLE_SCHEMA_VERSION,
            case_id: "case-1".to_owned(),
            title: "Incident".to_owned(),
            ..IncidentCaseBundle::default()
        };
        let bjson = serde_json::to_string(&bundle).expect("ser bundle");
        let bback: IncidentCaseBundle = serde_json::from_str(&bjson).expect("de bundle");
        assert_eq!(bundle, bback);
    }
}

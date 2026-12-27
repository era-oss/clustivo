//! UI-agnostic `CoreCommand` and `CoreEvent` bus contracts crossing `CoreBackend`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::autoscaling::{AutoScalingReport, DetectedEcosystemModules};
use crate::billing::{BillingCsvImportRequest, BillingImportSummary, BillingReconciliationReport};
use crate::case_bundle::{
    CaseRedactedLogExcerpt, CaseRedactionReport, ExportIncidentCaseRequest, OpenedCaseReplaySummary,
};
use crate::cnpg::CnpgDashboardReport;
use crate::compare::{EnvironmentCompareMatrix, MultiClusterCompareSpec};
use crate::config::{
    AppConfig, BreakGlassDuration, BreakGlassUnlockState, ClusterWorkspaceDef,
    ExternalPrometheusConfig, FavoriteResourceRef, KeymapBinding,
};
use crate::crossplane::{CrossplaneMutationAction, CrossplaneReport};
use crate::daemon::DaemonStatusInfo;
use crate::dra::DeviceResourcesReport;
use crate::ecosystem::{
    AiAgentInfo, AiEvent, AiSessionId, CloudProviderKind, DiscoveredCloudCluster, McpServerState,
    PluginExecutionResult, RoProxyAuditSummary, SshConfigHost, WasmExtensionSummary,
};
use crate::error::AppError;
use crate::error_logs::{
    AppErrorLogEntry, AppErrorLogFilter, DiagnosticBreadcrumb, DiagnosticBundleSummary,
    DiagnosticExportFormat,
};
use crate::eso::EsoDashboardReport;
use crate::expansion::{
    CapiInventoryReport, FalcoWebhookReceiverState, FederationReport, GitOpsPrRequest,
    GitOpsPrResult, HubbleFlowBatch, HubbleStreamFilter, LocalClusterActionKind,
    LocalClusterActionResult, LocalClusterActionSpec, LocalClusterProvider,
    LocalClusterProviderStatus, OptimizationPlan, PipelineHubReport, RuntimeSecurityAlert,
    RuntimeSecurityReport, SyncConflictResolution, TeamSyncConfig, TeamSyncSpaceSummary,
    TeamSyncStatusReport, TemplatePreviewReport, TemplatePreviewRequest,
    TrafficInterceptLaunchPreview, TrafficInterceptSpec, TrafficInterceptToolStatus,
    WasmExtensionInstallSpec, WasmHostDispatchRequest, WasmHostDispatchResult, WebServerConfig,
    WebServerState,
};
use crate::helm::{
    ArgoCdDashboardReport, ArgoRolloutAction, ArgoSyncOptions, FluxDashboardReport,
    GitOpsFleetMatrix, GitOpsProvenanceChain, GitOpsTool, HelmChartReadme, HelmChartSearchHit,
    HelmInstallSpec, HelmLiveDriftReport, HelmReleaseDetail, HelmReleaseSummary, HelmRepoEntry,
    HelmRevisionDiff, HelmTemplateDryRunResult, HelmUpgradeSpec,
};
use crate::identity::{ClusterId, ObjectKey, ResourceKindRef, ResourceUid};
use crate::impersonation::{ImpersonationSpec, SessionImpersonationState};
use crate::intelligence::{
    AttackPathReport, CloudIamReport, OpenApiSchemaDoc, OperatorMicroViewSummary,
    PodCertificateRequestInfo, PolicyEvaluationReport, PolicyReportSummary, SecurityReportSummary,
    TlsCertInfo, UpgradeReadinessReport, WebhookAuditReport, YamlTemplateEntry,
};
use crate::kueue::KueueDashboardReport;
use crate::logs::{LogChunk, LogStreamId, LogStreamSpec};
use crate::metrics::{
    CapacityRow, ControlPlaneHealth, KubeletNodeStats, MetricsSeries, OpenCostAllocation,
    PromQlQueryResult, PromQlQuerySpec, PrometheusAlert, PvcDiskUsageRow,
    RightsizingRecommendation, SavedPromQlSnippet,
};
use crate::obs_net::{
    ActiveDnsProbeSpec, DnsProbeReport, KubeconfigAuthHealthReport, KubeconfigPermissionFinding,
    OtlpReceiverConfig, TraceAnalyticsReport,
};
use crate::oci_layers::{ImageInspectSource, ImageLayerInspectionReport};
use crate::openeverest::OpenEverestDashboardReport;
use crate::ops::{
    AppProject, AuditHistoryItem, ConfigSnapshotDiff, ConfigSnapshotMeta, ContainerFileContent,
    ContainerFileEntry, DrainOptions, DrainReport, EphemeralContainerSpec, GlobalSearchHit,
    GlobalSearchQuery, HttpBenchmarkResult, HttpBenchmarkSpec, HttpDiagnosticBenchResult,
    JsonPathQueryResult, LocalDevClusterInfo, LocalDriftEntry, NodeTaintLabelPatch,
    PodContainerResizeSpec, PodResizePreview, PodResizeStatus, SecretPatchEntry, SweepAllFilter,
    SweepAllResult, YamlBlameReport,
};
use crate::portforward::{PortForwardId, PortForwardSpec, PortForwardStatus};
use crate::rca::{RcaDossier, RcaExportFormat, RcaPlaybookRequest};
use crate::resource::{
    ClusterCatalogEntry, ClusterConnectionState, RbacEffectiveSummary, ResourceRecord,
};
use crate::sanitizer::{
    CorrelatedIncident, OrphanDeleteResult, OrphanSweepReport, PodStartupWaterfall, PodTriageCard,
    SanitizerReport,
};
use crate::terminal::{TerminalSessionId, TerminalSize, TerminalTarget, VtGridSnapshot};
use crate::topology::{
    ChangeTimelineEntry, NodeTopology, RbacSubjectTree, ReachabilityMatrix, TopologyGraph,
    TopologyLayoutKind, TrafficEdgeMetric, XRayTreeNode,
};
use crate::update::{UpdateProgress, UpdateSettings, UpdateState, UpdateStatusSnapshot};
use crate::v020::{
    AiWorkloadsReport, AutoFixPatchProposal, ComplianceFramework, ComplianceScorecard,
    ContainerTailChunk, CustomGvkViewConfig, CustomThemeSpec, DesktopAlertPayload,
    ImageInventoryReport, ProgressiveDeliveryAction, SlicedExportResult, StrandedCapacityReport,
    VClusterLineageReport,
};
use crate::wasm_catalog::{
    TrustedWasmPublisherKey, WasmCatalogInstallRequest, WasmCatalogSnapshot,
};
use crate::what_if::{WhatIfImpactReport, WhatIfSimulationRequest};

/// Secret string wrapper that always redacts its value in `Debug` output and scrubs its buffer
/// on drop without adding runtime dependencies to `clustivo-types`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RedactedSecret(String);

impl RedactedSecret {
    /// Wraps a plaintext secret string so `Debug` output always prints `[REDACTED]`.
    #[must_use]
    pub fn new(secret: impl Into<String>) -> Self {
        Self(secret.into())
    }

    /// Borrows the contained secret string.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    /// Consumes the wrapper and returns the inner secret string.
    #[must_use]
    pub fn into_inner(mut self) -> String {
        std::mem::take(&mut self.0)
    }
}

impl std::fmt::Debug for RedactedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl From<String> for RedactedSecret {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for RedactedSecret {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl Drop for RedactedSecret {
    fn drop(&mut self) {
        let len = self.0.len();
        if len > 0 {
            self.0.replace_range(.., &"\0".repeat(len));
        }
        self.0.clear();
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

/// Command dispatched from thin frontends (`clustivo-gui`, tests) into `CoreBackend`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "cmd", content = "data", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum CoreCommand {
    // Catalog & Clusters
    ReloadKubeconfigs,
    ConnectCluster {
        cluster_id: ClusterId,
    },
    DisconnectCluster {
        cluster_id: ClusterId,
    },
    ReauthCluster {
        cluster_id: ClusterId,
    },
    ProbeControlPlane {
        cluster_id: ClusterId,
    },
    EvaluateRbac {
        cluster_id: ClusterId,
        namespace: Option<String>,
    },

    // Resources & Subscriptions
    WatchResourceKind {
        cluster_ids: Vec<ClusterId>,
        kind: ResourceKindRef,
        namespace: Option<String>,
        /// Optional explicit multi-namespace scope (when non-empty and `kind.namespaced`,
        /// backend opens namespaced watches ONLY for these namespaces instead of `Api::all`).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        namespaces: Vec<String>,
    },
    UnwatchResourceKind {
        cluster_id: ClusterId,
        kind: ResourceKindRef,
    },
    FetchResourceFull {
        key: ObjectKey,
        strip_managed_fields: bool,
    },
    DiffResources {
        left: Box<ObjectKey>,
        right: Box<ObjectKey>,
        strip_volatile: bool,
    },
    SweepAllResources {
        filter: SweepAllFilter,
    },
    RunJsonPathQuery {
        cluster_id: ClusterId,
        kind: ResourceKindRef,
        namespace: Option<String>,
        expression: String,
    },

    // Safe Mutations (checked against SafetyGuard & ReadOnly)
    DryRunApplyYaml {
        cluster_id: ClusterId,
        yaml: String,
    },
    ApplyYaml {
        cluster_id: ClusterId,
        yaml: String,
        force_conflicts: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirmation_name: Option<String>,
    },
    ScaleWorkload {
        key: ObjectKey,
        replicas: i32,
    },
    RolloutRestart {
        key: ObjectKey,
    },
    RolloutPause {
        key: ObjectKey,
    },
    RolloutResume {
        key: ObjectKey,
    },
    RolloutRollback {
        key: ObjectKey,
        to_revision: Option<u32>,
    },
    TriggerCronJob {
        key: ObjectKey,
    },
    SuspendJobOrCronJob {
        key: ObjectKey,
        suspend: bool,
    },
    EvictPod {
        key: ObjectKey,
        grace_period_seconds: Option<i64>,
    },
    ResizePvc {
        key: ObjectKey,
        new_size: String,
    },
    SetDefaultIngressClass {
        key: ObjectKey,
    },
    PatchSecretData {
        key: ObjectKey,
        entries: Vec<SecretPatchEntry>,
    },
    DeleteResource {
        key: ObjectKey,
        force: bool,
        confirmation_name: Option<String>,
    },
    ForceFinalize {
        key: ObjectKey,
        confirmation_name: Option<String>,
    },
    RevealSecret {
        key: ObjectKey,
    },

    // Node Operations
    CordonNode {
        cluster_id: ClusterId,
        node_name: String,
    },
    UncordonNode {
        cluster_id: ClusterId,
        node_name: String,
    },
    DrainNode {
        cluster_id: ClusterId,
        node_name: String,
        options: DrainOptions,
        confirmation_name: Option<String>,
    },
    PatchNodeTaintsLabels {
        cluster_id: ClusterId,
        node_name: String,
        patch: NodeTaintLabelPatch,
    },

    // Logs, Terminal, Debug, File Browser & Port-Forward
    StartLogStream(Box<LogStreamSpec>),
    StopLogStream {
        stream_id: LogStreamId,
    },
    OpenTerminal {
        session_id: TerminalSessionId,
        target: TerminalTarget,
        size: TerminalSize,
    },
    AttachPod {
        session_id: TerminalSessionId,
        cluster_id: ClusterId,
        namespace: String,
        pod: String,
        container: String,
        size: TerminalSize,
    },
    AttachEphemeralContainer {
        key: ObjectKey,
        spec: EphemeralContainerSpec,
    },
    ListContainerFiles {
        key: ObjectKey,
        container: String,
        path: String,
    },
    ReadContainerFile {
        key: ObjectKey,
        container: String,
        path: String,
        max_bytes: usize,
    },
    TerminalInput {
        session_id: TerminalSessionId,
        data: Vec<u8>,
    },
    TerminalResize {
        session_id: TerminalSessionId,
        size: TerminalSize,
    },
    CloseTerminal {
        session_id: TerminalSessionId,
    },
    StartPortForward(PortForwardSpec),
    StopPortForward {
        id: PortForwardId,
    },
    SavePortForwardPreset(PortForwardSpec),
    DeletePortForwardPreset {
        id: PortForwardId,
    },
    LoadSavedPortForwards,
    RunHttpBenchmark(HttpBenchmarkSpec),

    // Timeline, Node Topology, Audit, Snapshots & Application Projects
    BuildChangeTimeline {
        cluster_id: ClusterId,
        namespace: Option<String>,
        since_epoch_ms: Option<i64>,
    },
    BuildNodeTopology {
        cluster_id: ClusterId,
    },
    LoadAuditHistory {
        cluster_id: Option<ClusterId>,
        limit: usize,
    },
    SaveConfigSnapshot {
        cluster_id: ClusterId,
        label: String,
    },
    ListConfigSnapshots {
        cluster_id: ClusterId,
    },
    DiffConfigSnapshots {
        left_id: String,
        right_id: String,
    },
    SaveAppProject(AppProject),
    ListAppProjects,
    DeleteAppProject {
        project_id: String,
    },

    // Helm Native, Helm CLI & GitOps (Argo CD / Flux)
    ListHelmReleases {
        cluster_id: ClusterId,
        namespace: Option<String>,
    },
    InspectHelmRelease {
        cluster_id: ClusterId,
        namespace: String,
        name: String,
        revision: u32,
    },
    DiffHelmRevisions {
        cluster_id: ClusterId,
        namespace: String,
        name: String,
        from_rev: u32,
        to_rev: u32,
    },
    HelmListRepos,
    HelmAddRepo {
        name: String,
        url: String,
    },
    HelmUpdateRepos,
    HelmSearchCharts {
        query: String,
        repo: Option<String>,
    },
    HelmFetchChartReadme {
        chart_ref: String,
        version: Option<String>,
    },
    HelmInstall(HelmInstallSpec),
    HelmUpgrade(HelmUpgradeSpec),
    HelmRollback {
        cluster_id: ClusterId,
        namespace: String,
        release_name: String,
        revision: u32,
    },
    HelmUninstall {
        cluster_id: ClusterId,
        namespace: String,
        release_name: String,
        keep_history: bool,
        confirmation_name: Option<String>,
    },
    HelmTemplateDryRun {
        release_name: String,
        namespace: String,
        chart_ref: String,
        values_yaml: String,
    },
    GitOpsSync {
        key: ObjectKey,
        options: ArgoSyncOptions,
    },
    GitOpsReconcile {
        key: ObjectKey,
        tool: GitOpsTool,
    },
    GitOpsSuspend {
        key: ObjectKey,
        tool: GitOpsTool,
        suspend: bool,
    },
    BuildGitOpsFleetMatrix {
        cluster_ids: Vec<ClusterId>,
    },

    // Analysis, Topology, Observability & FinOps
    RunSanitizer {
        cluster_id: ClusterId,
    },
    BuildTopology {
        cluster_id: ClusterId,
        namespace: Option<String>,
        layout: TopologyLayoutKind,
        hidden_kinds: Vec<String>,
        ego_center: Option<ObjectKey>,
        ego_hops: u8,
    },
    BuildXRayTree {
        cluster_id: ClusterId,
        namespace: Option<String>,
        root: Option<ObjectKey>,
    },
    ComputeCapacityMatrix {
        cluster_ids: Vec<ClusterId>,
    },
    ComputeReachability {
        cluster_id: ClusterId,
        namespace: String,
    },
    BuildRbacSubjectTree {
        cluster_id: ClusterId,
    },
    PollMetrics {
        cluster_id: ClusterId,
        namespace: Option<String>,
    },
    RunPromQlQuery(PromQlQuerySpec),
    LoadPromQlSnippets,
    SavePromQlSnippets {
        snippets: Vec<SavedPromQlSnippet>,
    },
    ListPrometheusAlerts {
        cluster_id: ClusterId,
    },
    FetchKubeletNodeStats {
        cluster_id: ClusterId,
        node_name: String,
    },
    ConfigureExternalPrometheus {
        cluster_id: ClusterId,
        config: Box<ExternalPrometheusConfig>,
        /// Optional bearer token / basic password saved strictly into OS Keychain (never TOML).
        secret_token: Option<RedactedSecret>,
    },
    RunUpgradeReadinessScan {
        cluster_id: ClusterId,
        target_version: String,
    },
    InspectTlsCerts {
        cluster_id: ClusterId,
        namespace: Option<String>,
    },
    AnalyzeCloudIam {
        cluster_id: ClusterId,
    },
    ExportServiceAccountKubeconfig {
        cluster_id: ClusterId,
        namespace: String,
        service_account: String,
        expiration_seconds: u64,
    },
    RunTrivyScan {
        cluster_id: ClusterId,
        target_image: Option<String>,
        manifest_yaml: Option<String>,
        include_sbom: bool,
        #[serde(default)]
        skip_cve: bool,
    },
    ListSecurityReports {
        cluster_id: ClusterId,
        namespace: Option<String>,
    },
    RunCustomPolicyPack {
        cluster_id: ClusterId,
        pack_id: String,
    },
    ExportSarif {
        cluster_id: ClusterId,
        pack_id: Option<String>,
    },
    FetchOpenApiSchema {
        cluster_id: ClusterId,
        api_version: String,
        kind: String,
    },
    ListYamlTemplates {
        cluster_id: Option<ClusterId>,
    },
    ComputeRightsizing {
        cluster_id: ClusterId,
        namespace: Option<String>,
    },
    FetchOpenCostAllocation {
        cluster_id: ClusterId,
        window: String,
    },

    // Cloud Wizards, Network Profiles, Plugins, Presets, Local Dev, AI & MCP
    DiscoverCloudClusters {
        provider: CloudProviderKind,
        region: Option<String>,
    },
    ImportCloudCluster {
        cluster: DiscoveredCloudCluster,
    },
    ListSshConfigHosts,
    ListLocalDevClusters,
    RunPluginAction {
        plugin_id: String,
        cluster_id: Option<ClusterId>,
        target: Option<ObjectKey>,
        container: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirmation_name: Option<String>,
    },
    ExportWorkspacePreset {
        name: String,
    },
    ImportWorkspacePreset {
        toml_content: String,
    },
    ListAiAgents,
    SendAiPrompt {
        session_id: AiSessionId,
        agent_id: String,
        cluster_id: Option<ClusterId>,
        context_key: Option<ObjectKey>,
        prompt: String,
    },
    ApproveAiAction {
        proposal_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirmation_name: Option<String>,
    },
    DenyAiAction {
        proposal_id: String,
    },
    StartMcpServer,
    StopMcpServer,
    McpServerStatus,
    /// Returns the live in-memory ephemeral Bearer auth token for `"mcp"`, `"web"`, or `"falco"`
    /// strictly on explicit user request (never persisted to `config.toml`, never logged).
    GetEphemeralAuthToken {
        service: String,
    },

    // Auto-Updater (F-17)
    CheckForUpdates {
        force: bool,
    },
    DownloadAndStageUpdate,
    ApplyStagedUpdate,
    CancelUpdate,
    SkipUpdateVersion {
        version: String,
    },
    SetUpdateSettings {
        settings: UpdateSettings,
    },

    // Round 2 Closure: WASM Extensions, Keymaps, Traffic Overlay, Local Drift,
    // Admission Webhooks, Ecosystem Operators & Persisted UI Workspace State
    ListWasmExtensions,
    SaveKeymaps {
        bindings: Vec<KeymapBinding>,
    },
    LoadKeymaps,
    LoadAliases,
    SaveAliases {
        aliases: BTreeMap<String, String>,
        cluster_aliases: BTreeMap<String, BTreeMap<String, String>>,
    },
    FetchTrafficOverlay {
        cluster_id: ClusterId,
        namespace: Option<String>,
    },
    DiffLocalManifests {
        cluster_id: ClusterId,
        local_path: String,
        namespace: Option<String>,
    },
    InspectWebhooks {
        cluster_id: ClusterId,
    },
    InspectOperators {
        cluster_id: ClusterId,
    },
    SaveUiWorkspaceState {
        cluster_id: ClusterId,
        state_json: String,
    },
    LoadUiWorkspaceState {
        cluster_id: ClusterId,
    },

    // Application Error Logs & Diagnostics
    ListAppErrorLogs {
        filter: AppErrorLogFilter,
    },
    RecordAppErrorLog {
        entry: Box<AppErrorLogEntry>,
    },
    ClearAppErrorLogs {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cleared_before_epoch_ms: Option<i64>,
    },
    ExportDiagnosticReport {
        filter: AppErrorLogFilter,
        format: DiagnosticExportFormat,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        active_view: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        breadcrumbs: Vec<DiagnosticBreadcrumb>,
    },
    OpenAppLogFile,

    // User-Space Daemon Control (F-19; non-cluster-mutating)
    GetDaemonStatus,
    StopDaemon,
    RestartDaemon,

    // F-20 Global P0 Features (F-20.1 through F-20.8)
    ComputeYamlBlame {
        key: ObjectKey,
    },
    ScanOrphanedResources {
        cluster_id: ClusterId,
        namespace: Option<String>,
        #[serde(default)]
        include_kinds: Vec<String>,
    },
    DeleteOrphanedResources {
        cluster_id: ClusterId,
        keys: Vec<ObjectKey>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirmation_name: Option<String>,
    },
    InspectPolicyReports {
        cluster_id: ClusterId,
        namespace: Option<String>,
    },
    AnalyzeAttackPaths {
        cluster_id: ClusterId,
        namespace: Option<String>,
    },
    PreviewResizePodInPlace {
        key: ObjectKey,
        container_resizes: Vec<PodContainerResizeSpec>,
    },
    ResizePodInPlace {
        key: ObjectKey,
        container_resizes: Vec<PodContainerResizeSpec>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirmation_name: Option<String>,
    },
    UpdatePvcVolumeAttributesClass {
        key: ObjectKey,
        class_name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirmation_name: Option<String>,
    },
    ComputePodStartupWaterfall {
        key: ObjectKey,
    },
    BuildIncidents {
        cluster_id: ClusterId,
        namespace: Option<String>,
    },
    ComputePvcDiskUsage {
        cluster_id: ClusterId,
        namespace: Option<String>,
    },
    SaveClusterWorkspace(ClusterWorkspaceDef),
    DeleteClusterWorkspace {
        workspace_id: String,
    },
    GlobalSearchAcrossClusters(GlobalSearchQuery),
    UnlockClusterTemporarily {
        cluster_id: ClusterId,
        confirmation_name: String,
        #[serde(default)]
        duration: BreakGlassDuration,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    RelockCluster {
        cluster_id: ClusterId,
    },

    // F-23 Pillar 3.21 Opt-In Expansion (F-23.1 through F-23.10)
    ConfigureTeamSync {
        config: Box<TeamSyncConfig>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        passphrase: Option<RedactedSecret>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        backend_secret: Option<RedactedSecret>,
    },
    ListTeamSyncSpaces,
    PreviewTeamSyncDiff {
        space_id: String,
    },
    PullTeamSyncSpace {
        space_id: String,
        #[serde(default)]
        allow_import_plugins: bool,
    },
    PushTeamSyncSpace {
        space_id: String,
        #[serde(default)]
        force: bool,
    },
    ResolveTeamSyncConflict {
        space_id: String,
        resolution: SyncConflictResolution,
    },
    StartWebServer(Box<WebServerConfig>),
    StopWebServer,
    GetWebServerStatus,
    FetchHubbleL7Flows(HubbleStreamFilter),
    StartHubbleFlowStream(HubbleStreamFilter),
    StopHubbleFlowStream {
        cluster_id: ClusterId,
    },
    BuildOptimizationPlan {
        cluster_id: ClusterId,
        namespace: Option<String>,
    },
    CreateGitOpsPr(Box<GitOpsPrRequest>),
    ProbeLocalClusterProviders,
    RunLocalClusterAction(LocalClusterActionSpec),
    InspectClusterApi {
        cluster_id: ClusterId,
        namespace: Option<String>,
    },
    ProbeTrafficInterceptTools,
    PreviewTrafficIntercept(Box<TrafficInterceptSpec>),
    LaunchTrafficIntercept {
        session_id: TerminalSessionId,
        spec: Box<TrafficInterceptSpec>,
        size: TerminalSize,
    },
    InspectPipelines {
        cluster_id: ClusterId,
        namespace: Option<String>,
    },
    InspectRuntimeSecurity {
        cluster_id: ClusterId,
        namespace: Option<String>,
    },
    StartRuntimeSecurityStream {
        cluster_id: ClusterId,
        namespace: Option<String>,
    },
    StopRuntimeSecurityStream {
        cluster_id: ClusterId,
    },
    StartFalcoWebhookReceiver {
        port: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth_token: Option<RedactedSecret>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cluster_id: Option<ClusterId>,
    },
    StopFalcoWebhookReceiver,
    InspectFederation {
        cluster_id: ClusterId,
        namespace: Option<String>,
    },
    RenderTemplatePreview(TemplatePreviewRequest),
    InstallWasmExtension(WasmExtensionInstallSpec),
    SetWasmExtensionEnabled {
        extension_id: String,
        enabled: bool,
    },
    RemoveWasmExtension {
        extension_id: String,
    },
    DispatchWasmExtensionReadOnly(WasmHostDispatchRequest),

    // Lens 2026 Sprints 2-3: Auto Scaling, Device Resources, Argo CD, Flux CD & External Secrets
    InspectAutoScaling {
        cluster_id: ClusterId,
        namespace: Option<String>,
    },
    PauseKedaScaledObject {
        key: ObjectKey,
        paused: bool,
    },
    InspectDeviceResources {
        cluster_id: ClusterId,
        namespace: Option<String>,
    },
    InspectArgoCd {
        cluster_id: ClusterId,
        namespace: Option<String>,
    },
    ArgoRolloutMutate {
        key: ObjectKey,
        action: ArgoRolloutAction,
    },
    ArgoCdHardRefresh {
        key: ObjectKey,
    },
    ArgoCdTerminateOperation {
        key: ObjectKey,
    },
    InspectFluxCd {
        cluster_id: ClusterId,
        namespace: Option<String>,
    },
    FluxForceSync {
        key: ObjectKey,
    },
    FluxPullSource {
        key: ObjectKey,
    },
    LoadFavorites,
    ToggleFavorite(Box<FavoriteResourceRef>),
    InspectExternalSecrets {
        cluster_id: ClusterId,
        namespace: Option<String>,
    },
    ExternalSecretForceRefresh {
        key: ObjectKey,
    },
    InspectCnpg {
        cluster_id: ClusterId,
        namespace: Option<String>,
    },
    InspectOpenEverest {
        cluster_id: ClusterId,
        namespace: Option<String>,
    },

    // v0.2.0 Expansion (F-21.1–F-21.8, F-22.1–F-22.4)
    BuildImageInventory {
        cluster_id: ClusterId,
        namespace: Option<String>,
    },
    CheckOutdatedImagesAndCharts {
        cluster_id: ClusterId,
        namespace: Option<String>,
    },
    RunComplianceScorecard {
        cluster_id: ClusterId,
        framework: ComplianceFramework,
        namespace: Option<String>,
    },
    AnalyzeStrandedCapacity {
        cluster_id: ClusterId,
        namespace: Option<String>,
    },
    VeleroTriggerBackup {
        cluster_id: ClusterId,
        namespace: String,
        backup_name: String,
        included_namespaces: Vec<String>,
    },
    FlaggerCanaryAction {
        key: ObjectKey,
        action: ProgressiveDeliveryAction,
    },
    LoadCustomViews,
    SaveCustomViews {
        views: Vec<CustomGvkViewConfig>,
    },
    TailContainerFile {
        key: ObjectKey,
        container: String,
        path: String,
    },
    DownloadContainerTarArchive {
        key: ObjectKey,
        container: String,
        paths: Vec<String>,
        output_path: String,
    },
    UploadContainerFile {
        key: ObjectKey,
        container: String,
        remote_path: String,
        content_base64: String,
    },
    ExportSlicedGitOpsDirectory {
        cluster_id: ClusterId,
        namespace: Option<String>,
        output_dir: String,
    },
    ListCustomThemes,
    SaveCustomTheme(Box<CustomThemeSpec>),
    InspectAiWorkloads {
        cluster_id: ClusterId,
        namespace: Option<String>,
    },
    GenerateAutoFixPatch {
        target: ObjectKey,
        rule_id: String,
    },
    InspectVClusterLineage {
        host_cluster_id: ClusterId,
    },
    TestDesktopNotification {
        title: String,
        body: String,
    },

    // v0.3.0 Crossplane DAG & Pre-Flight What-If Simulator
    InspectCrossplane {
        cluster_id: ClusterId,
        namespace: Option<String>,
    },
    CrossplaneMutateAnnotation {
        key: ObjectKey,
        action: CrossplaneMutationAction,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirmation_name: Option<String>,
    },
    RunWhatIfSimulation(Box<WhatIfSimulationRequest>),

    // v0.3.0 Observability & Networking (:traces, :dns-probe, :auth-health)
    StartOtlpReceiver {
        config: OtlpReceiverConfig,
    },
    StopOtlpReceiver,
    ClearOtlpTraces,
    GetOtlpTracesReport,
    ExportOtlpTracesJson {
        output_path: String,
    },
    RunDnsProbeStatic {
        cluster_id: ClusterId,
        namespace: Option<String>,
    },
    /// Mutating active in-cluster ephemeral debug pod probe (SafetyGuard-gated!).
    RunDnsProbeActive(ActiveDnsProbeSpec),
    InspectAuthHealth {
        kubeconfig_paths: Vec<String>,
    },

    // P0 Features (P0-1..P0-5)
    SetSessionImpersonation {
        cluster_id: ClusterId,
        spec: ImpersonationSpec,
    },
    ClearSessionImpersonation {
        cluster_id: ClusterId,
    },
    InspectImageLayers {
        source: ImageInspectSource,
    },
    CompareEnvironments(MultiClusterCompareSpec),
    ExportCompareMatrix {
        matrix: Box<EnvironmentCompareMatrix>,
        format: RcaExportFormat,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output_path: Option<String>,
    },
    RunRcaPlaybook(RcaPlaybookRequest),
    ExportRcaDossier {
        dossier: Box<RcaDossier>,
        format: RcaExportFormat,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output_path: Option<String>,
    },
    InspectPodCertificateRequests {
        cluster_id: ClusterId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        namespace: Option<String>,
    },
    InspectKueueAndJobSet {
        cluster_id: ClusterId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        namespace: Option<String>,
    },

    // Existing-Feature Upgrades + P1 + Local Kubeconfig Permission Check
    CheckHelmLiveDrift {
        cluster_id: ClusterId,
        namespace: String,
        release_name: String,
        revision: u32,
    },
    GetAiRoProxyAudit,
    RunHttpDiagnosticBench(HttpBenchmarkSpec),
    CheckKubeconfigPermissions,

    // P2-1: Signed WASM Extension Catalog
    RefreshWasmCatalog {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_id: Option<String>,
    },
    InstallWasmFromCatalog(WasmCatalogInstallRequest),
    AddTrustedWasmPublisherKey {
        label: String,
        minisign_pubkey: String,
    },
    RemoveTrustedWasmPublisherKey {
        key_id_hex: String,
    },
    ListTrustedWasmPublisherKeys,

    // P2-2: Local Cloud Billing CSV Importer
    ImportCloudBillingCsv(BillingCsvImportRequest),
    ListBillingImports,
    ReconcileBillingImport {
        import_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cluster_id: Option<ClusterId>,
    },
    DeleteBillingImport {
        import_id: String,
    },
    ExportBillingReconciliationCsv {
        report: Box<BillingReconciliationReport>,
        output_path: String,
    },

    // P2-3: Encrypted Offline `.clustivo-case` Replay
    ExportIncidentCase(Box<ExportIncidentCaseRequest>),
    OpenIncidentCase {
        file_path: String,
        passphrase: RedactedSecret,
    },
    CloseIncidentCase {
        replay_cluster_id: ClusterId,
    },

    // Config & Keychain Persistence
    StoreNetworkProfileSecret {
        secret_ref: String,
        secret: RedactedSecret,
    },
    SaveConfig(Box<AppConfig>),
}

impl CoreCommand {
    /// Returns `true` for commands that mutate live cluster state (subject to `SafetyGuard`).
    #[must_use]
    pub const fn is_cluster_mutation(&self) -> bool {
        match self {
            Self::ApplyYaml { .. }
            | Self::ScaleWorkload { .. }
            | Self::RolloutRestart { .. }
            | Self::RolloutPause { .. }
            | Self::RolloutResume { .. }
            | Self::RolloutRollback { .. }
            | Self::TriggerCronJob { .. }
            | Self::SuspendJobOrCronJob { .. }
            | Self::EvictPod { .. }
            | Self::ResizePvc { .. }
            | Self::SetDefaultIngressClass { .. }
            | Self::PatchSecretData { .. }
            | Self::DeleteResource { .. }
            | Self::ForceFinalize { .. }
            | Self::CordonNode { .. }
            | Self::UncordonNode { .. }
            | Self::PatchNodeTaintsLabels { .. }
            | Self::AttachEphemeralContainer { .. }
            | Self::AttachPod { .. }
            | Self::ExportServiceAccountKubeconfig { .. }
            | Self::RunPluginAction { .. }
            | Self::HelmRollback { .. }
            | Self::HelmUninstall { .. }
            | Self::GitOpsReconcile { .. }
            | Self::GitOpsSuspend { .. }
            | Self::PauseKedaScaledObject { .. }
            | Self::ArgoRolloutMutate { .. }
            | Self::ArgoCdHardRefresh { .. }
            | Self::ArgoCdTerminateOperation { .. }
            | Self::FluxForceSync { .. }
            | Self::FluxPullSource { .. }
            | Self::ExternalSecretForceRefresh { .. }
            | Self::CrossplaneMutateAnnotation { .. }
            | Self::VeleroTriggerBackup { .. }
            | Self::FlaggerCanaryAction { .. }
            | Self::ListContainerFiles { .. }
            | Self::ReadContainerFile { .. }
            | Self::TailContainerFile { .. }
            | Self::DownloadContainerTarArchive { .. }
            | Self::UploadContainerFile { .. }
            | Self::DeleteOrphanedResources { .. }
            | Self::ResizePodInPlace { .. }
            | Self::UpdatePvcVolumeAttributesClass { .. }
            | Self::LaunchTrafficIntercept { .. }
            | Self::RunDnsProbeActive(_) => true,
            Self::OpenTerminal { target, .. } => match target {
                TerminalTarget::NodeDebugShell { .. }
                | TerminalTarget::PodExec { .. }
                | TerminalTarget::PodAttach { .. } => true,
                TerminalTarget::LocalContextShell { .. } | TerminalTarget::AiAgentShell { .. } => {
                    false
                }
            },
            Self::DrainNode { options, .. } => !options.dry_run,
            Self::HelmInstall(spec) => !spec.dry_run,
            Self::HelmUpgrade(spec) => !spec.dry_run,
            Self::GitOpsSync { options, .. } => !options.dry_run,
            Self::RunLocalClusterAction(spec) => {
                matches!(
                    spec.provider,
                    LocalClusterProvider::VCluster | LocalClusterProvider::DevPod
                ) && !matches!(spec.action, LocalClusterActionKind::ImportKubeconfig)
            }
            Self::ReloadKubeconfigs
            | Self::ConnectCluster { .. }
            | Self::DisconnectCluster { .. }
            | Self::ReauthCluster { .. }
            | Self::ProbeControlPlane { .. }
            | Self::EvaluateRbac { .. }
            | Self::WatchResourceKind { .. }
            | Self::UnwatchResourceKind { .. }
            | Self::FetchResourceFull { .. }
            | Self::DiffResources { .. }
            | Self::SweepAllResources { .. }
            | Self::RunJsonPathQuery { .. }
            | Self::DryRunApplyYaml { .. }
            | Self::RevealSecret { .. }
            | Self::StartLogStream(_)
            | Self::StopLogStream { .. }
            | Self::TerminalInput { .. }
            | Self::TerminalResize { .. }
            | Self::CloseTerminal { .. }
            | Self::StartPortForward(_)
            | Self::StopPortForward { .. }
            | Self::SavePortForwardPreset(_)
            | Self::DeletePortForwardPreset { .. }
            | Self::LoadSavedPortForwards
            | Self::LoadFavorites
            | Self::ToggleFavorite(_)
            | Self::RunHttpBenchmark(_)
            | Self::RunHttpDiagnosticBench(_)
            | Self::GetAiRoProxyAudit
            | Self::CheckKubeconfigPermissions
            | Self::BuildChangeTimeline { .. }
            | Self::BuildNodeTopology { .. }
            | Self::LoadAuditHistory { .. }
            | Self::SaveConfigSnapshot { .. }
            | Self::ListConfigSnapshots { .. }
            | Self::DiffConfigSnapshots { .. }
            | Self::SaveAppProject(_)
            | Self::ListAppProjects
            | Self::DeleteAppProject { .. }
            | Self::ListHelmReleases { .. }
            | Self::InspectHelmRelease { .. }
            | Self::DiffHelmRevisions { .. }
            | Self::HelmListRepos
            | Self::HelmAddRepo { .. }
            | Self::HelmUpdateRepos
            | Self::HelmSearchCharts { .. }
            | Self::HelmFetchChartReadme { .. }
            | Self::HelmTemplateDryRun { .. }
            | Self::BuildGitOpsFleetMatrix { .. }
            | Self::RunSanitizer { .. }
            | Self::BuildTopology { .. }
            | Self::BuildXRayTree { .. }
            | Self::ComputeCapacityMatrix { .. }
            | Self::ComputeReachability { .. }
            | Self::BuildRbacSubjectTree { .. }
            | Self::PollMetrics { .. }
            | Self::RunPromQlQuery(_)
            | Self::LoadPromQlSnippets
            | Self::SavePromQlSnippets { .. }
            | Self::ListPrometheusAlerts { .. }
            | Self::FetchKubeletNodeStats { .. }
            | Self::ConfigureExternalPrometheus { .. }
            | Self::RunUpgradeReadinessScan { .. }
            | Self::InspectTlsCerts { .. }
            | Self::AnalyzeCloudIam { .. }
            | Self::RunTrivyScan { .. }
            | Self::ListSecurityReports { .. }
            | Self::RunCustomPolicyPack { .. }
            | Self::ExportSarif { .. }
            | Self::FetchOpenApiSchema { .. }
            | Self::ListYamlTemplates { .. }
            | Self::ComputeRightsizing { .. }
            | Self::FetchOpenCostAllocation { .. }
            | Self::DiscoverCloudClusters { .. }
            | Self::ImportCloudCluster { .. }
            | Self::ListSshConfigHosts
            | Self::ListLocalDevClusters
            | Self::ExportWorkspacePreset { .. }
            | Self::ImportWorkspacePreset { .. }
            | Self::ListAiAgents
            | Self::SendAiPrompt { .. }
            | Self::ApproveAiAction { .. }
            | Self::DenyAiAction { .. }
            | Self::StartMcpServer
            | Self::StopMcpServer
            | Self::McpServerStatus
            | Self::GetEphemeralAuthToken { .. }
            | Self::CheckForUpdates { .. }
            | Self::DownloadAndStageUpdate
            | Self::ApplyStagedUpdate
            | Self::CancelUpdate
            | Self::SkipUpdateVersion { .. }
            | Self::SetUpdateSettings { .. }
            | Self::ListWasmExtensions
            | Self::SaveKeymaps { .. }
            | Self::LoadKeymaps
            | Self::LoadAliases
            | Self::SaveAliases { .. }
            | Self::FetchTrafficOverlay { .. }
            | Self::DiffLocalManifests { .. }
            | Self::InspectWebhooks { .. }
            | Self::InspectOperators { .. }
            | Self::SaveUiWorkspaceState { .. }
            | Self::LoadUiWorkspaceState { .. }
            | Self::ListAppErrorLogs { .. }
            | Self::RecordAppErrorLog { .. }
            | Self::ClearAppErrorLogs { .. }
            | Self::ExportDiagnosticReport { .. }
            | Self::OpenAppLogFile
            | Self::GetDaemonStatus
            | Self::StopDaemon
            | Self::RestartDaemon
            | Self::ComputeYamlBlame { .. }
            | Self::ScanOrphanedResources { .. }
            | Self::InspectPolicyReports { .. }
            | Self::AnalyzeAttackPaths { .. }
            | Self::PreviewResizePodInPlace { .. }
            | Self::ComputePodStartupWaterfall { .. }
            | Self::BuildIncidents { .. }
            | Self::ComputePvcDiskUsage { .. }
            | Self::SaveClusterWorkspace(_)
            | Self::DeleteClusterWorkspace { .. }
            | Self::GlobalSearchAcrossClusters(_)
            | Self::UnlockClusterTemporarily { .. }
            | Self::RelockCluster { .. }
            | Self::ConfigureTeamSync { .. }
            | Self::ListTeamSyncSpaces
            | Self::PreviewTeamSyncDiff { .. }
            | Self::PullTeamSyncSpace { .. }
            | Self::PushTeamSyncSpace { .. }
            | Self::ResolveTeamSyncConflict { .. }
            | Self::StartWebServer(_)
            | Self::StopWebServer
            | Self::GetWebServerStatus
            | Self::FetchHubbleL7Flows(_)
            | Self::StartHubbleFlowStream(_)
            | Self::StopHubbleFlowStream { .. }
            | Self::BuildOptimizationPlan { .. }
            | Self::CreateGitOpsPr(_)
            | Self::ProbeLocalClusterProviders
            | Self::InspectClusterApi { .. }
            | Self::ProbeTrafficInterceptTools
            | Self::PreviewTrafficIntercept(_)
            | Self::InspectPipelines { .. }
            | Self::InspectRuntimeSecurity { .. }
            | Self::StartRuntimeSecurityStream { .. }
            | Self::StopRuntimeSecurityStream { .. }
            | Self::StartFalcoWebhookReceiver { .. }
            | Self::StopFalcoWebhookReceiver
            | Self::InspectFederation { .. }
            | Self::InspectAutoScaling { .. }
            | Self::InspectDeviceResources { .. }
            | Self::InspectArgoCd { .. }
            | Self::InspectFluxCd { .. }
            | Self::InspectExternalSecrets { .. }
            | Self::InspectCnpg { .. }
            | Self::InspectOpenEverest { .. }
            | Self::InspectCrossplane { .. }
            | Self::RunWhatIfSimulation(_)
            | Self::BuildImageInventory { .. }
            | Self::CheckOutdatedImagesAndCharts { .. }
            | Self::RunComplianceScorecard { .. }
            | Self::AnalyzeStrandedCapacity { .. }
            | Self::LoadCustomViews
            | Self::SaveCustomViews { .. }
            | Self::ExportSlicedGitOpsDirectory { .. }
            | Self::ListCustomThemes
            | Self::SaveCustomTheme(_)
            | Self::InspectAiWorkloads { .. }
            | Self::GenerateAutoFixPatch { .. }
            | Self::InspectVClusterLineage { .. }
            | Self::TestDesktopNotification { .. }
            | Self::StartOtlpReceiver { .. }
            | Self::StopOtlpReceiver
            | Self::ClearOtlpTraces
            | Self::GetOtlpTracesReport
            | Self::ExportOtlpTracesJson { .. }
            | Self::RunDnsProbeStatic { .. }
            | Self::InspectAuthHealth { .. }
            | Self::RenderTemplatePreview(_)
            | Self::InstallWasmExtension(_)
            | Self::SetWasmExtensionEnabled { .. }
            | Self::RemoveWasmExtension { .. }
            | Self::DispatchWasmExtensionReadOnly(_)
            | Self::SetSessionImpersonation { .. }
            | Self::ClearSessionImpersonation { .. }
            | Self::InspectImageLayers { .. }
            | Self::CompareEnvironments(_)
            | Self::ExportCompareMatrix { .. }
            | Self::RunRcaPlaybook(_)
            | Self::ExportRcaDossier { .. }
            | Self::InspectPodCertificateRequests { .. }
            | Self::InspectKueueAndJobSet { .. }
            | Self::CheckHelmLiveDrift { .. }
            | Self::RefreshWasmCatalog { .. }
            | Self::InstallWasmFromCatalog(_)
            | Self::AddTrustedWasmPublisherKey { .. }
            | Self::RemoveTrustedWasmPublisherKey { .. }
            | Self::ListTrustedWasmPublisherKeys
            | Self::ImportCloudBillingCsv(_)
            | Self::ListBillingImports
            | Self::ReconcileBillingImport { .. }
            | Self::DeleteBillingImport { .. }
            | Self::ExportBillingReconciliationCsv { .. }
            | Self::ExportIncidentCase(_)
            | Self::OpenIncidentCase { .. }
            | Self::CloseIncidentCase { .. }
            | Self::StoreNetworkProfileSecret { .. }
            | Self::SaveConfig(_) => false,
        }
    }

    /// Returns the target `ClusterId` if this command targets a single cluster.
    #[must_use]
    pub fn target_cluster_id(&self) -> Option<&ClusterId> {
        match self {
            Self::ConnectCluster { cluster_id }
            | Self::DisconnectCluster { cluster_id }
            | Self::ReauthCluster { cluster_id }
            | Self::ProbeControlPlane { cluster_id }
            | Self::EvaluateRbac { cluster_id, .. }
            | Self::UnwatchResourceKind { cluster_id, .. }
            | Self::RunJsonPathQuery { cluster_id, .. }
            | Self::DryRunApplyYaml { cluster_id, .. }
            | Self::ApplyYaml { cluster_id, .. }
            | Self::CordonNode { cluster_id, .. }
            | Self::UncordonNode { cluster_id, .. }
            | Self::DrainNode { cluster_id, .. }
            | Self::PatchNodeTaintsLabels { cluster_id, .. }
            | Self::AttachPod { cluster_id, .. }
            | Self::BuildChangeTimeline { cluster_id, .. }
            | Self::BuildNodeTopology { cluster_id }
            | Self::SaveConfigSnapshot { cluster_id, .. }
            | Self::ListConfigSnapshots { cluster_id }
            | Self::ListHelmReleases { cluster_id, .. }
            | Self::InspectHelmRelease { cluster_id, .. }
            | Self::DiffHelmRevisions { cluster_id, .. }
            | Self::HelmRollback { cluster_id, .. }
            | Self::HelmUninstall { cluster_id, .. }
            | Self::RunSanitizer { cluster_id }
            | Self::BuildTopology { cluster_id, .. }
            | Self::BuildXRayTree { cluster_id, .. }
            | Self::ComputeReachability { cluster_id, .. }
            | Self::BuildRbacSubjectTree { cluster_id }
            | Self::PollMetrics { cluster_id, .. }
            | Self::ListPrometheusAlerts { cluster_id }
            | Self::FetchKubeletNodeStats { cluster_id, .. }
            | Self::ConfigureExternalPrometheus { cluster_id, .. }
            | Self::RunUpgradeReadinessScan { cluster_id, .. }
            | Self::InspectTlsCerts { cluster_id, .. }
            | Self::AnalyzeCloudIam { cluster_id }
            | Self::ExportServiceAccountKubeconfig { cluster_id, .. }
            | Self::RunTrivyScan { cluster_id, .. }
            | Self::ListSecurityReports { cluster_id, .. }
            | Self::RunCustomPolicyPack { cluster_id, .. }
            | Self::ExportSarif { cluster_id, .. }
            | Self::FetchOpenApiSchema { cluster_id, .. }
            | Self::ComputeRightsizing { cluster_id, .. }
            | Self::FetchOpenCostAllocation { cluster_id, .. }
            | Self::FetchTrafficOverlay { cluster_id, .. }
            | Self::DiffLocalManifests { cluster_id, .. }
            | Self::InspectWebhooks { cluster_id }
            | Self::InspectOperators { cluster_id }
            | Self::SaveUiWorkspaceState { cluster_id, .. }
            | Self::LoadUiWorkspaceState { cluster_id }
            | Self::ScanOrphanedResources { cluster_id, .. }
            | Self::DeleteOrphanedResources { cluster_id, .. }
            | Self::InspectPolicyReports { cluster_id, .. }
            | Self::AnalyzeAttackPaths { cluster_id, .. }
            | Self::BuildIncidents { cluster_id, .. }
            | Self::ComputePvcDiskUsage { cluster_id, .. }
            | Self::UnlockClusterTemporarily { cluster_id, .. }
            | Self::RelockCluster { cluster_id }
            | Self::StopHubbleFlowStream { cluster_id }
            | Self::BuildOptimizationPlan { cluster_id, .. }
            | Self::InspectClusterApi { cluster_id, .. }
            | Self::InspectPipelines { cluster_id, .. }
            | Self::InspectRuntimeSecurity { cluster_id, .. }
            | Self::RunDnsProbeStatic { cluster_id, .. }
            | Self::StartRuntimeSecurityStream { cluster_id, .. }
            | Self::StopRuntimeSecurityStream { cluster_id }
            | Self::InspectFederation { cluster_id, .. }
            | Self::InspectAutoScaling { cluster_id, .. }
            | Self::InspectDeviceResources { cluster_id, .. }
            | Self::InspectArgoCd { cluster_id, .. }
            | Self::InspectFluxCd { cluster_id, .. }
            | Self::InspectExternalSecrets { cluster_id, .. }
            | Self::InspectCnpg { cluster_id, .. }
            | Self::InspectOpenEverest { cluster_id, .. }
            | Self::InspectCrossplane { cluster_id, .. }
            | Self::BuildImageInventory { cluster_id, .. }
            | Self::CheckOutdatedImagesAndCharts { cluster_id, .. }
            | Self::RunComplianceScorecard { cluster_id, .. }
            | Self::AnalyzeStrandedCapacity { cluster_id, .. }
            | Self::VeleroTriggerBackup { cluster_id, .. }
            | Self::ExportSlicedGitOpsDirectory { cluster_id, .. }
            | Self::InspectAiWorkloads { cluster_id, .. }
            | Self::InspectVClusterLineage {
                host_cluster_id: cluster_id,
            }
            | Self::SetSessionImpersonation { cluster_id, .. }
            | Self::ClearSessionImpersonation { cluster_id }
            | Self::InspectPodCertificateRequests { cluster_id, .. }
            | Self::InspectKueueAndJobSet { cluster_id, .. }
            | Self::CheckHelmLiveDrift { cluster_id, .. } => Some(cluster_id),
            Self::InspectImageLayers { source } => source.cluster_id(),
            Self::CompareEnvironments(spec) => spec.targets.first().map(|t| &t.cluster_id),
            Self::RunRcaPlaybook(req) => Some(&req.cluster_id),
            Self::ExportRcaDossier { dossier, .. } => Some(&dossier.cluster_id),
            Self::ExportIncidentCase(req) => Some(&req.cluster_id),
            Self::CloseIncidentCase { replay_cluster_id } => Some(replay_cluster_id),
            Self::ImportCloudBillingCsv(req) => req.cluster_id.as_ref(),
            Self::ReconcileBillingImport { cluster_id, .. } => cluster_id.as_ref(),
            Self::ExportBillingReconciliationCsv { report, .. } => report.cluster_id.as_ref(),
            Self::LoadAuditHistory { cluster_id, .. }
            | Self::ListYamlTemplates { cluster_id }
            | Self::SendAiPrompt { cluster_id, .. } => cluster_id.as_ref(),
            Self::RunPluginAction {
                cluster_id, target, ..
            } => cluster_id
                .as_ref()
                .or_else(|| target.as_ref().map(|k| &k.cluster_id)),
            Self::FetchResourceFull { key, .. }
            | Self::ScaleWorkload { key, .. }
            | Self::RolloutRestart { key }
            | Self::RolloutPause { key }
            | Self::RolloutResume { key }
            | Self::RolloutRollback { key, .. }
            | Self::TriggerCronJob { key }
            | Self::SuspendJobOrCronJob { key, .. }
            | Self::EvictPod { key, .. }
            | Self::ResizePvc { key, .. }
            | Self::SetDefaultIngressClass { key }
            | Self::PatchSecretData { key, .. }
            | Self::DeleteResource { key, .. }
            | Self::ForceFinalize { key, .. }
            | Self::RevealSecret { key }
            | Self::AttachEphemeralContainer { key, .. }
            | Self::ListContainerFiles { key, .. }
            | Self::ReadContainerFile { key, .. }
            | Self::GitOpsSync { key, .. }
            | Self::GitOpsReconcile { key, .. }
            | Self::GitOpsSuspend { key, .. }
            | Self::PauseKedaScaledObject { key, .. }
            | Self::ArgoRolloutMutate { key, .. }
            | Self::ArgoCdHardRefresh { key }
            | Self::ArgoCdTerminateOperation { key }
            | Self::FluxForceSync { key }
            | Self::FluxPullSource { key }
            | Self::ExternalSecretForceRefresh { key }
            | Self::CrossplaneMutateAnnotation { key, .. }
            | Self::FlaggerCanaryAction { key, .. }
            | Self::TailContainerFile { key, .. }
            | Self::DownloadContainerTarArchive { key, .. }
            | Self::UploadContainerFile { key, .. }
            | Self::GenerateAutoFixPatch { target: key, .. }
            | Self::ComputeYamlBlame { key }
            | Self::PreviewResizePodInPlace { key, .. }
            | Self::ResizePodInPlace { key, .. }
            | Self::UpdatePvcVolumeAttributesClass { key, .. }
            | Self::ComputePodStartupWaterfall { key } => Some(&key.cluster_id),
            Self::DiffResources { left, .. } => Some(&left.cluster_id),
            Self::StartLogStream(spec) => Some(&spec.cluster_id),
            Self::StartPortForward(spec) | Self::SavePortForwardPreset(spec) => {
                Some(&spec.cluster_id)
            }
            Self::HelmInstall(spec) => Some(&spec.cluster_id),
            Self::HelmUpgrade(spec) => Some(&spec.cluster_id),
            Self::RunPromQlQuery(spec) => Some(&spec.cluster_id),
            Self::FetchHubbleL7Flows(filter) | Self::StartHubbleFlowStream(filter) => {
                Some(&filter.cluster_id)
            }
            Self::CreateGitOpsPr(req) => Some(&req.cluster_id),
            Self::RunWhatIfSimulation(req) => Some(&req.cluster_id),
            Self::RunLocalClusterAction(spec) => spec.host_cluster_id.as_ref(),
            Self::PreviewTrafficIntercept(spec) | Self::LaunchTrafficIntercept { spec, .. } => {
                Some(&spec.target.cluster_id)
            }
            Self::RenderTemplatePreview(req) => req.cluster_id.as_ref(),
            Self::DispatchWasmExtensionReadOnly(req) => req.cluster_id.as_ref(),
            Self::OpenTerminal { target, .. } => match target {
                crate::terminal::TerminalTarget::LocalContextShell { cluster_id, .. }
                | crate::terminal::TerminalTarget::PodExec { cluster_id, .. }
                | crate::terminal::TerminalTarget::PodAttach { cluster_id, .. }
                | crate::terminal::TerminalTarget::NodeDebugShell { cluster_id, .. }
                | crate::terminal::TerminalTarget::AiAgentShell { cluster_id, .. } => {
                    Some(cluster_id)
                }
            },
            Self::StartFalcoWebhookReceiver { cluster_id, .. } => cluster_id.as_ref(),
            Self::RunDnsProbeActive(spec) => Some(&spec.cluster_id),
            Self::ReloadKubeconfigs
            | Self::WatchResourceKind { .. }
            | Self::SweepAllResources { .. }
            | Self::StopLogStream { .. }
            | Self::TerminalInput { .. }
            | Self::TerminalResize { .. }
            | Self::CloseTerminal { .. }
            | Self::StopPortForward { .. }
            | Self::DeletePortForwardPreset { .. }
            | Self::LoadSavedPortForwards
            | Self::LoadFavorites
            | Self::ToggleFavorite(_)
            | Self::RunHttpBenchmark(_)
            | Self::RunHttpDiagnosticBench(_)
            | Self::GetAiRoProxyAudit
            | Self::CheckKubeconfigPermissions
            | Self::DiffConfigSnapshots { .. }
            | Self::SaveAppProject(_)
            | Self::ListAppProjects
            | Self::DeleteAppProject { .. }
            | Self::HelmListRepos
            | Self::HelmAddRepo { .. }
            | Self::HelmUpdateRepos
            | Self::HelmSearchCharts { .. }
            | Self::HelmFetchChartReadme { .. }
            | Self::HelmTemplateDryRun { .. }
            | Self::BuildGitOpsFleetMatrix { .. }
            | Self::ComputeCapacityMatrix { .. }
            | Self::LoadPromQlSnippets
            | Self::SavePromQlSnippets { .. }
            | Self::DiscoverCloudClusters { .. }
            | Self::ImportCloudCluster { .. }
            | Self::ListSshConfigHosts
            | Self::ListLocalDevClusters
            | Self::ExportWorkspacePreset { .. }
            | Self::ImportWorkspacePreset { .. }
            | Self::ListAiAgents
            | Self::ApproveAiAction { .. }
            | Self::DenyAiAction { .. }
            | Self::StartMcpServer
            | Self::StopMcpServer
            | Self::McpServerStatus
            | Self::GetEphemeralAuthToken { .. }
            | Self::CheckForUpdates { .. }
            | Self::DownloadAndStageUpdate
            | Self::ApplyStagedUpdate
            | Self::CancelUpdate
            | Self::SkipUpdateVersion { .. }
            | Self::SetUpdateSettings { .. }
            | Self::ListWasmExtensions
            | Self::SaveKeymaps { .. }
            | Self::LoadKeymaps
            | Self::LoadAliases
            | Self::SaveAliases { .. }
            | Self::StartOtlpReceiver { .. }
            | Self::StopOtlpReceiver
            | Self::ClearOtlpTraces
            | Self::GetOtlpTracesReport
            | Self::ExportOtlpTracesJson { .. }
            | Self::InspectAuthHealth { .. }
            | Self::ListAppErrorLogs { .. }
            | Self::RecordAppErrorLog { .. }
            | Self::ClearAppErrorLogs { .. }
            | Self::ExportDiagnosticReport { .. }
            | Self::OpenAppLogFile
            | Self::GetDaemonStatus
            | Self::StopDaemon
            | Self::RestartDaemon
            | Self::SaveClusterWorkspace(_)
            | Self::DeleteClusterWorkspace { .. }
            | Self::GlobalSearchAcrossClusters(_)
            | Self::ConfigureTeamSync { .. }
            | Self::ListTeamSyncSpaces
            | Self::PreviewTeamSyncDiff { .. }
            | Self::PullTeamSyncSpace { .. }
            | Self::PushTeamSyncSpace { .. }
            | Self::ResolveTeamSyncConflict { .. }
            | Self::StartWebServer(_)
            | Self::StopWebServer
            | Self::GetWebServerStatus
            | Self::ProbeLocalClusterProviders
            | Self::ProbeTrafficInterceptTools
            | Self::StopFalcoWebhookReceiver
            | Self::InstallWasmExtension(_)
            | Self::SetWasmExtensionEnabled { .. }
            | Self::RemoveWasmExtension { .. }
            | Self::LoadCustomViews
            | Self::SaveCustomViews { .. }
            | Self::ListCustomThemes
            | Self::SaveCustomTheme(_)
            | Self::TestDesktopNotification { .. }
            | Self::ExportCompareMatrix { .. }
            | Self::RefreshWasmCatalog { .. }
            | Self::InstallWasmFromCatalog(_)
            | Self::AddTrustedWasmPublisherKey { .. }
            | Self::RemoveTrustedWasmPublisherKey { .. }
            | Self::ListTrustedWasmPublisherKeys
            | Self::ListBillingImports
            | Self::DeleteBillingImport { .. }
            | Self::OpenIncidentCase { .. }
            | Self::StoreNetworkProfileSecret { .. }
            | Self::SaveConfig(_) => None,
        }
    }
}

/// Event streamed from `CoreBackend` back to UI / test subscribers.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum CoreEvent {
    CatalogUpdated(Vec<ClusterCatalogEntry>),
    ClusterStateChanged {
        cluster_id: ClusterId,
        state: ClusterConnectionState,
        version: Option<String>,
    },
    NamespacesUpdated {
        cluster_id: ClusterId,
        namespaces: Vec<String>,
    },
    DiscoveredKindsUpdated {
        cluster_id: ClusterId,
        kinds: Vec<ResourceKindRef>,
    },
    ControlPlaneUpdated {
        cluster_id: ClusterId,
        health: ControlPlaneHealth,
    },
    RbacPermissionsUpdated {
        cluster_id: ClusterId,
        summary: RbacEffectiveSummary,
    },

    /// Chunked initial snapshot or delta update for a watched GVK.
    ResourceBatch {
        cluster_id: ClusterId,
        kind: ResourceKindRef,
        is_reset: bool,
        upserts: Vec<ResourceRecord>,
        deletes: Vec<ResourceUid>,
    },
    ResourceFullLoaded {
        key: Box<ObjectKey>,
        yaml: String,
        triage: Option<Box<PodTriageCard>>,
        used_by: Vec<ObjectKey>,
        raw_json: serde_json::Value,
    },
    SweepAllResourcesReady(SweepAllResult),
    JsonPathQueryReady(JsonPathQueryResult),
    SecretRevealed {
        key: Box<ObjectKey>,
        decoded_keys: BTreeMap<String, String>,
        #[serde(default)]
        raw_base64: BTreeMap<String, String>,
        #[serde(default)]
        binary_keys: Vec<String>,
    },
    YamlDiffReady {
        title: String,
        left_label: String,
        right_label: String,
        left_yaml: String,
        right_yaml: String,
    },
    DryRunResult {
        cluster_id: ClusterId,
        ok: bool,
        diff_left: String,
        diff_right: String,
        warnings: Vec<String>,
        error: Option<String>,
    },
    MutationCompleted {
        action: String,
        summary: String,
    },
    DrainCompleted(DrainReport),

    // Logs, Terminal, File Browser & Port-Forward
    LogChunkReceived(LogChunk),
    TerminalFrameUpdated {
        session_id: TerminalSessionId,
        snapshot: VtGridSnapshot,
    },
    TerminalClosed {
        session_id: TerminalSessionId,
        exit_reason: String,
    },
    ContainerFilesListed {
        key: Box<ObjectKey>,
        container: String,
        path: String,
        entries: Vec<ContainerFileEntry>,
    },
    ContainerFileLoaded {
        key: Box<ObjectKey>,
        container: String,
        content: ContainerFileContent,
    },
    PortForwardUpdated(Box<PortForwardStatus>),
    SavedPortForwardsLoaded(Vec<PortForwardSpec>),
    HttpBenchmarkCompleted(HttpBenchmarkResult),

    // Timeline, Node Topology, Audit, Snapshots & Application Projects
    TimelineReady {
        cluster_id: ClusterId,
        entries: Vec<ChangeTimelineEntry>,
    },
    NodeTopologyReady(NodeTopology),
    AuditHistoryReady {
        entries: Vec<AuditHistoryItem>,
    },
    ConfigSnapshotSaved(ConfigSnapshotMeta),
    ConfigSnapshotsListed {
        cluster_id: ClusterId,
        snapshots: Vec<ConfigSnapshotMeta>,
    },
    ConfigSnapshotDiffReady(Box<ConfigSnapshotDiff>),
    AppProjectsUpdated(Vec<AppProject>),

    // Helm & GitOps
    HelmReleasesUpdated {
        cluster_id: ClusterId,
        releases: Vec<HelmReleaseSummary>,
    },
    HelmReleaseDetailLoaded(Box<HelmReleaseDetail>),
    HelmRevisionDiffReady(Box<HelmRevisionDiff>),
    HelmReposListed(Vec<HelmRepoEntry>),
    HelmChartsSearched {
        query: String,
        hits: Vec<HelmChartSearchHit>,
    },
    HelmChartReadmeLoaded(HelmChartReadme),
    HelmTemplateDryRunReady(HelmTemplateDryRunResult),
    GitOpsFleetMatrixReady(GitOpsFleetMatrix),

    // Analysis, Observability, Security, Upgrade, OpenAPI, Templates & FinOps
    SanitizerCompleted(SanitizerReport),
    TopologyReady(TopologyGraph),
    XRayTreeReady {
        cluster_id: ClusterId,
        roots: Vec<XRayTreeNode>,
    },
    CapacityMatrixReady {
        rows: Vec<CapacityRow>,
    },
    ReachabilityReady(ReachabilityMatrix),
    RbacSubjectTreeReady(RbacSubjectTree),
    MetricsUpdated {
        cluster_id: ClusterId,
        series: Vec<MetricsSeries>,
    },
    PromQlQueryReady(PromQlQueryResult),
    PromQlSnippetsLoaded(Vec<SavedPromQlSnippet>),
    PrometheusAlertsReady {
        cluster_id: ClusterId,
        alerts: Vec<PrometheusAlert>,
    },
    KubeletNodeStatsReady(Box<KubeletNodeStats>),
    UpgradeReadinessReady(UpgradeReadinessReport),
    TlsCertsReady {
        cluster_id: ClusterId,
        certs: Vec<TlsCertInfo>,
    },
    CloudIamReady(CloudIamReport),
    ServiceAccountKubeconfigExported {
        cluster_id: ClusterId,
        namespace: String,
        service_account: String,
        kubeconfig_yaml: String,
    },
    SecurityReportsReady {
        cluster_id: ClusterId,
        reports: Vec<SecurityReportSummary>,
    },
    PolicyEvaluationReady(PolicyEvaluationReport),
    SarifExportReady {
        cluster_id: ClusterId,
        sarif_json: String,
    },
    OpenApiSchemaReady(OpenApiSchemaDoc),
    YamlTemplatesListed(Vec<YamlTemplateEntry>),
    RightsizingReady {
        cluster_id: ClusterId,
        recommendations: Vec<RightsizingRecommendation>,
    },
    OpenCostReady {
        cluster_id: ClusterId,
        allocations: Vec<OpenCostAllocation>,
    },

    // Cloud Wizards, Network Profiles, Local Dev, Plugins, Presets, AI & MCP
    CloudClustersDiscovered {
        provider: CloudProviderKind,
        clusters: Vec<DiscoveredCloudCluster>,
    },
    SshConfigHostsListed(Vec<SshConfigHost>),
    LocalDevClustersListed(Vec<LocalDevClusterInfo>),
    PluginActionCompleted(PluginExecutionResult),
    WorkspacePresetExported {
        name: String,
        toml_content: String,
    },
    WorkspacePresetImported {
        name: String,
        summary: String,
    },
    AiAgentsListed(Vec<AiAgentInfo>),
    AiEvent(Box<AiEvent>),
    McpServerStatus(McpServerState),
    /// Returns the requested live ephemeral session Bearer token (`"mcp"`, `"web"`, `"falco"`).
    /// Always redacted in `Debug` output and never persisted to `config.toml`.
    EphemeralAuthTokenReady {
        service: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token: Option<RedactedSecret>,
    },
    /// Authoritative updated [`AppConfig`] emitted after backend-side config mutations
    /// (Team Sync, WASM registry, etc.) so UI state stays synchronized (`BUG-P5-01`, `BUG-P5-28`).
    ConfigLoaded(Box<AppConfig>),

    // Auto-Updater (F-17)
    UpdateStateChanged(Box<UpdateState>),
    UpdateStatusSnapshot(Box<UpdateStatusSnapshot>),
    UpdateDownloadProgress(UpdateProgress),
    UpdateReadyToRelaunch {
        handoff_path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        active_sessions_warning: Option<String>,
    },

    // Round 2 Closure Events
    WasmExtensionsListed {
        extensions: Vec<WasmExtensionSummary>,
    },
    KeymapsLoaded {
        bindings: Vec<KeymapBinding>,
    },
    AliasesLoaded {
        global: BTreeMap<String, String>,
        clusters: BTreeMap<String, BTreeMap<String, String>>,
    },
    TrafficOverlayReady {
        cluster_id: ClusterId,
        edges: Vec<TrafficEdgeMetric>,
    },
    LocalDriftDiffReady {
        cluster_id: ClusterId,
        entries: Vec<LocalDriftEntry>,
    },
    WebhooksReady {
        cluster_id: ClusterId,
        report: WebhookAuditReport,
    },
    OperatorsReady {
        cluster_id: ClusterId,
        summaries: Vec<OperatorMicroViewSummary>,
    },
    UiWorkspaceStateLoaded {
        cluster_id: ClusterId,
        state_json: Option<String>,
    },

    // Application Error Logs & Diagnostics
    AppErrorLogsLoaded {
        entries: Vec<AppErrorLogEntry>,
        total_stored: usize,
        log_file_path: String,
    },
    AppErrorLogRecorded(Box<AppErrorLogEntry>),
    AppErrorLogsCleared {
        deleted_rows: usize,
        cleared_at_epoch_ms: i64,
    },
    DiagnosticReportExported(DiagnosticBundleSummary),

    // User-Space Daemon Status (F-19)
    DaemonStatusUpdated(DaemonStatusInfo),

    // F-20 Global P0 Feature Events (F-20.1 through F-20.8)
    YamlBlameReady(Box<YamlBlameReport>),
    OrphanedResourcesReady(OrphanSweepReport),
    OrphanedResourcesDeleted(OrphanDeleteResult),
    PolicyReportsReady(PolicyReportSummary),
    AttackPathsReady(AttackPathReport),
    PodResizePreviewReady(Box<PodResizePreview>),
    PodResizeApplied(Box<PodResizeStatus>),
    PodStartupWaterfallReady(Box<PodStartupWaterfall>),
    IncidentsReady(Vec<CorrelatedIncident>),
    PvcDiskUsageReady(Vec<PvcDiskUsageRow>),
    ClusterWorkspacesUpdated(Vec<ClusterWorkspaceDef>),
    GlobalSearchResults(Vec<GlobalSearchHit>),
    BreakGlassStateUpdated(Vec<BreakGlassUnlockState>),

    // F-23 Pillar 3.21 Opt-In Expansion Events (F-23.1 through F-23.10)
    TeamSyncStatusUpdated(TeamSyncStatusReport),
    TeamSyncSpacesListed(Vec<TeamSyncSpaceSummary>),
    WebServerStatusUpdated(WebServerState),
    HubbleFlowBatchReady(HubbleFlowBatch),
    OptimizationPlanReady(OptimizationPlan),
    GitOpsPrCompleted(GitOpsPrResult),
    LocalClusterProvidersReady(Vec<LocalClusterProviderStatus>),
    LocalClusterActionCompleted(LocalClusterActionResult),
    ClusterApiReady(CapiInventoryReport),
    TrafficInterceptToolsReady(Vec<TrafficInterceptToolStatus>),
    TrafficInterceptPreviewReady(TrafficInterceptLaunchPreview),
    PipelinesReady(PipelineHubReport),
    RuntimeSecurityReady(Box<RuntimeSecurityReport>),
    RuntimeSecurityAlertsBatch {
        cluster_id: ClusterId,
        alerts: Vec<RuntimeSecurityAlert>,
    },
    /// Emitted when a runtime security pod-log stream ends early (e.g. zero Falco/Tetragon agent
    /// pods exist in the cluster) so frontends reset streaming UI state cleanly (`BUG-P5-24`).
    RuntimeSecurityStreamStopped {
        cluster_id: ClusterId,
        reason: String,
    },
    FalcoWebhookStatusUpdated(FalcoWebhookReceiverState),
    FederationReady(FederationReport),
    TemplatePreviewReady(TemplatePreviewReport),
    WasmHostDispatchReady(WasmHostDispatchResult),

    // Lens 2026 Sprints 2-3 Events
    EcosystemModulesDetected {
        cluster_id: ClusterId,
        modules: DetectedEcosystemModules,
    },
    AutoScalingReportReady(Box<AutoScalingReport>),
    DeviceResourcesReportReady(Box<DeviceResourcesReport>),
    ArgoCdDashboardReady(Box<ArgoCdDashboardReport>),
    FluxCdDashboardReady(Box<FluxDashboardReport>),
    FavoritesUpdated(Vec<FavoriteResourceRef>),
    GitOpsProvenanceReady {
        key: Box<ObjectKey>,
        chain: Box<GitOpsProvenanceChain>,
    },
    ExternalSecretsDashboardReady(Box<EsoDashboardReport>),
    CnpgDashboardReady(Box<CnpgDashboardReport>),
    OpenEverestDashboardReady(Box<OpenEverestDashboardReport>),

    // v0.2.0 Expansion Events (F-21.1–F-21.8, F-22.1–F-22.4)
    ImageInventoryReady(Box<ImageInventoryReport>),
    ComplianceScorecardReady(ComplianceScorecard),
    StrandedCapacityReady(StrandedCapacityReport),
    CustomViewsLoaded {
        views: Vec<CustomGvkViewConfig>,
    },
    ContainerTailChunkReceived(Box<ContainerTailChunk>),
    ContainerTarExported {
        key: Box<ObjectKey>,
        output_path: String,
        bytes_written: u64,
    },
    SlicedGitOpsExported(SlicedExportResult),
    CustomThemesLoaded {
        themes: Vec<CustomThemeSpec>,
    },
    AiWorkloadsReportReady(AiWorkloadsReport),
    AutoFixPatchReady(Box<AutoFixPatchProposal>),
    VClusterLineageReady(VClusterLineageReport),
    DesktopAlertTriggered(Box<DesktopAlertPayload>),

    // v0.3.0 Crossplane DAG & Pre-Flight What-If Events
    CrossplaneReportReady(Box<CrossplaneReport>),
    WhatIfReportReady(Box<WhatIfImpactReport>),

    // v0.3.0 Observability & Networking (:traces, :dns-probe, :auth-health)
    OtlpTracesUpdated(Box<TraceAnalyticsReport>),
    OtlpTracesExported {
        output_path: String,
        trace_count: usize,
        span_count: usize,
    },
    DnsProbeReportReady(Box<DnsProbeReport>),
    AuthHealthReportReady(KubeconfigAuthHealthReport),

    // P0 Features (P0-1..P0-5)
    SessionImpersonationUpdated(SessionImpersonationState),
    ImageLayersInspected(Box<ImageLayerInspectionReport>),
    EnvironmentCompareReady(Box<EnvironmentCompareMatrix>),
    RcaDossierReady(Box<RcaDossier>),
    RcaDossierExported {
        path: String,
        format: RcaExportFormat,
        bytes_written: usize,
    },
    PodCertificateRequestsReady {
        cluster_id: ClusterId,
        items: Vec<PodCertificateRequestInfo>,
    },
    KueueDashboardReady(Box<KueueDashboardReport>),

    // Existing-Feature Upgrades + P1 + Local Kubeconfig Permission Check
    HelmLiveDriftReady(Box<HelmLiveDriftReport>),
    AiRoProxyAuditUpdated(RoProxyAuditSummary),
    HttpDiagnosticBenchCompleted(Box<HttpDiagnosticBenchResult>),
    KubeconfigPermissionsChecked(Vec<KubeconfigPermissionFinding>),

    // P2-1: Signed WASM Extension Catalog
    WasmCatalogRefreshed {
        catalogs: Vec<WasmCatalogSnapshot>,
    },
    TrustedWasmPublisherKeysUpdated {
        keys: Vec<TrustedWasmPublisherKey>,
    },

    // P2-2: Local Cloud Billing CSV Importer
    BillingReconciliationReady(Box<BillingReconciliationReport>),
    BillingImportsListed {
        imports: Vec<BillingImportSummary>,
    },
    BillingReconciliationExported {
        output_path: String,
        bytes_written: usize,
    },

    // P2-3: Encrypted Offline `.clustivo-case` Replay
    IncidentCaseExported {
        output_path: String,
        bytes_written: usize,
        redaction_report: CaseRedactionReport,
    },
    IncidentCaseOpened(Box<OpenedCaseReplaySummary>),
    IncidentCaseClosed {
        replay_cluster_id: ClusterId,
    },
    IncidentCaseLogsLoaded {
        replay_cluster_id: ClusterId,
        excerpts: Vec<CaseRedactedLogExcerpt>,
    },

    WarningToast(String),
    Error(AppError),
}

impl std::fmt::Debug for CoreEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CatalogUpdated(v) => f.debug_tuple("CatalogUpdated").field(v).finish(),
            Self::ClusterStateChanged {
                cluster_id,
                state,
                version,
            } => f
                .debug_struct("ClusterStateChanged")
                .field("cluster_id", cluster_id)
                .field("state", state)
                .field("version", version)
                .finish(),
            Self::NamespacesUpdated {
                cluster_id,
                namespaces,
            } => f
                .debug_struct("NamespacesUpdated")
                .field("cluster_id", cluster_id)
                .field("namespaces", namespaces)
                .finish(),
            Self::DiscoveredKindsUpdated { cluster_id, kinds } => f
                .debug_struct("DiscoveredKindsUpdated")
                .field("cluster_id", cluster_id)
                .field("kinds", kinds)
                .finish(),
            Self::ControlPlaneUpdated { cluster_id, health } => f
                .debug_struct("ControlPlaneUpdated")
                .field("cluster_id", cluster_id)
                .field("health", health)
                .finish(),
            Self::RbacPermissionsUpdated {
                cluster_id,
                summary,
            } => f
                .debug_struct("RbacPermissionsUpdated")
                .field("cluster_id", cluster_id)
                .field("summary", summary)
                .finish(),
            Self::ResourceBatch {
                cluster_id,
                kind,
                is_reset,
                upserts,
                deletes,
            } => f
                .debug_struct("ResourceBatch")
                .field("cluster_id", cluster_id)
                .field("kind", kind)
                .field("is_reset", is_reset)
                .field("upserts", upserts)
                .field("deletes", deletes)
                .finish(),
            Self::ResourceFullLoaded {
                key,
                yaml,
                triage,
                used_by,
                raw_json,
            } => f
                .debug_struct("ResourceFullLoaded")
                .field("key", key)
                .field("yaml", yaml)
                .field("triage", triage)
                .field("used_by", used_by)
                .field("raw_json", raw_json)
                .finish(),
            Self::SweepAllResourcesReady(v) => {
                f.debug_tuple("SweepAllResourcesReady").field(v).finish()
            }
            Self::JsonPathQueryReady(v) => f.debug_tuple("JsonPathQueryReady").field(v).finish(),
            Self::SecretRevealed {
                key,
                decoded_keys,
                raw_base64,
                binary_keys,
            } => {
                let redacted_decoded: BTreeMap<&str, &str> = decoded_keys
                    .keys()
                    .map(|k| (k.as_str(), "[REDACTED]"))
                    .collect();
                let redacted_b64: BTreeMap<&str, &str> = raw_base64
                    .keys()
                    .map(|k| (k.as_str(), "[REDACTED]"))
                    .collect();
                f.debug_struct("SecretRevealed")
                    .field("key", key)
                    .field("decoded_keys", &redacted_decoded)
                    .field("raw_base64", &redacted_b64)
                    .field("binary_keys", binary_keys)
                    .finish()
            }
            Self::YamlDiffReady {
                title,
                left_label,
                right_label,
                left_yaml,
                right_yaml,
            } => f
                .debug_struct("YamlDiffReady")
                .field("title", title)
                .field("left_label", left_label)
                .field("right_label", right_label)
                .field("left_yaml", left_yaml)
                .field("right_yaml", right_yaml)
                .finish(),
            Self::DryRunResult {
                cluster_id,
                ok,
                diff_left,
                diff_right,
                warnings,
                error,
            } => f
                .debug_struct("DryRunResult")
                .field("cluster_id", cluster_id)
                .field("ok", ok)
                .field("diff_left", diff_left)
                .field("diff_right", diff_right)
                .field("warnings", warnings)
                .field("error", error)
                .finish(),
            Self::MutationCompleted { action, summary } => f
                .debug_struct("MutationCompleted")
                .field("action", action)
                .field("summary", summary)
                .finish(),
            Self::DrainCompleted(v) => f.debug_tuple("DrainCompleted").field(v).finish(),
            Self::LogChunkReceived(v) => f.debug_tuple("LogChunkReceived").field(v).finish(),
            Self::TerminalFrameUpdated {
                session_id,
                snapshot,
            } => f
                .debug_struct("TerminalFrameUpdated")
                .field("session_id", session_id)
                .field("snapshot", snapshot)
                .finish(),
            Self::TerminalClosed {
                session_id,
                exit_reason,
            } => f
                .debug_struct("TerminalClosed")
                .field("session_id", session_id)
                .field("exit_reason", exit_reason)
                .finish(),
            Self::ContainerFilesListed {
                key,
                container,
                path,
                entries,
            } => f
                .debug_struct("ContainerFilesListed")
                .field("key", key)
                .field("container", container)
                .field("path", path)
                .field("entries", entries)
                .finish(),
            Self::ContainerFileLoaded {
                key,
                container,
                content,
            } => f
                .debug_struct("ContainerFileLoaded")
                .field("key", key)
                .field("container", container)
                .field("content", content)
                .finish(),
            Self::PortForwardUpdated(v) => f.debug_tuple("PortForwardUpdated").field(v).finish(),
            Self::SavedPortForwardsLoaded(v) => {
                f.debug_tuple("SavedPortForwardsLoaded").field(v).finish()
            }
            Self::HttpBenchmarkCompleted(v) => {
                f.debug_tuple("HttpBenchmarkCompleted").field(v).finish()
            }
            Self::TimelineReady {
                cluster_id,
                entries,
            } => f
                .debug_struct("TimelineReady")
                .field("cluster_id", cluster_id)
                .field("entries", entries)
                .finish(),
            Self::NodeTopologyReady(v) => f.debug_tuple("NodeTopologyReady").field(v).finish(),
            Self::AuditHistoryReady { entries } => f
                .debug_struct("AuditHistoryReady")
                .field("entries", entries)
                .finish(),
            Self::ConfigSnapshotSaved(v) => f.debug_tuple("ConfigSnapshotSaved").field(v).finish(),
            Self::ConfigSnapshotsListed {
                cluster_id,
                snapshots,
            } => f
                .debug_struct("ConfigSnapshotsListed")
                .field("cluster_id", cluster_id)
                .field("snapshots", snapshots)
                .finish(),
            Self::ConfigSnapshotDiffReady(v) => {
                f.debug_tuple("ConfigSnapshotDiffReady").field(v).finish()
            }
            Self::AppProjectsUpdated(v) => f.debug_tuple("AppProjectsUpdated").field(v).finish(),
            Self::HelmReleasesUpdated {
                cluster_id,
                releases,
            } => f
                .debug_struct("HelmReleasesUpdated")
                .field("cluster_id", cluster_id)
                .field("releases", releases)
                .finish(),
            Self::HelmReleaseDetailLoaded(v) => {
                f.debug_tuple("HelmReleaseDetailLoaded").field(v).finish()
            }
            Self::HelmRevisionDiffReady(v) => {
                f.debug_tuple("HelmRevisionDiffReady").field(v).finish()
            }
            Self::HelmReposListed(v) => f.debug_tuple("HelmReposListed").field(v).finish(),
            Self::HelmChartsSearched { query, hits } => f
                .debug_struct("HelmChartsSearched")
                .field("query", query)
                .field("hits", hits)
                .finish(),
            Self::HelmChartReadmeLoaded(v) => {
                f.debug_tuple("HelmChartReadmeLoaded").field(v).finish()
            }
            Self::HelmTemplateDryRunReady(v) => {
                f.debug_tuple("HelmTemplateDryRunReady").field(v).finish()
            }
            Self::GitOpsFleetMatrixReady(v) => {
                f.debug_tuple("GitOpsFleetMatrixReady").field(v).finish()
            }
            Self::SanitizerCompleted(v) => f.debug_tuple("SanitizerCompleted").field(v).finish(),
            Self::TopologyReady(v) => f.debug_tuple("TopologyReady").field(v).finish(),
            Self::XRayTreeReady { cluster_id, roots } => f
                .debug_struct("XRayTreeReady")
                .field("cluster_id", cluster_id)
                .field("roots", roots)
                .finish(),
            Self::CapacityMatrixReady { rows } => f
                .debug_struct("CapacityMatrixReady")
                .field("rows", rows)
                .finish(),
            Self::ReachabilityReady(v) => f.debug_tuple("ReachabilityReady").field(v).finish(),
            Self::RbacSubjectTreeReady(v) => {
                f.debug_tuple("RbacSubjectTreeReady").field(v).finish()
            }
            Self::MetricsUpdated { cluster_id, series } => f
                .debug_struct("MetricsUpdated")
                .field("cluster_id", cluster_id)
                .field("series", series)
                .finish(),
            Self::PromQlQueryReady(v) => f.debug_tuple("PromQlQueryReady").field(v).finish(),
            Self::PromQlSnippetsLoaded(v) => {
                f.debug_tuple("PromQlSnippetsLoaded").field(v).finish()
            }
            Self::PrometheusAlertsReady { cluster_id, alerts } => f
                .debug_struct("PrometheusAlertsReady")
                .field("cluster_id", cluster_id)
                .field("alerts", alerts)
                .finish(),
            Self::KubeletNodeStatsReady(v) => {
                f.debug_tuple("KubeletNodeStatsReady").field(v).finish()
            }
            Self::UpgradeReadinessReady(v) => {
                f.debug_tuple("UpgradeReadinessReady").field(v).finish()
            }
            Self::TlsCertsReady { cluster_id, certs } => f
                .debug_struct("TlsCertsReady")
                .field("cluster_id", cluster_id)
                .field("certs", certs)
                .finish(),
            Self::CloudIamReady(v) => f.debug_tuple("CloudIamReady").field(v).finish(),
            Self::ServiceAccountKubeconfigExported {
                cluster_id,
                namespace,
                service_account,
                kubeconfig_yaml: _,
            } => f
                .debug_struct("ServiceAccountKubeconfigExported")
                .field("cluster_id", cluster_id)
                .field("namespace", namespace)
                .field("service_account", service_account)
                .field("kubeconfig_yaml", &"[REDACTED]")
                .finish(),
            Self::SecurityReportsReady {
                cluster_id,
                reports,
            } => f
                .debug_struct("SecurityReportsReady")
                .field("cluster_id", cluster_id)
                .field("reports", reports)
                .finish(),
            Self::PolicyEvaluationReady(v) => {
                f.debug_tuple("PolicyEvaluationReady").field(v).finish()
            }
            Self::SarifExportReady {
                cluster_id,
                sarif_json,
            } => f
                .debug_struct("SarifExportReady")
                .field("cluster_id", cluster_id)
                .field("sarif_json", sarif_json)
                .finish(),
            Self::OpenApiSchemaReady(v) => f.debug_tuple("OpenApiSchemaReady").field(v).finish(),
            Self::YamlTemplatesListed(v) => f.debug_tuple("YamlTemplatesListed").field(v).finish(),
            Self::RightsizingReady {
                cluster_id,
                recommendations,
            } => f
                .debug_struct("RightsizingReady")
                .field("cluster_id", cluster_id)
                .field("recommendations", recommendations)
                .finish(),
            Self::OpenCostReady {
                cluster_id,
                allocations,
            } => f
                .debug_struct("OpenCostReady")
                .field("cluster_id", cluster_id)
                .field("allocations", allocations)
                .finish(),
            Self::CloudClustersDiscovered { provider, clusters } => f
                .debug_struct("CloudClustersDiscovered")
                .field("provider", provider)
                .field("clusters", clusters)
                .finish(),
            Self::SshConfigHostsListed(v) => {
                f.debug_tuple("SshConfigHostsListed").field(v).finish()
            }
            Self::LocalDevClustersListed(v) => {
                f.debug_tuple("LocalDevClustersListed").field(v).finish()
            }
            Self::PluginActionCompleted(v) => {
                f.debug_tuple("PluginActionCompleted").field(v).finish()
            }
            Self::WorkspacePresetExported { name, toml_content } => f
                .debug_struct("WorkspacePresetExported")
                .field("name", name)
                .field("toml_content", toml_content)
                .finish(),
            Self::WorkspacePresetImported { name, summary } => f
                .debug_struct("WorkspacePresetImported")
                .field("name", name)
                .field("summary", summary)
                .finish(),
            Self::AiAgentsListed(v) => f.debug_tuple("AiAgentsListed").field(v).finish(),
            Self::AiEvent(v) => f.debug_tuple("AiEvent").field(v).finish(),
            Self::McpServerStatus(v) => f.debug_tuple("McpServerStatus").field(v).finish(),
            Self::EphemeralAuthTokenReady { service, token } => f
                .debug_struct("EphemeralAuthTokenReady")
                .field("service", service)
                .field("token", token)
                .finish(),
            Self::ConfigLoaded(v) => f.debug_tuple("ConfigLoaded").field(v).finish(),
            Self::UpdateStateChanged(v) => f.debug_tuple("UpdateStateChanged").field(v).finish(),
            Self::UpdateStatusSnapshot(v) => {
                f.debug_tuple("UpdateStatusSnapshot").field(v).finish()
            }
            Self::UpdateDownloadProgress(v) => {
                f.debug_tuple("UpdateDownloadProgress").field(v).finish()
            }
            Self::UpdateReadyToRelaunch {
                handoff_path,
                active_sessions_warning,
            } => f
                .debug_struct("UpdateReadyToRelaunch")
                .field("handoff_path", handoff_path)
                .field("active_sessions_warning", active_sessions_warning)
                .finish(),
            Self::WasmExtensionsListed { extensions } => f
                .debug_struct("WasmExtensionsListed")
                .field("extensions", extensions)
                .finish(),
            Self::KeymapsLoaded { bindings } => f
                .debug_struct("KeymapsLoaded")
                .field("bindings", bindings)
                .finish(),
            Self::AliasesLoaded { global, clusters } => f
                .debug_struct("AliasesLoaded")
                .field("global", global)
                .field("clusters", clusters)
                .finish(),
            Self::TrafficOverlayReady { cluster_id, edges } => f
                .debug_struct("TrafficOverlayReady")
                .field("cluster_id", cluster_id)
                .field("edges", edges)
                .finish(),
            Self::LocalDriftDiffReady {
                cluster_id,
                entries,
            } => f
                .debug_struct("LocalDriftDiffReady")
                .field("cluster_id", cluster_id)
                .field("entries", entries)
                .finish(),
            Self::WebhooksReady { cluster_id, report } => f
                .debug_struct("WebhooksReady")
                .field("cluster_id", cluster_id)
                .field("report", report)
                .finish(),
            Self::OperatorsReady {
                cluster_id,
                summaries,
            } => f
                .debug_struct("OperatorsReady")
                .field("cluster_id", cluster_id)
                .field("summaries", summaries)
                .finish(),
            Self::UiWorkspaceStateLoaded {
                cluster_id,
                state_json,
            } => f
                .debug_struct("UiWorkspaceStateLoaded")
                .field("cluster_id", cluster_id)
                .field("state_json", state_json)
                .finish(),
            Self::AppErrorLogsLoaded {
                entries,
                total_stored,
                log_file_path,
            } => f
                .debug_struct("AppErrorLogsLoaded")
                .field("entries", entries)
                .field("total_stored", total_stored)
                .field("log_file_path", log_file_path)
                .finish(),
            Self::AppErrorLogRecorded(v) => f.debug_tuple("AppErrorLogRecorded").field(v).finish(),
            Self::AppErrorLogsCleared {
                deleted_rows,
                cleared_at_epoch_ms,
            } => f
                .debug_struct("AppErrorLogsCleared")
                .field("deleted_rows", deleted_rows)
                .field("cleared_at_epoch_ms", cleared_at_epoch_ms)
                .finish(),
            Self::DiagnosticReportExported(v) => {
                f.debug_tuple("DiagnosticReportExported").field(v).finish()
            }
            Self::DaemonStatusUpdated(v) => f.debug_tuple("DaemonStatusUpdated").field(v).finish(),
            Self::YamlBlameReady(v) => f.debug_tuple("YamlBlameReady").field(v).finish(),
            Self::OrphanedResourcesReady(v) => {
                f.debug_tuple("OrphanedResourcesReady").field(v).finish()
            }
            Self::OrphanedResourcesDeleted(v) => {
                f.debug_tuple("OrphanedResourcesDeleted").field(v).finish()
            }
            Self::PolicyReportsReady(v) => f.debug_tuple("PolicyReportsReady").field(v).finish(),
            Self::AttackPathsReady(v) => f.debug_tuple("AttackPathsReady").field(v).finish(),
            Self::PodResizePreviewReady(v) => {
                f.debug_tuple("PodResizePreviewReady").field(v).finish()
            }
            Self::PodResizeApplied(v) => f.debug_tuple("PodResizeApplied").field(v).finish(),
            Self::PodStartupWaterfallReady(v) => {
                f.debug_tuple("PodStartupWaterfallReady").field(v).finish()
            }
            Self::IncidentsReady(v) => f.debug_tuple("IncidentsReady").field(v).finish(),
            Self::PvcDiskUsageReady(v) => f.debug_tuple("PvcDiskUsageReady").field(v).finish(),
            Self::ClusterWorkspacesUpdated(v) => {
                f.debug_tuple("ClusterWorkspacesUpdated").field(v).finish()
            }
            Self::GlobalSearchResults(v) => f.debug_tuple("GlobalSearchResults").field(v).finish(),
            Self::BreakGlassStateUpdated(v) => {
                f.debug_tuple("BreakGlassStateUpdated").field(v).finish()
            }
            Self::TeamSyncStatusUpdated(v) => {
                f.debug_tuple("TeamSyncStatusUpdated").field(v).finish()
            }
            Self::TeamSyncSpacesListed(v) => {
                f.debug_tuple("TeamSyncSpacesListed").field(v).finish()
            }
            Self::WebServerStatusUpdated(v) => {
                f.debug_tuple("WebServerStatusUpdated").field(v).finish()
            }
            Self::HubbleFlowBatchReady(v) => {
                f.debug_tuple("HubbleFlowBatchReady").field(v).finish()
            }
            Self::OptimizationPlanReady(v) => {
                f.debug_tuple("OptimizationPlanReady").field(v).finish()
            }
            Self::GitOpsPrCompleted(v) => f.debug_tuple("GitOpsPrCompleted").field(v).finish(),
            Self::LocalClusterProvidersReady(v) => f
                .debug_tuple("LocalClusterProvidersReady")
                .field(v)
                .finish(),
            Self::LocalClusterActionCompleted(v) => f
                .debug_tuple("LocalClusterActionCompleted")
                .field(v)
                .finish(),
            Self::ClusterApiReady(v) => f.debug_tuple("ClusterApiReady").field(v).finish(),
            Self::TrafficInterceptToolsReady(v) => f
                .debug_tuple("TrafficInterceptToolsReady")
                .field(v)
                .finish(),
            Self::TrafficInterceptPreviewReady(v) => f
                .debug_tuple("TrafficInterceptPreviewReady")
                .field(v)
                .finish(),
            Self::PipelinesReady(v) => f.debug_tuple("PipelinesReady").field(v).finish(),
            Self::RuntimeSecurityReady(v) => {
                f.debug_tuple("RuntimeSecurityReady").field(v).finish()
            }
            Self::RuntimeSecurityAlertsBatch { cluster_id, alerts } => f
                .debug_struct("RuntimeSecurityAlertsBatch")
                .field("cluster_id", cluster_id)
                .field("alerts", alerts)
                .finish(),
            Self::RuntimeSecurityStreamStopped { cluster_id, reason } => f
                .debug_struct("RuntimeSecurityStreamStopped")
                .field("cluster_id", cluster_id)
                .field("reason", reason)
                .finish(),
            Self::FalcoWebhookStatusUpdated(v) => {
                f.debug_tuple("FalcoWebhookStatusUpdated").field(v).finish()
            }
            Self::FederationReady(v) => f.debug_tuple("FederationReady").field(v).finish(),
            Self::TemplatePreviewReady(v) => {
                f.debug_tuple("TemplatePreviewReady").field(v).finish()
            }
            Self::WasmHostDispatchReady(v) => {
                f.debug_tuple("WasmHostDispatchReady").field(v).finish()
            }
            Self::EcosystemModulesDetected {
                cluster_id,
                modules,
            } => f
                .debug_struct("EcosystemModulesDetected")
                .field("cluster_id", cluster_id)
                .field("modules", modules)
                .finish(),
            Self::AutoScalingReportReady(v) => {
                f.debug_tuple("AutoScalingReportReady").field(v).finish()
            }
            Self::DeviceResourcesReportReady(v) => f
                .debug_tuple("DeviceResourcesReportReady")
                .field(v)
                .finish(),
            Self::ArgoCdDashboardReady(v) => {
                f.debug_tuple("ArgoCdDashboardReady").field(v).finish()
            }
            Self::FluxCdDashboardReady(v) => {
                f.debug_tuple("FluxCdDashboardReady").field(v).finish()
            }
            Self::FavoritesUpdated(v) => f.debug_tuple("FavoritesUpdated").field(v).finish(),
            Self::GitOpsProvenanceReady { key, chain } => f
                .debug_struct("GitOpsProvenanceReady")
                .field("key", key)
                .field("chain", chain)
                .finish(),
            Self::ExternalSecretsDashboardReady(v) => f
                .debug_tuple("ExternalSecretsDashboardReady")
                .field(v)
                .finish(),
            Self::CnpgDashboardReady(v) => f.debug_tuple("CnpgDashboardReady").field(v).finish(),
            Self::OpenEverestDashboardReady(v) => {
                f.debug_tuple("OpenEverestDashboardReady").field(v).finish()
            }
            Self::ImageInventoryReady(v) => f.debug_tuple("ImageInventoryReady").field(v).finish(),
            Self::ComplianceScorecardReady(v) => {
                f.debug_tuple("ComplianceScorecardReady").field(v).finish()
            }
            Self::StrandedCapacityReady(v) => {
                f.debug_tuple("StrandedCapacityReady").field(v).finish()
            }
            Self::CustomViewsLoaded { views } => f
                .debug_struct("CustomViewsLoaded")
                .field("views", views)
                .finish(),
            Self::ContainerTailChunkReceived(v) => f
                .debug_tuple("ContainerTailChunkReceived")
                .field(v)
                .finish(),
            Self::ContainerTarExported {
                key,
                output_path,
                bytes_written,
            } => f
                .debug_struct("ContainerTarExported")
                .field("key", key)
                .field("output_path", output_path)
                .field("bytes_written", bytes_written)
                .finish(),
            Self::SlicedGitOpsExported(v) => {
                f.debug_tuple("SlicedGitOpsExported").field(v).finish()
            }
            Self::CustomThemesLoaded { themes } => f
                .debug_struct("CustomThemesLoaded")
                .field("themes", themes)
                .finish(),
            Self::AiWorkloadsReportReady(v) => {
                f.debug_tuple("AiWorkloadsReportReady").field(v).finish()
            }
            Self::AutoFixPatchReady(v) => f.debug_tuple("AutoFixPatchReady").field(v).finish(),
            Self::VClusterLineageReady(v) => {
                f.debug_tuple("VClusterLineageReady").field(v).finish()
            }
            Self::DesktopAlertTriggered(v) => {
                f.debug_tuple("DesktopAlertTriggered").field(v).finish()
            }
            Self::CrossplaneReportReady(v) => {
                f.debug_tuple("CrossplaneReportReady").field(v).finish()
            }
            Self::WhatIfReportReady(v) => f.debug_tuple("WhatIfReportReady").field(v).finish(),
            Self::OtlpTracesUpdated(v) => f.debug_tuple("OtlpTracesUpdated").field(v).finish(),
            Self::OtlpTracesExported {
                output_path,
                trace_count,
                span_count,
            } => f
                .debug_struct("OtlpTracesExported")
                .field("output_path", output_path)
                .field("trace_count", trace_count)
                .field("span_count", span_count)
                .finish(),
            Self::DnsProbeReportReady(v) => f.debug_tuple("DnsProbeReportReady").field(v).finish(),
            Self::AuthHealthReportReady(v) => {
                f.debug_tuple("AuthHealthReportReady").field(v).finish()
            }
            Self::SessionImpersonationUpdated(v) => f
                .debug_tuple("SessionImpersonationUpdated")
                .field(v)
                .finish(),
            Self::ImageLayersInspected(v) => {
                f.debug_tuple("ImageLayersInspected").field(v).finish()
            }
            Self::EnvironmentCompareReady(v) => {
                f.debug_tuple("EnvironmentCompareReady").field(v).finish()
            }
            Self::RcaDossierReady(v) => f.debug_tuple("RcaDossierReady").field(v).finish(),
            Self::RcaDossierExported {
                path,
                format,
                bytes_written,
            } => f
                .debug_struct("RcaDossierExported")
                .field("path", path)
                .field("format", format)
                .field("bytes_written", bytes_written)
                .finish(),
            Self::PodCertificateRequestsReady { cluster_id, items } => f
                .debug_struct("PodCertificateRequestsReady")
                .field("cluster_id", cluster_id)
                .field("items", items)
                .finish(),
            Self::KueueDashboardReady(v) => f.debug_tuple("KueueDashboardReady").field(v).finish(),
            Self::HelmLiveDriftReady(v) => f.debug_tuple("HelmLiveDriftReady").field(v).finish(),
            Self::AiRoProxyAuditUpdated(v) => {
                f.debug_tuple("AiRoProxyAuditUpdated").field(v).finish()
            }
            Self::HttpDiagnosticBenchCompleted(v) => f
                .debug_tuple("HttpDiagnosticBenchCompleted")
                .field(v)
                .finish(),
            Self::KubeconfigPermissionsChecked(v) => f
                .debug_tuple("KubeconfigPermissionsChecked")
                .field(v)
                .finish(),
            Self::WasmCatalogRefreshed { catalogs } => f
                .debug_struct("WasmCatalogRefreshed")
                .field("catalogs", catalogs)
                .finish(),
            Self::TrustedWasmPublisherKeysUpdated { keys } => f
                .debug_struct("TrustedWasmPublisherKeysUpdated")
                .field("keys", keys)
                .finish(),
            Self::BillingReconciliationReady(v) => f
                .debug_tuple("BillingReconciliationReady")
                .field(v)
                .finish(),
            Self::BillingImportsListed { imports } => f
                .debug_struct("BillingImportsListed")
                .field("imports", imports)
                .finish(),
            Self::BillingReconciliationExported {
                output_path,
                bytes_written,
            } => f
                .debug_struct("BillingReconciliationExported")
                .field("output_path", output_path)
                .field("bytes_written", bytes_written)
                .finish(),
            Self::IncidentCaseExported {
                output_path,
                bytes_written,
                redaction_report,
            } => f
                .debug_struct("IncidentCaseExported")
                .field("output_path", output_path)
                .field("bytes_written", bytes_written)
                .field("redaction_report", redaction_report)
                .finish(),
            Self::IncidentCaseOpened(v) => f.debug_tuple("IncidentCaseOpened").field(v).finish(),
            Self::IncidentCaseClosed { replay_cluster_id } => f
                .debug_struct("IncidentCaseClosed")
                .field("replay_cluster_id", replay_cluster_id)
                .finish(),
            Self::IncidentCaseLogsLoaded {
                replay_cluster_id,
                excerpts,
            } => f
                .debug_struct("IncidentCaseLogsLoaded")
                .field("replay_cluster_id", replay_cluster_id)
                .field("excerpts", excerpts)
                .finish(),
            Self::WarningToast(v) => f.debug_tuple("WarningToast").field(v).finish(),
            Self::Error(v) => f.debug_tuple("Error").field(v).finish(),
        }
    }
}

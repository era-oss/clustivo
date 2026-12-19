//! UI-agnostic `CoreCommand` and `CoreEvent` bus contracts crossing `CoreBackend`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::config::{AppConfig, ExternalPrometheusConfig, KeymapBinding};
use crate::ecosystem::{
    AiAgentInfo, AiEvent, AiSessionId, CloudProviderKind, DiscoveredCloudCluster, McpServerState,
    PluginExecutionResult, SshConfigHost, WasmExtensionSummary,
};
use crate::error::AppError;
use crate::helm::{
    ArgoSyncOptions, GitOpsFleetMatrix, GitOpsTool, HelmChartReadme, HelmChartSearchHit,
    HelmInstallSpec, HelmReleaseDetail, HelmReleaseSummary, HelmRepoEntry, HelmRevisionDiff,
    HelmTemplateDryRunResult, HelmUpgradeSpec,
};
use crate::identity::{ClusterId, ObjectKey, ResourceKindRef, ResourceUid};
use crate::intelligence::{
    CloudIamReport, OpenApiSchemaDoc, OperatorMicroViewSummary, PolicyEvaluationReport,
    SecurityReportSummary, TlsCertInfo, UpgradeReadinessReport, WebhookAuditReport,
    YamlTemplateEntry,
};
use crate::logs::{LogChunk, LogStreamId, LogStreamSpec};
use crate::metrics::{
    CapacityRow, ControlPlaneHealth, KubeletNodeStats, MetricsSeries, OpenCostAllocation,
    PromQlQueryResult, PromQlQuerySpec, PrometheusAlert, RightsizingRecommendation,
};
use crate::ops::{
    AppProject, AuditHistoryItem, ConfigSnapshotDiff, ConfigSnapshotMeta, ContainerFileContent,
    ContainerFileEntry, DrainOptions, DrainReport, EphemeralContainerSpec, HttpBenchmarkResult,
    HttpBenchmarkSpec, JsonPathQueryResult, LocalDevClusterInfo, LocalDriftEntry,
    NodeTaintLabelPatch, SecretPatchEntry, SweepAllFilter, SweepAllResult,
};
use crate::portforward::{PortForwardId, PortForwardSpec, PortForwardStatus};
use crate::resource::{
    ClusterCatalogEntry, ClusterConnectionState, RbacEffectiveSummary, ResourceRecord,
};
use crate::sanitizer::{PodTriageCard, SanitizerReport};
use crate::terminal::{TerminalSessionId, TerminalSize, TerminalTarget, VtGridSnapshot};
use crate::topology::{
    ChangeTimelineEntry, NodeTopology, RbacSubjectTree, ReachabilityMatrix, TopologyGraph,
    TopologyLayoutKind, TrafficEdgeMetric, XRayTreeNode,
};
use crate::update::{UpdateProgress, UpdateSettings, UpdateState, UpdateStatusSnapshot};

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
        left: ObjectKey,
        right: ObjectKey,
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
    StartLogStream(LogStreamSpec),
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
    ListPrometheusAlerts {
        cluster_id: ClusterId,
    },
    FetchKubeletNodeStats {
        cluster_id: ClusterId,
        node_name: String,
    },
    ConfigureExternalPrometheus {
        cluster_id: ClusterId,
        config: ExternalPrometheusConfig,
        /// Optional bearer token / basic password saved strictly into OS Keychain (never TOML).
        secret_token: Option<String>,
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
    },
    DenyAiAction {
        proposal_id: String,
    },
    StartMcpServer,
    StopMcpServer,
    McpServerStatus,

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

    // Config & Keychain Persistence
    StoreNetworkProfileSecret {
        secret_ref: String,
        secret: RedactedSecret,
    },
    SaveConfig(AppConfig),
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
            | Self::HelmRollback { .. }
            | Self::HelmUninstall { .. }
            | Self::GitOpsReconcile { .. }
            | Self::GitOpsSuspend { .. } => true,
            Self::DrainNode { options, .. } => !options.dry_run,
            Self::HelmInstall(spec) => !spec.dry_run,
            Self::HelmUpgrade(spec) => !spec.dry_run,
            Self::GitOpsSync { options, .. } => !options.dry_run,
            _ => false,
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
            | Self::LoadUiWorkspaceState { cluster_id } => Some(cluster_id),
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
            | Self::GitOpsSuspend { key, .. } => Some(&key.cluster_id),
            Self::DiffResources { left, .. } => Some(&left.cluster_id),
            Self::StartLogStream(spec) => Some(&spec.cluster_id),
            Self::StartPortForward(spec) | Self::SavePortForwardPreset(spec) => {
                Some(&spec.cluster_id)
            }
            Self::HelmInstall(spec) => Some(&spec.cluster_id),
            Self::HelmUpgrade(spec) => Some(&spec.cluster_id),
            Self::RunPromQlQuery(spec) => Some(&spec.cluster_id),
            Self::OpenTerminal { target, .. } => match target {
                crate::terminal::TerminalTarget::LocalContextShell { cluster_id, .. }
                | crate::terminal::TerminalTarget::PodExec { cluster_id, .. }
                | crate::terminal::TerminalTarget::PodAttach { cluster_id, .. }
                | crate::terminal::TerminalTarget::NodeDebugShell { cluster_id, .. } => {
                    Some(cluster_id)
                }
            },
            Self::ReloadKubeconfigs
            | Self::WatchResourceKind { .. }
            | Self::SweepAllResources { .. }
            | Self::StopLogStream { .. }
            | Self::TerminalInput { .. }
            | Self::TerminalResize { .. }
            | Self::CloseTerminal { .. }
            | Self::StopPortForward { .. }
            | Self::LoadSavedPortForwards
            | Self::RunHttpBenchmark(_)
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
            | Self::CheckForUpdates { .. }
            | Self::DownloadAndStageUpdate
            | Self::ApplyStagedUpdate
            | Self::CancelUpdate
            | Self::SkipUpdateVersion { .. }
            | Self::SetUpdateSettings { .. }
            | Self::ListWasmExtensions
            | Self::SaveKeymaps { .. }
            | Self::LoadKeymaps
            | Self::StoreNetworkProfileSecret { .. }
            | Self::SaveConfig(_) => None,
        }
    }
}

/// Event streamed from `CoreBackend` back to UI / test subscribers.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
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
        key: ObjectKey,
        yaml: String,
        triage: Option<PodTriageCard>,
        used_by: Vec<ObjectKey>,
        raw_json: serde_json::Value,
    },
    SweepAllResourcesReady(SweepAllResult),
    JsonPathQueryReady(JsonPathQueryResult),
    SecretRevealed {
        key: ObjectKey,
        decoded_keys: BTreeMap<String, String>,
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
        key: ObjectKey,
        container: String,
        path: String,
        entries: Vec<ContainerFileEntry>,
    },
    ContainerFileLoaded {
        key: ObjectKey,
        container: String,
        content: ContainerFileContent,
    },
    PortForwardUpdated(PortForwardStatus),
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
    ConfigSnapshotDiffReady(ConfigSnapshotDiff),
    AppProjectsUpdated(Vec<AppProject>),

    // Helm & GitOps
    HelmReleasesUpdated {
        cluster_id: ClusterId,
        releases: Vec<HelmReleaseSummary>,
    },
    HelmReleaseDetailLoaded(Box<HelmReleaseDetail>),
    HelmRevisionDiffReady(HelmRevisionDiff),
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
    PrometheusAlertsReady {
        cluster_id: ClusterId,
        alerts: Vec<PrometheusAlert>,
    },
    KubeletNodeStatsReady(KubeletNodeStats),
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
    AiEvent(AiEvent),
    McpServerStatus(McpServerState),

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

    WarningToast(String),
    Error(AppError),
}

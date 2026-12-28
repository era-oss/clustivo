//! Transparent multiplexed [`DaemonCoreBackend`] implementing [`CoreBackend`],
//! single-flight coalesced reconnection, recovery backoff & flap circuit breaker,
//! self-update pre-swap teardown, and Always Keep-Alive GUI quit policy.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use clustivo_platform::daemon_transport::{
    DaemonEndpoint, DaemonLock, DaemonStream, connect_stream, is_daemon_child_env_set,
    is_no_daemon_env_set, is_pid_alive, remove_stale_socket_if_dead, resolve_daemon_endpoint,
    spawn_detached_daemon, startup_exe, terminate_pid,
};
use clustivo_platform::{
    LATEST_SCHEMA_VERSION, OsKeychainBackend, StandardPaths, load_config_or_default,
    open_local_file_in_os, save_config_atomic,
};
use clustivo_types::{
    AppConfig, AppError, CoreCommand, CoreEvent, DaemonClientKind, DaemonStatusInfo, ErrorKind,
    PlatformProfile, UpdateProgress, UpdateState,
};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::sync::{Mutex, Notify, OnceCell, broadcast, mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;

use crate::daemon::build_id;
use crate::daemon::protocol::{
    ClientFrame, DAEMON_PROTOCOL_VERSION, DaemonPushEvent, DaemonTopicSet, FrameWriteError,
    ServerFrame, daemon_build_mismatch_error, daemon_busy_error, is_daemon_build_mismatch_error,
    read_frame, write_frame, write_frame_typed_with_buf,
};
use crate::daemon::pubsub::DAEMON_EVENT_BUS_CAPACITY;
use crate::real::RealCoreBackend;
use crate::updater::{UpdateEngine, is_newer_version, resolve_updater_proxy_url, strip_v_prefix};
use crate::{BackendMode, CoreBackend, DaemonControl};

/// Maximum time a client waits for `CommandDone` after sending `ClientFrame::Cancel`.
pub const POST_CANCEL_DONE_GRACE: Duration = Duration::from_secs(2);

const FAILURE_BACKOFF_SCHEDULE_MS: &[u64] = &[250, 500, 1_000, 2_000, 5_000, 15_000];
const DEFAULT_FLAP_WINDOW: Duration = Duration::from_secs(15);
const DEFAULT_FLAP_THRESHOLD: usize = 5;
const DEFAULT_CIRCUIT_OPEN_DURATION: Duration = Duration::from_secs(15);
const BUILD_MISMATCH_COOLDOWN: Duration = Duration::from_secs(60);
const CLI_CONNECT_EXISTING_TIMEOUT: Duration = Duration::from_millis(500);

/// Timing parameters governing reconnect exponential backoff, flap circuit breaking, and
/// build-mismatch cooldowns.
#[derive(Clone, Copy, Debug)]
pub struct RecoveryTimings {
    pub flap_window: Duration,
    pub flap_threshold: usize,
    pub circuit_open_duration: Duration,
    pub backoff_ms: &'static [u64],
    pub build_mismatch_cooldown: Duration,
}

impl Default for RecoveryTimings {
    fn default() -> Self {
        Self {
            flap_window: DEFAULT_FLAP_WINDOW,
            flap_threshold: DEFAULT_FLAP_THRESHOLD,
            circuit_open_duration: DEFAULT_CIRCUIT_OPEN_DURATION,
            backoff_ms: FAILURE_BACKOFF_SCHEDULE_MS,
            build_mismatch_cooldown: BUILD_MISMATCH_COOLDOWN,
        }
    }
}

/// Configuration for connecting to or auto-spawning Clustivo's User-Space Daemon.
#[derive(Clone, Debug)]
pub struct DaemonClientConfig {
    pub endpoint: DaemonEndpoint,
    pub lock_path: PathBuf,
    pub client_kind: DaemonClientKind,
    pub auto_spawn: bool,
    /// Optional idle timeout passed to spawned daemons (`None` = Always Keep-Alive default).
    pub idle_timeout_secs: Option<u64>,
    pub spawn_exe: Option<PathBuf>,
    pub connect_timeout: Duration,
    pub allow_local_fallback: bool,
    pub paths: Option<StandardPaths>,
    pub timings: RecoveryTimings,
}

impl DaemonClientConfig {
    /// Creates a Keep-Alive client configuration bound to `endpoint`.
    #[must_use]
    pub fn new(endpoint: DaemonEndpoint, client_kind: DaemonClientKind) -> Self {
        let paths = StandardPaths::resolve().ok();
        let lock_path = paths
            .as_ref()
            .map(|p| endpoint.lock_path_for(p))
            .unwrap_or_else(|| fallback_lock_path(&endpoint));
        Self {
            endpoint,
            lock_path,
            client_kind,
            auto_spawn: true,
            idle_timeout_secs: None,
            spawn_exe: None,
            connect_timeout: Duration::from_secs(6),
            allow_local_fallback: false,
            paths,
            timings: RecoveryTimings::default(),
        }
    }

    /// Creates a client configuration explicitly anchored to hermetic `paths`.
    #[must_use]
    pub fn for_paths(
        paths: &StandardPaths,
        endpoint: DaemonEndpoint,
        client_kind: DaemonClientKind,
    ) -> Self {
        let lock_path = endpoint.lock_path_for(paths);
        Self {
            endpoint,
            lock_path,
            client_kind,
            auto_spawn: true,
            idle_timeout_secs: None,
            spawn_exe: None,
            connect_timeout: Duration::from_secs(6),
            allow_local_fallback: false,
            paths: Some(paths.clone()),
            timings: RecoveryTimings::default(),
        }
    }
}

fn fallback_lock_path(endpoint: &DaemonEndpoint) -> PathBuf {
    match endpoint {
        DaemonEndpoint::Unix(sock) => {
            if sock.extension().and_then(|e| e.to_str()) == Some("sock") {
                sock.with_extension("lock")
            } else {
                let mut os = sock.as_os_str().to_os_string();
                os.push(".lock");
                PathBuf::from(os)
            }
        }
        DaemonEndpoint::WindowsPipe(_) => std::env::temp_dir().join("clustivo-daemon.lock"),
    }
}

/// Exhaustive classifier deciding whether `cmd` is strictly read-only and side-effect-free so a
/// mid-flight IPC disconnect **after** dispatching the command may safely retry it once on a
/// recovered connection.
///
/// Contains **no** wildcard `_ =>` arm so every new [`CoreCommand`] variant must be explicitly
/// classified at compile time. Cluster mutations, local config/file/SQLite writes, and stateful
/// stream/tunnel/terminal operations ALWAYS return `false`.
#[must_use]
pub const fn is_idempotent_retryable_command(cmd: &CoreCommand) -> bool {
    match cmd {
        // --- Strictly read-only, idempotent queries & watches ---
        CoreCommand::ReloadKubeconfigs
        | CoreCommand::ConnectCluster { .. }
        | CoreCommand::ProbeControlPlane { .. }
        | CoreCommand::EvaluateRbac { .. }
        | CoreCommand::WatchResourceKind { .. }
        | CoreCommand::FetchResourceFull { .. }
        | CoreCommand::DiffResources { .. }
        | CoreCommand::SweepAllResources { .. }
        | CoreCommand::RunJsonPathQuery { .. }
        | CoreCommand::DryRunApplyYaml { .. }
        | CoreCommand::RevealSecret { .. }
        | CoreCommand::ListContainerFiles { .. }
        | CoreCommand::ReadContainerFile { .. }
        | CoreCommand::LoadSavedPortForwards
        | CoreCommand::BuildChangeTimeline { .. }
        | CoreCommand::BuildNodeTopology { .. }
        | CoreCommand::LoadAuditHistory { .. }
        | CoreCommand::ListConfigSnapshots { .. }
        | CoreCommand::DiffConfigSnapshots { .. }
        | CoreCommand::ListAppProjects
        | CoreCommand::ListHelmReleases { .. }
        | CoreCommand::InspectHelmRelease { .. }
        | CoreCommand::DiffHelmRevisions { .. }
        | CoreCommand::HelmListRepos
        | CoreCommand::HelmSearchCharts { .. }
        | CoreCommand::HelmFetchChartReadme { .. }
        | CoreCommand::HelmTemplateDryRun { .. }
        | CoreCommand::BuildGitOpsFleetMatrix { .. }
        | CoreCommand::RunSanitizer { .. }
        | CoreCommand::BuildTopology { .. }
        | CoreCommand::BuildXRayTree { .. }
        | CoreCommand::ComputeCapacityMatrix { .. }
        | CoreCommand::ComputeReachability { .. }
        | CoreCommand::BuildRbacSubjectTree { .. }
        | CoreCommand::PollMetrics { .. }
        | CoreCommand::RunPromQlQuery(_)
        | CoreCommand::LoadPromQlSnippets
        | CoreCommand::ListPrometheusAlerts { .. }
        | CoreCommand::FetchKubeletNodeStats { .. }
        | CoreCommand::RunUpgradeReadinessScan { .. }
        | CoreCommand::InspectTlsCerts { .. }
        | CoreCommand::AnalyzeCloudIam { .. }
        | CoreCommand::RunTrivyScan { .. }
        | CoreCommand::ListSecurityReports { .. }
        | CoreCommand::RunCustomPolicyPack { .. }
        | CoreCommand::ExportSarif { .. }
        | CoreCommand::FetchOpenApiSchema { .. }
        | CoreCommand::ListYamlTemplates { .. }
        | CoreCommand::ComputeRightsizing { .. }
        | CoreCommand::FetchOpenCostAllocation { .. }
        | CoreCommand::DiscoverCloudClusters { .. }
        | CoreCommand::ListSshConfigHosts
        | CoreCommand::ListLocalDevClusters
        | CoreCommand::ExportWorkspacePreset { .. }
        | CoreCommand::ListAiAgents
        | CoreCommand::McpServerStatus
        | CoreCommand::GetEphemeralAuthToken { .. }
        | CoreCommand::CheckForUpdates { .. }
        | CoreCommand::ListWasmExtensions
        | CoreCommand::LoadKeymaps
        | CoreCommand::LoadAliases
        | CoreCommand::FetchTrafficOverlay { .. }
        | CoreCommand::DiffLocalManifests { .. }
        | CoreCommand::InspectWebhooks { .. }
        | CoreCommand::InspectOperators { .. }
        | CoreCommand::LoadUiWorkspaceState { .. }
        | CoreCommand::ListAppErrorLogs { .. }
        | CoreCommand::GetDaemonStatus
        // F-20 read-only queries (`docs/spec-f20-p0.md` §3.2)
        | CoreCommand::ComputeYamlBlame { .. }
        | CoreCommand::ScanOrphanedResources { .. }
        | CoreCommand::InspectPolicyReports { .. }
        | CoreCommand::AnalyzeAttackPaths { .. }
        | CoreCommand::PreviewResizePodInPlace { .. }
        | CoreCommand::ComputePodStartupWaterfall { .. }
        | CoreCommand::BuildIncidents { .. }
        | CoreCommand::ComputePvcDiskUsage { .. }
        | CoreCommand::GlobalSearchAcrossClusters(_)
        // F-23 read-only queries (`docs/spec-f23-expansion.md` §3.3)
        | CoreCommand::ListTeamSyncSpaces
        | CoreCommand::PreviewTeamSyncDiff { .. }
        | CoreCommand::GetWebServerStatus
        | CoreCommand::FetchHubbleL7Flows(_)
        | CoreCommand::BuildOptimizationPlan { .. }
        | CoreCommand::ProbeLocalClusterProviders
        | CoreCommand::InspectClusterApi { .. }
        | CoreCommand::ProbeTrafficInterceptTools
        | CoreCommand::PreviewTrafficIntercept(_)
        | CoreCommand::InspectPipelines { .. }
        | CoreCommand::InspectRuntimeSecurity { .. }
        | CoreCommand::InspectFederation { .. }
        | CoreCommand::RenderTemplatePreview(_)
        | CoreCommand::DispatchWasmExtensionReadOnly(_)
        // Lens 2026 Sprints 2-3 read-only queries
        | CoreCommand::InspectAutoScaling { .. }
        | CoreCommand::InspectDeviceResources { .. }
        | CoreCommand::InspectArgoCd { .. }
        | CoreCommand::InspectFluxCd { .. }
        | CoreCommand::LoadFavorites
        // v0.2.0 read-only queries (F-21.1–F-21.8, F-22.1–F-22.4)
        | CoreCommand::BuildImageInventory { .. }
        | CoreCommand::CheckOutdatedImagesAndCharts { .. }
        | CoreCommand::RunComplianceScorecard { .. }
        | CoreCommand::AnalyzeStrandedCapacity { .. }
        | CoreCommand::LoadCustomViews
        | CoreCommand::ListCustomThemes
        | CoreCommand::InspectAiWorkloads { .. }
        | CoreCommand::GenerateAutoFixPatch { .. }
        | CoreCommand::InspectVClusterLineage { .. }
        | CoreCommand::TailContainerFile { .. }
        | CoreCommand::InspectExternalSecrets { .. }
        | CoreCommand::InspectCnpg { .. }
        | CoreCommand::InspectOpenEverest { .. }
        | CoreCommand::InspectCrossplane { .. }
        | CoreCommand::RunWhatIfSimulation(_)
        | CoreCommand::GetOtlpTracesReport
        | CoreCommand::RunDnsProbeStatic { .. }
        | CoreCommand::InspectAuthHealth { .. }
        // P0 read-only queries (`P0-2..P0-5`)
        | CoreCommand::InspectImageLayers { .. }
        | CoreCommand::CompareEnvironments(_)
        | CoreCommand::RunRcaPlaybook(_)
        | CoreCommand::InspectPodCertificateRequests { .. }
        | CoreCommand::InspectKueueAndJobSet { .. }
        // P2 read-only queries (`P2-1..P2-2`)
        | CoreCommand::ListTrustedWasmPublisherKeys
        | CoreCommand::ListBillingImports
        | CoreCommand::ReconcileBillingImport { .. } => true,

        // --- Cluster mutations, stateful sessions, local disk/SQLite/keychain/config writes ---
        CoreCommand::DisconnectCluster { .. }
        | CoreCommand::ReauthCluster { .. }
        | CoreCommand::UnwatchResourceKind { .. }
        | CoreCommand::ApplyYaml { .. }
        | CoreCommand::ScaleWorkload { .. }
        | CoreCommand::RolloutRestart { .. }
        | CoreCommand::RolloutPause { .. }
        | CoreCommand::RolloutResume { .. }
        | CoreCommand::RolloutRollback { .. }
        | CoreCommand::TriggerCronJob { .. }
        | CoreCommand::SuspendJobOrCronJob { .. }
        | CoreCommand::EvictPod { .. }
        | CoreCommand::ResizePvc { .. }
        | CoreCommand::SetDefaultIngressClass { .. }
        | CoreCommand::PatchSecretData { .. }
        | CoreCommand::DeleteResource { .. }
        | CoreCommand::ForceFinalize { .. }
        | CoreCommand::CordonNode { .. }
        | CoreCommand::UncordonNode { .. }
        | CoreCommand::DrainNode { .. }
        | CoreCommand::PatchNodeTaintsLabels { .. }
        | CoreCommand::StartLogStream(_)
        | CoreCommand::StopLogStream { .. }
        | CoreCommand::StartHubbleFlowStream(_)
        | CoreCommand::StartRuntimeSecurityStream { .. }
        | CoreCommand::OpenTerminal { .. }
        | CoreCommand::AttachPod { .. }
        | CoreCommand::AttachEphemeralContainer { .. }
        | CoreCommand::TerminalInput { .. }
        | CoreCommand::TerminalResize { .. }
        | CoreCommand::CloseTerminal { .. }
        | CoreCommand::StartPortForward(_)
        | CoreCommand::StopPortForward { .. }
        | CoreCommand::SavePortForwardPreset(_)
        | CoreCommand::DeletePortForwardPreset { .. }
        | CoreCommand::RunHttpBenchmark(_)
        | CoreCommand::SaveConfigSnapshot { .. }
        | CoreCommand::SaveAppProject(_)
        | CoreCommand::DeleteAppProject { .. }
        | CoreCommand::HelmAddRepo { .. }
        | CoreCommand::HelmUpdateRepos
        | CoreCommand::HelmInstall(_)
        | CoreCommand::HelmUpgrade(_)
        | CoreCommand::HelmRollback { .. }
        | CoreCommand::HelmUninstall { .. }
        | CoreCommand::GitOpsSync { .. }
        | CoreCommand::GitOpsReconcile { .. }
        | CoreCommand::GitOpsSuspend { .. }
        | CoreCommand::PauseKedaScaledObject { .. }
        | CoreCommand::ArgoRolloutMutate { .. }
        | CoreCommand::ArgoCdHardRefresh { .. }
        | CoreCommand::ArgoCdTerminateOperation { .. }
        | CoreCommand::FluxForceSync { .. }
        | CoreCommand::FluxPullSource { .. }
        | CoreCommand::ToggleFavorite(_)
        | CoreCommand::ExternalSecretForceRefresh { .. }
        | CoreCommand::CrossplaneMutateAnnotation { .. }
        | CoreCommand::ConfigureExternalPrometheus { .. }
        | CoreCommand::ExportServiceAccountKubeconfig { .. }
        | CoreCommand::ImportCloudCluster { .. }
        | CoreCommand::RunPluginAction { .. }
        | CoreCommand::ImportWorkspacePreset { .. }
        | CoreCommand::SendAiPrompt { .. }
        | CoreCommand::ApproveAiAction { .. }
        | CoreCommand::DenyAiAction { .. }
        | CoreCommand::StartMcpServer
        | CoreCommand::StopMcpServer
        | CoreCommand::DownloadAndStageUpdate
        | CoreCommand::ApplyStagedUpdate
        | CoreCommand::CancelUpdate
        | CoreCommand::SkipUpdateVersion { .. }
        | CoreCommand::SetUpdateSettings { .. }
        | CoreCommand::SaveKeymaps { .. }
        | CoreCommand::SaveAliases { .. }
        | CoreCommand::SavePromQlSnippets { .. }
        | CoreCommand::SaveUiWorkspaceState { .. }
        | CoreCommand::RecordAppErrorLog { .. }
        | CoreCommand::ClearAppErrorLogs { .. }
        | CoreCommand::ExportDiagnosticReport { .. }
        | CoreCommand::OpenAppLogFile
        | CoreCommand::StopDaemon
        | CoreCommand::RestartDaemon
        // F-20 mutations & state-mutating commands (`docs/spec-f20-p0.md` §3.2)
        | CoreCommand::DeleteOrphanedResources { .. }
        | CoreCommand::ResizePodInPlace { .. }
        | CoreCommand::UpdatePvcVolumeAttributesClass { .. }
        | CoreCommand::SaveClusterWorkspace(_)
        | CoreCommand::DeleteClusterWorkspace { .. }
        | CoreCommand::UnlockClusterTemporarily { .. }
        | CoreCommand::RelockCluster { .. }
        // F-23 mutations & stateful/local-write commands (`docs/spec-f23-expansion.md` §3.3)
        | CoreCommand::ConfigureTeamSync { .. }
        | CoreCommand::PullTeamSyncSpace { .. }
        | CoreCommand::PushTeamSyncSpace { .. }
        | CoreCommand::ResolveTeamSyncConflict { .. }
        | CoreCommand::StartWebServer(_)
        | CoreCommand::StopWebServer
        | CoreCommand::StopHubbleFlowStream { .. }
        | CoreCommand::CreateGitOpsPr(_)
        | CoreCommand::RunLocalClusterAction(_)
        | CoreCommand::LaunchTrafficIntercept { .. }
        | CoreCommand::StopRuntimeSecurityStream { .. }
        | CoreCommand::StartFalcoWebhookReceiver { .. }
        | CoreCommand::StopFalcoWebhookReceiver
        | CoreCommand::InstallWasmExtension(_)
        | CoreCommand::SetWasmExtensionEnabled { .. }
        | CoreCommand::RemoveWasmExtension { .. }
        | CoreCommand::StoreNetworkProfileSecret { .. }
        | CoreCommand::SaveConfig(_)
        // v0.2.0 mutations & local side-effect commands
        | CoreCommand::VeleroTriggerBackup { .. }
        | CoreCommand::FlaggerCanaryAction { .. }
        | CoreCommand::SaveCustomViews { .. }
        | CoreCommand::DownloadContainerTarArchive { .. }
        | CoreCommand::UploadContainerFile { .. }
        | CoreCommand::ExportSlicedGitOpsDirectory { .. }
        | CoreCommand::SaveCustomTheme(_)
        | CoreCommand::TestDesktopNotification { .. }
        | CoreCommand::StartOtlpReceiver { .. }
        | CoreCommand::StopOtlpReceiver
        | CoreCommand::ClearOtlpTraces
        | CoreCommand::ExportOtlpTracesJson { .. }
        | CoreCommand::RunDnsProbeActive(_)
        // P0 stateful / local-write commands (`P0-1`, `P0-3`, `P0-4`)
        | CoreCommand::SetSessionImpersonation { .. }
        | CoreCommand::ClearSessionImpersonation { .. }
        | CoreCommand::ExportCompareMatrix { .. }
        | CoreCommand::ExportRcaDossier { .. }
        // P1 / UPG / SEC-KC commands (non-retryable by default; matches RunHttpBenchmark)
        | CoreCommand::CheckHelmLiveDrift { .. }
        | CoreCommand::GetAiRoProxyAudit
        | CoreCommand::RunHttpDiagnosticBench(_)
        | CoreCommand::CheckKubeconfigPermissions
        // P2 stateful, network-refresh, or local-write commands (`P2-1..P2-3`)
        | CoreCommand::RefreshWasmCatalog { .. }
        | CoreCommand::InstallWasmFromCatalog(_)
        | CoreCommand::AddTrustedWasmPublisherKey { .. }
        | CoreCommand::RemoveTrustedWasmPublisherKey { .. }
        | CoreCommand::ImportCloudBillingCsv(_)
        | CoreCommand::DeleteBillingImport { .. }
        | CoreCommand::ExportBillingReconciliationCsv { .. }
        | CoreCommand::ExportIncidentCase(_)
        | CoreCommand::OpenIncidentCase { .. }
        | CoreCommand::CloseIncidentCase { .. } => false,
    }
}

/// Outcome returned by [`prepare_daemon_for_self_update`] before the auto-updater trampoline runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DaemonUpdatePrepOutcome {
    /// No daemon was listening on the endpoint.
    NotRunning,
    /// Running daemon acknowledged graceful shutdown and exited cleanly.
    StoppedGracefully { pid: u32 },
    /// Running daemon was stopped (with escalation if needed) under `force == true`.
    ForceStopped { pid: u32 },
}

/// Action returned by [`evaluate_gui_daemon_teardown_policy`] when the desktop GUI quits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuiDaemonQuitAction {
    /// Keep-Alive is disabled AND the daemon is completely idle; shut it down cleanly and wait.
    ShutdownAndWait,
    /// `daemon_keep_alive_on_close` is enabled (Always Keep-Alive default).
    KeepRunningPolicyEnabled,
    /// Other IPC clients (CLI / secondary window) remain connected (`connected_clients > 1`).
    KeepRunningOtherClients,
    /// One or more daemon-owned Port-Forward tunnels are active.
    KeepRunningActivePortForwards,
    /// One or more managed SSH bastion tunnels are active.
    KeepRunningActiveSshTunnels,
    /// Opt-in local MCP server is running.
    KeepRunningMcpServer,
    /// One or more RPC commands are currently executing.
    KeepRunningActiveCommands,
    /// One or more terminal sessions are active.
    KeepRunningActiveTerminals,
    /// Daemon status could not be queried within the quit timeout.
    KeepRunningStatusUnavailable,
}

/// Evaluates whether the desktop GUI should stop the background daemon when quitting.
///
/// Honors Clustivo's **Always Keep-Alive** default (`config.daemon_keep_alive_on_close = true`),
/// keeping the daemon running whenever keep-alive is enabled OR any active sessions/tunnels/clients
/// are hosted by the daemon.
#[must_use]
pub fn evaluate_gui_daemon_teardown_policy(
    config: &AppConfig,
    status: &DaemonStatusInfo,
) -> GuiDaemonQuitAction {
    if config.daemon_keep_alive_on_close || status.keep_alive_on_gui_close {
        return GuiDaemonQuitAction::KeepRunningPolicyEnabled;
    }
    if status.connected_clients > 1 {
        return GuiDaemonQuitAction::KeepRunningOtherClients;
    }
    if status.active_port_forwards > 0 {
        return GuiDaemonQuitAction::KeepRunningActivePortForwards;
    }
    if status.active_ssh_tunnels > 0 {
        return GuiDaemonQuitAction::KeepRunningActiveSshTunnels;
    }
    if status.mcp_running {
        return GuiDaemonQuitAction::KeepRunningMcpServer;
    }
    if status.active_commands > 0 {
        return GuiDaemonQuitAction::KeepRunningActiveCommands;
    }
    if status.active_terminals > 0 {
        return GuiDaemonQuitAction::KeepRunningActiveTerminals;
    }
    GuiDaemonQuitAction::ShutdownAndWait
}

/// Cleanly shuts down the daemon on GUI quit ONLY when Keep-Alive is disabled AND the daemon is
/// completely idle.
pub async fn shutdown_daemon_if_idle_on_gui_quit(
    ctrl: Arc<dyn DaemonControl>,
    config: &AppConfig,
    wait_timeout: Duration,
) -> GuiDaemonQuitAction {
    if config.daemon_keep_alive_on_close {
        return GuiDaemonQuitAction::KeepRunningPolicyEnabled;
    }
    let Ok(Ok(status)) =
        tokio::time::timeout(Duration::from_millis(200), ctrl.daemon_status()).await
    else {
        return GuiDaemonQuitAction::KeepRunningStatusUnavailable;
    };
    let action = evaluate_gui_daemon_teardown_policy(config, &status);
    if action != GuiDaemonQuitAction::ShutdownAndWait {
        return action;
    }

    let pid = ctrl.daemon_pid().or(status.pid).unwrap_or(0);
    let endpoint = ctrl.daemon_endpoint();
    if let Ok(Ok((true, _))) =
        tokio::time::timeout(Duration::from_millis(250), ctrl.request_shutdown(false)).await
    {
        drop(ensure_daemon_pid_stopped(Some(&endpoint), pid, wait_timeout, false).await);
    }
    GuiDaemonQuitAction::ShutdownAndWait
}

#[derive(Debug)]
enum PendingTerminalError {
    CommandOrServer(AppError),
    RejectedBeforeWrite(String),
    ConnectionLost(String),
}

impl From<PendingTerminalError> for AppError {
    fn from(err: PendingTerminalError) -> Self {
        match err {
            PendingTerminalError::CommandOrServer(app_err) => app_err,
            PendingTerminalError::RejectedBeforeWrite(msg) => Self::validation(msg),
            PendingTerminalError::ConnectionLost(msg) => Self::new(ErrorKind::Network, msg),
        }
    }
}

/// Per-request bounded event queue between the multiplexed IPC reader and the command forwarder.
/// Prevents unbounded memory growth under bursty streams while never blocking the IPC reader task
/// or silently dropping critical state/error events.
const CLIENT_EVENT_QUEUE_CAPACITY: usize = 512;
/// Hard safety ceiling when the queue is saturated exclusively by non-droppable critical events.
const CLIENT_EVENT_CRITICAL_CEILING: usize = CLIENT_EVENT_QUEUE_CAPACITY * 4;

struct BoundedEventQueue {
    queue: StdMutex<VecDeque<CoreEvent>>,
    closed: AtomicBool,
    dropped_stream_events: AtomicU64,
    notify: Notify,
}

impl BoundedEventQueue {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            queue: StdMutex::new(VecDeque::new()),
            closed: AtomicBool::new(false),
            dropped_stream_events: AtomicU64::new(0),
            notify: Notify::new(),
        })
    }

    fn is_droppable_stream_event(ev: &CoreEvent) -> bool {
        matches!(
            ev,
            CoreEvent::TerminalFrameUpdated { .. }
                | CoreEvent::LogChunkReceived(_)
                | CoreEvent::HubbleFlowBatchReady(_)
                | CoreEvent::OtlpTracesUpdated(_)
                | CoreEvent::RuntimeSecurityAlertsBatch { .. }
        )
    }

    fn is_critical_event(ev: &CoreEvent) -> bool {
        matches!(
            ev,
            CoreEvent::ResourceBatch { is_reset: true, .. }
                | CoreEvent::ClusterStateChanged { .. }
                | CoreEvent::Error(_)
                | CoreEvent::AppErrorLogRecorded(_)
                | CoreEvent::ConfigLoaded(_)
                | CoreEvent::DaemonStatusUpdated(_)
                | CoreEvent::CatalogUpdated(_)
                | CoreEvent::NamespacesUpdated { .. }
                | CoreEvent::DiscoveredKindsUpdated { .. }
                | CoreEvent::TerminalClosed { .. }
        )
    }

    fn push(&self, ev: CoreEvent) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        if let Ok(mut q) = self.queue.lock() {
            // Coalesce consecutive terminal frames for the same session to keep the latest frame.
            if let CoreEvent::TerminalFrameUpdated { session_id, .. } = &ev
                && let Some(CoreEvent::TerminalFrameUpdated {
                    session_id: last_sid,
                    ..
                }) = q.back()
                && last_sid == session_id
            {
                q.pop_back();
                q.push_back(ev);
                drop(q);
                self.notify.notify_one();
                return;
            }
            if q.len() >= CLIENT_EVENT_QUEUE_CAPACITY {
                if let Some(pos) = q.iter().position(Self::is_droppable_stream_event) {
                    q.remove(pos);
                    self.dropped_stream_events.fetch_add(1, Ordering::Relaxed);
                } else if Self::is_droppable_stream_event(&ev) {
                    self.dropped_stream_events.fetch_add(1, Ordering::Relaxed);
                    return;
                } else if q.len() >= CLIENT_EVENT_CRITICAL_CEILING {
                    if let Some(pos) = q.iter().position(|item| !Self::is_critical_event(item)) {
                        q.remove(pos);
                        tracing::warn!(
                            ceiling = CLIENT_EVENT_CRITICAL_CEILING,
                            "daemon client event queue hit critical ceiling; evicted oldest non-critical event"
                        );
                    } else {
                        tracing::error!(
                            ceiling = CLIENT_EVENT_CRITICAL_CEILING,
                            "daemon client event queue saturated with critical events; evicting oldest"
                        );
                        q.pop_front();
                    }
                }
            }
            q.push_back(ev);
        }
        self.notify.notify_one();
    }

    async fn pop(&self) -> Option<CoreEvent> {
        loop {
            // Register the waiter BEFORE checking `queue`/`closed` so a concurrent `close()`
            // calling `notify_waiters()` can never be missed (lost-wakeup deadlock).
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Ok(mut q) = self.queue.lock()
                && let Some(ev) = q.pop_front()
            {
                return Some(ev);
            }
            if self.closed.load(Ordering::Acquire) {
                return None;
            }
            notified.await;
        }
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }
}

enum PendingRequest {
    Execute {
        events: Arc<BoundedEventQueue>,
        done: oneshot::Sender<Result<(), PendingTerminalError>>,
    },
    Single(oneshot::Sender<Result<ServerFrame, PendingTerminalError>>),
}

struct OutboundClientFrame {
    frame: ClientFrame,
    dispatched_to_socket: Option<Arc<AtomicBool>>,
}

enum PendingWaitOutcome<T> {
    Completed(Result<T, PendingTerminalError>),
    CancelGraceTimedOut,
}

async fn await_pending_response_with_cancel<T>(
    conn: &Arc<DaemonConnection>,
    req_id: u64,
    done_rx: oneshot::Receiver<Result<T, PendingTerminalError>>,
    cancel: &CancellationToken,
    closed_err_msg: &'static str,
    post_cancel_grace: Duration,
) -> PendingWaitOutcome<T> {
    tokio::pin!(done_rx);
    tokio::select! {
        biased;
        recv = &mut done_rx => PendingWaitOutcome::Completed(match recv {
            Ok(terminal) => terminal,
            Err(_) => Err(PendingTerminalError::ConnectionLost(
                closed_err_msg.to_owned(),
            )),
        }),
        () = cancel.cancelled() => {
            let grace_res = tokio::time::timeout(post_cancel_grace, async {
                drop(
                    conn.write_tx
                        .send(OutboundClientFrame {
                            frame: ClientFrame::Cancel { req_id },
                            dispatched_to_socket: None,
                        })
                        .await,
                );
                done_rx.await
            })
            .await;

            match grace_res {
                Ok(Ok(terminal)) => PendingWaitOutcome::Completed(terminal),
                Ok(Err(_)) => PendingWaitOutcome::Completed(Err(
                    PendingTerminalError::ConnectionLost(closed_err_msg.to_owned()),
                )),
                Err(_) => {
                    let removed = conn.pending.lock().await.remove(&req_id).is_some();
                    tracing::warn!(
                        req_id,
                        removed,
                        grace_ms = post_cancel_grace.as_millis() as u64,
                        error_code = "IPC_CANCEL_GRACE_TIMEOUT",
                        "daemon did not acknowledge cancel within grace period; unblocking client"
                    );
                    PendingWaitOutcome::CancelGraceTimedOut
                }
            }
        }
    }
}

struct AbortOnDrop<T>(Option<tokio::task::JoinHandle<T>>);

impl<T> AbortOnDrop<T> {
    fn new(handle: tokio::task::JoinHandle<T>) -> Self {
        Self(Some(handle))
    }

    async fn finish(mut self) -> Result<T, tokio::task::JoinError> {
        if let Some(handle) = self.0.take() {
            handle.await
        } else {
            std::future::pending().await
        }
    }
}

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

struct DaemonConnection {
    generation: u64,
    daemon_pid: u32,
    daemon_endpoint: String,
    next_req_id: AtomicU64,
    write_tx: mpsc::Sender<OutboundClientFrame>,
    pending: Arc<Mutex<HashMap<u64, PendingRequest>>>,
    closed: CancellationToken,
}

impl DaemonConnection {
    fn alloc_req_id(&self) -> u64 {
        self.next_req_id.fetch_add(1, Ordering::SeqCst)
    }
}

enum ConnectionSlot {
    Connected(Arc<DaemonConnection>),
    LocalFallback,
    Disconnected,
}

#[derive(Clone)]
enum ConnectionAction {
    Connected(Arc<DaemonConnection>),
    LocalFallback,
}

struct ReconnectThrottle {
    timings: RecoveryTimings,
    consecutive_failures: u32,
    cooldown_until: Option<Instant>,
    recent_reconnects: VecDeque<Instant>,
    circuit_open_until: Option<Instant>,
    explicit_shutdown: bool,
}

impl ReconnectThrottle {
    fn new(timings: RecoveryTimings) -> Self {
        Self {
            timings,
            consecutive_failures: 0,
            cooldown_until: None,
            recent_reconnects: VecDeque::new(),
            circuit_open_until: None,
            explicit_shutdown: false,
        }
    }

    fn prune_recent(&mut self, now: Instant) {
        while let Some(&front) = self.recent_reconnects.front() {
            if now.saturating_duration_since(front) > self.timings.flap_window {
                self.recent_reconnects.pop_front();
            } else {
                break;
            }
        }
    }

    fn check_ready_for_reconnect(
        &mut self,
        now: Instant,
        count_flap_from_drop: bool,
    ) -> Result<(), &'static str> {
        if self.explicit_shutdown {
            return Err("daemon was explicitly shut down");
        }
        if let Some(until) = self.circuit_open_until {
            if now < until {
                return Err("daemon reconnect flap circuit breaker cooldown active");
            }
            self.circuit_open_until = None;
            self.recent_reconnects.clear();
        }
        if let Some(until) = self.cooldown_until {
            if now < until {
                return Err("daemon reconnect failure backoff cooldown active");
            }
            self.cooldown_until = None;
        }
        if count_flap_from_drop {
            self.prune_recent(now);
            if self.recent_reconnects.len() >= self.timings.flap_threshold {
                self.circuit_open_until = Some(now + self.timings.circuit_open_duration);
                tracing::warn!(
                    reconnects_in_window = self.recent_reconnects.len(),
                    cooldown_secs = self.timings.circuit_open_duration.as_secs(),
                    "daemon IPC reconnect flap circuit breaker opened"
                );
                return Err("daemon reconnect flap circuit breaker opened");
            }
        }
        Ok(())
    }

    fn record_success(&mut self, now: Instant, is_recovery: bool) {
        self.consecutive_failures = 0;
        self.cooldown_until = None;
        self.circuit_open_until = None;
        if is_recovery {
            self.prune_recent(now);
            self.recent_reconnects.push_back(now);
        }
    }

    fn record_failure(&mut self, now: Instant, err: &AppError) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let delay = if is_daemon_build_mismatch_error(err) {
            self.timings.build_mismatch_cooldown
        } else {
            let idx = (self.consecutive_failures as usize)
                .saturating_sub(1)
                .min(self.timings.backoff_ms.len().saturating_sub(1));
            Duration::from_millis(self.timings.backoff_ms[idx])
        };
        self.cooldown_until = Some(now + delay);
    }

    fn reset_explicit_shutdown(&mut self) {
        self.explicit_shutdown = false;
        self.consecutive_failures = 0;
        self.cooldown_until = None;
        self.circuit_open_until = None;
    }
}

struct ClearReconnectJoinGuard {
    session: Arc<DaemonSessionManager>,
}

impl Drop for ClearReconnectJoinGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.session.reconnect_join.lock() {
            *guard = None;
        }
    }
}

type ReconnectJoinRx = watch::Receiver<Option<Result<ConnectionAction, AppError>>>;

struct HandshakeSuccess {
    stream: DaemonStream,
    pid: u32,
    endpoint: String,
    profile: PlatformProfile,
    config: AppConfig,
    paths: StandardPaths,
}

enum HandshakeAttemptError {
    Transport(std::io::Error),
    Rejected {
        reason: String,
        build_mismatch: bool,
        daemon_version: String,
        daemon_schema_version: u32,
        pid: u32,
        active_commands: usize,
        active_port_forwards: usize,
    },
    Protocol(AppError),
}

impl HandshakeAttemptError {
    fn into_app_error(self) -> AppError {
        match self {
            Self::Transport(err) => AppError::new(ErrorKind::Network, err.to_string()),
            Self::Rejected {
                reason,
                build_mismatch: true,
                ..
            } => daemon_build_mismatch_error(reason),
            Self::Rejected {
                reason,
                build_mismatch: false,
                ..
            } => AppError::unsupported(reason),
            Self::Protocol(err) => err,
        }
    }
}

fn is_connect_missing_or_refused(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::NotFound
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionReset
    )
}

async fn connect_and_handshake(
    endpoint: &DaemonEndpoint,
    client_kind: DaemonClientKind,
    expected_build_id: &str,
    allow_build_mismatch: bool,
) -> Result<HandshakeSuccess, HandshakeAttemptError> {
    let mut stream = connect_stream(endpoint)
        .await
        .map_err(HandshakeAttemptError::Transport)?;

    let hello = ClientFrame::Hello {
        protocol_version: DAEMON_PROTOCOL_VERSION,
        client_kind,
        app_version: env!("CARGO_PKG_VERSION").to_owned(),
        build_id: expected_build_id.to_owned(),
        schema_version: LATEST_SCHEMA_VERSION,
        allow_build_mismatch,
    };
    write_frame(&mut stream, &hello)
        .await
        .map_err(HandshakeAttemptError::Protocol)?;

    let mut reader = BufReader::new(&mut stream);
    let reply = read_frame::<_, ServerFrame>(&mut reader)
        .await
        .map_err(HandshakeAttemptError::Protocol)?
        .ok_or_else(|| {
            HandshakeAttemptError::Protocol(AppError::new(
                ErrorKind::Network,
                "daemon closed connection during Hello handshake",
            ))
        })?;
    drop(reader);

    match reply {
        ServerFrame::HelloAck {
            protocol_version,
            pid,
            endpoint,
            profile,
            config,
            paths,
            ..
        } => {
            if protocol_version != DAEMON_PROTOCOL_VERSION {
                return Err(HandshakeAttemptError::Protocol(AppError::unsupported(
                    format!(
                        "daemon protocol mismatch: server={protocol_version}, client={DAEMON_PROTOCOL_VERSION}"
                    ),
                )));
            }
            Ok(HandshakeSuccess {
                stream,
                pid,
                endpoint,
                profile: *profile,
                config: *config,
                paths: *paths,
            })
        }
        ServerFrame::HelloReject {
            reason,
            build_mismatch,
            daemon_version,
            daemon_schema_version,
            pid,
            active_commands,
            active_port_forwards,
            ..
        } => Err(HandshakeAttemptError::Rejected {
            reason,
            build_mismatch,
            daemon_version,
            daemon_schema_version,
            pid,
            active_commands,
            active_port_forwards,
        }),
        ServerFrame::Error { message, error, .. } => Err(HandshakeAttemptError::Protocol(
            error.unwrap_or_else(|| AppError::new(ErrorKind::Network, message)),
        )),
        other => Err(HandshakeAttemptError::Protocol(AppError::validation(
            format!("unexpected handshake response frame from daemon: {other:?}"),
        ))),
    }
}

fn is_daemon_newer_than_client(daemon_version: &str, daemon_schema_version: u32) -> bool {
    daemon_schema_version > LATEST_SCHEMA_VERSION
        || is_newer_version(env!("CARGO_PKG_VERSION"), daemon_version)
}

async fn establish_handshake_with_config(
    config: &DaemonClientConfig,
    expected_build_id: &str,
) -> Result<HandshakeSuccess, AppError> {
    // 1. Fast path: try connecting directly to an already-running daemon.
    match connect_and_handshake(
        &config.endpoint,
        config.client_kind,
        expected_build_id,
        false,
    )
    .await
    {
        Ok(ok) => return Ok(ok),
        Err(HandshakeAttemptError::Rejected {
            reason,
            build_mismatch: true,
            daemon_version,
            daemon_schema_version,
            active_commands,
            active_port_forwards,
            ..
        }) => {
            if is_daemon_newer_than_client(&daemon_version, daemon_schema_version)
                || !config.auto_spawn
                || active_commands > 0
                || active_port_forwards > 0
            {
                return Err(daemon_build_mismatch_error(reason));
            }
            // Older/different same-version idle daemon — fall through under DaemonLock to recycle.
        }
        Err(HandshakeAttemptError::Rejected {
            reason,
            build_mismatch: false,
            ..
        }) => return Err(AppError::unsupported(reason)),
        Err(HandshakeAttemptError::Protocol(err)) => {
            if !config.auto_spawn {
                return Err(err);
            }
        }
        Err(HandshakeAttemptError::Transport(io_err)) => {
            if !config.auto_spawn {
                return Err(AppError::new(ErrorKind::Network, io_err.to_string()));
            }
        }
    }

    // 2. Slow path: serialize spawn attempts across concurrent clients via DaemonLock + TOCTOU recheck.
    let _lock = DaemonLock::acquire_with_timeout(&config.lock_path, config.connect_timeout).await?;

    match connect_and_handshake(
        &config.endpoint,
        config.client_kind,
        expected_build_id,
        false,
    )
    .await
    {
        Ok(ok) => return Ok(ok),
        Err(HandshakeAttemptError::Rejected {
            reason,
            build_mismatch: true,
            daemon_version,
            daemon_schema_version,
            active_commands,
            active_port_forwards,
            ..
        }) => {
            if is_daemon_newer_than_client(&daemon_version, daemon_schema_version)
                || active_commands > 0
                || active_port_forwards > 0
            {
                return Err(daemon_build_mismatch_error(reason));
            }
            // Recycle idle older daemon cleanly before spawning current build.
            let _outcome = prepare_daemon_for_self_update_endpoint(&config.endpoint, false).await?;
        }
        Err(HandshakeAttemptError::Rejected {
            reason,
            build_mismatch: false,
            ..
        }) => return Err(AppError::unsupported(reason)),
        Err(HandshakeAttemptError::Transport(_) | HandshakeAttemptError::Protocol(_)) => {}
    }

    remove_stale_socket_if_dead(&config.endpoint);

    let exe = config.spawn_exe.clone().unwrap_or_else(startup_exe);
    let mut args: Vec<String> = vec![
        "--daemon".to_owned(),
        "--daemon-socket".to_owned(),
        config.endpoint.to_string(),
    ];
    if let Some(secs) = config.idle_timeout_secs {
        args.push("--idle-timeout".to_owned());
        args.push(secs.to_string());
    }
    let spawned_pid = spawn_detached_daemon(&exe, &args, Some(&config.endpoint))?;
    tracing::debug!(
        pid = spawned_pid,
        endpoint = %config.endpoint,
        "spawned detached Clustivo daemon; polling readiness"
    );

    // Exponential readiness poll: 10, 20, 40, 80, 160, 200 ms up to connect_timeout.
    let deadline = Instant::now() + config.connect_timeout;
    let schedule_ms: &[u64] = &[10, 20, 40, 80, 160, 200];
    let mut attempt: usize = 0;
    loop {
        match connect_and_handshake(
            &config.endpoint,
            config.client_kind,
            expected_build_id,
            false,
        )
        .await
        {
            Ok(ok) => return Ok(ok),
            Err(err) => {
                if Instant::now() >= deadline {
                    return Err(err.into_app_error());
                }
                let delay_ms = schedule_ms[attempt.min(schedule_ms.len().saturating_sub(1))];
                attempt = attempt.saturating_add(1);
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
        }
    }
}

struct DaemonSessionManager {
    config: DaemonClientConfig,
    expected_build_id: String,
    profile: PlatformProfile,
    paths: StandardPaths,
    cached_config: Arc<RwLock<AppConfig>>,
    backend_shutdown: CancellationToken,
    last_daemon_pid: AtomicU32,
    next_generation: AtomicU64,
    slot: Arc<RwLock<ConnectionSlot>>,
    reconnect_exec_lock: Mutex<()>,
    reconnect_join: StdMutex<Option<ReconnectJoinRx>>,
    throttle: StdMutex<ReconnectThrottle>,
    local_fallback: OnceCell<Arc<RealCoreBackend>>,
    push_tx: broadcast::Sender<DaemonPushEvent>,
    subscribed_topics: RwLock<DaemonTopicSet>,
}

impl DaemonSessionManager {
    fn from_handshake(
        client_config: DaemonClientConfig,
        expected_build_id: String,
        hs: HandshakeSuccess,
    ) -> Arc<Self> {
        let (push_tx, _push_rx) = broadcast::channel(DAEMON_EVENT_BUS_CAPACITY);
        let timings = client_config.timings;
        let manager = Arc::new(Self {
            config: client_config,
            expected_build_id,
            profile: hs.profile,
            paths: hs.paths,
            cached_config: Arc::new(RwLock::new(hs.config)),
            backend_shutdown: CancellationToken::new(),
            last_daemon_pid: AtomicU32::new(hs.pid),
            next_generation: AtomicU64::new(1),
            slot: Arc::new(RwLock::new(ConnectionSlot::Disconnected)),
            reconnect_exec_lock: Mutex::new(()),
            reconnect_join: StdMutex::new(None),
            throttle: StdMutex::new(ReconnectThrottle::new(timings)),
            local_fallback: OnceCell::new(),
            push_tx,
            subscribed_topics: RwLock::new(DaemonTopicSet::EMPTY),
        });
        let conn = manager.spawn_connection_tasks(hs.stream, hs.pid, hs.endpoint);
        if let Ok(mut guard) = manager.slot.write() {
            *guard = ConnectionSlot::Connected(conn);
        }
        manager
    }

    fn spawn_connection_tasks(
        &self,
        stream: DaemonStream,
        daemon_pid: u32,
        daemon_endpoint: String,
    ) -> Arc<DaemonConnection> {
        let generation = self.next_generation.fetch_add(1, Ordering::SeqCst);
        let (read_half, mut write_half) = tokio::io::split(stream);
        let (write_tx, mut write_rx) = mpsc::channel::<OutboundClientFrame>(256);
        let pending: Arc<Mutex<HashMap<u64, PendingRequest>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let closed = self.backend_shutdown.child_token();

        let conn = Arc::new(DaemonConnection {
            generation,
            daemon_pid,
            daemon_endpoint,
            next_req_id: AtomicU64::new(1),
            write_tx,
            pending: Arc::clone(&pending),
            closed: closed.clone(),
        });

        let writer_closed = closed.clone();
        let writer_pending = Arc::clone(&pending);
        tokio::spawn(async move {
            let mut scratch = Vec::with_capacity(4096);
            loop {
                let next = tokio::select! {
                    biased;
                    () = writer_closed.cancelled() => break,
                    item = write_rx.recv() => item,
                };
                let Some(outbound) = next else {
                    break;
                };
                let req_id_opt = outbound.frame.req_id();
                if let Some(flag) = &outbound.dispatched_to_socket {
                    flag.store(true, Ordering::SeqCst);
                }
                match write_frame_typed_with_buf(&mut write_half, &outbound.frame, &mut scratch)
                    .await
                {
                    Ok(()) => {}
                    Err(FrameWriteError::RejectedBeforeWrite(reason)) => {
                        if let Some(flag) = &outbound.dispatched_to_socket {
                            flag.store(false, Ordering::SeqCst);
                        }
                        if let Some(req_id) = req_id_opt
                            && let Some(entry) = writer_pending.lock().await.remove(&req_id)
                        {
                            fail_pending_entry(
                                entry,
                                PendingTerminalError::RejectedBeforeWrite(reason),
                            );
                        }
                    }
                    Err(FrameWriteError::Transport(io_err)) => {
                        tracing::debug!(%io_err, "daemon client transport write failed");
                        writer_closed.cancel();
                        break;
                    }
                }
            }
            drop(write_half.shutdown().await);
        });

        let reader_closed = closed.clone();
        let reader_pending = Arc::clone(&pending);
        let reader_push_tx = self.push_tx.clone();
        let weak_slot = Arc::downgrade(&self.slot);
        tokio::spawn(async move {
            let mut reader = BufReader::new(read_half);
            let close_reason = loop {
                let res = tokio::select! {
                    biased;
                    () = reader_closed.cancelled() => break "daemon IPC connection closed".to_owned(),
                    frame = read_frame::<_, ServerFrame>(&mut reader) => frame,
                };
                match res {
                    Ok(Some(frame)) => {
                        dispatch_server_frame(frame, &reader_pending, &reader_push_tx).await;
                    }
                    Ok(None) => {
                        break "daemon closed IPC stream (EOF)".to_owned();
                    }
                    Err(err) => {
                        break format!("daemon IPC read error: {err}");
                    }
                }
            };

            reader_closed.cancel();
            {
                let mut map = reader_pending.lock().await;
                for (_, entry) in map.drain() {
                    fail_pending_entry(
                        entry,
                        PendingTerminalError::ConnectionLost(close_reason.clone()),
                    );
                }
            }
            if let Some(slot) = weak_slot.upgrade()
                && let Ok(mut guard) = slot.write()
                && matches!(&*guard, ConnectionSlot::Connected(c) if c.generation == generation)
            {
                *guard = ConnectionSlot::Disconnected;
            }
        });

        conn
    }

    fn current_connected(&self) -> Option<Arc<DaemonConnection>> {
        let guard = self.slot.read().ok()?;
        match &*guard {
            ConnectionSlot::Connected(conn) if !conn.closed.is_cancelled() => {
                Some(Arc::clone(conn))
            }
            _ => None,
        }
    }

    fn is_in_local_fallback(&self) -> bool {
        self.slot
            .read()
            .ok()
            .is_some_and(|g| matches!(&*g, ConnectionSlot::LocalFallback))
    }

    fn mark_explicit_shutdown(&self) {
        if let Ok(mut throttle) = self.throttle.lock() {
            throttle.explicit_shutdown = true;
        }
        if let Ok(mut guard) = self.slot.write() {
            if let ConnectionSlot::Connected(conn) = &*guard {
                conn.closed.cancel();
            }
            *guard = ConnectionSlot::Disconnected;
        }
    }

    async fn get_or_init_local_fallback(&self) -> Result<Arc<RealCoreBackend>, AppError> {
        let paths = self.paths.clone();
        self.local_fallback
            .get_or_try_init(|| async move {
                let backend = tokio::task::spawn_blocking(move || {
                    RealCoreBackend::new_with_paths(paths, Arc::new(OsKeychainBackend))
                })
                .await
                .map_err(|err| {
                    AppError::internal(format!("local fallback backend init failed: {err}"))
                })??;
                Ok(Arc::new(backend))
            })
            .await
            .map(Arc::clone)
    }

    async fn ensure_connection(
        self: &Arc<Self>,
        is_drop_recovery: bool,
    ) -> Result<ConnectionAction, AppError> {
        if let Some(conn) = self.current_connected() {
            return Ok(ConnectionAction::Connected(conn));
        }

        // Single-flight coalescing: if another task is already reconnecting, join its result!
        // Retry once if the leader was cancelled/dropped before publishing an outcome.
        for attempt in 0..2_u8 {
            let existing_rx = self
                .reconnect_join
                .lock()
                .ok()
                .and_then(|g| g.as_ref().cloned());
            let Some(mut rx) = existing_rx else {
                break;
            };
            let waited = rx.wait_for(|opt| opt.is_some()).await.map(|g| g.clone());
            match waited {
                Ok(Some(res)) => return res,
                Ok(None) => break,
                Err(_) if attempt == 0 => {
                    if let Some(conn) = self.current_connected() {
                        return Ok(ConnectionAction::Connected(conn));
                    }
                    tokio::task::yield_now().await;
                }
                Err(_) => {
                    return Err(AppError::new(
                        ErrorKind::Network,
                        "daemon reconnect waiter dropped",
                    ));
                }
            }
        }

        let _exec_guard = self.reconnect_exec_lock.lock().await;
        if let Some(conn) = self.current_connected() {
            return Ok(ConnectionAction::Connected(conn));
        }

        let (join_tx, join_rx) = watch::channel::<Option<Result<ConnectionAction, AppError>>>(None);
        if let Ok(mut guard) = self.reconnect_join.lock() {
            *guard = Some(join_rx);
        }
        let _clear_guard = ClearReconnectJoinGuard {
            session: Arc::clone(self),
        };

        let now = Instant::now();
        let throttle_check = self.throttle.lock().map_or(Ok(()), |mut t| {
            t.check_ready_for_reconnect(now, is_drop_recovery)
        });

        let result = match throttle_check {
            Err(reason) => {
                if self.config.allow_local_fallback {
                    if let Ok(mut slot) = self.slot.write() {
                        *slot = ConnectionSlot::LocalFallback;
                    }
                    Ok(ConnectionAction::LocalFallback)
                } else {
                    Err(AppError::new(ErrorKind::Network, reason))
                }
            }
            Ok(()) => {
                match establish_handshake_with_config(&self.config, &self.expected_build_id).await {
                    Ok(hs) => {
                        let pid = hs.pid;
                        let endpoint = hs.endpoint.clone();
                        if let Ok(mut cfg_guard) = self.cached_config.write() {
                            *cfg_guard = hs.config.clone();
                        }
                        self.last_daemon_pid.store(pid, Ordering::SeqCst);
                        let conn = self.spawn_connection_tasks(hs.stream, pid, endpoint);
                        let shutting_down = self.backend_shutdown.is_cancelled()
                            || self.throttle.lock().is_ok_and(|t| t.explicit_shutdown);
                        if shutting_down {
                            conn.closed.cancel();
                            Err(AppError::new(
                                ErrorKind::Cancelled,
                                "daemon client shut down during reconnect handshake",
                            ))
                        } else {
                            if let Ok(mut slot) = self.slot.write() {
                                *slot = ConnectionSlot::Connected(Arc::clone(&conn));
                            }
                            if let Ok(mut throttle) = self.throttle.lock() {
                                throttle.record_success(Instant::now(), is_drop_recovery);
                            }
                            // Auto re-subscribe active Pub/Sub topics on recovered connection.
                            let topics = self
                                .subscribed_topics
                                .read()
                                .map(|g| *g)
                                .unwrap_or(DaemonTopicSet::EMPTY);
                            if !topics.is_empty() {
                                let req_id = conn.alloc_req_id();
                                drop(
                                    conn.write_tx
                                        .send(OutboundClientFrame {
                                            frame: ClientFrame::SubscribeEvents { req_id, topics },
                                            dispatched_to_socket: None,
                                        })
                                        .await,
                                );
                            }
                            Ok(ConnectionAction::Connected(conn))
                        }
                    }
                    Err(err) => {
                        if let Ok(mut throttle) = self.throttle.lock() {
                            throttle.record_failure(Instant::now(), &err);
                        }
                        if self.config.allow_local_fallback {
                            tracing::warn!(
                                %err,
                                "daemon reconnect failed; falling back to local standalone backend"
                            );
                            if let Ok(mut slot) = self.slot.write() {
                                *slot = ConnectionSlot::LocalFallback;
                            }
                            Ok(ConnectionAction::LocalFallback)
                        } else {
                            Err(err)
                        }
                    }
                }
            }
        };

        join_tx.send_replace(Some(result.clone()));
        result
    }

    async fn send_single_request(
        &self,
        conn: &Arc<DaemonConnection>,
        frame: ClientFrame,
    ) -> Result<ServerFrame, PendingTerminalError> {
        let req_id = frame.req_id().ok_or_else(|| {
            PendingTerminalError::CommandOrServer(AppError::internal(
                "single daemon request missing req_id",
            ))
        })?;
        let (tx, rx) = oneshot::channel();
        conn.pending
            .lock()
            .await
            .insert(req_id, PendingRequest::Single(tx));
        if conn
            .write_tx
            .send(OutboundClientFrame {
                frame,
                dispatched_to_socket: None,
            })
            .await
            .is_err()
        {
            conn.pending.lock().await.remove(&req_id);
            return Err(PendingTerminalError::ConnectionLost(
                "daemon IPC writer channel closed".to_owned(),
            ));
        }
        rx.await.map_err(|_| {
            PendingTerminalError::ConnectionLost("daemon IPC closed awaiting response".to_owned())
        })?
    }

    async fn execute_remote_once(
        conn: &Arc<DaemonConnection>,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: &CancellationToken,
    ) -> Result<(), (PendingTerminalError, bool)> {
        let req_id = conn.alloc_req_id();
        let ev_queue = BoundedEventQueue::new();
        let ev_queue_fwd = Arc::clone(&ev_queue);
        let (done_tx, done_rx) = oneshot::channel::<Result<(), PendingTerminalError>>();
        conn.pending.lock().await.insert(
            req_id,
            PendingRequest::Execute {
                events: ev_queue,
                done: done_tx,
            },
        );

        let dispatched = Arc::new(AtomicBool::new(false));
        let fwd_cancel = cancel.clone();
        let forwarder = AbortOnDrop::new(tokio::spawn(async move {
            while let Some(ev) = ev_queue_fwd.pop().await {
                let sent = tokio::select! {
                    biased;
                    () = fwd_cancel.cancelled() => false,
                    res = events.send(ev) => res.is_ok(),
                };
                if !sent {
                    break;
                }
            }
        }));

        if conn
            .write_tx
            .send(OutboundClientFrame {
                frame: ClientFrame::Execute {
                    req_id,
                    command: Box::new(cmd),
                },
                dispatched_to_socket: Some(Arc::clone(&dispatched)),
            })
            .await
            .is_err()
        {
            conn.pending.lock().await.remove(&req_id);
            return Err((
                PendingTerminalError::ConnectionLost("daemon IPC writer closed".to_owned()),
                dispatched.load(Ordering::SeqCst),
            ));
        }

        let outcome = await_pending_response_with_cancel(
            conn,
            req_id,
            done_rx,
            cancel,
            "daemon IPC closed while command was in flight",
            POST_CANCEL_DONE_GRACE,
        )
        .await;

        let was_dispatched = dispatched.load(Ordering::SeqCst);
        match outcome {
            PendingWaitOutcome::CancelGraceTimedOut => Err((
                PendingTerminalError::CommandOrServer(AppError::cancelled()),
                was_dispatched,
            )),
            PendingWaitOutcome::Completed(Ok(())) => {
                drop(tokio::time::timeout(Duration::from_secs(2), forwarder.finish()).await);
                Ok(())
            }
            PendingWaitOutcome::Completed(Err(err)) => {
                drop(tokio::time::timeout(Duration::from_millis(200), forwarder.finish()).await);
                Err((err, was_dispatched))
            }
        }
    }

    async fn watch_catalog_remote(
        conn: &Arc<DaemonConnection>,
        events: mpsc::Sender<CoreEvent>,
        cancel: &CancellationToken,
    ) -> Result<(), PendingTerminalError> {
        let req_id = conn.alloc_req_id();
        let ev_queue = BoundedEventQueue::new();
        let ev_queue_fwd = Arc::clone(&ev_queue);
        let (done_tx, done_rx) = oneshot::channel::<Result<(), PendingTerminalError>>();
        conn.pending.lock().await.insert(
            req_id,
            PendingRequest::Execute {
                events: ev_queue,
                done: done_tx,
            },
        );
        let fwd_cancel = cancel.clone();
        let forwarder = AbortOnDrop::new(tokio::spawn(async move {
            while let Some(ev) = ev_queue_fwd.pop().await {
                let sent = tokio::select! {
                    biased;
                    () = fwd_cancel.cancelled() => false,
                    res = events.send(ev) => res.is_ok(),
                };
                if !sent {
                    break;
                }
            }
        }));

        if conn
            .write_tx
            .send(OutboundClientFrame {
                frame: ClientFrame::WatchCatalog { req_id },
                dispatched_to_socket: None,
            })
            .await
            .is_err()
        {
            conn.pending.lock().await.remove(&req_id);
            return Err(PendingTerminalError::ConnectionLost(
                "daemon IPC writer closed".to_owned(),
            ));
        }

        let outcome = await_pending_response_with_cancel(
            conn,
            req_id,
            done_rx,
            cancel,
            "daemon IPC closed while watching kubeconfig catalog",
            POST_CANCEL_DONE_GRACE,
        )
        .await;
        drop(tokio::time::timeout(Duration::from_millis(200), forwarder.finish()).await);
        match outcome {
            PendingWaitOutcome::CancelGraceTimedOut => {
                Err(PendingTerminalError::CommandOrServer(AppError::cancelled()))
            }
            PendingWaitOutcome::Completed(res) => res,
        }
    }

    fn standalone_status_snapshot(&self) -> DaemonStatusInfo {
        let cfg = self
            .cached_config
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        DaemonStatusInfo {
            running: false,
            pid: None,
            protocol_version: DAEMON_PROTOCOL_VERSION,
            app_version: env!("CARGO_PKG_VERSION").to_owned(),
            build_id: build_id().to_owned(),
            endpoint: self.config.endpoint.to_string(),
            keep_alive_on_gui_close: cfg.daemon_keep_alive_on_close,
            ..DaemonStatusInfo::default()
        }
    }
}

#[async_trait]
impl DaemonControl for DaemonSessionManager {
    async fn daemon_status(&self) -> Result<DaemonStatusInfo, AppError> {
        let Some(conn) = self.current_connected() else {
            return Ok(self.standalone_status_snapshot());
        };
        let req_id = conn.alloc_req_id();
        match self
            .send_single_request(&conn, ClientFrame::GetStatus { req_id })
            .await
        {
            Ok(ServerFrame::Status { status, .. }) => Ok(status),
            Ok(ServerFrame::Error { message, error, .. }) => {
                Err(error.unwrap_or_else(|| AppError::internal(message)))
            }
            Ok(other) => Err(AppError::validation(format!(
                "unexpected response to GetStatus: {other:?}"
            ))),
            Err(err) => Err(AppError::from(err)),
        }
    }

    async fn request_shutdown(&self, force: bool) -> Result<(bool, String), AppError> {
        let Some(conn) = self.current_connected() else {
            return Ok((true, "daemon not connected".to_owned()));
        };
        let req_id = conn.alloc_req_id();
        match self
            .send_single_request(&conn, ClientFrame::DaemonShutdown { req_id, force })
            .await
        {
            Ok(ServerFrame::ShutdownAck {
                accepted, reason, ..
            }) => {
                if accepted {
                    self.mark_explicit_shutdown();
                }
                Ok((accepted, reason))
            }
            Ok(ServerFrame::Error { message, error, .. }) => {
                Err(error.unwrap_or_else(|| AppError::internal(message)))
            }
            Ok(other) => Err(AppError::validation(format!(
                "unexpected response to DaemonShutdown: {other:?}"
            ))),
            Err(err) => Err(AppError::from(err)),
        }
    }

    async fn restart_daemon(&self) -> Result<DaemonStatusInfo, AppError> {
        let _exec_guard = self.reconnect_exec_lock.lock().await;
        let endpoint = self.config.endpoint.clone();
        let _outcome = prepare_daemon_for_self_update_endpoint(&endpoint, true).await?;
        if let Ok(mut throttle) = self.throttle.lock() {
            throttle.reset_explicit_shutdown();
        }
        let mut restart_cfg = self.config.clone();
        restart_cfg.auto_spawn = true;
        let hs = establish_handshake_with_config(&restart_cfg, &self.expected_build_id).await?;
        let pid = hs.pid;
        let ep_str = hs.endpoint.clone();
        if let Ok(mut cfg) = self.cached_config.write() {
            *cfg = hs.config.clone();
        }
        self.last_daemon_pid.store(pid, Ordering::SeqCst);
        let conn = self.spawn_connection_tasks(hs.stream, pid, ep_str);
        if let Ok(mut slot) = self.slot.write() {
            if let ConnectionSlot::Connected(prev) = &*slot {
                prev.closed.cancel();
            }
            *slot = ConnectionSlot::Connected(Arc::clone(&conn));
        }
        if let Ok(mut throttle) = self.throttle.lock() {
            throttle.record_success(Instant::now(), false);
        }
        // Re-subscribe active Pub/Sub topics on the replacement connection (`DR-14`).
        let topics = self
            .subscribed_topics
            .read()
            .map(|g| *g)
            .unwrap_or(DaemonTopicSet::EMPTY);
        if !topics.is_empty() {
            let req_id = conn.alloc_req_id();
            drop(
                conn.write_tx
                    .send(OutboundClientFrame {
                        frame: ClientFrame::SubscribeEvents { req_id, topics },
                        dispatched_to_socket: None,
                    })
                    .await,
            );
        }
        drop(_exec_guard);
        self.daemon_status().await
    }

    async fn subscribe_events(
        &self,
        topics: DaemonTopicSet,
    ) -> Result<broadcast::Receiver<DaemonPushEvent>, AppError> {
        let rx = self.push_tx.subscribe();
        let requested = if topics.is_empty() {
            DaemonTopicSet::all()
        } else {
            topics
        };
        if let Ok(mut guard) = self.subscribed_topics.write() {
            *guard = guard.union(requested);
        }
        let Some(conn) = self.current_connected() else {
            return Ok(rx);
        };
        let req_id = conn.alloc_req_id();
        match self
            .send_single_request(
                &conn,
                ClientFrame::SubscribeEvents {
                    req_id,
                    topics: requested,
                },
            )
            .await
        {
            Ok(ServerFrame::SubscriptionAck { .. }) => Ok(rx),
            Ok(ServerFrame::Error { message, error, .. }) => {
                Err(error.unwrap_or_else(|| AppError::internal(message)))
            }
            Ok(other) => Err(AppError::validation(format!(
                "unexpected response to SubscribeEvents: {other:?}"
            ))),
            Err(err) => Err(AppError::from(err)),
        }
    }

    fn daemon_endpoint(&self) -> DaemonEndpoint {
        self.config.endpoint.clone()
    }

    fn daemon_pid(&self) -> Option<u32> {
        let pid = self.last_daemon_pid.load(Ordering::SeqCst);
        (pid != 0).then_some(pid)
    }
}

fn fail_pending_entry(entry: PendingRequest, err: PendingTerminalError) {
    match entry {
        PendingRequest::Execute { events, done } => {
            events.close();
            drop(done.send(Err(err)));
        }
        PendingRequest::Single(tx) => {
            drop(tx.send(Err(err)));
        }
    }
}

async fn dispatch_server_frame(
    frame: ServerFrame,
    pending: &Arc<Mutex<HashMap<u64, PendingRequest>>>,
    push_tx: &broadcast::Sender<DaemonPushEvent>,
) {
    match frame {
        ServerFrame::CommandEvent { req_id, event } => {
            let guard = pending.lock().await;
            if let Some(PendingRequest::Execute { events, .. }) = guard.get(&req_id) {
                events.push(*event);
            }
        }
        ServerFrame::CommandDone { req_id, ok, error } => {
            let removed = pending.lock().await.remove(&req_id);
            if let Some(PendingRequest::Execute { events, done }) = removed {
                events.close();
                let res = if ok {
                    Ok(())
                } else {
                    Err(PendingTerminalError::CommandOrServer(error.unwrap_or_else(
                        || AppError::internal("daemon command failed"),
                    )))
                };
                drop(done.send(res));
            }
        }
        ServerFrame::PushEvent {
            seq,
            dropped,
            payload,
        } => {
            drop(push_tx.send(DaemonPushEvent {
                seq,
                dropped,
                payload: Arc::unwrap_or_clone(payload),
            }));
        }
        frame @ (ServerFrame::Status { .. }
        | ServerFrame::ShutdownAck { .. }
        | ServerFrame::SubscriptionAck { .. }
        | ServerFrame::Pong { .. }) => {
            if let Some(req_id) = frame.req_id()
                && let Some(PendingRequest::Single(tx)) = pending.lock().await.remove(&req_id)
            {
                drop(tx.send(Ok(frame)));
            }
        }
        ServerFrame::Error {
            req_id: Some(req_id),
            message,
            error,
        } => {
            if let Some(entry) = pending.lock().await.remove(&req_id) {
                let app_err = error.unwrap_or_else(|| AppError::internal(message));
                fail_pending_entry(entry, PendingTerminalError::CommandOrServer(app_err));
            }
        }
        ServerFrame::Error {
            req_id: None,
            message,
            ..
        } => {
            tracing::warn!(%message, "unsolicited daemon server error frame");
        }
        ServerFrame::HelloAck { .. } | ServerFrame::HelloReject { .. } => {}
    }
}

/// Transparent [`CoreBackend`] implementation routing commands over local IPC to [`DaemonServer`],
/// while executing `F-17` auto-updater and local desktop UI commands client-side.
pub struct DaemonCoreBackend {
    session: Arc<DaemonSessionManager>,
    local_updater: Arc<UpdateEngine>,
}

impl DaemonCoreBackend {
    fn from_handshake(
        config: DaemonClientConfig,
        expected_build_id: String,
        hs: HandshakeSuccess,
    ) -> Self {
        let local_updater = Arc::new(UpdateEngine::new(&hs.profile));
        let session = DaemonSessionManager::from_handshake(config, expected_build_id, hs);
        Self {
            session,
            local_updater,
        }
    }

    /// Queries the live daemon diagnostics snapshot directly via `ClientFrame::GetStatus`.
    pub async fn daemon_status(&self) -> Result<DaemonStatusInfo, AppError> {
        self.session.daemon_status().await
    }

    /// Sends a `Ping` heartbeat frame and awaits `Pong`.
    pub async fn ping(&self) -> Result<(), AppError> {
        let Some(conn) = self.session.current_connected() else {
            return Err(AppError::new(
                ErrorKind::Network,
                "daemon client is not connected",
            ));
        };
        let req_id = conn.alloc_req_id();
        match self
            .session
            .send_single_request(&conn, ClientFrame::Ping { req_id })
            .await
        {
            Ok(ServerFrame::Pong { .. }) => Ok(()),
            Ok(other) => Err(AppError::validation(format!(
                "unexpected response to Ping: {other:?}"
            ))),
            Err(err) => Err(AppError::from(err)),
        }
    }

    /// Subscribes this connection to `topics` and returns a broadcast receiver of [`DaemonPushEvent`]s.
    pub async fn subscribe_events(
        &self,
        topics: DaemonTopicSet,
    ) -> Result<broadcast::Receiver<DaemonPushEvent>, AppError> {
        self.session.subscribe_events(topics).await
    }

    /// Unsubscribes this connection from `topics` (empty unsubscribes from all topics).
    pub async fn unsubscribe_events(&self, topics: DaemonTopicSet) -> Result<(), AppError> {
        let removed = if topics.is_empty() {
            DaemonTopicSet::all()
        } else {
            topics
        };
        if let Ok(mut guard) = self.session.subscribed_topics.write() {
            *guard = guard.difference(removed);
        }
        let Some(conn) = self.session.current_connected() else {
            return Ok(());
        };
        let req_id = conn.alloc_req_id();
        match self
            .session
            .send_single_request(
                &conn,
                ClientFrame::UnsubscribeEvents {
                    req_id,
                    topics: removed,
                },
            )
            .await
        {
            Ok(ServerFrame::SubscriptionAck { .. }) => Ok(()),
            Ok(ServerFrame::Error { message, error, .. }) => {
                Err(error.unwrap_or_else(|| AppError::internal(message)))
            }
            Ok(other) => Err(AppError::validation(format!(
                "unexpected response to UnsubscribeEvents: {other:?}"
            ))),
            Err(err) => Err(AppError::from(err)),
        }
    }

    /// Requests the daemon to shut down cleanly (`force = false`) or forcefully (`force = true`).
    pub async fn request_shutdown(&self, force: bool) -> Result<(bool, String), AppError> {
        self.session.request_shutdown(force).await
    }

    async fn execute_local_updater(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), AppError> {
        match cmd {
            CoreCommand::CheckForUpdates { force } => {
                drop(
                    events
                        .send(CoreEvent::UpdateStateChanged(Box::new(
                            UpdateState::Checking,
                        )))
                        .await,
                );
                let updater = Arc::clone(&self.local_updater);
                let paths = self.session.paths.clone();
                let profile = self.session.profile.clone();
                let cfg = self.config();
                let settings = cfg.update_settings.clone();
                let cancel_bg = cancel.clone();
                let checked = tokio::task::spawn_blocking(move || {
                    let keychain = OsKeychainBackend;
                    let proxy_url =
                        resolve_updater_proxy_url(&cfg, "https://api.github.com", Some(&keychain));
                    updater.check_for_updates_with_proxy(
                        &paths,
                        &profile,
                        &settings,
                        force,
                        proxy_url.as_deref(),
                        &cancel_bg,
                    )
                })
                .await;
                let state = match checked {
                    Ok(Ok(state)) => state,
                    Ok(Err(err)) => UpdateState::Error {
                        message: err.message,
                    },
                    Err(err) => UpdateState::Error {
                        message: format!("update check task join error: {err}"),
                    },
                };
                let snapshot = self.local_updater.status_snapshot(state.clone());
                drop(
                    events
                        .send(CoreEvent::UpdateStateChanged(Box::new(state)))
                        .await,
                );
                drop(
                    events
                        .send(CoreEvent::UpdateStatusSnapshot(Box::new(snapshot)))
                        .await,
                );
                Ok(())
            }
            CoreCommand::DownloadAndStageUpdate => {
                let updater = Arc::clone(&self.local_updater);
                let paths = self.session.paths.clone();
                let profile = self.session.profile.clone();
                let cfg = self.config();
                let (dl_token_id, dl_cancel) =
                    self.local_updater.begin_download_cancel_token(&cancel);
                let dl_cancel_bg = dl_cancel.clone();
                let events_bg = events.clone();
                let res = tokio::task::spawn_blocking(move || {
                    let keychain = OsKeychainBackend;
                    let proxy_url =
                        resolve_updater_proxy_url(&cfg, "https://github.com", Some(&keychain));
                    let mut on_progress = |progress: UpdateProgress| {
                        drop(events_bg.try_send(CoreEvent::UpdateDownloadProgress(progress)));
                    };
                    let outcome = updater.download_and_stage_with_proxy(
                        &paths,
                        &profile,
                        proxy_url.as_deref(),
                        &dl_cancel_bg,
                        &mut on_progress,
                    );
                    updater.clear_download_cancel_token(dl_token_id);
                    outcome
                })
                .await
                .map_err(|err| {
                    AppError::internal(format!("update stage task join error: {err}"))
                })?;

                let state = match res {
                    Ok(state) => state,
                    Err(err) if err.kind == ErrorKind::Cancelled || dl_cancel.is_cancelled() => {
                        self.local_updater
                            .cancel_active_update(&self.config().update_settings)
                    }
                    Err(err) => UpdateState::Error {
                        message: err.message,
                    },
                };
                let snapshot = self.local_updater.status_snapshot(state.clone());
                drop(
                    events
                        .send(CoreEvent::UpdateStateChanged(Box::new(state)))
                        .await,
                );
                drop(
                    events
                        .send(CoreEvent::UpdateStatusSnapshot(Box::new(snapshot)))
                        .await,
                );
                Ok(())
            }
            CoreCommand::ApplyStagedUpdate => {
                // 0. Validate manifest & staged payloads BEFORE stopping the daemon so missing or
                //    already-finalized update artifacts never kill warm cluster sessions.
                {
                    let updater_check = Arc::clone(&self.local_updater);
                    let paths_check = self.session.paths.clone();
                    tokio::task::spawn_blocking(move || {
                        updater_check.validate_staged_update(&paths_check)
                    })
                    .await
                    .map_err(|err| {
                        AppError::internal(format!("validate staged update task failed: {err}"))
                    })??;
                }

                // 1. Gather active session counts from live daemon before teardown.
                let (active_terms, active_tunnels) = match tokio::time::timeout(
                    Duration::from_millis(500),
                    self.session.daemon_status(),
                )
                .await
                {
                    Ok(Ok(status)) => (
                        status.active_terminals,
                        status.active_port_forwards + status.active_ssh_tunnels,
                    ),
                    _ => (0, 0),
                };

                // 2. Stop daemon cleanly and confirm PID exit BEFORE spawning the trampoline
                //    so Windows never hits `ERROR_SHARING_VIOLATION` swapping `clustivo.exe`.
                self.session.mark_explicit_shutdown();
                let _outcome =
                    prepare_daemon_for_self_update_endpoint(&self.session.config.endpoint, true)
                        .await?;

                // 3. Hand off to pure-Rust trampoline with GUI parent PID.
                let updater = Arc::clone(&self.local_updater);
                let paths = self.session.paths.clone();
                let (handoff_path, active_sessions_warning) =
                    tokio::task::spawn_blocking(move || {
                        updater.apply_staged_update(&paths, active_terms, active_tunnels)
                    })
                    .await
                    .map_err(|err| {
                        AppError::internal(format!("apply staged update task failed: {err}"))
                    })??;
                drop(
                    events
                        .send(CoreEvent::UpdateReadyToRelaunch {
                            handoff_path,
                            active_sessions_warning,
                        })
                        .await,
                );
                Ok(())
            }
            CoreCommand::CancelUpdate => {
                let state = self
                    .local_updater
                    .cancel_active_update(&self.config().update_settings);
                let snapshot = self.local_updater.status_snapshot(state.clone());
                drop(
                    events
                        .send(CoreEvent::UpdateStateChanged(Box::new(state)))
                        .await,
                );
                drop(
                    events
                        .send(CoreEvent::UpdateStatusSnapshot(Box::new(snapshot)))
                        .await,
                );
                Ok(())
            }
            CoreCommand::SkipUpdateVersion { version } => {
                let mut next_cfg = self.config();
                let norm = strip_v_prefix(&version).to_owned();
                next_cfg.update_settings.skipped_version = (!norm.is_empty()).then_some(norm);
                let paths = self.session.paths.clone();
                let cfg_save = next_cfg.clone();
                tokio::task::spawn_blocking(move || save_config_atomic(&paths, &cfg_save))
                    .await
                    .map_err(|err| {
                        AppError::internal(format!("save_config task failed: {err}"))
                    })??;
                if let Ok(mut guard) = self.session.cached_config.write() {
                    *guard = next_cfg.clone();
                }
                let settings_for_state = next_cfg.update_settings.clone();
                if let Some(conn) = self.session.current_connected() {
                    let (noop_tx, _noop_rx) = mpsc::channel(4);
                    drop(
                        DaemonSessionManager::execute_remote_once(
                            &conn,
                            CoreCommand::SaveConfig(Box::new(next_cfg)),
                            noop_tx,
                            &cancel,
                        )
                        .await,
                    );
                }
                let state = self
                    .local_updater
                    .state_after_skip_change(&settings_for_state);
                let snapshot = self.local_updater.status_snapshot(state.clone());
                drop(
                    events
                        .send(CoreEvent::UpdateStateChanged(Box::new(state)))
                        .await,
                );
                drop(
                    events
                        .send(CoreEvent::UpdateStatusSnapshot(Box::new(snapshot)))
                        .await,
                );
                Ok(())
            }
            CoreCommand::SetUpdateSettings { settings } => {
                let mut next_cfg = self.config();
                let prev_settings = next_cfg.update_settings.clone();
                next_cfg.update_settings = settings;
                let paths = self.session.paths.clone();
                let cfg_save = next_cfg.clone();
                tokio::task::spawn_blocking(move || save_config_atomic(&paths, &cfg_save))
                    .await
                    .map_err(|err| {
                        AppError::internal(format!("save_config task failed: {err}"))
                    })??;
                if let Ok(mut guard) = self.session.cached_config.write() {
                    *guard = next_cfg.clone();
                }
                let settings_for_state = next_cfg.update_settings.clone();
                if let Some(conn) = self.session.current_connected() {
                    let (noop_tx, _noop_rx) = mpsc::channel(4);
                    drop(
                        DaemonSessionManager::execute_remote_once(
                            &conn,
                            CoreCommand::SaveConfig(Box::new(next_cfg)),
                            noop_tx,
                            &cancel,
                        )
                        .await,
                    );
                }
                if let Some(state) = self
                    .local_updater
                    .apply_settings_update(&prev_settings, &settings_for_state)
                {
                    let snapshot = self.local_updater.status_snapshot(state.clone());
                    drop(
                        events
                            .send(CoreEvent::UpdateStateChanged(Box::new(state)))
                            .await,
                    );
                    drop(
                        events
                            .send(CoreEvent::UpdateStatusSnapshot(Box::new(snapshot)))
                            .await,
                    );
                }
                Ok(())
            }
            _ => Err(AppError::internal("unexpected non-updater command")),
        }
    }
}

#[async_trait]
impl CoreBackend for DaemonCoreBackend {
    async fn execute(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), AppError> {
        if cancel.is_cancelled() {
            return Err(AppError::cancelled());
        }

        // 1. Direct daemon control commands.
        match &cmd {
            CoreCommand::GetDaemonStatus => {
                let status = self.session.daemon_status().await?;
                drop(events.send(CoreEvent::DaemonStatusUpdated(status)).await);
                return Ok(());
            }
            CoreCommand::StopDaemon => {
                let endpoint = self.session.config.endpoint.clone();
                let _outcome = prepare_daemon_for_self_update_endpoint(&endpoint, false).await?;
                self.session.mark_explicit_shutdown();
                let stopped = self.session.standalone_status_snapshot();
                drop(events.send(CoreEvent::DaemonStatusUpdated(stopped)).await);
                return Ok(());
            }
            CoreCommand::RestartDaemon => {
                let status = self.session.restart_daemon().await?;
                drop(events.send(CoreEvent::DaemonStatusUpdated(status)).await);
                return Ok(());
            }
            CoreCommand::OpenAppLogFile => {
                let log_path = self.session.paths.clustivo_log_file();
                tokio::task::spawn_blocking(move || open_local_file_in_os(&log_path))
                    .await
                    .map_err(|err| {
                        AppError::internal(format!("open_app_log_file task failed: {err}"))
                    })??;
                return Ok(());
            }
            CoreCommand::CheckForUpdates { .. }
            | CoreCommand::DownloadAndStageUpdate
            | CoreCommand::ApplyStagedUpdate
            | CoreCommand::CancelUpdate
            | CoreCommand::SkipUpdateVersion { .. }
            | CoreCommand::SetUpdateSettings { .. } => {
                return self.execute_local_updater(cmd, events, cancel).await;
            }
            _ => {}
        }

        let updated_cfg_on_success = match &cmd {
            CoreCommand::SaveConfig(cfg) => Some((**cfg).clone()),
            _ => None,
        };
        let retryable = is_idempotent_retryable_command(&cmd);
        let mut attempt = 0u8;

        loop {
            let action = self.session.ensure_connection(attempt > 0).await?;
            match action {
                ConnectionAction::LocalFallback => {
                    let local = self.session.get_or_init_local_fallback().await?;
                    let res = local.execute(cmd, events, cancel).await;
                    if res.is_ok()
                        && let Some(next_cfg) = updated_cfg_on_success
                        && let Ok(mut guard) = self.session.cached_config.write()
                    {
                        *guard = next_cfg;
                    }
                    return res;
                }
                ConnectionAction::Connected(conn) => {
                    let cmd_for_attempt = cmd.clone();
                    match DaemonSessionManager::execute_remote_once(
                        &conn,
                        cmd_for_attempt,
                        events.clone(),
                        &cancel,
                    )
                    .await
                    {
                        Ok(()) => {
                            if let Some(next_cfg) = updated_cfg_on_success
                                && let Ok(mut guard) = self.session.cached_config.write()
                            {
                                *guard = next_cfg;
                            }
                            return Ok(());
                        }
                        Err((PendingTerminalError::ConnectionLost(msg), was_dispatched)) => {
                            if attempt == 0 && (!was_dispatched || retryable) {
                                attempt = 1;
                                continue;
                            }
                            if was_dispatched && !retryable {
                                return Err(AppError::new(
                                    ErrorKind::Network,
                                    format!(
                                        "daemon IPC connection lost after dispatching non-idempotent command; inspect cluster state before retrying ({msg})"
                                    ),
                                ));
                            }
                            return Err(AppError::new(ErrorKind::Network, msg));
                        }
                        Err((other, _)) => return Err(AppError::from(other)),
                    }
                }
            }
        }
    }

    /// Closes ONLY this client's IPC connection (and any lazy local fallback backend).
    ///
    /// **Never** stops the shared background daemon so CLI invocations and window closes preserve
    /// warm clusters, port-forwards, SSH tunnels, and local MCP (`F-19` Always Keep-Alive).
    async fn shutdown(&self) {
        self.session.backend_shutdown.cancel();
        if let Some(local) = self.session.local_fallback.get() {
            local.shutdown().await;
        }
    }

    async fn watch_kubeconfig_catalog(
        &self,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), AppError> {
        let action = self.session.ensure_connection(false).await?;
        match action {
            ConnectionAction::LocalFallback => {
                let local = self.session.get_or_init_local_fallback().await?;
                local.watch_kubeconfig_catalog(events, cancel).await
            }
            ConnectionAction::Connected(conn) => {
                DaemonSessionManager::watch_catalog_remote(&conn, events, &cancel)
                    .await
                    .map_err(AppError::from)
            }
        }
    }

    fn profile(&self) -> PlatformProfile {
        self.session.profile.clone()
    }

    fn config(&self) -> AppConfig {
        self.session
            .cached_config
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    fn paths(&self) -> StandardPaths {
        self.session.paths.clone()
    }

    fn backend_mode(&self) -> BackendMode {
        if self.session.is_in_local_fallback() {
            return BackendMode::Standalone;
        }
        if let Some(conn) = self.session.current_connected() {
            BackendMode::Daemon {
                pid: conn.daemon_pid,
                endpoint: conn.daemon_endpoint.clone(),
            }
        } else {
            BackendMode::Standalone
        }
    }

    fn daemon_control(&self) -> Option<Arc<dyn DaemonControl>> {
        Some(Arc::clone(&self.session) as Arc<dyn DaemonControl>)
    }
}

/// Connects to an already-running daemon on `endpoint` without spawning a new process.
pub async fn connect_existing(
    endpoint: &DaemonEndpoint,
    client_kind: DaemonClientKind,
) -> Result<DaemonCoreBackend, AppError> {
    let mut cfg = DaemonClientConfig::new(endpoint.clone(), client_kind);
    cfg.auto_spawn = false;
    connect_or_spawn(cfg).await
}

/// Connects to an existing daemon on `config.endpoint`, or atomically spawns a detached daemon
/// under [`DaemonLock`] with TOCTOU double-check and readiness backoff polling.
pub async fn connect_or_spawn(config: DaemonClientConfig) -> Result<DaemonCoreBackend, AppError> {
    let expected_build = build_id().to_owned();
    let hs = establish_handshake_with_config(&config, &expected_build).await?;
    Ok(DaemonCoreBackend::from_handshake(
        config,
        expected_build,
        hs,
    ))
}

/// Desktop GUI connection entrypoint: honors `--no-daemon`, `CLUSTIVO_NO_DAEMON=1`,
/// `CLUSTIVO_DAEMON_CHILD=1`, and `AppConfig.daemon_enabled`, falling back transparently to a
/// standalone [`RealCoreBackend`] if IPC connect/spawn fails.
pub async fn connect_gui_or_fallback(no_daemon: bool) -> Result<Arc<dyn CoreBackend>, AppError> {
    let paths = StandardPaths::resolve()?;
    connect_gui_or_fallback_with_paths(&paths, no_daemon).await
}

/// Hermetic variant of [`connect_gui_or_fallback`] bound to explicit [`StandardPaths`].
pub async fn connect_gui_or_fallback_with_paths(
    paths: &StandardPaths,
    no_daemon: bool,
) -> Result<Arc<dyn CoreBackend>, AppError> {
    let cfg = load_config_or_default(paths)?;
    if no_daemon || is_no_daemon_env_set() || is_daemon_child_env_set() || !cfg.daemon_enabled {
        return open_standalone_backend(paths);
    }

    let endpoint = match resolve_daemon_endpoint(paths) {
        Ok(ep) => ep,
        Err(err) => {
            tracing::warn!(%err, "failed resolving daemon endpoint; falling back to standalone");
            return open_standalone_backend(paths);
        }
    };

    let mut client_cfg = DaemonClientConfig::for_paths(paths, endpoint, DaemonClientKind::Gui);
    client_cfg.allow_local_fallback = true;
    client_cfg.idle_timeout_secs = None; // Always Keep-Alive default

    match connect_or_spawn(client_cfg).await {
        Ok(backend) => Ok(Arc::new(backend)),
        Err(err) => {
            tracing::warn!(
                %err,
                "failed connecting/spawning background daemon; falling back to standalone backend"
            );
            open_standalone_backend(paths)
        }
    }
}

/// Headless CLI connection entrypoint: reuses a warm running daemon when available (500 ms bound),
/// never auto-spawning a lingering background process during one-shot `--snapshot`/`--sanitize`
/// invocations, and bypassing cleanly when `no_daemon`, `custom_kubeconfig`, `CLUSTIVO_NO_DAEMON`,
/// or `CLUSTIVO_DAEMON_CHILD` is active.
pub async fn connect_cli_or_fallback(
    no_daemon: bool,
    custom_kubeconfig: bool,
) -> Result<Arc<dyn CoreBackend>, AppError> {
    let paths = StandardPaths::resolve()?;
    connect_cli_or_fallback_with_paths(&paths, no_daemon, custom_kubeconfig).await
}

/// Hermetic variant of [`connect_cli_or_fallback`] bound to explicit [`StandardPaths`].
pub async fn connect_cli_or_fallback_with_paths(
    paths: &StandardPaths,
    no_daemon: bool,
    custom_kubeconfig: bool,
) -> Result<Arc<dyn CoreBackend>, AppError> {
    if no_daemon || custom_kubeconfig || is_no_daemon_env_set() || is_daemon_child_env_set() {
        return open_standalone_backend(paths);
    }
    let cfg = load_config_or_default(paths)?;
    if !cfg.daemon_enabled {
        return open_standalone_backend(paths);
    }
    let Ok(endpoint) = resolve_daemon_endpoint(paths) else {
        return open_standalone_backend(paths);
    };
    let mut client_cfg = DaemonClientConfig::for_paths(paths, endpoint, DaemonClientKind::Cli);
    client_cfg.auto_spawn = false;
    match tokio::time::timeout(CLI_CONNECT_EXISTING_TIMEOUT, connect_or_spawn(client_cfg)).await {
        Ok(Ok(backend)) => Ok(Arc::new(backend)),
        _ => open_standalone_backend(paths),
    }
}

fn open_standalone_backend(paths: &StandardPaths) -> Result<Arc<dyn CoreBackend>, AppError> {
    let backend = RealCoreBackend::new_with_paths(paths.clone(), Arc::new(OsKeychainBackend))?;
    Ok(Arc::new(backend))
}

async fn probe_socket_open(endpoint: &DaemonEndpoint) -> bool {
    tokio::time::timeout(Duration::from_millis(200), connect_stream(endpoint))
        .await
        .is_ok_and(|res| res.is_ok())
}

async fn wait_for_daemon_exit(endpoint: Option<&DaemonEndpoint>, pid: u32, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    let check_os_pid = pid != 0 && pid != std::process::id();
    loop {
        let socket_open = match endpoint {
            Some(ep) => probe_socket_open(ep).await,
            None => false,
        };
        let pid_alive = check_os_pid && is_pid_alive(pid);
        if !socket_open && !pid_alive {
            return;
        }
        if Instant::now() >= deadline {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Waits for a daemon process `pid` (and optional IPC `endpoint`) to fully exit after shutdown,
/// escalating to `SIGTERM` / `SIGKILL` (or Windows `TerminateProcess`) only when `force == true`.
///
/// Guarantees binary file locks are released before self-update binary/MSI replacement runs
/// (preventing Windows `ERROR_SHARING_VIOLATION` / os error 32).
pub async fn ensure_daemon_pid_stopped(
    endpoint: Option<&DaemonEndpoint>,
    pid: u32,
    timeout: Duration,
    force: bool,
) -> Result<(), AppError> {
    let check_os_pid = pid != 0 && pid != std::process::id();
    wait_for_daemon_exit(endpoint, pid, timeout).await;

    let socket_open = match endpoint {
        Some(ep) => probe_socket_open(ep).await,
        None => false,
    };
    let still_alive = socket_open || (check_os_pid && is_pid_alive(pid));
    if still_alive {
        if !force {
            return Err(AppError::new(
                ErrorKind::Conflict,
                "running daemon did not exit cleanly before self-update",
            ));
        }
        if check_os_pid {
            drop(terminate_pid(pid, false));
            wait_for_daemon_exit(endpoint, pid, Duration::from_millis(600)).await;
            let still_after_term = is_pid_alive(pid);
            let socket_still_open = match endpoint {
                Some(ep) => probe_socket_open(ep).await,
                None => false,
            };
            if still_after_term || socket_still_open {
                drop(terminate_pid(pid, true));
                wait_for_daemon_exit(endpoint, pid, Duration::from_millis(500)).await;
            }
        }
    }

    if let Some(ep) = endpoint {
        remove_stale_socket_if_dead(ep);
    }
    Ok(())
}

/// Resolves the daemon endpoint for `paths`, requests clean daemon shutdown, and waits until the
/// daemon PID exits completely before self-update trampoline handoff (`F-17` + `F-19`).
pub async fn prepare_daemon_for_self_update(
    paths: &StandardPaths,
    force: bool,
) -> Result<DaemonUpdatePrepOutcome, AppError> {
    let endpoint = resolve_daemon_endpoint(paths)?;
    prepare_daemon_for_self_update_endpoint(&endpoint, force).await
}

/// Stops any daemon listening on `endpoint` and confirms full socket closure & PID exit.
///
/// When `force == false` and active commands, port-forwards, SSH tunnels, or terminals exist,
/// returns `Err(daemon_busy_error(...))` without interrupting active sessions.
pub async fn prepare_daemon_for_self_update_endpoint(
    endpoint: &DaemonEndpoint,
    force: bool,
) -> Result<DaemonUpdatePrepOutcome, AppError> {
    let (outcome, _, _) =
        prepare_daemon_for_self_update_endpoint_with_counts(endpoint, force).await?;
    Ok(outcome)
}

/// Resolves the daemon endpoint for `paths`, queries active daemon session counts before
/// teardown (preserving `active_sessions_warning` for standalone `RealCoreBackend`), stops the
/// daemon cleanly, and returns `(outcome, active_terminals, active_tunnels)` (`DR-06`).
pub(crate) async fn prepare_daemon_for_self_update_with_session_counts(
    paths: &StandardPaths,
    force: bool,
) -> Result<(DaemonUpdatePrepOutcome, usize, usize), AppError> {
    let endpoint = resolve_daemon_endpoint(paths)?;
    prepare_daemon_for_self_update_endpoint_with_counts(&endpoint, force).await
}

async fn prepare_daemon_for_self_update_endpoint_with_counts(
    endpoint: &DaemonEndpoint,
    force: bool,
) -> Result<(DaemonUpdatePrepOutcome, usize, usize), AppError> {
    let hs = match tokio::time::timeout(
        Duration::from_secs(3),
        connect_and_handshake(endpoint, DaemonClientKind::Cli, build_id(), true),
    )
    .await
    {
        Ok(Ok(ok)) => ok,
        Ok(Err(HandshakeAttemptError::Transport(io_err)))
            if is_connect_missing_or_refused(&io_err) =>
        {
            remove_stale_socket_if_dead(endpoint);
            return Ok((DaemonUpdatePrepOutcome::NotRunning, 0, 0));
        }
        Ok(Err(HandshakeAttemptError::Transport(io_err))) => {
            if force {
                remove_stale_socket_if_dead(endpoint);
                return Ok((DaemonUpdatePrepOutcome::NotRunning, 0, 0));
            }
            return Err(AppError::new(ErrorKind::Network, io_err.to_string()));
        }
        Ok(Err(HandshakeAttemptError::Rejected { pid, reason, .. })) => {
            if force {
                if pid != 0 && pid != std::process::id() {
                    ensure_daemon_pid_stopped(
                        Some(endpoint),
                        pid,
                        Duration::from_millis(500),
                        true,
                    )
                    .await?;
                }
                remove_stale_socket_if_dead(endpoint);
                return Ok((DaemonUpdatePrepOutcome::ForceStopped { pid }, 0, 0));
            }
            return Err(AppError::unsupported(reason));
        }
        Ok(Err(HandshakeAttemptError::Protocol(err))) => {
            if force {
                remove_stale_socket_if_dead(endpoint);
                return Ok((DaemonUpdatePrepOutcome::NotRunning, 0, 0));
            }
            return Err(err);
        }
        Err(_) => {
            if force {
                remove_stale_socket_if_dead(endpoint);
                return Ok((DaemonUpdatePrepOutcome::NotRunning, 0, 0));
            }
            return Err(AppError::new(
                ErrorKind::Network,
                "timed out connecting to daemon before self-update",
            ));
        }
    };

    let pid = hs.pid;
    let mut cfg = DaemonClientConfig::new(endpoint.clone(), DaemonClientKind::Cli);
    cfg.auto_spawn = false;
    let client = DaemonCoreBackend::from_handshake(cfg, build_id().to_owned(), hs);

    let status_timeout = if force {
        Duration::from_millis(500)
    } else {
        Duration::from_secs(2)
    };
    let status_opt = tokio::time::timeout(status_timeout, client.daemon_status())
        .await
        .ok()
        .and_then(Result::ok);

    let (active_terms, active_tunnels) = status_opt.as_ref().map_or((0, 0), |status| {
        (
            status.active_terminals,
            status.active_port_forwards + status.active_ssh_tunnels,
        )
    });

    if !force
        && let Some(ref status) = status_opt
        && (status.active_commands > 0
            || status.active_port_forwards > 0
            || status.active_ssh_tunnels > 0
            || status.active_terminals > 0)
    {
        client.shutdown().await;
        return Err(daemon_busy_error(format!(
            "daemon has active sessions (commands={}, port_forwards={}, ssh_tunnels={}, terminals={})",
            status.active_commands,
            status.active_port_forwards,
            status.active_ssh_tunnels,
            status.active_terminals
        )));
    }

    let shutdown_res =
        tokio::time::timeout(Duration::from_secs(3), client.request_shutdown(force)).await;
    match shutdown_res {
        Ok(Ok((true, _))) => {
            client.shutdown().await;
            drop(client);
            let wait_timeout = if force {
                Duration::from_secs(1)
            } else {
                Duration::from_secs(6)
            };
            ensure_daemon_pid_stopped(Some(endpoint), pid, wait_timeout, force).await?;
            Ok((
                if force {
                    DaemonUpdatePrepOutcome::ForceStopped { pid }
                } else {
                    DaemonUpdatePrepOutcome::StoppedGracefully { pid }
                },
                active_terms,
                active_tunnels,
            ))
        }
        Ok(Ok((false, reason))) => {
            client.shutdown().await;
            Err(daemon_busy_error(reason))
        }
        Ok(Err(_)) | Err(_) => {
            client.shutdown().await;
            drop(client);
            let wait_timeout = if force {
                Duration::from_millis(500)
            } else {
                Duration::from_secs(5)
            };
            ensure_daemon_pid_stopped(Some(endpoint), pid, wait_timeout, force).await?;
            Ok((
                if force {
                    DaemonUpdatePrepOutcome::ForceStopped { pid }
                } else {
                    DaemonUpdatePrepOutcome::StoppedGracefully { pid }
                },
                active_terms,
                active_tunnels,
            ))
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use clustivo_types::{
        BreakGlassDuration, ClusterId, ClusterWorkspaceDef, GlobalSearchQuery, ObjectKey,
        ResourceKindRef,
    };

    use super::*;

    #[test]
    fn evaluate_gui_daemon_teardown_policy_honors_always_keep_alive_and_busy_guards() {
        let default_cfg = AppConfig::default();
        assert!(default_cfg.daemon_keep_alive_on_close);

        let idle_status = DaemonStatusInfo {
            running: true,
            pid: Some(4242),
            connected_clients: 1,
            keep_alive_on_gui_close: false,
            ..DaemonStatusInfo::default()
        };
        assert_eq!(
            evaluate_gui_daemon_teardown_policy(&default_cfg, &idle_status),
            GuiDaemonQuitAction::KeepRunningPolicyEnabled
        );

        let opt_out_cfg = AppConfig {
            daemon_keep_alive_on_close: false,
            ..AppConfig::default()
        };

        // When keep-alive is disabled and daemon is idle, shutdown cleanly.
        assert_eq!(
            evaluate_gui_daemon_teardown_policy(&opt_out_cfg, &idle_status),
            GuiDaemonQuitAction::ShutdownAndWait
        );

        // If server-side keep_alive_on_gui_close is still true, keep running.
        let mut status = idle_status.clone();
        status.keep_alive_on_gui_close = true;
        assert_eq!(
            evaluate_gui_daemon_teardown_policy(&opt_out_cfg, &status),
            GuiDaemonQuitAction::KeepRunningPolicyEnabled
        );

        // Other connected clients keep daemon alive.
        let mut status = idle_status.clone();
        status.connected_clients = 2;
        assert_eq!(
            evaluate_gui_daemon_teardown_policy(&opt_out_cfg, &status),
            GuiDaemonQuitAction::KeepRunningOtherClients
        );

        // Active port-forwards keep daemon alive.
        let mut status = idle_status.clone();
        status.active_port_forwards = 1;
        assert_eq!(
            evaluate_gui_daemon_teardown_policy(&opt_out_cfg, &status),
            GuiDaemonQuitAction::KeepRunningActivePortForwards
        );

        // Active SSH tunnels keep daemon alive.
        let mut status = idle_status.clone();
        status.active_ssh_tunnels = 1;
        assert_eq!(
            evaluate_gui_daemon_teardown_policy(&opt_out_cfg, &status),
            GuiDaemonQuitAction::KeepRunningActiveSshTunnels
        );

        // Active MCP server keeps daemon alive.
        let mut status = idle_status.clone();
        status.mcp_running = true;
        assert_eq!(
            evaluate_gui_daemon_teardown_policy(&opt_out_cfg, &status),
            GuiDaemonQuitAction::KeepRunningMcpServer
        );

        // Active commands keep daemon alive.
        let mut status = idle_status.clone();
        status.active_commands = 1;
        assert_eq!(
            evaluate_gui_daemon_teardown_policy(&opt_out_cfg, &status),
            GuiDaemonQuitAction::KeepRunningActiveCommands
        );

        // Active terminals keep daemon alive.
        let mut status = idle_status;
        status.active_terminals = 1;
        assert_eq!(
            evaluate_gui_daemon_teardown_policy(&opt_out_cfg, &status),
            GuiDaemonQuitAction::KeepRunningActiveTerminals
        );
    }

    #[test]
    fn idempotent_retryable_classifier_never_retries_mutations_and_matches_f20_matrix() {
        let cid = ClusterId::from("prod-east");
        let key = ObjectKey {
            cluster_id: cid.clone(),
            kind: ResourceKindRef::pod(),
            namespace: Some("default".to_owned()),
            name: "api-0".to_owned(),
            ..ObjectKey::default()
        };

        // Read-only queries (incl. F-19 + F-20.1..F-20.8) are retryable.
        let retryable_cmds = [
            CoreCommand::GetDaemonStatus,
            CoreCommand::ReloadKubeconfigs,
            CoreCommand::ComputeYamlBlame { key: key.clone() },
            CoreCommand::ScanOrphanedResources {
                cluster_id: cid.clone(),
                namespace: None,
                include_kinds: Vec::new(),
            },
            CoreCommand::InspectPolicyReports {
                cluster_id: cid.clone(),
                namespace: None,
            },
            CoreCommand::AnalyzeAttackPaths {
                cluster_id: cid.clone(),
                namespace: None,
            },
            CoreCommand::PreviewResizePodInPlace {
                key: key.clone(),
                container_resizes: Vec::new(),
            },
            CoreCommand::ComputePodStartupWaterfall { key: key.clone() },
            CoreCommand::BuildIncidents {
                cluster_id: cid.clone(),
                namespace: None,
            },
            CoreCommand::ComputePvcDiskUsage {
                cluster_id: cid.clone(),
                namespace: None,
            },
            CoreCommand::GlobalSearchAcrossClusters(GlobalSearchQuery::default()),
        ];
        for cmd in &retryable_cmds {
            assert!(
                is_idempotent_retryable_command(cmd),
                "expected read-only command to be idempotent-retryable: {cmd:?}"
            );
            assert!(
                !cmd.is_cluster_mutation(),
                "retryable command must never be a cluster mutation: {cmd:?}"
            );
        }

        // Mutations & state-changing commands MUST NEVER retry post-dispatch.
        let non_retryable_cmds = [
            CoreCommand::ScaleWorkload {
                key: key.clone(),
                replicas: 3,
            },
            CoreCommand::DeleteResource {
                key: key.clone(),
                force: false,
                confirmation_name: None,
            },
            CoreCommand::ApplyYaml {
                cluster_id: cid.clone(),
                yaml: "kind: ConfigMap".to_owned(),
                force_conflicts: false,
                confirmation_name: None,
            },
            CoreCommand::StopDaemon,
            CoreCommand::RestartDaemon,
            CoreCommand::DeleteOrphanedResources {
                cluster_id: cid.clone(),
                keys: vec![key.clone()],
                confirmation_name: None,
            },
            CoreCommand::ResizePodInPlace {
                key: key.clone(),
                container_resizes: Vec::new(),
                confirmation_name: None,
            },
            CoreCommand::UpdatePvcVolumeAttributesClass {
                key: key.clone(),
                class_name: "fast-nvme".to_owned(),
                confirmation_name: None,
            },
            CoreCommand::SaveClusterWorkspace(ClusterWorkspaceDef::default()),
            CoreCommand::DeleteClusterWorkspace {
                workspace_id: "ws-1".to_owned(),
            },
            CoreCommand::UnlockClusterTemporarily {
                cluster_id: cid.clone(),
                confirmation_name: "prod-east".to_owned(),
                duration: BreakGlassDuration::Minutes15,
                reason: None,
            },
            CoreCommand::RelockCluster {
                cluster_id: cid.clone(),
            },
            CoreCommand::SaveConfig(Box::default()),
        ];
        for cmd in &non_retryable_cmds {
            assert!(
                !is_idempotent_retryable_command(cmd),
                "mutating/stateful command must NEVER auto-retry post-dispatch: {cmd:?}"
            );
        }
    }

    #[test]
    fn reconnect_throttle_enforces_backoff_flap_breaker_and_build_mismatch_cooldown() {
        let timings = RecoveryTimings {
            flap_window: Duration::from_secs(10),
            flap_threshold: 3,
            circuit_open_duration: Duration::from_secs(5),
            backoff_ms: &[100, 200, 400],
            build_mismatch_cooldown: Duration::from_secs(60),
        };
        let mut throttle = ReconnectThrottle::new(timings);
        let t0 = Instant::now();

        // Build-mismatch sets 60s cooldown.
        throttle.record_failure(t0, &daemon_build_mismatch_error("build mismatch"));
        assert!(
            throttle
                .check_ready_for_reconnect(t0 + Duration::from_secs(10), false)
                .is_err()
        );
        assert!(
            throttle
                .check_ready_for_reconnect(t0 + Duration::from_secs(61), false)
                .is_ok()
        );

        // Flap breaker opens after 3 drop recoveries inside flap_window.
        let t1 = t0 + Duration::from_secs(62);
        throttle.record_success(t1, true);
        throttle.record_success(t1 + Duration::from_secs(1), true);
        throttle.record_success(t1 + Duration::from_secs(2), true);
        assert!(
            throttle
                .check_ready_for_reconnect(t1 + Duration::from_secs(3), true)
                .is_err(),
            "flap breaker should open on 4th reconnect attempt within window"
        );
        assert!(
            throttle
                .check_ready_for_reconnect(t1 + Duration::from_secs(9), true)
                .is_ok(),
            "flap breaker should close after circuit_open_duration"
        );
    }

    #[tokio::test]
    async fn bounded_event_queue_preserves_critical_events_under_stream_burst() {
        let q = BoundedEventQueue::new();
        q.push(CoreEvent::ClusterStateChanged {
            cluster_id: clustivo_types::ClusterId::from("prod"),
            state: clustivo_types::ClusterConnectionState::Connected,
            version: Some("1.34".to_owned()),
        });
        q.push(CoreEvent::ResourceBatch {
            cluster_id: clustivo_types::ClusterId::from("prod"),
            kind: clustivo_types::ResourceKindRef::pod(),
            is_reset: true,
            upserts: Vec::new(),
            deletes: Vec::new(),
        });
        // Flood with more than 2x queue capacity of droppable log chunks.
        for i in 0..(CLIENT_EVENT_QUEUE_CAPACITY * 2) {
            q.push(CoreEvent::LogChunkReceived(clustivo_types::LogChunk {
                stream_id: clustivo_types::LogStreamId::new("s1"),
                lines: vec![clustivo_types::LogLine {
                    seq: i as u64,
                    timestamp_rfc3339: None,
                    pod_name: "pod-a".into(),
                    container_name: "app".into(),
                    pod_color_index: 0,
                    severity: clustivo_types::LogSeverity::Info,
                    plain_text: format!("line-{i}"),
                    raw_text: None,
                    spans: Vec::new(),
                    is_json: false,
                    pod_terminated: false,
                    trace_id: None,
                    span_id: None,
                    json_level: None,
                }],
                active_pod_count: 1,
                total_matching_pods: 1,
                notices: Vec::new(),
                terminated_pods: Vec::new(),
            }));
        }
        q.close();

        let mut drained = Vec::new();
        while let Some(ev) = q.pop().await {
            drained.push(ev);
        }
        assert!(
            drained
                .iter()
                .any(|e| matches!(e, CoreEvent::ClusterStateChanged { .. })),
            "ClusterStateChanged must never be dropped under stream burst"
        );
        assert!(
            drained
                .iter()
                .any(|e| matches!(e, CoreEvent::ResourceBatch { is_reset: true, .. })),
            "ResourceBatch(is_reset=true) must never be dropped under stream burst"
        );
    }

    #[tokio::test]
    async fn bounded_event_queue_close_never_deadlocks_waiter() {
        for _ in 0..64 {
            let q = BoundedEventQueue::new();
            let q_consumer = Arc::clone(&q);
            let consumer = tokio::spawn(async move { q_consumer.pop().await });
            tokio::task::yield_now().await;
            q.close();
            let res = tokio::time::timeout(Duration::from_secs(2), consumer)
                .await
                .expect("consumer must not deadlock on close()")
                .expect("consumer task join");
            assert!(res.is_none());
        }
    }
}

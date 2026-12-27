//! Rich deterministic offline [`CoreBackend`] for headless GUI tests, layout audits,
//! and demo/preview mode.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use clustivo_k8s::codec::strip_neat_gitops_yaml;
use clustivo_platform::{
    CLUSTIVO_KEYCHAIN_SERVICE, KeychainBackend, LATEST_SCHEMA_VERSION, LocalStore,
    MockKeychainBackend, StandardPaths,
};
use clustivo_types::{
    AppConfig, AppError, AppErrorLogEntry, AppErrorLogFilter, AppErrorLogOrigin, AppErrorSeverity,
    AppErrorSource, ClusterConnectionState, ClusterId, CoreCommand, CoreEvent,
    DiagnosticBundleSummary, DiagnosticExportFormat, ErrorKind, ExportFormat,
    FalcoWebhookReceiverState, HealthLevel, HelmDiffLine, HelmDiffLineKind, HelmReleaseDetail,
    HelmReleaseSummary, HelmRepoEntry, HelmRevisionDiff, InstallOrigin, LogChunk, LogLine,
    LogSeverity, LogSpan, LogStreamId, LogStreamSpec, LogTarget, ObjectKey, OptimizationPlan,
    OsKind, PlatformProfile, PortForwardId, PortForwardState, PortForwardStatus, PortForwardTarget,
    ResourceCategory, ResourceKindRef, ResourceRecord, ResourceUid, TeamSyncSpaceSummary,
    TerminalSessionId, TerminalSize, TerminalTarget, TopologyEdge, TopologyGraph, TopologyGroupBox,
    TopologyLayoutKind, TopologyNode, TopologyRelationKind, UpdateReleaseInfo, UpdateState,
    UpdateStatusSnapshot, VtCell, VtCellFlags, VtColor, VtCursor, VtGridSnapshot,
    WasmExtensionSummary, WebAuthMode, WebServerState, XRayTreeNode,
};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::CoreBackend;
use crate::ai_acp::AiApprovalStore;
use crate::case_replay::replay_catalog_entries;
use crate::diagnostics::{
    ClustivoDiagnosticEnv, describe_filter_summary, format_bundle_json, format_bundle_markdown,
    redact_diagnostic_text, save_diagnostic_report_to_dir, save_diagnostic_report_to_path,
};
use crate::mcp::LocalMcpServer;
use crate::mock_seed::{
    MockClusterState, MockWorld, PROD_CLUSTER_ID, STAGING_CLUSTER_ID, b64_decode, build_mock_world,
    default_mock_config, mock_triage_for_pod, seed_mock_runtime_alerts, seed_mock_team_sync_spaces,
    seed_mock_wasm_extensions,
};
use crate::real_helpers::redact_helm_release_detail;
use crate::runtime_sec::{FALCO_WEBHOOK_BIND_ADDR, RuntimeAlertRing};
use crate::safety::{BreakGlassStore, ImpersonationStore, ReplayStore, SafetyGuard};

#[derive(Clone, Debug)]
struct MockTerminalState {
    size: TerminalSize,
    title: String,
    lines: Vec<String>,
    current_input: String,
    prompt: String,
    namespace: String,
    cluster_id: ClusterId,
}

impl MockTerminalState {
    fn new(target: &TerminalTarget, size: TerminalSize) -> Self {
        let (title, prompt, banner, ns, cid) = match target {
            TerminalTarget::LocalContextShell {
                cluster_id,
                namespace,
                ..
            } => {
                let ns = namespace.clone().unwrap_or_else(|| "default".to_owned());
                (
                    format!("local-shell ({cluster_id})"),
                    format!("clustivo:{cluster_id}/{ns}$ "),
                    vec![
                        format!(
                            "Clustivo context-scoped shell (isolated kubeconfig: {cluster_id})"
                        ),
                        format!("Active namespace: {ns}"),
                        "Type `help` for mock commands or `exit` to close.".to_owned(),
                    ],
                    ns,
                    cluster_id.clone(),
                )
            }
            TerminalTarget::PodExec {
                cluster_id,
                namespace,
                pod,
                container,
                ..
            } => (
                format!("exec {namespace}/{pod}:{container}"),
                format!("root@{pod}:/app# "),
                vec![
                    format!("Connected to container `{container}` in pod `{namespace}/{pod}`"),
                    "Type `ls`, `pwd`, `whoami`, `env`, `clear`, or `exit`.".to_owned(),
                ],
                namespace.clone(),
                cluster_id.clone(),
            ),
            TerminalTarget::PodAttach {
                cluster_id,
                namespace,
                pod,
                container,
            } => (
                format!("attach {namespace}/{pod}:{container}"),
                format!("{container}> "),
                vec![format!(
                    "Attached to stdout/stderr of `{namespace}/{pod}:{container}`"
                )],
                namespace.clone(),
                cluster_id.clone(),
            ),
            TerminalTarget::NodeDebugShell {
                cluster_id,
                node_name,
                image,
                ..
            } => (
                format!("debug-node {node_name}"),
                format!("root@{node_name}:/host# "),
                vec![
                    format!("Debug pod started on node `{node_name}` using `{image}`"),
                    "Host filesystem mounted at /host.".to_owned(),
                ],
                "kube-system".to_owned(),
                cluster_id.clone(),
            ),
            TerminalTarget::AiAgentShell {
                cluster_id,
                namespace,
                agent_id,
                initial_prompt,
                ..
            } => {
                let ns = namespace.clone().unwrap_or_else(|| "default".to_owned());
                let mut lines = vec![
                    format!(
                        "Clustivo Ask AI Terminal [{agent_id}] (Read-Only K8s Proxy active: GET/HEAD/OPTIONS only, /secrets & /exec blocked)"
                    ),
                    format!(
                        "Cluster: {cluster_id} | Namespace: {ns} | Zero real credentials on disk"
                    ),
                ];
                if let Some(prompt) = initial_prompt
                    && !prompt.trim().is_empty()
                {
                    let short: String = prompt.chars().take(160).collect();
                    lines.push(format!("Seed context: {short}"));
                }
                lines.push("Type a prompt or `exit` to close.".to_owned());
                (
                    format!("ai:{agent_id} ({cluster_id})"),
                    format!("{agent_id}[ro]:{cluster_id}/{ns}> "),
                    lines,
                    ns,
                    cluster_id.clone(),
                )
            }
        };
        Self {
            size,
            title,
            lines: banner,
            current_input: String::new(),
            prompt,
            namespace: ns,
            cluster_id: cid,
        }
    }

    /// Processes raw terminal input bytes; returns `true` if session should close (`exit`).
    fn push_input(&mut self, data: &[u8]) -> bool {
        let text = String::from_utf8_lossy(data);
        for ch in text.chars() {
            match ch {
                '\r' | '\n' => {
                    let cmd = self.current_input.trim().to_owned();
                    let echoed = format!("{}{}", self.prompt, self.current_input);
                    self.lines.push(echoed);
                    self.current_input.clear();
                    if self.exec_mock_command(&cmd) {
                        return true;
                    }
                }
                '\u{08}' | '\u{7f}' => {
                    self.current_input.pop();
                }
                '\u{03}' => {
                    self.lines
                        .push(format!("{}{}^C", self.prompt, self.current_input));
                    self.current_input.clear();
                }
                c if !c.is_control() => {
                    self.current_input.push(c);
                }
                _ => {}
            }
        }
        let max_history = 200;
        if self.lines.len() > max_history {
            let drain = self.lines.len() - max_history;
            self.lines.drain(..drain);
        }
        false
    }

    fn exec_mock_command(&mut self, cmd: &str) -> bool {
        match cmd {
            "" => {}
            "exit" | "quit" => return true,
            "clear" => self.lines.clear(),
            "whoami" => self.lines.push("clustivo-operator".to_owned()),
            "pwd" => self.lines.push("/app".to_owned()),
            "ls" | "ls -la" => {
                self.lines
                    .push("bin/  config/  entrypoint.sh  server  tls/".to_owned());
            }
            "env" => {
                self.lines.push(format!("CLUSTER={}", self.cluster_id));
                self.lines.push(format!("NAMESPACE={}", self.namespace));
                self.lines.push("LOG_LEVEL=info".to_owned());
            }
            "help" => {
                self.lines.push(
                    "Available mock commands: ls, pwd, whoami, env, help, clear, exit".to_owned(),
                );
            }
            other => {
                self.lines.push(format!("mock-sh: executed `{other}`"));
            }
        }
        false
    }

    fn snapshot(&self) -> VtGridSnapshot {
        let cols = self.size.cols.max(10) as usize;
        let rows = self.size.rows.max(4) as usize;
        let mut display_lines = self.lines.clone();
        display_lines.push(format!("{}{}", self.prompt, self.current_input));

        let start = display_lines.len().saturating_sub(rows);
        let visible = &display_lines[start..];

        let mut grid = Vec::with_capacity(rows);
        let mut cursor_row = 0_u16;
        let mut cursor_col = 0_u16;

        for (row_idx, line) in visible.iter().enumerate() {
            let mut row = Vec::with_capacity(cols);
            let chars: Vec<char> = line.chars().take(cols).collect();
            for &ch in &chars {
                row.push(VtCell {
                    ch,
                    fg: VtColor::DefaultFg,
                    bg: VtColor::DefaultBg,
                    flags: VtCellFlags::default(),
                });
            }
            while row.len() < cols {
                row.push(VtCell::default());
            }
            grid.push(row);
            cursor_row = u16::try_from(row_idx).unwrap_or(0);
            cursor_col = u16::try_from(chars.len().min(cols.saturating_sub(1))).unwrap_or(0);
        }
        while grid.len() < rows {
            grid.push(vec![VtCell::default(); cols]);
        }

        let mut snap = VtGridSnapshot::from_rows(self.size, grid);
        snap.cursor = VtCursor {
            col: cursor_col,
            row: cursor_row,
            visible: true,
        };
        snap.title = self.title.clone();
        snap
    }
}

/// Deterministic zero-network [`CoreBackend`] seeded with 3 realistic clusters
/// (`prod-us-east-eks`, `staging-eu-west-gke`, `local-k3d-dev`).
pub struct MockCoreBackend {
    pub(crate) paths: StandardPaths,
    profile: PlatformProfile,
    pub(crate) config: RwLock<AppConfig>,
    pub(crate) world: RwLock<MockWorld>,
    store: Arc<LocalStore>,
    pub(crate) keychain: Arc<dyn KeychainBackend>,
    terminals: RwLock<BTreeMap<TerminalSessionId, MockTerminalState>>,
    log_cancels: RwLock<BTreeMap<LogStreamId, CancellationToken>>,
    port_forwards: RwLock<BTreeMap<PortForwardId, PortForwardStatus>>,
    next_local_port: RwLock<u16>,
    helm_repos: RwLock<Vec<HelmRepoEntry>>,
    ai_approvals: AiApprovalStore,
    mcp_server: LocalMcpServer,
    snapshot_seq: AtomicU64,
    /// Interval between follow-mode mock log ticks (short in tests if desired).
    log_follow_interval: Duration,
    update_cancel: RwLock<Option<CancellationToken>>,
    last_update_release: RwLock<Option<UpdateReleaseInfo>>,
    last_update_checked_ms: RwLock<Option<i64>>,
    next_update_check_ms: RwLock<Option<i64>>,
    update_origin: RwLock<InstallOrigin>,
    update_signing_warning: RwLock<Option<String>>,
    pub(crate) break_glass: Arc<BreakGlassStore>,
    pub(crate) impersonation: Arc<ImpersonationStore>,
    pub(crate) replay_store: Arc<ReplayStore>,
    pub(crate) web_server_state: RwLock<WebServerState>,
    pub(crate) falco_webhook_state: RwLock<FalcoWebhookReceiverState>,
    pub(crate) runtime_alerts: Arc<RuntimeAlertRing>,
    pub(crate) team_sync_spaces: RwLock<Vec<TeamSyncSpaceSummary>>,
    pub(crate) wasm_extensions: RwLock<Vec<WasmExtensionSummary>>,
    pub(crate) last_opt_plans: RwLock<BTreeMap<ClusterId, OptimizationPlan>>,
    pub(crate) mock_otlp_status: RwLock<clustivo_types::OtlpReceiverStatus>,
    pub(crate) mock_otlp_spans: RwLock<Vec<clustivo_types::TraceSpan>>,
}

impl Drop for MockCoreBackend {
    fn drop(&mut self) {
        let _ = self.mcp_server.stop();
        self.break_glass.clear();
        self.impersonation.clear_all();
        self.replay_store.clear();
    }
}

impl MockCoreBackend {
    /// Creates a new `MockCoreBackend` anchored at current wall-clock time so rendered
    /// ages look fresh in GUI previews and demo mode.
    #[must_use]
    pub fn new() -> Self {
        let now_ms = current_epoch_ms();
        Self::with_now(now_ms)
    }

    /// Creates a fully deterministic `MockCoreBackend` anchored at `now_epoch_ms`.
    #[must_use]
    pub fn with_now(now_epoch_ms: i64) -> Self {
        let store = LocalStore::open_in_memory()
            .map(Arc::new)
            .unwrap_or_else(|_| {
                let fallback = StandardPaths::for_home(std::env::temp_dir().join("clustivo-mock"));
                Arc::new(
                    LocalStore::open_path(&fallback.sqlite_db_path())
                        .unwrap_or_else(|_| panic!("failed opening fallback mock sqlite store")),
                )
            });
        Self::new_inner(now_epoch_ms, default_mock_config(), store)
    }

    /// Creates a `MockCoreBackend` with custom initial [`AppConfig`] and [`LocalStore`].
    #[must_use]
    pub fn with_config_and_store(
        now_epoch_ms: i64,
        config: AppConfig,
        store: Arc<LocalStore>,
    ) -> Self {
        Self::new_inner(now_epoch_ms, config, store)
    }

    fn new_inner(now_epoch_ms: i64, config: AppConfig, store: Arc<LocalStore>) -> Self {
        seed_mock_error_logs(&store, now_epoch_ms);
        let runtime_alerts = Arc::new(RuntimeAlertRing::new());
        for (cid, alerts) in seed_mock_runtime_alerts(now_epoch_ms) {
            runtime_alerts.push_alerts(&cid, alerts);
        }
        Self {
            paths: StandardPaths::for_home(std::env::temp_dir().join("clustivo-mock")),
            profile: PlatformProfile {
                os: OsKind::Linux,
                arch: std::env::consts::ARCH.to_owned(),
                hostname: "clustivo-mock".to_owned(),
                has_helm_cli: true,
                has_kubectl_cli: true,
            },
            config: RwLock::new(config),
            world: RwLock::new(build_mock_world(now_epoch_ms)),
            store,
            keychain: Arc::new(MockKeychainBackend::new()),
            terminals: RwLock::new(BTreeMap::new()),
            log_cancels: RwLock::new(BTreeMap::new()),
            port_forwards: RwLock::new(BTreeMap::new()),
            next_local_port: RwLock::new(18_080),
            helm_repos: RwLock::new(vec![
                HelmRepoEntry {
                    name: "bitnami".to_owned(),
                    url: "https://charts.bitnami.com/bitnami".to_owned(),
                    is_oci: false,
                },
                HelmRepoEntry {
                    name: "prometheus-community".to_owned(),
                    url: "https://prometheus-community.github.io/helm-charts".to_owned(),
                    is_oci: false,
                },
            ]),
            ai_approvals: AiApprovalStore::new(),
            mcp_server: LocalMcpServer::new(),
            snapshot_seq: AtomicU64::new(1),
            log_follow_interval: Duration::from_millis(600),
            update_cancel: RwLock::new(None),
            last_update_release: RwLock::new(None),
            last_update_checked_ms: RwLock::new(None),
            next_update_check_ms: RwLock::new(None),
            update_origin: RwLock::new(InstallOrigin::StandaloneBinary {
                exe_path: "/usr/local/bin/clustivo".to_owned(),
            }),
            update_signing_warning: RwLock::new(None),
            break_glass: Arc::new(BreakGlassStore::new()),
            impersonation: Arc::new(ImpersonationStore::new()),
            replay_store: Arc::new(ReplayStore::new()),
            web_server_state: RwLock::new(WebServerState {
                running: false,
                bind_address: "127.0.0.1:8787".to_owned(),
                tls_enabled: false,
                allow_remote: false,
                read_only: true,
                auth_mode: WebAuthMode::BearerToken,
                active_connections: 0,
                request_count: 0,
                listen_url: None,
                last_error: None,
            }),
            falco_webhook_state: RwLock::new(FalcoWebhookReceiverState {
                running: false,
                bind_address: FALCO_WEBHOOK_BIND_ADDR.to_owned(),
                port: 2801,
                received_events: 0,
                last_error: None,
            }),
            runtime_alerts,
            team_sync_spaces: RwLock::new(seed_mock_team_sync_spaces(now_epoch_ms)),
            wasm_extensions: RwLock::new(seed_mock_wasm_extensions()),
            last_opt_plans: RwLock::new(BTreeMap::new()),
            mock_otlp_status: RwLock::new(crate::obs_net_handlers::default_mock_otlp_status()),
            mock_otlp_spans: RwLock::new(crate::obs_net_handlers::seed_mock_otlp_spans(
                now_epoch_ms,
            )),
        }
    }

    /// Exposes the Break-Glass unlock store for deterministic expiry/audit assertions in tests.
    #[must_use]
    pub fn break_glass(&self) -> &Arc<BreakGlassStore> {
        &self.break_glass
    }

    /// Exposes the ephemeral RAM-only [`ImpersonationStore`] (`P0-1`).
    #[must_use]
    pub fn impersonation(&self) -> &Arc<ImpersonationStore> {
        &self.impersonation
    }

    /// Exposes the ephemeral RAM-only Offline Case Replay store (`P2-3`).
    #[must_use]
    pub fn replay_store(&self) -> &Arc<ReplayStore> {
        &self.replay_store
    }

    pub(crate) fn open_mock_intercept_terminal(
        &self,
        session_id: &TerminalSessionId,
        title: String,
        cluster_id: ClusterId,
        namespace: String,
        banner_lines: Vec<String>,
        size: TerminalSize,
    ) -> VtGridSnapshot {
        let prompt = format!("clustivo:{cluster_id}/{namespace}$ ");
        let state = MockTerminalState {
            size,
            title,
            lines: banner_lines,
            current_input: String::new(),
            prompt,
            namespace,
            cluster_id,
        };
        let snapshot = state.snapshot();
        if let Ok(mut guard) = self.terminals.write() {
            guard.insert(session_id.clone(), state);
        }
        snapshot
    }

    /// Overrides the hermetic [`StandardPaths`] used by this mock backend (ideal for tests).
    #[must_use]
    pub fn with_paths(mut self, paths: StandardPaths) -> Self {
        self.paths = paths;
        self
    }

    /// Overrides the simulated [`InstallOrigin`] and optional macOS `F-17.5` `signing_warning`.
    #[must_use]
    pub fn with_update_origin_and_warning(
        self,
        origin: InstallOrigin,
        signing_warning: Option<String>,
    ) -> Self {
        if let Ok(mut guard) = self.update_origin.write() {
            *guard = origin;
        }
        if let Ok(mut guard) = self.update_signing_warning.write() {
            *guard = signing_warning;
        }
        self
    }

    pub(crate) fn mock_update_status_snapshot(&self, state: UpdateState) -> UpdateStatusSnapshot {
        let origin = self
            .update_origin
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let signing_warning = self
            .update_signing_warning
            .read()
            .ok()
            .and_then(|g| g.clone());
        let mut snap = UpdateStatusSnapshot::from_state_and_origin(state, origin, signing_warning);
        if snap.last_checked_epoch_ms.is_none() {
            snap.last_checked_epoch_ms = self.last_update_checked_ms.read().ok().and_then(|g| *g);
        }
        if snap.next_check_epoch_ms.is_none() {
            snap.next_check_epoch_ms = self.next_update_check_ms.read().ok().and_then(|g| *g);
        }
        snap
    }

    fn mock_state_after_skip_change(&self) -> UpdateState {
        let cfg = self.config();
        let origin = self
            .update_origin
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let last_rel = self.last_update_release.read().ok().and_then(|g| g.clone());
        match last_rel {
            Some(info) => {
                if !origin.is_self_updatable() {
                    UpdateState::ExternallyManaged {
                        origin,
                        release: Some(Box::new(info)),
                    }
                } else if info.update_available
                    && !cfg.update_settings.is_version_skipped(&info.latest_version)
                {
                    UpdateState::Available(Box::new(info))
                } else {
                    UpdateState::UpToDate {
                        current_version: info.current_version,
                        checked_at_epoch_ms: info.checked_at_epoch_ms,
                        from_cache: info.from_cache,
                    }
                }
            }
            None if !origin.is_self_updatable() => UpdateState::ExternallyManaged {
                origin,
                release: None,
            },
            None => UpdateState::Idle,
        }
    }

    fn mock_restored_update_state_after_cancel(&self) -> UpdateState {
        let cfg = self.config();
        let origin = self
            .update_origin
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let last_rel = self.last_update_release.read().ok().and_then(|g| g.clone());
        match last_rel {
            Some(info) => {
                if !origin.is_self_updatable() {
                    UpdateState::ExternallyManaged {
                        origin,
                        release: Some(Box::new(info)),
                    }
                } else if info.update_available
                    && !cfg.update_settings.is_version_skipped(&info.latest_version)
                {
                    UpdateState::Available(Box::new(info))
                } else {
                    UpdateState::Idle
                }
            }
            None => UpdateState::Idle,
        }
    }

    /// Exports a mock cluster resource in [`ExportFormat::RawYaml`], [`ExportFormat::CleanYaml`],
    /// [`ExportFormat::NeatYaml`] (GitOps-ready via `strip_neat_gitops_yaml`), or
    /// [`ExportFormat::Json`], always redacting `Secret` payloads (`F-06.10`).
    pub fn export_resource(
        &self,
        key: &ObjectKey,
        format: ExportFormat,
    ) -> Result<String, AppError> {
        let (yaml, _, _, raw_json) =
            self.build_resource_full_payload(key, format.strips_managed_fields())?;
        crate::real_helpers::format_resource_export(&yaml, Some(&raw_json), format)
    }

    pub(crate) fn ai_approvals(&self) -> &AiApprovalStore {
        &self.ai_approvals
    }

    pub(crate) fn mcp_server(&self) -> &LocalMcpServer {
        &self.mcp_server
    }

    /// Returns the active MCP server bearer token when the local MCP server is running (`SEC-13`).
    #[must_use]
    pub fn mcp_auth_token(&self) -> Option<String> {
        self.mcp_server.active_auth_token()
    }

    fn mock_standalone_daemon_status(&self) -> clustivo_types::DaemonStatusInfo {
        let cfg = self.config();
        let connected_clusters = self.world.read().map(|w| w.clusters.len()).unwrap_or(0);
        let active_port_forwards = self.port_forwards.read().map(|g| g.len()).unwrap_or(0);
        let active_terminals = self.terminals.read().map(|g| g.len()).unwrap_or(0);
        clustivo_types::DaemonStatusInfo {
            running: false,
            pid: None,
            protocol_version: crate::daemon::DAEMON_PROTOCOL_VERSION,
            app_version: env!("CARGO_PKG_VERSION").to_owned(),
            build_id: crate::daemon::build_id().to_owned(),
            endpoint: self
                .paths
                .daemon_socket_path()
                .to_string_lossy()
                .into_owned(),
            uptime_secs: 0,
            connected_clients: 0,
            connected_clusters,
            active_port_forwards,
            active_ssh_tunnels: 0,
            mcp_running: self.mcp_server.status().running,
            keep_alive_on_gui_close: cfg.daemon_keep_alive_on_close,
            active_commands: 0,
            active_terminals,
        }
    }

    pub(crate) fn next_snapshot_seq(&self) -> u64 {
        self.snapshot_seq.fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) fn mock_helm_repos_snapshot(&self) -> Vec<HelmRepoEntry> {
        self.helm_repos
            .read()
            .ok()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub(crate) fn add_mock_helm_repo(&self, entry: HelmRepoEntry) {
        if let Ok(mut guard) = self.helm_repos.write() {
            if let Some(existing) = guard.iter_mut().find(|r| r.name == entry.name) {
                *existing = entry;
            } else {
                guard.push(entry);
            }
        }
    }

    /// Overrides the follow-mode log emission interval (useful for fast deterministic tests).
    #[must_use]
    pub fn with_log_follow_interval(mut self, interval: Duration) -> Self {
        self.log_follow_interval = interval;
        self
    }

    /// Exposes the in-memory SQLite store holding redacted mutation audit entries.
    #[must_use]
    pub fn store(&self) -> &Arc<LocalStore> {
        &self.store
    }

    /// Returns a snapshot of the catalog entries across all seeded clusters.
    #[must_use]
    pub fn catalog_entries(&self) -> Vec<clustivo_types::ClusterCatalogEntry> {
        let cfg = self.config();
        let now_ms = current_epoch_ms();
        let mut entries = if let Ok(world) = self.world.read() {
            world
                .clusters
                .values()
                .map(|c| {
                    let mut entry = c.catalog.clone();
                    entry.read_only = SafetyGuard::is_effective_read_only_full(
                        &entry.cluster_id,
                        &cfg,
                        &self.break_glass,
                        &self.impersonation,
                        now_ms,
                    );
                    entry
                })
                .collect()
        } else {
            Vec::new()
        };
        entries.extend(replay_catalog_entries(&self.replay_store));
        entries
    }

    /// Updates a cluster's connection state (e.g. for testing `SignInNeeded` UI states).
    pub fn set_cluster_state(&self, cluster_id: &ClusterId, state: ClusterConnectionState) {
        if let Ok(mut world) = self.world.write()
            && let Some(c) = world.clusters.get_mut(cluster_id)
        {
            c.catalog.connection_state = state;
        }
    }

    pub(crate) fn audit(&self, cmd: &CoreCommand, summary: &str) {
        let now_ms = self
            .world
            .read()
            .map(|w| w.now_epoch_ms)
            .unwrap_or_else(|_| current_epoch_ms());
        let impersonated_as = cmd
            .target_cluster_id()
            .and_then(|cid| self.impersonation.impersonated_as_label(cid));
        drop(SafetyGuard::record_mutation_audit_with_impersonation(
            &self.store,
            cmd,
            summary,
            now_ms,
            impersonated_as.as_deref(),
        ));
    }

    pub(crate) fn find_resource(&self, key: &ObjectKey) -> Option<ResourceRecord> {
        if SafetyGuard::is_replay_cluster_id(&key.cluster_id) {
            return self.find_replay_resource(key);
        }
        let world = self.world.read().ok()?;
        let cluster = world.clusters.get(&key.cluster_id)?;
        let list = cluster.resources.get(&key.kind.canonical_key())?;
        list.iter()
            .find(|r| {
                r.key.uid == key.uid || (r.key.name == key.name && r.key.namespace == key.namespace)
            })
            .cloned()
    }

    pub(crate) fn find_mock_port_forward(&self, id: &PortForwardId) -> Option<PortForwardStatus> {
        self.port_forwards
            .read()
            .ok()
            .and_then(|g| g.get(id).cloned())
    }

    fn used_by_refs(&self, key: &ObjectKey) -> Vec<ObjectKey> {
        let pods = if SafetyGuard::is_replay_cluster_id(&key.cluster_id) {
            let Some(snap) = self.replay_store.snapshot(&key.cluster_id) else {
                return Vec::new();
            };
            let Some(list) = snap
                .resources_by_kind
                .get(&ResourceKindRef::pod().canonical_key())
            else {
                return Vec::new();
            };
            list.iter().cloned().collect::<Vec<_>>()
        } else {
            let Ok(world) = self.world.read() else {
                return Vec::new();
            };
            let Some(cluster) = world.clusters.get(&key.cluster_id) else {
                return Vec::new();
            };
            let Some(list) = cluster
                .resources
                .get(&ResourceKindRef::pod().canonical_key())
            else {
                return Vec::new();
            };
            list.clone()
        };
        let mut refs = Vec::new();
        for pod in &pods {
            if pod.key.namespace != key.namespace {
                continue;
            }
            let Some(volumes) = pod
                .summary_json
                .as_ref()
                .and_then(|j| j.pointer("/spec/volumes"))
                .and_then(Value::as_array)
            else {
                continue;
            };
            let matches = volumes.iter().any(|vol| match key.kind.kind.as_str() {
                "ConfigMap" => {
                    vol.pointer("/configMap/name").and_then(Value::as_str)
                        == Some(key.name.as_str())
                }
                "Secret" => {
                    vol.pointer("/secret/secretName").and_then(Value::as_str)
                        == Some(key.name.as_str())
                }
                "PersistentVolumeClaim" => {
                    vol.pointer("/persistentVolumeClaim/claimName")
                        .and_then(Value::as_str)
                        == Some(key.name.as_str())
                }
                _ => false,
            });
            if matches {
                refs.push(pod.key.clone());
            }
        }
        refs
    }

    pub(crate) fn build_resource_full_payload(
        &self,
        key: &ObjectKey,
        strip_managed_fields: bool,
    ) -> Result<
        (
            String,
            Option<clustivo_types::PodTriageCard>,
            Vec<ObjectKey>,
            Value,
        ),
        AppError,
    > {
        let rec = self.find_resource(key).ok_or_else(|| {
            AppError::not_found(format!("resource `{}` not found", key.display_qualified()))
        })?;
        let mut json_val = rec.summary_json.as_deref().cloned().unwrap_or_else(|| {
            json!({
                "apiVersion": rec.key.kind.api_version(),
                "kind": rec.key.kind.kind,
                "metadata": {
                    "name": rec.key.name,
                    "namespace": rec.key.namespace,
                    "uid": rec.key.uid.as_str(),
                    "resourceVersion": rec.resource_version,
                    "labels": rec.labels,
                    "annotations": rec.annotations,
                },
                "status": {
                    "phase": rec.status_phase
                }
            })
        });
        if !strip_managed_fields
            && let Some(meta) = json_val.get_mut("metadata").and_then(Value::as_object_mut)
        {
            meta.insert(
                "managedFields".to_owned(),
                json!([{
                    "manager": "clustivo-mock",
                    "operation": "Apply",
                    "apiVersion": rec.key.kind.api_version()
                }]),
            );
        }
        // Always redact Secret payloads in full YAML/JSON views; explicit RevealSecret decodes keys.
        let safe_json = SafetyGuard::redact_json_secrets(&json_val);
        let yaml = json_to_simple_yaml(&safe_json);
        let triage = mock_triage_for_pod(&rec);
        let used_by = self.used_by_refs(&rec.key);
        Ok((yaml, triage, used_by, safe_json))
    }

    fn resolve_target_pods(
        &self,
        cluster_id: &ClusterId,
        namespace: &str,
        target: &LogTarget,
    ) -> Vec<(String, String)> {
        let Ok(world) = self.world.read() else {
            return Vec::new();
        };
        let Some(cluster) = world.clusters.get(cluster_id) else {
            return Vec::new();
        };
        let pods = cluster
            .resources
            .get(&ResourceKindRef::pod().canonical_key())
            .cloned()
            .unwrap_or_default();
        let mut matched = Vec::new();
        for pod in pods {
            if !namespace.is_empty() && pod.key.namespace.as_deref() != Some(namespace) {
                continue;
            }
            let container = pod
                .extra_columns
                .get("CONTAINER")
                .cloned()
                .unwrap_or_else(|| "app".to_owned());
            let include = match target {
                LogTarget::Pod { name, .. } => pod.key.name == *name,
                LogTarget::Workload { name, .. } => {
                    pod.labels.get("app").map(String::as_str) == Some(name.as_str())
                        || pod.key.name.starts_with(name)
                }
                LogTarget::LabelSelector(sel) => {
                    if let Some((k, v)) = sel.split_once('=') {
                        pod.labels.get(k.trim()).map(String::as_str) == Some(v.trim())
                    } else {
                        true
                    }
                }
            };
            if include {
                let c = match target {
                    LogTarget::Pod {
                        container: Some(c), ..
                    } => c.clone(),
                    _ => container,
                };
                matched.push((pod.key.name, c));
            }
        }
        matched
    }

    fn build_mock_log_chunk(
        &self,
        spec: &LogStreamSpec,
        seq_start: u64,
        pods: &[(String, String)],
        total_matching: usize,
        count: usize,
    ) -> LogChunk {
        let mut lines = Vec::new();
        let cap = spec.max_concurrent_streams.max(1);
        let active_pods: Vec<&(String, String)> = pods.iter().take(cap).collect();
        let mut notices = Vec::new();
        if total_matching > cap {
            notices.push(format!("Showing {cap} of {total_matching} matching pods"));
        }
        if active_pods.is_empty() {
            notices.push("No matching pods found in namespace".to_owned());
            return LogChunk {
                stream_id: spec.stream_id.clone(),
                lines,
                active_pod_count: 0,
                total_matching_pods: 0,
                notices,
                terminated_pods: Vec::new(),
            };
        }

        let templates: &[(&str, LogSeverity, bool)] = &[
            (
                r#"{"level":"info","msg":"request completed","method":"POST","path":"/v1/checkout","status":200,"latency_ms":18,"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7"}"#,
                LogSeverity::Info,
                true,
            ),
            (
                "\u{001b}[33mWARN\u{001b}[0m retrying webhook dispatch (attempt 2/5)",
                LogSeverity::Warn,
                false,
            ),
            (
                r#"{"level":"error","msg":"stripe signature verification failed","err":"invalid_sig","code":401,"trace_id":"91a82e4410cd77b2f83412ab990c11e0","span_id":"b7ad6b7169203331"}"#,
                LogSeverity::Error,
                true,
            ),
            ("GET /healthz 200 OK 0.4ms", LogSeverity::Debug, false),
        ];

        for i in 0..count {
            let (pod_name, container_name) = active_pods[i % active_pods.len()];
            let (raw, severity, is_json) = templates[(seq_start as usize + i) % templates.len()];
            let plain = strip_simple_ansi(raw);
            let spans = if raw.contains("\u{001b}[33m") {
                vec![LogSpan::new(0, 4, Some([245, 165, 36]), None, true, false)]
            } else {
                Vec::new()
            };
            let (trace_id, span_id, json_level) = if is_json {
                clustivo_types::extract_json_log_fields(&plain)
            } else {
                (None, None, None)
            };
            lines.push(LogLine {
                seq: seq_start + i as u64,
                timestamp_rfc3339: spec
                    .timestamps
                    .then(|| format!("2026-12-20T00:{:02}:{:02}Z", (i / 60) % 60, i % 60)),
                pod_name: std::sync::Arc::from(pod_name.as_str()),
                container_name: std::sync::Arc::from(container_name.as_str()),
                pod_color_index: u8::try_from(i % active_pods.len() % 12).unwrap_or(0),
                raw_text: (raw != plain).then(|| raw.into()),
                plain_text: plain,
                severity,
                is_json,
                pod_terminated: spec.previous,
                spans,
                trace_id,
                span_id,
                json_level,
            });
        }

        LogChunk {
            stream_id: spec.stream_id.clone(),
            lines,
            active_pod_count: active_pods.len(),
            total_matching_pods: total_matching,
            notices,
            terminated_pods: Vec::new(),
        }
    }

    pub(crate) fn build_topology_graph(
        cluster: &MockClusterState,
        namespace: Option<&str>,
        layout: TopologyLayoutKind,
        hidden_kinds: &[String],
        ego_center: Option<&ObjectKey>,
        ego_hops: u8,
    ) -> TopologyGraph {
        let hidden: BTreeSet<String> = hidden_kinds
            .iter()
            .map(|k| k.to_ascii_lowercase())
            .collect();

        let mut all_nodes = Vec::new();
        let mut id_by_uid: BTreeMap<String, String> = BTreeMap::new();
        let mut id_by_ns_name: BTreeMap<(Option<String>, String, String), String> = BTreeMap::new();
        let mut groups_map: BTreeMap<String, Vec<usize>> = BTreeMap::new();

        for records in cluster.resources.values() {
            for rec in records {
                if let Some(ns) = namespace
                    && rec.key.namespace.as_deref() != Some(ns)
                {
                    continue;
                }
                let kind_lc = rec.key.kind.kind.to_ascii_lowercase();
                if hidden.contains(&kind_lc) {
                    continue;
                }
                if !matches!(
                    rec.key.kind.kind.as_str(),
                    "Deployment"
                        | "StatefulSet"
                        | "ReplicaSet"
                        | "Pod"
                        | "Service"
                        | "Ingress"
                        | "HTTPRoute"
                        | "ConfigMap"
                        | "Secret"
                        | "PersistentVolumeClaim"
                        | "NetworkPolicy"
                        | "Application"
                ) {
                    continue;
                }
                let node_id = format!("{}:{}", rec.key.kind.kind, rec.key.uid.as_str());
                let group_id = rec
                    .key
                    .namespace
                    .clone()
                    .unwrap_or_else(|| "cluster".to_owned());
                id_by_uid.insert(rec.key.uid.as_str().to_owned(), node_id.clone());
                id_by_ns_name.insert(
                    (
                        rec.key.namespace.clone(),
                        rec.key.kind.kind.clone(),
                        rec.key.name.clone(),
                    ),
                    node_id.clone(),
                );
                let idx = all_nodes.len();
                all_nodes.push(TopologyNode {
                    id: node_id,
                    key: rec.key.clone(),
                    x: 0.0,
                    y: 0.0,
                    w: 180.0,
                    h: 56.0,
                    group_id: Some(group_id.clone()),
                    health: rec.health,
                    badges: vec![rec.key.kind.kind.clone(), rec.status_phase.clone()],
                    in_blast_radius: rec.health == HealthLevel::Error,
                });
                groups_map.entry(group_id).or_default().push(idx);
            }
        }

        // Build semantic edges
        let mut edges = Vec::new();
        for records in cluster.resources.values() {
            for rec in records {
                let Some(to_id) = id_by_uid.get(rec.key.uid.as_str()) else {
                    continue;
                };
                for owner_uid in &rec.owner_uids {
                    if let Some(from_id) = id_by_uid.get(owner_uid.as_str()) {
                        edges.push(TopologyEdge {
                            from: from_id.clone(),
                            to: to_id.clone(),
                            relation: TopologyRelationKind::Owner,
                            label: Some("owns".to_owned()),
                        });
                    }
                }
                if rec.key.kind.kind == "Service"
                    && let Some(app) = rec.labels.get("app")
                {
                    for target in &all_nodes {
                        if target.key.namespace == rec.key.namespace
                            && target.key.kind.kind == "Pod"
                            && target.key.name.starts_with(app)
                        {
                            edges.push(TopologyEdge {
                                from: to_id.clone(),
                                to: target.id.clone(),
                                relation: TopologyRelationKind::Selector,
                                label: Some("routes".to_owned()),
                            });
                        }
                    }
                }
                if rec.key.kind.kind == "Ingress" || rec.key.kind.kind == "HTTPRoute" {
                    for target in &all_nodes {
                        if target.key.namespace == rec.key.namespace
                            && target.key.kind.kind == "Service"
                        {
                            edges.push(TopologyEdge {
                                from: to_id.clone(),
                                to: target.id.clone(),
                                relation: TopologyRelationKind::Route,
                                label: Some("http".to_owned()),
                            });
                        }
                    }
                }
                if rec.key.kind.kind == "Pod"
                    && let Some(vols) = rec
                        .summary_json
                        .as_ref()
                        .and_then(|j| j.pointer("/spec/volumes"))
                        .and_then(Value::as_array)
                {
                    for vol in vols {
                        let ref_pair = vol
                            .pointer("/configMap/name")
                            .and_then(Value::as_str)
                            .map(|n| ("ConfigMap", n))
                            .or_else(|| {
                                vol.pointer("/secret/secretName")
                                    .and_then(Value::as_str)
                                    .map(|n| ("Secret", n))
                            })
                            .or_else(|| {
                                vol.pointer("/persistentVolumeClaim/claimName")
                                    .and_then(Value::as_str)
                                    .map(|n| ("PersistentVolumeClaim", n))
                            });
                        if let Some((rk, rn)) = ref_pair
                            && let Some(target_id) = id_by_ns_name.get(&(
                                rec.key.namespace.clone(),
                                rk.to_owned(),
                                rn.to_owned(),
                            ))
                        {
                            edges.push(TopologyEdge {
                                from: to_id.clone(),
                                to: target_id.clone(),
                                relation: TopologyRelationKind::Mount,
                                label: Some("mounts".to_owned()),
                            });
                        }
                    }
                }
            }
        }

        // If ReplicaSet is hidden, bridge Deployment -> Pod directly
        if hidden.contains("replicaset") {
            let mut dep_by_app: BTreeMap<(Option<String>, String), String> = BTreeMap::new();
            for n in &all_nodes {
                if n.key.kind.kind == "Deployment" {
                    dep_by_app.insert((n.key.namespace.clone(), n.key.name.clone()), n.id.clone());
                }
            }
            for n in &all_nodes {
                if n.key.kind.kind == "Pod" {
                    for ((ns, app), dep_id) in &dep_by_app {
                        if *ns == n.key.namespace && n.key.name.starts_with(app) {
                            edges.push(TopologyEdge {
                                from: dep_id.clone(),
                                to: n.id.clone(),
                                relation: TopologyRelationKind::Bridged,
                                label: Some("bridged".to_owned()),
                            });
                        }
                    }
                }
            }
        }

        // Optional ego subgraph filter
        if let Some(center) = ego_center
            && let Some(center_id) = id_by_uid.get(center.uid.as_str())
        {
            let mut kept: BTreeSet<String> = BTreeSet::new();
            let mut frontier = VecDeque::new();
            kept.insert(center_id.clone());
            frontier.push_back((center_id.clone(), 0_u8));
            while let Some((cur, depth)) = frontier.pop_front() {
                if depth >= ego_hops {
                    continue;
                }
                for e in &edges {
                    if e.from == cur && kept.insert(e.to.clone()) {
                        frontier.push_back((e.to.clone(), depth + 1));
                    } else if e.to == cur && kept.insert(e.from.clone()) {
                        frontier.push_back((e.from.clone(), depth + 1));
                    }
                }
            }
            all_nodes.retain(|n| kept.contains(&n.id));
            edges.retain(|e| kept.contains(&e.from) && kept.contains(&e.to));
            groups_map.clear();
            for (idx, n) in all_nodes.iter().enumerate() {
                let g = n.group_id.clone().unwrap_or_else(|| "cluster".to_owned());
                groups_map.entry(g).or_default().push(idx);
            }
        }

        // Deterministic layout coordinates
        let effective_layout = if layout == TopologyLayoutKind::Force && all_nodes.len() > 400 {
            TopologyLayoutKind::Architecture
        } else {
            layout
        };
        let mut groups = Vec::new();
        let mut group_x = 40.0_f32;
        for (g_name, indices) in &groups_map {
            let col_count = match effective_layout {
                TopologyLayoutKind::Lanes => 1_usize,
                _ => 2_usize,
            };
            let rows = indices.len().div_ceil(col_count).max(1);
            let gw = (col_count as f32) * 210.0 + 36.0;
            let gh = (rows as f32) * 80.0 + 56.0;
            for (pos, &node_idx) in indices.iter().enumerate() {
                let col = pos % col_count;
                let row = pos / col_count;
                all_nodes[node_idx].x = group_x + 18.0 + (col as f32) * 210.0;
                all_nodes[node_idx].y = 84.0 + (row as f32) * 80.0;
            }
            groups.push(TopologyGroupBox {
                id: g_name.clone(),
                title: g_name.clone(),
                kind: if g_name == "argocd" {
                    "ArgoCD".to_owned()
                } else {
                    "Namespace".to_owned()
                },
                x: group_x,
                y: 40.0,
                w: gw,
                h: gh,
            });
            group_x += gw + 40.0;
        }

        TopologyGraph {
            cluster_id: cluster.catalog.cluster_id.clone(),
            layout,
            effective_layout,
            nodes: all_nodes,
            edges,
            groups,
            fallback_banner: None,
            over_limit_namespaces: Vec::new(),
        }
    }

    fn build_xray_tree(
        cluster: &MockClusterState,
        namespace: Option<&str>,
        root: Option<&ObjectKey>,
    ) -> Vec<XRayTreeNode> {
        let deps = cluster
            .resources
            .get(&ResourceKindRef::deployment().canonical_key())
            .cloned()
            .unwrap_or_default();
        let rs_kind = ResourceKindRef {
            group: "apps".to_owned(),
            version: "v1".to_owned(),
            kind: "ReplicaSet".to_owned(),
            plural: "replicasets".to_owned(),
            namespaced: true,
            short_names: vec!["rs".to_owned()],
            category: ResourceCategory::Workloads,
        };
        let rsets = cluster
            .resources
            .get(&rs_kind.canonical_key())
            .cloned()
            .unwrap_or_default();
        let pods = cluster
            .resources
            .get(&ResourceKindRef::pod().canonical_key())
            .cloned()
            .unwrap_or_default();

        let mut roots = Vec::new();
        for dep in deps {
            if let Some(ns) = namespace
                && dep.key.namespace.as_deref() != Some(ns)
            {
                continue;
            }
            if let Some(target) = root
                && dep.key.uid != target.uid
                && dep.key.name != target.name
            {
                continue;
            }
            let mut dep_children = Vec::new();
            let owned_rs: Vec<&ResourceRecord> = rsets
                .iter()
                .filter(|rs| rs.owner_uids.contains(&dep.key.uid))
                .collect();
            for rs in &owned_rs {
                let rs_pods: Vec<XRayTreeNode> = pods
                    .iter()
                    .filter(|p| p.owner_uids.contains(&rs.key.uid))
                    .map(|p| XRayTreeNode {
                        id: p.key.uid.as_str().to_owned(),
                        key: p.key.clone(),
                        label: p.key.name.clone(),
                        status: p.status_phase.clone(),
                        health: p.health,
                        children: Vec::new(),
                    })
                    .collect();
                dep_children.push(XRayTreeNode {
                    id: rs.key.uid.as_str().to_owned(),
                    key: rs.key.clone(),
                    label: rs.key.name.clone(),
                    status: rs.status_phase.clone(),
                    health: rs.health,
                    children: rs_pods,
                });
            }
            if dep_children.is_empty() {
                for p in pods.iter().filter(|p| p.owner_uids.contains(&dep.key.uid)) {
                    dep_children.push(XRayTreeNode {
                        id: p.key.uid.as_str().to_owned(),
                        key: p.key.clone(),
                        label: p.key.name.clone(),
                        status: p.status_phase.clone(),
                        health: p.health,
                        children: Vec::new(),
                    });
                }
            }
            roots.push(XRayTreeNode {
                id: dep.key.uid.as_str().to_owned(),
                key: dep.key.clone(),
                label: dep.key.display_qualified(),
                status: dep.status_phase.clone(),
                health: dep.health,
                children: dep_children,
            });
        }
        roots
    }

    fn apply_yaml_mutation(
        &self,
        cluster_id: &ClusterId,
        yaml: &str,
    ) -> Result<(ResourceKindRef, ResourceRecord), AppError> {
        let parsed = parse_simple_yaml_header(yaml)?;
        let mut world = self
            .world
            .write()
            .map_err(|_| AppError::internal("mock world lock poisoned"))?;
        world.next_resource_version += 1;
        let rv = world.next_resource_version.to_string();
        let now = world.now_epoch_ms;
        let cluster = world
            .clusters
            .get_mut(cluster_id)
            .ok_or_else(|| AppError::not_found(format!("unknown cluster `{cluster_id}`")))?;

        let kind_ref = cluster
            .discovered_kinds
            .iter()
            .find(|k| k.kind.eq_ignore_ascii_case(&parsed.kind))
            .cloned()
            .unwrap_or_else(|| ResourceKindRef {
                group: parsed.group.clone(),
                version: parsed.version.clone(),
                kind: parsed.kind.clone(),
                plural: format!("{}s", parsed.kind.to_ascii_lowercase()),
                namespaced: parsed.namespace.is_some(),
                short_names: Vec::new(),
                category: ResourceCategory::Custom,
            });

        let list = cluster
            .resources
            .entry(kind_ref.canonical_key())
            .or_default();
        let existing_idx = list
            .iter()
            .position(|r| r.key.name == parsed.name && r.key.namespace == parsed.namespace);
        let record = if let Some(idx) = existing_idx {
            let rec = &mut list[idx];
            rec.resource_version = rv;
            rec.annotations
                .insert("clustivo.dev/last-apply".to_owned(), now.to_string());
            if let Some(replicas) = parsed.replicas {
                rec.ready_ratio = Some((replicas, replicas));
                rec.extra_columns
                    .insert("REPLICAS".to_owned(), format!("{replicas}/{replicas}"));
            }
            rec.clone()
        } else {
            let uid = ResourceUid::from(format!("mock-applied-{rv}"));
            let rec = ResourceRecord {
                key: ObjectKey {
                    cluster_id: cluster_id.clone(),
                    kind: kind_ref.clone(),
                    namespace: parsed.namespace,
                    name: parsed.name,
                    uid,
                },
                resource_version: rv,
                created_at_epoch_ms: now,
                status_phase: "Active".to_owned(),
                health: HealthLevel::Healthy,
                ready_ratio: parsed.replicas.map(|rep| (rep, rep)),
                ..ResourceRecord::default()
            };
            list.push(rec.clone());
            rec
        };
        Ok((kind_ref, record))
    }

    fn compute_helm_diff(from: &HelmReleaseDetail, to: &HelmReleaseDetail) -> HelmRevisionDiff {
        let (values_diff, values_added, values_removed) =
            simple_line_diff(&from.user_values_yaml, &to.user_values_yaml);
        let (manifest_diff, manifest_added, manifest_removed) =
            simple_line_diff(&from.manifest_yaml, &to.manifest_yaml);
        HelmRevisionDiff {
            cluster_id: to.summary.cluster_id.clone(),
            namespace: to.summary.namespace.clone(),
            release_name: to.summary.name.clone(),
            from_revision: from.summary.revision,
            to_revision: to.summary.revision,
            values_diff,
            manifest_diff,
            values_added,
            values_removed,
            manifest_added,
            manifest_removed,
        }
    }
}

impl Default for MockCoreBackend {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl CoreBackend for MockCoreBackend {
    async fn execute(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), AppError> {
        if cancel.is_cancelled() {
            return Err(AppError::cancelled());
        }
        let now_ms = current_epoch_ms();
        let expired = self.break_glass.prune_expired(now_ms);
        if !expired.is_empty() {
            for st in &expired {
                drop(SafetyGuard::record_break_glass_audit(
                    &self.store,
                    &st.cluster_id,
                    "break_glass_relock",
                    &format!(
                        "Break-Glass unlock expired for `{}` (duration={})",
                        st.cluster_name,
                        st.duration.label()
                    ),
                    now_ms,
                ));
            }
            drop(
                events
                    .send(CoreEvent::BreakGlassStateUpdated(
                        self.break_glass.active_states(now_ms),
                    ))
                    .await,
            );
        }
        let current_cfg = self.config();
        SafetyGuard::check_command_full(
            &cmd,
            &current_cfg,
            &self.break_glass,
            &self.impersonation,
            now_ms,
            &[],
        )?;

        // Keep `execute` stack frame compact on debug threads by boxing each sub-dispatcher.
        match cmd {
            other @ (CoreCommand::RefreshWasmCatalog { .. }
            | CoreCommand::InstallWasmFromCatalog(_)
            | CoreCommand::AddTrustedWasmPublisherKey { .. }
            | CoreCommand::RemoveTrustedWasmPublisherKey { .. }
            | CoreCommand::ListTrustedWasmPublisherKeys
            | CoreCommand::ImportCloudBillingCsv(_)
            | CoreCommand::ListBillingImports
            | CoreCommand::ReconcileBillingImport { .. }
            | CoreCommand::DeleteBillingImport { .. }
            | CoreCommand::ExportBillingReconciliationCsv { .. }
            | CoreCommand::ExportIncidentCase(_)
            | CoreCommand::OpenIncidentCase { .. }
            | CoreCommand::CloseIncidentCase { .. }) => {
                self.execute_p2_command(other, events, cancel).await
            }
            CoreCommand::CompareEnvironments(spec)
                if spec
                    .targets
                    .iter()
                    .any(|t| SafetyGuard::is_replay_cluster_id(&t.cluster_id)) =>
            {
                if !(2..=4).contains(&spec.targets.len()) {
                    return Err(AppError::validation(
                        "multi-cluster compare requires between 2 and 4 environment targets",
                    ));
                }
                let mut snapshots = Vec::with_capacity(spec.targets.len());
                for target in &spec.targets {
                    snapshots.push((
                        target.clone(),
                        self.replay_or_mock_snapshot(&target.cluster_id)?,
                    ));
                }
                let pairs: Vec<_> = snapshots.iter().map(|(t, s)| (t.clone(), s)).collect();
                let matrix = clustivo_analysis::build_environment_compare_matrix(
                    &spec,
                    &pairs,
                    self.mock_now_ms(),
                );
                drop(
                    events
                        .send(CoreEvent::EnvironmentCompareReady(Box::new(matrix)))
                        .await,
                );
                Ok(())
            }
            CoreCommand::RunRcaPlaybook(request)
                if SafetyGuard::is_replay_cluster_id(&request.cluster_id) =>
            {
                let mounted = self.replay_store.get(&request.cluster_id).ok_or_else(|| {
                    AppError::not_found(format!(
                        "offline case replay `{}` is not mounted",
                        request.cluster_id
                    ))
                })?;
                let dossier = if let Some(existing) = mounted.bundle.rca_dossier.clone() {
                    existing
                } else {
                    let logs: Vec<String> = mounted
                        .bundle
                        .redacted_logs
                        .iter()
                        .flat_map(|e| e.lines.iter().cloned())
                        .take(request.max_log_lines.max(1))
                        .collect();
                    clustivo_analysis::run_rca_playbook(&clustivo_analysis::rca::RcaAnalysisInput {
                        request,
                        snapshot: Some(&mounted.bundle.snapshot),
                        alerts: &[],
                        events: &[],
                        redacted_logs: &logs,
                        logs_rbac_denied: false,
                        now_epoch_ms: mounted.bundle.exported_at_epoch_ms,
                    })
                };
                drop(
                    events
                        .send(CoreEvent::RcaDossierReady(Box::new(dossier)))
                        .await,
                );
                Ok(())
            }
            other @ (CoreCommand::CheckHelmLiveDrift { .. }
            | CoreCommand::GetAiRoProxyAudit
            | CoreCommand::RunHttpDiagnosticBench(_)
            | CoreCommand::CheckKubeconfigPermissions) => {
                self.execute_p1_command(other, events).await
            }
            other @ (CoreCommand::SetSessionImpersonation { .. }
            | CoreCommand::ClearSessionImpersonation { .. }
            | CoreCommand::InspectImageLayers { .. }
            | CoreCommand::CompareEnvironments(_)
            | CoreCommand::ExportCompareMatrix { .. }
            | CoreCommand::RunRcaPlaybook(_)
            | CoreCommand::ExportRcaDossier { .. }
            | CoreCommand::InspectPodCertificateRequests { .. }
            | CoreCommand::InspectKueueAndJobSet { .. }) => {
                self.execute_p0_command(other, events).await
            }
            other @ (CoreCommand::InspectAutoScaling { .. }
            | CoreCommand::PauseKedaScaledObject { .. }
            | CoreCommand::InspectDeviceResources { .. }
            | CoreCommand::InspectArgoCd { .. }
            | CoreCommand::ArgoRolloutMutate { .. }
            | CoreCommand::ArgoCdHardRefresh { .. }
            | CoreCommand::ArgoCdTerminateOperation { .. }
            | CoreCommand::InspectFluxCd { .. }
            | CoreCommand::FluxForceSync { .. }
            | CoreCommand::FluxPullSource { .. }
            | CoreCommand::LoadFavorites
            | CoreCommand::ToggleFavorite(_)
            | CoreCommand::InspectExternalSecrets { .. }
            | CoreCommand::InspectCnpg { .. }
            | CoreCommand::InspectOpenEverest { .. }
            | CoreCommand::ExternalSecretForceRefresh { .. }) => {
                self.execute_lens_2026_command(other, events).await
            }
            other @ (CoreCommand::BuildImageInventory { .. }
            | CoreCommand::CheckOutdatedImagesAndCharts { .. }
            | CoreCommand::RunComplianceScorecard { .. }
            | CoreCommand::AnalyzeStrandedCapacity { .. }
            | CoreCommand::VeleroTriggerBackup { .. }
            | CoreCommand::FlaggerCanaryAction { .. }
            | CoreCommand::LoadCustomViews
            | CoreCommand::SaveCustomViews { .. }
            | CoreCommand::TailContainerFile { .. }
            | CoreCommand::DownloadContainerTarArchive { .. }
            | CoreCommand::UploadContainerFile { .. }
            | CoreCommand::ExportSlicedGitOpsDirectory { .. }
            | CoreCommand::ListCustomThemes
            | CoreCommand::SaveCustomTheme(_)
            | CoreCommand::InspectAiWorkloads { .. }
            | CoreCommand::GenerateAutoFixPatch { .. }
            | CoreCommand::InspectVClusterLineage { .. }
            | CoreCommand::TestDesktopNotification { .. }) => {
                self.execute_v020_command(other, events).await
            }
            other @ (CoreCommand::InspectCrossplane { .. }
            | CoreCommand::CrossplaneMutateAnnotation { .. }
            | CoreCommand::RunWhatIfSimulation(_)) => {
                self.execute_xplane_whatif_command(other, events).await
            }
            other @ (CoreCommand::StartOtlpReceiver { .. }
            | CoreCommand::StopOtlpReceiver
            | CoreCommand::ClearOtlpTraces
            | CoreCommand::GetOtlpTracesReport
            | CoreCommand::ExportOtlpTracesJson { .. }
            | CoreCommand::RunDnsProbeStatic { .. }
            | CoreCommand::RunDnsProbeActive(_)
            | CoreCommand::InspectAuthHealth { .. }) => {
                self.execute_obs_net_command(other, events).await
            }
            CoreCommand::ApproveAiAction {
                proposal_id,
                confirmation_name,
            } => {
                Box::pin(self.mock_approve_ai_action(
                    proposal_id,
                    confirmation_name,
                    &events,
                    cancel,
                ))
                .await
            }
            other => Box::pin(self.execute_mock_part1(other, events, cancel)).await,
        }
    }

    fn profile(&self) -> PlatformProfile {
        self.profile.clone()
    }

    fn config(&self) -> AppConfig {
        self.config
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    fn paths(&self) -> StandardPaths {
        self.paths.clone()
    }
}

impl MockCoreBackend {
    #[inline(never)]
    async fn execute_mock_part1(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), AppError> {
        let now_ms = current_epoch_ms();
        match cmd {
            CoreCommand::ReloadKubeconfigs => {
                drop(
                    events
                        .send(CoreEvent::CatalogUpdated(self.catalog_entries()))
                        .await,
                );
                Ok(())
            }
            CoreCommand::ConnectCluster { cluster_id } => {
                if SafetyGuard::is_replay_cluster_id(&cluster_id) {
                    let mounted = self.replay_store.get(&cluster_id).ok_or_else(|| {
                        AppError::not_found(format!(
                            "offline case replay `{cluster_id}` is not mounted"
                        ))
                    })?;
                    let modules = clustivo_analysis::detect_cluster_ecosystem_modules(
                        &mounted.bundle.snapshot,
                    );
                    drop(
                        events
                            .send(CoreEvent::ClusterStateChanged {
                                cluster_id: cluster_id.clone(),
                                state: ClusterConnectionState::Connected,
                                version: None,
                            })
                            .await,
                    );
                    drop(
                        events
                            .send(CoreEvent::NamespacesUpdated {
                                cluster_id: cluster_id.clone(),
                                namespaces: mounted.bundle.snapshot.namespaces.clone(),
                            })
                            .await,
                    );
                    drop(
                        events
                            .send(CoreEvent::DiscoveredKindsUpdated {
                                cluster_id: cluster_id.clone(),
                                kinds: mounted.bundle.snapshot.discovered_kinds.clone(),
                            })
                            .await,
                    );
                    drop(
                        events
                            .send(CoreEvent::EcosystemModulesDetected {
                                cluster_id: cluster_id.clone(),
                                modules,
                            })
                            .await,
                    );
                    drop(
                        events
                            .send(CoreEvent::ControlPlaneUpdated {
                                cluster_id,
                                health: clustivo_types::ControlPlaneHealth::default(),
                            })
                            .await,
                    );
                    return Ok(());
                }
                let snapshot = {
                    let mut world = self
                        .world
                        .write()
                        .map_err(|_| AppError::internal("mock world lock poisoned"))?;
                    let c = world.clusters.get_mut(&cluster_id).ok_or_else(|| {
                        AppError::not_found(format!("unknown cluster `{cluster_id}`"))
                    })?;
                    c.catalog.connection_state = ClusterConnectionState::Connected;
                    (
                        c.catalog.server_version.clone(),
                        c.namespaces.clone(),
                        c.discovered_kinds.clone(),
                        c.control_plane.clone(),
                    )
                };
                drop(
                    events
                        .send(CoreEvent::ClusterStateChanged {
                            cluster_id: cluster_id.clone(),
                            state: ClusterConnectionState::Connected,
                            version: snapshot.0,
                        })
                        .await,
                );
                drop(
                    events
                        .send(CoreEvent::NamespacesUpdated {
                            cluster_id: cluster_id.clone(),
                            namespaces: snapshot.1,
                        })
                        .await,
                );
                let modules = self
                    .mock_cluster_snapshot(&cluster_id)
                    .map(|snap| clustivo_analysis::detect_cluster_ecosystem_modules(&snap))
                    .unwrap_or_default();
                drop(
                    events
                        .send(CoreEvent::DiscoveredKindsUpdated {
                            cluster_id: cluster_id.clone(),
                            kinds: snapshot.2,
                        })
                        .await,
                );
                drop(
                    events
                        .send(CoreEvent::EcosystemModulesDetected {
                            cluster_id: cluster_id.clone(),
                            modules,
                        })
                        .await,
                );
                drop(
                    events
                        .send(CoreEvent::ControlPlaneUpdated {
                            cluster_id,
                            health: snapshot.3,
                        })
                        .await,
                );
                Ok(())
            }
            CoreCommand::DisconnectCluster { cluster_id } => {
                if SafetyGuard::is_replay_cluster_id(&cluster_id) {
                    let _ = self.replay_store.close(&cluster_id);
                    drop(
                        events
                            .send(CoreEvent::IncidentCaseClosed {
                                replay_cluster_id: cluster_id.clone(),
                            })
                            .await,
                    );
                    drop(
                        events
                            .send(CoreEvent::CatalogUpdated(self.catalog_entries()))
                            .await,
                    );
                    drop(
                        events
                            .send(CoreEvent::ClusterStateChanged {
                                cluster_id,
                                state: ClusterConnectionState::Disconnected,
                                version: None,
                            })
                            .await,
                    );
                    return Ok(());
                }
                self.set_cluster_state(&cluster_id, ClusterConnectionState::Disconnected);
                if self.break_glass.revoke(&cluster_id).is_some() {
                    drop(
                        events
                            .send(CoreEvent::BreakGlassStateUpdated(
                                self.break_glass.active_states(now_ms),
                            ))
                            .await,
                    );
                }
                if self.clear_mock_impersonation(&cluster_id).is_some() {
                    drop(
                        events
                            .send(CoreEvent::SessionImpersonationUpdated(
                                clustivo_types::SessionImpersonationState {
                                    cluster_id: cluster_id.clone(),
                                    spec: None,
                                    forced_read_only: false,
                                    base_identity: None,
                                    activated_at_epoch_ms: 0,
                                },
                            ))
                            .await,
                    );
                }
                drop(
                    events
                        .send(CoreEvent::ClusterStateChanged {
                            cluster_id,
                            state: ClusterConnectionState::Disconnected,
                            version: None,
                        })
                        .await,
                );
                Ok(())
            }
            CoreCommand::ReauthCluster { cluster_id } => {
                let ver = {
                    let mut world = self
                        .world
                        .write()
                        .map_err(|_| AppError::internal("mock world lock poisoned"))?;
                    let c = world.clusters.get_mut(&cluster_id).ok_or_else(|| {
                        AppError::not_found(format!("unknown cluster `{cluster_id}`"))
                    })?;
                    c.catalog.connection_state = ClusterConnectionState::Connected;
                    c.catalog.server_version.clone()
                };
                drop(
                    events
                        .send(CoreEvent::ClusterStateChanged {
                            cluster_id: cluster_id.clone(),
                            state: ClusterConnectionState::Connected,
                            version: ver,
                        })
                        .await,
                );
                drop(
                    events
                        .send(CoreEvent::WarningToast(format!(
                            "Mock SSO re-authenticated for `{cluster_id}`"
                        )))
                        .await,
                );
                Ok(())
            }
            CoreCommand::ProbeControlPlane { cluster_id } => {
                let health = {
                    let world = self
                        .world
                        .read()
                        .map_err(|_| AppError::internal("mock world lock poisoned"))?;
                    world
                        .clusters
                        .get(&cluster_id)
                        .map(|c| c.control_plane.clone())
                        .ok_or_else(|| {
                            AppError::not_found(format!("unknown cluster `{cluster_id}`"))
                        })?
                };
                drop(
                    events
                        .send(CoreEvent::ControlPlaneUpdated { cluster_id, health })
                        .await,
                );
                Ok(())
            }
            CoreCommand::EvaluateRbac {
                cluster_id,
                namespace,
            } => {
                let mut summary = {
                    let world = self
                        .world
                        .read()
                        .map_err(|_| AppError::internal("mock world lock poisoned"))?;
                    world
                        .clusters
                        .get(&cluster_id)
                        .map(|c| c.rbac_summary.clone())
                        .ok_or_else(|| {
                            AppError::not_found(format!("unknown cluster `{cluster_id}`"))
                        })?
                };
                summary.checked_namespace = namespace;
                drop(
                    events
                        .send(CoreEvent::RbacPermissionsUpdated {
                            cluster_id,
                            summary,
                        })
                        .await,
                );
                Ok(())
            }
            CoreCommand::WatchResourceKind {
                cluster_ids,
                kind,
                namespace,
                namespaces,
            } => {
                let mut batches = Vec::new();
                for cid in &cluster_ids {
                    if SafetyGuard::is_replay_cluster_id(cid)
                        && let Some(snap) = self.replay_store.snapshot(cid)
                    {
                        let rows = snap
                            .resources_by_kind
                            .get(&kind.canonical_key())
                            .map(|list| {
                                list.iter()
                                    .filter(|r| {
                                        if !kind.namespaced {
                                            return true;
                                        }
                                        if !namespaces.is_empty() {
                                            return r.key.namespace.as_deref().is_some_and(|n| {
                                                namespaces.iter().any(|x| x == n)
                                            });
                                        }
                                        match &namespace {
                                            Some(ns) => {
                                                r.key.namespace.as_deref() == Some(ns.as_str())
                                            }
                                            None => true,
                                        }
                                    })
                                    .cloned()
                                    .collect::<Vec<_>>()
                            })
                            .unwrap_or_default();
                        batches.push((cid.clone(), rows));
                    }
                }
                {
                    let world = self
                        .world
                        .read()
                        .map_err(|_| AppError::internal("mock world lock poisoned"))?;
                    for cid in cluster_ids {
                        if SafetyGuard::is_replay_cluster_id(&cid) {
                            continue;
                        }
                        if let Some(cluster) = world.clusters.get(&cid) {
                            let rows = cluster
                                .resources
                                .get(&kind.canonical_key())
                                .cloned()
                                .unwrap_or_default()
                                .into_iter()
                                .filter(|r| {
                                    if !kind.namespaced {
                                        return true;
                                    }
                                    if !namespaces.is_empty() {
                                        return r
                                            .key
                                            .namespace
                                            .as_deref()
                                            .is_some_and(|n| namespaces.iter().any(|x| x == n));
                                    }
                                    match &namespace {
                                        Some(ns) => r.key.namespace.as_deref() == Some(ns.as_str()),
                                        None => true,
                                    }
                                })
                                .collect();
                            batches.push((cid, rows));
                        }
                    }
                }
                for (cluster_id, upserts) in batches {
                    drop(
                        events
                            .send(CoreEvent::ResourceBatch {
                                cluster_id,
                                kind: kind.clone(),
                                is_reset: true,
                                upserts,
                                deletes: Vec::new(),
                            })
                            .await,
                    );
                }
                Ok(())
            }
            CoreCommand::UnwatchResourceKind { .. } => Ok(()),
            CoreCommand::FetchResourceFull {
                key,
                strip_managed_fields,
            } => {
                let (yaml, triage, used_by, raw_json) =
                    self.build_resource_full_payload(&key, strip_managed_fields)?;
                let provenance = self
                    .replay_or_mock_snapshot(&key.cluster_id)
                    .ok()
                    .map(|s| clustivo_analysis::trace_gitops_provenance(&s, &key, Some(&raw_json)));
                let prov_key = key.clone();
                drop(
                    events
                        .send(CoreEvent::ResourceFullLoaded {
                            key: Box::new(key),
                            yaml,
                            triage: triage.map(Box::new),
                            used_by,
                            raw_json,
                        })
                        .await,
                );
                if let Some(chain) = provenance {
                    drop(
                        events
                            .send(CoreEvent::GitOpsProvenanceReady {
                                key: Box::new(prov_key),
                                chain: Box::new(chain),
                            })
                            .await,
                    );
                }
                Ok(())
            }
            CoreCommand::DiffResources {
                left,
                right,
                strip_volatile,
            } => {
                let (left_yaml, _, _, _) =
                    self.build_resource_full_payload(&left, strip_volatile)?;
                let (right_yaml, _, _, _) =
                    self.build_resource_full_payload(&right, strip_volatile)?;
                let strip = |y: String| {
                    if strip_volatile {
                        strip_neat_gitops_yaml(&y).unwrap_or_else(|_| {
                            y.lines()
                                .filter(|l| {
                                    let t = l.trim();
                                    !t.starts_with("uid:")
                                        && !t.starts_with("resourceVersion:")
                                        && !t.starts_with("creationTimestamp:")
                                })
                                .collect::<Vec<_>>()
                                .join("\n")
                        })
                    } else {
                        y
                    }
                };
                drop(
                    events
                        .send(CoreEvent::YamlDiffReady {
                            title: format!(
                                "{} vs {}",
                                left.display_qualified(),
                                right.display_qualified()
                            ),
                            left_label: format!("{}:{}", left.cluster_id, left.display_qualified()),
                            right_label: format!(
                                "{}:{}",
                                right.cluster_id,
                                right.display_qualified()
                            ),
                            left_yaml: strip(left_yaml),
                            right_yaml: strip(right_yaml),
                        })
                        .await,
                );
                Ok(())
            }
            CoreCommand::DryRunApplyYaml { cluster_id, yaml } => {
                let valid = yaml.contains("kind:") && yaml.contains("apiVersion:");
                let (ok, warnings, error) = if valid {
                    (
                        true,
                        vec!["Server-side dry-run succeeded (mock)".to_owned()],
                        None,
                    )
                } else {
                    (
                        false,
                        Vec::new(),
                        Some("Manifest must include `apiVersion:` and `kind:`".to_owned()),
                    )
                };
                let redacted = SafetyGuard::redact_yaml_secrets(&yaml);
                drop(
                    events
                        .send(CoreEvent::DryRunResult {
                            cluster_id,
                            ok,
                            diff_left: String::new(),
                            diff_right: redacted,
                            warnings,
                            error,
                        })
                        .await,
                );
                Ok(())
            }
            ref apply_cmd @ CoreCommand::ApplyYaml {
                ref cluster_id,
                ref yaml,
                ..
            } => {
                let (kind, rec) = self.apply_yaml_mutation(cluster_id, yaml)?;
                let summary = format!("Applied {}/{}", kind.kind, rec.key.display_qualified());
                self.audit(apply_cmd, &summary);
                drop(
                    events
                        .send(CoreEvent::ResourceBatch {
                            cluster_id: cluster_id.clone(),
                            kind,
                            is_reset: false,
                            upserts: vec![rec],
                            deletes: Vec::new(),
                        })
                        .await,
                );
                drop(
                    events
                        .send(CoreEvent::MutationCompleted {
                            action: "apply_yaml".to_owned(),
                            summary,
                        })
                        .await,
                );
                Ok(())
            }
            ref scale_cmd @ CoreCommand::ScaleWorkload { ref key, replicas } => {
                let updated = {
                    let mut world = self
                        .world
                        .write()
                        .map_err(|_| AppError::internal("mock world lock poisoned"))?;
                    world.next_resource_version += 1;
                    let rv = world.next_resource_version.to_string();
                    let cluster = world.clusters.get_mut(&key.cluster_id).ok_or_else(|| {
                        AppError::not_found(format!("unknown cluster `{}`", key.cluster_id))
                    })?;
                    let list = cluster
                        .resources
                        .get_mut(&key.kind.canonical_key())
                        .ok_or_else(|| {
                            AppError::not_found(format!("kind `{}` not found", key.kind.kind))
                        })?;
                    let rec = list
                        .iter_mut()
                        .find(|r| {
                            r.key.uid == key.uid
                                || (r.key.name == key.name && r.key.namespace == key.namespace)
                        })
                        .ok_or_else(|| {
                            AppError::not_found(format!("{} not found", key.display_qualified()))
                        })?;
                    let r_u32 = u32::try_from(replicas.max(0)).unwrap_or(0);
                    rec.ready_ratio = Some((r_u32, r_u32));
                    rec.resource_version = rv;
                    rec.extra_columns
                        .insert("REPLICAS".to_owned(), format!("{r_u32}/{r_u32}"));
                    if let Some(d) = rec.derived_pod_health.as_mut() {
                        d.ready_pods = r_u32;
                        d.total_pods = r_u32;
                        if r_u32 == 0 {
                            d.worst_state = "ScaledToZero".to_owned();
                            d.worst_count = 0;
                            d.other_problem_count = 0;
                            rec.status_phase = "ScaledToZero".to_owned();
                            rec.health = HealthLevel::Pending;
                        }
                    }
                    if let Some(spec) = rec
                        .summary_json
                        .as_mut()
                        .and_then(|j| std::sync::Arc::make_mut(j).get_mut("spec"))
                        .and_then(Value::as_object_mut)
                    {
                        spec.insert("replicas".to_owned(), json!(r_u32));
                    }
                    rec.clone()
                };
                let summary = format!("Scaled {} to {replicas} replicas", key.display_qualified());
                self.audit(scale_cmd, &summary);
                drop(
                    events
                        .send(CoreEvent::ResourceBatch {
                            cluster_id: key.cluster_id.clone(),
                            kind: key.kind.clone(),
                            is_reset: false,
                            upserts: vec![updated],
                            deletes: Vec::new(),
                        })
                        .await,
                );
                drop(
                    events
                        .send(CoreEvent::MutationCompleted {
                            action: "scale_workload".to_owned(),
                            summary,
                        })
                        .await,
                );
                Ok(())
            }
            ref restart_cmd @ CoreCommand::RolloutRestart { ref key } => {
                let updated = {
                    let mut world = self
                        .world
                        .write()
                        .map_err(|_| AppError::internal("mock world lock poisoned"))?;
                    world.next_resource_version += 1;
                    let rv = world.next_resource_version.to_string();
                    let now = world.now_epoch_ms;
                    let cluster = world.clusters.get_mut(&key.cluster_id).ok_or_else(|| {
                        AppError::not_found(format!("unknown cluster `{}`", key.cluster_id))
                    })?;
                    let list = cluster
                        .resources
                        .get_mut(&key.kind.canonical_key())
                        .ok_or_else(|| {
                            AppError::not_found(format!("kind `{}` not found", key.kind.kind))
                        })?;
                    let rec = list
                        .iter_mut()
                        .find(|r| {
                            r.key.uid == key.uid
                                || (r.key.name == key.name && r.key.namespace == key.namespace)
                        })
                        .ok_or_else(|| {
                            AppError::not_found(format!("{} not found", key.display_qualified()))
                        })?;
                    rec.resource_version = rv;
                    rec.annotations.insert(
                        "kubectl.kubernetes.io/restartedAt".to_owned(),
                        now.to_string(),
                    );
                    rec.status_phase = "RolloutInProgress".to_owned();
                    rec.health = HealthLevel::Pending;
                    rec.clone()
                };
                let summary = format!("Triggered rollout restart for {}", key.display_qualified());
                self.audit(restart_cmd, &summary);
                drop(
                    events
                        .send(CoreEvent::ResourceBatch {
                            cluster_id: key.cluster_id.clone(),
                            kind: key.kind.clone(),
                            is_reset: false,
                            upserts: vec![updated],
                            deletes: Vec::new(),
                        })
                        .await,
                );
                drop(
                    events
                        .send(CoreEvent::MutationCompleted {
                            action: "rollout_restart".to_owned(),
                            summary,
                        })
                        .await,
                );
                Ok(())
            }
            ref del_cmd @ CoreCommand::DeleteResource { ref key, force, .. } => {
                let removed_uid = {
                    let mut world = self
                        .world
                        .write()
                        .map_err(|_| AppError::internal("mock world lock poisoned"))?;
                    let cluster = world.clusters.get_mut(&key.cluster_id).ok_or_else(|| {
                        AppError::not_found(format!("unknown cluster `{}`", key.cluster_id))
                    })?;
                    let list = cluster
                        .resources
                        .get_mut(&key.kind.canonical_key())
                        .ok_or_else(|| {
                            AppError::not_found(format!("kind `{}` not found", key.kind.kind))
                        })?;
                    let pos = list
                        .iter()
                        .position(|r| {
                            r.key.uid == key.uid
                                || (r.key.name == key.name && r.key.namespace == key.namespace)
                        })
                        .ok_or_else(|| {
                            AppError::not_found(format!("{} not found", key.display_qualified()))
                        })?;
                    list.remove(pos).key.uid
                };
                let summary = format!(
                    "{} {} {}",
                    if force { "Force-deleted" } else { "Deleted" },
                    key.kind.kind,
                    key.display_qualified()
                );
                self.audit(del_cmd, &summary);
                drop(
                    events
                        .send(CoreEvent::ResourceBatch {
                            cluster_id: key.cluster_id.clone(),
                            kind: key.kind.clone(),
                            is_reset: false,
                            upserts: Vec::new(),
                            deletes: vec![removed_uid],
                        })
                        .await,
                );
                drop(
                    events
                        .send(CoreEvent::MutationCompleted {
                            action: if force {
                                "force_delete_resource"
                            } else {
                                "delete_resource"
                            }
                            .to_owned(),
                            summary,
                        })
                        .await,
                );
                Ok(())
            }
            ref fin_cmd @ CoreCommand::ForceFinalize { ref key, .. } => {
                let removed_uid = {
                    let mut world = self
                        .world
                        .write()
                        .map_err(|_| AppError::internal("mock world lock poisoned"))?;
                    let cluster = world.clusters.get_mut(&key.cluster_id).ok_or_else(|| {
                        AppError::not_found(format!("unknown cluster `{}`", key.cluster_id))
                    })?;
                    let list = cluster
                        .resources
                        .get_mut(&key.kind.canonical_key())
                        .ok_or_else(|| {
                            AppError::not_found(format!("kind `{}` not found", key.kind.kind))
                        })?;
                    let pos = list
                        .iter()
                        .position(|r| {
                            r.key.uid == key.uid
                                || (r.key.name == key.name && r.key.namespace == key.namespace)
                        })
                        .ok_or_else(|| {
                            AppError::not_found(format!("{} not found", key.display_qualified()))
                        })?;
                    list.remove(pos).key.uid
                };
                let summary = format!(
                    "Stripped finalizers and removed {}",
                    key.display_qualified()
                );
                self.audit(fin_cmd, &summary);
                drop(
                    events
                        .send(CoreEvent::ResourceBatch {
                            cluster_id: key.cluster_id.clone(),
                            kind: key.kind.clone(),
                            is_reset: false,
                            upserts: Vec::new(),
                            deletes: vec![removed_uid],
                        })
                        .await,
                );
                drop(
                    events
                        .send(CoreEvent::MutationCompleted {
                            action: "force_finalize".to_owned(),
                            summary,
                        })
                        .await,
                );
                Ok(())
            }
            CoreCommand::RevealSecret { key } => {
                if SafetyGuard::is_replay_cluster_id(&key.cluster_id) {
                    return Err(AppError::new(
                        ErrorKind::Forbidden,
                        "Secrets are permanently excluded from Offline Case Replay bundles",
                    ));
                }
                let decoded_keys = {
                    let world = self
                        .world
                        .read()
                        .map_err(|_| AppError::internal("mock world lock poisoned"))?;
                    let cluster = world.clusters.get(&key.cluster_id).ok_or_else(|| {
                        AppError::not_found(format!("unknown cluster `{}`", key.cluster_id))
                    })?;
                    let uid = cluster
                        .resources
                        .get(&key.kind.canonical_key())
                        .and_then(|list| {
                            list.iter().find(|r| {
                                r.key.uid == key.uid
                                    || (r.key.name == key.name && r.key.namespace == key.namespace)
                            })
                        })
                        .map(|r| r.key.uid.clone())
                        .unwrap_or_else(|| key.uid.clone());
                    let encoded = cluster.secret_raw_data.get(&uid).ok_or_else(|| {
                        AppError::not_found(format!(
                            "secret `{}` not found",
                            key.display_qualified()
                        ))
                    })?;
                    let mut decoded = BTreeMap::new();
                    let mut raw_base64 = BTreeMap::new();
                    let mut binary_keys = Vec::new();
                    for (k, v) in encoded {
                        raw_base64.insert(k.clone(), v.clone());
                        match b64_decode(v) {
                            Ok(bytes) => match String::from_utf8(bytes) {
                                Ok(text) => {
                                    decoded.insert(k.clone(), text);
                                }
                                Err(err) => {
                                    let len = err.into_bytes().len();
                                    binary_keys.push(k.clone());
                                    decoded.insert(k.clone(), format!("<binary:{len} bytes>"));
                                }
                            },
                            Err(_) => {
                                decoded.insert(k.clone(), v.clone());
                            }
                        }
                    }
                    (decoded, raw_base64, binary_keys)
                };
                let (decoded_keys, raw_base64, binary_keys) = decoded_keys;
                drop(
                    events
                        .send(CoreEvent::SecretRevealed {
                            key: Box::new(key),
                            decoded_keys,
                            raw_base64,
                            binary_keys,
                        })
                        .await,
                );
                Ok(())
            }
            CoreCommand::StartLogStream(spec) => {
                let spec = *spec;
                if SafetyGuard::is_replay_cluster_id(&spec.cluster_id) {
                    let ns_filter =
                        (!spec.namespace.trim().is_empty()).then_some(spec.namespace.as_str());
                    let excerpts = match &spec.target {
                        LogTarget::Pod { name, .. } => self.replay_store.logs_for_pod(
                            &spec.cluster_id,
                            ns_filter,
                            Some(name.as_str()),
                        ),
                        _ => self
                            .replay_store
                            .logs_for_pod(&spec.cluster_id, ns_filter, None),
                    };
                    drop(
                        events
                            .send(CoreEvent::IncidentCaseLogsLoaded {
                                replay_cluster_id: spec.cluster_id,
                                excerpts,
                            })
                            .await,
                    );
                    return Ok(());
                }
                let pods =
                    self.resolve_target_pods(&spec.cluster_id, &spec.namespace, &spec.target);
                let total = pods.len();
                let initial = self.build_mock_log_chunk(&spec, 1, &pods, total, 8);
                drop(events.send(CoreEvent::LogChunkReceived(initial)).await);

                if spec.follow {
                    let stream_token = cancel.child_token();
                    if let Ok(mut guard) = self.log_cancels.write()
                        && let Some(prev) =
                            guard.insert(spec.stream_id.clone(), stream_token.clone())
                    {
                        prev.cancel();
                    }
                    let mut seq = 9_u64;
                    let interval = self.log_follow_interval;
                    loop {
                        tokio::select! {
                            () = stream_token.cancelled() => break,
                            () = tokio::time::sleep(interval) => {
                                let chunk = self.build_mock_log_chunk(&spec, seq, &pods, total, 2);
                                seq += 2;
                                if events.send(CoreEvent::LogChunkReceived(chunk)).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    if let Ok(mut guard) = self.log_cancels.write() {
                        guard.remove(&spec.stream_id);
                    }
                }
                Ok(())
            }
            CoreCommand::StopLogStream { stream_id } => {
                if let Ok(mut guard) = self.log_cancels.write()
                    && let Some(tok) = guard.remove(&stream_id)
                {
                    tok.cancel();
                }
                Ok(())
            }
            ref open_cmd @ CoreCommand::OpenTerminal {
                ref session_id,
                ref target,
                size,
            } => {
                if let TerminalTarget::NodeDebugShell { ref node_name, .. } = *target {
                    self.audit(
                        open_cmd,
                        &format!("Opened node debug shell on `{node_name}`"),
                    );
                }
                let snapshot = {
                    let state = MockTerminalState::new(target, size);
                    let snap = state.snapshot();
                    if let Ok(mut guard) = self.terminals.write() {
                        guard.insert(session_id.clone(), state);
                    }
                    snap
                };
                drop(
                    events
                        .send(CoreEvent::TerminalFrameUpdated {
                            session_id: session_id.clone(),
                            snapshot,
                        })
                        .await,
                );
                Ok(())
            }
            CoreCommand::TerminalInput { session_id, data } => {
                let outcome = {
                    let mut guard = self
                        .terminals
                        .write()
                        .map_err(|_| AppError::internal("mock terminals lock poisoned"))?;
                    let state = guard.get_mut(&session_id).ok_or_else(|| {
                        AppError::not_found(format!(
                            "terminal session `{}` not found",
                            session_id.0
                        ))
                    })?;
                    let closed = state.push_input(&data);
                    let snap = state.snapshot();
                    if closed {
                        guard.remove(&session_id);
                    }
                    (closed, snap)
                };
                if outcome.0 {
                    drop(
                        events
                            .send(CoreEvent::TerminalClosed {
                                session_id,
                                exit_reason: "user exited shell".to_owned(),
                            })
                            .await,
                    );
                } else {
                    drop(
                        events
                            .send(CoreEvent::TerminalFrameUpdated {
                                session_id,
                                snapshot: outcome.1,
                            })
                            .await,
                    );
                }
                Ok(())
            }
            CoreCommand::TerminalResize { session_id, size } => {
                let snap = {
                    let mut guard = self
                        .terminals
                        .write()
                        .map_err(|_| AppError::internal("mock terminals lock poisoned"))?;
                    let state = guard.get_mut(&session_id).ok_or_else(|| {
                        AppError::not_found(format!(
                            "terminal session `{}` not found",
                            session_id.0
                        ))
                    })?;
                    state.size = size;
                    state.snapshot()
                };
                drop(
                    events
                        .send(CoreEvent::TerminalFrameUpdated {
                            session_id,
                            snapshot: snap,
                        })
                        .await,
                );
                Ok(())
            }
            CoreCommand::CloseTerminal { session_id } => {
                if let Ok(mut guard) = self.terminals.write() {
                    guard.remove(&session_id);
                }
                drop(
                    events
                        .send(CoreEvent::TerminalClosed {
                            session_id,
                            exit_reason: "closed by user".to_owned(),
                        })
                        .await,
                );
                Ok(())
            }
            CoreCommand::StartPortForward(spec) => {
                let (bound_port, resolved_pod, now_ms) = {
                    let port = if spec.local_port == 0 {
                        let mut next = self
                            .next_local_port
                            .write()
                            .map_err(|_| AppError::internal("port counter lock poisoned"))?;
                        let p = *next;
                        *next = next.saturating_add(1);
                        p
                    } else {
                        spec.local_port
                    };
                    let pod_name = match &spec.target {
                        PortForwardTarget::Pod { name, .. } => Some(name.clone()),
                        PortForwardTarget::Service { name, .. } => {
                            Some(format!("{name}-mock-pod-0"))
                        }
                    };
                    let now_ms = self
                        .world
                        .read()
                        .map(|w| w.now_epoch_ms)
                        .unwrap_or_else(|_| current_epoch_ms());
                    (port, pod_name, now_ms)
                };

                let mut status = PortForwardStatus {
                    spec: spec.clone(),
                    bound_local_port: bound_port,
                    resolved_pod_name: resolved_pod,
                    state: PortForwardState::Starting,
                    active_connections: 0,
                    bytes_in: 0,
                    bytes_out: 0,
                    started_at_epoch_ms: now_ms,
                    total_connections: 1,
                    failed_dials: 0,
                    tx_bytes_per_sec: 2_048,
                    rx_bytes_per_sec: 8_192,
                    last_error: None,
                };
                drop(
                    events
                        .send(CoreEvent::PortForwardUpdated(Box::new(status.clone())))
                        .await,
                );
                status.state = PortForwardState::Active;
                status.active_connections = 1;
                if let Ok(mut guard) = self.port_forwards.write() {
                    guard.insert(spec.id.clone(), status.clone());
                }
                drop(
                    events
                        .send(CoreEvent::PortForwardUpdated(Box::new(status)))
                        .await,
                );
                Ok(())
            }
            CoreCommand::StopPortForward { id } => {
                let stopped = if let Ok(mut guard) = self.port_forwards.write() {
                    guard.remove(&id).map(|mut st| {
                        st.state = PortForwardState::Stopped;
                        st.active_connections = 0;
                        st
                    })
                } else {
                    None
                };
                if let Some(status) = stopped {
                    drop(
                        events
                            .send(CoreEvent::PortForwardUpdated(Box::new(status)))
                            .await,
                    );
                }
                Ok(())
            }
            CoreCommand::ListHelmReleases {
                cluster_id,
                namespace,
            } => {
                let releases: Vec<HelmReleaseSummary> = {
                    let world = self
                        .world
                        .read()
                        .map_err(|_| AppError::internal("mock world lock poisoned"))?;
                    let cluster = world.clusters.get(&cluster_id).ok_or_else(|| {
                        AppError::not_found(format!("unknown cluster `{cluster_id}`"))
                    })?;
                    let mut latest: BTreeMap<(String, String), HelmReleaseSummary> =
                        BTreeMap::new();
                    for detail in cluster.helm_revisions.values() {
                        if let Some(ns) = &namespace
                            && &detail.summary.namespace != ns
                        {
                            continue;
                        }
                        let k = (
                            detail.summary.namespace.clone(),
                            detail.summary.name.clone(),
                        );
                        let replace = latest
                            .get(&k)
                            .is_none_or(|cur| detail.summary.revision > cur.revision);
                        if replace {
                            latest.insert(k, detail.summary.clone());
                        }
                    }
                    latest.into_values().collect()
                };
                drop(
                    events
                        .send(CoreEvent::HelmReleasesUpdated {
                            cluster_id,
                            releases,
                        })
                        .await,
                );
                Ok(())
            }
            CoreCommand::InspectHelmRelease {
                cluster_id,
                namespace,
                name,
                revision,
            } => {
                let detail = {
                    let world = self
                        .world
                        .read()
                        .map_err(|_| AppError::internal("mock world lock poisoned"))?;
                    let cluster = world.clusters.get(&cluster_id).ok_or_else(|| {
                        AppError::not_found(format!("unknown cluster `{cluster_id}`"))
                    })?;
                    cluster
                        .helm_revisions
                        .get(&(namespace.clone(), name.clone(), revision))
                        .map(redact_helm_release_detail)
                        .ok_or_else(|| {
                            AppError::not_found(format!(
                                "helm release `{namespace}/{name}` rev {revision} not found"
                            ))
                        })?
                };
                drop(
                    events
                        .send(CoreEvent::HelmReleaseDetailLoaded(Box::new(detail)))
                        .await,
                );
                Ok(())
            }
            CoreCommand::DiffHelmRevisions {
                cluster_id,
                namespace,
                name,
                from_rev,
                to_rev,
            } => {
                let diff = {
                    let world = self
                        .world
                        .read()
                        .map_err(|_| AppError::internal("mock world lock poisoned"))?;
                    let cluster = world.clusters.get(&cluster_id).ok_or_else(|| {
                        AppError::not_found(format!("unknown cluster `{cluster_id}`"))
                    })?;
                    let to = cluster
                        .helm_revisions
                        .get(&(namespace.clone(), name.clone(), to_rev))
                        .map(redact_helm_release_detail)
                        .ok_or_else(|| {
                            AppError::not_found(format!(
                                "helm release `{namespace}/{name}` rev {to_rev} not found"
                            ))
                        })?;
                    let from = if let Some(exact) =
                        cluster
                            .helm_revisions
                            .get(&(namespace.clone(), name.clone(), from_rev))
                    {
                        redact_helm_release_detail(exact)
                    } else if from_rev < to_rev {
                        cluster
                            .helm_revisions
                            .iter()
                            .filter(|((ns, rel, rev), _)| {
                                ns == &namespace && rel == &name && *rev < to_rev
                            })
                            .max_by_key(|((_, _, rev), _)| *rev)
                            .map(|(_, detail)| redact_helm_release_detail(detail))
                            .unwrap_or_else(|| to.clone())
                    } else {
                        return Err(AppError::not_found(format!(
                            "helm release `{namespace}/{name}` rev {from_rev} not found"
                        )));
                    };
                    Self::compute_helm_diff(&from, &to)
                };
                drop(
                    events
                        .send(CoreEvent::HelmRevisionDiffReady(Box::new(diff)))
                        .await,
                );
                Ok(())
            }
            CoreCommand::RunSanitizer { cluster_id } => {
                let report = if SafetyGuard::is_replay_cluster_id(&cluster_id) {
                    let mounted = self.replay_store.get(&cluster_id).ok_or_else(|| {
                        AppError::not_found(format!(
                            "offline case replay `{cluster_id}` is not mounted"
                        ))
                    })?;
                    mounted.bundle.sanitizer_report.clone().unwrap_or_else(|| {
                        clustivo_analysis::run_sanitizer(
                            &mounted.bundle.snapshot,
                            mounted.bundle.exported_at_epoch_ms,
                        )
                    })
                } else {
                    let world = self
                        .world
                        .read()
                        .map_err(|_| AppError::internal("mock world lock poisoned"))?;
                    world
                        .clusters
                        .get(&cluster_id)
                        .map(|c| c.sanitizer.clone())
                        .ok_or_else(|| {
                            AppError::not_found(format!("unknown cluster `{cluster_id}`"))
                        })?
                };
                drop(events.send(CoreEvent::SanitizerCompleted(report)).await);
                Ok(())
            }
            CoreCommand::BuildTopology {
                cluster_id,
                namespace,
                layout,
                hidden_kinds,
                ego_center,
                ego_hops,
            } => {
                let graph = if SafetyGuard::is_replay_cluster_id(&cluster_id) {
                    let snap = self.replay_store.snapshot(&cluster_id).ok_or_else(|| {
                        AppError::not_found(format!(
                            "offline case replay `{cluster_id}` is not mounted"
                        ))
                    })?;
                    clustivo_analysis::topology::build_topology(
                        &snap,
                        &clustivo_analysis::topology::TopologyOptions {
                            namespace,
                            layout,
                            hidden_kinds,
                            ego_center,
                            ego_hops,
                        },
                    )
                } else {
                    let world = self
                        .world
                        .read()
                        .map_err(|_| AppError::internal("mock world lock poisoned"))?;
                    let cluster = world.clusters.get(&cluster_id).ok_or_else(|| {
                        AppError::not_found(format!("unknown cluster `{cluster_id}`"))
                    })?;
                    Self::build_topology_graph(
                        cluster,
                        namespace.as_deref(),
                        layout,
                        &hidden_kinds,
                        ego_center.as_ref(),
                        ego_hops,
                    )
                };
                drop(events.send(CoreEvent::TopologyReady(graph)).await);
                Ok(())
            }
            CoreCommand::BuildXRayTree {
                cluster_id,
                namespace,
                root,
            } => {
                let roots = if SafetyGuard::is_replay_cluster_id(&cluster_id) {
                    let snap = self.replay_store.snapshot(&cluster_id).ok_or_else(|| {
                        AppError::not_found(format!(
                            "offline case replay `{cluster_id}` is not mounted"
                        ))
                    })?;
                    clustivo_analysis::build_xray_tree(&snap, namespace.as_deref(), root.as_ref())
                } else {
                    let world = self
                        .world
                        .read()
                        .map_err(|_| AppError::internal("mock world lock poisoned"))?;
                    let cluster = world.clusters.get(&cluster_id).ok_or_else(|| {
                        AppError::not_found(format!("unknown cluster `{cluster_id}`"))
                    })?;
                    Self::build_xray_tree(cluster, namespace.as_deref(), root.as_ref())
                };
                drop(
                    events
                        .send(CoreEvent::XRayTreeReady { cluster_id, roots })
                        .await,
                );
                Ok(())
            }
            CoreCommand::ComputeCapacityMatrix { cluster_ids } => {
                let mut rows = Vec::new();
                for cid in &cluster_ids {
                    if SafetyGuard::is_replay_cluster_id(cid)
                        && let Some(snap) = self.replay_store.snapshot(cid)
                    {
                        rows.extend(clustivo_analysis::compute_capacity_matrix(&[&snap]));
                    }
                }
                {
                    let world = self
                        .world
                        .read()
                        .map_err(|_| AppError::internal("mock world lock poisoned"))?;
                    if cluster_ids.is_empty() {
                        for c in world.clusters.values() {
                            rows.extend(c.capacity.iter().cloned());
                        }
                    } else {
                        for cid in cluster_ids {
                            if SafetyGuard::is_replay_cluster_id(&cid) {
                                continue;
                            }
                            if let Some(c) = world.clusters.get(&cid) {
                                rows.extend(c.capacity.iter().cloned());
                            }
                        }
                    }
                }
                drop(events.send(CoreEvent::CapacityMatrixReady { rows }).await);
                Ok(())
            }
            CoreCommand::ComputeReachability {
                cluster_id,
                namespace,
            } => {
                let matrix = {
                    let world = self
                        .world
                        .read()
                        .map_err(|_| AppError::internal("mock world lock poisoned"))?;
                    let cluster = world.clusters.get(&cluster_id).ok_or_else(|| {
                        AppError::not_found(format!("unknown cluster `{cluster_id}`"))
                    })?;
                    cluster
                        .reachability
                        .get(&namespace)
                        .cloned()
                        .unwrap_or_else(|| clustivo_types::ReachabilityMatrix {
                            cluster_id: cluster_id.clone(),
                            namespace,
                            workloads: Vec::new(),
                            cells: Vec::new(),
                        })
                };
                drop(events.send(CoreEvent::ReachabilityReady(matrix)).await);
                Ok(())
            }
            CoreCommand::BuildRbacSubjectTree { cluster_id } => {
                let tree = {
                    let world = self
                        .world
                        .read()
                        .map_err(|_| AppError::internal("mock world lock poisoned"))?;
                    world
                        .clusters
                        .get(&cluster_id)
                        .map(|c| c.rbac_tree.clone())
                        .ok_or_else(|| {
                            AppError::not_found(format!("unknown cluster `{cluster_id}`"))
                        })?
                };
                drop(events.send(CoreEvent::RbacSubjectTreeReady(tree)).await);
                Ok(())
            }
            CoreCommand::PollMetrics { cluster_id, .. } => {
                let (series, node_names) = {
                    let world = self
                        .world
                        .read()
                        .map_err(|_| AppError::internal("mock world lock poisoned"))?;
                    let cluster = world.clusters.get(&cluster_id).ok_or_else(|| {
                        AppError::not_found(format!("unknown cluster `{cluster_id}`"))
                    })?;
                    let nodes = cluster
                        .resources
                        .get(&ResourceKindRef::node().canonical_key())
                        .map(|rows| rows.iter().map(|r| r.key.name.clone()).collect::<Vec<_>>())
                        .unwrap_or_default();
                    (cluster.metrics.clone(), nodes)
                };
                drop(
                    events
                        .send(CoreEvent::MetricsUpdated {
                            cluster_id: cluster_id.clone(),
                            series,
                        })
                        .await,
                );
                for node_name in node_names {
                    let stats = self.build_mock_kubelet_node_stats(cluster_id.clone(), node_name);
                    drop(events.try_send(CoreEvent::KubeletNodeStatsReady(Box::new(stats))));
                }
                Ok(())
            }
            CoreCommand::StoreNetworkProfileSecret { secret_ref, secret } => {
                let trimmed_ref = secret_ref.trim();
                if trimmed_ref.is_empty() {
                    return Err(AppError::validation(
                        "network profile keychain secret_ref must not be empty",
                    ));
                }
                let raw = secret.expose_secret();
                if raw.is_empty() {
                    return Err(AppError::validation(
                        "network profile secret must not be empty",
                    ));
                }
                self.keychain
                    .set_secret(CLUSTIVO_KEYCHAIN_SERVICE, trimmed_ref, raw)?;
                drop(
                    events
                        .send(CoreEvent::MutationCompleted {
                            action: "store_network_profile_secret".to_owned(),
                            summary: format!(
                                "Stored mock network profile credential for `{trimmed_ref}`"
                            ),
                        })
                        .await,
                );
                Ok(())
            }
            CoreCommand::SaveConfig(next) => {
                let next = *next;
                if let Ok(mut guard) = self.config.write() {
                    *guard = next;
                }
                drop(
                    events
                        .send(CoreEvent::MutationCompleted {
                            action: "save_config".to_owned(),
                            summary: "Mock configuration saved".to_owned(),
                        })
                        .await,
                );
                Ok(())
            }
            other => Box::pin(self.execute_mock_part2(other, events, cancel)).await,
        }
    }

    #[inline(never)]
    async fn execute_mock_part2(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), AppError> {
        match cmd {
            // --- Round 1 Extended Resources, Mutations & Node Operations ---
            CoreCommand::SweepAllResources { filter } => {
                self.mock_sweep_all_resources(filter, &events).await
            }
            CoreCommand::RunJsonPathQuery {
                cluster_id,
                kind,
                namespace,
                expression,
            } => {
                self.mock_run_jsonpath_query(cluster_id, kind, namespace, expression, &events)
                    .await
            }
            ref cmd_ref @ CoreCommand::RolloutPause { ref key } => {
                self.mock_simple_workload_mutation(
                    cmd_ref,
                    key,
                    "rollout_pause",
                    format!("Paused rollout for {}", key.display_qualified()),
                    ("clustivo.dev/rollout-paused", "true".to_owned()),
                    &events,
                )
                .await
            }
            ref cmd_ref @ CoreCommand::RolloutResume { ref key } => {
                self.mock_simple_workload_mutation(
                    cmd_ref,
                    key,
                    "rollout_resume",
                    format!("Resumed rollout for {}", key.display_qualified()),
                    ("clustivo.dev/rollout-paused", "false".to_owned()),
                    &events,
                )
                .await
            }
            ref cmd_ref @ CoreCommand::RolloutRollback {
                ref key,
                to_revision,
            } => {
                let rev = to_revision.unwrap_or(1);
                self.mock_simple_workload_mutation(
                    cmd_ref,
                    key,
                    "rollout_rollback",
                    format!("Rolled back {} to revision {rev}", key.display_qualified()),
                    ("deployment.kubernetes.io/revision", rev.to_string()),
                    &events,
                )
                .await
            }
            ref cmd_ref @ CoreCommand::TriggerCronJob { ref key } => {
                self.mock_simple_workload_mutation(
                    cmd_ref,
                    key,
                    "trigger_cronjob",
                    format!("Triggered manual Job from {}", key.display_qualified()),
                    (
                        "clustivo.dev/last-triggered",
                        self.mock_now_ms().to_string(),
                    ),
                    &events,
                )
                .await
            }
            ref cmd_ref @ CoreCommand::SuspendJobOrCronJob { ref key, suspend } => {
                self.mock_simple_workload_mutation(
                    cmd_ref,
                    key,
                    "suspend_job_or_cronjob",
                    format!(
                        "{} {}",
                        if suspend { "Suspended" } else { "Resumed" },
                        key.display_qualified()
                    ),
                    ("clustivo.dev/suspended", suspend.to_string()),
                    &events,
                )
                .await
            }
            ref cmd_ref @ CoreCommand::EvictPod { ref key, .. } => {
                self.mock_evict_pod(cmd_ref, key, &events).await
            }
            ref cmd_ref @ CoreCommand::ResizePvc {
                ref key,
                ref new_size,
            } => {
                self.mock_simple_workload_mutation(
                    cmd_ref,
                    key,
                    "resize_pvc",
                    format!("Resized PVC {} to {new_size}", key.display_qualified()),
                    ("clustivo.dev/requested-storage", new_size.clone()),
                    &events,
                )
                .await
            }
            ref cmd_ref @ CoreCommand::SetDefaultIngressClass { ref key } => {
                self.mock_simple_workload_mutation(
                    cmd_ref,
                    key,
                    "set_default_ingress_class",
                    format!("Set IngressClass `{}` as default", key.name),
                    (
                        "ingressclass.kubernetes.io/is-default-class",
                        "true".to_owned(),
                    ),
                    &events,
                )
                .await
            }
            ref cmd_ref @ CoreCommand::PatchSecretData {
                ref key,
                ref entries,
            } => {
                self.mock_patch_secret_data(cmd_ref, key, entries, &events)
                    .await
            }
            ref cmd_ref @ CoreCommand::CordonNode {
                ref cluster_id,
                ref node_name,
            } => {
                self.mock_cordon_node(cmd_ref, cluster_id, node_name, true, &events)
                    .await
            }
            ref cmd_ref @ CoreCommand::UncordonNode {
                ref cluster_id,
                ref node_name,
            } => {
                self.mock_cordon_node(cmd_ref, cluster_id, node_name, false, &events)
                    .await
            }
            ref cmd_ref @ CoreCommand::DrainNode {
                ref cluster_id,
                ref node_name,
                ref options,
                ..
            } => {
                self.mock_drain_node(cmd_ref, cluster_id, node_name, options, &events)
                    .await
            }
            ref cmd_ref @ CoreCommand::PatchNodeTaintsLabels {
                ref cluster_id,
                ref node_name,
                ref patch,
            } => {
                self.mock_patch_node_taints_labels(cmd_ref, cluster_id, node_name, patch, &events)
                    .await
            }

            // --- Attach, Ephemeral Debug, File Browser, Saved Port-Forwards & Benchmark ---
            CoreCommand::AttachPod {
                session_id,
                cluster_id,
                namespace,
                pod,
                container,
                size,
            } => {
                let target = TerminalTarget::PodAttach {
                    cluster_id,
                    namespace,
                    pod,
                    container,
                };
                let state = MockTerminalState::new(&target, size);
                let snapshot = state.snapshot();
                if let Ok(mut guard) = self.terminals.write() {
                    guard.insert(session_id.clone(), state);
                }
                drop(
                    events
                        .send(CoreEvent::TerminalFrameUpdated {
                            session_id,
                            snapshot,
                        })
                        .await,
                );
                Ok(())
            }
            ref cmd_ref @ CoreCommand::AttachEphemeralContainer { ref key, ref spec } => {
                self.mock_attach_ephemeral_container(cmd_ref, key, spec, &events)
                    .await
            }
            CoreCommand::ListContainerFiles {
                key,
                container,
                path,
            } => {
                self.mock_list_container_files(key, container, path, &events)
                    .await
            }
            CoreCommand::ReadContainerFile {
                key,
                container,
                path,
                max_bytes,
            } => {
                self.mock_read_container_file(key, container, path, max_bytes, &events)
                    .await
            }
            CoreCommand::SavePortForwardPreset(spec) => {
                self.mock_save_port_forward_preset(spec, &events).await
            }
            CoreCommand::DeletePortForwardPreset { id } => {
                self.mock_delete_port_forward_preset(id, &events).await
            }
            CoreCommand::LoadSavedPortForwards => self.mock_load_saved_port_forwards(&events).await,
            CoreCommand::RunHttpBenchmark(spec) => {
                self.mock_run_http_benchmark(spec, &events).await
            }

            // --- Timeline, Node Topology, Audit, Config Snapshots & Application Projects ---
            CoreCommand::BuildChangeTimeline {
                cluster_id,
                namespace,
                since_epoch_ms,
            } => {
                if SafetyGuard::is_replay_cluster_id(&cluster_id) {
                    let mounted = self.replay_store.get(&cluster_id).ok_or_else(|| {
                        AppError::not_found(format!(
                            "offline case replay `{cluster_id}` is not mounted"
                        ))
                    })?;
                    let entries = mounted
                        .bundle
                        .recent_events
                        .iter()
                        .filter(|ev| {
                            if let Some(ns) = namespace.as_deref()
                                && ev.namespace.as_deref() != Some(ns)
                            {
                                return false;
                            }
                            if let Some(since) = since_epoch_ms
                                && ev.timestamp_epoch_ms < since
                            {
                                return false;
                            }
                            true
                        })
                        .cloned()
                        .collect();
                    drop(
                        events
                            .send(CoreEvent::TimelineReady {
                                cluster_id,
                                entries,
                            })
                            .await,
                    );
                    return Ok(());
                }
                self.mock_build_change_timeline(cluster_id, namespace, since_epoch_ms, &events)
                    .await
            }
            CoreCommand::BuildNodeTopology { cluster_id } => {
                self.mock_build_node_topology(cluster_id, &events).await
            }
            CoreCommand::LoadAuditHistory { cluster_id, limit } => {
                self.mock_load_audit_history(cluster_id, limit, &events)
                    .await
            }
            CoreCommand::SaveConfigSnapshot { cluster_id, label } => {
                self.mock_save_config_snapshot(cluster_id, label, &events)
                    .await
            }
            CoreCommand::ListConfigSnapshots { cluster_id } => {
                self.mock_list_config_snapshots(cluster_id, &events).await
            }
            CoreCommand::DiffConfigSnapshots { left_id, right_id } => {
                self.mock_diff_config_snapshots(left_id, right_id, &events)
                    .await
            }
            CoreCommand::SaveAppProject(project) => {
                self.mock_save_app_project(project, &events).await
            }
            CoreCommand::ListAppProjects => self.mock_list_app_projects(&events).await,
            CoreCommand::DeleteAppProject { project_id } => {
                self.mock_delete_app_project(project_id, &events).await
            }

            // --- Helm CLI & GitOps ---
            CoreCommand::HelmListRepos => self.mock_helm_list_repos(&events).await,
            CoreCommand::HelmAddRepo { name, url } => {
                self.mock_helm_add_repo(name, url, &events).await
            }
            CoreCommand::HelmUpdateRepos => {
                drop(
                    events
                        .send(CoreEvent::MutationCompleted {
                            action: "helm_update_repos".to_owned(),
                            summary: "Updated mock Helm repositories".to_owned(),
                        })
                        .await,
                );
                Ok(())
            }
            CoreCommand::HelmSearchCharts { query, repo } => {
                self.mock_helm_search_charts(query, repo, &events).await
            }
            CoreCommand::HelmFetchChartReadme { chart_ref, version } => {
                self.mock_helm_fetch_chart_readme(chart_ref, version, &events)
                    .await
            }
            ref cmd_ref @ CoreCommand::HelmInstall(ref spec) => {
                self.mock_helm_install(cmd_ref, spec, &events).await
            }
            ref cmd_ref @ CoreCommand::HelmUpgrade(ref spec) => {
                self.mock_helm_upgrade(cmd_ref, spec, &events).await
            }
            ref cmd_ref @ CoreCommand::HelmRollback {
                ref cluster_id,
                ref namespace,
                ref release_name,
                revision,
            } => {
                self.mock_helm_rollback(
                    cmd_ref,
                    cluster_id,
                    namespace,
                    release_name,
                    revision,
                    &events,
                )
                .await
            }
            ref cmd_ref @ CoreCommand::HelmUninstall {
                ref cluster_id,
                ref namespace,
                ref release_name,
                ..
            } => {
                self.mock_helm_uninstall(cmd_ref, cluster_id, namespace, release_name, &events)
                    .await
            }
            CoreCommand::HelmTemplateDryRun {
                release_name,
                namespace,
                chart_ref,
                values_yaml,
            } => {
                self.mock_helm_template_dry_run(
                    release_name,
                    namespace,
                    chart_ref,
                    values_yaml,
                    &events,
                )
                .await
            }
            ref cmd_ref @ CoreCommand::GitOpsSync {
                ref key,
                ref options,
            } => {
                let summary = format!(
                    "{} Argo CD Application {}",
                    if options.dry_run {
                        "Dry-run synced"
                    } else {
                        "Synced"
                    },
                    key.display_qualified()
                );
                self.mock_gitops_action(cmd_ref, key, "gitops_sync", summary, &events)
                    .await
            }
            ref cmd_ref @ CoreCommand::GitOpsReconcile { ref key, .. } => {
                let summary = format!("Triggered GitOps reconcile on {}", key.display_qualified());
                self.mock_gitops_action(cmd_ref, key, "gitops_reconcile", summary, &events)
                    .await
            }
            ref cmd_ref @ CoreCommand::GitOpsSuspend {
                ref key, suspend, ..
            } => {
                let summary = format!(
                    "{} GitOps resource {}",
                    if suspend { "Suspended" } else { "Resumed" },
                    key.display_qualified()
                );
                self.mock_gitops_action(cmd_ref, key, "gitops_suspend", summary, &events)
                    .await
            }
            CoreCommand::BuildGitOpsFleetMatrix { cluster_ids } => {
                self.mock_build_gitops_fleet_matrix(cluster_ids, &events)
                    .await
            }

            // --- Observability, Upgrade, Security, Policy, OpenAPI, Templates & FinOps ---
            CoreCommand::RunPromQlQuery(spec) => self.mock_run_promql_query(spec, &events).await,
            CoreCommand::LoadPromQlSnippets => self.mock_load_promql_snippets(&events).await,
            CoreCommand::SavePromQlSnippets { snippets } => {
                self.mock_save_promql_snippets(snippets, &events).await
            }
            CoreCommand::ListPrometheusAlerts { cluster_id } => {
                self.mock_list_prometheus_alerts(cluster_id, &events).await
            }
            CoreCommand::FetchKubeletNodeStats {
                cluster_id,
                node_name,
            } => {
                self.mock_fetch_kubelet_node_stats(cluster_id, node_name, &events)
                    .await
            }
            CoreCommand::ConfigureExternalPrometheus {
                cluster_id, config, ..
            } => {
                self.mock_configure_external_prometheus(cluster_id, *config, &events)
                    .await
            }
            CoreCommand::RunUpgradeReadinessScan {
                cluster_id,
                target_version,
            } => {
                self.mock_run_upgrade_readiness_scan(cluster_id, target_version, &events)
                    .await
            }
            CoreCommand::InspectTlsCerts {
                cluster_id,
                namespace,
            } => {
                self.mock_inspect_tls_certs(cluster_id, namespace, &events)
                    .await
            }
            CoreCommand::AnalyzeCloudIam { cluster_id } => {
                self.mock_analyze_cloud_iam(cluster_id, &events).await
            }
            CoreCommand::ExportServiceAccountKubeconfig {
                cluster_id,
                namespace,
                service_account,
                expiration_seconds,
            } => {
                self.mock_export_sa_kubeconfig(
                    cluster_id,
                    namespace,
                    service_account,
                    expiration_seconds,
                    &events,
                )
                .await
            }
            CoreCommand::RunTrivyScan {
                cluster_id,
                target_image,
                include_sbom,
                skip_cve,
                ..
            } => {
                self.mock_security_reports(
                    cluster_id,
                    target_image,
                    include_sbom,
                    skip_cve,
                    &events,
                )
                .await
            }
            CoreCommand::ListSecurityReports { cluster_id, .. } => {
                self.mock_security_reports(cluster_id, None, false, false, &events)
                    .await
            }
            CoreCommand::RunCustomPolicyPack {
                cluster_id,
                pack_id,
            } => {
                self.mock_run_custom_policy_pack(cluster_id, pack_id, &events)
                    .await
            }
            CoreCommand::ExportSarif {
                cluster_id,
                pack_id,
            } => self.mock_export_sarif(cluster_id, pack_id, &events).await,
            CoreCommand::FetchOpenApiSchema {
                cluster_id,
                api_version,
                kind,
            } => {
                self.mock_fetch_openapi_schema(cluster_id, api_version, kind, &events)
                    .await
            }
            CoreCommand::ListYamlTemplates { cluster_id } => {
                self.mock_list_yaml_templates(cluster_id, &events).await
            }
            CoreCommand::ComputeRightsizing {
                cluster_id,
                namespace,
            } => {
                self.mock_compute_rightsizing(cluster_id, namespace, &events)
                    .await
            }
            CoreCommand::FetchOpenCostAllocation { cluster_id, window } => {
                self.mock_fetch_opencost_allocation(cluster_id, window, &events)
                    .await
            }

            // --- Cloud Wizards, SSH, Local Dev, Plugins, Presets, AI & MCP ---
            CoreCommand::DiscoverCloudClusters { provider, region } => {
                self.mock_discover_cloud_clusters(provider, region, &events)
                    .await
            }
            CoreCommand::ImportCloudCluster { cluster } => {
                self.mock_import_cloud_cluster(cluster, &events).await
            }
            CoreCommand::ListSshConfigHosts => self.mock_list_ssh_config_hosts(&events).await,
            CoreCommand::ListLocalDevClusters => self.mock_list_local_dev_clusters(&events).await,
            CoreCommand::RunPluginAction {
                plugin_id,
                cluster_id,
                target,
                confirmation_name,
                ..
            } => {
                self.mock_run_plugin_action(
                    plugin_id,
                    cluster_id,
                    target,
                    confirmation_name,
                    &events,
                )
                .await
            }
            CoreCommand::ExportWorkspacePreset { name } => {
                self.mock_export_workspace_preset(name, &events).await
            }
            CoreCommand::ImportWorkspacePreset { toml_content } => {
                self.mock_import_workspace_preset(toml_content, &events)
                    .await
            }
            CoreCommand::ListAiAgents => self.mock_list_ai_agents(&events).await,
            CoreCommand::SendAiPrompt {
                session_id,
                agent_id,
                cluster_id,
                context_key,
                prompt,
            } => {
                self.mock_send_ai_prompt(
                    session_id,
                    agent_id,
                    cluster_id,
                    context_key,
                    prompt,
                    &events,
                )
                .await
            }
            CoreCommand::DenyAiAction { proposal_id } => {
                self.mock_deny_ai_action(proposal_id, &events).await
            }
            CoreCommand::StartMcpServer => self.mock_start_mcp_server(&events).await,
            CoreCommand::StopMcpServer => self.mock_stop_mcp_server(&events).await,
            CoreCommand::McpServerStatus => self.mock_mcp_server_status(&events).await,
            CoreCommand::GetEphemeralAuthToken { service } => {
                self.mock_get_ephemeral_auth_token(service, &events).await
            }
            other => Box::pin(self.execute_mock_part3(other, events, cancel)).await,
        }
    }

    #[inline(never)]
    async fn execute_mock_part3(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), AppError> {
        let now_ms = current_epoch_ms();
        match cmd {
            // --- Auto-Updater (F-17 Mock Flow) ---
            CoreCommand::CheckForUpdates { force } => {
                drop(
                    events
                        .send(CoreEvent::UpdateStateChanged(Box::new(
                            clustivo_types::UpdateState::Checking,
                        )))
                        .await,
                );
                let cfg = self.config();
                let now_ms = current_epoch_ms();
                let next_ms =
                    now_ms + i64::from(cfg.update_settings.check_interval_hours) * 3_600_000;
                let latest = "0.2.0".to_owned();
                let release_info = clustivo_types::UpdateReleaseInfo {
                    current_version: env!("CARGO_PKG_VERSION").to_owned(),
                    latest_version: latest.clone(),
                    update_available: true,
                    channel: cfg.update_settings.channel,
                    release_url: format!(
                        "https://github.com/{}/releases/tag/v0.2.0",
                        clustivo_types::DEFAULT_UPDATE_REPO
                    ),
                    asset_name: Some("clustivo-gui-x86_64-unknown-linux-gnu.tar.xz".to_owned()),
                    asset_url: Some(format!(
                        "https://github.com/{}/releases/download/v0.2.0/clustivo-gui-x86_64-unknown-linux-gnu.tar.xz",
                        clustivo_types::DEFAULT_UPDATE_REPO
                    )),
                    sha256_url: Some(format!(
                        "https://github.com/{}/releases/download/v0.2.0/SHA256SUMS",
                        clustivo_types::DEFAULT_UPDATE_REPO
                    )),
                    minisig_url: Some(format!(
                        "https://github.com/{}/releases/download/v0.2.0/SHA256SUMS.minisig",
                        clustivo_types::DEFAULT_UPDATE_REPO
                    )),
                    asset_size: Some(18_432_000),
                    notes_excerpt: Some(
                        "## Highlights\n- Fail-closed Ed25519 Minisign auto-updater\n- Pure-Rust trampoline with 3s crash rollback"
                            .to_owned(),
                    ),
                    checked_at_epoch_ms: Some(now_ms),
                    next_check_at_epoch_ms: Some(next_ms),
                    from_cache: !force,
                    etag: Some("\"mock-etag-v020\"".to_owned()),
                    assets: Vec::new(),
                };
                if let Ok(mut g) = self.last_update_checked_ms.write() {
                    *g = Some(now_ms);
                }
                if let Ok(mut g) = self.next_update_check_ms.write() {
                    *g = Some(next_ms);
                }
                let origin = self
                    .update_origin
                    .read()
                    .map(|g| g.clone())
                    .unwrap_or_default();
                let state = if !force && !cfg.update_settings.auto_check {
                    clustivo_types::UpdateState::Idle
                } else if !origin.is_self_updatable() {
                    if let Ok(mut g) = self.last_update_release.write() {
                        *g = Some(release_info.clone());
                    }
                    clustivo_types::UpdateState::ExternallyManaged {
                        origin,
                        release: Some(Box::new(release_info)),
                    }
                } else if cfg.update_settings.is_version_skipped(&latest) {
                    if let Ok(mut g) = self.last_update_release.write() {
                        *g = Some(release_info);
                    }
                    clustivo_types::UpdateState::UpToDate {
                        current_version: env!("CARGO_PKG_VERSION").to_owned(),
                        checked_at_epoch_ms: Some(now_ms),
                        from_cache: !force,
                    }
                } else {
                    if let Ok(mut g) = self.last_update_release.write() {
                        *g = Some(release_info.clone());
                    }
                    clustivo_types::UpdateState::Available(Box::new(release_info))
                };
                let snapshot = self.mock_update_status_snapshot(state.clone());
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
                let dl_cancel = cancel.child_token();
                if let Ok(mut guard) = self.update_cancel.write()
                    && let Some(prev) = guard.replace(dl_cancel.clone())
                {
                    prev.cancel();
                }

                let mut was_cancelled = false;
                for (downloaded, stage, detail) in [
                    (
                        0_u64,
                        clustivo_types::UpdateStage::Downloading,
                        "clustivo-gui-x86_64-unknown-linux-gnu.tar.xz",
                    ),
                    (
                        18_432_000_u64,
                        clustivo_types::UpdateStage::Verifying,
                        "Verifying Minisign + SHA-256",
                    ),
                    (
                        18_432_000_u64,
                        clustivo_types::UpdateStage::Completed,
                        "v0.1.0 -> v0.2.0",
                    ),
                ] {
                    if dl_cancel.is_cancelled() {
                        was_cancelled = true;
                        break;
                    }
                    drop(
                        events
                            .send(CoreEvent::UpdateDownloadProgress(
                                clustivo_types::UpdateProgress {
                                    stage,
                                    downloaded_bytes: downloaded,
                                    total_bytes: Some(18_432_000),
                                    detail: detail.to_owned(),
                                },
                            ))
                            .await,
                    );
                }
                if let Ok(mut guard) = self.update_cancel.write() {
                    *guard = None;
                }

                let state = if was_cancelled || dl_cancel.is_cancelled() {
                    self.mock_restored_update_state_after_cancel()
                } else {
                    let handoff = self.paths.state_dir.join("update_handoff.json");
                    clustivo_types::UpdateState::StagedReady {
                        target_version: "0.2.0".to_owned(),
                        handoff_path: handoff.to_string_lossy().into_owned(),
                        sha256_verified: "a".repeat(64),
                        restart_required: true,
                    }
                };
                let snapshot = self.mock_update_status_snapshot(state.clone());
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
                let active_terms = self.terminals.read().map(|g| g.len()).unwrap_or(0);
                let active_pfs = self.port_forwards.read().map(|g| g.len()).unwrap_or(0);
                let handoff = self.paths.state_dir.join("update_handoff.json");
                drop(
                    events
                        .send(CoreEvent::UpdateReadyToRelaunch {
                            handoff_path: handoff.to_string_lossy().into_owned(),
                            active_sessions_warning: crate::updater::build_active_sessions_warning(
                                active_terms,
                                active_pfs,
                            ),
                        })
                        .await,
                );
                Ok(())
            }
            CoreCommand::CancelUpdate => {
                if let Ok(mut guard) = self.update_cancel.write()
                    && let Some(tok) = guard.take()
                {
                    tok.cancel();
                }
                let state = self.mock_restored_update_state_after_cancel();
                let snapshot = self.mock_update_status_snapshot(state.clone());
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
                let norm = crate::updater::strip_v_prefix(&version).to_owned();
                if let Ok(mut cfg) = self.config.write() {
                    cfg.update_settings.skipped_version = (!norm.is_empty()).then_some(norm);
                }
                let state = self.mock_state_after_skip_change();
                let snapshot = self.mock_update_status_snapshot(state.clone());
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
                let prev = self.config().update_settings;
                if let Ok(mut cfg) = self.config.write() {
                    cfg.update_settings = settings.clone();
                }
                if prev.channel != settings.channel {
                    if let Ok(mut g) = self.last_update_release.write() {
                        *g = None;
                    }
                    let state = clustivo_types::UpdateState::Idle;
                    let snapshot = self.mock_update_status_snapshot(state.clone());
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
                } else if prev.skipped_version != settings.skipped_version {
                    let state = self.mock_state_after_skip_change();
                    let snapshot = self.mock_update_status_snapshot(state.clone());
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

            // --- Round 2 Commands ---
            CoreCommand::ListWasmExtensions => self.mock_list_wasm_extensions(&events).await,
            CoreCommand::SaveKeymaps { bindings } => {
                self.mock_save_keymaps(bindings, &events).await
            }
            CoreCommand::LoadKeymaps => self.mock_load_keymaps(&events).await,
            CoreCommand::LoadAliases => self.mock_load_aliases(&events).await,
            CoreCommand::SaveAliases {
                aliases,
                cluster_aliases,
            } => {
                self.mock_save_aliases(aliases, cluster_aliases, &events)
                    .await
            }
            CoreCommand::FetchTrafficOverlay {
                cluster_id,
                namespace,
            } => {
                self.mock_fetch_traffic_overlay(cluster_id, namespace, &events)
                    .await
            }
            CoreCommand::DiffLocalManifests {
                cluster_id,
                local_path,
                namespace,
            } => {
                self.mock_diff_local_manifests(cluster_id, local_path, namespace, &events)
                    .await
            }
            CoreCommand::InspectWebhooks { cluster_id } => {
                if SafetyGuard::is_replay_cluster_id(&cluster_id) {
                    let mounted = self.replay_store.get(&cluster_id).ok_or_else(|| {
                        AppError::not_found(format!(
                            "offline case replay `{cluster_id}` is not mounted"
                        ))
                    })?;
                    let report = mounted.bundle.webhook_audit.clone().unwrap_or_else(|| {
                        clustivo_analysis::analyze_webhooks(
                            &mounted.bundle.snapshot,
                            mounted.bundle.exported_at_epoch_ms,
                        )
                    });
                    drop(
                        events
                            .send(CoreEvent::WebhooksReady { cluster_id, report })
                            .await,
                    );
                    return Ok(());
                }
                self.mock_inspect_webhooks(cluster_id, &events).await
            }
            CoreCommand::InspectOperators { cluster_id } => {
                self.mock_inspect_operators(cluster_id, &events).await
            }
            CoreCommand::SaveUiWorkspaceState {
                cluster_id,
                state_json,
            } => {
                self.mock_save_ui_workspace_state(cluster_id, state_json)
                    .await
            }
            CoreCommand::LoadUiWorkspaceState { cluster_id } => {
                self.mock_load_ui_workspace_state(cluster_id, &events).await
            }

            // --- Application Error Logs & Diagnostics ---
            CoreCommand::ListAppErrorLogs { filter } => {
                let (entries, total_stored) = self
                    .store
                    .list_app_error_logs(&filter, Some(MOCK_ERROR_LOG_SESSION_ID))?;
                let log_file_path = self
                    .paths
                    .clustivo_log_file()
                    .to_string_lossy()
                    .into_owned();
                drop(
                    events
                        .send(CoreEvent::AppErrorLogsLoaded {
                            entries,
                            total_stored,
                            log_file_path,
                        })
                        .await,
                );
                Ok(())
            }
            CoreCommand::RecordAppErrorLog { mut entry } => {
                entry.message = redact_diagnostic_text(&entry.message, false).0;
                entry.detail = entry
                    .detail
                    .as_deref()
                    .map(|d| redact_diagnostic_text(d, false).0);
                if entry.session_id.is_none() {
                    entry.session_id = Some(MOCK_ERROR_LOG_SESSION_ID.to_owned());
                }
                if entry.app_version.is_none() {
                    entry.app_version = Some(env!("CARGO_PKG_VERSION").to_owned());
                }
                if entry.schema_version.is_none() {
                    entry.schema_version = Some(LATEST_SCHEMA_VERSION);
                }
                let saved = self.store.insert_or_collapse_app_error_log(&entry)?;
                drop(
                    events
                        .send(CoreEvent::AppErrorLogRecorded(Box::new(saved)))
                        .await,
                );
                Ok(())
            }
            CoreCommand::ClearAppErrorLogs {
                cleared_before_epoch_ms,
            } => {
                let cleared_at_epoch_ms = cleared_before_epoch_ms.unwrap_or_else(current_epoch_ms);
                let deleted_rows = self.store.clear_app_error_logs(cleared_before_epoch_ms)?;
                drop(
                    events
                        .send(CoreEvent::AppErrorLogsCleared {
                            deleted_rows,
                            cleared_at_epoch_ms,
                        })
                        .await,
                );
                Ok(())
            }
            CoreCommand::ExportDiagnosticReport {
                filter,
                format,
                output_path,
                active_view,
                breadcrumbs,
            } => {
                let now_ms = current_epoch_ms();
                let (entries, _) = self
                    .store
                    .list_app_error_logs(&filter, Some(MOCK_ERROR_LOG_SESSION_ID))?;
                let cfg = self.config();
                let connected_clusters = self.world.read().map(|w| w.clusters.len()).unwrap_or(0);
                let env = ClustivoDiagnosticEnv {
                    app_version: env!("CARGO_PKG_VERSION").to_owned(),
                    build_target: clustivo_platform::current_build_target(),
                    git_sha: clustivo_platform::current_git_sha(),
                    session_id: Some(MOCK_ERROR_LOG_SESSION_ID.to_owned()),
                    sqlite_schema_version: LATEST_SCHEMA_VERSION,
                    os_arch: format!("{:?}/{}", self.profile.os, self.profile.arch),
                    connected_clusters,
                    global_read_only: cfg.global_read_only,
                    theme: format!("{:?}", cfg.theme),
                    locale: format!("{:?}", cfg.language),
                    active_view,
                    breadcrumbs,
                };
                let filter_summary = describe_filter_summary(&filter);
                let (content, redacted_lines) = match format {
                    DiagnosticExportFormat::Markdown => {
                        format_bundle_markdown(&entries, &self.profile, &env, &filter_summary)
                    }
                    DiagnosticExportFormat::Json => {
                        format_bundle_json(&entries, &self.profile, &env, &filter_summary, now_ms)?
                    }
                };
                let saved_path = if let Some(explicit) = output_path
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    save_diagnostic_report_to_path(std::path::Path::new(explicit), &content)?
                } else {
                    save_diagnostic_report_to_dir(
                        &self.paths.diagnostic_reports_dir(),
                        &content,
                        format.file_extension(),
                        now_ms,
                    )?
                };
                let preview: String = content.chars().take(1_200).collect();
                drop(
                    events
                        .send(CoreEvent::DiagnosticReportExported(
                            DiagnosticBundleSummary {
                                saved_path: saved_path.to_string_lossy().into_owned(),
                                format,
                                entry_count: entries.len(),
                                bytes_written: content.len(),
                                redacted_lines,
                                generated_at_epoch_ms: now_ms,
                                preview,
                            },
                        ))
                        .await,
                );
                Ok(())
            }
            CoreCommand::OpenAppLogFile => {
                // Safe no-op in MockCoreBackend so headless tests never launch host apps.
                Ok(())
            }
            // --- F-19 User-Space Daemon Local Fallback Handlers ---
            CoreCommand::GetDaemonStatus => {
                drop(
                    events
                        .send(CoreEvent::DaemonStatusUpdated(
                            self.mock_standalone_daemon_status(),
                        ))
                        .await,
                );
                Ok(())
            }
            CoreCommand::StopDaemon => {
                drop(
                    events
                        .send(CoreEvent::DaemonStatusUpdated(
                            self.mock_standalone_daemon_status(),
                        ))
                        .await,
                );
                drop(
                    events
                        .send(CoreEvent::WarningToast(
                            "Running in demo/standalone mode; no background daemon to stop."
                                .to_owned(),
                        ))
                        .await,
                );
                Ok(())
            }
            CoreCommand::RestartDaemon => {
                drop(
                    events
                        .send(CoreEvent::DaemonStatusUpdated(
                            self.mock_standalone_daemon_status(),
                        ))
                        .await,
                );
                drop(
                    events
                        .send(CoreEvent::WarningToast(
                            "Running in demo/standalone mode; daemon restart requires daemon mode."
                                .to_owned(),
                        ))
                        .await,
                );
                Ok(())
            }
            // --- F-20 Global P0 Handlers (F-20.1 through F-20.8) ---
            CoreCommand::ComputeYamlBlame { key } => {
                self.mock_compute_yaml_blame(key, &events).await
            }
            CoreCommand::ScanOrphanedResources {
                cluster_id,
                namespace,
                include_kinds,
            } => {
                self.mock_scan_orphaned_resources(cluster_id, namespace, include_kinds, &events)
                    .await
            }
            ref cmd_ref @ CoreCommand::DeleteOrphanedResources {
                ref cluster_id,
                ref keys,
                ..
            } => {
                self.mock_delete_orphaned_resources(cmd_ref, cluster_id, keys, &events)
                    .await
            }
            CoreCommand::InspectPolicyReports {
                cluster_id,
                namespace,
            } => {
                self.mock_inspect_policy_reports(cluster_id, namespace, &events)
                    .await
            }
            CoreCommand::AnalyzeAttackPaths {
                cluster_id,
                namespace,
            } => {
                self.mock_analyze_attack_paths(cluster_id, namespace, &events)
                    .await
            }
            CoreCommand::PreviewResizePodInPlace {
                key,
                container_resizes,
            } => {
                self.mock_preview_resize_pod_in_place(key, container_resizes, &events)
                    .await
            }
            ref cmd_ref @ CoreCommand::ResizePodInPlace {
                ref key,
                ref container_resizes,
                ..
            } => {
                self.mock_resize_pod_in_place(cmd_ref, key, container_resizes, &events)
                    .await
            }
            ref cmd_ref @ CoreCommand::UpdatePvcVolumeAttributesClass {
                ref key,
                ref class_name,
                ..
            } => {
                self.mock_update_pvc_volume_attributes_class(cmd_ref, key, class_name, &events)
                    .await
            }
            CoreCommand::ComputePodStartupWaterfall { key } => {
                self.mock_compute_pod_startup_waterfall(key, &events).await
            }
            CoreCommand::BuildIncidents {
                cluster_id,
                namespace,
            } => {
                self.mock_build_incidents(cluster_id, namespace, &events)
                    .await
            }
            CoreCommand::ComputePvcDiskUsage {
                cluster_id,
                namespace,
            } => {
                self.mock_compute_pvc_disk_usage(cluster_id, namespace, &events)
                    .await
            }
            CoreCommand::SaveClusterWorkspace(ws) => {
                self.mock_save_cluster_workspace(ws, &events).await
            }
            CoreCommand::DeleteClusterWorkspace { workspace_id } => {
                self.mock_delete_cluster_workspace(workspace_id, &events)
                    .await
            }
            CoreCommand::GlobalSearchAcrossClusters(query) => {
                self.mock_global_search_across_clusters(query, &events)
                    .await
            }
            CoreCommand::UnlockClusterTemporarily {
                cluster_id,
                confirmation_name,
                duration,
                reason,
            } => {
                self.mock_unlock_cluster_temporarily(
                    cluster_id,
                    confirmation_name,
                    duration,
                    reason,
                    now_ms,
                    &events,
                )
                .await
            }
            CoreCommand::RelockCluster { cluster_id } => {
                self.mock_relock_cluster(cluster_id, now_ms, &events).await
            }

            // --- F-23 Pillar 3.21 Handlers (F-23.1 through F-23.10) ---
            CoreCommand::ConfigureTeamSync {
                config,
                passphrase,
                backend_secret,
            } => {
                self.mock_configure_team_sync(*config, passphrase, backend_secret, &events)
                    .await
            }
            CoreCommand::ListTeamSyncSpaces => self.mock_list_team_sync_spaces(&events).await,
            CoreCommand::PreviewTeamSyncDiff { space_id } => {
                self.mock_preview_team_sync_diff(space_id, &events).await
            }
            CoreCommand::PullTeamSyncSpace {
                space_id,
                allow_import_plugins,
            } => {
                self.mock_pull_team_sync_space(space_id, allow_import_plugins, &events)
                    .await
            }
            CoreCommand::PushTeamSyncSpace { space_id, force } => {
                self.mock_push_team_sync_space(space_id, force, &events)
                    .await
            }
            CoreCommand::ResolveTeamSyncConflict {
                space_id,
                resolution,
            } => {
                self.mock_resolve_team_sync_conflict(space_id, resolution, &events)
                    .await
            }
            CoreCommand::StartWebServer(cfg) => self.mock_start_web_server(*cfg, &events).await,
            CoreCommand::StopWebServer => self.mock_stop_web_server(&events).await,
            CoreCommand::GetWebServerStatus => self.mock_get_web_server_status(&events).await,
            CoreCommand::FetchHubbleL7Flows(filter) => {
                self.mock_fetch_hubble_l7_flows(filter, &events).await
            }
            CoreCommand::StartHubbleFlowStream(filter) => {
                self.mock_fetch_hubble_l7_flows(filter, &events).await
            }
            CoreCommand::StopHubbleFlowStream { cluster_id } => {
                self.mock_stop_hubble_flow_stream(cluster_id, &events).await
            }
            CoreCommand::BuildOptimizationPlan {
                cluster_id,
                namespace,
            } => {
                self.mock_build_optimization_plan(cluster_id, namespace, &events)
                    .await
            }
            CoreCommand::CreateGitOpsPr(req) => self.mock_create_gitops_pr(*req, &events).await,
            CoreCommand::ProbeLocalClusterProviders => {
                self.mock_probe_local_cluster_providers_p1(&events).await
            }
            ref cmd_ref @ CoreCommand::RunLocalClusterAction(ref spec) => {
                self.mock_run_local_cluster_action_p1(cmd_ref, spec, &events)
                    .await
            }
            CoreCommand::InspectClusterApi {
                cluster_id,
                namespace,
            } => {
                self.mock_inspect_cluster_api(cluster_id, namespace, &events)
                    .await
            }
            CoreCommand::ProbeTrafficInterceptTools => {
                self.mock_probe_traffic_intercept_tools(&events).await
            }
            CoreCommand::PreviewTrafficIntercept(spec) => {
                self.mock_preview_traffic_intercept(*spec, &events).await
            }
            ref cmd_ref @ CoreCommand::LaunchTrafficIntercept {
                ref session_id,
                ref spec,
                size,
            } => {
                self.mock_launch_traffic_intercept(cmd_ref, session_id, spec, size, &events)
                    .await
            }
            CoreCommand::InspectPipelines {
                cluster_id,
                namespace,
            } => {
                self.mock_inspect_pipelines(cluster_id, namespace, &events)
                    .await
            }
            CoreCommand::InspectRuntimeSecurity {
                cluster_id,
                namespace,
            } => {
                self.mock_inspect_runtime_security(cluster_id, namespace, &events)
                    .await
            }
            CoreCommand::StartRuntimeSecurityStream {
                cluster_id,
                namespace,
            } => {
                self.mock_start_runtime_security_stream(cluster_id, namespace, &events)
                    .await
            }
            CoreCommand::StopRuntimeSecurityStream { cluster_id } => {
                self.mock_stop_runtime_security_stream(cluster_id, &events)
                    .await
            }
            CoreCommand::StartFalcoWebhookReceiver {
                port,
                auth_token,
                cluster_id,
            } => {
                self.mock_start_falco_webhook_receiver(port, auth_token, cluster_id, &events)
                    .await
            }
            CoreCommand::StopFalcoWebhookReceiver => {
                self.mock_stop_falco_webhook_receiver(&events).await
            }
            CoreCommand::InspectFederation {
                cluster_id,
                namespace,
            } => {
                self.mock_inspect_federation(cluster_id, namespace, &events)
                    .await
            }
            CoreCommand::RenderTemplatePreview(req) => {
                self.mock_render_template_preview(req, &events).await
            }
            CoreCommand::InstallWasmExtension(spec) => {
                self.mock_install_wasm_extension(spec, &events).await
            }
            CoreCommand::SetWasmExtensionEnabled {
                extension_id,
                enabled,
            } => {
                self.mock_set_wasm_extension_enabled(extension_id, enabled, &events)
                    .await
            }
            CoreCommand::RemoveWasmExtension { extension_id } => {
                self.mock_remove_wasm_extension(extension_id, &events).await
            }
            CoreCommand::DispatchWasmExtensionReadOnly(req) => {
                self.mock_dispatch_wasm_extension_readonly(req, &events)
                    .await
            }
            other => Err(AppError::internal(format!(
                "unhandled mock command in part3: {other:?}"
            ))),
        }
    }
}

const MOCK_ERROR_LOG_SESSION_ID: &str = "gui-mock-000001";

fn seed_mock_error_logs(store: &LocalStore, now_epoch_ms: i64) {
    if let Ok((_, existing)) = store.list_app_error_logs(&AppErrorLogFilter::default(), None)
        && existing > 0
    {
        return;
    }

    let entries = [
        AppErrorLogEntry {
            id: 0,
            timestamp_epoch_ms: now_epoch_ms.saturating_sub(15_000),
            severity: AppErrorSeverity::Error,
            source: AppErrorSource::K8s,
            target: "clustivo_k8s::watch".to_owned(),
            error_kind: Some(ErrorKind::Forbidden),
            error_code: Some("K8S_WATCH_403".to_owned()),
            os_errno: None,
            cluster_id: Some(ClusterId::from(PROD_CLUSTER_ID)),
            message: "RBAC forbidden listing cluster-scoped Secrets (403); falling back to namespace watch"
                .to_owned(),
            detail: Some(
                "HTTP 403 Forbidden: secrets is forbidden at cluster scope\n\
                 Authorization: Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1c2VyOTk5In0.bW9ja3NpZ25hdHVyZQ\n\
                 kubeconfig: /Users/operator/.kube/config"
                    .to_owned(),
            ),
            callsite: Some("crates/clustivo-k8s/src/watch.rs:214".to_owned()),
            thread_name: Some("tokio-runtime-worker".to_owned()),
            span_trace: vec![
                "watch_resource_kind{kind=Secret}".to_owned(),
                "list_fallback".to_owned(),
            ],
            session_id: Some(MOCK_ERROR_LOG_SESSION_ID.to_owned()),
            app_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            schema_version: Some(LATEST_SCHEMA_VERSION),
            origin: AppErrorLogOrigin::Live,
            occurrence_count: 4,
            first_seen_epoch_ms: Some(now_epoch_ms.saturating_sub(48_000)),
            last_seen_epoch_ms: Some(now_epoch_ms.saturating_sub(15_000)),
        },
        AppErrorLogEntry {
            id: 0,
            timestamp_epoch_ms: now_epoch_ms.saturating_sub(90_000),
            severity: AppErrorSeverity::Warn,
            source: AppErrorSource::K8s,
            target: "clustivo_k8s::pool".to_owned(),
            error_kind: Some(ErrorKind::Auth),
            error_code: Some("EXEC_AUTH_TIMEOUT".to_owned()),
            os_errno: None,
            cluster_id: Some(ClusterId::from(STAGING_CLUSTER_ID)),
            message: "Exec credential plugin gke-gcloud-auth-plugin exceeded 5s soft deadline"
                .to_owned(),
            detail: Some("Retried token refresh cleanly on attempt 2".to_owned()),
            callsite: Some("crates/clustivo-k8s/src/pool.rs:142".to_owned()),
            thread_name: Some("tokio-runtime-worker".to_owned()),
            span_trace: vec!["connect_cluster".to_owned()],
            session_id: Some(MOCK_ERROR_LOG_SESSION_ID.to_owned()),
            app_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            schema_version: Some(LATEST_SCHEMA_VERSION),
            origin: AppErrorLogOrigin::Live,
            occurrence_count: 1,
            first_seen_epoch_ms: Some(now_epoch_ms.saturating_sub(90_000)),
            last_seen_epoch_ms: Some(now_epoch_ms.saturating_sub(90_000)),
        },
        AppErrorLogEntry {
            id: 0,
            timestamp_epoch_ms: now_epoch_ms.saturating_sub(3_600_000),
            severity: AppErrorSeverity::Error,
            source: AppErrorSource::Helm,
            target: "clustivo_helm::decode".to_owned(),
            error_kind: Some(ErrorKind::Helm),
            error_code: Some("HELM_DECODE_CRC".to_owned()),
            os_errno: None,
            cluster_id: Some(ClusterId::from(PROD_CLUSTER_ID)),
            message: "Failed decoding legacy Helm v3 release secret sh.helm.release.v1.payments.v1"
                .to_owned(),
            detail: Some("gzip CRC32 mismatch while inflating release payload".to_owned()),
            callsite: Some("crates/clustivo-helm/src/decode.rs:88".to_owned()),
            thread_name: Some("tokio-blocking".to_owned()),
            span_trace: vec!["inspect_helm_release".to_owned()],
            session_id: Some("gui-prev-000000".to_owned()),
            app_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            schema_version: Some(LATEST_SCHEMA_VERSION),
            origin: AppErrorLogOrigin::Database,
            occurrence_count: 1,
            first_seen_epoch_ms: Some(now_epoch_ms.saturating_sub(3_600_000)),
            last_seen_epoch_ms: Some(now_epoch_ms.saturating_sub(3_600_000)),
        },
        AppErrorLogEntry {
            id: 0,
            timestamp_epoch_ms: now_epoch_ms.saturating_sub(240_000),
            severity: AppErrorSeverity::Info,
            source: AppErrorSource::Updater,
            target: "clustivo_core::updater".to_owned(),
            error_kind: Some(ErrorKind::UpdateCheckUnavailable),
            error_code: Some("UPDATE_CHECK_OFFLINE".to_owned()),
            os_errno: None,
            cluster_id: None,
            message: "Skipped background release check while running offline".to_owned(),
            detail: None,
            callsite: Some("crates/clustivo-core/src/updater.rs:312".to_owned()),
            thread_name: Some("tokio-blocking".to_owned()),
            span_trace: Vec::new(),
            session_id: Some(MOCK_ERROR_LOG_SESSION_ID.to_owned()),
            app_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            schema_version: Some(LATEST_SCHEMA_VERSION),
            origin: AppErrorLogOrigin::Live,
            occurrence_count: 1,
            first_seen_epoch_ms: Some(now_epoch_ms.saturating_sub(240_000)),
            last_seen_epoch_ms: Some(now_epoch_ms.saturating_sub(240_000)),
        },
    ];

    for entry in &entries {
        drop(store.insert_or_collapse_app_error_log(entry));
    }
}

pub(crate) fn current_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(1_766_000_000_000)
}

fn strip_simple_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{001b}' && chars.peek() == Some(&'[') {
            chars.next();
            for nc in chars.by_ref() {
                if nc.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

pub(crate) fn json_to_simple_yaml(value: &Value) -> String {
    let mut out = String::new();
    write_yaml_value(value, 0, &mut out);
    out
}

fn write_yaml_value(value: &Value, indent: usize, out: &mut String) {
    let pad = "  ".repeat(indent);
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                match v {
                    Value::Object(_) | Value::Array(_) => {
                        out.push_str(&format!("{pad}{k}:\n"));
                        write_yaml_value(v, indent + 1, out);
                    }
                    _ => {
                        out.push_str(&format!("{pad}{k}: {}\n", format_scalar_yaml(v)));
                    }
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                match item {
                    Value::Object(_) | Value::Array(_) => {
                        out.push_str(&format!("{pad}-\n"));
                        write_yaml_value(item, indent + 1, out);
                    }
                    _ => {
                        out.push_str(&format!("{pad}- {}\n", format_scalar_yaml(item)));
                    }
                }
            }
        }
        other => {
            out.push_str(&format!("{pad}{}\n", format_scalar_yaml(other)));
        }
    }
}

fn format_scalar_yaml(v: &Value) -> String {
    match v {
        Value::Null => "null".to_owned(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        _ => v.to_string(),
    }
}

struct ParsedYamlHeader {
    group: String,
    version: String,
    kind: String,
    name: String,
    namespace: Option<String>,
    replicas: Option<u32>,
}

fn parse_simple_yaml_header(yaml: &str) -> Result<ParsedYamlHeader, AppError> {
    let mut api_version = None;
    let mut kind = None;
    let mut name = None;
    let mut namespace = None;
    let mut replicas = None;
    let mut in_meta = false;
    let mut in_spec = false;

    for line in yaml.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len().saturating_sub(line.trim_start().len());
        if indent == 0 {
            in_meta = trimmed == "metadata:";
            in_spec = trimmed == "spec:";
            if let Some(v) = trimmed.strip_prefix("apiVersion:") {
                api_version = Some(v.trim().trim_matches('"').trim_matches('\'').to_owned());
            } else if let Some(v) = trimmed.strip_prefix("kind:") {
                kind = Some(v.trim().trim_matches('"').trim_matches('\'').to_owned());
            }
        } else if in_meta {
            if let Some(v) = trimmed.strip_prefix("name:") {
                name = Some(v.trim().trim_matches('"').trim_matches('\'').to_owned());
            } else if let Some(v) = trimmed.strip_prefix("namespace:") {
                namespace = Some(v.trim().trim_matches('"').trim_matches('\'').to_owned());
            }
        } else if in_spec && let Some(v) = trimmed.strip_prefix("replicas:") {
            replicas = v.trim().parse::<u32>().ok();
        }
    }

    let api_v = api_version.ok_or_else(|| AppError::validation("YAML missing `apiVersion`"))?;
    let k = kind.ok_or_else(|| AppError::validation("YAML missing `kind`"))?;
    let n = name.ok_or_else(|| AppError::validation("YAML missing `metadata.name`"))?;
    let (group, version) = match api_v.split_once('/') {
        Some((g, v)) => (g.to_owned(), v.to_owned()),
        None => (String::new(), api_v),
    };
    Ok(ParsedYamlHeader {
        group,
        version,
        kind: k,
        name: n,
        namespace,
        replicas,
    })
}

fn simple_line_diff(from: &str, to: &str) -> (Vec<HelmDiffLine>, usize, usize) {
    let from_lines: Vec<&str> = from.lines().collect();
    let to_lines: Vec<&str> = to.lines().collect();
    let mut out = Vec::new();
    let mut added = 0_usize;
    let mut removed = 0_usize;
    let max_len = from_lines.len().max(to_lines.len());
    for i in 0..max_len {
        let ln = u32::try_from(i + 1).ok();
        match (from_lines.get(i), to_lines.get(i)) {
            (Some(a), Some(b)) if a == b => {
                out.push(HelmDiffLine {
                    kind: HelmDiffLineKind::Context,
                    old_line: ln,
                    new_line: ln,
                    text: (*a).to_owned(),
                });
            }
            (Some(a), Some(b)) => {
                out.push(HelmDiffLine {
                    kind: HelmDiffLineKind::Removed,
                    old_line: ln,
                    new_line: None,
                    text: (*a).to_owned(),
                });
                out.push(HelmDiffLine {
                    kind: HelmDiffLineKind::Added,
                    old_line: None,
                    new_line: ln,
                    text: (*b).to_owned(),
                });
                removed += 1;
                added += 1;
            }
            (Some(a), None) => {
                out.push(HelmDiffLine {
                    kind: HelmDiffLineKind::Removed,
                    old_line: ln,
                    new_line: None,
                    text: (*a).to_owned(),
                });
                removed += 1;
            }
            (None, Some(b)) => {
                out.push(HelmDiffLine {
                    kind: HelmDiffLineKind::Added,
                    old_line: None,
                    new_line: ln,
                    text: (*b).to_owned(),
                });
                added += 1;
            }
            (None, None) => {}
        }
    }
    (out, added, removed)
}

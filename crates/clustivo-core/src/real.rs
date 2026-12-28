//! Live [`CoreBackend`] composing all four Layer 1 engines (`clustivo-k8s`, `clustivo-helm`,
//! `clustivo-analysis`, `clustivo-terminal`) with `LocalStore`, `KeychainBackend`, and
//! [`SafetyGuard`].

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, RwLock, Weak};
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;
use clustivo_analysis::{
    NodeTopology, SanitizerOptions, TopologyOptions, build_change_timeline, build_node_topology,
    build_rbac_subject_tree, build_topology, build_xray_tree, compute_capacity_matrix,
    compute_reachability, derive_cronjob_status, derive_workload_status,
    detect_cluster_ecosystem_modules, run_sanitizer_with_options, triage_pod_with_events,
};
use clustivo_helm::{
    HelmChartOptions, HelmCli, HelmCliScope, HelmCommandOutput, argocd_refresh_patch,
    diff_helm_revisions, flux_reconcile_patch, flux_suspend_patch, parse_gitops_object,
};
use clustivo_k8s::{
    ClusterPool, DrainOptions, DrainReport, KubeconfigCatalog, KubeconfigWatcher, NodeDebugPodSpec,
    PodExecOptions, WatchBatch,
    codec::{json_to_yaml, parse_yaml_documents, strip_neat_gitops_yaml},
    is_sign_in_error, normalize_prometheus_usage_series, stream_logs_watching_rollout,
};
use clustivo_platform::process::resolve_login_shell_path;
use clustivo_platform::{
    AuditLogEntry, CLUSTIVO_KEYCHAIN_SERVICE, KeychainBackend, LocalStore, OsKeychainBackend,
    StandardPaths, detect_platform_profile, load_config_or_default, save_config_atomic,
};
use clustivo_terminal::{
    EphemeralKubeconfigGuard, EphemeralKubeconfigSpec, LocalPtyConfig, LogEngine,
    RemoteTerminalOptions, TerminalManager, TerminalOutputSignal, color_index_for_pod,
    strip_and_parse_ansi,
};
use clustivo_types::{
    AppConfig, AppError, AppErrorSource, BreakGlassUnlockState, ChangeTimelineEntry,
    ClusterCatalogEntry, ClusterConnectionState, ClusterId, ClusterSnapshot, CoreCommand,
    CoreEvent, DaemonStatusInfo, ErrorKind, ExportFormat, GitOpsAppSummary, HelmReleaseDetail,
    HelmReleaseSummary, LogChunk, LogStreamId, LogTarget, MetricUnit, MetricsSeries, ObjectKey,
    OptimizationPlan, PlatformProfile, PortForwardId, PortForwardSpec, PortForwardState,
    PortForwardStatus, ResourceKindRef, ResourceRecord, SecurityReportSummary, TerminalSessionId,
    TerminalSize, TerminalTarget,
};
use serde_json::Value;
use tokio::sync::{Notify, mpsc};
use tokio_util::sync::CancellationToken;

use crate::CoreBackend;
use crate::ai_acp::AiApprovalStore;
use crate::mcp::LocalMcpServer;
use crate::otlp_receiver::OtlpLocalReceiver;
use crate::real_helpers::{
    LogStreamIndex, ShardedClusterSnapshot, SnapshotShardMap,
    apply_watch_batch_to_indexed_snapshot, build_local_pty_env_and_path, cached_events_for_pod,
    catalog_for_config, compute_used_by_refs, current_epoch_ms,
    decoded_secret_entries_to_event_fields, escape_promql_label_value,
    extract_ephemeral_kubeconfig_details_from_paths, format_resource_export, format_rfc3339_utc,
    hydrate_metrics_onto_snapshot, is_core_retained_kind, link_cancellation,
    load_helm_releases_for_cluster, load_sanitizer_suppressions,
    merge_metrics_series_with_scope_in_place, prune_helm_cache_entries, redact_helm_release_detail,
    refresh_service_ready_ratios, strip_leading_rfc3339_timestamp, strip_volatile_yaml_fields,
};
use crate::runtime_sec::{FalcoWebhookReceiver, RuntimeAlertRing};
use crate::safety::{
    BreakGlassStore, ImpersonationStore, MutationAction, ReplayStore, SafetyGuard,
};
use crate::updater::{UpdateEngine, resolve_updater_proxy_url, sweep_stale_update_stage_dirs};
use crate::web_server::WebConsoleServer;

type HelmCacheKey = (String, String, u32);
type CliVersionCacheKey = (PathBuf, Option<SystemTime>, u64);
type ClusterLogStreamMap = Arc<RwLock<BTreeMap<ClusterId, HashSet<LogStreamId>>>>;
type ScopedCancelEntry = (u64, Option<ClusterId>, CancellationToken);
pub(crate) type EventObserverCallback = Arc<dyn Fn(&CoreEvent) + Send + Sync>;

const MAX_SECURITY_REPORTS_PER_CLUSTER: usize = 50;
const SQLITE_MAINTENANCE_INTERVAL_MS: i64 = 6 * 60 * 60 * 1000;
const TIMELINE_EVENT_RETENTION_MS: i64 = 30 * 24 * 60 * 60 * 1000;

struct DebugPodCleanup {
    gen_id: u64,
    cluster_id: ClusterId,
    namespace: String,
    pod_name: String,
}

struct ActivePortForwardEntry {
    gen_id: u64,
    cluster_id: ClusterId,
    spec: PortForwardSpec,
    cancel: CancellationToken,
}

/// Live backend composing Layer 1 engines with local SQLite/TOML persistence, OS Keychain,
/// and [`SafetyGuard`] mutation enforcement.
pub struct RealCoreBackend {
    paths: StandardPaths,
    profile: PlatformProfile,
    config: Arc<RwLock<AppConfig>>,
    pub(crate) pool: Arc<ClusterPool>,
    pub(crate) store: Arc<LocalStore>,
    keychain: Arc<dyn KeychainBackend>,
    terminals: TerminalManager,
    logs: Arc<LogEngine>,
    snapshots: SnapshotShardMap,
    log_streams: LogStreamIndex,
    cluster_log_streams: ClusterLogStreamMap,
    last_catalog: Arc<RwLock<Vec<ClusterCatalogEntry>>>,
    connected_clusters: RwLock<HashSet<ClusterId>>,
    kubeconfig_watcher: RwLock<Option<(Option<KubeconfigWatcher>, CancellationToken)>>,
    kubeconfig_watcher_events: RwLock<Option<mpsc::Sender<CoreEvent>>>,
    hermetic_kubeconfig_paths: AtomicBool,
    explicit_kubeconfig_override: Arc<RwLock<Option<Vec<PathBuf>>>>,
    helm_cache: RwLock<BTreeMap<ClusterId, BTreeMap<HelmCacheKey, HelmReleaseDetail>>>,
    helm_cli_cache: RwLock<BTreeMap<Option<PathBuf>, HelmCli>>,
    cli_version_cache: RwLock<BTreeMap<CliVersionCacheKey, String>>,
    security_cache: RwLock<BTreeMap<ClusterId, Vec<SecurityReportSummary>>>,
    metrics_cache: RwLock<BTreeMap<ClusterId, Vec<MetricsSeries>>>,
    last_sqlite_maintenance_epoch_ms: AtomicI64,
    ai_approvals: AiApprovalStore,
    ro_proxy_audit: Arc<crate::k8s_ro_proxy::SharedRoProxyAuditSink>,
    mcp_server: LocalMcpServer,
    break_glass: Arc<BreakGlassStore>,
    impersonation: Arc<ImpersonationStore>,
    replay_store: Arc<ReplayStore>,
    break_glass_gen_seq: AtomicU64,
    break_glass_timers: Arc<RwLock<BTreeMap<ClusterId, (u64, CancellationToken)>>>,
    web_server: Arc<WebConsoleServer>,
    web_server_backend: RwLock<Option<Weak<dyn CoreBackend>>>,
    runtime_alerts: Arc<RuntimeAlertRing>,
    falco_webhook: Arc<FalcoWebhookReceiver>,
    falco_forwarder: RwLock<Option<(CancellationToken, tokio::task::JoinHandle<()>)>>,
    otlp_receiver: Arc<OtlpLocalReceiver>,
    otlp_forwarder: RwLock<Option<(CancellationToken, tokio::task::JoinHandle<()>)>>,
    runtime_stream_gen_seq: AtomicU64,
    runtime_stream_cancels: RwLock<BTreeMap<ClusterId, (u64, CancellationToken)>>,
    hubble_gen_seq: AtomicU64,
    hubble_bridges: RwLock<BTreeMap<ClusterId, (u64, CancellationToken)>>,
    optimization_plans: RwLock<BTreeMap<ClusterId, OptimizationPlan>>,
    watch_gen_seq: AtomicU64,
    watch_cancels: RwLock<BTreeMap<(ClusterId, String), (u64, CancellationToken)>>,
    log_gen_seq: AtomicU64,
    log_cancels: RwLock<BTreeMap<LogStreamId, ScopedCancelEntry>>,
    pf_gen_seq: AtomicU64,
    pf_cancels: Arc<RwLock<BTreeMap<PortForwardId, ActivePortForwardEntry>>>,
    pf_statuses: Arc<RwLock<BTreeMap<PortForwardId, PortForwardStatus>>>,
    pf_root_cancel: CancellationToken,
    daemon_mode: AtomicBool,
    event_observer: Arc<RwLock<Option<EventObserverCallback>>>,
    term_gen_seq: AtomicU64,
    term_cancels: RwLock<BTreeMap<TerminalSessionId, ScopedCancelEntry>>,
    debug_pods: RwLock<DebugPodRegistry>,
    debug_pod_notify: Notify,
    updater: Arc<UpdateEngine>,
}

/// Debug-pod sessions plus the deletions currently in flight.
///
/// Keeping both in one lock is what makes teardown race-free: an entry is removed and its
/// cluster's in-flight count bumped in the same critical section, so `DisconnectCluster`
/// can never observe "no entry" while a DELETE it does not own is still pending (`CONC-06`).
#[derive(Default)]
struct DebugPodRegistry {
    pods: BTreeMap<TerminalSessionId, DebugPodCleanup>,
    deletes_in_flight: BTreeMap<ClusterId, usize>,
}

impl DebugPodRegistry {
    /// Removes a session's entry and marks its DELETE as owned by the caller.
    fn take_pod(&mut self, session_id: &TerminalSessionId, gen_id: u64) -> Option<DebugPodCleanup> {
        if !matches!(self.pods.get(session_id), Some(dp) if dp.gen_id == gen_id) {
            return None;
        }
        let dp = self.pods.remove(session_id)?;
        *self
            .deletes_in_flight
            .entry(dp.cluster_id.clone())
            .or_insert(0) += 1;
        Some(dp)
    }

    /// Takes every entry for `cluster_id`, marking all of their deletions as in flight.
    fn take_cluster_pods(&mut self, cluster_id: &ClusterId) -> Vec<DebugPodCleanup> {
        let keys: Vec<TerminalSessionId> = self
            .pods
            .iter()
            .filter(|(_, dp)| &dp.cluster_id == cluster_id)
            .map(|(k, _)| k.clone())
            .collect();
        let mut taken = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(dp) = self.pods.remove(&key) {
                taken.push(dp);
            }
        }
        if !taken.is_empty() {
            *self
                .deletes_in_flight
                .entry(cluster_id.clone())
                .or_insert(0) += taken.len();
        }
        taken
    }

    fn finish_delete(&mut self, cluster_id: &ClusterId) {
        if let Some(count) = self.deletes_in_flight.get_mut(cluster_id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.deletes_in_flight.remove(cluster_id);
            }
        }
    }

    fn has_pending(&self, cluster_id: &ClusterId) -> bool {
        self.deletes_in_flight
            .get(cluster_id)
            .is_some_and(|n| *n > 0)
    }
}

impl RealCoreBackend {
    /// Runs a bounded DELETE for an already-taken entry and releases the in-flight mark.
    async fn delete_debug_pod(&self, dp: &DebugPodCleanup) {
        drop(
            tokio::time::timeout(
                Duration::from_secs(10),
                self.pool
                    .delete_node_debug_pod(&dp.cluster_id, &dp.namespace, &dp.pod_name),
            )
            .await,
        );
        if let Ok(mut guard) = self.debug_pods.write() {
            guard.finish_delete(&dp.cluster_id);
        }
        self.debug_pod_notify.notify_waiters();
    }

    /// Removes a session's debug pod regardless of generation (explicit user close).
    async fn teardown_debug_pod_any(&self, session_id: &TerminalSessionId) {
        let taken = self.debug_pods.write().ok().and_then(|mut guard| {
            let dp = guard.pods.remove(session_id)?;
            *guard
                .deletes_in_flight
                .entry(dp.cluster_id.clone())
                .or_insert(0) += 1;
            Some(dp)
        });
        if let Some(dp) = taken {
            self.delete_debug_pod(&dp).await;
        }
    }

    /// Removes a session's debug pod (if ours) and deletes it, marking the DELETE in flight.
    async fn teardown_debug_pod(&self, session_id: &TerminalSessionId, gen_id: u64) {
        let taken = self
            .debug_pods
            .write()
            .ok()
            .and_then(|mut guard| guard.take_pod(session_id, gen_id));
        if let Some(dp) = taken {
            self.delete_debug_pod(&dp).await;
        }
    }

    /// Waits until no debug-pod DELETE for `cluster_id` is in flight, bounded by `timeout`.
    async fn await_debug_pod_deletes(&self, cluster_id: &ClusterId, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        loop {
            let pending = self
                .debug_pods
                .read()
                .ok()
                .is_some_and(|guard| guard.has_pending(cluster_id));
            let remaining = deadline.saturating_duration_since(Instant::now());
            if !pending || remaining.is_zero() {
                return;
            }
            drop(tokio::time::timeout(remaining, self.debug_pod_notify.notified()).await);
        }
    }
}

impl Drop for RealCoreBackend {
    fn drop(&mut self) {
        self.pf_root_cancel.cancel();
        if let Ok(mut guard) = self.kubeconfig_watcher.write()
            && let Some((_, tok)) = guard.take()
        {
            tok.cancel();
        }
        if let Ok(mut guard) = self.watch_cancels.write() {
            for (_, (_, tok)) in std::mem::take(&mut *guard) {
                tok.cancel();
            }
        }
        if let Ok(mut guard) = self.log_cancels.write() {
            for (_, (_, _, tok)) in std::mem::take(&mut *guard) {
                tok.cancel();
            }
        }
        if let Ok(mut guard) = self.pf_cancels.write() {
            for (_, entry) in std::mem::take(&mut *guard) {
                entry.cancel.cancel();
            }
        }
        if let Ok(mut guard) = self.term_cancels.write() {
            for (_, (_, _, tok)) in std::mem::take(&mut *guard) {
                tok.cancel();
            }
        }
        if let Ok(mut guard) = self.break_glass_timers.write() {
            for (_, (_, tok)) in std::mem::take(&mut *guard) {
                tok.cancel();
            }
        }
        self.impersonation.clear_all();
        self.replay_store.clear();
        if let Ok(mut guard) = self.runtime_stream_cancels.write() {
            for (_, (_, tok)) in std::mem::take(&mut *guard) {
                tok.cancel();
            }
        }
        if let Ok(mut guard) = self.hubble_bridges.write() {
            for (_, (_, tok)) in std::mem::take(&mut *guard) {
                tok.cancel();
            }
        }
        let _ = self.mcp_server.stop();
        self.stop_falco_forwarder();
        let _ = self.falco_webhook.stop();
        self.stop_otlp_forwarder();
        self.otlp_receiver.stop_sync();
        let _ = self.web_server.stop();
    }
}

impl RealCoreBackend {
    /// Creates a live backend using OS-standard paths (honoring `CLUSTIVO_HOME`) and OS keychain.
    pub fn new() -> Result<Self, AppError> {
        let paths = StandardPaths::resolve()?;
        Self::new_with_paths_internal(paths, Arc::new(OsKeychainBackend), false)
    }

    /// Creates a live backend pre-configured for User-Space Daemon mode (`F-19`), decoupling
    /// port-forward lifetimes onto daemon shutdown instead of per-client RPC channels.
    pub fn new_for_daemon() -> Result<Self, AppError> {
        Ok(Self::new()?.with_daemon_mode(true))
    }

    /// Enables or disables User-Space Daemon lifetime semantics on this backend.
    #[must_use]
    pub fn with_daemon_mode(self, enabled: bool) -> Self {
        self.daemon_mode.store(enabled, Ordering::SeqCst);
        self
    }

    /// Toggles User-Space Daemon lifetime semantics (detached port-forward ownership).
    pub fn set_daemon_mode(&self, enabled: bool) {
        self.daemon_mode.store(enabled, Ordering::SeqCst);
    }

    /// Returns `true` when running inside a shared User-Space Daemon (`F-19`).
    #[must_use]
    pub fn is_daemon_mode(&self) -> bool {
        self.daemon_mode.load(Ordering::SeqCst)
    }

    /// Installs or clears a background event observer hook (used by `DaemonServer` to bridge
    /// detached port-forward and Break-Glass lifecycle updates into `DaemonEventBus`).
    pub fn set_event_observer(&self, observer: Option<EventObserverCallback>) {
        if let Ok(mut guard) = self.event_observer.write() {
            *guard = observer;
        }
    }

    /// Attaches a weak handle to the outer [`CoreBackend`] (`Arc<RealCoreBackend>` or
    /// `Arc<DaemonCoreBackend>`) used by `CoreCommand::StartWebServer` (`F-23.2`).
    pub fn set_web_server_backend(&self, backend: &Arc<dyn CoreBackend>) {
        if let Ok(mut guard) = self.web_server_backend.write() {
            *guard = Some(Arc::downgrade(backend));
        }
    }

    /// Creates a live backend bound to explicit hermetic `paths` and a custom [`KeychainBackend`].
    pub fn new_with_paths(
        paths: StandardPaths,
        keychain: Arc<dyn KeychainBackend>,
    ) -> Result<Self, AppError> {
        Self::new_with_paths_internal(paths, keychain, true)
    }

    /// Enables or disables `$KUBECONFIG` + `~/.kube/` default discovery on a hermetic backend.
    #[must_use]
    pub fn with_env_kubeconfig_discovery(self, enabled: bool) -> Self {
        self.hermetic_kubeconfig_paths
            .store(!enabled, Ordering::SeqCst);
        self
    }

    fn new_with_paths_internal(
        paths: StandardPaths,
        keychain: Arc<dyn KeychainBackend>,
        hermetic_kubeconfig_paths: bool,
    ) -> Result<Self, AppError> {
        let config = load_config_or_default(&paths)?;
        let store = Arc::new(LocalStore::open(&paths)?);
        let init_now_ms = current_epoch_ms();
        drop(
            store.prune_timeline_events_before(
                init_now_ms.saturating_sub(TIMELINE_EVENT_RETENTION_MS),
            ),
        );
        sweep_stale_update_stage_dirs(&paths);
        let profile = detect_platform_profile();
        let updater = Arc::new(UpdateEngine::new(&profile));
        let pool = Arc::new(ClusterPool::with_rate_limit(
            config.api_qps,
            config.api_burst,
        ));
        for (cid, settings) in &config.cluster_overrides {
            pool.apply_cluster_user_settings(cid, settings);
        }
        let runtime_alerts = Arc::new(RuntimeAlertRing::new());
        let falco_webhook = Arc::new(FalcoWebhookReceiver::new(Arc::clone(&runtime_alerts)));
        let otlp_receiver = Arc::new(OtlpLocalReceiver::new());
        Ok(Self {
            paths,
            profile,
            config: Arc::new(RwLock::new(config)),
            pool,
            store,
            keychain,
            terminals: TerminalManager::new(),
            logs: Arc::new(LogEngine::new()),
            snapshots: Arc::new(RwLock::new(BTreeMap::new())),
            log_streams: Arc::new(RwLock::new(BTreeMap::new())),
            cluster_log_streams: Arc::new(RwLock::new(BTreeMap::new())),
            last_catalog: Arc::new(RwLock::new(Vec::new())),
            connected_clusters: RwLock::new(HashSet::new()),
            kubeconfig_watcher: RwLock::new(None),
            kubeconfig_watcher_events: RwLock::new(None),
            hermetic_kubeconfig_paths: AtomicBool::new(hermetic_kubeconfig_paths),
            explicit_kubeconfig_override: Arc::new(RwLock::new(None)),
            helm_cache: RwLock::new(BTreeMap::new()),
            helm_cli_cache: RwLock::new(BTreeMap::new()),
            cli_version_cache: RwLock::new(BTreeMap::new()),
            security_cache: RwLock::new(BTreeMap::new()),
            metrics_cache: RwLock::new(BTreeMap::new()),
            last_sqlite_maintenance_epoch_ms: AtomicI64::new(init_now_ms),
            ai_approvals: AiApprovalStore::new(),
            ro_proxy_audit: crate::k8s_ro_proxy::SharedRoProxyAuditSink::new(),
            mcp_server: LocalMcpServer::new(),
            break_glass: Arc::new(BreakGlassStore::new()),
            impersonation: Arc::new(ImpersonationStore::new()),
            replay_store: Arc::new(ReplayStore::new()),
            break_glass_gen_seq: AtomicU64::new(0),
            break_glass_timers: Arc::new(RwLock::new(BTreeMap::new())),
            web_server: Arc::new(WebConsoleServer::new()),
            web_server_backend: RwLock::new(None),
            runtime_alerts,
            falco_webhook,
            falco_forwarder: RwLock::new(None),
            otlp_receiver,
            otlp_forwarder: RwLock::new(None),
            runtime_stream_gen_seq: AtomicU64::new(0),
            runtime_stream_cancels: RwLock::new(BTreeMap::new()),
            hubble_gen_seq: AtomicU64::new(0),
            hubble_bridges: RwLock::new(BTreeMap::new()),
            optimization_plans: RwLock::new(BTreeMap::new()),
            watch_gen_seq: AtomicU64::new(0),
            watch_cancels: RwLock::new(BTreeMap::new()),
            log_gen_seq: AtomicU64::new(0),
            log_cancels: RwLock::new(BTreeMap::new()),
            pf_gen_seq: AtomicU64::new(0),
            pf_cancels: Arc::new(RwLock::new(BTreeMap::new())),
            pf_statuses: Arc::new(RwLock::new(BTreeMap::new())),
            pf_root_cancel: CancellationToken::new(),
            daemon_mode: AtomicBool::new(false),
            event_observer: Arc::new(RwLock::new(None)),
            term_gen_seq: AtomicU64::new(0),
            term_cancels: RwLock::new(BTreeMap::new()),
            debug_pods: RwLock::new(DebugPodRegistry::default()),
            debug_pod_notify: Notify::new(),
            updater,
        })
    }

    pub(crate) fn replace_in_memory_config(&self, next_cfg: AppConfig) {
        self.pool
            .set_rate_limit(next_cfg.api_qps, next_cfg.api_burst);
        if let Ok(mut guard) = self.config.write() {
            *guard = next_cfg;
        }
    }

    pub(crate) fn cached_catalog_entries(&self) -> Vec<ClusterCatalogEntry> {
        self.last_catalog
            .read()
            .ok()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Returns the number of currently connected clusters tracked in this backend.
    #[must_use]
    pub fn connected_cluster_count(&self) -> usize {
        self.connected_clusters.read().ok().map_or(0, |g| g.len())
    }

    /// Returns the number of active local Port-Forward tunnels hosted by this backend.
    #[must_use]
    pub fn active_port_forward_count(&self) -> usize {
        self.pf_cancels.read().ok().map_or(0, |g| g.len())
    }

    /// Returns a snapshot of all active Port-Forward status records.
    #[must_use]
    pub fn active_port_forwards(&self) -> Vec<PortForwardStatus> {
        self.pf_statuses
            .read()
            .ok()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Returns the number of connected cluster sessions currently running an SSH bastion tunnel (`T2-37`).
    #[must_use]
    pub fn active_ssh_tunnel_count(&self) -> usize {
        self.pool.active_ssh_tunnel_count()
    }

    /// Returns the number of currently active terminal sessions hosted by this backend.
    #[must_use]
    pub fn active_terminal_count(&self) -> usize {
        self.term_cancels.read().ok().map_or(0, |g| g.len())
    }

    /// Returns `true` when the opt-in localhost read-only MCP server is currently listening.
    #[must_use]
    pub fn is_mcp_running(&self) -> bool {
        self.mcp_server.status().running
    }

    /// Returns `true` when the opt-in local Web Console HTTP/HTTPS server is running (`BUG-09`).
    #[must_use]
    pub fn is_web_server_running(&self) -> bool {
        self.web_server.status().running
    }

    /// Returns `true` when the opt-in loopback Falco webhook receiver is running (`BUG-09`).
    #[must_use]
    pub fn is_falco_webhook_running(&self) -> bool {
        self.falco_webhook.status().running
    }

    /// Returns catalog display / context / cluster name aliases for `cluster_id` so Production
    /// typed confirmation accepts the same cluster display name shown in the UI (`BUG-12`).
    pub(crate) fn accepted_cluster_aliases(&self, cluster_id: &ClusterId) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(entry) = self
            .cached_catalog_entries()
            .into_iter()
            .find(|e| &e.cluster_id == cluster_id)
        {
            for cand in [entry.display_name, entry.context_name, entry.cluster_name] {
                let trimmed = cand.trim();
                if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
                    out.push(trimmed.to_owned());
                }
            }
        }
        out
    }

    /// Returns `(connected_clusters, active_port_forwards, active_ssh_tunnels, mcp_running)`
    /// for lightweight O(1) `DaemonStatusInfo` telemetry snapshots (`F-19`).
    #[must_use]
    pub fn daemon_runtime_metrics(&self) -> (usize, usize, usize, bool) {
        (
            self.connected_cluster_count(),
            self.active_port_forward_count(),
            self.active_ssh_tunnel_count(),
            self.is_mcp_running(),
        )
    }

    fn standalone_daemon_status(&self) -> DaemonStatusInfo {
        let (connected_clusters, active_port_forwards, active_ssh_tunnels, mcp_running) =
            self.daemon_runtime_metrics();
        let cfg = self.config();
        DaemonStatusInfo {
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
            active_ssh_tunnels,
            mcp_running,
            keep_alive_on_gui_close: cfg.daemon_keep_alive_on_close,
            active_commands: 0,
            active_terminals: self.active_terminal_count(),
        }
    }

    pub(crate) fn snapshot_shard(
        &self,
        cluster_id: &ClusterId,
    ) -> Arc<RwLock<ShardedClusterSnapshot>> {
        if let Ok(guard) = self.snapshots.read()
            && let Some(shard) = guard.get(cluster_id)
        {
            return Arc::clone(shard);
        }
        let default_snap = ClusterSnapshot {
            cluster_id: cluster_id.clone(),
            cluster_name: cluster_id.0.clone(),
            connection_state: self.pool.connection_state(cluster_id),
            read_only: self.is_effective_read_only_now(cluster_id, &self.config()),
            captured_at_epoch_ms: current_epoch_ms(),
            ..ClusterSnapshot::default()
        };
        if let Ok(mut guard) = self.snapshots.write() {
            let entry = guard.entry(cluster_id.clone()).or_insert_with(|| {
                Arc::new(RwLock::new(ShardedClusterSnapshot::new(default_snap)))
            });
            return Arc::clone(entry);
        }
        Arc::new(RwLock::new(ShardedClusterSnapshot::default()))
    }

    pub(crate) fn snapshot_map_clone(&self) -> BTreeMap<ClusterId, ClusterSnapshot> {
        let shards: Vec<(ClusterId, Arc<RwLock<ShardedClusterSnapshot>>)> = self
            .snapshots
            .read()
            .ok()
            .map(|g| g.iter().map(|(k, v)| (k.clone(), Arc::clone(v))).collect())
            .unwrap_or_default();
        let mut out = BTreeMap::new();
        for (cid, shard) in shards {
            if let Ok(s) = shard.read() {
                out.insert(cid, s.snapshot.clone());
            }
        }
        out
    }

    pub(crate) fn snapshots_arc(&self) -> SnapshotShardMap {
        Arc::clone(&self.snapshots)
    }

    pub(crate) fn logs_arc(&self) -> Arc<LogEngine> {
        Arc::clone(&self.logs)
    }

    pub(crate) fn log_streams_arc(&self) -> LogStreamIndex {
        Arc::clone(&self.log_streams)
    }

    pub(crate) fn ai_approvals(&self) -> &AiApprovalStore {
        &self.ai_approvals
    }

    pub(crate) fn ro_proxy_audit_sink(&self) -> Arc<crate::k8s_ro_proxy::SharedRoProxyAuditSink> {
        Arc::clone(&self.ro_proxy_audit)
    }

    pub(crate) fn mcp_server(&self) -> &LocalMcpServer {
        &self.mcp_server
    }

    /// Exposes the shared [`BreakGlassStore`] (`F-20.8`).
    #[must_use]
    pub fn break_glass(&self) -> &Arc<BreakGlassStore> {
        &self.break_glass
    }

    /// Exposes the ephemeral RAM-only [`ImpersonationStore`] (`P0-1`).
    #[must_use]
    pub fn impersonation(&self) -> &Arc<ImpersonationStore> {
        &self.impersonation
    }

    /// Exposes the ephemeral RAM-only [`ReplayStore`] for mounted Offline Case Replays (`P2-3`).
    #[must_use]
    pub fn replay_store(&self) -> &Arc<ReplayStore> {
        &self.replay_store
    }

    pub(crate) fn remove_snapshot_shard(&self, cluster_id: &ClusterId) {
        if let Ok(mut guard) = self.snapshots.write() {
            guard.remove(cluster_id);
        }
    }

    /// Returns currently active (non-expired) Break-Glass unlock states (`F-20.8`).
    #[must_use]
    pub fn active_break_glass_states(&self) -> Vec<BreakGlassUnlockState> {
        self.break_glass.active_states(current_epoch_ms())
    }

    pub(crate) fn break_glass_timers(
        &self,
    ) -> &Arc<RwLock<BTreeMap<ClusterId, (u64, CancellationToken)>>> {
        &self.break_glass_timers
    }

    pub(crate) fn next_break_glass_gen(&self) -> u64 {
        self.break_glass_gen_seq.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub(crate) fn config_arc(&self) -> Arc<RwLock<AppConfig>> {
        Arc::clone(&self.config)
    }

    pub(crate) fn event_observer_arc(&self) -> Arc<RwLock<Option<EventObserverCallback>>> {
        Arc::clone(&self.event_observer)
    }

    pub(crate) fn notify_event_observer(&self, ev: &CoreEvent) {
        if let Ok(guard) = self.event_observer.read()
            && let Some(obs) = guard.as_ref()
        {
            obs(ev);
        }
    }

    /// Evaluates whether `cluster_id` is effectively read-only under `cfg`, active Break-Glass
    /// unlocks, and ephemeral RBAC impersonation (NEVER bypassing `cfg.global_read_only` or
    /// forced read-only impersonation).
    pub(crate) fn is_effective_read_only_now(
        &self,
        cluster_id: &ClusterId,
        cfg: &AppConfig,
    ) -> bool {
        SafetyGuard::is_effective_read_only_full(
            cluster_id,
            cfg,
            &self.break_glass,
            &self.impersonation,
            current_epoch_ms(),
        )
    }

    /// Atomically prunes any expired Break-Glass unlocks, records `"break_glass_relock"` audit
    /// entries in SQLite, updates snapshot `read_only`, and emits `CoreEvent::BreakGlassStateUpdated`.
    pub(crate) async fn prune_and_audit_expired_break_glass(
        &self,
        events: Option<&mpsc::Sender<CoreEvent>>,
    ) {
        let now_ms = current_epoch_ms();
        let expired = self.break_glass.prune_expired(now_ms);
        if expired.is_empty() {
            return;
        }
        let cfg = self.config();
        let store = Arc::clone(&self.store);
        let expired_audit = expired.clone();
        drop(
            tokio::task::spawn_blocking(move || {
                for state in &expired_audit {
                    let detail = format!(
                        "Break-Glass unlock expired automatically (duration={}, unlocked_at={}, expired_at={})",
                        state.duration.label(),
                        state.unlocked_at_epoch_ms,
                        state.expires_at_epoch_ms
                    );
                    drop(SafetyGuard::record_break_glass_audit(
                        &store,
                        &state.cluster_id,
                        "break_glass_relock",
                        &detail,
                        now_ms,
                    ));
                }
            })
            .await,
        );
        for state in &expired {
            let shard = self.snapshot_shard(&state.cluster_id);
            if let Ok(mut entry) = shard.write() {
                entry.snapshot.read_only = self.is_effective_read_only_now(&state.cluster_id, &cfg);
            }
        }
        let active = self.break_glass.active_states(now_ms);
        let ev = CoreEvent::BreakGlassStateUpdated(active);
        if let Some(tx) = events {
            drop(tx.send(ev).await);
        } else {
            self.notify_event_observer(&ev);
        }
    }

    /// Exposes the opt-in self-hosted multi-tenant [`WebConsoleServer`] (`F-23.2`).
    #[must_use]
    pub fn web_server(&self) -> &Arc<WebConsoleServer> {
        &self.web_server
    }

    pub(crate) fn resolve_web_server_backend(&self) -> Arc<dyn CoreBackend> {
        if let Ok(guard) = self.web_server_backend.read()
            && let Some(weak) = guard.as_ref()
            && let Some(strong) = weak.upgrade()
        {
            return strong;
        }
        Arc::new(SharedRealWebBackend {
            paths: self.paths.clone(),
            profile: self.profile.clone(),
            config: Arc::clone(&self.config),
            pool: Arc::clone(&self.pool),
            store: Arc::clone(&self.store),
            snapshots: Arc::clone(&self.snapshots),
            logs: Arc::clone(&self.logs),
            log_streams: Arc::clone(&self.log_streams),
            cluster_log_streams: Arc::clone(&self.cluster_log_streams),
            last_catalog: Arc::clone(&self.last_catalog),
            break_glass: Arc::clone(&self.break_glass),
            impersonation: Arc::clone(&self.impersonation),
            hermetic_kubeconfig_paths: self.hermetic_kubeconfig_paths.load(Ordering::SeqCst),
            explicit_kubeconfig_override: Arc::clone(&self.explicit_kubeconfig_override),
        })
    }

    /// Exposes the shared [`RuntimeAlertRing`] (`F-23.8`, also feeds `F-20.4` Attack Paths).
    #[must_use]
    pub fn runtime_alerts(&self) -> &Arc<RuntimeAlertRing> {
        &self.runtime_alerts
    }

    /// Exposes the opt-in loopback [`FalcoWebhookReceiver`] (`F-23.8`).
    #[must_use]
    pub fn falco_webhook(&self) -> &Arc<FalcoWebhookReceiver> {
        &self.falco_webhook
    }

    /// Returns the opt-in local OTLP receiver (strictly OFF by default; zero sockets at startup).
    #[must_use]
    pub fn otlp_receiver(&self) -> &Arc<OtlpLocalReceiver> {
        &self.otlp_receiver
    }

    pub(crate) fn set_otlp_forwarder(
        &self,
        cancel: CancellationToken,
        handle: tokio::task::JoinHandle<()>,
    ) {
        if let Ok(mut guard) = self.otlp_forwarder.write()
            && let Some((prev_tok, prev_handle)) = guard.replace((cancel, handle))
        {
            prev_tok.cancel();
            prev_handle.abort();
        }
    }

    pub(crate) fn stop_otlp_forwarder(&self) {
        if let Ok(mut guard) = self.otlp_forwarder.write()
            && let Some((tok, handle)) = guard.take()
        {
            tok.cancel();
            handle.abort();
        }
    }

    pub(crate) fn set_falco_forwarder(
        &self,
        cancel: CancellationToken,
        handle: tokio::task::JoinHandle<()>,
    ) {
        if let Ok(mut guard) = self.falco_forwarder.write()
            && let Some((prev_tok, prev_handle)) = guard.replace((cancel, handle))
        {
            prev_tok.cancel();
            prev_handle.abort();
        }
    }

    pub(crate) fn stop_falco_forwarder(&self) {
        if let Ok(mut guard) = self.falco_forwarder.write()
            && let Some((tok, handle)) = guard.take()
        {
            tok.cancel();
            handle.abort();
        }
    }

    pub(crate) fn runtime_stream_cancels(
        &self,
    ) -> &RwLock<BTreeMap<ClusterId, (u64, CancellationToken)>> {
        &self.runtime_stream_cancels
    }

    pub(crate) fn next_runtime_stream_gen(&self) -> u64 {
        self.runtime_stream_gen_seq.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub(crate) fn hubble_bridges(&self) -> &RwLock<BTreeMap<ClusterId, (u64, CancellationToken)>> {
        &self.hubble_bridges
    }

    pub(crate) fn next_hubble_gen(&self) -> u64 {
        self.hubble_gen_seq.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub(crate) fn store_optimization_plan(&self, cluster_id: ClusterId, plan: OptimizationPlan) {
        if let Ok(mut guard) = self.optimization_plans.write() {
            guard.insert(cluster_id, plan);
        }
    }

    pub(crate) fn cached_optimization_plan(
        &self,
        cluster_id: &ClusterId,
    ) -> Option<OptimizationPlan> {
        self.optimization_plans
            .read()
            .ok()
            .and_then(|g| g.get(cluster_id).cloned())
    }

    pub(crate) fn build_kubeconfig_catalog(&self, cfg: &AppConfig) -> KubeconfigCatalog {
        if let Ok(guard) = self.explicit_kubeconfig_override.read()
            && let Some(ref paths) = *guard
            && !paths.is_empty()
        {
            return KubeconfigCatalog::from_paths(paths.clone());
        }
        if self.hermetic_kubeconfig_paths.load(Ordering::SeqCst) && !cfg.kubeconfig_paths.is_empty()
        {
            let paths: Vec<PathBuf> = cfg.kubeconfig_paths.iter().map(PathBuf::from).collect();
            return KubeconfigCatalog::from_paths(paths);
        }
        catalog_for_config(cfg)
    }

    /// Returns the active MCP server bearer token when the local MCP server is running (`SEC-13`).
    #[must_use]
    pub fn mcp_auth_token(&self) -> Option<String> {
        self.mcp_server.active_auth_token()
    }

    /// Exposes the composed [`UpdateEngine`] (for diagnostics and deterministic tests).
    #[must_use]
    pub fn updater(&self) -> &Arc<UpdateEngine> {
        &self.updater
    }

    pub(crate) fn merge_and_store_metrics(
        &self,
        cluster_id: &ClusterId,
        incoming: Vec<MetricsSeries>,
    ) -> Vec<MetricsSeries> {
        self.merge_and_store_metrics_with_scope(cluster_id, incoming, false)
    }

    pub(crate) fn merge_and_store_metrics_with_scope(
        &self,
        cluster_id: &ClusterId,
        incoming: Vec<MetricsSeries>,
        is_cluster_wide_poll: bool,
    ) -> Vec<MetricsSeries> {
        if let Ok(mut guard) = self.metrics_cache.write() {
            let entry = guard.entry(cluster_id.clone()).or_default();
            merge_metrics_series_with_scope_in_place(entry, incoming, is_cluster_wide_poll);
            entry.clone()
        } else {
            incoming
        }
    }

    /// Exports a live cluster resource in [`ExportFormat::RawYaml`], [`ExportFormat::CleanYaml`],
    /// [`ExportFormat::NeatYaml`] (GitOps-ready via `strip_neat_gitops_yaml`), or
    /// [`ExportFormat::Json`], always redacting Kubernetes `Secret` payloads (`F-06.10`).
    pub async fn export_resource(
        &self,
        key: &ObjectKey,
        format: ExportFormat,
    ) -> Result<String, AppError> {
        let (yaml, raw_json) = self
            .pool
            .fetch_resource_yaml(key, format.strips_managed_fields())
            .await?;
        format_resource_export(&yaml, Some(&raw_json), format)
    }

    pub(crate) fn record_security_report(
        &self,
        cluster_id: &ClusterId,
        report: SecurityReportSummary,
    ) {
        if let Ok(mut guard) = self.security_cache.write() {
            let list = guard.entry(cluster_id.clone()).or_default();
            if let Some(pos) = list.iter().position(|r| r.id == report.id) {
                list[pos] = report;
            } else {
                list.push(report);
            }
            if list.len() > MAX_SECURITY_REPORTS_PER_CLUSTER {
                let excess = list.len() - MAX_SECURITY_REPORTS_PER_CLUSTER;
                list.drain(0..excess);
            }
        }
    }

    pub(crate) fn cached_security_reports(
        &self,
        cluster_id: &ClusterId,
    ) -> Vec<SecurityReportSummary> {
        self.security_cache
            .read()
            .ok()
            .and_then(|g| g.get(cluster_id).cloned())
            .unwrap_or_default()
    }

    /// Starts (or refreshes) the live filesystem [`KubeconfigWatcher`] so edits to kubeconfig
    /// files automatically reload the catalog via `spawn_blocking`, register new contexts into
    /// `ClusterPool`, compute read-only flags from live `AppConfig`, and emit
    /// `CoreEvent::CatalogUpdated` (`CONC-18`).
    pub fn start_kubeconfig_watcher(&self, events: mpsc::Sender<CoreEvent>) {
        if let Ok(mut ev_guard) = self.kubeconfig_watcher_events.write() {
            *ev_guard = Some(events.clone());
        }
        let cancel = CancellationToken::new();
        let cfg = self.config();
        let catalog = self.build_kubeconfig_catalog(&cfg);
        let (path_tx, path_rx) = mpsc::channel::<std::path::PathBuf>(16);
        let Ok(watcher) = catalog.start_watcher(path_tx) else {
            return;
        };
        if let Ok(mut guard) = self.kubeconfig_watcher.write()
            && let Some((_, prev_tok)) = guard.replace((Some(watcher), cancel.clone()))
        {
            prev_tok.cancel();
        }
        let config_arc = Arc::clone(&self.config);
        let pool_arc = Arc::clone(&self.pool);
        let last_catalog_arc = Arc::clone(&self.last_catalog);
        let break_glass_arc = Arc::clone(&self.break_glass);
        let impersonation_arc = Arc::clone(&self.impersonation);
        let replay_store_arc = Arc::clone(&self.replay_store);
        let hermetic = self.hermetic_kubeconfig_paths.load(Ordering::SeqCst);
        let explicit_override = Arc::clone(&self.explicit_kubeconfig_override);
        tokio::spawn(async move {
            Self::run_kubeconfig_watcher_loop(
                path_rx,
                config_arc,
                pool_arc,
                last_catalog_arc,
                break_glass_arc,
                impersonation_arc,
                replay_store_arc,
                hermetic,
                explicit_override,
                events,
                cancel,
            )
            .await;
        });
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_kubeconfig_watcher_loop(
        mut path_rx: mpsc::Receiver<std::path::PathBuf>,
        config_arc: Arc<RwLock<AppConfig>>,
        pool_arc: Arc<ClusterPool>,
        last_catalog_arc: Arc<RwLock<Vec<ClusterCatalogEntry>>>,
        break_glass_arc: Arc<BreakGlassStore>,
        impersonation_arc: Arc<ImpersonationStore>,
        replay_store_arc: Arc<ReplayStore>,
        hermetic_kubeconfig_paths: bool,
        explicit_override: Arc<RwLock<Option<Vec<PathBuf>>>>,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) {
        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                changed = path_rx.recv() => {
                    if changed.is_none() {
                        break;
                    }
                    // Debounce rapid editor write/rename bursts while honoring cancellation (`CONC-18`).
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => break,
                        () = tokio::time::sleep(Duration::from_millis(120)) => {}
                    }
                    while path_rx.try_recv().is_ok() {}

                    let live_cfg = config_arc
                        .read()
                        .map(|g| g.clone())
                        .unwrap_or_default();
                    let catalog = if let Ok(g) = explicit_override.read()
                        && let Some(ref paths) = *g
                        && !paths.is_empty()
                    {
                        KubeconfigCatalog::from_paths(paths.clone())
                    } else if hermetic_kubeconfig_paths && !live_cfg.kubeconfig_paths.is_empty() {
                        let paths: Vec<PathBuf> =
                            live_cfg.kubeconfig_paths.iter().map(PathBuf::from).collect();
                        KubeconfigCatalog::from_paths(paths)
                    } else {
                        catalog_for_config(&live_cfg)
                    };
                    let loaded = tokio::select! {
                        biased;
                        () = cancel.cancelled() => break,
                        res = tokio::task::spawn_blocking(move || catalog.load_resolved_contexts()) => res,
                    };
                    let Ok(Ok(contexts)) = loaded else {
                        continue;
                    };
                    pool_arc.register_contexts(contexts.clone());
                    // Re-read live config after blocking reload in case SaveConfig ran concurrently.
                    let mut cfg = config_arc
                        .read()
                        .map(|g| g.clone())
                        .unwrap_or_default();
                    let raw_entries: Vec<ClusterCatalogEntry> =
                        contexts.iter().map(|c| c.entry.clone()).collect();
                    if SafetyGuard::apply_auto_prod_defaults(&mut cfg, &raw_entries)
                        && let Ok(mut g) = config_arc.write()
                    {
                        *g = cfg.clone();
                    }
                    let now_ms = current_epoch_ms();
                    let entries: Vec<ClusterCatalogEntry> = contexts
                        .into_iter()
                        .map(|ctx| {
                            let mut e = ctx.entry;
                            if let Some(ov) = cfg.cluster_overrides.get(&e.cluster_id)
                                && let Some(ref name) = ov.display_name
                            {
                                e.display_name = name.clone();
                            }
                            e.read_only = SafetyGuard::is_effective_read_only_full(
                                &e.cluster_id,
                                &cfg,
                                &break_glass_arc,
                                &impersonation_arc,
                                now_ms,
                            );
                            e.connection_state = pool_arc.connection_state(&e.cluster_id);
                            e
                        })
                        .collect();
                    if let Ok(mut guard) = last_catalog_arc.write() {
                        *guard = entries.clone();
                    }
                    let mut emitted = entries;
                    emitted.retain(|e| !SafetyGuard::is_replay_cluster_id(&e.cluster_id));
                    emitted.extend(crate::case_replay::replay_catalog_entries(&replay_store_arc));
                    let sent = tokio::select! {
                        biased;
                        () = cancel.cancelled() => false,
                        res = events.send(CoreEvent::CatalogUpdated(emitted)) => res.is_ok(),
                    };
                    if !sent {
                        break;
                    }
                }
            }
        }
    }

    #[must_use]
    pub fn store(&self) -> &Arc<LocalStore> {
        &self.store
    }

    /// Applies transient CLI session overrides in memory (never persisted to disk or kubeconfig).
    ///
    /// Explicit `--kubeconfig` CLI paths use `KubeconfigCatalog::from_paths` strictly (`T3-08`).
    pub fn apply_session_overrides(
        &self,
        kubeconfig_path: Option<&std::path::Path>,
        global_read_only: bool,
    ) {
        if let Some(path) = kubeconfig_path
            && let Ok(mut ov) = self.explicit_kubeconfig_override.write()
        {
            *ov = Some(vec![path.to_path_buf()]);
        }
        if let Ok(mut cfg) = self.config.write() {
            if let Some(path) = kubeconfig_path {
                cfg.kubeconfig_paths = vec![path.to_string_lossy().into_owned()];
            }
            if global_read_only {
                cfg.global_read_only = true;
            }
        }
    }

    #[must_use]
    pub fn keychain(&self) -> &Arc<dyn KeychainBackend> {
        &self.keychain
    }

    #[must_use]
    pub fn catalog(&self) -> KubeconfigCatalog {
        self.build_kubeconfig_catalog(&self.config())
    }

    #[must_use]
    pub fn pool(&self) -> &ClusterPool {
        &self.pool
    }

    #[must_use]
    pub fn terminals(&self) -> &TerminalManager {
        &self.terminals
    }

    #[must_use]
    pub fn logs(&self) -> &LogEngine {
        &self.logs
    }

    /// Returns a cloned snapshot for `cluster_id` if present in the live cache.
    #[must_use]
    pub fn cached_snapshot(&self, cluster_id: &ClusterId) -> Option<ClusterSnapshot> {
        let shard = self
            .snapshots
            .read()
            .ok()
            .and_then(|g| g.get(cluster_id).cloned())?;
        shard.read().ok().map(|s| s.snapshot.clone())
    }

    /// Lists recorded redacted write-audit entries from SQLite.
    pub fn list_audit_entries(
        &self,
        cluster_id: Option<&ClusterId>,
        limit: usize,
    ) -> Result<Vec<AuditLogEntry>, AppError> {
        self.store.list_audit_entries(cluster_id, limit)
    }

    /// Persists a redacted mutation audit record into the local SQLite store, tagging any active
    /// ephemeral RBAC `impersonated_as` identity (`P0-1`).
    pub fn audit_mutation(
        &self,
        cmd: &CoreCommand,
        summary: &str,
    ) -> Result<Option<i64>, AppError> {
        let impersonated_as = cmd
            .target_cluster_id()
            .and_then(|cid| self.impersonation.impersonated_as_label(cid));
        SafetyGuard::record_mutation_audit_with_impersonation(
            &self.store,
            cmd,
            summary,
            current_epoch_ms(),
            impersonated_as.as_deref(),
        )
    }

    /// Runs [`Self::audit_mutation`] on `tokio::task::spawn_blocking` so SQLite `busy_timeout`
    /// cannot stall Tokio worker threads.
    pub(crate) async fn audit_mutation_async(
        &self,
        cmd: &CoreCommand,
        summary: &str,
    ) -> Result<Option<i64>, AppError> {
        let store = Arc::clone(&self.store);
        let cmd_owned = cmd.clone();
        let summary_owned = summary.to_owned();
        let now_ms = current_epoch_ms();
        let impersonated_as = cmd
            .target_cluster_id()
            .and_then(|cid| self.impersonation.impersonated_as_label(cid));
        tokio::task::spawn_blocking(move || {
            SafetyGuard::record_mutation_audit_with_impersonation(
                &store,
                &cmd_owned,
                &summary_owned,
                now_ms,
                impersonated_as.as_deref(),
            )
        })
        .await
        .map_err(|e| AppError::internal(format!("audit_mutation task failed: {e}")))?
    }

    /// Runs [`SafetyGuard::record_mutation_audit_with_diff_and_impersonation`] on
    /// `tokio::task::spawn_blocking` so SQLite writes never block Tokio worker threads.
    pub(crate) async fn audit_mutation_with_diff_async(
        &self,
        cmd: &CoreCommand,
        summary: &str,
        before_yaml: Option<&str>,
        after_yaml: Option<&str>,
    ) -> Result<Option<i64>, AppError> {
        let store = Arc::clone(&self.store);
        let cmd_owned = cmd.clone();
        let summary_owned = summary.to_owned();
        let before_owned = before_yaml.map(str::to_owned);
        let after_owned = after_yaml.map(str::to_owned);
        let now_ms = current_epoch_ms();
        let impersonated_as = cmd
            .target_cluster_id()
            .and_then(|cid| self.impersonation.impersonated_as_label(cid));
        tokio::task::spawn_blocking(move || {
            SafetyGuard::record_mutation_audit_with_diff_and_impersonation(
                &store,
                &cmd_owned,
                &summary_owned,
                before_owned.as_deref(),
                after_owned.as_deref(),
                now_ms,
                impersonated_as.as_deref(),
            )
        })
        .await
        .map_err(|e| AppError::internal(format!("audit_mutation_with_diff task failed: {e}")))?
    }

    /// Runs [`SafetyGuard::record_action_audit_with_impersonation`] on
    /// `tokio::task::spawn_blocking` so SQLite writes never block Tokio worker threads.
    pub(crate) async fn audit_action_async(
        &self,
        cluster_id: &ClusterId,
        action: MutationAction,
        object_ref: &str,
        summary: &str,
        impersonated_as: Option<String>,
    ) -> Result<Option<i64>, AppError> {
        let store = Arc::clone(&self.store);
        let cid_owned = cluster_id.clone();
        let obj_owned = object_ref.to_owned();
        let summary_owned = summary.to_owned();
        let now_ms = current_epoch_ms();
        tokio::task::spawn_blocking(move || {
            SafetyGuard::record_action_audit_with_impersonation(
                &store,
                &cid_owned,
                action,
                &obj_owned,
                &summary_owned,
                now_ms,
                impersonated_as.as_deref(),
            )
            .map(Some)
        })
        .await
        .map_err(|e| AppError::internal(format!("audit_action task failed: {e}")))?
    }

    /// Returns a cached [`HelmCli`] instance keyed by optional binary override path.
    pub(crate) fn cached_helm_cli(&self, binary_override: Option<PathBuf>) -> HelmCli {
        if let Ok(guard) = self.helm_cli_cache.read()
            && let Some(cli) = guard.get(&binary_override)
        {
            return cli.clone();
        }
        let cli = match binary_override.as_ref() {
            Some(path) => HelmCli::with_binary(path.clone()),
            None => HelmCli::new(),
        };
        if let Ok(mut guard) = self.helm_cli_cache.write() {
            guard.insert(binary_override, cli.clone());
        }
        cli
    }

    pub(crate) fn cached_cli_version(
        &self,
        path: &std::path::Path,
        mtime: Option<SystemTime>,
        len: u64,
    ) -> Option<String> {
        self.cli_version_cache
            .read()
            .ok()
            .and_then(|g| g.get(&(path.to_path_buf(), mtime, len)).cloned())
    }

    pub(crate) fn store_cli_version(
        &self,
        path: PathBuf,
        mtime: Option<SystemTime>,
        len: u64,
        raw_version: String,
    ) {
        if let Ok(mut guard) = self.cli_version_cache.write() {
            // Drop stale metadata entries for the same binary path before inserting.
            guard.retain(|(p, _, _), _| p != &path);
            if guard.len() >= 64
                && let Some(oldest) = guard.keys().next().cloned()
            {
                guard.remove(&oldest);
            }
            guard.insert((path, mtime, len), raw_version);
        }
    }

    fn maybe_run_sqlite_maintenance(&self) {
        let now_ms = current_epoch_ms();
        let last_ms = self
            .last_sqlite_maintenance_epoch_ms
            .load(Ordering::Relaxed);
        if now_ms.saturating_sub(last_ms) < SQLITE_MAINTENANCE_INTERVAL_MS {
            return;
        }
        if self
            .last_sqlite_maintenance_epoch_ms
            .compare_exchange(last_ms, now_ms, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let store = Arc::clone(&self.store);
        let cutoff = now_ms.saturating_sub(TIMELINE_EVENT_RETENTION_MS);
        tokio::task::spawn_blocking(move || {
            drop(store.prune_timeline_events_before(cutoff));
        });
    }

    fn register_cluster_log_stream(&self, cluster_id: &ClusterId, stream_id: &LogStreamId) {
        if let Ok(mut map) = self.cluster_log_streams.write() {
            map.entry(cluster_id.clone())
                .or_default()
                .insert(stream_id.clone());
        }
    }

    fn unregister_log_stream(&self, stream_id: &LogStreamId) {
        self.logs.remove_stream(stream_id);
        if let Ok(mut map) = self.log_streams.write() {
            map.retain(|_, sid| sid != stream_id);
        }
        if let Ok(mut map) = self.cluster_log_streams.write() {
            for set in map.values_mut() {
                set.remove(stream_id);
            }
            map.retain(|_, set| !set.is_empty());
        }
    }

    /// Cordons a Node (enforcing [`SafetyGuard`] and writing a SQLite audit record).
    pub async fn cordon_node(
        &self,
        cluster_id: &ClusterId,
        node_name: &str,
    ) -> Result<(), AppError> {
        let cfg = self.config();
        SafetyGuard::check_mutation_action_full(
            MutationAction::CordonNode,
            cluster_id,
            Some(node_name),
            None,
            &cfg,
            &self.break_glass,
            &self.impersonation,
            current_epoch_ms(),
        )?;
        let imp = self.impersonation.impersonated_as_label(cluster_id);
        self.pool.cordon_node(cluster_id, node_name).await?;
        drop(
            self.audit_action_async(
                cluster_id,
                MutationAction::CordonNode,
                &format!("Node/{node_name}"),
                "Marked node unschedulable",
                imp,
            )
            .await,
        );
        Ok(())
    }

    /// Uncordons a Node (enforcing [`SafetyGuard`] and writing a SQLite audit record).
    pub async fn uncordon_node(
        &self,
        cluster_id: &ClusterId,
        node_name: &str,
    ) -> Result<(), AppError> {
        let cfg = self.config();
        SafetyGuard::check_mutation_action_full(
            MutationAction::CordonNode,
            cluster_id,
            Some(node_name),
            None,
            &cfg,
            &self.break_glass,
            &self.impersonation,
            current_epoch_ms(),
        )?;
        let imp = self.impersonation.impersonated_as_label(cluster_id);
        self.pool.uncordon_node(cluster_id, node_name).await?;
        drop(
            self.audit_action_async(
                cluster_id,
                MutationAction::CordonNode,
                &format!("Node/{node_name}"),
                "Marked node schedulable",
                imp,
            )
            .await,
        );
        Ok(())
    }

    /// Drains a Node with PDB awareness (enforcing [`SafetyGuard`] + Prod confirmation).
    pub async fn drain_node(
        &self,
        cluster_id: &ClusterId,
        node_name: &str,
        options: &DrainOptions,
        confirmation_name: Option<&str>,
    ) -> Result<DrainReport, AppError> {
        let cfg = self.config();
        SafetyGuard::check_mutation_action_full(
            MutationAction::DrainNode,
            cluster_id,
            Some(node_name),
            confirmation_name,
            &cfg,
            &self.break_glass,
            &self.impersonation,
            current_epoch_ms(),
        )?;
        let imp = self.impersonation.impersonated_as_label(cluster_id);
        let report = self.pool.drain_node(cluster_id, node_name, options).await?;
        drop(
            self.audit_action_async(
                cluster_id,
                MutationAction::DrainNode,
                &format!("Node/{node_name}"),
                &format!(
                    "evicted={}, skipped={}, pdb_blocked={}",
                    report.evicted_pods.len(),
                    report.skipped_pods.len(),
                    report.pdb_blocked_pods.len()
                ),
                imp,
            )
            .await,
        );
        Ok(report)
    }

    /// Edits Secret `.data` keys in place (enforcing [`SafetyGuard`] and redacting audit diffs).
    pub async fn patch_secret_data(
        &self,
        key: &ObjectKey,
        updates: &BTreeMap<String, String>,
        remove_keys: &[String],
    ) -> Result<BTreeMap<String, String>, AppError> {
        let cfg = self.config();
        SafetyGuard::check_mutation_action_full(
            MutationAction::SecretEdit,
            &key.cluster_id,
            Some(&key.name),
            None,
            &cfg,
            &self.break_glass,
            &self.impersonation,
            current_epoch_ms(),
        )?;
        let imp = self.impersonation.impersonated_as_label(&key.cluster_id);
        let result = self
            .pool
            .patch_secret_data(key, updates, remove_keys)
            .await?;
        let key_names: Vec<&str> = updates.keys().map(String::as_str).collect();
        drop(
            self.audit_action_async(
                &key.cluster_id,
                MutationAction::SecretEdit,
                &format!("Secret/{}", key.display_qualified()),
                &format!(
                    "updated keys={key_names:?}, removed_count={}",
                    remove_keys.len()
                ),
                imp,
            )
            .await,
        );
        Ok(result)
    }

    /// Runs a `helm install` / `upgrade` via [`HelmCli`] (guarded by [`SafetyGuard`]).
    pub async fn helm_upgrade(
        &self,
        cluster_id: &ClusterId,
        scope: &HelmCliScope,
        release_name: &str,
        chart: &str,
        options: &HelmChartOptions,
    ) -> Result<HelmCommandOutput, AppError> {
        let cfg = self.config();
        if !options.dry_run {
            SafetyGuard::check_mutation_action_full(
                MutationAction::HelmUpgrade,
                cluster_id,
                Some(release_name),
                None,
                &cfg,
                &self.break_glass,
                &self.impersonation,
                current_epoch_ms(),
            )?;
        }
        let imp = self.impersonation.impersonated_as_label(cluster_id);
        let cli = self.cached_helm_cli(None);
        let output = cli.upgrade(scope, release_name, chart, options).await?;
        if !options.dry_run {
            drop(
                self.audit_action_async(
                    cluster_id,
                    MutationAction::HelmUpgrade,
                    &format!("HelmRelease/{release_name}"),
                    &format!("upgraded chart={chart}"),
                    imp,
                )
                .await,
            );
        }
        Ok(output)
    }

    /// Runs a `helm rollback` via [`HelmCli`] (guarded by [`SafetyGuard`]).
    pub async fn helm_rollback(
        &self,
        cluster_id: &ClusterId,
        scope: &HelmCliScope,
        release_name: &str,
        revision: u32,
    ) -> Result<HelmCommandOutput, AppError> {
        let cfg = self.config();
        SafetyGuard::check_mutation_action_full(
            MutationAction::HelmRollback,
            cluster_id,
            Some(release_name),
            None,
            &cfg,
            &self.break_glass,
            &self.impersonation,
            current_epoch_ms(),
        )?;
        let imp = self.impersonation.impersonated_as_label(cluster_id);
        let cli = self.cached_helm_cli(None);
        let output = cli
            .rollback(scope, release_name, revision, false, false)
            .await?;
        drop(
            self.audit_action_async(
                cluster_id,
                MutationAction::HelmRollback,
                &format!("HelmRelease/{release_name}"),
                &format!("rolled back to rev {revision}"),
                imp,
            )
            .await,
        );
        Ok(output)
    }

    /// Runs a `helm uninstall` via [`HelmCli`] (guarded by [`SafetyGuard`] + Prod confirm).
    pub async fn helm_uninstall(
        &self,
        cluster_id: &ClusterId,
        scope: &HelmCliScope,
        release_name: &str,
        keep_history: bool,
        confirmation_name: Option<&str>,
    ) -> Result<HelmCommandOutput, AppError> {
        let cfg = self.config();
        SafetyGuard::check_mutation_action_full(
            MutationAction::HelmUninstall,
            cluster_id,
            Some(release_name),
            confirmation_name,
            &cfg,
            &self.break_glass,
            &self.impersonation,
            current_epoch_ms(),
        )?;
        let imp = self.impersonation.impersonated_as_label(cluster_id);
        let cli = self.cached_helm_cli(None);
        let output = cli
            .uninstall(scope, release_name, keep_history, false)
            .await?;
        drop(
            self.audit_action_async(
                cluster_id,
                MutationAction::HelmUninstall,
                &format!("HelmRelease/{release_name}"),
                &format!("uninstalled keep_history={keep_history}"),
                imp,
            )
            .await,
        );
        Ok(output)
    }

    /// Builds the `Region -> Zone -> Node -> Pods` topology view from cached cluster state.
    #[must_use]
    pub fn build_node_topology(&self, cluster_id: &ClusterId) -> NodeTopology {
        let snap = self.snapshot_or_empty(cluster_id);
        build_node_topology(&snap)
    }

    /// Builds the reconstructed change timeline from cached cluster state and Helm revisions.
    #[must_use]
    pub fn build_change_timeline(
        &self,
        cluster_id: &ClusterId,
        namespace: Option<&str>,
    ) -> Vec<ChangeTimelineEntry> {
        let snap = self.snapshot_or_empty(cluster_id);
        build_change_timeline(&snap, namespace, 60_000)
    }

    /// Parses an Argo CD / Flux dynamic JSON object into a unified [`GitOpsAppSummary`].
    pub fn parse_gitops(
        &self,
        cluster_id: &ClusterId,
        obj: &Value,
    ) -> Result<GitOpsAppSummary, AppError> {
        parse_gitops_object(cluster_id, obj)
    }

    /// Returns a merge patch triggering Argo CD refresh or Flux reconcile (guarded by [`SafetyGuard`]).
    pub fn build_gitops_reconcile_patch(
        &self,
        cluster_id: &ClusterId,
        resource_name: &str,
        is_argocd: bool,
        hard_refresh: bool,
    ) -> Result<Value, AppError> {
        let cfg = self.config();
        SafetyGuard::check_mutation_action_full(
            MutationAction::GitOpsReconcile,
            cluster_id,
            Some(resource_name),
            None,
            &cfg,
            &self.break_glass,
            &self.impersonation,
            current_epoch_ms(),
        )?;
        let now_rfc3339 = format_rfc3339_utc(current_epoch_ms());
        if is_argocd {
            Ok(argocd_refresh_patch(hard_refresh))
        } else {
            Ok(flux_reconcile_patch(&now_rfc3339))
        }
    }

    /// Returns a merge patch toggling `spec.suspend` on a Flux resource (guarded by [`SafetyGuard`]).
    pub fn build_flux_suspend_patch(
        &self,
        cluster_id: &ClusterId,
        resource_name: &str,
        suspend: bool,
    ) -> Result<Value, AppError> {
        let cfg = self.config();
        SafetyGuard::check_mutation_action_full(
            MutationAction::GitOpsReconcile,
            cluster_id,
            Some(resource_name),
            None,
            &cfg,
            &self.break_glass,
            &self.impersonation,
            current_epoch_ms(),
        )?;
        Ok(flux_suspend_patch(suspend))
    }

    /// Borrows `cluster_id`'s cached snapshot under the shard read lock without cloning the
    /// entire [`ClusterSnapshot`]. Falls back to a lightweight empty snapshot header when absent.
    pub(crate) fn with_snapshot<R>(
        &self,
        cluster_id: &ClusterId,
        f: impl FnOnce(&ClusterSnapshot) -> R,
    ) -> R {
        let shard = self
            .snapshots
            .read()
            .ok()
            .and_then(|g| g.get(cluster_id).cloned());
        if let Some(shard) = shard
            && let Ok(entry) = shard.read()
        {
            return f(&entry.snapshot);
        }
        let empty = ClusterSnapshot {
            cluster_id: cluster_id.clone(),
            cluster_name: cluster_id.0.clone(),
            connection_state: self.pool.connection_state(cluster_id),
            read_only: self.is_effective_read_only_now(cluster_id, &self.config()),
            captured_at_epoch_ms: current_epoch_ms(),
            ..ClusterSnapshot::default()
        };
        f(&empty)
    }

    pub(crate) fn snapshot_or_empty(&self, cluster_id: &ClusterId) -> ClusterSnapshot {
        self.cached_snapshot(cluster_id)
            .unwrap_or_else(|| ClusterSnapshot {
                cluster_id: cluster_id.clone(),
                cluster_name: cluster_id.0.clone(),
                connection_state: self.pool.connection_state(cluster_id),
                read_only: self.is_effective_read_only_now(cluster_id, &self.config()),
                captured_at_epoch_ms: current_epoch_ms(),
                ..ClusterSnapshot::default()
            })
    }

    fn is_watch_gen_current(&self, cluster_id: &ClusterId, kind_key: &str, gen_id: u64) -> bool {
        self.watch_cancels.read().ok().and_then(|g| {
            g.get(&(cluster_id.clone(), kind_key.to_owned()))
                .map(|(id, _)| *id)
        }) == Some(gen_id)
    }

    fn update_snapshot_batch(&self, batch: &WatchBatch) {
        let cfg = self.config();
        let effective_ro = self.is_effective_read_only_now(&batch.cluster_id, &cfg);
        let batch_kind_key = batch.kind.canonical_key();
        // Clear OpenAPI schema cache when CRDs change (`T3-37`).
        if batch.kind.kind == "CustomResourceDefinition"
            && let Ok(session) = self.pool.session(&batch.cluster_id)
        {
            session.openapi.clear();
        }
        let shard = self.snapshot_shard(&batch.cluster_id);
        if let Ok(mut entry) = shard.write() {
            entry.snapshot.connection_state = ClusterConnectionState::Connected;
            entry.snapshot.read_only = effective_ro;
            apply_watch_batch_to_indexed_snapshot(&mut entry, batch);
            Self::refresh_derived_pod_health(&mut entry.snapshot, batch);
            refresh_service_ready_ratios(&mut entry.snapshot, &batch_kind_key);
        }
    }

    /// Recomputes [`clustivo_types::DerivedPodHealth`] without cloning Pods and scoped strictly
    /// to affected kinds/namespaces (`CONC-14`, `T3-11` including `CronJob -> Job -> Pod`).
    fn refresh_derived_pod_health(snapshot: &mut ClusterSnapshot, batch: &WatchBatch) {
        let batch_kind_key = batch.kind.canonical_key();
        let is_pod_batch = batch_kind_key == ResourceKindRef::pod().canonical_key();
        let is_rs_batch = batch_kind_key.ends_with("/ReplicaSet");
        let is_job_batch = batch_kind_key.ends_with("/Job");
        let is_cronjob_batch = batch_kind_key.ends_with("/CronJob");
        let is_workload_batch = batch_kind_key.ends_with("/Deployment")
            || batch_kind_key.ends_with("/StatefulSet")
            || batch_kind_key.ends_with("/DaemonSet")
            || is_rs_batch
            || is_job_batch
            || is_cronjob_batch;
        if !is_pod_batch && !is_workload_batch {
            return;
        }

        let pod_key = ResourceKindRef::pod().canonical_key();
        let Some(pods) = snapshot.resources_by_kind.remove(&pod_key) else {
            return;
        };
        if pods.is_empty() {
            snapshot.resources_by_kind.insert(pod_key, pods);
            return;
        }

        let affected_namespaces: Option<HashSet<Option<&str>>> =
            if batch.is_reset || (!batch.deletes.is_empty() && (is_pod_batch || is_job_batch)) {
                None
            } else {
                Some(
                    batch
                        .upserts
                        .iter()
                        .map(|r| r.key.namespace.as_deref())
                        .collect(),
                )
            };

        // Group Pod references by namespace (zero Pod clones).
        let mut pods_by_ns: HashMap<Option<&str>, Vec<&ResourceRecord>> = HashMap::new();
        for pod in pods.iter() {
            let ns = pod.key.namespace.as_deref();
            if affected_namespaces
                .as_ref()
                .is_none_or(|set| set.contains(&ns))
            {
                pods_by_ns.entry(ns).or_default().push(pod);
            }
        }

        let rs_by_owner: HashMap<String, Vec<String>> = snapshot
            .resources_by_kind
            .iter()
            .filter(|(k, _)| k.ends_with("/ReplicaSet"))
            .flat_map(|(_, rows)| rows.iter())
            .fold(HashMap::new(), |mut acc, rs| {
                for owner in &rs.owner_uids {
                    acc.entry(owner.as_str().to_owned())
                        .or_default()
                        .push(rs.key.uid.as_str().to_owned());
                }
                acc
            });

        // Temporarily extract Jobs so we can reference them while mutating CronJobs (`T3-11`).
        let job_kind_keys: Vec<String> = snapshot
            .resources_by_kind
            .keys()
            .filter(|k| k.ends_with("/Job"))
            .cloned()
            .collect();
        let mut extracted_jobs: Vec<(String, Arc<Vec<ResourceRecord>>)> = Vec::new();
        for jk in job_kind_keys {
            if let Some(rows) = snapshot.resources_by_kind.remove(&jk) {
                extracted_jobs.push((jk, rows));
            }
        }

        let affected_workload_uids: Option<HashSet<&str>> =
            if is_workload_batch && !is_rs_batch && !is_job_batch && !batch.is_reset {
                Some(batch.upserts.iter().map(|r| r.key.uid.as_str()).collect())
            } else {
                None
            };

        // Update Jobs themselves first.
        for (kind_key, records) in &mut extracted_jobs {
            if affected_workload_uids.is_some() && *kind_key != batch_kind_key {
                continue;
            }
            for wl in Arc::make_mut(records).iter_mut() {
                let wl_ns = wl.key.namespace.as_deref();
                if let Some(ref ns_set) = affected_namespaces
                    && !ns_set.contains(&wl_ns)
                {
                    continue;
                }
                let Some(ns_pods) = pods_by_ns.get(&wl_ns) else {
                    continue;
                };
                let derived = derive_workload_status(wl, ns_pods, &[]);
                if derived.total_pods > 0 {
                    wl.derived_pod_health = Some(derived);
                }
            }
        }

        let all_job_refs: Vec<&ResourceRecord> = extracted_jobs
            .iter()
            .flat_map(|(_, rows)| rows.iter())
            .collect();

        for (kind_key, records) in &mut snapshot.resources_by_kind {
            if kind_key.ends_with("/Deployment")
                || kind_key.ends_with("/StatefulSet")
                || kind_key.ends_with("/DaemonSet")
                || kind_key.ends_with("/ReplicaSet")
            {
                if affected_workload_uids.is_some() && *kind_key != batch_kind_key {
                    continue;
                }
                for wl in Arc::make_mut(records).iter_mut() {
                    if let Some(ref uid_set) = affected_workload_uids
                        && !uid_set.contains(wl.key.uid.as_str())
                    {
                        continue;
                    }
                    let wl_ns = wl.key.namespace.as_deref();
                    if let Some(ref ns_set) = affected_namespaces
                        && !ns_set.contains(&wl_ns)
                    {
                        continue;
                    }
                    let Some(ns_pods) = pods_by_ns.get(&wl_ns) else {
                        continue;
                    };
                    let rs_uids: Vec<&str> = rs_by_owner
                        .get(wl.key.uid.as_str())
                        .map(|v| v.iter().map(String::as_str).collect())
                        .unwrap_or_default();
                    let derived = derive_workload_status(wl, ns_pods, &rs_uids);
                    if derived.total_pods > 0 {
                        wl.derived_pod_health = Some(derived);
                    }
                }
            } else if kind_key.ends_with("/CronJob") {
                if affected_workload_uids.is_some() && !is_cronjob_batch {
                    continue;
                }
                for cj in Arc::make_mut(records).iter_mut() {
                    if let Some(ref uid_set) = affected_workload_uids
                        && !uid_set.contains(cj.key.uid.as_str())
                    {
                        continue;
                    }
                    let cj_ns = cj.key.namespace.as_deref();
                    if let Some(ref ns_set) = affected_namespaces
                        && !ns_set.contains(&cj_ns)
                    {
                        continue;
                    }
                    let Some(ns_pods) = pods_by_ns.get(&cj_ns) else {
                        continue;
                    };
                    let derived = derive_cronjob_status(cj, &all_job_refs, ns_pods);
                    if derived.total_pods > 0 {
                        cj.derived_pod_health = Some(derived);
                    }
                }
            }
        }

        for (jk, rows) in extracted_jobs {
            snapshot.resources_by_kind.insert(jk, rows);
        }
        snapshot.resources_by_kind.insert(pod_key, pods);
    }

    pub(crate) async fn resolve_network_profile_and_secret(
        &self,
        cluster_id: &ClusterId,
    ) -> (Option<clustivo_types::NetworkProfile>, Option<String>) {
        let cfg = self.config();
        let profile = cfg
            .cluster_overrides
            .get(cluster_id)
            .and_then(|ov| ov.network_profile_id.as_deref())
            .and_then(|pid| cfg.network_profiles.iter().find(|p| p.id == pid).cloned());

        let secret = if let Some(ref prof) = profile
            && let Some(secret_ref) = prof.keychain_secret_ref.clone()
        {
            let keychain = Arc::clone(&self.keychain);
            tokio::task::spawn_blocking(move || {
                keychain
                    .get_secret(CLUSTIVO_KEYCHAIN_SERVICE, &secret_ref)
                    .ok()
                    .flatten()
            })
            .await
            .ok()
            .flatten()
        } else {
            None
        };
        (profile, secret)
    }

    async fn refresh_helm_cache(
        &self,
        cluster_id: &ClusterId,
        namespace: Option<&str>,
    ) -> Result<(), AppError> {
        let loaded = load_helm_releases_for_cluster(&self.pool, cluster_id, namespace).await?;
        let ns_scope = namespace.map(str::trim).filter(|s| !s.is_empty());
        if let Ok(mut guard) = self.helm_cache.write() {
            let entry = guard.entry(cluster_id.clone()).or_default();
            // Atomically prune uninstalled releases for the queried `(cluster_id, namespace_scope)` (`T3-19`).
            if let Some(ns) = ns_scope {
                entry.retain(|(k_ns, _, _), _| k_ns != ns);
            } else {
                entry.clear();
            }
            for (k, v) in loaded {
                entry.insert(k, v);
            }
            prune_helm_cache_entries(entry);
        }
        Ok(())
    }

    async fn list_helm_release_summaries(
        &self,
        cluster_id: &ClusterId,
        namespace: Option<&str>,
    ) -> Result<Vec<HelmReleaseSummary>, AppError> {
        self.refresh_helm_cache(cluster_id, namespace).await?;
        let mut latest: BTreeMap<(String, String), HelmReleaseSummary> = BTreeMap::new();
        if let Ok(guard) = self.helm_cache.read()
            && let Some(map) = guard.get(cluster_id)
        {
            for detail in map.values() {
                if let Some(ns) = namespace
                    && detail.summary.namespace != ns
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
        }
        Ok(latest.into_values().collect())
    }

    async fn get_helm_release_detail(
        &self,
        cluster_id: &ClusterId,
        namespace: &str,
        name: &str,
        revision: u32,
    ) -> Result<HelmReleaseDetail, AppError> {
        self.refresh_helm_cache(cluster_id, Some(namespace)).await?;
        let found = self.helm_cache.read().ok().and_then(|guard| {
            guard
                .get(cluster_id)?
                .get(&(namespace.to_owned(), name.to_owned(), revision))
                .map(redact_helm_release_detail)
        });
        found.ok_or_else(|| {
            AppError::not_found(format!(
                "helm release `{namespace}/{name}` rev {revision} not found"
            ))
        })
    }

    async fn get_helm_release_diff_pair(
        &self,
        cluster_id: &ClusterId,
        namespace: &str,
        name: &str,
        from_rev: u32,
        to_rev: u32,
    ) -> Result<(HelmReleaseDetail, HelmReleaseDetail), AppError> {
        self.refresh_helm_cache(cluster_id, Some(namespace)).await?;
        let guard = self
            .helm_cache
            .read()
            .map_err(|_| AppError::internal("helm cache lock poisoned"))?;
        let map = guard.get(cluster_id).ok_or_else(|| {
            AppError::not_found(format!(
                "helm release `{namespace}/{name}` rev {to_rev} not found"
            ))
        })?;
        let to = map
            .get(&(namespace.to_owned(), name.to_owned(), to_rev))
            .map(redact_helm_release_detail)
            .ok_or_else(|| {
                AppError::not_found(format!(
                    "helm release `{namespace}/{name}` rev {to_rev} not found"
                ))
            })?;
        let from = if let Some(exact) = map.get(&(namespace.to_owned(), name.to_owned(), from_rev))
        {
            redact_helm_release_detail(exact)
        } else if from_rev < to_rev {
            let nearest_earlier = map
                .iter()
                .filter(|((ns, rel, rev), _)| ns == namespace && rel == name && *rev < to_rev)
                .max_by_key(|((_, _, rev), _)| *rev)
                .map(|(_, detail)| redact_helm_release_detail(detail));
            nearest_earlier.unwrap_or_else(|| to.clone())
        } else {
            return Err(AppError::not_found(format!(
                "helm release `{namespace}/{name}` rev {from_rev} not found"
            )));
        };
        Ok((from, to))
    }

    pub(crate) async fn handle_reload_kubeconfigs(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let mut cfg = self.config();
        let catalog = self.build_kubeconfig_catalog(&cfg);
        let contexts = tokio::task::spawn_blocking(move || catalog.load_resolved_contexts())
            .await
            .map_err(|e| AppError::internal(format!("kubeconfig reload task failed: {e}")))??;
        self.pool.register_contexts(contexts.clone());
        let raw_entries: Vec<ClusterCatalogEntry> =
            contexts.iter().map(|c| c.entry.clone()).collect();
        if SafetyGuard::apply_auto_prod_defaults(&mut cfg, &raw_entries) {
            self.replace_in_memory_config(cfg.clone());
        }
        let entries: Vec<ClusterCatalogEntry> = contexts
            .into_iter()
            .map(|ctx| {
                let mut e = ctx.entry;
                if let Some(ov) = cfg.cluster_overrides.get(&e.cluster_id)
                    && let Some(ref name) = ov.display_name
                {
                    e.display_name = name.clone();
                }
                e.read_only = self.is_effective_read_only_now(&e.cluster_id, &cfg);
                e.connection_state = self.pool.connection_state(&e.cluster_id);
                e
            })
            .collect();
        if let Ok(mut guard) = self.last_catalog.write() {
            *guard = entries.clone();
        }
        let emitted = self.merge_replay_catalog_entries(entries);
        // One-shot ReloadKubeconfigs MUST NOT clone `events` into a background watcher (`CONC-18`);
        // live watching is managed separately via `CoreBackend::watch_kubeconfig_catalog`.
        drop(events.send(CoreEvent::CatalogUpdated(emitted)).await);
        drop(self.handle_check_kubeconfig_permissions(events).await);
        Ok(())
    }

    fn apply_cluster_ca_bundle_override(&self, cluster_id: &ClusterId, cfg: &AppConfig) {
        let ca_path = cfg
            .cluster_overrides
            .get(cluster_id)
            .and_then(|ov| ov.ca_bundle_path.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(std::path::PathBuf::from);
        self.pool.set_cluster_ca_bundle_path(cluster_id, ca_path);
        let tls_sni = cfg
            .cluster_overrides
            .get(cluster_id)
            .and_then(|ov| ov.tls_server_name_override.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        self.pool
            .set_cluster_tls_server_name_override(cluster_id, tls_sni);
        if let Some(ov) = cfg.cluster_overrides.get(cluster_id) {
            self.pool.apply_cluster_user_settings(cluster_id, ov);
        }
    }

    async fn handle_connect_cluster(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        self.handle_connect_cluster_with_options(cluster_id, events, cancel, false)
            .await
    }

    async fn handle_connect_cluster_with_options(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
        cancel: &CancellationToken,
        skip_exec_preflight: bool,
    ) -> Result<(), AppError> {
        self.apply_cluster_ca_bundle_override(&cluster_id, &self.config());

        // Warm-daemon fast path: when the daemon ALREADY holds a live Connected session for
        // `cluster_id`, reuse it instead of tearing down TLS/SSH/exec-auth/discovery caches,
        // and immediately replay the warm in-memory snapshot (namespaces, kinds, control plane,
        // cached resources, hydrated metrics, active port-forwards) so reopening the GUI is
        // near-instant (< 50ms). Explicit `DisconnectCluster` or `ReauthCluster`
        // (`skip_exec_preflight == true`) still performs a fresh connect.
        if self.is_daemon_mode()
            && !skip_exec_preflight
            && self.pool.connection_state(&cluster_id) == ClusterConnectionState::Connected
            && let Ok(session) = self.pool.session(&cluster_id)
        {
            let prom_cfg = self
                .config()
                .cluster_overrides
                .get(&cluster_id)
                .and_then(|ov| ov.prometheus.clone());
            session.set_prometheus_config(prom_cfg);
            self.replay_warm_cluster_snapshot(&cluster_id, events).await;
            return Ok(());
        }

        let (profile, secret) = self.resolve_network_profile_and_secret(&cluster_id).await;
        match self
            .pool
            .connect_with_options(
                &cluster_id,
                profile.as_ref(),
                secret.as_deref(),
                cancel.clone(),
                skip_exec_preflight,
            )
            .await
        {
            Ok(session) => {
                if let Ok(mut guard) = self.connected_clusters.write() {
                    guard.insert(cluster_id.clone());
                }
                let prom_cfg = self
                    .config()
                    .cluster_overrides
                    .get(&cluster_id)
                    .and_then(|ov| ov.prometheus.clone());
                session.set_prometheus_config(prom_cfg);
                session.openapi.clear();
                self.emit_post_connect_events(&cluster_id, events).await;
                Ok(())
            }
            Err(err) => {
                let state = if is_sign_in_error(&err) {
                    ClusterConnectionState::SignInNeeded(
                        err.detail.clone().unwrap_or_else(|| err.message.clone()),
                    )
                } else {
                    ClusterConnectionState::Error(err.message.clone())
                };
                drop(
                    events
                        .send(CoreEvent::ClusterStateChanged {
                            cluster_id,
                            state,
                            version: None,
                        })
                        .await,
                );
                Err(err)
            }
        }
    }

    /// Computes fallback namespaces for a cluster from the kubeconfig context's default namespace
    /// and any configured AppProject selectors targeting this cluster.
    fn configured_fallback_namespaces(&self, cluster_id: &ClusterId) -> Vec<String> {
        let mut out = Vec::new();
        if let Ok(session) = self.pool.session(cluster_id) {
            let client = session.effective_client();
            let default_ns = client.default_namespace().trim();
            if !default_ns.is_empty() {
                out.push(default_ns.to_owned());
            }
        }
        let cfg = self.config();
        for project in &cfg.app_projects {
            for sel in &project.selectors {
                if &sel.cluster_id == cluster_id {
                    for ns in &sel.namespaces {
                        let trimmed = ns.trim();
                        if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
                            out.push(trimmed.to_owned());
                        }
                    }
                }
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// Replays cached cluster metadata, hydrated metrics, cached resources, and active
    /// port-forwards from the daemon's warm in-memory shard without reconnecting or running
    /// fresh discovery against the remote Kubernetes API server.
    async fn replay_warm_cluster_snapshot(
        &self,
        cluster_id: &ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) {
        let warm = {
            let shard = self.snapshot_shard(cluster_id);
            shard.read().ok().map(|entry| {
                let snap = &entry.snapshot;
                let batches: Vec<(ResourceKindRef, Vec<ResourceRecord>)> = snap
                    .resources_by_kind
                    .values()
                    .filter(|recs| !recs.is_empty())
                    .map(|recs| (recs[0].key.kind.clone(), (**recs).clone()))
                    .collect();
                (
                    snap.server_version.clone(),
                    snap.namespaces.clone(),
                    snap.discovered_kinds.clone(),
                    snap.control_plane.clone(),
                    batches,
                )
            })
        };

        let Some((version, namespaces, kinds, cp, batches)) = warm else {
            self.emit_post_connect_events(cluster_id, events).await;
            return;
        };
        let metrics: Vec<MetricsSeries> = self
            .metrics_cache
            .read()
            .ok()
            .and_then(|g| g.get(cluster_id).cloned())
            .unwrap_or_default();

        if kinds.is_empty() && namespaces.is_empty() {
            self.emit_post_connect_events(cluster_id, events).await;
            return;
        }

        drop(
            events
                .send(CoreEvent::ClusterStateChanged {
                    cluster_id: cluster_id.clone(),
                    state: ClusterConnectionState::Connected,
                    version,
                })
                .await,
        );
        drop(
            events
                .send(CoreEvent::NamespacesUpdated {
                    cluster_id: cluster_id.clone(),
                    namespaces,
                })
                .await,
        );
        let modules = self.with_snapshot(cluster_id, |snap| {
            if !snap.discovered_kinds.is_empty() {
                detect_cluster_ecosystem_modules(snap)
            } else {
                // Clone only the `Arc` map pointers (O(kinds), zero ResourceRecord cloning).
                let temp = ClusterSnapshot {
                    cluster_id: snap.cluster_id.clone(),
                    discovered_kinds: kinds.clone(),
                    resources_by_kind: snap.resources_by_kind.clone(),
                    ..ClusterSnapshot::default()
                };
                detect_cluster_ecosystem_modules(&temp)
            }
        });
        drop(
            events
                .send(CoreEvent::DiscoveredKindsUpdated {
                    cluster_id: cluster_id.clone(),
                    kinds,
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
        if let Some(health) = cp {
            drop(
                events
                    .send(CoreEvent::ControlPlaneUpdated {
                        cluster_id: cluster_id.clone(),
                        health,
                    })
                    .await,
            );
        }
        if !metrics.is_empty() {
            drop(
                events
                    .send(CoreEvent::MetricsUpdated {
                        cluster_id: cluster_id.clone(),
                        series: metrics,
                    })
                    .await,
            );
        }
        for (kind, upserts) in batches {
            drop(
                events
                    .send(CoreEvent::ResourceBatch {
                        cluster_id: cluster_id.clone(),
                        kind,
                        is_reset: true,
                        upserts,
                        deletes: Vec::new(),
                    })
                    .await,
            );
        }
        let active_pfs: Vec<PortForwardStatus> = self
            .pf_statuses
            .read()
            .ok()
            .map(|g| {
                g.values()
                    .filter(|pf| &pf.spec.cluster_id == cluster_id)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        for status in active_pfs {
            drop(
                events
                    .send(CoreEvent::PortForwardUpdated(Box::new(status)))
                    .await,
            );
        }
    }

    /// Emits connected state, discovered kinds, namespaces, and control-plane probe results.
    pub async fn emit_post_connect_events(
        &self,
        cluster_id: &ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) {
        let fallback_ns = self.configured_fallback_namespaces(cluster_id);
        let mut used_fallback_discovery = false;
        if let Ok(session) = self.pool.session(cluster_id) {
            session.set_fallback_namespaces(fallback_ns.clone());
            if let Some(ov) = self.config().cluster_overrides.get(cluster_id)
                && !ov.pinned_gvks.is_empty()
            {
                session.discovery.merge_pinned_gvks(&ov.pinned_gvks);
            }
            used_fallback_discovery = session.discovery.used_fallback();
        }

        let kinds = self
            .pool
            .list_discovered_kinds(cluster_id)
            .await
            .unwrap_or_default();
        let namespaces = self
            .pool
            .list_namespaces(cluster_id)
            .await
            .unwrap_or_else(|_| fallback_ns.clone());
        let cp = self.pool.probe_control_plane(cluster_id).await.ok();
        let version = cp.as_ref().map(|h| h.version.clone());

        let shard = self.snapshot_shard(cluster_id);
        let prev_kinds_len = shard
            .read()
            .ok()
            .map(|e| e.snapshot.discovered_kinds.len())
            .unwrap_or(0);
        if kinds.len() != prev_kinds_len
            && let Ok(session) = self.pool.session(cluster_id)
        {
            session.openapi.clear();
        }
        let cfg = self.config();
        let effective_ro = self.is_effective_read_only_now(cluster_id, &cfg);
        if let Ok(mut entry) = shard.write() {
            let snap = &mut entry.snapshot;
            snap.connection_state = ClusterConnectionState::Connected;
            snap.read_only = effective_ro;
            snap.server_version = version.clone();
            snap.namespaces = namespaces.clone();
            snap.discovered_kinds = kinds.clone();
            snap.control_plane = cp.clone();
            snap.captured_at_epoch_ms = current_epoch_ms();
        }

        drop(
            events
                .send(CoreEvent::ClusterStateChanged {
                    cluster_id: cluster_id.clone(),
                    state: ClusterConnectionState::Connected,
                    version,
                })
                .await,
        );
        if used_fallback_discovery {
            drop(
                events
                    .send(CoreEvent::WarningToast(format!(
                        "Cluster `{cluster_id}` API discovery returned 403 Forbidden; using built-in Kubernetes resource kinds."
                    )))
                    .await,
            );
        }
        drop(
            events
                .send(CoreEvent::NamespacesUpdated {
                    cluster_id: cluster_id.clone(),
                    namespaces,
                })
                .await,
        );
        let modules = self.with_snapshot(cluster_id, |snap| {
            if !snap.discovered_kinds.is_empty() {
                detect_cluster_ecosystem_modules(snap)
            } else {
                // Clone only the `Arc` map pointers (O(kinds), zero ResourceRecord cloning).
                let temp = ClusterSnapshot {
                    cluster_id: snap.cluster_id.clone(),
                    discovered_kinds: kinds.clone(),
                    resources_by_kind: snap.resources_by_kind.clone(),
                    ..ClusterSnapshot::default()
                };
                detect_cluster_ecosystem_modules(&temp)
            }
        });
        drop(
            events
                .send(CoreEvent::DiscoveredKindsUpdated {
                    cluster_id: cluster_id.clone(),
                    kinds,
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
        if let Some(health) = cp {
            drop(
                events
                    .send(CoreEvent::ControlPlaneUpdated {
                        cluster_id: cluster_id.clone(),
                        health,
                    })
                    .await,
            );
        }
    }

    async fn handle_watch_resource_kind(
        &self,
        cluster_ids: Vec<ClusterId>,
        kind: ResourceKindRef,
        namespace: Option<String>,
        namespaces: Vec<String>,
        events: &mpsc::Sender<CoreEvent>,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        let kind_key = kind.canonical_key();
        let mut rxs = Vec::new();
        let mut started_cancels: Vec<(ClusterId, u64, CancellationToken)> = Vec::new();
        let scope =
            clustivo_k8s::watch::normalize_watch_namespaces(namespace.clone(), namespaces.clone());

        for cid in cluster_ids {
            let watch_gen = self.watch_gen_seq.fetch_add(1, Ordering::AcqRel) + 1;
            let child_cancel = cancel.child_token();
            if let Ok(mut guard) = self.watch_cancels.write()
                && let Some((_, prev)) = guard.insert(
                    (cid.clone(), kind_key.clone()),
                    (watch_gen, child_cancel.clone()),
                )
            {
                prev.cancel();
            }
            let (batch_tx, batch_rx) = mpsc::channel::<Result<WatchBatch, AppError>>(64);
            if let Err(err) = self.pool.watch_resource_kind_in_namespaces(
                &cid,
                kind.clone(),
                namespace.clone(),
                namespaces.clone(),
                batch_tx,
                child_cancel.clone(),
            ) {
                child_cancel.cancel();
                if let Ok(mut guard) = self.watch_cancels.write() {
                    if matches!(guard.get(&(cid.clone(), kind_key.clone())), Some((g, _)) if *g == watch_gen)
                    {
                        guard.remove(&(cid.clone(), kind_key.clone()));
                    }
                    for (prev_cid, prev_gen, prev_tok) in started_cancels {
                        prev_tok.cancel();
                        if matches!(guard.get(&(prev_cid.clone(), kind_key.clone())), Some((g, _)) if *g == prev_gen)
                        {
                            guard.remove(&(prev_cid, kind_key.clone()));
                        }
                    }
                }
                return Err(err);
            }
            started_cancels.push((cid.clone(), watch_gen, child_cancel));
            rxs.push((cid.clone(), watch_gen, batch_rx));

            // Warm-daemon fast paint: emit any already-cached records for `(cid, kind_key)`
            // immediately while the live reflector LIST+WATCH attaches in the background.
            if self.is_daemon_mode() {
                let warm_upserts: Vec<ResourceRecord> = {
                    let shard = self.snapshot_shard(&cid);
                    shard
                        .read()
                        .ok()
                        .and_then(|entry| {
                            entry
                                .snapshot
                                .resources_by_kind
                                .get(&kind_key)
                                .map(|records| match &scope {
                                    _ if !kind.namespaced => (**records).clone(),
                                    clustivo_k8s::watch::WatchNamespaceScope::All => {
                                        (**records).clone()
                                    }
                                    clustivo_k8s::watch::WatchNamespaceScope::Single(ns) => records
                                        .iter()
                                        .filter(|r| r.key.namespace.as_deref() == Some(ns.as_str()))
                                        .cloned()
                                        .collect(),
                                    clustivo_k8s::watch::WatchNamespaceScope::Multiple(list) => {
                                        records
                                            .iter()
                                            .filter(|r| {
                                                r.key
                                                    .namespace
                                                    .as_deref()
                                                    .is_some_and(|n| list.iter().any(|x| x == n))
                                            })
                                            .cloned()
                                            .collect()
                                    }
                                })
                        })
                        .unwrap_or_default()
                };
                if !warm_upserts.is_empty() {
                    let sent = tokio::select! {
                        biased;
                        () = cancel.cancelled() => false,
                        res = events.send(CoreEvent::ResourceBatch {
                            cluster_id: cid,
                            kind: kind.clone(),
                            is_reset: true,
                            upserts: warm_upserts,
                            deletes: Vec::new(),
                        }) => res.is_ok(),
                    };
                    if !sent {
                        break;
                    }
                }
            }
        }

        if rxs.is_empty() {
            return Ok(());
        }

        let (merge_tx, mut merge_rx) =
            mpsc::channel::<(ClusterId, u64, Result<WatchBatch, AppError>)>(64);
        let mut tasks = Vec::new();
        for (cid, watch_gen, mut rx) in rxs {
            let tx = merge_tx.clone();
            let c = cancel.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        () = c.cancelled() => break,
                        item = rx.recv() => {
                            let Some(res) = item else { break };
                            let sent = tokio::select! {
                                biased;
                                () = c.cancelled() => false,
                                res = tx.send((cid.clone(), watch_gen, res)) => res.is_ok(),
                            };
                            if !sent {
                                break;
                            }
                        }
                    }
                }
            }));
        }
        drop(merge_tx);

        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                item = merge_rx.recv() => {
                    let Some((cid, batch_gen, res)) = item else { break };
                    if !self.is_watch_gen_current(&cid, &kind_key, batch_gen) {
                        continue;
                    }
                    match res {
                        Ok(batch) => {
                            if !self.is_watch_gen_current(&batch.cluster_id, &kind_key, batch_gen) {
                                continue;
                            }
                            self.update_snapshot_batch(&batch);
                            let sent = tokio::select! {
                                biased;
                                () = cancel.cancelled() => false,
                                res = events.send(CoreEvent::ResourceBatch {
                                    cluster_id: batch.cluster_id,
                                    kind: batch.kind,
                                    is_reset: batch.is_reset,
                                    upserts: batch.upserts,
                                    deletes: batch.deletes,
                                }) => res.is_ok(),
                            };
                            if !sent {
                                break;
                            }
                        }
                        Err(err) => {
                            if is_sign_in_error(&err) {
                                let ev = CoreEvent::ClusterStateChanged {
                                    cluster_id: cid,
                                    state: ClusterConnectionState::SignInNeeded(
                                        err.detail.clone().unwrap_or_else(|| err.message.clone()),
                                    ),
                                    version: None,
                                };
                                let sent = tokio::select! {
                                    biased;
                                    () = cancel.cancelled() => false,
                                    res = events.send(ev) => res.is_ok(),
                                };
                                if !sent {
                                    break;
                                }
                            } else if Self::is_transient_watch_transport_error(&err) {
                                tracing::debug!(
                                    cluster = %cid,
                                    kind = %kind_key,
                                    message = %err.message,
                                    "suppressing transient watch transport error (watcher will reconnect)"
                                );
                            } else {
                                self.emit_and_record_error(
                                    events,
                                    AppErrorSource::K8s,
                                    "clustivo_k8s::watch",
                                    Some(cid),
                                    err,
                                )
                                .await;
                                if events.is_closed() {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }

        for task in tasks {
            task.abort();
        }
        if let Ok(mut guard) = self.watch_cancels.write() {
            for (cid, watch_gen, tok) in started_cancels {
                tok.cancel();
                if matches!(guard.get(&(cid.clone(), kind_key.clone())), Some((g, _)) if *g == watch_gen)
                {
                    guard.remove(&(cid, kind_key.clone()));
                }
            }
        }
        Ok(())
    }

    async fn handle_open_terminal(
        &self,
        session_id: TerminalSessionId,
        target: TerminalTarget,
        size: TerminalSize,
        events: &mpsc::Sender<CoreEvent>,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        let term_gen = self.term_gen_seq.fetch_add(1, Ordering::AcqRel) + 1;
        let output_signal = TerminalOutputSignal::new();
        let session_cancel = cancel.child_token();
        let target_cluster_id = match &target {
            TerminalTarget::LocalContextShell { cluster_id, .. }
            | TerminalTarget::AiAgentShell { cluster_id, .. }
            | TerminalTarget::PodExec { cluster_id, .. }
            | TerminalTarget::PodAttach { cluster_id, .. }
            | TerminalTarget::NodeDebugShell { cluster_id, .. } => Some(cluster_id.clone()),
        };

        // For remote targets, link `session.cancel` so `DisconnectCluster` terminates exec/debug
        // sessions promptly without leaking a cancel bridge (`CONC-05`, `CONC-11`).
        let mut _session_link_guard = None;
        let effective_cancel = match &target {
            TerminalTarget::PodExec { cluster_id, .. }
            | TerminalTarget::PodAttach { cluster_id, .. }
            | TerminalTarget::NodeDebugShell { cluster_id, .. } => {
                let sess = self.pool.session(cluster_id)?;
                let (linked, guard) = link_cancellation(&sess.cancel, &session_cancel);
                _session_link_guard = Some(guard);
                linked
            }
            TerminalTarget::LocalContextShell { .. } | TerminalTarget::AiAgentShell { .. } => {
                session_cancel.clone()
            }
        };

        // Keep Read-Only Loopback K8s Proxy & ephemeral MCP config alive for the entire PTY
        // session lifetime (dropped cleanly on terminal close or cancellation).
        let mut _ai_ro_proxy_guard: Option<crate::k8s_ro_proxy::K8sReadOnlyProxyHandle> = None;
        let mut _ai_mcp_cfg_guard: Option<crate::ai_acp::EphemeralMcpConfigGuard> = None;
        let mut _ai_context_file_guard: Option<crate::ai_acp::EphemeralAiContextGuard> = None;

        let snapshot = match target {
            TerminalTarget::AiAgentShell {
                cluster_id,
                namespace,
                agent_id,
                model,
                initial_prompt,
                session_resume_id,
            } => {
                let login_path = resolve_login_shell_path().await;
                let cfg = self.config();

                // Fail closed when Read-Only Loopback K8s Proxy is enabled (never fall back to
                // ambient host `$KUBECONFIG`!).
                let ephemeral_kubeconfig: Option<Arc<EphemeralKubeconfigGuard>> =
                    if cfg.ai_config.use_ro_proxy {
                        let sess = self.pool.session(&cluster_id).map_err(|err| {
                        AppError::new(
                            err.kind,
                            format!(
                                "refusing to launch AI agent shell without read-only proxy: {err}"
                            ),
                        )
                    })?;
                        let upstream =
                            Arc::new(crate::k8s_ro_proxy::ClusterSessionUpstream::new(sess));
                        let handle = crate::k8s_ro_proxy::K8sReadOnlyProxyHandle::start(
                        crate::k8s_ro_proxy::K8sReadOnlyProxyConfig {
                            cluster_id: cluster_id.clone(),
                            default_namespace: namespace.clone(),
                            allowed_namespaces: cfg.ai_config.allowed_namespaces.clone(),
                            io_timeout: None,
                            audit_sink: Some(self.ro_proxy_audit_sink()),
                        },
                        upstream,
                    )
                    .await
                    .map_err(|err| {
                        AppError::new(
                            err.kind,
                            format!(
                                "refusing to launch AI agent shell without read-only proxy: {err}"
                            ),
                        )
                    })?;
                        let kc = Arc::clone(handle.kubeconfig_guard());
                        _ai_ro_proxy_guard = Some(handle);
                        Some(kc)
                    } else {
                        Some(
                            self.build_scoped_ephemeral_kubeconfig(&cluster_id, namespace.clone())
                                .await?,
                        )
                    };

                // Auto-attach ephemeral `--mcp-config` (`0o600`) when LocalMcpServer is running.
                if cfg.ai_config.auto_mcp_config {
                    let mcp_status = self.mcp_server().status();
                    if mcp_status.running && mcp_status.port > 0 {
                        _ai_mcp_cfg_guard = self.mcp_server().active_auth_token().and_then(|tok| {
                            crate::ai_acp::EphemeralMcpConfigGuard::for_http_mcp(
                                mcp_status.port,
                                &tok,
                            )
                            .ok()
                        });
                    }
                }

                let opts = crate::ai_acp::AcpCliLaunchOptions {
                    model: model.or_else(|| cfg.ai_config.model.clone()),
                    read_only: true,
                    mcp_config_path: _ai_mcp_cfg_guard.as_ref().map(|g| g.path().to_path_buf()),
                    session_resume_id,
                };
                let resolved_bin = crate::ai_acp::resolve_ai_cli_binary(&agent_id).await;
                let has_initial_prompt = initial_prompt
                    .as_deref()
                    .is_some_and(|p| !p.trim().is_empty());
                let (shell_bin, args) = if let Some(bin) = resolved_bin {
                    let mut effective_prompt = initial_prompt.clone();
                    if let Some(raw_prompt) = initial_prompt.as_deref()
                        && crate::ai_acp::prompt_exceeds_argv_cap(raw_prompt)
                    {
                        let owned = raw_prompt.to_owned();
                        let guard = tokio::task::spawn_blocking(move || {
                            crate::ai_acp::EphemeralAiContextGuard::for_prompt(&owned)
                        })
                        .await
                        .map_err(|e| {
                            AppError::internal(format!("ephemeral AI context task failed: {e}"))
                        })??;
                        let pointer = format!(
                            "Read the redacted Kubernetes diagnostic context from file: {}",
                            guard.path().display()
                        );
                        _ai_context_file_guard = Some(guard);
                        effective_prompt = Some(pointer);
                    }
                    let cli_args = crate::ai_acp::build_interactive_ai_terminal_args_with_prompt(
                        &agent_id,
                        &opts,
                        effective_prompt.as_deref(),
                    )?;
                    (Some(bin.display().to_string()), cli_args)
                } else {
                    // Honest fallback to context-scoped shell if the requested CLI isn't installed
                    (None, Vec::new())
                };

                let mut pty_env = BTreeMap::new();
                pty_env.insert("CLUSTIVO_AI_READ_ONLY".to_owned(), "1".to_owned());
                pty_env.insert("CLUSTIVO_AI_AGENT".to_owned(), agent_id);
                if has_initial_prompt {
                    pty_env.insert("CLUSTIVO_AI_HAS_CONTEXT".to_owned(), "1".to_owned());
                }
                if let Some(ref ctx_g) = _ai_context_file_guard {
                    pty_env.insert(
                        "CLUSTIVO_AI_CONTEXT_FILE".to_owned(),
                        ctx_g.path().display().to_string(),
                    );
                }
                if let Some(ref mcp_g) = _ai_mcp_cfg_guard {
                    pty_env.insert(
                        "CLUSTIVO_MCP_CONFIG".to_owned(),
                        mcp_g.path().display().to_string(),
                    );
                }

                let pty_cfg = LocalPtyConfig {
                    shell: shell_bin,
                    args,
                    size,
                    kubeconfig_path: None,
                    ephemeral_kubeconfig,
                    login_path,
                    context_name: Some(cluster_id.0),
                    namespace,
                    env: pty_env,
                    // Never pass host/keychain secrets into an external AI agent PTY!
                    secret_env: BTreeMap::new(),
                    ..LocalPtyConfig::default()
                };
                self.terminals
                    .open_local_with_notify(session_id.clone(), pty_cfg, Arc::clone(&output_signal))
                    .await?
            }
            TerminalTarget::LocalContextShell {
                cluster_id,
                namespace,
                shell,
            } => {
                let login_path = resolve_login_shell_path().await;
                let cfg = self.config();
                let (net_profile, proxy_secret) =
                    self.resolve_network_profile_and_secret(&cluster_id).await;
                let (mut pty_env, pty_secret_env, effective_login_path) =
                    build_local_pty_env_and_path(
                        net_profile.as_ref(),
                        proxy_secret.as_deref(),
                        cfg.kube_binary_overrides.get(&cluster_id),
                        login_path,
                    );
                if self.is_effective_read_only_now(&cluster_id, &cfg) {
                    pty_env.insert("CLUSTIVO_READ_ONLY".to_owned(), "1".to_owned());
                    tracing::warn!(
                        cluster = %cluster_id,
                        "opening LocalContextShell on read-only/protected cluster with CLUSTIVO_READ_ONLY=1"
                    );
                }
                let ephemeral_kubeconfig = self
                    .build_scoped_ephemeral_kubeconfig(&cluster_id, namespace.clone())
                    .await?;
                let pty_cfg = LocalPtyConfig {
                    shell,
                    size,
                    kubeconfig_path: None,
                    ephemeral_kubeconfig: Some(ephemeral_kubeconfig),
                    login_path: effective_login_path,
                    context_name: Some(cluster_id.0),
                    namespace,
                    env: pty_env,
                    secret_env: pty_secret_env,
                    ..LocalPtyConfig::default()
                };
                self.terminals
                    .open_local_with_notify(session_id.clone(), pty_cfg, Arc::clone(&output_signal))
                    .await?
            }
            TerminalTarget::PodExec {
                cluster_id,
                namespace,
                pod,
                container,
                command,
            } => {
                // Validate requested container name against cached Pod spec so stale/wrong names
                // fail immediately with the available container list instead of a raw 500 error.
                let validated_container =
                    self.resolve_pod_exec_container(&cluster_id, &namespace, &pod, &container)?;
                // Use `PodExecOptions::interactive_shell` so default `"auto"` (`command: []`)
                // probes `bash -> ash -> sh` instead of failing empty-command validation (`BUG-P2-02`).
                let opts =
                    PodExecOptions::interactive_shell(namespace, pod, validated_container, command);
                let exec = self.pool.exec_pod(&cluster_id, &opts).await?;
                let parts = exec.into_io_parts();
                let (Some(stdout), Some(stdin)) = (parts.stdout, parts.stdin) else {
                    return Err(AppError::internal(
                        "exec session missing stdin/stdout streams",
                    ));
                };
                let resize_tx = parts.resize.unwrap_or_else(|| {
                    let (tx, _rx) = mpsc::channel(1);
                    tx
                });
                let mut cleanup = parts.cleanup;
                self.terminals.open_remote_with_options(
                    session_id.clone(),
                    size,
                    stdout,
                    stdin,
                    RemoteTerminalOptions {
                        resize_tx,
                        output_tx: None,
                        output_signal: Some(Arc::clone(&output_signal)),
                        cancel: effective_cancel.clone(),
                        on_close: Some(Box::new(move || cleanup.abort())),
                    },
                )
            }
            TerminalTarget::PodAttach {
                cluster_id,
                namespace,
                pod,
                container,
            } => {
                let exec = self
                    .pool
                    .attach_pod(
                        &cluster_id,
                        &namespace,
                        &pod,
                        (!container.is_empty()).then_some(container.as_str()),
                        true,
                    )
                    .await?;
                let parts = exec.into_io_parts();
                let (Some(stdout), Some(stdin)) = (parts.stdout, parts.stdin) else {
                    return Err(AppError::internal(
                        "attach session missing stdin/stdout streams",
                    ));
                };
                let resize_tx = parts.resize.unwrap_or_else(|| {
                    let (tx, _rx) = mpsc::channel(1);
                    tx
                });
                let mut cleanup = parts.cleanup;
                self.terminals.open_remote_with_options(
                    session_id.clone(),
                    size,
                    stdout,
                    stdin,
                    RemoteTerminalOptions {
                        resize_tx,
                        output_tx: None,
                        output_signal: Some(Arc::clone(&output_signal)),
                        cancel: effective_cancel.clone(),
                        on_close: Some(Box::new(move || cleanup.abort())),
                    },
                )
            }
            TerminalTarget::NodeDebugShell {
                cluster_id,
                node_name,
                image,
                ..
            } => {
                let spec = NodeDebugPodSpec::for_node(node_name.clone(), image.clone());
                let (ns, pod_name) = self.pool.create_node_debug_pod(&cluster_id, &spec).await?;
                // Register the privileged pod for teardown *before* any other awaiting work:
                // `DisconnectCluster` could otherwise slip in before the registry insert and
                // leak the pod with no cleanup owner (`CONC-06`).
                let replaced_dp = self.debug_pods.write().ok().and_then(|mut guard| {
                    guard.pods.insert(
                        session_id.clone(),
                        DebugPodCleanup {
                            gen_id: term_gen,
                            cluster_id: cluster_id.clone(),
                            namespace: ns.clone(),
                            pod_name: pod_name.clone(),
                        },
                    )
                });
                {
                    let store = Arc::clone(&self.store);
                    let cid_audit = cluster_id.clone();
                    let obj_ref = format!("Node/{node_name}");
                    let detail = format!(
                        "Opened privileged node debug pod `{ns}/{pod_name}` (image={image})"
                    );
                    let now_ms = current_epoch_ms();
                    let imp = self.impersonation.impersonated_as_label(&cluster_id);
                    drop(
                        tokio::task::spawn_blocking(move || {
                            SafetyGuard::record_action_audit_with_impersonation(
                                &store,
                                &cid_audit,
                                MutationAction::NodeDebugShell,
                                &obj_ref,
                                &detail,
                                now_ms,
                                imp.as_deref(),
                            )
                        })
                        .await,
                    );
                }
                // The session's cluster disconnected while the audit write was in flight:
                // nothing will close this session later, so delete the pod here.
                if !self
                    .connected_clusters
                    .read()
                    .is_ok_and(|guard| guard.contains(&cluster_id))
                {
                    self.teardown_debug_pod(&session_id, term_gen).await;
                    return Err(AppError::unsupported(
                        "cluster disconnected while opening node debug shell",
                    ));
                }
                if let Some(prev_dp) = replaced_dp {
                    // Already removed from the registry: mark in flight, delete, release.
                    if let Ok(mut guard) = self.debug_pods.write() {
                        *guard
                            .deletes_in_flight
                            .entry(prev_dp.cluster_id.clone())
                            .or_insert(0) += 1;
                    }
                    self.delete_debug_pod(&prev_dp).await;
                }
                // Wait with bounded 60s cancellable timeout for NodeDebugPod `Running` phase before
                // opening `exec_pod` (`T3-06`, `F-08.4`). Real K8s clusters always populate
                // `status.phase` and a UUID `metadata.uid`; only skip polling when running against
                // an in-memory controller-less mock server (`FakeKubeServer`) whose newly POSTed
                // pods carry synthetic `uid-/api/v1/pods-*` and no `status` object.
                let debug_pod_key = ObjectKey {
                    cluster_id: cluster_id.clone(),
                    kind: ResourceKindRef::pod(),
                    namespace: Some(ns.clone()),
                    name: pod_name.clone(),
                    uid: clustivo_types::ResourceUid::from(String::new()),
                };
                let controllerless_mock_pod = self
                    .pool
                    .fetch_resource_yaml(&debug_pod_key, false)
                    .await
                    .ok()
                    .is_some_and(|(_, raw)| {
                        raw.get("status").is_none()
                            && raw
                                .pointer("/metadata/uid")
                                .and_then(Value::as_str)
                                .is_some_and(|uid| uid.starts_with("uid-/api/v1/pods-"))
                    });
                if !controllerless_mock_pod
                    && let Err(err) = self
                        .pool
                        .wait_for_pod_running(
                            &cluster_id,
                            &ns,
                            &pod_name,
                            effective_cancel.clone(),
                            Duration::from_secs(60),
                        )
                        .await
                {
                    self.teardown_debug_pod(&session_id, term_gen).await;
                    return Err(err);
                }
                let opts = PodExecOptions::interactive_shell(
                    ns.clone(),
                    pod_name.clone(),
                    None,
                    Vec::new(),
                );
                let exec = match self.pool.exec_pod(&cluster_id, &opts).await {
                    Ok(exec) => exec,
                    Err(err) => {
                        self.teardown_debug_pod(&session_id, term_gen).await;
                        return Err(err);
                    }
                };
                let parts = exec.into_io_parts();
                let (Some(stdout), Some(stdin)) = (parts.stdout, parts.stdin) else {
                    self.teardown_debug_pod(&session_id, term_gen).await;
                    return Err(AppError::internal("debug pod session missing stdio"));
                };
                let resize_tx = parts.resize.unwrap_or_else(|| {
                    let (tx, _rx) = mpsc::channel(1);
                    tx
                });
                let mut cleanup = parts.cleanup;
                self.terminals.open_remote_with_options(
                    session_id.clone(),
                    size,
                    stdout,
                    stdin,
                    RemoteTerminalOptions {
                        resize_tx,
                        output_tx: None,
                        output_signal: Some(Arc::clone(&output_signal)),
                        cancel: effective_cancel.clone(),
                        on_close: Some(Box::new(move || cleanup.abort())),
                    },
                )
            }
        };

        if let Ok(mut guard) = self.term_cancels.write()
            && let Some((_, _, prev)) = guard.insert(
                session_id.clone(),
                (term_gen, target_cluster_id, effective_cancel.clone()),
            )
        {
            prev.cancel();
        }

        let initial_sent = tokio::select! {
            biased;
            () = effective_cancel.cancelled() => false,
            res = events.send(CoreEvent::TerminalFrameUpdated {
                session_id: session_id.clone(),
                snapshot,
            }) => res.is_ok(),
        };

        let mut exit_reason = "session ended".to_owned();
        if initial_sent {
            let frame_min_interval = Duration::from_millis(16);
            let mut last_emit = Instant::now();
            loop {
                let got_output = tokio::select! {
                    biased;
                    () = effective_cancel.cancelled() => {
                        exit_reason = "session cancelled".to_owned();
                        break;
                    }
                    has_dirty = output_signal.wait_dirty() => has_dirty,
                };
                if !got_output {
                    break;
                }
                let elapsed = last_emit.elapsed();
                if elapsed < frame_min_interval && !output_signal.is_closed() {
                    tokio::select! {
                        biased;
                        () = effective_cancel.cancelled() => {
                            exit_reason = "session cancelled".to_owned();
                            break;
                        }
                        () = tokio::time::sleep(frame_min_interval - elapsed) => {}
                    }
                    let _consumed = output_signal.take_dirty();
                }
                if let Some(snap) = self.terminals.snapshot(&session_id) {
                    last_emit = Instant::now();
                    let sent = tokio::select! {
                        biased;
                        () = effective_cancel.cancelled() => {
                            exit_reason = "session cancelled".to_owned();
                            false
                        }
                        res = events.send(CoreEvent::TerminalFrameUpdated {
                            session_id: session_id.clone(),
                            snapshot: snap,
                        }) => {
                            if res.is_err() {
                                exit_reason = "event channel closed".to_owned();
                                false
                            } else {
                                true
                            }
                        }
                    };
                    if !sent {
                        break;
                    }
                }
                if output_signal.is_closed() && !output_signal.take_dirty() {
                    break;
                }
            }
        } else {
            exit_reason = if effective_cancel.is_cancelled() {
                "session cancelled".to_owned()
            } else {
                "event channel closed".to_owned()
            };
        }

        // Guaranteed teardown cleanup on cancel, EOF, or closed event channel (`CONC-05`).
        let removed_ours = self.term_cancels.write().ok().is_some_and(|mut guard| {
            if matches!(guard.get(&session_id), Some((g, _, _)) if *g == term_gen) {
                if let Some((_, _, tok)) = guard.remove(&session_id) {
                    tok.cancel();
                }
                true
            } else {
                false
            }
        });
        if removed_ours {
            drop(self.terminals.close(&session_id).await);
        }
        self.teardown_debug_pod(&session_id, term_gen).await;
        drop(events.try_send(CoreEvent::TerminalClosed {
            session_id,
            exit_reason,
        }));
        Ok(())
    }

    /// Hydrates full kubeconfig auth credentials (`token`, client certs/keys, `exec` plugin,
    /// impersonation, `auth-provider`, TLS flags, `proxy-url`) into an isolated temporary
    /// single-context kubeconfig (`T3-05`, `F-08.3`, `#62` #2/#4/#10).
    ///
    /// Fails closed (returns `Err`) instead of falling back to an unscoped host kubeconfig.
    pub(crate) async fn build_scoped_ephemeral_kubeconfig(
        &self,
        cluster_id: &ClusterId,
        namespace: Option<String>,
    ) -> Result<Arc<EphemeralKubeconfigGuard>, AppError> {
        let catalog_entries = self.cached_catalog_entries();
        let entry_opt = catalog_entries
            .into_iter()
            .find(|e| &e.cluster_id == cluster_id);
        let sess_opt = self.pool.session(cluster_id).ok();

        let kc_paths: Vec<PathBuf> = entry_opt
            .as_ref()
            .map(|e| {
                std::env::split_paths(&e.kubeconfig_path)
                    .filter(|p| !p.as_os_str().is_empty())
                    .collect()
            })
            .unwrap_or_default();

        let ctx_name = entry_opt
            .as_ref()
            .map(|e| e.context_name.clone())
            .unwrap_or_else(|| cluster_id.0.clone());
        let server_url = sess_opt
            .as_ref()
            .map(|s| s.server_url.clone())
            .or_else(|| entry_opt.as_ref().map(|e| e.server_url.clone()));
        let sess_ca = sess_opt.as_ref().and_then(|s| s.ca_data_base64());

        let Some(server) = server_url.filter(|s| !s.trim().is_empty()) else {
            return Err(AppError::validation(format!(
                "cannot build scoped kubeconfig for `{cluster_id}`: missing API server URL"
            )));
        };
        let cid_str = cluster_id.0.clone();

        tokio::task::spawn_blocking(move || {
            let extracted = if kc_paths.is_empty() {
                crate::real_helpers::ExtractedKubeconfigAuth::default()
            } else {
                extract_ephemeral_kubeconfig_details_from_paths(&kc_paths, &ctx_name)
            };
            let spec = EphemeralKubeconfigSpec {
                context_name: ctx_name,
                cluster_name: Some(cid_str),
                server,
                namespace,
                ca_data_b64: sess_ca.or(extracted.ca_data_b64),
                insecure_skip_tls_verify: extracted.insecure_skip_tls_verify,
                client_cert_data_b64: extracted.auth.client_certificate_data.clone(),
                client_key_data_b64: extracted.auth.client_key_data.clone(),
                token: extracted.auth.token.clone(),
                tls_server_name: extracted.tls_server_name,
                proxy_url: extracted.proxy_url,
            };
            EphemeralKubeconfigGuard::for_context_with_auth(&spec, &extracted.auth).map(Arc::new)
        })
        .await
        .map_err(|e| AppError::internal(format!("ephemeral kubeconfig task failed: {e}")))?
    }

    /// Validates `requested_container` against the cached Pod spec (when available), returning
    /// an actionable `ErrorKind::NotFound` listing available containers instead of forwarding a
    /// stale container name to the Kubernetes exec API (`#109` Bug #1).
    pub(crate) fn resolve_pod_exec_container(
        &self,
        cluster_id: &ClusterId,
        namespace: &str,
        pod: &str,
        requested_container: &str,
    ) -> Result<Option<String>, AppError> {
        let trimmed = requested_container.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let available: Vec<String> = self.with_snapshot(cluster_id, |snap| {
            let pod_kind = ResourceKindRef::pod().canonical_key();
            let Some(records) = snap.resources_by_kind.get(&pod_kind) else {
                return Vec::new();
            };
            let Some(rec) = records
                .iter()
                .find(|r| r.key.namespace.as_deref() == Some(namespace) && r.key.name == pod)
            else {
                return Vec::new();
            };
            let Some(spec) = rec
                .summary_json
                .as_ref()
                .and_then(|j| j.get("spec"))
                .and_then(Value::as_object)
            else {
                return Vec::new();
            };
            let mut names = Vec::new();
            for field in ["containers", "initContainers", "ephemeralContainers"] {
                if let Some(arr) = spec.get(field).and_then(Value::as_array) {
                    for c in arr {
                        if let Some(name) = c.get("name").and_then(Value::as_str)
                            && !name.is_empty()
                        {
                            names.push(name.to_owned());
                        }
                    }
                }
            }
            names
        });
        if !available.is_empty() && !available.iter().any(|name| name == trimmed) {
            // Newly attached ephemeral debug containers may not yet appear in the watch cache.
            let likely_ephemeral = trimmed.starts_with("debugger-")
                || trimmed.starts_with("clustivo-debug")
                || trimmed.starts_with("debug-");
            if !likely_ephemeral {
                return Err(AppError::not_found(format!(
                    "container `{trimmed}` not found in pod `{namespace}/{pod}` (available: {})",
                    available.join(", ")
                )));
            }
            tracing::debug!(
                cluster = %cluster_id,
                namespace,
                pod,
                container = trimmed,
                "allowing likely newly attached ephemeral container despite stale pod cache"
            );
        }
        Ok(Some(trimmed.to_owned()))
    }

    /// Runs a local PTY session inside `self.terminals` (shared by `OpenTerminal` and
    /// `LaunchTrafficIntercept` in `F-23.6`), streaming coalesced frames until EOF or cancel.
    pub(crate) async fn run_local_pty_session(
        &self,
        session_id: TerminalSessionId,
        pty_cfg: LocalPtyConfig,
        target_cluster_id: Option<ClusterId>,
        events: &mpsc::Sender<CoreEvent>,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        let term_gen = self.term_gen_seq.fetch_add(1, Ordering::AcqRel) + 1;
        let output_signal = TerminalOutputSignal::new();
        let effective_cancel = cancel.child_token();

        let snapshot = self
            .terminals
            .open_local_with_notify(session_id.clone(), pty_cfg, Arc::clone(&output_signal))
            .await?;

        if let Ok(mut guard) = self.term_cancels.write()
            && let Some((_, _, prev)) = guard.insert(
                session_id.clone(),
                (term_gen, target_cluster_id, effective_cancel.clone()),
            )
        {
            prev.cancel();
        }

        let initial_sent = tokio::select! {
            biased;
            () = effective_cancel.cancelled() => false,
            res = events.send(CoreEvent::TerminalFrameUpdated {
                session_id: session_id.clone(),
                snapshot,
            }) => res.is_ok(),
        };

        let mut exit_reason = "session ended".to_owned();
        if initial_sent {
            let frame_min_interval = Duration::from_millis(16);
            let mut last_emit = Instant::now();
            loop {
                let got_output = tokio::select! {
                    biased;
                    () = effective_cancel.cancelled() => {
                        exit_reason = "session cancelled".to_owned();
                        break;
                    }
                    has_dirty = output_signal.wait_dirty() => has_dirty,
                };
                if !got_output {
                    break;
                }
                let elapsed = last_emit.elapsed();
                if elapsed < frame_min_interval && !output_signal.is_closed() {
                    tokio::select! {
                        biased;
                        () = effective_cancel.cancelled() => {
                            exit_reason = "session cancelled".to_owned();
                            break;
                        }
                        () = tokio::time::sleep(frame_min_interval - elapsed) => {}
                    }
                    let _consumed = output_signal.take_dirty();
                }
                if let Some(snap) = self.terminals.snapshot(&session_id) {
                    last_emit = Instant::now();
                    let sent = tokio::select! {
                        biased;
                        () = effective_cancel.cancelled() => {
                            exit_reason = "session cancelled".to_owned();
                            false
                        }
                        res = events.send(CoreEvent::TerminalFrameUpdated {
                            session_id: session_id.clone(),
                            snapshot: snap,
                        }) => {
                            if res.is_err() {
                                exit_reason = "event channel closed".to_owned();
                                false
                            } else {
                                true
                            }
                        }
                    };
                    if !sent {
                        break;
                    }
                }
                if output_signal.is_closed() && !output_signal.take_dirty() {
                    break;
                }
            }
        } else {
            exit_reason = if effective_cancel.is_cancelled() {
                "session cancelled".to_owned()
            } else {
                "event channel closed".to_owned()
            };
        }

        let removed_ours = self.term_cancels.write().ok().is_some_and(|mut guard| {
            if matches!(guard.get(&session_id), Some((g, _, _)) if *g == term_gen) {
                if let Some((_, _, tok)) = guard.remove(&session_id) {
                    tok.cancel();
                }
                true
            } else {
                false
            }
        });
        if removed_ours {
            drop(self.terminals.close(&session_id).await);
        }
        drop(events.try_send(CoreEvent::TerminalClosed {
            session_id,
            exit_reason,
        }));
        Ok(())
    }

    async fn handle_poll_metrics(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let mut series: Vec<MetricsSeries> = Vec::new();
        let now_secs = current_epoch_ms() / 1_000;
        let start_secs = now_secs - 3_600;
        let ns_filter = namespace
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        // Freelens-compatible container selectors: use `container!="",container!="POD"`
        // WITHOUT `image!=""` because containerd / k0s / CRI-O cAdvisor metrics frequently
        // leave the `image` label empty.
        let pod_selector = match ns_filter {
            Some(ns) => format!(
                "namespace=\"{}\",container!=\"\",container!=\"POD\"",
                escape_promql_label_value(ns)
            ),
            None => "container!=\"\",container!=\"POD\"".to_owned(),
        };
        let cpu_pod_q = format!(
            "sum by (namespace, pod) (rate(container_cpu_usage_seconds_total{{{pod_selector}}}[5m])) * 1000"
        );
        let mem_pod_q = format!(
            "sum by (namespace, pod) (container_memory_working_set_bytes{{{pod_selector}}})"
        );
        let cpu_node_q =
            "sum by (node) (rate(container_cpu_usage_seconds_total{id=\"/\"}[5m])) * 1000";
        let cpu_node_fallback_q = "sum by (node) (rate(container_cpu_usage_seconds_total{container!=\"\",container!=\"POD\"}[5m])) * 1000";
        let mem_node_q = "sum by (node) (container_memory_working_set_bytes{id=\"/\"})";
        let mem_node_fallback_q = "sum by (node) (container_memory_working_set_bytes{container!=\"\",container!=\"POD\"})";

        // 1. Prefer configured External Prometheus (`T3-17`, `F-10.4`) querying per-Pod & per-Node
        //    CPU and Memory concurrently, normalized into canonical `pod:` / `node:` series IDs.
        if let Ok(session) = self.pool.session(&cluster_id)
            && let Some(ext) = session.external_prometheus()
        {
            let (ext_cpu_res, ext_mem_res, ext_ncpu_res, ext_nmem_res) = tokio::join!(
                ext.query_instant(&cpu_pod_q, MetricUnit::Millicores),
                ext.query_instant(&mem_pod_q, MetricUnit::Bytes),
                ext.query_instant(cpu_node_q, MetricUnit::Millicores),
                ext.query_instant(mem_node_q, MetricUnit::Bytes),
            );
            if let Ok(ext_cpu) = ext_cpu_res {
                series.extend(normalize_prometheus_usage_series(ext_cpu, true));
            }
            if let Ok(ext_mem) = ext_mem_res {
                series.extend(normalize_prometheus_usage_series(ext_mem, true));
            }
            let need_ncpu_fb = match ext_ncpu_res {
                Ok(v) if !v.is_empty() => {
                    series.extend(normalize_prometheus_usage_series(v, false));
                    false
                }
                _ => true,
            };
            let need_nmem_fb = match ext_nmem_res {
                Ok(v) if !v.is_empty() => {
                    series.extend(normalize_prometheus_usage_series(v, false));
                    false
                }
                _ => true,
            };
            if need_ncpu_fb || need_nmem_fb {
                let (fb_cpu, fb_mem) = tokio::join!(
                    async {
                        if need_ncpu_fb {
                            ext.query_instant(cpu_node_fallback_q, MetricUnit::Millicores)
                                .await
                                .ok()
                        } else {
                            None
                        }
                    },
                    async {
                        if need_nmem_fb {
                            ext.query_instant(mem_node_fallback_q, MetricUnit::Bytes)
                                .await
                                .ok()
                        } else {
                            None
                        }
                    },
                );
                if let Some(ext_ncpu) = fb_cpu {
                    series.extend(normalize_prometheus_usage_series(ext_ncpu, false));
                }
                if let Some(ext_nmem) = fb_mem {
                    series.extend(normalize_prometheus_usage_series(ext_nmem, false));
                }
            }
        }

        // 2. Poll Kubernetes Metrics Server (`PodMetrics` + `NodeMetrics`).
        match self.pool.poll_metrics(&cluster_id, ns_filter).await {
            Ok(ms_series) => {
                if !ms_series.is_empty() {
                    series.extend(ms_series);
                }
            }
            Err(err) => {
                tracing::warn!(cluster = %cluster_id, error = %err, "metrics poll failed");
            }
        }

        // 3. Fall back to in-cluster discovered Prometheus whenever per-Pod metrics are still
        //    missing (e.g., clusters without metrics-server running `kube-prometheus-stack`),
        //    fetching BOTH per-Pod/per-Node instant usage AND cluster-total range sparklines concurrently.
        let has_pod_metrics = series.iter().any(|s| s.id.starts_with("pod:"));
        let has_node_metrics = series.iter().any(|s| s.id.starts_with("node:"));
        if (!has_pod_metrics || !has_node_metrics)
            && let Ok(Some(prom_svc)) = self.pool.discover_prometheus(&cluster_id).await
        {
            let (pod_cpu_opt, pod_mem_opt, node_cpu_opt, node_mem_opt, cpu_rng_res, mem_rng_res) = tokio::join!(
                async {
                    if !has_pod_metrics {
                        self.pool
                            .query_prometheus_instant(
                                &cluster_id,
                                &prom_svc,
                                &cpu_pod_q,
                                MetricUnit::Millicores,
                            )
                            .await
                            .ok()
                    } else {
                        None
                    }
                },
                async {
                    if !has_pod_metrics {
                        self.pool
                            .query_prometheus_instant(
                                &cluster_id,
                                &prom_svc,
                                &mem_pod_q,
                                MetricUnit::Bytes,
                            )
                            .await
                            .ok()
                    } else {
                        None
                    }
                },
                async {
                    if !has_node_metrics {
                        let v = self
                            .pool
                            .query_prometheus_instant(
                                &cluster_id,
                                &prom_svc,
                                cpu_node_q,
                                MetricUnit::Millicores,
                            )
                            .await
                            .unwrap_or_default();
                        if v.is_empty() {
                            self.pool
                                .query_prometheus_instant(
                                    &cluster_id,
                                    &prom_svc,
                                    cpu_node_fallback_q,
                                    MetricUnit::Millicores,
                                )
                                .await
                                .unwrap_or_default()
                        } else {
                            v
                        }
                    } else {
                        Vec::new()
                    }
                },
                async {
                    if !has_node_metrics {
                        let v = self
                            .pool
                            .query_prometheus_instant(
                                &cluster_id,
                                &prom_svc,
                                mem_node_q,
                                MetricUnit::Bytes,
                            )
                            .await
                            .unwrap_or_default();
                        if v.is_empty() {
                            self.pool
                                .query_prometheus_instant(
                                    &cluster_id,
                                    &prom_svc,
                                    mem_node_fallback_q,
                                    MetricUnit::Bytes,
                                )
                                .await
                                .unwrap_or_default()
                        } else {
                            v
                        }
                    } else {
                        Vec::new()
                    }
                },
                self.pool.query_prometheus_range(
                    &cluster_id,
                    &prom_svc,
                    "sum(rate(container_cpu_usage_seconds_total{container!=\"\",container!=\"POD\"}[5m])) * 1000",
                    start_secs,
                    now_secs,
                    60,
                    MetricUnit::Millicores,
                ),
                self.pool.query_prometheus_range(
                    &cluster_id,
                    &prom_svc,
                    "sum(container_memory_working_set_bytes{container!=\"\",container!=\"POD\"})",
                    start_secs,
                    now_secs,
                    60,
                    MetricUnit::Bytes,
                ),
            );
            if let Some(prom_cpu) = pod_cpu_opt {
                series.extend(normalize_prometheus_usage_series(prom_cpu, true));
            }
            if let Some(prom_mem) = pod_mem_opt {
                series.extend(normalize_prometheus_usage_series(prom_mem, true));
            }
            if !node_cpu_opt.is_empty() {
                series.extend(normalize_prometheus_usage_series(node_cpu_opt, false));
            }
            if !node_mem_opt.is_empty() {
                series.extend(normalize_prometheus_usage_series(node_mem_opt, false));
            }
            if let Ok(prom_cpu_range) = cpu_rng_res {
                series.extend(prom_cpu_range);
            }
            if let Ok(prom_mem_range) = mem_rng_res {
                series.extend(prom_mem_range);
            }
        }

        let series =
            self.merge_and_store_metrics_with_scope(&cluster_id, series, ns_filter.is_none());
        // Hydrate PodMetrics & NodeMetrics onto cached `snapshot.resources_by_kind` (`T3-17`).
        let mut cached_nodes: Vec<String> = Vec::new();
        let shard = self.snapshot_shard(&cluster_id);
        if let Ok(mut entry) = shard.write() {
            hydrate_metrics_onto_snapshot(&mut entry.snapshot, &series, ns_filter);
            cached_nodes = entry
                .snapshot
                .resources_by_kind
                .iter()
                .filter(|(k, _)| k.ends_with("/Node"))
                .flat_map(|(_, rows)| rows.iter())
                .map(|r| r.key.name.clone())
                .take(32)
                .collect();
        }
        drop(
            events
                .send(CoreEvent::MetricsUpdated {
                    cluster_id: cluster_id.clone(),
                    series,
                })
                .await,
        );

        // Best-effort read-only scrape of kubelet `/stats/summary` for cached Nodes.
        // Probe node 0 first to preserve immediate RBAC-403 short-circuit, then fan out remaining
        // nodes with bounded concurrency (`Semaphore(6)`).
        if !cached_nodes.is_empty() && self.pool.session(&cluster_id).is_ok() {
            let mut iter = cached_nodes.into_iter();
            let first_node = iter.next();
            let mut rbac_denied = false;
            if let Some(node_name) = first_node {
                match self
                    .pool
                    .fetch_kubelet_node_stats(&cluster_id, &node_name)
                    .await
                {
                    Ok(stats) => {
                        drop(events.try_send(CoreEvent::KubeletNodeStatsReady(Box::new(stats))));
                    }
                    Err(err) if err.kind == clustivo_types::ErrorKind::Forbidden => {
                        rbac_denied = true;
                        tracing::debug!(
                            cluster = %cluster_id,
                            node = %node_name,
                            "kubelet stats/summary denied (403); falling back to ephemeral-storage"
                        );
                        let fallback = clustivo_types::KubeletNodeStats {
                            cluster_id: cluster_id.clone(),
                            node_name,
                            stats_unavailable_reason: Some(
                                "RBAC denied (nodes/proxy GET)".to_owned(),
                            ),
                            collected_at_epoch_ms: crate::real_helpers::current_epoch_ms(),
                            ..clustivo_types::KubeletNodeStats::default()
                        };
                        drop(events.try_send(CoreEvent::KubeletNodeStatsReady(Box::new(fallback))));
                    }
                    Err(err) => {
                        tracing::debug!(
                            cluster = %cluster_id,
                            node = %node_name,
                            kind = ?err.kind,
                            "kubelet stats/summary unavailable during metrics poll"
                        );
                    }
                }
            }
            if rbac_denied {
                for node_name in iter {
                    let fallback = clustivo_types::KubeletNodeStats {
                        cluster_id: cluster_id.clone(),
                        node_name,
                        stats_unavailable_reason: Some("RBAC denied (nodes/proxy GET)".to_owned()),
                        collected_at_epoch_ms: crate::real_helpers::current_epoch_ms(),
                        ..clustivo_types::KubeletNodeStats::default()
                    };
                    drop(events.try_send(CoreEvent::KubeletNodeStatsReady(Box::new(fallback))));
                }
            } else {
                const KUBELET_STATS_CONCURRENCY: usize = 6;
                let sem = Arc::new(tokio::sync::Semaphore::new(KUBELET_STATS_CONCURRENCY));
                let mut join_set = tokio::task::JoinSet::new();
                for node_name in iter {
                    let pool = Arc::clone(&self.pool);
                    let cid = cluster_id.clone();
                    let ev_tx = events.clone();
                    let sem_c = Arc::clone(&sem);
                    join_set.spawn(async move {
                        let Ok(_permit) = sem_c.acquire_owned().await else {
                            return;
                        };
                        match pool.fetch_kubelet_node_stats(&cid, &node_name).await {
                            Ok(stats) => {
                                drop(
                                    ev_tx.try_send(CoreEvent::KubeletNodeStatsReady(Box::new(
                                        stats,
                                    ))),
                                );
                            }
                            Err(err) => {
                                let is_forbidden = err.kind == clustivo_types::ErrorKind::Forbidden;
                                tracing::debug!(
                                    cluster = %cid,
                                    node = %node_name,
                                    kind = ?err.kind,
                                    "kubelet stats/summary unavailable during metrics poll"
                                );
                                if is_forbidden {
                                    let fallback = clustivo_types::KubeletNodeStats {
                                        cluster_id: cid,
                                        node_name,
                                        stats_unavailable_reason: Some(
                                            "RBAC denied (nodes/proxy GET)".to_owned(),
                                        ),
                                        collected_at_epoch_ms:
                                            crate::real_helpers::current_epoch_ms(),
                                        ..clustivo_types::KubeletNodeStats::default()
                                    };
                                    drop(ev_tx.try_send(CoreEvent::KubeletNodeStatsReady(
                                        Box::new(fallback),
                                    )));
                                }
                            }
                        }
                    });
                }
                while join_set.join_next().await.is_some() {}
            }
        }
        Ok(())
    }

    async fn handle_reauth_cluster(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), AppError> {
        let mut last_hint: Option<clustivo_k8s::DeviceCodeHint> = None;
        let events_tx = events.clone();
        let cid_cb = cluster_id.clone();
        let outcome = self
            .pool
            .wait_for_interactive_sign_in(
                &cluster_id,
                clustivo_k8s::MAX_INTERACTIVE_EXEC_WAIT,
                cancel.clone(),
                move |progress| {
                    if let Some(hint) = progress.device_code
                        && last_hint.as_ref() != Some(&hint)
                    {
                        let msg = match &hint.user_code {
                            Some(code) => format!(
                                "Open {} and enter code {} to complete sign-in",
                                hint.verification_url, code
                            ),
                            None => {
                                format!("Open {} to complete sign-in", hint.verification_url)
                            }
                        };
                        last_hint = Some(hint);
                        drop(events_tx.try_send(CoreEvent::ClusterStateChanged {
                            cluster_id: cid_cb.clone(),
                            state: ClusterConnectionState::SignInNeeded(msg),
                            version: None,
                        }));
                    }
                },
            )
            .await;

        match outcome {
            Ok(_) => {
                // Skip redundant exec preflight right after interactive sign-in succeeded (`T3-33`).
                self.handle_connect_cluster_with_options(cluster_id, events, &cancel, true)
                    .await
            }
            Err(err) => {
                if err.kind != clustivo_types::ErrorKind::Cancelled {
                    let state = if is_sign_in_error(&err) {
                        ClusterConnectionState::SignInNeeded(
                            err.detail.clone().unwrap_or_else(|| err.message.clone()),
                        )
                    } else {
                        ClusterConnectionState::Error(err.message.clone())
                    };
                    drop(
                        events
                            .send(CoreEvent::ClusterStateChanged {
                                cluster_id,
                                state,
                                version: None,
                            })
                            .await,
                    );
                }
                Err(err)
            }
        }
    }

    async fn handle_save_config(
        &self,
        mut next_cfg: AppConfig,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        // Never persist plaintext web server bearer tokens to config.toml or retain them in AppConfig (`DR-10`).
        next_cfg.web_server.auth_token = None;
        let prev_cfg = self.config();
        let kubeconfig_paths_changed = prev_cfg.kubeconfig_paths != next_cfg.kubeconfig_paths;
        let paths = self.paths.clone();
        let cfg_save = next_cfg.clone();
        tokio::task::spawn_blocking(move || save_config_atomic(&paths, &cfg_save))
            .await
            .map_err(|e| AppError::internal(format!("save_config task failed: {e}")))??;
        let mut affected: HashSet<ClusterId> = prev_cfg.cluster_overrides.keys().cloned().collect();
        affected.extend(next_cfg.cluster_overrides.keys().cloned());
        for cid in &affected {
            self.apply_cluster_ca_bundle_override(cid, &next_cfg);
            if let Ok(session) = self.pool.session(cid)
                && let Some(ov) = next_cfg.cluster_overrides.get(cid)
                && !ov.pinned_gvks.is_empty()
            {
                session.discovery.merge_pinned_gvks(&ov.pinned_gvks);
            }
        }
        self.replace_in_memory_config(next_cfg);
        if kubeconfig_paths_changed {
            // Restart kubeconfig watcher (if active) and trigger catalog reload (`T3-08`).
            let watcher_tx = self
                .kubeconfig_watcher_events
                .read()
                .ok()
                .and_then(|g| g.clone());
            if let Some(tx) = watcher_tx {
                self.start_kubeconfig_watcher(tx);
            }
            drop(self.handle_reload_kubeconfigs(events).await);
        }
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "save_config".to_owned(),
                    summary: "Configuration saved".to_owned(),
                })
                .await,
        );
        Ok(())
    }

    async fn cleanup_cluster_resources(&self, cluster_id: &ClusterId) {
        if let Ok(mut guard) = self.watch_cancels.write() {
            let keys: Vec<(ClusterId, String)> = guard
                .keys()
                .filter(|(cid, _)| cid == cluster_id)
                .cloned()
                .collect();
            for k in keys {
                if let Some((_, tok)) = guard.remove(&k) {
                    tok.cancel();
                }
            }
        }

        // Cancel & stop matching port-forwards (`CONC-06`).
        let pf_ids: Vec<PortForwardId> = self
            .pf_cancels
            .write()
            .ok()
            .map(|mut guard| {
                let ids: Vec<PortForwardId> = guard
                    .iter()
                    .filter(|(_, entry)| &entry.cluster_id == cluster_id)
                    .map(|(id, _)| id.clone())
                    .collect();
                for id in &ids {
                    if let Some(entry) = guard.remove(id) {
                        entry.cancel.cancel();
                    }
                }
                ids
            })
            .unwrap_or_default();
        if let Ok(mut statuses) = self.pf_statuses.write() {
            for id in &pf_ids {
                statuses.remove(id);
            }
        }
        for id in &pf_ids {
            drop(self.pool.stop_port_forward(id).await);
        }

        // Cancel & free matching log streams and buffers — both active (`log_cancels`) and
        // completed (`log_streams`) — so DisconnectCluster never leaks 64 MiB/stream (`CONC-06`, `CONC-13`).
        let mut log_ids: HashSet<LogStreamId> = self
            .log_cancels
            .write()
            .ok()
            .map(|mut guard| {
                let ids: Vec<LogStreamId> = guard
                    .iter()
                    .filter(|(_, (_, cid_opt, _))| cid_opt.as_ref() == Some(cluster_id))
                    .map(|(id, _)| id.clone())
                    .collect();
                for id in &ids {
                    if let Some((_, _, tok)) = guard.remove(id) {
                        tok.cancel();
                    }
                }
                ids.into_iter().collect()
            })
            .unwrap_or_default();
        if let Ok(mut map) = self.log_streams.write() {
            for ((cid, _, _), sid) in map.iter() {
                if cid == cluster_id {
                    log_ids.insert(sid.clone());
                }
            }
            map.retain(|(cid, _, _), sid| cid != cluster_id && !log_ids.contains(sid));
        }
        if let Ok(mut cmap) = self.cluster_log_streams.write() {
            if let Some(extra_sids) = cmap.remove(cluster_id) {
                log_ids.extend(extra_sids);
            }
            for set in cmap.values_mut() {
                set.retain(|sid| !log_ids.contains(sid));
            }
            cmap.retain(|_, set| !set.is_empty());
        }
        for sid in &log_ids {
            self.logs.remove_stream(sid);
        }

        // Cancel & close matching terminal sessions (`CONC-06`).
        let term_ids: Vec<TerminalSessionId> = self
            .term_cancels
            .write()
            .ok()
            .map(|mut guard| {
                let ids: Vec<TerminalSessionId> = guard
                    .iter()
                    .filter(|(_, (_, cid_opt, _))| cid_opt.as_ref() == Some(cluster_id))
                    .map(|(id, _)| id.clone())
                    .collect();
                for id in &ids {
                    if let Some((_, _, tok)) = guard.remove(id) {
                        tok.cancel();
                    }
                }
                ids
            })
            .unwrap_or_default();
        for sid in &term_ids {
            drop(self.terminals.close(sid).await);
        }

        // Cancel matching Hubble flow bridges, runtime security streams, and Break-Glass timers.
        if let Ok(mut guard) = self.hubble_bridges.write()
            && let Some((_, tok)) = guard.remove(cluster_id)
        {
            tok.cancel();
        }
        if let Ok(mut guard) = self.runtime_stream_cancels.write()
            && let Some((_, tok)) = guard.remove(cluster_id)
        {
            tok.cancel();
        }
        if let Ok(mut guard) = self.break_glass_timers.write()
            && let Some((_, tok)) = guard.remove(cluster_id)
        {
            tok.cancel();
        }
        let _ = self.break_glass.revoke(cluster_id);
        let _ = self.impersonation.clear(cluster_id);
        drop(self.pool.clear_session_impersonation(cluster_id));
        self.runtime_alerts.clear_cluster(cluster_id);

        // Delete matching privileged debug pods BEFORE disconnecting the cluster API client (`CONC-06`).
        let debug_pods: Vec<DebugPodCleanup> = self
            .debug_pods
            .write()
            .ok()
            .map(|mut guard| guard.take_cluster_pods(cluster_id))
            .unwrap_or_default();
        for dp in &debug_pods {
            self.delete_debug_pod(dp).await;
        }
        // A terminal-session teardown may have removed its own registry entry and still be
        // deleting the same privileged pod; wait for it so `DisconnectCluster` never returns
        // with a live debug pod (`CONC-06`).
        self.await_debug_pod_deletes(cluster_id, Duration::from_secs(15))
            .await;

        // Evict per-cluster snapshots and feature caches so disconnecting large clusters
        // actually reclaims memory instead of leaking for process lifetime.
        if let Ok(mut guard) = self.snapshots.write() {
            guard.remove(cluster_id);
        }
        if let Ok(mut guard) = self.helm_cache.write() {
            guard.remove(cluster_id);
        }
        if let Ok(mut guard) = self.security_cache.write() {
            guard.remove(cluster_id);
        }
        if let Ok(mut guard) = self.metrics_cache.write() {
            guard.remove(cluster_id);
        }
        if let Ok(mut guard) = self.optimization_plans.write() {
            guard.remove(cluster_id);
        }
    }

    async fn execute_inner(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), AppError> {
        self.maybe_run_sqlite_maintenance();
        self.prune_and_audit_expired_break_glass(Some(&events))
            .await;
        let current_cfg = self.config();
        let cluster_aliases = cmd
            .target_cluster_id()
            .map(|cid| self.accepted_cluster_aliases(cid))
            .unwrap_or_default();
        let alias_refs: Vec<&str> = cluster_aliases.iter().map(String::as_str).collect();
        if let Err(err) = SafetyGuard::check_command_full(
            &cmd,
            &current_cfg,
            &self.break_glass,
            &self.impersonation,
            current_epoch_ms(),
            &alias_refs,
        ) {
            drop(
                self.audit_mutation_async(&cmd, &format!("BLOCKED: {}", err.message))
                    .await,
            );
            return Err(err);
        }

        match cmd {
            CoreCommand::ReloadKubeconfigs => self.handle_reload_kubeconfigs(&events).await,
            CoreCommand::ConnectCluster { cluster_id } => {
                if SafetyGuard::is_replay_cluster_id(&cluster_id) {
                    self.handle_replay_connect_cluster(&cluster_id, &events)
                        .await
                } else {
                    self.handle_connect_cluster(cluster_id, &events, &cancel)
                        .await
                }
            }
            CoreCommand::DisconnectCluster { cluster_id } => {
                if SafetyGuard::is_replay_cluster_id(&cluster_id) {
                    return self
                        .handle_replay_disconnect_cluster(&cluster_id, &events)
                        .await;
                }
                self.cleanup_cluster_resources(&cluster_id).await;
                if let Ok(mut guard) = self.connected_clusters.write() {
                    guard.remove(&cluster_id);
                }
                self.pool.disconnect(&cluster_id).await?;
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
                self.handle_reauth_cluster(cluster_id, &events, cancel)
                    .await
            }
            CoreCommand::ProbeControlPlane { cluster_id } => {
                let health = self.pool.probe_control_plane(&cluster_id).await?;
                let shard = self.snapshot_shard(&cluster_id);
                if let Ok(mut entry) = shard.write() {
                    entry.snapshot.control_plane = Some(health.clone());
                    entry.snapshot.server_version = Some(health.version.clone());
                }
                let version_for_skew = health.version.clone();
                drop(
                    events
                        .send(CoreEvent::ControlPlaneUpdated {
                            cluster_id: cluster_id.clone(),
                            health,
                        })
                        .await,
                );
                // Check kubectl & helm version skew cleanly during cluster diagnostics (`T3-16`).
                self.check_cli_version_skew(&cluster_id, &version_for_skew, &events)
                    .await;
                Ok(())
            }
            CoreCommand::EvaluateRbac {
                cluster_id,
                namespace,
            } => {
                let summary = self
                    .pool
                    .evaluate_rbac(&cluster_id, namespace.as_deref())
                    .await?;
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
                let mut live_cluster_ids = Vec::with_capacity(cluster_ids.len());
                for cid in cluster_ids {
                    if SafetyGuard::is_replay_cluster_id(&cid) {
                        self.handle_replay_watch_resource_kind(
                            &cid,
                            &kind,
                            namespace.as_deref(),
                            if namespaces.is_empty() {
                                None
                            } else {
                                Some(namespaces.as_slice())
                            },
                            &events,
                        )
                        .await?;
                    } else {
                        live_cluster_ids.push(cid);
                    }
                }
                if live_cluster_ids.is_empty() {
                    return Ok(());
                }
                self.handle_watch_resource_kind(
                    live_cluster_ids,
                    kind,
                    namespace,
                    namespaces,
                    &events,
                    &cancel,
                )
                .await
            }
            CoreCommand::UnwatchResourceKind { cluster_id, kind } => {
                let kind_key = kind.canonical_key();
                if let Ok(mut guard) = self.watch_cancels.write()
                    && let Some((_, tok)) = guard.remove(&(cluster_id.clone(), kind_key.clone()))
                {
                    tok.cancel();
                }
                self.pool.unwatch_resource_kind(&cluster_id, &kind, None)?;
                if !is_core_retained_kind(&kind) {
                    let shard = self
                        .snapshots
                        .read()
                        .ok()
                        .and_then(|g| g.get(&cluster_id).cloned());
                    if let Some(shard) = shard
                        && let Ok(mut entry) = shard.write()
                    {
                        entry.snapshot.resources_by_kind.remove(&kind_key);
                        entry.uid_index.remove(&kind_key);
                    }
                }
                Ok(())
            }
            CoreCommand::FetchResourceFull {
                key,
                strip_managed_fields,
            } => {
                if SafetyGuard::is_replay_cluster_id(&key.cluster_id) {
                    return self
                        .handle_replay_fetch_resource_full(key, strip_managed_fields, &events)
                        .await;
                }
                let (mut yaml, mut raw_json) = self
                    .pool
                    .fetch_resource_yaml(&key, strip_managed_fields)
                    .await?;
                if key.kind.group.is_empty() && key.kind.kind == "Secret" {
                    raw_json = SafetyGuard::redact_json_secrets(&raw_json);
                    yaml = json_to_yaml(&raw_json)
                        .unwrap_or_else(|_| SafetyGuard::redact_yaml_secrets(&yaml));
                }
                let (used_by, triage, provenance) = self.with_snapshot(&key.cluster_id, |snap| {
                    let used_by = compute_used_by_refs(snap, &key);
                    let triage = if key.kind.kind == "Pod" {
                        let events_for_pod =
                            cached_events_for_pod(snap, key.namespace.as_deref(), &key.name);
                        let temp_record = ResourceRecord {
                            key: key.clone(),
                            status_phase: raw_json
                                .pointer("/status/phase")
                                .and_then(Value::as_str)
                                .unwrap_or("Unknown")
                                .to_owned(),
                            summary_json: Some(Arc::new(raw_json.clone())),
                            ..ResourceRecord::default()
                        };
                        triage_pod_with_events(&temp_record, &events_for_pod)
                    } else {
                        None
                    };
                    let provenance =
                        clustivo_analysis::trace_gitops_provenance(snap, &key, Some(&raw_json));
                    (used_by, triage, provenance)
                });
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
                drop(
                    events
                        .send(CoreEvent::GitOpsProvenanceReady {
                            key: Box::new(prov_key),
                            chain: Box::new(provenance),
                        })
                        .await,
                );
                Ok(())
            }
            CoreCommand::DiffResources {
                left,
                right,
                strip_volatile,
            } => {
                let left = *left;
                let right = *right;
                let (mut left_yaml, left_json) =
                    if SafetyGuard::is_replay_cluster_id(&left.cluster_id) {
                        self.fetch_replay_resource_yaml(&left, strip_volatile)?
                    } else {
                        self.pool.fetch_resource_yaml(&left, strip_volatile).await?
                    };
                let (mut right_yaml, right_json) =
                    if SafetyGuard::is_replay_cluster_id(&right.cluster_id) {
                        self.fetch_replay_resource_yaml(&right, strip_volatile)?
                    } else {
                        self.pool
                            .fetch_resource_yaml(&right, strip_volatile)
                            .await?
                    };
                if left.kind.kind == "Secret" {
                    left_yaml = json_to_yaml(&SafetyGuard::redact_json_secrets(&left_json))
                        .unwrap_or_else(|_| SafetyGuard::redact_yaml_secrets(&left_yaml));
                }
                if right.kind.kind == "Secret" {
                    right_yaml = json_to_yaml(&SafetyGuard::redact_json_secrets(&right_json))
                        .unwrap_or_else(|_| SafetyGuard::redact_yaml_secrets(&right_yaml));
                }
                if strip_volatile {
                    left_yaml = strip_neat_gitops_yaml(&left_yaml)
                        .unwrap_or_else(|_| strip_volatile_yaml_fields(&left_yaml));
                    right_yaml = strip_neat_gitops_yaml(&right_yaml)
                        .unwrap_or_else(|_| strip_volatile_yaml_fields(&right_yaml));
                }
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
                            left_yaml,
                            right_yaml,
                        })
                        .await,
                );
                Ok(())
            }
            CoreCommand::DryRunApplyYaml { cluster_id, yaml } => {
                let diff_left = self
                    .fetch_live_yaml_for_manifest_diff(&cluster_id, &yaml, true)
                    .await
                    .unwrap_or_default();
                match self.pool.apply_yaml(&cluster_id, &yaml, true, false).await {
                    Ok(outcome) => {
                        let safe_right = SafetyGuard::redact_yaml_secrets(&outcome.resulting_yaml);
                        drop(
                            events
                                .send(CoreEvent::DryRunResult {
                                    cluster_id,
                                    ok: true,
                                    diff_left,
                                    diff_right: safe_right,
                                    warnings: outcome.warnings,
                                    error: None,
                                })
                                .await,
                        );
                    }
                    Err(err) => {
                        drop(
                            events
                                .send(CoreEvent::DryRunResult {
                                    cluster_id,
                                    ok: false,
                                    diff_left,
                                    diff_right: SafetyGuard::redact_yaml_secrets(&yaml),
                                    warnings: Vec::new(),
                                    error: Some(err.message),
                                })
                                .await,
                        );
                    }
                }
                Ok(())
            }
            ref apply_cmd @ CoreCommand::ApplyYaml {
                ref cluster_id,
                ref yaml,
                force_conflicts,
                ..
            } => {
                let before_yaml = self
                    .fetch_live_yaml_for_manifest_diff(cluster_id, yaml, true)
                    .await;
                let outcome = self
                    .pool
                    .apply_yaml(cluster_id, yaml, false, force_conflicts)
                    .await?;
                let summary = format!("Applied {}", outcome.applied_objects.join(", "));
                let after_yaml = if outcome.resulting_yaml.trim().is_empty() {
                    yaml.as_str()
                } else {
                    outcome.resulting_yaml.as_str()
                };
                drop(
                    self.audit_mutation_with_diff_async(
                        apply_cmd,
                        &summary,
                        before_yaml.as_deref(),
                        Some(after_yaml),
                    )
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
                let prev_replicas = self.cached_workload_replicas(key);
                let applied = self.pool.scale_workload(key, replicas).await?;
                let summary = format!("Scaled {} to {applied} replicas", key.display_qualified());
                let before_str = format!(
                    "spec:\n  replicas: {}\n",
                    prev_replicas.map_or_else(|| "unknown".to_owned(), |r| r.to_string())
                );
                let after_str = format!("spec:\n  replicas: {applied}\n");
                drop(
                    self.audit_mutation_with_diff_async(
                        scale_cmd,
                        &summary,
                        Some(&before_str),
                        Some(&after_str),
                    )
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
                let ts = self.pool.rollout_restart(key).await?;
                let summary = format!(
                    "Rollout restart triggered on {} ({ts})",
                    key.display_qualified()
                );
                drop(self.audit_mutation_async(restart_cmd, &summary).await);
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
                self.pool.delete_resource(key, force).await?;
                let summary = format!(
                    "{} {} {}",
                    if force { "Force-deleted" } else { "Deleted" },
                    key.kind.kind,
                    key.display_qualified()
                );
                drop(self.audit_mutation_async(del_cmd, &summary).await);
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
                self.pool.force_finalize(key).await?;
                let summary = format!("Stripped finalizers on {}", key.display_qualified());
                drop(self.audit_mutation_async(fin_cmd, &summary).await);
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
                let entries = self.pool.reveal_secret_entries(&key).await?;
                let (decoded_keys, raw_base64, binary_keys) =
                    decoded_secret_entries_to_event_fields(&entries);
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
                    return self.handle_replay_start_log_stream(&spec, &events).await;
                }
                // Validate connected session BEFORE spawning `fwd` or mutating `log_cancels` (`CONC-13`).
                let session = self.pool.session(&spec.cluster_id)?;
                let stream_id = spec.stream_id.clone();
                let log_gen = self.log_gen_seq.fetch_add(1, Ordering::AcqRel) + 1;
                let child_cancel = cancel.child_token();
                if let Ok(mut guard) = self.log_cancels.write()
                    && let Some((_, _, prev)) = guard.insert(
                        stream_id.clone(),
                        (log_gen, Some(spec.cluster_id.clone()), child_cancel.clone()),
                    )
                {
                    prev.cancel();
                }
                self.register_cluster_log_stream(&spec.cluster_id, &stream_id);
                for extra_cid in &spec.additional_cluster_ids {
                    self.register_cluster_log_stream(extra_cid, &stream_id);
                }
                let (log_tx, mut log_rx) = mpsc::channel::<LogChunk>(64);
                let forward_tx = events.clone();
                let stream_id_fwd = stream_id.clone();
                let cancel_fwd = child_cancel.clone();
                let logs_fwd = Arc::clone(&self.logs);
                let log_streams_fwd = Arc::clone(&self.log_streams);
                let cluster_log_streams_fwd = Arc::clone(&self.cluster_log_streams);
                let log_cluster_id = spec.cluster_id.clone();
                let log_namespace = spec.namespace.clone();
                let mut fwd = tokio::spawn(async move {
                    let mut registered_pods: HashSet<String> = HashSet::new();
                    let mut terminated_pods: HashSet<String> = HashSet::new();
                    while let Some(mut chunk) = tokio::select! {
                        biased;
                        () = cancel_fwd.cancelled() => None,
                        item = log_rx.recv() => item,
                    } {
                        for line in &mut chunk.lines {
                            // Enrich every live log line with stripped plain text, ANSI SGR spans,
                            // and deterministic `(pod, container)` color index (`T3-07`, `F-07.2`).
                            let source_raw = line.raw_or_plain();
                            let body_raw = strip_leading_rfc3339_timestamp(
                                source_raw,
                                line.timestamp_rfc3339.as_deref(),
                            );
                            if line.spans.is_empty() && !body_raw.as_bytes().contains(&0x1b) {
                                if body_raw.len() != line.plain_text.len()
                                    || line.plain_text != body_raw
                                {
                                    line.plain_text = body_raw.to_owned();
                                }
                                line.raw_text = None;
                            } else {
                                let (plain, spans) = strip_and_parse_ansi(body_raw);
                                line.raw_text = if body_raw == plain {
                                    None
                                } else {
                                    Some(body_raw.into())
                                };
                                line.plain_text = plain;
                                line.spans = spans;
                            }
                            line.pod_color_index =
                                color_index_for_pod(&line.pod_name, &line.container_name);

                            if line.pod_terminated {
                                terminated_pods.insert(line.pod_name.to_string());
                            }
                            if !registered_pods.contains(line.pod_name.as_ref()) {
                                registered_pods.insert(line.pod_name.to_string());
                                let displaced = log_streams_fwd.write().ok().and_then(|mut map| {
                                    let prev = map.insert(
                                        (
                                            log_cluster_id.clone(),
                                            log_namespace.clone(),
                                            line.pod_name.to_string(),
                                        ),
                                        stream_id_fwd.clone(),
                                    );
                                    prev.filter(|old| {
                                        old != &stream_id_fwd && !map.values().any(|s| s == old)
                                    })
                                });
                                if let Some(old_sid) = displaced {
                                    logs_fwd.remove_stream(&old_sid);
                                    if let Ok(mut cmap) = cluster_log_streams_fwd.write() {
                                        for set in cmap.values_mut() {
                                            set.remove(&old_sid);
                                        }
                                        cmap.retain(|_, set| !set.is_empty());
                                    }
                                }
                            }
                            logs_fwd.push_line(&stream_id_fwd, line.clone());
                        }
                        let sent = tokio::select! {
                            biased;
                            () = cancel_fwd.cancelled() => false,
                            res = forward_tx.send(CoreEvent::LogChunkReceived(chunk)) => res.is_ok(),
                        };
                        if !sent {
                            break;
                        }
                    }
                    // Prune stale `log_streams` entries for terminated pods once streaming ends.
                    if !terminated_pods.is_empty()
                        && let Ok(mut map) = log_streams_fwd.write()
                    {
                        for pod in &terminated_pods {
                            let key = (log_cluster_id.clone(), log_namespace.clone(), pod.clone());
                            if matches!(map.get(&key), Some(sid) if sid == &stream_id_fwd) {
                                map.remove(&key);
                            }
                        }
                    }
                });
                let use_rollout_watch = spec.follow
                    && spec.watch_rollout
                    && matches!(
                        spec.target,
                        LogTarget::Workload { .. } | LogTarget::LabelSelector(_)
                    );
                let primary_tx = log_tx.clone();
                let primary_fut = async {
                    if use_rollout_watch {
                        // Use bidirectional `link_cancellation` + RAII guard so bridge tasks never
                        // leak (`CONC-11`).
                        let (linked, _link_guard) =
                            link_cancellation(&session.cancel, &child_cancel);
                        stream_logs_watching_rollout(
                            session.effective_client(),
                            &session.discovery,
                            spec.clone(),
                            primary_tx,
                            linked,
                        )
                        .await
                    } else {
                        self.pool
                            .stream_logs(spec.clone(), primary_tx, child_cancel.clone())
                            .await
                    }
                };
                let result = if !spec.additional_cluster_ids.is_empty() {
                    let (res, ()) = tokio::join!(
                        primary_fut,
                        self.stream_additional_cluster_logs(&spec, log_tx, child_cancel.clone())
                    );
                    res
                } else {
                    let res = primary_fut.await;
                    drop(log_tx);
                    res
                };
                if tokio::time::timeout(Duration::from_secs(2), &mut fwd)
                    .await
                    .is_err()
                {
                    fwd.abort();
                }
                if let Ok(mut guard) = self.log_cancels.write()
                    && matches!(guard.get(&stream_id), Some((g, _, _)) if *g == log_gen)
                {
                    guard.remove(&stream_id);
                }
                result
            }
            CoreCommand::StopLogStream { stream_id } => {
                if let Ok(mut guard) = self.log_cancels.write()
                    && let Some((_, _, tok)) = guard.remove(&stream_id)
                {
                    tok.cancel();
                }
                self.unregister_log_stream(&stream_id);
                Ok(())
            }
            CoreCommand::OpenTerminal {
                session_id,
                target,
                size,
            } => {
                self.handle_open_terminal(session_id, target, size, &events, &cancel)
                    .await
            }
            CoreCommand::TerminalInput { session_id, data } => {
                match self.terminals.write_input(&session_id, &data).await {
                    Ok(()) => Ok(()),
                    Err(err) if Self::is_inactive_terminal_session_error(&err) => {
                        tracing::debug!(
                            session = %session_id.0,
                            message = %err.message,
                            "ignoring TerminalInput for inactive terminal session"
                        );
                        drop(
                            events
                                .send(CoreEvent::TerminalClosed {
                                    session_id,
                                    exit_reason: "session no longer active".to_owned(),
                                })
                                .await,
                        );
                        Ok(())
                    }
                    Err(err) => Err(err),
                }
            }
            CoreCommand::TerminalResize { session_id, size } => {
                match self.terminals.resize(&session_id, size).await {
                    Ok(()) => {
                        if let Some(snapshot) = self.terminals.snapshot(&session_id) {
                            drop(
                                events
                                    .send(CoreEvent::TerminalFrameUpdated {
                                        session_id,
                                        snapshot,
                                    })
                                    .await,
                            );
                        }
                        Ok(())
                    }
                    Err(err) if Self::is_inactive_terminal_session_error(&err) => {
                        tracing::debug!(
                            session = %session_id.0,
                            message = %err.message,
                            "ignoring TerminalResize for inactive terminal session"
                        );
                        drop(
                            events
                                .send(CoreEvent::TerminalClosed {
                                    session_id,
                                    exit_reason: "session no longer active".to_owned(),
                                })
                                .await,
                        );
                        Ok(())
                    }
                    Err(err) => Err(err),
                }
            }
            CoreCommand::CloseTerminal { session_id } => {
                if let Ok(mut guard) = self.term_cancels.write()
                    && let Some((_, _, tok)) = guard.remove(&session_id)
                {
                    tok.cancel();
                }
                if let Err(err) = self.terminals.close(&session_id).await {
                    if Self::is_inactive_terminal_session_error(&err) {
                        tracing::debug!(
                            session = %session_id.0,
                            message = %err.message,
                            "CloseTerminal on already-inactive terminal session"
                        );
                    } else {
                        return Err(err);
                    }
                }
                self.teardown_debug_pod_any(&session_id).await;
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
                let pf_id = spec.id.clone();
                let pf_gen = self.pf_gen_seq.fetch_add(1, Ordering::AcqRel) + 1;
                let daemon_detached = self.is_daemon_mode();
                let pf_cancel = if daemon_detached {
                    self.pf_root_cancel.child_token()
                } else {
                    cancel.child_token()
                };
                if let Ok(mut guard) = self.pf_cancels.write()
                    && let Some(prev) = guard.insert(
                        pf_id.clone(),
                        ActivePortForwardEntry {
                            gen_id: pf_gen,
                            cluster_id: spec.cluster_id.clone(),
                            spec: spec.clone(),
                            cancel: pf_cancel.clone(),
                        },
                    )
                {
                    prev.cancel.cancel();
                }
                let (pf_tx, mut pf_rx) = mpsc::channel::<PortForwardStatus>(32);
                if let Err(err) = self
                    .pool
                    .start_port_forward(spec.clone(), pf_tx, pf_cancel.clone())
                    .await
                {
                    if let Ok(mut guard) = self.pf_cancels.write()
                        && matches!(guard.get(&pf_id), Some(e) if e.gen_id == pf_gen)
                    {
                        guard.remove(&pf_id);
                    }
                    return Err(err);
                }
                // In daemon mode, emit the initial bound PortForwardStatus synchronously onto
                // `events` before `StartPortForward` completes `CommandDone`, then keep the
                // background monitor alive across client disconnect/reconnect via `event_observer`.
                if daemon_detached
                    && let Ok(Some(initial_status)) =
                        tokio::time::timeout(Duration::from_millis(50), pf_rx.recv()).await
                {
                    if let Ok(mut g) = self.pf_statuses.write() {
                        g.insert(pf_id.clone(), initial_status.clone());
                    }
                    drop(
                        events
                            .send(CoreEvent::PortForwardUpdated(Box::new(initial_status)))
                            .await,
                    );
                }
                // In daemon mode, do NOT retain a clone of the per-request `events` sender inside
                // the long-lived background loop — otherwise `DaemonServer`'s per-request forwarder
                // waits for its 2s drain timeout before sending `CommandDone`! Live updates flow
                // over `event_observer` -> `DaemonEventBus` instead.
                let ev_tx = (!daemon_detached).then(|| events.clone());
                let pf_cancels_bg = Arc::clone(&self.pf_cancels);
                let pf_statuses_bg = Arc::clone(&self.pf_statuses);
                let observer_bg = Arc::clone(&self.event_observer);
                let pf_id_bg = pf_id.clone();
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            biased;
                            () = pf_cancel.cancelled() => break,
                            item = pf_rx.recv() => {
                                let Some(status) = item else { break };
                                if let Ok(mut g) = pf_statuses_bg.write() {
                                    g.insert(pf_id_bg.clone(), status.clone());
                                }
                                let ev = CoreEvent::PortForwardUpdated(Box::new(status));
                                if let Some(ref tx) = ev_tx {
                                    let sent = tokio::select! {
                                        biased;
                                        () = pf_cancel.cancelled() => false,
                                        res = tx.send(ev) => res.is_ok(),
                                    };
                                    if !sent {
                                        break;
                                    }
                                } else if let Ok(obs_guard) = observer_bg.read()
                                    && let Some(obs) = obs_guard.as_ref()
                                {
                                    obs(&ev);
                                }
                            }
                        }
                    }
                    let is_current = if let Ok(mut guard) = pf_cancels_bg.write()
                        && matches!(guard.get(&pf_id_bg), Some(e) if e.gen_id == pf_gen)
                    {
                        guard.remove(&pf_id_bg);
                        true
                    } else {
                        false
                    };
                    if is_current && let Ok(mut g) = pf_statuses_bg.write() {
                        const MAX_RETAINED_ERROR_PFS: usize = 32;
                        match g.get(&pf_id_bg).map(|s| &s.state) {
                            Some(PortForwardState::Error(_)) => {
                                let mut err_ids: Vec<(i64, PortForwardId)> = g
                                    .iter()
                                    .filter(|(_, s)| matches!(s.state, PortForwardState::Error(_)))
                                    .map(|(id, s)| (s.started_at_epoch_ms, id.clone()))
                                    .collect();
                                if err_ids.len() > MAX_RETAINED_ERROR_PFS {
                                    err_ids
                                        .sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
                                    let excess = err_ids.len() - MAX_RETAINED_ERROR_PFS;
                                    for (_, old_id) in err_ids.into_iter().take(excess) {
                                        g.remove(&old_id);
                                    }
                                }
                            }
                            Some(
                                PortForwardState::Stopped
                                | PortForwardState::Starting
                                | PortForwardState::Active
                                | PortForwardState::Rebinding(_),
                            )
                            | None => {
                                g.remove(&pf_id_bg);
                            }
                        }
                    }
                });
                Ok(())
            }
            CoreCommand::StopPortForward { id } => {
                let removed_entry = self
                    .pf_cancels
                    .write()
                    .ok()
                    .and_then(|mut guard| guard.remove(&id));
                let stored_spec = removed_entry.as_ref().map(|e| e.spec.clone());
                if let Some(entry) = removed_entry {
                    entry.cancel.cancel();
                }
                match self.pool.stop_port_forward(&id).await {
                    Ok(()) => {}
                    Err(err) if err.kind == ErrorKind::NotFound => {
                        // Idempotent StopPortForward: tunnel already exited, failed to start, or
                        // Stop was double-clicked — clear stale state and return `Ok(())`.
                    }
                    Err(err) => return Err(err),
                }
                let known_status = self
                    .pf_statuses
                    .write()
                    .ok()
                    .and_then(|mut g| g.remove(&id));
                let stopped_status = known_status.or_else(|| {
                    stored_spec.map(|spec| PortForwardStatus {
                        spec,
                        bound_local_port: 0,
                        resolved_pod_name: None,
                        state: PortForwardState::Stopped,
                        active_connections: 0,
                        bytes_in: 0,
                        bytes_out: 0,
                        started_at_epoch_ms: current_epoch_ms(),
                        total_connections: 0,
                        failed_dials: 0,
                        tx_bytes_per_sec: 0,
                        rx_bytes_per_sec: 0,
                        last_error: None,
                    })
                });
                if let Some(mut status) = stopped_status {
                    status.state = PortForwardState::Stopped;
                    status.active_connections = 0;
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
                let releases = self
                    .list_helm_release_summaries(&cluster_id, namespace.as_deref())
                    .await?;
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
                let detail = self
                    .get_helm_release_detail(&cluster_id, &namespace, &name, revision)
                    .await?;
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
                let (from, to) = self
                    .get_helm_release_diff_pair(&cluster_id, &namespace, &name, from_rev, to_rev)
                    .await?;
                let diff = diff_helm_revisions(&from, &to);
                drop(
                    events
                        .send(CoreEvent::HelmRevisionDiffReady(Box::new(diff)))
                        .await,
                );
                Ok(())
            }
            CoreCommand::RunSanitizer { cluster_id } => {
                let snap = self.snapshot_or_empty(&cluster_id);
                let store = Arc::clone(&self.store);
                let cid_bg = cluster_id.clone();
                let report = tokio::task::spawn_blocking(move || {
                    let (suppressed_rule_ids, suppressed_targets) =
                        load_sanitizer_suppressions(&store, &cid_bg);
                    run_sanitizer_with_options(
                        &snap,
                        &SanitizerOptions {
                            now_epoch_ms: current_epoch_ms(),
                            tls_expiry_warn_days: 30,
                            suppressed_rule_ids,
                            suppressed_targets,
                        },
                    )
                })
                .await
                .map_err(|e| AppError::internal(format!("sanitizer task failed: {e}")))?;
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
                let snap = self.snapshot_or_empty(&cluster_id);
                let opts = TopologyOptions {
                    namespace,
                    layout,
                    hidden_kinds: hidden_kinds
                        .into_iter()
                        .collect::<HashSet<_>>()
                        .into_iter()
                        .collect(),
                    ego_center,
                    ego_hops,
                };
                let graph = tokio::task::spawn_blocking(move || build_topology(&snap, &opts))
                    .await
                    .map_err(|e| AppError::internal(format!("topology task failed: {e}")))?;
                drop(events.send(CoreEvent::TopologyReady(graph)).await);
                Ok(())
            }
            CoreCommand::BuildXRayTree {
                cluster_id,
                namespace,
                root,
            } => {
                let snap = self.snapshot_or_empty(&cluster_id);
                let roots = tokio::task::spawn_blocking(move || {
                    build_xray_tree(&snap, namespace.as_deref(), root.as_ref())
                })
                .await
                .map_err(|e| AppError::internal(format!("xray tree task failed: {e}")))?;
                drop(
                    events
                        .send(CoreEvent::XRayTreeReady { cluster_id, roots })
                        .await,
                );
                Ok(())
            }
            CoreCommand::ComputeCapacityMatrix { cluster_ids } => {
                let snaps: Vec<ClusterSnapshot> = if cluster_ids.is_empty() {
                    self.snapshot_map_clone().into_values().collect()
                } else {
                    cluster_ids
                        .iter()
                        .map(|cid| self.snapshot_or_empty(cid))
                        .collect()
                };
                let rows = tokio::task::spawn_blocking(move || {
                    let refs: Vec<&ClusterSnapshot> = snaps.iter().collect();
                    compute_capacity_matrix(&refs)
                })
                .await
                .map_err(|e| AppError::internal(format!("capacity matrix task failed: {e}")))?;
                drop(events.send(CoreEvent::CapacityMatrixReady { rows }).await);
                Ok(())
            }
            CoreCommand::ComputeReachability {
                cluster_id,
                namespace,
            } => {
                let snap = self.snapshot_or_empty(&cluster_id);
                let matrix =
                    tokio::task::spawn_blocking(move || compute_reachability(&snap, &namespace))
                        .await
                        .map_err(|e| {
                            AppError::internal(format!("reachability task failed: {e}"))
                        })?;
                drop(events.send(CoreEvent::ReachabilityReady(matrix)).await);
                Ok(())
            }
            CoreCommand::BuildRbacSubjectTree { cluster_id } => {
                let snap = self.snapshot_or_empty(&cluster_id);
                let tree = tokio::task::spawn_blocking(move || build_rbac_subject_tree(&snap))
                    .await
                    .map_err(|e| AppError::internal(format!("rbac tree task failed: {e}")))?;
                drop(events.send(CoreEvent::RbacSubjectTreeReady(tree)).await);
                Ok(())
            }
            CoreCommand::PollMetrics {
                cluster_id,
                namespace,
            } => {
                self.handle_poll_metrics(cluster_id, namespace, &events)
                    .await
            }
            CoreCommand::StoreNetworkProfileSecret { secret_ref, secret } => {
                let trimmed_ref = secret_ref.trim().to_owned();
                if trimmed_ref.is_empty() {
                    return Err(AppError::validation(
                        "network profile keychain secret_ref must not be empty",
                    ));
                }
                let raw = secret.expose_secret().to_owned();
                if raw.is_empty() {
                    return Err(AppError::validation(
                        "network profile secret must not be empty",
                    ));
                }
                let keychain = Arc::clone(&self.keychain);
                let ref_bg = trimmed_ref.clone();
                tokio::task::spawn_blocking(move || {
                    keychain.set_secret(CLUSTIVO_KEYCHAIN_SERVICE, &ref_bg, &raw)
                })
                .await
                .map_err(|e| AppError::internal(format!("keychain store task failed: {e}")))??;
                drop(
                    events
                        .send(CoreEvent::MutationCompleted {
                            action: "store_network_profile_secret".to_owned(),
                            summary: format!(
                                "Stored network profile credential for `{trimmed_ref}`"
                            ),
                        })
                        .await,
                );
                Ok(())
            }
            CoreCommand::SaveConfig(next_cfg) => self.handle_save_config(*next_cfg, &events).await,

            // --- Round 1 Extended Resources, Mutations & Node Operations ---
            CoreCommand::SweepAllResources { filter } => {
                if !filter.cluster_ids.is_empty()
                    && filter
                        .cluster_ids
                        .iter()
                        .all(SafetyGuard::is_replay_cluster_id)
                {
                    return self
                        .handle_replay_sweep_all_resources(&filter, &events)
                        .await;
                }
                self.handle_sweep_all_resources(filter, &events).await
            }
            CoreCommand::RunJsonPathQuery {
                cluster_id,
                kind,
                namespace,
                expression,
            } => {
                self.handle_run_jsonpath_query(cluster_id, kind, namespace, expression, &events)
                    .await
            }
            ref cmd_ref @ CoreCommand::RolloutPause { ref key } => {
                self.handle_rollout_pause(cmd_ref, key, &events).await
            }
            ref cmd_ref @ CoreCommand::RolloutResume { ref key } => {
                self.handle_rollout_resume(cmd_ref, key, &events).await
            }
            ref cmd_ref @ CoreCommand::RolloutRollback {
                ref key,
                to_revision,
            } => {
                self.handle_rollout_rollback(cmd_ref, key, to_revision, &events)
                    .await
            }
            ref cmd_ref @ CoreCommand::TriggerCronJob { ref key } => {
                self.handle_trigger_cronjob(cmd_ref, key, &events).await
            }
            ref cmd_ref @ CoreCommand::SuspendJobOrCronJob { ref key, suspend } => {
                self.handle_suspend_job_or_cronjob(cmd_ref, key, suspend, &events)
                    .await
            }
            ref cmd_ref @ CoreCommand::EvictPod {
                ref key,
                grace_period_seconds,
            } => {
                self.handle_evict_pod(cmd_ref, key, grace_period_seconds, &events)
                    .await
            }
            ref cmd_ref @ CoreCommand::ResizePvc {
                ref key,
                ref new_size,
            } => {
                self.handle_resize_pvc(cmd_ref, key, new_size, &events)
                    .await
            }
            ref cmd_ref @ CoreCommand::SetDefaultIngressClass { ref key } => {
                self.handle_set_default_ingress_class(cmd_ref, key, &events)
                    .await
            }
            ref cmd_ref @ CoreCommand::PatchSecretData {
                ref key,
                ref entries,
            } => {
                self.handle_patch_secret_data_cmd(cmd_ref, key, entries, &events)
                    .await
            }
            CoreCommand::CordonNode {
                cluster_id,
                node_name,
            } => {
                self.handle_cordon_node_cmd(&cluster_id, &node_name, true, &events)
                    .await
            }
            CoreCommand::UncordonNode {
                cluster_id,
                node_name,
            } => {
                self.handle_cordon_node_cmd(&cluster_id, &node_name, false, &events)
                    .await
            }
            CoreCommand::DrainNode {
                cluster_id,
                node_name,
                options,
                confirmation_name,
            } => {
                self.handle_drain_node_cmd(
                    &cluster_id,
                    &node_name,
                    &options,
                    confirmation_name.as_deref(),
                    &events,
                )
                .await
            }
            ref cmd_ref @ CoreCommand::PatchNodeTaintsLabels {
                ref cluster_id,
                ref node_name,
                ref patch,
            } => {
                self.handle_patch_node_taints_labels_cmd(
                    cmd_ref, cluster_id, node_name, patch, &events,
                )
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
                self.handle_open_terminal(
                    session_id,
                    TerminalTarget::PodAttach {
                        cluster_id,
                        namespace,
                        pod,
                        container,
                    },
                    size,
                    &events,
                    &cancel,
                )
                .await
            }
            ref cmd_ref @ CoreCommand::AttachEphemeralContainer { ref key, ref spec } => {
                self.handle_attach_ephemeral_container_cmd(cmd_ref, key, spec, &events)
                    .await
            }
            CoreCommand::ListContainerFiles {
                key,
                container,
                path,
            } => {
                self.handle_list_container_files(key, container, path, &events)
                    .await
            }
            CoreCommand::ReadContainerFile {
                key,
                container,
                path,
                max_bytes,
            } => {
                self.handle_read_container_file(key, container, path, max_bytes, &events)
                    .await
            }
            CoreCommand::SavePortForwardPreset(spec) => {
                self.handle_save_port_forward_preset(spec, &events).await
            }
            CoreCommand::DeletePortForwardPreset { id } => {
                self.handle_delete_port_forward_preset(id, &events).await
            }
            CoreCommand::LoadSavedPortForwards => {
                self.handle_load_saved_port_forwards(&events).await
            }
            CoreCommand::RunHttpBenchmark(spec) => {
                self.handle_run_http_benchmark(spec, cancel, &events).await
            }

            // --- Timeline, Node Topology, Audit, Config Snapshots & Application Projects ---
            CoreCommand::BuildChangeTimeline {
                cluster_id,
                namespace,
                since_epoch_ms,
            } => {
                if SafetyGuard::is_replay_cluster_id(&cluster_id) {
                    return self
                        .handle_replay_build_change_timeline(
                            &cluster_id,
                            namespace.as_deref(),
                            since_epoch_ms,
                            &events,
                        )
                        .await;
                }
                self.handle_build_change_timeline(cluster_id, namespace, since_epoch_ms, &events)
                    .await
            }
            CoreCommand::BuildNodeTopology { cluster_id } => {
                self.handle_build_node_topology(cluster_id, &events).await
            }
            CoreCommand::LoadAuditHistory { cluster_id, limit } => {
                self.handle_load_audit_history(cluster_id, limit, &events)
                    .await
            }
            CoreCommand::SaveConfigSnapshot { cluster_id, label } => {
                self.handle_save_config_snapshot(cluster_id, label, &events)
                    .await
            }
            CoreCommand::ListConfigSnapshots { cluster_id } => {
                self.handle_list_config_snapshots(cluster_id, &events).await
            }
            CoreCommand::DiffConfigSnapshots { left_id, right_id } => {
                self.handle_diff_config_snapshots(left_id, right_id, &events)
                    .await
            }
            CoreCommand::SaveAppProject(project) => {
                self.handle_save_app_project(project, &events).await
            }
            CoreCommand::ListAppProjects => self.handle_list_app_projects(&events).await,
            CoreCommand::DeleteAppProject { project_id } => {
                self.handle_delete_app_project(project_id, &events).await
            }

            // --- Helm CLI & GitOps ---
            CoreCommand::HelmListRepos => self.handle_helm_list_repos(&events).await,
            CoreCommand::HelmAddRepo { name, url } => {
                self.handle_helm_add_repo(name, url, &events).await
            }
            CoreCommand::HelmUpdateRepos => self.handle_helm_update_repos(&events).await,
            CoreCommand::HelmSearchCharts { query, repo } => {
                self.handle_helm_search_charts(query, repo, &events).await
            }
            CoreCommand::HelmFetchChartReadme { chart_ref, version } => {
                self.handle_helm_fetch_chart_readme(chart_ref, version, &events)
                    .await
            }
            ref cmd_ref @ CoreCommand::HelmInstall(ref spec) => {
                self.handle_helm_install_cmd(cmd_ref, spec, &events).await
            }
            ref cmd_ref @ CoreCommand::HelmUpgrade(ref spec) => {
                self.handle_helm_upgrade_cmd(cmd_ref, spec, &events).await
            }
            CoreCommand::HelmRollback {
                cluster_id,
                namespace,
                release_name,
                revision,
            } => {
                self.handle_helm_rollback_cmd(
                    &cluster_id,
                    &namespace,
                    &release_name,
                    revision,
                    &events,
                )
                .await
            }
            CoreCommand::HelmUninstall {
                cluster_id,
                namespace,
                release_name,
                keep_history,
                confirmation_name,
            } => {
                self.handle_helm_uninstall_cmd(
                    &cluster_id,
                    &namespace,
                    &release_name,
                    keep_history,
                    confirmation_name.as_deref(),
                    &events,
                )
                .await
            }
            CoreCommand::HelmTemplateDryRun {
                release_name,
                namespace,
                chart_ref,
                values_yaml,
            } => {
                self.handle_helm_template_dry_run(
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
                self.handle_gitops_sync(cmd_ref, key, options, &events)
                    .await
            }
            ref cmd_ref @ CoreCommand::GitOpsReconcile { ref key, tool } => {
                self.handle_gitops_reconcile(cmd_ref, key, tool, &events)
                    .await
            }
            ref cmd_ref @ CoreCommand::GitOpsSuspend {
                ref key,
                tool,
                suspend,
            } => {
                self.handle_gitops_suspend(cmd_ref, key, tool, suspend, &events)
                    .await
            }
            CoreCommand::BuildGitOpsFleetMatrix { cluster_ids } => {
                self.handle_build_gitops_fleet_matrix(cluster_ids, &events)
                    .await
            }

            // --- Observability, Upgrade, Security, Policy, OpenAPI, Templates & FinOps ---
            CoreCommand::RunPromQlQuery(spec) => self.handle_run_promql_query(spec, &events).await,
            CoreCommand::LoadPromQlSnippets => self.handle_load_promql_snippets(&events).await,
            CoreCommand::SavePromQlSnippets { snippets } => {
                self.handle_save_promql_snippets(snippets, &events).await
            }
            CoreCommand::ListPrometheusAlerts { cluster_id } => {
                self.handle_list_prometheus_alerts(cluster_id, &events)
                    .await
            }
            CoreCommand::FetchKubeletNodeStats {
                cluster_id,
                node_name,
            } => {
                self.handle_fetch_kubelet_node_stats(cluster_id, node_name, &events)
                    .await
            }
            CoreCommand::ConfigureExternalPrometheus {
                cluster_id,
                config,
                secret_token,
            } => {
                self.handle_configure_external_prometheus(
                    cluster_id,
                    *config,
                    secret_token,
                    &events,
                )
                .await
            }
            CoreCommand::RunUpgradeReadinessScan {
                cluster_id,
                target_version,
            } => {
                self.handle_run_upgrade_readiness_scan(cluster_id, target_version, &events)
                    .await
            }
            CoreCommand::InspectTlsCerts {
                cluster_id,
                namespace,
            } => {
                self.handle_inspect_tls_certs(cluster_id, namespace, &events)
                    .await
            }
            CoreCommand::AnalyzeCloudIam { cluster_id } => {
                self.handle_analyze_cloud_iam(cluster_id, &events).await
            }
            CoreCommand::ExportServiceAccountKubeconfig {
                cluster_id,
                namespace,
                service_account,
                expiration_seconds,
            } => {
                self.handle_export_sa_kubeconfig(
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
                manifest_yaml,
                include_sbom,
                skip_cve,
            } => {
                self.handle_run_trivy_scan(
                    cluster_id,
                    target_image,
                    manifest_yaml,
                    include_sbom,
                    skip_cve,
                    &events,
                )
                .await
            }
            CoreCommand::ListSecurityReports {
                cluster_id,
                namespace,
            } => {
                self.handle_list_security_reports(cluster_id, namespace, &events)
                    .await
            }
            CoreCommand::RunCustomPolicyPack {
                cluster_id,
                pack_id,
            } => {
                self.handle_run_custom_policy_pack(cluster_id, pack_id, &events)
                    .await
            }
            CoreCommand::ExportSarif {
                cluster_id,
                pack_id,
            } => self.handle_export_sarif(cluster_id, pack_id, &events).await,
            CoreCommand::FetchOpenApiSchema {
                cluster_id,
                api_version,
                kind,
            } => {
                self.handle_fetch_openapi_schema(cluster_id, api_version, kind, &events)
                    .await
            }
            CoreCommand::ListYamlTemplates { cluster_id } => {
                self.handle_list_yaml_templates(cluster_id, &events).await
            }
            CoreCommand::ComputeRightsizing {
                cluster_id,
                namespace,
            } => {
                self.handle_compute_rightsizing(cluster_id, namespace, &events)
                    .await
            }
            CoreCommand::FetchOpenCostAllocation { cluster_id, window } => {
                self.handle_fetch_opencost_allocation(cluster_id, window, &events)
                    .await
            }

            // --- Cloud Wizards, SSH Hosts, Local Dev, Plugins, Presets, AI & MCP ---
            CoreCommand::DiscoverCloudClusters { provider, region } => {
                self.handle_discover_cloud_clusters(provider, region, &events)
                    .await
            }
            CoreCommand::ImportCloudCluster { cluster } => {
                self.handle_import_cloud_cluster(cluster, &events).await
            }
            CoreCommand::ListSshConfigHosts => self.handle_list_ssh_config_hosts(&events).await,
            CoreCommand::ListLocalDevClusters => self.handle_list_local_dev_clusters(&events).await,
            CoreCommand::RunPluginAction {
                plugin_id,
                cluster_id,
                target,
                container,
                confirmation_name,
            } => {
                self.handle_run_plugin_action(
                    plugin_id,
                    cluster_id,
                    target,
                    container,
                    confirmation_name,
                    &events,
                )
                .await
            }
            CoreCommand::ExportWorkspacePreset { name } => {
                self.handle_export_workspace_preset(name, &events).await
            }
            CoreCommand::ImportWorkspacePreset { toml_content } => {
                self.handle_import_workspace_preset(toml_content, &events)
                    .await
            }
            CoreCommand::ListAiAgents => self.handle_list_ai_agents(&events).await,
            CoreCommand::SendAiPrompt {
                session_id,
                agent_id,
                cluster_id,
                context_key,
                prompt,
            } => {
                self.handle_send_ai_prompt(
                    session_id,
                    agent_id,
                    cluster_id,
                    context_key,
                    prompt,
                    &events,
                )
                .await
            }
            CoreCommand::ApproveAiAction {
                proposal_id,
                confirmation_name,
            } => {
                self.handle_approve_ai_action(proposal_id, confirmation_name, &events, cancel)
                    .await
            }
            CoreCommand::DenyAiAction { proposal_id } => {
                self.handle_deny_ai_action(proposal_id, &events).await
            }
            CoreCommand::StartMcpServer => self.handle_start_mcp_server(&events).await,
            CoreCommand::StopMcpServer => self.handle_stop_mcp_server(&events).await,
            CoreCommand::McpServerStatus => self.handle_mcp_server_status(&events).await,
            CoreCommand::GetEphemeralAuthToken { service } => {
                self.handle_get_ephemeral_auth_token(service, &events).await
            }

            // --- Auto-Updater (F-17) ---
            CoreCommand::CheckForUpdates { force } => {
                drop(
                    events
                        .send(CoreEvent::UpdateStateChanged(Box::new(
                            clustivo_types::UpdateState::Checking,
                        )))
                        .await,
                );
                let updater = Arc::clone(&self.updater);
                let paths = self.paths.clone();
                let profile = self.profile.clone();
                let cfg = self.config();
                let settings = cfg.update_settings.clone();
                let keychain = Arc::clone(&self.keychain);
                let cancel_bg = cancel.clone();
                let checked = tokio::task::spawn_blocking(move || {
                    let proxy_url = resolve_updater_proxy_url(
                        &cfg,
                        "https://api.github.com",
                        Some(keychain.as_ref()),
                    );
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
                    Ok(Err(err)) => clustivo_types::UpdateState::Error {
                        message: err.message,
                    },
                    Err(err) => clustivo_types::UpdateState::Error {
                        message: format!("update check task join error: {err}"),
                    },
                };
                let snapshot = self.updater.status_snapshot(state.clone());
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
                let updater = Arc::clone(&self.updater);
                let paths = self.paths.clone();
                let profile = self.profile.clone();
                let cfg = self.config();
                let keychain = Arc::clone(&self.keychain);
                let (dl_token_id, dl_cancel) = self.updater.begin_download_cancel_token(&cancel);
                let dl_cancel_bg = dl_cancel.clone();
                let events_bg = events.clone();
                let res = tokio::task::spawn_blocking(move || {
                    let proxy_url = resolve_updater_proxy_url(
                        &cfg,
                        "https://github.com",
                        Some(keychain.as_ref()),
                    );
                    let mut on_progress = |progress: clustivo_types::UpdateProgress| {
                        // Use non-blocking `try_send` so progress frames never stall a blocking
                        // worker or block cancellation/shutdown (`CONC-17`).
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
                .map_err(|e| AppError::internal(format!("update stage task join error: {e}")))?;

                let state = match res {
                    Ok(state) => state,
                    Err(err)
                        if err.kind == clustivo_types::ErrorKind::Cancelled
                            || dl_cancel.is_cancelled() =>
                    {
                        self.updater
                            .cancel_active_update(&self.config().update_settings)
                    }
                    Err(err) => clustivo_types::UpdateState::Error {
                        message: err.message,
                    },
                };
                let snapshot = self.updater.status_snapshot(state.clone());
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
                // Validate manifest & staged payloads BEFORE stopping any running daemon.
                {
                    let updater_check = Arc::clone(&self.updater);
                    let paths_check = self.paths.clone();
                    tokio::task::spawn_blocking(move || {
                        updater_check.validate_staged_update(&paths_check)
                    })
                    .await
                    .map_err(|e| {
                        AppError::internal(format!("validate staged update task failed: {e}"))
                    })??;
                }
                let mut active_terms = self.term_cancels.read().map(|g| g.len()).unwrap_or(0);
                let mut active_pfs = self.pf_cancels.read().map(|g| g.len()).unwrap_or(0);
                if !self.is_daemon_mode() {
                    let (_outcome, daemon_terms, daemon_tunnels) =
                        crate::daemon::prepare_daemon_for_self_update_with_session_counts(
                            &self.paths,
                            true,
                        )
                        .await?;
                    active_terms = active_terms.saturating_add(daemon_terms);
                    active_pfs = active_pfs.saturating_add(daemon_tunnels);
                }
                let updater = Arc::clone(&self.updater);
                let paths = self.paths.clone();
                let (handoff_path, active_sessions_warning) =
                    tokio::task::spawn_blocking(move || {
                        updater.apply_staged_update(&paths, active_terms, active_pfs)
                    })
                    .await
                    .map_err(|e| {
                        AppError::internal(format!("apply staged update task failed: {e}"))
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
                    .updater
                    .cancel_active_update(&self.config().update_settings);
                let snapshot = self.updater.status_snapshot(state.clone());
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
                let norm = crate::updater::strip_v_prefix(&version).to_owned();
                next_cfg.update_settings.skipped_version = (!norm.is_empty()).then_some(norm);
                let paths = self.paths.clone();
                let cfg_save = next_cfg.clone();
                tokio::task::spawn_blocking(move || save_config_atomic(&paths, &cfg_save))
                    .await
                    .map_err(|e| AppError::internal(format!("save_config task failed: {e}")))??;
                let state = self
                    .updater
                    .state_after_skip_change(&next_cfg.update_settings);
                self.replace_in_memory_config(next_cfg);
                let snapshot = self.updater.status_snapshot(state.clone());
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
                let paths = self.paths.clone();
                let cfg_save = next_cfg.clone();
                tokio::task::spawn_blocking(move || save_config_atomic(&paths, &cfg_save))
                    .await
                    .map_err(|e| AppError::internal(format!("save_config task failed: {e}")))??;
                let changed_state = self
                    .updater
                    .apply_settings_update(&prev_settings, &next_cfg.update_settings);
                self.replace_in_memory_config(next_cfg);
                if let Some(state) = changed_state {
                    let snapshot = self.updater.status_snapshot(state.clone());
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
            CoreCommand::ListWasmExtensions => self.handle_list_wasm_extensions(&events).await,
            CoreCommand::SaveKeymaps { bindings } => {
                self.handle_save_keymaps(bindings, &events).await
            }
            CoreCommand::LoadKeymaps => self.handle_load_keymaps(&events).await,
            CoreCommand::LoadAliases => self.handle_load_aliases(&events).await,
            CoreCommand::SaveAliases {
                aliases,
                cluster_aliases,
            } => {
                self.handle_save_aliases(aliases, cluster_aliases, &events)
                    .await
            }
            CoreCommand::FetchTrafficOverlay {
                cluster_id,
                namespace,
            } => {
                self.handle_fetch_traffic_overlay(cluster_id, namespace, &events)
                    .await
            }
            CoreCommand::DiffLocalManifests {
                cluster_id,
                local_path,
                namespace,
            } => {
                self.handle_diff_local_manifests(cluster_id, local_path, namespace, &events)
                    .await
            }
            CoreCommand::InspectWebhooks { cluster_id } => {
                if SafetyGuard::is_replay_cluster_id(&cluster_id) {
                    return self
                        .handle_replay_inspect_webhooks(&cluster_id, &events)
                        .await;
                }
                self.handle_inspect_webhooks(cluster_id, &events).await
            }
            CoreCommand::InspectOperators { cluster_id } => {
                self.handle_inspect_operators(cluster_id, &events).await
            }
            CoreCommand::SaveUiWorkspaceState {
                cluster_id,
                state_json,
            } => {
                self.handle_save_ui_workspace_state(cluster_id, state_json)
                    .await
            }
            CoreCommand::LoadUiWorkspaceState { cluster_id } => {
                self.handle_load_ui_workspace_state(cluster_id, &events)
                    .await
            }

            // --- Application Error Logs & Diagnostics ---
            CoreCommand::ListAppErrorLogs { filter } => {
                self.handle_list_app_error_logs(filter, &events).await
            }
            CoreCommand::RecordAppErrorLog { entry } => {
                self.handle_record_app_error_log(*entry, &events).await
            }
            CoreCommand::ClearAppErrorLogs {
                cleared_before_epoch_ms,
            } => {
                self.handle_clear_app_error_logs(cleared_before_epoch_ms, &events)
                    .await
            }
            CoreCommand::ExportDiagnosticReport {
                filter,
                format,
                output_path,
                active_view,
                breadcrumbs,
            } => {
                self.handle_export_diagnostic_report(
                    filter,
                    format,
                    output_path,
                    active_view,
                    breadcrumbs,
                    &events,
                )
                .await
            }
            CoreCommand::OpenAppLogFile => self.handle_open_app_log_file().await,

            // --- F-19 User-Space Daemon Local Fallback Handlers ---
            CoreCommand::GetDaemonStatus => {
                drop(
                    events
                        .send(CoreEvent::DaemonStatusUpdated(
                            self.standalone_daemon_status(),
                        ))
                        .await,
                );
                Ok(())
            }
            CoreCommand::StopDaemon => {
                drop(
                    events
                        .send(CoreEvent::DaemonStatusUpdated(
                            self.standalone_daemon_status(),
                        ))
                        .await,
                );
                drop(
                    events
                        .send(CoreEvent::WarningToast(
                            "Running in standalone mode; no background daemon to stop.".to_owned(),
                        ))
                        .await,
                );
                Ok(())
            }
            CoreCommand::RestartDaemon => {
                drop(
                    events
                        .send(CoreEvent::DaemonStatusUpdated(
                            self.standalone_daemon_status(),
                        ))
                        .await,
                );
                drop(
                    events
                        .send(CoreEvent::WarningToast(
                            "Running in standalone mode; daemon restart requires daemon mode."
                                .to_owned(),
                        ))
                        .await,
                );
                Ok(())
            }

            // --- F-20 & F-23 boxed dispatcher (keeps `execute_inner` stack frame compact on 2 MiB debug threads) ---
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
                self.execute_v020_command(other, events, cancel).await
            }
            other @ (CoreCommand::InspectCrossplane { .. }
            | CoreCommand::CrossplaneMutateAnnotation { .. }
            | CoreCommand::RunWhatIfSimulation(_)) => {
                self.execute_xplane_whatif_command(other, events).await
            }
            CoreCommand::RunRcaPlaybook(req)
                if SafetyGuard::is_replay_cluster_id(&req.cluster_id) =>
            {
                self.handle_replay_run_rca_playbook(req, &events).await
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
                self.execute_p0_command(other, events, cancel).await
            }
            other @ (CoreCommand::CheckHelmLiveDrift { .. }
            | CoreCommand::GetAiRoProxyAudit
            | CoreCommand::RunHttpDiagnosticBench(_)
            | CoreCommand::CheckKubeconfigPermissions) => {
                self.execute_p1_command(other, events, cancel).await
            }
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
            other => self.execute_f20_f23_command(other, events, cancel).await,
        }
    }

    #[inline(never)]
    fn execute_f20_f23_command<'a>(
        &'a self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), AppError>> + Send + 'a>>
    {
        match cmd {
            // --- F-20 Global P0 Features (`F-20.1` through `F-20.8`) ---
            CoreCommand::ComputeYamlBlame { key } => {
                Box::pin(async move { self.handle_compute_yaml_blame(key, &events).await })
            }
            CoreCommand::ScanOrphanedResources {
                cluster_id,
                namespace,
                include_kinds,
            } => Box::pin(async move {
                self.handle_scan_orphaned_resources(cluster_id, namespace, include_kinds, &events)
                    .await
            }),
            cmd_ref @ CoreCommand::DeleteOrphanedResources { .. } => Box::pin(async move {
                if let CoreCommand::DeleteOrphanedResources {
                    ref cluster_id,
                    ref keys,
                    ..
                } = cmd_ref
                {
                    self.handle_delete_orphaned_resources(&cmd_ref, cluster_id, keys, &events)
                        .await
                } else {
                    Ok(())
                }
            }),
            CoreCommand::InspectPolicyReports {
                cluster_id,
                namespace,
            } => Box::pin(async move {
                self.handle_inspect_policy_reports(cluster_id, namespace, &events)
                    .await
            }),
            CoreCommand::AnalyzeAttackPaths {
                cluster_id,
                namespace,
            } => Box::pin(async move {
                self.handle_analyze_attack_paths(cluster_id, namespace, &events)
                    .await
            }),
            CoreCommand::PreviewResizePodInPlace {
                key,
                container_resizes,
            } => Box::pin(async move {
                self.handle_preview_resize_pod_in_place(key, container_resizes, &events)
                    .await
            }),
            cmd_ref @ CoreCommand::ResizePodInPlace { .. } => Box::pin(async move {
                if let CoreCommand::ResizePodInPlace {
                    ref key,
                    ref container_resizes,
                    ..
                } = cmd_ref
                {
                    self.handle_resize_pod_in_place(&cmd_ref, key, container_resizes, &events)
                        .await
                } else {
                    Ok(())
                }
            }),
            cmd_ref @ CoreCommand::UpdatePvcVolumeAttributesClass { .. } => Box::pin(async move {
                if let CoreCommand::UpdatePvcVolumeAttributesClass {
                    ref key,
                    ref class_name,
                    ..
                } = cmd_ref
                {
                    self.handle_update_pvc_volume_attributes_class(
                        &cmd_ref, key, class_name, &events,
                    )
                    .await
                } else {
                    Ok(())
                }
            }),
            CoreCommand::ComputePodStartupWaterfall { key } => Box::pin(async move {
                self.handle_compute_pod_startup_waterfall(key, &events)
                    .await
            }),
            CoreCommand::BuildIncidents {
                cluster_id,
                namespace,
            } => Box::pin(async move {
                self.handle_build_incidents(cluster_id, namespace, &events)
                    .await
            }),
            CoreCommand::ComputePvcDiskUsage {
                cluster_id,
                namespace,
            } => Box::pin(async move {
                self.handle_compute_pvc_disk_usage(cluster_id, namespace, &events)
                    .await
            }),
            CoreCommand::SaveClusterWorkspace(workspace) => {
                Box::pin(
                    async move { self.handle_save_cluster_workspace(workspace, &events).await },
                )
            }
            CoreCommand::DeleteClusterWorkspace { workspace_id } => Box::pin(async move {
                self.handle_delete_cluster_workspace(workspace_id, &events)
                    .await
            }),
            CoreCommand::GlobalSearchAcrossClusters(query) => Box::pin(async move {
                self.handle_global_search_across_clusters(query, &events)
                    .await
            }),
            CoreCommand::UnlockClusterTemporarily {
                cluster_id,
                confirmation_name,
                duration,
                reason,
            } => Box::pin(async move {
                self.handle_unlock_cluster_temporarily(
                    cluster_id,
                    confirmation_name,
                    duration,
                    reason,
                    &events,
                )
                .await
            }),
            CoreCommand::RelockCluster { cluster_id } => {
                Box::pin(async move { self.handle_relock_cluster(cluster_id, &events).await })
            }

            // --- F-23 Pillar 3.21 Opt-In Expansion (`F-23.1` through `F-23.10`) ---
            CoreCommand::ConfigureTeamSync {
                config,
                passphrase,
                backend_secret,
            } => Box::pin(async move {
                self.handle_configure_team_sync(*config, passphrase, backend_secret, &events)
                    .await
            }),
            CoreCommand::ListTeamSyncSpaces => {
                Box::pin(async move { self.handle_list_team_sync_spaces(&events).await })
            }
            CoreCommand::PreviewTeamSyncDiff { space_id } => {
                Box::pin(async move { self.handle_preview_team_sync_diff(space_id, &events).await })
            }
            CoreCommand::PullTeamSyncSpace {
                space_id,
                allow_import_plugins,
            } => Box::pin(async move {
                self.handle_pull_team_sync_space(space_id, allow_import_plugins, &events)
                    .await
            }),
            CoreCommand::PushTeamSyncSpace { space_id, force } => Box::pin(async move {
                self.handle_push_team_sync_space(space_id, force, &events)
                    .await
            }),
            CoreCommand::ResolveTeamSyncConflict {
                space_id,
                resolution,
            } => Box::pin(async move {
                self.handle_resolve_team_sync_conflict(space_id, resolution, &events)
                    .await
            }),
            CoreCommand::StartWebServer(web_cfg) => {
                Box::pin(async move { self.handle_start_web_server(*web_cfg, &events).await })
            }
            CoreCommand::StopWebServer => {
                Box::pin(async move { self.handle_stop_web_server(&events).await })
            }
            CoreCommand::GetWebServerStatus => {
                Box::pin(async move { self.handle_get_web_server_status(&events).await })
            }
            CoreCommand::FetchHubbleL7Flows(filter) => {
                Box::pin(async move { self.handle_fetch_hubble_l7_flows(filter, &events).await })
            }
            CoreCommand::StartHubbleFlowStream(filter) => Box::pin(async move {
                self.handle_start_hubble_flow_stream(filter, &events, &cancel)
                    .await
            }),
            CoreCommand::StopHubbleFlowStream { cluster_id } => Box::pin(async move {
                self.handle_stop_hubble_flow_stream(cluster_id, &events)
                    .await
            }),
            CoreCommand::BuildOptimizationPlan {
                cluster_id,
                namespace,
            } => Box::pin(async move {
                self.handle_build_optimization_plan(cluster_id, namespace, &events)
                    .await
            }),
            CoreCommand::CreateGitOpsPr(req) => {
                Box::pin(async move { self.handle_create_gitops_pr(*req, &events).await })
            }
            CoreCommand::ProbeLocalClusterProviders => {
                Box::pin(async move { self.handle_probe_local_cluster_providers(&events).await })
            }
            cmd_ref @ CoreCommand::RunLocalClusterAction(_) => Box::pin(async move {
                if let CoreCommand::RunLocalClusterAction(ref spec) = cmd_ref {
                    self.handle_run_local_cluster_action(&cmd_ref, spec, &events)
                        .await
                } else {
                    Ok(())
                }
            }),
            CoreCommand::InspectClusterApi {
                cluster_id,
                namespace,
            } => Box::pin(async move {
                self.handle_inspect_cluster_api(cluster_id, namespace, &events)
                    .await
            }),
            CoreCommand::ProbeTrafficInterceptTools => {
                Box::pin(async move { self.handle_probe_traffic_intercept_tools(&events).await })
            }
            CoreCommand::PreviewTrafficIntercept(spec) => {
                Box::pin(async move { self.handle_preview_traffic_intercept(*spec, &events).await })
            }
            cmd_ref @ CoreCommand::LaunchTrafficIntercept { .. } => Box::pin(async move {
                if let CoreCommand::LaunchTrafficIntercept {
                    ref session_id,
                    ref spec,
                    size,
                } = cmd_ref
                {
                    self.handle_launch_traffic_intercept(
                        &cmd_ref,
                        session_id.clone(),
                        (**spec).clone(),
                        size,
                        &events,
                        &cancel,
                    )
                    .await
                } else {
                    Ok(())
                }
            }),
            CoreCommand::InspectPipelines {
                cluster_id,
                namespace,
            } => Box::pin(async move {
                self.handle_inspect_pipelines(cluster_id, namespace, &events)
                    .await
            }),
            CoreCommand::InspectRuntimeSecurity {
                cluster_id,
                namespace,
            } => Box::pin(async move {
                self.handle_inspect_runtime_security(cluster_id, namespace, &events)
                    .await
            }),
            CoreCommand::StartRuntimeSecurityStream {
                cluster_id,
                namespace,
            } => Box::pin(async move {
                self.handle_start_runtime_security_stream(cluster_id, namespace, &events, &cancel)
                    .await
            }),
            CoreCommand::StopRuntimeSecurityStream { cluster_id } => Box::pin(async move {
                self.handle_stop_runtime_security_stream(cluster_id, &events)
                    .await
            }),
            CoreCommand::StartFalcoWebhookReceiver {
                port,
                auth_token,
                cluster_id,
            } => Box::pin(async move {
                self.handle_start_falco_webhook_receiver(port, auth_token, cluster_id, &events)
                    .await
            }),
            CoreCommand::StopFalcoWebhookReceiver => {
                Box::pin(async move { self.handle_stop_falco_webhook_receiver(&events).await })
            }
            other @ (CoreCommand::StartOtlpReceiver { .. }
            | CoreCommand::StopOtlpReceiver
            | CoreCommand::ClearOtlpTraces
            | CoreCommand::GetOtlpTracesReport
            | CoreCommand::ExportOtlpTracesJson { .. }
            | CoreCommand::RunDnsProbeStatic { .. }
            | CoreCommand::RunDnsProbeActive(_)
            | CoreCommand::InspectAuthHealth { .. }) => {
                self.execute_obs_net_command(other, events, cancel)
            }
            CoreCommand::InspectFederation {
                cluster_id,
                namespace,
            } => Box::pin(async move {
                self.handle_inspect_federation(cluster_id, namespace, &events)
                    .await
            }),
            CoreCommand::RenderTemplatePreview(req) => {
                Box::pin(async move { self.handle_render_template_preview(req, &events).await })
            }
            CoreCommand::InstallWasmExtension(spec) => {
                Box::pin(async move { self.handle_install_wasm_extension(spec, &events).await })
            }
            CoreCommand::SetWasmExtensionEnabled {
                extension_id,
                enabled,
            } => Box::pin(async move {
                self.handle_set_wasm_extension_enabled(extension_id, enabled, &events)
                    .await
            }),
            CoreCommand::RemoveWasmExtension { extension_id } => Box::pin(async move {
                self.handle_remove_wasm_extension(extension_id, &events)
                    .await
            }),
            CoreCommand::DispatchWasmExtensionReadOnly(req) => Box::pin(async move {
                self.handle_dispatch_wasm_extension_readonly(req, &events)
                    .await
            }),
            // --- Lens 2026 Sprints 2-3 ---
            CoreCommand::InspectAutoScaling {
                cluster_id,
                namespace,
            } => Box::pin(async move {
                self.handle_inspect_autoscaling(cluster_id, namespace, &events)
                    .await
            }),
            ref cmd_ref @ CoreCommand::PauseKedaScaledObject { ref key, paused } => {
                let cmd_owned = cmd_ref.clone();
                let key_owned = key.clone();
                Box::pin(async move {
                    self.handle_pause_keda_scaled_object(&cmd_owned, &key_owned, paused, &events)
                        .await
                })
            }
            CoreCommand::InspectDeviceResources {
                cluster_id,
                namespace,
            } => Box::pin(async move {
                self.handle_inspect_device_resources(cluster_id, namespace, &events)
                    .await
            }),
            CoreCommand::InspectArgoCd {
                cluster_id,
                namespace,
            } => Box::pin(async move {
                self.handle_inspect_argocd(cluster_id, namespace, &events)
                    .await
            }),
            ref cmd_ref @ CoreCommand::ArgoRolloutMutate { ref key, action } => {
                let cmd_owned = cmd_ref.clone();
                let key_owned = key.clone();
                Box::pin(async move {
                    self.handle_argo_rollout_mutate(&cmd_owned, &key_owned, action, &events)
                        .await
                })
            }
            ref cmd_ref @ CoreCommand::ArgoCdHardRefresh { ref key } => {
                let cmd_owned = cmd_ref.clone();
                let key_owned = key.clone();
                Box::pin(async move {
                    self.handle_argocd_hard_refresh(&cmd_owned, &key_owned, &events)
                        .await
                })
            }
            ref cmd_ref @ CoreCommand::ArgoCdTerminateOperation { ref key } => {
                let cmd_owned = cmd_ref.clone();
                let key_owned = key.clone();
                Box::pin(async move {
                    self.handle_argocd_terminate_operation(&cmd_owned, &key_owned, &events)
                        .await
                })
            }
            CoreCommand::InspectFluxCd {
                cluster_id,
                namespace,
            } => Box::pin(async move {
                self.handle_inspect_fluxcd(cluster_id, namespace, &events)
                    .await
            }),
            ref cmd_ref @ CoreCommand::FluxForceSync { ref key } => {
                let cmd_owned = cmd_ref.clone();
                let key_owned = key.clone();
                Box::pin(async move {
                    self.handle_flux_force_sync(&cmd_owned, &key_owned, &events)
                        .await
                })
            }
            ref cmd_ref @ CoreCommand::FluxPullSource { ref key } => {
                let cmd_owned = cmd_ref.clone();
                let key_owned = key.clone();
                Box::pin(async move {
                    self.handle_flux_pull_source(&cmd_owned, &key_owned, &events)
                        .await
                })
            }
            CoreCommand::LoadFavorites => {
                Box::pin(async move { self.handle_load_favorites(&events).await })
            }
            CoreCommand::ToggleFavorite(fav) => {
                Box::pin(async move { self.handle_toggle_favorite(*fav, &events).await })
            }
            CoreCommand::InspectExternalSecrets {
                cluster_id,
                namespace,
            } => Box::pin(async move {
                self.handle_inspect_external_secrets(cluster_id, namespace, &events)
                    .await
            }),
            CoreCommand::InspectCnpg {
                cluster_id,
                namespace,
            } => Box::pin(async move {
                self.handle_inspect_cnpg(cluster_id, namespace, &events)
                    .await
            }),
            CoreCommand::InspectOpenEverest {
                cluster_id,
                namespace,
            } => Box::pin(async move {
                self.handle_inspect_openeverest(cluster_id, namespace, &events)
                    .await
            }),
            ref cmd_ref @ CoreCommand::ExternalSecretForceRefresh { ref key } => {
                let cmd_owned = cmd_ref.clone();
                let key_owned = key.clone();
                Box::pin(async move {
                    self.handle_external_secret_force_refresh(&cmd_owned, &key_owned, &events)
                        .await
                })
            }
            _ => Box::pin(async {
                Err(AppError::internal(
                    "command unexpectedly routed to execute_f20_f23_command",
                ))
            }),
        }
    }

    async fn fetch_live_yaml_for_manifest_diff(
        &self,
        cluster_id: &ClusterId,
        yaml: &str,
        strip_managed_fields: bool,
    ) -> Option<String> {
        let docs = parse_yaml_documents(yaml).ok()?;
        let doc = docs.first()?;
        let api_version = doc.get("apiVersion").and_then(Value::as_str)?;
        let kind_name = doc.get("kind").and_then(Value::as_str)?;
        let name = doc.pointer("/metadata/name").and_then(Value::as_str)?;
        let ns = doc
            .pointer("/metadata/namespace")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let snap = self.snapshot_or_empty(cluster_id);
        let kind_ref = crate::real_ops::resolve_kind_ref_for_manifest(
            &snap.discovered_kinds,
            api_version,
            kind_name,
        )?;
        let key = ObjectKey {
            cluster_id: cluster_id.clone(),
            kind: kind_ref.clone(),
            namespace: if kind_ref.namespaced {
                ns.or_else(|| Some("default".to_owned()))
            } else {
                None
            },
            name: name.to_owned(),
            uid: clustivo_types::ResourceUid::default(),
        };
        let (live_yaml, live_json) = self
            .pool
            .fetch_resource_yaml(&key, strip_managed_fields)
            .await
            .ok()?;
        if kind_name.eq_ignore_ascii_case("Secret") {
            let redacted = SafetyGuard::redact_json_secrets(&live_json);
            Some(
                json_to_yaml(&redacted)
                    .unwrap_or_else(|_| SafetyGuard::redact_yaml_secrets(&live_yaml)),
            )
        } else {
            Some(SafetyGuard::redact_yaml_secrets(&live_yaml))
        }
    }

    fn cached_workload_replicas(&self, key: &ObjectKey) -> Option<i64> {
        let snap = self.cached_snapshot(&key.cluster_id)?;
        let list = snap.resources_by_kind.get(&key.kind.canonical_key())?;
        let rec = list
            .iter()
            .find(|r| r.key.name == key.name && r.key.namespace == key.namespace)?;
        rec.summary_json
            .as_ref()
            .and_then(|j| j.pointer("/spec/replicas"))
            .and_then(Value::as_i64)
    }
}

#[async_trait]
impl CoreBackend for RealCoreBackend {
    async fn execute(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), AppError> {
        if cancel.is_cancelled() {
            return Err(AppError::cancelled());
        }
        let is_explicit_connect = matches!(
            &cmd,
            CoreCommand::ConnectCluster { .. } | CoreCommand::ReauthCluster { .. }
        );
        let (err_source, err_target, err_cluster) = Self::classify_command_for_error_log(&cmd);
        let result = self.execute_inner(cmd, events.clone(), cancel).await;
        if let Err(ref err) = result {
            self.record_app_error_with_policy(
                &events,
                err_source,
                err_target,
                err_cluster,
                err,
                !is_explicit_connect,
            )
            .await;
        }
        result
    }

    async fn shutdown(&self) {
        // 1. Cancel kubeconfig watcher, active watches, logs, port-forwards, terminals, and updater.
        if let Ok(mut guard) = self.kubeconfig_watcher.write()
            && let Some((_, tok)) = guard.take()
        {
            tok.cancel();
        }
        if let Ok(mut guard) = self.watch_cancels.write() {
            for (_, (_, tok)) in std::mem::take(&mut *guard) {
                tok.cancel();
            }
        }
        let mut log_ids: HashSet<LogStreamId> = self
            .log_cancels
            .write()
            .ok()
            .map(|mut guard| {
                let mut ids = HashSet::with_capacity(guard.len());
                for (id, (_, _, tok)) in std::mem::take(&mut *guard) {
                    tok.cancel();
                    ids.insert(id);
                }
                ids
            })
            .unwrap_or_default();
        if let Ok(mut map) = self.log_streams.write() {
            for sid in map.values() {
                log_ids.insert(sid.clone());
            }
            map.clear();
        }
        for sid in &log_ids {
            self.logs.remove_stream(sid);
        }
        self.pf_root_cancel.cancel();
        if let Ok(mut guard) = self.pf_cancels.write() {
            for (_, entry) in std::mem::take(&mut *guard) {
                entry.cancel.cancel();
            }
        }
        if let Ok(mut guard) = self.pf_statuses.write() {
            guard.clear();
        }
        if let Ok(mut guard) = self.term_cancels.write() {
            for (_, (_, _, tok)) in std::mem::take(&mut *guard) {
                tok.cancel();
            }
        }
        if let Ok(mut guard) = self.break_glass_timers.write() {
            for (_, (_, tok)) in std::mem::take(&mut *guard) {
                tok.cancel();
            }
        }
        self.impersonation.clear_all();
        self.replay_store.clear();
        if let Ok(mut guard) = self.runtime_stream_cancels.write() {
            for (_, (_, tok)) in std::mem::take(&mut *guard) {
                tok.cancel();
            }
        }
        if let Ok(mut guard) = self.hubble_bridges.write() {
            for (_, (_, tok)) in std::mem::take(&mut *guard) {
                tok.cancel();
            }
        }
        drop(
            self.updater
                .cancel_active_update(&self.config().update_settings),
        );
        let _ = self.mcp_server.stop_async().await;
        self.stop_falco_forwarder();
        let _ = self.falco_webhook.stop_async().await;
        self.stop_otlp_forwarder();
        drop(self.otlp_receiver.stop().await);
        let _ = self.web_server.stop_async().await;

        // 2. Close all local/remote terminals (reaping PTYs and deleting ephemeral kubeconfigs).
        drop(self.terminals.close_all().await);

        // 3. Delete every active privileged debug pod BEFORE disconnecting ClusterPool
        //    sessions so API clients remain usable, then wait for foreign teardowns (`CONC-06`).
        let debug_pods: Vec<DebugPodCleanup> = self
            .debug_pods
            .write()
            .ok()
            .map(|mut guard| {
                let all: Vec<ClusterId> = guard
                    .pods
                    .values()
                    .map(|dp| dp.cluster_id.clone())
                    .collect();
                let mut taken = Vec::new();
                for cid in all {
                    taken.extend(guard.take_cluster_pods(&cid));
                }
                taken
            })
            .unwrap_or_default();
        for dp in &debug_pods {
            self.delete_debug_pod(dp).await;
        }
        let cluster_ids: Vec<ClusterId> = debug_pods
            .iter()
            .map(|dp| dp.cluster_id.clone())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        for cluster_id in cluster_ids {
            self.await_debug_pod_deletes(&cluster_id, Duration::from_secs(15))
                .await;
        }

        // 4. Shut down all ClusterPool sessions (killing & reaping SSH bastion tunnels).
        let mut all_cids: HashSet<ClusterId> = self
            .connected_clusters
            .write()
            .ok()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();
        if let Ok(guard) = self.snapshots.read() {
            all_cids.extend(guard.keys().cloned());
        }
        if let Ok(guard) = self.last_catalog.read() {
            all_cids.extend(guard.iter().map(|e| e.cluster_id.clone()));
        }
        for cid in all_cids {
            drop(self.pool.disconnect(&cid).await);
        }

        // 5. Checkpoint SQLite WAL cleanly off Tokio async workers (`CONC-06`).
        let store = Arc::clone(&self.store);
        drop(tokio::task::spawn_blocking(move || store.checkpoint_wal()).await);
    }

    async fn watch_kubeconfig_catalog(
        &self,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), AppError> {
        if let Ok(mut ev_guard) = self.kubeconfig_watcher_events.write() {
            *ev_guard = Some(events.clone());
        }
        let cfg = self.config();
        let catalog = self.build_kubeconfig_catalog(&cfg);
        let (path_tx, path_rx) = mpsc::channel::<std::path::PathBuf>(16);
        let watcher = catalog.start_watcher(path_tx)?;
        let watcher_cancel = cancel.child_token();
        if let Ok(mut guard) = self.kubeconfig_watcher.write()
            && let Some((_, prev_tok)) = guard.replace((Some(watcher), watcher_cancel.clone()))
        {
            prev_tok.cancel();
        }
        Self::run_kubeconfig_watcher_loop(
            path_rx,
            Arc::clone(&self.config),
            Arc::clone(&self.pool),
            Arc::clone(&self.last_catalog),
            Arc::clone(&self.break_glass),
            Arc::clone(&self.impersonation),
            Arc::clone(&self.replay_store),
            self.hermetic_kubeconfig_paths.load(Ordering::SeqCst),
            Arc::clone(&self.explicit_kubeconfig_override),
            events,
            watcher_cancel,
        )
        .await;
        Ok(())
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

    fn set_background_event_observer(&self, observer: Option<crate::BackgroundEventObserver>) {
        self.set_event_observer(observer);
    }
}

/// Lightweight [`CoreBackend`] adapter sharing [`RealCoreBackend`]'s live `ClusterPool`,
/// snapshots, SQLite `LocalStore`, `LogEngine`, and `BreakGlassStore` without creating an
/// `Arc` reference cycle when `CoreCommand::StartWebServer` is invoked in-process (`F-23.2`).
struct SharedRealWebBackend {
    paths: StandardPaths,
    profile: PlatformProfile,
    config: Arc<RwLock<AppConfig>>,
    pool: Arc<ClusterPool>,
    pub(crate) store: Arc<LocalStore>,
    snapshots: SnapshotShardMap,
    logs: Arc<LogEngine>,
    log_streams: LogStreamIndex,
    cluster_log_streams: ClusterLogStreamMap,
    last_catalog: Arc<RwLock<Vec<ClusterCatalogEntry>>>,
    break_glass: Arc<BreakGlassStore>,
    impersonation: Arc<ImpersonationStore>,
    hermetic_kubeconfig_paths: bool,
    explicit_kubeconfig_override: Arc<RwLock<Option<Vec<PathBuf>>>>,
}

impl SharedRealWebBackend {
    fn with_snapshot<R>(&self, cluster_id: &ClusterId, f: impl FnOnce(&ClusterSnapshot) -> R) -> R {
        let shard = self
            .snapshots
            .read()
            .ok()
            .and_then(|g| g.get(cluster_id).cloned());
        if let Some(shard) = shard
            && let Ok(entry) = shard.read()
        {
            return f(&entry.snapshot);
        }
        let empty = ClusterSnapshot {
            cluster_id: cluster_id.clone(),
            cluster_name: cluster_id.0.clone(),
            connection_state: self.pool.connection_state(cluster_id),
            read_only: SafetyGuard::is_effective_read_only_full(
                cluster_id,
                &self.config(),
                &self.break_glass,
                &self.impersonation,
                current_epoch_ms(),
            ),
            captured_at_epoch_ms: current_epoch_ms(),
            ..ClusterSnapshot::default()
        };
        f(&empty)
    }

    fn snapshot_or_empty(&self, cluster_id: &ClusterId) -> ClusterSnapshot {
        self.snapshots
            .read()
            .ok()
            .and_then(|g| g.get(cluster_id).cloned())
            .and_then(|s| s.read().ok().map(|e| e.snapshot.clone()))
            .unwrap_or_else(|| ClusterSnapshot {
                cluster_id: cluster_id.clone(),
                cluster_name: cluster_id.0.clone(),
                connection_state: self.pool.connection_state(cluster_id),
                read_only: SafetyGuard::is_effective_read_only_full(
                    cluster_id,
                    &self.config(),
                    &self.break_glass,
                    &self.impersonation,
                    current_epoch_ms(),
                ),
                captured_at_epoch_ms: current_epoch_ms(),
                ..ClusterSnapshot::default()
            })
    }

    fn build_catalog(&self, cfg: &AppConfig) -> KubeconfigCatalog {
        if let Ok(g) = self.explicit_kubeconfig_override.read()
            && let Some(ref paths) = *g
            && !paths.is_empty()
        {
            return KubeconfigCatalog::from_paths(paths.clone());
        }
        if self.hermetic_kubeconfig_paths && !cfg.kubeconfig_paths.is_empty() {
            let paths: Vec<PathBuf> = cfg.kubeconfig_paths.iter().map(PathBuf::from).collect();
            return KubeconfigCatalog::from_paths(paths);
        }
        catalog_for_config(cfg)
    }
}

#[async_trait]
impl CoreBackend for SharedRealWebBackend {
    async fn execute(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), AppError> {
        if cancel.is_cancelled() {
            return Err(AppError::cancelled());
        }
        let cfg = self.config();
        SafetyGuard::check_command_full(
            &cmd,
            &cfg,
            &self.break_glass,
            &self.impersonation,
            current_epoch_ms(),
            &[],
        )?;
        match cmd {
            CoreCommand::ReloadKubeconfigs => {
                let cached = self
                    .last_catalog
                    .read()
                    .ok()
                    .map(|g| g.clone())
                    .unwrap_or_default();
                let entries = if !cached.is_empty() {
                    let now_ms = current_epoch_ms();
                    cached
                        .into_iter()
                        .map(|mut e| {
                            e.read_only = SafetyGuard::is_effective_read_only_full(
                                &e.cluster_id,
                                &cfg,
                                &self.break_glass,
                                &self.impersonation,
                                now_ms,
                            );
                            e.connection_state = self.pool.connection_state(&e.cluster_id);
                            e
                        })
                        .collect()
                } else {
                    let catalog = self.build_catalog(&cfg);
                    let contexts =
                        tokio::task::spawn_blocking(move || catalog.load_resolved_contexts())
                            .await
                            .map_err(|e| {
                                AppError::internal(format!("catalog task failed: {e}"))
                            })??;
                    self.pool.register_contexts(contexts.clone());
                    let now_ms = current_epoch_ms();
                    contexts
                        .into_iter()
                        .map(|ctx| {
                            let mut e = ctx.entry;
                            e.read_only = SafetyGuard::is_effective_read_only_full(
                                &e.cluster_id,
                                &cfg,
                                &self.break_glass,
                                &self.impersonation,
                                now_ms,
                            );
                            e.connection_state = self.pool.connection_state(&e.cluster_id);
                            e
                        })
                        .collect()
                };
                drop(events.send(CoreEvent::CatalogUpdated(entries)).await);
                Ok(())
            }
            CoreCommand::SweepAllResources { filter } => {
                let res = self.pool.sweep_all_resources(&filter).await?;
                drop(events.send(CoreEvent::SweepAllResourcesReady(res)).await);
                Ok(())
            }
            CoreCommand::FetchResourceFull {
                key,
                strip_managed_fields,
            } => {
                if SafetyGuard::is_replay_cluster_id(&key.cluster_id) {
                    return Err(AppError::not_found(format!(
                        "Offline Case Replay `{}` is not served via the web backend",
                        key.cluster_id
                    )));
                }
                let (mut yaml, mut raw_json) = self
                    .pool
                    .fetch_resource_yaml(&key, strip_managed_fields)
                    .await?;
                if key.kind.group.is_empty() && key.kind.kind == "Secret" {
                    raw_json = SafetyGuard::redact_json_secrets(&raw_json);
                    yaml = json_to_yaml(&raw_json)
                        .unwrap_or_else(|_| SafetyGuard::redact_yaml_secrets(&yaml));
                }
                let used_by =
                    self.with_snapshot(&key.cluster_id, |snap| compute_used_by_refs(snap, &key));
                drop(
                    events
                        .send(CoreEvent::ResourceFullLoaded {
                            key: Box::new(key),
                            yaml,
                            triage: None,
                            used_by,
                            raw_json,
                        })
                        .await,
                );
                Ok(())
            }
            CoreCommand::ProbeControlPlane { cluster_id } => {
                let health = self.pool.probe_control_plane(&cluster_id).await?;
                drop(
                    events
                        .send(CoreEvent::ControlPlaneUpdated { cluster_id, health })
                        .await,
                );
                Ok(())
            }
            CoreCommand::RunSanitizer { cluster_id } => {
                let snap = self.snapshot_or_empty(&cluster_id);
                let store = Arc::clone(&self.store);
                let cid_bg = cluster_id.clone();
                let report = tokio::task::spawn_blocking(move || {
                    let (suppressed_rule_ids, suppressed_targets) =
                        load_sanitizer_suppressions(&store, &cid_bg);
                    run_sanitizer_with_options(
                        &snap,
                        &SanitizerOptions {
                            now_epoch_ms: current_epoch_ms(),
                            tls_expiry_warn_days: 30,
                            suppressed_rule_ids,
                            suppressed_targets,
                        },
                    )
                })
                .await
                .map_err(|e| AppError::internal(format!("sanitizer task failed: {e}")))?;
                drop(events.send(CoreEvent::SanitizerCompleted(report)).await);
                Ok(())
            }
            CoreCommand::BuildIncidents {
                cluster_id,
                namespace,
            } => {
                let snap = self.snapshot_or_empty(&cluster_id);
                let alerts = self
                    .pool
                    .list_prometheus_alerts(&cluster_id)
                    .await
                    .unwrap_or_default();
                let incidents = tokio::task::spawn_blocking(move || {
                    let topo = build_topology(
                        &snap,
                        &TopologyOptions {
                            namespace,
                            ..TopologyOptions::default()
                        },
                    );
                    let raw_events =
                        crate::real_helpers::extract_snapshot_objects_of_kind(&snap, "Event");
                    clustivo_analysis::build_correlated_incidents(
                        &snap,
                        &topo,
                        &alerts,
                        &raw_events,
                        current_epoch_ms(),
                    )
                })
                .await
                .map_err(|e| AppError::internal(format!("incidents task failed: {e}")))?;
                drop(events.send(CoreEvent::IncidentsReady(incidents)).await);
                Ok(())
            }
            CoreCommand::ListAppErrorLogs { filter } => {
                let store = Arc::clone(&self.store);
                let paths = self.paths.clone();
                let (entries, total_stored, log_file_path) =
                    tokio::task::spawn_blocking(move || -> Result<_, AppError> {
                        let current_sess = clustivo_platform::current_session_id();
                        let cleared_after = clustivo_platform::load_logs_cleared_after(&paths);
                        let (db_entries, total_stored) =
                            store.list_app_error_logs(&filter, current_sess)?;
                        let live_entries = clustivo_platform::global_diagnostic_ring().snapshot();
                        let log_path = paths.clustivo_log_file();
                        let daemon_log_path = paths.clustivo_daemon_log_file();
                        let file_entries = clustivo_platform::read_recent_log_files_after(
                            &[log_path.clone(), daemon_log_path],
                            cleared_after,
                        );
                        let merged = crate::diagnostics::merge_error_log_sources(
                            db_entries,
                            live_entries,
                            file_entries,
                            cleared_after,
                            &filter,
                            current_sess,
                        );
                        Ok((
                            merged,
                            total_stored,
                            log_path.to_string_lossy().into_owned(),
                        ))
                    })
                    .await
                    .map_err(|e| AppError::internal(format!("error logs task failed: {e}")))??;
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
            ref restart_cmd @ CoreCommand::RolloutRestart { ref key } => {
                let ts = self.pool.rollout_restart(key).await?;
                let summary = format!(
                    "Rollout restart triggered on {} ({ts})",
                    key.display_qualified()
                );
                let imp = self.impersonation.impersonated_as_label(&key.cluster_id);
                let store = Arc::clone(&self.store);
                let cmd_owned = restart_cmd.clone();
                let sum_owned = summary.clone();
                let now_ms = current_epoch_ms();
                drop(
                    tokio::task::spawn_blocking(move || {
                        SafetyGuard::record_mutation_audit_with_impersonation(
                            &store,
                            &cmd_owned,
                            &sum_owned,
                            now_ms,
                            imp.as_deref(),
                        )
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
            ref scale_cmd @ CoreCommand::ScaleWorkload { ref key, replicas } => {
                let applied = self.pool.scale_workload(key, replicas).await?;
                let summary = format!("Scaled {} to {applied} replicas", key.display_qualified());
                let imp = self.impersonation.impersonated_as_label(&key.cluster_id);
                let store = Arc::clone(&self.store);
                let cmd_owned = scale_cmd.clone();
                let sum_owned = summary.clone();
                let now_ms = current_epoch_ms();
                drop(
                    tokio::task::spawn_blocking(move || {
                        SafetyGuard::record_mutation_audit_with_impersonation(
                            &store,
                            &cmd_owned,
                            &sum_owned,
                            now_ms,
                            imp.as_deref(),
                        )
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
            CoreCommand::StartLogStream(spec) => {
                let spec = *spec;
                let stream_id = spec.stream_id.clone();
                if let Ok(mut cmap) = self.cluster_log_streams.write() {
                    cmap.entry(spec.cluster_id.clone())
                        .or_default()
                        .insert(stream_id.clone());
                    for extra_cid in &spec.additional_cluster_ids {
                        cmap.entry(extra_cid.clone())
                            .or_default()
                            .insert(stream_id.clone());
                    }
                }
                let (log_tx, mut log_rx) = mpsc::channel::<LogChunk>(64);
                let logs_fwd = Arc::clone(&self.logs);
                let log_streams_fwd = Arc::clone(&self.log_streams);
                let cluster_log_streams_fwd = Arc::clone(&self.cluster_log_streams);
                let cid = spec.cluster_id.clone();
                let ns = spec.namespace.clone();
                let fwd_events = events.clone();
                let fwd_cancel = cancel.clone();
                let mut fwd = tokio::spawn(async move {
                    let mut registered_pods: HashSet<String> = HashSet::new();
                    let mut terminated_pods: HashSet<String> = HashSet::new();
                    while let Some(mut chunk) = tokio::select! {
                        biased;
                        () = fwd_cancel.cancelled() => None,
                        item = log_rx.recv() => item,
                    } {
                        for line in &mut chunk.lines {
                            let raw = line.raw_or_plain();
                            let body_raw = strip_leading_rfc3339_timestamp(
                                raw,
                                line.timestamp_rfc3339.as_deref(),
                            );
                            if line.spans.is_empty() && !body_raw.as_bytes().contains(&0x1b) {
                                if body_raw.len() != line.plain_text.len()
                                    || line.plain_text != body_raw
                                {
                                    line.plain_text = body_raw.to_owned();
                                }
                                line.raw_text = None;
                            } else {
                                let (plain, spans) = strip_and_parse_ansi(body_raw);
                                line.raw_text = if body_raw == plain {
                                    None
                                } else {
                                    Some(body_raw.into())
                                };
                                line.plain_text = plain;
                                line.spans = spans;
                            }
                            line.pod_color_index =
                                color_index_for_pod(&line.pod_name, &line.container_name);
                            if line.pod_terminated {
                                terminated_pods.insert(line.pod_name.to_string());
                            }
                            if !registered_pods.contains(line.pod_name.as_ref()) {
                                registered_pods.insert(line.pod_name.to_string());
                                let displaced = log_streams_fwd.write().ok().and_then(|mut map| {
                                    let prev = map.insert(
                                        (cid.clone(), ns.clone(), line.pod_name.to_string()),
                                        stream_id.clone(),
                                    );
                                    prev.filter(|old| {
                                        old != &stream_id && !map.values().any(|s| s == old)
                                    })
                                });
                                if let Some(old_sid) = displaced {
                                    logs_fwd.remove_stream(&old_sid);
                                    if let Ok(mut cmap) = cluster_log_streams_fwd.write() {
                                        for set in cmap.values_mut() {
                                            set.remove(&old_sid);
                                        }
                                        cmap.retain(|_, set| !set.is_empty());
                                    }
                                }
                            }
                            logs_fwd.push_line(&stream_id, line.clone());
                        }
                        if fwd_events
                            .send(CoreEvent::LogChunkReceived(chunk))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    if !terminated_pods.is_empty()
                        && let Ok(mut map) = log_streams_fwd.write()
                    {
                        for pod in &terminated_pods {
                            let key = (cid.clone(), ns.clone(), pod.clone());
                            if matches!(map.get(&key), Some(sid) if sid == &stream_id) {
                                map.remove(&key);
                            }
                        }
                    }
                });
                let res = self.pool.stream_logs(spec, log_tx, cancel).await;
                if tokio::time::timeout(Duration::from_secs(2), &mut fwd)
                    .await
                    .is_err()
                {
                    fwd.abort();
                }
                res
            }
            CoreCommand::StopLogStream { stream_id } => {
                self.logs.remove_stream(&stream_id);
                if let Ok(mut map) = self.log_streams.write() {
                    map.retain(|_, sid| sid != &stream_id);
                }
                Ok(())
            }
            other => Err(AppError::unsupported(format!(
                "web backend adapter does not support command `{other:?}`"
            ))),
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

#[cfg(test)]
mod r3_polish_tests {
    use super::*;
    use clustivo_platform::MockKeychainBackend;
    use clustivo_types::{ClusterUserSettings, NetworkProfile, NetworkTransport, RedactedSecret};

    #[tokio::test]
    async fn store_network_profile_secret_redacts_debug_and_roundtrips_via_keychain() {
        let dir = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(dir.path().to_path_buf());
        let keychain = Arc::new(MockKeychainBackend::new());
        let backend = RealCoreBackend::new_with_paths(paths.clone(), keychain).unwrap();

        let cid = ClusterId::from("corp-cluster");
        let secret_ref = "clustivo:proxy:proxy-1".to_owned();
        let cmd = CoreCommand::StoreNetworkProfileSecret {
            secret_ref: secret_ref.clone(),
            secret: RedactedSecret::new("ultra-sensitive-pw"),
        };
        let dbg = format!("{cmd:?}");
        assert!(
            !dbg.contains("ultra-sensitive-pw"),
            "Debug output must redact secret: {dbg}"
        );
        assert!(dbg.contains("[REDACTED]"));

        let (tx, mut rx) = mpsc::channel(8);
        backend
            .execute(cmd, tx, CancellationToken::new())
            .await
            .unwrap();
        assert!(matches!(
            rx.recv().await,
            Some(CoreEvent::MutationCompleted { action, .. })
                if action == "store_network_profile_secret"
        ));

        let mut cfg = backend.config();
        cfg.network_profiles.push(NetworkProfile {
            id: "proxy-1".to_owned(),
            name: "Corp Proxy".to_owned(),
            transport: NetworkTransport::HttpProxy {
                url: "http://proxy.corp:8080".to_owned(),
                username: None,
            },
            no_proxy: vec!["localhost".to_owned()],
            keychain_secret_ref: Some(secret_ref.clone()),
        });
        cfg.cluster_overrides.insert(
            cid.clone(),
            ClusterUserSettings {
                network_profile_id: Some("proxy-1".to_owned()),
                ..ClusterUserSettings::default()
            },
        );
        let (tx, _rx) = mpsc::channel(8);
        backend
            .execute(
                CoreCommand::SaveConfig(Box::new(cfg)),
                tx,
                CancellationToken::new(),
            )
            .await
            .unwrap();

        let (prof, secret) = backend.resolve_network_profile_and_secret(&cid).await;
        assert_eq!(prof.as_ref().map(|p| p.id.as_str()), Some("proxy-1"));
        assert_eq!(secret.as_deref(), Some("ultra-sensitive-pw"));

        let toml_text = std::fs::read_to_string(paths.config_toml_path()).unwrap();
        assert!(!toml_text.contains("ultra-sensitive-pw"));
    }

    #[tokio::test]
    async fn save_config_forwards_and_clears_cluster_ca_bundle_path() {
        let dir = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(dir.path().to_path_buf());
        let backend =
            RealCoreBackend::new_with_paths(paths, Arc::new(MockKeychainBackend::new())).unwrap();
        let cid = ClusterId::from("ca-cluster");

        let mut cfg = backend.config();
        cfg.cluster_overrides.insert(
            cid.clone(),
            ClusterUserSettings {
                ca_bundle_path: Some("/etc/ssl/corp-ca.pem".to_owned()),
                ..ClusterUserSettings::default()
            },
        );
        let (tx, _rx) = mpsc::channel(8);
        backend
            .execute(
                CoreCommand::SaveConfig(Box::new(cfg)),
                tx,
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(
            backend
                .pool
                .cluster_tls_override(&cid)
                .and_then(|o| o.ca_bundle_path),
            Some(std::path::PathBuf::from("/etc/ssl/corp-ca.pem"))
        );

        let mut cleared = backend.config();
        cleared.cluster_overrides.remove(&cid);
        let (tx, _rx) = mpsc::channel(8);
        backend
            .execute(
                CoreCommand::SaveConfig(Box::new(cleared)),
                tx,
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(
            backend
                .pool
                .cluster_tls_override(&cid)
                .and_then(|o| o.ca_bundle_path),
            None
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn reauth_cluster_streams_live_device_code_hint() {
        let dir = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(dir.path().to_path_buf());
        let backend =
            RealCoreBackend::new_with_paths(paths, Arc::new(MockKeychainBackend::new())).unwrap();
        let cid = ClusterId::from("sso-cluster");
        let ctx = clustivo_k8s::ResolvedKubeContext {
            entry: ClusterCatalogEntry {
                cluster_id: cid.clone(),
                context_name: "sso-ctx".to_owned(),
                cluster_name: "sso-cluster".to_owned(),
                display_name: "SSO Cluster".to_owned(),
                server_url: "https://127.0.0.1:9".to_owned(),
                ..ClusterCatalogEntry::default()
            },
            kubeconfig_path: dir.path().join("kubeconfig"),
            context_name: "sso-ctx".to_owned(),
            cluster_name: "sso-cluster".to_owned(),
            user_name: Some("sso-user".to_owned()),
            detected_auth: clustivo_k8s::DetectedAuthProvider::Oidc {
                binary: Some("kubelogin".to_owned()),
            },
            exec_command: Some("sh".to_owned()),
            exec_args: vec![
                "-c".to_owned(),
                "echo 'To sign in, open https://device.sso.local and enter code ABCD-1234' >&2; exit 0".to_owned(),
            ],
            exec_env: BTreeMap::new(),
            tls_server_name: None,
        };
        backend.pool.register_contexts(vec![ctx]);

        let (tx, mut rx) = mpsc::channel(16);
        let res = backend
            .execute(
                CoreCommand::ReauthCluster {
                    cluster_id: cid.clone(),
                },
                tx,
                CancellationToken::new(),
            )
            .await;
        assert!(res.is_err(), "unreachable cluster should fail reconnect");

        let mut saw_hint = false;
        while let Ok(ev) = rx.try_recv() {
            if let CoreEvent::ClusterStateChanged {
                cluster_id,
                state: ClusterConnectionState::SignInNeeded(msg),
                ..
            } = ev
                && cluster_id == cid
                && msg.contains("https://device.sso.local")
                && msg.contains("ABCD-1234")
            {
                saw_hint = true;
            }
        }
        assert!(
            saw_hint,
            "expected live SignInNeeded event with device-code URL and code"
        );
    }
}

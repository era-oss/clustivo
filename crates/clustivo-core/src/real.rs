//! Live [`CoreBackend`] composing all four Layer 1 engines (`clustivo-k8s`, `clustivo-helm`,
//! `clustivo-analysis`, `clustivo-terminal`) with `LocalStore`, `KeychainBackend`, and
//! [`SafetyGuard`].

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use clustivo_analysis::{
    NodeTopology, SanitizerOptions, TopologyOptions, build_change_timeline, build_node_topology,
    build_rbac_subject_tree, build_topology, build_xray_tree, compute_capacity_matrix,
    compute_reachability, derive_workload_status, run_sanitizer_with_options,
    triage_pod_with_events,
};
use clustivo_helm::{
    HelmChartOptions, HelmCli, HelmCliScope, HelmCommandOutput, argocd_refresh_patch,
    diff_helm_revisions, flux_reconcile_patch, flux_suspend_patch, parse_gitops_object,
};
use clustivo_k8s::{
    ClusterPool, DrainOptions, DrainReport, KubeconfigCatalog, KubeconfigWatcher, NodeDebugPodSpec,
    PodExecOptions, WatchBatch,
    codec::{json_to_yaml, strip_neat_gitops_yaml},
    is_sign_in_error, stream_logs_watching_rollout,
};
use clustivo_platform::process::resolve_login_shell_path;
use clustivo_platform::{
    AuditLogEntry, CLUSTIVO_KEYCHAIN_SERVICE, KeychainBackend, LocalStore, OsKeychainBackend,
    StandardPaths, detect_platform_profile, load_config_or_default, save_config_atomic,
};
use clustivo_terminal::{
    EphemeralKubeconfigGuard, EphemeralKubeconfigSpec, LocalPtyConfig, LogEngine, TerminalManager,
};
use clustivo_types::{
    AppConfig, AppError, ChangeTimelineEntry, ClusterCatalogEntry, ClusterConnectionState,
    ClusterId, ClusterSnapshot, CoreCommand, CoreEvent, ExportFormat, GitOpsAppSummary,
    HelmReleaseDetail, HelmReleaseSummary, LogChunk, LogStreamId, LogTarget, MetricUnit,
    MetricsSeries, ObjectKey, PlatformProfile, PortForwardId, PortForwardStatus, ResourceKindRef,
    ResourceRecord, SecurityReportSummary, TerminalSessionId, TerminalSize, TerminalTarget,
};
use serde_json::Value;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::CoreBackend;
use crate::ai_acp::AiApprovalStore;
use crate::mcp::LocalMcpServer;
use crate::real_helpers::{
    LogStreamIndex, apply_watch_batch_to_snapshot, cached_events_for_pod, catalog_for_config,
    compute_used_by_refs, current_epoch_ms, format_resource_export, load_helm_releases_for_cluster,
    load_sanitizer_suppressions, merge_metrics_series, redact_helm_release_detail,
    strip_volatile_yaml_fields,
};
use crate::safety::{MutationAction, SafetyGuard};
use crate::updater::UpdateEngine;

type HelmCacheKey = (String, String, u32);

struct DebugPodCleanup {
    cluster_id: ClusterId,
    namespace: String,
    pod_name: String,
}

/// Live backend composing Layer 1 engines with local SQLite/TOML persistence, OS Keychain,
/// and [`SafetyGuard`] mutation enforcement.
pub struct RealCoreBackend {
    paths: StandardPaths,
    profile: PlatformProfile,
    config: RwLock<AppConfig>,
    pub(crate) pool: ClusterPool,
    store: Arc<LocalStore>,
    keychain: Arc<dyn KeychainBackend>,
    terminals: TerminalManager,
    logs: Arc<LogEngine>,
    snapshots: Arc<RwLock<BTreeMap<ClusterId, ClusterSnapshot>>>,
    log_streams: LogStreamIndex,
    last_catalog: RwLock<Vec<ClusterCatalogEntry>>,
    kubeconfig_watcher: RwLock<Option<(KubeconfigWatcher, CancellationToken)>>,
    helm_cache: RwLock<BTreeMap<ClusterId, BTreeMap<HelmCacheKey, HelmReleaseDetail>>>,
    security_cache: RwLock<BTreeMap<ClusterId, Vec<SecurityReportSummary>>>,
    metrics_cache: RwLock<BTreeMap<ClusterId, Vec<MetricsSeries>>>,
    ai_approvals: AiApprovalStore,
    mcp_server: LocalMcpServer,
    watch_cancels: RwLock<BTreeMap<(ClusterId, String), CancellationToken>>,
    log_cancels: RwLock<BTreeMap<LogStreamId, CancellationToken>>,
    pf_cancels: RwLock<BTreeMap<PortForwardId, CancellationToken>>,
    term_cancels: RwLock<BTreeMap<TerminalSessionId, CancellationToken>>,
    debug_pods: RwLock<BTreeMap<TerminalSessionId, DebugPodCleanup>>,
    updater: Arc<UpdateEngine>,
}

impl Drop for RealCoreBackend {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.kubeconfig_watcher.write()
            && let Some((_, tok)) = guard.take()
        {
            tok.cancel();
        }
        let _ = self.mcp_server.stop();
    }
}

impl RealCoreBackend {
    /// Creates a live backend using OS-standard paths (honoring `CLUSTIVO_HOME`) and OS keychain.
    pub fn new() -> Result<Self, AppError> {
        let paths = StandardPaths::resolve()?;
        Self::new_with_paths(paths, Arc::new(OsKeychainBackend))
    }

    /// Creates a live backend bound to explicit hermetic `paths` and a custom [`KeychainBackend`].
    pub fn new_with_paths(
        paths: StandardPaths,
        keychain: Arc<dyn KeychainBackend>,
    ) -> Result<Self, AppError> {
        let config = load_config_or_default(&paths)?;
        let store = Arc::new(LocalStore::open(&paths)?);
        let profile = detect_platform_profile();
        let updater = Arc::new(UpdateEngine::new(&profile));
        let pool = ClusterPool::with_rate_limit(config.api_qps, config.api_burst);
        Ok(Self {
            paths,
            profile,
            config: RwLock::new(config),
            pool,
            store,
            keychain,
            terminals: TerminalManager::new(),
            logs: Arc::new(LogEngine::new()),
            snapshots: Arc::new(RwLock::new(BTreeMap::new())),
            log_streams: Arc::new(RwLock::new(BTreeMap::new())),
            last_catalog: RwLock::new(Vec::new()),
            kubeconfig_watcher: RwLock::new(None),
            helm_cache: RwLock::new(BTreeMap::new()),
            security_cache: RwLock::new(BTreeMap::new()),
            metrics_cache: RwLock::new(BTreeMap::new()),
            ai_approvals: AiApprovalStore::new(),
            mcp_server: LocalMcpServer::new(),
            watch_cancels: RwLock::new(BTreeMap::new()),
            log_cancels: RwLock::new(BTreeMap::new()),
            pf_cancels: RwLock::new(BTreeMap::new()),
            term_cancels: RwLock::new(BTreeMap::new()),
            debug_pods: RwLock::new(BTreeMap::new()),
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

    pub(crate) fn snapshot_map_clone(&self) -> BTreeMap<ClusterId, ClusterSnapshot> {
        self.snapshots
            .read()
            .ok()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub(crate) fn snapshots_arc(&self) -> Arc<RwLock<BTreeMap<ClusterId, ClusterSnapshot>>> {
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

    pub(crate) fn mcp_server(&self) -> &LocalMcpServer {
        &self.mcp_server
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
        if let Ok(mut guard) = self.metrics_cache.write() {
            let merged =
                merge_metrics_series(guard.get(cluster_id).map_or(&[], Vec::as_slice), incoming);
            guard.insert(cluster_id.clone(), merged.clone());
            merged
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
    /// files automatically reload the catalog and emit `CoreEvent::CatalogUpdated`.
    pub fn start_kubeconfig_watcher(&self, events: mpsc::Sender<CoreEvent>) {
        let cfg = self.config();
        let catalog = catalog_for_config(&cfg);
        let (path_tx, mut path_rx) = mpsc::channel::<std::path::PathBuf>(16);
        let Ok(watcher) = catalog.start_watcher(path_tx) else {
            return;
        };
        let cancel = CancellationToken::new();
        if let Ok(mut guard) = self.kubeconfig_watcher.write()
            && let Some((_, prev_tok)) = guard.replace((watcher, cancel.clone()))
        {
            prev_tok.cancel();
        }

        let catalog_bg = catalog;
        let cfg_bg = cfg;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = cancel.cancelled() => break,
                    changed = path_rx.recv() => {
                        if changed.is_none() {
                            break;
                        }
                        // Debounce rapid editor write/rename bursts
                        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                        while path_rx.try_recv().is_ok() {}
                        if let Ok(contexts) = catalog_bg.load_resolved_contexts() {
                            let entries: Vec<ClusterCatalogEntry> = contexts
                                .into_iter()
                                .map(|ctx| {
                                    let mut e = ctx.entry;
                                    e.read_only = SafetyGuard::is_effective_read_only(
                                        &e.cluster_id,
                                        &cfg_bg,
                                    );
                                    e
                                })
                                .collect();
                            if events.send(CoreEvent::CatalogUpdated(entries)).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        });
    }

    #[must_use]
    pub fn store(&self) -> &Arc<LocalStore> {
        &self.store
    }

    /// Applies transient CLI session overrides in memory (never persisted to disk or kubeconfig).
    pub fn apply_session_overrides(
        &self,
        kubeconfig_path: Option<&std::path::Path>,
        global_read_only: bool,
    ) {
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
        catalog_for_config(&self.config())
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
        self.snapshots
            .read()
            .ok()
            .and_then(|g| g.get(cluster_id).cloned())
    }

    /// Lists recorded redacted write-audit entries from SQLite.
    pub fn list_audit_entries(
        &self,
        cluster_id: Option<&ClusterId>,
        limit: usize,
    ) -> Result<Vec<AuditLogEntry>, AppError> {
        self.store.list_audit_entries(cluster_id, limit)
    }

    /// Persists a redacted mutation audit record into the local SQLite store.
    pub fn audit_mutation(
        &self,
        cmd: &CoreCommand,
        summary: &str,
    ) -> Result<Option<i64>, AppError> {
        SafetyGuard::record_mutation_audit(&self.store, cmd, summary, current_epoch_ms())
    }

    /// Cordons a Node (enforcing [`SafetyGuard`] and writing a SQLite audit record).
    pub async fn cordon_node(
        &self,
        cluster_id: &ClusterId,
        node_name: &str,
    ) -> Result<(), AppError> {
        let cfg = self.config();
        SafetyGuard::check_mutation_action(
            MutationAction::CordonNode,
            cluster_id,
            Some(node_name),
            None,
            &cfg,
        )?;
        self.pool.cordon_node(cluster_id, node_name).await?;
        drop(SafetyGuard::record_action_audit(
            &self.store,
            cluster_id,
            MutationAction::CordonNode,
            &format!("Node/{node_name}"),
            "Marked node unschedulable",
            current_epoch_ms(),
        ));
        Ok(())
    }

    /// Uncordons a Node (enforcing [`SafetyGuard`] and writing a SQLite audit record).
    pub async fn uncordon_node(
        &self,
        cluster_id: &ClusterId,
        node_name: &str,
    ) -> Result<(), AppError> {
        let cfg = self.config();
        SafetyGuard::check_mutation_action(
            MutationAction::CordonNode,
            cluster_id,
            Some(node_name),
            None,
            &cfg,
        )?;
        self.pool.uncordon_node(cluster_id, node_name).await?;
        drop(SafetyGuard::record_action_audit(
            &self.store,
            cluster_id,
            MutationAction::CordonNode,
            &format!("Node/{node_name}"),
            "Marked node schedulable",
            current_epoch_ms(),
        ));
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
        SafetyGuard::check_mutation_action(
            MutationAction::DrainNode,
            cluster_id,
            Some(node_name),
            confirmation_name,
            &cfg,
        )?;
        let report = self.pool.drain_node(cluster_id, node_name, options).await?;
        drop(SafetyGuard::record_action_audit(
            &self.store,
            cluster_id,
            MutationAction::DrainNode,
            &format!("Node/{node_name}"),
            &format!(
                "evicted={}, skipped={}, pdb_blocked={}",
                report.evicted_pods.len(),
                report.skipped_pods.len(),
                report.pdb_blocked_pods.len()
            ),
            current_epoch_ms(),
        ));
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
        SafetyGuard::check_mutation_action(
            MutationAction::SecretEdit,
            &key.cluster_id,
            Some(&key.name),
            None,
            &cfg,
        )?;
        let result = self
            .pool
            .patch_secret_data(key, updates, remove_keys)
            .await?;
        let key_names: Vec<&str> = updates.keys().map(String::as_str).collect();
        drop(SafetyGuard::record_action_audit(
            &self.store,
            &key.cluster_id,
            MutationAction::SecretEdit,
            &format!("Secret/{}", key.display_qualified()),
            &format!(
                "updated keys={key_names:?}, removed_count={}",
                remove_keys.len()
            ),
            current_epoch_ms(),
        ));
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
            SafetyGuard::check_mutation_action(
                MutationAction::HelmUpgrade,
                cluster_id,
                Some(release_name),
                None,
                &cfg,
            )?;
        }
        let cli = HelmCli::new();
        let output = cli.upgrade(scope, release_name, chart, options).await?;
        if !options.dry_run {
            drop(SafetyGuard::record_action_audit(
                &self.store,
                cluster_id,
                MutationAction::HelmUpgrade,
                &format!("HelmRelease/{release_name}"),
                &format!("upgraded chart={chart}"),
                current_epoch_ms(),
            ));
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
        SafetyGuard::check_mutation_action(
            MutationAction::HelmRollback,
            cluster_id,
            Some(release_name),
            None,
            &cfg,
        )?;
        let cli = HelmCli::new();
        let output = cli
            .rollback(scope, release_name, revision, false, false)
            .await?;
        drop(SafetyGuard::record_action_audit(
            &self.store,
            cluster_id,
            MutationAction::HelmRollback,
            &format!("HelmRelease/{release_name}"),
            &format!("rolled back to rev {revision}"),
            current_epoch_ms(),
        ));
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
        SafetyGuard::check_mutation_action(
            MutationAction::HelmUninstall,
            cluster_id,
            Some(release_name),
            confirmation_name,
            &cfg,
        )?;
        let cli = HelmCli::new();
        let output = cli
            .uninstall(scope, release_name, keep_history, false)
            .await?;
        drop(SafetyGuard::record_action_audit(
            &self.store,
            cluster_id,
            MutationAction::HelmUninstall,
            &format!("HelmRelease/{release_name}"),
            &format!("uninstalled keep_history={keep_history}"),
            current_epoch_ms(),
        ));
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
        SafetyGuard::check_mutation_action(
            MutationAction::GitOpsReconcile,
            cluster_id,
            Some(resource_name),
            None,
            &cfg,
        )?;
        let now_str = current_epoch_ms().to_string();
        if is_argocd {
            Ok(argocd_refresh_patch(hard_refresh))
        } else {
            Ok(flux_reconcile_patch(&now_str))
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
        SafetyGuard::check_mutation_action(
            MutationAction::GitOpsReconcile,
            cluster_id,
            Some(resource_name),
            None,
            &cfg,
        )?;
        Ok(flux_suspend_patch(suspend))
    }

    pub(crate) fn snapshot_or_empty(&self, cluster_id: &ClusterId) -> ClusterSnapshot {
        self.snapshots
            .read()
            .ok()
            .and_then(|g| g.get(cluster_id).cloned())
            .unwrap_or_else(|| ClusterSnapshot {
                cluster_id: cluster_id.clone(),
                cluster_name: cluster_id.0.clone(),
                connection_state: self.pool.connection_state(cluster_id),
                read_only: SafetyGuard::is_effective_read_only(cluster_id, &self.config()),
                captured_at_epoch_ms: current_epoch_ms(),
                ..ClusterSnapshot::default()
            })
    }

    fn update_snapshot_batch(&self, batch: &WatchBatch) {
        let effective_ro = SafetyGuard::is_effective_read_only(&batch.cluster_id, &self.config());
        if let Ok(mut guard) = self.snapshots.write() {
            let entry = guard
                .entry(batch.cluster_id.clone())
                .or_insert_with(|| ClusterSnapshot {
                    cluster_id: batch.cluster_id.clone(),
                    cluster_name: batch.cluster_id.0.clone(),
                    connection_state: ClusterConnectionState::Connected,
                    read_only: effective_ro,
                    ..ClusterSnapshot::default()
                });
            entry.read_only = effective_ro;
            apply_watch_batch_to_snapshot(entry, batch);
            Self::refresh_derived_pod_health(entry);
        }
    }

    fn refresh_derived_pod_health(snapshot: &mut ClusterSnapshot) {
        let pods: Vec<ResourceRecord> = snapshot
            .resources_by_kind
            .get(&ResourceKindRef::pod().canonical_key())
            .cloned()
            .unwrap_or_default();
        if pods.is_empty() {
            return;
        }
        let pod_refs: Vec<&ResourceRecord> = pods.iter().collect();
        let rs_by_owner: BTreeMap<String, Vec<String>> = snapshot
            .resources_by_kind
            .iter()
            .filter(|(k, _)| k.ends_with("/ReplicaSet"))
            .flat_map(|(_, rows)| rows.iter())
            .fold(BTreeMap::new(), |mut acc, rs| {
                for owner in &rs.owner_uids {
                    acc.entry(owner.as_str().to_owned())
                        .or_default()
                        .push(rs.key.uid.as_str().to_owned());
                }
                acc
            });
        for (kind_key, records) in &mut snapshot.resources_by_kind {
            if kind_key.ends_with("/Deployment")
                || kind_key.ends_with("/StatefulSet")
                || kind_key.ends_with("/DaemonSet")
                || kind_key.ends_with("/ReplicaSet")
                || kind_key.ends_with("/Job")
            {
                for wl in records.iter_mut() {
                    let rs_uids: Vec<&str> = rs_by_owner
                        .get(wl.key.uid.as_str())
                        .map(|v| v.iter().map(String::as_str).collect())
                        .unwrap_or_default();
                    let derived = derive_workload_status(wl, &pod_refs, &rs_uids);
                    if derived.total_pods > 0 {
                        wl.derived_pod_health = Some(derived);
                    }
                }
            }
        }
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
            && let Some(ref secret_ref) = prof.keychain_secret_ref
        {
            self.keychain
                .get_secret(CLUSTIVO_KEYCHAIN_SERVICE, secret_ref)
                .ok()
                .flatten()
        } else {
            None
        };
        (profile, secret)
    }

    async fn ensure_helm_cache(
        &self,
        cluster_id: &ClusterId,
        namespace: Option<&str>,
    ) -> Result<BTreeMap<HelmCacheKey, HelmReleaseDetail>, AppError> {
        let loaded = load_helm_releases_for_cluster(&self.pool, cluster_id, namespace).await?;
        if let Ok(mut guard) = self.helm_cache.write() {
            let entry = guard.entry(cluster_id.clone()).or_default();
            for (k, v) in &loaded {
                entry.insert(k.clone(), v.clone());
            }
            return Ok(entry.clone());
        }
        Ok(loaded)
    }

    pub(crate) async fn handle_reload_kubeconfigs(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let mut cfg = self.config();
        let catalog = catalog_for_config(&cfg);
        let contexts = self.pool.reload_from_catalog(&catalog)?;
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
                e.read_only = SafetyGuard::is_effective_read_only(&e.cluster_id, &cfg);
                e.connection_state = self.pool.connection_state(&e.cluster_id);
                e
            })
            .collect();
        if let Ok(mut guard) = self.last_catalog.write() {
            *guard = entries.clone();
        }
        self.start_kubeconfig_watcher(events.clone());
        drop(events.send(CoreEvent::CatalogUpdated(entries)).await);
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
    }

    async fn handle_connect_cluster(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        self.apply_cluster_ca_bundle_override(&cluster_id, &self.config());
        let (profile, secret) = self.resolve_network_profile_and_secret(&cluster_id).await;
        match self
            .pool
            .connect_with_profile(&cluster_id, profile.as_ref(), secret.as_deref())
            .await
        {
            Ok(session) => {
                let prom_cfg = self
                    .config()
                    .cluster_overrides
                    .get(&cluster_id)
                    .and_then(|ov| ov.prometheus.clone());
                session.set_prometheus_config(prom_cfg);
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

    /// Emits connected state, discovered kinds, namespaces, and control-plane probe results.
    pub async fn emit_post_connect_events(
        &self,
        cluster_id: &ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) {
        let kinds = self
            .pool
            .list_discovered_kinds(cluster_id)
            .await
            .unwrap_or_default();
        let namespaces = self
            .pool
            .list_namespaces(cluster_id)
            .await
            .unwrap_or_default();
        let cp = self.pool.probe_control_plane(cluster_id).await.ok();
        let version = cp.as_ref().map(|h| h.version.clone());

        if let Ok(mut guard) = self.snapshots.write() {
            let snap = guard
                .entry(cluster_id.clone())
                .or_insert_with(|| ClusterSnapshot {
                    cluster_id: cluster_id.clone(),
                    cluster_name: cluster_id.0.clone(),
                    ..ClusterSnapshot::default()
                });
            snap.connection_state = ClusterConnectionState::Connected;
            snap.read_only = SafetyGuard::is_effective_read_only(cluster_id, &self.config());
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
        drop(
            events
                .send(CoreEvent::NamespacesUpdated {
                    cluster_id: cluster_id.clone(),
                    namespaces,
                })
                .await,
        );
        drop(
            events
                .send(CoreEvent::DiscoveredKindsUpdated {
                    cluster_id: cluster_id.clone(),
                    kinds,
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
        events: &mpsc::Sender<CoreEvent>,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        let mut rxs = Vec::new();
        for cid in cluster_ids {
            let child_cancel = cancel.child_token();
            if let Ok(mut guard) = self.watch_cancels.write()
                && let Some(prev) =
                    guard.insert((cid.clone(), kind.canonical_key()), child_cancel.clone())
            {
                prev.cancel();
            }
            let (batch_tx, batch_rx) = mpsc::channel::<Result<WatchBatch, AppError>>(64);
            self.pool.watch_resource_kind(
                &cid,
                kind.clone(),
                namespace.clone(),
                batch_tx,
                child_cancel,
            )?;
            rxs.push((cid, batch_rx));
        }

        if rxs.is_empty() {
            return Ok(());
        }

        let (merge_tx, mut merge_rx) =
            mpsc::channel::<(ClusterId, Result<WatchBatch, AppError>)>(64);
        let mut tasks = Vec::new();
        for (cid, mut rx) in rxs {
            let tx = merge_tx.clone();
            let c = cancel.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        () = c.cancelled() => break,
                        item = rx.recv() => {
                            let Some(res) = item else { break };
                            if tx.send((cid.clone(), res)).await.is_err() {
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
                () = cancel.cancelled() => break,
                item = merge_rx.recv() => {
                    let Some((cid, res)) = item else { break };
                    match res {
                        Ok(batch) => {
                            self.update_snapshot_batch(&batch);
                            if events
                                .send(CoreEvent::ResourceBatch {
                                    cluster_id: batch.cluster_id,
                                    kind: batch.kind,
                                    is_reset: batch.is_reset,
                                    upserts: batch.upserts,
                                    deletes: batch.deletes,
                                })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(err) => {
                            if is_sign_in_error(&err) {
                                drop(
                                    events
                                        .send(CoreEvent::ClusterStateChanged {
                                            cluster_id: cid,
                                            state: ClusterConnectionState::SignInNeeded(
                                                err.detail.clone().unwrap_or_else(|| err.message.clone()),
                                            ),
                                            version: None,
                                        })
                                        .await,
                                );
                            } else {
                                drop(events.send(CoreEvent::Error(err)).await);
                            }
                        }
                    }
                }
            }
        }

        for task in tasks {
            task.abort();
        }
        Ok(())
    }

    async fn handle_open_terminal(
        &self,
        session_id: TerminalSessionId,
        target: TerminalTarget,
        size: TerminalSize,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(128);
        let session_cancel = CancellationToken::new();

        let snapshot = match target {
            TerminalTarget::LocalContextShell {
                cluster_id,
                namespace,
                shell,
            } => {
                let login_path = resolve_login_shell_path().await;
                let ephemeral_kubeconfig = self.pool.session(&cluster_id).ok().and_then(|sess| {
                    let ctx_name = self
                        .cached_catalog_entries()
                        .into_iter()
                        .find(|e| e.cluster_id == cluster_id)
                        .map(|e| e.context_name)
                        .unwrap_or_else(|| cluster_id.0.clone());
                    let spec = EphemeralKubeconfigSpec {
                        context_name: ctx_name,
                        cluster_name: Some(cluster_id.0.clone()),
                        server: sess.server_url.clone(),
                        namespace: namespace.clone(),
                        ca_data_b64: sess.ca_data_base64(),
                        ..EphemeralKubeconfigSpec::default()
                    };
                    EphemeralKubeconfigGuard::for_context(&spec)
                        .ok()
                        .map(Arc::new)
                });
                let kubeconfig_path = if ephemeral_kubeconfig.is_none() {
                    self.cached_catalog_entries()
                        .into_iter()
                        .find(|e| e.cluster_id == cluster_id)
                        .map(|e| std::path::PathBuf::from(e.kubeconfig_path))
                } else {
                    None
                };
                let pty_cfg = LocalPtyConfig {
                    shell,
                    size,
                    kubeconfig_path,
                    ephemeral_kubeconfig,
                    login_path,
                    context_name: Some(cluster_id.0),
                    namespace,
                    ..LocalPtyConfig::default()
                };
                self.terminals
                    .open_local(session_id.clone(), pty_cfg, Some(out_tx))?
            }
            TerminalTarget::PodExec {
                cluster_id,
                namespace,
                pod,
                container,
                command,
            } => {
                let opts = PodExecOptions {
                    namespace,
                    pod,
                    container: (!container.is_empty()).then_some(container),
                    command,
                    tty: true,
                    stdin: true,
                    stdout: true,
                    stderr: false,
                };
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
                self.terminals.open_remote(
                    session_id.clone(),
                    size,
                    stdout,
                    stdin,
                    resize_tx,
                    Some(out_tx),
                    session_cancel.clone(),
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
                self.terminals.open_remote(
                    session_id.clone(),
                    size,
                    stdout,
                    stdin,
                    resize_tx,
                    Some(out_tx),
                    session_cancel.clone(),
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
                drop(SafetyGuard::record_action_audit(
                    &self.store,
                    &cluster_id,
                    MutationAction::NodeDebugShell,
                    &format!("Node/{node_name}"),
                    &format!("Opened privileged node debug pod `{ns}/{pod_name}` (image={image})"),
                    current_epoch_ms(),
                ));
                if let Ok(mut guard) = self.debug_pods.write() {
                    guard.insert(
                        session_id.clone(),
                        DebugPodCleanup {
                            cluster_id: cluster_id.clone(),
                            namespace: ns.clone(),
                            pod_name: pod_name.clone(),
                        },
                    );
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
                        if let Ok(mut guard) = self.debug_pods.write() {
                            guard.remove(&session_id);
                        }
                        drop(
                            self.pool
                                .delete_node_debug_pod(&cluster_id, &ns, &pod_name)
                                .await,
                        );
                        return Err(err);
                    }
                };
                let parts = exec.into_io_parts();
                let (Some(stdout), Some(stdin)) = (parts.stdout, parts.stdin) else {
                    if let Ok(mut guard) = self.debug_pods.write() {
                        guard.remove(&session_id);
                    }
                    drop(
                        self.pool
                            .delete_node_debug_pod(&cluster_id, &ns, &pod_name)
                            .await,
                    );
                    return Err(AppError::internal("debug pod session missing stdio"));
                };
                let resize_tx = parts.resize.unwrap_or_else(|| {
                    let (tx, _rx) = mpsc::channel(1);
                    tx
                });
                self.terminals.open_remote(
                    session_id.clone(),
                    size,
                    stdout,
                    stdin,
                    resize_tx,
                    Some(out_tx),
                    session_cancel.clone(),
                )
            }
        };

        if let Ok(mut guard) = self.term_cancels.write()
            && let Some(prev) = guard.insert(session_id.clone(), session_cancel.clone())
        {
            prev.cancel();
        }

        drop(
            events
                .send(CoreEvent::TerminalFrameUpdated {
                    session_id: session_id.clone(),
                    snapshot,
                })
                .await,
        );

        let ev_tx = events.clone();
        let sid = session_id.clone();
        loop {
            tokio::select! {
                () = session_cancel.cancelled() => break,
                chunk = out_rx.recv() => {
                    if chunk.is_none() {
                        break;
                    }
                    if let Some(snap) = self.terminals.snapshot(&sid)
                        && ev_tx
                            .send(CoreEvent::TerminalFrameUpdated {
                                session_id: sid.clone(),
                                snapshot: snap,
                            })
                            .await
                            .is_err()
                    {
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    async fn handle_poll_metrics(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let mut series: Vec<MetricsSeries> = self
            .pool
            .poll_metrics(&cluster_id, namespace.as_deref())
            .await
            .unwrap_or_default();

        if series.is_empty()
            && let Ok(Some(prom_svc)) = self.pool.discover_prometheus(&cluster_id).await
        {
            let now_secs = current_epoch_ms() / 1_000;
            let start_secs = now_secs - 3_600;
            if let Ok(prom_cpu) = self
                .pool
                .query_prometheus_range(
                    &cluster_id,
                    &prom_svc,
                    "sum(rate(container_cpu_usage_seconds_total[5m])) * 1000",
                    start_secs,
                    now_secs,
                    60,
                    MetricUnit::Millicores,
                )
                .await
            {
                series.extend(prom_cpu);
            }
        }

        let series = self.merge_and_store_metrics(&cluster_id, series);
        drop(
            events
                .send(CoreEvent::MetricsUpdated { cluster_id, series })
                .await,
        );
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
                cancel,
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
            Ok(_) => self.handle_connect_cluster(cluster_id, events).await,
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
        next_cfg: AppConfig,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let prev_cfg = self.config();
        save_config_atomic(&self.paths, &next_cfg)?;
        let mut affected: HashSet<ClusterId> = prev_cfg.cluster_overrides.keys().cloned().collect();
        affected.extend(next_cfg.cluster_overrides.keys().cloned());
        for cid in &affected {
            self.apply_cluster_ca_bundle_override(cid, &next_cfg);
        }
        self.replace_in_memory_config(next_cfg);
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
        let current_cfg = self.config();
        SafetyGuard::check_command(&cmd, &current_cfg)?;

        match cmd {
            CoreCommand::ReloadKubeconfigs => self.handle_reload_kubeconfigs(&events).await,
            CoreCommand::ConnectCluster { cluster_id } => {
                self.handle_connect_cluster(cluster_id, &events).await
            }
            CoreCommand::DisconnectCluster { cluster_id } => {
                self.pool.disconnect(&cluster_id).await?;
                if let Ok(mut guard) = self.watch_cancels.write() {
                    let keys: Vec<(ClusterId, String)> = guard
                        .keys()
                        .filter(|(cid, _)| cid == &cluster_id)
                        .cloned()
                        .collect();
                    for k in keys {
                        if let Some(tok) = guard.remove(&k) {
                            tok.cancel();
                        }
                    }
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
                self.handle_reauth_cluster(cluster_id, &events, cancel)
                    .await
            }
            CoreCommand::ProbeControlPlane { cluster_id } => {
                let health = self.pool.probe_control_plane(&cluster_id).await?;
                if let Ok(mut guard) = self.snapshots.write()
                    && let Some(snap) = guard.get_mut(&cluster_id)
                {
                    snap.control_plane = Some(health.clone());
                    snap.server_version = Some(health.version.clone());
                }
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
            } => {
                self.handle_watch_resource_kind(cluster_ids, kind, namespace, &events, &cancel)
                    .await
            }
            CoreCommand::UnwatchResourceKind { cluster_id, kind } => {
                if let Ok(mut guard) = self.watch_cancels.write()
                    && let Some(tok) = guard.remove(&(cluster_id.clone(), kind.canonical_key()))
                {
                    tok.cancel();
                }
                self.pool.unwatch_resource_kind(&cluster_id, &kind, None)?;
                Ok(())
            }
            CoreCommand::FetchResourceFull {
                key,
                strip_managed_fields,
            } => {
                let (mut yaml, mut raw_json) = self
                    .pool
                    .fetch_resource_yaml(&key, strip_managed_fields)
                    .await?;
                if key.kind.group.is_empty() && key.kind.kind == "Secret" {
                    raw_json = SafetyGuard::redact_json_secrets(&raw_json);
                    yaml = json_to_yaml(&raw_json)
                        .unwrap_or_else(|_| SafetyGuard::redact_yaml_secrets(&yaml));
                }
                let snap = self.snapshot_or_empty(&key.cluster_id);
                let used_by = compute_used_by_refs(&snap, &key);
                let triage = if key.kind.kind == "Pod" {
                    let events_for_pod =
                        cached_events_for_pod(&snap, key.namespace.as_deref(), &key.name);
                    let temp_record = ResourceRecord {
                        key: key.clone(),
                        status_phase: raw_json
                            .pointer("/status/phase")
                            .and_then(Value::as_str)
                            .unwrap_or("Unknown")
                            .to_owned(),
                        summary_json: Some(raw_json.clone()),
                        ..ResourceRecord::default()
                    };
                    triage_pod_with_events(&temp_record, &events_for_pod)
                } else {
                    None
                };
                drop(
                    events
                        .send(CoreEvent::ResourceFullLoaded {
                            key,
                            yaml,
                            triage,
                            used_by,
                            raw_json,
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
                let (mut left_yaml, left_json) =
                    self.pool.fetch_resource_yaml(&left, strip_volatile).await?;
                let (mut right_yaml, right_json) = self
                    .pool
                    .fetch_resource_yaml(&right, strip_volatile)
                    .await?;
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
                match self.pool.apply_yaml(&cluster_id, &yaml, true, false).await {
                    Ok(outcome) => {
                        let safe_right = SafetyGuard::redact_yaml_secrets(&outcome.resulting_yaml);
                        drop(
                            events
                                .send(CoreEvent::DryRunResult {
                                    cluster_id,
                                    ok: true,
                                    diff_left: String::new(),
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
                                    diff_left: String::new(),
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
                let outcome = self
                    .pool
                    .apply_yaml(cluster_id, yaml, false, force_conflicts)
                    .await?;
                let summary = format!("Applied {}", outcome.applied_objects.join(", "));
                drop(self.audit_mutation(apply_cmd, &summary));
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
                let applied = self.pool.scale_workload(key, replicas).await?;
                let summary = format!("Scaled {} to {applied} replicas", key.display_qualified());
                drop(self.audit_mutation(scale_cmd, &summary));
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
                drop(self.audit_mutation(restart_cmd, &summary));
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
                drop(self.audit_mutation(del_cmd, &summary));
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
                drop(self.audit_mutation(fin_cmd, &summary));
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
                let decoded_keys = self.pool.reveal_secret(&key).await?;
                drop(
                    events
                        .send(CoreEvent::SecretRevealed { key, decoded_keys })
                        .await,
                );
                Ok(())
            }
            CoreCommand::StartLogStream(spec) => {
                let stream_id = spec.stream_id.clone();
                let child_cancel = cancel.child_token();
                if let Ok(mut guard) = self.log_cancels.write()
                    && let Some(prev) = guard.insert(stream_id.clone(), child_cancel.clone())
                {
                    prev.cancel();
                }
                let (log_tx, mut log_rx) = mpsc::channel::<LogChunk>(64);
                let forward_tx = events.clone();
                let stream_id_fwd = stream_id.clone();
                let cancel_fwd = child_cancel.clone();
                let logs_fwd = Arc::clone(&self.logs);
                let log_streams_fwd = Arc::clone(&self.log_streams);
                let log_cluster_id = spec.cluster_id.clone();
                let log_namespace = spec.namespace.clone();
                let fwd = tokio::spawn(async move {
                    while let Some(chunk) = tokio::select! {
                        () = cancel_fwd.cancelled() => None,
                        item = log_rx.recv() => item,
                    } {
                        for line in &chunk.lines {
                            if let Ok(mut map) = log_streams_fwd.write() {
                                map.insert(
                                    (
                                        log_cluster_id.clone(),
                                        log_namespace.clone(),
                                        line.pod_name.clone(),
                                    ),
                                    stream_id_fwd.clone(),
                                );
                            }
                            logs_fwd.push_line(&stream_id_fwd, line.clone());
                        }
                        if forward_tx
                            .send(CoreEvent::LogChunkReceived(chunk))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });
                let use_rollout_watch = spec.follow
                    && matches!(
                        spec.target,
                        LogTarget::Workload { .. } | LogTarget::LabelSelector(_)
                    );
                let result = if use_rollout_watch {
                    let session = self.pool.session(&spec.cluster_id)?;
                    let linked = session.cancel.child_token();
                    let child_clone = child_cancel.clone();
                    tokio::spawn({
                        let linked = linked.clone();
                        async move {
                            child_clone.cancelled().await;
                            linked.cancel();
                        }
                    });
                    stream_logs_watching_rollout(
                        session.client.clone(),
                        &session.discovery,
                        spec,
                        log_tx,
                        linked,
                    )
                    .await
                } else {
                    self.pool.stream_logs(spec, log_tx, child_cancel).await
                };
                drop(fwd.await);
                if let Ok(mut guard) = self.log_cancels.write() {
                    guard.remove(&stream_id);
                }
                result
            }
            CoreCommand::StopLogStream { stream_id } => {
                if let Ok(mut guard) = self.log_cancels.write()
                    && let Some(tok) = guard.remove(&stream_id)
                {
                    tok.cancel();
                }
                Ok(())
            }
            CoreCommand::OpenTerminal {
                session_id,
                target,
                size,
            } => {
                self.handle_open_terminal(session_id, target, size, &events)
                    .await
            }
            CoreCommand::TerminalInput { session_id, data } => {
                self.terminals.write_input(&session_id, &data).await?;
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
            CoreCommand::TerminalResize { session_id, size } => {
                self.terminals.resize(&session_id, size).await?;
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
            CoreCommand::CloseTerminal { session_id } => {
                if let Ok(mut guard) = self.term_cancels.write()
                    && let Some(tok) = guard.remove(&session_id)
                {
                    tok.cancel();
                }
                self.terminals.close(&session_id).await?;
                let cleanup = self
                    .debug_pods
                    .write()
                    .ok()
                    .and_then(|mut g| g.remove(&session_id));
                if let Some(dp) = cleanup {
                    drop(
                        self.pool
                            .delete_node_debug_pod(&dp.cluster_id, &dp.namespace, &dp.pod_name)
                            .await,
                    );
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
                let pf_id = spec.id.clone();
                let pf_cancel = cancel.child_token();
                if let Ok(mut guard) = self.pf_cancels.write()
                    && let Some(prev) = guard.insert(pf_id.clone(), pf_cancel.clone())
                {
                    prev.cancel();
                }
                let (pf_tx, mut pf_rx) = mpsc::channel::<PortForwardStatus>(32);
                self.pool
                    .start_port_forward(spec, pf_tx, pf_cancel.clone())
                    .await?;
                let ev_tx = events.clone();
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            () = pf_cancel.cancelled() => break,
                            item = pf_rx.recv() => {
                                let Some(status) = item else { break };
                                if ev_tx.send(CoreEvent::PortForwardUpdated(status)).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
                Ok(())
            }
            CoreCommand::StopPortForward { id } => {
                if let Ok(mut guard) = self.pf_cancels.write()
                    && let Some(tok) = guard.remove(&id)
                {
                    tok.cancel();
                }
                self.pool.stop_port_forward(&id).await
            }
            CoreCommand::ListHelmReleases {
                cluster_id,
                namespace,
            } => {
                let map = self
                    .ensure_helm_cache(&cluster_id, namespace.as_deref())
                    .await?;
                let mut latest: BTreeMap<(String, String), HelmReleaseSummary> = BTreeMap::new();
                for detail in map.values() {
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
                drop(
                    events
                        .send(CoreEvent::HelmReleasesUpdated {
                            cluster_id,
                            releases: latest.into_values().collect(),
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
                let map = self
                    .ensure_helm_cache(&cluster_id, Some(&namespace))
                    .await?;
                let detail = map
                    .get(&(namespace.clone(), name.clone(), revision))
                    .map(redact_helm_release_detail)
                    .ok_or_else(|| {
                        AppError::not_found(format!(
                            "helm release `{namespace}/{name}` rev {revision} not found"
                        ))
                    })?;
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
                let map = self
                    .ensure_helm_cache(&cluster_id, Some(&namespace))
                    .await?;
                let from = map
                    .get(&(namespace.clone(), name.clone(), from_rev))
                    .map(redact_helm_release_detail)
                    .ok_or_else(|| {
                        AppError::not_found(format!(
                            "helm release `{namespace}/{name}` rev {from_rev} not found"
                        ))
                    })?;
                let to = map
                    .get(&(namespace.clone(), name.clone(), to_rev))
                    .map(redact_helm_release_detail)
                    .ok_or_else(|| {
                        AppError::not_found(format!(
                            "helm release `{namespace}/{name}` rev {to_rev} not found"
                        ))
                    })?;
                let diff = diff_helm_revisions(&from, &to);
                drop(events.send(CoreEvent::HelmRevisionDiffReady(diff)).await);
                Ok(())
            }
            CoreCommand::RunSanitizer { cluster_id } => {
                let snap = self.snapshot_or_empty(&cluster_id);
                let (suppressed_rule_ids, suppressed_targets) =
                    load_sanitizer_suppressions(&self.store, &cluster_id);
                let report = run_sanitizer_with_options(
                    &snap,
                    &SanitizerOptions {
                        now_epoch_ms: current_epoch_ms(),
                        tls_expiry_warn_days: 30,
                        suppressed_rule_ids,
                        suppressed_targets,
                    },
                );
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
                let graph = build_topology(&snap, &opts);
                drop(events.send(CoreEvent::TopologyReady(graph)).await);
                Ok(())
            }
            CoreCommand::BuildXRayTree {
                cluster_id,
                namespace,
                root,
            } => {
                let snap = self.snapshot_or_empty(&cluster_id);
                let roots = build_xray_tree(&snap, namespace.as_deref(), root.as_ref());
                drop(
                    events
                        .send(CoreEvent::XRayTreeReady { cluster_id, roots })
                        .await,
                );
                Ok(())
            }
            CoreCommand::ComputeCapacityMatrix { cluster_ids } => {
                let snaps: Vec<ClusterSnapshot> = if cluster_ids.is_empty() {
                    self.snapshots
                        .read()
                        .ok()
                        .map(|g| g.values().cloned().collect())
                        .unwrap_or_default()
                } else {
                    cluster_ids
                        .iter()
                        .map(|cid| self.snapshot_or_empty(cid))
                        .collect()
                };
                let refs: Vec<&ClusterSnapshot> = snaps.iter().collect();
                let rows = compute_capacity_matrix(&refs);
                drop(events.send(CoreEvent::CapacityMatrixReady { rows }).await);
                Ok(())
            }
            CoreCommand::ComputeReachability {
                cluster_id,
                namespace,
            } => {
                let snap = self.snapshot_or_empty(&cluster_id);
                let matrix = compute_reachability(&snap, &namespace);
                drop(events.send(CoreEvent::ReachabilityReady(matrix)).await);
                Ok(())
            }
            CoreCommand::BuildRbacSubjectTree { cluster_id } => {
                let snap = self.snapshot_or_empty(&cluster_id);
                let tree = build_rbac_subject_tree(&snap);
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
                                "Stored network profile credential for `{trimmed_ref}`"
                            ),
                        })
                        .await,
                );
                Ok(())
            }
            CoreCommand::SaveConfig(next_cfg) => self.handle_save_config(next_cfg, &events).await,

            // --- Round 1 Extended Resources, Mutations & Node Operations ---
            CoreCommand::SweepAllResources { filter } => {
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
                self.handle_configure_external_prometheus(cluster_id, config, secret_token, &events)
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
            } => {
                self.handle_run_trivy_scan(
                    cluster_id,
                    target_image,
                    manifest_yaml,
                    include_sbom,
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
            CoreCommand::ApproveAiAction { proposal_id } => {
                self.handle_approve_ai_action(proposal_id, &events, cancel)
                    .await
            }
            CoreCommand::DenyAiAction { proposal_id } => {
                self.handle_deny_ai_action(proposal_id, &events).await
            }
            CoreCommand::StartMcpServer => self.handle_start_mcp_server(&events).await,
            CoreCommand::StopMcpServer => self.handle_stop_mcp_server(&events).await,
            CoreCommand::McpServerStatus => self.handle_mcp_server_status(&events).await,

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
                let settings = self.config().update_settings;
                let cancel_bg = cancel.clone();
                let state = tokio::task::spawn_blocking(move || {
                    updater.check_for_updates(&paths, &profile, &settings, force, &cancel_bg)
                })
                .await
                .map_err(|e| AppError::internal(format!("update check task join error: {e}")))??;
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
                let dl_cancel = self.updater.begin_download_cancel_token(&cancel);
                let dl_cancel_bg = dl_cancel.clone();
                let events_bg = events.clone();
                let res = tokio::task::spawn_blocking(move || {
                    let mut on_progress = |progress: clustivo_types::UpdateProgress| {
                        drop(events_bg.blocking_send(CoreEvent::UpdateDownloadProgress(progress)));
                    };
                    let outcome = updater.download_and_stage(
                        &paths,
                        &profile,
                        &dl_cancel_bg,
                        &mut on_progress,
                    );
                    updater.clear_download_cancel_token();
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
                    Err(err) => return Err(err),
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
                let active_terms = self.term_cancels.read().map(|g| g.len()).unwrap_or(0);
                let active_pfs = self.pf_cancels.read().map(|g| g.len()).unwrap_or(0);
                let (handoff_path, active_sessions_warning) =
                    self.updater
                        .apply_staged_update(&self.paths, active_terms, active_pfs)?;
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
                save_config_atomic(&self.paths, &next_cfg)?;
                self.replace_in_memory_config(next_cfg);
                let state = clustivo_types::UpdateState::UpToDate {
                    current_version: env!("CARGO_PKG_VERSION").to_owned(),
                    checked_at_epoch_ms: Some(current_epoch_ms()),
                    from_cache: true,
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
            CoreCommand::SetUpdateSettings { settings } => {
                let mut next_cfg = self.config();
                next_cfg.update_settings = settings;
                save_config_atomic(&self.paths, &next_cfg)?;
                let snapshot = self
                    .updater
                    .status_snapshot(clustivo_types::UpdateState::Idle);
                self.replace_in_memory_config(next_cfg);
                drop(
                    events
                        .send(CoreEvent::UpdateStatusSnapshot(Box::new(snapshot)))
                        .await,
                );
                Ok(())
            }

            // --- Round 2 Commands ---
            CoreCommand::ListWasmExtensions => self.handle_list_wasm_extensions(&events).await,
            CoreCommand::SaveKeymaps { bindings } => {
                self.handle_save_keymaps(bindings, &events).await
            }
            CoreCommand::LoadKeymaps => self.handle_load_keymaps(&events).await,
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
            .execute(CoreCommand::SaveConfig(cfg), tx, CancellationToken::new())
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
            .execute(CoreCommand::SaveConfig(cfg), tx, CancellationToken::new())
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
                CoreCommand::SaveConfig(cleared),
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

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
    ClusterPool, DrainOptions, DrainReport, KubeconfigCatalog, NodeDebugPodSpec, PodExecOptions,
    WatchBatch, codec::json_to_yaml, is_sign_in_error,
};
use clustivo_platform::{
    AuditLogEntry, CLUSTIVO_KEYCHAIN_SERVICE, KeychainBackend, LocalStore, OsKeychainBackend,
    StandardPaths, detect_platform_profile, load_config_or_default, save_config_atomic,
};
use clustivo_terminal::{LocalPtyConfig, LogEngine, TerminalManager};
use clustivo_types::{
    AppConfig, AppError, ChangeTimelineEntry, ClusterCatalogEntry, ClusterConnectionState,
    ClusterId, ClusterSnapshot, CoreCommand, CoreEvent, GitOpsAppSummary, HelmReleaseDetail,
    HelmReleaseSummary, LogChunk, LogStreamId, MetricUnit, MetricsSeries, ObjectKey,
    PlatformProfile, PortForwardId, PortForwardStatus, ResourceKindRef, ResourceRecord,
    TerminalSessionId, TerminalSize, TerminalTarget,
};
use serde_json::Value;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::CoreBackend;
use crate::real_helpers::{
    apply_watch_batch_to_snapshot, cached_events_for_pod, catalog_for_config, compute_used_by_refs,
    current_epoch_ms, load_helm_releases_for_cluster, load_sanitizer_suppressions,
    strip_volatile_yaml_fields,
};
use crate::safety::{MutationAction, SafetyGuard};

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
    pool: ClusterPool,
    store: Arc<LocalStore>,
    keychain: Arc<dyn KeychainBackend>,
    terminals: TerminalManager,
    logs: Arc<LogEngine>,
    snapshots: RwLock<BTreeMap<ClusterId, ClusterSnapshot>>,
    helm_cache: RwLock<BTreeMap<ClusterId, BTreeMap<HelmCacheKey, HelmReleaseDetail>>>,
    watch_cancels: RwLock<BTreeMap<(ClusterId, String), CancellationToken>>,
    log_cancels: RwLock<BTreeMap<LogStreamId, CancellationToken>>,
    pf_cancels: RwLock<BTreeMap<PortForwardId, CancellationToken>>,
    term_cancels: RwLock<BTreeMap<TerminalSessionId, CancellationToken>>,
    debug_pods: RwLock<BTreeMap<TerminalSessionId, DebugPodCleanup>>,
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
        Ok(Self {
            paths,
            profile,
            config: RwLock::new(config),
            pool: ClusterPool::new(),
            store,
            keychain,
            terminals: TerminalManager::new(),
            logs: Arc::new(LogEngine::new()),
            snapshots: RwLock::new(BTreeMap::new()),
            helm_cache: RwLock::new(BTreeMap::new()),
            watch_cancels: RwLock::new(BTreeMap::new()),
            log_cancels: RwLock::new(BTreeMap::new()),
            pf_cancels: RwLock::new(BTreeMap::new()),
            term_cancels: RwLock::new(BTreeMap::new()),
            debug_pods: RwLock::new(BTreeMap::new()),
        })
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

    fn snapshot_or_empty(&self, cluster_id: &ClusterId) -> ClusterSnapshot {
        self.snapshots
            .read()
            .ok()
            .and_then(|g| g.get(cluster_id).cloned())
            .unwrap_or_else(|| ClusterSnapshot {
                cluster_id: cluster_id.clone(),
                cluster_name: cluster_id.0.clone(),
                connection_state: self.pool.connection_state(cluster_id),
                read_only: self.config().is_cluster_read_only(cluster_id),
                captured_at_epoch_ms: current_epoch_ms(),
                ..ClusterSnapshot::default()
            })
    }

    fn update_snapshot_batch(&self, batch: &WatchBatch) {
        if let Ok(mut guard) = self.snapshots.write() {
            let entry = guard
                .entry(batch.cluster_id.clone())
                .or_insert_with(|| ClusterSnapshot {
                    cluster_id: batch.cluster_id.clone(),
                    cluster_name: batch.cluster_id.0.clone(),
                    connection_state: ClusterConnectionState::Connected,
                    read_only: self.config().is_cluster_read_only(&batch.cluster_id),
                    ..ClusterSnapshot::default()
                });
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

    async fn resolve_network_profile_and_secret(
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

    async fn handle_reload_kubeconfigs(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let cfg = self.config();
        let catalog = catalog_for_config(&cfg);
        let contexts = self.pool.reload_from_catalog(&catalog)?;
        let entries: Vec<ClusterCatalogEntry> = contexts
            .into_iter()
            .map(|ctx| {
                let mut e = ctx.entry;
                if let Some(ov) = cfg.cluster_overrides.get(&e.cluster_id)
                    && let Some(ref name) = ov.display_name
                {
                    e.display_name = name.clone();
                }
                e.read_only = cfg.is_cluster_read_only(&e.cluster_id);
                e.connection_state = self.pool.connection_state(&e.cluster_id);
                e
            })
            .collect();
        drop(events.send(CoreEvent::CatalogUpdated(entries)).await);
        Ok(())
    }

    async fn handle_connect_cluster(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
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
            snap.read_only = self.config().is_cluster_read_only(cluster_id);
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
                let pty_cfg = LocalPtyConfig {
                    shell,
                    size,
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
            } => {
                let spec = NodeDebugPodSpec::for_node(node_name, image);
                let (ns, pod_name) = self.pool.create_node_debug_pod(&cluster_id, &spec).await?;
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
                let opts = PodExecOptions::interactive_shell(ns, pod_name, None, Vec::new());
                let exec = self.pool.exec_pod(&cluster_id, &opts).await?;
                let parts = exec.into_io_parts();
                let (Some(stdout), Some(stdin)) = (parts.stdout, parts.stdin) else {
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

        drop(
            events
                .send(CoreEvent::MetricsUpdated { cluster_id, series })
                .await,
        );
        Ok(())
    }

    async fn handle_save_config(
        &self,
        next_cfg: AppConfig,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        save_config_atomic(&self.paths, &next_cfg)?;
        if let Ok(mut guard) = self.config.write() {
            *guard = next_cfg;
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
                self.handle_connect_cluster(cluster_id, &events).await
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
                    left_yaml = strip_volatile_yaml_fields(&left_yaml);
                    right_yaml = strip_volatile_yaml_fields(&right_yaml);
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
                let fwd = tokio::spawn(async move {
                    while let Some(chunk) = tokio::select! {
                        () = cancel_fwd.cancelled() => None,
                        item = log_rx.recv() => item,
                    } {
                        for line in &chunk.lines {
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
                let result = self.pool.stream_logs(spec, log_tx, child_cancel).await;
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
                    .cloned()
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
                    .ok_or_else(|| {
                        AppError::not_found(format!(
                            "helm release `{namespace}/{name}` rev {from_rev} not found"
                        ))
                    })?;
                let to = map
                    .get(&(namespace.clone(), name.clone(), to_rev))
                    .ok_or_else(|| {
                        AppError::not_found(format!(
                            "helm release `{namespace}/{name}` rev {to_rev} not found"
                        ))
                    })?;
                let diff = diff_helm_revisions(from, to);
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
            CoreCommand::SaveConfig(next_cfg) => self.handle_save_config(next_cfg, &events).await,
            _ => Err(AppError::unsupported(
                "Round 1 command handler pending Wave 3 wiring in RealCoreBackend",
            )),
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

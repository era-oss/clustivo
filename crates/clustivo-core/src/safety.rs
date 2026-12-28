//! Mutation safety gate: Read-Only locks, Production confirmation classification,
//! secret redaction for audit/AI/export contexts, and SQLite audit trail persistence.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use clustivo_analysis::render_minimal_unified_diff;
use clustivo_platform::LocalStore;
use clustivo_types::{
    AppConfig, AppError, BreakGlassDuration, BreakGlassUnlockState, CaseRedactedLogExcerpt,
    ClusterCatalogEntry, ClusterEnvironment, ClusterId, ClusterSnapshot, ClusterUserSettings,
    CoreCommand, ErrorKind, IncidentCaseBundle, LocalClusterActionKind, LocalClusterProvider,
    OpenedCaseReplaySummary, REPLAY_CLUSTER_ID_PREFIX, SessionImpersonationState, TerminalTarget,
    TrafficInterceptMode,
};
use serde_json::Value;

/// Placeholder replacing sensitive values after redaction.
pub const REDACTED_MARKER: &str = "[REDACTED]";

/// Destructive-action risk tier used by UI confirmation dialogs and `SafetyGuard`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConfirmationLevel {
    /// Read-only inspection, watch, log streaming, dry-run diff, or metrics polling.
    SafeRead,
    /// Non-destructive or reversible mutation allowed after standard UI confirmation.
    StandardMutation,
    /// Destructive or high-impact mutation requiring explicit resource-name confirmation.
    HighRiskConfirmationRequired,
}

/// Complete taxonomy of cluster-mutating actions enforced by [`SafetyGuard`].
///
/// Includes current [`CoreCommand`] mutations as well as operational actions wired in later
/// stages (`Cordon`, `Drain`, `Evict`, `SecretEdit`, Helm lifecycle, and GitOps reconcile).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MutationAction {
    ApplyYaml { force_conflicts: bool },
    ScaleWorkload,
    RolloutRestart,
    DeleteResource { force: bool },
    ForceFinalize,
    CordonNode,
    DrainNode,
    EvictPod,
    SecretEdit,
    NodeDebugShell,
    PodExec,
    PodAttach,
    ExportServiceAccountKubeconfig,
    HelmInstall,
    HelmUpgrade,
    HelmRollback,
    HelmUninstall,
    GitOpsReconcile,
    ArgoRolloutHighRisk,
    ExternalSecretForceSync,
    CrossplaneMutate,
    RunPlugin,
    DeleteOrphanedResources,
    ResizePodInPlace,
    UpdatePvcVolumeAttributesClass,
    TrafficInterceptLaunch { steal: bool },
    LocalVClusterAction,
    LocalDevPodAction,
    VeleroTriggerBackup,
    FlaggerCanaryAction { high_risk: bool },
    UploadContainerFile,
    ActiveDnsDebugProbe,
}

impl MutationAction {
    /// Stable lowercase action label persisted into the SQLite audit log.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ApplyYaml { .. } => "apply_yaml",
            Self::ScaleWorkload => "scale_workload",
            Self::RolloutRestart => "rollout_restart",
            Self::DeleteResource { force: true } => "force_delete_resource",
            Self::DeleteResource { force: false } => "delete_resource",
            Self::ForceFinalize => "force_finalize",
            Self::CordonNode => "cordon_node",
            Self::DrainNode => "drain_node",
            Self::EvictPod => "evict_pod",
            Self::SecretEdit => "secret_edit",
            Self::NodeDebugShell => "node_debug_shell",
            Self::PodExec => "pod_exec",
            Self::PodAttach => "pod_attach",
            Self::ExportServiceAccountKubeconfig => "export_service_account_kubeconfig",
            Self::HelmInstall => "helm_install",
            Self::HelmUpgrade => "helm_upgrade",
            Self::HelmRollback => "helm_rollback",
            Self::HelmUninstall => "helm_uninstall",
            Self::GitOpsReconcile => "gitops_reconcile",
            Self::ArgoRolloutHighRisk => "argo_rollout_high_risk",
            Self::ExternalSecretForceSync => "external_secret_force_sync",
            Self::CrossplaneMutate => "crossplane_mutate",
            Self::RunPlugin => "run_plugin",
            Self::DeleteOrphanedResources => "delete_orphaned_resources",
            Self::ResizePodInPlace => "resize_pod_in_place",
            Self::UpdatePvcVolumeAttributesClass => "update_pvc_volume_attributes_class",
            Self::TrafficInterceptLaunch { .. } => "traffic_intercept_launch",
            Self::LocalVClusterAction => "local_vcluster_action",
            Self::LocalDevPodAction => "local_devpod_action",
            Self::VeleroTriggerBackup => "velero_trigger_backup",
            Self::FlaggerCanaryAction { .. } => "flagger_canary_action",
            Self::UploadContainerFile => "upload_container_file",
            Self::ActiveDnsDebugProbe => "active_dns_debug_probe",
        }
    }

    /// Maps a mutating [`CoreCommand`] into its corresponding [`MutationAction`].
    #[must_use]
    pub const fn from_command(cmd: &CoreCommand) -> Option<Self> {
        match cmd {
            CoreCommand::ApplyYaml {
                force_conflicts, ..
            } => Some(Self::ApplyYaml {
                force_conflicts: *force_conflicts,
            }),
            CoreCommand::ScaleWorkload { .. } => Some(Self::ScaleWorkload),
            CoreCommand::RolloutRestart { .. } => Some(Self::RolloutRestart),
            CoreCommand::DeleteResource { force, .. } => {
                Some(Self::DeleteResource { force: *force })
            }
            CoreCommand::ForceFinalize { .. } => Some(Self::ForceFinalize),
            CoreCommand::CordonNode { .. }
            | CoreCommand::UncordonNode { .. }
            | CoreCommand::PatchNodeTaintsLabels { .. } => Some(Self::CordonNode),
            CoreCommand::DrainNode { options, .. } if !options.dry_run => Some(Self::DrainNode),
            CoreCommand::EvictPod { .. } => Some(Self::EvictPod),
            CoreCommand::PatchSecretData { .. } => Some(Self::SecretEdit),
            CoreCommand::OpenTerminal {
                target: TerminalTarget::NodeDebugShell { .. },
                ..
            } => Some(Self::NodeDebugShell),
            CoreCommand::OpenTerminal {
                target: TerminalTarget::PodExec { .. },
                ..
            } => Some(Self::PodExec),
            CoreCommand::OpenTerminal {
                target: TerminalTarget::PodAttach { .. },
                ..
            }
            | CoreCommand::AttachPod { .. } => Some(Self::PodAttach),
            CoreCommand::ExportServiceAccountKubeconfig { .. } => {
                Some(Self::ExportServiceAccountKubeconfig)
            }
            CoreCommand::RolloutPause { .. }
            | CoreCommand::RolloutResume { .. }
            | CoreCommand::RolloutRollback { .. }
            | CoreCommand::TriggerCronJob { .. }
            | CoreCommand::SuspendJobOrCronJob { .. } => Some(Self::RolloutRestart),
            CoreCommand::ResizePvc { .. }
            | CoreCommand::SetDefaultIngressClass { .. }
            | CoreCommand::AttachEphemeralContainer { .. } => Some(Self::ApplyYaml {
                force_conflicts: false,
            }),
            CoreCommand::HelmInstall(spec) if !spec.dry_run => Some(Self::HelmInstall),
            CoreCommand::HelmUpgrade(spec) if !spec.dry_run => Some(Self::HelmUpgrade),
            CoreCommand::HelmRollback { .. } => Some(Self::HelmRollback),
            CoreCommand::HelmUninstall { .. } => Some(Self::HelmUninstall),
            CoreCommand::GitOpsSync { options, .. } if !options.dry_run => {
                Some(Self::GitOpsReconcile)
            }
            CoreCommand::GitOpsReconcile { .. }
            | CoreCommand::GitOpsSuspend { .. }
            | CoreCommand::PauseKedaScaledObject { .. }
            | CoreCommand::ArgoCdHardRefresh { .. }
            | CoreCommand::FluxForceSync { .. }
            | CoreCommand::FluxPullSource { .. } => Some(Self::GitOpsReconcile),
            CoreCommand::ArgoRolloutMutate { action, .. } if action.is_high_risk() => {
                Some(Self::ArgoRolloutHighRisk)
            }
            CoreCommand::ArgoRolloutMutate { .. } => Some(Self::GitOpsReconcile),
            CoreCommand::ArgoCdTerminateOperation { .. } => Some(Self::ArgoRolloutHighRisk),
            CoreCommand::ExternalSecretForceRefresh { .. } => Some(Self::ExternalSecretForceSync),
            CoreCommand::CrossplaneMutateAnnotation { .. } => Some(Self::CrossplaneMutate),
            CoreCommand::RunPluginAction { .. } => Some(Self::RunPlugin),
            CoreCommand::DeleteOrphanedResources { .. } => Some(Self::DeleteOrphanedResources),
            CoreCommand::ResizePodInPlace { .. } => Some(Self::ResizePodInPlace),
            CoreCommand::UpdatePvcVolumeAttributesClass { .. } => {
                Some(Self::UpdatePvcVolumeAttributesClass)
            }
            CoreCommand::LaunchTrafficIntercept { spec, .. } => {
                Some(Self::TrafficInterceptLaunch {
                    steal: matches!(spec.mode, TrafficInterceptMode::Steal),
                })
            }
            CoreCommand::RunLocalClusterAction(spec)
                if matches!(spec.provider, LocalClusterProvider::VCluster)
                    && !matches!(spec.action, LocalClusterActionKind::ImportKubeconfig) =>
            {
                Some(Self::LocalVClusterAction)
            }
            CoreCommand::RunLocalClusterAction(spec)
                if matches!(spec.provider, LocalClusterProvider::DevPod)
                    && !matches!(spec.action, LocalClusterActionKind::ImportKubeconfig) =>
            {
                Some(Self::LocalDevPodAction)
            }
            CoreCommand::VeleroTriggerBackup { .. } => Some(Self::VeleroTriggerBackup),
            CoreCommand::FlaggerCanaryAction { action, .. } => Some(Self::FlaggerCanaryAction {
                high_risk: matches!(
                    action,
                    clustivo_types::ProgressiveDeliveryAction::PromoteFull
                        | clustivo_types::ProgressiveDeliveryAction::Abort
                ),
            }),
            CoreCommand::ListContainerFiles { .. }
            | CoreCommand::ReadContainerFile { .. }
            | CoreCommand::TailContainerFile { .. }
            | CoreCommand::DownloadContainerTarArchive { .. } => Some(Self::PodExec),
            CoreCommand::UploadContainerFile { .. } => Some(Self::UploadContainerFile),
            CoreCommand::RunDnsProbeActive(_) => Some(Self::ActiveDnsDebugProbe),
            _ => None,
        }
    }

    /// Returns `true` when this action is inherently high-risk and demands typed confirmation
    /// (always on Production clusters, or for destructive force / traffic-steal operations everywhere).
    #[must_use]
    pub const fn is_high_risk_in(self, is_production: bool) -> bool {
        match self {
            Self::DeleteResource { force: true } | Self::ForceFinalize => true,
            Self::TrafficInterceptLaunch { steal } => is_production || steal,
            Self::DeleteResource { force: false }
            | Self::DrainNode
            | Self::HelmUninstall
            | Self::NodeDebugShell
            | Self::ApplyYaml {
                force_conflicts: true,
            }
            | Self::DeleteOrphanedResources
            | Self::ResizePodInPlace
            | Self::UpdatePvcVolumeAttributesClass
            | Self::LocalVClusterAction
            | Self::LocalDevPodAction
            | Self::ArgoRolloutHighRisk
            | Self::CrossplaneMutate
            | Self::ActiveDnsDebugProbe => is_production,
            Self::FlaggerCanaryAction { high_risk } => is_production && high_risk,
            Self::UploadContainerFile => is_production,
            Self::VeleroTriggerBackup => false,
            Self::ApplyYaml {
                force_conflicts: false,
            }
            | Self::ScaleWorkload
            | Self::RolloutRestart
            | Self::CordonNode
            | Self::EvictPod
            | Self::SecretEdit
            | Self::PodExec
            | Self::PodAttach
            | Self::ExportServiceAccountKubeconfig
            | Self::HelmInstall
            | Self::HelmUpgrade
            | Self::HelmRollback
            | Self::GitOpsReconcile
            | Self::ExternalSecretForceSync
            | Self::RunPlugin => false,
        }
    }
}

/// Thread-safe per-cluster time-boxed Break-Glass unlock state (`F-20.8`).
///
/// Active unlocks ONLY relax per-cluster `read_only` until `expires_at_epoch_ms` — they **NEVER**
/// bypass `config.global_read_only` or Production typed-confirmation gates.
#[derive(Debug, Default)]
pub struct BreakGlassStore {
    states: RwLock<BTreeMap<ClusterId, BreakGlassUnlockState>>,
}

impl BreakGlassStore {
    /// Creates an empty break-glass unlock registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` when `cluster_id` has an active, non-expired Break-Glass unlock at `now_epoch_ms`.
    #[must_use]
    pub fn is_unlocked_at(&self, cluster_id: &ClusterId, now_epoch_ms: i64) -> bool {
        self.states
            .read()
            .ok()
            .and_then(|g| {
                g.get(cluster_id)
                    .map(|s| now_epoch_ms < s.expires_at_epoch_ms)
            })
            .unwrap_or(false)
    }

    /// Returns all currently active (non-expired) Break-Glass unlock states ordered by `ClusterId`.
    #[must_use]
    pub fn active_states(&self, now_epoch_ms: i64) -> Vec<BreakGlassUnlockState> {
        self.states
            .read()
            .ok()
            .map(|g| {
                g.values()
                    .filter(|s| now_epoch_ms < s.expires_at_epoch_ms)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Atomically removes and returns any expired Break-Glass unlock states (`now_epoch_ms >= expires_at_epoch_ms`).
    #[must_use]
    pub fn prune_expired(&self, now_epoch_ms: i64) -> Vec<BreakGlassUnlockState> {
        let Ok(mut guard) = self.states.write() else {
            return Vec::new();
        };
        let expired_ids: Vec<ClusterId> = guard
            .iter()
            .filter(|(_, s)| now_epoch_ms >= s.expires_at_epoch_ms)
            .map(|(cid, _)| cid.clone())
            .collect();
        let mut expired = Vec::with_capacity(expired_ids.len());
        for cid in expired_ids {
            if let Some(state) = guard.remove(&cid) {
                expired.push(state);
            }
        }
        expired
    }

    /// Validates and activates a time-boxed per-cluster Break-Glass unlock (`F-20.8`).
    ///
    /// - Hard-blocks when `config.global_read_only == true` (NEVER bypasses Global Read-Only).
    /// - Requires `confirmation_name` to match `cluster_name` or `cluster_id` exactly.
    pub fn unlock(
        &self,
        cluster_id: &ClusterId,
        cluster_name: &str,
        confirmation_name: &str,
        duration: BreakGlassDuration,
        reason: Option<String>,
        config: &AppConfig,
        now_epoch_ms: i64,
    ) -> Result<BreakGlassUnlockState, AppError> {
        if SafetyGuard::is_replay_cluster_id(cluster_id) {
            return Err(AppError::read_only_blocked(
                "Offline Case Replay bundles are permanently read-only and cannot be unlocked via Break-Glass.",
            ));
        }
        if config.global_read_only {
            return Err(AppError::read_only_blocked(
                "Global Read-Only mode cannot be bypassed by Break-Glass unlock.",
            ));
        }

        let display = cluster_name.trim();
        let expected_display = if display.is_empty() {
            cluster_id.as_str()
        } else {
            display
        };
        let typed = confirmation_name.trim();
        let confirmed = !typed.is_empty()
            && (typed == cluster_id.as_str() || (!display.is_empty() && typed == display));
        if !confirmed {
            return Err(AppError::confirmation_required(format!(
                "type `{expected_display}` to confirm Break-Glass unlock for cluster `{cluster_id}`"
            )));
        }

        let duration_ms = i64::try_from(duration.as_secs())
            .unwrap_or(900)
            .saturating_mul(1_000);
        let expires_at_epoch_ms = now_epoch_ms.saturating_add(duration_ms);
        let clean_reason = reason
            .map(|r| SafetyGuard::redact_text_secrets(r.trim()))
            .filter(|r| !r.is_empty());

        let state = BreakGlassUnlockState {
            cluster_id: cluster_id.clone(),
            cluster_name: expected_display.to_owned(),
            unlocked_at_epoch_ms: now_epoch_ms,
            expires_at_epoch_ms,
            duration,
            reason: clean_reason,
        };

        if let Ok(mut guard) = self.states.write() {
            guard.insert(cluster_id.clone(), state.clone());
        }
        Ok(state)
    }

    /// Immediately revokes any active Break-Glass unlock for `cluster_id`, returning the removed state.
    pub fn revoke(&self, cluster_id: &ClusterId) -> Option<BreakGlassUnlockState> {
        self.states
            .write()
            .ok()
            .and_then(|mut guard| guard.remove(cluster_id))
    }

    /// Clears all Break-Glass unlocks (e.g. on cluster disconnect or backend shutdown).
    pub fn clear(&self) {
        if let Ok(mut guard) = self.states.write() {
            guard.clear();
        }
    }
}

/// Thread-safe ephemeral in-memory RBAC impersonation registry (`P0-1`).
///
/// **CRITICAL INVARIANT:** Impersonation state is **NEVER** persisted to disk or kubeconfig.
/// Whenever a cluster has an active impersonation spec with `allow_mutations == false`,
/// mutations are **forced Read-Only** even on Development clusters or during an active
/// Break-Glass unlock.
#[derive(Debug, Default)]
pub struct ImpersonationStore {
    states: RwLock<BTreeMap<ClusterId, SessionImpersonationState>>,
}

impl ImpersonationStore {
    /// Creates an empty ephemeral impersonation store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts or replaces the active impersonation state for `state.cluster_id`.
    /// Removes the entry when `state.spec` is `None`.
    pub fn set(&self, state: SessionImpersonationState) {
        if let Ok(mut guard) = self.states.write() {
            if state.spec.is_some() {
                guard.insert(state.cluster_id.clone(), state);
            } else {
                guard.remove(&state.cluster_id);
            }
        }
    }

    /// Clears and returns the active impersonation state for `cluster_id`, if any.
    pub fn clear(&self, cluster_id: &ClusterId) -> Option<SessionImpersonationState> {
        self.states
            .write()
            .ok()
            .and_then(|mut guard| guard.remove(cluster_id))
    }

    /// Clears all active impersonation states (e.g. on backend shutdown).
    pub fn clear_all(&self) {
        if let Ok(mut guard) = self.states.write() {
            guard.clear();
        }
    }

    /// Returns the active [`SessionImpersonationState`] for `cluster_id`, if any.
    #[must_use]
    pub fn get(&self, cluster_id: &ClusterId) -> Option<SessionImpersonationState> {
        self.states
            .read()
            .ok()
            .and_then(|guard| guard.get(cluster_id).cloned())
    }

    /// Returns `true` when `cluster_id` has active impersonation with `allow_mutations == false`.
    #[must_use]
    pub fn is_forcing_read_only(&self, cluster_id: &ClusterId) -> bool {
        self.states
            .read()
            .ok()
            .and_then(|guard| {
                guard
                    .get(cluster_id)
                    .map(|s| s.spec.as_ref().is_some_and(|spec| !spec.allow_mutations))
            })
            .unwrap_or(false)
    }

    /// Returns the display summary label of the impersonated identity for SQLite audit logs.
    #[must_use]
    pub fn impersonated_as_label(&self, cluster_id: &ClusterId) -> Option<String> {
        self.states.read().ok().and_then(|guard| {
            guard
                .get(cluster_id)
                .and_then(|s| s.spec.as_ref())
                .map(|spec| spec.display_summary())
        })
    }
}

/// Mounted read-only offline incident case replay entry held strictly in RAM (`P2-3`).
#[derive(Clone, Debug)]
pub struct MountedCaseReplay {
    pub summary: OpenedCaseReplaySummary,
    pub bundle: IncidentCaseBundle,
}

/// Maximum concurrently mounted `.clustivo-case` replay bundles held in RAM.
pub const MAX_OPEN_REPLAY_CASES: usize = 8;

/// Thread-safe, RAM-only registry of mounted Offline Case Replay bundles (`P2-3`).
///
/// **CRITICAL INVARIANTS:**
/// 1. NEVER persisted to `config.toml`, SQLite, or `kubeconfig`.
/// 2. Every `replay:*` cluster is **unconditionally Read-Only** — cannot be unlocked by
///    [`BreakGlassStore`], [`ImpersonationStore`], or `AppConfig.cluster_overrides`.
#[derive(Debug, Default)]
pub struct ReplayStore {
    cases: RwLock<BTreeMap<ClusterId, Arc<MountedCaseReplay>>>,
    order: RwLock<Vec<ClusterId>>,
}

impl ReplayStore {
    /// Creates an empty ephemeral replay store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Mounts a validated offline case bundle strictly in memory, keyed by `replay:<case_id>`.
    ///
    /// Fails closed if `summary.replay_cluster_id` lacks the [`REPLAY_CLUSTER_ID_PREFIX`] prefix
    /// and unconditionally forces `bundle.snapshot.read_only = true`.
    pub fn open(
        &self,
        summary: OpenedCaseReplaySummary,
        mut bundle: IncidentCaseBundle,
    ) -> Result<Arc<MountedCaseReplay>, AppError> {
        if !SafetyGuard::is_replay_cluster_id(&summary.replay_cluster_id) {
            return Err(AppError::validation(format!(
                "invalid replay cluster id `{}`: must start with `{REPLAY_CLUSTER_ID_PREFIX}`",
                summary.replay_cluster_id
            )));
        }
        bundle.snapshot.read_only = true;
        let cluster_id = summary.replay_cluster_id.clone();
        let entry = Arc::new(MountedCaseReplay { summary, bundle });
        let mut guard = self
            .cases
            .write()
            .map_err(|_| AppError::internal("replay store lock poisoned"))?;
        let mut order = self
            .order
            .write()
            .map_err(|_| AppError::internal("replay store order lock poisoned"))?;
        order.retain(|id| id != &cluster_id);
        while !guard.contains_key(&cluster_id) && guard.len() >= MAX_OPEN_REPLAY_CASES {
            if let Some(oldest) = (!order.is_empty()).then(|| order.remove(0)) {
                guard.remove(&oldest);
            } else if let Some(first_key) = guard.keys().next().cloned() {
                guard.remove(&first_key);
            } else {
                break;
            }
        }
        order.push(cluster_id.clone());
        guard.insert(cluster_id, Arc::clone(&entry));
        Ok(entry)
    }

    /// Returns the mounted replay entry for `cluster_id`, if present.
    #[must_use]
    pub fn get(&self, cluster_id: &ClusterId) -> Option<Arc<MountedCaseReplay>> {
        self.cases
            .read()
            .ok()
            .and_then(|guard| guard.get(cluster_id).cloned())
    }

    /// Returns `true` when `cluster_id` is currently mounted in this store.
    #[must_use]
    pub fn is_open(&self, cluster_id: &ClusterId) -> bool {
        self.cases
            .read()
            .ok()
            .is_some_and(|guard| guard.contains_key(cluster_id))
    }

    /// Unmounts and returns the replay entry for `cluster_id`, if present.
    pub fn close(&self, cluster_id: &ClusterId) -> Option<Arc<MountedCaseReplay>> {
        let removed = self
            .cases
            .write()
            .ok()
            .and_then(|mut guard| guard.remove(cluster_id));
        if let Ok(mut order) = self.order.write() {
            order.retain(|id| id != cluster_id);
        }
        removed
    }

    /// Returns summaries of all currently mounted offline case replays ordered by `ClusterId`.
    #[must_use]
    pub fn list(&self) -> Vec<OpenedCaseReplaySummary> {
        self.cases
            .read()
            .ok()
            .map(|guard| guard.values().map(|entry| entry.summary.clone()).collect())
            .unwrap_or_default()
    }

    /// Returns a cloned read-only [`ClusterSnapshot`] for the mounted replay `cluster_id`.
    #[must_use]
    pub fn snapshot(&self, cluster_id: &ClusterId) -> Option<ClusterSnapshot> {
        self.cases.read().ok().and_then(|guard| {
            guard.get(cluster_id).map(|entry| {
                let mut snap = entry.bundle.snapshot.clone();
                snap.read_only = true;
                snap
            })
        })
    }

    /// Returns all redacted log excerpts embedded in the mounted replay `cluster_id`.
    #[must_use]
    pub fn logs_for(&self, cluster_id: &ClusterId) -> Vec<CaseRedactedLogExcerpt> {
        self.cases
            .read()
            .ok()
            .and_then(|guard| {
                guard
                    .get(cluster_id)
                    .map(|entry| entry.bundle.redacted_logs.clone())
            })
            .unwrap_or_default()
    }

    /// Returns redacted log excerpts matching optional `namespace` and `pod_name` filters.
    #[must_use]
    pub fn logs_for_pod(
        &self,
        cluster_id: &ClusterId,
        namespace: Option<&str>,
        pod_name: Option<&str>,
    ) -> Vec<CaseRedactedLogExcerpt> {
        self.cases
            .read()
            .ok()
            .and_then(|guard| {
                guard.get(cluster_id).map(|entry| {
                    entry
                        .bundle
                        .redacted_logs
                        .iter()
                        .filter(|excerpt| {
                            namespace.is_none_or(|ns| excerpt.namespace == ns)
                                && pod_name.is_none_or(|pod| excerpt.pod_name == pod)
                        })
                        .cloned()
                        .collect()
                })
            })
            .unwrap_or_default()
    }

    /// Unmounts all offline case replays (e.g. on backend shutdown).
    pub fn clear(&self) {
        if let Ok(mut guard) = self.cases.write() {
            guard.clear();
        }
        if let Ok(mut order) = self.order.write() {
            order.clear();
        }
    }
}

/// Centralized mutation safety gate enforcing global/per-cluster Read-Only locks,
/// destructive-action confirmation tiers, secret redaction, and SQLite audit logging.
#[derive(Debug, Default)]
pub struct SafetyGuard;

impl SafetyGuard {
    /// Returns `true` when `cluster_id` identifies a mounted Offline Case Replay bundle (`P2-3`).
    ///
    /// Replay clusters are **unconditionally Read-Only** across all `SafetyGuard` checks, even
    /// when `global_read_only == false` or a Break-Glass unlock exists.
    #[must_use]
    pub fn is_replay_cluster_id(cluster_id: &ClusterId) -> bool {
        cluster_id.as_str().starts_with(REPLAY_CLUSTER_ID_PREFIX)
    }

    /// Returns the action label to hard-block when `cmd` targets a `replay:*` cluster ID.
    ///
    /// Covers every [`MutationAction`] as well as non-mutation live exec, terminal, port-forward,
    /// dry-run apply, secret reveal, impersonation, and Break-Glass unlock commands.
    #[must_use]
    pub(crate) fn replay_blocked_action(cmd: &CoreCommand) -> Option<&'static str> {
        if let Some(action) = MutationAction::from_command(cmd) {
            return Some(action.as_str());
        }
        match cmd {
            CoreCommand::OpenTerminal { .. } => Some("open_terminal"),
            CoreCommand::AttachPod { .. } => Some("pod_attach"),
            CoreCommand::StartPortForward(_) => Some("start_port_forward"),
            CoreCommand::DryRunApplyYaml { .. } => Some("dry_run_apply_yaml"),
            CoreCommand::RevealSecret { .. } => Some("reveal_secret"),
            CoreCommand::UnlockClusterTemporarily { .. } => Some("unlock_cluster_temporarily"),
            CoreCommand::SetSessionImpersonation { .. } => Some("set_session_impersonation"),
            CoreCommand::DrainNode { .. } => Some("drain_node"),
            CoreCommand::HelmInstall(_) => Some("helm_install"),
            CoreCommand::HelmUpgrade(_) => Some("helm_upgrade"),
            CoreCommand::GitOpsSync { .. } => Some("gitops_sync"),
            CoreCommand::RunDnsProbeActive(_) => Some("active_dns_debug_probe"),
            _ => None,
        }
    }
    /// Returns `true` if a cluster/context name contains a production environment token
    /// (`prod`, `production`, `prd`, or `live`) delimited by `-`, `_`, `.`, `/`, `:`, or whitespace.
    #[must_use]
    pub fn is_production_cluster_name(name: &str) -> bool {
        name.split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|tok| !tok.is_empty())
            .any(|tok| {
                tok.eq_ignore_ascii_case("prod")
                    || tok.eq_ignore_ascii_case("production")
                    || tok.eq_ignore_ascii_case("prd")
                    || tok.eq_ignore_ascii_case("live")
            })
    }

    /// Returns `true` when `cluster_id` is explicitly configured as Production, or has no
    /// explicit override and its name matches [`Self::is_production_cluster_name`].
    #[must_use]
    pub fn is_effective_production(cluster_id: &ClusterId, config: &AppConfig) -> bool {
        if let Some(ov) = config.cluster_overrides.get(cluster_id) {
            ov.environment == ClusterEnvironment::Production
        } else {
            Self::is_production_cluster_name(cluster_id.as_str())
        }
    }

    /// Returns `true` when mutations are blocked globally, explicitly locked read-only for
    /// `cluster_id`, or auto-locked read-only because `cluster_id` is an unconfigured Production
    /// cluster (keeping dev/local clusters writable by default).
    #[must_use]
    pub fn is_effective_read_only(cluster_id: &ClusterId, config: &AppConfig) -> bool {
        if Self::is_replay_cluster_id(cluster_id) || config.global_read_only {
            return true;
        }
        if let Some(ov) = config.cluster_overrides.get(cluster_id) {
            ov.read_only
        } else {
            Self::is_production_cluster_name(cluster_id.as_str())
        }
    }

    /// Break-Glass-aware read-only evaluation (`F-20.8`).
    ///
    /// **CRITICAL INVARIANT:** `config.global_read_only == true` ALWAYS returns `true` — Break-Glass
    /// unlocks ONLY relax per-cluster `read_only` until `expires_at_epoch_ms` and **NEVER** bypass
    /// Global Read-Only mode.
    #[must_use]
    pub fn is_effective_read_only_with_break_glass(
        cluster_id: &ClusterId,
        config: &AppConfig,
        break_glass: &BreakGlassStore,
        now_epoch_ms: i64,
    ) -> bool {
        if Self::is_replay_cluster_id(cluster_id) || config.global_read_only {
            return true;
        }
        if break_glass.is_unlocked_at(cluster_id, now_epoch_ms) {
            return false;
        }
        Self::is_effective_read_only(cluster_id, config)
    }

    /// Break-Glass- and Impersonation-aware read-only evaluation (`F-20.8`, `P0-1`).
    ///
    /// **CRITICAL INVARIANT:**
    /// - `config.global_read_only == true` ALWAYS returns `true`.
    /// - Active impersonation with `allow_mutations == false` ALWAYS returns `true`
    ///   (forcing Read-Only even on Development clusters or with an active Break-Glass unlock).
    #[must_use]
    pub fn is_effective_read_only_full(
        cluster_id: &ClusterId,
        config: &AppConfig,
        break_glass: &BreakGlassStore,
        impersonation: &ImpersonationStore,
        now_epoch_ms: i64,
    ) -> bool {
        if Self::is_replay_cluster_id(cluster_id)
            || config.global_read_only
            || impersonation.is_forcing_read_only(cluster_id)
        {
            return true;
        }
        Self::is_effective_read_only_with_break_glass(cluster_id, config, break_glass, now_epoch_ms)
    }

    /// Strictly blocks non-cluster outbound network requests when `config.air_gapped == true` (`P0-2`).
    ///
    /// Local archive paths (e.g. `ImageInspectSource::LocalArchive`) bypass this check.
    pub fn check_network_egress(feature_action: &str, config: &AppConfig) -> Result<(), AppError> {
        if config.air_gapped {
            return Err(AppError::new(
                ErrorKind::Forbidden,
                format!(
                    "{feature_action} is blocked because Air-Gapped mode is enabled (disable Air-Gapped mode in Settings or use a local archive)."
                ),
            ));
        }
        Ok(())
    }

    /// Auto-detects Production clusters discovered in `entries` into per-cluster
    /// `environment = Production` + `read_only = true` inside `config.cluster_overrides`
    /// (without overwriting existing user overrides). Dev/local clusters remain writable by default.
    ///
    /// Returns `true` if `config` was modified.
    pub fn apply_auto_prod_defaults(
        config: &mut AppConfig,
        entries: &[ClusterCatalogEntry],
    ) -> bool {
        let mut changed = false;
        for entry in entries {
            if config.cluster_overrides.contains_key(&entry.cluster_id) {
                continue;
            }
            let looks_prod = Self::is_production_cluster_name(&entry.context_name)
                || Self::is_production_cluster_name(&entry.cluster_name)
                || Self::is_production_cluster_name(&entry.display_name)
                || Self::is_production_cluster_name(entry.cluster_id.as_str());
            if looks_prod {
                config.cluster_overrides.insert(
                    entry.cluster_id.clone(),
                    ClusterUserSettings {
                        environment: ClusterEnvironment::Production,
                        read_only: true,
                        ..ClusterUserSettings::default()
                    },
                );
                changed = true;
            }
        }
        changed
    }

    /// Classifies `cmd` into a [`ConfirmationLevel`] under `config`.
    #[must_use]
    pub fn classify_command(cmd: &CoreCommand, config: &AppConfig) -> ConfirmationLevel {
        let Some(action) = MutationAction::from_command(cmd) else {
            return ConfirmationLevel::SafeRead;
        };
        let is_prod = cmd
            .target_cluster_id()
            .is_some_and(|cid| Self::is_effective_production(cid, config));
        if action.is_high_risk_in(is_prod) {
            ConfirmationLevel::HighRiskConfirmationRequired
        } else {
            ConfirmationLevel::StandardMutation
        }
    }

    /// Validates `cmd` against `config` before any cluster mutation may execute.
    ///
    /// - Blocks **all** mutating commands when `global_read_only` or per-cluster `read_only` is set.
    /// - Permits read-only inspection, logs, metrics, and `DryRunApplyYaml` even in Read-Only mode.
    /// - Enforces typed `confirmation_name` matching resource/cluster name for high-risk mutations
    ///   in Production-tagged clusters (and force/steal operations everywhere).
    pub fn check_command(cmd: &CoreCommand, config: &AppConfig) -> Result<(), AppError> {
        Self::check_command_inner(cmd, config, false, &[])
    }

    /// Validates `cmd` against `config` while honoring an active Break-Glass unlock flag
    /// (for GUI confirmation modals such as `submit_confirm_modal`, `BUG-P1-02`).
    ///
    /// **CRITICAL INVARIANT:** `config.global_read_only == true` and Production typed-confirmation
    /// gates are ALWAYS enforced even when `is_break_glass_unlocked == true`.
    pub fn check_command_with_unlock_flag(
        cmd: &CoreCommand,
        config: &AppConfig,
        is_break_glass_unlocked: bool,
    ) -> Result<(), AppError> {
        Self::check_command_inner(cmd, config, is_break_glass_unlocked, &[])
    }

    /// Validates `cmd` against `config`, Break-Glass unlock flag, and accepted cluster display /
    /// context name aliases (`BUG-P1-02`, `BUG-12`).
    pub fn check_command_with_unlock_flag_and_aliases(
        cmd: &CoreCommand,
        config: &AppConfig,
        is_break_glass_unlocked: bool,
        accepted_cluster_names: &[&str],
    ) -> Result<(), AppError> {
        Self::check_command_inner(cmd, config, is_break_glass_unlocked, accepted_cluster_names)
    }

    /// Validates `cmd` against `config` and active time-boxed Break-Glass unlocks (`F-20.8`).
    ///
    /// Active Break-Glass unlocks ONLY relax per-cluster `read_only` until expiry; `global_read_only`
    /// and Production typed-confirmation gates are ALWAYS enforced.
    pub fn check_command_with_break_glass(
        cmd: &CoreCommand,
        config: &AppConfig,
        break_glass: &BreakGlassStore,
        now_epoch_ms: i64,
    ) -> Result<(), AppError> {
        Self::check_command_with_break_glass_and_aliases(
            cmd,
            config,
            break_glass,
            now_epoch_ms,
            &[],
        )
    }

    /// Validates `cmd` against `config`, active Break-Glass unlocks, and accepted cluster display /
    /// context name aliases from the live kubeconfig catalog (`BUG-12`).
    pub fn check_command_with_break_glass_and_aliases(
        cmd: &CoreCommand,
        config: &AppConfig,
        break_glass: &BreakGlassStore,
        now_epoch_ms: i64,
        accepted_cluster_names: &[&str],
    ) -> Result<(), AppError> {
        let unlocked = cmd
            .target_cluster_id()
            .is_some_and(|cid| break_glass.is_unlocked_at(cid, now_epoch_ms));
        Self::check_command_inner(cmd, config, unlocked, accepted_cluster_names)
    }

    /// Validates `cmd` against `config`, active Break-Glass unlocks, ephemeral RBAC impersonation
    /// (`P0-1`), and accepted cluster display / context name aliases.
    ///
    /// **CRITICAL INVARIANT:** Active impersonation with `allow_mutations == false` ALWAYS blocks
    /// mutations (even on Dev clusters or with an active Break-Glass unlock).
    pub fn check_command_full(
        cmd: &CoreCommand,
        config: &AppConfig,
        break_glass: &BreakGlassStore,
        impersonation: &ImpersonationStore,
        now_epoch_ms: i64,
        accepted_cluster_names: &[&str],
    ) -> Result<(), AppError> {
        if let Some(cid) = cmd.target_cluster_id()
            && Self::is_replay_cluster_id(cid)
            && let Some(action) = Self::replay_blocked_action(cmd)
        {
            return Err(AppError::read_only_blocked(format!(
                "action `{action}` blocked: `{cid}` is an Offline Case Replay bundle (strictly read-only)"
            )));
        }
        if let Some(action) = MutationAction::from_command(cmd)
            && let Some(cid) = cmd.target_cluster_id()
            && impersonation.is_forcing_read_only(cid)
        {
            let who = impersonation
                .impersonated_as_label(cid)
                .unwrap_or_else(|| "unknown".to_owned());
            return Err(AppError::read_only_blocked(format!(
                "mutation `{}` blocked: cluster `{cid}` is impersonating `{who}` in forced read-only mode",
                action.as_str()
            )));
        }
        Self::check_command_with_break_glass_and_aliases(
            cmd,
            config,
            break_glass,
            now_epoch_ms,
            accepted_cluster_names,
        )
    }

    fn check_command_inner(
        cmd: &CoreCommand,
        config: &AppConfig,
        is_break_glass_unlocked: bool,
        accepted_cluster_names: &[&str],
    ) -> Result<(), AppError> {
        if let Some(cid) = cmd.target_cluster_id()
            && Self::is_replay_cluster_id(cid)
            && let Some(action) = Self::replay_blocked_action(cmd)
        {
            return Err(AppError::read_only_blocked(format!(
                "action `{action}` blocked: `{cid}` is an Offline Case Replay bundle (strictly read-only)"
            )));
        }
        let Some(action) = MutationAction::from_command(cmd) else {
            return Ok(());
        };
        if let CoreCommand::RunDnsProbeActive(spec) = cmd
            && !spec.confirmed
        {
            return Err(AppError::validation(
                "active in-cluster DNS debug probe requires explicit user confirmation",
            ));
        }
        if let CoreCommand::DeleteOrphanedResources {
            cluster_id, keys, ..
        } = cmd
        {
            for key in keys {
                if &key.cluster_id != cluster_id {
                    return Err(AppError::validation(format!(
                        "cross-cluster orphan deletion rejected: key `{}` belongs to cluster `{}`, expected `{cluster_id}`",
                        key.display_qualified(),
                        key.cluster_id
                    )));
                }
            }
        }
        let Some(cid) = cmd.target_cluster_id() else {
            if config.global_read_only {
                return Err(AppError::read_only_blocked(format!(
                    "mutation `{}` blocked: global read-only mode is enabled",
                    action.as_str()
                )));
            }
            if matches!(action, MutationAction::LocalVClusterAction) {
                return Err(AppError::validation(
                    "vcluster mutating actions require an explicit host_cluster_id",
                ));
            }
            return Ok(());
        };

        let yaml_name_owned: Option<String>;
        let (resource_name, confirmation_name) = match cmd {
            CoreCommand::DeleteResource {
                key,
                confirmation_name,
                ..
            }
            | CoreCommand::ForceFinalize {
                key,
                confirmation_name,
            }
            | CoreCommand::ResizePodInPlace {
                key,
                confirmation_name,
                ..
            }
            | CoreCommand::UpdatePvcVolumeAttributesClass {
                key,
                confirmation_name,
                ..
            } => (Some(key.name.as_str()), confirmation_name.as_deref()),
            CoreCommand::RunDnsProbeActive(spec) => (
                Some(spec.target_host.as_str()),
                spec.confirmation_name.as_deref(),
            ),
            CoreCommand::DeleteOrphanedResources {
                cluster_id,
                confirmation_name,
                ..
            } => {
                let display_name = config
                    .cluster_overrides
                    .get(cluster_id)
                    .and_then(|ov| ov.display_name.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let matches_accepted = confirmation_name.as_deref().is_some_and(|typed| {
                    !typed.is_empty()
                        && (typed == cluster_id.as_str()
                            || display_name == Some(typed)
                            || accepted_cluster_names
                                .iter()
                                .map(|s| s.trim())
                                .any(|alias| !alias.is_empty() && alias == typed))
                });
                let expected = if matches_accepted {
                    confirmation_name.as_deref()
                } else {
                    display_name
                        .or_else(|| {
                            accepted_cluster_names
                                .iter()
                                .copied()
                                .map(str::trim)
                                .find(|s| !s.is_empty())
                        })
                        .or(Some(cluster_id.as_str()))
                };
                (expected, confirmation_name.as_deref())
            }
            CoreCommand::DrainNode {
                node_name,
                confirmation_name,
                ..
            } => (Some(node_name.as_str()), confirmation_name.as_deref()),
            CoreCommand::HelmUninstall {
                release_name,
                confirmation_name,
                ..
            } => (Some(release_name.as_str()), confirmation_name.as_deref()),
            CoreCommand::OpenTerminal {
                target:
                    TerminalTarget::NodeDebugShell {
                        node_name,
                        confirmation_name,
                        ..
                    },
                ..
            } => (Some(node_name.as_str()), confirmation_name.as_deref()),
            CoreCommand::ApplyYaml {
                cluster_id,
                yaml,
                confirmation_name,
                ..
            } => {
                yaml_name_owned = extract_yaml_object_name(yaml);
                let display_name = config
                    .cluster_overrides
                    .get(cluster_id)
                    .and_then(|ov| ov.display_name.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let matches_cluster_alias = confirmation_name.as_deref().is_some_and(|typed| {
                    !typed.is_empty()
                        && (typed == cluster_id.as_str()
                            || display_name == Some(typed)
                            || accepted_cluster_names
                                .iter()
                                .map(|s| s.trim())
                                .any(|alias| !alias.is_empty() && alias == typed))
                });
                let expected = if matches_cluster_alias {
                    confirmation_name.as_deref()
                } else {
                    yaml_name_owned.as_deref().or(Some(cluster_id.as_str()))
                };
                (expected, confirmation_name.as_deref())
            }
            CoreCommand::LaunchTrafficIntercept { spec, .. } => (
                Some(spec.target.name.as_str()),
                spec.confirmation_name.as_deref(),
            ),
            CoreCommand::RunLocalClusterAction(spec) => (
                Some(spec.cluster_name.as_str()),
                spec.confirmation_name.as_deref(),
            ),
            CoreCommand::RunPluginAction {
                target,
                confirmation_name,
                ..
            } => (
                target.as_ref().map(|k| k.name.as_str()),
                confirmation_name.as_deref(),
            ),
            CoreCommand::ScaleWorkload { key, .. }
            | CoreCommand::RolloutRestart { key }
            | CoreCommand::ArgoRolloutMutate { key, .. }
            | CoreCommand::ArgoCdTerminateOperation { key }
            | CoreCommand::FlaggerCanaryAction { key, .. } => (Some(key.name.as_str()), None),
            _ => (None, None),
        };

        Self::check_mutation_action_with_unlock_flag(
            action,
            cid,
            resource_name,
            confirmation_name,
            config,
            is_break_glass_unlocked,
        )
    }

    /// Validates any [`MutationAction`] while honoring an explicit Break-Glass unlock flag.
    ///
    /// **CRITICAL INVARIANT:** NEVER bypasses `config.global_read_only` or Production typed
    /// confirmation gates.
    pub fn check_mutation_action_with_unlock_flag(
        action: MutationAction,
        cluster_id: &ClusterId,
        resource_name: Option<&str>,
        confirmation_name: Option<&str>,
        config: &AppConfig,
        is_break_glass_unlocked: bool,
    ) -> Result<(), AppError> {
        if Self::is_replay_cluster_id(cluster_id) {
            return Err(AppError::read_only_blocked(format!(
                "mutation `{}` blocked: `{cluster_id}` is an Offline Case Replay bundle (strictly read-only)",
                action.as_str()
            )));
        }
        if config.global_read_only {
            return Err(AppError::read_only_blocked(format!(
                "mutation `{}` blocked: global read-only mode is enabled",
                action.as_str()
            )));
        }
        if !is_break_glass_unlocked && Self::is_effective_read_only(cluster_id, config) {
            return Err(AppError::read_only_blocked(format!(
                "mutation `{}` blocked: cluster `{cluster_id}` is in read-only mode",
                action.as_str()
            )));
        }
        let is_prod = Self::is_effective_production(cluster_id, config);
        if action.is_high_risk_in(is_prod) {
            let expected = resource_name.unwrap_or(cluster_id.as_str());
            if confirmation_name != Some(expected) {
                return Err(AppError::confirmation_required(format!(
                    "type `{expected}` to confirm `{}` in cluster `{cluster_id}`",
                    action.as_str()
                )));
            }
        }
        Ok(())
    }

    /// Validates any [`MutationAction`] against Read-Only locks and Production confirmation rules.
    pub fn check_mutation_action(
        action: MutationAction,
        cluster_id: &ClusterId,
        resource_name: Option<&str>,
        confirmation_name: Option<&str>,
        config: &AppConfig,
    ) -> Result<(), AppError> {
        Self::check_mutation_action_with_unlock_flag(
            action,
            cluster_id,
            resource_name,
            confirmation_name,
            config,
            false,
        )
    }

    /// Validates any [`MutationAction`] against Read-Only locks, Break-Glass unlocks, ephemeral
    /// RBAC impersonation (`P0-1`), and Production confirmation rules.
    ///
    /// **CRITICAL INVARIANT:** Active impersonation with `allow_mutations == false` ALWAYS blocks
    /// mutations even on Dev clusters or when Break-Glass is unlocked.
    #[allow(clippy::too_many_arguments)]
    pub fn check_mutation_action_full(
        action: MutationAction,
        cluster_id: &ClusterId,
        resource_name: Option<&str>,
        confirmation_name: Option<&str>,
        config: &AppConfig,
        break_glass: &BreakGlassStore,
        impersonation: &ImpersonationStore,
        now_epoch_ms: i64,
    ) -> Result<(), AppError> {
        if Self::is_replay_cluster_id(cluster_id) {
            return Err(AppError::read_only_blocked(format!(
                "mutation `{}` blocked: `{cluster_id}` is an Offline Case Replay bundle (strictly read-only)",
                action.as_str()
            )));
        }
        if impersonation.is_forcing_read_only(cluster_id) {
            let who = impersonation
                .impersonated_as_label(cluster_id)
                .unwrap_or_else(|| "unknown".to_owned());
            return Err(AppError::read_only_blocked(format!(
                "mutation `{}` blocked: cluster `{cluster_id}` is impersonating `{who}` in forced read-only mode",
                action.as_str()
            )));
        }
        Self::check_mutation_action_with_break_glass(
            action,
            cluster_id,
            resource_name,
            confirmation_name,
            config,
            break_glass,
            now_epoch_ms,
        )
    }

    /// Validates any [`MutationAction`] while honoring an active time-boxed Break-Glass unlock.
    ///
    /// **CRITICAL INVARIANT:** NEVER bypasses `config.global_read_only` or Production typed
    /// confirmation gates.
    pub fn check_mutation_action_with_break_glass(
        action: MutationAction,
        cluster_id: &ClusterId,
        resource_name: Option<&str>,
        confirmation_name: Option<&str>,
        config: &AppConfig,
        break_glass: &BreakGlassStore,
        now_epoch_ms: i64,
    ) -> Result<(), AppError> {
        if Self::is_replay_cluster_id(cluster_id) {
            return Err(AppError::read_only_blocked(format!(
                "mutation `{}` blocked: `{cluster_id}` is an Offline Case Replay bundle (strictly read-only)",
                action.as_str()
            )));
        }
        if config.global_read_only {
            return Err(AppError::read_only_blocked(format!(
                "mutation `{}` blocked: global read-only mode is enabled",
                action.as_str()
            )));
        }
        if Self::is_effective_read_only_with_break_glass(
            cluster_id,
            config,
            break_glass,
            now_epoch_ms,
        ) {
            return Err(AppError::read_only_blocked(format!(
                "mutation `{}` blocked: cluster `{cluster_id}` is in read-only mode",
                action.as_str()
            )));
        }
        let is_prod = Self::is_effective_production(cluster_id, config);
        if action.is_high_risk_in(is_prod) {
            let expected = resource_name.unwrap_or(cluster_id.as_str());
            if confirmation_name != Some(expected) {
                return Err(AppError::confirmation_required(format!(
                    "type `{expected}` to confirm `{}` in cluster `{cluster_id}`",
                    action.as_str()
                )));
            }
        }
        Ok(())
    }

    /// Produces a secret-redacted minimal unified diff between `before` and `after` (`T3-36`).
    #[must_use]
    pub fn build_redacted_unified_diff(label: &str, before: &str, after: &str) -> String {
        let safe_before = Self::redact_text_secrets(&Self::redact_yaml_secrets(before));
        let safe_after = Self::redact_text_secrets(&Self::redact_yaml_secrets(after));
        render_minimal_unified_diff(label, &safe_before, &safe_after)
    }

    /// Redacts a single secret string value for audit logs, exports, and AI contexts.
    #[must_use]
    pub fn redact_secret_value(_raw: &str) -> String {
        REDACTED_MARKER.to_owned()
    }

    /// Returns a copy of `data` with every secret value replaced by [`REDACTED_MARKER`].
    #[must_use]
    pub fn redact_secret_map(data: &BTreeMap<String, String>) -> BTreeMap<String, String> {
        data.keys()
            .map(|k| (k.clone(), REDACTED_MARKER.to_owned()))
            .collect()
    }

    /// Recursively redacts Kubernetes `Secret` payloads (`data`, `stringData`) and
    /// credential-like fields from JSON objects before auditing or exporting.
    #[must_use]
    pub fn redact_json_secrets(value: &Value) -> Value {
        match value {
            Value::Object(map) => {
                let is_secret_kind = map
                    .get("kind")
                    .and_then(Value::as_str)
                    .is_some_and(|k| k.eq_ignore_ascii_case("Secret"));

                let mut out = serde_json::Map::with_capacity(map.len());
                for (k, v) in map {
                    if is_secret_kind && (k == "data" || k == "stringData") {
                        out.insert(k.clone(), redact_object_leaves(v));
                    } else if k == "kubectl.kubernetes.io/last-applied-configuration"
                        && let Some(raw_str) = v.as_str()
                    {
                        if let Ok(parsed) = serde_json::from_str::<Value>(raw_str) {
                            let redacted = Self::redact_json_secrets(&parsed);
                            out.insert(k.clone(), Value::String(redacted.to_string()));
                        } else {
                            out.insert(k.clone(), Value::String(REDACTED_MARKER.to_owned()));
                        }
                    } else if is_sensitive_key(k) && v.is_string() {
                        out.insert(k.clone(), Value::String(REDACTED_MARKER.to_owned()));
                    } else {
                        out.insert(k.clone(), Self::redact_json_secrets(v));
                    }
                }
                Value::Object(out)
            }
            Value::Array(items) => {
                Value::Array(items.iter().map(Self::redact_json_secrets).collect())
            }
            Value::String(s) => Value::String(Self::redact_text_secrets(s)),
            other => other.clone(),
        }
    }

    /// Redacts secret values inside a YAML manifest or diff string (`kind: Secret`
    /// `data:`/`stringData:` sections, flow mappings, multi-line block scalars, PEM blocks,
    /// `last-applied-configuration`, and inline credential key/value lines).
    #[must_use]
    pub fn redact_yaml_secrets(yaml: &str) -> String {
        let lines: Vec<&str> = yaml.lines().collect();
        let mut out = Vec::with_capacity(lines.len());

        // Split by `---` document boundaries so we can pre-scan each document for `kind: Secret`
        // (catching `data:` / `stringData:` even when written BEFORE `kind: Secret`).
        let mut doc_start = 0_usize;
        while doc_start < lines.len() {
            let mut doc_end = doc_start;
            while doc_end < lines.len() && !is_yaml_doc_separator(lines[doc_end]) {
                doc_end += 1;
            }
            let doc_lines = &lines[doc_start..doc_end];
            let is_secret_doc = doc_lines.iter().any(|l| is_secret_kind_line(l));
            redact_yaml_doc_lines(doc_lines, is_secret_doc, &mut out);

            if doc_end < lines.len() {
                out.push(lines[doc_end].to_owned());
                doc_start = doc_end + 1;
            } else {
                break;
            }
        }

        let mut joined = out.join("\n");
        if yaml.ends_with('\n') {
            joined.push('\n');
        }
        joined
    }

    /// Scrubs YAML secrets, PEM private key blocks, bearer/basic auth headers, JWTs,
    /// and common API token formats from free-form text (including compact JSON, env
    /// assignments, and query strings) before sending to AI models, MCP clients, or audit logs.
    #[must_use]
    pub fn redact_text_secrets(text: &str) -> String {
        let yaml_scrubbed = Self::redact_yaml_secrets(text);
        let mut out_lines = Vec::new();
        let mut in_pem_block = false;

        for line in yaml_scrubbed.lines() {
            if is_pem_private_key_begin(line) {
                in_pem_block = true;
                out_lines.push(REDACTED_MARKER.to_owned());
                if is_pem_private_key_end(line) {
                    in_pem_block = false;
                }
                continue;
            }
            if in_pem_block {
                if is_pem_private_key_end(line) {
                    in_pem_block = false;
                }
                out_lines.push(REDACTED_MARKER.to_owned());
                continue;
            }

            let scrubbed_auth = scrub_all_http_auth_schemes(line);
            let scrubbed_tokens = scrub_delimited_secret_tokens(&scrubbed_auth);
            out_lines.push(scrubbed_tokens);
        }

        let mut res = out_lines.join("\n");
        if text.ends_with('\n') {
            res.push('\n');
        }
        res
    }

    /// Writes a redacted mutation audit record to `store` when `cmd` is a cluster mutation.
    /// Returns `Ok(Some(row_id))` when an entry was persisted, or `Ok(None)` for read commands.
    pub fn record_mutation_audit(
        store: &LocalStore,
        cmd: &CoreCommand,
        summary: &str,
        now_epoch_ms: i64,
    ) -> Result<Option<i64>, AppError> {
        Self::record_mutation_audit_with_impersonation(store, cmd, summary, now_epoch_ms, None)
    }

    /// Writes a redacted mutation audit record to `store` recording any active RBAC
    /// `impersonated_as` identity (`P0-1`).
    pub fn record_mutation_audit_with_impersonation(
        store: &LocalStore,
        cmd: &CoreCommand,
        summary: &str,
        now_epoch_ms: i64,
        impersonated_as: Option<&str>,
    ) -> Result<Option<i64>, AppError> {
        let Some(action) = MutationAction::from_command(cmd) else {
            return Ok(None);
        };
        let Some(cid) = cmd.target_cluster_id() else {
            return Ok(None);
        };
        let (object_ref, raw_diff) = match cmd {
            CoreCommand::ApplyYaml {
                yaml,
                force_conflicts,
                ..
            } => (
                extract_yaml_object_ref(yaml).unwrap_or_else(|| "yaml-manifest".to_owned()),
                format!(
                    "{summary} (force_conflicts={force_conflicts})\n{}",
                    Self::redact_yaml_secrets(yaml)
                ),
            ),
            CoreCommand::ScaleWorkload { key, replicas } => (
                format!("{}/{}", key.kind.kind, key.display_qualified()),
                format!("{summary} (target_replicas={replicas})"),
            ),
            CoreCommand::RolloutRestart { key }
            | CoreCommand::RolloutPause { key }
            | CoreCommand::RolloutResume { key }
            | CoreCommand::TriggerCronJob { key }
            | CoreCommand::SetDefaultIngressClass { key }
            | CoreCommand::ForceFinalize { key, .. } => (
                format!("{}/{}", key.kind.kind, key.display_qualified()),
                Self::redact_yaml_secrets(summary),
            ),
            CoreCommand::RolloutRollback { key, to_revision } => (
                format!("{}/{}", key.kind.kind, key.display_qualified()),
                format!("{summary} (to_revision={to_revision:?})"),
            ),
            CoreCommand::SuspendJobOrCronJob { key, suspend } => (
                format!("{}/{}", key.kind.kind, key.display_qualified()),
                format!("{summary} (suspend={suspend})"),
            ),
            CoreCommand::EvictPod { key, .. } => (
                format!("Pod/{}", key.display_qualified()),
                Self::redact_yaml_secrets(summary),
            ),
            CoreCommand::ResizePvc { key, new_size } => (
                format!("PersistentVolumeClaim/{}", key.display_qualified()),
                format!("{summary} (new_size={new_size})"),
            ),
            CoreCommand::PatchSecretData { key, entries } => {
                let updated_keys: Vec<&str> = entries
                    .iter()
                    .filter(|e| !e.delete)
                    .map(|e| e.key.as_str())
                    .collect();
                let deleted_keys: Vec<&str> = entries
                    .iter()
                    .filter(|e| e.delete)
                    .map(|e| e.key.as_str())
                    .collect();
                (
                    format!("Secret/{}", key.display_qualified()),
                    format!(
                        "{summary} (updated_keys={updated_keys:?}, deleted_keys={deleted_keys:?}, values={REDACTED_MARKER})"
                    ),
                )
            }
            CoreCommand::DeleteResource { key, force, .. } => (
                format!("{}/{}", key.kind.kind, key.display_qualified()),
                format!("{summary} (force={force})"),
            ),
            CoreCommand::CordonNode { node_name, .. }
            | CoreCommand::UncordonNode { node_name, .. }
            | CoreCommand::DrainNode { node_name, .. }
            | CoreCommand::PatchNodeTaintsLabels { node_name, .. } => (
                format!("Node/{node_name}"),
                Self::redact_yaml_secrets(summary),
            ),
            CoreCommand::AttachEphemeralContainer { key, spec } => (
                format!("Pod/{}", key.display_qualified()),
                format!("{summary} (container={}, image={})", spec.name, spec.image),
            ),
            CoreCommand::OpenTerminal {
                target:
                    TerminalTarget::NodeDebugShell {
                        node_name, image, ..
                    },
                ..
            } => (
                format!("Node/{node_name}"),
                format!("{summary} (image={image})"),
            ),
            CoreCommand::OpenTerminal {
                target:
                    TerminalTarget::PodExec {
                        namespace,
                        pod,
                        container,
                        ..
                    },
                ..
            } => (
                format!("Pod/{namespace}/{pod}"),
                format!("{summary} (container={container})"),
            ),
            CoreCommand::OpenTerminal {
                target:
                    TerminalTarget::PodAttach {
                        namespace,
                        pod,
                        container,
                        ..
                    },
                ..
            }
            | CoreCommand::AttachPod {
                namespace,
                pod,
                container,
                ..
            } => (
                format!("Pod/{namespace}/{pod}"),
                format!("{summary} (container={container})"),
            ),
            CoreCommand::ExportServiceAccountKubeconfig {
                namespace,
                service_account,
                expiration_seconds,
                ..
            } => (
                format!("ServiceAccount/{namespace}/{service_account}"),
                format!(
                    "{summary} (expiration_seconds={expiration_seconds}, token={REDACTED_MARKER})"
                ),
            ),
            CoreCommand::HelmInstall(spec) => (
                format!("HelmRelease/{}/{}", spec.namespace, spec.release_name),
                Self::redact_yaml_secrets(summary),
            ),
            CoreCommand::HelmUpgrade(spec) => (
                format!("HelmRelease/{}/{}", spec.namespace, spec.release_name),
                Self::redact_yaml_secrets(summary),
            ),
            CoreCommand::HelmRollback {
                namespace,
                release_name,
                revision,
                ..
            } => (
                format!("HelmRelease/{namespace}/{release_name}"),
                format!("{summary} (revision={revision})"),
            ),
            CoreCommand::HelmUninstall {
                namespace,
                release_name,
                keep_history,
                ..
            } => (
                format!("HelmRelease/{namespace}/{release_name}"),
                format!("{summary} (keep_history={keep_history})"),
            ),
            CoreCommand::GitOpsSync { key, .. }
            | CoreCommand::GitOpsReconcile { key, .. }
            | CoreCommand::GitOpsSuspend { key, .. }
            | CoreCommand::PauseKedaScaledObject { key, .. }
            | CoreCommand::ArgoRolloutMutate { key, .. }
            | CoreCommand::ArgoCdHardRefresh { key }
            | CoreCommand::ArgoCdTerminateOperation { key }
            | CoreCommand::FluxForceSync { key }
            | CoreCommand::FluxPullSource { key }
            | CoreCommand::ExternalSecretForceRefresh { key } => (
                format!("{}/{}", key.kind.kind, key.display_qualified()),
                Self::redact_yaml_secrets(summary),
            ),
            CoreCommand::RunPluginAction {
                plugin_id, target, ..
            } => (
                target.as_ref().map_or_else(
                    || format!("Plugin/{plugin_id}"),
                    |k| format!("Plugin/{plugin_id}:{}", k.display_qualified()),
                ),
                Self::redact_text_secrets(summary),
            ),
            CoreCommand::DeleteOrphanedResources { keys, .. } => (
                format!("OrphanSweep/{} resources", keys.len()),
                Self::redact_text_secrets(summary),
            ),
            CoreCommand::ResizePodInPlace { key, .. } => (
                format!("Pod/{}", key.display_qualified()),
                Self::redact_yaml_secrets(summary),
            ),
            CoreCommand::UpdatePvcVolumeAttributesClass {
                key, class_name, ..
            } => (
                format!("PersistentVolumeClaim/{}", key.display_qualified()),
                format!("{summary} (volumeAttributesClassName={class_name})"),
            ),
            CoreCommand::LaunchTrafficIntercept { spec, .. } => (
                format!(
                    "{}/{}",
                    spec.target.kind.kind,
                    spec.target.display_qualified()
                ),
                Self::redact_text_secrets(summary),
            ),
            CoreCommand::ListContainerFiles {
                key,
                container,
                path,
            } => (
                format!("Pod/{}", key.display_qualified()),
                Self::redact_text_secrets(&format!(
                    "{summary} (container={container}, path={path})"
                )),
            ),
            CoreCommand::ReadContainerFile {
                key,
                container,
                path,
                max_bytes,
            } => (
                format!("Pod/{}", key.display_qualified()),
                Self::redact_text_secrets(&format!(
                    "{summary} (container={container}, path={path}, max_bytes={max_bytes})"
                )),
            ),
            CoreCommand::TailContainerFile {
                key,
                container,
                path,
            } => (
                format!("Pod/{}", key.display_qualified()),
                Self::redact_text_secrets(&format!(
                    "{summary} (container={container}, path={path})"
                )),
            ),
            CoreCommand::DownloadContainerTarArchive {
                key,
                container,
                paths,
                output_path,
            } => (
                format!("Pod/{}", key.display_qualified()),
                Self::redact_text_secrets(&format!(
                    "{summary} (container={container}, paths={paths:?}, output_path={output_path})"
                )),
            ),
            CoreCommand::UploadContainerFile {
                key,
                container,
                remote_path,
                ..
            } => (
                format!("Pod/{}", key.display_qualified()),
                Self::redact_text_secrets(&format!(
                    "{summary} (container={container}, remote_path={remote_path}, content={REDACTED_MARKER})"
                )),
            ),
            CoreCommand::RunLocalClusterAction(spec) => {
                let prefix = match spec.provider {
                    LocalClusterProvider::DevPod => "DevPod",
                    _ => "vCluster",
                };
                (
                    format!("{prefix}/{}", spec.cluster_name),
                    Self::redact_text_secrets(summary),
                )
            }
            CoreCommand::VeleroTriggerBackup {
                namespace,
                backup_name,
                included_namespaces,
                ..
            } => (
                format!("VeleroBackup/{namespace}/{backup_name}"),
                Self::redact_text_secrets(&format!(
                    "{summary} (included_namespaces={included_namespaces:?})"
                )),
            ),
            CoreCommand::FlaggerCanaryAction { key, action } => (
                format!("{}/{}", key.kind.kind, key.display_qualified()),
                Self::redact_text_secrets(&format!("{summary} (action={action:?})")),
            ),
            CoreCommand::CrossplaneMutateAnnotation { key, action, .. } => (
                format!("{}/{}", key.kind.kind, key.display_qualified()),
                Self::redact_text_secrets(&format!("{summary} (action={})", action.as_str())),
            ),
            CoreCommand::RunDnsProbeActive(spec) => (
                format!("DnsProbe/{}/{}", spec.namespace, spec.target_host),
                Self::redact_text_secrets(&format!(
                    "{summary} (port={:?}, image={})",
                    spec.target_port, spec.debug_image
                )),
            ),
            _ => return Ok(None),
        };

        let row_id = store.record_audit_with_impersonation(
            cid,
            action.as_str(),
            &object_ref,
            &raw_diff,
            now_epoch_ms,
            impersonated_as,
        )?;
        Ok(Some(row_id))
    }

    /// Writes a redacted mutation audit record attaching a minimal unified diff when `before`
    /// and `after` snapshots are available (`T3-36`).
    pub fn record_mutation_audit_with_diff(
        store: &LocalStore,
        cmd: &CoreCommand,
        summary: &str,
        before_text: Option<&str>,
        after_text: Option<&str>,
        now_epoch_ms: i64,
    ) -> Result<Option<i64>, AppError> {
        Self::record_mutation_audit_with_diff_and_impersonation(
            store,
            cmd,
            summary,
            before_text,
            after_text,
            now_epoch_ms,
            None,
        )
    }

    /// Writes a redacted mutation audit record attaching a minimal unified diff and recording
    /// any active RBAC `impersonated_as` identity (`T3-36`, `P0-1`).
    pub fn record_mutation_audit_with_diff_and_impersonation(
        store: &LocalStore,
        cmd: &CoreCommand,
        summary: &str,
        before_text: Option<&str>,
        after_text: Option<&str>,
        now_epoch_ms: i64,
        impersonated_as: Option<&str>,
    ) -> Result<Option<i64>, AppError> {
        let Some(action) = MutationAction::from_command(cmd) else {
            return Ok(None);
        };
        let Some(cid) = cmd.target_cluster_id() else {
            return Ok(None);
        };
        let (Some(before), Some(after)) = (before_text, after_text) else {
            return Self::record_mutation_audit_with_impersonation(
                store,
                cmd,
                summary,
                now_epoch_ms,
                impersonated_as,
            );
        };
        let object_ref = match cmd {
            CoreCommand::ApplyYaml { yaml, .. } => {
                extract_yaml_object_ref(yaml).unwrap_or_else(|| "yaml-manifest".to_owned())
            }
            CoreCommand::ScaleWorkload { key, .. } | CoreCommand::ResizePodInPlace { key, .. } => {
                format!("{}/{}", key.kind.kind, key.display_qualified())
            }
            CoreCommand::PatchNodeTaintsLabels { node_name, .. } => format!("Node/{node_name}"),
            _ => {
                return Self::record_mutation_audit_with_impersonation(
                    store,
                    cmd,
                    summary,
                    now_epoch_ms,
                    impersonated_as,
                );
            }
        };
        let unified = Self::build_redacted_unified_diff(&object_ref, before, after);
        let safe_summary = Self::redact_text_secrets(&Self::redact_yaml_secrets(summary));
        let payload = if unified.is_empty() {
            safe_summary
        } else {
            format!("{safe_summary}\n{unified}")
        };
        let row_id = store.record_audit_with_impersonation(
            cid,
            action.as_str(),
            &object_ref,
            &payload,
            now_epoch_ms,
            impersonated_as,
        )?;
        Ok(Some(row_id))
    }

    /// Writes a Break-Glass lifecycle audit entry (`"break_glass_unlock"`, `"break_glass_relock"`,
    /// or `"break_glass_revoke"`) into `store` (`F-20.8`).
    pub fn record_break_glass_audit(
        store: &LocalStore,
        cluster_id: &ClusterId,
        action: &str,
        detail: &str,
        now_epoch_ms: i64,
    ) -> Result<i64, AppError> {
        let sanitized = Self::redact_text_secrets(detail);
        store.record_audit(
            cluster_id,
            action,
            &format!("Cluster/{cluster_id}"),
            &sanitized,
            now_epoch_ms,
        )
    }

    /// Writes a custom redacted audit entry directly to `store`.
    pub fn record_action_audit(
        store: &LocalStore,
        cluster_id: &ClusterId,
        action: MutationAction,
        object_ref: &str,
        diff_summary: &str,
        now_epoch_ms: i64,
    ) -> Result<i64, AppError> {
        Self::record_action_audit_with_impersonation(
            store,
            cluster_id,
            action,
            object_ref,
            diff_summary,
            now_epoch_ms,
            None,
        )
    }

    /// Writes a custom redacted audit entry directly to `store` recording any active RBAC
    /// `impersonated_as` identity (`P0-1`).
    pub fn record_action_audit_with_impersonation(
        store: &LocalStore,
        cluster_id: &ClusterId,
        action: MutationAction,
        object_ref: &str,
        diff_summary: &str,
        now_epoch_ms: i64,
        impersonated_as: Option<&str>,
    ) -> Result<i64, AppError> {
        let sanitized = Self::redact_text_secrets(&Self::redact_yaml_secrets(diff_summary));
        store.record_audit_with_impersonation(
            cluster_id,
            action.as_str(),
            object_ref,
            &sanitized,
            now_epoch_ms,
            impersonated_as,
        )
    }
}

fn redact_object_leaves(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.keys()
                .map(|k| (k.clone(), Value::String(REDACTED_MARKER.to_owned())))
                .collect(),
        ),
        Value::Null => Value::Null,
        _ => Value::String(REDACTED_MARKER.to_owned()),
    }
}

pub(crate) fn is_sensitive_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "password"
            | "passwd"
            | "token"
            | "access_token"
            | "refresh_token"
            | "id_token"
            | "client_secret"
            | "api_key"
            | "apikey"
            | "secret"
            | "secret_key"
            | "secretkey"
            | "private_key"
            | "privatekey"
            | "authorization"
            | "bearer"
            | "cookie"
            | "set-cookie"
            | "aws_secret_access_key"
            | "tls.key"
            | "client-key-data"
            | "ssh-privatekey"
            | ".dockerconfigjson"
            | ".dockercfg"
            | "kubeconfig"
            | "database_url"
            | "connection_string"
            | "signing_key"
            | "master_key"
            | "x-api-key"
            | "credential"
            | "credentials"
            | "passphrase"
            | "auth_key"
            | "auth-key"
    ) {
        return true;
    }
    lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("credential")
        || lower.contains("passphrase")
        || lower.contains("private_key")
        || lower.contains("private-key")
        || lower.contains("privatekey")
        || lower.contains("secret_key")
        || lower.contains("secret-key")
        || lower.contains("secretkey")
        || lower.contains("api_key")
        || lower.contains("api-key")
        || lower.contains("apikey")
        || lower.contains("access_token")
        || lower.contains("refresh_token")
        || lower.contains("id_token")
        || lower.contains("client_secret")
        || lower.contains("auth_token")
        || lower.contains("bearer_token")
        || lower.contains("signing_key")
        || lower.contains("master_key")
        || lower.contains("database_url")
        || lower.contains("connection_string")
        || lower.ends_with("_secret")
        || lower.ends_with("-secret")
        || lower.ends_with("_token")
        || lower.ends_with("-token")
        || lower.ends_with(".key")
}

fn strip_optional_diff_marker(line: &str) -> (&str, &str) {
    if let Some(rest) = line.strip_prefix('+')
        && !rest.starts_with("++")
    {
        return ("+", rest);
    }
    if let Some(rest) = line.strip_prefix('-')
        && !rest.starts_with("--")
    {
        return ("-", rest);
    }
    ("", line)
}

fn is_yaml_doc_separator(line: &str) -> bool {
    let (_, body) = strip_optional_diff_marker(line);
    body.trim() == "---"
}

fn is_secret_kind_line(line: &str) -> bool {
    let (_, body) = strip_optional_diff_marker(line);
    let trimmed = body.trim();
    trimmed.eq_ignore_ascii_case("kind: Secret")
        || trimmed.eq_ignore_ascii_case("kind: \"Secret\"")
        || trimmed.eq_ignore_ascii_case("kind: 'Secret'")
}

fn is_yaml_block_scalar_indicator(val: &str) -> bool {
    let t = val.trim();
    t.starts_with('|') || t.starts_with('>')
}

fn is_pem_private_key_begin(line: &str) -> bool {
    let upper = line.to_ascii_uppercase();
    upper.contains("-----BEGIN ") && upper.contains("PRIVATE KEY-----")
}

fn is_pem_private_key_end(line: &str) -> bool {
    let upper = line.to_ascii_uppercase();
    upper.contains("-----END ") && upper.contains("PRIVATE KEY-----")
}

fn redact_last_applied_value(raw_val: &str) -> String {
    let trimmed = raw_val.trim();
    if trimmed.is_empty() {
        return format!("\"{REDACTED_MARKER}\"");
    }
    // Unwrap YAML single/double-quoted JSON string when present.
    let candidate = if trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2 {
        trimmed[1..trimmed.len() - 1].replace("''", "'")
    } else if trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2 {
        serde_json::from_str::<String>(trimmed)
            .unwrap_or_else(|_| trimmed[1..trimmed.len() - 1].to_owned())
    } else {
        trimmed.to_owned()
    };
    if let Ok(parsed) = serde_json::from_str::<Value>(&candidate) {
        let redacted = SafetyGuard::redact_json_secrets(&parsed);
        let serialized = redacted.to_string();
        serde_json::to_string(&serialized).unwrap_or_else(|_| format!("\"{REDACTED_MARKER}\""))
    } else {
        format!("\"{REDACTED_MARKER}\"")
    }
}

fn redact_yaml_doc_lines(doc_lines: &[&str], is_secret_doc: bool, out: &mut Vec<String>) {
    let mut secret_block_indent: Option<usize> = None;
    let mut redacted_scalar_indent: Option<usize> = None;
    let mut in_pem_block = false;

    for &line in doc_lines {
        let (diff_prefix, body) = strip_optional_diff_marker(line);
        let trimmed = body.trim();
        let indent = body.len().saturating_sub(body.trim_start().len());
        let prefix = format!("{diff_prefix}{}", &body[..indent]);

        // Skip continuation lines of an already-redacted YAML block scalar (`|`, `|-`, `>`, `>-`)
        // before PEM/block-mapping checks so the redacted YAML remains syntactically valid.
        if let Some(scalar_indent) = redacted_scalar_indent {
            if trimmed.is_empty() || indent > scalar_indent {
                continue;
            }
            redacted_scalar_indent = None;
        }

        if is_pem_private_key_begin(body) {
            in_pem_block = true;
            out.push(format!("{prefix}{REDACTED_MARKER}"));
            if is_pem_private_key_end(body) {
                in_pem_block = false;
            }
            continue;
        }
        if in_pem_block {
            if is_pem_private_key_end(body) {
                in_pem_block = false;
            }
            out.push(format!("{prefix}{REDACTED_MARKER}"));
            continue;
        }

        if let Some(block_indent) = secret_block_indent {
            if !trimmed.is_empty() && !trimmed.starts_with('#') && indent <= block_indent {
                secret_block_indent = None;
            } else if trimmed.is_empty() || trimmed.starts_with('#') {
                out.push(line.to_owned());
                continue;
            } else if let Some((key_part, val_part)) = trimmed.split_once(':') {
                out.push(format!("{prefix}{key_part}: \"{REDACTED_MARKER}\""));
                if is_yaml_block_scalar_indicator(val_part) {
                    redacted_scalar_indent = Some(indent);
                }
                continue;
            } else {
                // Multi-line continuation inside Secret `data:` / `stringData:` must never leak.
                continue;
            }
        }

        if is_secret_doc && let Some((key_part, val_part)) = trimmed.split_once(':') {
            let key_clean = key_part.trim().trim_matches('"').trim_matches('\'');
            if key_clean == "data" || key_clean == "stringData" {
                let val_trimmed = val_part.trim();
                if val_trimmed.is_empty() || val_trimmed.starts_with('#') {
                    secret_block_indent = Some(indent);
                    out.push(line.to_owned());
                    continue;
                }
                // Flow mapping (`data: { password: "secret" }`) or inline value
                if val_trimmed != "{}" && val_trimmed != "null" && val_trimmed != "~" {
                    out.push(format!("{prefix}{key_part}: \"{REDACTED_MARKER}\""));
                    if is_yaml_block_scalar_indicator(val_trimmed) {
                        redacted_scalar_indent = Some(indent);
                    }
                    continue;
                }
            }
        }

        if !trimmed.starts_with('{')
            && !trimmed.starts_with('[')
            && let Some((key_part, val_part)) = trimmed.split_once(':')
        {
            let key_clean = key_part.trim().trim_matches('"').trim_matches('\'');
            let val_trimmed = val_part.trim();
            if key_clean == "kubectl.kubernetes.io/last-applied-configuration" {
                if is_yaml_block_scalar_indicator(val_trimmed) {
                    out.push(format!("{prefix}{key_part}: \"{REDACTED_MARKER}\""));
                    redacted_scalar_indent = Some(indent);
                } else {
                    let redacted_val = redact_last_applied_value(val_trimmed);
                    out.push(format!("{prefix}{key_part}: {redacted_val}"));
                }
                continue;
            }
            if is_sensitive_key(key_clean)
                && !val_trimmed.is_empty()
                && !val_trimmed.starts_with('#')
            {
                out.push(format!("{prefix}{key_part}: \"{REDACTED_MARKER}\""));
                if is_yaml_block_scalar_indicator(val_trimmed) {
                    redacted_scalar_indent = Some(indent);
                }
                continue;
            }
        }

        out.push(line.to_owned());
    }
}

fn scrub_all_http_auth_schemes(line: &str) -> String {
    let mut out = line.to_owned();
    for scheme in ["bearer", "basic"] {
        let mut search_from = 0_usize;
        loop {
            let lower = out.to_ascii_lowercase();
            let Some(rel_idx) = lower[search_from..].find(scheme) else {
                break;
            };
            let idx = search_from + rel_idx;
            let after_scheme = idx + scheme.len();
            if after_scheme >= out.len() {
                break;
            }
            let ws_len = out[after_scheme..]
                .bytes()
                .take_while(|b| matches!(*b, b' ' | b'\t'))
                .count();
            if ws_len == 0 {
                search_from = after_scheme;
                continue;
            }
            let after = after_scheme + ws_len;
            if after >= out.len() {
                break;
            }
            let end = out[after..]
                .find(|c: char| {
                    c.is_whitespace()
                        || matches!(
                            c,
                            '"' | '\'' | ',' | ';' | ')' | ']' | '}' | '&' | '\\' | '<' | '>'
                        )
                })
                .map_or(out.len(), |rel| after + rel);
            if end > after {
                if &out[after..end] != REDACTED_MARKER {
                    out.replace_range(after..end, REDACTED_MARKER);
                    search_from = after + REDACTED_MARKER.len();
                } else {
                    search_from = end;
                }
            } else {
                search_from = after;
            }
        }
    }
    out
}

fn is_secret_delimiter(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '=' | ':'
                | '"'
                | '\''
                | '&'
                | '?'
                | ','
                | ';'
                | '('
                | ')'
                | '['
                | ']'
                | '{'
                | '}'
                | '<'
                | '>'
        )
}

fn scrub_delimited_secret_tokens(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut prev_key: Option<String> = None;
    let mut last_delim: Option<char> = None;
    let mut idx = 0_usize;

    while idx < line.len() {
        let Some(ch) = line[idx..].chars().next() else {
            break;
        };
        if is_secret_delimiter(ch) {
            out.push(ch);
            if matches!(ch, '=' | ':') {
                last_delim = Some(ch);
            } else if !ch.is_whitespace() && !matches!(ch, '"' | '\'') {
                prev_key = None;
                last_delim = Some(ch);
            }
            idx += ch.len_utf8();
            continue;
        }

        let start = idx;
        while let Some(c) = line[idx..].chars().next() {
            if is_secret_delimiter(c) {
                break;
            }
            idx += c.len_utf8();
        }
        let tok = &line[start..idx];

        let should_redact_by_key = matches!(last_delim, Some('=' | ':'))
            && prev_key.as_deref().is_some_and(is_sensitive_key)
            && !tok.is_empty()
            && tok != REDACTED_MARKER
            && tok != "null"
            && tok != "true"
            && tok != "false";

        if looks_like_inline_secret_token(tok) || should_redact_by_key {
            out.push_str(REDACTED_MARKER);
            prev_key = None;
            last_delim = None;
        } else {
            out.push_str(tok);
            prev_key = Some(tok.to_owned());
            last_delim = None;
        }
    }
    out
}

fn is_multi_document_yaml(yaml: &str) -> bool {
    let mut resource_docs = 0_usize;
    let mut cur_has_resource = false;
    for line in yaml.lines() {
        let trimmed = line.trim();
        if trimmed == "---" || trimmed == "..." {
            if cur_has_resource {
                resource_docs += 1;
                cur_has_resource = false;
            }
            continue;
        }
        let indent = line.len().saturating_sub(line.trim_start().len());
        if indent == 0 && (trimmed.starts_with("kind:") || trimmed == "metadata:") {
            cur_has_resource = true;
        }
    }
    if cur_has_resource {
        resource_docs += 1;
    }
    resource_docs > 1
}

fn extract_yaml_object_name(yaml: &str) -> Option<String> {
    if is_multi_document_yaml(yaml) {
        return None;
    }
    let mut in_metadata = false;
    for line in yaml.lines() {
        let trimmed = line.trim();
        let indent = line.len().saturating_sub(line.trim_start().len());
        if trimmed == "---" && in_metadata {
            break;
        }
        if indent == 0 {
            in_metadata = trimmed == "metadata:";
        } else if in_metadata && let Some(v) = trimmed.strip_prefix("name:") {
            let name = v.trim().trim_matches('"').trim_matches('\'');
            if !name.is_empty() {
                return Some(name.to_owned());
            }
        }
    }
    None
}

fn extract_yaml_object_ref(yaml: &str) -> Option<String> {
    let mut kind: Option<String> = None;
    let mut name: Option<String> = None;
    let mut namespace: Option<String> = None;
    let mut in_metadata = false;

    for line in yaml.lines() {
        let trimmed = line.trim();
        let indent = line.len().saturating_sub(line.trim_start().len());
        if trimmed == "---" && kind.is_some() && name.is_some() {
            break;
        }
        if indent == 0 {
            in_metadata = trimmed == "metadata:";
            if let Some(v) = trimmed.strip_prefix("kind:") {
                kind = Some(v.trim().trim_matches('"').trim_matches('\'').to_owned());
            }
        } else if in_metadata {
            if let Some(v) = trimmed.strip_prefix("name:") {
                name = Some(v.trim().trim_matches('"').trim_matches('\'').to_owned());
            } else if let Some(v) = trimmed.strip_prefix("namespace:") {
                namespace = Some(v.trim().trim_matches('"').trim_matches('\'').to_owned());
            }
        }
    }

    match (kind, namespace, name) {
        (Some(k), Some(ns), Some(n)) => Some(format!("{k}/{ns}/{n}")),
        (Some(k), None, Some(n)) => Some(format!("{k}/{n}")),
        _ => None,
    }
}

fn looks_like_inline_secret_token(tok: &str) -> bool {
    if tok.len() < 12 {
        return false;
    }
    if tok.starts_with("sk-")
        || tok.starts_with("sk_live_")
        || tok.starts_with("sk_test_")
        || tok.starts_with("ghp_")
        || tok.starts_with("gho_")
        || tok.starts_with("github_pat_")
        || tok.starts_with("AKIA")
        || tok.starts_with("xoxb-")
        || tok.starts_with("xoxp-")
    {
        return true;
    }
    // JWT heuristic: `eyJ<b64>.<b64>.<b64>`
    if tok.starts_with("eyJ") {
        let parts: Vec<&str> = tok.split('.').collect();
        if parts.len() == 3 && parts.iter().all(|p| p.len() >= 8) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use clustivo_types::{ClusterEnvironment, ClusterUserSettings};

    use super::*;

    #[test]
    fn scrub_http_auth_schemes_handles_repeated_spaces_and_tabs() {
        let double_space = scrub_all_http_auth_schemes("Authorization: Bearer  tok_secret_123");
        assert!(!double_space.contains("tok_secret_123"));
        assert!(double_space.contains(REDACTED_MARKER));

        let tab_sep = scrub_all_http_auth_schemes("Authorization: Bearer\ttok_secret_456");
        assert!(!tab_sep.contains("tok_secret_456"));
        assert!(tab_sep.contains(REDACTED_MARKER));

        let basic_mixed = scrub_all_http_auth_schemes("Authorization: Basic \t dXNlcjpwYXNz");
        assert!(!basic_mixed.contains("dXNlcjpwYXNz"));
        assert!(basic_mixed.contains(REDACTED_MARKER));
    }

    #[test]
    fn apply_yaml_multi_document_requires_cluster_id_or_alias() {
        let prod = ClusterId::from("prod-us-east");
        let mut cfg = AppConfig::default();
        cfg.cluster_overrides.insert(
            prod.clone(),
            ClusterUserSettings {
                environment: ClusterEnvironment::Production,
                read_only: false,
                display_name: Some("Prod East".to_owned()),
                ..ClusterUserSettings::default()
            },
        );
        let multi_yaml = "\
apiVersion: v1
kind: ConfigMap
metadata:
  name: harmless-cm
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: dangerous-crb
";
        let err = SafetyGuard::check_command(
            &CoreCommand::ApplyYaml {
                cluster_id: prod.clone(),
                yaml: multi_yaml.to_owned(),
                force_conflicts: true,
                confirmation_name: Some("harmless-cm".to_owned()),
            },
            &cfg,
        )
        .expect_err("first doc name must not confirm multi-document ApplyYaml");
        assert_eq!(err.kind, ErrorKind::ConfirmationRequired);

        assert!(
            SafetyGuard::check_command(
                &CoreCommand::ApplyYaml {
                    cluster_id: prod.clone(),
                    yaml: multi_yaml.to_owned(),
                    force_conflicts: true,
                    confirmation_name: Some("prod-us-east".to_owned()),
                },
                &cfg,
            )
            .is_ok()
        );
        assert!(
            SafetyGuard::check_command(
                &CoreCommand::ApplyYaml {
                    cluster_id: prod,
                    yaml: multi_yaml.to_owned(),
                    force_conflicts: true,
                    confirmation_name: Some("Prod East".to_owned()),
                },
                &cfg,
            )
            .is_ok()
        );
    }

    #[test]
    fn replay_store_caps_open_cases_and_evicts_oldest() {
        let store = ReplayStore::new();
        for idx in 0..=MAX_OPEN_REPLAY_CASES {
            let cid = ClusterId::from(format!("replay:case-{idx}"));
            let summary = OpenedCaseReplaySummary {
                replay_cluster_id: cid.clone(),
                case_id: format!("case-{idx}"),
                ..OpenedCaseReplaySummary::default()
            };
            let bundle = IncidentCaseBundle::default();
            store.open(summary, bundle).unwrap();
        }
        assert_eq!(store.list().len(), MAX_OPEN_REPLAY_CASES);
        assert!(!store.is_open(&ClusterId::from("replay:case-0")));
        assert!(store.is_open(&ClusterId::from(format!(
            "replay:case-{MAX_OPEN_REPLAY_CASES}"
        ))));
    }
}

//! UI-agnostic `CoreCommand` and `CoreEvent` bus contracts crossing `CoreBackend`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::config::AppConfig;
use crate::error::AppError;
use crate::helm::{HelmReleaseDetail, HelmReleaseSummary, HelmRevisionDiff};
use crate::identity::{ClusterId, ObjectKey, ResourceKindRef, ResourceUid};
use crate::logs::{LogChunk, LogStreamId, LogStreamSpec};
use crate::metrics::{CapacityRow, ControlPlaneHealth, MetricsSeries};
use crate::portforward::{PortForwardId, PortForwardSpec, PortForwardStatus};
use crate::resource::{
    ClusterCatalogEntry, ClusterConnectionState, RbacEffectiveSummary, ResourceRecord,
};
use crate::sanitizer::{PodTriageCard, SanitizerReport};
use crate::terminal::{TerminalSessionId, TerminalSize, TerminalTarget, VtGridSnapshot};
use crate::topology::{
    RbacSubjectTree, ReachabilityMatrix, TopologyGraph, TopologyLayoutKind, XRayTreeNode,
};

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

    // Logs, Terminal & Port-Forward
    StartLogStream(LogStreamSpec),
    StopLogStream {
        stream_id: LogStreamId,
    },
    OpenTerminal {
        session_id: TerminalSessionId,
        target: TerminalTarget,
        size: TerminalSize,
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

    // Helm, Analysis, Topology & Metrics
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

    // Config Persistence
    SaveConfig(AppConfig),
}

impl CoreCommand {
    /// Returns `true` for commands that mutate live cluster state (subject to `SafetyGuard`).
    #[must_use]
    pub const fn is_cluster_mutation(&self) -> bool {
        matches!(
            self,
            Self::ApplyYaml { .. }
                | Self::ScaleWorkload { .. }
                | Self::RolloutRestart { .. }
                | Self::DeleteResource { .. }
                | Self::ForceFinalize { .. }
        )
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
            | Self::DryRunApplyYaml { cluster_id, .. }
            | Self::ApplyYaml { cluster_id, .. }
            | Self::ListHelmReleases { cluster_id, .. }
            | Self::InspectHelmRelease { cluster_id, .. }
            | Self::DiffHelmRevisions { cluster_id, .. }
            | Self::RunSanitizer { cluster_id }
            | Self::BuildTopology { cluster_id, .. }
            | Self::BuildXRayTree { cluster_id, .. }
            | Self::ComputeReachability { cluster_id, .. }
            | Self::BuildRbacSubjectTree { cluster_id }
            | Self::PollMetrics { cluster_id, .. } => Some(cluster_id),
            Self::FetchResourceFull { key, .. }
            | Self::ScaleWorkload { key, .. }
            | Self::RolloutRestart { key }
            | Self::DeleteResource { key, .. }
            | Self::ForceFinalize { key, .. }
            | Self::RevealSecret { key } => Some(&key.cluster_id),
            Self::DiffResources { left, .. } => Some(&left.cluster_id),
            Self::StartLogStream(spec) => Some(&spec.cluster_id),
            Self::StartPortForward(spec) => Some(&spec.cluster_id),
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
            | Self::StopLogStream { .. }
            | Self::TerminalInput { .. }
            | Self::TerminalResize { .. }
            | Self::CloseTerminal { .. }
            | Self::StopPortForward { .. }
            | Self::ComputeCapacityMatrix { .. }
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

    LogChunkReceived(LogChunk),
    TerminalFrameUpdated {
        session_id: TerminalSessionId,
        snapshot: VtGridSnapshot,
    },
    TerminalClosed {
        session_id: TerminalSessionId,
        exit_reason: String,
    },
    PortForwardUpdated(PortForwardStatus),

    HelmReleasesUpdated {
        cluster_id: ClusterId,
        releases: Vec<HelmReleaseSummary>,
    },
    HelmReleaseDetailLoaded(Box<HelmReleaseDetail>),
    HelmRevisionDiffReady(HelmRevisionDiff),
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

    WarningToast(String),
    Error(AppError),
}

//! Core Kubernetes resource records, derived workload status, and cluster snapshot DTOs.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::identity::{ClusterId, ObjectKey, ResourceKindRef, ResourceUid};
use crate::metrics::ControlPlaneHealth;

/// Normalized health classification used across tables, topology nodes, and triage cards.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum HealthLevel {
    Healthy,
    Warning,
    Error,
    Pending,
    #[default]
    Unknown,
}

/// Per-state pod count breakdown feeding Workload worst-pod `HoverCard`s.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PodStateBreakdown {
    pub state: String,
    pub count: u32,
    pub health: HealthLevel,
}

/// Derived worst-pod status rolled up onto Deployments, StatefulSets, DaemonSets, and Jobs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerivedPodHealth {
    /// Worst observed pod/container state (e.g. `"CrashLoopBackOff"`, `"OOMKilled"`, `"Running"`).
    pub worst_state: String,
    /// Number of pods currently in `worst_state`.
    pub worst_count: u32,
    /// Count of additional unhealthy pods in other states (renders `"+1"` in `"CrashLoopBackOff (2) +1"`).
    pub other_problem_count: u32,
    pub ready_pods: u32,
    pub total_pods: u32,
    pub total_restarts: u32,
    #[serde(default)]
    pub breakdown: Vec<PodStateBreakdown>,
}

/// Alias matching design-doc naming (`WorkloadDerivedStatus`).
pub type WorkloadDerivedStatus = DerivedPodHealth;

impl DerivedPodHealth {
    /// Formats compact worst-pod badge label, e.g. `"CrashLoopBackOff (2) +1"` or `"Running"`.
    #[must_use]
    pub fn compact_label(&self) -> String {
        if self.other_problem_count > 0 {
            format!(
                "{} ({}) +{}",
                self.worst_state, self.worst_count, self.other_problem_count
            )
        } else if self.worst_count > 1 && self.worst_state != "Running" {
            format!("{} ({})", self.worst_state, self.worst_count)
        } else {
            self.worst_state.clone()
        }
    }
}

/// Strongly typed table cell value for dynamic/CRD columns.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum ResourceColumnValue {
    Text(String),
    Integer(i64),
    Float(f64),
    Bool(bool),
    TimestampMs(i64),
}

/// Projected Kubernetes resource record stored in memory and displayed in virtualized tables.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ResourceRecord {
    pub key: ObjectKey,
    pub resource_version: String,
    pub created_at_epoch_ms: i64,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
    #[serde(default)]
    pub owner_uids: Vec<ResourceUid>,
    /// Canonical status string (e.g. `"Running"`, `"CrashLoopBackOff"`, `"Ready"`).
    pub status_phase: String,
    #[serde(default)]
    pub health: HealthLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub derived_pod_health: Option<DerivedPodHealth>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restarts: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_ratio: Option<(u32, u32)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_usage_m: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_request_m: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_limit_m: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_usage_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_request_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_limit_bytes: Option<u64>,
    /// Dynamic CRD `additionalPrinterColumns` and kind-specific projected columns.
    #[serde(default)]
    pub extra_columns: BTreeMap<String, String>,
    /// Compact projected JSON (`managedFields` and Secret payloads stripped for list views),
    /// reference-counted so clones share the DOM without deep-copying.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary_json: Option<Arc<serde_json::Value>>,
}

/// Connection lifecycle state for a cluster in the catalog / hotbar.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "detail", rename_all = "snake_case")]
pub enum ClusterConnectionState {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    /// Exec credential plugin or OIDC token expired; stops retry storms until user re-authenticates.
    SignInNeeded(String),
    Error(String),
}

/// Catalog entry discovered from kubeconfig files (read-only).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterCatalogEntry {
    pub cluster_id: ClusterId,
    pub context_name: String,
    pub cluster_name: String,
    pub display_name: String,
    pub server_url: String,
    pub kubeconfig_path: String,
    pub default_namespace: Option<String>,
    pub auth_provider: Option<String>,
    pub insecure_skip_tls_verify: bool,
    pub connection_state: ClusterConnectionState,
    pub server_version: Option<String>,
    pub read_only: bool,
    pub is_current_context: bool,
}

/// Summary of the current user's effective RBAC permissions in a cluster/namespace.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RbacEffectiveSummary {
    pub is_cluster_admin: bool,
    pub can_list_namespaces: bool,
    pub can_read_secrets: bool,
    pub can_exec_pods: bool,
    pub can_port_forward: bool,
    pub can_mutate_workloads: bool,
    pub checked_namespace: Option<String>,
    #[serde(default)]
    pub denied_resources: Vec<String>,
}

/// Point-in-time snapshot of a connected cluster's cached resources and metadata.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ClusterSnapshot {
    pub cluster_id: ClusterId,
    pub cluster_name: String,
    pub server_version: Option<String>,
    pub connection_state: ClusterConnectionState,
    pub read_only: bool,
    #[serde(default)]
    pub namespaces: Vec<String>,
    #[serde(default)]
    pub discovered_kinds: Vec<ResourceKindRef>,
    /// Resources keyed by canonical `"group/version/kind"`, wrapped in `Arc` for CoW snapshot reads.
    #[serde(default)]
    pub resources_by_kind: BTreeMap<String, Arc<Vec<ResourceRecord>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_plane: Option<ControlPlaneHealth>,
    pub captured_at_epoch_ms: i64,
}

impl ClusterSnapshot {
    /// Borrows the slice of cached records for a canonical `"group/version/kind"` key.
    #[must_use]
    pub fn kind_records(&self, canonical_key: &str) -> &[ResourceRecord] {
        self.resources_by_kind
            .get(canonical_key)
            .map_or(&[], |v| v.as_slice())
    }

    /// Returns a mutable reference to the records vector for `canonical_key`, cloning on write
    /// only when shared across multiple snapshot handles.
    pub fn kind_records_mut(&mut self, canonical_key: String) -> &mut Vec<ResourceRecord> {
        Arc::make_mut(self.resources_by_kind.entry(canonical_key).or_default())
    }
}

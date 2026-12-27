//! Pure DTOs for unified Kueue (`kueue.x-k8s.io`) & JobSet (`jobset.x-k8s.io`) GPU Queue Micro-View (`P0-5`).

use serde::{Deserialize, Serialize};

use crate::identity::{ClusterId, ObjectKey};
use crate::resource::HealthLevel;

/// Admission lifecycle state of a Kueue `Workload`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KueueWorkloadState {
    #[default]
    Pending,
    QuotaReserved,
    Admitted,
    Evicted,
    Preempted,
    Finished,
    Suspended,
}

/// Resource flavor quota usage row inside a Kueue `ClusterQueue`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KueueResourceQuotaRow {
    pub resource_name: String,
    pub flavor_name: String,
    pub nominal_quota: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub borrowing_limit: Option<String>,
    pub used: String,
    pub utilization_pct: u8,
}

/// Summary row for a cluster-scoped Kueue `ClusterQueue`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KueueClusterQueueRow {
    pub key: ObjectKey,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cohort: Option<String>,
    pub admitted_workloads: u64,
    pub pending_workloads: u64,
    pub reserving_workloads: u64,
    pub active: bool,
    pub health: HealthLevel,
    #[serde(default)]
    pub quotas: Vec<KueueResourceQuotaRow>,
}

/// Summary row for a namespaced Kueue `LocalQueue`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KueueLocalQueueRow {
    pub key: ObjectKey,
    pub name: String,
    pub namespace: String,
    pub cluster_queue: String,
    pub admitted_workloads: u64,
    pub pending_workloads: u64,
    pub health: HealthLevel,
}

/// Summary row for a Kueue `Workload` with deterministic admission explanation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KueueWorkloadRow {
    pub key: ObjectKey,
    pub name: String,
    pub namespace: String,
    pub queue_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_queue: Option<String>,
    pub state: KueueWorkloadState,
    pub priority: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_name: Option<String>,
    pub requested_gpus: u64,
    pub requested_summary: String,
    /// Human-readable deterministic explanation of why this workload is Pending/Evicted/Preempted.
    pub admission_explanation: String,
    pub health: HealthLevel,
}

/// Per-replicated-job rollout status inside a `JobSet`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobSetReplicatedJobSummary {
    pub name: String,
    pub replicas: u32,
    pub ready: u32,
    pub succeeded: u32,
    pub failed: u32,
    pub active: u32,
}

/// Summary row for a `jobset.x-k8s.io` `JobSet`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobSetRow {
    pub key: ObjectKey,
    pub name: String,
    pub namespace: String,
    pub status: String,
    pub suspended: bool,
    pub health: HealthLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kueue_queue_name: Option<String>,
    #[serde(default)]
    pub replicated_jobs: Vec<JobSetReplicatedJobSummary>,
}

/// Unified Kueue + JobSet AI/ML GPU Queue Micro-View report (`P0-5`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KueueDashboardReport {
    pub cluster_id: ClusterId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub kueue_detected: bool,
    pub jobset_detected: bool,
    pub total_admitted_workloads: usize,
    pub total_pending_workloads: usize,
    pub total_evicted_or_preempted: usize,
    pub total_jobsets: usize,
    #[serde(default)]
    pub cluster_queues: Vec<KueueClusterQueueRow>,
    #[serde(default)]
    pub local_queues: Vec<KueueLocalQueueRow>,
    #[serde(default)]
    pub workloads: Vec<KueueWorkloadRow>,
    #[serde(default)]
    pub jobsets: Vec<JobSetRow>,
    pub generated_at_epoch_ms: i64,
}

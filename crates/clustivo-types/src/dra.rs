//! Pure DTOs for the Device Resources (Kubernetes DRA `resource.k8s.io/*` & multi-vendor GPU) dashboard.

use serde::{Deserialize, Serialize};

use crate::identity::{ClusterId, ObjectKey};
use crate::resource::HealthLevel;

/// Aggregated capacity/allocatable/requested count for one extended accelerator resource on a node.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceleratorKindCount {
    pub resource_name: String,
    pub capacity: u64,
    pub allocatable: u64,
    pub requested: u64,
}

/// Unified per-node accelerator & DRA allocation row.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeAcceleratorRow {
    pub node_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_key: Option<ObjectKey>,
    #[serde(default)]
    pub accelerators: Vec<AcceleratorKindCount>,
    #[serde(default)]
    pub dra_slice_count: usize,
    #[serde(default)]
    pub dra_devices_allocated: usize,
    #[serde(default)]
    pub dra_devices_total: usize,
    #[serde(default)]
    pub health: HealthLevel,
}

/// Hardware / driver health reported for a DRA device (`K8s 1.35–1.36 resourceHealth`, `P0-5`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DraDeviceHealth {
    #[default]
    Unknown,
    Healthy,
    Unhealthy,
}

/// Kubernetes DRA Device Taint (`ResourceSlice.spec.devices[*].taints[*]`, `P0-5`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraDeviceTaint {
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    pub effect: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_added: Option<String>,
}

/// Partitionable Device / NVIDIA MIG partition slice derived from `sharedCounters` + `consumesCounters` (`P0-5`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraMigPartitionSummary {
    pub profile: String,
    pub counter_set_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_name: Option<String>,
    pub allocated_count: usize,
    pub total_count: usize,
}

/// Individual device entry published inside a `ResourceSlice` with allocation back-reference.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraDeviceEntry {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allocated_by_claim: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allocated_by_namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allocated_claim_key: Option<ObjectKey>,
    #[serde(default)]
    pub health: DraDeviceHealth,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_message: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub taints: Vec<DraDeviceTaint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mig_profile: Option<String>,
}

/// Summary row for a `resource.k8s.io/*` `ResourceSlice`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraSliceSummary {
    pub key: ObjectKey,
    pub name: String,
    pub driver: String,
    pub pool_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_name: Option<String>,
    #[serde(default)]
    pub all_nodes: bool,
    #[serde(default)]
    pub devices_total: usize,
    #[serde(default)]
    pub devices_allocated: usize,
    #[serde(default)]
    pub devices: Vec<DraDeviceEntry>,
    #[serde(default)]
    pub unhealthy_devices_count: usize,
    #[serde(default)]
    pub tainted_devices_count: usize,
    #[serde(default)]
    pub shared_counter_sets: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mig_partitions: Vec<DraMigPartitionSummary>,
}

/// Lifecycle state for a `ResourceClaim`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DraClaimState {
    #[default]
    Pending,
    Allocated,
    AllocatedInUse,
    Orphaned,
}

/// Consuming workload reference from `ResourceClaim.status.reservedFor[*]`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraClaimConsumer {
    pub resource: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_key: Option<ObjectKey>,
}

/// Summary row for a `resource.k8s.io/*` `ResourceClaim`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraClaimSummary {
    pub key: ObjectKey,
    pub name: String,
    pub namespace: String,
    pub state: DraClaimState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_class: Option<String>,
    #[serde(default)]
    pub device_count: usize,
    #[serde(default)]
    pub consumers: Vec<DraClaimConsumer>,
}

/// Summary row for a `resource.k8s.io/*` `DeviceClass`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraClassSummary {
    pub key: ObjectKey,
    pub name: String,
    #[serde(default)]
    pub drivers: Vec<String>,
    #[serde(default)]
    pub selector_count: usize,
}

/// Summary row for a `resource.k8s.io/*` `ResourceClaimTemplate`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraClaimTemplateSummary {
    pub key: ObjectKey,
    pub name: String,
    pub namespace: String,
    #[serde(default)]
    pub device_classes: Vec<String>,
    #[serde(default)]
    pub request_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allocation_mode: Option<String>,
}

/// Complete report emitted for the `Device Resources` (DRA & Accelerators) dashboard.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceResourcesReport {
    pub cluster_id: ClusterId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dra_api_version: Option<String>,
    #[serde(default)]
    pub total_gpu_allocatable: u64,
    #[serde(default)]
    pub total_gpu_requested: u64,
    #[serde(default)]
    pub total_dra_devices: usize,
    #[serde(default)]
    pub total_dra_allocated: usize,
    #[serde(default)]
    pub pending_claims_count: usize,
    #[serde(default)]
    pub orphaned_claims_count: usize,
    #[serde(default)]
    pub nodes: Vec<NodeAcceleratorRow>,
    #[serde(default)]
    pub claims: Vec<DraClaimSummary>,
    #[serde(default)]
    pub templates: Vec<DraClaimTemplateSummary>,
    #[serde(default)]
    pub classes: Vec<DraClassSummary>,
    #[serde(default)]
    pub slices: Vec<DraSliceSummary>,
    #[serde(default)]
    pub unhealthy_devices_count: usize,
    #[serde(default)]
    pub tainted_devices_count: usize,
    #[serde(default)]
    pub mig_partition_count: usize,
}

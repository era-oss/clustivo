//! Resilient local TCP <-> Kubernetes Pod/Service port-forward DTOs.

use serde::{Deserialize, Serialize};

use crate::identity::ClusterId;

/// Stable identifier for a managed port-forward tunnel.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PortForwardId(pub String);

impl PortForwardId {
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }
}

/// Remote Kubernetes target for a port-forward.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PortForwardTarget {
    Pod { name: String, remote_port: u16 },
    Service { name: String, service_port: u16 },
}

/// Desired specification for starting a port-forward tunnel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortForwardSpec {
    pub id: PortForwardId,
    pub cluster_id: ClusterId,
    pub namespace: String,
    pub target: PortForwardTarget,
    /// Local bind address (e.g. `"127.0.0.1"`).
    pub local_host: String,
    /// Local TCP port (`0` = OS-assigned ephemeral port).
    pub local_port: u16,
    pub friendly_alias: Option<String>,
    pub auto_reconnect: bool,
    /// Explicit opt-in required to bind non-loopback interfaces (e.g. `0.0.0.0`).
    #[serde(default)]
    pub allow_non_loopback: bool,
}

/// Live lifecycle state for a port-forward tunnel.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "detail", rename_all = "snake_case")]
pub enum PortForwardState {
    #[default]
    Starting,
    Active,
    Rebinding(String),
    Stopped,
    Error(String),
}

/// Live status reported by `clustivo-k8s` to the Port-Forward Manager (`:pf`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortForwardStatus {
    pub spec: PortForwardSpec,
    pub bound_local_port: u16,
    pub resolved_pod_name: Option<String>,
    pub state: PortForwardState,
    pub active_connections: u32,
    pub bytes_in: u64,
    pub bytes_out: u64,
    #[serde(default)]
    pub total_connections: u64,
    #[serde(default)]
    pub failed_dials: u64,
    #[serde(default)]
    pub tx_bytes_per_sec: u64,
    #[serde(default)]
    pub rx_bytes_per_sec: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub started_at_epoch_ms: i64,
}

//! Layer 1 Kubernetes API engine (`kube`, aggregated discovery, reflectors, logs/exec/port-forward,
//! RBAC SSAR/SSRR, control-plane probing, metrics/Prometheus proxy, and `fakekube` test server).
//!
//! Track A fills in the full implementations behind these crate-boundary types.

use clustivo_types::{
    AppError, ClusterCatalogEntry, ClusterId, ControlPlaneHealth, MetricsSeries, ObjectKey,
    PortForwardId, PortForwardSpec, PortForwardStatus, RbacEffectiveSummary, ResourceKindRef,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Read-only kubeconfig file catalog and watcher.
#[derive(Debug, Default)]
pub struct KubeconfigCatalog;

impl KubeconfigCatalog {
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    pub fn load_entries(&self) -> Result<Vec<ClusterCatalogEntry>, AppError> {
        Ok(Vec::new())
    }
}

/// Concurrent multi-cluster connection pool.
#[derive(Debug, Default)]
pub struct ClusterPool;

impl ClusterPool {
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    pub async fn connect(&self, cluster_id: &ClusterId) -> Result<(), AppError> {
        Err(AppError::unsupported(format!(
            "ClusterPool::connect({cluster_id}) pending Track A implementation"
        )))
    }

    pub async fn disconnect(&self, _cluster_id: &ClusterId) -> Result<(), AppError> {
        Ok(())
    }

    pub async fn probe_control_plane(
        &self,
        cluster_id: &ClusterId,
    ) -> Result<ControlPlaneHealth, AppError> {
        Err(AppError::unsupported(format!(
            "ClusterPool::probe_control_plane({cluster_id}) pending Track A implementation"
        )))
    }

    pub async fn evaluate_rbac(
        &self,
        cluster_id: &ClusterId,
        _namespace: Option<&str>,
    ) -> Result<RbacEffectiveSummary, AppError> {
        Err(AppError::unsupported(format!(
            "ClusterPool::evaluate_rbac({cluster_id}) pending Track A implementation"
        )))
    }

    pub async fn fetch_resource_yaml(
        &self,
        key: &ObjectKey,
        _strip_managed_fields: bool,
    ) -> Result<(String, serde_json::Value), AppError> {
        Err(AppError::unsupported(format!(
            "ClusterPool::fetch_resource_yaml({}) pending Track A implementation",
            key.display_qualified()
        )))
    }

    pub async fn poll_metrics(
        &self,
        cluster_id: &ClusterId,
        _namespace: Option<&str>,
    ) -> Result<Vec<MetricsSeries>, AppError> {
        Err(AppError::unsupported(format!(
            "ClusterPool::poll_metrics({cluster_id}) pending Track A implementation"
        )))
    }

    pub async fn start_port_forward(
        &self,
        spec: PortForwardSpec,
        _updates: mpsc::Sender<PortForwardStatus>,
        _cancel: CancellationToken,
    ) -> Result<(), AppError> {
        Err(AppError::unsupported(format!(
            "ClusterPool::start_port_forward({}) pending Track A implementation",
            spec.id.0
        )))
    }

    pub async fn stop_port_forward(&self, _id: &PortForwardId) -> Result<(), AppError> {
        Ok(())
    }

    pub async fn list_discovered_kinds(
        &self,
        cluster_id: &ClusterId,
    ) -> Result<Vec<ResourceKindRef>, AppError> {
        Err(AppError::unsupported(format!(
            "ClusterPool::list_discovered_kinds({cluster_id}) pending Track A implementation"
        )))
    }
}

/// Pure-Rust in-process mock Kubernetes API server (`fakekube`) implemented by Track A.
#[cfg(any(test, feature = "test-support"))]
pub mod fakekube {
    /// Placeholder handle for the Track A `fakekube` loopback HTTP/WS server.
    #[derive(Debug, Default)]
    pub struct FakeKubeServer;
}

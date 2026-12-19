//! Layer 1 pure-Rust Helm v3 release decoder, revision diffing, Helm CLI orchestrator,
//! and Argo CD / Flux GitOps adapters.
//!
//! Track C fills in the full implementations behind these public API boundaries.

use clustivo_types::{AppError, ClusterId, HelmReleaseDetail, HelmRevisionDiff, HelmStorageDriver};

/// Maximum decompressed Helm v3 release payload size (`64 MiB`) guarding against zip bombs.
pub const MAX_HELM_RELEASE_BYTES: u64 = 64 * 1024 * 1024;

/// Decodes a Helm v3 release stored in a Kubernetes Secret (`double-base64 + gzip + JSON`).
pub fn decode_helm_secret_data(
    _cluster_id: &ClusterId,
    _b64_bytes: &[u8],
) -> Result<HelmReleaseDetail, AppError> {
    Err(AppError::unsupported(
        "decode_helm_secret_data pending Track C implementation",
    ))
}

/// Decodes a Helm v3 release stored in a Kubernetes ConfigMap (`single-base64 + gzip + JSON`).
pub fn decode_helm_configmap_data(
    _cluster_id: &ClusterId,
    _b64_bytes: &[u8],
    _driver: HelmStorageDriver,
) -> Result<HelmReleaseDetail, AppError> {
    Err(AppError::unsupported(
        "decode_helm_configmap_data pending Track C implementation",
    ))
}

/// Computes a structured values + manifest line diff between two decoded Helm v3 revisions.
#[must_use]
pub fn diff_helm_revisions(from: &HelmReleaseDetail, to: &HelmReleaseDetail) -> HelmRevisionDiff {
    HelmRevisionDiff {
        cluster_id: to.summary.cluster_id.clone(),
        namespace: to.summary.namespace.clone(),
        release_name: to.summary.name.clone(),
        from_revision: from.summary.revision,
        to_revision: to.summary.revision,
        ..HelmRevisionDiff::default()
    }
}

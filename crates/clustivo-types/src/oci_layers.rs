//! Pure DTOs for Dive-style OCI image layer & bloat inspection (`P0-2`, zero `pods/exec`).

use serde::{Deserialize, Serialize};

use crate::identity::ClusterId;

/// Source for Dive-style OCI image layer inspection (`P0-2`, zero `pods/exec`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ImageInspectSource {
    /// Pull manifest + layer blobs read-only from OCI Registry v2 (BLOCKED when `air_gapped == true`).
    Registry {
        image_ref: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cluster_id: Option<ClusterId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        preferred_arch: Option<String>,
    },
    /// Inspect an already-local OCI layout or `docker save` `.tar` archive (ALLOWED in Air-Gapped mode).
    LocalArchive { path: String },
}

impl ImageInspectSource {
    /// Returns the associated [`ClusterId`] when inspecting from a registry in cluster context.
    #[must_use]
    pub fn cluster_id(&self) -> Option<&ClusterId> {
        match self {
            Self::Registry { cluster_id, .. } => cluster_id.as_ref(),
            Self::LocalArchive { .. } => None,
        }
    }
}

/// Single tar entry extracted by `clustivo-platform::oci_archive` and fed into pure `clustivo-analysis`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciLayerTarEntry {
    pub path: String,
    pub size_bytes: u64,
    pub is_dir: bool,
    pub is_symlink: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_target: Option<String>,
    pub mode: u32,
    /// SHA-256 hex of regular file contents (empty for dirs/symlinks/whiteouts) for duplicate detection.
    #[serde(default)]
    pub content_sha256: String,
}

/// Raw unpacked single layer passed from `clustivo-platform` into `clustivo-analysis::oci_layers`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciLayerRaw {
    pub index: usize,
    pub digest: String,
    pub media_type: String,
    pub created_by: String,
    pub compressed_bytes: u64,
    pub empty_layer: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decompression_skipped_reason: Option<String>,
    #[serde(default)]
    pub entries: Vec<OciLayerTarEntry>,
}

/// Raw parsed OCI image config + unpacked layers passed into `clustivo-analysis::oci_layers`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciImageParsedData {
    pub image_ref: String,
    pub manifest_digest: String,
    pub os: String,
    pub architecture: String,
    pub default_user: String,
    #[serde(default)]
    pub env_vars_redacted: Vec<String>,
    #[serde(default)]
    pub exposed_ports: Vec<String>,
    #[serde(default)]
    pub entrypoint: Vec<String>,
    #[serde(default)]
    pub cmd: Vec<String>,
    #[serde(default)]
    pub source_label: String,
    #[serde(default)]
    pub layers: Vec<OciLayerRaw>,
    #[serde(default)]
    pub notices: Vec<String>,
}

/// Per-layer filesystem change classification for the Dive-style tree view.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageFsChangeKind {
    #[default]
    Unchanged,
    Added,
    Modified,
    Removed,
}

/// Summary metrics for one OCI layer.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciLayerSummary {
    pub index: usize,
    pub digest: String,
    pub media_type: String,
    pub created_by: String,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
    pub added_bytes: u64,
    pub overwritten_bytes: u64,
    pub whiteout_bytes: u64,
    pub files_added: usize,
    pub files_modified: usize,
    pub files_removed: usize,
    pub empty_layer: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decompression_skipped_reason: Option<String>,
}

/// Read-only virtual filesystem node inside an inspected OCI image (zero `pods/exec`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageFsNode {
    pub path: String,
    pub name: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub mode: u32,
    pub change_in_layer: ImageFsChangeKind,
    pub introduced_layer_idx: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_target: Option<String>,
    #[serde(default)]
    pub children: Vec<ImageFsNode>,
}

/// Group of identical regular files duplicated across paths or layers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateFileGroup {
    pub content_sha256: String,
    pub file_size_bytes: u64,
    pub wasted_bytes: u64,
    pub paths: Vec<String>,
}

/// Complete Dive-style OCI image layer & bloat inspection report (`P0-2`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ImageLayerInspectionReport {
    pub image_ref: String,
    pub manifest_digest: String,
    pub source_label: String,
    pub os: String,
    pub architecture: String,
    pub default_user: String,
    pub is_running_as_root: bool,
    #[serde(default)]
    pub env_vars_redacted: Vec<String>,
    #[serde(default)]
    pub exposed_ports: Vec<String>,
    #[serde(default)]
    pub entrypoint: Vec<String>,
    #[serde(default)]
    pub cmd: Vec<String>,
    pub total_compressed_bytes: u64,
    pub total_uncompressed_bytes: u64,
    pub final_fs_bytes: u64,
    pub wasted_bytes: u64,
    pub overwritten_bytes: u64,
    pub whiteout_bytes: u64,
    pub duplicate_wasted_bytes: u64,
    /// `0.0..=100.0` Dive-style image efficiency score.
    pub efficiency_score_pct: f64,
    #[serde(default)]
    pub layers: Vec<OciLayerSummary>,
    /// Merged final filesystem tree (bounded to top 2,000 nodes by path/size for 60 fps UI).
    #[serde(default)]
    pub root_tree: Vec<ImageFsNode>,
    /// Per-layer flat changed paths (capped at 250 per layer) so clicking layer `#i` highlights diffs immediately.
    #[serde(default)]
    pub layer_diff_entries: Vec<Vec<ImageFsNode>>,
    #[serde(default)]
    pub duplicate_files: Vec<DuplicateFileGroup>,
    #[serde(default)]
    pub notices: Vec<String>,
    pub inspected_at_epoch_ms: i64,
}

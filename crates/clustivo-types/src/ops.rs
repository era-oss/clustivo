//! Operational DTOs for node/workload/storage/secret mutations, `:all` resource sweeps,
//! RFC 9535 JSONPath queries, container file browsing, SQLite audit history,
//! config snapshot time-machine diffs, Application Projects, local dev clusters, and HTTP benchmarks.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::identity::{ClusterId, ObjectKey};
use crate::portforward::PortForwardId;
use crate::resource::{HealthLevel, ResourceRecord};

/// Options controlling safe PDB-aware Node draining (`F-04.6`, `F-14.3`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrainOptions {
    pub grace_period_seconds: Option<i64>,
    pub ignore_daemonsets: bool,
    pub delete_emptydir_data: bool,
    pub cordon_first: bool,
    /// When `true`, computes PDB/single-replica drain preview without evicting any pods.
    #[serde(default)]
    pub dry_run: bool,
}

impl Default for DrainOptions {
    fn default() -> Self {
        Self {
            grace_period_seconds: None,
            ignore_daemonsets: true,
            delete_emptydir_data: false,
            cordon_first: true,
            dry_run: false,
        }
    }
}

/// Reliability guardrail warning surfaced during Node Drain previews (`F-14.3`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrainPdbRisk {
    pub pod_name: String,
    pub namespace: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pdb_name: Option<String>,
    pub is_single_replica: bool,
    pub reason: String,
}

/// Summary report returned after previewing or executing a Node drain.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrainReport {
    pub node_name: String,
    pub cordoned: bool,
    #[serde(default)]
    pub evicted_pods: Vec<String>,
    #[serde(default)]
    pub skipped_pods: Vec<String>,
    #[serde(default)]
    pub pdb_blocked_pods: Vec<String>,
    #[serde(default)]
    pub risks: Vec<DrainPdbRisk>,
    #[serde(default)]
    pub dry_run: bool,
}

/// Kubernetes Node taint specification for inline taint management (`F-04.6`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeTaintSpec {
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Typically `"NoSchedule"`, `"PreferNoSchedule"`, or `"NoExecute"`.
    pub effect: String,
}

/// Batch patch updating labels and/or taints on a Kubernetes Node (`F-04.6`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeTaintLabelPatch {
    #[serde(default)]
    pub add_labels: BTreeMap<String, String>,
    #[serde(default)]
    pub remove_labels: Vec<String>,
    #[serde(default)]
    pub add_taints: Vec<NodeTaintSpec>,
    #[serde(default)]
    pub remove_taint_keys: Vec<String>,
}

/// Single key mutation inside an in-place Secret editor (`F-05.3`).
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretPatchEntry {
    pub key: String,
    /// Raw UTF-8 value (encoded to Base64 by backend). Mutually exclusive with `value_base64`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_utf8: Option<String>,
    /// Explicit Base64 payload for binary-safe editing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_base64: Option<String>,
    /// When `true`, removes `key` from `Secret.data`.
    #[serde(default)]
    pub delete: bool,
}

impl std::fmt::Debug for SecretPatchEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretPatchEntry")
            .field("key", &self.key)
            .field(
                "value_utf8",
                &self.value_utf8.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "value_base64",
                &self.value_base64.as_ref().map(|_| "[REDACTED]"),
            )
            .field("delete", &self.delete)
            .finish()
    }
}

/// Specification for attaching an ephemeral debug container to a running Pod (`F-08.4`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralContainerSpec {
    pub name: String,
    pub image: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_container: Option<String>,
    #[serde(default)]
    pub command: Vec<String>,
}

/// Query parameters for an exhaustive `:all` (`ketall`) cross-kind resource sweep (`F-03.6`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SweepAllFilter {
    #[serde(default)]
    pub cluster_ids: Vec<ClusterId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default)]
    pub exclude_kinds: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label_selector: Option<String>,
    /// Optional recency filter (e.g. `900` for last 15m, `3600` for 1h, `86400` for 24h).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_seconds: Option<i64>,
}

/// Result returned by an exhaustive `:all` resource sweep (`F-03.6`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SweepAllResult {
    #[serde(default)]
    pub records: Vec<ResourceRecord>,
    pub scanned_kinds: usize,
    pub truncated: bool,
}

/// Single object evaluation result for an ad-hoc RFC 9535 JSONPath query (`F-03.7`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonPathQueryRow {
    pub key: ObjectKey,
    #[serde(default)]
    pub values: Vec<String>,
}

/// Aggregated output for an ad-hoc RFC 9535 JSONPath query (`F-03.7`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonPathQueryResult {
    pub expression: String,
    #[serde(default)]
    pub rows: Vec<JsonPathQueryRow>,
    pub matched_count: usize,
}

/// Directory listing entry inside a running container or mounted PVC (`F-05.7`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerFileEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_hint: Option<String>,
}

/// File payload fetched via opt-in container `exec` (`F-05.7`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerFileContent {
    pub path: String,
    pub bytes_base64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub utf8_preview: Option<String>,
    pub truncated: bool,
    pub total_bytes: u64,
}

/// Persisted SQLite write-audit record surfaced in the Bottom Dock Audit tab (`F-06.6`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditHistoryItem {
    pub id: i64,
    pub cluster_id: ClusterId,
    pub action: String,
    pub object_ref: String,
    pub diff_summary: String,
    pub created_at_epoch_ms: i64,
}

/// Metadata header for a locally persisted SQLite cluster config snapshot (`F-11.9`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigSnapshotMeta {
    pub id: String,
    pub cluster_id: ClusterId,
    pub label: String,
    pub resource_count: usize,
    pub created_at_epoch_ms: i64,
}

/// Diff classification for a single resource between two config snapshots (`F-11.9`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotChangeKind {
    Added,
    Removed,
    #[default]
    Modified,
}

/// Per-resource drift item comparing two point-in-time config snapshots (`F-11.9`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigSnapshotDiffEntry {
    pub object_ref: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub change: SnapshotChangeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left_yaml: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right_yaml: Option<String>,
}

/// Complete point-in-time comparison between two local SQLite snapshots (`F-11.9`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigSnapshotDiff {
    pub left: ConfigSnapshotMeta,
    pub right: ConfigSnapshotMeta,
    #[serde(default)]
    pub entries: Vec<ConfigSnapshotDiffEntry>,
}

/// Cluster + namespace + label selector slice belonging to an [`AppProject`] (`F-01.13`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppProjectSelector {
    pub cluster_id: ClusterId,
    #[serde(default)]
    pub namespaces: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label_selector: Option<String>,
}

/// Logical application grouping spanning namespaces and/or clusters without custom CRDs (`F-01.13`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppProject {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color_hex: Option<String>,
    #[serde(default)]
    pub selectors: Vec<AppProjectSelector>,
    #[serde(default)]
    pub created_at_epoch_ms: i64,
    #[serde(default)]
    pub updated_at_epoch_ms: i64,
}

/// Detected local development Kubernetes distribution (`F-01.14`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalDevClusterKind {
    K3d,
    Kind,
    Minikube,
    OrbStack,
    Colima,
    DockerDesktop,
    VCluster,
    #[default]
    Other,
}

/// Local development cluster badge metadata (`F-01.14`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalDevClusterInfo {
    pub cluster_id: ClusterId,
    pub context_name: String,
    pub kind: LocalDevClusterKind,
    pub badge_label: String,
}

/// Specification for a built-in `hey`-style HTTP burst benchmark over a port-forward (`F-09.3`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpBenchmarkSpec {
    pub port_forward_id: PortForwardId,
    pub path: String,
    pub method: String,
    pub total_requests: u32,
    pub concurrency: u32,
    pub timeout_ms: u64,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Enable TLS handshake & certificate inspection on the loopback target (`P1-3`).
    #[serde(default)]
    pub use_tls: bool,
    /// Optional SNI server name override for loopback port-forward TLS testing (`P1-3`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_server_name: Option<String>,
    /// Explicit opt-in for self-signed loopback development certificates only (`P1-3`).
    #[serde(default)]
    pub insecure_skip_tls_verify: bool,
}

/// Negotiated TLS parameters and leaf certificate metadata from a diagnostic bench (`P1-3`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsDiagnosticSummary {
    pub protocol_version: String,
    pub cipher_suite: String,
    #[serde(default)]
    pub cert_subject: String,
    #[serde(default)]
    pub cert_issuer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_not_after: Option<String>,
    #[serde(default)]
    pub san_dns_names: Vec<String>,
    #[serde(default)]
    pub chain_length: usize,
    #[serde(default)]
    pub verified: bool,
}

/// Extended phase timings, TLS summary, and redacted header preview for loopback bench (`P1-3`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct HttpDiagnosticBenchResult {
    pub base: HttpBenchmarkResult,
    #[serde(default)]
    pub dns_ms: f64,
    #[serde(default)]
    pub tcp_connect_ms: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_handshake_ms: Option<f64>,
    #[serde(default)]
    pub ttfb_p50_ms: f64,
    #[serde(default)]
    pub ttfb_p95_ms: f64,
    #[serde(default)]
    pub ttfb_p99_ms: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsDiagnosticSummary>,
    /// Redacted response header preview (sensitive headers masked to `[REDACTED]`).
    #[serde(default)]
    pub response_headers_preview: Vec<(String, String)>,
}

/// Latency, RPS, and status-code distribution returned by an HTTP burst benchmark (`F-09.3`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct HttpBenchmarkResult {
    pub port_forward_id: PortForwardId,
    pub url: String,
    pub total_requests: u32,
    pub succeeded: u32,
    pub failed: u32,
    pub duration_ms: u64,
    pub requests_per_sec: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    #[serde(default)]
    pub status_counts: BTreeMap<u16, u32>,
    #[serde(default)]
    pub histogram_buckets: Vec<(String, u32)>,
}

/// Output format for manifest export including Clean GitOps-Ready `Neat` YAML (`F-06.10`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    /// Unmodified Kubernetes object YAML including `managedFields` and `status`.
    RawYaml,
    /// YAML with `metadata.managedFields` stripped for day-to-day reading.
    #[default]
    CleanYaml,
    /// Clean GitOps-ready `Neat` YAML stripping `status`, `uid`, `resourceVersion`, `generation`,
    /// `creationTimestamp`, `managedFields`, and ephemeral `clusterIP` (`F-06.10`).
    NeatYaml,
    /// Pretty-printed JSON representation.
    Json,
}

impl ExportFormat {
    /// Returns `true` when `metadata.managedFields` should be omitted.
    #[must_use]
    pub const fn strips_managed_fields(self) -> bool {
        matches!(self, Self::CleanYaml | Self::NeatYaml)
    }

    /// Returns `true` when ephemeral cluster-managed GitOps noise fields should be stripped.
    #[must_use]
    pub const fn strips_neat_fields(self) -> bool {
        matches!(self, Self::NeatYaml)
    }

    /// Recommended file extension for save dialogs.
    #[must_use]
    pub const fn file_extension(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::RawYaml | Self::CleanYaml | Self::NeatYaml => "yaml",
        }
    }
}

/// Kind of local manifest source rendered for live cluster drift diffing (`F-06.9`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalManifestSourceKind {
    #[default]
    RawYaml,
    Kustomize,
    HelmChart,
}

/// Drift classification comparing a rendered local manifest against live cluster state (`F-06.9`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalDriftStatus {
    #[default]
    InSync,
    Drifted,
    LocalOnly,
    ClusterOnly,
    ParseError,
}

/// Per-object drift comparison between a local YAML/Kustomize/Helm directory and live cluster (`F-06.9`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalDriftEntry {
    pub api_version: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub name: String,
    pub status: LocalDriftStatus,
    #[serde(default)]
    pub source_kind: LocalManifestSourceKind,
    #[serde(default)]
    pub source_file: String,
    #[serde(default)]
    pub local_yaml: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_yaml: Option<String>,
    #[serde(default)]
    pub summary: String,
}

/// Single line of canonical YAML annotated with Server-Side Apply `managedFields` ownership (`F-20.1`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct YamlBlameLine {
    pub line_no: u32,
    pub manager: String,
    pub operation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subresource: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_epoch_ms: Option<i64>,
    pub field_path: String,
    #[serde(default)]
    pub conflict: bool,
}

/// Aggregated ownership summary per Server-Side Apply field manager (`F-20.1`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldManagerSummary {
    pub manager: String,
    pub operation: String,
    pub line_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_updated_epoch_ms: Option<i64>,
}

/// Complete `managedFields` YAML blame report for a Kubernetes object (`F-20.1`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct YamlBlameReport {
    pub key: ObjectKey,
    pub canonical_yaml: String,
    #[serde(default)]
    pub lines: Vec<YamlBlameLine>,
    #[serde(default)]
    pub managers: Vec<FieldManagerSummary>,
    #[serde(default)]
    pub conflict_paths: Vec<String>,
}

/// Classification of a container's lifecycle role within a Pod (`F-20.5`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerRoleKind {
    #[default]
    Main,
    Init,
    /// Kubernetes 1.33 GA native sidecar (`initContainers` with `restartPolicy: Always`).
    Sidecar,
    Ephemeral,
}

/// Container restart behavior declared in `spec.containers[*].resizePolicy` (`F-20.5`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerResizePolicy {
    #[default]
    NotRequired,
    RestartContainer,
}

/// Desired in-place CPU/memory resize payload for a single Pod container (`F-20.5`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PodContainerResizeSpec {
    pub container_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_request: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_limit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_request: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_limit: Option<String>,
    #[serde(default)]
    pub cpu_restart_policy: ContainerResizePolicy,
    #[serde(default)]
    pub memory_restart_policy: ContainerResizePolicy,
}

/// Server-side dry-run preview and restart impact for in-place Pod vertical resize (`F-20.5`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PodResizePreview {
    pub key: ObjectKey,
    pub supported: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsupported_reason: Option<String>,
    pub before_yaml: String,
    pub after_yaml: String,
    #[serde(default)]
    pub will_restart_containers: Vec<String>,
    #[serde(default)]
    pub no_restart_containers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_status_resize: Option<String>,
}

/// Observed status after applying an in-place Pod vertical resize (`F-20.5`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PodResizeStatus {
    pub key: ObjectKey,
    /// e.g. `Proposed`, `InProgress`, `Deferred`, or `Infeasible`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_resize: Option<String>,
    #[serde(default)]
    pub allocated_resources: BTreeMap<String, BTreeMap<String, String>>,
    #[serde(default)]
    pub conditions: Vec<String>,
}

/// Cross-cluster global search query (`F-20.8`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalSearchQuery {
    pub expr: String,
    #[serde(default)]
    pub cluster_ids: Vec<ClusterId>,
    #[serde(default)]
    pub limit: usize,
}

/// Single resource hit returned by a cross-cluster global search (`F-20.8`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalSearchHit {
    pub cluster_id: ClusterId,
    pub key: ObjectKey,
    pub status: String,
    pub health: HealthLevel,
    #[serde(default)]
    pub matched_fields: Vec<String>,
}

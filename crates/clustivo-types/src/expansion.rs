//! Pillar 3.21 (`F-23.1`–`F-23.10`) opt-in expansion DTO contracts.
//!
//! Pure Layer 0 data types with zero async runtime, zero I/O, and zero UI dependencies.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::command::RedactedSecret;
use crate::config::ClusterWorkspaceDef;
use crate::ecosystem::WorkspacePresetBundle;
use crate::identity::{ClusterId, ObjectKey};
use crate::intelligence::SecuritySeverity;
use crate::ops::{LocalDriftEntry, LocalManifestSourceKind};
use crate::resource::HealthLevel;
use crate::sanitizer::SanitizerSeverity;
use crate::topology::TrafficEdgeMetric;

fn default_git_remote() -> String {
    "origin".to_owned()
}

fn default_git_branch() -> String {
    "main".to_owned()
}

fn default_web_bind_address() -> String {
    "127.0.0.1:8787".to_owned()
}

fn default_trusted_proxy_cidrs() -> Vec<String> {
    vec!["127.0.0.1/32".to_owned(), "::1/128".to_owned()]
}

const fn default_true() -> bool {
    true
}

// ============================================================================
// F-23.1 — Encrypted Team/Org Sync & Shared Spaces
// ============================================================================

/// Storage backend kind for opt-in encrypted team/org workspace sync (`F-23.1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TeamSyncBackendKind {
    LocalDirectory {
        path: String,
    },
    GitRepo {
        repo_path: String,
        #[serde(default = "default_git_remote")]
        remote_name: String,
        #[serde(default = "default_git_branch")]
        branch: String,
        #[serde(default)]
        subdir: String,
    },
    WebDav {
        endpoint_url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        keychain_secret_ref: Option<String>,
        #[serde(default)]
        allow_insecure_http: bool,
    },
    S3Compatible {
        endpoint_url: String,
        bucket: String,
        region: String,
        #[serde(default)]
        object_prefix: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        keychain_access_key_ref: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        keychain_secret_key_ref: Option<String>,
        #[serde(default)]
        allow_insecure_http: bool,
    },
}

impl Default for TeamSyncBackendKind {
    fn default() -> Self {
        Self::LocalDirectory {
            path: String::new(),
        }
    }
}

/// User configuration for opt-in encrypted team/org sync (`F-23.1`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamSyncConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub space_id: String,
    #[serde(default)]
    pub space_name: String,
    #[serde(default)]
    pub backend: TeamSyncBackendKind,
    /// Keychain account key holding the team encryption passphrase (never plaintext in TOML).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keychain_passphrase_ref: Option<String>,
    /// Explicit opt-in required before synced `plugins.toml` entries are imported (`SEC-06`).
    #[serde(default)]
    pub allow_import_plugins: bool,
    #[serde(default)]
    pub last_synced_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synced_sha256: Option<String>,
}

/// Sanitized plaintext payload sealed inside an [`EncryptedSyncEnvelope`] (`F-23.1`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TeamSpacePayload {
    pub schema_version: u32,
    pub space_id: String,
    pub space_name: String,
    pub revision: u64,
    pub updated_by_label: String,
    pub updated_at_epoch_ms: i64,
    pub preset_bundle: WorkspacePresetBundle,
    #[serde(default)]
    pub cluster_workspaces: Vec<ClusterWorkspaceDef>,
}

/// Authenticated encrypted envelope persisted on Git / S3 / WebDAV / local shared directories (`F-23.1`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedSyncEnvelope {
    /// Always `"CLVSYNC1"`.
    pub magic: String,
    /// Always `"pbkdf2-hmac-sha256"`.
    pub kdf: String,
    pub kdf_iterations: u32,
    /// Always `"chacha20-hmac-sha256-etm"`.
    pub cipher: String,
    pub space_id: String,
    pub revision: u64,
    pub updated_at_epoch_ms: i64,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub aad: String,
    pub ciphertext_b64: String,
    pub mac_b64: String,
}

/// Conflict resolution strategy for concurrent team space updates (`F-23.1`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncConflictResolution {
    #[default]
    AcceptRemote,
    KeepLocalForcePush,
    MergeNonConflicting,
}

/// Summary row for a discovered encrypted team sync space (`F-23.1`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamSyncSpaceSummary {
    pub space_id: String,
    pub space_name: String,
    pub local_revision: u64,
    pub remote_revision: u64,
    pub remote_sha256: String,
    pub updated_at_epoch_ms: i64,
    pub has_conflict: bool,
    #[serde(default)]
    pub diff_summary: Vec<String>,
}

/// Result status emitted after team sync configure/preview/pull/push/resolve actions (`F-23.1`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamSyncStatusReport {
    pub space_id: String,
    pub revision: u64,
    pub bundle_sha256: String,
    /// `"pulled"` | `"pushed"` | `"conflict"` | `"preview"`.
    pub action: String,
    pub conflict_detected: bool,
    #[serde(default)]
    pub changed_sections: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

// ============================================================================
// F-23.2 — Self-Hosted Multi-Tenant Web Mode (`clustivo --web-server`)
// ============================================================================

/// Authentication mode for the self-hosted web console server (`F-23.2`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebAuthMode {
    #[default]
    BearerToken,
    OidcProxyHeader,
    BearerOrOidcProxy,
}

/// Configuration for the opt-in self-hosted multi-tenant web server (`F-23.2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebServerConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_web_bind_address")]
    pub bind_address: String,
    #[serde(default)]
    pub allow_remote: bool,
    #[serde(default = "default_true")]
    pub read_only: bool,
    #[serde(default)]
    pub auth_mode: WebAuthMode,
    /// Optional explicit bearer secret (keychain/env-sourced, redacted in `Debug`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_token: Option<RedactedSecret>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc_user_header: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc_groups_header: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc_token_header: Option<String>,
    /// Peer CIDRs allowed to assert OIDC proxy headers (default: loopback only).
    #[serde(default = "default_trusted_proxy_cidrs")]
    pub trusted_proxy_cidrs: Vec<String>,
    /// Allowed `Host` header values when behind reverse proxy / remote bind.
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_key_path: Option<String>,
    #[serde(default)]
    pub allowed_clusters: Vec<ClusterId>,
    #[serde(default)]
    pub allowed_namespaces: Vec<String>,
}

impl Default for WebServerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind_address: default_web_bind_address(),
            allow_remote: false,
            read_only: true,
            auth_mode: WebAuthMode::BearerToken,
            auth_token: None,
            oidc_user_header: None,
            oidc_groups_header: None,
            oidc_token_header: None,
            trusted_proxy_cidrs: default_trusted_proxy_cidrs(),
            allowed_hosts: Vec::new(),
            tls_cert_path: None,
            tls_key_path: None,
            allowed_clusters: Vec::new(),
            allowed_namespaces: Vec::new(),
        }
    }
}

/// Live runtime state of the self-hosted web console server (`F-23.2`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebServerState {
    pub running: bool,
    pub bind_address: String,
    pub tls_enabled: bool,
    pub allow_remote: bool,
    pub read_only: bool,
    pub auth_mode: WebAuthMode,
    pub active_connections: u32,
    pub request_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

// ============================================================================
// F-23.3 — eBPF / Cilium Hubble Relay & L7 Flow Inspector
// ============================================================================

/// Cilium Hubble flow verdict classification (`F-23.3`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HubbleVerdict {
    #[default]
    Forwarded,
    Dropped,
    Audit,
    Error,
    Unknown,
}

/// Observed L4/L7 protocol on a Hubble flow record (`F-23.3`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HubbleL7Protocol {
    #[default]
    Unknown,
    Http,
    Dns,
    Grpc,
    Tcp,
    Udp,
}

/// Single parsed Hubble Relay L4/L7 network flow observation (`F-23.3`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct HubbleFlowRecord {
    pub timestamp_epoch_ms: i64,
    pub verdict: HubbleVerdict,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drop_reason: Option<String>,
    pub source_namespace: String,
    pub source_pod: String,
    pub source_workload: String,
    pub dest_namespace: String,
    pub dest_pod: String,
    pub dest_workload: String,
    pub dest_port: u16,
    pub protocol: HubbleL7Protocol,
    /// Compact human summary (e.g. `"GET /api/v1/orders -> 200"`, `"A api.internal -> NOERROR"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub l7_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<f64>,
    pub is_error: bool,
}

/// Aggregated per-edge service latency and verdict summary from Hubble flows (`F-23.3`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct HubbleServiceLatencySummary {
    pub source_namespace: String,
    pub source_workload: String,
    pub dest_namespace: String,
    pub dest_workload: String,
    pub protocol: HubbleL7Protocol,
    pub total_flows: u64,
    pub forwarded_flows: u64,
    pub dropped_flows: u64,
    pub audit_flows: u64,
    pub error_rate_percent: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p50_latency_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p95_latency_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p99_latency_ms: Option<f64>,
}

/// Filter parameters for Hubble L7 flow queries and live streaming (`F-23.3`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubbleStreamFilter {
    pub cluster_id: ClusterId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<HubbleVerdict>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<HubbleL7Protocol>,
    /// Optional explicit Hubble Relay address (e.g. `"127.0.0.1:4245"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_server: Option<String>,
}

/// Batched Hubble flow records, aggregated L7 summaries, and topology edges (`F-23.3`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct HubbleFlowBatch {
    pub cluster_id: ClusterId,
    #[serde(default)]
    pub flows: Vec<HubbleFlowRecord>,
    #[serde(default)]
    pub service_summaries: Vec<HubbleServiceLatencySummary>,
    #[serde(default)]
    pub topology_edges: Vec<TrafficEdgeMetric>,
}

// ============================================================================
// F-23.4 — Autonomous Optimization & Diff-Gated GitOps PR Generator
// ============================================================================

/// Category of an autonomous GitOps optimization proposal (`F-23.4`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OptimizationCategory {
    #[default]
    Rightsizing,
    ReliabilityPdb,
    OrphanCleanup,
    SecurityHardening,
}

/// Single diff-gated manifest optimization proposal targeting a GitOps repository (`F-23.4`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct OptimizationProposal {
    pub id: String,
    pub category: OptimizationCategory,
    pub target: ObjectKey,
    pub title: String,
    pub rationale: String,
    /// `"low"` | `"medium"` | `"review_required"`.
    pub risk_level: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_monthly_savings_usd: Option<f64>,
    pub suggested_file_path: String,
    pub before_yaml: String,
    pub after_yaml: String,
    pub unified_diff: String,
}

/// Unified optimization plan ready for human review and draft GitOps PR generation (`F-23.4`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct OptimizationPlan {
    pub cluster_id: ClusterId,
    #[serde(default)]
    pub proposals: Vec<OptimizationProposal>,
    pub total_estimated_monthly_savings_usd: f64,
    pub pr_title: String,
    pub pr_body_markdown: String,
    pub generated_at_epoch_ms: i64,
}

/// Optional Git forge CLI used to open a draft Pull/Merge Request (`F-23.4`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitForgeCliKind {
    #[default]
    GitLocalOnly,
    GitHubGh,
    GitLabGlab,
}

/// Request payload for writing optimization patches and optionally creating a draft GitOps PR (`F-23.4`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitOpsPrRequest {
    pub cluster_id: ClusterId,
    pub repo_path: String,
    pub branch_name: String,
    pub base_branch: String,
    pub commit_message: String,
    pub pr_title: String,
    pub pr_body_markdown: String,
    #[serde(default)]
    pub proposal_ids: Vec<String>,
    #[serde(default)]
    pub forge_cli: GitForgeCliKind,
    #[serde(default = "default_true")]
    pub draft: bool,
    #[serde(default = "default_true")]
    pub dry_run: bool,
}

impl Default for GitOpsPrRequest {
    fn default() -> Self {
        Self {
            cluster_id: ClusterId::default(),
            repo_path: String::new(),
            branch_name: String::new(),
            base_branch: String::new(),
            commit_message: String::new(),
            pr_title: String::new(),
            pr_body_markdown: String::new(),
            proposal_ids: Vec::new(),
            forge_cli: GitForgeCliKind::GitLocalOnly,
            draft: true,
            dry_run: true,
        }
    }
}

/// Outcome of a dry-run preview or executed GitOps PR creation (`F-23.4`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitOpsPrResult {
    pub dry_run: bool,
    pub branch_name: String,
    #[serde(default)]
    pub touched_files: Vec<String>,
    #[serde(default)]
    pub command_preview: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_url: Option<String>,
    pub summary: String,
}

// ============================================================================
// F-23.5 — Local K8s Lifecycle & Cluster API (`CAPI`) Wizards
// ============================================================================

/// Local/virtual Kubernetes cluster CLI provider (`F-23.5`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalClusterProvider {
    #[default]
    K3d,
    Kind,
    Minikube,
    VCluster,
    DevPod,
}

/// DevPod workspace summary reported by `devpod list --output json` (`P1-4`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevPodWorkspaceSummary {
    pub id: String,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub ide: String,
}

/// vCluster sleep/pause status summary reported by `vcluster list --output json` (`P1-4`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VClusterSleepSummary {
    pub name: String,
    pub namespace: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub sleeping: bool,
}

/// Probe result for an installed local Kubernetes cluster CLI provider (`F-23.5`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalClusterProviderStatus {
    pub provider: LocalClusterProvider,
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default)]
    pub existing_clusters: Vec<String>,
    #[serde(default)]
    pub sleep_statuses: Vec<VClusterSleepSummary>,
    #[serde(default)]
    pub devpod_workspaces: Vec<DevPodWorkspaceSummary>,
}

/// Lifecycle action executed on a local or virtual Kubernetes cluster (`F-23.5`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalClusterActionKind {
    #[default]
    Create,
    Start,
    Stop,
    Reset,
    Delete,
    ImportKubeconfig,
    Sleep,
    WakeUp,
    DevPodSsh,
}

/// Specification for running a local/virtual Kubernetes cluster lifecycle action (`F-23.5`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalClusterActionSpec {
    pub provider: LocalClusterProvider,
    pub action: LocalClusterActionKind,
    pub cluster_name: String,
    #[serde(default)]
    pub workers: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub k8s_image_or_version: Option<String>,
    /// Required only for `vcluster` targeting an existing host cluster/namespace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_cluster_id: Option<ClusterId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_namespace: Option<String>,
    /// Required for `Delete` and `Reset` (must equal `cluster_name`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation_name: Option<String>,
}

/// Output produced by executing a local/virtual Kubernetes cluster lifecycle action (`F-23.5`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalClusterActionResult {
    pub provider: LocalClusterProvider,
    pub action: LocalClusterActionKind,
    pub cluster_name: String,
    pub exit_code: i32,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub imported_kubeconfig_path: Option<String>,
    pub stdout: String,
    pub stderr: String,
}

/// Read-only Cluster API (`CAPI`) Machine status row (`F-23.5`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapiMachineRow {
    pub key: ObjectKey,
    pub cluster_name: String,
    pub phase: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_message: Option<String>,
}

/// Read-only Cluster API (`CAPI`) Cluster summary grouping its machines (`F-23.5`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapiClusterSummary {
    pub key: ObjectKey,
    pub phase: String,
    pub control_plane_ready: bool,
    pub infrastructure_ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub k8s_version: Option<String>,
    pub desired_machines: u32,
    pub ready_machines: u32,
    #[serde(default)]
    pub machine_deployments: Vec<String>,
    #[serde(default)]
    pub machines: Vec<CapiMachineRow>,
    pub health: HealthLevel,
}

/// Complete read-only Cluster API (`CAPI`) inventory report for a management cluster (`F-23.5`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapiInventoryReport {
    pub cluster_id: ClusterId,
    pub detected: bool,
    #[serde(default)]
    pub clusters: Vec<CapiClusterSummary>,
    pub scanned_at_epoch_ms: i64,
}

// ============================================================================
// F-23.6 — Staging Traffic Intercept & Queue/Header Isolation Launcher
// ============================================================================

/// External CLI tool used to mirror, steal, or sniff cluster workload traffic (`F-23.6`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficInterceptTool {
    #[default]
    MirrorD,
    Telepresence,
    KubectlSniff,
}

/// Traffic handling mode for a staging traffic intercept session (`F-23.6`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficInterceptMode {
    #[default]
    Mirror,
    Steal,
    Sniff,
}

/// Local availability status of a traffic intercept CLI binary (`F-23.6`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficInterceptToolStatus {
    pub tool: TrafficInterceptTool,
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// Parameters controlling a staging traffic mirror/steal/sniff session (`F-23.6`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficInterceptSpec {
    pub tool: TrafficInterceptTool,
    pub mode: TrafficInterceptMode,
    pub target: ObjectKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_port: Option<u16>,
    /// HTTP header filter regex or `Key: Value` (for `MirrorD` / `telepresence`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_header_filter: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_path_filter: Option<String>,
    /// Optional queue/topic filter (`queue_id -> filter_expr`, for `MirrorD` queue splitting).
    #[serde(default)]
    pub queue_split_filters: BTreeMap<String, String>,
    #[serde(default)]
    pub exclude_env_vars: Vec<String>,
    /// Local command argv executed under the `MirrorD` CLI (`exec -- <local_command...>`, optional).
    #[serde(default)]
    pub local_command: Vec<String>,
    /// Optional BPF filter expression for `kubectl-sniff`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bpf_filter: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pcap_output_filename: Option<String>,
    /// Mandatory on Production clusters (must match `target.name`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation_name: Option<String>,
}

/// Dry-run argv & generated config preview for a traffic intercept launch (`F-23.6`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficInterceptLaunchPreview {
    pub tool: TrafficInterceptTool,
    pub argv: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated_config_json: Option<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

// ============================================================================
// F-23.7 — In-Cluster CI/CD Pipelines & IDP Status Cards
// ============================================================================

/// Supported in-cluster CI/CD pipeline engine (`F-23.7`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PipelineEngineKind {
    #[default]
    Tekton,
    ArgoWorkflows,
}

/// Individual task/step execution span inside a [`PipelineRunSummary`] (`F-23.7`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipelineStepSpan {
    pub task_name: String,
    pub step_name: String,
    /// `"Succeeded"` | `"Running"` | `"Failed"` | `"Pending"` | `"Skipped"`.
    pub phase: String,
    pub started_at_epoch_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_epoch_ms: Option<i64>,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_name: Option<String>,
    #[serde(default)]
    pub depends_on: Vec<String>,
}

/// Read-only Tekton `PipelineRun` or Argo `Workflow` execution summary (`F-23.7`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipelineRunSummary {
    pub engine: PipelineEngineKind,
    pub key: ObjectKey,
    pub pipeline_name: String,
    pub phase: String,
    pub health: HealthLevel,
    /// Compact progress label (e.g. `"4/5 steps"`).
    pub progress_label: String,
    pub started_at_epoch_ms: i64,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_revision: Option<String>,
    #[serde(default)]
    pub steps: Vec<PipelineStepSpan>,
}

/// Read-only IDP / CI/CD deep-link status card extracted from workload annotations (`F-23.7`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdpDeepLinkCard {
    pub workload_key: ObjectKey,
    /// `"Backstage"` | `"GitHub"` | `"GitLab"` | `"Tekton"` | `"Argo CD"`.
    pub provider_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub component_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_revision: Option<String>,
    /// Strictly validated `https://`-only external URL (via `validate_external_url`).
    pub https_url: String,
}

/// Aggregated read-only CI/CD pipeline runs and IDP deep-link cards for a cluster (`F-23.7`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipelineHubReport {
    pub cluster_id: ClusterId,
    #[serde(default)]
    pub detected_engines: Vec<PipelineEngineKind>,
    #[serde(default)]
    pub runs: Vec<PipelineRunSummary>,
    #[serde(default)]
    pub idp_cards: Vec<IdpDeepLinkCard>,
    pub scanned_at_epoch_ms: i64,
}

// ============================================================================
// F-23.8 — Live Runtime Security Streams (Falco / Tetragon)
// ============================================================================

/// Telemetry source producing a [`RuntimeSecurityAlert`] (`F-23.8`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeSecuritySource {
    #[default]
    FalcoPodLogs,
    FalcosidekickWebhook,
    TetragonPodLogs,
    TetragonCrd,
}

/// Behavioral category of a runtime security alert (`F-23.8`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeAlertCategory {
    #[default]
    UnexpectedShell,
    SensitiveFileRead,
    PrivilegeEscalation,
    OutboundSuspicious,
    KernelProbeEnforcement,
    Other,
}

/// Normalized runtime security alert parsed from Falco or Tetragon (`F-23.8`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeSecurityAlert {
    pub id: String,
    pub cluster_id: ClusterId,
    pub source: RuntimeSecuritySource,
    pub category: RuntimeAlertCategory,
    pub severity: SecuritySeverity,
    pub rule_name: String,
    /// Secret-redacted alert output text.
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_binary: Option<String>,
    /// Enforcement action taken (e.g. `"Sigkill"`, `"Alert"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_taken: Option<String>,
    pub timestamp_epoch_ms: i64,
    pub occurrence_count: u32,
}

/// Summary of a discovered Tetragon `TracingPolicy` or `TracingPolicyNamespaced` CRD (`F-23.8`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TetragonPolicySummary {
    pub key: ObjectKey,
    pub namespaced: bool,
    pub kprobe_count: usize,
    pub tracepoint_count: usize,
    pub enforces_sigkill: bool,
    #[serde(default)]
    pub hooks: Vec<String>,
}

/// Runtime status of the optional loopback-only Falcosidekick webhook receiver (`F-23.8`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FalcoWebhookReceiverState {
    pub running: bool,
    /// Strictly `"127.0.0.1"`.
    pub bind_address: String,
    pub port: u16,
    pub received_events: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Complete runtime security inspection report for a cluster (`F-23.8`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeSecurityReport {
    pub cluster_id: ClusterId,
    #[serde(default)]
    pub detected_sources: Vec<RuntimeSecuritySource>,
    #[serde(default)]
    pub tracing_policies: Vec<TetragonPolicySummary>,
    #[serde(default)]
    pub alerts: Vec<RuntimeSecurityAlert>,
    pub webhook_state: FalcoWebhookReceiverState,
    pub scanned_at_epoch_ms: i64,
}

// ============================================================================
// F-23.9 — Multi-Cluster Fleet & Federation Controllers (Karmada / OCM / Fleet)
// ============================================================================

/// Supported Kubernetes multi-cluster federation controller (`F-23.9`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FederationControllerKind {
    #[default]
    Karmada,
    OpenClusterManagement,
    RancherFleet,
}

/// Federated member cluster discovered on a Karmada/OCM/Fleet hub cluster (`F-23.9`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FederatedMemberCluster {
    pub controller: FederationControllerKind,
    pub key: ObjectKey,
    pub member_name: String,
    pub ready: bool,
    pub health: HealthLevel,
    /// Sync mode (e.g. `"Push"`, `"Pull"`, `"HubAcceptsClient"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub k8s_version: Option<String>,
    pub summary: String,
}

/// Federated propagation/placement/bundle binding status row (`F-23.9`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FederationBindingRow {
    pub controller: FederationControllerKind,
    pub key: ObjectKey,
    pub policy_or_repo_name: String,
    pub target_resource: String,
    #[serde(default)]
    pub placed_clusters: Vec<String>,
    pub ready_clusters: u32,
    pub desired_clusters: u32,
    pub health: HealthLevel,
    pub status_summary: String,
}

/// Complete read-only multi-cluster federation report for a hub cluster (`F-23.9`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FederationReport {
    pub hub_cluster_id: ClusterId,
    #[serde(default)]
    pub detected_controllers: Vec<FederationControllerKind>,
    #[serde(default)]
    pub member_clusters: Vec<FederatedMemberCluster>,
    #[serde(default)]
    pub bindings: Vec<FederationBindingRow>,
    pub scanned_at_epoch_ms: i64,
}

// ============================================================================
// F-23.10 — Helm/Kustomize Template Preview & WASM Extension Registry
// ============================================================================

/// Request payload for rendering a local Helm chart or Kustomize overlay preview (`F-23.10`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplatePreviewRequest {
    pub local_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_id: Option<ClusterId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_name: Option<String>,
    #[serde(default)]
    pub values_files: Vec<String>,
    #[serde(default)]
    pub set_overrides: Vec<(String, String)>,
    #[serde(default)]
    pub diff_against_live: bool,
}

/// Single Kubernetes manifest document emitted by local template rendering (`F-23.10`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedTemplateDoc {
    pub source_file: String,
    pub api_version: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub name: String,
    pub rendered_yaml: String,
}

/// Static lint or template diagnostic finding produced offline (`F-23.10`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateDiagnostic {
    /// Stable diagnostic code (e.g. `"TPL-001"`, `"KUST-002"`).
    pub rule_id: String,
    pub severity: SanitizerSeverity,
    pub file_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_no: Option<u32>,
    pub message: String,
    pub remediation: String,
}

/// Combined local template preview, optional live drift entries, and static diagnostics (`F-23.10`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplatePreviewReport {
    pub source_kind: LocalManifestSourceKind,
    pub source_path: String,
    #[serde(default)]
    pub documents: Vec<RenderedTemplateDoc>,
    #[serde(default)]
    pub drift_entries: Vec<LocalDriftEntry>,
    #[serde(default)]
    pub diagnostics: Vec<TemplateDiagnostic>,
    #[serde(default)]
    pub cli_warnings: Vec<String>,
    pub rendered_at_epoch_ms: i64,
}

/// Local installation request for a sandboxed WASM extension package (`F-23.10`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmExtensionInstallSpec {
    /// Local path to a directory containing `clustivo-extension.toml` + `.wasm`, or a `.tar.gz`/`.zip` package.
    pub source_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    #[serde(default)]
    pub enable_after_install: bool,
}

/// Bounded read-only host dispatch request targeting an enabled WASM extension (`F-23.10`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmHostDispatchRequest {
    pub extension_id: String,
    /// Must match a granted read-only capability (e.g. `"custom_column"`, `"sanitizer_rule"`).
    pub capability: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_id: Option<ClusterId>,
    /// Bounded JSON payload (<= 64 KiB, Secrets pre-redacted).
    pub input_json: String,
}

/// Bounded read-only host dispatch response from a WASM extension (`F-23.10`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmHostDispatchResult {
    pub extension_id: String,
    pub capability: String,
    pub ok: bool,
    pub output_json: String,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

//! Layer 0 pure DTOs for v0.3.0 Observability & Networking differentiator features:
//! - `:traces` — Local opt-in OTLP gRPC + HTTP/JSON receiver & distributed trace waterfall
//! - `:dns-probe` — Static CoreDNS/Service/EndpointSlice/NetworkPolicy/ndots readiness matrix
//!   + optional SafetyGuard-gated active ephemeral debug pod probe
//! - `:auth-health` — Offline read-only multi-cluster kubeconfig auth health & expiry hygiene

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::identity::ClusterId;

// ============================================================================
// :traces — Local OTLP Receiver & Trace Waterfall DTOs
// ============================================================================

/// Default loopback OTLP gRPC port (`127.0.0.1:4317`).
pub const DEFAULT_OTLP_GRPC_PORT: u16 = 4317;
/// Default loopback OTLP HTTP/JSON port (`127.0.0.1:4318`).
pub const DEFAULT_OTLP_HTTP_PORT: u16 = 4318;
/// Default maximum spans kept in the bounded in-memory ring buffer.
pub const DEFAULT_OTLP_MAX_SPANS: usize = 5_000;
/// Default maximum distinct traces kept in the bounded in-memory ring buffer.
pub const DEFAULT_OTLP_MAX_TRACES: usize = 500;

/// User-configurable opt-in local OTLP receiver settings.
///
/// The receiver is **OFF by default** (zero listening sockets at app startup) and ALWAYS binds
/// strictly to `127.0.0.1` (never `0.0.0.0`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtlpReceiverConfig {
    /// Loopback TCP port for OTLP gRPC (`TraceService/Export`, default `4317`).
    /// Pass `0` in tests to request an ephemeral OS-assigned loopback port.
    pub grpc_port: u16,
    /// Loopback TCP port for OTLP HTTP (`POST /v1/traces`, default `4318`).
    /// Pass `0` in tests to request an ephemeral OS-assigned loopback port.
    pub http_port: u16,
    /// Configurable cap on total spans retained in memory (clamped `100..=100_000`).
    pub max_spans: usize,
    /// Configurable cap on distinct traces retained in memory (clamped `10..=10_000`).
    pub max_traces: usize,
}

impl Default for OtlpReceiverConfig {
    fn default() -> Self {
        Self {
            grpc_port: DEFAULT_OTLP_GRPC_PORT,
            http_port: DEFAULT_OTLP_HTTP_PORT,
            max_spans: DEFAULT_OTLP_MAX_SPANS,
            max_traces: DEFAULT_OTLP_MAX_TRACES,
        }
    }
}

impl OtlpReceiverConfig {
    /// Returns a clamped copy with bounded memory caps.
    #[must_use]
    pub fn clamped(&self) -> Self {
        Self {
            grpc_port: self.grpc_port,
            http_port: self.http_port,
            max_spans: self.max_spans.clamp(100, 100_000),
            max_traces: self.max_traces.clamp(10, 10_000),
        }
    }
}

/// Live status snapshot of the local opt-in OTLP receiver.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtlpReceiverStatus {
    /// `false` by default — ZERO listening sockets exist until explicitly started.
    pub running: bool,
    /// Always `"127.0.0.1"`.
    pub bind_address: String,
    pub grpc_port: u16,
    pub http_port: u16,
    pub max_spans: usize,
    pub max_traces: usize,
    pub buffered_spans: usize,
    pub buffered_traces: usize,
    pub dropped_spans: u64,
    pub ingested_spans: u64,
    pub grpc_requests: u64,
    pub http_requests: u64,
    pub last_error: Option<String>,
}

impl Default for OtlpReceiverStatus {
    fn default() -> Self {
        Self {
            running: false,
            bind_address: "127.0.0.1".to_owned(),
            grpc_port: DEFAULT_OTLP_GRPC_PORT,
            http_port: DEFAULT_OTLP_HTTP_PORT,
            max_spans: DEFAULT_OTLP_MAX_SPANS,
            max_traces: DEFAULT_OTLP_MAX_TRACES,
            buffered_spans: 0,
            buffered_traces: 0,
            dropped_spans: 0,
            ingested_spans: 0,
            grpc_requests: 0,
            http_requests: 0,
            last_error: None,
        }
    }
}

/// OpenTelemetry span status code.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TraceSpanStatus {
    #[default]
    Unset,
    Ok,
    Error,
}

/// OpenTelemetry span kind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TraceSpanKind {
    #[default]
    Unspecified,
    Internal,
    Server,
    Client,
    Producer,
    Consumer,
}

impl TraceSpanKind {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unspecified => "UNSPECIFIED",
            Self::Internal => "INTERNAL",
            Self::Server => "SERVER",
            Self::Client => "CLIENT",
            Self::Producer => "PRODUCER",
            Self::Consumer => "CONSUMER",
        }
    }
}

/// Event attached to an OpenTelemetry span (e.g. exception, retry, DB query event).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceSpanEvent {
    pub name: String,
    pub timestamp_ns: u64,
    pub attributes: BTreeMap<String, String>,
}

/// Normalized OpenTelemetry span stored in memory (secret-redacted before retention).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TraceSpan {
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub service_name: String,
    pub operation_name: String,
    pub kind: TraceSpanKind,
    pub start_time_ns: u64,
    pub end_time_ns: u64,
    pub duration_ms: f64,
    pub status: TraceSpanStatus,
    pub status_message: Option<String>,
    pub attributes: BTreeMap<String, String>,
    pub resource_attributes: BTreeMap<String, String>,
    pub events: Vec<TraceSpanEvent>,
    /// Extracted from `k8s.namespace.name` resource/span attribute when present.
    pub k8s_namespace: Option<String>,
    /// Extracted from `k8s.pod.name` resource/span attribute when present.
    pub k8s_pod_name: Option<String>,
    /// Extracted from `k8s.service.name` / `peer.service` attribute when present.
    pub k8s_service_name: Option<String>,
}

/// Single flattened row in a trace's waterfall hierarchy with precomputed timing proportions.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TraceWaterfallRow {
    pub span: TraceSpan,
    pub depth: usize,
    /// Bar start offset as a percentage (`0.0..=100.0`) of total trace duration.
    pub offset_pct: f64,
    /// Bar width as a percentage (`0.0..=100.0`) of total trace duration.
    pub width_pct: f64,
    /// Exclusive duration (ms) not covered by direct child spans.
    pub self_duration_ms: f64,
    /// `true` when this span lies along the trace's critical latency path.
    pub is_critical_path: bool,
}

/// Aggregated trace tree and waterfall model ready for UI rendering.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TraceSummary {
    pub trace_id: String,
    pub root_service: String,
    pub root_operation: String,
    pub services: Vec<String>,
    pub span_count: usize,
    pub error_span_count: usize,
    pub has_errors: bool,
    pub start_time_ns: u64,
    pub end_time_ns: u64,
    pub duration_ms: f64,
    pub waterfall: Vec<TraceWaterfallRow>,
}

/// Per-service trace latency percentiles & error rate summary.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ServiceTraceStats {
    pub service_name: String,
    pub span_count: usize,
    pub error_count: usize,
    pub error_rate_pct: f64,
    pub avg_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
}

/// Full local OTLP trace analytics report emitted to the UI.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TraceAnalyticsReport {
    pub receiver: OtlpReceiverStatus,
    pub traces: Vec<TraceSummary>,
    pub service_stats: Vec<ServiceTraceStats>,
    pub total_spans: usize,
    pub total_traces: usize,
    pub overall_error_rate_pct: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub services: Vec<String>,
}

// ============================================================================
// :dns-probe — Live DNS & Connectivity Prober DTOs
// ============================================================================

/// Diagnostic severity for DNS & connectivity checks.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum DnsProbeSeverity {
    #[default]
    Healthy,
    Warning,
    Critical,
}

/// Cluster DNS (`CoreDNS` / `kube-dns`) control-plane health summary.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreDnsHealthSummary {
    pub provider: String,
    pub namespace: String,
    pub ready_pods: usize,
    pub total_pods: usize,
    pub total_restarts: u32,
    pub service_cluster_ip: Option<String>,
    pub service_endpoints_ready: usize,
    pub status: DnsProbeSeverity,
    pub notes: Vec<String>,
}

/// Single Service row in the static `Service -> Endpoints/EndpointSlice -> NetworkPolicy -> Pod`
/// readiness matrix.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceDnsMatrixRow {
    pub namespace: String,
    pub service_name: String,
    pub service_type: String,
    pub cluster_ip: Option<String>,
    pub fqdn: String,
    pub ports: Vec<String>,
    pub selector: BTreeMap<String, String>,
    pub matching_pods_total: usize,
    pub matching_pods_ready: usize,
    pub endpoints_ready: usize,
    pub endpoints_not_ready: usize,
    pub network_policy_verdict: String,
    pub matched_policies: Vec<String>,
    pub selector_mismatch: bool,
    pub severity: DnsProbeSeverity,
    pub diagnosis: String,
    pub remediation: Option<String>,
}

/// Pod `dnsPolicy` / `ndots` / search-domain diagnostic entry.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NdotsDiagnostic {
    pub namespace: String,
    pub pod_name: String,
    pub dns_policy: String,
    pub ndots: u8,
    pub searches: Vec<String>,
    pub nameservers: Vec<String>,
    pub severity: DnsProbeSeverity,
    pub issue: String,
    pub recommendation: String,
}

/// Structured actionable DNS or connectivity finding.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsDiagnosticFinding {
    pub id: String,
    pub severity: DnsProbeSeverity,
    pub category: String,
    pub namespace: Option<String>,
    pub resource_name: String,
    pub title: String,
    pub detail: String,
    pub remediation: String,
}

/// Opt-in active in-cluster ephemeral debug pod probe request.
///
/// Strictly gated behind `SafetyGuard` and explicit user confirmation (`confirmed == true`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveDnsProbeSpec {
    pub cluster_id: ClusterId,
    pub namespace: String,
    pub target_host: String,
    pub target_port: Option<u16>,
    pub debug_image: String,
    pub timeout_secs: u64,
    /// Must be explicitly `true` (checked in `clustivo-core` before any pod creation).
    pub confirmed: bool,
    /// Required on Production clusters by `SafetyGuard`.
    pub confirmation_name: Option<String>,
}

/// Result of an executed opt-in active ephemeral debug pod DNS/TCP probe.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveDnsProbeResult {
    pub target_host: String,
    pub target_port: Option<u16>,
    pub namespace: String,
    pub ephemeral_pod_name: String,
    pub dns_resolved: bool,
    pub resolved_ips: Vec<String>,
    pub dns_latency_ms: Option<u64>,
    pub tcp_reachable: Option<bool>,
    pub tcp_latency_ms: Option<u64>,
    pub raw_output: String,
    pub cleaned_up: bool,
    pub executed_at_epoch_ms: i64,
    pub error: Option<String>,
}

/// Complete DNS & connectivity diagnostic report (`:dns-probe`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsProbeReport {
    pub cluster_id: ClusterId,
    pub namespace_filter: Option<String>,
    pub coredns: CoreDnsHealthSummary,
    pub service_matrix: Vec<ServiceDnsMatrixRow>,
    pub ndots_diagnostics: Vec<NdotsDiagnostic>,
    pub findings: Vec<DnsDiagnosticFinding>,
    pub active_probe: Option<ActiveDnsProbeResult>,
    pub services_healthy: usize,
    pub services_degraded: usize,
    pub services_broken: usize,
    pub analyzed_at_epoch_ms: i64,
}

// ============================================================================
// :auth-health — Multi-Cluster Kubeconfig Auth Health & Expiry Hygiene DTOs
// ============================================================================

/// Overall health severity for a kubeconfig context or hygiene issue.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum AuthHealthSeverity {
    #[default]
    Healthy,
    Warning,
    Critical,
}

/// Specific category of kubeconfig authentication or certificate hygiene issue.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AuthIssueKind {
    CertExpired,
    CertExpiringUnder7d,
    CertExpiringUnder30d,
    CaCertExpired,
    CaCertExpiringSoon,
    MissingExecBinary,
    InsecureSkipTlsVerify,
    MissingTokenFile,
    MissingCaFile,
    MissingClientCertFile,
    MissingClientKeyFile,
    DuplicateContext,
    StaleOrDanglingContext,
    ExpiredJwtToken,
    ExpiringJwtToken,
    ParseError,
}

/// Single hygiene finding for a kubeconfig context with a copyable (never auto-run) remediation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthHygieneIssue {
    pub kind: AuthIssueKind,
    pub severity: AuthHealthSeverity,
    pub title: String,
    pub detail: String,
    /// Actionable copyable CLI command (never executed automatically!).
    pub remediation_command: Option<String>,
}

/// Per-context offline read-only kubeconfig auth health assessment (zero secrets exposed).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthContextHealthRow {
    pub context_name: String,
    pub cluster_name: String,
    pub user_name: Option<String>,
    pub server_url: Option<String>,
    pub kubeconfig_path: String,
    pub is_current_context: bool,
    pub auth_mechanism: String,
    pub exec_binary: Option<String>,
    pub exec_binary_found: Option<bool>,
    pub exec_binary_resolved_path: Option<String>,
    pub insecure_skip_tls_verify: bool,
    pub cert_subject: Option<String>,
    pub cert_not_after_epoch_ms: Option<i64>,
    pub cert_days_remaining: Option<i64>,
    pub ca_not_after_epoch_ms: Option<i64>,
    pub ca_days_remaining: Option<i64>,
    pub severity: AuthHealthSeverity,
    pub issues: Vec<AuthHygieneIssue>,
}

/// Status of local kubeconfig filesystem permission inspection (`SEC-KC`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KubeconfigPermissionStatus {
    #[default]
    Ok,
    OverlyPermissive,
    NotApplicable,
    Unreadable,
}

/// Finding emitted by the read-only local kubeconfig permission check (`SEC-KC`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KubeconfigPermissionFinding {
    pub path: String,
    pub display_path: String,
    pub status: KubeconfigPermissionStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode_octal: Option<String>,
    #[serde(default)]
    pub reasons: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation_command: Option<String>,
}

/// Complete offline multi-cluster kubeconfig auth health & expiry hygiene report (`:auth-health`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KubeconfigAuthHealthReport {
    pub scanned_files: Vec<String>,
    pub contexts: Vec<AuthContextHealthRow>,
    pub total_contexts: usize,
    pub healthy_count: usize,
    pub warning_count: usize,
    pub critical_count: usize,
    pub expired_certs_count: usize,
    pub expiring_soon_certs_count: usize,
    pub missing_exec_binaries_count: usize,
    pub insecure_tls_count: usize,
    pub duplicate_contexts_count: usize,
    pub scanned_at_epoch_ms: i64,
    #[serde(default)]
    pub permission_findings: Vec<KubeconfigPermissionFinding>,
}

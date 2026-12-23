//! Analysis, security, upgrade readiness, TLS certificate inspection, cloud IAM insights,
//! custom guardrail policy packs, OpenAPI v3 documentation, and YAML template catalog DTOs.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::identity::{ClusterId, ObjectKey};
use crate::resource::HealthLevel;
use crate::sanitizer::SanitizerSeverity;

/// Severity bucket for offline Kubernetes upgrade readiness findings (`F-13.4`).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum UpgradeSeverity {
    Removed,
    #[default]
    Deprecated,
    SkewWarning,
    DrainBlocker,
}

/// Single API deprecation, kubelet skew, or drain blocker detected before an upgrade (`F-13.4`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeFinding {
    pub severity: UpgradeSeverity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_key: Option<ObjectKey>,
    pub api_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement_api: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed_in_version: Option<String>,
    pub message: String,
    pub remediation: String,
}

/// Complete offline Kubernetes upgrade readiness report for a target minor version (`F-13.4`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeReadinessReport {
    pub cluster_id: ClusterId,
    pub current_version: String,
    pub target_version: String,
    pub ready: bool,
    #[serde(default)]
    pub findings: Vec<UpgradeFinding>,
    /// Pairs of `(node_name, kubelet_version)` exceeding supported version skew.
    #[serde(default)]
    pub kubelet_skew_nodes: Vec<(String, String)>,
    pub scanned_at_epoch_ms: i64,
}

/// Health classification for an inspected X.509 TLS certificate (`F-05.4`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsCertStatus {
    #[default]
    Valid,
    ExpiringSoon,
    Expired,
    ParseError,
}

/// Parsed X.509 certificate metadata extracted from TLS Secrets or `cert-manager` CRDs (`F-05.4`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsCertInfo {
    pub key: ObjectKey,
    pub secret_key: String,
    pub subject: String,
    pub issuer: String,
    #[serde(default)]
    pub sans: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before_epoch_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after_epoch_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub days_remaining: Option<i64>,
    pub status: TlsCertStatus,
    pub is_cert_manager: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Cloud provider IAM-to-Kubernetes identity federation mechanism (`F-13.5`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudIamProvider {
    #[default]
    AwsIrsa,
    AwsPodIdentity,
    AwsAuthConfigMap,
    GcpWorkloadIdentity,
    AzureWorkloadIdentity,
}

/// Correlated Cloud IAM role <-> Kubernetes ServiceAccount / RBAC mapping (`F-13.5`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudIamBinding {
    pub provider: CloudIamProvider,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub service_account: String,
    pub cloud_identity: String,
    #[serde(default)]
    pub k8s_roles: Vec<String>,
    pub has_cluster_admin: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// Aggregated Cloud IAM <-> RBAC report for a cluster (`F-13.5`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudIamReport {
    pub cluster_id: ClusterId,
    #[serde(default)]
    pub bindings: Vec<CloudIamBinding>,
    pub scanned_at_epoch_ms: i64,
}

/// Vulnerability / security finding severity (`F-13.6`).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SecuritySeverity {
    Critical,
    High,
    Medium,
    Low,
    #[default]
    Unknown,
}

/// Origin / CRD kind of a Security Center report (`F-13.6`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityReportKind {
    #[default]
    TrivyCliImage,
    TrivyCliManifest,
    VulnerabilityReport,
    ConfigAuditReport,
    RbacAssessmentReport,
    SbomReport,
}

/// Single CVE or misconfiguration item inside a [`SecurityReportSummary`] (`F-13.6`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VulnerabilityItem {
    pub vuln_id: String,
    pub pkg_name: String,
    pub installed_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_version: Option<String>,
    pub severity: SecuritySeverity,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_url: Option<String>,
}

/// Summary and findings for a Trivy CLI scan or Trivy Operator CRD report (`F-13.6`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityReportSummary {
    pub id: String,
    pub cluster_id: ClusterId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub resource_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    pub kind: SecurityReportKind,
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub unknown: u32,
    #[serde(default)]
    pub items: Vec<VulnerabilityItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sbom_component_count: Option<u32>,
    pub scanned_at_epoch_ms: i64,
}

/// Built-in declarative evaluator predicate for user-authored guardrail packs (`F-13.7`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyRuleKind {
    #[default]
    RequireLabel,
    AllowedRegistryPrefix,
    DenyPrivileged,
    RequireResourceLimits,
    RequireReadOnlyRootFs,
    DenyHostNamespace,
    CustomJsonPathEquals,
}

/// Single declarative rule inside a custom [`PolicyPack`] (`F-13.7`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRule {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub severity: SanitizerSeverity,
    #[serde(default)]
    pub kind: PolicyRuleKind,
    #[serde(default)]
    pub target_kinds: Vec<String>,
    /// Parameter value interpreted by `kind` (e.g. required label key or allowed registry prefix).
    #[serde(default)]
    pub param: String,
    #[serde(default)]
    pub remediation: String,
}

/// Collection of user-authored guardrail rules persisted in `policies.toml` (`F-13.7`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyPack {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub rules: Vec<PolicyRule>,
}

const fn default_true() -> bool {
    true
}

/// Single rule violation emitted by evaluating a [`PolicyPack`] (`F-13.7`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyViolation {
    pub pack_id: String,
    pub rule_id: String,
    pub severity: SanitizerSeverity,
    pub target: ObjectKey,
    pub message: String,
    pub remediation: String,
}

/// Result of evaluating a custom [`PolicyPack`] against a cluster snapshot (`F-13.7`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEvaluationReport {
    pub cluster_id: ClusterId,
    pub pack_id: String,
    #[serde(default)]
    pub violations: Vec<PolicyViolation>,
    pub checked_resources: usize,
    pub evaluated_at_epoch_ms: i64,
}

/// Recursive field documentation node parsed from cluster `/openapi/v3` (or `/openapi/v2`) (`F-06.7`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenApiFieldDoc {
    pub name: String,
    pub field_type: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub deprecated: bool,
    #[serde(default)]
    pub enum_values: Vec<String>,
    #[serde(default)]
    pub children: Vec<OpenApiFieldDoc>,
}

/// Parsed OpenAPI schema documentation for a Kubernetes `(apiVersion, Kind)` (`F-06.7`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenApiSchemaDoc {
    pub cluster_id: ClusterId,
    pub api_version: String,
    pub kind: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub fields: Vec<OpenApiFieldDoc>,
    /// Indicates whether fetched from `"openapi/v3"`, `"openapi/v2"`, or `"builtin"`.
    #[serde(default)]
    pub source_spec: String,
}

/// Category group for the 36 built-in YAML templates (`F-06.8`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum YamlTemplateCategory {
    #[default]
    Workloads,
    Networking,
    ConfigAndSecrets,
    Storage,
    Rbac,
    PoliciesAndQuotas,
}

/// Metadata + starter YAML for a built-in manifest template (`F-06.8`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct YamlTemplateEntry {
    pub id: String,
    pub name: String,
    pub category: YamlTemplateCategory,
    pub api_version: String,
    pub kind: String,
    pub description: String,
    pub yaml: String,
    /// `false` when the connected cluster does not serve this GVK (dimmed in UI).
    #[serde(default = "default_true")]
    pub supported_in_cluster: bool,
}

/// Kind of Kubernetes admission control object inspected by [`WebhookAuditReport`] (`F-05.8`, `F-20.3`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookKind {
    MutatingWebhookConfiguration,
    #[default]
    ValidatingWebhookConfiguration,
    ValidatingAdmissionPolicy,
    MutatingAdmissionPolicy,
    MutatingAdmissionPolicyBinding,
}

/// Operational risk classification for an admission webhook or policy (`F-05.8`).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum WebhookRiskLevel {
    #[default]
    Healthy,
    Warning,
    /// e.g. `failurePolicy: Fail` backed by a missing Service or 0 ready endpoints.
    Critical,
}

/// Compact representation of a single webhook rule scope (`F-05.8`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookRuleSummary {
    #[serde(default)]
    pub api_groups: Vec<String>,
    #[serde(default)]
    pub api_versions: Vec<String>,
    #[serde(default)]
    pub resources: Vec<String>,
    #[serde(default)]
    pub operations: Vec<String>,
}

/// Single audited admission webhook or `ValidatingAdmissionPolicy` entry (`F-05.8`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookAuditEntry {
    pub config_name: String,
    pub webhook_name: String,
    pub kind: WebhookKind,
    pub failure_policy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_port: Option<i32>,
    #[serde(default)]
    pub service_exists: bool,
    #[serde(default)]
    pub ready_endpoints: u32,
    #[serde(default)]
    pub rules: Vec<WebhookRuleSummary>,
    pub risk: WebhookRiskLevel,
    #[serde(default)]
    pub finding: String,
    #[serde(default)]
    pub remediation: String,
}

/// Complete admission webhook & `ValidatingAdmissionPolicy` audit report for a cluster (`F-05.8`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookAuditReport {
    pub cluster_id: ClusterId,
    #[serde(default)]
    pub entries: Vec<WebhookAuditEntry>,
    pub critical_count: usize,
    pub warning_count: usize,
    pub scanned_at_epoch_ms: i64,
}

/// Ecosystem Kubernetes operator supported by auto-activated micro-views (`F-05.6`).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum OperatorKind {
    #[default]
    CertManager,
    Keda,
    Karpenter,
    CloudNativePg,
    ExternalSecrets,
    KubeVirt,
    Olm,
    PrometheusOperator,
    Velero,
    Flagger,
    SealedSecrets,
    InferenceExtension,
    LeaderWorkerSet,
    KubeRay,
}

impl OperatorKind {
    /// Exhaustive list of all 14 supported ecosystem operators (`F-05.6`, `F-21.4`, `F-22.1`).
    pub const ALL: [Self; 14] = [
        Self::CertManager,
        Self::Keda,
        Self::Karpenter,
        Self::CloudNativePg,
        Self::ExternalSecrets,
        Self::KubeVirt,
        Self::Olm,
        Self::PrometheusOperator,
        Self::Velero,
        Self::Flagger,
        Self::SealedSecrets,
        Self::InferenceExtension,
        Self::LeaderWorkerSet,
        Self::KubeRay,
    ];

    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::CertManager => "cert-manager",
            Self::Keda => "KEDA",
            Self::Karpenter => "Karpenter",
            Self::CloudNativePg => "CloudNativePG (CNPG)",
            Self::ExternalSecrets => "External Secrets Operator (ESO)",
            Self::KubeVirt => "KubeVirt",
            Self::Olm => "OLM (Operator Lifecycle Manager)",
            Self::PrometheusOperator => "Prometheus Operator",
            Self::Velero => "Velero (DR)",
            Self::Flagger => "Flagger (Progressive Delivery)",
            Self::SealedSecrets => "Bitnami SealedSecrets",
            Self::InferenceExtension => "Gateway Inference Extension",
            Self::LeaderWorkerSet => "LeaderWorkerSet (LWS)",
            Self::KubeRay => "KubeRay",
        }
    }

    #[must_use]
    pub const fn primary_api_group(self) -> &'static str {
        match self {
            Self::CertManager => "cert-manager.io",
            Self::Keda => "keda.sh",
            Self::Karpenter => "karpenter.sh",
            Self::CloudNativePg => "postgresql.cnpg.io",
            Self::ExternalSecrets => "external-secrets.io",
            Self::KubeVirt => "kubevirt.io",
            Self::Olm => "operators.coreos.com",
            Self::PrometheusOperator => "monitoring.coreos.com",
            Self::Velero => "velero.io",
            Self::Flagger => "flagger.app",
            Self::SealedSecrets => "bitnami.com",
            Self::InferenceExtension => "inference.networking.x-k8s.io",
            Self::LeaderWorkerSet => "leaderworkerset.x-k8s.io",
            Self::KubeRay => "ray.io",
        }
    }
}

/// Tailored resource status row inside an auto-activated operator micro-view (`F-05.6`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorResourceRow {
    pub key: ObjectKey,
    pub status: String,
    pub health: HealthLevel,
    /// Operator-specific `(column_label, value)` pairs (e.g. `("Issuer", "letsencrypt")`).
    #[serde(default)]
    pub details: Vec<(String, String)>,
    /// Supported quick action slugs (e.g. `["start", "stop", "restart"]` for KubeVirt VMs).
    #[serde(default)]
    pub quick_actions: Vec<String>,
}

/// Auto-activated ecosystem operator summary & status rows (`F-05.6`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorMicroViewSummary {
    pub operator: OperatorKind,
    pub display_name: String,
    #[serde(default)]
    pub detected_crds: Vec<String>,
    pub total_resources: usize,
    pub healthy_count: usize,
    pub unhealthy_count: usize,
    pub health: HealthLevel,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub rows: Vec<OperatorResourceRow>,
}

/// Evaluation outcome of a single `wgpolicyk8s.io` PolicyReport or Gatekeeper finding (`F-20.3`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyReportResult {
    Pass,
    Fail,
    #[default]
    Warn,
    Error,
    Skip,
}

/// Single policy finding parsed from `PolicyReport`, `ClusterPolicyReport`, or Gatekeeper (`F-20.3`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyReportFinding {
    pub report_name: String,
    pub policy: String,
    pub rule: String,
    /// e.g. `"kyverno"`, `"trivy"`, `"kubescape"`, `"falco"`, `"gatekeeper"`.
    pub source: String,
    pub category: String,
    pub severity: SecuritySeverity,
    pub result: PolicyReportResult,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<ObjectKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_epoch_ms: Option<i64>,
}

/// Aggregated cluster policy report summary across detected policy engines (`F-20.3`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyReportSummary {
    pub cluster_id: ClusterId,
    pub pass_count: usize,
    pub fail_count: usize,
    pub warn_count: usize,
    pub error_count: usize,
    pub skip_count: usize,
    #[serde(default)]
    pub findings: Vec<PolicyReportFinding>,
    #[serde(default)]
    pub detected_sources: Vec<String>,
    pub scanned_at_epoch_ms: i64,
}

/// Risk factor tag attached to objects and chains in the DevSec Attack-Path Graph (`F-20.4`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttackPathRiskTag {
    #[default]
    PublicEntrypoint,
    HostEscape,
    PrivilegedSa,
    ClusterEscalation,
    SecretReadAccess,
    CloudIamRole,
    NoEgressNetPol,
    CriticalCve,
    ActiveRuntimeAlert,
}

/// Ranked toxic-combination attack chain composed from topology, reachability, RBAC, IAM & CVEs (`F-20.4`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackPathChain {
    pub id: String,
    pub severity: SecuritySeverity,
    /// Weighted risk score (`0..=100`).
    pub score: u8,
    #[serde(default)]
    pub hops: Vec<ObjectKey>,
    #[serde(default)]
    pub risk_tags: Vec<AttackPathRiskTag>,
    pub summary: String,
    pub remediation: String,
}

/// Complete DevSec attack-path analysis report for a cluster (`F-20.4`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackPathReport {
    pub cluster_id: ClusterId,
    #[serde(default)]
    pub chains: Vec<AttackPathChain>,
    #[serde(default)]
    pub tags_by_object: BTreeMap<String, Vec<AttackPathRiskTag>>,
    pub scanned_at_epoch_ms: i64,
}

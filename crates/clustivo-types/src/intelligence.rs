//! Analysis, security, upgrade readiness, TLS certificate inspection, cloud IAM insights,
//! custom guardrail policy packs, OpenAPI v3 documentation, and YAML template catalog DTOs.

use serde::{Deserialize, Serialize};

use crate::identity::{ClusterId, ObjectKey};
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

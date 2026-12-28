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

/// Lifecycle state of a K8s 1.35+ `certificates.k8s.io` `PodCertificateRequest` (`P0-5`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PodCertRequestState {
    #[default]
    Pending,
    Issued,
    Denied,
    Failed,
    Expired,
}

/// Summary row for a K8s 1.35–1.36 `PodCertificateRequest` (SPIFFE / short-lived workload identity, `P0-5`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PodCertificateRequestInfo {
    pub key: ObjectKey,
    pub pod_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_uid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_account_name: Option<String>,
    pub signer_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spiffe_id: Option<String>,
    pub state: PodCertRequestState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before_epoch_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after_epoch_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub days_remaining: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition_message: Option<String>,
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
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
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
    /// Optional bounded raw OpenAPI JSON schema bundle for dynamic CRD form building (`P1-2`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_schema_json: Option<serde_json::Value>,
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

impl WebhookKind {
    /// Returns `true` for in-process CEL admission policies and their bindings
    /// (executed inside `kube-apiserver`, with no backing `Service` or network endpoint).
    #[must_use]
    pub const fn is_in_process_policy(self) -> bool {
        matches!(
            self,
            Self::ValidatingAdmissionPolicy
                | Self::MutatingAdmissionPolicy
                | Self::MutatingAdmissionPolicyBinding
        )
    }
}

/// Operational risk classification for an admission webhook or policy (`F-05.8`).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum WebhookRiskLevel {
    #[default]
    Healthy,
    /// Low-risk informational finding (e.g. CRD-only `failurePolicy: Ignore` webhook without critical namespace exclusion).
    Info,
    Warning,
    /// e.g. `failurePolicy: Fail` backed by a missing Service or 0 ready endpoints.
    Critical,
}

impl WebhookRiskLevel {
    /// Returns `true` for actionable risks (`Warning` or `Critical`), excluding `Healthy` and `Info`.
    #[must_use]
    pub const fn is_actionable_issue(self) -> bool {
        matches!(self, Self::Warning | Self::Critical)
    }
}

/// High-level scope classification for an admission webhook's matched resources.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookScopeClass {
    #[default]
    Unknown,
    CriticalCoreWildcard,
    CrdOnlyNamespaced,
    CrdOnlyClusterScoped,
    CrdOnlyMixed,
}

impl WebhookScopeClass {
    /// Returns `true` if all matched resources are custom resources (CRDs).
    #[must_use]
    pub const fn is_crd_only(self) -> bool {
        matches!(
            self,
            Self::CrdOnlyNamespaced | Self::CrdOnlyClusterScoped | Self::CrdOnlyMixed
        )
    }
}

/// Discovered API resource scope metadata used during webhook auditing.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookResourceMeta {
    pub group: String,
    pub version: String,
    pub plural: String,
    pub kind: String,
    pub namespaced: bool,
}

/// Outcome of probing existing objects matched by a webhook inside a critical namespace.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookObjectProbeStatus {
    #[default]
    NotApplicable,
    Counted,
    SkippedNoPermission,
    UnableToVerify,
}

/// Object count probe result for a single `(namespace, group/plural)` resource.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookResourceObjectCount {
    pub kind: String,
    #[serde(default)]
    pub status: WebhookObjectProbeStatus,
    #[serde(default)]
    pub count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Aggregated object count probe result for a webhook inside a specific namespace.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookNamespaceObjectProbe {
    pub namespace: String,
    #[serde(default)]
    pub status: WebhookObjectProbeStatus,
    #[serde(default)]
    pub total_count: usize,
    #[serde(default)]
    pub counts_by_kind: Vec<(String, usize)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl WebhookNamespaceObjectProbe {
    /// Formats a compact human-readable probe summary for CLI, markdown, and UI display.
    #[must_use]
    pub fn display_summary(&self) -> String {
        match self.status {
            WebhookObjectProbeStatus::NotApplicable => "N/A (cluster-scoped)".to_owned(),
            WebhookObjectProbeStatus::SkippedNoPermission => "skipped/no-permission".to_owned(),
            WebhookObjectProbeStatus::UnableToVerify => "unable to verify".to_owned(),
            WebhookObjectProbeStatus::Counted => {
                if self.total_count == 0 {
                    "0".to_owned()
                } else {
                    let non_zero: Vec<String> = self
                        .counts_by_kind
                        .iter()
                        .filter(|(_, count)| *count > 0)
                        .map(|(kind, count)| format!("{kind}: {count}"))
                        .collect();
                    if non_zero.is_empty() {
                        self.total_count.to_string()
                    } else {
                        format!("{} ({})", self.total_count, non_zero.join(", "))
                    }
                }
            }
        }
    }
}

/// Cluster metadata supplied to the pure webhook analyzer for scope & namespace checks.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookAuditContext {
    /// Extra critical namespaces extending defaults (`kube-system`, `kube-node-lease`).
    /// Empty means use only the defaults.
    #[serde(default)]
    pub critical_namespaces: Vec<String>,
    /// Resource scope metadata keyed by `"{group}/{plural}"`.
    #[serde(default)]
    pub resource_scopes: BTreeMap<String, WebhookResourceMeta>,
    /// Actual Kubernetes Namespace labels keyed by namespace name.
    #[serde(default)]
    pub namespace_labels: BTreeMap<String, BTreeMap<String, String>>,
    /// Existing object counts keyed by `"{ns}|{group}/{plural}"`.
    #[serde(default)]
    pub existing_objects: BTreeMap<String, WebhookResourceObjectCount>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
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
    pub scope_class: WebhookScopeClass,
    #[serde(default)]
    pub scope_summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace_selector_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_selector_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_selector_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_conditions_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation_actions_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub existing_objects_in_kube_system: Option<WebhookNamespaceObjectProbe>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_scoped_note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_by_hint: Option<String>,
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
    #[serde(default)]
    pub info_count: usize,
    #[serde(default)]
    pub healthy_count: usize,
    #[serde(default)]
    pub fail_policy_count: usize,
    #[serde(default)]
    pub webhook_fail_count: usize,
    #[serde(default)]
    pub policy_fail_count: usize,
    #[serde(default)]
    pub ignore_policy_count: usize,
    pub scanned_at_epoch_ms: i64,
}

impl WebhookAuditReport {
    /// Returns report entries filtered by verbosity.
    ///
    /// When `verbose` is `false`, omits entries where `risk == WebhookRiskLevel::Info`,
    /// scope is CRD-only, and `failurePolicy` is `Ignore`. When `verbose` is `true`, returns all.
    #[must_use]
    pub fn visible_entries(&self, verbose: bool) -> Vec<&WebhookAuditEntry> {
        self.entries
            .iter()
            .filter(|entry| {
                verbose
                    || !(entry.risk == WebhookRiskLevel::Info
                        && entry.scope_class.is_crd_only()
                        && entry.failure_policy.eq_ignore_ascii_case("Ignore"))
            })
            .collect()
    }

    /// Formats a summary line showing severity and failure-policy counts.
    ///
    /// Distinguishes external webhook `Fail` risk from in-process CEL policy `Fail` whenever
    /// any in-process policy has `failurePolicy: Fail`.
    #[must_use]
    pub fn summary_line(&self) -> String {
        if self.policy_fail_count > 0 {
            format!(
                "CRITICAL: {} | WARNING: {} | INFO: {} | PASS: {} (Webhook Fail: {} / Policy Fail: {} / Ignore: {})",
                self.critical_count,
                self.warning_count,
                self.info_count,
                self.healthy_count,
                self.webhook_fail_count,
                self.policy_fail_count,
                self.ignore_policy_count,
            )
        } else {
            format!(
                "CRITICAL: {} | WARNING: {} | INFO: {} | PASS: {} (Fail: {} / Ignore: {})",
                self.critical_count,
                self.warning_count,
                self.info_count,
                self.healthy_count,
                self.fail_policy_count,
                self.ignore_policy_count,
            )
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_risk_ordering_and_actionability() {
        assert!(WebhookRiskLevel::Healthy < WebhookRiskLevel::Info);
        assert!(WebhookRiskLevel::Info < WebhookRiskLevel::Warning);
        assert!(WebhookRiskLevel::Warning < WebhookRiskLevel::Critical);
        assert!(!WebhookRiskLevel::Healthy.is_actionable_issue());
        assert!(!WebhookRiskLevel::Info.is_actionable_issue());
        assert!(WebhookRiskLevel::Warning.is_actionable_issue());
        assert!(WebhookRiskLevel::Critical.is_actionable_issue());
    }

    #[test]
    fn webhook_probe_display_summary_variants() {
        let zero = WebhookNamespaceObjectProbe {
            namespace: "kube-system".to_owned(),
            status: WebhookObjectProbeStatus::Counted,
            total_count: 0,
            counts_by_kind: vec![("VMServiceScrape".to_owned(), 0)],
            detail: None,
        };
        assert_eq!(zero.display_summary(), "0");

        let five = WebhookNamespaceObjectProbe {
            namespace: "kube-system".to_owned(),
            status: WebhookObjectProbeStatus::Counted,
            total_count: 5,
            counts_by_kind: vec![("VMServiceScrape".to_owned(), 5), ("VMAlert".to_owned(), 0)],
            detail: None,
        };
        assert_eq!(five.display_summary(), "5 (VMServiceScrape: 5)");

        let no_perm = WebhookNamespaceObjectProbe {
            namespace: "kube-system".to_owned(),
            status: WebhookObjectProbeStatus::SkippedNoPermission,
            total_count: 0,
            counts_by_kind: Vec::new(),
            detail: Some("403 Forbidden".to_owned()),
        };
        assert_eq!(no_perm.display_summary(), "skipped/no-permission");

        let unable = WebhookNamespaceObjectProbe {
            namespace: "kube-system".to_owned(),
            status: WebhookObjectProbeStatus::UnableToVerify,
            total_count: 0,
            counts_by_kind: Vec::new(),
            detail: Some("timeout".to_owned()),
        };
        assert_eq!(unable.display_summary(), "unable to verify");

        let na = WebhookNamespaceObjectProbe {
            namespace: "kube-system".to_owned(),
            status: WebhookObjectProbeStatus::NotApplicable,
            total_count: 0,
            counts_by_kind: Vec::new(),
            detail: None,
        };
        assert_eq!(na.display_summary(), "N/A (cluster-scoped)");
    }

    #[test]
    fn webhook_report_visible_entries_summary_line_and_legacy_serde() {
        let info_crd_ignore = WebhookAuditEntry {
            webhook_name: "crd-ignore".to_owned(),
            risk: WebhookRiskLevel::Info,
            scope_class: WebhookScopeClass::CrdOnlyNamespaced,
            failure_policy: "Ignore".to_owned(),
            ..WebhookAuditEntry::default()
        };
        let info_crd_fail = WebhookAuditEntry {
            webhook_name: "crd-fail".to_owned(),
            risk: WebhookRiskLevel::Info,
            scope_class: WebhookScopeClass::CrdOnlyNamespaced,
            failure_policy: "Fail".to_owned(),
            ..WebhookAuditEntry::default()
        };
        let warning = WebhookAuditEntry {
            webhook_name: "warn".to_owned(),
            risk: WebhookRiskLevel::Warning,
            scope_class: WebhookScopeClass::CriticalCoreWildcard,
            failure_policy: "Fail".to_owned(),
            ..WebhookAuditEntry::default()
        };
        let report = WebhookAuditReport {
            cluster_id: ClusterId::from("prod-1"),
            entries: vec![info_crd_ignore, info_crd_fail, warning],
            critical_count: 1,
            warning_count: 2,
            info_count: 3,
            healthy_count: 4,
            fail_policy_count: 6,
            ignore_policy_count: 4,
            scanned_at_epoch_ms: 1_750_000_000,
            ..Default::default()
        };

        let compact: Vec<&str> = report
            .visible_entries(false)
            .into_iter()
            .map(|e| e.webhook_name.as_str())
            .collect();
        assert_eq!(compact, vec!["crd-fail", "warn"]);
        assert_eq!(report.visible_entries(true).len(), 3);
        assert_eq!(
            report.summary_line(),
            "CRITICAL: 1 | WARNING: 2 | INFO: 3 | PASS: 4 (Fail: 6 / Ignore: 4)"
        );

        let legacy = r#"{
            "cluster_id": "legacy-1",
            "entries": [{
                "config_name": "cfg",
                "webhook_name": "wh",
                "kind": "validating_webhook_configuration",
                "failure_policy": "Fail",
                "rules": [{"api_groups":["*"],"api_versions":["*"],"resources":["pods"],"operations":["CREATE"]}],
                "risk": "warning"
            }],
            "critical_count": 0,
            "warning_count": 1,
            "scanned_at_epoch_ms": 42
        }"#;
        let parsed: WebhookAuditReport = serde_json::from_str(legacy).expect("legacy report json");
        assert_eq!(parsed.info_count, 0);
        assert_eq!(parsed.healthy_count, 0);
        assert_eq!(parsed.fail_policy_count, 0);
        assert_eq!(parsed.ignore_policy_count, 0);
        assert_eq!(parsed.entries[0].scope_class, WebhookScopeClass::Unknown);
        assert_eq!(parsed.entries[0].rules[0].scope, None);
    }
}

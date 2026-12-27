//! Pure-Rust Offline Kubernetes Upgrade Readiness & API-Deprecation Scanner (`F-13.4`).
//!
//! Scans a [`ClusterSnapshot`] against a bundled offline deprecation/removal matrix covering
//! Kubernetes `v1.25` through `v1.36+`, checks kubelet-to-apiserver version skew across nodes
//! (flagging >2 minor versions skew), and flags PDB drain blockers and single-replica workloads
//! that could stall rolling node drains during cluster upgrades.

use std::collections::BTreeMap;
use std::fmt;

use clustivo_types::{
    ClusterSnapshot, ResourceRecord, UpgradeFinding, UpgradeReadinessReport, UpgradeSeverity,
};
use serde_json::Value;

use crate::helpers::{
    all_resources, extract_workload_selector, is_platform_namespace, json_at, json_i64, json_str,
    resources_of_kind,
};

/// Parsed Kubernetes `major.minor(.patch)` version tuple.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct K8sVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl K8sVersion {
    #[must_use]
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    #[must_use]
    pub const fn minor_tuple(self) -> (u32, u32) {
        (self.major, self.minor)
    }
}

impl fmt::Display for K8sVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "v{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Parses a Kubernetes version string such as `"v1.34.2"`, `"1.34"`, `"v1.31.4-eks-a1b2c3"`,
/// `"v1.32.0+k3s1"`, or `"v1.33.1-gke.100"`.
#[must_use]
pub fn parse_k8s_version(input: &str) -> Option<K8sVersion> {
    let trimmed = input.trim().trim_start_matches(['v', 'V']);
    if trimmed.is_empty() {
        return None;
    }
    // Strip distro suffixes like `-eks-...`, `+k3s1`, `-gke.100`.
    let core = trimmed.split(['-', '+', ' ']).next().unwrap_or(trimmed);
    let mut parts = core.split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts.next()?.parse().ok()?;
    let patch: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    Some(K8sVersion::new(major, minor, patch))
}

/// Single entry in the bundled offline Kubernetes API deprecation & removal matrix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApiDeprecationRule {
    pub api_version: &'static str,
    /// Kind name (`"CronJob"`, `"Ingress"`, etc.) or `"*"` for all kinds in `api_version`.
    pub kind: &'static str,
    pub deprecated_in: (u32, u32),
    /// Version in which the API was or will be removed, or `None` if deprecated without removal yet.
    pub removed_in: Option<(u32, u32)>,
    pub replacement_api: &'static str,
    pub notes: &'static str,
}

/// Comprehensive offline Kubernetes API deprecation/removal matrix (`v1.22`–`v1.36+`).
pub const API_DEPRECATION_MATRIX: &[ApiDeprecationRule] = &[
    // Legacy removals still frequently lingering in GitOps/Helm/last-applied annotations
    ApiDeprecationRule {
        api_version: "networking.k8s.io/v1beta1",
        kind: "Ingress",
        deprecated_in: (1, 19),
        removed_in: Some((1, 22)),
        replacement_api: "networking.k8s.io/v1",
        notes: "Migrate Ingress manifests to networking.k8s.io/v1 with explicit pathType and service.port.",
    },
    ApiDeprecationRule {
        api_version: "networking.k8s.io/v1beta1",
        kind: "IngressClass",
        deprecated_in: (1, 19),
        removed_in: Some((1, 22)),
        replacement_api: "networking.k8s.io/v1",
        notes: "Migrate IngressClass to networking.k8s.io/v1.",
    },
    ApiDeprecationRule {
        api_version: "admissionregistration.k8s.io/v1beta1",
        kind: "ValidatingWebhookConfiguration",
        deprecated_in: (1, 16),
        removed_in: Some((1, 22)),
        replacement_api: "admissionregistration.k8s.io/v1",
        notes: "Set admissionReviewVersions and sideEffects explicitly in admissionregistration.k8s.io/v1.",
    },
    ApiDeprecationRule {
        api_version: "admissionregistration.k8s.io/v1beta1",
        kind: "MutatingWebhookConfiguration",
        deprecated_in: (1, 16),
        removed_in: Some((1, 22)),
        replacement_api: "admissionregistration.k8s.io/v1",
        notes: "Set admissionReviewVersions and sideEffects explicitly in admissionregistration.k8s.io/v1.",
    },
    ApiDeprecationRule {
        api_version: "apiextensions.k8s.io/v1beta1",
        kind: "CustomResourceDefinition",
        deprecated_in: (1, 16),
        removed_in: Some((1, 22)),
        replacement_api: "apiextensions.k8s.io/v1",
        notes: "Provide structural OpenAPI v3 schema per version in apiextensions.k8s.io/v1.",
    },
    ApiDeprecationRule {
        api_version: "rbac.authorization.k8s.io/v1beta1",
        kind: "*",
        deprecated_in: (1, 17),
        removed_in: Some((1, 22)),
        replacement_api: "rbac.authorization.k8s.io/v1",
        notes: "Switch RBAC manifests to rbac.authorization.k8s.io/v1.",
    },
    // v1.25 removals
    ApiDeprecationRule {
        api_version: "policy/v1beta1",
        kind: "PodSecurityPolicy",
        deprecated_in: (1, 21),
        removed_in: Some((1, 25)),
        replacement_api: "Pod Security Admission (pod-security.kubernetes.io/* labels)",
        notes: "PodSecurityPolicy was removed in v1.25; migrate to Pod Security Admission or ValidatingAdmissionPolicy.",
    },
    ApiDeprecationRule {
        api_version: "policy/v1beta1",
        kind: "PodDisruptionBudget",
        deprecated_in: (1, 21),
        removed_in: Some((1, 25)),
        replacement_api: "policy/v1",
        notes: "Migrate PodDisruptionBudget manifests to policy/v1.",
    },
    ApiDeprecationRule {
        api_version: "batch/v1beta1",
        kind: "CronJob",
        deprecated_in: (1, 21),
        removed_in: Some((1, 25)),
        replacement_api: "batch/v1",
        notes: "Migrate CronJob manifests to batch/v1.",
    },
    ApiDeprecationRule {
        api_version: "discovery.k8s.io/v1beta1",
        kind: "EndpointSlice",
        deprecated_in: (1, 21),
        removed_in: Some((1, 25)),
        replacement_api: "discovery.k8s.io/v1",
        notes: "Migrate EndpointSlice manifests to discovery.k8s.io/v1.",
    },
    ApiDeprecationRule {
        api_version: "events.k8s.io/v1beta1",
        kind: "Event",
        deprecated_in: (1, 19),
        removed_in: Some((1, 25)),
        replacement_api: "events.k8s.io/v1",
        notes: "Migrate Event producers/manifests to events.k8s.io/v1.",
    },
    ApiDeprecationRule {
        api_version: "autoscaling/v2beta1",
        kind: "HorizontalPodAutoscaler",
        deprecated_in: (1, 19),
        removed_in: Some((1, 25)),
        replacement_api: "autoscaling/v2",
        notes: "Migrate HorizontalPodAutoscaler to autoscaling/v2.",
    },
    ApiDeprecationRule {
        api_version: "node.k8s.io/v1beta1",
        kind: "RuntimeClass",
        deprecated_in: (1, 20),
        removed_in: Some((1, 25)),
        replacement_api: "node.k8s.io/v1",
        notes: "Migrate RuntimeClass to node.k8s.io/v1.",
    },
    // v1.26 removals
    ApiDeprecationRule {
        api_version: "autoscaling/v2beta2",
        kind: "HorizontalPodAutoscaler",
        deprecated_in: (1, 23),
        removed_in: Some((1, 26)),
        replacement_api: "autoscaling/v2",
        notes: "Migrate HorizontalPodAutoscaler from autoscaling/v2beta2 to autoscaling/v2.",
    },
    ApiDeprecationRule {
        api_version: "flowcontrol.apiserver.k8s.io/v1beta1",
        kind: "FlowSchema",
        deprecated_in: (1, 23),
        removed_in: Some((1, 26)),
        replacement_api: "flowcontrol.apiserver.k8s.io/v1",
        notes: "Migrate FlowSchema to flowcontrol.apiserver.k8s.io/v1.",
    },
    ApiDeprecationRule {
        api_version: "flowcontrol.apiserver.k8s.io/v1beta1",
        kind: "PriorityLevelConfiguration",
        deprecated_in: (1, 23),
        removed_in: Some((1, 26)),
        replacement_api: "flowcontrol.apiserver.k8s.io/v1",
        notes: "Migrate PriorityLevelConfiguration to flowcontrol.apiserver.k8s.io/v1.",
    },
    // v1.27 removals
    ApiDeprecationRule {
        api_version: "storage.k8s.io/v1beta1",
        kind: "CSIStorageCapacity",
        deprecated_in: (1, 24),
        removed_in: Some((1, 27)),
        replacement_api: "storage.k8s.io/v1",
        notes: "Migrate CSIStorageCapacity to storage.k8s.io/v1.",
    },
    // v1.29 removals
    ApiDeprecationRule {
        api_version: "flowcontrol.apiserver.k8s.io/v1beta2",
        kind: "FlowSchema",
        deprecated_in: (1, 26),
        removed_in: Some((1, 29)),
        replacement_api: "flowcontrol.apiserver.k8s.io/v1",
        notes: "Migrate FlowSchema from v1beta2 to flowcontrol.apiserver.k8s.io/v1.",
    },
    ApiDeprecationRule {
        api_version: "flowcontrol.apiserver.k8s.io/v1beta2",
        kind: "PriorityLevelConfiguration",
        deprecated_in: (1, 26),
        removed_in: Some((1, 29)),
        replacement_api: "flowcontrol.apiserver.k8s.io/v1",
        notes: "Migrate PriorityLevelConfiguration from v1beta2 to flowcontrol.apiserver.k8s.io/v1.",
    },
    // v1.31 removals (DRA v1alpha2)
    ApiDeprecationRule {
        api_version: "resource.k8s.io/v1alpha2",
        kind: "*",
        deprecated_in: (1, 30),
        removed_in: Some((1, 31)),
        replacement_api: "resource.k8s.io/v1",
        notes: "DRA v1alpha2 APIs were replaced by structured-parameter DRA (resource.k8s.io/v1).",
    },
    // v1.32 removals
    ApiDeprecationRule {
        api_version: "flowcontrol.apiserver.k8s.io/v1beta3",
        kind: "FlowSchema",
        deprecated_in: (1, 29),
        removed_in: Some((1, 32)),
        replacement_api: "flowcontrol.apiserver.k8s.io/v1",
        notes: "Migrate FlowSchema from v1beta3 to flowcontrol.apiserver.k8s.io/v1.",
    },
    ApiDeprecationRule {
        api_version: "flowcontrol.apiserver.k8s.io/v1beta3",
        kind: "PriorityLevelConfiguration",
        deprecated_in: (1, 29),
        removed_in: Some((1, 32)),
        replacement_api: "flowcontrol.apiserver.k8s.io/v1",
        notes: "Migrate PriorityLevelConfiguration from v1beta3 to flowcontrol.apiserver.k8s.io/v1.",
    },
    ApiDeprecationRule {
        api_version: "admissionregistration.k8s.io/v1alpha1",
        kind: "ValidatingAdmissionPolicy",
        deprecated_in: (1, 30),
        removed_in: Some((1, 32)),
        replacement_api: "admissionregistration.k8s.io/v1",
        notes: "Migrate ValidatingAdmissionPolicy to GA admissionregistration.k8s.io/v1.",
    },
    ApiDeprecationRule {
        api_version: "admissionregistration.k8s.io/v1alpha1",
        kind: "ValidatingAdmissionPolicyBinding",
        deprecated_in: (1, 30),
        removed_in: Some((1, 32)),
        replacement_api: "admissionregistration.k8s.io/v1",
        notes: "Migrate ValidatingAdmissionPolicyBinding to GA admissionregistration.k8s.io/v1.",
    },
    // v1.33 deprecations & removals
    ApiDeprecationRule {
        api_version: "v1",
        kind: "Endpoints",
        deprecated_in: (1, 33),
        removed_in: None,
        replacement_api: "discovery.k8s.io/v1 (EndpointSlice)",
        notes: "Core v1 Endpoints is deprecated in v1.33+; prefer discovery.k8s.io/v1 EndpointSlice.",
    },
    ApiDeprecationRule {
        api_version: "storage.k8s.io/v1alpha1",
        kind: "VolumeAttributesClass",
        deprecated_in: (1, 31),
        removed_in: Some((1, 33)),
        replacement_api: "storage.k8s.io/v1",
        notes: "Migrate VolumeAttributesClass from v1alpha1 to storage.k8s.io/v1.",
    },
    ApiDeprecationRule {
        api_version: "networking.k8s.io/v1alpha1",
        kind: "IPAddress",
        deprecated_in: (1, 31),
        removed_in: Some((1, 33)),
        replacement_api: "networking.k8s.io/v1",
        notes: "Migrate IPAddress from v1alpha1 to networking.k8s.io/v1.",
    },
    ApiDeprecationRule {
        api_version: "networking.k8s.io/v1alpha1",
        kind: "ServiceCIDR",
        deprecated_in: (1, 31),
        removed_in: Some((1, 33)),
        replacement_api: "networking.k8s.io/v1",
        notes: "Migrate ServiceCIDR from v1alpha1 to networking.k8s.io/v1.",
    },
    // v1.34 removals & deprecations
    ApiDeprecationRule {
        api_version: "resource.k8s.io/v1alpha3",
        kind: "*",
        deprecated_in: (1, 32),
        removed_in: Some((1, 34)),
        replacement_api: "resource.k8s.io/v1",
        notes: "Migrate DRA manifests from resource.k8s.io/v1alpha3 to resource.k8s.io/v1.",
    },
    ApiDeprecationRule {
        api_version: "admissionregistration.k8s.io/v1beta1",
        kind: "ValidatingAdmissionPolicy",
        deprecated_in: (1, 30),
        removed_in: Some((1, 34)),
        replacement_api: "admissionregistration.k8s.io/v1",
        notes: "Migrate ValidatingAdmissionPolicy from v1beta1 to admissionregistration.k8s.io/v1.",
    },
    ApiDeprecationRule {
        api_version: "admissionregistration.k8s.io/v1beta1",
        kind: "ValidatingAdmissionPolicyBinding",
        deprecated_in: (1, 30),
        removed_in: Some((1, 34)),
        replacement_api: "admissionregistration.k8s.io/v1",
        notes: "Migrate ValidatingAdmissionPolicyBinding from v1beta1 to admissionregistration.k8s.io/v1.",
    },
    // v1.35 removals & deprecations
    ApiDeprecationRule {
        api_version: "storage.k8s.io/v1beta1",
        kind: "VolumeAttributesClass",
        deprecated_in: (1, 34),
        removed_in: Some((1, 35)),
        replacement_api: "storage.k8s.io/v1",
        notes: "Migrate VolumeAttributesClass from v1beta1 to storage.k8s.io/v1.",
    },
    ApiDeprecationRule {
        api_version: "networking.k8s.io/v1beta1",
        kind: "IPAddress",
        deprecated_in: (1, 33),
        removed_in: Some((1, 35)),
        replacement_api: "networking.k8s.io/v1",
        notes: "Migrate IPAddress from v1beta1 to networking.k8s.io/v1.",
    },
    ApiDeprecationRule {
        api_version: "networking.k8s.io/v1beta1",
        kind: "ServiceCIDR",
        deprecated_in: (1, 33),
        removed_in: Some((1, 35)),
        replacement_api: "networking.k8s.io/v1",
        notes: "Migrate ServiceCIDR from v1beta1 to networking.k8s.io/v1.",
    },
    ApiDeprecationRule {
        api_version: "authentication.k8s.io/v1beta1",
        kind: "SelfSubjectReview",
        deprecated_in: (1, 32),
        removed_in: Some((1, 35)),
        replacement_api: "authentication.k8s.io/v1",
        notes: "Migrate SelfSubjectReview from v1beta1 to authentication.k8s.io/v1.",
    },
    // v1.36+ removals & deprecations
    ApiDeprecationRule {
        api_version: "resource.k8s.io/v1beta1",
        kind: "*",
        deprecated_in: (1, 34),
        removed_in: Some((1, 36)),
        replacement_api: "resource.k8s.io/v1",
        notes: "Migrate DRA v1beta1 manifests (DeviceClass/ResourceClaim/ResourceSlice) to resource.k8s.io/v1.",
    },
    ApiDeprecationRule {
        api_version: "resource.k8s.io/v1beta2",
        kind: "*",
        deprecated_in: (1, 35),
        removed_in: Some((1, 37)),
        replacement_api: "resource.k8s.io/v1",
        notes: "Migrate DRA v1beta2 manifests to GA resource.k8s.io/v1.",
    },
    ApiDeprecationRule {
        api_version: "coordination.k8s.io/v1alpha2",
        kind: "LeaseCandidate",
        deprecated_in: (1, 35),
        removed_in: Some((1, 36)),
        replacement_api: "coordination.k8s.io/v1beta1",
        notes: "Migrate LeaseCandidate from v1alpha2 to coordination.k8s.io/v1beta1.",
    },
    ApiDeprecationRule {
        api_version: "certificates.k8s.io/v1alpha1",
        kind: "PodCertificateRequest",
        deprecated_in: (1, 35),
        removed_in: Some((1, 37)),
        replacement_api: "certificates.k8s.io/v1beta1",
        notes: "Migrate PodCertificateRequest manifests from certificates.k8s.io/v1alpha1 to certificates.k8s.io/v1beta1.",
    },
    ApiDeprecationRule {
        api_version: "admissionregistration.k8s.io/v1alpha1",
        kind: "MutatingAdmissionPolicy",
        deprecated_in: (1, 35),
        removed_in: Some((1, 37)),
        replacement_api: "admissionregistration.k8s.io/v1beta1",
        notes: "Migrate MutatingAdmissionPolicy manifests from v1alpha1 to admissionregistration.k8s.io/v1beta1.",
    },
    ApiDeprecationRule {
        api_version: "admissionregistration.k8s.io/v1alpha1",
        kind: "MutatingAdmissionPolicyBinding",
        deprecated_in: (1, 35),
        removed_in: Some((1, 37)),
        replacement_api: "admissionregistration.k8s.io/v1beta1",
        notes: "Migrate MutatingAdmissionPolicyBinding manifests from v1alpha1 to admissionregistration.k8s.io/v1beta1.",
    },
];

/// Returns the static offline API deprecation/removal matrix.
#[must_use]
pub fn deprecation_matrix() -> &'static [ApiDeprecationRule] {
    API_DEPRECATION_MATRIX
}

/// Finds the matching deprecation rule for a given `(api_version, kind)`, if any.
#[must_use]
pub fn lookup_deprecation_rule(
    api_version: &str,
    kind: &str,
) -> Option<&'static ApiDeprecationRule> {
    API_DEPRECATION_MATRIX
        .iter()
        .find(|r| r.api_version == api_version && r.kind.eq_ignore_ascii_case(kind))
        .or_else(|| {
            API_DEPRECATION_MATRIX
                .iter()
                .find(|r| r.api_version == api_version && r.kind == "*")
        })
}

/// Runs a full offline Kubernetes upgrade readiness scan against `snapshot` targeting `target_version`.
///
/// Checks:
/// 1. Live object `apiVersion` and `kubectl.kubernetes.io/last-applied-configuration` against
///    [`API_DEPRECATION_MATRIX`] for `target_version`.
/// 2. Node kubelet version skew (>2 minor versions behind `target_version`, or ahead of apiserver).
/// 3. PDB drain blockers (`disruptionsAllowed == 0`, `minAvailable == replicas` / `100%`,
///    `maxUnavailable == 0`) and single-replica non-platform workloads blocking zero-downtime drains.
#[must_use]
pub fn scan_upgrade_readiness(
    snapshot: &ClusterSnapshot,
    target_version: &str,
    now_epoch_ms: i64,
) -> UpgradeReadinessReport {
    let current_version = snapshot
        .server_version
        .clone()
        .or_else(|| snapshot.control_plane.as_ref().map(|cp| cp.version.clone()))
        .unwrap_or_else(|| "unknown".to_owned());

    let target_ver = parse_k8s_version(target_version)
        .or_else(|| {
            parse_k8s_version(&current_version).map(|v| K8sVersion::new(v.major, v.minor + 1, 0))
        })
        .unwrap_or(K8sVersion::new(1, 34, 0));
    let target_tuple = target_ver.minor_tuple();

    let mut findings: Vec<UpgradeFinding> = Vec::new();
    let mut kubelet_skew_nodes: Vec<(String, String)> = Vec::new();

    // 1. API Deprecation & Removal scan (live apiVersion + last-applied-configuration)
    for rec in all_resources(snapshot) {
        let live_api = rec.key.kind.api_version();
        let live_kind = rec.key.kind.kind.as_str();
        if let Some(finding) = evaluate_api_rule(rec, &live_api, live_kind, target_tuple, false) {
            findings.push(finding);
        }

        if let Some(last_applied) = rec
            .annotations
            .get("kubectl.kubernetes.io/last-applied-configuration")
            && let Ok(parsed) = serde_json::from_str::<Value>(last_applied)
            && let (Some(la_api), Some(la_kind)) = (
                parsed.get("apiVersion").and_then(Value::as_str),
                parsed.get("kind").and_then(Value::as_str),
            )
            && la_api != live_api
            && let Some(finding) = evaluate_api_rule(rec, la_api, la_kind, target_tuple, true)
        {
            findings.push(finding);
        }
    }

    // 2. Kubelet-to-apiserver version skew check (>2 minor versions or newer than apiserver)
    for node in resources_of_kind(snapshot, "Node") {
        let kubelet_raw = node
            .summary_json
            .as_ref()
            .and_then(|j| json_str(j, &["status", "nodeInfo", "kubeletVersion"]))
            .or_else(|| {
                node.extra_columns
                    .get("Version")
                    .or_else(|| node.extra_columns.get("version"))
                    .map(String::as_str)
            });

        let Some(kubelet_str) = kubelet_raw else {
            continue;
        };
        let Some(kver) = parse_k8s_version(kubelet_str) else {
            continue;
        };

        if kver.major != target_ver.major {
            kubelet_skew_nodes.push((node.key.name.clone(), kubelet_str.to_owned()));
            findings.push(UpgradeFinding {
                severity: UpgradeSeverity::SkewWarning,
                object_key: Some(node.key.clone()),
                api_version: "v1".to_owned(),
                replacement_api: None,
                removed_in_version: None,
                message: format!(
                    "Node '{}' kubelet {} differs in major version from target v{}.{}.",
                    node.key.name, kubelet_str, target_ver.major, target_ver.minor
                ),
                remediation: format!(
                    "Upgrade kubelet on node '{}' before upgrading control plane to v{}.{}.",
                    node.key.name, target_ver.major, target_ver.minor
                ),
            });
            continue;
        }

        if kver.minor > target_ver.minor {
            kubelet_skew_nodes.push((node.key.name.clone(), kubelet_str.to_owned()));
            findings.push(UpgradeFinding {
                severity: UpgradeSeverity::SkewWarning,
                object_key: Some(node.key.clone()),
                api_version: "v1".to_owned(),
                replacement_api: None,
                removed_in_version: None,
                message: format!(
                    "Node '{}' kubelet {} is newer than target apiserver v{}.{} (unsupported skew).",
                    node.key.name, kubelet_str, target_ver.major, target_ver.minor
                ),
                remediation: "Keep kube-apiserver at or above every node's kubelet minor version."
                    .to_owned(),
            });
        } else if target_ver.minor.saturating_sub(kver.minor) > 2 {
            let skew = target_ver.minor - kver.minor;
            kubelet_skew_nodes.push((node.key.name.clone(), kubelet_str.to_owned()));
            findings.push(UpgradeFinding {
                severity: UpgradeSeverity::SkewWarning,
                object_key: Some(node.key.clone()),
                api_version: "v1".to_owned(),
                replacement_api: None,
                removed_in_version: None,
                message: format!(
                    "Node '{}' kubelet {} would be {} minor versions behind target v{}.{} (>2 minor skew).",
                    node.key.name, kubelet_str, skew, target_ver.major, target_ver.minor
                ),
                remediation: format!(
                    "Upgrade node pool / kubelet on '{}' to at least v{}.{} before upgrading to v{}.{}.",
                    node.key.name,
                    target_ver.major,
                    target_ver.minor.saturating_sub(2),
                    target_ver.major,
                    target_ver.minor
                ),
            });
        }
    }

    // 3. PDB drain blockers & single-replica workloads blocking graceful upgrades
    check_pdb_and_workload_drain_blockers(snapshot, &mut findings);

    // Deterministic ordering: Removed -> DrainBlocker -> SkewWarning -> Deprecated
    findings.sort_by(|a, b| {
        severity_rank(a.severity)
            .cmp(&severity_rank(b.severity))
            .then_with(|| {
                let a_ref = a
                    .object_key
                    .as_ref()
                    .map(clustivo_types::ObjectKey::display_qualified)
                    .unwrap_or_default();
                let b_ref = b
                    .object_key
                    .as_ref()
                    .map(clustivo_types::ObjectKey::display_qualified)
                    .unwrap_or_default();
                a_ref.cmp(&b_ref)
            })
            .then_with(|| a.api_version.cmp(&b.api_version))
    });
    kubelet_skew_nodes.sort();

    let ready = !findings.iter().any(|f| {
        matches!(
            f.severity,
            UpgradeSeverity::Removed | UpgradeSeverity::DrainBlocker | UpgradeSeverity::SkewWarning
        )
    });

    UpgradeReadinessReport {
        cluster_id: snapshot.cluster_id.clone(),
        current_version,
        target_version: format!("v{}.{}", target_ver.major, target_ver.minor),
        ready,
        findings,
        kubelet_skew_nodes,
        scanned_at_epoch_ms: now_epoch_ms,
    }
}

fn evaluate_api_rule(
    rec: &ResourceRecord,
    api_version: &str,
    kind: &str,
    target_tuple: (u32, u32),
    from_last_applied: bool,
) -> Option<UpgradeFinding> {
    let rule = lookup_deprecation_rule(api_version, kind)?;

    let is_removed = rule.removed_in.is_some_and(|rem| target_tuple >= rem);
    let is_deprecated = target_tuple >= rule.deprecated_in;

    if !is_removed && !is_deprecated {
        return None;
    }

    let severity = if is_removed {
        UpgradeSeverity::Removed
    } else {
        UpgradeSeverity::Deprecated
    };

    let source_suffix = if from_last_applied {
        " (via last-applied-configuration)"
    } else {
        ""
    };

    let removed_str = rule.removed_in.map(|(maj, min)| format!("v{maj}.{min}"));

    let message = match (&severity, &removed_str) {
        (UpgradeSeverity::Removed, Some(rem)) => format!(
            "{} '{}' uses removed API '{}'{} (removed in {}, target v{}.{}).",
            kind,
            rec.key.display_qualified(),
            api_version,
            source_suffix,
            rem,
            target_tuple.0,
            target_tuple.1
        ),
        (_, Some(rem)) => format!(
            "{} '{}' uses deprecated API '{}'{} (deprecated in v{}.{}, scheduled for removal in {}).",
            kind,
            rec.key.display_qualified(),
            api_version,
            source_suffix,
            rule.deprecated_in.0,
            rule.deprecated_in.1,
            rem
        ),
        (_, None) => format!(
            "{} '{}' uses deprecated API '{}'{} (deprecated in v{}.{}).",
            kind,
            rec.key.display_qualified(),
            api_version,
            source_suffix,
            rule.deprecated_in.0,
            rule.deprecated_in.1
        ),
    };

    Some(UpgradeFinding {
        severity,
        object_key: Some(rec.key.clone()),
        api_version: api_version.to_owned(),
        replacement_api: Some(rule.replacement_api.to_owned()),
        removed_in_version: removed_str,
        message,
        remediation: rule.notes.to_owned(),
    })
}

fn check_pdb_and_workload_drain_blockers(
    snapshot: &ClusterSnapshot,
    findings: &mut Vec<UpgradeFinding>,
) {
    let pdbs = resources_of_kind(snapshot, "PodDisruptionBudget");
    let pods = resources_of_kind(snapshot, "Pod");

    // Index pods by namespace for PDB selector matching when status.expectedPods is absent.
    let mut pods_by_ns: BTreeMap<&str, Vec<&ResourceRecord>> = BTreeMap::new();
    for pod in &pods {
        if let Some(ns) = pod.key.namespace.as_deref() {
            pods_by_ns.entry(ns).or_default().push(*pod);
        }
    }

    for pdb in &pdbs {
        let Some(j) = pdb.summary_json.as_ref() else {
            continue;
        };
        let ns = pdb.key.namespace.as_deref().unwrap_or("default");
        let disruptions_allowed = json_i64(j, &["status", "disruptionsAllowed"]);
        let expected_pods = json_i64(j, &["status", "expectedPods"]).unwrap_or_else(|| {
            extract_workload_selector(pdb).map_or(0, |sel| {
                pods_by_ns.get(ns).map_or(0, |list| {
                    list.iter().filter(|p| sel.matches(&p.labels)).count() as i64
                })
            })
        });

        let min_avail_val = json_at(j, &["spec", "minAvailable"]);
        let max_unavail_val = json_at(j, &["spec", "maxUnavailable"]);

        let min_avail_blocks = match min_avail_val {
            Some(Value::String(s)) => s.trim() == "100%",
            Some(Value::Number(n)) => n
                .as_i64()
                .is_some_and(|m| expected_pods > 0 && m >= expected_pods),
            _ => false,
        };
        let max_unavail_blocks = match max_unavail_val {
            Some(Value::String(s)) => s.trim() == "0%" || s.trim() == "0",
            Some(Value::Number(n)) => n.as_i64() == Some(0),
            _ => false,
        };

        if disruptions_allowed == Some(0) && expected_pods > 0 {
            findings.push(UpgradeFinding {
                severity: UpgradeSeverity::DrainBlocker,
                object_key: Some(pdb.key.clone()),
                api_version: pdb.key.kind.api_version(),
                replacement_api: None,
                removed_in_version: None,
                message: format!(
                    "PodDisruptionBudget '{}' currently allows 0 disruptions across {} expected pod(s), blocking node drains.",
                    pdb.key.display_qualified(),
                    expected_pods
                ),
                remediation: "Scale up protected replicas or relax spec.minAvailable / spec.maxUnavailable before draining nodes.".to_owned(),
            });
        } else if min_avail_blocks || max_unavail_blocks {
            let reason = if min_avail_blocks {
                "minAvailable equals total replicas (or 100%)"
            } else {
                "maxUnavailable is 0"
            };
            findings.push(UpgradeFinding {
                severity: UpgradeSeverity::DrainBlocker,
                object_key: Some(pdb.key.clone()),
                api_version: pdb.key.kind.api_version(),
                replacement_api: None,
                removed_in_version: None,
                message: format!(
                    "PodDisruptionBudget '{}' blocks voluntary evictions because {reason}.",
                    pdb.key.display_qualified()
                ),
                remediation: "Set maxUnavailable >= 1 or minAvailable < desired replicas so node upgrades can drain safely.".to_owned(),
            });
        }
    }

    // Single-replica non-platform Deployments & StatefulSets risk downtime during node upgrades.
    for kind in ["Deployment", "StatefulSet"] {
        for wl in resources_of_kind(snapshot, kind) {
            let ns = wl.key.namespace.as_deref().unwrap_or("default");
            if is_platform_namespace(ns) {
                continue;
            }
            let replicas = wl
                .summary_json
                .as_ref()
                .and_then(|j| json_i64(j, &["spec", "replicas"]))
                .or_else(|| wl.ready_ratio.map(|(_, desired)| i64::from(desired)));

            if replicas == Some(1) {
                findings.push(UpgradeFinding {
                    severity: UpgradeSeverity::DrainBlocker,
                    object_key: Some(wl.key.clone()),
                    api_version: wl.key.kind.api_version(),
                    replacement_api: None,
                    removed_in_version: None,
                    message: format!(
                        "{} '{}' runs with a single replica (replicas=1) and will experience downtime or block PDB-guarded node drains during upgrade.",
                        kind,
                        wl.key.display_qualified()
                    ),
                    remediation: "Scale to >=2 replicas with podAntiAffinity and a PodDisruptionBudget prior to cluster upgrade.".to_owned(),
                });
            }
        }
    }
}

const fn severity_rank(s: UpgradeSeverity) -> u8 {
    match s {
        UpgradeSeverity::Removed => 0,
        UpgradeSeverity::DrainBlocker => 1,
        UpgradeSeverity::SkewWarning => 2,
        UpgradeSeverity::Deprecated => 3,
    }
}

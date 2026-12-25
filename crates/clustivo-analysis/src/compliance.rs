//! Pure-Rust Offline Compliance Scorecard Engine (`F-21.2`).
//!
//! Evaluates high-signal API-visible Kubernetes controls across:
//! - [`ComplianceFramework::NsaCisa`] (12 controls)
//! - [`ComplianceFramework::CisK8sApi`] (12 controls)
//! - [`ComplianceFramework::MitreAttackContainers`] (12 controls)
//!
//! Links safe remediations to [`crate::autofix`] rule IDs and renders OASIS SARIF 2.1.0 JSON.
//! Zero I/O, zero `tokio`.

use std::collections::{BTreeMap, BTreeSet};

use clustivo_types::{
    ClusterSnapshot, ComplianceControlResult, ComplianceFramework, ComplianceScorecard,
    ComplianceSeverity, ObjectKey, ResourceRecord,
};
use serde_json::{Value, json};

use crate::helpers::{all_resources, json_at, json_bool, json_str};
use crate::images::{effective_pull_policy, is_mutable_image_ref};

/// Evaluates an offline [`ComplianceScorecard`] for `framework`, optionally scoped to `namespace`.
#[must_use]
pub fn evaluate_compliance_scorecard(
    snapshot: &ClusterSnapshot,
    framework: ComplianceFramework,
    namespace: Option<&str>,
) -> ComplianceScorecard {
    let workloads = collect_workloads(snapshot, namespace);
    let service_accounts = collect_kind(snapshot, "ServiceAccount", namespace);
    let network_policies = collect_kind(snapshot, "NetworkPolicy", namespace);
    let cluster_role_bindings = collect_kind(snapshot, "ClusterRoleBinding", None);
    let role_bindings = collect_kind(snapshot, "RoleBinding", namespace);
    let cluster_roles = collect_kind(snapshot, "ClusterRole", None);
    let roles = collect_kind(snapshot, "Role", namespace);
    let namespaces = collect_kind(snapshot, "Namespace", namespace);

    let ns_with_netpol: BTreeSet<&str> = network_policies
        .iter()
        .filter_map(|np| np.key.namespace.as_deref())
        .collect();

    let ctx = EvalCtx {
        workloads: &workloads,
        service_accounts: &service_accounts,
        cluster_role_bindings: &cluster_role_bindings,
        role_bindings: &role_bindings,
        cluster_roles: &cluster_roles,
        roles: &roles,
        namespaces: &namespaces,
        ns_with_netpol: &ns_with_netpol,
    };

    let defs = controls_for_framework(framework);
    let mut controls = Vec::with_capacity(defs.len());
    let mut passed_controls = 0usize;
    let mut failed_controls = 0usize;

    for def in defs {
        let (passed_count, failed_resources) = (def.check)(&ctx);
        let failed_count = failed_resources.len();
        if failed_count == 0 {
            passed_controls += 1;
        } else {
            failed_controls += 1;
        }
        controls.push(ComplianceControlResult {
            framework,
            control_id: def.id.to_owned(),
            title: def.title.to_owned(),
            section: def.section.to_owned(),
            severity: def.severity,
            passed_count,
            failed_count,
            failed_resources,
            remediation: def.remediation.to_owned(),
            autofix_rule_id: def.autofix_rule_id.map(str::to_owned),
        });
    }

    let total_controls = controls.len();
    let score_percent = if total_controls == 0 {
        100.0
    } else {
        (passed_controls as f64 / total_controls as f64) * 100.0
    };

    let sarif_json = Some(render_compliance_sarif(framework, &controls));

    ComplianceScorecard {
        cluster_id: snapshot.cluster_id.clone(),
        framework,
        score_percent,
        passed_controls,
        failed_controls,
        total_controls,
        controls,
        sarif_json,
    }
}

struct EvalCtx<'a> {
    workloads: &'a [&'a ResourceRecord],
    service_accounts: &'a [&'a ResourceRecord],
    cluster_role_bindings: &'a [&'a ResourceRecord],
    role_bindings: &'a [&'a ResourceRecord],
    cluster_roles: &'a [&'a ResourceRecord],
    roles: &'a [&'a ResourceRecord],
    namespaces: &'a [&'a ResourceRecord],
    ns_with_netpol: &'a BTreeSet<&'a str>,
}

struct ControlDef {
    id: &'static str,
    title: &'static str,
    section: &'static str,
    severity: ComplianceSeverity,
    remediation: &'static str,
    autofix_rule_id: Option<&'static str>,
    check: fn(&EvalCtx<'_>) -> (usize, Vec<ObjectKey>),
}

fn controls_for_framework(framework: ComplianceFramework) -> Vec<ControlDef> {
    match framework {
        ComplianceFramework::NsaCisa => vec![
            ControlDef {
                id: "NSA-1.1",
                title: "Non-root containers",
                section: "Pod Hardening",
                severity: ComplianceSeverity::High,
                remediation: "Set securityContext.runAsNonRoot: true on Pod or container specs.",
                autofix_rule_id: Some("run-as-non-root"),
                check: check_run_as_non_root,
            },
            ControlDef {
                id: "NSA-1.2",
                title: "Immutable container root filesystems",
                section: "Pod Hardening",
                severity: ComplianceSeverity::Medium,
                remediation: "Set securityContext.readOnlyRootFilesystem: true.",
                autofix_rule_id: Some("read-only-root-filesystem"),
                check: check_read_only_root_fs,
            },
            ControlDef {
                id: "NSA-1.3",
                title: "Disallow privileged containers",
                section: "Pod Hardening",
                severity: ComplianceSeverity::Critical,
                remediation: "Remove securityContext.privileged: true from containers.",
                autofix_rule_id: None,
                check: check_not_privileged,
            },
            ControlDef {
                id: "NSA-1.4",
                title: "Disallow privilege escalation",
                section: "Pod Hardening",
                severity: ComplianceSeverity::High,
                remediation: "Set securityContext.allowPrivilegeEscalation: false.",
                autofix_rule_id: Some("allow-privilege-escalation"),
                check: check_no_priv_escalation,
            },
            ControlDef {
                id: "NSA-1.5",
                title: "Disallow hostNetwork, hostPID, and hostIPC",
                section: "Pod Hardening",
                severity: ComplianceSeverity::High,
                remediation: "Set hostNetwork, hostPID, and hostIPC to false.",
                autofix_rule_id: None,
                check: check_no_host_namespaces,
            },
            ControlDef {
                id: "NSA-1.6",
                title: "Avoid hostPath volume mounts",
                section: "Pod Hardening",
                severity: ComplianceSeverity::High,
                remediation: "Replace hostPath volumes with PVCs or emptyDir.",
                autofix_rule_id: None,
                check: check_no_host_path,
            },
            ControlDef {
                id: "NSA-1.7",
                title: "Drop dangerous Linux capabilities",
                section: "Pod Hardening",
                severity: ComplianceSeverity::High,
                remediation: "Avoid adding SYS_ADMIN, NET_ADMIN, or ALL capabilities.",
                autofix_rule_id: None,
                check: check_no_dangerous_caps,
            },
            ControlDef {
                id: "NSA-2.1",
                title: "Namespaces have NetworkPolicy isolation",
                section: "Network Separation",
                severity: ComplianceSeverity::Medium,
                remediation: "Apply at least one default-deny NetworkPolicy per namespace.",
                autofix_rule_id: None,
                check: check_namespace_netpol,
            },
            ControlDef {
                id: "NSA-3.1",
                title: "Disable automountServiceAccountToken on ServiceAccounts",
                section: "AuthN / AuthZ",
                severity: ComplianceSeverity::Medium,
                remediation: "Set automountServiceAccountToken: false where API access is unused.",
                autofix_rule_id: Some("automount-sa-token"),
                check: check_sa_automount_disabled,
            },
            ControlDef {
                id: "NSA-3.2",
                title: "No wildcard ClusterRoles or Roles",
                section: "AuthN / AuthZ",
                severity: ComplianceSeverity::Critical,
                remediation: "Replace '*' verbs/resources with least-privilege RBAC rules.",
                autofix_rule_id: None,
                check: check_no_wildcard_roles,
            },
            ControlDef {
                id: "NSA-3.3",
                title: "Avoid binding cluster-admin to non-system subjects",
                section: "AuthN / AuthZ",
                severity: ComplianceSeverity::Critical,
                remediation: "Scope privileges using namespaced Roles instead of cluster-admin.",
                autofix_rule_id: None,
                check: check_no_cluster_admin_binding,
            },
            ControlDef {
                id: "NSA-4.1",
                title: "Container resource requests and limits defined",
                section: "Availability",
                severity: ComplianceSeverity::Low,
                remediation: "Define CPU and memory requests/limits on every container.",
                autofix_rule_id: Some("resource-requests-limits"),
                check: check_resource_requests_limits,
            },
        ],
        ComplianceFramework::CisK8sApi => vec![
            ControlDef {
                id: "CIS-5.1.1",
                title: "Ensure cluster-admin role is only used where required",
                section: "5.1 RBAC and Service Accounts",
                severity: ComplianceSeverity::Critical,
                remediation: "Audit and remove unnecessary ClusterRoleBindings to cluster-admin.",
                autofix_rule_id: None,
                check: check_no_cluster_admin_binding,
            },
            ControlDef {
                id: "CIS-5.1.3",
                title: "Minimize wildcard use in Roles and ClusterRoles",
                section: "5.1 RBAC and Service Accounts",
                severity: ComplianceSeverity::High,
                remediation: "Eliminate '*' in verbs, resources, or apiGroups.",
                autofix_rule_id: None,
                check: check_no_wildcard_roles,
            },
            ControlDef {
                id: "CIS-5.1.5",
                title: "Ensure default service accounts are not actively used",
                section: "5.1 RBAC and Service Accounts",
                severity: ComplianceSeverity::Medium,
                remediation: "Assign a dedicated ServiceAccount to workloads.",
                autofix_rule_id: None,
                check: check_non_default_sa,
            },
            ControlDef {
                id: "CIS-5.1.6",
                title: "Ensure Service Account Tokens are only mounted where necessary",
                section: "5.1 RBAC and Service Accounts",
                severity: ComplianceSeverity::Medium,
                remediation: "Set automountServiceAccountToken: false on ServiceAccounts.",
                autofix_rule_id: Some("automount-sa-token"),
                check: check_sa_automount_disabled,
            },
            ControlDef {
                id: "CIS-5.2.2",
                title: "Minimize admission of privileged containers",
                section: "5.2 Pod Security Standards",
                severity: ComplianceSeverity::Critical,
                remediation: "Ensure privileged is unset or false.",
                autofix_rule_id: None,
                check: check_not_privileged,
            },
            ControlDef {
                id: "CIS-5.2.3",
                title: "Minimize admission of hostPID containers",
                section: "5.2 Pod Security Standards",
                severity: ComplianceSeverity::High,
                remediation: "Disable hostPID/hostIPC/hostNetwork.",
                autofix_rule_id: None,
                check: check_no_host_namespaces,
            },
            ControlDef {
                id: "CIS-5.2.6",
                title: "Minimize admission of allowPrivilegeEscalation containers",
                section: "5.2 Pod Security Standards",
                severity: ComplianceSeverity::High,
                remediation: "Set allowPrivilegeEscalation: false.",
                autofix_rule_id: Some("allow-privilege-escalation"),
                check: check_no_priv_escalation,
            },
            ControlDef {
                id: "CIS-5.2.7",
                title: "Minimize admission of root containers",
                section: "5.2 Pod Security Standards",
                severity: ComplianceSeverity::High,
                remediation: "Set runAsNonRoot: true.",
                autofix_rule_id: Some("run-as-non-root"),
                check: check_run_as_non_root,
            },
            ControlDef {
                id: "CIS-5.2.9",
                title: "Minimize admission of containers with added capabilities",
                section: "5.2 Pod Security Standards",
                severity: ComplianceSeverity::High,
                remediation: "Remove dangerous capabilities from securityContext.capabilities.add.",
                autofix_rule_id: None,
                check: check_no_dangerous_caps,
            },
            ControlDef {
                id: "CIS-5.3.2",
                title: "Ensure all Namespaces have Network Policies defined",
                section: "5.3 Network Policies",
                severity: ComplianceSeverity::Medium,
                remediation: "Add NetworkPolicy objects restricting ingress/egress per namespace.",
                autofix_rule_id: None,
                check: check_namespace_netpol,
            },
            ControlDef {
                id: "CIS-5.4.1",
                title: "Prefer using Secrets as files over environment variables",
                section: "5.4 Secrets Management",
                severity: ComplianceSeverity::Medium,
                remediation: "Mount Secrets as volumes instead of env.valueFrom.secretKeyRef.",
                autofix_rule_id: None,
                check: check_no_secret_env_vars,
            },
            ControlDef {
                id: "CIS-5.7.1",
                title: "Avoid using the default namespace for workloads",
                section: "5.7 General Policies",
                severity: ComplianceSeverity::Low,
                remediation: "Deploy workloads into dedicated namespaces.",
                autofix_rule_id: None,
                check: check_not_default_namespace,
            },
        ],
        ComplianceFramework::MitreAttackContainers => vec![
            ControlDef {
                id: "MITRE-T1611-1",
                title: "Escape to Host: Privileged containers",
                section: "Privilege Escalation",
                severity: ComplianceSeverity::Critical,
                remediation: "Remove privileged: true to block host escape vectors.",
                autofix_rule_id: None,
                check: check_not_privileged,
            },
            ControlDef {
                id: "MITRE-T1611-2",
                title: "Escape to Host: hostPath volume mounts",
                section: "Privilege Escalation",
                severity: ComplianceSeverity::High,
                remediation: "Remove hostPath mounts from container specs.",
                autofix_rule_id: None,
                check: check_no_host_path,
            },
            ControlDef {
                id: "MITRE-T1611-3",
                title: "Escape to Host: Host namespace sharing",
                section: "Privilege Escalation",
                severity: ComplianceSeverity::High,
                remediation: "Disable hostNetwork, hostPID, and hostIPC.",
                autofix_rule_id: None,
                check: check_no_host_namespaces,
            },
            ControlDef {
                id: "MITRE-T1611-4",
                title: "Escape to Host: Dangerous Linux capabilities",
                section: "Privilege Escalation",
                severity: ComplianceSeverity::High,
                remediation: "Drop ALL capabilities and avoid SYS_ADMIN/NET_ADMIN.",
                autofix_rule_id: None,
                check: check_no_dangerous_caps,
            },
            ControlDef {
                id: "MITRE-T1548-1",
                title: "Abuse Elevation Control: allowPrivilegeEscalation",
                section: "Privilege Escalation",
                severity: ComplianceSeverity::High,
                remediation: "Set allowPrivilegeEscalation: false.",
                autofix_rule_id: Some("allow-privilege-escalation"),
                check: check_no_priv_escalation,
            },
            ControlDef {
                id: "MITRE-T1068-1",
                title: "Writable root filesystem enables persistence",
                section: "Persistence",
                severity: ComplianceSeverity::Medium,
                remediation: "Set readOnlyRootFilesystem: true.",
                autofix_rule_id: Some("read-only-root-filesystem"),
                check: check_read_only_root_fs,
            },
            ControlDef {
                id: "MITRE-T1528-1",
                title: "Steal Application Access Token: Auto-mounted SA tokens",
                section: "Credential Access",
                severity: ComplianceSeverity::Medium,
                remediation: "Set automountServiceAccountToken: false.",
                autofix_rule_id: Some("automount-sa-token"),
                check: check_sa_automount_disabled,
            },
            ControlDef {
                id: "MITRE-T1552-1",
                title: "Unsecured Credentials: Secrets exposed via env vars",
                section: "Credential Access",
                severity: ComplianceSeverity::Medium,
                remediation: "Mount Secrets via volumes instead of environment variables.",
                autofix_rule_id: None,
                check: check_no_secret_env_vars,
            },
            ControlDef {
                id: "MITRE-T1078-1",
                title: "Valid Accounts: Over-privileged cluster-admin bindings",
                section: "Initial Access",
                severity: ComplianceSeverity::Critical,
                remediation: "Remove cluster-admin bindings from non-system subjects.",
                autofix_rule_id: None,
                check: check_no_cluster_admin_binding,
            },
            ControlDef {
                id: "MITRE-T1078-2",
                title: "Valid Accounts: Wildcard RBAC permissions",
                section: "Initial Access",
                severity: ComplianceSeverity::Critical,
                remediation: "Replace wildcard RBAC rules with explicit permissions.",
                autofix_rule_id: None,
                check: check_no_wildcard_roles,
            },
            ControlDef {
                id: "MITRE-T1046-1",
                title: "Lateral Movement: Missing NetworkPolicy segmentation",
                section: "Lateral Movement",
                severity: ComplianceSeverity::Medium,
                remediation: "Define NetworkPolicies to isolate pod-to-pod traffic.",
                autofix_rule_id: None,
                check: check_namespace_netpol,
            },
            ControlDef {
                id: "MITRE-T1609-1",
                title: "Supply Chain: Mutable container image tags",
                section: "Execution",
                severity: ComplianceSeverity::Low,
                remediation: "Pin images to immutable tags or digests and avoid ':latest'.",
                autofix_rule_id: Some("image-pull-policy"),
                check: check_no_mutable_image_tags,
            },
        ],
    }
}

fn collect_workloads<'a>(
    snapshot: &'a ClusterSnapshot,
    namespace: Option<&str>,
) -> Vec<&'a ResourceRecord> {
    all_resources(snapshot)
        .into_iter()
        .filter(|rec| {
            matches!(
                rec.key.kind.kind.as_str(),
                "Pod" | "Deployment" | "StatefulSet" | "DaemonSet" | "Job" | "CronJob"
            ) && namespace.is_none_or(|ns| rec.key.namespace.as_deref() == Some(ns))
        })
        .collect()
}

fn collect_kind<'a>(
    snapshot: &'a ClusterSnapshot,
    kind: &str,
    namespace: Option<&str>,
) -> Vec<&'a ResourceRecord> {
    all_resources(snapshot)
        .into_iter()
        .filter(|rec| {
            rec.key.kind.kind.eq_ignore_ascii_case(kind)
                && namespace.is_none_or(|ns| rec.key.namespace.as_deref() == Some(ns))
        })
        .collect()
}

fn pod_spec(rec: &ResourceRecord) -> Option<&Value> {
    let json = rec.summary_json.as_ref()?;
    match rec.key.kind.kind.as_str() {
        "Pod" => json.get("spec"),
        "CronJob" => json_at(json, &["spec", "jobTemplate", "spec", "template", "spec"]),
        _ => json_at(json, &["spec", "template", "spec"]),
    }
}

fn containers(spec: &Value) -> Vec<&Value> {
    let mut out = Vec::new();
    for field in ["containers", "initContainers"] {
        if let Some(arr) = spec.get(field).and_then(Value::as_array) {
            out.extend(arr.iter());
        }
    }
    out
}

fn check_run_as_non_root(ctx: &EvalCtx<'_>) -> (usize, Vec<ObjectKey>) {
    let mut passed = 0usize;
    let mut failed = Vec::new();
    for rec in ctx.workloads {
        let Some(spec) = pod_spec(rec) else {
            continue;
        };
        let pod_non_root = json_bool(spec, &["securityContext", "runAsNonRoot"]).unwrap_or(false);
        let cs = containers(spec);
        let ok = !cs.is_empty()
            && cs.iter().all(|c| {
                json_bool(c, &["securityContext", "runAsNonRoot"]).unwrap_or(pod_non_root)
            });
        if ok {
            passed += 1;
        } else {
            failed.push(rec.key.clone());
        }
    }
    (passed, failed)
}

fn check_read_only_root_fs(ctx: &EvalCtx<'_>) -> (usize, Vec<ObjectKey>) {
    let mut passed = 0usize;
    let mut failed = Vec::new();
    for rec in ctx.workloads {
        let Some(spec) = pod_spec(rec) else {
            continue;
        };
        let cs = containers(spec);
        let ok = !cs.is_empty()
            && cs.iter().all(|c| {
                json_bool(c, &["securityContext", "readOnlyRootFilesystem"]) == Some(true)
            });
        if ok {
            passed += 1;
        } else {
            failed.push(rec.key.clone());
        }
    }
    (passed, failed)
}

fn check_not_privileged(ctx: &EvalCtx<'_>) -> (usize, Vec<ObjectKey>) {
    let mut passed = 0usize;
    let mut failed = Vec::new();
    for rec in ctx.workloads {
        let Some(spec) = pod_spec(rec) else {
            continue;
        };
        let is_priv = containers(spec)
            .iter()
            .any(|c| json_bool(c, &["securityContext", "privileged"]) == Some(true));
        if is_priv {
            failed.push(rec.key.clone());
        } else {
            passed += 1;
        }
    }
    (passed, failed)
}

fn check_no_priv_escalation(ctx: &EvalCtx<'_>) -> (usize, Vec<ObjectKey>) {
    let mut passed = 0usize;
    let mut failed = Vec::new();
    for rec in ctx.workloads {
        let Some(spec) = pod_spec(rec) else {
            continue;
        };
        let cs = containers(spec);
        let ok = !cs.is_empty()
            && cs.iter().all(|c| {
                json_bool(c, &["securityContext", "allowPrivilegeEscalation"]) == Some(false)
            });
        if ok {
            passed += 1;
        } else {
            failed.push(rec.key.clone());
        }
    }
    (passed, failed)
}

fn check_no_host_namespaces(ctx: &EvalCtx<'_>) -> (usize, Vec<ObjectKey>) {
    let mut passed = 0usize;
    let mut failed = Vec::new();
    for rec in ctx.workloads {
        let Some(spec) = pod_spec(rec) else {
            continue;
        };
        let uses_host = json_bool(spec, &["hostNetwork"]).unwrap_or(false)
            || json_bool(spec, &["hostPID"]).unwrap_or(false)
            || json_bool(spec, &["hostIPC"]).unwrap_or(false);
        if uses_host {
            failed.push(rec.key.clone());
        } else {
            passed += 1;
        }
    }
    (passed, failed)
}

fn check_no_host_path(ctx: &EvalCtx<'_>) -> (usize, Vec<ObjectKey>) {
    let mut passed = 0usize;
    let mut failed = Vec::new();
    for rec in ctx.workloads {
        let Some(spec) = pod_spec(rec) else {
            continue;
        };
        let has_host_path = spec
            .get("volumes")
            .and_then(Value::as_array)
            .is_some_and(|vols| vols.iter().any(|v| v.get("hostPath").is_some()));
        if has_host_path {
            failed.push(rec.key.clone());
        } else {
            passed += 1;
        }
    }
    (passed, failed)
}

fn check_no_dangerous_caps(ctx: &EvalCtx<'_>) -> (usize, Vec<ObjectKey>) {
    let mut passed = 0usize;
    let mut failed = Vec::new();
    for rec in ctx.workloads {
        let Some(spec) = pod_spec(rec) else {
            continue;
        };
        let bad = containers(spec).iter().any(|c| {
            json_at(c, &["securityContext", "capabilities", "add"])
                .and_then(Value::as_array)
                .is_some_and(|caps| {
                    caps.iter().filter_map(Value::as_str).any(|cap| {
                        matches!(
                            cap.to_ascii_uppercase().as_str(),
                            "ALL" | "SYS_ADMIN" | "NET_ADMIN" | "SYS_PTRACE" | "SYS_MODULE"
                        )
                    })
                })
        });
        if bad {
            failed.push(rec.key.clone());
        } else {
            passed += 1;
        }
    }
    (passed, failed)
}

fn check_namespace_netpol(ctx: &EvalCtx<'_>) -> (usize, Vec<ObjectKey>) {
    let mut passed = 0usize;
    let mut failed = Vec::new();
    let mut seen_ns = BTreeSet::new();
    for ns in ctx.namespaces {
        let name = ns.key.name.as_str();
        if matches!(name, "kube-system" | "kube-public" | "kube-node-lease") {
            continue;
        }
        seen_ns.insert(name);
        if ctx.ns_with_netpol.contains(name) {
            passed += 1;
        } else {
            failed.push(ns.key.clone());
        }
    }
    if seen_ns.is_empty() {
        let mut wk_by_ns: BTreeMap<&str, &ResourceRecord> = BTreeMap::new();
        for w in ctx.workloads {
            if let Some(ns) = w.key.namespace.as_deref()
                && !matches!(ns, "kube-system" | "kube-public" | "kube-node-lease")
            {
                wk_by_ns.entry(ns).or_insert(w);
            }
        }
        for (ns, sample) in wk_by_ns {
            if ctx.ns_with_netpol.contains(ns) {
                passed += 1;
            } else {
                failed.push(sample.key.clone());
            }
        }
    }
    (passed, failed)
}

fn check_sa_automount_disabled(ctx: &EvalCtx<'_>) -> (usize, Vec<ObjectKey>) {
    let mut passed = 0usize;
    let mut failed = Vec::new();
    for sa in ctx.service_accounts {
        let automount = sa
            .summary_json
            .as_ref()
            .and_then(|j| json_bool(j, &["automountServiceAccountToken"]))
            .unwrap_or(true);
        if automount {
            failed.push(sa.key.clone());
        } else {
            passed += 1;
        }
    }
    (passed, failed)
}

fn check_no_wildcard_roles(ctx: &EvalCtx<'_>) -> (usize, Vec<ObjectKey>) {
    let mut passed = 0usize;
    let mut failed = Vec::new();
    for role in ctx.cluster_roles.iter().chain(ctx.roles.iter()) {
        if role.key.name.starts_with("system:") || role.key.name == "cluster-admin" {
            continue;
        }
        let has_wildcard = role
            .summary_json
            .as_ref()
            .and_then(|j| j.get("rules"))
            .and_then(Value::as_array)
            .is_some_and(|rules| {
                rules.iter().any(|r| {
                    ["verbs", "resources", "apiGroups"].iter().any(|field| {
                        r.get(*field)
                            .and_then(Value::as_array)
                            .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("*")))
                    })
                })
            });
        if has_wildcard {
            failed.push(role.key.clone());
        } else {
            passed += 1;
        }
    }
    (passed, failed)
}

fn check_no_cluster_admin_binding(ctx: &EvalCtx<'_>) -> (usize, Vec<ObjectKey>) {
    let mut passed = 0usize;
    let mut failed = Vec::new();
    for binding in ctx
        .cluster_role_bindings
        .iter()
        .chain(ctx.role_bindings.iter())
    {
        let role_name = binding
            .summary_json
            .as_ref()
            .and_then(|j| json_str(j, &["roleRef", "name"]))
            .unwrap_or("");
        if role_name != "cluster-admin" {
            passed += 1;
            continue;
        }
        let non_system = binding
            .summary_json
            .as_ref()
            .and_then(|j| j.get("subjects"))
            .and_then(Value::as_array)
            .is_some_and(|subs| {
                subs.iter().any(|s| {
                    let name = s.get("name").and_then(Value::as_str).unwrap_or("");
                    !name.starts_with("system:")
                })
            });
        if non_system {
            failed.push(binding.key.clone());
        } else {
            passed += 1;
        }
    }
    (passed, failed)
}

fn check_resource_requests_limits(ctx: &EvalCtx<'_>) -> (usize, Vec<ObjectKey>) {
    let mut passed = 0usize;
    let mut failed = Vec::new();
    for rec in ctx.workloads {
        let Some(spec) = pod_spec(rec) else {
            continue;
        };
        let cs = containers(spec);
        let ok = !cs.is_empty()
            && cs.iter().all(|c| {
                json_at(c, &["resources", "requests", "cpu"]).is_some()
                    && json_at(c, &["resources", "requests", "memory"]).is_some()
                    && json_at(c, &["resources", "limits", "memory"]).is_some()
            });
        if ok {
            passed += 1;
        } else {
            failed.push(rec.key.clone());
        }
    }
    (passed, failed)
}

fn check_non_default_sa(ctx: &EvalCtx<'_>) -> (usize, Vec<ObjectKey>) {
    let mut passed = 0usize;
    let mut failed = Vec::new();
    for rec in ctx.workloads {
        let Some(spec) = pod_spec(rec) else {
            continue;
        };
        let sa = json_str(spec, &["serviceAccountName"])
            .or_else(|| json_str(spec, &["serviceAccount"]))
            .unwrap_or("default");
        if sa == "default" {
            failed.push(rec.key.clone());
        } else {
            passed += 1;
        }
    }
    (passed, failed)
}

fn check_no_secret_env_vars(ctx: &EvalCtx<'_>) -> (usize, Vec<ObjectKey>) {
    let mut passed = 0usize;
    let mut failed = Vec::new();
    for rec in ctx.workloads {
        let Some(spec) = pod_spec(rec) else {
            continue;
        };
        let uses_secret_env = containers(spec).iter().any(|c| {
            let env_hit = c.get("env").and_then(Value::as_array).is_some_and(|envs| {
                envs.iter()
                    .any(|e| json_at(e, &["valueFrom", "secretKeyRef"]).is_some())
            });
            let env_from_hit = c
                .get("envFrom")
                .and_then(Value::as_array)
                .is_some_and(|efs| efs.iter().any(|ef| ef.get("secretRef").is_some()));
            env_hit || env_from_hit
        });
        if uses_secret_env {
            failed.push(rec.key.clone());
        } else {
            passed += 1;
        }
    }
    (passed, failed)
}

fn check_not_default_namespace(ctx: &EvalCtx<'_>) -> (usize, Vec<ObjectKey>) {
    let mut passed = 0usize;
    let mut failed = Vec::new();
    for rec in ctx.workloads {
        if rec.key.namespace.as_deref() == Some("default") {
            failed.push(rec.key.clone());
        } else {
            passed += 1;
        }
    }
    (passed, failed)
}

fn check_no_mutable_image_tags(ctx: &EvalCtx<'_>) -> (usize, Vec<ObjectKey>) {
    let mut passed = 0usize;
    let mut failed = Vec::new();
    for rec in ctx.workloads {
        let Some(spec) = pod_spec(rec) else {
            continue;
        };
        let mutable = containers(spec).iter().any(|c| {
            let Some(img) = c.get("image").and_then(Value::as_str) else {
                return false;
            };
            is_mutable_image_ref(img) || effective_pull_policy(c, img) == "Always"
        });
        if mutable {
            failed.push(rec.key.clone());
        } else {
            passed += 1;
        }
    }
    (passed, failed)
}

fn render_compliance_sarif(
    framework: ComplianceFramework,
    controls: &[ComplianceControlResult],
) -> String {
    let rules: Vec<Value> = controls
        .iter()
        .map(|c| {
            json!({
                "id": c.control_id,
                "name": c.title,
                "shortDescription": { "text": c.title },
                "fullDescription": { "text": c.remediation },
                "properties": {
                    "framework": framework.slug(),
                    "section": c.section,
                    "severity": format!("{:?}", c.severity).to_ascii_lowercase(),
                }
            })
        })
        .collect();

    let mut results = Vec::new();
    for c in controls {
        let level = match c.severity {
            ComplianceSeverity::Critical | ComplianceSeverity::High => "error",
            ComplianceSeverity::Medium => "warning",
            ComplianceSeverity::Low => "note",
        };
        for target in &c.failed_resources {
            let uri = format!(
                "{}/{}/{}",
                target.namespace.as_deref().unwrap_or("_cluster"),
                target.kind.kind.to_ascii_lowercase(),
                target.name
            );
            results.push(json!({
                "ruleId": c.control_id,
                "level": level,
                "message": {
                    "text": format!("{}: {}", c.title, c.remediation)
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": uri }
                    }
                }]
            }));
        }
    }

    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "clustivo-compliance",
                    "informationUri": "https://github.com/clustivo/clustivo",
                    "rules": rules
                }
            },
            "results": results
        }]
    });
    serde_json::to_string_pretty(&sarif).unwrap_or_else(|_| "{}".to_owned())
}

/// Summary of workloads classified against Kubernetes Pod Security Standards (PSS).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PodSecurityProfileSummary {
    pub restricted_count: usize,
    pub baseline_only_count: usize,
    pub privileged_count: usize,
    pub missing_seccomp_count: usize,
    pub violations: Vec<(ObjectKey, &'static str)>,
}

/// Computes a resource-weighted compliance percentage across all controls in `scorecard`
/// (instead of strictly binary per-control pass/fail).
#[must_use]
pub fn weighted_compliance_score(scorecard: &ComplianceScorecard) -> f64 {
    let mut passed = 0usize;
    let mut total = 0usize;
    for c in &scorecard.controls {
        passed = passed.saturating_add(c.passed_count);
        total = total
            .saturating_add(c.passed_count)
            .saturating_add(c.failed_count);
    }
    if total == 0 {
        100.0
    } else {
        (passed as f64 / total as f64) * 100.0
    }
}

/// Classifies workloads into Kubernetes Pod Security Standards profiles (`Restricted`,
/// `Baseline`, `Privileged`) and tracks missing `seccompProfile`.
#[must_use]
pub fn evaluate_pod_security_profile(
    snapshot: &ClusterSnapshot,
    namespace: Option<&str>,
) -> PodSecurityProfileSummary {
    let mut summary = PodSecurityProfileSummary::default();
    for wl in collect_workloads(snapshot, namespace) {
        let Some(spec) = pod_spec(wl) else {
            continue;
        };
        let cs = containers(spec);
        let mut is_privileged = json_bool(spec, &["hostNetwork"]).unwrap_or(false)
            || json_bool(spec, &["hostPID"]).unwrap_or(false)
            || json_bool(spec, &["hostIPC"]).unwrap_or(false)
            || json_at(spec, &["volumes"])
                .and_then(Value::as_array)
                .is_some_and(|vols| vols.iter().any(|v| v.get("hostPath").is_some()));

        let pod_seccomp = json_str(spec, &["securityContext", "seccompProfile", "type"]);
        let pod_seccomp_ok = matches!(pod_seccomp, Some("RuntimeDefault" | "Localhost"));
        let pod_run_as_non_root =
            json_bool(spec, &["securityContext", "runAsNonRoot"]).unwrap_or(false);
        let mut any_missing_seccomp = false;
        let mut non_restricted = false;

        let mut all_containers = Vec::new();
        if let Some(inits) = json_at(spec, &["initContainers"]).and_then(Value::as_array) {
            all_containers.extend(inits.iter());
        }
        all_containers.extend(cs);

        if all_containers.is_empty() && !pod_seccomp_ok {
            any_missing_seccomp = true;
            non_restricted = true;
        }

        for c in all_containers {
            if json_bool(c, &["securityContext", "privileged"]).unwrap_or(false) {
                is_privileged = true;
            }
            if json_bool(c, &["securityContext", "allowPrivilegeEscalation"]).unwrap_or(true) {
                non_restricted = true;
            }
            let c_seccomp = json_str(c, &["securityContext", "seccompProfile", "type"]);
            if !(pod_seccomp_ok || matches!(c_seccomp, Some("RuntimeDefault" | "Localhost"))) {
                any_missing_seccomp = true;
                non_restricted = true;
            }
            let c_non_root =
                json_bool(c, &["securityContext", "runAsNonRoot"]).unwrap_or(pod_run_as_non_root);
            if !c_non_root {
                non_restricted = true;
            }
            let drops_all = json_at(c, &["securityContext", "capabilities", "drop"])
                .and_then(Value::as_array)
                .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("ALL")));
            if !drops_all {
                non_restricted = true;
            }
            if let Some(added) =
                json_at(c, &["securityContext", "capabilities", "add"]).and_then(Value::as_array)
                && added.iter().any(|v| {
                    v.as_str()
                        .is_some_and(|cap| !cap.eq_ignore_ascii_case("NET_BIND_SERVICE"))
                })
            {
                non_restricted = true;
            }
        }

        if any_missing_seccomp {
            summary.missing_seccomp_count += 1;
            summary.violations.push((wl.key.clone(), "missing-seccomp"));
        }
        if is_privileged {
            summary.privileged_count += 1;
            summary.violations.push((wl.key.clone(), "pss-privileged"));
        } else if non_restricted {
            summary.baseline_only_count += 1;
            summary
                .violations
                .push((wl.key.clone(), "pss-baseline-only"));
        } else {
            summary.restricted_count += 1;
        }
    }
    summary
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::{ClusterId, ResourceCategory, ResourceKindRef, ResourceUid};
    use std::sync::Arc;

    #[test]
    fn compliance_evaluates_pss_profiles_seccomp_and_weighted_score() {
        let mut snap = ClusterSnapshot {
            cluster_id: ClusterId::new("c1"),
            ..ClusterSnapshot::default()
        };
        let restricted = ResourceRecord {
            key: ObjectKey {
                cluster_id: ClusterId::new("c1"),
                kind: ResourceKindRef {
                    group: "apps".to_owned(),
                    version: "v1".to_owned(),
                    kind: "Deployment".to_owned(),
                    plural: "deployments".to_owned(),
                    namespaced: true,
                    category: ResourceCategory::Custom,
                    short_names: Vec::new(),
                },
                namespace: Some("app".to_owned()),
                name: "hardened".to_owned(),
                uid: ResourceUid::new("u1"),
            },
            summary_json: Some(Arc::new(json!({
                "spec": { "template": { "spec": {
                    "securityContext": { "seccompProfile": { "type": "RuntimeDefault" } },
                    "containers": [{
                        "name": "app",
                        "securityContext": {
                            "allowPrivilegeEscalation": false,
                            "capabilities": { "drop": ["ALL"] }
                        }
                    }]
                } } }
            }))),
            ..ResourceRecord::default()
        };
        let priv_dep = ResourceRecord {
            key: ObjectKey {
                name: "priv".to_owned(),
                uid: ResourceUid::new("u2"),
                ..restricted.key.clone()
            },
            summary_json: Some(Arc::new(json!({
                "spec": { "template": { "spec": {
                    "containers": [{ "name": "app", "securityContext": { "privileged": true } }]
                } } }
            }))),
            ..ResourceRecord::default()
        };
        let k = restricted.key.kind.canonical_key();
        snap.kind_records_mut(k).extend([restricted, priv_dep]);

        let pss = evaluate_pod_security_profile(&snap, None);
        assert_eq!(pss.restricted_count, 0);
        assert_eq!(pss.baseline_only_count, 1);
        assert_eq!(pss.privileged_count, 1);
        assert_eq!(pss.missing_seccomp_count, 1);

        let sc = evaluate_compliance_scorecard(&snap, ComplianceFramework::NsaCisa, None);
        let weighted = weighted_compliance_score(&sc);
        assert!(weighted > 0.0 && weighted < 100.0);
    }

    #[test]
    fn pss_catches_second_container_missing_seccomp_init_and_forbidden_caps() {
        let mut snap = ClusterSnapshot {
            cluster_id: ClusterId::new("c1"),
            ..ClusterSnapshot::default()
        };
        let mk_dep = |name: &str, spec: Value| ResourceRecord {
            key: ObjectKey {
                cluster_id: ClusterId::new("c1"),
                kind: ResourceKindRef {
                    group: "apps".to_owned(),
                    version: "v1".to_owned(),
                    kind: "Deployment".to_owned(),
                    plural: "deployments".to_owned(),
                    namespaced: true,
                    category: ResourceCategory::Custom,
                    short_names: Vec::new(),
                },
                namespace: Some("app".to_owned()),
                name: name.to_owned(),
                uid: ResourceUid::new(name),
            },
            summary_json: Some(Arc::new(
                json!({ "spec": { "template": { "spec": spec } } }),
            )),
            ..ResourceRecord::default()
        };
        // Container 1 has seccomp, container 2 does NOT (must NOT flip missing_seccomp back to false!).
        let d_mixed = mk_dep(
            "mixed",
            json!({
                "containers": [
                    {
                        "name": "c1",
                        "securityContext": {
                            "runAsNonRoot": true,
                            "allowPrivilegeEscalation": false,
                            "capabilities": { "drop": ["ALL"] },
                            "seccompProfile": { "type": "RuntimeDefault" }
                        }
                    },
                    {
                        "name": "c2",
                        "securityContext": {
                            "runAsNonRoot": true,
                            "allowPrivilegeEscalation": false,
                            "capabilities": { "drop": ["ALL"] }
                        }
                    }
                ]
            }),
        );
        // Adds forbidden cap SYS_TIME and omits runAsNonRoot.
        let d_cap = mk_dep(
            "bad-cap",
            json!({
                "securityContext": { "seccompProfile": { "type": "RuntimeDefault" } },
                "containers": [{
                    "name": "app",
                    "securityContext": {
                        "runAsNonRoot": true,
                        "allowPrivilegeEscalation": false,
                        "capabilities": { "drop": ["ALL"], "add": ["SYS_TIME"] }
                    }
                }]
            }),
        );
        // Valid Restricted (allows NET_BIND_SERVICE + RuntimeDefault + runAsNonRoot + drop ALL).
        let d_ok = mk_dep(
            "ok-restricted",
            json!({
                "securityContext": { "seccompProfile": { "type": "RuntimeDefault" }, "runAsNonRoot": true },
                "initContainers": [{
                    "name": "init",
                    "securityContext": {
                        "allowPrivilegeEscalation": false,
                        "capabilities": { "drop": ["ALL"] }
                    }
                }],
                "containers": [{
                    "name": "app",
                    "securityContext": {
                        "allowPrivilegeEscalation": false,
                        "capabilities": { "drop": ["ALL"], "add": ["NET_BIND_SERVICE"] }
                    }
                }]
            }),
        );
        let k = d_mixed.key.kind.canonical_key();
        snap.kind_records_mut(k).extend([d_mixed, d_cap, d_ok]);

        let pss = evaluate_pod_security_profile(&snap, None);
        assert_eq!(pss.missing_seccomp_count, 1);
        assert_eq!(pss.restricted_count, 1);
        assert_eq!(pss.baseline_only_count, 2);
    }
}

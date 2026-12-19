//! Pure-Rust Cloud IAM <-> Kubernetes RBAC Analyzer (`F-13.5`).
//!
//! Parses and correlates:
//! - AWS EKS IRSA (`eks.amazonaws.com/role-arn`)
//! - AWS EKS Pod Identity (`PodIdentityAssociation` CRDs & annotations)
//! - AWS `kube-system/aws-auth` ConfigMap (`mapRoles` & `mapUsers`)
//! - GCP GKE Workload Identity Federation (`iam.gke.io/gcp-service-account`)
//! - Azure AKS Workload Identity (`azure.workload.identity/client-id`)
//!
//! Correlates every cloud identity with ServiceAccounts, Pods, and RBAC bindings to surface
//! over-privileged (`cluster-admin`, `system:masters`, wildcard RBAC) or misconfigured links.

use std::collections::{BTreeMap, HashMap};

use clustivo_types::{
    CloudIamBinding, CloudIamProvider, CloudIamReport, ClusterSnapshot, RbacSubjectKind,
    RbacSubjectNode, ResourceRecord,
};
use serde_json::Value;

use crate::helpers::{json_at, json_bool, json_str, resources_of_kind};
use crate::rbac::build_rbac_subject_tree;

/// Analyzes Cloud IAM <-> Kubernetes RBAC mappings across a [`ClusterSnapshot`].
#[must_use]
pub fn analyze_cloud_iam(snapshot: &ClusterSnapshot, now_epoch_ms: i64) -> CloudIamReport {
    let rbac_tree = build_rbac_subject_tree(snapshot);
    let pods = resources_of_kind(snapshot, "Pod");
    let service_accounts = resources_of_kind(snapshot, "ServiceAccount");

    // Index RBAC subjects by (kind, namespace, name)
    let mut rbac_by_sa: HashMap<(String, String), &RbacSubjectNode> = HashMap::new();
    let mut rbac_by_user: HashMap<String, &RbacSubjectNode> = HashMap::new();
    let mut rbac_by_group: HashMap<String, &RbacSubjectNode> = HashMap::new();

    for subj in &rbac_tree.subjects {
        match subj.kind {
            RbacSubjectKind::ServiceAccount => {
                let ns = subj
                    .namespace
                    .clone()
                    .unwrap_or_else(|| "default".to_owned());
                rbac_by_sa.insert((ns, subj.name.clone()), subj);
            }
            RbacSubjectKind::User => {
                rbac_by_user.insert(subj.name.clone(), subj);
            }
            RbacSubjectKind::Group => {
                rbac_by_group.insert(subj.name.clone(), subj);
            }
        }
    }

    // Index Pods by (namespace, serviceAccountName)
    let mut pods_by_sa: HashMap<(String, String), Vec<&ResourceRecord>> = HashMap::new();
    for pod in &pods {
        let ns = pod
            .key
            .namespace
            .clone()
            .unwrap_or_else(|| "default".to_owned());
        let sa_name = pod
            .summary_json
            .as_ref()
            .and_then(|j| {
                json_str(j, &["spec", "serviceAccountName"])
                    .or_else(|| json_str(j, &["spec", "serviceAccount"]))
            })
            .unwrap_or("default")
            .to_owned();
        pods_by_sa.entry((ns, sa_name)).or_default().push(*pod);
    }

    let mut bindings: Vec<CloudIamBinding> = Vec::new();

    // 1. ServiceAccount annotations: AWS IRSA, AWS Pod Identity, GCP WIF, Azure Workload Identity
    for sa in &service_accounts {
        let ns = sa
            .key
            .namespace
            .clone()
            .unwrap_or_else(|| "default".to_owned());
        let sa_pods = pods_by_sa
            .get(&(ns.clone(), sa.key.name.clone()))
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let (k8s_roles, has_cluster_admin, has_wildcard) =
            summarize_sa_rbac(rbac_by_sa.get(&(ns.clone(), sa.key.name.clone())).copied());

        // AWS EKS IRSA
        if let Some(role_arn) = sa.annotations.get("eks.amazonaws.com/role-arn") {
            let mut warnings = Vec::new();
            if !is_valid_aws_iam_arn(role_arn) {
                warnings.push("Malformed AWS IAM Role ARN".to_owned());
            }
            if looks_overprivileged_aws_role(role_arn) {
                warnings.push("Cloud IAM role name suggests broad admin privileges".to_owned());
            }
            if sa.key.name == "default" {
                warnings.push(
                    "Attached to 'default' ServiceAccount (every pod without an explicit SA inherits this IAM role)".to_owned(),
                );
            }
            if has_cluster_admin {
                warnings.push("ServiceAccount also holds Kubernetes cluster-admin".to_owned());
            } else if has_wildcard {
                warnings.push("ServiceAccount holds wildcard RBAC permissions".to_owned());
            }
            if sa
                .summary_json
                .as_ref()
                .and_then(|j| json_bool(j, &["automountServiceAccountToken"]))
                == Some(false)
            {
                warnings.push(
                    "automountServiceAccountToken=false on ServiceAccount may block IRSA projected tokens".to_owned(),
                );
            }
            if !sa_pods.is_empty() {
                warnings.push(format!("Used by {} pod(s)", sa_pods.len()));
            }
            bindings.push(CloudIamBinding {
                provider: CloudIamProvider::AwsIrsa,
                namespace: Some(ns.clone()),
                service_account: sa.key.name.clone(),
                cloud_identity: role_arn.clone(),
                k8s_roles: k8s_roles.clone(),
                has_cluster_admin,
                notes: join_notes(warnings),
            });
        }

        // AWS EKS Pod Identity (annotation form)
        if let Some(role_arn) = sa
            .annotations
            .get("eks.amazonaws.com/pod-identity-role-arn")
            .or_else(|| {
                sa.annotations
                    .get("pod-identity.eks.amazonaws.com/role-arn")
            })
        {
            let mut warnings = Vec::new();
            if !is_valid_aws_iam_arn(role_arn) {
                warnings.push("Malformed AWS IAM Role ARN".to_owned());
            }
            if sa.key.name == "default" {
                warnings.push("Attached to 'default' ServiceAccount".to_owned());
            }
            if has_cluster_admin {
                warnings.push("ServiceAccount also holds Kubernetes cluster-admin".to_owned());
            }
            if !sa_pods.is_empty() {
                warnings.push(format!("Used by {} pod(s)", sa_pods.len()));
            }
            bindings.push(CloudIamBinding {
                provider: CloudIamProvider::AwsPodIdentity,
                namespace: Some(ns.clone()),
                service_account: sa.key.name.clone(),
                cloud_identity: role_arn.clone(),
                k8s_roles: k8s_roles.clone(),
                has_cluster_admin,
                notes: join_notes(warnings),
            });
        }

        // GCP GKE Workload Identity Federation
        if let Some(gcp_sa) = sa.annotations.get("iam.gke.io/gcp-service-account") {
            let mut warnings = Vec::new();
            if !is_valid_gcp_sa_email(gcp_sa) {
                warnings.push(
                    "Invalid GCP Service Account email (expected *@*.iam.gserviceaccount.com)"
                        .to_owned(),
                );
            }
            if sa.key.name == "default" {
                warnings.push("Attached to 'default' ServiceAccount".to_owned());
            }
            if has_cluster_admin {
                warnings.push("ServiceAccount also holds Kubernetes cluster-admin".to_owned());
            } else if has_wildcard {
                warnings.push("ServiceAccount holds wildcard RBAC permissions".to_owned());
            }
            if !sa_pods.is_empty() {
                warnings.push(format!("Used by {} pod(s)", sa_pods.len()));
            }
            bindings.push(CloudIamBinding {
                provider: CloudIamProvider::GcpWorkloadIdentity,
                namespace: Some(ns.clone()),
                service_account: sa.key.name.clone(),
                cloud_identity: gcp_sa.clone(),
                k8s_roles: k8s_roles.clone(),
                has_cluster_admin,
                notes: join_notes(warnings),
            });
        }

        // Azure AKS Workload Identity
        if let Some(client_id) = sa.annotations.get("azure.workload.identity/client-id") {
            let mut warnings = Vec::new();
            if !is_valid_uuid(client_id) {
                warnings.push("Malformed Azure client-id UUID".to_owned());
            }
            if sa.key.name == "default" {
                warnings.push("Attached to 'default' ServiceAccount".to_owned());
            }
            if has_cluster_admin {
                warnings.push("ServiceAccount also holds Kubernetes cluster-admin".to_owned());
            } else if has_wildcard {
                warnings.push("ServiceAccount holds wildcard RBAC permissions".to_owned());
            }
            let pods_missing_label = sa_pods
                .iter()
                .filter(|p| {
                    p.labels
                        .get("azure.workload.identity/use")
                        .map(String::as_str)
                        != Some("true")
                })
                .count();
            if pods_missing_label > 0 {
                warnings.push(format!(
                    "{pods_missing_label} pod(s) using this SA are missing label azure.workload.identity/use=true"
                ));
            }
            let cloud_identity = match sa.annotations.get("azure.workload.identity/tenant-id") {
                Some(tenant) if !tenant.is_empty() => format!("{client_id} (tenant: {tenant})"),
                _ => client_id.clone(),
            };
            bindings.push(CloudIamBinding {
                provider: CloudIamProvider::AzureWorkloadIdentity,
                namespace: Some(ns.clone()),
                service_account: sa.key.name.clone(),
                cloud_identity,
                k8s_roles,
                has_cluster_admin,
                notes: join_notes(warnings),
            });
        }
    }

    // 2. AWS EKS PodIdentityAssociation CRDs (ACK / EKS controller)
    for pia in resources_of_kind(snapshot, "PodIdentityAssociation") {
        let Some(j) = pia.summary_json.as_ref() else {
            continue;
        };
        let ns = json_str(j, &["spec", "namespace"])
            .or(pia.key.namespace.as_deref())
            .unwrap_or("default")
            .to_owned();
        let sa_name = json_str(j, &["spec", "serviceAccount"])
            .unwrap_or("default")
            .to_owned();
        let Some(role_arn) =
            json_str(j, &["spec", "roleARN"]).or_else(|| json_str(j, &["spec", "roleArn"]))
        else {
            continue;
        };
        let (k8s_roles, has_cluster_admin, has_wildcard) =
            summarize_sa_rbac(rbac_by_sa.get(&(ns.clone(), sa_name.clone())).copied());
        let mut warnings = Vec::new();
        if !is_valid_aws_iam_arn(role_arn) {
            warnings.push("Malformed AWS IAM Role ARN".to_owned());
        }
        if sa_name == "default" {
            warnings.push("Bound to 'default' ServiceAccount".to_owned());
        }
        if has_cluster_admin {
            warnings.push("ServiceAccount also holds Kubernetes cluster-admin".to_owned());
        } else if has_wildcard {
            warnings.push("ServiceAccount holds wildcard RBAC permissions".to_owned());
        }
        bindings.push(CloudIamBinding {
            provider: CloudIamProvider::AwsPodIdentity,
            namespace: Some(ns),
            service_account: sa_name,
            cloud_identity: role_arn.to_owned(),
            k8s_roles,
            has_cluster_admin,
            notes: join_notes(warnings),
        });
    }

    // 3. AWS EKS `kube-system/aws-auth` ConfigMap (`mapRoles` & `mapUsers`)
    for cm in resources_of_kind(snapshot, "ConfigMap") {
        if cm.key.name != "aws-auth" || cm.key.namespace.as_deref() != Some("kube-system") {
            continue;
        }
        let Some(data) = cm
            .summary_json
            .as_ref()
            .and_then(|j| json_at(j, &["data"]))
            .and_then(Value::as_object)
        else {
            continue;
        };

        for (field, arn_key) in [("mapRoles", "rolearn"), ("mapUsers", "userarn")] {
            let Some(yaml_text) = data.get(field).and_then(Value::as_str) else {
                continue;
            };
            for entry in parse_aws_auth_yaml_list(yaml_text, arn_key) {
                let mut k8s_roles = Vec::new();
                let mut has_cluster_admin = entry.groups.iter().any(|g| g == "system:masters");

                // Correlate username & groups against RBAC subject tree
                if let Some(u_node) = rbac_by_user.get(&entry.username) {
                    if u_node.has_cluster_admin {
                        has_cluster_admin = true;
                    }
                    for b in &u_node.bindings {
                        k8s_roles.push(format!("{}/{}", b.role_kind, b.role_name));
                    }
                }
                for grp in &entry.groups {
                    k8s_roles.push(format!("Group/{grp}"));
                    if let Some(g_node) = rbac_by_group.get(grp) {
                        if g_node.has_cluster_admin {
                            has_cluster_admin = true;
                        }
                        for b in &g_node.bindings {
                            k8s_roles.push(format!("{}/{}", b.role_kind, b.role_name));
                        }
                    }
                }
                k8s_roles.sort();
                k8s_roles.dedup();

                let mut warnings = Vec::new();
                if entry.groups.iter().any(|g| g == "system:masters") {
                    warnings.push(
                        "Mapped to system:masters in aws-auth (bypasses RBAC with full cluster-admin)".to_owned(),
                    );
                }
                if !is_valid_aws_iam_arn(&entry.arn) {
                    warnings.push("Malformed AWS IAM ARN in aws-auth".to_owned());
                }
                if field == "mapUsers" {
                    warnings.push(
                        "Direct IAM User mapping in aws-auth (prefer IAM Roles or EKS Access Entries)".to_owned(),
                    );
                }

                bindings.push(CloudIamBinding {
                    provider: CloudIamProvider::AwsAuthConfigMap,
                    namespace: Some("kube-system".to_owned()),
                    service_account: if entry.username.is_empty() {
                        "(aws-auth)".to_owned()
                    } else {
                        entry.username
                    },
                    cloud_identity: entry.arn,
                    k8s_roles,
                    has_cluster_admin,
                    notes: join_notes(warnings),
                });
            }
        }
    }

    // Deterministic ordering: cluster-admin first, then provider, namespace, service account
    bindings.sort_by(|a, b| {
        b.has_cluster_admin
            .cmp(&a.has_cluster_admin)
            .then_with(|| provider_rank(a.provider).cmp(&provider_rank(b.provider)))
            .then_with(|| a.namespace.cmp(&b.namespace))
            .then_with(|| a.service_account.cmp(&b.service_account))
            .then_with(|| a.cloud_identity.cmp(&b.cloud_identity))
    });

    CloudIamReport {
        cluster_id: snapshot.cluster_id.clone(),
        bindings,
        scanned_at_epoch_ms: now_epoch_ms,
    }
}

/// Counts bindings by provider for dashboard summaries.
#[must_use]
pub fn summarize_cloud_iam_by_provider(report: &CloudIamReport) -> BTreeMap<&'static str, usize> {
    let mut counts = BTreeMap::new();
    for b in &report.bindings {
        let label = match b.provider {
            CloudIamProvider::AwsIrsa => "AWS EKS IRSA",
            CloudIamProvider::AwsPodIdentity => "AWS EKS Pod Identity",
            CloudIamProvider::AwsAuthConfigMap => "AWS aws-auth",
            CloudIamProvider::GcpWorkloadIdentity => "GCP Workload Identity",
            CloudIamProvider::AzureWorkloadIdentity => "Azure Workload Identity",
        };
        *counts.entry(label).or_insert(0) += 1;
    }
    counts
}

fn summarize_sa_rbac(node: Option<&RbacSubjectNode>) -> (Vec<String>, bool, bool) {
    let Some(n) = node else {
        return (Vec::new(), false, false);
    };
    let mut roles: Vec<String> = n
        .bindings
        .iter()
        .map(|b| format!("{}/{}", b.role_kind, b.role_name))
        .collect();
    roles.sort();
    roles.dedup();
    let has_wildcard = n
        .bindings
        .iter()
        .any(|b| b.rules.iter().any(|r| r.is_wildcard));
    (roles, n.has_cluster_admin, has_wildcard)
}

#[derive(Debug, Default)]
struct AwsAuthEntry {
    arn: String,
    username: String,
    groups: Vec<String>,
}

/// Pure-Rust minimal YAML list parser for `aws-auth` `mapRoles` / `mapUsers` blocks.
fn parse_aws_auth_yaml_list(yaml: &str, arn_key: &str) -> Vec<AwsAuthEntry> {
    let mut entries: Vec<AwsAuthEntry> = Vec::new();
    let mut current: Option<AwsAuthEntry> = None;
    let mut in_groups = false;

    for raw_line in yaml.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }

        if let Some(after_dash) = line.strip_prefix('-') {
            let trimmed = after_dash.trim();
            let starts_new_entry = trimmed.starts_with("rolearn:")
                || trimmed.starts_with("userarn:")
                || trimmed.starts_with("username:")
                || trimmed.starts_with("groups:")
                || trimmed.contains(": ");
            if in_groups && !starts_new_entry {
                if let Some(cur) = current.as_mut() {
                    let g = unquote(trimmed);
                    if !g.is_empty() {
                        cur.groups.push(g);
                    }
                }
                continue;
            }

            // Starts a new mapping item (e.g. `- rolearn: arn:...`)
            if let Some(prev) = current.take()
                && !prev.arn.is_empty()
            {
                entries.push(prev);
            }
            in_groups = false;
            let mut next = AwsAuthEntry::default();
            apply_aws_auth_kv(&mut next, trimmed, arn_key, &mut in_groups);
            current = Some(next);
            continue;
        }

        if let Some(cur) = current.as_mut() {
            apply_aws_auth_kv(cur, line, arn_key, &mut in_groups);
        }
    }

    if let Some(last) = current
        && !last.arn.is_empty()
    {
        entries.push(last);
    }

    entries
}

fn apply_aws_auth_kv(entry: &mut AwsAuthEntry, line: &str, arn_key: &str, in_groups: &mut bool) {
    let Some((k, v)) = line.split_once(':') else {
        return;
    };
    let key = k.trim();
    let val = v.trim();

    if key.eq_ignore_ascii_case(arn_key)
        || key.eq_ignore_ascii_case("rolearn")
        || key.eq_ignore_ascii_case("userarn")
    {
        entry.arn = unquote(val);
        *in_groups = false;
    } else if key.eq_ignore_ascii_case("username") {
        entry.username = unquote(val);
        *in_groups = false;
    } else if key.eq_ignore_ascii_case("groups") {
        *in_groups = true;
        // Support inline YAML sequence: `groups: ["system:masters", "dev"]`
        if val.starts_with('[') && val.ends_with(']') {
            let inner = &val[1..val.len() - 1];
            for item in inner.split(',') {
                let g = unquote(item.trim());
                if !g.is_empty() {
                    entry.groups.push(g);
                }
            }
            *in_groups = false;
        }
    } else {
        *in_groups = false;
    }
}

fn unquote(s: &str) -> String {
    let t = s.trim();
    if (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
        || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
    {
        t[1..t.len() - 1].to_owned()
    } else {
        t.to_owned()
    }
}

fn is_valid_aws_iam_arn(arn: &str) -> bool {
    let parts: Vec<&str> = arn.trim().split(':').collect();
    if parts.len() < 6 {
        return false;
    }
    let partition_ok = matches!(parts[1], "aws" | "aws-cn" | "aws-us-gov");
    let account_ok = parts[4].len() == 12 && parts[4].bytes().all(|b| b.is_ascii_digit());
    let resource_ok = parts[5].starts_with("role/")
        || parts[5].starts_with("user/")
        || parts[5].starts_with("assumed-role/");
    parts[0] == "arn" && partition_ok && parts[2] == "iam" && account_ok && resource_ok
}

fn looks_overprivileged_aws_role(arn: &str) -> bool {
    let lower = arn.to_ascii_lowercase();
    lower.contains("administrator")
        || lower.contains("poweruser")
        || lower.ends_with("/admin")
        || lower.contains("-admin")
        || lower.contains("fullaccess")
}

fn is_valid_gcp_sa_email(email: &str) -> bool {
    let trimmed = email.trim();
    let Some((user, domain)) = trimmed.split_once('@') else {
        return false;
    };
    !user.is_empty()
        && (domain.ends_with(".iam.gserviceaccount.com")
            || domain == "developer.gserviceaccount.com"
            || domain == "cloudservices.gserviceaccount.com")
}

fn is_valid_uuid(s: &str) -> bool {
    let bytes = s.trim().as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (idx, b) in bytes.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if *b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn join_notes(notes: Vec<String>) -> Option<String> {
    if notes.is_empty() {
        None
    } else {
        Some(notes.join("; "))
    }
}

const fn provider_rank(p: CloudIamProvider) -> u8 {
    match p {
        CloudIamProvider::AwsAuthConfigMap => 0,
        CloudIamProvider::AwsIrsa => 1,
        CloudIamProvider::AwsPodIdentity => 2,
        CloudIamProvider::GcpWorkloadIdentity => 3,
        CloudIamProvider::AzureWorkloadIdentity => 4,
    }
}

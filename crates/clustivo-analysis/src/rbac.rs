//! Effective RBAC permissions graph builder (`User` / `Group` / `ServiceAccount`
//! -> `RoleBinding` / `ClusterRoleBinding` -> `Role` / `ClusterRole` -> Rules),
//! plus reverse "Who can?" lookup and privilege-escalation risk detection.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use clustivo_types::{
    ClusterSnapshot, RbacBindingEntry, RbacRuleEntry, RbacSubjectKind, RbacSubjectNode,
    RbacSubjectTree, ResourceRecord,
};
use serde_json::Value;

use crate::helpers::{LabelSelectorIndex, json_str, resources_of_kind};

/// Reverse RBAC lookup match answering "Who can `<verb>` `<resource>`?".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RbacPermissionMatch {
    pub subject_kind: RbacSubjectKind,
    pub subject_name: String,
    pub subject_namespace: Option<String>,
    pub via_binding: String,
    pub via_role: String,
    pub scope_namespace: Option<String>,
}

/// Escalation / over-privilege risk identified inside an [`RbacSubjectTree`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RbacRiskFinding {
    pub subject_kind: RbacSubjectKind,
    pub subject_name: String,
    pub subject_namespace: Option<String>,
    pub risk_code: &'static str,
    pub summary: String,
}

/// Builds the effective RBAC subject tree from Roles, ClusterRoles, RoleBindings, and ClusterRoleBindings.
#[must_use]
pub fn build_rbac_subject_tree(snapshot: &ClusterSnapshot) -> RbacSubjectTree {
    let roles = resources_of_kind(snapshot, "Role");
    let cluster_roles = resources_of_kind(snapshot, "ClusterRole");
    let role_bindings = resources_of_kind(snapshot, "RoleBinding");
    let cluster_role_bindings = resources_of_kind(snapshot, "ClusterRoleBinding");

    // Index roles by (Option<ns>, kind, name) -> Arc<[RbacRuleEntry]> for O(1) sharing across subjects.
    let mut role_rules: HashMap<(Option<String>, String, String), Arc<[RbacRuleEntry]>> =
        HashMap::new();
    let mut aggregated_cluster_roles: Vec<&ResourceRecord> = Vec::new();
    for r in roles.into_iter().chain(cluster_roles.iter().copied()) {
        let ns_key = if r.key.kind.kind == "Role" {
            r.key.namespace.clone()
        } else {
            None
        };
        let rules = extract_rules(r);
        if r.key.kind.kind == "ClusterRole"
            && rules.is_empty()
            && r.summary_json
                .as_ref()
                .and_then(|j| j.pointer("/aggregationRule/clusterRoleSelectors"))
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
        {
            aggregated_cluster_roles.push(r);
        }
        role_rules.insert(
            (ns_key, r.key.kind.kind.clone(), r.key.name.clone()),
            rules.into(),
        );
    }

    // Fold rules from matching label-selected ClusterRoles into aggregated ClusterRoles
    // whose compiled `rules` list is empty in the snapshot.
    // Pre-parse selectors once per aggregated ClusterRole and look up candidates by `&str`.
    let rules_by_cluster_role_name: HashMap<&str, Arc<[RbacRuleEntry]>> = cluster_roles
        .iter()
        .filter_map(|r| {
            let key = (None, "ClusterRole".to_owned(), r.key.name.clone());
            role_rules
                .get(&key)
                .map(|rules| (r.key.name.as_str(), Arc::clone(rules)))
        })
        .collect();
    let cr_label_index = (!aggregated_cluster_roles.is_empty()).then(|| {
        let mut index = LabelSelectorIndex::new();
        for (pos, candidate) in cluster_roles.iter().enumerate() {
            index.insert_labels(pos, &candidate.labels);
        }
        index
    });
    for agg in aggregated_cluster_roles {
        let Some(raw_selectors) = agg
            .summary_json
            .as_ref()
            .and_then(|j| j.pointer("/aggregationRule/clusterRoleSelectors"))
            .and_then(Value::as_array)
        else {
            continue;
        };
        let parsed_selectors: Vec<crate::helpers::LabelSelectorSpec> = raw_selectors
            .iter()
            .filter_map(crate::helpers::LabelSelectorSpec::from_k8s_selector_json)
            .collect();
        if parsed_selectors.is_empty() {
            continue;
        }
        let mut merged_rules = Vec::new();
        let indexed_candidates: Option<BTreeSet<usize>> =
            cr_label_index.as_ref().and_then(|index| {
                let mut set = BTreeSet::new();
                for spec in &parsed_selectors {
                    let cands = index.candidates(spec)?;
                    set.extend(cands.iter().copied());
                }
                Some(set)
            });
        if let Some(cands) = indexed_candidates {
            for pos in cands {
                let candidate = cluster_roles[pos];
                if candidate.key.name == agg.key.name {
                    continue;
                }
                if parsed_selectors
                    .iter()
                    .any(|spec| spec.matches(&candidate.labels))
                    && let Some(cand_rules) =
                        rules_by_cluster_role_name.get(candidate.key.name.as_str())
                {
                    merged_rules.extend(cand_rules.iter().cloned());
                }
            }
        } else {
            for candidate in &cluster_roles {
                if candidate.key.name == agg.key.name {
                    continue;
                }
                if parsed_selectors
                    .iter()
                    .any(|spec| spec.matches(&candidate.labels))
                    && let Some(cand_rules) =
                        rules_by_cluster_role_name.get(candidate.key.name.as_str())
                {
                    merged_rules.extend(cand_rules.iter().cloned());
                }
            }
        }
        if !merged_rules.is_empty() {
            role_rules.insert(
                (None, "ClusterRole".to_owned(), agg.key.name.clone()),
                merged_rules.into(),
            );
        }
    }

    let mut subjects_map: BTreeMap<(u8, Option<String>, String), RbacSubjectNode> = BTreeMap::new();

    for binding in role_bindings.into_iter().chain(cluster_role_bindings) {
        let Some(j) = binding.summary_json.as_ref() else {
            continue;
        };
        let Some(role_kind) = json_str(j, &["roleRef", "kind"]) else {
            continue;
        };
        let Some(role_name) = json_str(j, &["roleRef", "name"]) else {
            continue;
        };
        let Some(subjects) = j.get("subjects").and_then(Value::as_array) else {
            continue;
        };

        let role_ns = if role_kind == "Role" {
            binding.key.namespace.clone()
        } else {
            None
        };
        let rules_opt = role_rules.get(&(role_ns, role_kind.to_owned(), role_name.to_owned()));
        let grants_cluster_admin =
            role_name == "cluster-admin" && binding.key.kind.kind == "ClusterRoleBinding";

        for s in subjects {
            let kind = match s.get("kind").and_then(Value::as_str) {
                Some("User") => RbacSubjectKind::User,
                Some("Group") => RbacSubjectKind::Group,
                Some("ServiceAccount") => RbacSubjectKind::ServiceAccount,
                _ => continue,
            };
            let Some(name) = s.get("name").and_then(Value::as_str) else {
                continue;
            };
            let ns = s
                .get("namespace")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| {
                    if kind == RbacSubjectKind::ServiceAccount {
                        binding.key.namespace.clone()
                    } else {
                        None
                    }
                });

            let kind_rank = match kind {
                RbacSubjectKind::User => 0u8,
                RbacSubjectKind::Group => 1u8,
                RbacSubjectKind::ServiceAccount => 2u8,
            };
            let entry = subjects_map
                .entry((kind_rank, ns.clone(), name.to_owned()))
                .or_insert_with(|| RbacSubjectNode {
                    kind,
                    name: name.to_owned(),
                    namespace: ns,
                    has_cluster_admin: false,
                    bindings: Vec::new(),
                });

            if grants_cluster_admin {
                entry.has_cluster_admin = true;
            }
            let rules = rules_opt.map(Arc::clone).unwrap_or_else(|| Arc::from([]));
            entry.bindings.push(RbacBindingEntry {
                binding_name: binding.key.name.clone(),
                binding_namespace: binding.key.namespace.clone(),
                role_kind: role_kind.to_owned(),
                role_name: role_name.to_owned(),
                rules,
            });
        }
    }

    let mut subjects: Vec<RbacSubjectNode> = subjects_map.into_values().collect();
    for s in &mut subjects {
        s.bindings.sort_by(|a, b| {
            a.binding_namespace
                .cmp(&b.binding_namespace)
                .then_with(|| a.binding_name.cmp(&b.binding_name))
        });
    }

    RbacSubjectTree {
        cluster_id: snapshot.cluster_id.clone(),
        subjects,
    }
}

/// Answers "Who can `<verb>` `<resource>` (in optional `namespace`)?" directly from role/binding
/// indexes without cloning every rule list into a full [`RbacSubjectTree`].
#[must_use]
pub fn who_can(
    snapshot: &ClusterSnapshot,
    verb: &str,
    resource: &str,
    namespace: Option<&str>,
) -> Vec<RbacPermissionMatch> {
    let roles = resources_of_kind(snapshot, "Role");
    let cluster_roles = resources_of_kind(snapshot, "ClusterRole");
    let role_bindings = resources_of_kind(snapshot, "RoleBinding");
    let cluster_role_bindings = resources_of_kind(snapshot, "ClusterRoleBinding");

    // Pre-index roles by (Option<&str>, &str, &str) -> Vec<RbacRuleEntry> without duplicating per subject.
    let mut role_rules: HashMap<(Option<&str>, &str, &str), Vec<RbacRuleEntry>> = HashMap::new();
    for r in roles.into_iter().chain(cluster_roles) {
        let ns_key = if r.key.kind.kind == "Role" {
            r.key.namespace.as_deref()
        } else {
            None
        };
        role_rules.insert(
            (ns_key, r.key.kind.kind.as_str(), r.key.name.as_str()),
            extract_rules(r),
        );
    }

    // Collect matches keyed for deterministic ordering matching `build_rbac_subject_tree`.
    type MatchSortKey = (u8, Option<String>, String, Option<String>, String);
    let mut keyed_matches: Vec<(MatchSortKey, RbacPermissionMatch)> = Vec::new();

    for binding in role_bindings.into_iter().chain(cluster_role_bindings) {
        let binding_ns = binding.key.namespace.as_deref();
        let scope_ok = match (namespace, binding_ns) {
            (Some(req_ns), Some(b_ns)) => req_ns == b_ns,
            (None, _) | (_, None) => true,
        };
        if !scope_ok {
            continue;
        }
        let Some(j) = binding.summary_json.as_ref() else {
            continue;
        };
        let Some(role_kind) = json_str(j, &["roleRef", "kind"]) else {
            continue;
        };
        let Some(role_name) = json_str(j, &["roleRef", "name"]) else {
            continue;
        };
        let Some(subjects) = j.get("subjects").and_then(Value::as_array) else {
            continue;
        };

        let binding_grants_cluster_admin =
            role_name == "cluster-admin" && binding.key.kind.kind == "ClusterRoleBinding";
        let via_role = if binding_grants_cluster_admin {
            format!("{role_kind}/{role_name}")
        } else {
            let role_ns = if role_kind == "Role" {
                binding_ns
            } else {
                None
            };
            let Some(rules) = role_rules.get(&(role_ns, role_kind, role_name)) else {
                continue;
            };
            let mut matched_unrestricted = false;
            let mut matched_resource_names: Vec<&str> = Vec::new();
            for r in rules {
                let verb_ok = r
                    .verbs
                    .iter()
                    .any(|v| v == "*" || v.eq_ignore_ascii_case(verb));
                let res_ok = r
                    .resources
                    .iter()
                    .any(|res| rbac_resource_matches(res, resource));
                if verb_ok && res_ok {
                    if r.resource_names.is_empty() {
                        matched_unrestricted = true;
                        break;
                    }
                    for rn in &r.resource_names {
                        if !matched_resource_names.contains(&rn.as_str()) {
                            matched_resource_names.push(rn.as_str());
                        }
                    }
                }
            }
            if matched_unrestricted {
                format!("{role_kind}/{role_name}")
            } else if !matched_resource_names.is_empty() {
                format!(
                    "{role_kind}/{role_name} (only: {})",
                    matched_resource_names.join(",")
                )
            } else {
                continue;
            }
        };

        for s in subjects {
            let (kind, kind_rank) = match s.get("kind").and_then(Value::as_str) {
                Some("User") => (RbacSubjectKind::User, 0u8),
                Some("Group") => (RbacSubjectKind::Group, 1u8),
                Some("ServiceAccount") => (RbacSubjectKind::ServiceAccount, 2u8),
                _ => continue,
            };
            let Some(name) = s.get("name").and_then(Value::as_str) else {
                continue;
            };
            let ns = s
                .get("namespace")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| {
                    if kind == RbacSubjectKind::ServiceAccount {
                        binding.key.namespace.clone()
                    } else {
                        None
                    }
                });
            let sort_key = (
                kind_rank,
                ns.clone(),
                name.to_owned(),
                binding.key.namespace.clone(),
                binding.key.name.clone(),
            );
            keyed_matches.push((
                sort_key,
                RbacPermissionMatch {
                    subject_kind: kind,
                    subject_name: name.to_owned(),
                    subject_namespace: ns,
                    via_binding: binding.key.name.clone(),
                    via_role: via_role.clone(),
                    scope_namespace: binding.key.namespace.clone(),
                },
            ));
        }
    }

    keyed_matches.sort_by(|a, b| a.0.cmp(&b.0));
    keyed_matches.into_iter().map(|(_, m)| m).collect()
}

fn rbac_resource_matches(rule_res: &str, target_res: &str) -> bool {
    if rule_res == "*" || rule_res.eq_ignore_ascii_case(target_res) {
        return true;
    }
    if let Some((rule_parent, rule_sub)) = rule_res.split_once('/')
        && rule_sub == "*"
        && let Some((target_parent, _)) = target_res.split_once('/')
    {
        return rule_parent.eq_ignore_ascii_case(target_parent);
    }
    false
}

/// Detects high-risk privilege escalation paths inside an [`RbacSubjectTree`].
#[must_use]
pub fn detect_rbac_escalation_risks(tree: &RbacSubjectTree) -> Vec<RbacRiskFinding> {
    let mut risks = Vec::new();

    for subj in &tree.subjects {
        if subj.has_cluster_admin {
            risks.push(RbacRiskFinding {
                subject_kind: subj.kind,
                subject_name: subj.name.clone(),
                subject_namespace: subj.namespace.clone(),
                risk_code: "RBAC-ADMIN",
                summary: "Bound to cluster-admin (full unrestricted cluster control)".to_owned(),
            });
            continue;
        }

        let mut reported_wildcard = false;
        let mut reported_escalation = false;
        let mut reported_exec = false;
        let mut reported_secrets = false;
        let mut reported_portforward = false;
        let mut reported_nodes_proxy = false;
        let mut reported_tokens = false;
        let mut reported_webhooks = false;

        for b in &subj.bindings {
            for r in b.rules.iter() {
                if !reported_wildcard && r.is_wildcard {
                    reported_wildcard = true;
                    risks.push(RbacRiskFinding {
                        subject_kind: subj.kind,
                        subject_name: subj.name.clone(),
                        subject_namespace: subj.namespace.clone(),
                        risk_code: "RBAC-WILDCARD",
                        summary: format!(
                            "Wildcard rule via {}/{} grants broad permissions",
                            b.role_kind, b.role_name
                        ),
                    });
                }
                if !reported_escalation
                    && r.verbs
                        .iter()
                        .any(|v| matches!(v.as_str(), "impersonate" | "bind" | "escalate"))
                {
                    reported_escalation = true;
                    risks.push(RbacRiskFinding {
                        subject_kind: subj.kind,
                        subject_name: subj.name.clone(),
                        subject_namespace: subj.namespace.clone(),
                        risk_code: "RBAC-ESCALATE",
                        summary: format!(
                            "Rule via {}/{} allows impersonate/bind/escalate verbs",
                            b.role_kind, b.role_name
                        ),
                    });
                }
                if !reported_exec
                    && r.resources
                        .iter()
                        .any(|res| rbac_resource_matches(res, "pods/exec"))
                    && r.verbs.iter().any(|v| v == "create" || v == "*")
                {
                    reported_exec = true;
                    risks.push(RbacRiskFinding {
                        subject_kind: subj.kind,
                        subject_name: subj.name.clone(),
                        subject_namespace: subj.namespace.clone(),
                        risk_code: "RBAC-EXEC",
                        summary: format!(
                            "Rule via {}/{} permits remote shell exec into Pods",
                            b.role_kind, b.role_name
                        ),
                    });
                }
                if !reported_secrets
                    && r.resources
                        .iter()
                        .any(|res| rbac_resource_matches(res, "secrets"))
                    && r.verbs
                        .iter()
                        .any(|v| matches!(v.as_str(), "get" | "list" | "watch" | "*"))
                {
                    reported_secrets = true;
                    risks.push(RbacRiskFinding {
                        subject_kind: subj.kind,
                        subject_name: subj.name.clone(),
                        subject_namespace: subj.namespace.clone(),
                        risk_code: "RBAC-SECRETS",
                        summary: format!(
                            "Rule via {}/{} grants read access to Secrets",
                            b.role_kind, b.role_name
                        ),
                    });
                }
                if !reported_portforward
                    && r.resources.iter().any(|res| {
                        rbac_resource_matches(res, "pods/portforward")
                            || rbac_resource_matches(res, "pods/attach")
                    })
                    && r.verbs.iter().any(|v| v == "create" || v == "*")
                {
                    reported_portforward = true;
                    risks.push(RbacRiskFinding {
                        subject_kind: subj.kind,
                        subject_name: subj.name.clone(),
                        subject_namespace: subj.namespace.clone(),
                        risk_code: "RBAC-PORTFORWARD",
                        summary: format!(
                            "Rule via {}/{} allows pods/portforward or pods/attach",
                            b.role_kind, b.role_name
                        ),
                    });
                }
                if !reported_nodes_proxy
                    && r.resources
                        .iter()
                        .any(|res| rbac_resource_matches(res, "nodes/proxy"))
                    && r.verbs
                        .iter()
                        .any(|v| matches!(v.as_str(), "get" | "create" | "*"))
                {
                    reported_nodes_proxy = true;
                    risks.push(RbacRiskFinding {
                        subject_kind: subj.kind,
                        subject_name: subj.name.clone(),
                        subject_namespace: subj.namespace.clone(),
                        risk_code: "RBAC-NODES-PROXY",
                        summary: format!(
                            "Rule via {}/{} grants kubelet nodes/proxy access (node-wide exec/logs bypass)",
                            b.role_kind, b.role_name
                        ),
                    });
                }
                if !reported_tokens
                    && r.resources.iter().any(|res| {
                        rbac_resource_matches(res, "serviceaccounts/token")
                            || rbac_resource_matches(res, "certificatesigningrequests")
                    })
                    && r.verbs.iter().any(|v| v == "create" || v == "*")
                {
                    reported_tokens = true;
                    risks.push(RbacRiskFinding {
                        subject_kind: subj.kind,
                        subject_name: subj.name.clone(),
                        subject_namespace: subj.namespace.clone(),
                        risk_code: "RBAC-TOKENS",
                        summary: format!(
                            "Rule via {}/{} can mint ServiceAccount tokens or CSRs",
                            b.role_kind, b.role_name
                        ),
                    });
                }
                if !reported_webhooks
                    && r.resources.iter().any(|res| {
                        rbac_resource_matches(res, "mutatingwebhookconfigurations")
                            || rbac_resource_matches(res, "validatingwebhookconfigurations")
                    })
                    && r.verbs
                        .iter()
                        .any(|v| matches!(v.as_str(), "create" | "update" | "patch" | "*"))
                {
                    reported_webhooks = true;
                    risks.push(RbacRiskFinding {
                        subject_kind: subj.kind,
                        subject_name: subj.name.clone(),
                        subject_namespace: subj.namespace.clone(),
                        risk_code: "RBAC-WEBHOOKS",
                        summary: format!(
                            "Rule via {}/{} can modify admission webhook configurations",
                            b.role_kind, b.role_name
                        ),
                    });
                }
            }
        }
    }

    risks
}

fn extract_rules(role: &ResourceRecord) -> Vec<RbacRuleEntry> {
    let Some(arr) = role
        .summary_json
        .as_ref()
        .and_then(|j| j.get("rules"))
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };

    arr.iter()
        .map(|r| {
            let str_vec = |k: &str| -> Vec<String> {
                r.get(k)
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let api_groups = str_vec("apiGroups");
            let resources = str_vec("resources");
            let verbs = str_vec("verbs");
            let resource_names = str_vec("resourceNames");
            let is_wildcard = api_groups.iter().any(|s| s == "*")
                || resources.iter().any(|s| s == "*")
                || verbs.iter().any(|s| s == "*");

            RbacRuleEntry {
                api_groups,
                resources,
                verbs,
                resource_names,
                is_wildcard,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::{ClusterId, ObjectKey, ResourceCategory, ResourceKindRef, ResourceUid};
    use serde_json::json;

    fn mk_rbac(
        group: &str,
        kind: &str,
        name: &str,
        labels: BTreeMap<String, String>,
        json: Value,
    ) -> ResourceRecord {
        ResourceRecord {
            key: ObjectKey {
                cluster_id: ClusterId::new("c1"),
                kind: ResourceKindRef {
                    group: group.to_owned(),
                    version: "v1".to_owned(),
                    kind: kind.to_owned(),
                    plural: format!("{}s", kind.to_ascii_lowercase()),
                    namespaced: false,
                    category: ResourceCategory::Custom,
                    short_names: Vec::new(),
                },
                namespace: None,
                name: name.to_owned(),
                uid: ResourceUid::new(format!("{kind}-{name}")),
            },
            labels,
            summary_json: Some(Arc::new(json)),
            ..ResourceRecord::default()
        }
    }

    #[test]
    fn rbac_detects_new_risk_codes_and_expands_aggregation_rule() {
        let mut snap = ClusterSnapshot {
            cluster_id: ClusterId::new("c1"),
            ..ClusterSnapshot::default()
        };
        let leaf = mk_rbac(
            "rbac.authorization.k8s.io",
            "ClusterRole",
            "leaf-sec",
            BTreeMap::from([("rbac.example/agg".to_owned(), "true".to_owned())]),
            json!({
                "rules": [
                    { "apiGroups": [""], "resources": ["secrets"], "verbs": ["get"] },
                    { "apiGroups": [""], "resources": ["pods/portforward", "nodes/proxy", "serviceaccounts/token"], "verbs": ["create"] },
                    { "apiGroups": ["admissionregistration.k8s.io"], "resources": ["mutatingwebhookconfigurations"], "verbs": ["patch"] }
                ]
            }),
        );
        let agg = mk_rbac(
            "rbac.authorization.k8s.io",
            "ClusterRole",
            "agg-role",
            BTreeMap::new(),
            json!({
                "aggregationRule": {
                    "clusterRoleSelectors": [{ "matchLabels": { "rbac.example/agg": "true" } }]
                }
            }),
        );
        let crb = mk_rbac(
            "rbac.authorization.k8s.io",
            "ClusterRoleBinding",
            "bind-alice",
            BTreeMap::new(),
            json!({
                "roleRef": { "kind": "ClusterRole", "name": "agg-role" },
                "subjects": [{ "kind": "User", "name": "alice" }]
            }),
        );
        for rec in [leaf, agg, crb] {
            let k = rec.key.kind.canonical_key();
            snap.kind_records_mut(k).push(rec);
        }

        let tree = build_rbac_subject_tree(&snap);
        let codes: Vec<&str> = detect_rbac_escalation_risks(&tree)
            .into_iter()
            .map(|r| r.risk_code)
            .collect();
        for expected in [
            "RBAC-SECRETS",
            "RBAC-PORTFORWARD",
            "RBAC-NODES-PROXY",
            "RBAC-TOKENS",
            "RBAC-WEBHOOKS",
        ] {
            assert!(codes.contains(&expected), "missing {expected} in {codes:?}");
        }
    }
}

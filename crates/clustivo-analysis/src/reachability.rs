//! Static zero-agent network reachability evaluator for Kubernetes `NetworkPolicy`,
//! `CiliumNetworkPolicy`, and `CiliumClusterwideNetworkPolicy` (L3/L4/L7 HTTP rules).

use std::collections::{BTreeMap, BTreeSet};

use clustivo_types::{
    ClusterSnapshot, ReachabilityCell, ReachabilityMatrix, ReachabilityVerdict, ResourceRecord,
};
use serde_json::Value;

use crate::helpers::{LabelSelectorSpec, json_at, json_str, owner_ref_tuples, resources_of_kind};

#[derive(Clone, Debug)]
struct WorkloadPeer {
    name: String,
    namespace: String,
    labels: BTreeMap<String, String>,
    ns_labels: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default)]
struct RuleEvalResult {
    matched: bool,
    denied: bool,
    restricted_ports: bool,
    ports: BTreeSet<String>,
    http_rules: BTreeSet<String>,
    policies: BTreeSet<String>,
}

/// Evaluates static workload-to-workload reachability inside `namespace`.
///
/// Follows standard Kubernetes isolation semantics:
/// - Default **Allow** when no policy selects the source (for egress) or destination (for ingress).
/// - **Isolated** when one or more policies select the workload for that direction: only traffic
///   matching at least one allow rule (and no Cilium deny rule) passes.
/// - Returns `Partial` when L4 port constraints or L7 HTTP rules restrict allowed traffic.
#[must_use]
pub fn compute_reachability(snapshot: &ClusterSnapshot, namespace: &str) -> ReachabilityMatrix {
    let ns_labels_map = build_namespace_labels(snapshot);
    let workloads = collect_workloads(snapshot, namespace, &ns_labels_map);
    let k8s_pols: Vec<&ResourceRecord> = resources_of_kind(snapshot, "NetworkPolicy")
        .into_iter()
        .filter(|p| p.key.namespace.as_deref() == Some(namespace))
        .collect();
    let cilium_pols: Vec<&ResourceRecord> = resources_of_kind(snapshot, "CiliumNetworkPolicy")
        .into_iter()
        .filter(|p| p.key.namespace.as_deref() == Some(namespace))
        .chain(resources_of_kind(
            snapshot,
            "CiliumClusterwideNetworkPolicy",
        ))
        .collect();

    let mut cells = Vec::with_capacity(workloads.len() * workloads.len());

    for (src_idx, src) in workloads.iter().enumerate() {
        for (dst_idx, dst) in workloads.iter().enumerate() {
            let egress = eval_direction(src, dst, Direction::Egress, &k8s_pols, &cilium_pols);
            let ingress = eval_direction(dst, src, Direction::Ingress, &k8s_pols, &cilium_pols);

            let mut policies: BTreeSet<String> = BTreeSet::new();
            policies.extend(egress.policies);
            policies.extend(ingress.policies);

            let mut http_rules: BTreeSet<String> = BTreeSet::new();
            http_rules.extend(egress.http_rules);
            http_rules.extend(ingress.http_rules);

            let (ports, port_disjoint) = if egress.restricted_ports && ingress.restricted_ports {
                if !egress.ports.is_empty() && !ingress.ports.is_empty() {
                    let intersected = intersect_ports(&egress.ports, &ingress.ports);
                    let empty = intersected.is_empty();
                    (intersected, empty)
                } else {
                    let mut combined = BTreeSet::new();
                    combined.extend(egress.ports);
                    combined.extend(ingress.ports);
                    (combined, false)
                }
            } else if egress.restricted_ports {
                (egress.ports, false)
            } else if ingress.restricted_ports {
                (ingress.ports, false)
            } else {
                (BTreeSet::new(), false)
            };

            let verdict = if egress.denied
                || ingress.denied
                || !egress.matched
                || !ingress.matched
                || port_disjoint
            {
                ReachabilityVerdict::Deny
            } else if egress.restricted_ports
                || ingress.restricted_ports
                || !ports.is_empty()
                || !http_rules.is_empty()
            {
                ReachabilityVerdict::Partial
            } else {
                ReachabilityVerdict::Allow
            };

            cells.push(ReachabilityCell {
                src_idx,
                dst_idx,
                verdict,
                ports: ports.into_iter().collect(),
                http_rules: http_rules.into_iter().collect(),
                policies: policies.into_iter().collect(),
            });
        }
    }

    ReachabilityMatrix {
        cluster_id: snapshot.cluster_id.clone(),
        namespace: namespace.to_owned(),
        workloads: workloads.into_iter().map(|w| w.name).collect(),
        cells,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Direction {
    Ingress,
    Egress,
}

fn build_namespace_labels(
    snapshot: &ClusterSnapshot,
) -> BTreeMap<String, BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for ns in resources_of_kind(snapshot, "Namespace") {
        let mut labels = ns.labels.clone();
        labels
            .entry("kubernetes.io/metadata.name".to_owned())
            .or_insert_with(|| ns.key.name.clone());
        map.insert(ns.key.name.clone(), labels);
    }
    map
}

fn collect_workloads(
    snapshot: &ClusterSnapshot,
    namespace: &str,
    ns_labels_map: &BTreeMap<String, BTreeMap<String, String>>,
) -> Vec<WorkloadPeer> {
    let default_ns_labels = {
        let mut m = ns_labels_map.get(namespace).cloned().unwrap_or_default();
        m.entry("kubernetes.io/metadata.name".to_owned())
            .or_insert_with(|| namespace.to_owned());
        m
    };

    // Collect Deployment/StatefulSet/DaemonSet/Job controllers, plus standalone Pods not owned by a collected controller.
    let mut peers = Vec::new();
    let mut seen_names = BTreeSet::new();
    let mut deployment_names = BTreeSet::new();

    for kind in ["Deployment", "StatefulSet", "DaemonSet", "Job"] {
        for wl in resources_of_kind(snapshot, kind) {
            if wl.key.namespace.as_deref() != Some(namespace) {
                continue;
            }
            let labels = wl
                .summary_json
                .as_ref()
                .and_then(|j| json_at(j, &["spec", "template", "metadata", "labels"]))
                .and_then(Value::as_object)
                .map(|m| {
                    m.iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                        .collect::<BTreeMap<_, _>>()
                })
                .unwrap_or_else(|| wl.labels.clone());

            let name = wl.key.name.clone();
            if kind == "Deployment" {
                deployment_names.insert(name.clone());
            }
            if seen_names.insert(name.clone()) {
                peers.push(WorkloadPeer {
                    name,
                    namespace: namespace.to_owned(),
                    labels,
                    ns_labels: default_ns_labels.clone(),
                });
            }
        }
    }

    let mut deployment_owned_rs_names = BTreeSet::new();
    let mut deployment_owned_rs_uids = BTreeSet::new();
    for rs in resources_of_kind(snapshot, "ReplicaSet") {
        if rs.key.namespace.as_deref() != Some(namespace) {
            continue;
        }
        let owned_by_dep = owner_ref_tuples(rs)
            .iter()
            .any(|(_, k, n)| k == "Deployment" && deployment_names.contains(n));
        if owned_by_dep {
            deployment_owned_rs_names.insert(rs.key.name.clone());
            if !rs.key.uid.as_str().is_empty() {
                deployment_owned_rs_uids.insert(rs.key.uid.as_str().to_owned());
            }
        }
    }

    for pod in resources_of_kind(snapshot, "Pod") {
        if pod.key.namespace.as_deref() != Some(namespace) {
            continue;
        }
        let owned_by_collected_controller =
            owner_ref_tuples(pod)
                .iter()
                .any(|(uid, kind, name)| match kind.as_str() {
                    "Deployment" | "StatefulSet" | "DaemonSet" | "Job" => seen_names.contains(name),
                    "ReplicaSet" => {
                        deployment_owned_rs_names.contains(name)
                            || (!uid.is_empty() && deployment_owned_rs_uids.contains(uid))
                            || deployment_names
                                .iter()
                                .any(|dep| name.starts_with(&format!("{dep}-")))
                    }
                    _ => false,
                });
        if owned_by_collected_controller {
            continue;
        }
        if seen_names.insert(pod.key.name.clone()) {
            peers.push(WorkloadPeer {
                name: pod.key.name.clone(),
                namespace: namespace.to_owned(),
                labels: pod.labels.clone(),
                ns_labels: default_ns_labels.clone(),
            });
        }
    }

    peers.sort_by(|a, b| a.name.cmp(&b.name));
    peers
}

fn eval_direction(
    subject: &WorkloadPeer,
    peer: &WorkloadPeer,
    dir: Direction,
    k8s_pols: &[&ResourceRecord],
    cilium_pols: &[&ResourceRecord],
) -> RuleEvalResult {
    let mut isolated = false;
    let mut any_allow = false;
    let mut unrestricted_allow = false;
    let mut explicitly_denied = false;
    let mut result = RuleEvalResult::default();

    // 1. Standard Kubernetes NetworkPolicy
    for pol in k8s_pols {
        let Some(j) = pol.summary_json.as_ref() else {
            continue;
        };
        let Some(sel_json) = json_at(j, &["spec", "podSelector"]) else {
            continue;
        };
        let sel = LabelSelectorSpec::from_k8s_selector_json(sel_json).unwrap_or_default();
        if !sel.matches(&subject.labels) {
            continue;
        }

        let applies = k8s_policy_applies_to_dir(j, dir);
        if !applies {
            continue;
        }
        isolated = true;
        result.policies.insert(pol.key.name.clone());

        let rules_key = match dir {
            Direction::Ingress => "ingress",
            Direction::Egress => "egress",
        };
        let peer_key = match dir {
            Direction::Ingress => "from",
            Direction::Egress => "to",
        };

        if let Some(rules) = json_at(j, &["spec", rules_key]).and_then(Value::as_array) {
            for rule in rules {
                let peers_match = match rule.get(peer_key).and_then(Value::as_array) {
                    None => true,
                    Some(arr) if arr.is_empty() => true,
                    Some(arr) => arr.iter().any(|p| k8s_peer_matches(p, subject, peer)),
                };
                if peers_match {
                    any_allow = true;
                    let ports = extract_k8s_ports(rule);
                    if ports.is_empty() {
                        unrestricted_allow = true;
                    } else {
                        result.ports.extend(ports);
                    }
                }
            }
        }
    }

    // 2. CiliumNetworkPolicy / CiliumClusterwideNetworkPolicy
    for pol in cilium_pols {
        let Some(j) = pol.summary_json.as_ref() else {
            continue;
        };
        let specs: Vec<&Value> = if let Some(arr) = json_at(j, &["specs"]).and_then(Value::as_array)
        {
            arr.iter().collect()
        } else if let Some(spec) = json_at(j, &["spec"]) {
            vec![spec]
        } else {
            Vec::new()
        };

        for spec in specs {
            // Skip host/node-scoped Cilium specs (`nodeSelector` without `endpointSelector`)
            // so clusterwide node policies never match internal pod workloads.
            if spec.get("endpointSelector").is_none() && spec.get("nodeSelector").is_some() {
                continue;
            }
            let sel = spec
                .get("endpointSelector")
                .and_then(LabelSelectorSpec::from_k8s_selector_json)
                .unwrap_or_default();
            if !sel.matches(&subject.labels) {
                continue;
            }

            let allow_key = match dir {
                Direction::Ingress => "ingress",
                Direction::Egress => "egress",
            };
            let deny_key = match dir {
                Direction::Ingress => "ingressDeny",
                Direction::Egress => "egressDeny",
            };

            if let Some(denies) = spec.get(deny_key).and_then(Value::as_array) {
                result.policies.insert(format!("cilium:{}", pol.key.name));
                for d in denies {
                    if cilium_peer_matches(d, dir, peer) {
                        explicitly_denied = true;
                    }
                }
            }

            if let Some(allows) = spec.get(allow_key).and_then(Value::as_array) {
                isolated = true;
                result.policies.insert(format!("cilium:{}", pol.key.name));
                for a in allows {
                    if cilium_peer_matches(a, dir, peer) {
                        any_allow = true;
                        let (ports, http) = extract_cilium_l4_l7(a);
                        if ports.is_empty() && http.is_empty() {
                            unrestricted_allow = true;
                        } else {
                            result.ports.extend(ports);
                            result.http_rules.extend(http);
                        }
                    }
                }
            }
        }
    }

    if explicitly_denied {
        result.denied = true;
        result.matched = false;
    } else if !isolated {
        // Default allow when no policy selects this workload for this direction.
        result.matched = true;
        result.restricted_ports = false;
    } else {
        result.matched = any_allow;
        if unrestricted_allow {
            result.ports.clear();
            result.http_rules.clear();
            result.restricted_ports = false;
        } else {
            result.restricted_ports = any_allow;
        }
    }

    result
}

fn k8s_policy_applies_to_dir(j: &Value, dir: Direction) -> bool {
    if let Some(types) = json_at(j, &["spec", "policyTypes"]).and_then(Value::as_array)
        && !types.is_empty()
    {
        let target = match dir {
            Direction::Ingress => "Ingress",
            Direction::Egress => "Egress",
        };
        return types.iter().any(|t| t.as_str() == Some(target));
    }
    // K8s implicit default: Ingress always applies if policyTypes omitted; Egress applies only if spec.egress exists.
    match dir {
        Direction::Ingress => true,
        Direction::Egress => json_at(j, &["spec", "egress"]).is_some(),
    }
}

fn intersect_ports(a: &BTreeSet<String>, b: &BTreeSet<String>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for pa in a {
        if b.contains(pa) {
            out.insert(pa.clone());
            continue;
        }
        if let Some((proto_a, port_a)) = pa.split_once('/')
            && port_a == "*"
        {
            for pb in b {
                if let Some((proto_b, _)) = pb.split_once('/')
                    && proto_a.eq_ignore_ascii_case(proto_b)
                {
                    out.insert(pb.clone());
                }
            }
        }
    }
    for pb in b {
        if let Some((proto_b, port_b)) = pb.split_once('/')
            && port_b == "*"
        {
            for pa in a {
                if let Some((proto_a, _)) = pa.split_once('/')
                    && proto_a.eq_ignore_ascii_case(proto_b)
                {
                    out.insert(pa.clone());
                }
            }
        }
    }
    out
}

fn k8s_peer_matches(rule_peer: &Value, subject: &WorkloadPeer, peer: &WorkloadPeer) -> bool {
    let pod_sel = match rule_peer.get("podSelector") {
        Some(Value::Null) => Some(LabelSelectorSpec::default()),
        Some(val) => LabelSelectorSpec::from_k8s_selector_json(val),
        None => None,
    };
    let ns_sel = match rule_peer.get("namespaceSelector") {
        Some(Value::Null) => Some(LabelSelectorSpec::default()),
        Some(val) => LabelSelectorSpec::from_k8s_selector_json(val),
        None => None,
    };

    // ipBlock never matches internal pod identity in this pure static model unless 0.0.0.0/0
    if pod_sel.is_none() && ns_sel.is_none() {
        return json_str(rule_peer, &["ipBlock", "cidr"]) == Some("0.0.0.0/0");
    }

    let ns_ok = match &ns_sel {
        Some(sel) => sel.matches(&peer.ns_labels),
        None => peer.namespace == subject.namespace,
    };
    let pod_ok = match &pod_sel {
        Some(sel) => sel.matches(&peer.labels),
        None => true,
    };
    ns_ok && pod_ok
}

fn extract_k8s_ports(rule: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(ports) = rule.get("ports").and_then(Value::as_array) {
        for p in ports {
            let proto = p.get("protocol").and_then(Value::as_str).unwrap_or("TCP");
            let port = match p.get("port") {
                Some(Value::Number(n)) => n.to_string(),
                Some(Value::String(s)) => s.clone(),
                _ => "*".to_owned(),
            };
            out.push(format!("{proto}/{port}"));
        }
    }
    out
}

fn cilium_peer_matches(rule: &Value, dir: Direction, peer: &WorkloadPeer) -> bool {
    let (ep_key, entity_key, non_ep_keys): (&str, &str, &[&str]) = match dir {
        Direction::Ingress => (
            "fromEndpoints",
            "fromEntities",
            &["fromCIDR", "fromCIDRSet", "fromGroups", "fromRequires"],
        ),
        Direction::Egress => (
            "toEndpoints",
            "toEntities",
            &[
                "toCIDR",
                "toCIDRSet",
                "toFQDNs",
                "toServices",
                "toGroups",
                "toRequires",
            ],
        ),
    };

    let mut has_peer_constraint = false;

    if let Some(eps) = rule.get(ep_key).and_then(Value::as_array)
        && !eps.is_empty()
    {
        has_peer_constraint = true;
        if eps.iter().any(|ep| {
            LabelSelectorSpec::from_k8s_selector_json(ep)
                .is_some_and(|sel| sel.matches(&peer.labels))
        }) {
            return true;
        }
    }

    if let Some(entities) = rule.get(entity_key).and_then(Value::as_array)
        && !entities.is_empty()
    {
        has_peer_constraint = true;
        if entities.iter().any(|e| {
            e.as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("cluster") || s.eq_ignore_ascii_case("all"))
        }) {
            return true;
        }
    }

    if non_ep_keys.iter().any(|k| {
        rule.get(*k)
            .and_then(Value::as_array)
            .is_some_and(|arr| !arr.is_empty())
    }) {
        has_peer_constraint = true;
    }

    // Only treat the rule as matching any internal pod peer when NO peer selector
    // (endpoints/entities/CIDRs/FQDNs/services) was specified (e.g. a pure L4/L7 rule).
    !has_peer_constraint
}

fn extract_cilium_l4_l7(rule: &Value) -> (Vec<String>, Vec<String>) {
    let mut ports = Vec::new();
    let mut http_rules = Vec::new();

    if let Some(to_ports) = rule.get("toPorts").and_then(Value::as_array) {
        for tp in to_ports {
            if let Some(plist) = tp.get("ports").and_then(Value::as_array) {
                for p in plist {
                    let proto = p.get("protocol").and_then(Value::as_str).unwrap_or("TCP");
                    let port = p.get("port").and_then(Value::as_str).unwrap_or("*");
                    ports.push(format!("{proto}/{port}"));
                }
            }
            if let Some(http_arr) = json_at(tp, &["rules", "http"]).and_then(Value::as_array) {
                for h in http_arr {
                    let method = h.get("method").and_then(Value::as_str).unwrap_or("*");
                    let path = h.get("path").and_then(Value::as_str).unwrap_or("/*");
                    http_rules.push(format!("{method} {path}"));
                }
            }
        }
    }
    (ports, http_rules)
}

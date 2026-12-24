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

/// Hard safety cap preventing unbounded `W * W` reachability matrix RAM blowup.
const MAX_REACHABILITY_WORKLOADS: usize = 512;

/// Evaluates static workload-to-workload reachability inside `namespace`.
///
/// Follows standard Kubernetes isolation semantics:
/// - Default **Allow** when no policy selects the source (for egress) or destination (for ingress).
/// - **Isolated** when one or more policies select the workload for that direction: only traffic
///   matching at least one allow rule (and no Cilium deny rule) passes.
/// - Returns `Partial` when L4 port constraints or L7 HTTP rules restrict allowed traffic.
/// - Caps evaluated workloads deterministically (sorted by name) at [`MAX_REACHABILITY_WORKLOADS`]
///   (`512`) to bound `W * W` matrix memory on very large namespaces.
#[must_use]
pub fn compute_reachability(snapshot: &ClusterSnapshot, namespace: &str) -> ReachabilityMatrix {
    let ns_labels_map = build_namespace_labels(snapshot);
    let mut workloads = collect_workloads(snapshot, namespace, &ns_labels_map);
    // `collect_workloads` returns peers sorted by name so truncation is deterministic.
    workloads.truncate(MAX_REACHABILITY_WORKLOADS);
    let k8s_pols: Vec<ParsedK8sPolicy> = resources_of_kind(snapshot, "NetworkPolicy")
        .into_iter()
        .filter(|p| p.key.namespace.as_deref() == Some(namespace))
        .filter_map(parse_k8s_policy)
        .collect();
    let cilium_pols: Vec<ParsedCiliumPolicy> = resources_of_kind(snapshot, "CiliumNetworkPolicy")
        .into_iter()
        .filter(|p| p.key.namespace.as_deref() == Some(namespace))
        .chain(resources_of_kind(
            snapshot,
            "CiliumClusterwideNetworkPolicy",
        ))
        .flat_map(parse_cilium_policy_specs)
        .collect();

    // Precompute which policies select each workload in each direction (`O(W * P)`).
    let w_len = workloads.len();
    let mut egress_k8s_for: Vec<Vec<usize>> = vec![Vec::new(); w_len];
    let mut ingress_k8s_for: Vec<Vec<usize>> = vec![Vec::new(); w_len];
    let mut egress_cil_for: Vec<Vec<usize>> = vec![Vec::new(); w_len];
    let mut ingress_cil_for: Vec<Vec<usize>> = vec![Vec::new(); w_len];

    for (wi, w) in workloads.iter().enumerate() {
        for (pi, pol) in k8s_pols.iter().enumerate() {
            if pol.pod_selector.matches(&w.labels) {
                if pol.applies_egress {
                    egress_k8s_for[wi].push(pi);
                }
                if pol.applies_ingress {
                    ingress_k8s_for[wi].push(pi);
                }
            }
        }
        for (pi, pol) in cilium_pols.iter().enumerate() {
            if pol.endpoint_selector.matches(&w.labels) {
                if pol.has_egress_allow || pol.has_egress_deny {
                    egress_cil_for[wi].push(pi);
                }
                if pol.has_ingress_allow || pol.has_ingress_deny {
                    ingress_cil_for[wi].push(pi);
                }
            }
        }
    }

    let mut cells = Vec::with_capacity(w_len * w_len);

    for (src_idx, src) in workloads.iter().enumerate() {
        for (dst_idx, dst) in workloads.iter().enumerate() {
            let egress = eval_direction_parsed(
                src,
                dst,
                Direction::Egress,
                &k8s_pols,
                &egress_k8s_for[src_idx],
                &cilium_pols,
                &egress_cil_for[src_idx],
            );
            let ingress = eval_direction_parsed(
                dst,
                src,
                Direction::Ingress,
                &k8s_pols,
                &ingress_k8s_for[dst_idx],
                &cilium_pols,
                &ingress_cil_for[dst_idx],
            );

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
                            || deployment_names.iter().any(|dep| {
                                name.strip_prefix(dep.as_str())
                                    .is_some_and(|rest| rest.starts_with('-'))
                            })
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

struct ParsedK8sPeer {
    pod_sel: Option<LabelSelectorSpec>,
    ns_sel: Option<LabelSelectorSpec>,
    allow_all_cidr: bool,
}

struct ParsedK8sRule {
    peers: Option<Vec<ParsedK8sPeer>>,
    ports: Vec<String>,
}

struct ParsedK8sPolicy {
    name: String,
    pod_selector: LabelSelectorSpec,
    applies_ingress: bool,
    applies_egress: bool,
    ingress_rules: Vec<ParsedK8sRule>,
    egress_rules: Vec<ParsedK8sRule>,
}

struct ParsedCiliumRule {
    endpoint_selectors: Vec<LabelSelectorSpec>,
    matches_cluster_or_all: bool,
    has_peer_constraint: bool,
    ports: Vec<String>,
    http_rules: Vec<String>,
}

struct ParsedCiliumPolicy {
    prefixed_name: String,
    endpoint_selector: LabelSelectorSpec,
    has_ingress_allow: bool,
    has_egress_allow: bool,
    has_ingress_deny: bool,
    has_egress_deny: bool,
    ingress_allows: Vec<ParsedCiliumRule>,
    egress_allows: Vec<ParsedCiliumRule>,
    ingress_denies: Vec<ParsedCiliumRule>,
    egress_denies: Vec<ParsedCiliumRule>,
}

fn parse_k8s_policy(pol: &ResourceRecord) -> Option<ParsedK8sPolicy> {
    let j = pol.summary_json.as_ref()?;
    let sel_json = json_at(j, &["spec", "podSelector"])?;
    let pod_selector = LabelSelectorSpec::from_k8s_selector_json(sel_json).unwrap_or_default();
    let applies_ingress = k8s_policy_applies_to_dir(j, Direction::Ingress);
    let applies_egress = k8s_policy_applies_to_dir(j, Direction::Egress);

    let parse_rules = |rules_key: &str, peer_key: &str| -> Vec<ParsedK8sRule> {
        let Some(rules) = json_at(j, &["spec", rules_key]).and_then(Value::as_array) else {
            return Vec::new();
        };
        rules
            .iter()
            .map(|rule| {
                let peers = rule
                    .get(peer_key)
                    .and_then(Value::as_array)
                    .filter(|arr| !arr.is_empty())
                    .map(|arr| arr.iter().map(parse_k8s_peer).collect());
                ParsedK8sRule {
                    peers,
                    ports: extract_k8s_ports(rule),
                }
            })
            .collect()
    };

    Some(ParsedK8sPolicy {
        name: pol.key.name.clone(),
        pod_selector,
        applies_ingress,
        applies_egress,
        ingress_rules: if applies_ingress {
            parse_rules("ingress", "from")
        } else {
            Vec::new()
        },
        egress_rules: if applies_egress {
            parse_rules("egress", "to")
        } else {
            Vec::new()
        },
    })
}

fn parse_k8s_peer(rule_peer: &Value) -> ParsedK8sPeer {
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
    let allow_all_cidr = pod_sel.is_none()
        && ns_sel.is_none()
        && json_str(rule_peer, &["ipBlock", "cidr"]) == Some("0.0.0.0/0");
    ParsedK8sPeer {
        pod_sel,
        ns_sel,
        allow_all_cidr,
    }
}

fn parse_cilium_policy_specs(pol: &ResourceRecord) -> Vec<ParsedCiliumPolicy> {
    let Some(j) = pol.summary_json.as_ref() else {
        return Vec::new();
    };
    let specs: Vec<&Value> = if let Some(arr) = json_at(j, &["specs"]).and_then(Value::as_array) {
        arr.iter().collect()
    } else if let Some(spec) = json_at(j, &["spec"]) {
        vec![spec]
    } else {
        return Vec::new();
    };

    let prefixed_name = format!("cilium:{}", pol.key.name);
    let mut out = Vec::new();

    for spec in specs {
        // Skip host/node-scoped Cilium specs (`nodeSelector` without `endpointSelector`).
        if spec.get("endpointSelector").is_none() && spec.get("nodeSelector").is_some() {
            continue;
        }
        let endpoint_selector = spec
            .get("endpointSelector")
            .and_then(LabelSelectorSpec::from_k8s_selector_json)
            .unwrap_or_default();
        let mut ingress_allows = Vec::new();
        let mut egress_allows = Vec::new();
        let mut ingress_denies = Vec::new();
        let mut egress_denies = Vec::new();
        let mut has_ingress_allow = false;
        let mut has_egress_allow = false;
        let mut has_ingress_deny = false;
        let mut has_egress_deny = false;

        if let Some(arr) = spec.get("ingressDeny").and_then(Value::as_array) {
            has_ingress_deny = true;
            ingress_denies.extend(arr.iter().map(|r| parse_cilium_rule(r, Direction::Ingress)));
        }
        if let Some(arr) = spec.get("egressDeny").and_then(Value::as_array) {
            has_egress_deny = true;
            egress_denies.extend(arr.iter().map(|r| parse_cilium_rule(r, Direction::Egress)));
        }
        if let Some(arr) = spec.get("ingress").and_then(Value::as_array) {
            has_ingress_allow = true;
            ingress_allows.extend(arr.iter().map(|r| parse_cilium_rule(r, Direction::Ingress)));
        }
        if let Some(arr) = spec.get("egress").and_then(Value::as_array) {
            has_egress_allow = true;
            egress_allows.extend(arr.iter().map(|r| parse_cilium_rule(r, Direction::Egress)));
        }

        out.push(ParsedCiliumPolicy {
            prefixed_name: prefixed_name.clone(),
            endpoint_selector,
            has_ingress_allow,
            has_egress_allow,
            has_ingress_deny,
            has_egress_deny,
            ingress_allows,
            egress_allows,
            ingress_denies,
            egress_denies,
        });
    }

    out
}

fn parse_cilium_rule(rule: &Value, dir: Direction) -> ParsedCiliumRule {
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
    let mut endpoint_selectors = Vec::new();
    let mut matches_cluster_or_all = false;

    if let Some(eps) = rule.get(ep_key).and_then(Value::as_array)
        && !eps.is_empty()
    {
        has_peer_constraint = true;
        endpoint_selectors.extend(
            eps.iter()
                .filter_map(LabelSelectorSpec::from_k8s_selector_json),
        );
    }

    if let Some(entities) = rule.get(entity_key).and_then(Value::as_array)
        && !entities.is_empty()
    {
        has_peer_constraint = true;
        matches_cluster_or_all = entities.iter().any(|e| {
            e.as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("cluster") || s.eq_ignore_ascii_case("all"))
        });
    }

    if non_ep_keys.iter().any(|k| {
        rule.get(*k)
            .and_then(Value::as_array)
            .is_some_and(|arr| !arr.is_empty())
    }) {
        has_peer_constraint = true;
    }

    let (ports, http_rules) = extract_cilium_l4_l7(rule);
    ParsedCiliumRule {
        endpoint_selectors,
        matches_cluster_or_all,
        has_peer_constraint,
        ports,
        http_rules,
    }
}

fn parsed_k8s_peer_matches(
    peer_spec: &ParsedK8sPeer,
    subject: &WorkloadPeer,
    peer: &WorkloadPeer,
) -> bool {
    if peer_spec.pod_sel.is_none() && peer_spec.ns_sel.is_none() {
        return peer_spec.allow_all_cidr;
    }
    let ns_ok = match &peer_spec.ns_sel {
        Some(sel) => sel.matches(&peer.ns_labels),
        None => peer.namespace == subject.namespace,
    };
    let pod_ok = match &peer_spec.pod_sel {
        Some(sel) => sel.matches(&peer.labels),
        None => true,
    };
    ns_ok && pod_ok
}

fn parsed_cilium_peer_matches(rule: &ParsedCiliumRule, peer: &WorkloadPeer) -> bool {
    if rule.matches_cluster_or_all {
        return true;
    }
    if rule
        .endpoint_selectors
        .iter()
        .any(|sel| sel.matches(&peer.labels))
    {
        return true;
    }
    !rule.has_peer_constraint
}

fn eval_direction_parsed(
    subject: &WorkloadPeer,
    peer: &WorkloadPeer,
    dir: Direction,
    k8s_pols: &[ParsedK8sPolicy],
    k8s_indices: &[usize],
    cilium_pols: &[ParsedCiliumPolicy],
    cilium_indices: &[usize],
) -> RuleEvalResult {
    let mut isolated = false;
    let mut any_allow = false;
    let mut unrestricted_allow = false;
    let mut explicitly_denied = false;
    let mut result = RuleEvalResult::default();

    // 1. Standard Kubernetes NetworkPolicy (pre-parsed)
    for &pi in k8s_indices {
        let pol = &k8s_pols[pi];
        isolated = true;
        result.policies.insert(pol.name.clone());
        let rules = match dir {
            Direction::Ingress => &pol.ingress_rules,
            Direction::Egress => &pol.egress_rules,
        };
        for rule in rules {
            let peers_match = match &rule.peers {
                None => true,
                Some(arr) => arr
                    .iter()
                    .any(|p| parsed_k8s_peer_matches(p, subject, peer)),
            };
            if peers_match {
                any_allow = true;
                if rule.ports.is_empty() {
                    unrestricted_allow = true;
                } else {
                    result.ports.extend(rule.ports.iter().cloned());
                }
            }
        }
    }

    // 2. CiliumNetworkPolicy / CiliumClusterwideNetworkPolicy (pre-parsed)
    for &pi in cilium_indices {
        let pol = &cilium_pols[pi];
        let (has_deny, denies, has_allow, allows) = match dir {
            Direction::Ingress => (
                pol.has_ingress_deny,
                &pol.ingress_denies,
                pol.has_ingress_allow,
                &pol.ingress_allows,
            ),
            Direction::Egress => (
                pol.has_egress_deny,
                &pol.egress_denies,
                pol.has_egress_allow,
                &pol.egress_allows,
            ),
        };
        if has_deny {
            result.policies.insert(pol.prefixed_name.clone());
            for d in denies {
                if parsed_cilium_peer_matches(d, peer) {
                    explicitly_denied = true;
                }
            }
        }
        if has_allow {
            isolated = true;
            result.policies.insert(pol.prefixed_name.clone());
            for a in allows {
                if parsed_cilium_peer_matches(a, peer) {
                    any_allow = true;
                    if a.ports.is_empty() && a.http_rules.is_empty() {
                        unrestricted_allow = true;
                    } else {
                        result.ports.extend(a.ports.iter().cloned());
                        result.http_rules.extend(a.http_rules.iter().cloned());
                    }
                }
            }
        }
    }

    if explicitly_denied {
        result.denied = true;
        result.matched = false;
    } else if !isolated {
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

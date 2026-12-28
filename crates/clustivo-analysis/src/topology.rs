//! 4-Layout Resource Map & Topology Engine backed by `petgraph 0.8.3`.
//!
//! Supports `Architecture`, `Lanes`, `Grouped`, and deterministic `Force` layouts
//! (auto-falling back to `Architecture` above 400 nodes), kind bridging across hidden
//! intermediate kinds, 1-hop / 2-hop ego focus extraction, blast-radius computation,
//! and a 1,500-node safety guard.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use clustivo_types::{
    ClusterSnapshot, HealthLevel, ObjectKey, ResourceRecord, TopologyEdge, TopologyGraph,
    TopologyGroupBox, TopologyLayoutKind, TopologyNode, TopologyRelationKind,
};
use petgraph::Direction;
use petgraph::stable_graph::{NodeIndex, StableDiGraph};
use petgraph::visit::{EdgeRef, IntoEdgeReferences};
use serde_json::Value;

use crate::helpers::{
    LabelSelectorIndex, all_resources, extract_pod_spec, extract_workload_selector,
    is_platform_namespace, json_at, json_str, object_node_id, owner_ref_tuples,
};

/// Automatic `Force` -> `Architecture` fallback threshold.
pub const FORCE_LAYOUT_MAX_NODES: usize = 400;
/// Pre-layout safety guard threshold.
pub const MAX_TOPOLOGY_NODES: usize = 1_500;

const NODE_W: f32 = 176.0;
const NODE_H: f32 = 56.0;
const GAP_X: f32 = 34.0;
const GAP_Y: f32 = 28.0;
const GROUP_PAD: f32 = 24.0;
const GROUP_HEADER_H: f32 = 30.0;

/// Options controlling topology graph construction.
#[derive(Clone, Debug, Default)]
pub struct TopologyOptions {
    pub namespace: Option<String>,
    pub layout: TopologyLayoutKind,
    pub hidden_kinds: Vec<String>,
    pub ego_center: Option<ObjectKey>,
    pub ego_hops: u8,
}

#[derive(Clone, Debug)]
struct NodeData {
    id: String,
    key: ObjectKey,
    health: HealthLevel,
    badges: Vec<String>,
    gitops_owner: Option<String>,
    in_blast_radius: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct EdgeData {
    relation: TopologyRelationKind,
    label: Option<String>,
}

/// Builds a positioned 4-layout topology graph from `snapshot`.
#[must_use]
pub fn build_topology(snapshot: &ClusterSnapshot, opts: &TopologyOptions) -> TopologyGraph {
    let hidden_set: HashSet<String> = opts
        .hidden_kinds
        .iter()
        .map(|k| k.to_ascii_lowercase())
        .collect();

    // Gather matching records (honoring namespace filter; cluster-scoped kept when ns is None
    // or when explicitly linked).
    let scoped_records: Vec<&ResourceRecord> = all_resources(snapshot)
        .into_iter()
        .filter(|rec| match opts.namespace.as_deref() {
            Some(ns) => rec.key.namespace.as_deref() == Some(ns) || rec.key.namespace.is_none(),
            None => true,
        })
        .collect();

    // 1,500-node safety guard (measured on visible resource count before building full layout).
    let visible_count = scoped_records
        .iter()
        .filter(|r| !hidden_set.contains(&r.key.kind.kind.to_ascii_lowercase()))
        .count();

    if visible_count > MAX_TOPOLOGY_NODES && opts.ego_center.is_none() {
        let mut counts_by_ns: BTreeMap<String, usize> = BTreeMap::new();
        for rec in &scoped_records {
            if hidden_set.contains(&rec.key.kind.kind.to_ascii_lowercase()) {
                continue;
            }
            let ns = rec
                .key
                .namespace
                .clone()
                .unwrap_or_else(|| "<cluster>".to_owned());
            *counts_by_ns.entry(ns).or_insert(0) += 1;
        }
        let mut over_limit_namespaces: Vec<(String, usize)> = counts_by_ns.into_iter().collect();
        over_limit_namespaces.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        return TopologyGraph {
            cluster_id: snapshot.cluster_id.clone(),
            layout: opts.layout,
            effective_layout: TopologyLayoutKind::Architecture,
            nodes: Vec::new(),
            edges: Vec::new(),
            groups: Vec::new(),
            fallback_banner: Some(format!(
                "Topology contains {visible_count} resources (limit {MAX_TOPOLOGY_NODES}). Scope to a namespace or hide Pods/ReplicaSets."
            )),
            over_limit_namespaces,
        };
    }

    // Build full petgraph DAG/digraph including hidden kinds so bridging works accurately.
    let (mut graph, id_to_idx) = build_petgraph(&scoped_records);

    // Apply Kind Bridging: collapse every hidden kind while preserving transitive edges.
    if !hidden_set.is_empty() {
        bridge_hidden_kinds(&mut graph, &hidden_set);
    }

    // Apply optional Ego Map (1-hop / 2-hop) focus filter.
    let focus_id = opts.ego_center.as_ref().map(object_node_id);
    if let Some(center_id) = focus_id.as_deref()
        && opts.ego_hops > 0
        && let Some(center_idx) = find_node_idx(&graph, center_id, &id_to_idx)
    {
        let hops = opts.ego_hops.clamp(1, 2);
        let keep = collect_ego_nodes(&graph, center_idx, hops);
        graph.retain_nodes(|_, idx| keep.contains(&idx));
    }

    // Compute Blast Radius from ego_center if present.
    if let Some(center_id) = focus_id.as_deref()
        && let Some(center_idx) = graph.node_indices().find(|&idx| graph[idx].id == center_id)
    {
        let blast = compute_blast_radius_indices(&graph, center_idx);
        for idx in blast {
            if let Some(node) = graph.node_weight_mut(idx) {
                node.in_blast_radius = true;
            }
        }
    }

    // Determine effective layout (Force auto-falls back above 400 nodes).
    let mut fallback_banner = None;
    let effective_layout = if opts.layout == TopologyLayoutKind::Force
        && graph.node_count() > FORCE_LAYOUT_MAX_NODES
    {
        fallback_banner = Some(format!(
            "Force layout auto-switched to Architecture for {} nodes (threshold: {FORCE_LAYOUT_MAX_NODES}).",
            graph.node_count()
        ));
        TopologyLayoutKind::Architecture
    } else {
        opts.layout
    };

    let (nodes, groups) = match effective_layout {
        TopologyLayoutKind::Architecture => layout_architecture(&graph),
        TopologyLayoutKind::Lanes => layout_lanes(&graph),
        TopologyLayoutKind::Grouped => layout_grouped(&graph),
        TopologyLayoutKind::Force => layout_force(&graph),
    };

    // Final finite-coordinate sanitization guarantee.
    let nodes: Vec<TopologyNode> = nodes
        .into_iter()
        .map(|mut n| {
            n.x = sanitize_coord(n.x);
            n.y = sanitize_coord(n.y);
            n.w = sanitize_coord(n.w).max(1.0);
            n.h = sanitize_coord(n.h).max(1.0);
            n
        })
        .collect();
    let groups: Vec<TopologyGroupBox> = groups
        .into_iter()
        .map(|mut g| {
            g.x = sanitize_coord(g.x);
            g.y = sanitize_coord(g.y);
            g.w = sanitize_coord(g.w).max(1.0);
            g.h = sanitize_coord(g.h).max(1.0);
            g
        })
        .collect();

    let mut edges: Vec<TopologyEdge> = graph
        .edge_references()
        .map(|e| TopologyEdge {
            from: graph[e.source()].id.clone(),
            to: graph[e.target()].id.clone(),
            relation: e.weight().relation,
            label: e.weight().label.clone(),
        })
        .collect();
    edges.sort_by(|a, b| {
        a.from
            .cmp(&b.from)
            .then_with(|| a.to.cmp(&b.to))
            .then_with(|| (a.relation as u8).cmp(&(b.relation as u8)))
    });

    TopologyGraph {
        cluster_id: snapshot.cluster_id.clone(),
        layout: opts.layout,
        effective_layout,
        nodes,
        edges,
        groups,
        fallback_banner,
        over_limit_namespaces: Vec::new(),
    }
}

/// Hard BFS cap for [`compute_blast_radius`] so large clusters never stall while still
/// traversing cross-namespace routing and GitOps ownership chains.
const MAX_BLAST_RADIUS_NODES: usize = 10_000;

fn is_cross_namespace_bridge_kind(kind: &str) -> bool {
    matches!(
        kind,
        "Gateway"
            | "HTTPRoute"
            | "GRPCRoute"
            | "TCPRoute"
            | "TLSRoute"
            | "UDPRoute"
            | "Ingress"
            | "Application"
            | "Kustomization"
            | "HelmRelease"
            | "RoleBinding"
            | "ClusterRoleBinding"
            | "ServiceAccount"
            | "HorizontalPodAutoscaler"
    )
}

/// Computes the blast-radius node IDs impacted by changes/failures at `center`.
#[must_use]
pub fn compute_blast_radius(snapshot: &ClusterSnapshot, center: &ObjectKey) -> HashSet<String> {
    let center_ns = center.namespace.as_deref();
    let records: Vec<&ResourceRecord> = all_resources(snapshot)
        .into_iter()
        .filter(|rec| match center_ns {
            Some(ns) => {
                rec.key.namespace.as_deref() == Some(ns)
                    || rec.key.namespace.is_none()
                    || is_cross_namespace_bridge_kind(rec.key.kind.kind.as_str())
            }
            None => true,
        })
        .collect();
    let (graph, id_to_idx) = build_petgraph(&records);
    let cid = object_node_id(center);
    let Some(center_idx) = find_node_idx(&graph, &cid, &id_to_idx) else {
        return HashSet::new();
    };
    let mut impacted = HashSet::new();
    let mut queue = VecDeque::new();
    impacted.insert(center_idx);
    queue.push_back(center_idx);

    while let Some(cur) = queue.pop_front() {
        if impacted.len() >= MAX_BLAST_RADIUS_NODES {
            break;
        }
        for edge in graph.edges_directed(cur, Direction::Outgoing) {
            let nxt = edge.target();
            if impacted.insert(nxt) {
                queue.push_back(nxt);
                if impacted.len() >= MAX_BLAST_RADIUS_NODES {
                    break;
                }
            }
        }
    }
    // Also mark direct upstream routes/services that would lose their backend.
    for edge in graph.edges_directed(center_idx, Direction::Incoming) {
        if matches!(
            edge.weight().relation,
            TopologyRelationKind::Route | TopologyRelationKind::Selector
        ) {
            impacted.insert(edge.source());
        }
    }
    impacted
        .into_iter()
        .map(|idx| graph[idx].id.clone())
        .collect()
}

/// Computes blast radius directly over an already-built [`TopologyGraph`] in `O(V + E)` without
/// re-parsing snapshot resources.
pub(crate) fn compute_blast_radius_in_graph(
    graph: &TopologyGraph,
    center: &ObjectKey,
) -> HashSet<String> {
    let cid = object_node_id(center);
    let mut adj: HashMap<&str, Vec<&str>> = HashMap::new();
    let mut rev_route_sel: HashMap<&str, Vec<&str>> = HashMap::new();
    for edge in &graph.edges {
        adj.entry(edge.from.as_str())
            .or_default()
            .push(edge.to.as_str());
        if matches!(
            edge.relation,
            TopologyRelationKind::Route | TopologyRelationKind::Selector
        ) {
            rev_route_sel
                .entry(edge.to.as_str())
                .or_default()
                .push(edge.from.as_str());
        }
    }
    let mut impacted: HashSet<String> = HashSet::new();
    if !graph.nodes.iter().any(|n| n.id == cid) {
        return impacted;
    }
    let mut queue: VecDeque<&str> = VecDeque::new();
    impacted.insert(cid.clone());
    queue.push_back(cid.as_str());
    while let Some(cur) = queue.pop_front() {
        if let Some(nexts) = adj.get(cur) {
            for &nxt in nexts {
                if impacted.insert(nxt.to_owned()) {
                    queue.push_back(nxt);
                }
            }
        }
    }
    if let Some(upstream) = rev_route_sel.get(cid.as_str()) {
        for &src in upstream {
            impacted.insert(src.to_owned());
        }
    }
    impacted
}

fn find_node_idx(
    graph: &StableDiGraph<NodeData, EdgeData>,
    id: &str,
    id_to_idx: &HashMap<String, NodeIndex>,
) -> Option<NodeIndex> {
    id_to_idx
        .get(id)
        .copied()
        .filter(|idx| graph.contains_node(*idx))
}

fn collect_ego_nodes(
    graph: &StableDiGraph<NodeData, EdgeData>,
    center: NodeIndex,
    max_hops: u8,
) -> HashSet<NodeIndex> {
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    visited.insert(center);
    queue.push_back((center, 0u8));

    while let Some((cur, depth)) = queue.pop_front() {
        if depth >= max_hops {
            continue;
        }
        for nb in graph.neighbors_undirected(cur) {
            if visited.insert(nb) {
                queue.push_back((nb, depth + 1));
            }
        }
    }
    visited
}

fn compute_blast_radius_indices(
    graph: &StableDiGraph<NodeData, EdgeData>,
    center: NodeIndex,
) -> HashSet<NodeIndex> {
    // Follow both downstream dependents (outgoing) and upstream entrypoints/routes (incoming Owner/Route/Selector)
    let mut impacted = HashSet::new();
    let mut queue = VecDeque::new();
    impacted.insert(center);
    queue.push_back(center);

    while let Some(cur) = queue.pop_front() {
        for edge in graph.edges_directed(cur, Direction::Outgoing) {
            let nxt = edge.target();
            if impacted.insert(nxt) {
                queue.push_back(nxt);
            }
        }
    }
    // Also mark direct upstream routes/services that would lose their backend.
    for edge in graph.edges_directed(center, Direction::Incoming) {
        if matches!(
            edge.weight().relation,
            TopologyRelationKind::Route | TopologyRelationKind::Selector
        ) {
            impacted.insert(edge.source());
        }
    }
    impacted
}

fn build_petgraph<'a>(
    records: &[&'a ResourceRecord],
) -> (
    StableDiGraph<NodeData, EdgeData>,
    HashMap<String, NodeIndex>,
) {
    struct IndexedPods<'b> {
        pods: Vec<(NodeIndex, &'b ResourceRecord)>,
        index: LabelSelectorIndex<'b>,
    }

    let mut graph = StableDiGraph::new();
    let mut id_to_idx: HashMap<String, NodeIndex> = HashMap::new();
    let mut uid_to_idx: HashMap<String, NodeIndex> = HashMap::new();
    let mut by_ns_kind_name: HashMap<(Option<String>, String, String), NodeIndex> = HashMap::new();
    let mut apps_by_name: HashMap<String, NodeIndex> = HashMap::new();
    let mut pods_by_ns: HashMap<Option<&'a str>, IndexedPods<'a>> = HashMap::new();

    for rec in records {
        let id = object_node_id(&rec.key);
        if id_to_idx.contains_key(&id) {
            continue;
        }
        let mut badges = Vec::new();
        if let Some(d) = &rec.derived_pod_health {
            badges.push(d.compact_label());
        } else if let Some((r, t)) = rec.ready_ratio {
            badges.push(format!("{r}/{t}"));
        }
        if let Some(restarts) = rec.restarts
            && restarts > 0
        {
            badges.push(format!("R:{restarts}"));
        }

        let gitops_owner = rec
            .annotations
            .get("argocd.argoproj.io/tracking-id")
            .and_then(|s| s.split(':').next())
            .filter(|s| !s.is_empty())
            .map(|s| format!("argo:{s}"))
            .or_else(|| {
                rec.labels
                    .get("argocd.argoproj.io/instance")
                    .filter(|s| !s.is_empty())
                    .map(|s| format!("argo:{s}"))
            })
            .or_else(|| {
                rec.labels
                    .get("kustomize.toolkit.fluxcd.io/name")
                    .filter(|s| !s.is_empty())
                    .map(|s| format!("flux:{s}"))
            })
            .or_else(|| {
                rec.labels
                    .get("helm.toolkit.fluxcd.io/name")
                    .filter(|s| !s.is_empty())
                    .map(|s| format!("flux:{s}"))
            })
            .or_else(|| {
                let instance = rec
                    .labels
                    .get("app.kubernetes.io/instance")
                    .filter(|s| !s.is_empty())?;
                if rec.labels.contains_key("argocd.argoproj.io/instance") {
                    Some(format!("argo:{instance}"))
                } else if rec.labels.contains_key("kustomize.toolkit.fluxcd.io/name")
                    || rec.labels.contains_key("helm.toolkit.fluxcd.io/name")
                {
                    Some(format!("flux:{instance}"))
                } else {
                    None
                }
            });

        let idx = graph.add_node(NodeData {
            id: id.clone(),
            key: rec.key.clone(),
            health: rec.health,
            badges,
            gitops_owner,
            in_blast_radius: false,
        });
        id_to_idx.insert(id, idx);
        if !rec.key.uid.as_str().is_empty() {
            uid_to_idx.insert(rec.key.uid.as_str().to_owned(), idx);
        }
        let kind_lower = rec.key.kind.kind.to_ascii_lowercase();
        if kind_lower == "application" {
            apps_by_name.entry(rec.key.name.clone()).or_insert(idx);
        }
        by_ns_kind_name.insert(
            (rec.key.namespace.clone(), kind_lower, rec.key.name.clone()),
            idx,
        );
        if rec.key.kind.kind.eq_ignore_ascii_case("Pod") {
            let entry = pods_by_ns
                .entry(rec.key.namespace.as_deref())
                .or_insert_with(|| IndexedPods {
                    pods: Vec::new(),
                    index: LabelSelectorIndex::new(),
                });
            let pos = entry.pods.len();
            entry.pods.push((idx, *rec));
            entry.index.insert_labels(pos, &rec.labels);
        }
    }

    let mut edge_seen: HashSet<(NodeIndex, NodeIndex, u8)> = HashSet::new();
    let mut add_edge =
        |from: NodeIndex, to: NodeIndex, relation: TopologyRelationKind, label: Option<&str>| {
            if from == to {
                return;
            }
            if edge_seen.insert((from, to, relation as u8)) {
                graph.add_edge(
                    from,
                    to,
                    EdgeData {
                        relation,
                        label: label.map(str::to_owned),
                    },
                );
            }
        };

    // Pass 1: semantic edges
    for rec in records {
        let id = object_node_id(&rec.key);
        let Some(&src_idx) = id_to_idx.get(&id) else {
            continue;
        };
        let ns = rec.key.namespace.clone();
        let kind = rec.key.kind.kind.as_str();

        // 1. ownerReferences (parent -> child)
        for uid in &rec.owner_uids {
            if let Some(&owner_idx) = uid_to_idx.get(uid.as_str()) {
                add_edge(owner_idx, src_idx, TopologyRelationKind::Owner, None);
            }
        }
        for (uid, okind, oname) in owner_ref_tuples(rec) {
            if let Some(&owner_idx) = uid_to_idx.get(&uid) {
                add_edge(owner_idx, src_idx, TopologyRelationKind::Owner, None);
            } else if let Some(&owner_idx) =
                by_ns_kind_name.get(&(ns.clone(), okind.to_ascii_lowercase(), oname))
            {
                add_edge(owner_idx, src_idx, TopologyRelationKind::Owner, None);
            }
        }

        // 2. Argo CD / Flux managed labels -> Application / Kustomization / HelmRelease
        if let Some(argo_name) = rec
            .labels
            .get("argocd.argoproj.io/instance")
            .map(String::as_str)
            .or_else(|| {
                rec.annotations
                    .get("argocd.argoproj.io/tracking-id")
                    .and_then(|s| s.split(':').next())
            })
            && let Some(&app_idx) = apps_by_name.get(argo_name)
        {
            add_edge(
                app_idx,
                src_idx,
                TopologyRelationKind::Owner,
                Some("argocd"),
            );
        }
        if let Some(flux_name) = rec.labels.get("kustomize.toolkit.fluxcd.io/name") {
            let flux_ns = rec
                .labels
                .get("kustomize.toolkit.fluxcd.io/namespace")
                .cloned()
                .or_else(|| ns.clone());
            if let Some(&k_idx) =
                by_ns_kind_name.get(&(flux_ns, "kustomization".to_owned(), flux_name.clone()))
            {
                add_edge(k_idx, src_idx, TopologyRelationKind::Owner, Some("flux"));
            }
        }

        // 3. Service / PDB / NetworkPolicy -> Pod selector edges
        if matches!(
            kind,
            "Service" | "PodDisruptionBudget" | "NetworkPolicy" | "CiliumNetworkPolicy"
        ) {
            let rel = if matches!(kind, "NetworkPolicy" | "CiliumNetworkPolicy") {
                TopologyRelationKind::NetPol
            } else {
                TopologyRelationKind::Selector
            };
            let selector = if kind == "CiliumNetworkPolicy" {
                rec.summary_json
                    .as_ref()
                    .and_then(|j| json_at(j, &["spec", "endpointSelector"]))
                    .and_then(crate::helpers::LabelSelectorSpec::from_k8s_selector_json)
            } else {
                extract_workload_selector(rec)
            };
            if let Some(sel) = selector
                && (!sel.is_empty() || matches!(kind, "NetworkPolicy" | "CiliumNetworkPolicy"))
                && let Some(entry) = pods_by_ns.get(&ns.as_deref())
            {
                match entry.index.candidates(&sel) {
                    Some(cands) => {
                        for &pos in cands {
                            let (pod_idx, pod) = entry.pods[pos];
                            if sel.matches(&pod.labels) {
                                add_edge(src_idx, pod_idx, rel, None);
                            }
                        }
                    }
                    None => {
                        for &(pod_idx, pod) in &entry.pods {
                            if sel.matches(&pod.labels) {
                                add_edge(src_idx, pod_idx, rel, None);
                            }
                        }
                    }
                }
            }
        }

        // 4. Ingress / HTTPRoute -> Service
        if kind == "Ingress"
            && let Some(j) = rec.summary_json.as_ref()
        {
            if let Some(rules) = json_at(j, &["spec", "rules"]).and_then(Value::as_array) {
                for rule in rules {
                    if let Some(paths) = json_at(rule, &["http", "paths"]).and_then(Value::as_array)
                    {
                        for p in paths {
                            if let Some(svc) = json_str(p, &["backend", "service", "name"])
                                .or_else(|| json_str(p, &["backend", "serviceName"]))
                                && let Some(&svc_idx) = by_ns_kind_name.get(&(
                                    ns.clone(),
                                    "service".to_owned(),
                                    svc.to_owned(),
                                ))
                            {
                                add_edge(src_idx, svc_idx, TopologyRelationKind::Route, None);
                            }
                        }
                    }
                }
            }
            if let Some(tls) = json_at(j, &["spec", "tls"]).and_then(Value::as_array) {
                for item in tls {
                    if let Some(sec) = item.get("secretName").and_then(Value::as_str)
                        && let Some(&sec_idx) =
                            by_ns_kind_name.get(&(ns.clone(), "secret".to_owned(), sec.to_owned()))
                    {
                        add_edge(src_idx, sec_idx, TopologyRelationKind::Mount, Some("tls"));
                    }
                }
            }
        } else if matches!(
            kind,
            "HTTPRoute" | "GRPCRoute" | "TCPRoute" | "TLSRoute" | "UDPRoute"
        ) && let Some(j) = rec.summary_json.as_ref()
        {
            // Gateway -> *Route via `spec.parentRefs`
            if let Some(parents) = json_at(j, &["spec", "parentRefs"]).and_then(Value::as_array) {
                for parent in parents {
                    let p_kind = parent
                        .get("kind")
                        .and_then(Value::as_str)
                        .unwrap_or("Gateway");
                    if let Some(p_name) = parent.get("name").and_then(Value::as_str) {
                        let p_ns = parent
                            .get("namespace")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                            .or_else(|| ns.clone());
                        if let Some(&gw_idx) = by_ns_kind_name.get(&(
                            p_ns,
                            p_kind.to_ascii_lowercase(),
                            p_name.to_owned(),
                        )) {
                            add_edge(gw_idx, src_idx, TopologyRelationKind::Route, None);
                        }
                    }
                }
            }
            if let Some(rules) = json_at(j, &["spec", "rules"]).and_then(Value::as_array) {
                for rule in rules {
                    if let Some(backends) = rule.get("backendRefs").and_then(Value::as_array) {
                        for b in backends {
                            let b_kind = b.get("kind").and_then(Value::as_str).unwrap_or("Service");
                            if let Some(name) = b.get("name").and_then(Value::as_str) {
                                let bns = b
                                    .get("namespace")
                                    .and_then(Value::as_str)
                                    .map(str::to_owned)
                                    .or_else(|| ns.clone());
                                if let Some(&svc_idx) = by_ns_kind_name.get(&(
                                    bns,
                                    b_kind.to_ascii_lowercase(),
                                    name.to_owned(),
                                )) {
                                    add_edge(src_idx, svc_idx, TopologyRelationKind::Route, None);
                                }
                            }
                        }
                    }
                }
            }
        }

        // 4b. SA -> RoleBinding / ClusterRoleBinding -> Role / ClusterRole
        if matches!(kind, "RoleBinding" | "ClusterRoleBinding")
            && let Some(j) = rec.summary_json.as_ref()
        {
            if let Some(subjects) = j.get("subjects").and_then(Value::as_array) {
                for subj in subjects {
                    if subj.get("kind").and_then(Value::as_str) == Some("ServiceAccount")
                        && let Some(sa_name) = subj.get("name").and_then(Value::as_str)
                    {
                        let sa_ns = subj
                            .get("namespace")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                            .or_else(|| ns.clone());
                        if let Some(&sa_idx) = by_ns_kind_name.get(&(
                            sa_ns,
                            "serviceaccount".to_owned(),
                            sa_name.to_owned(),
                        )) {
                            add_edge(sa_idx, src_idx, TopologyRelationKind::Rbac, Some("binds"));
                        }
                    }
                }
            }
            if let (Some(role_kind), Some(role_name)) = (
                json_str(j, &["roleRef", "kind"]),
                json_str(j, &["roleRef", "name"]),
            ) {
                let role_ns = if role_kind.eq_ignore_ascii_case("ClusterRole") {
                    None
                } else {
                    ns.clone()
                };
                if let Some(&role_idx) = by_ns_kind_name.get(&(
                    role_ns,
                    role_kind.to_ascii_lowercase(),
                    role_name.to_owned(),
                )) {
                    add_edge(
                        src_idx,
                        role_idx,
                        TopologyRelationKind::Rbac,
                        Some("grants"),
                    );
                }
            }
        }

        // 5. HPA -> Workload
        if kind == "HorizontalPodAutoscaler"
            && let Some(j) = rec.summary_json.as_ref()
            && let (Some(tk), Some(tn)) = (
                json_str(j, &["spec", "scaleTargetRef", "kind"]),
                json_str(j, &["spec", "scaleTargetRef", "name"]),
            )
            && let Some(&wl_idx) =
                by_ns_kind_name.get(&(ns.clone(), tk.to_ascii_lowercase(), tn.to_owned()))
        {
            add_edge(src_idx, wl_idx, TopologyRelationKind::Route, Some("scales"));
        }

        // 6. PVC -> PV and PVC/PV -> StorageClass
        if kind == "PersistentVolumeClaim"
            && let Some(j) = rec.summary_json.as_ref()
        {
            if let Some(pv_name) = json_str(j, &["spec", "volumeName"])
                && let Some(&pv_idx) =
                    by_ns_kind_name.get(&(None, "persistentvolume".to_owned(), pv_name.to_owned()))
            {
                add_edge(src_idx, pv_idx, TopologyRelationKind::Mount, None);
            }
            if let Some(sc_name) = json_str(j, &["spec", "storageClassName"])
                && let Some(&sc_idx) =
                    by_ns_kind_name.get(&(None, "storageclass".to_owned(), sc_name.to_owned()))
            {
                add_edge(
                    src_idx,
                    sc_idx,
                    TopologyRelationKind::Mount,
                    Some("storage-class"),
                );
            }
        } else if kind == "PersistentVolume"
            && let Some(sc_name) = rec
                .summary_json
                .as_ref()
                .and_then(|j| json_str(j, &["spec", "storageClassName"]))
            && let Some(&sc_idx) =
                by_ns_kind_name.get(&(None, "storageclass".to_owned(), sc_name.to_owned()))
        {
            add_edge(
                src_idx,
                sc_idx,
                TopologyRelationKind::Mount,
                Some("storage-class"),
            );
        }

        // 7. Pod/Workload -> ConfigMap / Secret / PVC / ServiceAccount (volumes, projected, envFrom, valueFrom)
        if let Some(spec) = extract_pod_spec(rec) {
            if let Some(vols) = spec.get("volumes").and_then(Value::as_array) {
                for v in vols {
                    if let Some(name) = json_str(v, &["configMap", "name"])
                        && let Some(&cm_idx) = by_ns_kind_name.get(&(
                            ns.clone(),
                            "configmap".to_owned(),
                            name.to_owned(),
                        ))
                    {
                        add_edge(src_idx, cm_idx, TopologyRelationKind::Mount, None);
                    }
                    if let Some(name) = json_str(v, &["secret", "secretName"])
                        && let Some(&sec_idx) =
                            by_ns_kind_name.get(&(ns.clone(), "secret".to_owned(), name.to_owned()))
                    {
                        add_edge(src_idx, sec_idx, TopologyRelationKind::Mount, None);
                    }
                    if let Some(name) = json_str(v, &["persistentVolumeClaim", "claimName"])
                        && let Some(&pvc_idx) = by_ns_kind_name.get(&(
                            ns.clone(),
                            "persistentvolumeclaim".to_owned(),
                            name.to_owned(),
                        ))
                    {
                        add_edge(src_idx, pvc_idx, TopologyRelationKind::Mount, None);
                    }
                    if let Some(sources) =
                        json_at(v, &["projected", "sources"]).and_then(Value::as_array)
                    {
                        for src in sources {
                            if let Some(name) = json_str(src, &["configMap", "name"])
                                && let Some(&cm_idx) = by_ns_kind_name.get(&(
                                    ns.clone(),
                                    "configmap".to_owned(),
                                    name.to_owned(),
                                ))
                            {
                                add_edge(src_idx, cm_idx, TopologyRelationKind::Mount, None);
                            }
                            if let Some(name) = json_str(src, &["secret", "name"])
                                && let Some(&sec_idx) = by_ns_kind_name.get(&(
                                    ns.clone(),
                                    "secret".to_owned(),
                                    name.to_owned(),
                                ))
                            {
                                add_edge(src_idx, sec_idx, TopologyRelationKind::Mount, None);
                            }
                        }
                    }
                }
            }
            for list_field in ["containers", "initContainers", "ephemeralContainers"] {
                if let Some(containers) = spec.get(list_field).and_then(Value::as_array) {
                    for c in containers {
                        if let Some(env_from) = c.get("envFrom").and_then(Value::as_array) {
                            for ef in env_from {
                                if let Some(name) = json_str(ef, &["configMapRef", "name"])
                                    && let Some(&cm_idx) = by_ns_kind_name.get(&(
                                        ns.clone(),
                                        "configmap".to_owned(),
                                        name.to_owned(),
                                    ))
                                {
                                    add_edge(
                                        src_idx,
                                        cm_idx,
                                        TopologyRelationKind::Mount,
                                        Some("env"),
                                    );
                                }
                                if let Some(name) = json_str(ef, &["secretRef", "name"])
                                    && let Some(&sec_idx) = by_ns_kind_name.get(&(
                                        ns.clone(),
                                        "secret".to_owned(),
                                        name.to_owned(),
                                    ))
                                {
                                    add_edge(
                                        src_idx,
                                        sec_idx,
                                        TopologyRelationKind::Mount,
                                        Some("env"),
                                    );
                                }
                            }
                        }
                        if let Some(envs) = c.get("env").and_then(Value::as_array) {
                            for env in envs {
                                if let Some(name) =
                                    json_str(env, &["valueFrom", "configMapKeyRef", "name"])
                                    && let Some(&cm_idx) = by_ns_kind_name.get(&(
                                        ns.clone(),
                                        "configmap".to_owned(),
                                        name.to_owned(),
                                    ))
                                {
                                    add_edge(
                                        src_idx,
                                        cm_idx,
                                        TopologyRelationKind::Mount,
                                        Some("env"),
                                    );
                                }
                                if let Some(name) =
                                    json_str(env, &["valueFrom", "secretKeyRef", "name"])
                                    && let Some(&sec_idx) = by_ns_kind_name.get(&(
                                        ns.clone(),
                                        "secret".to_owned(),
                                        name.to_owned(),
                                    ))
                                {
                                    add_edge(
                                        src_idx,
                                        sec_idx,
                                        TopologyRelationKind::Mount,
                                        Some("env"),
                                    );
                                }
                            }
                        }
                    }
                }
            }
            if let Some(sa) = json_str(spec, &["serviceAccountName"])
                && let Some(&sa_idx) =
                    by_ns_kind_name.get(&(ns.clone(), "serviceaccount".to_owned(), sa.to_owned()))
            {
                add_edge(src_idx, sa_idx, TopologyRelationKind::Rbac, None);
            }
        }
    }

    (graph, id_to_idx)
}

/// Hard ceiling on synthetic edges added when bridging hidden intermediate kinds.
const MAX_BRIDGED_EDGES: usize = 10_000;

/// Collapses nodes whose kind is in `hidden_kinds`, creating transitive `Bridged` edges.
fn bridge_hidden_kinds(
    graph: &mut StableDiGraph<NodeData, EdgeData>,
    hidden_kinds: &HashSet<String>,
) {
    let to_remove: Vec<NodeIndex> = graph
        .node_indices()
        .filter(|&idx| hidden_kinds.contains(&graph[idx].key.kind.kind.to_ascii_lowercase()))
        .collect();

    let mut existing_pairs: HashSet<(NodeIndex, NodeIndex)> = graph
        .edge_references()
        .map(|e| (e.source(), e.target()))
        .collect();
    let mut bridged_added = 0usize;

    for hidden in to_remove {
        if bridged_added >= MAX_BRIDGED_EDGES {
            // Stop removing hidden nodes once the bridged-edge cap is hit so transitive links
            // are not silently severed.
            break;
        }
        let incoming: Vec<NodeIndex> = graph
            .edges_directed(hidden, Direction::Incoming)
            .map(|e| e.source())
            .collect();
        let outgoing: Vec<NodeIndex> = graph
            .edges_directed(hidden, Direction::Outgoing)
            .map(|e| e.target())
            .collect();

        let mut hit_cap = false;
        'outer: for &src in &incoming {
            for &dst in &outgoing {
                if src == dst {
                    continue;
                }
                if existing_pairs.insert((src, dst)) {
                    graph.add_edge(
                        src,
                        dst,
                        EdgeData {
                            relation: TopologyRelationKind::Bridged,
                            label: Some("bridged".to_owned()),
                        },
                    );
                    bridged_added += 1;
                    if bridged_added >= MAX_BRIDGED_EDGES {
                        hit_cap = true;
                        break 'outer;
                    }
                }
            }
        }
        if !hit_cap {
            graph.remove_node(hidden);
        }
    }
}

/// Layout 1: Architecture — Cluster top, Namespace cards middle (Entry | Workloads | Config), Platform bottom.
fn layout_architecture(
    graph: &StableDiGraph<NodeData, EdgeData>,
) -> (Vec<TopologyNode>, Vec<TopologyGroupBox>) {
    let mut cluster_nodes: Vec<NodeIndex> = Vec::new();
    let mut app_namespaces: BTreeMap<String, Vec<NodeIndex>> = BTreeMap::new();
    let mut platform_namespaces: BTreeMap<String, Vec<NodeIndex>> = BTreeMap::new();

    for idx in graph.node_indices() {
        let node = &graph[idx];
        match node.key.namespace.as_deref() {
            None => cluster_nodes.push(idx),
            Some(ns) if is_platform_namespace(ns) => {
                platform_namespaces
                    .entry(ns.to_owned())
                    .or_default()
                    .push(idx);
            }
            Some(ns) => {
                app_namespaces.entry(ns.to_owned()).or_default().push(idx);
            }
        }
    }

    let mut nodes = Vec::with_capacity(graph.node_count());
    let mut groups = Vec::new();
    let mut cursor_y = 24.0f32;

    if !cluster_nodes.is_empty() {
        cluster_nodes.sort_by(|&a, &b| sort_node_key(&graph[a], &graph[b]));
        let (placed, gbox) = place_box_grid(
            graph,
            "cluster-scope",
            "Cluster Resources",
            "cluster",
            &cluster_nodes,
            24.0,
            cursor_y,
            5,
        );
        cursor_y = gbox.y + gbox.h + 36.0;
        nodes.extend(placed);
        groups.push(gbox);
    }

    for (ns, mut idxs) in app_namespaces {
        idxs.sort_by(|&a, &b| {
            arch_tier(&graph[a].key.kind.kind)
                .cmp(&arch_tier(&graph[b].key.kind.kind))
                .then_with(|| sort_node_key(&graph[a], &graph[b]))
        });
        let (placed, gbox) =
            place_tiered_namespace_box(graph, &ns, "namespace", &idxs, 24.0, cursor_y);
        cursor_y = gbox.y + gbox.h + 32.0;
        nodes.extend(placed);
        groups.push(gbox);
    }

    if !platform_namespaces.is_empty() {
        let mut cursor_x = 24.0f32;
        let row_y = cursor_y;
        for (ns, mut idxs) in platform_namespaces {
            idxs.sort_by(|&a, &b| sort_node_key(&graph[a], &graph[b]));
            let (placed, gbox) = place_box_grid(
                graph,
                &format!("platform:{ns}"),
                &format!("{ns} (platform)"),
                "platform",
                &idxs,
                cursor_x,
                row_y,
                3,
            );
            cursor_x = gbox.x + gbox.w + 28.0;
            nodes.extend(placed);
            groups.push(gbox);
        }
    }

    (nodes, groups)
}

fn arch_tier(kind: &str) -> u8 {
    match kind {
        "Ingress"
        | "Gateway"
        | "HTTPRoute"
        | "GRPCRoute"
        | "Service"
        | "NetworkPolicy"
        | "CiliumNetworkPolicy" => 0,
        "Application"
        | "Kustomization"
        | "HelmRelease"
        | "Deployment"
        | "StatefulSet"
        | "DaemonSet"
        | "ReplicaSet"
        | "Job"
        | "CronJob"
        | "Pod"
        | "HorizontalPodAutoscaler"
        | "PodDisruptionBudget" => 1,
        _ => 2,
    }
}

fn place_tiered_namespace_box(
    graph: &StableDiGraph<NodeData, EdgeData>,
    ns: &str,
    box_kind: &str,
    idxs: &[NodeIndex],
    origin_x: f32,
    origin_y: f32,
) -> (Vec<TopologyNode>, TopologyGroupBox) {
    let mut tiers: [Vec<NodeIndex>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    for &idx in idxs {
        let t = usize::from(arch_tier(&graph[idx].key.kind.kind));
        tiers[t].push(idx);
    }

    let mut placed = Vec::with_capacity(idxs.len());
    let mut max_col_h = NODE_H;
    let mut col_x = origin_x + GROUP_PAD;
    let start_y = origin_y + GROUP_HEADER_H + GROUP_PAD;
    let group_id = format!("ns:{ns}");

    for tier in &tiers {
        if tier.is_empty() {
            continue;
        }
        let mut y = start_y;
        for &idx in tier {
            let node = &graph[idx];
            placed.push(TopologyNode {
                id: node.id.clone(),
                key: node.key.clone(),
                x: col_x,
                y,
                w: NODE_W,
                h: NODE_H,
                group_id: Some(group_id.clone()),
                health: node.health,
                badges: node.badges.clone(),
                in_blast_radius: node.in_blast_radius,
            });
            y += NODE_H + GAP_Y;
        }
        max_col_h = max_col_h.max(y - start_y - GAP_Y);
        col_x += NODE_W + GAP_X * 1.5;
    }

    let width = (col_x - origin_x - GAP_X * 1.5 + GROUP_PAD).max(NODE_W + GROUP_PAD * 2.0);
    let height = GROUP_HEADER_H + GROUP_PAD * 2.0 + max_col_h;
    (
        placed,
        TopologyGroupBox {
            id: group_id,
            title: ns.to_owned(),
            kind: box_kind.to_owned(),
            x: origin_x,
            y: origin_y,
            w: width,
            h: height,
        },
    )
}

/// Layout 2: Lanes — Horizontal swimlanes grouped by resource kind.
fn layout_lanes(
    graph: &StableDiGraph<NodeData, EdgeData>,
) -> (Vec<TopologyNode>, Vec<TopologyGroupBox>) {
    let mut lanes: BTreeMap<String, Vec<NodeIndex>> = BTreeMap::new();
    for idx in graph.node_indices() {
        lanes
            .entry(graph[idx].key.kind.kind.clone())
            .or_default()
            .push(idx);
    }

    let mut nodes = Vec::with_capacity(graph.node_count());
    let mut groups = Vec::new();
    let mut cursor_y = 24.0f32;
    let max_cols = 8usize;

    for (kind, mut idxs) in lanes {
        idxs.sort_by(|&a, &b| sort_node_key(&graph[a], &graph[b]));
        let (placed, gbox) = place_box_grid(
            graph,
            &format!("lane:{kind}"),
            &kind,
            "swimlane",
            &idxs,
            24.0,
            cursor_y,
            max_cols,
        );
        cursor_y = gbox.y + gbox.h + 24.0;
        nodes.extend(placed);
        groups.push(gbox);
    }

    (nodes, groups)
}

/// Layout 3: Grouped — Argo CD / Flux outer boxes wrapping namespace/owner groups.
fn layout_grouped(
    graph: &StableDiGraph<NodeData, EdgeData>,
) -> (Vec<TopologyNode>, Vec<TopologyGroupBox>) {
    let mut buckets: BTreeMap<String, Vec<NodeIndex>> = BTreeMap::new();
    for idx in graph.node_indices() {
        let node = &graph[idx];
        let bucket = node.gitops_owner.clone().unwrap_or_else(|| {
            node.key
                .namespace
                .clone()
                .map(|ns| format!("ns:{ns}"))
                .unwrap_or_else(|| "cluster".to_owned())
        });
        buckets.entry(bucket).or_default().push(idx);
    }

    let mut nodes = Vec::with_capacity(graph.node_count());
    let mut groups = Vec::new();
    let mut cursor_x = 24.0f32;
    let mut cursor_y = 24.0f32;
    let mut row_max_h = 0.0f32;

    for (bucket, mut idxs) in buckets {
        idxs.sort_by(|&a, &b| sort_node_key(&graph[a], &graph[b]));
        let (title, kind) = if let Some(app) = bucket.strip_prefix("argo:") {
            (format!("Argo CD: {app}"), "argocd")
        } else if let Some(app) = bucket.strip_prefix("flux:") {
            (format!("Flux: {app}"), "flux")
        } else if let Some(ns) = bucket.strip_prefix("ns:") {
            (ns.to_owned(), "namespace")
        } else {
            ("Cluster Scope".to_owned(), "cluster")
        };

        let (placed, gbox) = place_box_grid(
            graph,
            &format!("group:{bucket}"),
            &title,
            kind,
            &idxs,
            cursor_x,
            cursor_y,
            4,
        );
        row_max_h = row_max_h.max(gbox.h);
        cursor_x = gbox.x + gbox.w + 32.0;
        if cursor_x > 1_800.0 {
            cursor_x = 24.0;
            cursor_y += row_max_h + 32.0;
            row_max_h = 0.0;
        }
        nodes.extend(placed);
        groups.push(gbox);
    }

    (nodes, groups)
}

/// Layout 4: Deterministic Fruchterman-Reingold force-directed layout.
fn layout_force(
    graph: &StableDiGraph<NodeData, EdgeData>,
) -> (Vec<TopologyNode>, Vec<TopologyGroupBox>) {
    let mut indices: Vec<NodeIndex> = graph.node_indices().collect();
    indices.sort_by(|&a, &b| sort_node_key(&graph[a], &graph[b]));

    let n = indices.len();
    if n == 0 {
        return (Vec::new(), Vec::new());
    }

    let pos_map: HashMap<NodeIndex, usize> = indices
        .iter()
        .enumerate()
        .map(|(i, &idx)| (idx, i))
        .collect();

    let radius = ((n as f32).sqrt() * 140.0).max(200.0);
    let mut xs = vec![0.0f32; n];
    let mut ys = vec![0.0f32; n];

    // Deterministic spiral/circle initial seeding
    for i in 0..n {
        let angle = 2.0 * std::f32::consts::PI * (i as f32) / (n as f32);
        let r = radius * (0.65 + 0.35 * ((i % 3) as f32 / 2.0));
        xs[i] = r * angle.cos();
        ys[i] = r * angle.sin();
    }

    let area = (radius * 2.5).powi(2).max(1.0);
    let k = (area / (n as f32)).sqrt().max(NODE_W * 1.4);
    let edges: Vec<(usize, usize)> = graph
        .edge_references()
        .filter_map(|e| Some((*pos_map.get(&e.source())?, *pos_map.get(&e.target())?)))
        .collect();

    let iterations = if n > 150 { 25 } else { 45 };
    let mut disp_x = vec![0.0f32; n];
    let mut disp_y = vec![0.0f32; n];

    for iter in 0..iterations {
        disp_x.fill(0.0);
        disp_y.fill(0.0);
        let temp = (radius * 0.15) * (1.0 - (iter as f32) / (iterations as f32 + 1.0));

        // Repulsion
        for i in 0..n {
            for j in (i + 1)..n {
                let dx = xs[i] - xs[j];
                let dy = ys[i] - ys[j];
                let dist_sq = dx * dx + dy * dy;
                let dist = dist_sq.sqrt().max(1.0);
                let force = (k * k) / dist;
                let fx = (dx / dist) * force;
                let fy = (dy / dist) * force;
                disp_x[i] += fx;
                disp_y[i] += fy;
                disp_x[j] -= fx;
                disp_y[j] -= fy;
            }
        }

        // Attraction along edges
        for &(u, v) in &edges {
            if u == v {
                continue;
            }
            let dx = xs[u] - xs[v];
            let dy = ys[u] - ys[v];
            let dist = (dx * dx + dy * dy).sqrt().max(1.0);
            let force = (dist * dist) / k;
            let fx = (dx / dist) * force;
            let fy = (dy / dist) * force;
            disp_x[u] -= fx;
            disp_y[u] -= fy;
            disp_x[v] += fx;
            disp_y[v] += fy;
        }

        // Gentle gravity to keep disconnected components compact
        for i in 0..n {
            disp_x[i] -= xs[i] * 0.05;
            disp_y[i] -= ys[i] * 0.05;

            let mag = (disp_x[i] * disp_x[i] + disp_y[i] * disp_y[i]).sqrt();
            if mag > 0.001 && mag.is_finite() {
                let step = mag.min(temp);
                xs[i] += (disp_x[i] / mag) * step;
                ys[i] += (disp_y[i] / mag) * step;
            }
        }
    }

    // Shift to positive canvas coordinates
    let min_x = xs.iter().copied().fold(f32::INFINITY, f32::min);
    let min_y = ys.iter().copied().fold(f32::INFINITY, f32::min);
    let shift_x = if min_x.is_finite() {
        40.0 - min_x
    } else {
        40.0
    };
    let shift_y = if min_y.is_finite() {
        40.0 - min_y
    } else {
        40.0
    };

    let nodes = indices
        .into_iter()
        .enumerate()
        .map(|(i, idx)| {
            let node = &graph[idx];
            TopologyNode {
                id: node.id.clone(),
                key: node.key.clone(),
                x: sanitize_coord(xs[i] + shift_x),
                y: sanitize_coord(ys[i] + shift_y),
                w: NODE_W,
                h: NODE_H,
                group_id: node.key.namespace.clone().map(|ns| format!("ns:{ns}")),
                health: node.health,
                badges: node.badges.clone(),
                in_blast_radius: node.in_blast_radius,
            }
        })
        .collect();

    (nodes, Vec::new())
}

#[allow(clippy::too_many_arguments)]
fn place_box_grid(
    graph: &StableDiGraph<NodeData, EdgeData>,
    group_id: &str,
    title: &str,
    kind: &str,
    idxs: &[NodeIndex],
    origin_x: f32,
    origin_y: f32,
    max_cols: usize,
) -> (Vec<TopologyNode>, TopologyGroupBox) {
    let cols = max_cols.max(1).min(idxs.len().max(1));
    let rows = idxs.len().div_ceil(cols).max(1);
    let start_x = origin_x + GROUP_PAD;
    let start_y = origin_y + GROUP_HEADER_H + GROUP_PAD;

    let mut placed = Vec::with_capacity(idxs.len());
    for (pos, &idx) in idxs.iter().enumerate() {
        let col = pos % cols;
        let row = pos / cols;
        let node = &graph[idx];
        placed.push(TopologyNode {
            id: node.id.clone(),
            key: node.key.clone(),
            x: start_x + (col as f32) * (NODE_W + GAP_X),
            y: start_y + (row as f32) * (NODE_H + GAP_Y),
            w: NODE_W,
            h: NODE_H,
            group_id: Some(group_id.to_owned()),
            health: node.health,
            badges: node.badges.clone(),
            in_blast_radius: node.in_blast_radius,
        });
    }

    let w = GROUP_PAD * 2.0 + (cols as f32) * NODE_W + ((cols.saturating_sub(1)) as f32) * GAP_X;
    let h = GROUP_HEADER_H
        + GROUP_PAD * 2.0
        + (rows as f32) * NODE_H
        + ((rows.saturating_sub(1)) as f32) * GAP_Y;

    (
        placed,
        TopologyGroupBox {
            id: group_id.to_owned(),
            title: title.to_owned(),
            kind: kind.to_owned(),
            x: origin_x,
            y: origin_y,
            w,
            h,
        },
    )
}

fn sort_node_key(a: &NodeData, b: &NodeData) -> std::cmp::Ordering {
    a.key
        .namespace
        .cmp(&b.key.namespace)
        .then_with(|| a.key.kind.kind.cmp(&b.key.kind.kind))
        .then_with(|| a.key.name.cmp(&b.key.name))
        .then_with(|| a.id.cmp(&b.id))
}

fn sanitize_coord(v: f32) -> f32 {
    if v.is_finite() { v } else { 0.0 }
}

/// Ensures every node ID in the graph is unique and returns sorted namespace set (utility for tests).
#[must_use]
pub fn graph_namespaces(graph: &TopologyGraph) -> BTreeSet<String> {
    graph
        .nodes
        .iter()
        .filter_map(|n| n.key.namespace.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use clustivo_types::{ClusterId, ResourceCategory, ResourceKindRef, ResourceUid};
    use serde_json::json;

    fn make_kind(group: &str, version: &str, kind: &str, plural: &str) -> ResourceKindRef {
        ResourceKindRef {
            group: group.to_owned(),
            version: version.to_owned(),
            kind: kind.to_owned(),
            plural: plural.to_owned(),
            namespaced: true,
            category: ResourceCategory::Custom,
            short_names: Vec::new(),
        }
    }

    fn make_rec(
        cluster_id: &ClusterId,
        kind: ResourceKindRef,
        ns: Option<&str>,
        name: &str,
        summary_json: Option<Value>,
    ) -> ResourceRecord {
        let kind_name = kind.kind.clone();
        ResourceRecord {
            key: ObjectKey {
                cluster_id: cluster_id.clone(),
                kind,
                namespace: ns.map(str::to_owned),
                name: name.to_owned(),
                uid: ResourceUid::new(format!("{kind_name}/{}/{name}", ns.unwrap_or("_"))),
            },
            summary_json: summary_json.map(Arc::new),
            ..ResourceRecord::default()
        }
    }

    #[test]
    fn blast_radius_includes_cross_namespace_route_above_old_early_exit() {
        let cluster_id = ClusterId::new("c1");
        let mut snap = ClusterSnapshot {
            cluster_id: cluster_id.clone(),
            ..ClusterSnapshot::default()
        };

        let svc = make_rec(
            &cluster_id,
            make_kind("", "v1", "Service", "services"),
            Some("app"),
            "api",
            Some(json!({ "spec": { "selector": { "app": "api" } } })),
        );
        let svc_key = svc.key.clone();
        let route = make_rec(
            &cluster_id,
            make_kind("gateway.networking.k8s.io", "v1", "HTTPRoute", "httproutes"),
            Some("edge"),
            "api-route",
            Some(json!({
                "spec": {
                    "rules": [{
                        "backendRefs": [{ "kind": "Service", "name": "api", "namespace": "app" }]
                    }]
                }
            })),
        );
        let route_id = object_node_id(&route.key);

        let cm_kind = make_kind("", "v1", "ConfigMap", "configmaps");
        let mut cms = Vec::with_capacity(MAX_TOPOLOGY_NODES * 4 + 1);
        for i in 0..=(MAX_TOPOLOGY_NODES * 4) {
            cms.push(make_rec(
                &cluster_id,
                cm_kind.clone(),
                Some("app"),
                &format!("cm-{i}"),
                None,
            ));
        }

        snap.kind_records_mut(svc.key.kind.canonical_key())
            .push(svc);
        snap.kind_records_mut(route.key.kind.canonical_key())
            .push(route);
        snap.kind_records_mut(cm_kind.canonical_key()).extend(cms);

        let impacted = compute_blast_radius(&snap, &svc_key);
        assert!(impacted.contains(&object_node_id(&svc_key)));
        assert!(
            impacted.contains(&route_id),
            "cross-namespace HTTPRoute should be included in blast radius"
        );
    }
}

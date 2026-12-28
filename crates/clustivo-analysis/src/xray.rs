//! `kubectl-tree` / k9s XRay hierarchical tree builder from `ownerReferences` + selectors.

use std::collections::{BTreeMap, HashMap, HashSet};

use clustivo_types::{ClusterSnapshot, HealthLevel, ObjectKey, ResourceRecord, XRayTreeNode};
use serde_json::Value;

use crate::helpers::{
    LabelSelectorIndex, all_resources, extract_pod_spec, extract_workload_selector, json_at,
    json_str, object_node_id, owner_ref_tuples,
};

/// Builds a cycle-safe `ownerReferences` + selector hierarchy tree with health rollups.
#[must_use]
pub fn build_xray_tree(
    snapshot: &ClusterSnapshot,
    namespace: Option<&str>,
    root: Option<&ObjectKey>,
) -> Vec<XRayTreeNode> {
    let records: Vec<&ResourceRecord> = all_resources(snapshot)
        .into_iter()
        .filter(|r| match namespace {
            Some(ns) => r.key.namespace.as_deref() == Some(ns) || r.key.namespace.is_none(),
            None => true,
        })
        .collect();

    if records.is_empty() {
        return Vec::new();
    }

    struct IndexedPods<'a> {
        pods: Vec<(&'a ResourceRecord, String)>,
        index: LabelSelectorIndex<'a>,
    }

    impl<'a> IndexedPods<'a> {
        fn new() -> Self {
            Self {
                pods: Vec::new(),
                index: LabelSelectorIndex::new(),
            }
        }

        fn push(&mut self, pod: &'a ResourceRecord, id: String) {
            let pos = self.pods.len();
            self.index.insert_labels(pos, &pod.labels);
            self.pods.push((pod, id));
        }

        fn for_each_match(&self, sel: &crate::helpers::LabelSelectorSpec, mut f: impl FnMut(&str)) {
            match self.index.candidates(sel) {
                Some(cands) => {
                    for &pos in cands {
                        let (pod, pod_id) = &self.pods[pos];
                        if sel.matches(&pod.labels) {
                            f(pod_id);
                        }
                    }
                }
                None => {
                    for (pod, pod_id) in &self.pods {
                        if sel.matches(&pod.labels) {
                            f(pod_id);
                        }
                    }
                }
            }
        }
    }

    let mut by_id: HashMap<String, &ResourceRecord> = HashMap::new();
    let mut uid_to_id: HashMap<String, String> = HashMap::new();
    let mut by_ns_kind_name: HashMap<(Option<String>, String, String), String> = HashMap::new();
    let mut pods_by_ns: HashMap<Option<&str>, IndexedPods<'_>> = HashMap::new();

    for rec in &records {
        let id = object_node_id(&rec.key);
        by_id.insert(id.clone(), *rec);
        if !rec.key.uid.as_str().is_empty() {
            uid_to_id.insert(rec.key.uid.as_str().to_owned(), id.clone());
        }
        by_ns_kind_name.insert(
            (
                rec.key.namespace.clone(),
                rec.key.kind.kind.to_ascii_lowercase(),
                rec.key.name.clone(),
            ),
            id.clone(),
        );
        if rec.key.kind.kind.eq_ignore_ascii_case("Pod") {
            pods_by_ns
                .entry(rec.key.namespace.as_deref())
                .or_insert_with(IndexedPods::new)
                .push(rec, id);
        }
    }

    // Pre-index HPA / PDB / NetworkPolicy badges for compact XRay status annotations.
    let mut node_badges: HashMap<String, Vec<&'static str>> = HashMap::new();
    let add_badge =
        |map: &mut HashMap<String, Vec<&'static str>>, id: &str, badge: &'static str| {
            let entry = map.entry(id.to_owned()).or_default();
            if !entry.contains(&badge) {
                entry.push(badge);
            }
        };
    for rec in &records {
        match rec.key.kind.kind.as_str() {
            "HorizontalPodAutoscaler" => {
                if let Some(j) = rec.summary_json.as_deref()
                    && let (Some(tk), Some(tn)) = (
                        json_str(j, &["spec", "scaleTargetRef", "kind"]),
                        json_str(j, &["spec", "scaleTargetRef", "name"]),
                    )
                    && let Some(target_id) = by_ns_kind_name.get(&(
                        rec.key.namespace.clone(),
                        tk.to_ascii_lowercase(),
                        tn.to_owned(),
                    ))
                {
                    add_badge(&mut node_badges, target_id, "HPA");
                }
            }
            "PodDisruptionBudget" => {
                if let Some(j) = rec.summary_json.as_deref()
                    && let Some(sel_val) = json_at(j, &["spec", "selector"])
                    && let Some(sel) =
                        crate::helpers::LabelSelectorSpec::from_k8s_selector_json(sel_val)
                    && let Some(ns_pods) = pods_by_ns.get(&rec.key.namespace.as_deref())
                {
                    ns_pods.for_each_match(&sel, |pod_id| {
                        add_badge(&mut node_badges, pod_id, "PDB");
                    });
                }
            }
            "NetworkPolicy" => {
                if let Some(j) = rec.summary_json.as_deref()
                    && let Some(sel_val) = json_at(j, &["spec", "podSelector"])
                    && let Some(sel) =
                        crate::helpers::LabelSelectorSpec::from_k8s_selector_json(sel_val)
                    && let Some(ns_pods) = pods_by_ns.get(&rec.key.namespace.as_deref())
                {
                    ns_pods.for_each_match(&sel, |pod_id| {
                        add_badge(&mut node_badges, pod_id, "NetPol");
                    });
                }
            }
            _ => {}
        }
    }

    // Build parent -> children adjacency list (preserving determinism with BTreeMap + BTreeSet)
    let mut children_set: BTreeMap<String, HashSet<String>> = BTreeMap::new();
    let mut children_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut has_parent: HashSet<String> = HashSet::new();

    let mut link = |parent_id: &str, child_id: &str, mark_owned: bool| {
        if parent_id == child_id {
            return;
        }
        if children_set
            .entry(parent_id.to_owned())
            .or_default()
            .insert(child_id.to_owned())
        {
            children_map
                .entry(parent_id.to_owned())
                .or_default()
                .push(child_id.to_owned());
        }
        if mark_owned {
            has_parent.insert(child_id.to_owned());
        }
    };

    for rec in &records {
        let child_id = object_node_id(&rec.key);

        // 1. Explicit owner_uids
        for owner_uid in &rec.owner_uids {
            if let Some(pid) = uid_to_id.get(owner_uid.as_str()) {
                link(pid, &child_id, true);
            }
        }
        // 2. metadata.ownerReferences
        for (uid, okind, oname) in owner_ref_tuples(rec) {
            if let Some(pid) = uid_to_id.get(&uid) {
                link(pid, &child_id, true);
            } else if let Some(pid) =
                by_ns_kind_name.get(&(rec.key.namespace.clone(), okind.to_ascii_lowercase(), oname))
            {
                link(pid, &child_id, true);
            }
        }

        // 3. Service selector -> Pod (visual child without removing Pod from its owner if it has one)
        if rec.key.kind.kind.eq_ignore_ascii_case("Service")
            && let Some(sel) = extract_workload_selector(rec)
            && !sel.is_empty()
            && let Some(ns_pods) = pods_by_ns.get(&rec.key.namespace.as_deref())
        {
            ns_pods.for_each_match(&sel, |pod_id| {
                link(&child_id, pod_id, false);
            });
        }

        // 4. Ingress -> Service backend references
        if rec.key.kind.kind.eq_ignore_ascii_case("Ingress")
            && let Some(j) = rec.summary_json.as_ref()
        {
            if let Some(svc) = json_str(j, &["spec", "defaultBackend", "service", "name"])
                .or_else(|| json_str(j, &["spec", "backend", "serviceName"]))
                && let Some(svc_id) = by_ns_kind_name.get(&(
                    rec.key.namespace.clone(),
                    "service".to_owned(),
                    svc.to_owned(),
                ))
            {
                link(&child_id, svc_id, false);
            }
            if let Some(rules) = json_at(j, &["spec", "rules"]).and_then(Value::as_array) {
                for rule in rules {
                    if let Some(paths) = json_at(rule, &["http", "paths"]).and_then(Value::as_array)
                    {
                        for p in paths {
                            if let Some(svc) = json_str(p, &["backend", "service", "name"])
                                .or_else(|| json_str(p, &["backend", "serviceName"]))
                                && let Some(svc_id) = by_ns_kind_name.get(&(
                                    rec.key.namespace.clone(),
                                    "service".to_owned(),
                                    svc.to_owned(),
                                ))
                            {
                                link(&child_id, svc_id, false);
                            }
                        }
                    }
                }
            }
        }

        // 5. Pod -> ConfigMap / Secret / PVC leaf references
        if rec.key.kind.kind.eq_ignore_ascii_case("Pod")
            && let Some(spec) = extract_pod_spec(rec)
        {
            if let Some(vols) = spec.get("volumes").and_then(Value::as_array) {
                for v in vols {
                    if let Some(name) = json_str(v, &["configMap", "name"])
                        && let Some(cm_id) = by_ns_kind_name.get(&(
                            rec.key.namespace.clone(),
                            "configmap".to_owned(),
                            name.to_owned(),
                        ))
                    {
                        link(&child_id, cm_id, false);
                    }
                    if let Some(name) = json_str(v, &["secret", "secretName"])
                        && let Some(sec_id) = by_ns_kind_name.get(&(
                            rec.key.namespace.clone(),
                            "secret".to_owned(),
                            name.to_owned(),
                        ))
                    {
                        link(&child_id, sec_id, false);
                    }
                    if let Some(name) = json_str(v, &["persistentVolumeClaim", "claimName"])
                        && let Some(pvc_id) = by_ns_kind_name.get(&(
                            rec.key.namespace.clone(),
                            "persistentvolumeclaim".to_owned(),
                            name.to_owned(),
                        ))
                    {
                        link(&child_id, pvc_id, false);
                    }
                    if let Some(sources) =
                        json_at(v, &["projected", "sources"]).and_then(Value::as_array)
                    {
                        for src in sources {
                            if let Some(name) = json_str(src, &["configMap", "name"])
                                && let Some(cm_id) = by_ns_kind_name.get(&(
                                    rec.key.namespace.clone(),
                                    "configmap".to_owned(),
                                    name.to_owned(),
                                ))
                            {
                                link(&child_id, cm_id, false);
                            }
                            if let Some(name) = json_str(src, &["secret", "name"])
                                && let Some(sec_id) = by_ns_kind_name.get(&(
                                    rec.key.namespace.clone(),
                                    "secret".to_owned(),
                                    name.to_owned(),
                                ))
                            {
                                link(&child_id, sec_id, false);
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
                                    && let Some(cm_id) = by_ns_kind_name.get(&(
                                        rec.key.namespace.clone(),
                                        "configmap".to_owned(),
                                        name.to_owned(),
                                    ))
                                {
                                    link(&child_id, cm_id, false);
                                }
                                if let Some(name) = json_str(ef, &["secretRef", "name"])
                                    && let Some(sec_id) = by_ns_kind_name.get(&(
                                        rec.key.namespace.clone(),
                                        "secret".to_owned(),
                                        name.to_owned(),
                                    ))
                                {
                                    link(&child_id, sec_id, false);
                                }
                            }
                        }
                        if let Some(envs) = c.get("env").and_then(Value::as_array) {
                            for env in envs {
                                if let Some(name) =
                                    json_str(env, &["valueFrom", "configMapKeyRef", "name"])
                                    && let Some(cm_id) = by_ns_kind_name.get(&(
                                        rec.key.namespace.clone(),
                                        "configmap".to_owned(),
                                        name.to_owned(),
                                    ))
                                {
                                    link(&child_id, cm_id, false);
                                }
                                if let Some(name) =
                                    json_str(env, &["valueFrom", "secretKeyRef", "name"])
                                    && let Some(sec_id) = by_ns_kind_name.get(&(
                                        rec.key.namespace.clone(),
                                        "secret".to_owned(),
                                        name.to_owned(),
                                    ))
                                {
                                    link(&child_id, sec_id, false);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Sort children deterministically by (kind, name, id)
    for list in children_map.values_mut() {
        list.sort_by(|a, b| {
            let ra = by_id.get(a);
            let rb = by_id.get(b);
            match (ra, rb) {
                (Some(a_rec), Some(b_rec)) => a_rec
                    .key
                    .kind
                    .kind
                    .cmp(&b_rec.key.kind.kind)
                    .then_with(|| a_rec.key.name.cmp(&b_rec.key.name))
                    .then_with(|| a.cmp(b)),
                _ => a.cmp(b),
            }
        });
    }

    let sort_ids = |ids: &mut Vec<String>| {
        ids.sort_by(|a, b| {
            let ra = by_id.get(a);
            let rb = by_id.get(b);
            match (ra, rb) {
                (Some(a_rec), Some(b_rec)) => a_rec
                    .key
                    .namespace
                    .cmp(&b_rec.key.namespace)
                    .then_with(|| a_rec.key.kind.kind.cmp(&b_rec.key.kind.kind))
                    .then_with(|| a_rec.key.name.cmp(&b_rec.key.name))
                    .then_with(|| a.cmp(b)),
                _ => a.cmp(b),
            }
        });
    };

    let root_ids: Vec<String> = if let Some(root_key) = root {
        let rid = object_node_id(root_key);
        if by_id.contains_key(&rid) {
            vec![rid]
        } else {
            return Vec::new();
        }
    } else {
        let mut roots: Vec<String> = by_id
            .keys()
            .filter(|id| !has_parent.contains(*id))
            .cloned()
            .collect();
        sort_ids(&mut roots);
        roots
    };

    let mut visited_global = HashSet::new();
    let mut rolled_health_cache: HashMap<String, HealthLevel> = HashMap::new();
    let mut emitted_nodes = 0usize;
    let mut trees: Vec<XRayTreeNode> = Vec::new();
    for rid in root_ids {
        if emitted_nodes >= MAX_XRAY_NODES {
            break;
        }
        let mut active_path = HashSet::new();
        if let (Some(node), _) = build_node(
            &rid,
            &by_id,
            &children_map,
            &node_badges,
            &mut active_path,
            &mut visited_global,
            &mut rolled_health_cache,
            &mut emitted_nodes,
            0,
        ) {
            trees.push(node);
        }
    }

    // Emit deterministic fallback roots for any unvisited nodes trapped in pure ownerReferences cycles.
    if root.is_none() {
        let mut remaining: Vec<String> = by_id
            .keys()
            .filter(|id| !visited_global.contains(*id))
            .cloned()
            .collect();
        sort_ids(&mut remaining);
        for rid in remaining {
            if emitted_nodes >= MAX_XRAY_NODES {
                break;
            }
            if visited_global.contains(&rid) {
                continue;
            }
            let mut active_path = HashSet::new();
            if let (Some(node), _) = build_node(
                &rid,
                &by_id,
                &children_map,
                &node_badges,
                &mut active_path,
                &mut visited_global,
                &mut rolled_health_cache,
                &mut emitted_nodes,
                0,
            ) {
                trees.push(node);
            }
        }
    }

    trees
}

/// Hard node-emission budget preventing exponential blowup on dense shared-descendant DAGs.
const MAX_XRAY_NODES: usize = 10_000;

/// Returns `(node, truncated)`. Incomplete subtrees (depth or budget truncated) are NOT cached
/// in `rolled_health_cache` so a partial rollup never poisons later visits.
#[allow(clippy::too_many_arguments)]
fn build_node(
    id: &str,
    by_id: &HashMap<String, &ResourceRecord>,
    children_map: &BTreeMap<String, Vec<String>>,
    node_badges: &HashMap<String, Vec<&'static str>>,
    active_path: &mut HashSet<String>,
    visited_global: &mut HashSet<String>,
    rolled_health_cache: &mut HashMap<String, HealthLevel>,
    emitted_nodes: &mut usize,
    depth: usize,
) -> (Option<XRayTreeNode>, bool) {
    if depth > 32 || *emitted_nodes >= MAX_XRAY_NODES {
        return (None, true);
    }
    if !active_path.insert(id.to_owned()) {
        return (None, false);
    }
    let Some(rec) = by_id.get(id) else {
        active_path.remove(id);
        return (None, false);
    };
    *emitted_nodes += 1;

    let mut status = if let Some(d) = &rec.derived_pod_health {
        d.compact_label()
    } else if !rec.status_phase.is_empty() {
        rec.status_phase.clone()
    } else {
        "Unknown".to_owned()
    };
    if let Some(badges) = node_badges.get(id)
        && !badges.is_empty()
    {
        status = format!("{status} [{}]", badges.join(","));
    }

    // If this node's subtree was already expanded elsewhere in the DAG, emit it as a leaf
    // with its memoized rolled health instead of re-expanding its entire descendant subtree.
    if !visited_global.insert(id.to_owned()) {
        let cached_health = rolled_health_cache.get(id).copied().unwrap_or(rec.health);
        active_path.remove(id);
        return (
            Some(XRayTreeNode {
                id: id.to_owned(),
                key: rec.key.clone(),
                label: format!("{}/{}", rec.key.kind.kind, rec.key.name),
                status,
                health: cached_health,
                children: Vec::new(),
            }),
            false,
        );
    }

    let mut children = Vec::new();
    let mut rolled_health = rec.health;
    let mut truncated = false;
    if let Some(child_ids) = children_map.get(id) {
        for cid in child_ids {
            if *emitted_nodes >= MAX_XRAY_NODES {
                truncated = true;
                break;
            }
            let (child_opt, child_truncated) = build_node(
                cid,
                by_id,
                children_map,
                node_badges,
                active_path,
                visited_global,
                rolled_health_cache,
                emitted_nodes,
                depth + 1,
            );
            if child_truncated {
                truncated = true;
            }
            if let Some(child_node) = child_opt {
                rolled_health = worst_health(rolled_health, child_node.health);
                children.push(child_node);
            }
        }
    }

    if !truncated {
        rolled_health_cache.insert(id.to_owned(), rolled_health);
    }
    active_path.remove(id);

    (
        Some(XRayTreeNode {
            id: id.to_owned(),
            key: rec.key.clone(),
            label: format!("{}/{}", rec.key.kind.kind, rec.key.name),
            status,
            health: rolled_health,
            children,
        }),
        truncated,
    )
}

fn worst_health(a: HealthLevel, b: HealthLevel) -> HealthLevel {
    fn rank(h: HealthLevel) -> u8 {
        match h {
            HealthLevel::Error => 4,
            HealthLevel::Warning => 3,
            HealthLevel::Pending => 2,
            HealthLevel::Unknown => 1,
            HealthLevel::Healthy => 0,
        }
    }
    if rank(b) > rank(a) { b } else { a }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::{ClusterId, ResourceCategory, ResourceKindRef, ResourceUid};

    fn make_rec(name: &str, health: HealthLevel) -> ResourceRecord {
        ResourceRecord {
            key: ObjectKey {
                cluster_id: ClusterId::new("c1"),
                kind: ResourceKindRef {
                    group: String::new(),
                    version: "v1".to_owned(),
                    kind: "Pod".to_owned(),
                    plural: "pods".to_owned(),
                    namespaced: true,
                    category: ResourceCategory::Custom,
                    short_names: Vec::new(),
                },
                namespace: Some("default".to_owned()),
                name: name.to_owned(),
                uid: ResourceUid::new(format!("uid-{name}")),
            },
            health,
            ..ResourceRecord::default()
        }
    }

    #[test]
    fn build_node_skips_caching_when_depth_or_budget_truncated() {
        let parent = make_rec("parent", HealthLevel::Healthy);
        let child = make_rec("child", HealthLevel::Error);
        let parent_id = object_node_id(&parent.key);
        let child_id = object_node_id(&child.key);

        let by_id = HashMap::from([(parent_id.clone(), &parent), (child_id.clone(), &child)]);
        let children_map = BTreeMap::from([(parent_id.clone(), vec![child_id.clone()])]);
        let node_badges = HashMap::new();

        // Depth truncation: child at depth 33 is skipped, so parent must not be cached.
        let mut active_path = HashSet::new();
        let mut visited_global = HashSet::new();
        let mut cache = HashMap::new();
        let mut emitted = 0usize;
        let (node, truncated) = build_node(
            &parent_id,
            &by_id,
            &children_map,
            &node_badges,
            &mut active_path,
            &mut visited_global,
            &mut cache,
            &mut emitted,
            32,
        );
        assert!(node.is_some());
        assert!(truncated);
        assert!(!cache.contains_key(&parent_id));

        // Budget truncation: parent emitted at MAX_XRAY_NODES - 1, child hits cap.
        let mut active_path = HashSet::new();
        let mut visited_global = HashSet::new();
        let mut cache = HashMap::new();
        let mut emitted = MAX_XRAY_NODES - 1;
        let (node, truncated) = build_node(
            &parent_id,
            &by_id,
            &children_map,
            &node_badges,
            &mut active_path,
            &mut visited_global,
            &mut cache,
            &mut emitted,
            0,
        );
        assert!(node.is_some());
        assert!(truncated);
        assert!(!cache.contains_key(&parent_id));

        // Full expansion: not truncated, rolled health is cached as Error.
        let mut active_path = HashSet::new();
        let mut visited_global = HashSet::new();
        let mut cache = HashMap::new();
        let mut emitted = 0usize;
        let (node, truncated) = build_node(
            &parent_id,
            &by_id,
            &children_map,
            &node_badges,
            &mut active_path,
            &mut visited_global,
            &mut cache,
            &mut emitted,
            0,
        );
        assert_eq!(node.map(|n| n.health), Some(HealthLevel::Error));
        assert!(!truncated);
        assert_eq!(cache.get(&parent_id), Some(&HealthLevel::Error));
        assert_eq!(cache.get(&child_id), Some(&HealthLevel::Error));
    }
}

//! Pure-Rust DevSec Attack-Path Graph & Toxic Combination Analyzer (`F-20.4`).
//!
//! Composes Clustivo's 5 existing pure-Rust analyzers (`TopologyGraph`, `ReachabilityMatrix`,
//! `RbacSubjectTree`, `CloudIamReport`, `SecurityReportSummary`) together with `ClusterSnapshot`
//! pod security contexts to surface ranked multi-hop toxic combinations
//! (`PublicEntrypoint -> HostEscape / CriticalCve -> PrivilegedSa / ClusterEscalation /
//! SecretReadAccess / CloudIamRole -> NoEgressNetPol`) and populate `tags_by_object` for the
//! Topology `DevSecAttackSurface` overlay.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use clustivo_types::{
    AttackPathChain, AttackPathReport, AttackPathRiskTag, CloudIamReport, ClusterSnapshot,
    ObjectKey, RbacSubjectKind, RbacSubjectTree, ReachabilityMatrix, ReachabilityVerdict,
    ResourceRecord, SecurityReportSummary, SecuritySeverity, TopologyGraph,
};
use serde_json::Value;

use crate::helpers::{
    all_resources, extract_pod_spec, extract_workload_selector, json_at, json_bool, json_str,
    owner_ref_tuples, resources_of_kind,
};
use crate::rbac::detect_rbac_escalation_risks;

/// Maximum number of ranked attack chains returned in an [`AttackPathReport`].
pub const MAX_ATTACK_PATH_CHAINS: usize = 100;

/// Canonical object key string used in [`AttackPathReport::tags_by_object`]
/// (`"{kind}/{namespace_or__cluster}/{name}"`).
#[must_use]
pub fn canonical_attack_object_key(key: &ObjectKey) -> String {
    let ns = key.namespace.as_deref().unwrap_or("_cluster");
    format!("{}/{}/{}", key.kind.kind, ns, key.name)
}

/// Composes `TopologyGraph`, `ReachabilityMatrix`, `RbacSubjectTree`, `CloudIamReport`, and
/// `SecurityReportSummary` into ranked multi-hop toxic-combination chains (`F-20.4`).
#[must_use]
pub fn analyze_attack_paths(
    snapshot: &ClusterSnapshot,
    topology: &TopologyGraph,
    reachability: &ReachabilityMatrix,
    rbac: &RbacSubjectTree,
    cloud_iam: &CloudIamReport,
    security: &[SecurityReportSummary],
    now_ms: i64,
) -> AttackPathReport {
    let mut tags_map: BTreeMap<String, HashSet<AttackPathRiskTag>> = BTreeMap::new();

    // Index all resources by canonical key and by (kind, ns, name).
    let mut by_canon: HashMap<String, &ResourceRecord> = HashMap::new();
    let mut by_uid: HashMap<&str, &ResourceRecord> = HashMap::new();
    let mut sa_by_ns_name: HashMap<(String, String), &ResourceRecord> = HashMap::new();
    let mut svc_by_ns_name: HashMap<(String, String), &ResourceRecord> = HashMap::new();

    for rec in all_resources(snapshot) {
        let ck = canonical_attack_object_key(&rec.key);
        by_canon.insert(ck, rec);
        if !rec.key.uid.as_str().is_empty() {
            by_uid.insert(rec.key.uid.as_str(), rec);
        }
        let ns = rec_ns(rec);
        match rec.key.kind.kind.as_str() {
            "ServiceAccount" => {
                sa_by_ns_name.insert((ns, rec.key.name.clone()), rec);
            }
            "Service" => {
                svc_by_ns_name.insert((ns, rec.key.name.clone()), rec);
            }
            _ => {}
        }
    }

    // 1. RBAC analysis per ServiceAccount: PrivilegedSa, ClusterEscalation, SecretReadAccess
    let mut sa_privileged: HashSet<(String, String)> = HashSet::new();
    let mut sa_escalation: HashSet<(String, String)> = HashSet::new();
    let mut sa_secret_read: HashSet<(String, String)> = HashSet::new();

    for risk in detect_rbac_escalation_risks(rbac) {
        if risk.subject_kind == RbacSubjectKind::ServiceAccount {
            let ns = risk
                .subject_namespace
                .unwrap_or_else(|| "default".to_owned());
            let pair = (ns, risk.subject_name);
            match risk.risk_code {
                "RBAC-001" | "RBAC-002" | "RBAC-005" | "RBAC-006" => {
                    sa_privileged.insert(pair.clone());
                    sa_escalation.insert(pair);
                }
                "RBAC-003" => {
                    sa_secret_read.insert(pair);
                }
                _ => {
                    sa_escalation.insert(pair);
                }
            }
        }
    }

    for subj in &rbac.subjects {
        if subj.kind != RbacSubjectKind::ServiceAccount {
            continue;
        }
        let ns = subj
            .namespace
            .clone()
            .unwrap_or_else(|| "default".to_owned());
        let pair = (ns, subj.name.clone());
        if subj.has_cluster_admin {
            sa_privileged.insert(pair.clone());
            sa_escalation.insert(pair.clone());
            sa_secret_read.insert(pair.clone());
        }
        for binding in &subj.bindings {
            for rule in &binding.rules {
                if rule.is_wildcard {
                    sa_privileged.insert(pair.clone());
                    sa_escalation.insert(pair.clone());
                    sa_secret_read.insert(pair.clone());
                }
                let reads_secrets = rule.resources.iter().any(|r| r == "secrets" || r == "*")
                    && rule
                        .verbs
                        .iter()
                        .any(|v| matches!(v.as_str(), "get" | "list" | "watch" | "*"));
                if reads_secrets {
                    sa_secret_read.insert(pair.clone());
                }
                let can_escalate = rule
                    .verbs
                    .iter()
                    .any(|v| matches!(v.as_str(), "escalate" | "bind" | "impersonate" | "*"))
                    || (rule.resources.iter().any(|r| {
                        matches!(
                            r.as_str(),
                            "clusterrolebindings"
                                | "rolebindings"
                                | "clusterroles"
                                | "roles"
                                | "pods/exec"
                                | "serviceaccounts/token"
                        )
                    }) && rule
                        .verbs
                        .iter()
                        .any(|v| matches!(v.as_str(), "create" | "update" | "patch" | "*")));
                if can_escalate {
                    sa_escalation.insert(pair.clone());
                    sa_privileged.insert(pair.clone());
                }
            }
        }
    }

    // 2. Cloud IAM bindings per ServiceAccount
    let mut sa_cloud_iam: HashMap<(String, String), Vec<String>> = HashMap::new();
    for binding in &cloud_iam.bindings {
        let ns = binding
            .namespace
            .clone()
            .unwrap_or_else(|| "default".to_owned());
        sa_cloud_iam
            .entry((ns.clone(), binding.service_account.clone()))
            .or_default()
            .push(binding.cloud_identity.clone());
        if binding.has_cluster_admin {
            sa_privileged.insert((ns.clone(), binding.service_account.clone()));
            sa_escalation.insert((ns, binding.service_account.clone()));
        }
    }

    // Tag ServiceAccounts in tags_by_object
    for (pair, rec) in &sa_by_ns_name {
        let ck = canonical_attack_object_key(&rec.key);
        if sa_privileged.contains(pair) {
            add_tag(&mut tags_map, &ck, AttackPathRiskTag::PrivilegedSa);
        }
        if sa_escalation.contains(pair) {
            add_tag(&mut tags_map, &ck, AttackPathRiskTag::ClusterEscalation);
        }
        if sa_secret_read.contains(pair) {
            add_tag(&mut tags_map, &ck, AttackPathRiskTag::SecretReadAccess);
        }
        if sa_cloud_iam.contains_key(pair) {
            add_tag(&mut tags_map, &ck, AttackPathRiskTag::CloudIamRole);
        }
    }

    // 3. Critical CVE index from SecurityReportSummary
    let mut critical_cve_by_ns_name: HashSet<(String, String)> = HashSet::new();
    let mut critical_cve_by_image: HashSet<String> = HashSet::new();
    for rep in security {
        let has_crit = rep.critical > 0
            || rep
                .items
                .iter()
                .any(|i| i.severity == SecuritySeverity::Critical);
        if !has_crit {
            continue;
        }
        if let Some(ref img) = rep.image
            && !img.is_empty()
        {
            critical_cve_by_image.insert(img.to_ascii_lowercase());
        }
        if !rep.resource_name.is_empty() {
            let ns = rep
                .namespace
                .clone()
                .unwrap_or_else(|| "default".to_owned());
            critical_cve_by_ns_name.insert((ns, rep.resource_name.clone()));
        }
    }

    // 4. Public Entrypoints & Routing Graph (Ingress / HTTPRoute / Gateway / LoadBalancer / NodePort)
    let mut public_entry_keys: HashSet<String> = HashSet::new();
    // Map target canonical key -> upstream entrypoint hop chain(s)
    let mut upstream_hops: HashMap<String, Vec<ObjectKey>> = HashMap::new();

    // 4a. Identify direct public entrypoints
    for kind in ["Ingress", "HTTPRoute", "Gateway"] {
        for rec in resources_of_kind(snapshot, kind) {
            let ck = canonical_attack_object_key(&rec.key);
            public_entry_keys.insert(ck.clone());
            add_tag(&mut tags_map, &ck, AttackPathRiskTag::PublicEntrypoint);
            upstream_hops
                .entry(ck)
                .or_insert_with(|| vec![rec.key.clone()]);
        }
    }
    for rec in resources_of_kind(snapshot, "Service") {
        if is_public_service(rec) {
            let ck = canonical_attack_object_key(&rec.key);
            public_entry_keys.insert(ck.clone());
            add_tag(&mut tags_map, &ck, AttackPathRiskTag::PublicEntrypoint);
            upstream_hops
                .entry(ck)
                .or_insert_with(|| vec![rec.key.clone()]);
        }
    }

    // 4b. Build directed adjacency (from -> to) from TopologyGraph + Snapshot relations
    let mut adj: HashMap<String, Vec<String>> = HashMap::new();
    let mut topo_id_to_key: HashMap<&str, ObjectKey> = HashMap::new();
    for node in &topology.nodes {
        topo_id_to_key.insert(node.id.as_str(), node.key.clone());
    }
    for edge in &topology.edges {
        if let (Some(from_k), Some(to_k)) = (
            topo_id_to_key.get(edge.from.as_str()),
            topo_id_to_key.get(edge.to.as_str()),
        ) {
            let from_c = canonical_attack_object_key(from_k);
            let to_c = canonical_attack_object_key(to_k);
            adj.entry(from_c).or_default().push(to_c);
        }
    }

    // Augment adjacency directly from snapshot Ingress -> Service, HTTPRoute -> Service,
    // Service -> Pod/Workload, Workload -> ReplicaSet -> Pod.
    augment_snapshot_adjacency(snapshot, &svc_by_ns_name, &by_uid, &mut adj);

    // BFS from all public entrypoints to propagate PublicEntrypoint reachability and shortest hop path.
    let mut queue: VecDeque<String> = VecDeque::new();
    for entry_ck in &public_entry_keys {
        queue.push_back(entry_ck.clone());
    }
    let mut visited_hops: HashMap<String, usize> = HashMap::new();
    for entry_ck in &public_entry_keys {
        visited_hops.insert(entry_ck.clone(), 0);
    }

    while let Some(curr) = queue.pop_front() {
        let curr_depth = visited_hops.get(&curr).copied().unwrap_or(0);
        if curr_depth >= 8 {
            continue;
        }
        let curr_path = upstream_hops.get(&curr).cloned().unwrap_or_default();
        if let Some(neighbors) = adj.get(&curr) {
            for next in neighbors {
                let next_depth = curr_depth + 1;
                let better = visited_hops.get(next).is_none_or(|&prev| next_depth < prev);
                if !better {
                    continue;
                }
                visited_hops.insert(next.clone(), next_depth);
                let mut new_path = curr_path.clone();
                if let Some(rec) = by_canon.get(next) {
                    if !new_path
                        .iter()
                        .any(|k| canonical_attack_object_key(k) == *next)
                    {
                        new_path.push(rec.key.clone());
                    }
                    add_tag(&mut tags_map, next, AttackPathRiskTag::PublicEntrypoint);
                }
                upstream_hops.insert(next.clone(), new_path);
                queue.push_back(next.clone());
            }
        }
    }

    // 5. Egress NetworkPolicy coverage
    let egress_restricted_workloads = compute_egress_restricted_set(snapshot, reachability);

    // 6. Evaluate every candidate workload / standalone Pod for toxic combinations
    let candidate_kinds = [
        "Deployment",
        "StatefulSet",
        "DaemonSet",
        "Job",
        "CronJob",
        "Pod",
    ];

    // Track Pods belonging to a Deployment/StatefulSet/DaemonSet so we don't duplicate
    // identical chains for every replica if the owning controller is already present.
    let mut pods_covered_by_controller: HashSet<String> = HashSet::new();
    let controller_records: Vec<&ResourceRecord> = ["Deployment", "StatefulSet", "DaemonSet"]
        .iter()
        .flat_map(|k| resources_of_kind(snapshot, k))
        .collect();
    let all_pods = resources_of_kind(snapshot, "Pod");

    // Map controller canonical key -> matching child pods (to inherit Pod-level CVEs/PublicEntrypoint)
    let mut controller_child_pods: HashMap<String, Vec<&ResourceRecord>> = HashMap::new();
    for pod in &all_pods {
        let pod_ns = rec_ns(pod);
        for ctrl in &controller_records {
            if rec_ns(ctrl) != pod_ns {
                continue;
            }
            let matched = extract_workload_selector(ctrl)
                .is_some_and(|sel| !sel.is_empty() && sel.matches(&pod.labels));
            if matched {
                let ctrl_ck = canonical_attack_object_key(&ctrl.key);
                controller_child_pods.entry(ctrl_ck).or_default().push(pod);
                pods_covered_by_controller.insert(canonical_attack_object_key(&pod.key));
            }
        }
    }

    let mut chains: Vec<AttackPathChain> = Vec::new();
    let mut seen_chain_ids: HashSet<String> = HashSet::new();

    for kind in candidate_kinds {
        for rec in resources_of_kind(snapshot, kind) {
            let ck = canonical_attack_object_key(&rec.key);
            let ns = rec_ns(rec);

            let child_pods = controller_child_pods
                .get(&ck)
                .map(Vec::as_slice)
                .unwrap_or(&[]);

            // Collect all risk tags for this resource
            let mut tags: HashSet<AttackPathRiskTag> = HashSet::new();

            // PublicEntrypoint: either this workload or any child Pod is reachable from public entrypoint
            let mut entry_hops = upstream_hops.get(&ck).cloned();
            if entry_hops.is_none() {
                for cp in child_pods {
                    let cp_ck = canonical_attack_object_key(&cp.key);
                    if let Some(h) = upstream_hops.get(&cp_ck) {
                        entry_hops = Some(h.clone());
                        break;
                    }
                }
            }
            if entry_hops.is_some() {
                tags.insert(AttackPathRiskTag::PublicEntrypoint);
            }

            // HostEscape
            let has_host_escape =
                has_host_escape_spec(rec) || child_pods.iter().any(|p| has_host_escape_spec(p));
            if has_host_escape {
                tags.insert(AttackPathRiskTag::HostEscape);
            }

            // CriticalCve
            let has_crit_cve =
                has_critical_cve(rec, &ns, &critical_cve_by_ns_name, &critical_cve_by_image)
                    || child_pods.iter().any(|p| {
                        has_critical_cve(p, &ns, &critical_cve_by_ns_name, &critical_cve_by_image)
                    });
            if has_crit_cve {
                tags.insert(AttackPathRiskTag::CriticalCve);
            }

            // ServiceAccount + RBAC + Cloud IAM
            let sa_name = extract_service_account_name(rec);
            let automount_disabled = extract_pod_spec(rec)
                .and_then(|s| json_bool(s, &["automountServiceAccountToken"]))
                == Some(false);
            let sa_pair = (ns.clone(), sa_name.clone());
            if !automount_disabled {
                if sa_privileged.contains(&sa_pair) {
                    tags.insert(AttackPathRiskTag::PrivilegedSa);
                }
                if sa_escalation.contains(&sa_pair) {
                    tags.insert(AttackPathRiskTag::ClusterEscalation);
                }
                if sa_secret_read.contains(&sa_pair) {
                    tags.insert(AttackPathRiskTag::SecretReadAccess);
                }
                if sa_cloud_iam.contains_key(&sa_pair) {
                    tags.insert(AttackPathRiskTag::CloudIamRole);
                }
            }

            // NoEgressNetPol
            let has_egress_policy = egress_restricted_workloads.contains(&ck)
                || child_pods.iter().any(|p| {
                    egress_restricted_workloads.contains(&canonical_attack_object_key(&p.key))
                });
            if !has_egress_policy {
                tags.insert(AttackPathRiskTag::NoEgressNetPol);
            }

            // Record all per-object risk tags for Topology DevSecAttackSurface overlay
            // (Skip adding lone NoEgressNetPol tag unless paired with at least one other risk
            // so healthy isolated/normal workloads aren't all painted red unnecessarily.)
            if tags.len() >= 2
                || (tags.len() == 1 && !tags.contains(&AttackPathRiskTag::NoEgressNetPol))
            {
                for &t in &tags {
                    add_tag(&mut tags_map, &ck, t);
                }
                for cp in child_pods {
                    let cp_ck = canonical_attack_object_key(&cp.key);
                    for &t in &tags {
                        add_tag(&mut tags_map, &cp_ck, t);
                    }
                }
            }

            // Avoid emitting duplicate chains for pods already represented by their parent controller
            if kind == "Pod" && pods_covered_by_controller.contains(&ck) {
                continue;
            }

            // A toxic combination requires at least 2 distinct risk tags (and not solely NoEgressNetPol).
            if tags.len() < 2 {
                continue;
            }

            let score = compute_risk_score(&tags);
            if score == 0 {
                continue;
            }
            let severity = score_to_severity(score);

            // Build ordered multi-hop ObjectKey chain
            let mut hops: Vec<ObjectKey> = Vec::new();
            let mut hop_seen: HashSet<String> = HashSet::new();
            if let Some(up) = entry_hops {
                for h in up {
                    let hk = canonical_attack_object_key(&h);
                    if hop_seen.insert(hk) {
                        hops.push(h);
                    }
                }
            }
            if hop_seen.insert(ck.clone()) {
                hops.push(rec.key.clone());
            }
            if let Some(first_pod) = child_pods.first() {
                let pk = canonical_attack_object_key(&first_pod.key);
                if hop_seen.insert(pk) {
                    hops.push(first_pod.key.clone());
                }
            }
            if let Some(sa_rec) = sa_by_ns_name.get(&sa_pair)
                && (tags.contains(&AttackPathRiskTag::PrivilegedSa)
                    || tags.contains(&AttackPathRiskTag::ClusterEscalation)
                    || tags.contains(&AttackPathRiskTag::SecretReadAccess)
                    || tags.contains(&AttackPathRiskTag::CloudIamRole))
            {
                let sk = canonical_attack_object_key(&sa_rec.key);
                if hop_seen.insert(sk) {
                    hops.push(sa_rec.key.clone());
                }
            }

            let chain_id = format!(
                "ap:{}:{}:{}",
                ns,
                rec.key.kind.kind.to_ascii_lowercase(),
                rec.key.name
            );
            if !seen_chain_ids.insert(chain_id.clone()) {
                continue;
            }

            let ordered_tags = order_risk_tags(&tags);
            let summary =
                build_chain_summary(&hops, rec, &ordered_tags, sa_cloud_iam.get(&sa_pair));
            let remediation = build_chain_remediation(&ordered_tags, &sa_name);

            chains.push(AttackPathChain {
                id: chain_id,
                severity,
                score,
                hops,
                risk_tags: ordered_tags,
                summary,
                remediation,
            });
        }
    }

    // Sort deterministically by (score DESC, id ASC) and cap at MAX_ATTACK_PATH_CHAINS.
    chains.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.id.cmp(&b.id)));
    chains.truncate(MAX_ATTACK_PATH_CHAINS);

    let tags_by_object: BTreeMap<String, Vec<AttackPathRiskTag>> = tags_map
        .into_iter()
        .map(|(k, set)| (k, order_risk_tags(&set)))
        .collect();

    AttackPathReport {
        cluster_id: snapshot.cluster_id.clone(),
        chains,
        tags_by_object,
        scanned_at_epoch_ms: now_ms,
    }
}

fn add_tag(
    map: &mut BTreeMap<String, HashSet<AttackPathRiskTag>>,
    canon_key: &str,
    tag: AttackPathRiskTag,
) {
    map.entry(canon_key.to_owned()).or_default().insert(tag);
}

fn rec_ns(rec: &ResourceRecord) -> String {
    rec.key
        .namespace
        .clone()
        .unwrap_or_else(|| "default".to_owned())
}

fn is_public_service(rec: &ResourceRecord) -> bool {
    let Some(j) = rec.summary_json.as_ref() else {
        return false;
    };
    if let Some(t) = json_str(j, &["spec", "type"])
        && (t.eq_ignore_ascii_case("LoadBalancer") || t.eq_ignore_ascii_case("NodePort"))
    {
        return true;
    }
    json_at(j, &["spec", "externalIPs"])
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty())
}

fn augment_snapshot_adjacency(
    snapshot: &ClusterSnapshot,
    svc_by_ns_name: &HashMap<(String, String), &ResourceRecord>,
    by_uid: &HashMap<&str, &ResourceRecord>,
    adj: &mut HashMap<String, Vec<String>>,
) {
    // Ingress -> Service
    for ing in resources_of_kind(snapshot, "Ingress") {
        let ns = rec_ns(ing);
        let ing_ck = canonical_attack_object_key(&ing.key);
        let Some(j) = ing.summary_json.as_ref() else {
            continue;
        };
        let mut backend_svcs: Vec<&str> = Vec::new();
        if let Some(s) = json_str(j, &["spec", "defaultBackend", "service", "name"])
            .or_else(|| json_str(j, &["spec", "backend", "serviceName"]))
        {
            backend_svcs.push(s);
        }
        if let Some(rules) = json_at(j, &["spec", "rules"]).and_then(Value::as_array) {
            for r in rules {
                if let Some(paths) = json_at(r, &["http", "paths"]).and_then(Value::as_array) {
                    for p in paths {
                        if let Some(s) = json_str(p, &["backend", "service", "name"])
                            .or_else(|| json_str(p, &["backend", "serviceName"]))
                        {
                            backend_svcs.push(s);
                        }
                    }
                }
            }
        }
        for svc_name in backend_svcs {
            if let Some(svc) = svc_by_ns_name.get(&(ns.clone(), svc_name.to_owned())) {
                adj.entry(ing_ck.clone())
                    .or_default()
                    .push(canonical_attack_object_key(&svc.key));
            }
        }
    }

    // HTTPRoute -> Service
    for hr in resources_of_kind(snapshot, "HTTPRoute") {
        let ns = rec_ns(hr);
        let hr_ck = canonical_attack_object_key(&hr.key);
        let Some(rules) = hr
            .summary_json
            .as_ref()
            .and_then(|j| json_at(j, &["spec", "rules"]))
            .and_then(Value::as_array)
        else {
            continue;
        };
        for r in rules {
            if let Some(backends) = r.get("backendRefs").and_then(Value::as_array) {
                for b in backends {
                    if let Some(name) = b.get("name").and_then(Value::as_str) {
                        let b_ns = b
                            .get("namespace")
                            .and_then(Value::as_str)
                            .unwrap_or(ns.as_str());
                        if let Some(svc) = svc_by_ns_name.get(&(b_ns.to_owned(), name.to_owned())) {
                            adj.entry(hr_ck.clone())
                                .or_default()
                                .push(canonical_attack_object_key(&svc.key));
                        }
                    }
                }
            }
        }
    }

    // Service -> Pods & Workloads (matching pod labels or workload template labels)
    let pods = resources_of_kind(snapshot, "Pod");
    let controllers: Vec<&ResourceRecord> = ["Deployment", "StatefulSet", "DaemonSet"]
        .iter()
        .flat_map(|k| resources_of_kind(snapshot, k))
        .collect();

    for svc in svc_by_ns_name.values() {
        let Some(sel) = extract_workload_selector(svc) else {
            continue;
        };
        if sel.is_empty() {
            continue;
        }
        let ns = rec_ns(svc);
        let svc_ck = canonical_attack_object_key(&svc.key);
        for ctrl in &controllers {
            if rec_ns(ctrl) != ns {
                continue;
            }
            let template_labels = extract_template_labels(ctrl);
            if sel.matches(&template_labels) || sel.matches(&ctrl.labels) {
                adj.entry(svc_ck.clone())
                    .or_default()
                    .push(canonical_attack_object_key(&ctrl.key));
            }
        }
        for pod in &pods {
            if rec_ns(pod) == ns && sel.matches(&pod.labels) {
                adj.entry(svc_ck.clone())
                    .or_default()
                    .push(canonical_attack_object_key(&pod.key));
            }
        }
    }

    // Owner links: Controller -> ReplicaSet -> Pod
    for rec in all_resources(snapshot) {
        let rec_ck = canonical_attack_object_key(&rec.key);
        for uid in &rec.owner_uids {
            if let Some(owner) = by_uid.get(uid.as_str()) {
                adj.entry(canonical_attack_object_key(&owner.key))
                    .or_default()
                    .push(rec_ck.clone());
            }
        }
        for (uid, _, _) in owner_ref_tuples(rec) {
            if let Some(owner) = by_uid.get(uid.as_str()) {
                adj.entry(canonical_attack_object_key(&owner.key))
                    .or_default()
                    .push(rec_ck.clone());
            }
        }
    }
}

fn extract_template_labels(rec: &ResourceRecord) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(map) = rec
        .summary_json
        .as_ref()
        .and_then(|j| json_at(j, &["spec", "template", "metadata", "labels"]))
        .and_then(Value::as_object)
    {
        for (k, v) in map {
            if let Some(s) = v.as_str() {
                out.insert(k.clone(), s.to_owned());
            }
        }
    }
    out
}

fn has_host_escape_spec(rec: &ResourceRecord) -> bool {
    let Some(spec) = extract_pod_spec(rec) else {
        return false;
    };
    if json_bool(spec, &["hostNetwork"]) == Some(true)
        || json_bool(spec, &["hostPID"]) == Some(true)
        || json_bool(spec, &["hostIPC"]) == Some(true)
    {
        return true;
    }

    if let Some(vols) = spec.get("volumes").and_then(Value::as_array) {
        for v in vols {
            if v.get("hostPath").is_some() {
                return true;
            }
        }
    }

    for field in ["containers", "initContainers", "ephemeralContainers"] {
        if let Some(arr) = spec.get(field).and_then(Value::as_array) {
            for c in arr {
                if json_bool(c, &["securityContext", "privileged"]) == Some(true) {
                    return true;
                }
                if let Some(caps) = json_at(c, &["securityContext", "capabilities", "add"])
                    .and_then(Value::as_array)
                {
                    for cap in caps.iter().filter_map(Value::as_str) {
                        let upper = cap.to_ascii_uppercase();
                        if matches!(
                            upper.as_str(),
                            "ALL"
                                | "SYS_ADMIN"
                                | "NET_ADMIN"
                                | "SYS_PTRACE"
                                | "SYS_MODULE"
                                | "DAC_READ_SEARCH"
                        ) {
                            return true;
                        }
                    }
                }
            }
        }
    }

    false
}

fn has_critical_cve(
    rec: &ResourceRecord,
    ns: &str,
    by_ns_name: &HashSet<(String, String)>,
    by_image: &HashSet<String>,
) -> bool {
    if by_ns_name.contains(&(ns.to_owned(), rec.key.name.clone())) {
        return true;
    }
    if by_image.is_empty() {
        return false;
    }
    if let Some(spec) = extract_pod_spec(rec) {
        for field in ["containers", "initContainers"] {
            if let Some(arr) = spec.get(field).and_then(Value::as_array) {
                for c in arr {
                    if let Some(img) = c.get("image").and_then(Value::as_str)
                        && by_image.contains(&img.to_ascii_lowercase())
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn extract_service_account_name(rec: &ResourceRecord) -> String {
    extract_pod_spec(rec)
        .and_then(|s| {
            s.get("serviceAccountName")
                .or_else(|| s.get("serviceAccount"))
                .and_then(Value::as_str)
        })
        .filter(|s| !s.is_empty())
        .unwrap_or("default")
        .to_owned()
}

fn compute_egress_restricted_set(
    snapshot: &ClusterSnapshot,
    reachability: &ReachabilityMatrix,
) -> HashSet<String> {
    let mut restricted: HashSet<String> = HashSet::new();

    // 1. Check ReachabilityMatrix cells: if any outgoing cell for a workload has a policy or Deny/Partial,
    // treat that workload as egress-governed.
    if !reachability.workloads.is_empty() {
        let mut restricted_names: HashSet<&str> = HashSet::new();
        for cell in &reachability.cells {
            if let Some(src_name) = reachability.workloads.get(cell.src_idx)
                && (!cell.policies.is_empty()
                    || matches!(
                        cell.verdict,
                        ReachabilityVerdict::Deny | ReachabilityVerdict::Partial
                    ))
            {
                restricted_names.insert(src_name.as_str());
            }
        }
        for rec in all_resources(snapshot) {
            if rec.key.namespace.as_deref() == Some(reachability.namespace.as_str())
                && restricted_names.contains(rec.key.name.as_str())
            {
                restricted.insert(canonical_attack_object_key(&rec.key));
            }
        }
    }

    // 2. Check NetworkPolicy objects directly in snapshot for Egress policyTypes.
    let netpols = resources_of_kind(snapshot, "NetworkPolicy");
    for np in netpols {
        let Some(j) = np.summary_json.as_ref() else {
            continue;
        };
        let has_egress = json_at(j, &["spec", "policyTypes"])
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter()
                    .any(|t| t.as_str().is_some_and(|s| s.eq_ignore_ascii_case("Egress")))
            })
            || json_at(j, &["spec", "egress"]).is_some();
        if !has_egress {
            continue;
        }
        let Some(sel) = extract_workload_selector(np) else {
            continue;
        };
        let np_ns = rec_ns(np);
        for rec in all_resources(snapshot) {
            if rec_ns(rec) != np_ns {
                continue;
            }
            let template_labels = extract_template_labels(rec);
            if sel.is_empty()
                || sel.matches(&rec.labels)
                || (!template_labels.is_empty() && sel.matches(&template_labels))
            {
                restricted.insert(canonical_attack_object_key(&rec.key));
            }
        }
    }

    restricted
}

fn compute_risk_score(tags: &HashSet<AttackPathRiskTag>) -> u8 {
    let mut score: u16 = 0;
    for tag in tags {
        score += match tag {
            AttackPathRiskTag::PublicEntrypoint => 25,
            AttackPathRiskTag::HostEscape => 25,
            AttackPathRiskTag::ClusterEscalation => 25,
            AttackPathRiskTag::PrivilegedSa => 20,
            AttackPathRiskTag::CloudIamRole => 15,
            AttackPathRiskTag::CriticalCve => 15,
            AttackPathRiskTag::SecretReadAccess => 15,
            AttackPathRiskTag::NoEgressNetPol => 10,
            AttackPathRiskTag::ActiveRuntimeAlert => 25,
        };
    }

    // Toxic-combination synergy bonus when internet/public exposure reaches high-impact execution/pivot.
    let has_public = tags.contains(&AttackPathRiskTag::PublicEntrypoint);
    let has_high_impact = tags.contains(&AttackPathRiskTag::HostEscape)
        || tags.contains(&AttackPathRiskTag::ClusterEscalation)
        || tags.contains(&AttackPathRiskTag::CloudIamRole)
        || tags.contains(&AttackPathRiskTag::CriticalCve);
    if has_public && has_high_impact {
        score += 10;
    }

    u8::try_from(score.min(100)).unwrap_or(100)
}

fn score_to_severity(score: u8) -> SecuritySeverity {
    if score >= 80 {
        SecuritySeverity::Critical
    } else if score >= 55 {
        SecuritySeverity::High
    } else if score >= 30 {
        SecuritySeverity::Medium
    } else {
        SecuritySeverity::Low
    }
}

fn tag_order_rank(tag: AttackPathRiskTag) -> u8 {
    match tag {
        AttackPathRiskTag::PublicEntrypoint => 0,
        AttackPathRiskTag::HostEscape => 1,
        AttackPathRiskTag::CriticalCve => 2,
        AttackPathRiskTag::PrivilegedSa => 3,
        AttackPathRiskTag::ClusterEscalation => 4,
        AttackPathRiskTag::SecretReadAccess => 5,
        AttackPathRiskTag::CloudIamRole => 6,
        AttackPathRiskTag::NoEgressNetPol => 7,
        AttackPathRiskTag::ActiveRuntimeAlert => 8,
    }
}

fn order_risk_tags(set: &HashSet<AttackPathRiskTag>) -> Vec<AttackPathRiskTag> {
    let mut list: Vec<AttackPathRiskTag> = set.iter().copied().collect();
    list.sort_by_key(|t| tag_order_rank(*t));
    list
}

fn build_chain_summary(
    hops: &[ObjectKey],
    primary: &ResourceRecord,
    tags: &[AttackPathRiskTag],
    cloud_identities: Option<&Vec<String>>,
) -> String {
    let hop_chain = hops
        .iter()
        .map(|h| format!("{}/{}", h.kind.kind, h.display_qualified()))
        .collect::<Vec<_>>()
        .join(" -> ");
    let tag_labels = tags
        .iter()
        .map(|t| match t {
            AttackPathRiskTag::PublicEntrypoint => "PublicEntrypoint",
            AttackPathRiskTag::HostEscape => "HostEscape",
            AttackPathRiskTag::CriticalCve => "CriticalCve",
            AttackPathRiskTag::PrivilegedSa => "PrivilegedSa",
            AttackPathRiskTag::ClusterEscalation => "ClusterEscalation",
            AttackPathRiskTag::SecretReadAccess => "SecretReadAccess",
            AttackPathRiskTag::CloudIamRole => "CloudIamRole",
            AttackPathRiskTag::NoEgressNetPol => "NoEgressNetPol",
            AttackPathRiskTag::ActiveRuntimeAlert => "ActiveRuntimeAlert",
        })
        .collect::<Vec<_>>()
        .join(" + ");

    let iam_note = cloud_identities
        .and_then(|v| v.first())
        .map(|id| format!(" (Cloud IAM: {id})"))
        .unwrap_or_default();

    if hop_chain.is_empty() {
        format!(
            "{}/{}: {tag_labels}{iam_note}",
            primary.key.kind.kind,
            primary.key.display_qualified()
        )
    } else {
        format!("{hop_chain} [{tag_labels}]{iam_note}")
    }
}

fn build_chain_remediation(tags: &[AttackPathRiskTag], sa_name: &str) -> String {
    let mut steps = Vec::new();
    for tag in tags {
        match tag {
            AttackPathRiskTag::PublicEntrypoint => {
                steps.push("Restrict public Ingress/Service exposure or place behind an authenticated gateway".to_owned());
            }
            AttackPathRiskTag::HostEscape => {
                steps.push("Disable privileged mode, hostNetwork/hostPID/hostIPC, hostPath mounts, and drop ALL capabilities".to_owned());
            }
            AttackPathRiskTag::CriticalCve => {
                steps.push(
                    "Patch or rebuild container images to eliminate Critical CVEs".to_owned(),
                );
            }
            AttackPathRiskTag::PrivilegedSa | AttackPathRiskTag::ClusterEscalation => {
                steps.push(format!(
                    "Scope ServiceAccount '{sa_name}' RBAC to least privilege and set automountServiceAccountToken: false where unneeded"
                ));
            }
            AttackPathRiskTag::SecretReadAccess => {
                steps.push(format!(
                    "Remove cluster-wide or broad Secret read verbs from ServiceAccount '{sa_name}'"
                ));
            }
            AttackPathRiskTag::CloudIamRole => {
                steps.push(format!(
                    "Scope Cloud IAM trust policy and permissions attached to ServiceAccount '{sa_name}'"
                ));
            }
            AttackPathRiskTag::NoEgressNetPol => {
                steps.push("Attach a default-deny Egress NetworkPolicy allowing only required DNS and downstream endpoints".to_owned());
            }
            AttackPathRiskTag::ActiveRuntimeAlert => {
                steps.push("Investigate active Falco/Tetragon runtime security alerts and isolate the affected workload".to_owned());
            }
        }
    }
    steps.dedup();
    steps.join("; ")
}

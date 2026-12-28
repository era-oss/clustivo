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
    ResourceRecord, RuntimeSecurityAlert, SecurityReportSummary, SecuritySeverity, TopologyGraph,
};
use serde_json::Value;

use crate::helpers::{
    LabelSelectorIndex, LabelSelectorSpec, all_resources, extract_pod_spec,
    extract_workload_selector, json_at, json_bool, json_str, owner_ref_tuples, resources_of_kind,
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
    analyze_attack_paths_with_runtime(
        snapshot,
        topology,
        reachability,
        rbac,
        cloud_iam,
        security,
        &[],
        now_ms,
    )
}

/// Composes `TopologyGraph`, `ReachabilityMatrix`, `RbacSubjectTree`, `CloudIamReport`,
/// `SecurityReportSummary`, AND active Falco/Tetragon [`RuntimeSecurityAlert`]s into ranked
/// multi-hop toxic-combination chains (`F-20.4`, `F-23.8`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn analyze_attack_paths_with_runtime(
    snapshot: &ClusterSnapshot,
    topology: &TopologyGraph,
    reachability: &ReachabilityMatrix,
    rbac: &RbacSubjectTree,
    cloud_iam: &CloudIamReport,
    security: &[SecurityReportSummary],
    runtime_alerts: &[RuntimeSecurityAlert],
    now_ms: i64,
) -> AttackPathReport {
    analyze_attack_paths_with_scope(
        snapshot,
        topology,
        reachability,
        rbac,
        cloud_iam,
        security,
        runtime_alerts,
        None,
        now_ms,
    )
}

/// Composes `TopologyGraph`, `ReachabilityMatrix`, `RbacSubjectTree`, `CloudIamReport`,
/// `SecurityReportSummary`, and active [`RuntimeSecurityAlert`]s into ranked multi-hop
/// toxic-combination chains, optionally scoped to a single `namespace` (`F-20.4`, `F-23.8`).
///
/// When `reachability` contains allowed workload-to-workload cells (`Allow` or `Partial`),
/// publicly reachable workloads also propagate lateral-movement hop chains to reachable
/// internal workloads carrying high-impact compromise or privilege risks.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn analyze_attack_paths_with_scope(
    snapshot: &ClusterSnapshot,
    topology: &TopologyGraph,
    reachability: &ReachabilityMatrix,
    rbac: &RbacSubjectTree,
    cloud_iam: &CloudIamReport,
    security: &[SecurityReportSummary],
    runtime_alerts: &[RuntimeSecurityAlert],
    namespace: Option<&str>,
    now_ms: i64,
) -> AttackPathReport {
    let scoped_ns = namespace.map(str::trim).filter(|s| !s.is_empty());
    let mut tags_map: BTreeMap<String, HashSet<AttackPathRiskTag>> = BTreeMap::new();

    // Index all resources by canonical key and by (kind, ns, name).
    let mut by_canon: HashMap<String, &ResourceRecord> = HashMap::new();
    let mut by_uid: HashMap<&str, &ResourceRecord> = HashMap::new();
    let mut sa_by_ns_name: HashMap<(String, String), &ResourceRecord> = HashMap::new();
    let mut svc_by_ns_name: HashMap<(String, String), &ResourceRecord> = HashMap::new();
    let mut gw_by_ns_name: HashMap<(String, String), &ResourceRecord> = HashMap::new();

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
            "Gateway" => {
                gw_by_ns_name.insert((ns, rec.key.name.clone()), rec);
            }
            _ => {}
        }
    }

    // Index active runtime security alerts by (namespace, pod_or_workload_name) -> worst severity.
    let mut runtime_sev_by_ns_name: HashMap<(String, String), SecuritySeverity> = HashMap::new();
    for alert in runtime_alerts {
        let Some(ref pod_name) = alert.pod_name else {
            continue;
        };
        if pod_name.is_empty() {
            continue;
        }
        let ns = alert
            .namespace
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "default".to_owned());
        let entry = runtime_sev_by_ns_name
            .entry((ns, pod_name.clone()))
            .or_insert(alert.severity);
        // SecuritySeverity derives Ord with Critical < High < Medium < Low < Unknown.
        if alert.severity < *entry {
            *entry = alert.severity;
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
            for rule in binding.rules.iter() {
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
    for kind in ["Ingress", "Gateway"] {
        for rec in resources_of_kind(snapshot, kind) {
            let ck = canonical_attack_object_key(&rec.key);
            public_entry_keys.insert(ck.clone());
            add_tag(&mut tags_map, &ck, AttackPathRiskTag::PublicEntrypoint);
            upstream_hops
                .entry(ck)
                .or_insert_with(|| vec![rec.key.clone()]);
        }
    }
    for rec in resources_of_kind(snapshot, "HTTPRoute") {
        let ns = rec_ns(rec);
        let parents = rec
            .summary_json
            .as_ref()
            .and_then(|j| json_at(j, &["spec", "parentRefs"]))
            .and_then(Value::as_array);
        let mark_direct_public = match parents {
            Some(arr) if !arr.is_empty() => {
                let mut has_gateway_ref = false;
                let mut references_present_gateway = false;
                for p in arr {
                    let p_kind = p.get("kind").and_then(Value::as_str).unwrap_or("Gateway");
                    if p_kind.eq_ignore_ascii_case("Gateway") {
                        has_gateway_ref = true;
                        if let Some(p_name) = p.get("name").and_then(Value::as_str) {
                            let p_ns = p
                                .get("namespace")
                                .and_then(Value::as_str)
                                .unwrap_or(ns.as_str());
                            if gw_by_ns_name.contains_key(&(p_ns.to_owned(), p_name.to_owned())) {
                                references_present_gateway = true;
                            }
                        }
                    }
                }
                // Mesh-internal GAMMA routes (`parentRefs` targeting `Service`) are NOT public.
                // Routes referencing a Gateway present in snapshot inherit PublicEntrypoint via
                // `Gateway -> HTTPRoute` BFS so hops begin at the Gateway.
                has_gateway_ref && !references_present_gateway
            }
            _ => true,
        };
        if mark_direct_public {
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

    // Augment adjacency directly from snapshot Gateway -> HTTPRoute, Ingress -> Service,
    // HTTPRoute -> Service, Service -> Pod/Workload, Workload -> ReplicaSet -> Pod.
    augment_snapshot_adjacency(snapshot, &gw_by_ns_name, &svc_by_ns_name, &by_uid, &mut adj);

    // BFS from all public entrypoints to propagate PublicEntrypoint reachability and shortest hop path.
    // Use a parent pointer map instead of cloning full `Vec<ObjectKey>` on every BFS edge.
    let mut queue: VecDeque<String> = VecDeque::new();
    let mut visited_hops: HashMap<String, usize> = HashMap::new();
    let mut parent_hop: HashMap<String, Option<String>> = HashMap::new();
    for entry_ck in &public_entry_keys {
        queue.push_back(entry_ck.clone());
        visited_hops.insert(entry_ck.clone(), 0);
        parent_hop.insert(entry_ck.clone(), None);
    }

    while let Some(curr) = queue.pop_front() {
        let curr_depth = visited_hops.get(&curr).copied().unwrap_or(0);
        if curr_depth >= 8 {
            continue;
        }
        if let Some(neighbors) = adj.get(&curr) {
            for next in neighbors {
                let next_depth = curr_depth + 1;
                let better = visited_hops.get(next).is_none_or(|&prev| next_depth < prev);
                if !better {
                    continue;
                }
                visited_hops.insert(next.clone(), next_depth);
                parent_hop.insert(next.clone(), Some(curr.clone()));
                if by_canon.contains_key(next) {
                    add_tag(&mut tags_map, next, AttackPathRiskTag::PublicEntrypoint);
                }
                queue.push_back(next.clone());
            }
        }
    }

    // Reconstruct shortest hop path only for reached resources.
    let mut reached_keys: Vec<String> = visited_hops.keys().cloned().collect();
    for target_ck in reached_keys.drain(..) {
        if upstream_hops.contains_key(&target_ck) {
            continue;
        }
        let mut rev: Vec<ObjectKey> = Vec::new();
        let mut cursor = Some(target_ck.as_str());
        let mut guard = 0usize;
        while let Some(ck) = cursor {
            guard += 1;
            if guard > 16 {
                break;
            }
            if let Some(rec) = by_canon.get(ck) {
                rev.push(rec.key.clone());
            }
            cursor = parent_hop.get(ck).and_then(Option::as_deref);
        }
        rev.reverse();
        if !rev.is_empty() {
            upstream_hops.insert(target_ck, rev);
        }
    }

    // 5. Egress NetworkPolicy coverage (strictly from Egress NetworkPolicy / Cilium egress rules)
    let egress_restricted_workloads = compute_egress_restricted_set(snapshot);

    // 6. Evaluate every candidate workload / standalone Pod for toxic combinations
    let candidate_kinds = [
        "Deployment",
        "StatefulSet",
        "DaemonSet",
        "Job",
        "CronJob",
        "Pod",
    ];

    // Track Pods genuinely owned (via ownerReferences / owner_uids, directly or via ReplicaSet)
    // by a Deployment/StatefulSet/DaemonSet so standalone privileged Pods sharing labels are
    // NEVER suppressed.
    let mut pods_covered_by_controller: HashSet<String> = HashSet::new();
    let controller_records: Vec<&ResourceRecord> = ["Deployment", "StatefulSet", "DaemonSet"]
        .iter()
        .flat_map(|k| resources_of_kind(snapshot, k))
        .collect();
    let replica_sets = resources_of_kind(snapshot, "ReplicaSet");
    let mut rs_by_ns_name: HashMap<(String, String), &ResourceRecord> = HashMap::new();
    for rs in &replica_sets {
        rs_by_ns_name.insert((rec_ns(rs), rs.key.name.clone()), rs);
    }
    let mut ctrl_by_uid: HashMap<&str, (&ResourceRecord, String)> = HashMap::new();
    let mut ctrl_by_ns_kind_name: HashMap<(String, String, String), (&ResourceRecord, String)> =
        HashMap::new();
    for ctrl in &controller_records {
        let ctrl_ck = canonical_attack_object_key(&ctrl.key);
        if !ctrl.key.uid.as_str().is_empty() {
            ctrl_by_uid.insert(ctrl.key.uid.as_str(), (*ctrl, ctrl_ck.clone()));
        }
        ctrl_by_ns_kind_name.insert(
            (
                rec_ns(ctrl),
                ctrl.key.kind.kind.to_ascii_lowercase(),
                ctrl.key.name.clone(),
            ),
            (*ctrl, ctrl_ck),
        );
    }
    let all_pods = resources_of_kind(snapshot, "Pod");

    // Map controller canonical key -> owned child pods in `O(Pods)` via UID / (ns, kind, name) indexes.
    let mut controller_child_pods: HashMap<String, Vec<&ResourceRecord>> = HashMap::new();
    for pod in &all_pods {
        let pod_ns = rec_ns(pod);
        let mut matched_ctrl_cks: HashSet<String> = HashSet::new();

        let record_owner_rs = |rs: &ResourceRecord, matched: &mut HashSet<String>| {
            for uid in &rs.owner_uids {
                if let Some((ctrl, ctrl_ck)) = ctrl_by_uid.get(uid.as_str())
                    && rec_ns(ctrl) == pod_ns
                {
                    matched.insert(ctrl_ck.clone());
                }
            }
            for (uid, kind, name) in owner_ref_tuples(rs) {
                if !uid.is_empty()
                    && let Some((ctrl, ctrl_ck)) = ctrl_by_uid.get(uid.as_str())
                    && rec_ns(ctrl) == pod_ns
                {
                    matched.insert(ctrl_ck.clone());
                } else if let Some((_, ctrl_ck)) =
                    ctrl_by_ns_kind_name.get(&(pod_ns.clone(), kind.to_ascii_lowercase(), name))
                {
                    matched.insert(ctrl_ck.clone());
                }
            }
        };

        for uid in &pod.owner_uids {
            if let Some((ctrl, ctrl_ck)) = ctrl_by_uid.get(uid.as_str())
                && rec_ns(ctrl) == pod_ns
            {
                matched_ctrl_cks.insert(ctrl_ck.clone());
            } else if let Some(parent) = by_uid.get(uid.as_str())
                && parent.key.kind.kind.eq_ignore_ascii_case("ReplicaSet")
            {
                record_owner_rs(parent, &mut matched_ctrl_cks);
            }
        }
        for (uid, kind, name) in owner_ref_tuples(pod) {
            if !uid.is_empty()
                && let Some((ctrl, ctrl_ck)) = ctrl_by_uid.get(uid.as_str())
                && rec_ns(ctrl) == pod_ns
            {
                matched_ctrl_cks.insert(ctrl_ck.clone());
                continue;
            }
            let kind_lower = kind.to_ascii_lowercase();
            if let Some((_, ctrl_ck)) =
                ctrl_by_ns_kind_name.get(&(pod_ns.clone(), kind_lower.clone(), name.clone()))
            {
                matched_ctrl_cks.insert(ctrl_ck.clone());
                continue;
            }
            if kind_lower == "replicaset" {
                let rs_rec = (!uid.is_empty())
                    .then(|| by_uid.get(uid.as_str()).copied())
                    .flatten()
                    .or_else(|| rs_by_ns_name.get(&(pod_ns.clone(), name.clone())).copied());
                if let Some(rs) = rs_rec {
                    record_owner_rs(rs, &mut matched_ctrl_cks);
                }
                if let Some((prefix, _)) = name.rsplit_once('-')
                    && let Some((_, ctrl_ck)) = ctrl_by_ns_kind_name.get(&(
                        pod_ns.clone(),
                        "deployment".to_owned(),
                        prefix.to_owned(),
                    ))
                {
                    matched_ctrl_cks.insert(ctrl_ck.clone());
                }
            }
        }

        if !matched_ctrl_cks.is_empty() {
            pods_covered_by_controller.insert(canonical_attack_object_key(&pod.key));
            for ctrl_ck in matched_ctrl_cks {
                controller_child_pods.entry(ctrl_ck).or_default().push(*pod);
            }
        }
    }

    // 5b. Lateral-movement reachability propagation using `ReachabilityMatrix`:
    // Allowed (`Allow` / `Partial`) workload-to-workload edges extend public exposure from
    // internet-facing entry workloads to reachable internal workloads.
    let lateral_hops = compute_lateral_reachability_hops(
        reachability,
        &by_canon,
        &upstream_hops,
        &controller_child_pods,
    );

    let mut chains: Vec<(AttackPathChain, Vec<AttackPathRiskTag>, String)> = Vec::new();
    let mut seen_chain_ids: HashSet<String> = HashSet::new();

    for kind in candidate_kinds {
        for rec in resources_of_kind(snapshot, kind) {
            let ck = canonical_attack_object_key(&rec.key);
            let ns = rec_ns(rec);
            if let Some(req_ns) = scoped_ns
                && ns != req_ns
            {
                continue;
            }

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
            // Honor both Pod-level and ServiceAccount-level `automountServiceAccountToken`
            // (Pod overrides ServiceAccount; `false` on SA disables automount when Pod leaves it unset).
            let sa_name = extract_service_account_name(rec);
            let sa_pair = (ns.clone(), sa_name.clone());
            let pod_automount =
                extract_pod_spec(rec).and_then(|s| json_bool(s, &["automountServiceAccountToken"]));
            let sa_automount = sa_by_ns_name
                .get(&sa_pair)
                .and_then(|sa_rec| sa_rec.summary_json.as_ref())
                .and_then(|j| json_bool(j, &["automountServiceAccountToken"]));
            let automount_disabled = match pod_automount {
                Some(false) => true,
                Some(true) => false,
                None => sa_automount == Some(false),
            };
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

            // Active Runtime Security Alerts (Falco / Tetragon, `F-23.8`)
            let mut worst_runtime_sev: Option<SecuritySeverity> = runtime_sev_by_ns_name
                .get(&(ns.clone(), rec.key.name.clone()))
                .copied();
            for cp in child_pods {
                if let Some(&sev) = runtime_sev_by_ns_name.get(&(rec_ns(cp), cp.key.name.clone())) {
                    worst_runtime_sev = Some(match worst_runtime_sev {
                        Some(prev) if prev < sev => prev,
                        _ => sev,
                    });
                }
            }
            let runtime_boost: u8 = if let Some(sev) = worst_runtime_sev {
                tags.insert(AttackPathRiskTag::ActiveRuntimeAlert);
                match sev {
                    SecuritySeverity::Critical | SecuritySeverity::High => 25,
                    SecuritySeverity::Medium => 10,
                    SecuritySeverity::Low | SecuritySeverity::Unknown => 5,
                }
            } else {
                0
            };

            // Lateral movement from an exposed peer via ReachabilityMatrix (`F-20.4`):
            // only elevate internal workloads carrying a concrete compromise/privilege risk so
            // benign workloads without NetworkPolicies are not flagged as false positives.
            if entry_hops.is_none()
                && !tags.is_empty()
                && let Some(lat) = lateral_hops.get(&ck)
            {
                entry_hops = Some(lat.clone());
                tags.insert(AttackPathRiskTag::PublicEntrypoint);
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

            let score = compute_risk_score(&tags, runtime_boost);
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
            let remediation = String::new();

            chains.push((
                AttackPathChain {
                    id: chain_id,
                    severity,
                    score,
                    hops,
                    risk_tags: ordered_tags.clone(),
                    summary,
                    remediation,
                },
                ordered_tags,
                sa_name,
            ));
        }
    }

    // Sort deterministically by (score DESC, id ASC) and cap at MAX_ATTACK_PATH_CHAINS
    // before generating remediation strings.
    chains.sort_by(|a, b| b.0.score.cmp(&a.0.score).then_with(|| a.0.id.cmp(&b.0.id)));
    chains.truncate(MAX_ATTACK_PATH_CHAINS);
    let chains: Vec<AttackPathChain> = chains
        .into_iter()
        .map(|(mut chain, ordered_tags, sa_name)| {
            chain.remediation = build_chain_remediation(&ordered_tags, &sa_name);
            chain
        })
        .collect();

    if let Some(req_ns) = scoped_ns {
        let chain_hop_keys: HashSet<String> = chains
            .iter()
            .flat_map(|c| c.hops.iter().map(canonical_attack_object_key))
            .collect();
        tags_map.retain(|k, _| {
            chain_hop_keys.contains(k) || k.split('/').nth(1).is_some_and(|ns| ns == req_ns)
        });
    }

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

fn compute_lateral_reachability_hops(
    reachability: &ReachabilityMatrix,
    by_canon: &HashMap<String, &ResourceRecord>,
    upstream_hops: &HashMap<String, Vec<ObjectKey>>,
    controller_child_pods: &HashMap<String, Vec<&ResourceRecord>>,
) -> HashMap<String, Vec<ObjectKey>> {
    if reachability.workloads.is_empty() || reachability.cells.is_empty() {
        return HashMap::new();
    }
    let reach_ns = reachability.namespace.as_str();
    if reach_ns.is_empty() {
        return HashMap::new();
    }

    // Resolve each workload name in `reachability.workloads` to its canonical key inside `reach_ns`.
    let mut workload_idx_to_ck: Vec<Option<String>> = vec![None; reachability.workloads.len()];
    let mut name_to_idx: HashMap<&str, usize> = HashMap::new();
    for (idx, name) in reachability.workloads.iter().enumerate() {
        name_to_idx.insert(name.as_str(), idx);
    }
    for rec in by_canon.values() {
        if rec.key.namespace.as_deref() != Some(reach_ns) {
            continue;
        }
        if matches!(
            rec.key.kind.kind.as_str(),
            "Deployment" | "StatefulSet" | "DaemonSet" | "Job" | "Pod"
        ) && let Some(&idx) = name_to_idx.get(rec.key.name.as_str())
            && workload_idx_to_ck[idx].is_none()
        {
            workload_idx_to_ck[idx] = Some(canonical_attack_object_key(&rec.key));
        }
    }

    // Build directed adjacency for allowed (`Allow` / `Partial`) peer-to-peer traffic.
    let mut reach_adj: HashMap<String, Vec<String>> = HashMap::new();
    for cell in &reachability.cells {
        if cell.src_idx == cell.dst_idx
            || !matches!(
                cell.verdict,
                ReachabilityVerdict::Allow | ReachabilityVerdict::Partial
            )
        {
            continue;
        }
        if let (Some(Some(src_ck)), Some(Some(dst_ck))) = (
            workload_idx_to_ck.get(cell.src_idx),
            workload_idx_to_ck.get(cell.dst_idx),
        ) {
            reach_adj
                .entry(src_ck.clone())
                .or_default()
                .push(dst_ck.clone());
        }
    }
    if reach_adj.is_empty() {
        return HashMap::new();
    }

    // Seed bounded BFS (up to 2 lateral hops) from workloads already reachable from a public entrypoint.
    let mut lateral_hops: HashMap<String, Vec<ObjectKey>> = HashMap::new();
    let mut visited_depth: HashMap<String, usize> = HashMap::new();
    let mut queue: VecDeque<(String, Vec<ObjectKey>, usize)> = VecDeque::new();

    for ck in workload_idx_to_ck.into_iter().flatten() {
        let direct_path = upstream_hops.get(&ck).cloned().or_else(|| {
            controller_child_pods.get(&ck).and_then(|pods| {
                pods.iter().find_map(|p| {
                    upstream_hops
                        .get(&canonical_attack_object_key(&p.key))
                        .cloned()
                })
            })
        });
        if let Some(mut path) = direct_path {
            if let Some(rec) = by_canon.get(&ck)
                && !path.iter().any(|k| canonical_attack_object_key(k) == ck)
            {
                path.push(rec.key.clone());
            }
            visited_depth.insert(ck.clone(), 0);
            queue.push_back((ck, path, 0));
        }
    }

    while let Some((curr_ck, curr_path, depth)) = queue.pop_front() {
        if depth >= 2 {
            continue;
        }
        if let Some(neighbors) = reach_adj.get(&curr_ck) {
            for next_ck in neighbors {
                if upstream_hops.contains_key(next_ck) {
                    continue;
                }
                let next_depth = depth + 1;
                if visited_depth
                    .get(next_ck)
                    .is_some_and(|&prev| prev <= next_depth)
                {
                    continue;
                }
                visited_depth.insert(next_ck.clone(), next_depth);
                let mut next_path = curr_path.clone();
                if let Some(rec) = by_canon.get(next_ck)
                    && !next_path
                        .iter()
                        .any(|k| canonical_attack_object_key(k) == *next_ck)
                {
                    next_path.push(rec.key.clone());
                }
                lateral_hops.insert(next_ck.clone(), next_path.clone());
                queue.push_back((next_ck.clone(), next_path, next_depth));
            }
        }
    }

    lateral_hops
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
    gw_by_ns_name: &HashMap<(String, String), &ResourceRecord>,
    svc_by_ns_name: &HashMap<(String, String), &ResourceRecord>,
    by_uid: &HashMap<&str, &ResourceRecord>,
    adj: &mut HashMap<String, Vec<String>>,
) {
    // Gateway -> HTTPRoute via `spec.parentRefs`
    for hr in resources_of_kind(snapshot, "HTTPRoute") {
        let ns = rec_ns(hr);
        let hr_ck = canonical_attack_object_key(&hr.key);
        if let Some(parents) = hr
            .summary_json
            .as_ref()
            .and_then(|j| json_at(j, &["spec", "parentRefs"]))
            .and_then(Value::as_array)
        {
            for p in parents {
                let p_kind = p.get("kind").and_then(Value::as_str).unwrap_or("Gateway");
                if !p_kind.eq_ignore_ascii_case("Gateway") {
                    continue;
                }
                if let Some(p_name) = p.get("name").and_then(Value::as_str) {
                    let p_ns = p
                        .get("namespace")
                        .and_then(Value::as_str)
                        .unwrap_or(ns.as_str());
                    if let Some(gw) = gw_by_ns_name.get(&(p_ns.to_owned(), p_name.to_owned())) {
                        adj.entry(canonical_attack_object_key(&gw.key))
                            .or_default()
                            .push(hr_ck.clone());
                    }
                }
            }
        }
    }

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

    // Service -> Pods & Workloads (indexed by namespace and inverted label index,
    // precomputing controller template labels once).
    type CtrlWithTemplate<'a> = (&'a ResourceRecord, BTreeMap<String, String>);
    let mut pods_by_ns: HashMap<String, Vec<&ResourceRecord>> = HashMap::new();
    let mut pod_idx_by_ns: HashMap<String, LabelSelectorIndex<'_>> = HashMap::new();
    for pod in resources_of_kind(snapshot, "Pod") {
        let ns = rec_ns(pod);
        let list = pods_by_ns.entry(ns.clone()).or_default();
        let pos = list.len();
        list.push(pod);
        pod_idx_by_ns
            .entry(ns)
            .or_insert_with(LabelSelectorIndex::new)
            .insert_labels(pos, &pod.labels);
    }
    let mut ctrls_by_ns: HashMap<String, Vec<CtrlWithTemplate<'_>>> = HashMap::new();
    for k in ["Deployment", "StatefulSet", "DaemonSet"] {
        for ctrl in resources_of_kind(snapshot, k) {
            let tpl = extract_template_labels(ctrl);
            ctrls_by_ns
                .entry(rec_ns(ctrl))
                .or_default()
                .push((ctrl, tpl));
        }
    }
    let mut ctrl_idx_by_ns: HashMap<&str, LabelSelectorIndex<'_>> = HashMap::new();
    for (ns, ns_ctrls) in &ctrls_by_ns {
        let mut index = LabelSelectorIndex::new();
        for (pos, (ctrl, template_labels)) in ns_ctrls.iter().enumerate() {
            index.insert_labels(pos, template_labels);
            index.insert_labels(pos, &ctrl.labels);
        }
        ctrl_idx_by_ns.insert(ns.as_str(), index);
    }

    for svc in svc_by_ns_name.values() {
        let Some(sel) = extract_workload_selector(svc) else {
            continue;
        };
        if sel.is_empty() {
            continue;
        }
        let ns = rec_ns(svc);
        let svc_ck = canonical_attack_object_key(&svc.key);
        if let Some(ns_ctrls) = ctrls_by_ns.get(&ns) {
            let cands = ctrl_idx_by_ns
                .get(ns.as_str())
                .and_then(|idx| idx.candidates(&sel));
            match cands {
                Some(cands) => {
                    for &pos in cands {
                        let (ctrl, template_labels) = &ns_ctrls[pos];
                        if sel.matches(template_labels) || sel.matches(&ctrl.labels) {
                            adj.entry(svc_ck.clone())
                                .or_default()
                                .push(canonical_attack_object_key(&ctrl.key));
                        }
                    }
                }
                None => {
                    for (ctrl, template_labels) in ns_ctrls {
                        if sel.matches(template_labels) || sel.matches(&ctrl.labels) {
                            adj.entry(svc_ck.clone())
                                .or_default()
                                .push(canonical_attack_object_key(&ctrl.key));
                        }
                    }
                }
            }
        }
        if let Some(ns_pods) = pods_by_ns.get(&ns) {
            let cands = pod_idx_by_ns.get(&ns).and_then(|idx| idx.candidates(&sel));
            match cands {
                Some(cands) => {
                    for &pos in cands {
                        let pod = ns_pods[pos];
                        if sel.matches(&pod.labels) {
                            adj.entry(svc_ck.clone())
                                .or_default()
                                .push(canonical_attack_object_key(&pod.key));
                        }
                    }
                }
                None => {
                    for pod in ns_pods {
                        if sel.matches(&pod.labels) {
                            adj.entry(svc_ck.clone())
                                .or_default()
                                .push(canonical_attack_object_key(&pod.key));
                        }
                    }
                }
            }
        }
    }

    // Owner links: Controller -> ReplicaSet -> Pod (skip `Event`, which never participates in ownership edges).
    for (bucket_key, records) in &snapshot.resources_by_kind {
        let key_kind = bucket_key.rsplit('/').next().unwrap_or(bucket_key.as_str());
        if key_kind == "Event" {
            continue;
        }
        for rec in records.iter() {
            if rec.owner_uids.is_empty()
                && rec
                    .summary_json
                    .as_ref()
                    .and_then(|j| json_at(j, &["metadata", "ownerReferences"]))
                    .and_then(Value::as_array)
                    .is_none_or(Vec::is_empty)
            {
                continue;
            }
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

fn compute_egress_restricted_set(snapshot: &ClusterSnapshot) -> HashSet<String> {
    let mut restricted: HashSet<String> = HashSet::new();

    // Pre-index candidate workload/pod records and their template labels once by namespace.
    struct IndexedEgressCandidate<'a> {
        canon_key: String,
        labels: &'a BTreeMap<String, String>,
        template_labels: BTreeMap<String, String>,
    }
    let mut all_indexed: Vec<IndexedEgressCandidate<'_>> = Vec::new();
    let mut by_ns: HashMap<String, Vec<usize>> = HashMap::new();
    for kind in [
        "Deployment",
        "StatefulSet",
        "DaemonSet",
        "Job",
        "CronJob",
        "Pod",
    ] {
        for rec in resources_of_kind(snapshot, kind) {
            let idx = all_indexed.len();
            let ns = rec_ns(rec);
            let canon_key = canonical_attack_object_key(&rec.key);
            let template_labels = if kind == "Pod" {
                BTreeMap::new()
            } else {
                extract_template_labels(rec)
            };
            by_ns.entry(ns).or_default().push(idx);
            all_indexed.push(IndexedEgressCandidate {
                canon_key,
                labels: &rec.labels,
                template_labels,
            });
        }
    }

    // 1. Standard Kubernetes NetworkPolicy objects with Egress policyTypes or spec.egress.
    for np in resources_of_kind(snapshot, "NetworkPolicy") {
        let Some(j) = np.summary_json.as_ref() else {
            continue;
        };
        let has_egress = json_at(j, &["spec", "policyTypes"])
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter()
                    .any(|t| t.as_str().is_some_and(|s| s.eq_ignore_ascii_case("Egress")))
            })
            || json_at(j, &["spec", "egress"]).is_some_and(|v| !v.is_null());
        if !has_egress {
            continue;
        }
        let Some(sel) = extract_workload_selector(np) else {
            continue;
        };
        let np_ns = rec_ns(np);
        if let Some(indices) = by_ns.get(&np_ns) {
            for &idx in indices {
                let cand = &all_indexed[idx];
                if sel.is_empty()
                    || sel.matches(cand.labels)
                    || (!cand.template_labels.is_empty() && sel.matches(&cand.template_labels))
                {
                    restricted.insert(cand.canon_key.clone());
                }
            }
        }
    }

    // 2. CiliumNetworkPolicy (namespaced) & CiliumClusterwideNetworkPolicy (cluster-scoped)
    // with `egress` or `egressDeny` rules.
    for cilium_kind in ["CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy"] {
        let clusterwide = cilium_kind == "CiliumClusterwideNetworkPolicy";
        for cnp in resources_of_kind(snapshot, cilium_kind) {
            let Some(j) = cnp.summary_json.as_ref() else {
                continue;
            };
            let mut spec_entries: Vec<&Value> = Vec::new();
            if let Some(spec) = j.get("spec").filter(|v| v.is_object()) {
                spec_entries.push(spec);
            }
            if let Some(specs) = j.get("specs").and_then(Value::as_array) {
                spec_entries.extend(specs.iter().filter(|v| v.is_object()));
            }

            let cnp_ns = rec_ns(cnp);
            for spec in spec_entries {
                if spec.get("endpointSelector").is_none() && spec.get("nodeSelector").is_some() {
                    continue;
                }
                let has_egress = spec.get("egress").is_some_and(|v| !v.is_null())
                    || spec.get("egressDeny").is_some_and(|v| !v.is_null());
                if !has_egress {
                    continue;
                }
                let sel = spec
                    .get("endpointSelector")
                    .and_then(LabelSelectorSpec::from_k8s_selector_json)
                    .unwrap_or_default();
                if clusterwide {
                    for cand in &all_indexed {
                        if sel.is_empty()
                            || sel.matches(cand.labels)
                            || (!cand.template_labels.is_empty()
                                && sel.matches(&cand.template_labels))
                        {
                            restricted.insert(cand.canon_key.clone());
                        }
                    }
                } else if let Some(indices) = by_ns.get(&cnp_ns) {
                    for &idx in indices {
                        let cand = &all_indexed[idx];
                        if sel.is_empty()
                            || sel.matches(cand.labels)
                            || (!cand.template_labels.is_empty()
                                && sel.matches(&cand.template_labels))
                        {
                            restricted.insert(cand.canon_key.clone());
                        }
                    }
                }
            }
        }
    }

    restricted
}

fn compute_risk_score(tags: &HashSet<AttackPathRiskTag>, runtime_boost: u8) -> u8 {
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
            AttackPathRiskTag::ActiveRuntimeAlert => u16::from(runtime_boost),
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use clustivo_types::{ClusterId, ObjectKey, ResourceCategory, ResourceKindRef, ResourceUid};
    use serde_json::json;

    #[test]
    fn has_critical_cve_matches_image_case_insensitively() {
        let rec = ResourceRecord {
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
                namespace: Some("prod".to_owned()),
                name: "web".to_owned(),
                uid: ResourceUid::new("pod-web"),
            },
            summary_json: Some(Arc::new(json!({
                "spec": {
                    "containers": [{ "name": "app", "image": "REGISTRY.EXAMPLE/App:V1.2.3" }]
                }
            }))),
            ..ResourceRecord::default()
        };
        let by_ns_name = HashSet::new();
        let by_image = HashSet::from(["registry.example/app:v1.2.3".to_owned()]);
        assert!(has_critical_cve(&rec, "prod", &by_ns_name, &by_image));

        let other_image = HashSet::from(["registry.example/other:v1.0.0".to_owned()]);
        assert!(!has_critical_cve(&rec, "prod", &by_ns_name, &other_image));
    }
}

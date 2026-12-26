//! Pure in-memory Pre-Flight "What-If" Impact Card simulation engine (`:what-if`).
//!
//! Clones `&ClusterSnapshot` in memory, applies a simulated `Apply`, `Scale`, or `Delete`
//! mutation, and runs **all 6 existing Clustivo pure-Rust analyzers** before vs. after:
//! 1. Blast Radius (`topology::build_topology` + `topology::compute_blast_radius`)
//! 2. PDB & Availability (`rightsizing::assess_workload_reliability` + PDB disruption checks)
//! 3. NetworkPolicy Reachability (`reachability::compute_reachability` + public ingress/route checks)
//! 4. RBAC / PSA / Compliance (`compliance::evaluate_compliance_scorecard` + `rbac` + `attack_paths`)
//! 5. Capacity & ResourceQuota (`capacity::compute_capacity_matrix` + `ResourceQuota` headroom)
//! 6. Sanitizer Quality (`sanitizer::run_sanitizer`)
//!
//! 100% pure-Rust, zero `tokio`, zero I/O per `AGENTS.md`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use clustivo_types::{
    ClusterSnapshot, ComplianceFramework, HealthLevel, ObjectKey, Quantity, ReachabilityVerdict,
    ResourceCategory, ResourceKindRef, ResourceRecord, ResourceUid, SanitizerSeverity,
    TopologyLayoutKind, WhatIfAction, WhatIfAffectedResource, WhatIfDimensionDelta,
    WhatIfDimensionKind, WhatIfImpactReport, WhatIfVerdict,
};
use serde_json::{Value, json};

use crate::attack_paths::analyze_attack_paths;
use crate::capacity::compute_capacity_matrix;
use crate::cloud_iam::analyze_cloud_iam;
use crate::compliance::evaluate_compliance_scorecard;
use crate::helpers::{extract_workload_selector, json_at, json_i64, json_str, resources_of_kind};
use crate::rbac::{build_rbac_subject_tree, detect_rbac_escalation_risks};
use crate::reachability::compute_reachability;
use crate::rightsizing::ReliabilityIndex;
use crate::sanitizer::{SanitizerOptions, run_sanitizer_with_options};
use crate::topology::{TopologyOptions, build_topology, compute_blast_radius_in_graph};

/// Simulates an `Apply`, `Scale`, or `Delete` mutation purely in memory against `before_snapshot`
/// and computes a 6-dimension [`WhatIfImpactReport`].
#[must_use]
pub fn simulate_what_if(
    before_snapshot: &ClusterSnapshot,
    action: WhatIfAction,
    parsed_manifests: &[Value],
    target_key: Option<&ObjectKey>,
    now_epoch_ms: i64,
) -> WhatIfImpactReport {
    let mut after_snapshot = before_snapshot.clone();
    let mut touched_keys: Vec<ObjectKey> = Vec::new();
    let mut touched_namespaces: BTreeSet<String> = BTreeSet::new();

    match action {
        WhatIfAction::Apply => {
            for (idx, doc) in parsed_manifests.iter().enumerate() {
                if let Some(rec) = json_manifest_to_record(before_snapshot, doc, idx, now_epoch_ms)
                {
                    if let Some(ns) = &rec.key.namespace {
                        touched_namespaces.insert(ns.clone());
                    }
                    let key = rec.key.clone();
                    upsert_record_and_synth_pods(&mut after_snapshot, rec, now_epoch_ms);
                    touched_keys.push(key);
                }
            }
        }
        WhatIfAction::Scale { replicas } => {
            if let Some(tk) = target_key {
                if let Some(ns) = &tk.namespace {
                    touched_namespaces.insert(ns.clone());
                }
                apply_scale_simulation(&mut after_snapshot, tk, replicas, now_epoch_ms);
                touched_keys.push(tk.clone());
            } else if let Some(first) = parsed_manifests.first()
                && let Some(rec) = json_manifest_to_record(before_snapshot, first, 0, now_epoch_ms)
            {
                if let Some(ns) = &rec.key.namespace {
                    touched_namespaces.insert(ns.clone());
                }
                let key = rec.key.clone();
                apply_scale_simulation(&mut after_snapshot, &key, replicas, now_epoch_ms);
                touched_keys.push(key);
            }
        }
        WhatIfAction::Delete => {
            if let Some(tk) = target_key {
                if let Some(ns) = &tk.namespace {
                    touched_namespaces.insert(ns.clone());
                }
                remove_record_from_snapshot(&mut after_snapshot, tk);
                touched_keys.push(tk.clone());
            }
            for (idx, doc) in parsed_manifests.iter().enumerate() {
                if let Some(rec) = json_manifest_to_record(before_snapshot, doc, idx, now_epoch_ms)
                {
                    if let Some(ns) = &rec.key.namespace {
                        touched_namespaces.insert(ns.clone());
                    }
                    let key = rec.key.clone();
                    remove_record_from_snapshot(&mut after_snapshot, &key);
                    if !touched_keys.contains(&key) {
                        touched_keys.push(key);
                    }
                }
            }
        }
    }

    if touched_namespaces.is_empty() {
        for ns in &before_snapshot.namespaces {
            touched_namespaces.insert(ns.clone());
        }
    }
    if touched_namespaces.is_empty() {
        touched_namespaces.insert("default".to_owned());
    }

    let mut affected_downstream: Vec<WhatIfAffectedResource> = Vec::new();
    let mut mitigation_tips: Vec<String> = Vec::new();

    // --- Dimension 1: Blast Radius (build topology once per snapshot and reuse in Dimension 4) ---
    let before_graph = build_topology(
        before_snapshot,
        &TopologyOptions {
            layout: TopologyLayoutKind::Architecture,
            ..Default::default()
        },
    );
    let after_graph = build_topology(
        &after_snapshot,
        &TopologyOptions {
            layout: TopologyLayoutKind::Architecture,
            ..Default::default()
        },
    );
    let dim_blast = eval_blast_radius(
        before_snapshot,
        &after_snapshot,
        &before_graph,
        &after_graph,
        action,
        &touched_keys,
        &mut affected_downstream,
        &mut mitigation_tips,
    );

    // --- Dimension 2: PDB & Availability ---
    let dim_pdb = eval_availability_pdb(
        before_snapshot,
        &after_snapshot,
        action,
        &touched_keys,
        &mut affected_downstream,
        &mut mitigation_tips,
    );

    // --- Dimension 3: NetworkPolicy Reachability (cache matrices for reuse in Dimension 4) ---
    let scope_ns = (touched_namespaces.len() == 1)
        .then(|| touched_namespaces.iter().next().map(String::as_str))
        .flatten();
    let reach_ns = scope_ns.unwrap_or("default");
    let mut reach_cache: HashMap<
        String,
        (
            clustivo_types::ReachabilityMatrix,
            clustivo_types::ReachabilityMatrix,
        ),
    > = HashMap::with_capacity(touched_namespaces.len());
    let dim_network = eval_network_reachability(
        before_snapshot,
        &after_snapshot,
        action,
        &touched_keys,
        &touched_namespaces,
        &mut reach_cache,
        &mut affected_downstream,
        &mut mitigation_tips,
    );

    // --- Dimension 4: RBAC / PSA / Compliance ---
    let (dim_security, comp_before, comp_after) = eval_rbac_psa_compliance(
        before_snapshot,
        &after_snapshot,
        &before_graph,
        &after_graph,
        &touched_namespaces,
        reach_ns,
        &reach_cache,
        now_epoch_ms,
        &mut affected_downstream,
        &mut mitigation_tips,
    );

    // --- Dimension 5: Capacity & ResourceQuota ---
    let dim_capacity = eval_capacity_quota(
        before_snapshot,
        &after_snapshot,
        &touched_namespaces,
        &mut mitigation_tips,
    );

    // --- Dimension 6: Sanitizer Quality ---
    let (dim_sanitizer, san_before, san_after) = eval_sanitizer_quality(
        before_snapshot,
        &after_snapshot,
        now_epoch_ms,
        &mut affected_downstream,
        &mut mitigation_tips,
    );

    let dimensions = vec![
        dim_blast,
        dim_pdb,
        dim_network,
        dim_security,
        dim_capacity,
        dim_sanitizer,
    ];

    // Aggregate risk score (0..=100) and overall verdict.
    let mut total_risk: i32 = 0;
    let mut worst_verdict = WhatIfVerdict::Safe;
    for d in &dimensions {
        if d.score_delta > 0 {
            total_risk = total_risk.saturating_add(d.score_delta);
        }
        if d.verdict > worst_verdict {
            worst_verdict = d.verdict;
        }
    }
    let risk_score = u8::try_from(total_risk.clamp(0, 100)).unwrap_or(100);
    let score_verdict = match risk_score {
        0..=24 => WhatIfVerdict::Safe,
        25..=49 => WhatIfVerdict::Caution,
        50..=79 => WhatIfVerdict::HighRisk,
        _ => WhatIfVerdict::Blocked,
    };
    let verdict = worst_verdict.max(score_verdict);

    // Deduplicate affected downstream resources and mitigation tips.
    dedup_affected(&mut affected_downstream);
    dedup_tips(&mut mitigation_tips);
    if mitigation_tips.is_empty() {
        mitigation_tips.push(
            "Pre-flight checks passed across all 6 dimensions. Run server-side dry-run before applying."
                .to_owned(),
        );
    }

    let target_summary = build_target_summary(action, &touched_keys, parsed_manifests.len());

    WhatIfImpactReport {
        cluster_id: before_snapshot.cluster_id.clone(),
        action,
        target_summary,
        risk_score,
        verdict,
        dimensions,
        affected_downstream,
        mitigation_tips,
        manifest_count: parsed_manifests
            .len()
            .max(usize::from(target_key.is_some())),
        sanitizer_score_before: san_before,
        sanitizer_score_after: san_after,
        compliance_pct_before: comp_before,
        compliance_pct_after: comp_after,
        simulated_at_epoch_ms: now_epoch_ms,
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_blast_radius(
    before: &ClusterSnapshot,
    after: &ClusterSnapshot,
    before_graph: &clustivo_types::TopologyGraph,
    after_graph: &clustivo_types::TopologyGraph,
    action: WhatIfAction,
    touched: &[ObjectKey],
    affected: &mut Vec<WhatIfAffectedResource>,
    tips: &mut Vec<String>,
) -> WhatIfDimensionDelta {
    let mut impacted_node_ids: HashSet<String> = HashSet::new();
    let mut findings = Vec::new();
    let mut affected_keys = Vec::new();
    let mut risk: i32 = 0;

    for key in touched {
        let br = compute_blast_radius_in_graph(before_graph, key);
        for id in br {
            impacted_node_ids.insert(id);
        }
    }

    let mut downstream_count = 0usize;
    for node in &before_graph.nodes {
        if impacted_node_ids.contains(&node.id) && !touched.iter().any(|k| keys_match(k, &node.key))
        {
            downstream_count += 1;
            affected_keys.push(node.key.clone());
            let sev = match action {
                WhatIfAction::Delete => WhatIfVerdict::HighRisk,
                WhatIfAction::Scale { replicas: 0 } => WhatIfVerdict::HighRisk,
                _ => WhatIfVerdict::Caution,
            };
            affected.push(WhatIfAffectedResource {
                key: node.key.clone(),
                impact_kind: "Topology Downstream".to_owned(),
                detail: format!(
                    "Connected {} `{}` lies in blast radius",
                    node.key.kind.kind, node.key.name
                ),
                severity: sev,
            });
        }
    }

    // Index pods by namespace once instead of rescanning all pods per Service.
    let mut before_pods_by_ns: HashMap<Option<&str>, Vec<&ResourceRecord>> = HashMap::new();
    for p in resources_of_kind(before, "Pod") {
        before_pods_by_ns
            .entry(p.key.namespace.as_deref())
            .or_default()
            .push(p);
    }
    let mut after_pods_by_ns: HashMap<Option<&str>, Vec<&ResourceRecord>> = HashMap::new();
    for p in resources_of_kind(after, "Pod") {
        after_pods_by_ns
            .entry(p.key.namespace.as_deref())
            .or_default()
            .push(p);
    }

    // Check if any Service loses all matching Pods after the simulated change.
    for svc in resources_of_kind(after, "Service") {
        let Some(sel) = extract_workload_selector(svc) else {
            continue;
        };
        if sel.is_empty() {
            continue;
        }
        let ns = svc.key.namespace.as_deref();
        let before_pods = before_pods_by_ns.get(&ns).map_or(0, |list| {
            list.iter().filter(|p| sel.matches(&p.labels)).count()
        });
        let after_pods = after_pods_by_ns.get(&ns).map_or(0, |list| {
            list.iter().filter(|p| sel.matches(&p.labels)).count()
        });
        if before_pods > 0 && after_pods == 0 {
            risk += 35;
            findings.push(format!(
                "Service `{}` loses all backing pods ({before_pods} -> 0 endpoints)",
                svc.key.display_qualified()
            ));
            affected_keys.push(svc.key.clone());
            affected.push(WhatIfAffectedResource {
                key: svc.key.clone(),
                impact_kind: "Zero-Endpoint Outage".to_owned(),
                detail: format!("Backing endpoints drop from {before_pods} to 0"),
                severity: WhatIfVerdict::Blocked,
            });
            tips.push(format!(
                "Keep at least 1 healthy replica behind Service `{}` or drain traffic before deletion.",
                svc.key.name
            ));
        }
    }

    if downstream_count > 0 {
        let weight = match action {
            WhatIfAction::Delete => 22,
            WhatIfAction::Scale { replicas: 0 } => 20,
            _ => 10,
        };
        risk += (downstream_count.min(4) as i32) * (weight / 2).max(4);
        findings.push(format!(
            "{downstream_count} downstream topology resource(s) connected to target"
        ));
    } else if findings.is_empty() {
        findings.push("No downstream Service/Ingress/Workload dependents disrupted.".to_owned());
    }

    let verdict = risk_to_verdict(risk);
    WhatIfDimensionDelta {
        dimension: WhatIfDimensionKind::BlastRadius,
        title: WhatIfDimensionKind::BlastRadius.title().to_owned(),
        verdict,
        score_delta: risk,
        before_summary: format!(
            "{} nodes / {} edges",
            before_graph.nodes.len(),
            before_graph.edges.len()
        ),
        after_summary: format!(
            "{} nodes / {} impacted",
            after_graph.nodes.len(),
            downstream_count
        ),
        findings,
        affected_resources: affected_keys,
    }
}

fn eval_availability_pdb(
    before: &ClusterSnapshot,
    after: &ClusterSnapshot,
    action: WhatIfAction,
    touched: &[ObjectKey],
    affected: &mut Vec<WhatIfAffectedResource>,
    tips: &mut Vec<String>,
) -> WhatIfDimensionDelta {
    let mut findings = Vec::new();
    let mut affected_keys = Vec::new();
    let mut risk: i32 = 0;

    let before_pdbs = resources_of_kind(before, "PodDisruptionBudget").len();
    let after_pdbs = resources_of_kind(after, "PodDisruptionBudget").len();

    // Deleting a PDB exposes previously protected workloads.
    if matches!(action, WhatIfAction::Delete) && after_pdbs < before_pdbs {
        risk += 25;
        findings.push(format!(
            "Deleting PodDisruptionBudget ({before_pdbs} -> {after_pdbs}) removes voluntary eviction protection"
        ));
        tips.push(
            "Verify node drain / upgrade safety before deleting a PodDisruptionBudget.".to_owned(),
        );
    }

    // Scale-to-0 or single-replica downgrade check.
    if let WhatIfAction::Scale { replicas } = action {
        if replicas <= 0 {
            risk += 45;
            findings.push(
                "Scaling workload to 0 replicas causes immediate service downtime".to_owned(),
            );
            tips.push(
                "Avoid scaling active production workloads to 0; shift traffic away first."
                    .to_owned(),
            );
        } else if replicas == 1 {
            risk += 20;
            findings
                .push("Scaling to 1 replica creates a Single Point of Failure (SPOF)".to_owned());
            tips.push(
                "Maintain >= 2 replicas with PodAntiAffinity and a PodDisruptionBudget for HA."
                    .to_owned(),
            );
        }
    }

    // Evaluate PDB & single-replica guardrails using pre-indexed `ReliabilityIndex`.
    let before_rel_idx = ReliabilityIndex::build(before);
    let after_rel_idx = ReliabilityIndex::build(after);
    let mut before_spof = 0usize;
    let mut after_spof = 0usize;
    let mut pdb_blocked = 0usize;

    for pod in resources_of_kind(before, "Pod") {
        let (g, _) = before_rel_idx.assess_pod(pod);
        if g.single_replica_risk {
            before_spof += 1;
        }
    }
    for pod in resources_of_kind(after, "Pod") {
        let (g, _) = after_rel_idx.assess_pod(pod);
        if g.single_replica_risk {
            after_spof += 1;
        }
        if g.pdb_blocks_disruption {
            pdb_blocked += 1;
        }
    }

    // Check if any touched target is protected by a strict PDB on Delete or Scale-down.
    // Pre-index PDBs by namespace once with pre-parsed selectors (avoids O(T * P) rescans).
    let needs_pdb_check = matches!(action, WhatIfAction::Delete | WhatIfAction::Scale { .. });
    type PdbEntry<'a> = (
        &'a ResourceRecord,
        crate::helpers::LabelSelectorSpec,
        Option<i64>,
    );
    let mut pdbs_by_ns: BTreeMap<Option<&str>, Vec<PdbEntry<'_>>> = BTreeMap::new();
    if needs_pdb_check {
        for pdb in resources_of_kind(before, "PodDisruptionBudget") {
            if let Some(sel) = extract_workload_selector(pdb) {
                let disruptions = pdb
                    .summary_json
                    .as_ref()
                    .and_then(|j| json_i64(j, &["status", "disruptionsAllowed"]));
                pdbs_by_ns
                    .entry(pdb.key.namespace.as_deref())
                    .or_default()
                    .push((pdb, sel, disruptions));
            }
        }
    }
    for tk in touched {
        if needs_pdb_check
            && let Some(rec) = find_record(before, tk)
            && let Some(ns_pdbs) = pdbs_by_ns.get(&rec.key.namespace.as_deref())
        {
            let target_labels = extract_pod_template_labels(rec);
            for &(pdb, ref sel, disruptions) in ns_pdbs {
                if (sel.matches(&rec.labels) || sel.matches(&target_labels))
                    && (disruptions == Some(0) || matches!(action, WhatIfAction::Delete))
                {
                    risk += 30;
                    findings.push(format!(
                        "Protected by PDB `{}` (disruptionsAllowed: {})",
                        pdb.key.name,
                        disruptions.map_or_else(|| "strict".to_owned(), |d| d.to_string())
                    ));
                    affected_keys.push(pdb.key.clone());
                    affected.push(WhatIfAffectedResource {
                        key: pdb.key.clone(),
                        impact_kind: "PDB Guardrail".to_owned(),
                        detail: format!("PDB `{}` guards `{}`", pdb.key.name, tk.name),
                        severity: WhatIfVerdict::HighRisk,
                    });
                    tips.push(format!(
                        "Check PodDisruptionBudget `{}` before evicting or scaling `{}`.",
                        pdb.key.name, tk.name
                    ));
                }
            }
        }
    }

    if after_spof > before_spof {
        risk += 18;
        findings.push(format!(
            "Single-replica workloads increase ({before_spof} -> {after_spof} pods without HA redundancy)"
        ));
    }
    if pdb_blocked > 0 && matches!(action, WhatIfAction::Apply | WhatIfAction::Scale { .. }) {
        risk += 12;
        findings.push(format!(
            "{pdb_blocked} pod(s) currently have 0 allowed disruptions under active PDBs"
        ));
    }

    if findings.is_empty() {
        findings
            .push("PDB disruption budgets and HA replica thresholds remain satisfied.".to_owned());
    }

    WhatIfDimensionDelta {
        dimension: WhatIfDimensionKind::AvailabilityPdb,
        title: WhatIfDimensionKind::AvailabilityPdb.title().to_owned(),
        verdict: risk_to_verdict(risk),
        score_delta: risk,
        before_summary: format!("{before_pdbs} PDBs · {before_spof} SPOF"),
        after_summary: format!("{after_pdbs} PDBs · {after_spof} SPOF"),
        findings,
        affected_resources: affected_keys,
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_network_reachability(
    before: &ClusterSnapshot,
    after: &ClusterSnapshot,
    action: WhatIfAction,
    touched: &[ObjectKey],
    namespaces: &BTreeSet<String>,
    reach_cache: &mut HashMap<
        String,
        (
            clustivo_types::ReachabilityMatrix,
            clustivo_types::ReachabilityMatrix,
        ),
    >,
    affected: &mut Vec<WhatIfAffectedResource>,
    tips: &mut Vec<String>,
) -> WhatIfDimensionDelta {
    let mut newly_allowed = 0usize;
    let mut newly_denied = 0usize;
    let mut findings = Vec::new();
    let mut affected_keys = Vec::new();
    let mut risk: i32 = 0;

    for ns in namespaces {
        let m_before = compute_reachability(before, ns);
        let m_after = compute_reachability(after, ns);
        let before_map: HashMap<(&str, &str), ReachabilityVerdict> = m_before
            .cells
            .iter()
            .filter_map(|c| {
                let s = m_before.workloads.get(c.src_idx)?.as_str();
                let d = m_before.workloads.get(c.dst_idx)?.as_str();
                Some(((s, d), c.verdict))
            })
            .collect();
        for c in &m_after.cells {
            let (Some(s), Some(d)) = (
                m_after.workloads.get(c.src_idx),
                m_after.workloads.get(c.dst_idx),
            ) else {
                continue;
            };
            if s == d {
                continue;
            }
            if let Some(&prev) = before_map.get(&(s.as_str(), d.as_str())) {
                if prev == ReachabilityVerdict::Deny && c.verdict == ReachabilityVerdict::Allow {
                    newly_allowed += 1;
                    if findings.len() < 5 {
                        findings.push(format!("Opened path in `{ns}`: {s} -> {d} (Deny -> Allow)"));
                    }
                } else if prev != ReachabilityVerdict::Deny
                    && c.verdict == ReachabilityVerdict::Deny
                {
                    newly_denied += 1;
                    if findings.len() < 5 {
                        findings.push(format!(
                            "Blocked path in `{ns}`: {s} -> {d} ({prev:?} -> Deny)"
                        ));
                    }
                }
            }
        }
        reach_cache.insert(ns.clone(), (m_before, m_after));
    }

    if newly_allowed > 0 {
        risk += 28 + (newly_allowed.min(4) as i32) * 5;
        tips.push(
            "Review NetworkPolicy selectors: this change opens previously isolated workload traffic."
                .to_owned(),
        );
    }
    if newly_denied > 0 {
        risk += 22 + (newly_denied.min(4) as i32) * 4;
        tips.push(
            "Verify callers before applying: newly denied workload paths may break live RPCs."
                .to_owned(),
        );
    }

    // Detect newly exposed public entrypoints (Ingress / HTTPRoute / LoadBalancer Service).
    if matches!(action, WhatIfAction::Apply) {
        for tk in touched {
            let kind = tk.kind.kind.as_str();
            if kind.eq_ignore_ascii_case("Ingress") || kind.eq_ignore_ascii_case("HTTPRoute") {
                risk += 22;
                findings.push(format!(
                    "+1 external {kind} `{}` exposes traffic into the cluster",
                    tk.name
                ));
                affected_keys.push(tk.clone());
                affected.push(WhatIfAffectedResource {
                    key: tk.clone(),
                    impact_kind: "External Exposure".to_owned(),
                    detail: format!("New or updated {kind} entrypoint"),
                    severity: WhatIfVerdict::Caution,
                });
                tips.push(format!(
                    "Confirm TLS termination and auth policy on {kind} `{}`.",
                    tk.name
                ));
            } else if kind.eq_ignore_ascii_case("Service")
                && let Some(rec) = find_record(after, tk)
                && rec
                    .summary_json
                    .as_ref()
                    .and_then(|j| json_str(j, &["spec", "type"]))
                    .is_some_and(|t| {
                        t.eq_ignore_ascii_case("LoadBalancer") || t.eq_ignore_ascii_case("NodePort")
                    })
            {
                risk += 24;
                findings.push(format!(
                    "Service `{}` uses external LoadBalancer/NodePort exposure",
                    tk.name
                ));
                affected_keys.push(tk.clone());
            }
        }
    }

    // Explicitly call out deleting a NetworkPolicy even if workload pairs were small.
    if matches!(action, WhatIfAction::Delete)
        && touched
            .iter()
            .any(|k| k.kind.kind.eq_ignore_ascii_case("NetworkPolicy"))
    {
        risk = risk.max(40);
        if newly_allowed == 0 {
            findings
                .push("Deleting a NetworkPolicy removes namespace pod isolation rules".to_owned());
        }
    }

    if findings.is_empty() {
        findings
            .push("Zero NetworkPolicy reachability regressions or new public routes.".to_owned());
    }

    WhatIfDimensionDelta {
        dimension: WhatIfDimensionKind::NetworkReachability,
        title: WhatIfDimensionKind::NetworkReachability.title().to_owned(),
        verdict: risk_to_verdict(risk),
        score_delta: risk,
        before_summary: format!(
            "{} NetPols",
            resources_of_kind(before, "NetworkPolicy").len()
        ),
        after_summary: format!("+{newly_allowed} opened · +{newly_denied} blocked"),
        findings,
        affected_resources: affected_keys,
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_rbac_psa_compliance(
    before: &ClusterSnapshot,
    after: &ClusterSnapshot,
    before_graph: &clustivo_types::TopologyGraph,
    after_graph: &clustivo_types::TopologyGraph,
    namespaces: &BTreeSet<String>,
    reach_ns: &str,
    reach_cache: &HashMap<
        String,
        (
            clustivo_types::ReachabilityMatrix,
            clustivo_types::ReachabilityMatrix,
        ),
    >,
    now_epoch_ms: i64,
    affected: &mut Vec<WhatIfAffectedResource>,
    tips: &mut Vec<String>,
) -> (WhatIfDimensionDelta, f64, f64) {
    let scope_ns = (namespaces.len() == 1)
        .then(|| namespaces.iter().next().map(String::as_str))
        .flatten();
    let comp_before = evaluate_compliance_scorecard(before, ComplianceFramework::NsaCisa, scope_ns);
    let comp_after = evaluate_compliance_scorecard(after, ComplianceFramework::NsaCisa, scope_ns);

    let rbac_tree_before = build_rbac_subject_tree(before);
    let rbac_tree_after = build_rbac_subject_tree(after);
    let rbac_before = detect_rbac_escalation_risks(&rbac_tree_before);
    let rbac_after = detect_rbac_escalation_risks(&rbac_tree_after);

    let owned_reach;
    let (reach_b, reach_a) = if let Some((rb, ra)) = reach_cache.get(reach_ns) {
        (rb, ra)
    } else {
        owned_reach = (
            compute_reachability(before, reach_ns),
            compute_reachability(after, reach_ns),
        );
        (&owned_reach.0, &owned_reach.1)
    };
    let iam_b = analyze_cloud_iam(before, now_epoch_ms);
    let iam_a = analyze_cloud_iam(after, now_epoch_ms);
    let attack_before = analyze_attack_paths(
        before,
        before_graph,
        reach_b,
        &rbac_tree_before,
        &iam_b,
        &[],
        now_epoch_ms,
    );
    let attack_after = analyze_attack_paths(
        after,
        after_graph,
        reach_a,
        &rbac_tree_after,
        &iam_a,
        &[],
        now_epoch_ms,
    );

    let mut findings = Vec::new();
    let mut affected_keys = Vec::new();
    let mut risk: i32 = 0;

    let before_failed_ids: HashMap<&str, usize> = comp_before
        .controls
        .iter()
        .map(|c| (c.control_id.as_str(), c.failed_count))
        .collect();
    for ctrl in &comp_after.controls {
        let prev_count = before_failed_ids
            .get(ctrl.control_id.as_str())
            .copied()
            .unwrap_or(0);
        if ctrl.failed_count > prev_count {
            let delta = ctrl.failed_count - prev_count;
            risk += 16;
            findings.push(format!(
                "NSA-CISA {} ({}): +{delta} violation(s)",
                ctrl.control_id, ctrl.title
            ));
            for fk in &ctrl.failed_resources {
                affected_keys.push(fk.clone());
            }
            if !ctrl.remediation.is_empty() {
                tips.push(ctrl.remediation.clone());
            }
        }
    }

    if rbac_after.len() > rbac_before.len() {
        let new_risks = rbac_after.len() - rbac_before.len();
        risk += 45;
        findings.push(format!(
            "+{new_risks} new RBAC privilege-escalation risk(s) introduced"
        ));
        tips.push(
            "Apply least-privilege RBAC verbs/resources instead of wildcard `*` or cluster-admin bindings."
                .to_owned(),
        );
    }

    if attack_after.chains.len() > attack_before.chains.len() {
        let delta = attack_after.chains.len() - attack_before.chains.len();
        risk += 30;
        findings.push(format!(
            "Attack Paths increase: {} -> {} (+{delta} toxic combination chain(s))",
            attack_before.chains.len(),
            attack_after.chains.len()
        ));
        for chain in attack_after.chains.iter().take(2) {
            if let Some(first) = chain.hops.first() {
                affected.push(WhatIfAffectedResource {
                    key: first.clone(),
                    impact_kind: "Attack Path".to_owned(),
                    detail: chain.summary.clone(),
                    severity: WhatIfVerdict::HighRisk,
                });
            }
        }
    }

    if findings.is_empty() {
        findings.push(format!(
            "NSA-CISA compliance {:.0}% -> {:.0}%, zero new RBAC escalations.",
            comp_before.score_percent, comp_after.score_percent
        ));
    }

    let delta = WhatIfDimensionDelta {
        dimension: WhatIfDimensionKind::RbacSecurityCompliance,
        title: WhatIfDimensionKind::RbacSecurityCompliance
            .title()
            .to_owned(),
        verdict: risk_to_verdict(risk),
        score_delta: risk,
        before_summary: format!(
            "NSA {:.0}% · {} attack paths",
            comp_before.score_percent,
            attack_before.chains.len()
        ),
        after_summary: format!(
            "NSA {:.0}% · {} attack paths",
            comp_after.score_percent,
            attack_after.chains.len()
        ),
        findings,
        affected_resources: affected_keys,
    };
    (delta, comp_before.score_percent, comp_after.score_percent)
}

fn eval_capacity_quota(
    before: &ClusterSnapshot,
    after: &ClusterSnapshot,
    namespaces: &BTreeSet<String>,
    tips: &mut Vec<String>,
) -> WhatIfDimensionDelta {
    let rows_before = compute_capacity_matrix(&[before]);
    let rows_after = compute_capacity_matrix(&[after]);

    let (cpu_req_b, mem_req_b, _cpu_alloc_b, _mem_alloc_b) = cluster_totals(&rows_before);
    let (cpu_req_a, mem_req_a, cpu_alloc_a, mem_alloc_a) = cluster_totals(&rows_after);

    let mut findings = Vec::new();
    let mut risk: i32 = 0;

    let cpu_delta_m = cpu_req_a as i64 - cpu_req_b as i64;
    let mem_delta_mib = (mem_req_a as i64 - mem_req_b as i64) / (1024 * 1024);

    if cpu_alloc_a > 0 {
        let pct = (cpu_req_a as f64 / cpu_alloc_a as f64) * 100.0;
        if pct >= 100.0 {
            risk += 55;
            findings.push(format!(
                "Cluster CPU requests exceed allocatable capacity ({pct:.0}%)"
            ));
            tips.push(
                "Add node capacity or reduce container CPU requests before applying.".to_owned(),
            );
        } else if pct >= 85.0 && cpu_delta_m > 0 {
            risk += 24;
            findings.push(format!(
                "Cluster CPU request pressure rises to {pct:.0}% (+{cpu_delta_m}m)"
            ));
        }
    }

    if mem_alloc_a > 0 {
        let pct = (mem_req_a as f64 / mem_alloc_a as f64) * 100.0;
        if pct >= 100.0 {
            risk += 55;
            findings.push(format!(
                "Cluster Memory requests exceed allocatable capacity ({pct:.0}%)"
            ));
            tips.push(
                "Reduce container memory requests or scale up memory-optimized nodes.".to_owned(),
            );
        } else if pct >= 85.0 && mem_delta_mib > 0 {
            risk += 24;
            findings.push(format!(
                "Cluster Memory request pressure rises to {pct:.0}% (+{mem_delta_mib} MiB)"
            ));
        }
    }

    // Check namespace ResourceQuota hard ceilings against simulated pod requests (indexed once by ns).
    let mut ns_req_totals: HashMap<&str, (u64, u64)> = HashMap::new();
    for p in resources_of_kind(after, "Pod") {
        if let Some(ns) = p.key.namespace.as_deref()
            && namespaces.contains(ns)
        {
            let entry = ns_req_totals.entry(ns).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(p.cpu_request_m.unwrap_or(0));
            entry.1 = entry.1.saturating_add(p.mem_request_bytes.unwrap_or(0));
        }
    }
    for rq in resources_of_kind(after, "ResourceQuota") {
        let Some(ns) = rq.key.namespace.as_deref() else {
            continue;
        };
        if !namespaces.contains(ns) {
            continue;
        }
        let Some(hard) = rq
            .summary_json
            .as_ref()
            .and_then(|j| json_at(j, &["spec", "hard"]))
            .and_then(Value::as_object)
        else {
            continue;
        };

        let (ns_cpu_m, ns_mem_b) = ns_req_totals.get(ns).copied().unwrap_or((0, 0));

        if let Some(cpu_hard) = hard
            .get("requests.cpu")
            .or_else(|| hard.get("cpu"))
            .and_then(Value::as_str)
            .and_then(|s| Quantity::parse(s).ok())
            .and_then(|q| q.to_cpu_millicores().ok())
            && ns_cpu_m > cpu_hard.0
        {
            risk += 60;
            findings.push(format!(
                "ResourceQuota `{}` in `{ns}` exceeded: CPU requests {}m > hard {}m",
                rq.key.name, ns_cpu_m, cpu_hard.0
            ));
            tips.push(format!(
                "Increase ResourceQuota `{}` CPU ceiling or lower pod CPU requests.",
                rq.key.name
            ));
        }

        if let Some(mem_hard) = hard
            .get("requests.memory")
            .or_else(|| hard.get("memory"))
            .and_then(Value::as_str)
            .and_then(|s| Quantity::parse(s).ok())
            .and_then(|q| q.to_memory_bytes().ok())
            && ns_mem_b > mem_hard.0
        {
            risk += 60;
            findings.push(format!(
                "ResourceQuota `{}` in `{ns}` exceeded: Memory requests {} MiB > hard {} MiB",
                rq.key.name,
                ns_mem_b / (1024 * 1024),
                mem_hard.0 / (1024 * 1024)
            ));
            tips.push(format!(
                "Increase ResourceQuota `{}` memory ceiling or lower pod memory requests.",
                rq.key.name
            ));
        }
    }

    if findings.is_empty() {
        findings.push(format!(
            "Request delta: {:+}m CPU, {:+} MiB RAM — within cluster & quota headroom.",
            cpu_delta_m, mem_delta_mib
        ));
    }

    WhatIfDimensionDelta {
        dimension: WhatIfDimensionKind::CapacityQuota,
        title: WhatIfDimensionKind::CapacityQuota.title().to_owned(),
        verdict: risk_to_verdict(risk),
        score_delta: risk,
        before_summary: format!("{}m CPU · {} MiB", cpu_req_b, mem_req_b / (1024 * 1024)),
        after_summary: format!("{}m CPU · {} MiB", cpu_req_a, mem_req_a / (1024 * 1024)),
        findings,
        affected_resources: Vec::new(),
    }
}

fn eval_sanitizer_quality(
    before: &ClusterSnapshot,
    after: &ClusterSnapshot,
    now_epoch_ms: i64,
    affected: &mut Vec<WhatIfAffectedResource>,
    tips: &mut Vec<String>,
) -> (WhatIfDimensionDelta, u8, u8) {
    let opts = SanitizerOptions {
        now_epoch_ms,
        ..Default::default()
    };
    let rep_before = run_sanitizer_with_options(before, &opts);
    let rep_after = run_sanitizer_with_options(after, &opts);

    let before_keys: HashSet<(String, String)> = rep_before
        .findings
        .iter()
        .map(|f| (f.rule_id.clone(), f.target.display_qualified()))
        .collect();

    let mut findings = Vec::new();
    let mut affected_keys = Vec::new();
    let mut risk: i32 = 0;

    for f in &rep_after.findings {
        let k = (f.rule_id.clone(), f.target.display_qualified());
        if !before_keys.contains(&k) {
            let sev_weight = match f.severity {
                SanitizerSeverity::Error => 14,
                SanitizerSeverity::Warn => 7,
                SanitizerSeverity::Info => 2,
            };
            risk += sev_weight;
            if findings.len() < 6 {
                findings.push(format!(
                    "[{}] {}: {}",
                    f.rule_id,
                    f.target.display_qualified(),
                    f.message
                ));
            }
            affected_keys.push(f.target.clone());
            if f.severity == SanitizerSeverity::Error {
                affected.push(WhatIfAffectedResource {
                    key: f.target.clone(),
                    impact_kind: format!("Sanitizer {}", f.rule_id),
                    detail: f.message.clone(),
                    severity: WhatIfVerdict::HighRisk,
                });
            }
            if !f.remediation.is_empty() && tips.len() < 8 {
                tips.push(f.remediation.clone());
            }
        }
    }

    let score_drop = i32::from(rep_before.score) - i32::from(rep_after.score);
    if score_drop > 0 {
        risk = risk.max(score_drop * 2);
    }

    if findings.is_empty() {
        findings.push(format!(
            "Popeye Sanitizer score {} -> {} (no new lint regressions).",
            rep_before.score, rep_after.score
        ));
    }

    let delta = WhatIfDimensionDelta {
        dimension: WhatIfDimensionKind::SanitizerQuality,
        title: WhatIfDimensionKind::SanitizerQuality.title().to_owned(),
        verdict: risk_to_verdict(risk),
        score_delta: risk,
        before_summary: format!("Score {} ({})", rep_before.score, rep_before.grade),
        after_summary: format!("Score {} ({})", rep_after.score, rep_after.grade),
        findings,
        affected_resources: affected_keys,
    };
    (delta, rep_before.score, rep_after.score)
}

fn risk_to_verdict(risk: i32) -> WhatIfVerdict {
    if risk >= 60 {
        WhatIfVerdict::Blocked
    } else if risk >= 30 {
        WhatIfVerdict::HighRisk
    } else if risk >= 12 {
        WhatIfVerdict::Caution
    } else {
        WhatIfVerdict::Safe
    }
}

fn cluster_totals(rows: &[clustivo_types::CapacityRow]) -> (u64, u64, u64, u64) {
    if let Some(root) = rows
        .iter()
        .find(|r| r.level == clustivo_types::CapacityRowLevel::Cluster)
    {
        return (
            root.cpu_request_m,
            root.mem_request_bytes,
            root.cpu_allocatable_m.unwrap_or(0),
            root.mem_allocatable_bytes.unwrap_or(0),
        );
    }
    (0, 0, 0, 0)
}

fn json_manifest_to_record(
    snapshot: &ClusterSnapshot,
    doc: &Value,
    idx: usize,
    now_epoch_ms: i64,
) -> Option<ResourceRecord> {
    let kind_name = doc.get("kind").and_then(Value::as_str)?.trim();
    let api_version = doc
        .get("apiVersion")
        .and_then(Value::as_str)
        .unwrap_or("v1")
        .trim();
    let name = json_str(doc, &["metadata", "name"])?.trim();
    if kind_name.is_empty() || name.is_empty() {
        return None;
    }

    let (group, version) = api_version.split_once('/').map_or_else(
        || (String::new(), api_version.to_owned()),
        |(g, v)| (g.to_owned(), v.to_owned()),
    );
    let namespaced = !matches!(
        kind_name,
        "Node"
            | "Namespace"
            | "ClusterRole"
            | "ClusterRoleBinding"
            | "PersistentVolume"
            | "StorageClass"
            | "CustomResourceDefinition"
            | "PriorityClass"
    );
    let namespace = if namespaced {
        Some(
            json_str(doc, &["metadata", "namespace"])
                .filter(|s| !s.is_empty())
                .unwrap_or("default")
                .to_owned(),
        )
    } else {
        None
    };

    let kind_ref = snapshot
        .discovered_kinds
        .iter()
        .find(|k| k.kind.eq_ignore_ascii_case(kind_name) && (group.is_empty() || k.group == group))
        .cloned()
        .unwrap_or_else(|| ResourceKindRef {
            group,
            version,
            kind: kind_name.to_owned(),
            plural: pluralize_kind(kind_name),
            namespaced,
            short_names: Vec::new(),
            category: infer_category(kind_name),
        });

    let labels = extract_map(doc, &["metadata", "labels"]);
    let annotations = extract_map(doc, &["metadata", "annotations"]);
    let uid = json_str(doc, &["metadata", "uid"])
        .map(str::to_owned)
        .unwrap_or_else(|| format!("whatif-{}-{}-{idx}", kind_name.to_ascii_lowercase(), name));

    let (cpu_req, cpu_lim, mem_req, mem_lim) = sum_container_resources(doc);
    let replicas =
        json_i64(doc, &["spec", "replicas"]).map(|r| u32::try_from(r.max(0)).unwrap_or(0));

    Some(ResourceRecord {
        key: ObjectKey {
            cluster_id: snapshot.cluster_id.clone(),
            kind: kind_ref,
            namespace,
            name: name.to_owned(),
            uid: ResourceUid::from(uid),
        },
        resource_version: "whatif-sim".to_owned(),
        created_at_epoch_ms: now_epoch_ms,
        labels,
        annotations,
        owner_uids: Vec::new(),
        status_phase: "Active".to_owned(),
        health: HealthLevel::Healthy,
        derived_pod_health: None,
        restarts: Some(0),
        node_name: None,
        pod_ip: None,
        ready_ratio: replicas.map(|r| (r, r)),
        cpu_usage_m: None,
        cpu_request_m: (cpu_req > 0).then_some(cpu_req),
        cpu_limit_m: (cpu_lim > 0).then_some(cpu_lim),
        mem_usage_bytes: None,
        mem_request_bytes: (mem_req > 0).then_some(mem_req),
        mem_limit_bytes: (mem_lim > 0).then_some(mem_lim),
        extra_columns: BTreeMap::new(),
        summary_json: Some(std::sync::Arc::new(doc.clone())),
    })
}

fn upsert_record_and_synth_pods(
    snapshot: &mut ClusterSnapshot,
    rec: ResourceRecord,
    now_epoch_ms: i64,
) {
    let canonical = rec.key.kind.canonical_key();
    let is_workload = matches!(
        rec.key.kind.kind.as_str(),
        "Deployment" | "StatefulSet" | "ReplicaSet"
    );
    let list = snapshot.kind_records_mut(canonical);
    if let Some(existing) = list
        .iter_mut()
        .find(|r| r.key.namespace == rec.key.namespace && r.key.name == rec.key.name)
    {
        *existing = rec.clone();
    } else {
        list.push(rec.clone());
    }

    if is_workload {
        let replicas = rec
            .summary_json
            .as_ref()
            .and_then(|j| json_i64(j, &["spec", "replicas"]))
            .unwrap_or(1)
            .clamp(0, 12) as usize;
        sync_simulated_pods_for_workload(snapshot, &rec, replicas, now_epoch_ms);
    }
}

fn apply_scale_simulation(
    snapshot: &mut ClusterSnapshot,
    target_key: &ObjectKey,
    replicas: i32,
    now_epoch_ms: i64,
) {
    let clamped = replicas.clamp(0, 50);
    let mut updated_rec: Option<ResourceRecord> = None;

    for recs in snapshot.resources_by_kind.values_mut() {
        if recs.iter().any(|r| keys_match(&r.key, target_key)) {
            for r in std::sync::Arc::make_mut(recs).iter_mut() {
                if keys_match(&r.key, target_key) {
                    let u = u32::try_from(clamped).unwrap_or(0);
                    r.ready_ratio = Some((u, u));
                    if let Some(j) = r.summary_json.as_mut()
                        && let Some(spec) = std::sync::Arc::make_mut(j)
                            .get_mut("spec")
                            .and_then(Value::as_object_mut)
                    {
                        spec.insert("replicas".to_owned(), json!(clamped));
                    }
                    updated_rec = Some(r.clone());
                }
            }
        }
    }

    if let Some(rec) = updated_rec {
        sync_simulated_pods_for_workload(snapshot, &rec, clamped.min(12) as usize, now_epoch_ms);
    }
}

fn sync_simulated_pods_for_workload(
    snapshot: &mut ClusterSnapshot,
    workload: &ResourceRecord,
    replicas: usize,
    now_epoch_ms: i64,
) {
    let pod_canonical = ResourceKindRef::pod().canonical_key();
    let sel = extract_workload_selector(workload);
    let tpl_labels = extract_pod_template_labels(workload);
    let ns = workload.key.namespace.clone();

    let first_node = snapshot
        .resources_by_kind
        .values()
        .flat_map(|v| v.iter())
        .find(|r| r.key.kind.kind == "Node")
        .map(|n| n.key.name.clone());
    let cluster_id = snapshot.cluster_id.clone();
    let pods = snapshot.kind_records_mut(pod_canonical);

    // Remove existing pods matching this workload selector in the same namespace.
    let template_pod_spec = workload
        .summary_json
        .as_ref()
        .and_then(|j| json_at(j, &["spec", "template", "spec"]))
        .cloned();
    let mut inherited_cpu_req = workload.cpu_request_m;
    let mut inherited_mem_req = workload.mem_request_bytes;
    let mut inherited_node = first_node;

    pods.retain(|p| {
        let same_ns = p.key.namespace == ns;
        let matches_sel = sel
            .as_ref()
            .is_some_and(|s| !s.is_empty() && s.matches(&p.labels))
            || p.owner_uids.contains(&workload.key.uid)
            || p.key.name.starts_with(&format!("{}-", workload.key.name));
        if same_ns && matches_sel {
            if inherited_cpu_req.is_none() {
                inherited_cpu_req = p.cpu_request_m;
            }
            if inherited_mem_req.is_none() {
                inherited_mem_req = p.mem_request_bytes;
            }
            if p.node_name.is_some() {
                inherited_node = p.node_name.clone();
            }
            false
        } else {
            true
        }
    });

    for i in 0..replicas {
        let pod_name = format!("{}-whatif-{}", workload.key.name, i);
        let pod_labels = if tpl_labels.is_empty() {
            workload.labels.clone()
        } else {
            tpl_labels.clone()
        };
        let pod_spec = template_pod_spec
            .clone()
            .unwrap_or_else(|| json!({ "containers": [{ "name": "app", "image": "app:v1" }] }));
        let pod_json = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": pod_name,
                "namespace": ns.as_deref().unwrap_or("default"),
                "labels": pod_labels,
                "ownerReferences": [{
                    "apiVersion": format!("{}/{}", workload.key.kind.group, workload.key.kind.version),
                    "kind": workload.key.kind.kind,
                    "name": workload.key.name,
                    "uid": workload.key.uid.0
                }]
            },
            "spec": pod_spec,
            "status": { "phase": "Running" }
        });

        pods.push(ResourceRecord {
            key: ObjectKey {
                cluster_id: cluster_id.clone(),
                kind: ResourceKindRef::pod(),
                namespace: ns.clone(),
                name: pod_name.clone(),
                uid: ResourceUid::from(format!("uid-{pod_name}")),
            },
            resource_version: "whatif-sim".to_owned(),
            created_at_epoch_ms: now_epoch_ms,
            labels: pod_labels,
            annotations: BTreeMap::new(),
            owner_uids: vec![workload.key.uid.clone()],
            status_phase: "Running".to_owned(),
            health: HealthLevel::Healthy,
            derived_pod_health: None,
            restarts: Some(0),
            node_name: inherited_node.clone(),
            pod_ip: Some(format!("10.244.0.{}", 100 + i)),
            ready_ratio: Some((1, 1)),
            cpu_usage_m: None,
            cpu_request_m: inherited_cpu_req,
            cpu_limit_m: workload.cpu_limit_m,
            mem_usage_bytes: None,
            mem_request_bytes: inherited_mem_req,
            mem_limit_bytes: workload.mem_limit_bytes,
            extra_columns: BTreeMap::new(),
            summary_json: Some(std::sync::Arc::new(pod_json)),
        });
    }
}

fn remove_record_from_snapshot(snapshot: &mut ClusterSnapshot, target_key: &ObjectKey) {
    let mut deleted_workload: Option<ResourceRecord> = None;
    for recs in snapshot.resources_by_kind.values_mut() {
        if recs.iter().any(|r| keys_match(&r.key, target_key)) {
            std::sync::Arc::make_mut(recs).retain(|r| {
                if keys_match(&r.key, target_key) {
                    if matches!(
                        r.key.kind.kind.as_str(),
                        "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet"
                    ) {
                        deleted_workload = Some(r.clone());
                    }
                    false
                } else {
                    true
                }
            });
        }
    }
    if let Some(wl) = deleted_workload {
        sync_simulated_pods_for_workload(snapshot, &wl, 0, 0);
    }
}

fn find_record<'a>(snapshot: &'a ClusterSnapshot, key: &ObjectKey) -> Option<&'a ResourceRecord> {
    snapshot
        .resources_by_kind
        .values()
        .flat_map(|v| v.iter())
        .find(|r| keys_match(&r.key, key))
}

fn keys_match(a: &ObjectKey, b: &ObjectKey) -> bool {
    a.kind.kind.eq_ignore_ascii_case(&b.kind.kind) && a.namespace == b.namespace && a.name == b.name
}

fn extract_pod_template_labels(rec: &ResourceRecord) -> BTreeMap<String, String> {
    let Some(j) = rec.summary_json.as_ref() else {
        return rec.labels.clone();
    };
    let map = extract_map(j, &["spec", "template", "metadata", "labels"]);
    if map.is_empty() {
        rec.labels.clone()
    } else {
        map
    }
}

fn extract_map(doc: &Value, path: &[&str]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(obj) = json_at(doc, path).and_then(Value::as_object) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                out.insert(k.clone(), s.to_owned());
            }
        }
    }
    out
}

fn sum_container_resources(doc: &Value) -> (u64, u64, u64, u64) {
    let mut cpu_req = 0u64;
    let mut cpu_lim = 0u64;
    let mut mem_req = 0u64;
    let mut mem_lim = 0u64;
    let pod_spec = json_at(doc, &["spec", "template", "spec"])
        .or_else(|| json_at(doc, &["spec", "jobTemplate", "spec", "template", "spec"]))
        .or_else(|| json_at(doc, &["spec"]));
    let Some(containers) = pod_spec
        .and_then(|s| s.get("containers"))
        .and_then(Value::as_array)
    else {
        return (0, 0, 0, 0);
    };
    for c in containers {
        if let Some(s) = json_str(c, &["resources", "requests", "cpu"])
            && let Ok(q) = Quantity::parse(s).and_then(Quantity::to_cpu_millicores)
        {
            cpu_req = cpu_req.saturating_add(q.0);
        }
        if let Some(s) = json_str(c, &["resources", "limits", "cpu"])
            && let Ok(q) = Quantity::parse(s).and_then(Quantity::to_cpu_millicores)
        {
            cpu_lim = cpu_lim.saturating_add(q.0);
        }
        if let Some(s) = json_str(c, &["resources", "requests", "memory"])
            && let Ok(q) = Quantity::parse(s).and_then(Quantity::to_memory_bytes)
        {
            mem_req = mem_req.saturating_add(q.0);
        }
        if let Some(s) = json_str(c, &["resources", "limits", "memory"])
            && let Ok(q) = Quantity::parse(s).and_then(Quantity::to_memory_bytes)
        {
            mem_lim = mem_lim.saturating_add(q.0);
        }
    }
    (cpu_req, cpu_lim, mem_req, mem_lim)
}

fn pluralize_kind(kind: &str) -> String {
    let lower = kind.to_ascii_lowercase();
    if lower.ends_with("ss") || lower.ends_with('s') {
        format!("{lower}es")
    } else if lower.ends_with('y') {
        format!("{}ies", &lower[..lower.len() - 1])
    } else {
        format!("{lower}s")
    }
}

fn infer_category(kind: &str) -> ResourceCategory {
    match kind {
        "Pod" | "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet" | "Job" | "CronJob" => {
            ResourceCategory::Workloads
        }
        "Service" | "Ingress" | "NetworkPolicy" | "Gateway" | "HTTPRoute" => {
            ResourceCategory::Networking
        }
        "ConfigMap" | "Secret" => ResourceCategory::Config,
        "PersistentVolumeClaim" | "PersistentVolume" | "StorageClass" => ResourceCategory::Storage,
        "Role" | "ClusterRole" | "RoleBinding" | "ClusterRoleBinding" | "ServiceAccount" => {
            ResourceCategory::Rbac
        }
        _ => ResourceCategory::Cluster,
    }
}

fn dedup_affected(items: &mut Vec<WhatIfAffectedResource>) {
    let mut seen = HashSet::new();
    items.retain(|i| seen.insert((i.key.display_qualified(), i.impact_kind.clone())));
}

fn dedup_tips(tips: &mut Vec<String>) {
    let mut seen = HashSet::new();
    tips.retain(|t| seen.insert(t.clone()));
    tips.truncate(8);
}

fn build_target_summary(
    action: WhatIfAction,
    touched: &[ObjectKey],
    manifest_count: usize,
) -> String {
    let prefix = match action {
        WhatIfAction::Apply => "Apply".to_owned(),
        WhatIfAction::Scale { replicas } => format!("Scale -> {replicas}"),
        WhatIfAction::Delete => "Delete".to_owned(),
    };
    if touched.is_empty() {
        format!("{prefix} ({manifest_count} manifest(s))")
    } else if touched.len() == 1 {
        let k = &touched[0];
        format!("{prefix} {}/{}", k.kind.kind, k.display_qualified())
    } else {
        format!(
            "{prefix} {} resources ({}, ...)",
            touched.len(),
            touched[0].display_qualified()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::ClusterId;

    fn base_snapshot() -> ClusterSnapshot {
        let cid = ClusterId::from("prod-sim");
        let mut snap = ClusterSnapshot {
            cluster_id: cid.clone(),
            cluster_name: "prod-sim".to_owned(),
            namespaces: vec!["payments".to_owned()],
            discovered_kinds: vec![
                ResourceKindRef::node(),
                ResourceKindRef::deployment(),
                ResourceKindRef::pod(),
                ResourceKindRef::service(),
            ],
            ..Default::default()
        };

        let node = ResourceRecord {
            key: ObjectKey {
                cluster_id: cid.clone(),
                kind: ResourceKindRef::node(),
                namespace: None,
                name: "worker-1".to_owned(),
                uid: ResourceUid::from("uid-node-1"),
            },
            health: HealthLevel::Healthy,
            summary_json: Some(std::sync::Arc::new(json!({
                "apiVersion": "v1",
                "kind": "Node",
                "metadata": { "name": "worker-1" },
                "status": { "allocatable": { "cpu": "4000m", "memory": "8Gi", "pods": "110" } }
            }))),
            ..Default::default()
        };

        let mut app_labels = BTreeMap::new();
        app_labels.insert("app".to_owned(), "checkout".to_owned());

        let deploy = ResourceRecord {
            key: ObjectKey {
                cluster_id: cid.clone(),
                kind: ResourceKindRef::deployment(),
                namespace: Some("payments".to_owned()),
                name: "checkout-api".to_owned(),
                uid: ResourceUid::from("uid-deploy-checkout"),
            },
            labels: app_labels.clone(),
            health: HealthLevel::Healthy,
            ready_ratio: Some((2, 2)),
            cpu_request_m: Some(250),
            mem_request_bytes: Some(256 * 1024 * 1024),
            summary_json: Some(std::sync::Arc::new(json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": { "name": "checkout-api", "namespace": "payments", "labels": { "app": "checkout" } },
                "spec": {
                    "replicas": 2,
                    "selector": { "matchLabels": { "app": "checkout" } },
                    "template": {
                        "metadata": { "labels": { "app": "checkout" } },
                        "spec": {
                            "containers": [{
                                "name": "api",
                                "image": "ghcr.io/acme/checkout:1.4.2",
                                "resources": {
                                    "requests": { "cpu": "250m", "memory": "256Mi" },
                                    "limits": { "cpu": "500m", "memory": "512Mi" }
                                },
                                "securityContext": {
                                    "runAsNonRoot": true,
                                    "allowPrivilegeEscalation": false,
                                    "readOnlyRootFilesystem": true
                                },
                                "livenessProbe": { "httpGet": { "path": "/healthz", "port": 8080 } },
                                "readinessProbe": { "httpGet": { "path": "/readyz", "port": 8080 } }
                            }]
                        }
                    }
                }
            }))),
            ..Default::default()
        };

        let pod = ResourceRecord {
            key: ObjectKey {
                cluster_id: cid.clone(),
                kind: ResourceKindRef::pod(),
                namespace: Some("payments".to_owned()),
                name: "checkout-api-0".to_owned(),
                uid: ResourceUid::from("uid-pod-0"),
            },
            labels: app_labels.clone(),
            owner_uids: vec![ResourceUid::from("uid-deploy-checkout")],
            node_name: Some("worker-1".to_owned()),
            health: HealthLevel::Healthy,
            cpu_request_m: Some(250),
            mem_request_bytes: Some(256 * 1024 * 1024),
            summary_json: Some(std::sync::Arc::new(json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": { "name": "checkout-api-0", "namespace": "payments", "labels": { "app": "checkout" } },
                "spec": {
                    "containers": [{
                        "name": "api",
                        "image": "ghcr.io/acme/checkout:1.4.2",
                        "resources": { "requests": { "cpu": "250m", "memory": "256Mi" }, "limits": { "cpu": "500m", "memory": "512Mi" } },
                        "securityContext": { "runAsNonRoot": true, "allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true },
                        "livenessProbe": { "httpGet": { "path": "/healthz", "port": 8080 } },
                        "readinessProbe": { "httpGet": { "path": "/readyz", "port": 8080 } }
                    }]
                },
                "status": { "phase": "Running" }
            }))),
            ..Default::default()
        };

        let db_pod = ResourceRecord {
            key: ObjectKey {
                cluster_id: cid.clone(),
                kind: ResourceKindRef::pod(),
                namespace: Some("payments".to_owned()),
                name: "orders-db-0".to_owned(),
                uid: ResourceUid::from("uid-pod-db"),
            },
            labels: BTreeMap::from([("app".to_owned(), "orders-db".to_owned())]),
            node_name: Some("worker-1".to_owned()),
            health: HealthLevel::Healthy,
            summary_json: Some(std::sync::Arc::new(json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": { "name": "orders-db-0", "namespace": "payments", "labels": { "app": "orders-db" } },
                "spec": { "containers": [{ "name": "pg", "image": "postgres:16.2" }] },
                "status": { "phase": "Running" }
            }))),
            ..Default::default()
        };

        let svc = ResourceRecord {
            key: ObjectKey {
                cluster_id: cid.clone(),
                kind: ResourceKindRef::service(),
                namespace: Some("payments".to_owned()),
                name: "checkout-svc".to_owned(),
                uid: ResourceUid::from("uid-svc-checkout"),
            },
            health: HealthLevel::Healthy,
            summary_json: Some(std::sync::Arc::new(json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": { "name": "checkout-svc", "namespace": "payments" },
                "spec": { "selector": { "app": "checkout" }, "ports": [{ "port": 80, "targetPort": 8080 }] }
            }))),
            ..Default::default()
        };

        let netpol = ResourceRecord {
            key: ObjectKey {
                cluster_id: cid.clone(),
                kind: ResourceKindRef {
                    group: "networking.k8s.io".to_owned(),
                    version: "v1".to_owned(),
                    kind: "NetworkPolicy".to_owned(),
                    plural: "networkpolicies".to_owned(),
                    namespaced: true,
                    short_names: vec!["netpol".to_owned()],
                    category: ResourceCategory::Networking,
                },
                namespace: Some("payments".to_owned()),
                name: "deny-all-db".to_owned(),
                uid: ResourceUid::from("uid-np-1"),
            },
            health: HealthLevel::Healthy,
            summary_json: Some(std::sync::Arc::new(json!({
                "apiVersion": "networking.k8s.io/v1",
                "kind": "NetworkPolicy",
                "metadata": { "name": "deny-all-db", "namespace": "payments" },
                "spec": {
                    "podSelector": { "matchLabels": { "app": "orders-db" } },
                    "policyTypes": ["Ingress"],
                    "ingress": []
                }
            }))),
            ..Default::default()
        };

        let pdb = ResourceRecord {
            key: ObjectKey {
                cluster_id: cid.clone(),
                kind: ResourceKindRef {
                    group: "policy".to_owned(),
                    version: "v1".to_owned(),
                    kind: "PodDisruptionBudget".to_owned(),
                    plural: "poddisruptionbudgets".to_owned(),
                    namespaced: true,
                    short_names: vec!["pdb".to_owned()],
                    category: ResourceCategory::Workloads,
                },
                namespace: Some("payments".to_owned()),
                name: "checkout-pdb".to_owned(),
                uid: ResourceUid::from("uid-pdb-1"),
            },
            health: HealthLevel::Healthy,
            summary_json: Some(std::sync::Arc::new(json!({
                "apiVersion": "policy/v1",
                "kind": "PodDisruptionBudget",
                "metadata": { "name": "checkout-pdb", "namespace": "payments" },
                "spec": { "minAvailable": 1, "selector": { "matchLabels": { "app": "checkout" } } },
                "status": { "disruptionsAllowed": 0 }
            }))),
            ..Default::default()
        };

        let quota = ResourceRecord {
            key: ObjectKey {
                cluster_id: cid,
                kind: ResourceKindRef {
                    group: String::new(),
                    version: "v1".to_owned(),
                    kind: "ResourceQuota".to_owned(),
                    plural: "resourcequotas".to_owned(),
                    namespaced: true,
                    short_names: vec!["quota".to_owned()],
                    category: ResourceCategory::Cluster,
                },
                namespace: Some("payments".to_owned()),
                name: "payments-quota".to_owned(),
                uid: ResourceUid::from("uid-rq-1"),
            },
            health: HealthLevel::Healthy,
            summary_json: Some(std::sync::Arc::new(json!({
                "apiVersion": "v1",
                "kind": "ResourceQuota",
                "metadata": { "name": "payments-quota", "namespace": "payments" },
                "spec": { "hard": { "requests.cpu": "2000m", "requests.memory": "2Gi" } }
            }))),
            ..Default::default()
        };

        snap.resources_by_kind.insert(
            node.key.kind.canonical_key(),
            std::sync::Arc::new(vec![node]),
        );
        snap.resources_by_kind.insert(
            deploy.key.kind.canonical_key(),
            std::sync::Arc::new(vec![deploy]),
        );
        snap.resources_by_kind.insert(
            pod.key.kind.canonical_key(),
            std::sync::Arc::new(vec![pod, db_pod]),
        );
        snap.resources_by_kind
            .insert(svc.key.kind.canonical_key(), std::sync::Arc::new(vec![svc]));
        snap.resources_by_kind.insert(
            netpol.key.kind.canonical_key(),
            std::sync::Arc::new(vec![netpol]),
        );
        snap.resources_by_kind
            .insert(pdb.key.kind.canonical_key(), std::sync::Arc::new(vec![pdb]));
        snap.resources_by_kind.insert(
            quota.key.kind.canonical_key(),
            std::sync::Arc::new(vec![quota]),
        );
        snap
    }

    #[test]
    fn simulate_apply_risky_privileged_and_quota_exceeding_manifest() {
        let snap = base_snapshot();
        let risky_deploy = json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": { "name": "debug-miner", "namespace": "payments", "labels": { "app": "debug-miner" } },
            "spec": {
                "replicas": 2,
                "selector": { "matchLabels": { "app": "debug-miner" } },
                "template": {
                    "metadata": { "labels": { "app": "debug-miner" } },
                    "spec": {
                        "hostNetwork": true,
                        "containers": [{
                            "name": "evil",
                            "image": "alpine:latest",
                            "securityContext": { "privileged": true, "runAsUser": 0 },
                            "resources": { "requests": { "cpu": "2500m", "memory": "3Gi" } }
                        }]
                    }
                }
            }
        });

        let report = simulate_what_if(
            &snap,
            WhatIfAction::Apply,
            &[risky_deploy],
            None,
            1_750_000_000,
        );
        assert_eq!(report.dimensions.len(), 6);
        assert!(
            report.risk_score >= 50,
            "expected high risk score, got {}",
            report.risk_score
        );
        assert!(matches!(
            report.verdict,
            WhatIfVerdict::HighRisk | WhatIfVerdict::Blocked
        ));

        let cap = report
            .dimensions
            .iter()
            .find(|d| d.dimension == WhatIfDimensionKind::CapacityQuota)
            .unwrap();
        assert!(
            cap.score_delta >= 50,
            "expected quota violation in capacity dim: {cap:?}"
        );

        let san = report
            .dimensions
            .iter()
            .find(|d| d.dimension == WhatIfDimensionKind::SanitizerQuality)
            .unwrap();
        assert!(
            san.score_delta > 0,
            "expected sanitizer regression: {san:?}"
        );
    }

    #[test]
    fn simulate_scale_to_zero_flags_service_outage_and_pdb() {
        let snap = base_snapshot();
        let deploy_key = resources_of_kind(&snap, "Deployment")[0].key.clone();

        let report = simulate_what_if(
            &snap,
            WhatIfAction::Scale { replicas: 0 },
            &[],
            Some(&deploy_key),
            1_750_000_000,
        );
        assert_eq!(report.dimensions.len(), 6);
        assert!(matches!(
            report.verdict,
            WhatIfVerdict::HighRisk | WhatIfVerdict::Blocked
        ));

        let blast = report
            .dimensions
            .iter()
            .find(|d| d.dimension == WhatIfDimensionKind::BlastRadius)
            .unwrap();
        assert!(
            blast.findings.iter().any(|f| f.contains("0 endpoints")),
            "expected 0-endpoint finding, got {:?}",
            blast.findings
        );

        let pdb = report
            .dimensions
            .iter()
            .find(|d| d.dimension == WhatIfDimensionKind::AvailabilityPdb)
            .unwrap();
        assert!(
            pdb.score_delta >= 45,
            "expected high availability penalty: {pdb:?}"
        );
    }

    #[test]
    fn simulate_delete_network_policy_detects_newly_opened_paths() {
        let snap = base_snapshot();
        let np_key = resources_of_kind(&snap, "NetworkPolicy")[0].key.clone();

        let report = simulate_what_if(
            &snap,
            WhatIfAction::Delete,
            &[],
            Some(&np_key),
            1_750_000_000,
        );
        let net = report
            .dimensions
            .iter()
            .find(|d| d.dimension == WhatIfDimensionKind::NetworkReachability)
            .unwrap();
        assert!(
            net.score_delta >= 28,
            "expected reachability risk when deleting deny-all NetworkPolicy: {net:?}"
        );
        assert!(
            net.findings
                .iter()
                .any(|f| f.contains("Deny -> Allow") || f.contains("isolation")),
            "expected opened-path finding, got {:?}",
            net.findings
        );
    }
}

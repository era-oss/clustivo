//! Pure-Rust Autonomous Optimization & Diff-Gated GitOps PR Planner (`F-23.4`).
//!
//! Unifies Rightsizing (`F-14.1`), PDB Reliability Guardrails (`F-14.3`), Orphan Cleanup
//! (`F-20.2`), and Security/Policy/Attack-Path findings (`F-13.1`, `F-20.3`, `F-20.4`) into
//! deterministic, human-reviewable manifest patches, minimal unified diffs, and PR Markdown.

use std::collections::HashSet;

use clustivo_types::{
    AttackPathReport, AttackPathRiskTag, ClusterSnapshot, ObjectKey, OptimizationCategory,
    OptimizationPlan, OptimizationProposal, OrphanSweepReport, PolicyReportResult,
    PolicyReportSummary, ResourceCategory, ResourceKindRef, ResourceUid, RightsizingKind,
    RightsizingRecommendation, SanitizerReport, SanitizerSeverity,
};

use crate::helpers::{is_platform_namespace, resources_of_kind};
use crate::rightsizing::{
    assess_workload_reliability, generate_rightsizing_patch_yaml, primary_container_name,
};

/// Unifies Rightsizing, PDB Guardrails, Orphan Cleanup, and Security/Policy/Attack-Path findings
/// into a deterministic [`OptimizationPlan`] ready for human review and draft GitOps PRs (`F-23.4`).
#[must_use]
pub fn build_optimization_plan(
    snapshot: &ClusterSnapshot,
    rightsizing: &[RightsizingRecommendation],
    orphans: &OrphanSweepReport,
    sanitizer: &SanitizerReport,
    policy_reports: Option<&PolicyReportSummary>,
    attack_paths: Option<&AttackPathReport>,
    now_ms: i64,
) -> OptimizationPlan {
    let mut proposals: Vec<OptimizationProposal> = Vec::new();
    let mut seen_keys: HashSet<(u8, String)> = HashSet::new();

    // 1. Rightsizing proposals (`F-14.1` + `F-14.3` PDB guardrails)
    for rec in rightsizing {
        let is_shrink = matches!(
            rec.kind,
            RightsizingKind::Idle | RightsizingKind::Overprovisioned
        );
        // Skip unsafe automated shrinks on single-replica unprotected workloads; emit a PDB
        // guardrail recommendation below instead so availability is never silently regressed.
        if is_shrink && rec.single_replica_risk && !rec.pdb_protected {
            continue;
        }

        let target = ObjectKey {
            cluster_id: rec.cluster_id.clone(),
            kind: ResourceKindRef::pod(),
            namespace: Some(rec.namespace.clone()),
            name: rec.pod_name.clone(),
            uid: ResourceUid::new(""),
        };
        let dedup = (0u8, format!("{}/{}", rec.namespace, rec.pod_name));
        if !seen_keys.insert(dedup) {
            continue;
        }

        let suggested_path = format!(
            "clusters/{}/{}/rightsizing-{}.yaml",
            sanitize_path_segment(snapshot.cluster_id.as_str()),
            sanitize_path_segment(&rec.namespace),
            sanitize_path_segment(&rec.pod_name)
        );
        let before_yaml = format!(
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: {}\n  namespace: {}\nspec:\n  containers:\n    - name: app\n      resources:\n        requests:\n          cpu: {}m\n          memory: {}Mi\n",
            rec.pod_name,
            rec.namespace,
            rec.current_cpu_request_m,
            rec.current_mem_request_bytes / (1024 * 1024)
        );
        let after_yaml = rec.patch_yaml.clone().unwrap_or_else(|| {
            generate_rightsizing_patch_yaml(
                "Deployment",
                &rec.pod_name,
                &rec.namespace,
                "app",
                rec.suggested_cpu_request_m,
                rec.suggested_mem_request_bytes,
                Some(rec.suggested_cpu_request_m.saturating_mul(2)),
                Some(
                    rec.suggested_mem_request_bytes
                        .saturating_mul(3)
                        .saturating_div(2),
                ),
            )
        });
        let unified_diff = render_minimal_unified_diff(&suggested_path, &before_yaml, &after_yaml);
        let risk_level = if rec.single_replica_risk || rec.kind == RightsizingKind::OomRisk {
            "review_required"
        } else if is_shrink && rec.pdb_protected {
            "low"
        } else {
            "medium"
        };
        let savings =
            (rec.estimated_monthly_savings_usd > 0.0).then_some(rec.estimated_monthly_savings_usd);

        proposals.push(OptimizationProposal {
            id: format!("opt:rightsizing:{}:{}", rec.namespace, rec.pod_name),
            category: OptimizationCategory::Rightsizing,
            target,
            title: format!(
                "Rightsize {}/{} ({:?})",
                rec.namespace, rec.pod_name, rec.kind
            ),
            rationale: rec.summary.clone(),
            risk_level: risk_level.to_owned(),
            estimated_monthly_savings_usd: savings,
            suggested_file_path: suggested_path,
            before_yaml,
            after_yaml,
            unified_diff,
        });
    }

    // 2. Reliability / Missing PDB Guardrails (`F-14.3`)
    let mut seen_pdb_owners: HashSet<(String, String, String)> = HashSet::new();
    for pod in resources_of_kind(snapshot, "Pod") {
        let ns = pod
            .key
            .namespace
            .clone()
            .unwrap_or_else(|| "default".to_owned());
        if is_platform_namespace(&ns) {
            continue;
        }
        let guardrail = assess_workload_reliability(snapshot, pod);
        if guardrail.owner_kind == "DaemonSet" || guardrail.pdb_protected {
            continue;
        }
        if !seen_pdb_owners.insert((
            ns.clone(),
            guardrail.owner_kind.clone(),
            guardrail.owner_name.clone(),
        )) {
            continue;
        }
        let dedup = (1u8, format!("{ns}/{}", guardrail.owner_name));
        if !seen_keys.insert(dedup) {
            continue;
        }
        let pdb_name = format!("{}-pdb", guardrail.owner_name);
        let suggested_path = format!(
            "clusters/{}/{}/pdb-{}.yaml",
            sanitize_path_segment(snapshot.cluster_id.as_str()),
            sanitize_path_segment(&ns),
            sanitize_path_segment(&guardrail.owner_name)
        );
        let match_label = pod
            .labels
            .get("app")
            .or_else(|| pod.labels.get("app.kubernetes.io/name"))
            .map(String::as_str)
            .unwrap_or(&guardrail.owner_name);
        let label_key = if pod.labels.contains_key("app") {
            "app"
        } else if pod.labels.contains_key("app.kubernetes.io/name") {
            "app.kubernetes.io/name"
        } else {
            "app"
        };
        let container_hint = primary_container_name(pod);
        let is_single_replica =
            guardrail.single_replica_risk || guardrail.replicas.is_some_and(|r| r <= 1);
        let before_yaml = String::new();
        let (after_yaml, title, rationale) = if is_single_replica {
            let pdb_doc = format!(
                "apiVersion: policy/v1\nkind: PodDisruptionBudget\nmetadata:\n  name: {pdb_name}\n  namespace: {ns}\nspec:\n  minAvailable: 1\n  selector:\n    matchLabels:\n      {label_key}: {match_label}\n"
            );
            let yaml = if matches!(
                guardrail.owner_kind.as_str(),
                "Deployment" | "StatefulSet" | "ReplicaSet"
            ) {
                format!(
                    "apiVersion: apps/v1\nkind: {}\nmetadata:\n  name: {}\n  namespace: {ns}\nspec:\n  replicas: 2\n---\n{pdb_doc}",
                    guardrail.owner_kind, guardrail.owner_name
                )
            } else {
                format!(
                    "# Single-replica {} '{}' requires replicas: 2 (e.g. via a Deployment) before applying this PDB so voluntary node drains are not blocked.\n{pdb_doc}",
                    guardrail.owner_kind, guardrail.owner_name
                )
            };
            let title = format!(
                "Scale {}/{}/{} to 2 replicas and add PodDisruptionBudget",
                guardrail.owner_kind, ns, guardrail.owner_name
            );
            let rationale = format!(
                "{} '{}' (container '{}') is single-replica without a PodDisruptionBudget; scale to replicas: 2 alongside minAvailable: 1 so voluntary node drains remain non-blocking.",
                guardrail.owner_kind, guardrail.owner_name, container_hint
            );
            (yaml, title, rationale)
        } else {
            let min_available_yaml = if guardrail.replicas == Some(2) {
                "1"
            } else {
                "\"50%\""
            };
            let min_available_label = if guardrail.replicas == Some(2) {
                "1"
            } else {
                "50%"
            };
            let yaml = format!(
                "apiVersion: policy/v1\nkind: PodDisruptionBudget\nmetadata:\n  name: {pdb_name}\n  namespace: {ns}\nspec:\n  minAvailable: {min_available_yaml}\n  selector:\n    matchLabels:\n      {label_key}: {match_label}\n"
            );
            let title = format!(
                "Add PodDisruptionBudget for {}/{}/{}",
                guardrail.owner_kind, ns, guardrail.owner_name
            );
            let rationale = format!(
                "{} '{}' (container '{}') has no PodDisruptionBudget; add minAvailable={min_available_label} to guard voluntary drains.",
                guardrail.owner_kind, guardrail.owner_name, container_hint
            );
            (yaml, title, rationale)
        };
        let unified_diff = render_minimal_unified_diff(&suggested_path, &before_yaml, &after_yaml);
        let target = ObjectKey {
            cluster_id: snapshot.cluster_id.clone(),
            kind: ResourceKindRef {
                group: "policy".to_owned(),
                version: "v1".to_owned(),
                kind: "PodDisruptionBudget".to_owned(),
                plural: "poddisruptionbudgets".to_owned(),
                namespaced: true,
                short_names: vec!["pdb".to_owned()],
                category: ResourceCategory::Workloads,
            },
            namespace: Some(ns.clone()),
            name: pdb_name,
            uid: ResourceUid::new(""),
        };
        proposals.push(OptimizationProposal {
            id: format!("opt:pdb:{ns}:{}", guardrail.owner_name),
            category: OptimizationCategory::ReliabilityPdb,
            target,
            title,
            rationale,
            risk_level: "low".to_owned(),
            estimated_monthly_savings_usd: None,
            suggested_file_path: suggested_path,
            before_yaml,
            after_yaml,
            unified_diff,
        });
    }

    // 3. Orphan Cleanup (`F-20.2`, strictly respecting `suppressed_by_annotation` / `kor/used` / `clustivo.dev/keep`)
    for entry in &orphans.entries {
        if entry.suppressed_by_annotation {
            continue;
        }
        let ns_seg = entry.key.namespace.as_deref().unwrap_or("_cluster");
        let dedup = (
            2u8,
            format!("{}/{}/{}", entry.key.kind.kind, ns_seg, entry.key.name),
        );
        if !seen_keys.insert(dedup) {
            continue;
        }
        let suggested_path = format!(
            "clusters/{}/{}/remove-{}-{}.yaml",
            sanitize_path_segment(snapshot.cluster_id.as_str()),
            sanitize_path_segment(ns_seg),
            sanitize_path_segment(&entry.key.kind.kind.to_ascii_lowercase()),
            sanitize_path_segment(&entry.key.name)
        );
        let ns_line = entry
            .key
            .namespace
            .as_deref()
            .map(|n| format!("  namespace: {n}\n"))
            .unwrap_or_default();
        let before_yaml = format!(
            "apiVersion: {}\nkind: {}\nmetadata:\n  name: {}\n{}",
            entry.key.kind.api_version(),
            entry.key.kind.kind,
            entry.key.name,
            ns_line
        );
        let after_yaml = format!(
            "# Remove orphaned {} {}/{}\n",
            entry.key.kind.kind, ns_seg, entry.key.name
        );
        let unified_diff = render_minimal_unified_diff(&suggested_path, &before_yaml, &after_yaml);
        // Approximate storage cost savings at ~$0.10/GiB-month for orphaned PVCs/PVs.
        let savings = entry.reclaimable_storage_bytes.and_then(|bytes| {
            let gib = bytes as f64 / (1024.0 * 1024.0 * 1024.0);
            (gib > 0.0).then(|| (gib * 0.10 * 100.0).round() / 100.0)
        });
        proposals.push(OptimizationProposal {
            id: format!(
                "opt:orphan:{}:{}:{}",
                entry.key.kind.kind.to_ascii_lowercase(),
                ns_seg,
                entry.key.name
            ),
            category: OptimizationCategory::OrphanCleanup,
            target: entry.key.clone(),
            title: format!(
                "Remove orphaned {} {}/{}",
                entry.key.kind.kind, ns_seg, entry.key.name
            ),
            rationale: entry.reason.clone(),
            risk_level: "review_required".to_owned(),
            estimated_monthly_savings_usd: savings,
            suggested_file_path: suggested_path,
            before_yaml,
            after_yaml,
            unified_diff,
        });
    }

    // 4. Security Hardening from Sanitizer (`F-13.1`), PolicyReports (`F-20.3`), and Attack Paths (`F-20.4`)
    for finding in &sanitizer.findings {
        if !matches!(
            finding.severity,
            SanitizerSeverity::Error | SanitizerSeverity::Warn
        ) {
            continue;
        }
        let ns_seg = finding.target.namespace.as_deref().unwrap_or("_cluster");
        let dedup = (
            3u8,
            format!("san:{}:{}:{}", finding.rule_id, ns_seg, finding.target.name),
        );
        if !seen_keys.insert(dedup) {
            continue;
        }
        let suggested_path = format!(
            "clusters/{}/{}/harden-{}-{}.yaml",
            sanitize_path_segment(snapshot.cluster_id.as_str()),
            sanitize_path_segment(ns_seg),
            sanitize_path_segment(&finding.target.name),
            sanitize_path_segment(&finding.rule_id.to_ascii_lowercase())
        );
        let before_yaml = format!(
            "apiVersion: {}\nkind: {}\nmetadata:\n  name: {}\n",
            finding.target.kind.api_version(),
            finding.target.kind.kind,
            finding.target.name
        );
        let after_yaml = format!(
            "apiVersion: {}\nkind: {}\nmetadata:\n  name: {}\nspec:\n  template:\n    spec:\n      automountServiceAccountToken: false\n      securityContext:\n        runAsNonRoot: true\n",
            finding.target.kind.api_version(),
            finding.target.kind.kind,
            finding.target.name
        );
        let unified_diff = render_minimal_unified_diff(&suggested_path, &before_yaml, &after_yaml);
        proposals.push(OptimizationProposal {
            id: format!(
                "opt:sec:{}:{}:{}",
                finding.rule_id.to_ascii_lowercase(),
                ns_seg,
                finding.target.name
            ),
            category: OptimizationCategory::SecurityHardening,
            target: finding.target.clone(),
            title: format!(
                "Harden {}/{} ({})",
                finding.target.kind.kind, finding.target.name, finding.rule_id
            ),
            rationale: format!("{} — {}", finding.message, finding.remediation),
            risk_level: "medium".to_owned(),
            estimated_monthly_savings_usd: None,
            suggested_file_path: suggested_path,
            before_yaml,
            after_yaml,
            unified_diff,
        });
    }

    if let Some(pr) = policy_reports {
        for pf in &pr.findings {
            if pf.result != PolicyReportResult::Fail {
                continue;
            }
            let Some(ref target) = pf.target else {
                continue;
            };
            let ns_seg = target.namespace.as_deref().unwrap_or("_cluster");
            let dedup = (3u8, format!("pol:{}:{}:{}", pf.policy, ns_seg, target.name));
            if !seen_keys.insert(dedup) {
                continue;
            }
            let suggested_path = format!(
                "clusters/{}/{}/policy-fix-{}.yaml",
                sanitize_path_segment(snapshot.cluster_id.as_str()),
                sanitize_path_segment(ns_seg),
                sanitize_path_segment(&target.name)
            );
            let before_yaml = format!(
                "apiVersion: {}\nkind: {}\nmetadata:\n  name: {}\n",
                target.kind.api_version(),
                target.kind.kind,
                target.name
            );
            let after_yaml = format!(
                "apiVersion: {}\nkind: {}\nmetadata:\n  name: {}\nspec:\n  securityContext:\n    runAsNonRoot: true\n    allowPrivilegeEscalation: false\n",
                target.kind.api_version(),
                target.kind.kind,
                target.name
            );
            let unified_diff =
                render_minimal_unified_diff(&suggested_path, &before_yaml, &after_yaml);
            proposals.push(OptimizationProposal {
                id: format!(
                    "opt:policy:{}:{}:{}",
                    sanitize_path_segment(&pf.policy),
                    ns_seg,
                    target.name
                ),
                category: OptimizationCategory::SecurityHardening,
                target: target.clone(),
                title: format!("Remediate policy '{}' on {}", pf.policy, target.name),
                rationale: if pf.message.is_empty() {
                    format!("Policy '{}' rule '{}' failed", pf.policy, pf.rule)
                } else {
                    pf.message.clone()
                },
                risk_level: "medium".to_owned(),
                estimated_monthly_savings_usd: None,
                suggested_file_path: suggested_path,
                before_yaml,
                after_yaml,
                unified_diff,
            });
        }
    }

    if let Some(ap) = attack_paths {
        for chain in &ap.chains {
            let Some(target) = chain.hops.last() else {
                continue;
            };
            let ns_seg = target.namespace.as_deref().unwrap_or("_cluster");
            let dedup = (3u8, format!("ap:{}", chain.id));
            if !seen_keys.insert(dedup) {
                continue;
            }
            let needs_egress_np = chain.risk_tags.contains(&AttackPathRiskTag::NoEgressNetPol);
            let suggested_path = format!(
                "clusters/{}/{}/attack-path-{}.yaml",
                sanitize_path_segment(snapshot.cluster_id.as_str()),
                sanitize_path_segment(ns_seg),
                sanitize_path_segment(&target.name)
            );
            let before_yaml = String::new();
            let after_yaml = if needs_egress_np {
                format!(
                    "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: {}-default-deny-egress\n  namespace: {ns_seg}\nspec:\n  podSelector:\n    matchLabels:\n      app: {}\n  policyTypes:\n    - Egress\n  egress: []\n",
                    target.name, target.name
                )
            } else {
                format!(
                    "apiVersion: {}\nkind: {}\nmetadata:\n  name: {}\nspec:\n  automountServiceAccountToken: false\n",
                    target.kind.api_version(),
                    target.kind.kind,
                    target.name
                )
            };
            let unified_diff =
                render_minimal_unified_diff(&suggested_path, &before_yaml, &after_yaml);
            proposals.push(OptimizationProposal {
                id: format!("opt:attack:{}", chain.id),
                category: OptimizationCategory::SecurityHardening,
                target: target.clone(),
                title: format!("Break attack path {} (score {}/100)", chain.id, chain.score),
                rationale: chain.remediation.clone(),
                risk_level: "review_required".to_owned(),
                estimated_monthly_savings_usd: None,
                suggested_file_path: suggested_path,
                before_yaml,
                after_yaml,
                unified_diff,
            });
        }
    }

    // Deterministic ordering: highest savings first, then category, then id.
    proposals.sort_by(|a, b| {
        let sa = a.estimated_monthly_savings_usd.unwrap_or(0.0);
        let sb = b.estimated_monthly_savings_usd.unwrap_or(0.0);
        sb.total_cmp(&sa)
            .then_with(|| category_rank(a.category).cmp(&category_rank(b.category)))
            .then_with(|| a.id.cmp(&b.id))
    });

    let total_estimated_monthly_savings_usd: f64 = proposals
        .iter()
        .filter_map(|p| p.estimated_monthly_savings_usd)
        .filter(|v| v.is_finite() && *v > 0.0)
        .sum();
    let total_estimated_monthly_savings_usd =
        (total_estimated_monthly_savings_usd * 100.0).round() / 100.0;

    let pr_title = format!(
        "chore(gitops): Clustivo optimization plan for {} ({} proposal(s), ~${:.2}/mo)",
        snapshot.cluster_name,
        proposals.len(),
        total_estimated_monthly_savings_usd
    );

    let pr_body_markdown = build_pr_body_markdown(
        &snapshot.cluster_name,
        &proposals,
        total_estimated_monthly_savings_usd,
    );

    OptimizationPlan {
        cluster_id: snapshot.cluster_id.clone(),
        proposals,
        total_estimated_monthly_savings_usd,
        pr_title,
        pr_body_markdown,
        generated_at_epoch_ms: now_ms,
    }
}

/// Renders a clean, deterministic minimal unified diff between `before` and `after` for `path`.
#[must_use]
pub fn render_minimal_unified_diff(path: &str, before: &str, after: &str) -> String {
    let old_lines: Vec<&str> = if before.is_empty() {
        Vec::new()
    } else {
        before.lines().collect()
    };
    let new_lines: Vec<&str> = if after.is_empty() {
        Vec::new()
    } else {
        after.lines().collect()
    };

    if old_lines == new_lines {
        return String::new();
    }

    // Trim shared prefix and suffix to keep the hunk minimal.
    let mut prefix = 0usize;
    while prefix < old_lines.len()
        && prefix < new_lines.len()
        && old_lines[prefix] == new_lines[prefix]
    {
        prefix += 1;
    }

    let mut suffix = 0usize;
    while suffix < (old_lines.len() - prefix)
        && suffix < (new_lines.len() - prefix)
        && old_lines[old_lines.len() - 1 - suffix] == new_lines[new_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let ctx_before_start = prefix.saturating_sub(2);
    let old_change_end = old_lines.len() - suffix;
    let new_change_end = new_lines.len() - suffix;
    let ctx_after_count = suffix.min(2);

    let old_hunk_len = (old_change_end - ctx_before_start) + ctx_after_count;
    let new_hunk_len = (new_change_end - ctx_before_start) + ctx_after_count;
    let old_start_no = if old_hunk_len == 0 {
        0
    } else {
        ctx_before_start + 1
    };
    let new_start_no = if new_hunk_len == 0 {
        0
    } else {
        ctx_before_start + 1
    };

    let mut out = String::new();
    out.push_str(&format!("--- a/{path}\n"));
    out.push_str(&format!("+++ b/{path}\n"));
    out.push_str(&format!(
        "@@ -{old_start_no},{old_hunk_len} +{new_start_no},{new_hunk_len} @@\n"
    ));

    for line in &old_lines[ctx_before_start..prefix] {
        out.push(' ');
        out.push_str(line);
        out.push('\n');
    }
    for line in &old_lines[prefix..old_change_end] {
        out.push('-');
        out.push_str(line);
        out.push('\n');
    }
    for line in &new_lines[prefix..new_change_end] {
        out.push('+');
        out.push_str(line);
        out.push('\n');
    }
    for line in &old_lines[old_change_end..old_change_end + ctx_after_count] {
        out.push(' ');
        out.push_str(line);
        out.push('\n');
    }

    out
}

fn build_pr_body_markdown(
    cluster_name: &str,
    proposals: &[OptimizationProposal],
    total_savings: f64,
) -> String {
    let mut md = format!(
        "## Clustivo Optimization Plan — `{cluster_name}`\n\n\
         - **Proposals:** {}\n\
         - **Estimated Monthly Savings:** `${total_savings:.2}`\n\
         - **Safety:** Draft PR generated locally with zero silent cluster writes.\n\n\
         | Category | Target | Risk | Est. Savings/mo | Summary |\n\
         | :--- | :--- | :---: | :---: | :--- |\n",
        proposals.len()
    );
    for p in proposals {
        let savings_str = p
            .estimated_monthly_savings_usd
            .map(|s| format!("${s:.2}"))
            .unwrap_or_else(|| "-".to_owned());
        let rationale_clean = p.rationale.replace('|', "/").replace('\n', " ");
        md.push_str(&format!(
            "| {:?} | `{}` | `{}` | {} | {} |\n",
            p.category,
            p.target.display_qualified(),
            p.risk_level,
            savings_str,
            rationale_clean
        ));
    }
    md
}

fn category_rank(cat: OptimizationCategory) -> u8 {
    match cat {
        OptimizationCategory::Rightsizing => 0,
        OptimizationCategory::ReliabilityPdb => 1,
        OptimizationCategory::SecurityHardening => 2,
        OptimizationCategory::OrphanCleanup => 3,
    }
}

fn sanitize_path_segment(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('.');
    if trimmed.is_empty() {
        "item".to_owned()
    } else {
        trimmed.to_owned()
    }
}

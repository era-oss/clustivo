//! Pure-Rust deterministic 100% offline Root-Cause Analysis (RCA) playbook engine (`P0-4`).
//!
//! Synthesizes structured [`RcaEvidenceStep`] checks, ranked [`RcaHypothesis`] diagnoses,
//! actionable [`RcaNextAction`] buttons, and secret-redacted Markdown / JSON incident dossiers
//! purely in memory from cached cluster snapshots, events, alerts, and pre-redacted logs.
//! Zero I/O, zero `tokio`, zero LLM/network dependency.

use clustivo_types::{
    ChangeTimelineKind, ClusterSnapshot, HealthLevel, ObjectKey, PrometheusAlert, RcaActionKind,
    RcaDossier, RcaEvidenceStep, RcaHypothesis, RcaNextAction, RcaPlaybookKind, RcaPlaybookRequest,
    RcaStepStatus, ReachabilityVerdict, ResourceRecord, TopologyGraph, WebhookRiskLevel,
};
use serde_json::Value;

use crate::ai_bundle::redact_bundle_text;
use crate::dns_probe::analyze_dns_and_connectivity;
use crate::helpers::{json_at, resources_of_kind};
use crate::incidents::build_correlated_incidents;
use crate::reachability::compute_reachability;
use crate::scheduling::analyze_stranded_capacity;
use crate::startup_waterfall::compute_pod_startup_waterfall;
use crate::timeline::build_change_timeline;
use crate::triage::triage_pod_with_events;
use crate::webhooks::analyze_webhooks;

const MAX_RCA_LOG_EXCERPT: usize = 50;
const CHANGE_CORRELATION_WINDOW_MS: i64 = 30 * 60 * 1_000;

/// Pure in-memory bundle of pre-redacted signals passed into [`run_rca_playbook`] (`P0-4`).
#[derive(Clone, Debug, Default)]
pub struct RcaAnalysisInput<'a> {
    pub request: RcaPlaybookRequest,
    pub snapshot: Option<&'a ClusterSnapshot>,
    pub alerts: &'a [PrometheusAlert],
    pub events: &'a [Value],
    /// Pre-redacted recent/previous container log lines (max 50).
    pub redacted_logs: &'a [String],
    pub logs_rbac_denied: bool,
    pub now_epoch_ms: i64,
}

/// Executes a 100% deterministic, zero-LLM structured RCA playbook (`P0-4`).
#[must_use]
pub fn run_rca_playbook(input: &RcaAnalysisInput<'_>) -> RcaDossier {
    let req = &input.request;
    let resolved_playbook = if req.playbook == RcaPlaybookKind::AutoDetect {
        detect_playbook_kind(input)
    } else {
        req.playbook
    };

    let effective_ns = req
        .namespace
        .as_deref()
        .or_else(|| req.target.as_ref().and_then(|t| t.namespace.as_deref()));
    let max_logs = req.max_log_lines.clamp(1, MAX_RCA_LOG_EXCERPT);
    let redacted_log_excerpt =
        redact_log_slice(&input.redacted_logs[..input.redacted_logs.len().min(max_logs)]);

    let target_rec = input
        .snapshot
        .and_then(|snap| req.target.as_ref().and_then(|t| find_record(snap, t)));
    let target_pod = input.snapshot.and_then(|snap| {
        if let Some(rec) = target_rec {
            if rec.key.kind.kind.eq_ignore_ascii_case("Pod") {
                Some(rec)
            } else {
                find_worst_pod_in_namespace(snap, rec.key.namespace.as_deref(), Some(&rec.key.name))
            }
        } else {
            find_worst_pod_in_namespace(snap, effective_ns, None)
        }
    });

    let mut steps = Vec::new();
    let mut hypotheses = Vec::new();

    match resolved_playbook {
        RcaPlaybookKind::CrashLoopAndOom => {
            run_crash_loop_playbook(
                input,
                target_pod,
                effective_ns,
                &redacted_log_excerpt,
                &mut steps,
                &mut hypotheses,
            );
        }
        RcaPlaybookKind::PendingAndScheduling => {
            run_pending_playbook(input, target_pod, effective_ns, &mut steps, &mut hypotheses);
        }
        RcaPlaybookKind::ImagePullFailure => {
            run_image_pull_playbook(
                input,
                target_pod,
                effective_ns,
                &redacted_log_excerpt,
                &mut steps,
                &mut hypotheses,
            );
        }
        RcaPlaybookKind::ServiceUnreachableAndDns => {
            run_service_dns_playbook(
                input,
                effective_ns,
                &redacted_log_excerpt,
                &mut steps,
                &mut hypotheses,
            );
        }
        RcaPlaybookKind::NodeNotReadyAndPressure => {
            run_node_pressure_playbook(input, &mut steps, &mut hypotheses);
        }
        RcaPlaybookKind::AdmissionWebhookFailure => {
            run_webhook_playbook(input, &mut steps, &mut hypotheses);
        }
        RcaPlaybookKind::AutoDetect | RcaPlaybookKind::GenericWorkloadTriage => {
            run_generic_playbook(
                input,
                target_pod,
                effective_ns,
                &redacted_log_excerpt,
                &mut steps,
                &mut hypotheses,
            );
        }
    }

    // Shared step: correlated incidents / recent change timeline.
    if let Some(snap) = input.snapshot {
        append_timeline_correlation_step(snap, effective_ns, input.now_epoch_ms, &mut steps);
        if !input.alerts.is_empty() || !input.events.is_empty() {
            let empty_topo = TopologyGraph::default();
            let incidents = build_correlated_incidents(
                snap,
                &empty_topo,
                input.alerts,
                input.events,
                input.now_epoch_ms,
            );
            if !incidents.is_empty() {
                let top = &incidents[0];
                steps.push(RcaEvidenceStep {
                    step_id: "correlated_incidents".to_owned(),
                    category: "correlation".to_owned(),
                    title: "Correlated Alert & Event Cluster".to_owned(),
                    status: if top.severity == HealthLevel::Error {
                        RcaStepStatus::Critical
                    } else {
                        RcaStepStatus::Warning
                    },
                    summary: redact_bundle_text(&format!(
                        "{} incident cluster(s); top: {} ({} warning event(s))",
                        incidents.len(),
                        top.title,
                        top.warning_event_count
                    )),
                    evidence_lines: incidents
                        .iter()
                        .take(4)
                        .map(|i| redact_bundle_text(&format!("[{:?}] {}", i.severity, i.title)))
                        .collect(),
                    related_key: top.root_candidate.clone(),
                });
            }
        }
    }

    // Shared step: deterministic log signature scanner.
    append_log_signature_step(
        &redacted_log_excerpt,
        input.logs_rbac_denied,
        req.target.clone(),
        &mut steps,
        &mut hypotheses,
    );

    // Ensure at least one hypothesis is always emitted.
    if hypotheses.is_empty() {
        hypotheses.push(RcaHypothesis {
            rank: 1,
            confidence_pct: 40,
            severity: HealthLevel::Unknown,
            title: "No critical deterministic fault signature matched".to_owned(),
            explanation: "Offline checks completed without isolating a definitive root cause. Review collected events and logs or hand off the redacted dossier for deeper analysis.".to_owned(),
            evidence_step_ids: steps.iter().map(|s| s.step_id.clone()).collect(),
            next_actions: vec![
                action(RcaActionKind::OpenEvents, "Open Events", "Inspect recent namespace warning events.", req.target.clone()),
                action(RcaActionKind::OpenLogs, "Open Logs", "Stream live container logs.", req.target.clone()),
                action(RcaActionKind::HandOffToAi, "Hand Off to AI/ACP", "Send redacted dossier to configured local or cloud AI.", req.target.clone()),
            ],
        });
    }

    // Sort hypotheses by descending confidence, assign sequential ranks, and scrub strings.
    hypotheses.sort_by(|a, b| {
        b.confidence_pct
            .cmp(&a.confidence_pct)
            .then_with(|| a.title.cmp(&b.title))
    });
    for (idx, h) in hypotheses.iter_mut().enumerate() {
        h.rank = idx + 1;
        h.title = redact_bundle_text(&h.title);
        h.explanation = redact_bundle_text(&h.explanation);
        for a in &mut h.next_actions {
            a.label = redact_bundle_text(&a.label);
            a.detail = redact_bundle_text(&a.detail);
        }
    }

    for step in &mut steps {
        step.summary = redact_bundle_text(&step.summary);
        step.evidence_lines = step
            .evidence_lines
            .iter()
            .map(|l| redact_bundle_text(l))
            .collect();
    }

    let overall_health = if steps.iter().any(|s| s.status == RcaStepStatus::Critical)
        || hypotheses.iter().any(|h| h.severity == HealthLevel::Error)
    {
        HealthLevel::Error
    } else if steps.iter().any(|s| s.status == RcaStepStatus::Warning)
        || hypotheses
            .iter()
            .any(|h| h.severity == HealthLevel::Warning)
    {
        HealthLevel::Warning
    } else {
        HealthLevel::Healthy
    };

    let headline = redact_bundle_text(&hypotheses[0].title);
    let id = format!(
        "rca-{}-{}-{}",
        req.cluster_id.0,
        playbook_slug(resolved_playbook),
        input.now_epoch_ms
    );

    let mut dossier = RcaDossier {
        id,
        cluster_id: req.cluster_id.clone(),
        resolved_playbook,
        target: req.target.clone(),
        alert_name: req.alert_name.as_deref().map(redact_bundle_text),
        headline,
        overall_health,
        deterministic_offline: true,
        steps,
        hypotheses,
        redacted_log_excerpt,
        markdown_summary: String::new(),
        generated_at_epoch_ms: input.now_epoch_ms,
    };
    dossier.markdown_summary = render_rca_dossier_markdown(&dossier);
    dossier
}

/// Renders a clean, secret-redacted Markdown Incident Dossier suitable for Slack/Jira/Postmortem.
#[must_use]
pub fn render_rca_dossier_markdown(dossier: &RcaDossier) -> String {
    let mut lines = Vec::new();
    lines.push(format!("# Incident RCA Dossier — {}", dossier.headline));
    lines.push(String::new());
    lines.push(format!("- **Dossier ID:** `{}`", dossier.id));
    lines.push(format!("- **Cluster:** `{}`", dossier.cluster_id.0));
    lines.push(format!(
        "- **Playbook:** `{}` (100% Offline Deterministic)",
        playbook_slug(dossier.resolved_playbook)
    ));
    lines.push(format!(
        "- **Overall Health:** `{:?}`",
        dossier.overall_health
    ));
    if let Some(ref target) = dossier.target {
        lines.push(format!("- **Target:** `{}`", target.display_qualified()));
    }
    if let Some(ref alert) = dossier.alert_name {
        lines.push(format!("- **Alert:** `{alert}`"));
    }

    lines.push(String::new());
    lines.push("## Ranked Hypotheses".to_owned());
    for h in &dossier.hypotheses {
        lines.push(format!(
            "### {}. {} ({}% confidence, {:?})",
            h.rank, h.title, h.confidence_pct, h.severity
        ));
        lines.push(h.explanation.clone());
        if !h.evidence_step_ids.is_empty() {
            lines.push(format!(
                "- **Evidence Steps:** `{}`",
                h.evidence_step_ids.join("`, `")
            ));
        }
        if !h.next_actions.is_empty() {
            let acts: Vec<String> = h.next_actions.iter().map(|a| a.label.clone()).collect();
            lines.push(format!("- **Next Actions:** {}", acts.join(" · ")));
        }
        lines.push(String::new());
    }

    lines.push("## Deterministic Evidence Checklist".to_owned());
    for s in &dossier.steps {
        lines.push(format!(
            "- **[{:?}] {}** (`{}`): {}",
            s.status, s.title, s.step_id, s.summary
        ));
        for ev in s.evidence_lines.iter().take(6) {
            lines.push(format!("  - {ev}"));
        }
    }

    if !dossier.redacted_log_excerpt.is_empty() {
        lines.push(String::new());
        lines.push("## Redacted Log Excerpt".to_owned());
        lines.push("```text".to_owned());
        for log in dossier
            .redacted_log_excerpt
            .iter()
            .take(MAX_RCA_LOG_EXCERPT)
        {
            lines.push(log.clone());
        }
        lines.push("```".to_owned());
    }

    redact_bundle_text(&lines.join("\n"))
}

/// Serializes a secret-redacted [`RcaDossier`] to pretty-printed JSON.
pub fn render_rca_dossier_json(dossier: &RcaDossier) -> Result<String, serde_json::Error> {
    let mut scrubbed = dossier.clone();
    scrubbed.headline = redact_bundle_text(&scrubbed.headline);
    scrubbed.alert_name = scrubbed.alert_name.as_deref().map(redact_bundle_text);
    scrubbed.redacted_log_excerpt = redact_log_slice(&scrubbed.redacted_log_excerpt);
    for s in &mut scrubbed.steps {
        s.title = redact_bundle_text(&s.title);
        s.summary = redact_bundle_text(&s.summary);
        s.evidence_lines = s
            .evidence_lines
            .iter()
            .map(|l| redact_bundle_text(l))
            .collect();
    }
    for h in &mut scrubbed.hypotheses {
        h.title = redact_bundle_text(&h.title);
        h.explanation = redact_bundle_text(&h.explanation);
        for a in &mut h.next_actions {
            a.label = redact_bundle_text(&a.label);
            a.detail = redact_bundle_text(&a.detail);
        }
    }
    scrubbed.markdown_summary = render_rca_dossier_markdown(&scrubbed);
    let json = serde_json::to_string_pretty(&scrubbed)?;
    Ok(redact_bundle_text(&json))
}

fn detect_playbook_kind(input: &RcaAnalysisInput<'_>) -> RcaPlaybookKind {
    let mut signal = String::new();
    if let Some(alert) = &input.request.alert_name {
        signal.push_str(&alert.to_ascii_lowercase());
        signal.push(' ');
    }
    if let Some(target) = &input.request.target {
        signal.push_str(&target.kind.kind.to_ascii_lowercase());
        signal.push(' ');
        signal.push_str(&target.name.to_ascii_lowercase());
        signal.push(' ');
    }
    for ev in input.events {
        if let Some(r) = ev.get("reason").and_then(Value::as_str) {
            signal.push_str(&r.to_ascii_lowercase());
            signal.push(' ');
        }
        if let Some(m) = ev
            .get("message")
            .or_else(|| ev.get("note"))
            .and_then(Value::as_str)
        {
            signal.push_str(&m.to_ascii_lowercase());
            signal.push(' ');
        }
    }
    for line in input.redacted_logs.iter().take(20) {
        signal.push_str(&line.to_ascii_lowercase());
        signal.push(' ');
    }
    if let Some(snap) = input.snapshot
        && let Some(target) = &input.request.target
        && let Some(rec) = find_record(snap, target)
    {
        signal.push_str(&rec.status_phase.to_ascii_lowercase());
        signal.push(' ');
    }

    let target_is_node = input
        .request
        .target
        .as_ref()
        .is_some_and(|t| t.kind.kind.eq_ignore_ascii_case("Node"));

    if contains_any(
        &signal,
        &[
            "oomkilled",
            "crashloopbackoff",
            "exit code 137",
            "outofmemory",
        ],
    ) {
        RcaPlaybookKind::CrashLoopAndOom
    } else if contains_any(
        &signal,
        &[
            "imagepullbackoff",
            "errimagepull",
            "invalidimagename",
            "manifest unknown",
        ],
    ) {
        RcaPlaybookKind::ImagePullFailure
    } else if contains_any(
        &signal,
        &[
            "failedscheduling",
            "unschedulable",
            "pending",
            "insufficient cpu",
            "insufficient memory",
        ],
    ) {
        RcaPlaybookKind::PendingAndScheduling
    } else if contains_any(
        &signal,
        &[
            "webhook",
            "admission",
            "validatingwebhook",
            "mutatingwebhook",
        ],
    ) {
        RcaPlaybookKind::AdmissionWebhookFailure
    } else if target_is_node
        || contains_any(
            &signal,
            &[
                "nodenotready",
                "node not ready",
                "diskpressure",
                "memorypressure",
                "pidpressure",
                "networkunavailable",
            ],
        )
    {
        RcaPlaybookKind::NodeNotReadyAndPressure
    } else if contains_any(
        &signal,
        &[
            "service",
            "ingress",
            "httproute",
            "coredns",
            "dns",
            "502",
            "503",
            "504",
            "no such host",
        ],
    ) {
        RcaPlaybookKind::ServiceUnreachableAndDns
    } else {
        RcaPlaybookKind::GenericWorkloadTriage
    }
}

fn run_crash_loop_playbook(
    input: &RcaAnalysisInput<'_>,
    target_pod: Option<&ResourceRecord>,
    namespace: Option<&str>,
    logs: &[String],
    steps: &mut Vec<RcaEvidenceStep>,
    hypotheses: &mut Vec<RcaHypothesis>,
) {
    let target_key = target_pod
        .map(|p| p.key.clone())
        .or_else(|| input.request.target.clone());
    let event_recs = input
        .snapshot
        .map(|s| resources_of_kind(s, "Event"))
        .unwrap_or_default();

    if let Some(pod) = target_pod {
        if let Some(card) = triage_pod_with_events(pod, &event_recs) {
            let is_oom = format!("{:?}", card.cause).contains("Oom") || card.exit_code == Some(137);
            steps.push(RcaEvidenceStep {
                step_id: "pod_triage".to_owned(),
                category: "pod_status".to_owned(),
                title: "Container Termination & Restart Triage".to_owned(),
                status: if is_oom || card.exit_code.is_some() {
                    RcaStepStatus::Critical
                } else {
                    RcaStepStatus::Warning
                },
                summary: format!(
                    "{} (exit_code={:?}, restarts={})",
                    card.headline,
                    card.exit_code,
                    pod.restarts.unwrap_or(0)
                ),
                evidence_lines: vec![card.explanation.clone()],
                related_key: Some(pod.key.clone()),
            });

            if is_oom {
                hypotheses.push(RcaHypothesis {
                    rank: 0,
                    confidence_pct: 92,
                    severity: HealthLevel::Error,
                    title: format!("Container OOMKilled on {}", pod.key.name),
                    explanation: "Exit code 137 / OOMKilled indicates the container exceeded its cgroup memory limit or suffered node memory pressure.".to_owned(),
                    evidence_step_ids: vec!["pod_triage".to_owned()],
                    next_actions: vec![
                        action(RcaActionKind::OpenPodResize, "Resize Memory Limit", "Increase memory request/limit using in-place pod resize or patch.", Some(pod.key.clone())),
                        action(RcaActionKind::OpenPreviousLogs, "Open Previous Logs", "Inspect final log lines prior to kernel OOM kill.", Some(pod.key.clone())),
                        action(RcaActionKind::OpenYamlDiff, "Check Recent Rollout Diff", "Compare current deployment spec against prior revision.", Some(pod.key.clone())),
                    ],
                });
            } else {
                hypotheses.push(RcaHypothesis {
                    rank: 0,
                    confidence_pct: 84,
                    severity: HealthLevel::Error,
                    title: format!("CrashLoopBackOff in {}: {}", pod.key.name, card.headline),
                    explanation: card.explanation,
                    evidence_step_ids: vec!["pod_triage".to_owned()],
                    next_actions: vec![
                        action(
                            RcaActionKind::OpenPreviousLogs,
                            "Open Previous Logs",
                            "Inspect crash output from the terminated container instance.",
                            Some(pod.key.clone()),
                        ),
                        action(
                            RcaActionKind::OpenRolloutRollback,
                            "Rollback Rollout",
                            "Consider rolling back if correlated with a recent revision.",
                            Some(pod.key.clone()),
                        ),
                    ],
                });
            }
        } else {
            steps.push(RcaEvidenceStep {
                step_id: "pod_triage".to_owned(),
                category: "pod_status".to_owned(),
                title: "Container Termination & Restart Triage".to_owned(),
                status: RcaStepStatus::Info,
                summary: format!("Pod {} status: {}", pod.key.name, pod.status_phase),
                evidence_lines: Vec::new(),
                related_key: Some(pod.key.clone()),
            });
        }
    } else {
        steps.push(RcaEvidenceStep {
            step_id: "pod_triage".to_owned(),
            category: "pod_status".to_owned(),
            title: "Container Termination & Restart Triage".to_owned(),
            status: RcaStepStatus::Unavailable,
            summary: "No target Pod found in snapshot; evaluating events and logs only.".to_owned(),
            evidence_lines: Vec::new(),
            related_key: target_key.clone(),
        });
    }

    if logs.iter().any(|l| {
        let low = l.to_ascii_lowercase();
        low.contains("outofmemory") || low.contains("oom") || low.contains("cannot allocate memory")
    }) {
        hypotheses.push(RcaHypothesis {
            rank: 0,
            confidence_pct: 88,
            severity: HealthLevel::Error,
            title: "Application memory exhaustion detected in container logs".to_owned(),
            explanation: "Log output contains explicit OOM / allocation failure markers."
                .to_owned(),
            evidence_step_ids: vec!["log_signatures".to_owned()],
            next_actions: vec![
                action(
                    RcaActionKind::OpenPodResize,
                    "Adjust Memory Limit",
                    "Review heap flags and container memory limits.",
                    target_key.clone(),
                ),
                action(
                    RcaActionKind::OpenPreviousLogs,
                    "Open Previous Logs",
                    "Review full pre-crash memory trace.",
                    target_key,
                ),
            ],
        });
    }

    if let Some(snap) = input.snapshot {
        let ns_label = namespace.unwrap_or("default");
        let events_count = resources_of_kind(snap, "Event")
            .into_iter()
            .filter(|e| e.key.namespace.as_deref() == Some(ns_label))
            .count();
        steps.push(RcaEvidenceStep {
            step_id: "crash_events".to_owned(),
            category: "events".to_owned(),
            title: "Restart & BackOff Events".to_owned(),
            status: if events_count > 0 {
                RcaStepStatus::Info
            } else {
                RcaStepStatus::Pass
            },
            summary: format!("{events_count} event(s) scanned in namespace '{ns_label}'"),
            evidence_lines: input
                .events
                .iter()
                .take(4)
                .filter_map(|e| {
                    let r = e.get("reason").and_then(Value::as_str).unwrap_or("Event");
                    let m = e
                        .get("message")
                        .or_else(|| e.get("note"))
                        .and_then(Value::as_str)?;
                    Some(format!("{r}: {m}"))
                })
                .collect(),
            related_key: None,
        });
    }
}

fn run_pending_playbook(
    input: &RcaAnalysisInput<'_>,
    target_pod: Option<&ResourceRecord>,
    namespace: Option<&str>,
    steps: &mut Vec<RcaEvidenceStep>,
    hypotheses: &mut Vec<RcaHypothesis>,
) {
    if let Some(snap) = input.snapshot {
        let report = analyze_stranded_capacity(snap, namespace);
        let has_blockers = report.pending_pod_count > 0 || !report.findings.is_empty();
        let evidence_lines: Vec<String> = report
            .pending_fits
            .iter()
            .take(4)
            .map(|f| format!("{}: {}", f.pod_key.name, f.detail))
            .chain(
                report
                    .findings
                    .iter()
                    .take(3)
                    .map(|f| format!("{:?}: {}", f.kind, f.reason)),
            )
            .collect();

        steps.push(RcaEvidenceStep {
            step_id: "scheduling_fit".to_owned(),
            category: "scheduling".to_owned(),
            title: "Scheduler Fit & Stranded Capacity Analysis".to_owned(),
            status: if report.pending_pod_count > 0 {
                RcaStepStatus::Critical
            } else if has_blockers {
                RcaStepStatus::Warning
            } else {
                RcaStepStatus::Pass
            },
            summary: format!(
                "{} pending pod(s), {} blocked node(s), {} scheduling finding(s)",
                report.pending_pod_count,
                report.blocked_node_count,
                report.findings.len()
            ),
            evidence_lines,
            related_key: target_pod.map(|p| p.key.clone()),
        });

        if report.pending_pod_count > 0 || !report.findings.is_empty() {
            hypotheses.push(RcaHypothesis {
                rank: 0,
                confidence_pct: 89,
                severity: HealthLevel::Warning,
                title: "Pod scheduling blocked by capacity, taint, affinity, or PDB constraints".to_owned(),
                explanation: format!(
                    "Detected {} pending pod(s) and {} stranded-capacity finding(s). Verify node CPU/memory/GPU headroom, tolerations, and PVC binding.",
                    report.pending_pod_count,
                    report.findings.len()
                ),
                evidence_step_ids: vec!["scheduling_fit".to_owned()],
                next_actions: vec![
                    action(RcaActionKind::OpenEvents, "Open Scheduling Events", "Inspect FailedScheduling event messages.", target_pod.map(|p| p.key.clone())),
                    action(RcaActionKind::OpenPodResize, "Check Resource Requests", "Reduce oversized requests if cluster capacity is saturated.", target_pod.map(|p| p.key.clone())),
                ],
            });
        }
    } else {
        steps.push(RcaEvidenceStep {
            step_id: "scheduling_fit".to_owned(),
            category: "scheduling".to_owned(),
            title: "Scheduler Fit & Stranded Capacity Analysis".to_owned(),
            status: RcaStepStatus::Unavailable,
            summary: "No cached cluster snapshot supplied for node-fit evaluation.".to_owned(),
            evidence_lines: Vec::new(),
            related_key: input.request.target.clone(),
        });
    }

    let failed_sched_msgs: Vec<String> = input
        .events
        .iter()
        .filter(|e| e.get("reason").and_then(Value::as_str) == Some("FailedScheduling"))
        .filter_map(|e| {
            e.get("message")
                .or_else(|| e.get("note"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .take(5)
        .collect();
    if !failed_sched_msgs.is_empty() {
        steps.push(RcaEvidenceStep {
            step_id: "failed_scheduling_events".to_owned(),
            category: "events".to_owned(),
            title: "FailedScheduling Event Evidence".to_owned(),
            status: RcaStepStatus::Critical,
            summary: format!(
                "{} FailedScheduling event(s) captured",
                failed_sched_msgs.len()
            ),
            evidence_lines: failed_sched_msgs,
            related_key: input.request.target.clone(),
        });
    }
}

fn run_image_pull_playbook(
    input: &RcaAnalysisInput<'_>,
    target_pod: Option<&ResourceRecord>,
    _namespace: Option<&str>,
    logs: &[String],
    steps: &mut Vec<RcaEvidenceStep>,
    hypotheses: &mut Vec<RcaHypothesis>,
) {
    let target_key = target_pod
        .map(|p| p.key.clone())
        .or_else(|| input.request.target.clone());
    let mut images = Vec::new();
    let mut has_pull_secret = false;

    if let Some(pod) = target_pod
        && let Some(json) = pod.summary_json.as_deref()
    {
        if let Some(arr) = json_at(json, &["spec", "containers"]).and_then(Value::as_array) {
            for c in arr {
                if let Some(img) = c.get("image").and_then(Value::as_str) {
                    images.push(img.to_owned());
                }
            }
        }
        has_pull_secret = json_at(json, &["spec", "imagePullSecrets"])
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty());

        let waterfall = compute_pod_startup_waterfall(&pod.key, json, input.events);
        if let Some(pull_phase) = waterfall
            .phases
            .iter()
            .find(|p| p.phase_name == "ImagePull")
        {
            steps.push(RcaEvidenceStep {
                step_id: "image_pull_phase".to_owned(),
                category: "startup".to_owned(),
                title: "ImagePull Startup Phase".to_owned(),
                status: if pull_phase.bottleneck {
                    RcaStepStatus::Critical
                } else {
                    RcaStepStatus::Warning
                },
                summary: format!("{}ms ({})", pull_phase.duration_ms, pull_phase.detail),
                evidence_lines: images.clone(),
                related_key: Some(pod.key.clone()),
            });
        }
    }

    let pull_events: Vec<String> = input
        .events
        .iter()
        .filter_map(|e| {
            let reason = e.get("reason").and_then(Value::as_str).unwrap_or("");
            let msg = e
                .get("message")
                .or_else(|| e.get("note"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let low = format!("{reason} {msg}").to_ascii_lowercase();
            (low.contains("image")
                || low.contains("pull")
                || low.contains("unauthorized")
                || low.contains("not found"))
            .then(|| format!("{reason}: {msg}"))
        })
        .take(5)
        .collect();

    steps.push(RcaEvidenceStep {
        step_id: "image_pull_check".to_owned(),
        category: "registry".to_owned(),
        title: "Image Reference & Pull-Secret Check".to_owned(),
        status: if !pull_events.is_empty() {
            RcaStepStatus::Critical
        } else {
            RcaStepStatus::Info
        },
        summary: format!(
            "{} image(s) inspected; imagePullSecrets configured: {}",
            images.len(),
            has_pull_secret
        ),
        evidence_lines: pull_events.iter().cloned().chain(images).collect(),
        related_key: target_key.clone(),
    });

    let joined = format!("{} {}", pull_events.join(" "), logs.join(" ")).to_ascii_lowercase();
    let (title, explanation, confidence) = if joined.contains("unauthorized")
        || joined.contains("denied")
        || joined.contains("401")
        || joined.contains("403")
    {
        (
            "Registry authentication denied during image pull",
            "Registry rejected credentials or imagePullSecrets are missing/expired for the target repository.",
            91u8,
        )
    } else if joined.contains("not found")
        || joined.contains("manifest unknown")
        || joined.contains("404")
    {
        (
            "Container image tag or digest not found in registry",
            "The referenced image tag/digest does not exist in the registry or the repository path is misspelled.",
            90u8,
        )
    } else {
        (
            "Image pull stalled or failed due to registry/network error",
            "Check node egress to the OCI registry, pull secrets, and image architecture compatibility.",
            78u8,
        )
    };

    hypotheses.push(RcaHypothesis {
        rank: 0,
        confidence_pct: confidence,
        severity: HealthLevel::Error,
        title: title.to_owned(),
        explanation: explanation.to_owned(),
        evidence_step_ids: vec!["image_pull_check".to_owned()],
        next_actions: vec![
            action(
                RcaActionKind::InspectImageLayers,
                "Inspect Image Layers",
                "Verify image manifest, arch, and registry reachability.",
                target_key.clone(),
            ),
            action(
                RcaActionKind::OpenEvents,
                "Open Pull Events",
                "Review kubelet Failed/BackOff event details.",
                target_key,
            ),
        ],
    });
}

fn run_service_dns_playbook(
    input: &RcaAnalysisInput<'_>,
    namespace: Option<&str>,
    _logs: &[String],
    steps: &mut Vec<RcaEvidenceStep>,
    hypotheses: &mut Vec<RcaHypothesis>,
) {
    if let Some(snap) = input.snapshot {
        let dns = analyze_dns_and_connectivity(snap, namespace, input.now_epoch_ms);
        let broken_svcs = dns.services_broken;
        steps.push(RcaEvidenceStep {
            step_id: "dns_probe".to_owned(),
            category: "networking".to_owned(),
            title: "CoreDNS & Service Readiness Matrix".to_owned(),
            status: if broken_svcs > 0 || dns.coredns.ready_pods == 0 {
                RcaStepStatus::Critical
            } else if dns.services_degraded > 0 {
                RcaStepStatus::Warning
            } else {
                RcaStepStatus::Pass
            },
            summary: format!(
                "CoreDNS {}/{} ready; services: {} healthy, {} degraded, {} broken",
                dns.coredns.ready_pods,
                dns.coredns.total_pods,
                dns.services_healthy,
                dns.services_degraded,
                broken_svcs
            ),
            evidence_lines: dns
                .findings
                .iter()
                .take(4)
                .map(|f| format!("[{:?}] {}: {}", f.severity, f.title, f.detail))
                .collect(),
            related_key: input.request.target.clone(),
        });

        if broken_svcs > 0 || dns.coredns.ready_pods == 0 {
            hypotheses.push(RcaHypothesis {
                rank: 0,
                confidence_pct: 90,
                severity: HealthLevel::Error,
                title: if dns.coredns.ready_pods == 0 {
                    "CoreDNS has zero ready pods (cluster DNS outage)".to_owned()
                } else {
                    format!("{broken_svcs} Service(s) have broken selectors or zero ready endpoints")
                },
                explanation: "Static DNS and Service->EndpointSlice analysis detected unreachable backend endpoints or degraded cluster DNS resolution.".to_owned(),
                evidence_step_ids: vec!["dns_probe".to_owned()],
                next_actions: vec![
                    action(RcaActionKind::OpenDnsProbe, "Open DNS Probe", "Inspect Service selector mismatches and ndots diagnostics.", input.request.target.clone()),
                    action(RcaActionKind::OpenReachability, "Open Reachability Matrix", "Verify NetworkPolicy / Cilium egress and ingress rules.", input.request.target.clone()),
                ],
            });
        }

        if let Some(ns) = namespace {
            let reach = compute_reachability(snap, ns);
            let denied = reach
                .cells
                .iter()
                .filter(|c| c.verdict == ReachabilityVerdict::Deny)
                .count();
            steps.push(RcaEvidenceStep {
                step_id: "network_reachability".to_owned(),
                category: "networking".to_owned(),
                title: "NetworkPolicy / Cilium Reachability Matrix".to_owned(),
                status: if denied > 0 {
                    RcaStepStatus::Warning
                } else {
                    RcaStepStatus::Pass
                },
                summary: format!(
                    "{} workload(s) evaluated in '{ns}'; {denied} denied path(s)",
                    reach.workloads.len()
                ),
                evidence_lines: Vec::new(),
                related_key: input.request.target.clone(),
            });
            if denied > 0 {
                hypotheses.push(RcaHypothesis {
                    rank: 0,
                    confidence_pct: 74,
                    severity: HealthLevel::Warning,
                    title: format!("{denied} workload-to-workload traffic path(s) blocked by policy"),
                    explanation: format!("Static evaluation inside namespace '{ns}' found NetworkPolicy or CiliumNetworkPolicy rules denying traffic."),
                    evidence_step_ids: vec!["network_reachability".to_owned()],
                    next_actions: vec![action(RcaActionKind::OpenReachability, "Inspect Denied Paths", "Open Reachability Matrix to inspect blocking policy names.", input.request.target.clone())],
                });
            }
        }
    } else {
        steps.push(RcaEvidenceStep {
            step_id: "dns_probe".to_owned(),
            category: "networking".to_owned(),
            title: "CoreDNS & Service Readiness Matrix".to_owned(),
            status: RcaStepStatus::Unavailable,
            summary: "No cached cluster snapshot supplied for Service/DNS matrix analysis."
                .to_owned(),
            evidence_lines: Vec::new(),
            related_key: input.request.target.clone(),
        });
    }
}

fn run_node_pressure_playbook(
    input: &RcaAnalysisInput<'_>,
    steps: &mut Vec<RcaEvidenceStep>,
    hypotheses: &mut Vec<RcaHypothesis>,
) {
    let Some(snap) = input.snapshot else {
        steps.push(RcaEvidenceStep {
            step_id: "node_conditions".to_owned(),
            category: "node".to_owned(),
            title: "Node Readiness & Pressure Conditions".to_owned(),
            status: RcaStepStatus::Unavailable,
            summary: "No cached cluster snapshot supplied for node pressure checks.".to_owned(),
            evidence_lines: Vec::new(),
            related_key: input.request.target.clone(),
        });
        return;
    };

    let mut bad_nodes = Vec::new();
    for node in resources_of_kind(snap, "Node") {
        let Some(conds) = node
            .summary_json
            .as_deref()
            .and_then(|j| json_at(j, &["status", "conditions"]))
            .and_then(Value::as_array)
        else {
            continue;
        };
        let mut issues = Vec::new();
        for c in conds {
            let t = c.get("type").and_then(Value::as_str).unwrap_or("");
            let s = c.get("status").and_then(Value::as_str).unwrap_or("");
            if (t == "Ready" && s != "True")
                || (matches!(
                    t,
                    "DiskPressure" | "MemoryPressure" | "PIDPressure" | "NetworkUnavailable"
                ) && s == "True")
            {
                issues.push(format!("{t}={s}"));
            }
        }
        if !issues.is_empty() {
            bad_nodes.push((
                node.key.clone(),
                format!("{}: {}", node.key.name, issues.join(", ")),
            ));
        }
    }

    steps.push(RcaEvidenceStep {
        step_id: "node_conditions".to_owned(),
        category: "node".to_owned(),
        title: "Node Readiness & Pressure Conditions".to_owned(),
        status: if bad_nodes.is_empty() {
            RcaStepStatus::Pass
        } else {
            RcaStepStatus::Critical
        },
        summary: format!(
            "{} node(s) reporting NotReady or active pressure",
            bad_nodes.len()
        ),
        evidence_lines: bad_nodes.iter().map(|(_, s)| s.clone()).collect(),
        related_key: bad_nodes.first().map(|(k, _)| k.clone()),
    });

    if !bad_nodes.is_empty() {
        hypotheses.push(RcaHypothesis {
            rank: 0,
            confidence_pct: 91,
            severity: HealthLevel::Error,
            title: format!("{} node(s) unhealthy or under resource pressure", bad_nodes.len()),
            explanation: "Node conditions report Ready!=True or active Disk/Memory/PID/Network pressure, which causes pod evictions and scheduling failures.".to_owned(),
            evidence_step_ids: vec!["node_conditions".to_owned()],
            next_actions: vec![
                action(RcaActionKind::OpenEvents, "Open Node Events", "Check kubelet eviction and heartbeat events.", bad_nodes.first().map(|(k, _)| k.clone())),
            ],
        });
    }
}

fn run_webhook_playbook(
    input: &RcaAnalysisInput<'_>,
    steps: &mut Vec<RcaEvidenceStep>,
    hypotheses: &mut Vec<RcaHypothesis>,
) {
    let Some(snap) = input.snapshot else {
        steps.push(RcaEvidenceStep {
            step_id: "webhook_audit".to_owned(),
            category: "admission".to_owned(),
            title: "Admission Webhook Health Audit".to_owned(),
            status: RcaStepStatus::Unavailable,
            summary: "No cached cluster snapshot supplied for admission webhook inspection."
                .to_owned(),
            evidence_lines: Vec::new(),
            related_key: input.request.target.clone(),
        });
        return;
    };

    let report = analyze_webhooks(snap, input.now_epoch_ms);
    let crit_entries: Vec<String> = report
        .entries
        .iter()
        .filter(|e| {
            matches!(
                e.risk,
                WebhookRiskLevel::Critical | WebhookRiskLevel::Warning
            )
        })
        .take(5)
        .map(|e| {
            format!(
                "[{:?}] {} (policy={}, readyEndpoints={}): {}",
                e.risk, e.webhook_name, e.failure_policy, e.ready_endpoints, e.finding
            )
        })
        .collect();

    steps.push(RcaEvidenceStep {
        step_id: "webhook_audit".to_owned(),
        category: "admission".to_owned(),
        title: "Admission Webhook Health Audit".to_owned(),
        status: if report.critical_count > 0 {
            RcaStepStatus::Critical
        } else if report.warning_count > 0 {
            RcaStepStatus::Warning
        } else {
            RcaStepStatus::Pass
        },
        summary: format!(
            "{} critical, {} warning webhook(s) across {} audited entry/entries",
            report.critical_count,
            report.warning_count,
            report.entries.len()
        ),
        evidence_lines: crit_entries,
        related_key: input.request.target.clone(),
    });

    if report.critical_count > 0 {
        hypotheses.push(RcaHypothesis {
            rank: 0,
            confidence_pct: 94,
            severity: HealthLevel::Error,
            title: format!("{} fail-closed admission webhook(s) unhealthy or unreachable", report.critical_count),
            explanation: "A Validating/MutatingWebhookConfiguration with failurePolicy: Fail has missing Service or zero ready endpoints, blocking API admissions.".to_owned(),
            evidence_step_ids: vec!["webhook_audit".to_owned()],
            next_actions: vec![
                action(RcaActionKind::OpenEvents, "Inspect Webhook Events", "Check backing webhook controller pods and endpoints.", input.request.target.clone()),
                action(RcaActionKind::OpenYamlDiff, "Review Webhook Config", "Consider switching failurePolicy to Ignore only after safety review.", input.request.target.clone()),
            ],
        });
    } else if report.warning_count > 0 {
        hypotheses.push(RcaHypothesis {
            rank: 0,
            confidence_pct: 72,
            severity: HealthLevel::Warning,
            title: format!("{} admission webhook timeout/scope warning(s) detected", report.warning_count),
            explanation: "Webhooks with elevated timeoutSeconds or broad wildcard rules can stall pod creation and upgrades.".to_owned(),
            evidence_step_ids: vec!["webhook_audit".to_owned()],
            next_actions: vec![action(RcaActionKind::OpenEvents, "Inspect Events", "Review admission timeout events.", input.request.target.clone())],
        });
    }
}

fn run_generic_playbook(
    input: &RcaAnalysisInput<'_>,
    target_pod: Option<&ResourceRecord>,
    namespace: Option<&str>,
    logs: &[String],
    steps: &mut Vec<RcaEvidenceStep>,
    hypotheses: &mut Vec<RcaHypothesis>,
) {
    run_crash_loop_playbook(input, target_pod, namespace, logs, steps, hypotheses);
    if input.snapshot.is_some() {
        run_pending_playbook(input, target_pod, namespace, steps, hypotheses);
        run_webhook_playbook(input, steps, hypotheses);
    }
}

fn append_timeline_correlation_step(
    snapshot: &ClusterSnapshot,
    namespace: Option<&str>,
    now_epoch_ms: i64,
    steps: &mut Vec<RcaEvidenceStep>,
) {
    let timeline = build_change_timeline(snapshot, namespace, 60_000);
    let cutoff = now_epoch_ms.saturating_sub(CHANGE_CORRELATION_WINDOW_MS);
    let recent_changes: Vec<String> = timeline
        .iter()
        .filter(|e| {
            e.timestamp_epoch_ms >= cutoff
                && matches!(
                    e.kind,
                    ChangeTimelineKind::Rollout
                        | ChangeTimelineKind::HelmRevision
                        | ChangeTimelineKind::ConfigChange
                )
        })
        .take(4)
        .map(|e| format!("[{:?}] {}", e.kind, e.summary))
        .collect();

    if !recent_changes.is_empty() {
        steps.push(RcaEvidenceStep {
            step_id: "recent_changes".to_owned(),
            category: "timeline".to_owned(),
            title: "Recent Rollouts & Config Changes (30m)".to_owned(),
            status: RcaStepStatus::Warning,
            summary: format!(
                "{} change(s) occurred within 30 minutes of analysis",
                recent_changes.len()
            ),
            evidence_lines: recent_changes,
            related_key: None,
        });
    }
}

fn append_log_signature_step(
    logs: &[String],
    logs_rbac_denied: bool,
    target_key: Option<ObjectKey>,
    steps: &mut Vec<RcaEvidenceStep>,
    hypotheses: &mut Vec<RcaHypothesis>,
) {
    if logs_rbac_denied {
        steps.push(RcaEvidenceStep {
            step_id: "log_signatures".to_owned(),
            category: "logs".to_owned(),
            title: "Log Signature Scan".to_owned(),
            status: RcaStepStatus::SkippedRbac,
            summary: "Skipped container log fetch due to RBAC 403 Forbidden (pods/log).".to_owned(),
            evidence_lines: Vec::new(),
            related_key: target_key,
        });
        return;
    }

    const PATTERNS: &[(&str, &str, u8, &str)] = &[
        (
            "x509:",
            "TLS certificate verification error in logs",
            87,
            "Check certificate expiry, CA bundle, and SAN matching.",
        ),
        (
            "no such host",
            "DNS resolution failure in container logs",
            85,
            "Verify Service FQDN, CoreDNS health, and ndots search path.",
        ),
        (
            "connection refused",
            "Upstream TCP connection refused",
            80,
            "Verify target service port, readiness probes, and pod listening address.",
        ),
        (
            "i/o timeout",
            "Network I/O timeout in container logs",
            79,
            "Inspect NetworkPolicy/Cilium rules, Service endpoints, and upstream latency.",
        ),
        (
            "403 forbidden",
            "Authorization 403 Forbidden in container logs",
            77,
            "Verify RBAC ServiceAccount bindings or upstream API credentials.",
        ),
        (
            "panic:",
            "Runtime panic detected in container logs",
            86,
            "Inspect stack trace in previous container logs.",
        ),
        (
            "bind: address already in use",
            "Port binding collision in container logs",
            88,
            "Check duplicate processes or conflicting hostPort/containerPort specs.",
        ),
    ];

    let mut matched = Vec::new();
    for line in logs {
        let low = line.to_ascii_lowercase();
        for &(pat, title, conf, hint) in PATTERNS {
            if low.contains(pat) && !matched.iter().any(|(p, _, _, _, _)| *p == pat) {
                matched.push((pat, title, conf, hint, line.clone()));
            }
        }
    }

    steps.push(RcaEvidenceStep {
        step_id: "log_signatures".to_owned(),
        category: "logs".to_owned(),
        title: "Log Signature Scan".to_owned(),
        status: if matched.is_empty() {
            if logs.is_empty() {
                RcaStepStatus::Unavailable
            } else {
                RcaStepStatus::Pass
            }
        } else {
            RcaStepStatus::Warning
        },
        summary: if logs.is_empty() {
            "No container log lines supplied.".to_owned()
        } else {
            format!(
                "Scanned {} redacted log line(s); {} known fault signature(s) matched.",
                logs.len(),
                matched.len()
            )
        },
        evidence_lines: matched.iter().map(|(_, _, _, _, l)| l.clone()).collect(),
        related_key: target_key.clone(),
    });

    for (_, title, confidence_pct, hint, _) in matched {
        hypotheses.push(RcaHypothesis {
            rank: 0,
            confidence_pct,
            severity: HealthLevel::Error,
            title: title.to_owned(),
            explanation: hint.to_owned(),
            evidence_step_ids: vec!["log_signatures".to_owned()],
            next_actions: vec![action(
                RcaActionKind::OpenLogs,
                "Open Container Logs",
                "Inspect surrounding redacted log context.",
                target_key.clone(),
            )],
        });
    }
}

fn find_record<'a>(snapshot: &'a ClusterSnapshot, key: &ObjectKey) -> Option<&'a ResourceRecord> {
    snapshot
        .resources_by_kind
        .values()
        .flat_map(|v| v.iter())
        .find(|r| {
            (!key.uid.as_str().is_empty() && r.key.uid == key.uid)
                || (r.key.kind.kind.eq_ignore_ascii_case(&key.kind.kind)
                    && r.key.name == key.name
                    && r.key.namespace == key.namespace)
        })
}

fn find_worst_pod_in_namespace<'a>(
    snapshot: &'a ClusterSnapshot,
    namespace: Option<&str>,
    name_prefix: Option<&str>,
) -> Option<&'a ResourceRecord> {
    resources_of_kind(snapshot, "Pod")
        .into_iter()
        .filter(|p| namespace.is_none_or(|ns| p.key.namespace.as_deref() == Some(ns)))
        .filter(|p| name_prefix.is_none_or(|pref| p.key.name.starts_with(pref)))
        .max_by_key(|p| {
            let sev = match p.health {
                HealthLevel::Error => 4u8,
                HealthLevel::Warning => 3,
                HealthLevel::Pending => 2,
                HealthLevel::Unknown => 1,
                HealthLevel::Healthy => 0,
            };
            (sev, p.restarts.unwrap_or(0))
        })
}

fn action(
    kind: RcaActionKind,
    label: &str,
    detail: &str,
    target: Option<ObjectKey>,
) -> RcaNextAction {
    RcaNextAction {
        kind,
        label: label.to_owned(),
        detail: detail.to_owned(),
        target,
    }
}

/// Scrubs secrets across a multi-line log slice as a single document so PEM private key blocks
/// spanning multiple lines are completely stripped.
fn redact_log_slice(lines: &[String]) -> Vec<String> {
    if lines.is_empty() {
        return Vec::new();
    }
    let joined = lines.join("\n");
    redact_bundle_text(&joined)
        .lines()
        .map(str::to_owned)
        .collect()
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| haystack.contains(n))
}

const fn playbook_slug(kind: RcaPlaybookKind) -> &'static str {
    match kind {
        RcaPlaybookKind::AutoDetect => "auto_detect",
        RcaPlaybookKind::CrashLoopAndOom => "crash_loop_and_oom",
        RcaPlaybookKind::PendingAndScheduling => "pending_and_scheduling",
        RcaPlaybookKind::ImagePullFailure => "image_pull_failure",
        RcaPlaybookKind::ServiceUnreachableAndDns => "service_unreachable_and_dns",
        RcaPlaybookKind::NodeNotReadyAndPressure => "node_not_ready_and_pressure",
        RcaPlaybookKind::AdmissionWebhookFailure => "admission_webhook_failure",
        RcaPlaybookKind::GenericWorkloadTriage => "generic_workload_triage",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::{ClusterId, ResourceKindRef, ResourceUid};
    use serde_json::json;

    #[test]
    fn autodetect_ignores_bare_node_substring_and_json_scrubs_titles_and_actions() {
        let req = RcaPlaybookRequest {
            cluster_id: ClusterId::new("c1"),
            playbook: RcaPlaybookKind::AutoDetect,
            target: Some(ObjectKey {
                cluster_id: ClusterId::new("c1"),
                kind: ResourceKindRef::service(),
                namespace: Some("app".to_owned()),
                name: "nodejs-api".to_owned(),
                uid: ResourceUid::new("svc-1"),
            }),
            ..RcaPlaybookRequest::default()
        };
        let events = vec![json!({
            "reason": "Scheduled",
            "message": "Successfully assigned app/nodejs-api to worker-node-1"
        })];
        let dossier = run_rca_playbook(&RcaAnalysisInput {
            request: req,
            events: &events,
            ..RcaAnalysisInput::default()
        });
        assert_eq!(
            dossier.resolved_playbook,
            RcaPlaybookKind::ServiceUnreachableAndDns
        );

        let mut dirty = dossier;
        dirty.steps[0].title =
            "Check -----BEGIN PRIVATE KEY-----\nSECRETBODY\n-----END PRIVATE KEY-----".to_owned();
        dirty.hypotheses[0].next_actions[0].label = "Use Bearer sk-secret-123456".to_owned();
        dirty.hypotheses[0].next_actions[0].detail = "token=verysecretvalue".to_owned();
        let json = render_rca_dossier_json(&dirty).expect("valid json");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("json stays valid");
        assert!(parsed.is_object());
        assert!(!json.contains("SECRETBODY"));
        assert!(!json.contains("sk-secret-123456"));
        assert!(!json.contains("verysecretvalue"));
    }
}

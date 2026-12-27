//! Pure in-memory AI Diagnostic Bundle builder (`clustivo-analysis`, Layer 1).
//!
//! Zero `tokio`, zero filesystem/network I/O. Assembles a token-budgeted, strictly secret-redacted
//! troubleshooting context from cached [`ClusterSnapshot`] state:
//! - Cluster header (`cluster_id`, `k8s_version`, environment, read-only state, control-plane checks)
//! - Target object summary (specs, probes, container resources, env var names/refs — NEVER literal values)
//! - Deterministic [`PodTriageCard`] (`triage.rs`)
//! - Owner chain (`Pod -> ReplicaSet -> Deployment` / `Job -> CronJob`) & directly related refs
//!   (`Service` with 0-endpoint callout, `Ingress`, `PVC`, `ConfigMap`, `Secret` key names ONLY)
//! - Correlated Warning events (deduplicated with counts)
//! - Current & previous crash log tails (prioritizing ERROR/FATAL/panic lines, secret-scrubbed)
//! - Popeye-style [`SanitizerFinding`] hits matching the target (`sanitizer.rs`)

use std::collections::{BTreeMap, HashSet};

use clustivo_types::{
    AiDiagnosticBundle, AppErrorLogEntry, ClusterSnapshot, ControlPlaneComponentStatus, ObjectKey,
    PodTriageCard, ResourceRecord, SanitizerFinding,
};
use serde_json::Value;

use crate::helpers::{json_at, json_str, owner_ref_tuples, resources_of_kind};
use crate::sanitizer::run_sanitizer;
use crate::triage::triage_pod_with_events;

/// Default byte budget for a diagnostic bundle (~3,000 tokens).
pub const DEFAULT_DIAGNOSTIC_BUNDLE_MAX_BYTES: usize = 12_288;

/// Redaction placeholder used consistently across diagnostic bundles.
pub const BUNDLE_REDACTED_MARKER: &str = "[REDACTED]";

/// Input parameters for [`build_diagnostic_bundle`].
#[derive(Clone, Debug)]
pub struct DiagnosticBundleInput<'a> {
    pub snapshot: &'a ClusterSnapshot,
    pub target: Option<&'a ObjectKey>,
    pub environment_label: Option<&'a str>,
    pub current_logs: &'a [String],
    pub previous_logs: &'a [String],
    pub allowed_namespaces: &'a [String],
    pub max_bytes: usize,
    pub now_epoch_ms: i64,
}

impl<'a> DiagnosticBundleInput<'a> {
    #[must_use]
    pub fn new(snapshot: &'a ClusterSnapshot, now_epoch_ms: i64) -> Self {
        Self {
            snapshot,
            target: None,
            environment_label: None,
            current_logs: &[],
            previous_logs: &[],
            allowed_namespaces: &[],
            max_bytes: DEFAULT_DIAGNOSTIC_BUNDLE_MAX_BYTES,
            now_epoch_ms,
        }
    }
}

/// Builds a pure in-memory, token-budgeted, secret-redacted [`AiDiagnosticBundle`].
#[must_use]
pub fn build_diagnostic_bundle(input: &DiagnosticBundleInput<'_>) -> AiDiagnosticBundle {
    let snap = input.snapshot;
    let max_bytes = input.max_bytes.max(512);
    let environment = input
        .environment_label
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Standard")
        .to_owned();

    let target_allowed = input.target.is_none_or(|key| {
        namespace_allowed_for_bundle(key.namespace.as_deref(), input.allowed_namespaces)
    });

    let target_rec = if target_allowed {
        input
            .target
            .and_then(|key| find_record_in_snapshot(snap, key))
    } else {
        None
    };

    let mut sections: Vec<(String, String)> = Vec::new();

    // 1. Cluster Header (highest priority)
    let mut header_lines = vec![
        format!("- cluster_id: `{}`", snap.cluster_id.0),
        format!(
            "- k8s_version: `{}`",
            snap.server_version.as_deref().unwrap_or("unknown")
        ),
        format!("- environment: `{environment}`"),
        format!("- read_only: `{}`", snap.read_only),
    ];
    if let Some(cp) = &snap.control_plane {
        if !cp.failing_checks.is_empty() {
            header_lines.push(format!(
                "- control_plane_failing_checks: {}",
                cp.failing_checks.join(", ")
            ));
        }
        let degraded: Vec<String> = cp
            .components
            .iter()
            .filter(|c| {
                matches!(
                    c.status,
                    ControlPlaneComponentStatus::Degraded | ControlPlaneComponentStatus::Unhealthy
                )
            })
            .map(|c| format!("{} ({:?})", c.name, c.status))
            .collect();
        if !degraded.is_empty() {
            header_lines.push(format!("- degraded_components: {}", degraded.join(", ")));
        }
    }
    sections.push(("Cluster Context".to_owned(), header_lines.join("\n")));

    // 2. Target Object Summary
    let target_summary = if let Some(key) = input.target {
        if !target_allowed {
            let msg = format!(
                "Target `{}` excluded by `allowed_namespaces` policy.",
                key.display_qualified()
            );
            sections.push(("Target Resource".to_owned(), msg.clone()));
            Some(msg)
        } else if let Some(rec) = target_rec {
            let rendered = format_target_summary(rec);
            sections.push(("Target Resource".to_owned(), rendered.clone()));
            Some(rendered)
        } else {
            let msg = format!(
                "{} `{}` (namespace: {}) — not present in cached snapshot.",
                key.kind.kind,
                key.name,
                key.namespace.as_deref().unwrap_or("cluster-scoped")
            );
            sections.push(("Target Resource".to_owned(), msg.clone()));
            Some(msg)
        }
    } else {
        None
    };

    // Collect correlated events for target & owner chain
    let owner_chain_recs = target_rec
        .map(|rec| resolve_owner_chain(snap, rec, input.allowed_namespaces))
        .unwrap_or_default();
    let owner_chain: Vec<String> = owner_chain_recs
        .iter()
        .map(|r| {
            format!(
                "{}/{} ({})",
                r.key.kind.kind,
                r.key.name,
                if r.status_phase.is_empty() {
                    format!("{:?}", r.health)
                } else {
                    r.status_phase.clone()
                }
            )
        })
        .collect();

    let warning_events = collect_correlated_events(
        snap,
        target_rec,
        &owner_chain_recs,
        input.allowed_namespaces,
    );

    // 3. Deterministic Pod Triage Card
    let event_records = resources_of_kind(snap, "Event");
    let triage: Option<PodTriageCard> = target_rec.and_then(|rec| {
        if rec.key.kind.kind.eq_ignore_ascii_case("Pod") {
            triage_pod_with_events(rec, &event_records)
        } else {
            // For a workload (Deployment/RS/StatefulSet/DaemonSet/Job), triage the worst failing child Pod.
            find_worst_child_pod(snap, rec, input.allowed_namespaces)
                .and_then(|pod| triage_pod_with_events(pod, &event_records))
        }
    });
    if let Some(ref card) = triage {
        let mut lines = vec![
            format!("- cause: `{:?}`", card.cause),
            format!("- headline: {}", redact_bundle_text(&card.headline)),
            format!("- explanation: {}", redact_bundle_text(&card.explanation)),
        ];
        if let Some(code) = card.exit_code {
            lines.push(format!("- exit_code: `{code}`"));
        }
        if let Some(ref cname) = card.container_name {
            lines.push(format!("- container: `{cname}`"));
        }
        if !card.suggested_actions.is_empty() {
            lines.push(format!(
                "- suggested_actions: {}",
                card.suggested_actions.join("; ")
            ));
        }
        sections.push(("Deterministic Triage".to_owned(), lines.join("\n")));
    }

    // 4. Correlated Warning Events
    if !warning_events.is_empty() {
        let event_md = warning_events
            .iter()
            .take(16)
            .map(|e| format!("- {}", redact_bundle_text(e)))
            .collect::<Vec<_>>()
            .join("\n");
        sections.push(("Correlated Warning Events".to_owned(), event_md));
    }

    // 5. Previous Crash Logs (higher priority than current logs during crashloops)
    let previous_logs = select_and_redact_logs(input.previous_logs, 40);
    if !previous_logs.is_empty() {
        sections.push((
            "Previous Container Crash Logs".to_owned(),
            format!("```text\n{}\n```", previous_logs.join("\n")),
        ));
    }

    // 6. Owner Chain & Related Refs
    let related_refs = target_rec
        .map(|rec| collect_related_refs(snap, rec, input.allowed_namespaces))
        .unwrap_or_default();
    if !owner_chain.is_empty() || !related_refs.is_empty() {
        let mut lines = Vec::new();
        if !owner_chain.is_empty() {
            lines.push(format!("- owner_chain: {}", owner_chain.join(" -> ")));
        }
        for r in related_refs.iter().take(20) {
            lines.push(format!("- related: {}", redact_bundle_text(r)));
        }
        sections.push((
            "Owner Chain & Related Resources".to_owned(),
            lines.join("\n"),
        ));
    }

    // 7. Current Logs Tail
    let current_logs = select_and_redact_logs(input.current_logs, 50);
    if !current_logs.is_empty() {
        sections.push((
            "Recent Container Logs".to_owned(),
            format!("```text\n{}\n```", current_logs.join("\n")),
        ));
    }

    // 8. Sanitizer Findings
    let sanitizer_report = run_sanitizer(snap, input.now_epoch_ms);
    let sanitizer_findings: Vec<SanitizerFinding> = sanitizer_report
        .findings
        .into_iter()
        .filter(|f| {
            namespace_allowed_for_bundle(f.target.namespace.as_deref(), input.allowed_namespaces)
        })
        .filter(|f| match target_rec {
            Some(rec) => {
                f.target.uid == rec.key.uid
                    || (f.target.name == rec.key.name && f.target.namespace == rec.key.namespace)
                    || owner_chain_recs
                        .iter()
                        .any(|o| o.key.uid == f.target.uid || o.key.name == f.target.name)
            }
            None => true,
        })
        .take(15)
        .collect();

    if !sanitizer_findings.is_empty() {
        let lines: Vec<String> = sanitizer_findings
            .iter()
            .map(|f| {
                format!(
                    "- [{}] ({:?}) `{}`: {} — {}",
                    f.rule_id,
                    f.severity,
                    f.target.display_qualified(),
                    redact_bundle_text(&f.message),
                    redact_bundle_text(&f.remediation)
                )
            })
            .collect();
        sections.push((
            format!(
                "Sanitizer Findings (cluster score {}/100, grade {})",
                sanitizer_report.score, sanitizer_report.grade
            ),
            lines.join("\n"),
        ));
    }

    // 8b. GitOps provenance, SSA/dual-owner drift, PolicyReports, and Node pressure context.
    if let Some(rec) = target_rec {
        let prov = crate::gitops_trace::trace_gitops_provenance(
            snap,
            &rec.key,
            rec.summary_json.as_deref(),
        );
        if !prov.unmanaged
            && let Some(ref rk) = prov.reconciler_key
        {
            sections.push((
                "GitOps Provenance".to_owned(),
                format!(
                    "- tool: `{:?}`\n- reconciler: `{}` `{}` (ns: `{}`)\n- source: `{}`\n- revision: `{}`",
                    prov.tool,
                    rk.kind.kind,
                    rk.name,
                    rk.namespace.as_deref().unwrap_or("_cluster"),
                    prov.source_label.as_deref().unwrap_or("unknown"),
                    prov.revision.as_deref().unwrap_or("unknown")
                ),
            ));
        }
        if let Some(raw) = rec.summary_json.as_deref()
            && raw
                .pointer("/metadata/managedFields")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
        {
            let blame = crate::blame::compute_yaml_blame(&rec.key, raw);
            if !blame.conflict_paths.is_empty() {
                let mgrs = crate::blame::summarize_gitops_drift_managers(&blame);
                let sample: Vec<&str> = blame
                    .conflict_paths
                    .iter()
                    .take(8)
                    .map(String::as_str)
                    .collect();
                sections.push((
                    "Field Ownership Drift (managedFields)".to_owned(),
                    format!(
                        "- conflicting_paths ({}): `{}`\n- drift_managers: `{}`",
                        blame.conflict_paths.len(),
                        sample.join("`, `"),
                        mgrs.join("`, `")
                    ),
                ));
            }
        }
        if let Some(node_name) = rec.node_name.as_deref()
            && let Some(node_rec) = resources_of_kind(snap, "Node")
                .into_iter()
                .find(|n| n.key.name == node_name)
            && let Some(conds) = node_rec
                .summary_json
                .as_deref()
                .and_then(|j| json_at(j, &["status", "conditions"]))
                .and_then(Value::as_array)
        {
            let bad: Vec<String> = conds
                .iter()
                .filter_map(|c| {
                    let t = c.get("type").and_then(Value::as_str)?;
                    let s = c.get("status").and_then(Value::as_str)?;
                    let is_bad = (t == "Ready" && s != "True")
                        || (matches!(
                            t,
                            "DiskPressure"
                                | "MemoryPressure"
                                | "PIDPressure"
                                | "NetworkUnavailable"
                        ) && s == "True");
                    is_bad.then(|| format!("{t}={s}"))
                })
                .collect();
            if !bad.is_empty() {
                sections.push((
                    "Node Pressure".to_owned(),
                    format!("- node `{node_name}` conditions: {}", bad.join(", ")),
                ));
            }
        }
        let policy_summary = crate::policy_reports::parse_policy_reports_in_namespace(
            snap,
            &[],
            rec.key.namespace.as_deref(),
            input.now_epoch_ms,
        );
        let matching_policy: Vec<String> = policy_summary
            .findings
            .iter()
            .filter(|f| {
                f.target
                    .as_ref()
                    .is_some_and(|t| t.name == rec.key.name && t.namespace == rec.key.namespace)
            })
            .take(8)
            .map(|f| {
                format!(
                    "- [{:?}] `{}`: {}",
                    f.severity,
                    f.policy,
                    redact_bundle_text(&f.message)
                )
            })
            .collect();
        if !matching_policy.is_empty() {
            sections.push(("Policy Reports".to_owned(), matching_policy.join("\n")));
        }
    }

    // Assemble Markdown strictly within `max_bytes`, preserving priority order.
    let (rendered_markdown, truncated) = assemble_budgeted_markdown(&sections, max_bytes);
    let rendered_markdown = redact_bundle_text(&rendered_markdown);
    let byte_len = rendered_markdown.len();

    AiDiagnosticBundle {
        cluster_id: snap.cluster_id.clone(),
        k8s_version: snap.server_version.clone(),
        environment,
        read_only: snap.read_only,
        target_summary,
        triage,
        owner_chain,
        related_refs,
        warning_events,
        current_logs,
        previous_logs,
        sanitizer_findings,
        rendered_markdown,
        byte_len,
        truncated,
        secrets_redacted: true,
    }
}

/// Estimates approximate LLM token count for a diagnostic bundle (~4 bytes per token).
#[must_use]
pub const fn estimate_bundle_tokens(bundle: &AiDiagnosticBundle) -> usize {
    bundle.byte_len.div_ceil(4)
}

/// Counts how many [`BUNDLE_REDACTED_MARKER`] placeholders appear in the rendered bundle.
#[must_use]
pub fn count_bundle_redactions(bundle: &AiDiagnosticBundle) -> usize {
    bundle
        .rendered_markdown
        .matches(BUNDLE_REDACTED_MARKER)
        .count()
}

/// Builds a strictly redacted diagnostic prompt for an in-app Clustivo [`AppErrorLogEntry`]
/// (`ActiveView::ErrorLogs`), never leaking unrelated cluster payloads or credentials.
#[must_use]
pub fn build_error_log_diagnostic_bundle(entry: &AppErrorLogEntry) -> String {
    let mut lines = vec![
        "Explain this Clustivo application error and suggest concrete troubleshooting steps."
            .to_owned(),
        String::new(),
        "### Application Error Context".to_owned(),
        format!("- source: `{:?}`", entry.source),
        format!("- severity: `{:?}`", entry.severity),
        format!("- target: `{}`", redact_bundle_text(&entry.target)),
    ];
    if let Some(ref sid) = entry.session_id {
        lines.push(format!("- session_id: `{}`", redact_bundle_text(sid)));
    }
    if let Some(ref ver) = entry.app_version {
        lines.push(format!("- version: `{}`", redact_bundle_text(ver)));
    }
    if let Some(ref cid) = entry.cluster_id {
        lines.push(format!("- cluster_id: `{}`", redact_bundle_text(&cid.0)));
    }
    if let Some(ref kind) = entry.error_kind {
        lines.push(format!("- error_kind: `{kind:?}`"));
    }
    if let Some(ref code) = entry.error_code
        && !code.trim().is_empty()
    {
        lines.push(format!("- error_code: `{}`", redact_bundle_text(code)));
    }
    if !entry.span_trace.is_empty() {
        lines.push(format!(
            "- span_trace: {}",
            redact_bundle_text(&entry.span_trace.join(" -> "))
        ));
    }
    lines.push(format!("- message: {}", redact_bundle_text(&entry.message)));
    if let Some(ref detail) = entry.detail
        && !detail.trim().is_empty()
    {
        let snippet: String = detail.chars().take(1_500).collect();
        lines.push(format!(
            "\n### Redacted Detail / Trace\n```text\n{}\n```",
            redact_bundle_text(&snippet)
        ));
    }
    redact_bundle_text(&lines.join("\n"))
}

fn namespace_allowed_for_bundle(ns: Option<&str>, allowed_namespaces: &[String]) -> bool {
    if allowed_namespaces.is_empty() {
        return true;
    }
    match ns {
        Some(n) => allowed_namespaces.iter().any(|a| a == n),
        None => true,
    }
}

fn find_record_in_snapshot<'a>(
    snap: &'a ClusterSnapshot,
    key: &ObjectKey,
) -> Option<&'a ResourceRecord> {
    if let Some(rows) = snap.resources_by_kind.get(&key.kind.canonical_key())
        && let Some(found) = rows.iter().find(|r| {
            r.key.uid == key.uid || (r.key.name == key.name && r.key.namespace == key.namespace)
        })
    {
        return Some(found);
    }
    snap.resources_by_kind
        .values()
        .flat_map(|v| v.iter())
        .find(|r| {
            r.key.kind.kind.eq_ignore_ascii_case(&key.kind.kind)
                && r.key.name == key.name
                && (key.namespace.is_none() || r.key.namespace == key.namespace)
        })
}

fn format_target_summary(rec: &ResourceRecord) -> String {
    let mut lines = vec![
        format!(
            "- object: `{} {}` (namespace: `{}`)",
            rec.key.kind.kind,
            rec.key.name,
            rec.key.namespace.as_deref().unwrap_or("cluster-scoped")
        ),
        format!(
            "- status: `{}` (health: `{:?}`)",
            if rec.status_phase.is_empty() {
                "Unknown"
            } else {
                &rec.status_phase
            },
            rec.health
        ),
    ];
    if let Some((ready, total)) = rec.ready_ratio {
        lines.push(format!("- ready: `{ready}/{total}`"));
    }
    if let Some(restarts) = rec.restarts {
        lines.push(format!("- restarts: `{restarts}`"));
    }
    if let Some(ref node) = rec.node_name {
        lines.push(format!("- node: `{node}`"));
    }
    if !rec.labels.is_empty() {
        let lbls: Vec<String> = rec
            .labels
            .iter()
            .take(12)
            .map(|(k, v)| format!("{k}={}", redact_bundle_text(v)))
            .collect();
        lines.push(format!("- labels: {}", lbls.join(", ")));
    }
    // Filter out huge/noisy annotations like `last-applied-configuration`
    let safe_annos: Vec<String> = rec
        .annotations
        .iter()
        .filter(|(k, _)| {
            !k.contains("last-applied-configuration")
                && !k.to_ascii_lowercase().contains("token")
                && !k.to_ascii_lowercase().contains("secret")
        })
        .take(8)
        .map(|(k, v)| {
            let trimmed: String = v.chars().take(120).collect();
            format!("{k}={}", redact_bundle_text(&trimmed))
        })
        .collect();
    if !safe_annos.is_empty() {
        lines.push(format!("- annotations: {}", safe_annos.join(", ")));
    }

    if let Some(json) = rec.summary_json.as_ref() {
        if rec.key.kind.kind.eq_ignore_ascii_case("Secret") {
            let keys = extract_secret_key_names(json);
            lines.push(format!(
                "- secret_keys (values redacted): {}",
                if keys.is_empty() {
                    "(none)".to_owned()
                } else {
                    keys.join(", ")
                }
            ));
        } else {
            append_container_summaries(json, &mut lines);
            append_conditions_summary(json, &mut lines);
        }
    }

    lines.join("\n")
}

fn extract_secret_key_names(json: &Value) -> Vec<String> {
    let mut keys = Vec::new();
    for field in ["data", "stringData"] {
        if let Some(map) = json.get(field).and_then(Value::as_object) {
            for k in map.keys() {
                if !keys.contains(k) {
                    keys.push(k.clone());
                }
            }
        }
    }
    keys.sort();
    keys
}

fn append_container_summaries(json: &Value, lines: &mut Vec<String>) {
    let spec_containers = json_at(json, &["spec", "containers"])
        .or_else(|| json_at(json, &["spec", "template", "spec", "containers"]))
        .and_then(Value::as_array);
    let Some(containers) = spec_containers else {
        return;
    };

    for c in containers.iter().take(8) {
        let name = c.get("name").and_then(Value::as_str).unwrap_or("container");
        let image = c
            .get("image")
            .and_then(Value::as_str)
            .unwrap_or("<unknown>");
        let mut details = vec![format!("image={image}")];

        if let Some(reqs) = json_at(c, &["resources", "requests"]).and_then(Value::as_object) {
            let r: Vec<String> = reqs
                .iter()
                .map(|(k, v)| format!("{k}:{}", v.as_str().unwrap_or("")))
                .collect();
            if !r.is_empty() {
                details.push(format!("req=[{}]", r.join(",")));
            }
        }
        if let Some(lims) = json_at(c, &["resources", "limits"]).and_then(Value::as_object) {
            let l: Vec<String> = lims
                .iter()
                .map(|(k, v)| format!("{k}:{}", v.as_str().unwrap_or("")))
                .collect();
            if !l.is_empty() {
                details.push(format!("lim=[{}]", l.join(",")));
            }
        }
        if c.get("livenessProbe").is_some() {
            details.push("livenessProbe=set".to_owned());
        }
        if c.get("readinessProbe").is_some() {
            details.push("readinessProbe=set".to_owned());
        }
        // Env var names and valueFrom sources ONLY — NEVER copy literal `value`!
        if let Some(envs) = c.get("env").and_then(Value::as_array) {
            let env_names: Vec<String> = envs
                .iter()
                .take(15)
                .filter_map(|e| {
                    let ename = e.get("name").and_then(Value::as_str)?;
                    if let Some(sref) = json_at(e, &["valueFrom", "secretKeyRef"]) {
                        let sname = sref.get("name").and_then(Value::as_str).unwrap_or("?");
                        let skey = sref.get("key").and_then(Value::as_str).unwrap_or("?");
                        Some(format!("{ename}<-secret:{sname}/{skey}"))
                    } else if let Some(cref) = json_at(e, &["valueFrom", "configMapKeyRef"]) {
                        let cname = cref.get("name").and_then(Value::as_str).unwrap_or("?");
                        let ckey = cref.get("key").and_then(Value::as_str).unwrap_or("?");
                        Some(format!("{ename}<-cm:{cname}/{ckey}"))
                    } else {
                        Some(format!("{ename}=[literal-redacted]"))
                    }
                })
                .collect();
            if !env_names.is_empty() {
                details.push(format!("env=[{}]", env_names.join(", ")));
            }
        }
        lines.push(format!("- container `{name}`: {}", details.join(" | ")));
    }
}

fn append_conditions_summary(json: &Value, lines: &mut Vec<String>) {
    if let Some(conds) = json_at(json, &["status", "conditions"]).and_then(Value::as_array) {
        let interesting: Vec<String> = conds
            .iter()
            .filter_map(|c| {
                let ctype = c.get("type").and_then(Value::as_str)?;
                let status = c.get("status").and_then(Value::as_str).unwrap_or("?");
                let reason = c.get("reason").and_then(Value::as_str).unwrap_or("");
                let msg = c.get("message").and_then(Value::as_str).unwrap_or("");
                if status == "False" || !reason.is_empty() {
                    let short_msg: String = msg.chars().take(120).collect();
                    Some(format!(
                        "{ctype}={status}{}{}",
                        if reason.is_empty() {
                            String::new()
                        } else {
                            format!(" ({reason})")
                        },
                        if short_msg.is_empty() {
                            String::new()
                        } else {
                            format!(": {}", redact_bundle_text(&short_msg))
                        }
                    ))
                } else {
                    None
                }
            })
            .take(6)
            .collect();
        if !interesting.is_empty() {
            lines.push(format!("- conditions: {}", interesting.join("; ")));
        }
    }
}

fn resolve_owner_chain<'a>(
    snap: &'a ClusterSnapshot,
    start: &'a ResourceRecord,
    allowed_namespaces: &[String],
) -> Vec<&'a ResourceRecord> {
    let mut chain = vec![start];
    let mut visited: HashSet<String> = HashSet::new();
    visited.insert(start.key.uid.0.clone());

    let mut current = start;
    for _ in 0..8 {
        let mut next: Option<&'a ResourceRecord> = None;

        // First match by owner_uids
        for owner_uid in &current.owner_uids {
            if visited.contains(&owner_uid.0) {
                continue;
            }
            if let Some(found) = snap
                .resources_by_kind
                .values()
                .flat_map(|v| v.iter())
                .find(|r| r.key.uid == *owner_uid)
                && namespace_allowed_for_bundle(found.key.namespace.as_deref(), allowed_namespaces)
            {
                next = Some(found);
                break;
            }
        }

        // Fallback to metadata.ownerReferences (kind + name in same namespace)
        if next.is_none() {
            for (okind, oname, ouid) in owner_ref_tuples(current) {
                if !ouid.is_empty() && visited.contains(&ouid) {
                    continue;
                }
                if let Some(found) =
                    snap.resources_by_kind
                        .values()
                        .flat_map(|v| v.iter())
                        .find(|r| {
                            r.key.kind.kind.eq_ignore_ascii_case(&okind)
                                && r.key.name == oname
                                && r.key.namespace == current.key.namespace
                        })
                    && namespace_allowed_for_bundle(
                        found.key.namespace.as_deref(),
                        allowed_namespaces,
                    )
                {
                    next = Some(found);
                    break;
                }
            }
        }

        let Some(owner) = next else {
            break;
        };
        visited.insert(owner.key.uid.0.clone());
        chain.push(owner);
        current = owner;
    }

    chain
}

fn find_worst_child_pod<'a>(
    snap: &'a ClusterSnapshot,
    workload: &ResourceRecord,
    allowed_namespaces: &[String],
) -> Option<&'a ResourceRecord> {
    let pods = resources_of_kind(snap, "Pod");
    let ns = workload.key.namespace.as_deref();
    let rs_uids: HashSet<&str> = resources_of_kind(snap, "ReplicaSet")
        .into_iter()
        .filter(|rs| {
            rs.key.namespace.as_deref() == ns
                && (rs.owner_uids.iter().any(|u| u == &workload.key.uid)
                    || owner_ref_tuples(rs)
                        .iter()
                        .any(|(_, n, _)| n == &workload.key.name))
        })
        .map(|rs| rs.key.uid.0.as_str())
        .collect();

    let mut matching: Vec<&'a ResourceRecord> = pods
        .into_iter()
        .filter(|p| {
            p.key.namespace.as_deref() == ns
                && namespace_allowed_for_bundle(p.key.namespace.as_deref(), allowed_namespaces)
                && (p
                    .owner_uids
                    .iter()
                    .any(|u| u == &workload.key.uid || rs_uids.contains(u.0.as_str()))
                    || owner_ref_tuples(p)
                        .iter()
                        .any(|(_, n, _)| n == &workload.key.name))
        })
        .collect();

    matching.sort_by_key(|p| match p.health {
        clustivo_types::HealthLevel::Error => 0,
        clustivo_types::HealthLevel::Warning => 1,
        clustivo_types::HealthLevel::Pending => 2,
        clustivo_types::HealthLevel::Unknown => 3,
        clustivo_types::HealthLevel::Healthy => 4,
    });
    matching.into_iter().next()
}

fn collect_correlated_events(
    snap: &ClusterSnapshot,
    target: Option<&ResourceRecord>,
    owner_chain: &[&ResourceRecord],
    allowed_namespaces: &[String],
) -> Vec<String> {
    let events = resources_of_kind(snap, "Event");
    let relevant_names: HashSet<&str> = target
        .into_iter()
        .chain(owner_chain.iter().copied())
        .map(|r| r.key.name.as_str())
        .collect();
    let target_ns = target.and_then(|r| r.key.namespace.as_deref());

    let mut grouped: BTreeMap<(bool, String), u64> = BTreeMap::new();
    for ev in events {
        if !namespace_allowed_for_bundle(ev.key.namespace.as_deref(), allowed_namespaces) {
            continue;
        }
        if let Some(ns) = target_ns
            && ev.key.namespace.as_deref() != Some(ns)
        {
            continue;
        }
        let Some(json) = ev.summary_json.as_ref() else {
            continue;
        };
        let involved_name = json_str(json, &["involvedObject", "name"])
            .or_else(|| json_str(json, &["regarding", "name"]))
            .unwrap_or("");
        if !relevant_names.is_empty() && !relevant_names.contains(involved_name) {
            continue;
        }
        let ev_type = json_str(json, &["type"]).unwrap_or("Normal");
        let reason = json_str(json, &["reason"]).unwrap_or("Event");
        let message = json_str(json, &["message"])
            .or_else(|| json_str(json, &["note"]))
            .unwrap_or("");
        let count = json
            .get("count")
            .and_then(Value::as_u64)
            .unwrap_or(1)
            .max(1);
        let is_warning = ev_type.eq_ignore_ascii_case("Warning");
        // Keep all Warning events; include Normal events only when target is explicitly scoped.
        if !is_warning && target.is_none() {
            continue;
        }
        let label = format!(
            "[{ev_type}] {involved_name} {reason}: {}",
            redact_bundle_text(message)
        );
        // Sort key: `!is_warning` puts Warnings (`false`) before Normals (`true`).
        *grouped.entry((!is_warning, label)).or_insert(0) += count;
    }

    grouped
        .into_iter()
        .map(|((_, label), count)| {
            if count > 1 {
                format!("{label} (x{count})")
            } else {
                label
            }
        })
        .collect()
}

fn collect_related_refs(
    snap: &ClusterSnapshot,
    target: &ResourceRecord,
    allowed_namespaces: &[String],
) -> Vec<String> {
    let mut out = Vec::new();
    let ns = target.key.namespace.as_deref();

    // 1. Matching Services in the same namespace (highlight 0 ready endpoints!)
    for svc in resources_of_kind(snap, "Service") {
        if svc.key.namespace.as_deref() != ns
            || !namespace_allowed_for_bundle(svc.key.namespace.as_deref(), allowed_namespaces)
        {
            continue;
        }
        if let Some(sel) = svc
            .summary_json
            .as_ref()
            .and_then(|j| json_at(j, &["spec", "selector"]))
            .and_then(Value::as_object)
            && !sel.is_empty()
            && sel.iter().all(|(k, v)| {
                v.as_str()
                    .is_some_and(|val| target.labels.get(k).map(String::as_str) == Some(val))
            })
        {
            let ep_note = match svc.ready_ratio {
                Some((0, _)) => " [WARNING: 0 ready endpoints!]".to_owned(),
                Some((r, t)) => format!(" (endpoints {r}/{t})"),
                None => String::new(),
            };
            out.push(format!("Service/{}{ep_note}", svc.key.name));
        }
    }

    // 2. Referenced ConfigMaps, Secrets (keys ONLY), PVCs, and ServiceAccount from Pod spec
    if let Some(json) = target.summary_json.as_ref() {
        let pod_spec = json_at(json, &["spec", "template", "spec"]).or_else(|| json.get("spec"));
        if let Some(ps) = pod_spec {
            if let Some(sa) = ps
                .get("serviceAccountName")
                .or_else(|| ps.get("serviceAccount"))
                .and_then(Value::as_str)
                && !sa.is_empty()
            {
                out.push(format!("ServiceAccount/{sa}"));
            }

            if let Some(vols) = ps.get("volumes").and_then(Value::as_array) {
                let cm_names: HashSet<&str> = resources_of_kind(snap, "ConfigMap")
                    .into_iter()
                    .filter(|r| r.key.namespace.as_deref() == ns)
                    .map(|r| r.key.name.as_str())
                    .collect();
                let secrets_by_name: std::collections::HashMap<&str, &ResourceRecord> =
                    resources_of_kind(snap, "Secret")
                        .into_iter()
                        .filter(|r| r.key.namespace.as_deref() == ns)
                        .map(|r| (r.key.name.as_str(), r))
                        .collect();
                let pvcs_by_name: std::collections::HashMap<&str, &ResourceRecord> =
                    resources_of_kind(snap, "PersistentVolumeClaim")
                        .into_iter()
                        .filter(|r| r.key.namespace.as_deref() == ns)
                        .map(|r| (r.key.name.as_str(), r))
                        .collect();

                for vol in vols {
                    if let Some(cm_name) = json_str(vol, &["configMap", "name"]) {
                        let exists = cm_names.contains(cm_name);
                        out.push(format!(
                            "ConfigMap/{cm_name} ({})",
                            if exists { "present" } else { "MISSING" }
                        ));
                    }
                    if let Some(sec_name) = json_str(vol, &["secret", "secretName"]) {
                        match secrets_by_name.get(sec_name).copied() {
                            Some(sr) => {
                                let keys = sr
                                    .summary_json
                                    .as_deref()
                                    .map(extract_secret_key_names)
                                    .unwrap_or_default();
                                out.push(format!(
                                    "Secret/{sec_name} (present, keys=[{}], values redacted)",
                                    keys.join(", ")
                                ));
                            }
                            None => out.push(format!("Secret/{sec_name} (MISSING)")),
                        }
                    }
                    if let Some(pvc_name) = json_str(vol, &["persistentVolumeClaim", "claimName"]) {
                        let pvc_state = pvcs_by_name
                            .get(pvc_name)
                            .map(|r| r.status_phase.as_str())
                            .unwrap_or("MISSING");
                        out.push(format!("PVC/{pvc_name} ({pvc_state})"));
                    }
                }
            }
        }
    }

    out.sort();
    out.dedup();
    out
}

fn select_and_redact_logs(lines: &[String], max_lines: usize) -> Vec<String> {
    if lines.is_empty() || max_lines == 0 {
        return Vec::new();
    }
    let mut selected: Vec<String> = Vec::new();
    let error_indices: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| {
            let lower = line.to_ascii_lowercase();
            lower.contains("error")
                || lower.contains("fatal")
                || lower.contains("panic")
                || lower.contains("exception")
                || lower.contains("oom")
                || lower.contains("killed")
        })
        .map(|(i, _)| i)
        .collect();

    // Always include tail lines + up to half budget of earlier error lines.
    let tail_start = lines.len().saturating_sub(max_lines);
    let mut chosen_idx: Vec<usize> = Vec::new();
    for idx in error_indices {
        if idx < tail_start && chosen_idx.len() < max_lines / 3 {
            chosen_idx.push(idx);
        }
    }
    let remaining = max_lines.saturating_sub(chosen_idx.len());
    let effective_tail_start = lines.len().saturating_sub(remaining);
    for idx in effective_tail_start..lines.len() {
        chosen_idx.push(idx);
    }
    chosen_idx.sort_unstable();
    chosen_idx.dedup();

    for idx in chosen_idx {
        let redacted = redact_bundle_text(&lines[idx]);
        let capped: String = redacted.chars().take(400).collect();
        selected.push(capped);
    }
    selected
}

fn assemble_budgeted_markdown(sections: &[(String, String)], max_bytes: usize) -> (String, bool) {
    let mut out = String::new();
    let mut truncated = false;
    let footer = "\n\n_(diagnostic bundle truncated to fit token budget)_";

    for (title, body) in sections {
        let block = if out.is_empty() {
            format!("## {title}\n{body}")
        } else {
            format!("\n\n## {title}\n{body}")
        };
        if out.len() + block.len() <= max_bytes {
            out.push_str(&block);
        } else {
            let budget = max_bytes.saturating_sub(out.len() + footer.len());
            if budget > 48 {
                let mut slice_end = budget.min(block.len());
                while slice_end > 0 && !block.is_char_boundary(slice_end) {
                    slice_end -= 1;
                }
                out.push_str(&block[..slice_end]);
            }
            out.push_str(footer);
            truncated = true;
            break;
        }
    }

    (out, truncated)
}

/// Pure in-memory secret scrubber (mirrors `SafetyGuard::redact_text_secrets` without Layer 2
/// coupling so `clustivo-analysis` stays 100% Layer 1 pure).
#[must_use]
pub fn redact_bundle_text(raw: &str) -> String {
    let mut result = String::with_capacity(raw.len());
    let mut in_pem_block = false;
    for (idx, line) in raw.lines().enumerate() {
        if idx > 0 {
            result.push('\n');
        }
        let trimmed = line.trim();
        if trimmed.contains("-----BEGIN ") && trimmed.contains("PRIVATE KEY-----") {
            if trimmed.contains("-----END ") {
                let mut replaced = line.to_owned();
                let mut search_from = 0;
                let mut matched_span = false;
                while let Some(b_rel) = replaced[search_from..].find("-----BEGIN ") {
                    let b_idx = search_from + b_rel;
                    let after_b = &replaced[b_idx..];
                    let Some(e_rel) = after_b.find("-----END ") else {
                        break;
                    };
                    if !after_b[..e_rel].contains("PRIVATE KEY-----") {
                        search_from = b_idx + "-----BEGIN ".len();
                        continue;
                    }
                    let after_e = &after_b[e_rel + "-----END ".len()..];
                    let Some(close_rel) = after_e.find("-----") else {
                        break;
                    };
                    let end_idx = b_idx + e_rel + "-----END ".len() + close_rel + 5;
                    replaced.replace_range(b_idx..end_idx, BUNDLE_REDACTED_MARKER);
                    search_from = b_idx + BUNDLE_REDACTED_MARKER.len();
                    matched_span = true;
                }
                in_pem_block = false;
                if matched_span {
                    result.push_str(&redact_single_line(&replaced));
                } else {
                    result.push_str(BUNDLE_REDACTED_MARKER);
                }
            } else {
                in_pem_block = true;
                result.push_str(BUNDLE_REDACTED_MARKER);
            }
            continue;
        }
        if in_pem_block {
            if trimmed.contains("-----END ") && trimmed.contains("PRIVATE KEY-----") {
                in_pem_block = false;
            }
            continue;
        }
        result.push_str(&redact_single_line(line));
    }
    result
}

fn redact_single_line(line: &str) -> String {
    let mut out = line.to_owned();
    // Redact all `Bearer <token>` / `Basic <token>` occurrences per line.
    for prefix in ["Bearer ", "bearer ", "Basic ", "basic "] {
        let mut search_from = 0;
        while search_from < out.len() {
            let Some(rel) = out[search_from..].find(prefix) else {
                break;
            };
            let pos = search_from + rel;
            let val_start = pos + prefix.len();
            let val_end = out[val_start..]
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')'))
                .map_or(out.len(), |off| val_start + off);
            if val_end > val_start && &out[val_start..val_end] != BUNDLE_REDACTED_MARKER {
                out.replace_range(val_start..val_end, BUNDLE_REDACTED_MARKER);
                search_from = val_start + BUNDLE_REDACTED_MARKER.len();
            } else {
                search_from = val_end.max(val_start);
            }
        }
    }
    // Redact common API key prefixes (`sk-`, `ghp_`, `gho_`, `glpat-`, `AKIA`, `xoxb-`, `xoxp-`).
    for token_prefix in ["sk-", "ghp_", "gho_", "glpat-", "AKIA", "xoxb-", "xoxp-"] {
        let mut search_from = 0;
        while search_from < out.len() {
            let Some(rel) = out[search_from..].find(token_prefix) else {
                break;
            };
            let pos = search_from + rel;
            let end = out[pos..]
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | '}')
                })
                .map_or(out.len(), |off| pos + off);
            if end - pos >= token_prefix.len() + 4 {
                out.replace_range(pos..end, BUNDLE_REDACTED_MARKER);
                search_from = pos + BUNDLE_REDACTED_MARKER.len();
            } else {
                search_from = end.max(pos + token_prefix.len());
            }
        }
    }
    // Redact 3-segment `eyJ...` JWT tokens (header.payload.signature).
    let mut jwt_search = 0;
    while jwt_search < out.len() {
        let Some(rel) = out[jwt_search..].find("eyJ") else {
            break;
        };
        let pos = jwt_search + rel;
        let prev_ok = pos == 0
            || !out[..pos]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        let raw_end = out[pos..]
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
            .map_or(out.len(), |off| pos + off);
        let end = pos + out[pos..raw_end].trim_end_matches('.').len();
        let candidate = &out[pos..end];
        let mut segs = candidate.split('.');
        let is_jwt = prev_ok
            && matches!(
                (segs.next(), segs.next(), segs.next(), segs.next()),
                (Some(h), Some(p), Some(s), None) if h.len() >= 4 && p.len() >= 4 && !s.is_empty()
            );
        if is_jwt {
            out.replace_range(pos..end, BUNDLE_REDACTED_MARKER);
            jwt_search = pos + BUNDLE_REDACTED_MARKER.len();
        } else {
            jwt_search = raw_end.max(pos + 3);
        }
    }
    // Redact all `password=...`, `token=...`, `api_key=...`, `secret=...` occurrences per line.
    for key_eq in [
        "password=",
        "passwd=",
        "secret=",
        "api_key=",
        "apikey=",
        "access_token=",
        "auth_token=",
        "token=",
    ] {
        let mut search_from = 0;
        loop {
            let lower = out.to_ascii_lowercase();
            if search_from >= lower.len() {
                break;
            }
            let Some(rel) = lower[search_from..].find(key_eq) else {
                break;
            };
            let pos = search_from + rel;
            let val_start = pos + key_eq.len();
            if val_start >= out.len() {
                break;
            }
            let val_end = out[val_start..]
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | '&' | ')')
                })
                .map_or(out.len(), |off| val_start + off);
            if val_end > val_start && &out[val_start..val_end] != BUNDLE_REDACTED_MARKER {
                out.replace_range(val_start..val_end, BUNDLE_REDACTED_MARKER);
                search_from = val_start + BUNDLE_REDACTED_MARKER.len();
            } else {
                search_from = val_end.max(val_start);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use clustivo_types::{
        AppErrorLogEntry, AppErrorSeverity, AppErrorSource, ClusterId, ClusterSnapshot,
        HealthLevel, ObjectKey, PodTriageCause, ResourceKindRef, ResourceRecord, ResourceUid,
    };
    use serde_json::json;

    use super::{
        BUNDLE_REDACTED_MARKER, DiagnosticBundleInput, build_diagnostic_bundle,
        build_error_log_diagnostic_bundle,
    };

    fn sample_crash_snapshot() -> (ClusterSnapshot, ObjectKey) {
        let cid = ClusterId::from("prod-us-east");
        let deploy_uid = ResourceUid::from("uid-deploy-1");
        let rs_uid = ResourceUid::from("uid-rs-1");
        let pod_uid = ResourceUid::from("uid-pod-1");

        let deploy_key = ObjectKey {
            cluster_id: cid.clone(),
            kind: ResourceKindRef::deployment(),
            namespace: Some("payments".to_owned()),
            name: "checkout".to_owned(),
            uid: deploy_uid.clone(),
        };
        let rs_key = ObjectKey {
            cluster_id: cid.clone(),
            kind: ResourceKindRef::replica_set(),
            namespace: Some("payments".to_owned()),
            name: "checkout-7f9b".to_owned(),
            uid: rs_uid.clone(),
        };
        let pod_key = ObjectKey {
            cluster_id: cid.clone(),
            kind: ResourceKindRef::pod(),
            namespace: Some("payments".to_owned()),
            name: "checkout-7f9b-xyz".to_owned(),
            uid: pod_uid.clone(),
        };

        let mut labels = BTreeMap::new();
        labels.insert("app".to_owned(), "checkout".to_owned());
        let mut annotations = BTreeMap::new();
        annotations.insert(
            "kubectl.kubernetes.io/last-applied-configuration".to_owned(),
            "HUGE_BLOB_SHOULD_BE_STRIPPED".to_owned(),
        );

        let pod_rec = ResourceRecord {
            key: pod_key.clone(),
            status_phase: "CrashLoopBackOff".to_owned(),
            health: HealthLevel::Error,
            restarts: Some(7),
            node_name: Some("worker-01".to_owned()),
            labels: labels.clone(),
            annotations,
            owner_uids: vec![rs_uid.clone()],
            summary_json: Some(std::sync::Arc::new(json!({
                "metadata": {
                    "name": "checkout-7f9b-xyz",
                    "namespace": "payments",
                    "ownerReferences": [{ "kind": "ReplicaSet", "name": "checkout-7f9b", "uid": "uid-rs-1" }]
                },
                "spec": {
                    "serviceAccountName": "checkout-sa",
                    "containers": [{
                        "name": "api",
                        "image": "ghcr.io/acme/checkout:latest",
                        "resources": { "limits": { "memory": "128Mi" } },
                        "env": [
                            { "name": "DB_PASSWORD", "value": "super-secret-literal-password" },
                            { "name": "STRIPE_KEY", "valueFrom": { "secretKeyRef": { "name": "stripe-secret", "key": "api_key" } } }
                        ]
                    }],
                    "volumes": [
                        { "name": "sec", "secret": { "secretName": "stripe-secret" } }
                    ]
                },
                "status": {
                    "phase": "Running",
                    "containerStatuses": [{
                        "name": "api",
                        "ready": false,
                        "restartCount": 7,
                        "state": { "waiting": { "reason": "CrashLoopBackOff" } },
                        "lastState": { "terminated": { "reason": "OOMKilled", "exitCode": 137 } }
                    }]
                }
            }))),
            ..ResourceRecord::default()
        };

        let rs_rec = ResourceRecord {
            key: rs_key,
            status_phase: "Active".to_owned(),
            health: HealthLevel::Warning,
            owner_uids: vec![deploy_uid],
            ..ResourceRecord::default()
        };
        let deploy_rec = ResourceRecord {
            key: deploy_key,
            status_phase: "Degraded".to_owned(),
            health: HealthLevel::Error,
            ..ResourceRecord::default()
        };
        let svc_rec = ResourceRecord {
            key: ObjectKey {
                cluster_id: cid.clone(),
                kind: ResourceKindRef::service(),
                namespace: Some("payments".to_owned()),
                name: "checkout-svc".to_owned(),
                uid: ResourceUid::from("uid-svc-1"),
            },
            ready_ratio: Some((0, 1)),
            summary_json: Some(std::sync::Arc::new(
                json!({ "spec": { "selector": { "app": "checkout" } } }),
            )),
            ..ResourceRecord::default()
        };
        let sec_rec = ResourceRecord {
            key: ObjectKey {
                cluster_id: cid.clone(),
                kind: ResourceKindRef::secret(),
                namespace: Some("payments".to_owned()),
                name: "stripe-secret".to_owned(),
                uid: ResourceUid::from("uid-sec-1"),
            },
            summary_json: Some(std::sync::Arc::new(json!({
                "kind": "Secret",
                "data": { "api_key": "c2stbGl2ZS1zdXBlcnNlY3JldA==" }
            }))),
            ..ResourceRecord::default()
        };
        let ev_rec = ResourceRecord {
            key: ObjectKey {
                cluster_id: cid.clone(),
                kind: ResourceKindRef::event(),
                namespace: Some("payments".to_owned()),
                name: "checkout-oom-ev".to_owned(),
                uid: ResourceUid::from("uid-ev-1"),
            },
            summary_json: Some(std::sync::Arc::new(json!({
                "type": "Warning",
                "reason": "BackOff",
                "count": 5,
                "involvedObject": { "kind": "Pod", "name": "checkout-7f9b-xyz" },
                "message": "Back-off restarting failed container api"
            }))),
            ..ResourceRecord::default()
        };

        let mut snap = ClusterSnapshot {
            cluster_id: cid,
            server_version: Some("v1.34.1".to_owned()),
            read_only: true,
            namespaces: vec!["payments".to_owned()],
            ..ClusterSnapshot::default()
        };
        snap.resources_by_kind.insert(
            ResourceKindRef::pod().canonical_key(),
            std::sync::Arc::new(vec![pod_rec]),
        );
        snap.resources_by_kind.insert(
            ResourceKindRef::replica_set().canonical_key(),
            std::sync::Arc::new(vec![rs_rec]),
        );
        snap.resources_by_kind.insert(
            ResourceKindRef::deployment().canonical_key(),
            std::sync::Arc::new(vec![deploy_rec]),
        );
        snap.resources_by_kind.insert(
            ResourceKindRef::service().canonical_key(),
            std::sync::Arc::new(vec![svc_rec]),
        );
        snap.resources_by_kind.insert(
            ResourceKindRef::secret().canonical_key(),
            std::sync::Arc::new(vec![sec_rec]),
        );
        snap.resources_by_kind.insert(
            ResourceKindRef::event().canonical_key(),
            std::sync::Arc::new(vec![ev_rec]),
        );
        (snap, pod_key)
    }

    #[test]
    fn ai_bundle_builds_triage_owner_chain_events_logs_and_redacts_secrets() {
        let (snap, pod_key) = sample_crash_snapshot();
        let prev_logs = vec![
            "INFO booting checkout".to_owned(),
            "FATAL OutOfMemoryError connecting with Bearer sk-ant-secret-999999 password=hunter2"
                .to_owned(),
        ];
        let mut input = DiagnosticBundleInput::new(&snap, 1_700_000_000_000);
        input.target = Some(&pod_key);
        input.environment_label = Some("Production");
        input.previous_logs = &prev_logs;

        let bundle = build_diagnostic_bundle(&input);
        assert!(bundle.secrets_redacted);
        assert_eq!(bundle.environment, "Production");
        assert!(bundle.read_only);
        assert_eq!(
            bundle.triage.as_ref().map(|t| t.cause),
            Some(PodTriageCause::OomKilled)
        );
        assert_eq!(bundle.owner_chain.len(), 3);
        assert!(bundle.owner_chain[0].contains("checkout-7f9b-xyz"));
        assert!(bundle.owner_chain[1].contains("checkout-7f9b"));
        assert!(bundle.owner_chain[2].contains("checkout"));
        assert!(
            bundle
                .related_refs
                .iter()
                .any(|r| r.contains("Service/checkout-svc") && r.contains("0 ready endpoints"))
        );
        assert!(
            bundle
                .related_refs
                .iter()
                .any(|r| r.contains("Secret/stripe-secret") && r.contains("api_key"))
        );
        assert!(!bundle.warning_events.is_empty());
        assert!(bundle.warning_events[0].contains("(x5)"));

        // Strict redaction checks!
        assert!(
            !bundle
                .rendered_markdown
                .contains("super-secret-literal-password")
        );
        assert!(
            !bundle
                .rendered_markdown
                .contains("c2stbGl2ZS1zdXBlcnNlY3JldA==")
        );
        assert!(!bundle.rendered_markdown.contains("sk-ant-secret-999999"));
        assert!(!bundle.rendered_markdown.contains("hunter2"));
        assert!(
            !bundle
                .rendered_markdown
                .contains("HUGE_BLOB_SHOULD_BE_STRIPPED")
        );
        assert!(bundle.rendered_markdown.contains(BUNDLE_REDACTED_MARKER));
    }

    #[test]
    fn ai_bundle_enforces_token_budget_and_allowed_namespaces() {
        let (snap, pod_key) = sample_crash_snapshot();
        let noisy_logs: Vec<String> = (0..100)
            .map(|i| format!("ERROR line {i} {}", "x".repeat(200)))
            .collect();
        let mut input = DiagnosticBundleInput::new(&snap, 1_700_000_000_000);
        input.target = Some(&pod_key);
        input.current_logs = &noisy_logs;
        input.max_bytes = 900;

        let bundle = build_diagnostic_bundle(&input);
        assert!(bundle.truncated);
        assert!(bundle.byte_len <= 900 + 64);
        assert!(bundle.rendered_markdown.contains("Cluster Context"));

        // Namespace policy exclusion
        let allowed = vec!["staging".to_owned()];
        let mut restricted = DiagnosticBundleInput::new(&snap, 1_700_000_000_000);
        restricted.target = Some(&pod_key);
        restricted.allowed_namespaces = &allowed;
        let restricted_bundle = build_diagnostic_bundle(&restricted);
        assert!(
            restricted_bundle
                .rendered_markdown
                .contains("excluded by `allowed_namespaces` policy")
        );
        assert!(restricted_bundle.triage.is_none());
    }

    #[test]
    fn error_log_diagnostic_bundle_redacts_tokens_and_pem_keys() {
        let entry = AppErrorLogEntry {
            id: 1,
            timestamp_epoch_ms: 1_700_000_000_000,
            source: AppErrorSource::K8s,
            severity: AppErrorSeverity::Error,
            target: "clustivo_k8s::pool".to_owned(),
            error_kind: None,
            error_code: Some("K8S_AUTH".to_owned()),
            os_errno: None,
            cluster_id: None,
            session_id: Some("sess-1".to_owned()),
            app_version: Some("0.2.0".to_owned()),
            schema_version: None,
            callsite: None,
            thread_name: None,
            span_trace: vec!["connect_cluster".to_owned()],
            origin: clustivo_types::AppErrorLogOrigin::Live,
            occurrence_count: 1,
            first_seen_epoch_ms: None,
            last_seen_epoch_ms: None,
            message: "auth failed with Bearer sk-live-1234567890".to_owned(),
            detail: Some(
                "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\ntoken=secretval"
                    .to_owned(),
            ),
        };
        let prompt = build_error_log_diagnostic_bundle(&entry);
        assert!(!prompt.contains("sk-live-1234567890"));
        assert!(!prompt.contains("MIIEowIBAAKCAQEA"));
        assert!(!prompt.contains("secretval"));
        assert!(prompt.contains(BUNDLE_REDACTED_MARKER));
    }

    #[test]
    fn bundle_token_and_redaction_helpers_count_accurately() {
        let snap = ClusterSnapshot::default();
        let input = DiagnosticBundleInput::new(&snap, 0);
        let mut bundle = build_diagnostic_bundle(&input);
        bundle.rendered_markdown =
            format!("a {} b {}", BUNDLE_REDACTED_MARKER, BUNDLE_REDACTED_MARKER);
        bundle.byte_len = bundle.rendered_markdown.len();
        assert_eq!(super::count_bundle_redactions(&bundle), 2);
        assert_eq!(
            super::estimate_bundle_tokens(&bundle),
            bundle.byte_len.div_ceil(4)
        );
    }

    #[test]
    fn redacts_jwt_multiple_tokens_per_line_and_single_line_pem() {
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        let line = format!(
            "a=Bearer tok_one b=Bearer tok_two password=first password=second token=t1 token=t2 jwt={jwt}"
        );
        let redacted = super::redact_bundle_text(&line);
        for leaked in ["tok_one", "tok_two", "first", "second", "t1", "t2", jwt] {
            assert!(
                !redacted.contains(leaked),
                "expected `{leaked}` to be redacted in `{redacted}`"
            );
        }

        let single_line_pem =
            "{\"key\":\"-----BEGIN PRIVATE KEY-----MIIE123-----END PRIVATE KEY-----\",\"ok\":true}";
        let pem_redacted = super::redact_bundle_text(&format!("{single_line_pem}\nafter=visible"));
        assert!(!pem_redacted.contains("MIIE123"));
        assert!(pem_redacted.contains("\"ok\":true"));
        assert!(pem_redacted.contains("after=visible"));
    }
}

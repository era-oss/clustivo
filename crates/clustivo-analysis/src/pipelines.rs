//! Pure-Rust In-Cluster CI/CD Pipelines (Tekton / Argo Workflows) & IDP Deep-Link Inspector (`F-23.7`).
//!
//! Strictly read-only parser for Tekton (`tekton.dev/v1`, `v1beta1`) `PipelineRun`/`TaskRun`
//! timelines, Argo Workflows (`argoproj.io/v1alpha1`) `Workflow`/`CronWorkflow` DAG spans, and
//! workload CI/CD IDP annotation cards with strict `https://`-only URL validation.

use std::collections::{BTreeSet, HashMap};

use clustivo_types::{
    ClusterSnapshot, HealthLevel, IdpDeepLinkCard, PipelineEngineKind, PipelineHubReport,
    PipelineRunSummary, PipelineStepSpan, ResourceRecord,
};
use serde_json::Value;

use crate::helpers::{all_resources, json_at, json_i64, json_str, parse_rfc3339_epoch_ms};

/// Parses Tekton and Argo Workflows resources plus workload IDP deep-link annotations from
/// `snapshot` into a [`PipelineHubReport`] (`F-23.7`).
#[must_use]
pub fn inspect_pipelines(snapshot: &ClusterSnapshot, now_ms: i64) -> PipelineHubReport {
    let mut engines: BTreeSet<u8> = BTreeSet::new();
    let mut runs: Vec<PipelineRunSummary> = Vec::new();

    for dk in &snapshot.discovered_kinds {
        if dk.group.eq_ignore_ascii_case("tekton.dev") {
            engines.insert(0);
        } else if dk.group.eq_ignore_ascii_case("argoproj.io")
            && matches!(dk.kind.as_str(), "Workflow" | "CronWorkflow")
        {
            engines.insert(1);
        }
    }

    // Index Tekton TaskRuns by owning PipelineRun `(namespace, pipelineRunName)` so PipelineRun
    // summaries can stitch in per-step timings even when v1 `status.childReferences` is used.
    let mut taskruns_by_pr: HashMap<(String, String), Vec<&ResourceRecord>> = HashMap::new();
    let mut standalone_taskruns: Vec<&ResourceRecord> = Vec::new();
    let mut tekton_prs: Vec<&ResourceRecord> = Vec::new();
    let mut argo_workflows: Vec<&ResourceRecord> = Vec::new();

    for rec in all_resources(snapshot) {
        let group = rec.key.kind.group.to_ascii_lowercase();
        let kind = rec.key.kind.kind.as_str();
        if group == "tekton.dev" {
            engines.insert(0);
            match kind {
                "PipelineRun" => tekton_prs.push(rec),
                "TaskRun" => {
                    let ns = rec
                        .key
                        .namespace
                        .clone()
                        .unwrap_or_else(|| "default".to_owned());
                    if let Some(pr_name) = rec.labels.get("tekton.dev/pipelineRun") {
                        taskruns_by_pr
                            .entry((ns, pr_name.clone()))
                            .or_default()
                            .push(rec);
                    } else {
                        standalone_taskruns.push(rec);
                    }
                }
                _ => {}
            }
        } else if group == "argoproj.io" {
            match kind {
                "Workflow" => {
                    engines.insert(1);
                    argo_workflows.push(rec);
                }
                "CronWorkflow" => {
                    engines.insert(1);
                }
                _ => {}
            }
        }
    }

    for pr in tekton_prs {
        let ns = pr
            .key
            .namespace
            .clone()
            .unwrap_or_else(|| "default".to_owned());
        let child_trs = taskruns_by_pr
            .get(&(ns, pr.key.name.clone()))
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        runs.push(parse_tekton_pipeline_run(pr, child_trs, now_ms));
    }

    for tr in standalone_taskruns {
        runs.push(parse_standalone_tekton_task_run(tr, now_ms));
    }

    for wf in argo_workflows {
        runs.push(parse_argo_workflow(wf, now_ms));
    }

    // Sort newest runs first, then deterministically by namespace and name.
    runs.sort_by(|a, b| {
        b.started_at_epoch_ms
            .cmp(&a.started_at_epoch_ms)
            .then_with(|| a.key.namespace.cmp(&b.key.namespace))
            .then_with(|| a.key.name.cmp(&b.key.name))
    });

    let detected_engines: Vec<PipelineEngineKind> = engines
        .into_iter()
        .map(|code| {
            if code == 0 {
                PipelineEngineKind::Tekton
            } else {
                PipelineEngineKind::ArgoWorkflows
            }
        })
        .collect();

    let idp_cards = extract_workload_idp_cards(snapshot);

    PipelineHubReport {
        cluster_id: snapshot.cluster_id.clone(),
        detected_engines,
        runs,
        idp_cards,
        scanned_at_epoch_ms: now_ms,
    }
}

/// Extracts strictly `https://`-only IDP / CI/CD deep-link cards from workload annotations
/// (`F-23.7`).
///
/// Rejects `http://`, `javascript:`, `data:`, `file://`, URLs with embedded `user:pass@`
/// userinfo, whitespace, or ASCII control characters.
#[must_use]
pub fn extract_workload_idp_cards(snapshot: &ClusterSnapshot) -> Vec<IdpDeepLinkCard> {
    let mut cards: Vec<IdpDeepLinkCard> = Vec::new();
    let mut seen: BTreeSet<(String, String, String)> = BTreeSet::new();

    for rec in all_resources(snapshot) {
        if !matches!(
            rec.key.kind.kind.as_str(),
            "Deployment"
                | "StatefulSet"
                | "DaemonSet"
                | "CronJob"
                | "Job"
                | "Pod"
                | "Service"
                | "Rollout"
        ) {
            continue;
        }

        let git_revision = rec
            .annotations
            .get("org.opencontainers.image.revision")
            .or_else(|| rec.annotations.get("app.kubernetes.io/version"))
            .or_else(|| rec.annotations.get("git.commit"))
            .cloned();

        let backstage_component = rec
            .annotations
            .get("backstage.io/kubernetes-id")
            .or_else(|| rec.labels.get("backstage.io/kubernetes-id"))
            .or_else(|| rec.labels.get("app.kubernetes.io/part-of"))
            .cloned();

        // Candidate (annotation_key, provider_label, optional_prefix_strip)
        let candidates: [(&str, &str); 7] = [
            ("backstage.io/source-location", "Backstage"),
            ("backstage.io/view-url", "Backstage"),
            ("clustivo.dev/idp-url", "Backstage"),
            ("org.opencontainers.image.source", "GitHub"),
            ("github.com/project-url", "GitHub"),
            ("gitlab.com/project-url", "GitLab"),
            ("tekton.dev/dashboard-url", "Tekton"),
        ];

        for (ann_key, default_provider) in candidates {
            let Some(raw_val) = rec.annotations.get(ann_key) else {
                continue;
            };
            // `backstage.io/source-location` often uses `"url:https://..."`
            let stripped = raw_val
                .trim()
                .strip_prefix("url:")
                .unwrap_or(raw_val.trim());
            let Some(valid_url) = validate_strict_https_url(stripped) else {
                continue;
            };
            let provider_label = infer_provider_label(&valid_url, default_provider);
            let dedup = (
                rec.key.display_qualified(),
                provider_label.clone(),
                valid_url.clone(),
            );
            if !seen.insert(dedup) {
                continue;
            }
            cards.push(IdpDeepLinkCard {
                workload_key: rec.key.clone(),
                provider_label,
                component_id: backstage_component.clone(),
                git_revision: git_revision.clone(),
                https_url: valid_url,
            });
        }

        // Support `github.com/project-slug` (`org/repo`) -> `https://github.com/org/repo`
        if let Some(slug) = rec.annotations.get("github.com/project-slug")
            && is_safe_repo_slug(slug)
        {
            let url = format!("https://github.com/{}", slug.trim());
            if let Some(valid_url) = validate_strict_https_url(&url) {
                let dedup = (
                    rec.key.display_qualified(),
                    "GitHub".to_owned(),
                    valid_url.clone(),
                );
                if seen.insert(dedup) {
                    cards.push(IdpDeepLinkCard {
                        workload_key: rec.key.clone(),
                        provider_label: "GitHub".to_owned(),
                        component_id: backstage_component.clone(),
                        git_revision: git_revision.clone(),
                        https_url: valid_url,
                    });
                }
            }
        }

        // Support `gitlab.com/project-slug` (`group/project`) -> `https://gitlab.com/group/project`
        if let Some(slug) = rec.annotations.get("gitlab.com/project-slug")
            && is_safe_repo_slug(slug)
        {
            let url = format!("https://gitlab.com/{}", slug.trim());
            if let Some(valid_url) = validate_strict_https_url(&url) {
                let dedup = (
                    rec.key.display_qualified(),
                    "GitLab".to_owned(),
                    valid_url.clone(),
                );
                if seen.insert(dedup) {
                    cards.push(IdpDeepLinkCard {
                        workload_key: rec.key.clone(),
                        provider_label: "GitLab".to_owned(),
                        component_id: backstage_component.clone(),
                        git_revision: git_revision.clone(),
                        https_url: valid_url,
                    });
                }
            }
        }
    }

    cards.sort_by(|a, b| {
        a.workload_key
            .namespace
            .cmp(&b.workload_key.namespace)
            .then_with(|| a.workload_key.name.cmp(&b.workload_key.name))
            .then_with(|| a.provider_label.cmp(&b.provider_label))
            .then_with(|| a.https_url.cmp(&b.https_url))
    });

    cards
}

/// Strictly validates that `raw` is a safe `https://` URL with zero userinfo, zero whitespace,
/// zero ASCII control chars, zero backslashes, and a valid non-empty host.
fn validate_strict_https_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return None;
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return None;
    }
    let after_scheme = trimmed.strip_prefix("https://")?;
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        // Reject missing host or embedded credentials (`user:pass@host`).
        return None;
    }
    let host = if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']')?;
        &rest[..end]
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if host.is_empty()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
    {
        return None;
    }
    Some(trimmed.to_owned())
}

fn is_safe_repo_slug(slug: &str) -> bool {
    let trimmed = slug.trim();
    let parts: Vec<&str> = trimmed.split('/').collect();
    parts.len() >= 2
        && parts.iter().all(|p| {
            !p.is_empty()
                && *p != "."
                && *p != ".."
                && p.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        })
}

fn infer_provider_label(url: &str, default_provider: &str) -> String {
    let lower = url.to_ascii_lowercase();
    if lower.contains("github.com") {
        "GitHub".to_owned()
    } else if lower.contains("gitlab.com") || lower.contains("gitlab.") {
        "GitLab".to_owned()
    } else if lower.contains("argocd") {
        "Argo CD".to_owned()
    } else if lower.contains("tekton") {
        "Tekton".to_owned()
    } else {
        default_provider.to_owned()
    }
}

fn parse_tekton_pipeline_run(
    pr: &ResourceRecord,
    child_trs: &[&ResourceRecord],
    now_ms: i64,
) -> PipelineRunSummary {
    let j = pr.summary_json.as_ref();
    let pipeline_name = j
        .and_then(|v| json_str(v, &["spec", "pipelineRef", "name"]))
        .or_else(|| pr.labels.get("tekton.dev/pipeline").map(String::as_str))
        .unwrap_or(pr.key.name.as_str())
        .to_owned();

    let (phase, health) = extract_tekton_condition(j.map(std::sync::Arc::as_ref), pr.health);
    let started_at_epoch_ms = j
        .and_then(|v| json_str(v, &["status", "startTime"]))
        .and_then(parse_rfc3339_epoch_ms)
        .unwrap_or(pr.created_at_epoch_ms);
    let finished_at_epoch_ms = j
        .and_then(|v| json_str(v, &["status", "completionTime"]))
        .and_then(parse_rfc3339_epoch_ms);
    let duration_ms = compute_duration_ms(started_at_epoch_ms, finished_at_epoch_ms, now_ms);

    let git_revision = pr
        .annotations
        .get("pipelinesascode.tekton.dev/sha")
        .or_else(|| pr.labels.get("pipelinesascode.tekton.dev/sha"))
        .cloned()
        .or_else(|| extract_tekton_param(j.map(std::sync::Arc::as_ref), "revision"));

    // Extract task dependencies from `spec.pipelineSpec.tasks[*].runAfter` if inline.
    let mut deps_by_task: HashMap<String, Vec<String>> = HashMap::new();
    if let Some(tasks) = j
        .and_then(|v| json_at(v, &["spec", "pipelineSpec", "tasks"]))
        .and_then(Value::as_array)
    {
        for t in tasks {
            if let Some(t_name) = t.get("name").and_then(Value::as_str) {
                let run_after: Vec<String> = t
                    .get("runAfter")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                if !run_after.is_empty() {
                    deps_by_task.insert(t_name.to_owned(), run_after);
                }
            }
        }
    }

    let mut steps: Vec<PipelineStepSpan> = Vec::new();
    // 1. Collect steps from linked TaskRun records (`tekton.dev/v1` childReferences model).
    for tr in child_trs {
        let task_name = tr
            .labels
            .get("tekton.dev/pipelineTask")
            .cloned()
            .unwrap_or_else(|| tr.key.name.clone());
        let deps = deps_by_task.get(&task_name).cloned().unwrap_or_default();
        collect_tekton_taskrun_steps(
            tr.summary_json.as_deref(),
            &task_name,
            &deps,
            now_ms,
            &mut steps,
        );
    }

    // 2. Fallback to embedded `status.taskRuns` (`tekton.dev/v1beta1` model) when no child TaskRuns.
    if steps.is_empty()
        && let Some(tr_map) = j
            .and_then(|v| json_at(v, &["status", "taskRuns"]))
            .and_then(Value::as_object)
    {
        for (tr_name, tr_val) in tr_map {
            let task_name = tr_val
                .get("pipelineTaskName")
                .and_then(Value::as_str)
                .unwrap_or(tr_name.as_str());
            let deps = deps_by_task.get(task_name).cloned().unwrap_or_default();
            collect_tekton_taskrun_steps(
                tr_val.get("status"),
                task_name,
                &deps,
                now_ms,
                &mut steps,
            );
        }
    }

    steps.sort_by(|a, b| {
        a.started_at_epoch_ms
            .cmp(&b.started_at_epoch_ms)
            .then_with(|| a.task_name.cmp(&b.task_name))
            .then_with(|| a.step_name.cmp(&b.step_name))
    });

    let completed = steps
        .iter()
        .filter(|s| s.phase == "Succeeded" || s.phase == "Skipped")
        .count();
    let progress_label = if steps.is_empty() {
        phase.clone()
    } else {
        format!("{completed}/{} steps", steps.len())
    };

    PipelineRunSummary {
        engine: PipelineEngineKind::Tekton,
        key: pr.key.clone(),
        pipeline_name,
        phase,
        health,
        progress_label,
        started_at_epoch_ms,
        duration_ms,
        git_revision,
        steps,
    }
}

fn parse_standalone_tekton_task_run(tr: &ResourceRecord, now_ms: i64) -> PipelineRunSummary {
    let j = tr.summary_json.as_ref();
    let task_name = j
        .and_then(|v| json_str(v, &["spec", "taskRef", "name"]))
        .unwrap_or(tr.key.name.as_str())
        .to_owned();
    let (phase, health) = extract_tekton_condition(j.map(std::sync::Arc::as_ref), tr.health);
    let started_at_epoch_ms = j
        .and_then(|v| json_str(v, &["status", "startTime"]))
        .and_then(parse_rfc3339_epoch_ms)
        .unwrap_or(tr.created_at_epoch_ms);
    let finished_at_epoch_ms = j
        .and_then(|v| json_str(v, &["status", "completionTime"]))
        .and_then(parse_rfc3339_epoch_ms);
    let duration_ms = compute_duration_ms(started_at_epoch_ms, finished_at_epoch_ms, now_ms);

    let mut steps = Vec::new();
    collect_tekton_taskrun_steps(
        j.map(std::sync::Arc::as_ref),
        &task_name,
        &[],
        now_ms,
        &mut steps,
    );
    let completed = steps.iter().filter(|s| s.phase == "Succeeded").count();
    let progress_label = if steps.is_empty() {
        phase.clone()
    } else {
        format!("{completed}/{} steps", steps.len())
    };

    PipelineRunSummary {
        engine: PipelineEngineKind::Tekton,
        key: tr.key.clone(),
        pipeline_name: task_name,
        phase,
        health,
        progress_label,
        started_at_epoch_ms,
        duration_ms,
        git_revision: None,
        steps,
    }
}

fn collect_tekton_taskrun_steps(
    status_or_doc: Option<&Value>,
    task_name: &str,
    depends_on: &[String],
    now_ms: i64,
    out: &mut Vec<PipelineStepSpan>,
) {
    let Some(doc) = status_or_doc else {
        return;
    };
    let status = doc.get("status").filter(|v| v.is_object()).unwrap_or(doc);
    let pod_name = status
        .get("podName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    if let Some(steps) = status.get("steps").and_then(Value::as_array) {
        for step in steps {
            let step_name = step
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("step")
                .to_owned();
            let container_name = step
                .get("container")
                .and_then(Value::as_str)
                .map(str::to_owned);

            let (phase, started_ms, finished_ms, exit_code) =
                if let Some(term) = step.get("terminated") {
                    let code = json_i64(term, &["exitCode"]).and_then(|c| i32::try_from(c).ok());
                    let st = json_str(term, &["startedAt"]).and_then(parse_rfc3339_epoch_ms);
                    let fin = json_str(term, &["finishedAt"]).and_then(parse_rfc3339_epoch_ms);
                    let ph = if code == Some(0) {
                        "Succeeded"
                    } else {
                        "Failed"
                    };
                    (ph.to_owned(), st.unwrap_or(0), fin, code)
                } else if let Some(run) = step.get("running") {
                    let st = json_str(run, &["startedAt"]).and_then(parse_rfc3339_epoch_ms);
                    ("Running".to_owned(), st.unwrap_or(0), None, None)
                } else {
                    ("Pending".to_owned(), 0, None, None)
                };

            let duration_ms = compute_duration_ms(started_ms, finished_ms, now_ms);
            out.push(PipelineStepSpan {
                task_name: task_name.to_owned(),
                step_name,
                phase,
                started_at_epoch_ms: started_ms,
                finished_at_epoch_ms: finished_ms,
                duration_ms,
                exit_code,
                pod_name: pod_name.clone(),
                container_name,
                depends_on: depends_on.to_vec(),
            });
        }
    }
}

fn parse_argo_workflow(wf: &ResourceRecord, now_ms: i64) -> PipelineRunSummary {
    let j = wf.summary_json.as_ref();
    let pipeline_name = j
        .and_then(|v| json_str(v, &["spec", "workflowTemplateRef", "name"]))
        .or_else(|| j.and_then(|v| json_str(v, &["spec", "entrypoint"])))
        .unwrap_or(wf.key.name.as_str())
        .to_owned();

    let fallback_phase = if wf.status_phase.is_empty() {
        "Pending"
    } else {
        wf.status_phase.as_str()
    };
    let raw_phase = j
        .and_then(|v| json_str(v, &["status", "phase"]))
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_phase);
    let phase = normalize_pipeline_phase(raw_phase);
    let health = phase_to_health(&phase);

    let started_at_epoch_ms = j
        .and_then(|v| json_str(v, &["status", "startedAt"]))
        .and_then(parse_rfc3339_epoch_ms)
        .unwrap_or(wf.created_at_epoch_ms);
    let finished_at_epoch_ms = j
        .and_then(|v| json_str(v, &["status", "finishedAt"]))
        .and_then(parse_rfc3339_epoch_ms);
    let duration_ms = compute_duration_ms(started_at_epoch_ms, finished_at_epoch_ms, now_ms);

    let mut steps: Vec<PipelineStepSpan> = Vec::new();
    if let Some(nodes) = j
        .and_then(|v| json_at(v, &["status", "nodes"]))
        .and_then(Value::as_object)
    {
        // Build reverse parent dependency map from `children` arrays.
        let mut parents_by_id: HashMap<&str, Vec<String>> = HashMap::new();
        for node in nodes.values() {
            let parent_name = node
                .get("displayName")
                .or_else(|| node.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if let Some(children) = node.get("children").and_then(Value::as_array) {
                for ch in children {
                    if let Some(cid) = ch.as_str()
                        && !parent_name.is_empty()
                    {
                        parents_by_id
                            .entry(cid)
                            .or_default()
                            .push(parent_name.to_owned());
                    }
                }
            }
        }

        for (node_id, node) in nodes {
            let node_type = node.get("type").and_then(Value::as_str).unwrap_or("");
            if !matches!(node_type, "Pod" | "Container" | "Skipped") {
                continue;
            }
            let display_name = node
                .get("displayName")
                .or_else(|| node.get("name"))
                .and_then(Value::as_str)
                .unwrap_or(node_id.as_str())
                .to_owned();
            let template_name = node
                .get("templateName")
                .and_then(Value::as_str)
                .unwrap_or(display_name.as_str())
                .to_owned();
            let step_phase = normalize_pipeline_phase(
                node.get("phase")
                    .and_then(Value::as_str)
                    .unwrap_or("Pending"),
            );
            let st = node
                .get("startedAt")
                .and_then(Value::as_str)
                .and_then(parse_rfc3339_epoch_ms)
                .unwrap_or(started_at_epoch_ms);
            let fin = node
                .get("finishedAt")
                .and_then(Value::as_str)
                .and_then(parse_rfc3339_epoch_ms);
            let exit_code = node
                .pointer("/outputs/exitCode")
                .and_then(|v| {
                    v.as_i64()
                        .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
                })
                .and_then(|c| i32::try_from(c).ok());
            let pod_name = (node_type == "Pod").then(|| node_id.clone());
            let depends_on = parents_by_id
                .get(node_id.as_str())
                .cloned()
                .unwrap_or_default();

            steps.push(PipelineStepSpan {
                task_name: template_name,
                step_name: display_name,
                phase: step_phase,
                started_at_epoch_ms: st,
                finished_at_epoch_ms: fin,
                duration_ms: compute_duration_ms(st, fin, now_ms),
                exit_code,
                pod_name,
                container_name: Some("main".to_owned()),
                depends_on,
            });
        }
    }

    steps.sort_by(|a, b| {
        a.started_at_epoch_ms
            .cmp(&b.started_at_epoch_ms)
            .then_with(|| a.step_name.cmp(&b.step_name))
    });

    let completed = steps
        .iter()
        .filter(|s| s.phase == "Succeeded" || s.phase == "Skipped")
        .count();
    let progress_label = j
        .and_then(|v| json_str(v, &["status", "progress"]))
        .filter(|s| !s.is_empty())
        .map(|p| format!("{p} steps"))
        .unwrap_or_else(|| {
            if steps.is_empty() {
                phase.clone()
            } else {
                format!("{completed}/{} steps", steps.len())
            }
        });

    let git_revision = wf
        .annotations
        .get("org.opencontainers.image.revision")
        .cloned();

    PipelineRunSummary {
        engine: PipelineEngineKind::ArgoWorkflows,
        key: wf.key.clone(),
        pipeline_name,
        phase,
        health,
        progress_label,
        started_at_epoch_ms,
        duration_ms,
        git_revision,
        steps,
    }
}

fn extract_tekton_condition(
    j: Option<&Value>,
    fallback_health: HealthLevel,
) -> (String, HealthLevel) {
    if let Some(conds) = j
        .and_then(|v| json_at(v, &["status", "conditions"]))
        .and_then(Value::as_array)
    {
        for c in conds {
            if c.get("type").and_then(Value::as_str) == Some("Succeeded") {
                let status = c.get("status").and_then(Value::as_str).unwrap_or("");
                let reason = c.get("reason").and_then(Value::as_str).unwrap_or("");
                return match status {
                    "True" => ("Succeeded".to_owned(), HealthLevel::Healthy),
                    "False" => ("Failed".to_owned(), HealthLevel::Error),
                    _ if reason.eq_ignore_ascii_case("Running")
                        || reason.eq_ignore_ascii_case("Started") =>
                    {
                        ("Running".to_owned(), HealthLevel::Pending)
                    }
                    _ => ("Pending".to_owned(), HealthLevel::Pending),
                };
            }
        }
    }
    ("Unknown".to_owned(), fallback_health)
}

fn extract_tekton_param(j: Option<&Value>, param_name: &str) -> Option<String> {
    let params = j
        .and_then(|v| json_at(v, &["spec", "params"]))
        .and_then(Value::as_array)?;
    for p in params {
        if p.get("name").and_then(Value::as_str) == Some(param_name)
            && let Some(val) = p.get("value").and_then(Value::as_str)
            && !val.is_empty()
        {
            return Some(val.to_owned());
        }
    }
    None
}

fn normalize_pipeline_phase(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "succeeded" | "completed" | "complete" => "Succeeded".to_owned(),
        "running" | "started" => "Running".to_owned(),
        "failed" | "error" => "Failed".to_owned(),
        "skipped" | "omitted" => "Skipped".to_owned(),
        _ => "Pending".to_owned(),
    }
}

fn phase_to_health(phase: &str) -> HealthLevel {
    match phase {
        "Succeeded" | "Skipped" => HealthLevel::Healthy,
        "Failed" => HealthLevel::Error,
        "Running" | "Pending" => HealthLevel::Pending,
        _ => HealthLevel::Unknown,
    }
}

fn compute_duration_ms(start_ms: i64, finish_ms: Option<i64>, now_ms: i64) -> u64 {
    if start_ms <= 0 {
        return 0;
    }
    let end = finish_ms.unwrap_or(now_ms);
    if end > start_ms {
        u64::try_from(end.saturating_sub(start_ms)).unwrap_or(0)
    } else {
        0
    }
}

/// Aggregated reliability and step-bottleneck analytics for [`PipelineHubReport`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PipelineAnalytics {
    pub total_runs: usize,
    pub failed_runs: usize,
    pub failure_rate_pct: f64,
    pub oom_killed_runs: Vec<String>,
    pub slowest_step_name: Option<String>,
    pub slowest_step_duration_ms: u64,
}

/// Computes failure-rate %, OOMKilled (`exit_code == 137`) run detection, and slowest bottleneck step across runs.
#[must_use]
pub fn analyze_pipeline_analytics(report: &PipelineHubReport) -> PipelineAnalytics {
    let total_runs = report.runs.len();
    let mut failed_runs = 0usize;
    let mut oom_killed_runs = Vec::new();
    let mut slowest: Option<(String, u64)> = None;

    for run in &report.runs {
        let phase_l = run.phase.to_ascii_lowercase();
        let failed = phase_l.contains("fail") || phase_l.contains("error");
        if failed {
            failed_runs += 1;
        }
        if run.steps.iter().any(|s| s.exit_code == Some(137)) {
            oom_killed_runs.push(run.key.name.clone());
        }
        for step in &run.steps {
            let dur = step.duration_ms;
            if slowest.as_ref().is_none_or(|(_, best)| dur > *best) {
                slowest = Some((step.step_name.clone(), dur));
            }
        }
    }
    let failure_rate_pct = if total_runs == 0 {
        0.0
    } else {
        (failed_runs as f64 / total_runs as f64) * 100.0
    };
    PipelineAnalytics {
        total_runs,
        failed_runs,
        failure_rate_pct,
        oom_killed_runs,
        slowest_step_name: slowest.as_ref().map(|(n, _)| n.clone()),
        slowest_step_duration_ms: slowest.map_or(0, |(_, d)| d),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::{ClusterId, ObjectKey};

    #[test]
    fn pipeline_analytics_reports_failure_rate_oom_and_bottleneck_step() {
        let k1 = ObjectKey {
            name: "build-1".to_owned(),
            ..ObjectKey::default()
        };
        let k2 = ObjectKey {
            name: "build-2".to_owned(),
            ..ObjectKey::default()
        };
        let report = PipelineHubReport {
            cluster_id: ClusterId::new("c1"),
            detected_engines: vec![PipelineEngineKind::Tekton],
            runs: vec![
                PipelineRunSummary {
                    engine: PipelineEngineKind::Tekton,
                    key: k1,
                    pipeline_name: "app".to_owned(),
                    phase: "Failed".to_owned(),
                    health: HealthLevel::Error,
                    progress_label: "0/1 steps".to_owned(),
                    started_at_epoch_ms: 0,
                    duration_ms: 120_000,
                    git_revision: None,
                    steps: vec![PipelineStepSpan {
                        task_name: "build".to_owned(),
                        step_name: "compile".to_owned(),
                        phase: "Failed".to_owned(),
                        started_at_epoch_ms: 0,
                        finished_at_epoch_ms: Some(110_000),
                        duration_ms: 110_000,
                        exit_code: Some(137),
                        pod_name: None,
                        container_name: None,
                        depends_on: Vec::new(),
                    }],
                },
                PipelineRunSummary {
                    engine: PipelineEngineKind::Tekton,
                    key: k2,
                    pipeline_name: "app".to_owned(),
                    phase: "Succeeded".to_owned(),
                    health: HealthLevel::Healthy,
                    progress_label: "1/1 steps".to_owned(),
                    started_at_epoch_ms: 0,
                    duration_ms: 40_000,
                    git_revision: None,
                    steps: vec![PipelineStepSpan {
                        task_name: "test".to_owned(),
                        step_name: "unit".to_owned(),
                        phase: "Succeeded".to_owned(),
                        started_at_epoch_ms: 0,
                        finished_at_epoch_ms: Some(30_000),
                        duration_ms: 30_000,
                        exit_code: Some(0),
                        pod_name: None,
                        container_name: None,
                        depends_on: Vec::new(),
                    }],
                },
            ],
            idp_cards: Vec::new(),
            scanned_at_epoch_ms: 0,
        };
        let a = analyze_pipeline_analytics(&report);
        assert_eq!(a.total_runs, 2);
        assert_eq!(a.failed_runs, 1);
        assert!((a.failure_rate_pct - 50.0).abs() < 0.01);
        assert_eq!(a.oom_killed_runs, vec!["build-1".to_owned()]);
        assert_eq!(a.slowest_step_name.as_deref(), Some("compile"));
    }
}

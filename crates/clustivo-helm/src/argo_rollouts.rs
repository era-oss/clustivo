//! Pure-Rust Argo Rollouts parsers, Argo CD agentless Settings snapshot reader (with strict
//! secret redaction), dashboard report aggregator, and RFC 7396 merge-patch builders.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use clustivo_types::{
    ArgoAnalysisSummary, ArgoAppSetRow, ArgoCdDashboardReport, ArgoCdKpis, ArgoClusterSettingRow,
    ArgoConfigEntry, ArgoExperimentSummary, ArgoProjectRow, ArgoRepoSettingRow, ArgoRolloutAction,
    ArgoRolloutStep, ArgoRolloutStrategy, ArgoRolloutSummary, ArgoSettingsSnapshot, ClusterId,
    HealthLevel, ObjectKey, ResourceCategory, ResourceKindRef, ResourceUid,
};
use serde_json::{Value, json};

use crate::gitops::{
    parse_argocd_app_project, parse_argocd_application, parse_argocd_application_set,
};

const MAX_CONFIG_SUMMARY_LEN: usize = 160;
const ARGO_SECRET_TYPE_LABEL: &str = "argocd.argoproj.io/secret-type";

/// Parses an `argoproj.io/v1alpha1` `Rollout` into an [`ArgoRolloutSummary`] including its
/// Canary step pipeline or Blue-Green service metadata.
#[must_use]
pub fn parse_argo_rollout(cluster_id: &ClusterId, raw: &Value) -> Option<ArgoRolloutSummary> {
    let api_version = str_at(raw, "/apiVersion").unwrap_or("");
    if !api_version.is_empty() && !api_version.starts_with("argoproj.io/") {
        return None;
    }
    if str_at(raw, "/kind") != Some("Rollout") {
        return None;
    }
    let name = str_at(raw, "/metadata/name")
        .filter(|s| !s.is_empty())?
        .to_owned();
    let namespace = str_at(raw, "/metadata/namespace")
        .filter(|s| !s.is_empty())
        .unwrap_or("default")
        .to_owned();
    let version = api_version_suffix(api_version, "v1alpha1");
    let key = make_argo_key(
        cluster_id,
        &version,
        "Rollout",
        "rollouts",
        Some(&namespace),
        &name,
        raw,
    );

    let strategy = if raw
        .pointer("/spec/strategy/canary")
        .is_some_and(Value::is_object)
    {
        ArgoRolloutStrategy::Canary
    } else if raw
        .pointer("/spec/strategy/blueGreen")
        .is_some_and(Value::is_object)
    {
        ArgoRolloutStrategy::BlueGreen
    } else {
        ArgoRolloutStrategy::Unknown
    };

    let spec_paused = raw
        .pointer("/spec/paused")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let has_pause_conditions = raw
        .pointer("/status/pauseConditions")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty());
    let raw_phase = str_at(raw, "/status/phase").filter(|s| !s.is_empty());
    let phase = raw_phase
        .unwrap_or(if spec_paused || has_pause_conditions {
            "Paused"
        } else {
            "Unknown"
        })
        .to_owned();
    let paused = spec_paused || has_pause_conditions || phase.eq_ignore_ascii_case("Paused");

    let message = str_at(raw, "/status/message")
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            raw.pointer("/status/conditions")
                .and_then(Value::as_array)
                .and_then(|conds| {
                    conds
                        .iter()
                        .find_map(|c| str_at(c, "/message").filter(|s| !s.is_empty()))
                })
                .map(str::to_owned)
        })
        .or_else(|| {
            let aborted = raw
                .pointer("/status/abort")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let abort_msg = if aborted {
                Some("Rollout aborted")
            } else {
                str_at(raw, "/status/abort")
                    .or_else(|| str_at(raw, "/status/blueGreen/activeSelector"))
            };
            let stable_rs = str_at(raw, "/status/stableRS");
            let cur_hash = str_at(raw, "/status/currentPodHash");
            match (stable_rs, cur_hash, abort_msg) {
                (Some(s), Some(c), _) if s != c => Some(format!("RS {s} -> {c}")),
                (_, _, Some(m)) if !m.is_empty() => Some(m.to_owned()),
                _ => None,
            }
        });

    let replicas_desired = u32_at(raw, "/spec/replicas")
        .or_else(|| u32_at(raw, "/status/replicas"))
        .unwrap_or(0);
    let replicas_ready = u32_at(raw, "/status/readyReplicas")
        .or_else(|| u32_at(raw, "/status/availableReplicas"))
        .unwrap_or(0);
    let replicas_updated = u32_at(raw, "/status/updatedReplicas").unwrap_or(0);

    let current_step_index = raw
        .pointer("/status/currentStepIndex")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok());

    let steps = if strategy == ArgoRolloutStrategy::Canary {
        parse_canary_steps(raw, current_step_index, &phase, paused)
    } else {
        Vec::new()
    };
    let total_steps = steps.len();

    let canary_weight = u32_at(raw, "/status/canary/weights/canary/weight")
        .or_else(|| u32_at(raw, "/status/canary/weights/weight"));

    let template_image =
        str_at(raw, "/spec/template/spec/containers/0/image").filter(|s| !s.is_empty());
    let status_stable = str_at(raw, "/status/stableImage")
        .or_else(|| str_at(raw, "/status/blueGreen/activeImage"))
        .filter(|s| !s.is_empty());
    let status_canary = str_at(raw, "/status/canaryImage")
        .or_else(|| str_at(raw, "/status/canary/image"))
        .or_else(|| str_at(raw, "/status/blueGreen/previewImage"))
        .filter(|s| !s.is_empty());

    let stable_image = status_stable.or(template_image).map(str::to_owned);
    let canary_image = status_canary
        .or_else(|| {
            if strategy == ArgoRolloutStrategy::Canary && status_stable.is_some() {
                template_image
            } else {
                None
            }
        })
        .map(str::to_owned);

    let active_service = str_at(raw, "/spec/strategy/blueGreen/activeService")
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let preview_service = str_at(raw, "/spec/strategy/blueGreen/previewService")
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let auto_promotion_enabled = raw
        .pointer("/spec/strategy/blueGreen/autoPromotionEnabled")
        .and_then(Value::as_bool);

    let health = rollout_health(&phase, paused);

    Some(ArgoRolloutSummary {
        key,
        namespace,
        name,
        strategy,
        phase,
        message,
        replicas_desired,
        replicas_ready,
        replicas_updated,
        current_step_index,
        total_steps,
        canary_weight,
        paused,
        stable_image,
        canary_image,
        active_service,
        preview_service,
        auto_promotion_enabled,
        steps,
        health,
    })
}

/// Parses an `AnalysisTemplate`, `ClusterAnalysisTemplate`, or `AnalysisRun`
/// (`argoproj.io/v1alpha1`) into an [`ArgoAnalysisSummary`].
#[must_use]
pub fn parse_argo_analysis(cluster_id: &ClusterId, raw: &Value) -> Option<ArgoAnalysisSummary> {
    let api_version = str_at(raw, "/apiVersion").unwrap_or("");
    if !api_version.is_empty() && !api_version.starts_with("argoproj.io/") {
        return None;
    }
    let kind = str_at(raw, "/kind")?;
    let (plural, cluster_scoped) = match kind {
        "AnalysisTemplate" => ("analysistemplates", false),
        "ClusterAnalysisTemplate" => ("clusteranalysistemplates", true),
        "AnalysisRun" => ("analysisruns", false),
        _ => return None,
    };
    let name = str_at(raw, "/metadata/name")
        .filter(|s| !s.is_empty())?
        .to_owned();
    let namespace = if cluster_scoped {
        None
    } else {
        str_at(raw, "/metadata/namespace")
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    let version = api_version_suffix(api_version, "v1alpha1");
    let key = make_argo_key(
        cluster_id,
        &version,
        kind,
        plural,
        namespace.as_deref(),
        &name,
        raw,
    );

    let spec_metrics = raw.pointer("/spec/metrics").and_then(Value::as_array);
    let result_metrics = raw
        .pointer("/status/metricResults")
        .and_then(Value::as_array);

    let mut provider_set = BTreeSet::new();
    if let Some(metrics) = spec_metrics {
        for m in metrics {
            if let Some(providers) = m.get("provider").and_then(Value::as_object) {
                for p in providers.keys() {
                    if !p.is_empty() {
                        provider_set.insert(p.clone());
                    }
                }
            }
        }
    }

    let mut pass_count: usize = 0;
    let mut fail_count: usize = 0;
    if let Some(results) = result_metrics {
        for r in results {
            let succ = r.get("successful").and_then(Value::as_u64);
            let fail = r.get("failed").and_then(Value::as_u64);
            let err = r.get("error").and_then(Value::as_u64);
            if succ.is_some() || fail.is_some() || err.is_some() {
                pass_count += usize::try_from(succ.unwrap_or(0)).unwrap_or(usize::MAX);
                fail_count += usize::try_from(fail.unwrap_or(0).saturating_add(err.unwrap_or(0)))
                    .unwrap_or(usize::MAX);
            } else {
                match str_at(r, "/phase").unwrap_or("") {
                    "Successful" => pass_count += 1,
                    "Failed" | "Error" => fail_count += 1,
                    _ => {}
                }
            }
        }
    }

    let metric_count = spec_metrics
        .map(Vec::len)
        .filter(|&len| len > 0)
        .or_else(|| result_metrics.map(Vec::len))
        .unwrap_or(0);

    let phase = str_at(raw, "/status/phase")
        .filter(|s| !s.is_empty())
        .unwrap_or(if kind == "AnalysisRun" {
            "Unknown"
        } else {
            "Template"
        })
        .to_owned();
    let health = analysis_health(&phase);

    Some(ArgoAnalysisSummary {
        key,
        kind: kind.to_owned(),
        namespace,
        name,
        phase,
        providers: provider_set.into_iter().collect(),
        metric_count,
        pass_count,
        fail_count,
        health,
    })
}

/// Parses an `argoproj.io/v1alpha1` `Experiment` into an [`ArgoExperimentSummary`].
#[must_use]
pub fn parse_argo_experiment(cluster_id: &ClusterId, raw: &Value) -> Option<ArgoExperimentSummary> {
    let api_version = str_at(raw, "/apiVersion").unwrap_or("");
    if !api_version.is_empty() && !api_version.starts_with("argoproj.io/") {
        return None;
    }
    if str_at(raw, "/kind") != Some("Experiment") {
        return None;
    }
    let name = str_at(raw, "/metadata/name")
        .filter(|s| !s.is_empty())?
        .to_owned();
    let namespace = str_at(raw, "/metadata/namespace")
        .filter(|s| !s.is_empty())
        .unwrap_or("default")
        .to_owned();
    let version = api_version_suffix(api_version, "v1alpha1");
    let key = make_argo_key(
        cluster_id,
        &version,
        "Experiment",
        "experiments",
        Some(&namespace),
        &name,
        raw,
    );

    let template_count = raw
        .pointer("/spec/templates")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let phase = str_at(raw, "/status/phase")
        .filter(|s| !s.is_empty())
        .unwrap_or("Unknown")
        .to_owned();
    let message = str_at(raw, "/status/message")
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let health = analysis_health(&phase);

    Some(ArgoExperimentSummary {
        key,
        namespace,
        name,
        phase,
        template_count,
        message,
        health,
    })
}

/// Builds a strictly redacted, read-only [`ArgoSettingsSnapshot`] from Kubernetes Secrets and
/// ConfigMaps in the Argo CD install namespace.
///
/// Security invariant: sensitive Secret fields (`password`, `sshPrivateKey`, `tlsClientCertKey`,
/// `githubAppPrivateKey`, `config` tokens, etc.) are **never** decoded or returned. Only
/// explicitly allowlisted non-sensitive keys are read from Secrets. GPG key ConfigMaps expose
/// key IDs/fingerprints only.
#[must_use]
pub fn parse_argo_settings_snapshot(
    install_namespace: &str,
    secrets: &[Value],
    configmaps: &[Value],
) -> ArgoSettingsSnapshot {
    let mut repositories = Vec::new();
    let mut clusters = Vec::new();

    for secret in secrets {
        let Some(secret_name) = str_at(secret, "/metadata/name").filter(|s| !s.is_empty()) else {
            continue;
        };
        let namespace = str_at(secret, "/metadata/namespace")
            .filter(|s| !s.is_empty())
            .unwrap_or(install_namespace)
            .to_owned();
        let secret_type = secret
            .pointer("/metadata/labels")
            .and_then(Value::as_object)
            .and_then(|labels| labels.get(ARGO_SECRET_TYPE_LABEL))
            .and_then(Value::as_str);

        match secret_type {
            Some("repository" | "repo-creds") => {
                // Allowlist ONLY non-sensitive repository metadata keys.
                let url = read_secret_allowlisted(secret, "url").unwrap_or_default();
                let repo_type = read_secret_allowlisted(secret, "type")
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "git".to_owned());
                let project = read_secret_allowlisted(secret, "project").filter(|s| !s.is_empty());
                let enable_oci = read_secret_allowlisted(secret, "enableOCI")
                    .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                let insecure = read_secret_allowlisted(secret, "insecure")
                    .is_some_and(|v| v.eq_ignore_ascii_case("true"));

                repositories.push(ArgoRepoSettingRow {
                    secret_name: secret_name.to_owned(),
                    namespace,
                    url,
                    repo_type,
                    project,
                    enable_oci,
                    insecure,
                    is_creds_template: secret_type == Some("repo-creds"),
                });
            }
            Some("cluster") => {
                // Allowlist ONLY non-sensitive cluster metadata keys (NEVER decode `config`).
                let name = read_secret_allowlisted(secret, "name")
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| secret_name.to_owned());
                let server = read_secret_allowlisted(secret, "server").unwrap_or_default();
                let namespaces = read_secret_allowlisted(secret, "namespaces")
                    .map(|raw_ns| {
                        raw_ns
                            .split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();

                clusters.push(ArgoClusterSettingRow {
                    secret_name: secret_name.to_owned(),
                    namespace,
                    name,
                    server,
                    namespaces,
                });
            }
            _ => {}
        }
    }

    let mut config_entries = Vec::new();
    let mut rbac_entries = Vec::new();
    let mut gpg_key_ids_set = BTreeSet::new();

    for cm in configmaps {
        let Some(name) = str_at(cm, "/metadata/name") else {
            continue;
        };
        let Some(data) = cm.get("data").and_then(Value::as_object) else {
            continue;
        };
        match name {
            "argocd-cm" => {
                config_entries.extend(extract_safe_config_entries(data));
            }
            "argocd-rbac-cm" => {
                rbac_entries.extend(extract_safe_config_entries(data));
            }
            "argocd-gpg-keys-cm" => {
                for key_id in data.keys() {
                    if !key_id.is_empty() {
                        gpg_key_ids_set.insert(key_id.clone());
                    }
                }
            }
            _ => {}
        }
    }

    repositories.sort_by(|a, b| {
        a.namespace
            .cmp(&b.namespace)
            .then_with(|| a.secret_name.cmp(&b.secret_name))
    });
    clusters.sort_by(|a, b| {
        a.namespace
            .cmp(&b.namespace)
            .then_with(|| a.secret_name.cmp(&b.secret_name))
    });
    config_entries.sort_by(|a, b| a.key.cmp(&b.key));
    rbac_entries.sort_by(|a, b| a.key.cmp(&b.key));

    ArgoSettingsSnapshot {
        install_namespace: install_namespace.to_owned(),
        repositories,
        clusters,
        config_entries,
        rbac_entries,
        gpg_key_ids: gpg_key_ids_set.into_iter().collect(),
    }
}

/// Aggregates raw Argo CD and Argo Rollouts resources into a complete [`ArgoCdDashboardReport`].
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_argo_cd_dashboard_report(
    cluster_id: &ClusterId,
    namespace: Option<&str>,
    apps_raw: &[Value],
    app_sets_raw: &[Value],
    projects_raw: &[Value],
    rollouts_raw: &[Value],
    analyses_raw: &[Value],
    experiments_raw: &[Value],
    settings_secrets: &[Value],
    settings_configmaps: &[Value],
) -> ArgoCdDashboardReport {
    let install_namespace = apps_raw
        .iter()
        .chain(app_sets_raw.iter())
        .chain(projects_raw.iter())
        .find_map(|raw| str_at(raw, "/metadata/namespace").filter(|s| !s.is_empty()))
        .unwrap_or("argocd")
        .to_owned();

    let mut apps = Vec::with_capacity(apps_raw.len());
    let mut appset_child_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut project_app_counts: BTreeMap<(String, String), usize> = BTreeMap::new();

    for raw in apps_raw {
        let Ok(detail) = parse_argocd_application(cluster_id, raw) else {
            continue;
        };
        let app_ns = detail.summary.namespace.clone();

        if let Some(owners) = raw
            .pointer("/metadata/ownerReferences")
            .and_then(Value::as_array)
        {
            for owner in owners {
                if str_at(owner, "/kind") == Some("ApplicationSet")
                    && let Some(owner_name) = str_at(owner, "/name").filter(|s| !s.is_empty())
                {
                    *appset_child_counts
                        .entry((app_ns.clone(), owner_name.to_owned()))
                        .or_default() += 1;
                }
            }
        }

        let proj_name = str_at(raw, "/spec/project")
            .filter(|s| !s.is_empty())
            .unwrap_or("default")
            .to_owned();
        *project_app_counts.entry((app_ns, proj_name)).or_default() += 1;

        apps.push(detail.summary);
    }

    let mut app_sets = Vec::with_capacity(app_sets_raw.len());
    for raw in app_sets_raw {
        let Ok(parsed) = parse_argocd_application_set(cluster_id, raw) else {
            continue;
        };
        let generated_app_count = appset_child_counts
            .get(&(parsed.namespace.clone(), parsed.name.clone()))
            .copied()
            .unwrap_or(0);
        let has_error = parsed.conditions.iter().any(|c| {
            (c.condition_type.contains("Error") && c.status.eq_ignore_ascii_case("True"))
                || (c.condition_type.contains("UpToDate") && c.status.eq_ignore_ascii_case("False"))
        });
        let health = if has_error {
            HealthLevel::Error
        } else {
            HealthLevel::Healthy
        };
        let api_version = str_at(raw, "/apiVersion").unwrap_or("argoproj.io/v1alpha1");
        let version = api_version_suffix(api_version, "v1alpha1");
        let key = make_argo_key(
            cluster_id,
            &version,
            "ApplicationSet",
            "applicationsets",
            Some(&parsed.namespace),
            &parsed.name,
            raw,
        );
        app_sets.push(ArgoAppSetRow {
            key,
            namespace: parsed.namespace,
            name: parsed.name,
            generators: parsed.generators.into_iter().map(|g| g.kind).collect(),
            generated_app_count,
            health,
        });
    }

    let mut projects = Vec::with_capacity(projects_raw.len());
    for raw in projects_raw {
        let Ok(parsed) = parse_argocd_app_project(cluster_id, raw) else {
            continue;
        };
        let app_count = project_app_counts
            .get(&(parsed.namespace.clone(), parsed.name.clone()))
            .copied()
            .unwrap_or(0);
        let api_version = str_at(raw, "/apiVersion").unwrap_or("argoproj.io/v1alpha1");
        let version = api_version_suffix(api_version, "v1alpha1");
        let key = make_argo_key(
            cluster_id,
            &version,
            "AppProject",
            "appprojects",
            Some(&parsed.namespace),
            &parsed.name,
            raw,
        );
        projects.push(ArgoProjectRow {
            key,
            namespace: parsed.namespace,
            name: parsed.name,
            description: parsed.description,
            source_repos: parsed.source_repos,
            destination_count: parsed.destinations.len(),
            app_count,
            health: HealthLevel::Healthy,
        });
    }

    let rollouts: Vec<ArgoRolloutSummary> = rollouts_raw
        .iter()
        .filter_map(|r| parse_argo_rollout(cluster_id, r))
        .collect();
    let analyses: Vec<ArgoAnalysisSummary> = analyses_raw
        .iter()
        .filter_map(|a| parse_argo_analysis(cluster_id, a))
        .collect();
    let experiments: Vec<ArgoExperimentSummary> = experiments_raw
        .iter()
        .filter_map(|e| parse_argo_experiment(cluster_id, e))
        .collect();

    let rollouts_installed =
        !rollouts.is_empty() || !analyses.is_empty() || !experiments.is_empty();

    let mut kpis = ArgoCdKpis {
        apps_total: apps.len(),
        app_sets_total: app_sets.len(),
        projects_total: projects.len(),
        rollouts_total: rollouts.len(),
        ..ArgoCdKpis::default()
    };

    for app in &apps {
        match app.sync_status.as_str() {
            "Synced" => kpis.apps_synced += 1,
            "OutOfSync" => kpis.apps_out_of_sync += 1,
            _ => kpis.apps_unknown_sync += 1,
        }
        if app.suspended || app.health_status == "Suspended" {
            kpis.apps_suspended += 1;
        }
        match app.health_status.as_str() {
            "Healthy" => kpis.apps_healthy += 1,
            "Progressing" => kpis.apps_progressing += 1,
            "Degraded" => kpis.apps_degraded += 1,
            "Missing" => kpis.apps_missing += 1,
            _ => {}
        }
    }

    for ro in &rollouts {
        match ro.health {
            HealthLevel::Healthy => kpis.rollouts_healthy += 1,
            HealthLevel::Warning => kpis.rollouts_paused += 1,
            HealthLevel::Pending => kpis.rollouts_progressing += 1,
            HealthLevel::Error => kpis.rollouts_degraded += 1,
            HealthLevel::Unknown => {}
        }
    }

    let settings =
        parse_argo_settings_snapshot(&install_namespace, settings_secrets, settings_configmaps);

    ArgoCdDashboardReport {
        cluster_id: cluster_id.clone(),
        namespace: namespace.map(str::to_owned),
        install_namespace,
        rollouts_installed,
        kpis,
        apps,
        app_sets,
        projects,
        rollouts,
        analyses,
        experiments,
        settings,
    }
}

/// Builds RFC 7396 merge-patch payloads `(main_patch, optional_status_patch)` for an
/// [`ArgoRolloutAction`].
///
/// The split lets `clustivo-core` patch the `/status` subresource independently when API
/// discovery advertises `subresources: ["status"]`, or combine them otherwise.
#[must_use]
pub fn argo_rollout_action_patch(
    action: ArgoRolloutAction,
    now_rfc3339: &str,
) -> (Value, Option<Value>) {
    match action {
        ArgoRolloutAction::PromoteStep => (
            json!({ "spec": { "paused": false } }),
            Some(json!({ "status": { "pauseConditions": null } })),
        ),
        ArgoRolloutAction::PromoteFull => (
            json!({ "spec": { "paused": false } }),
            Some(json!({ "status": { "promoteFull": true, "pauseConditions": null } })),
        ),
        ArgoRolloutAction::Abort => (json!({}), Some(json!({ "status": { "abort": true } }))),
        ArgoRolloutAction::Retry => (json!({}), Some(json!({ "status": { "abort": false } }))),
        ArgoRolloutAction::Restart => (json!({ "spec": { "restartAt": now_rfc3339 } }), None),
    }
}

fn parse_canary_steps(
    raw: &Value,
    current_step_index: Option<usize>,
    phase: &str,
    rollout_paused: bool,
) -> Vec<ArgoRolloutStep> {
    let Some(steps_arr) = raw
        .pointer("/spec/strategy/canary/steps")
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    let healthy_complete =
        current_step_index.is_none() && phase.eq_ignore_ascii_case("Healthy") && !rollout_paused;

    steps_arr
        .iter()
        .enumerate()
        .map(|(index, step)| {
            let (kind, detail) = describe_canary_step(step);
            let (completed, current, paused) = if let Some(idx) = current_step_index {
                let is_completed = index < idx;
                let is_current = index == idx;
                let is_paused = is_current && rollout_paused;
                (is_completed, is_current, is_paused)
            } else {
                (healthy_complete, false, false)
            };
            ArgoRolloutStep {
                index,
                kind,
                detail,
                completed,
                current,
                paused,
            }
        })
        .collect()
}

fn describe_canary_step(step: &Value) -> (String, String) {
    let Some(map) = step.as_object() else {
        return ("unknown".to_owned(), String::new());
    };
    if let Some(w) = map.get("setWeight").and_then(Value::as_u64) {
        return ("setWeight".to_owned(), format!("{w}%"));
    }
    if let Some(pause) = map.get("pause") {
        let dur = pause
            .get("duration")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("manual");
        return ("pause".to_owned(), dur.to_owned());
    }
    if let Some(analysis) = map.get("analysis") {
        let names = analysis
            .get("templates")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|t| t.get("templateName").and_then(Value::as_str))
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "inline".to_owned());
        return ("analysis".to_owned(), names);
    }
    if let Some(exp) = map.get("experiment") {
        let detail = exp
            .get("duration")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                exp.get("templates")
                    .and_then(Value::as_array)
                    .map(|arr| format!("{} template(s)", arr.len()))
            })
            .unwrap_or_else(|| "experiment".to_owned());
        return ("experiment".to_owned(), detail);
    }
    if let Some(scale) = map.get("setCanaryScale") {
        let detail = if let Some(w) = scale.get("weight").and_then(Value::as_u64) {
            format!("weight {w}%")
        } else if let Some(r) = scale.get("replicas").and_then(Value::as_u64) {
            format!("replicas {r}")
        } else if scale
            .get("matchTrafficWeight")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            "matchTrafficWeight".to_owned()
        } else {
            String::new()
        };
        return ("setCanaryScale".to_owned(), detail);
    }
    if let Some(plugin) = map.get("plugin") {
        let name = plugin
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("plugin");
        return ("plugin".to_owned(), name.to_owned());
    }
    if let Some(first_key) = map.keys().next() {
        return (first_key.clone(), String::new());
    }
    ("unknown".to_owned(), String::new())
}

fn rollout_health(phase: &str, paused: bool) -> HealthLevel {
    if matches!(phase, "Degraded" | "Error" | "Aborted" | "Failed") {
        return HealthLevel::Error;
    }
    if paused || phase.eq_ignore_ascii_case("Paused") {
        return HealthLevel::Warning;
    }
    match phase {
        "Healthy" => HealthLevel::Healthy,
        "Progressing" => HealthLevel::Pending,
        _ => HealthLevel::Unknown,
    }
}

fn analysis_health(phase: &str) -> HealthLevel {
    match phase {
        "Successful" | "Healthy" | "Template" => HealthLevel::Healthy,
        "Running" | "Pending" | "Progressing" => HealthLevel::Pending,
        "Failed" | "Error" | "Aborted" => HealthLevel::Error,
        "Inconclusive" | "Paused" => HealthLevel::Warning,
        _ => HealthLevel::Unknown,
    }
}

/// Reads an explicitly allowlisted non-sensitive key from a Kubernetes Secret's `stringData`
/// or base64-encoded `data`. Returns `None` on missing key, invalid base64, or non-UTF-8 bytes.
fn read_secret_allowlisted(secret: &Value, key: &str) -> Option<String> {
    if let Some(plain) = secret
        .get("stringData")
        .and_then(Value::as_object)
        .and_then(|m| m.get(key))
        .and_then(Value::as_str)
    {
        return Some(plain.to_owned());
    }
    let encoded = secret
        .get("data")
        .and_then(Value::as_object)
        .and_then(|m| m.get(key))
        .and_then(Value::as_str)?;
    let bytes = BASE64_STANDARD.decode(encoded.trim()).ok()?;
    String::from_utf8(bytes).ok()
}

fn extract_safe_config_entries(data: &serde_json::Map<String, Value>) -> Vec<ArgoConfigEntry> {
    data.iter()
        .map(|(key, val)| {
            let value_summary = if looks_sensitive_config_key(key) {
                "<redacted>".to_owned()
            } else {
                let raw = val.as_str().unwrap_or("");
                if looks_sensitive_config_value(raw) {
                    "<redacted>".to_owned()
                } else {
                    summarize_config_value(raw)
                }
            };
            ArgoConfigEntry {
                key: key.clone(),
                value_summary,
            }
        })
        .collect()
}

fn looks_sensitive_config_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("password")
        || lower.contains("secret")
        || lower.contains("token")
        || lower.contains("privatekey")
        || lower.contains("private_key")
        || lower.contains("private-key")
        || lower.contains("credential")
        || lower.contains("apikey")
        || lower.contains("api_key")
        || lower.contains("api-key")
        || lower.contains("clientkey")
        || lower.contains("client-key")
        || lower.contains("tlskey")
        || lower.contains("passphrase")
}

fn looks_sensitive_config_value(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.contains("-----begin ")
        || lower.contains("clientsecret:")
        || lower.contains("client_secret:")
        || lower.contains("password:")
        || lower.contains("token:")
}

fn summarize_config_value(raw: &str) -> String {
    let collapsed = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" | ");
    if collapsed.chars().count() <= MAX_CONFIG_SUMMARY_LEN {
        collapsed
    } else {
        let truncated: String = collapsed.chars().take(MAX_CONFIG_SUMMARY_LEN).collect();
        format!("{truncated}...")
    }
}

#[allow(clippy::too_many_arguments)]
fn make_argo_key(
    cluster_id: &ClusterId,
    version: &str,
    kind: &str,
    plural: &str,
    namespace: Option<&str>,
    name: &str,
    raw: &Value,
) -> ObjectKey {
    let uid = str_at(raw, "/metadata/uid")
        .filter(|s| !s.is_empty())
        .map(ResourceUid::from)
        .unwrap_or_else(|| {
            ResourceUid::new(format!(
                "argoproj.io/{version}/{kind}/{}/{name}",
                namespace.unwrap_or("-")
            ))
        });
    ObjectKey {
        cluster_id: cluster_id.clone(),
        kind: ResourceKindRef {
            group: "argoproj.io".to_owned(),
            version: version.to_owned(),
            kind: kind.to_owned(),
            plural: plural.to_owned(),
            namespaced: namespace.is_some(),
            short_names: Vec::new(),
            category: ResourceCategory::Custom,
        },
        namespace: namespace.map(str::to_owned),
        name: name.to_owned(),
        uid,
    }
}

fn api_version_suffix(api_version: &str, default_ver: &str) -> String {
    api_version
        .split_once('/')
        .map(|(_, v)| v)
        .filter(|v| !v.is_empty())
        .unwrap_or(default_ver)
        .to_owned()
}

fn str_at<'a>(val: &'a Value, pointer: &str) -> Option<&'a str> {
    val.pointer(pointer).and_then(Value::as_str)
}

fn u32_at(val: &Value, pointer: &str) -> Option<u32> {
    val.pointer(pointer)
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
}

#[cfg(test)]
mod phase1_tests {
    use super::*;

    #[test]
    fn parse_argo_rollout_populates_rs_transition_fallback_message() {
        let raw = json!({
            "apiVersion": "argoproj.io/v1alpha1",
            "kind": "Rollout",
            "metadata": { "name": "api", "namespace": "prod" },
            "spec": { "replicas": 4, "strategy": { "canary": { "steps": [{ "setWeight": 25 }] } } },
            "status": {
                "phase": "Progressing",
                "stableRS": "6c4f9b7",
                "currentPodHash": "8d12aa4",
                "canary": { "weights": { "canary": { "weight": 25 } } }
            }
        });
        let summary = parse_argo_rollout(&ClusterId::from("c1"), &raw).unwrap();
        assert_eq!(summary.message.as_deref(), Some("RS 6c4f9b7 -> 8d12aa4"));
        assert_eq!(summary.canary_weight, Some(25));

        let aborted = json!({
            "apiVersion": "argoproj.io/v1alpha1",
            "kind": "Rollout",
            "metadata": { "name": "api", "namespace": "prod" },
            "spec": { "replicas": 4 },
            "status": { "phase": "Degraded", "abort": true }
        });
        let aborted_summary = parse_argo_rollout(&ClusterId::from("c1"), &aborted).unwrap();
        assert_eq!(aborted_summary.message.as_deref(), Some("Rollout aborted"));
    }
}

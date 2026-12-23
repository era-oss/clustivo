//! Argo CD and Flux CD dynamic CRD inspectors and reconcile/suspend patch builders.

use std::collections::BTreeSet;

use clustivo_types::{
    AppError, ArgoSyncOptions, ClusterId, ErrorKind, GitOpsAppSummary, GitOpsFleetCell,
    GitOpsFleetMatrix, GitOpsTool,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Managed resource reference extracted from an Argo CD `Application` or Flux `Kustomization`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitOpsManagedResource {
    pub group: String,
    pub version: String,
    pub kind: String,
    pub namespace: String,
    pub name: String,
    pub status: String,
    pub health: String,
}

/// Detailed view of a parsed Argo CD `Application` or Flux `Kustomization`/`HelmRelease`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitOpsAppDetail {
    pub summary: GitOpsAppSummary,
    pub target_revision: String,
    pub destination_namespace: String,
    pub destination_server: String,
    pub managed_resources: Vec<GitOpsManagedResource>,
}

/// Parsed summary for a Flux `GitRepository` source object.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FluxGitRepositorySummary {
    pub cluster_id: ClusterId,
    pub namespace: String,
    pub name: String,
    pub url: String,
    pub reference: String,
    pub revision: String,
    pub ready_status: String,
    pub suspended: bool,
    pub message: Option<String>,
}

/// Auto-dispatches parsing of a dynamic Argo CD or Flux resource JSON payload into a
/// unified [`GitOpsAppSummary`].
pub fn parse_gitops_object(
    cluster_id: &ClusterId,
    obj: &Value,
) -> Result<GitOpsAppSummary, AppError> {
    let api_version = obj.get("apiVersion").and_then(Value::as_str).unwrap_or("");
    let kind = obj.get("kind").and_then(Value::as_str).unwrap_or("");

    match (api_version, kind) {
        (v, "Application") if v.starts_with("argoproj.io/") => {
            Ok(parse_argocd_application(cluster_id, obj)?.summary)
        }
        (v, "Kustomization") if v.starts_with("kustomize.toolkit.fluxcd.io/") => {
            Ok(parse_flux_kustomization(cluster_id, obj)?.summary)
        }
        (v, "HelmRelease") if v.starts_with("helm.toolkit.fluxcd.io/") => {
            Ok(parse_flux_helm_release(cluster_id, obj)?.summary)
        }
        _ => Err(AppError::new(
            ErrorKind::Unsupported,
            format!("unsupported GitOps resource `{api_version} {kind}`"),
        )),
    }
}

/// Parses an Argo CD `Application` (`argoproj.io/v1alpha1`).
pub fn parse_argocd_application(
    cluster_id: &ClusterId,
    obj: &Value,
) -> Result<GitOpsAppDetail, AppError> {
    let name = str_at(obj, "/metadata/name")
        .ok_or_else(|| AppError::validation("Argo CD Application missing metadata.name"))?
        .to_owned();
    let namespace = str_at(obj, "/metadata/namespace")
        .unwrap_or("argocd")
        .to_owned();

    let sync_status = str_at(obj, "/status/sync/status")
        .unwrap_or("Unknown")
        .to_owned();
    let health_status = str_at(obj, "/status/health/status")
        .unwrap_or("Unknown")
        .to_owned();
    let revision = str_at(obj, "/status/sync/revision")
        .or_else(|| str_at(obj, "/status/sync/revisions/0"))
        .or_else(|| str_at(obj, "/spec/source/targetRevision"))
        .or_else(|| str_at(obj, "/spec/sources/0/targetRevision"))
        .unwrap_or("")
        .to_owned();
    let target_revision = str_at(obj, "/spec/source/targetRevision")
        .or_else(|| str_at(obj, "/spec/sources/0/targetRevision"))
        .unwrap_or("")
        .to_owned();
    let source_url = str_at(obj, "/spec/source/repoURL")
        .or_else(|| str_at(obj, "/spec/source/chart"))
        .or_else(|| str_at(obj, "/spec/sources/0/repoURL"))
        .or_else(|| str_at(obj, "/spec/sources/0/chart"))
        .unwrap_or("")
        .to_owned();
    let destination_namespace = str_at(obj, "/spec/destination/namespace")
        .unwrap_or("")
        .to_owned();
    let destination_server = str_at(obj, "/spec/destination/server")
        .or_else(|| str_at(obj, "/spec/destination/name"))
        .unwrap_or("")
        .to_owned();

    let base_message = str_at(obj, "/status/operationState/message")
        .or_else(|| str_at(obj, "/status/health/message"))
        .or_else(|| {
            obj.pointer("/status/conditions/0/message")
                .and_then(Value::as_str)
        })
        .map(str::to_owned);

    let multi_source_note = if obj.pointer("/spec/source").is_none() {
        obj.pointer("/spec/sources")
            .and_then(Value::as_array)
            .and_then(|sources| {
                if sources.is_empty() {
                    return None;
                }
                let chart = str_at(&sources[0], "/chart").filter(|s| !s.is_empty());
                if sources.len() > 1 {
                    Some(match chart {
                        Some(c) => format!("{} sources (chart: {c})", sources.len()),
                        None => format!("{} sources", sources.len()),
                    })
                } else {
                    chart.map(|c| format!("chart: {c}"))
                }
            })
    } else {
        None
    };

    let message = match (base_message, multi_source_note) {
        (Some(msg), Some(note)) if !msg.is_empty() => Some(format!("{msg} ({note})")),
        (Some(msg), _) => Some(msg),
        (None, Some(note)) => Some(note),
        (None, None) => None,
    };

    let automated_disabled = obj
        .pointer("/spec/syncPolicy/automated/enabled")
        .and_then(Value::as_bool)
        == Some(false);
    let legacy_suspended = obj
        .pointer("/spec/syncPolicy/automated")
        .is_some_and(Value::is_null)
        && str_at(obj, "/status/operationState/phase") == Some("Terminated");
    let suspended = automated_disabled || legacy_suspended;

    let managed_resources = obj
        .pointer("/status/resources")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|r| GitOpsManagedResource {
                    group: str_at(r, "/group").unwrap_or("").to_owned(),
                    version: str_at(r, "/version").unwrap_or("").to_owned(),
                    kind: str_at(r, "/kind").unwrap_or("").to_owned(),
                    namespace: str_at(r, "/namespace").unwrap_or("").to_owned(),
                    name: str_at(r, "/name").unwrap_or("").to_owned(),
                    status: str_at(r, "/status").unwrap_or("Unknown").to_owned(),
                    health: str_at(r, "/health/status").unwrap_or("").to_owned(),
                })
                .collect()
        })
        .unwrap_or_default();

    Ok(GitOpsAppDetail {
        summary: GitOpsAppSummary {
            cluster_id: cluster_id.clone(),
            tool: GitOpsTool::ArgoCd,
            namespace,
            name,
            sync_status,
            health_status,
            revision,
            source_url,
            suspended,
            message,
        },
        target_revision,
        destination_namespace,
        destination_server,
        managed_resources,
    })
}

/// Parses a Flux `Kustomization` (`kustomize.toolkit.fluxcd.io/*`).
pub fn parse_flux_kustomization(
    cluster_id: &ClusterId,
    obj: &Value,
) -> Result<GitOpsAppDetail, AppError> {
    let name = str_at(obj, "/metadata/name")
        .ok_or_else(|| AppError::validation("Flux Kustomization missing metadata.name"))?
        .to_owned();
    let namespace = str_at(obj, "/metadata/namespace")
        .unwrap_or("flux-system")
        .to_owned();
    let suspended = obj
        .pointer("/spec/suspend")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let (ready_status, message) = extract_ready_condition(obj);
    let sync_status = if suspended {
        "Suspended".to_owned()
    } else if ready_status == "True" {
        "Synced".to_owned()
    } else if ready_status == "False" {
        "OutOfSync".to_owned()
    } else {
        "Unknown".to_owned()
    };
    let health_status = match ready_status.as_str() {
        "True" => "Healthy".to_owned(),
        "False" => "Degraded".to_owned(),
        _ => "Unknown".to_owned(),
    };

    let revision = str_at(obj, "/status/lastAppliedRevision")
        .or_else(|| str_at(obj, "/status/lastAttemptedRevision"))
        .unwrap_or("")
        .to_owned();
    let source_kind = str_at(obj, "/spec/sourceRef/kind").unwrap_or("");
    let source_name = str_at(obj, "/spec/sourceRef/name").unwrap_or("");
    let path = str_at(obj, "/spec/path").unwrap_or("");
    let source_url = if path.is_empty() {
        format!("{source_kind}/{source_name}")
    } else {
        format!("{source_kind}/{source_name}:{path}")
    };
    let destination_namespace = str_at(obj, "/spec/targetNamespace")
        .unwrap_or(&namespace)
        .to_owned();

    let managed_resources = parse_flux_inventory(obj);

    Ok(GitOpsAppDetail {
        summary: GitOpsAppSummary {
            cluster_id: cluster_id.clone(),
            tool: GitOpsTool::FluxKustomization,
            namespace,
            name,
            sync_status,
            health_status,
            revision,
            source_url,
            suspended,
            message,
        },
        target_revision: str_at(obj, "/status/lastAttemptedRevision")
            .unwrap_or("")
            .to_owned(),
        destination_namespace,
        destination_server: String::new(),
        managed_resources,
    })
}

/// Parses a Flux `HelmRelease` (`helm.toolkit.fluxcd.io/*`).
pub fn parse_flux_helm_release(
    cluster_id: &ClusterId,
    obj: &Value,
) -> Result<GitOpsAppDetail, AppError> {
    let name = str_at(obj, "/metadata/name")
        .ok_or_else(|| AppError::validation("Flux HelmRelease missing metadata.name"))?
        .to_owned();
    let namespace = str_at(obj, "/metadata/namespace")
        .unwrap_or("flux-system")
        .to_owned();
    let suspended = obj
        .pointer("/spec/suspend")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let (ready_status, message) = extract_ready_condition(obj);
    let sync_status = if suspended {
        "Suspended".to_owned()
    } else if ready_status == "True" {
        "Synced".to_owned()
    } else if ready_status == "False" {
        "Failed".to_owned()
    } else {
        "Unknown".to_owned()
    };
    let health_status = match ready_status.as_str() {
        "True" => "Healthy".to_owned(),
        "False" => "Degraded".to_owned(),
        _ => "Unknown".to_owned(),
    };

    let revision = str_at(obj, "/status/lastAppliedRevision")
        .or_else(|| str_at(obj, "/status/history/0/chartVersion"))
        .or_else(|| str_at(obj, "/status/lastAttemptedRevision"))
        .or_else(|| str_at(obj, "/spec/chart/spec/version"))
        .unwrap_or("")
        .to_owned();
    let chart_name = str_at(obj, "/spec/chart/spec/chart").unwrap_or("");
    let repo_name = str_at(obj, "/spec/chart/spec/sourceRef/name").unwrap_or("");
    let source_url = if !repo_name.is_empty() || !chart_name.is_empty() {
        if repo_name.is_empty() {
            chart_name.to_owned()
        } else {
            format!("{repo_name}/{chart_name}")
        }
    } else {
        let ref_kind = str_at(obj, "/spec/chartRef/kind").unwrap_or("");
        let ref_name = str_at(obj, "/spec/chartRef/name").unwrap_or("");
        let ref_ns = str_at(obj, "/spec/chartRef/namespace").unwrap_or("");
        if ref_kind.is_empty() && ref_name.is_empty() {
            String::new()
        } else if ref_kind.is_empty() {
            ref_name.to_owned()
        } else if ref_ns.is_empty() {
            format!("{ref_kind}/{ref_name}")
        } else {
            format!("{ref_kind}/{ref_ns}/{ref_name}")
        }
    };
    let destination_namespace = str_at(obj, "/spec/targetNamespace")
        .unwrap_or(&namespace)
        .to_owned();
    let target_revision = str_at(obj, "/spec/chart/spec/version")
        .or_else(|| str_at(obj, "/status/lastAttemptedRevision"))
        .or_else(|| str_at(obj, "/status/history/0/chartVersion"))
        .unwrap_or("")
        .to_owned();

    Ok(GitOpsAppDetail {
        summary: GitOpsAppSummary {
            cluster_id: cluster_id.clone(),
            tool: GitOpsTool::FluxHelmRelease,
            namespace,
            name,
            sync_status,
            health_status,
            revision,
            source_url,
            suspended,
            message,
        },
        target_revision,
        destination_namespace,
        destination_server: String::new(),
        managed_resources: Vec::new(),
    })
}

/// Parses a Flux `GitRepository` (`source.toolkit.fluxcd.io/*`).
pub fn parse_flux_git_repository(
    cluster_id: &ClusterId,
    obj: &Value,
) -> Result<FluxGitRepositorySummary, AppError> {
    let name = str_at(obj, "/metadata/name")
        .ok_or_else(|| AppError::validation("Flux GitRepository missing metadata.name"))?
        .to_owned();
    let namespace = str_at(obj, "/metadata/namespace")
        .unwrap_or("flux-system")
        .to_owned();
    let suspended = obj
        .pointer("/spec/suspend")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let url = str_at(obj, "/spec/url").unwrap_or("").to_owned();
    let reference = str_at(obj, "/spec/ref/branch")
        .or_else(|| str_at(obj, "/spec/ref/tag"))
        .or_else(|| str_at(obj, "/spec/ref/semver"))
        .or_else(|| str_at(obj, "/spec/ref/commit"))
        .unwrap_or("")
        .to_owned();
    let revision = str_at(obj, "/status/artifact/revision")
        .unwrap_or("")
        .to_owned();
    let (ready_status, message) = extract_ready_condition(obj);

    Ok(FluxGitRepositorySummary {
        cluster_id: cluster_id.clone(),
        namespace,
        name,
        url,
        reference,
        revision,
        ready_status,
        suspended,
        message,
    })
}

/// Builds a merge-patch triggering an Argo CD Application refresh (`normal` or `hard`).
#[must_use]
pub fn argocd_refresh_patch(hard: bool) -> Value {
    let mode = if hard { "hard" } else { "normal" };
    json!({
        "metadata": {
            "annotations": {
                "argocd.argoproj.io/refresh": mode
            }
        }
    })
}

/// Builds a merge-patch triggering a Flux reconciliation request via annotation.
#[must_use]
pub fn flux_reconcile_patch(timestamp_rfc3339: &str) -> Value {
    json!({
        "metadata": {
            "annotations": {
                "reconcile.fluxcd.io/requestedAt": timestamp_rfc3339
            }
        }
    })
}

/// Builds a merge-patch toggling `spec.suspend` on a Flux resource (`FL-07`).
///
/// When resuming (`suspended == false`), also sets `reconcile.fluxcd.io/requestedAt` to the
/// current UTC RFC 3339 timestamp so Flux reconciles immediately instead of waiting for the next
/// `spec.interval`, and clears local/operator suspension attribution annotations.
#[must_use]
pub fn flux_suspend_patch(suspended: bool) -> Value {
    let now = utc_now_rfc3339();
    flux_suspend_patch_at(suspended, &now)
}

/// Deterministic variant of [`flux_suspend_patch`] accepting an explicit RFC 3339 UTC timestamp (`FL-07`).
#[must_use]
pub fn flux_suspend_patch_at(suspended: bool, timestamp_rfc3339: &str) -> Value {
    if suspended {
        json!({
            "metadata": {
                "annotations": {
                    "clustivo.io/suspendedAt": timestamp_rfc3339,
                    "clustivo.io/suspendedBy": "clustivo"
                }
            },
            "spec": {
                "suspend": true
            }
        })
    } else {
        json!({
            "metadata": {
                "annotations": {
                    "reconcile.fluxcd.io/requestedAt": timestamp_rfc3339,
                    "clustivo.io/suspendedAt": null,
                    "clustivo.io/suspendedBy": null,
                    "fluxcd.controlplane.io/suspended-by": null
                }
            },
            "spec": {
                "suspend": false
            }
        })
    }
}

fn utc_now_rfc3339() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs()) as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Summary of a single generator entry on an Argo CD `ApplicationSet`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgoGeneratorSummary {
    /// Generator kind (e.g. `list`, `clusters`, `git`, `matrix`, `merge`, `pullRequest`, `scmProvider`, `plugin`).
    pub kind: String,
    /// Compact human-readable detail extracted from the generator spec.
    pub detail: String,
}

/// Status condition extracted from an Argo CD `ApplicationSet` or `Application`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgoStatusCondition {
    pub condition_type: String,
    pub status: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_transition_time: Option<String>,
}

/// Parsed summary for an Argo CD `ApplicationSet` (`argoproj.io/v1alpha1`) (`F-12.3`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgoApplicationSetSummary {
    pub cluster_id: ClusterId,
    pub namespace: String,
    pub name: String,
    pub generators: Vec<ArgoGeneratorSummary>,
    pub template_name: String,
    pub template_namespace: String,
    pub template_project: String,
    pub template_repo_url: String,
    pub template_target_revision: String,
    pub template_destination_namespace: String,
    pub template_destination_server: String,
    pub conditions: Vec<ArgoStatusCondition>,
}

/// Destination entry inside an Argo CD `AppProject`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgoProjectDestination {
    pub server: String,
    pub namespace: String,
    pub name: String,
}

/// Group/Kind resource whitelist or blacklist entry inside an Argo CD `AppProject`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgoGroupKind {
    pub group: String,
    pub kind: String,
}

/// Parsed summary for an Argo CD `AppProject` (`argoproj.io/v1alpha1`) (`F-12.3`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgoAppProjectSummary {
    pub cluster_id: ClusterId,
    pub namespace: String,
    pub name: String,
    pub description: String,
    pub source_repos: Vec<String>,
    pub destinations: Vec<ArgoProjectDestination>,
    pub cluster_resource_whitelist: Vec<ArgoGroupKind>,
    pub cluster_resource_blacklist: Vec<ArgoGroupKind>,
    pub namespace_resource_whitelist: Vec<ArgoGroupKind>,
    pub roles_count: usize,
}

/// Specific resource selector for partial Argo CD Sync operations (`F-12.3`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgoSyncResourceTarget {
    #[serde(default)]
    pub group: String,
    pub kind: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
}

/// Parses an Argo CD `ApplicationSet` (`argoproj.io/v1alpha1`) (`F-12.3`).
pub fn parse_argocd_application_set(
    cluster_id: &ClusterId,
    obj: &Value,
) -> Result<ArgoApplicationSetSummary, AppError> {
    let name = str_at(obj, "/metadata/name")
        .ok_or_else(|| AppError::validation("Argo CD ApplicationSet missing metadata.name"))?
        .to_owned();
    let namespace = str_at(obj, "/metadata/namespace")
        .unwrap_or("argocd")
        .to_owned();

    let generators = obj
        .pointer("/spec/generators")
        .and_then(Value::as_array)
        .map(|items| items.iter().map(parse_argo_generator).collect())
        .unwrap_or_default();

    let template_name = str_at(obj, "/spec/template/metadata/name")
        .unwrap_or("")
        .to_owned();
    let template_namespace = str_at(obj, "/spec/template/metadata/namespace")
        .unwrap_or("")
        .to_owned();
    let template_project = str_at(obj, "/spec/template/spec/project")
        .unwrap_or("default")
        .to_owned();
    let template_repo_url = str_at(obj, "/spec/template/spec/source/repoURL")
        .or_else(|| {
            obj.pointer("/spec/template/spec/sources/0/repoURL")
                .and_then(Value::as_str)
        })
        .unwrap_or("")
        .to_owned();
    let template_target_revision = str_at(obj, "/spec/template/spec/source/targetRevision")
        .or_else(|| {
            obj.pointer("/spec/template/spec/sources/0/targetRevision")
                .and_then(Value::as_str)
        })
        .unwrap_or("")
        .to_owned();
    let template_destination_namespace = str_at(obj, "/spec/template/spec/destination/namespace")
        .unwrap_or("")
        .to_owned();
    let template_destination_server = str_at(obj, "/spec/template/spec/destination/server")
        .or_else(|| str_at(obj, "/spec/template/spec/destination/name"))
        .unwrap_or("")
        .to_owned();

    let conditions = obj
        .pointer("/status/conditions")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|c| ArgoStatusCondition {
                    condition_type: str_at(c, "/type").unwrap_or("").to_owned(),
                    status: str_at(c, "/status").unwrap_or("Unknown").to_owned(),
                    message: str_at(c, "/message").unwrap_or("").to_owned(),
                    last_transition_time: str_at(c, "/lastTransitionTime").map(str::to_owned),
                })
                .collect()
        })
        .unwrap_or_default();

    Ok(ArgoApplicationSetSummary {
        cluster_id: cluster_id.clone(),
        namespace,
        name,
        generators,
        template_name,
        template_namespace,
        template_project,
        template_repo_url,
        template_target_revision,
        template_destination_namespace,
        template_destination_server,
        conditions,
    })
}

fn parse_argo_generator(generator: &Value) -> ArgoGeneratorSummary {
    let Some(map) = generator.as_object() else {
        return ArgoGeneratorSummary {
            kind: "unknown".to_owned(),
            detail: String::new(),
        };
    };
    let Some((kind, body)) = map.iter().next() else {
        return ArgoGeneratorSummary {
            kind: "unknown".to_owned(),
            detail: String::new(),
        };
    };
    let detail = match kind.as_str() {
        "list" => {
            let count = body
                .get("elements")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            format!("{count} element(s)")
        }
        "git" => str_at(body, "/repoURL").unwrap_or("").to_owned(),
        "clusters" => body
            .pointer("/selector/matchLabels")
            .and_then(Value::as_object)
            .map(|labels| {
                labels
                    .iter()
                    .map(|(k, v)| format!("{k}={}", v.as_str().unwrap_or("")))
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_else(|| "all clusters".to_owned()),
        "matrix" | "merge" => {
            let nested = body
                .get("generators")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            format!("{nested} nested generator(s)")
        }
        "pullRequest" => {
            if let Some(repo) = str_at(body, "/github/repo") {
                format!("github:{repo}")
            } else if let Some(proj) = str_at(body, "/gitlab/project") {
                format!("gitlab:{proj}")
            } else {
                String::new()
            }
        }
        "scmProvider" => str_at(body, "/github/organization")
            .or_else(|| str_at(body, "/gitlab/group"))
            .unwrap_or("")
            .to_owned(),
        _ => String::new(),
    };
    ArgoGeneratorSummary {
        kind: kind.clone(),
        detail,
    }
}

/// Parses an Argo CD `AppProject` (`argoproj.io/v1alpha1`) (`F-12.3`).
pub fn parse_argocd_app_project(
    cluster_id: &ClusterId,
    obj: &Value,
) -> Result<ArgoAppProjectSummary, AppError> {
    let name = str_at(obj, "/metadata/name")
        .ok_or_else(|| AppError::validation("Argo CD AppProject missing metadata.name"))?
        .to_owned();
    let namespace = str_at(obj, "/metadata/namespace")
        .unwrap_or("argocd")
        .to_owned();
    let description = str_at(obj, "/spec/description").unwrap_or("").to_owned();

    let source_repos = obj
        .pointer("/spec/sourceRepos")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let destinations = obj
        .pointer("/spec/destinations")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|d| ArgoProjectDestination {
                    server: str_at(d, "/server").unwrap_or("").to_owned(),
                    namespace: str_at(d, "/namespace").unwrap_or("").to_owned(),
                    name: str_at(d, "/name").unwrap_or("").to_owned(),
                })
                .collect()
        })
        .unwrap_or_default();

    let cluster_resource_whitelist = parse_group_kind_list(obj, "/spec/clusterResourceWhitelist");
    let cluster_resource_blacklist = parse_group_kind_list(obj, "/spec/clusterResourceBlacklist");
    let namespace_resource_whitelist =
        parse_group_kind_list(obj, "/spec/namespaceResourceWhitelist");

    let roles_count = obj
        .pointer("/spec/roles")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);

    Ok(ArgoAppProjectSummary {
        cluster_id: cluster_id.clone(),
        namespace,
        name,
        description,
        source_repos,
        destinations,
        cluster_resource_whitelist,
        cluster_resource_blacklist,
        namespace_resource_whitelist,
        roles_count,
    })
}

fn parse_group_kind_list(obj: &Value, pointer: &str) -> Vec<ArgoGroupKind> {
    obj.pointer(pointer)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|item| ArgoGroupKind {
                    group: str_at(item, "/group").unwrap_or("").to_owned(),
                    kind: str_at(item, "/kind").unwrap_or("").to_owned(),
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Builds a merge-patch triggering an Argo CD `Application` sync operation (`F-12.3`).
///
/// Supports `prune`, `dry_run`, `apply_only`, `force`, `revision`, and optional partial
/// resource selection via `resources`.
#[must_use]
pub fn argocd_sync_patch(options: &ArgoSyncOptions, resources: &[ArgoSyncResourceTarget]) -> Value {
    let mut sync = serde_json::Map::new();
    sync.insert("prune".to_owned(), Value::Bool(options.prune));
    sync.insert("dryRun".to_owned(), Value::Bool(options.dry_run));

    if let Some(rev) = options.revision.as_deref()
        && !rev.trim().is_empty()
    {
        sync.insert("revision".to_owned(), Value::String(rev.trim().to_owned()));
    }

    let mut sync_options = Vec::new();
    if options.apply_only {
        sync_options.push(Value::String("ApplyOnly=true".to_owned()));
    }
    if !sync_options.is_empty() {
        sync.insert("syncOptions".to_owned(), Value::Array(sync_options));
    }

    if options.force {
        sync.insert(
            "syncStrategy".to_owned(),
            json!({
                "apply": {
                    "force": true
                }
            }),
        );
    }

    if !resources.is_empty() {
        let targets = resources
            .iter()
            .map(|r| {
                let mut m = serde_json::Map::new();
                m.insert("group".to_owned(), Value::String(r.group.clone()));
                m.insert("kind".to_owned(), Value::String(r.kind.clone()));
                m.insert("name".to_owned(), Value::String(r.name.clone()));
                if let Some(ns) = &r.namespace
                    && !ns.is_empty()
                {
                    m.insert("namespace".to_owned(), Value::String(ns.clone()));
                }
                Value::Object(m)
            })
            .collect();
        sync.insert("resources".to_owned(), Value::Array(targets));
    }

    json!({
        "operation": {
            "initiatedBy": {
                "username": "clustivo",
                "automated": false
            },
            "sync": Value::Object(sync)
        }
    })
}

/// Builds a merge-patch terminating an in-flight Argo CD operation.
#[must_use]
pub fn argocd_terminate_patch() -> Value {
    json!({
        "operation": null
    })
}

/// Builds a deterministic multi-cluster GitOps Fleet sync matrix across Argo CD & Flux apps (`F-12.4`).
#[must_use]
pub fn build_gitops_fleet_matrix(apps: &[GitOpsAppSummary]) -> GitOpsFleetMatrix {
    let mut cluster_set = BTreeSet::new();
    let mut app_set = BTreeSet::new();
    let mut cells = Vec::with_capacity(apps.len());

    for app in apps {
        cluster_set.insert(app.cluster_id.clone());
        app_set.insert(app.name.clone());
        cells.push(GitOpsFleetCell {
            cluster_id: app.cluster_id.clone(),
            app_name: app.name.clone(),
            namespace: app.namespace.clone(),
            tool: app.tool,
            sync_status: app.sync_status.clone(),
            health_status: app.health_status.clone(),
            revision: app.revision.clone(),
            suspended: app.suspended,
        });
    }

    cells.sort_by(|a, b| {
        a.app_name
            .cmp(&b.app_name)
            .then_with(|| a.cluster_id.cmp(&b.cluster_id))
            .then_with(|| a.namespace.cmp(&b.namespace))
    });

    GitOpsFleetMatrix {
        clusters: cluster_set.into_iter().collect(),
        apps: app_set.into_iter().collect(),
        cells,
    }
}

/// Looks up a single `(app_name, cluster_id)` cell inside a [`GitOpsFleetMatrix`].
#[must_use]
pub fn lookup_fleet_cell<'a>(
    matrix: &'a GitOpsFleetMatrix,
    app_name: &str,
    cluster_id: &ClusterId,
) -> Option<&'a GitOpsFleetCell> {
    matrix
        .cells
        .iter()
        .find(|c| c.app_name == app_name && &c.cluster_id == cluster_id)
}

fn str_at<'a>(val: &'a Value, pointer: &str) -> Option<&'a str> {
    val.pointer(pointer).and_then(Value::as_str)
}

fn extract_ready_condition(obj: &Value) -> (String, Option<String>) {
    let Some(conditions) = obj.pointer("/status/conditions").and_then(Value::as_array) else {
        return ("Unknown".to_owned(), None);
    };
    for cond in conditions {
        if str_at(cond, "/type") == Some("Ready") {
            let status = str_at(cond, "/status").unwrap_or("Unknown").to_owned();
            let message = str_at(cond, "/message").map(str::to_owned);
            return (status, message);
        }
    }
    ("Unknown".to_owned(), None)
}

/// Parses Flux `status.inventory.entries[].id` encoded as `<namespace>_<name>_<group>_<kind>`.
///
/// Uses `split_once('_')` for `namespace` and `rsplit_once('_')` twice for `(group, kind)` so
/// resource names containing `_` remain intact.
pub(crate) fn parse_flux_inventory(obj: &Value) -> Vec<GitOpsManagedResource> {
    let Some(entries) = obj
        .pointer("/status/inventory/entries")
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    entries
        .iter()
        .filter_map(|entry| {
            let id = str_at(entry, "/id")?;
            let version = str_at(entry, "/v").unwrap_or("").to_owned();
            let (namespace, rest) = id.split_once('_')?;
            let (rest, kind) = rest.rsplit_once('_')?;
            let (name, group) = rest.rsplit_once('_')?;
            Some(GitOpsManagedResource {
                group: group.to_owned(),
                version,
                kind: kind.to_owned(),
                namespace: namespace.to_owned(),
                name: name.to_owned(),
                status: "Applied".to_owned(),
                health: String::new(),
            })
        })
        .collect()
}

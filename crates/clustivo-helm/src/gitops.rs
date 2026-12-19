//! Argo CD and Flux CD dynamic CRD inspectors and reconcile/suspend patch builders.

use clustivo_types::{AppError, ClusterId, ErrorKind, GitOpsAppSummary, GitOpsTool};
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
        .or_else(|| str_at(obj, "/spec/source/targetRevision"))
        .unwrap_or("")
        .to_owned();
    let target_revision = str_at(obj, "/spec/source/targetRevision")
        .unwrap_or("")
        .to_owned();
    let source_url = str_at(obj, "/spec/source/repoURL")
        .or_else(|| {
            obj.pointer("/spec/sources/0/repoURL")
                .and_then(Value::as_str)
        })
        .unwrap_or("")
        .to_owned();
    let destination_namespace = str_at(obj, "/spec/destination/namespace")
        .unwrap_or("")
        .to_owned();
    let destination_server = str_at(obj, "/spec/destination/server")
        .or_else(|| str_at(obj, "/spec/destination/name"))
        .unwrap_or("")
        .to_owned();

    let message = str_at(obj, "/status/operationState/message")
        .or_else(|| str_at(obj, "/status/health/message"))
        .or_else(|| {
            obj.pointer("/status/conditions/0/message")
                .and_then(Value::as_str)
        })
        .map(str::to_owned);

    let suspended = obj
        .pointer("/spec/syncPolicy/automated")
        .is_some_and(Value::is_null)
        && str_at(obj, "/status/operationState/phase") == Some("Terminated");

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
        .or_else(|| str_at(obj, "/spec/chart/spec/version"))
        .unwrap_or("")
        .to_owned();
    let chart_name = str_at(obj, "/spec/chart/spec/chart").unwrap_or("");
    let repo_name = str_at(obj, "/spec/chart/spec/sourceRef/name").unwrap_or("");
    let source_url = if repo_name.is_empty() {
        chart_name.to_owned()
    } else {
        format!("{repo_name}/{chart_name}")
    };
    let destination_namespace = str_at(obj, "/spec/targetNamespace")
        .unwrap_or(&namespace)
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
        target_revision: str_at(obj, "/spec/chart/spec/version")
            .unwrap_or("")
            .to_owned(),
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

/// Builds a merge-patch toggling `spec.suspend` on a Flux resource.
#[must_use]
pub fn flux_suspend_patch(suspended: bool) -> Value {
    json!({
        "spec": {
            "suspend": suspended
        }
    })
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
fn parse_flux_inventory(obj: &Value) -> Vec<GitOpsManagedResource> {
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
            let mut parts = id.splitn(4, '_');
            let namespace = parts.next().unwrap_or("").to_owned();
            let name = parts.next().unwrap_or("").to_owned();
            let group = parts.next().unwrap_or("").to_owned();
            let kind = parts.next().unwrap_or("").to_owned();
            Some(GitOpsManagedResource {
                group,
                version,
                kind,
                namespace,
                name,
                status: "Applied".to_owned(),
                health: String::new(),
            })
        })
        .collect()
}

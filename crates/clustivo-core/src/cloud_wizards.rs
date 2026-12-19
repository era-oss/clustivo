//! Guided local Cloud Cluster Discovery & Non-Destructive Import Wizards (`F-01.10`)
//! for AWS EKS (`aws`), Azure AKS (`az`), and GCP GKE (`gcloud`).
//!
//! Zero cloud credentials are stored by Clustivo; all discovery runs local opt-in CLIs via
//! `command_no_window` with explicit argument vectors, and imports write strictly into an
//! isolated Clustivo-managed kubeconfig file so `~/.kube/config` is never silently mutated.

use std::collections::HashSet;
use std::io::ErrorKind as IoErrorKind;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use clustivo_platform::process::{command_no_window, resolve_login_shell_path};
use clustivo_platform::{StandardPaths, enforce_private_file_permissions, ensure_private_dir};
use clustivo_types::{AppError, CloudProviderKind, DiscoveredCloudCluster, ErrorKind};
use serde_json::Value;

const CLOUD_CLI_TIMEOUT: Duration = Duration::from_secs(30);

/// Strictly validates a cloud CLI identifier (`cluster.name`, `region`, `account_or_project`)
/// against flag injection (`SEC-03`): non-empty, no leading `-`, allowlist `[A-Za-z0-9._:/-]`.
pub fn validate_cloud_cli_token<'a>(field: &str, value: &'a str) -> Result<&'a str, AppError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(AppError::validation(format!(
            "cloud {field} must not be empty"
        )));
    }
    if trimmed.starts_with('-') {
        return Err(AppError::validation(format!(
            "cloud {field} `{trimmed}` must not start with `-`"
        )));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '/' | '-'))
    {
        return Err(AppError::validation(format!(
            "cloud {field} `{trimmed}` contains disallowed characters"
        )));
    }
    Ok(trimmed)
}

/// Validates all CLI-interpolated fields of a [`DiscoveredCloudCluster`] (`SEC-03`).
pub fn validate_discovered_cloud_cluster(cluster: &DiscoveredCloudCluster) -> Result<(), AppError> {
    validate_cloud_cli_token("cluster name", &cluster.name)?;
    match cluster.provider {
        CloudProviderKind::AwsEks => {
            validate_cloud_cli_token("region", &cluster.region)?;
            if !cluster.account_or_project.trim().is_empty() {
                validate_cloud_cli_token("account_or_project", &cluster.account_or_project)?;
            }
        }
        CloudProviderKind::AzureAks => {
            if !cluster.region.trim().is_empty() {
                validate_cloud_cli_token("region", &cluster.region)?;
            }
            validate_cloud_cli_token("resource group", &cluster.account_or_project)?;
        }
        CloudProviderKind::GcpGke => {
            validate_cloud_cli_token("region", &cluster.region)?;
            validate_cloud_cli_token("project", &cluster.account_or_project)?;
        }
    }
    Ok(())
}

/// Discovers clusters for `provider` by invoking the local `aws`, `az`, or `gcloud` CLI.
pub async fn discover_cloud_clusters(
    provider: CloudProviderKind,
    region: Option<&str>,
    existing_contexts: &HashSet<String>,
    binary_override: Option<&Path>,
) -> Result<Vec<DiscoveredCloudCluster>, AppError> {
    let validated_region = match region.map(str::trim).filter(|s| !s.is_empty()) {
        Some(r) => Some(validate_cloud_cli_token("region", r)?),
        None => None,
    };
    let (default_bin, args) = match provider {
        CloudProviderKind::AwsEks => {
            let mut a = vec![
                "eks".to_owned(),
                "list-clusters".to_owned(),
                "--output".to_owned(),
                "json".to_owned(),
            ];
            if let Some(r) = validated_region {
                a.push("--region".to_owned());
                a.push(r.to_owned());
            }
            ("aws", a)
        }
        CloudProviderKind::AzureAks => (
            "az",
            vec![
                "aks".to_owned(),
                "list".to_owned(),
                "-o".to_owned(),
                "json".to_owned(),
            ],
        ),
        CloudProviderKind::GcpGke => {
            let mut a = vec![
                "container".to_owned(),
                "clusters".to_owned(),
                "list".to_owned(),
                "--format=json".to_owned(),
            ];
            if let Some(r) = validated_region {
                a.push(format!("--zone={r}"));
            }
            ("gcloud", a)
        }
    };

    let bin = binary_override
        .map(Path::as_os_str)
        .unwrap_or_else(|| std::ffi::OsStr::new(default_bin));

    let stdout = run_cloud_cli(bin, &args, None).await?;
    match provider {
        CloudProviderKind::AwsEks => {
            let effective_region = region
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned)
                .or_else(|| std::env::var("AWS_REGION").ok())
                .or_else(|| std::env::var("AWS_DEFAULT_REGION").ok())
                .unwrap_or_else(|| "us-east-1".to_owned());
            let profile = std::env::var("AWS_PROFILE").unwrap_or_else(|_| "default".to_owned());
            parse_eks_clusters_json(&stdout, &effective_region, &profile, existing_contexts)
        }
        CloudProviderKind::AzureAks => parse_aks_clusters_json(&stdout, region, existing_contexts),
        CloudProviderKind::GcpGke => parse_gke_clusters_json(&stdout, region, existing_contexts),
    }
}

/// Parses JSON output from `aws eks list-clusters --output json`.
pub fn parse_eks_clusters_json(
    raw_json: &str,
    region: &str,
    account_or_profile: &str,
    existing_contexts: &HashSet<String>,
) -> Result<Vec<DiscoveredCloudCluster>, AppError> {
    let val: Value = serde_json::from_str(raw_json)
        .map_err(|e| AppError::validation(format!("failed parsing aws eks JSON: {e}")))?;
    let names = val
        .get("clusters")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut out = Vec::new();
    for item in names {
        let Some(name) = item.as_str() else {
            continue;
        };
        let already_imported = existing_contexts.iter().any(|c| c.contains(name));
        out.push(DiscoveredCloudCluster {
            provider: CloudProviderKind::AwsEks,
            name: name.to_owned(),
            region: region.to_owned(),
            account_or_project: account_or_profile.to_owned(),
            version: None,
            endpoint: None,
            already_imported,
            import_command_hint: format!(
                "aws eks update-kubeconfig --name {name} --region {region}"
            ),
        });
    }
    Ok(out)
}

/// Parses JSON output from `az aks list -o json`.
pub fn parse_aks_clusters_json(
    raw_json: &str,
    region_filter: Option<&str>,
    existing_contexts: &HashSet<String>,
) -> Result<Vec<DiscoveredCloudCluster>, AppError> {
    let val: Value = serde_json::from_str(raw_json)
        .map_err(|e| AppError::validation(format!("failed parsing az aks JSON: {e}")))?;
    let arr = val.as_array().cloned().unwrap_or_default();
    let mut out = Vec::new();
    for item in arr {
        let Some(name) = item.get("name").and_then(Value::as_str) else {
            continue;
        };
        let location = item
            .get("location")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        if let Some(rf) = region_filter.filter(|s| !s.trim().is_empty())
            && !location.eq_ignore_ascii_case(rf.trim())
        {
            continue;
        }
        let rg = item
            .get("resourceGroup")
            .and_then(Value::as_str)
            .unwrap_or("default");
        let version = item
            .get("kubernetesVersion")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let endpoint = item
            .get("fqdn")
            .and_then(Value::as_str)
            .map(|f| format!("https://{f}"));
        let already_imported = existing_contexts.iter().any(|c| c.contains(name));
        out.push(DiscoveredCloudCluster {
            provider: CloudProviderKind::AzureAks,
            name: name.to_owned(),
            region: location.to_owned(),
            account_or_project: rg.to_owned(),
            version,
            endpoint,
            already_imported,
            import_command_hint: format!(
                "az aks get-credentials --name {name} --resource-group {rg}"
            ),
        });
    }
    Ok(out)
}

/// Parses JSON output from `gcloud container clusters list --format=json`.
pub fn parse_gke_clusters_json(
    raw_json: &str,
    region_filter: Option<&str>,
    existing_contexts: &HashSet<String>,
) -> Result<Vec<DiscoveredCloudCluster>, AppError> {
    let val: Value = serde_json::from_str(raw_json)
        .map_err(|e| AppError::validation(format!("failed parsing gcloud gke JSON: {e}")))?;
    let arr = val.as_array().cloned().unwrap_or_default();
    let mut out = Vec::new();
    for item in arr {
        let Some(name) = item.get("name").and_then(Value::as_str) else {
            continue;
        };
        let location = item
            .get("location")
            .or_else(|| item.get("zone"))
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        if let Some(rf) = region_filter.filter(|s| !s.trim().is_empty())
            && !location.eq_ignore_ascii_case(rf.trim())
        {
            continue;
        }
        let project = item
            .get("selfLink")
            .and_then(Value::as_str)
            .and_then(extract_gcp_project_from_self_link)
            .unwrap_or_else(|| "default".to_owned());
        let version = item
            .get("currentMasterVersion")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let endpoint = item
            .get("endpoint")
            .and_then(Value::as_str)
            .map(|e| format!("https://{e}"));
        let already_imported = existing_contexts.iter().any(|c| c.contains(name));
        out.push(DiscoveredCloudCluster {
            provider: CloudProviderKind::GcpGke,
            name: name.to_owned(),
            region: location.to_owned(),
            account_or_project: project.clone(),
            version,
            endpoint,
            already_imported,
            import_command_hint: format!(
                "gcloud container clusters get-credentials {name} --region {location} --project {project}"
            ),
        });
    }
    Ok(out)
}

/// Builds the non-destructive CLI command targeting an isolated kubeconfig path
/// (never mutating `~/.kube/config`).
#[must_use]
pub fn build_import_command_args(
    cluster: &DiscoveredCloudCluster,
    target_kubeconfig: &Path,
) -> (&'static str, Vec<String>, Option<(&'static str, String)>) {
    let target_str = target_kubeconfig.display().to_string();
    match cluster.provider {
        CloudProviderKind::AwsEks => (
            "aws",
            vec![
                "eks".to_owned(),
                "update-kubeconfig".to_owned(),
                "--name".to_owned(),
                cluster.name.clone(),
                "--region".to_owned(),
                cluster.region.clone(),
                "--kubeconfig".to_owned(),
                target_str,
            ],
            None,
        ),
        CloudProviderKind::AzureAks => (
            "az",
            vec![
                "aks".to_owned(),
                "get-credentials".to_owned(),
                "--name".to_owned(),
                cluster.name.clone(),
                "--resource-group".to_owned(),
                cluster.account_or_project.clone(),
                "--file".to_owned(),
                target_str,
            ],
            None,
        ),
        CloudProviderKind::GcpGke => (
            "gcloud",
            vec![
                "container".to_owned(),
                "clusters".to_owned(),
                "get-credentials".to_owned(),
                "--region".to_owned(),
                cluster.region.clone(),
                "--project".to_owned(),
                cluster.account_or_project.clone(),
                "--".to_owned(),
                cluster.name.clone(),
            ],
            Some(("KUBECONFIG", target_str)),
        ),
    }
}

/// Executes a non-destructive cloud cluster kubeconfig import into an isolated Clustivo-managed
/// directory (`<config_dir>/cloud-kubeconfigs/`, `0o700` on Unix; imported file `0o600` on Unix),
/// leaving `~/.kube/config` completely untouched (`SEC-03`, `SEC-19`).
pub async fn import_cloud_cluster_non_destructive(
    cluster: &DiscoveredCloudCluster,
    paths: &StandardPaths,
    binary_override: Option<&Path>,
) -> Result<PathBuf, AppError> {
    validate_discovered_cloud_cluster(cluster)?;
    let dir = paths.config_dir.join("cloud-kubeconfigs");
    ensure_private_dir(&dir)
        .map_err(|e| AppError::config(format!("failed creating cloud-kubeconfigs dir: {e}")))?;

    let safe_name: String = cluster
        .name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let provider_tag = match cluster.provider {
        CloudProviderKind::AwsEks => "eks",
        CloudProviderKind::AzureAks => "aks",
        CloudProviderKind::GcpGke => "gke",
    };
    let target_file = dir.join(format!("{provider_tag}-{safe_name}.yaml"));

    let (default_bin, args, extra_env) = build_import_command_args(cluster, &target_file);
    let bin = binary_override
        .map(Path::as_os_str)
        .unwrap_or_else(|| std::ffi::OsStr::new(default_bin));
    let _ = run_cloud_cli(bin, &args, extra_env.as_ref()).await?;
    if target_file.exists() {
        enforce_private_file_permissions(&target_file).map_err(|e| {
            AppError::config(format!(
                "failed setting private permissions on imported kubeconfig `{}`: {e}",
                target_file.display()
            ))
        })?;
    }
    Ok(target_file)
}

async fn run_cloud_cli(
    binary: &std::ffi::OsStr,
    args: &[String],
    extra_env: Option<&(&'static str, String)>,
) -> Result<String, AppError> {
    let mut cmd = command_no_window(binary);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    if cfg!(target_os = "macos")
        && let Some(path) = resolve_login_shell_path().await
    {
        cmd.env("PATH", path);
    }
    if let Some((k, v)) = extra_env {
        cmd.env(k, v);
    }

    let child = cmd.spawn().map_err(|err| {
        if err.kind() == IoErrorKind::NotFound {
            let name = Path::new(binary).display().to_string();
            AppError::new(
                ErrorKind::Unsupported,
                format!("Cloud CLI `{name}` is not installed or not in PATH"),
            )
        } else {
            AppError::internal(format!("failed spawning cloud CLI: {err}"))
        }
    })?;

    let output = tokio::time::timeout(CLOUD_CLI_TIMEOUT, child.wait_with_output())
        .await
        .map_err(|_| AppError::internal("cloud CLI command timed out"))?
        .map_err(|err| AppError::internal(format!("cloud CLI wait failed: {err}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(AppError::new(
            ErrorKind::Auth,
            format!("cloud CLI command failed: {stderr}"),
        ));
    }

    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn extract_gcp_project_from_self_link(link: &str) -> Option<String> {
    let parts: Vec<&str> = link.split('/').collect();
    parts
        .windows(2)
        .find(|w| w[0] == "projects")
        .map(|w| w[1].to_owned())
}

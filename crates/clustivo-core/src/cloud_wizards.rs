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
use tokio::io::AsyncReadExt;

use crate::safety::SafetyGuard;
use crate::security::sanitize_https_external_url;

const CLOUD_CLI_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CLOUD_CLI_STDOUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_CLOUD_CLI_STDERR_BYTES: usize = 256 * 1024;

/// Strictly validates a cloud CLI identifier (`cluster.name`, `region`, `account_or_project`)
/// against flag injection (`SEC-03`, `DR-29`): non-empty, already trimmed (no leading/trailing
/// whitespace or `\r`/`\n`), no leading `-`, allowlist `[A-Za-z0-9._:/-]`.
pub fn validate_cloud_cli_token<'a>(field: &str, value: &'a str) -> Result<&'a str, AppError> {
    if value.is_empty() {
        return Err(AppError::validation(format!(
            "cloud {field} must not be empty"
        )));
    }
    if value.trim() != value {
        return Err(AppError::validation(format!(
            "cloud {field} must not have leading or trailing whitespace"
        )));
    }
    if value.starts_with('-') {
        return Err(AppError::validation(format!(
            "cloud {field} `{value}` must not start with `-`"
        )));
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '/' | '-'))
    {
        return Err(AppError::validation(format!(
            "cloud {field} `{value}` contains disallowed characters"
        )));
    }
    Ok(value)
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

/// Returns `true` when a GCP GKE location string is a single zone (e.g. `us-central1-a`,
/// `europe-west1-b`) rather than a multi-zone region (e.g. `us-central1`, `europe-west1`) (`T3-10`).
#[must_use]
pub fn is_gke_zonal_location(location: &str) -> bool {
    let trimmed = location.trim();
    let Some((prefix, suffix)) = trimmed.rsplit_once('-') else {
        return false;
    };
    suffix.len() == 1
        && suffix.bytes().all(|b| b.is_ascii_lowercase())
        && prefix.contains('-')
        && prefix.as_bytes().last().is_some_and(u8::is_ascii_digit)
}

/// Returns `true` when an existing kubeconfig context name refers to `cluster_name` using exact
/// or cloud-delimiter-aware matching (preventing false substring hits such as `prod` matching
/// `prod-canary`) (`T3-10`).
#[must_use]
pub fn context_matches_cluster_name(context_name: &str, cluster_name: &str) -> bool {
    let ctx = context_name.trim();
    let name = cluster_name.trim();
    if ctx.is_empty() || name.is_empty() {
        return false;
    }
    if ctx == name {
        return true;
    }
    // AWS EKS ARN (`arn:aws:eks:<region>:<acct>:cluster/<name>`) or slash-delimited context
    if ctx.rsplit_once('/').is_some_and(|(_, tail)| tail == name) {
        return true;
    }
    // GCP GKE context (`gke_<project>_<location>_<name>`) or underscore-delimited suffix
    if ctx.rsplit_once('_').is_some_and(|(_, tail)| tail == name) {
        return true;
    }
    // User@cluster or colon-delimited suffix (`admin@<name>`, `ctx:<name>`)
    if ctx
        .rsplit_once(['@', ':'])
        .is_some_and(|(_, tail)| tail == name)
    {
        return true;
    }
    false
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
                let flag = if is_gke_zonal_location(r) {
                    format!("--zone={r}")
                } else {
                    format!("--region={r}")
                };
                a.push(flag);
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

/// Enriched cloud discovery entry carrying Kubernetes version, provider status, and
/// kubeconfig-diff metadata alongside [`DiscoveredCloudCluster`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloudClusterDiffMetadata {
    pub cluster: DiscoveredCloudCluster,
    pub k8s_version: Option<String>,
    pub status: Option<String>,
    pub already_in_kubeconfig: bool,
}

/// Parses cloud CLI cluster-list JSON (`aws eks list-clusters`, `az aks list`, or
/// `gcloud container clusters list`) into [`CloudClusterDiffMetadata`] rows exposing
/// `k8s_version`, provider `status`, and `already_in_kubeconfig` diff state.
pub fn parse_cloud_clusters_with_metadata(
    provider: CloudProviderKind,
    raw_json: &str,
    region_or_filter: Option<&str>,
    account_or_profile: Option<&str>,
    existing_contexts: &HashSet<String>,
) -> Result<Vec<CloudClusterDiffMetadata>, AppError> {
    let clusters = match provider {
        CloudProviderKind::AwsEks => parse_eks_clusters_json(
            raw_json,
            region_or_filter.unwrap_or("us-east-1"),
            account_or_profile.unwrap_or("default"),
            existing_contexts,
        )?,
        CloudProviderKind::AzureAks => {
            parse_aks_clusters_json(raw_json, region_or_filter, existing_contexts)?
        }
        CloudProviderKind::GcpGke => {
            parse_gke_clusters_json(raw_json, region_or_filter, existing_contexts)?
        }
    };

    let val: Value = serde_json::from_str(raw_json).unwrap_or(Value::Null);
    let mut status_by_key: std::collections::BTreeMap<(String, String), String> =
        std::collections::BTreeMap::new();
    let mut version_by_key: std::collections::BTreeMap<(String, String), String> =
        std::collections::BTreeMap::new();
    let arr_opt = val.as_array().or_else(|| {
        val.get("clusters")
            .and_then(Value::as_array)
            .filter(|a| a.iter().any(Value::is_object))
    });
    if let Some(arr) = arr_opt {
        for item in arr {
            let Some(name) = item.get("name").and_then(Value::as_str) else {
                continue;
            };
            let region = item
                .get("location")
                .or_else(|| item.get("zone"))
                .or_else(|| item.get("region"))
                .and_then(Value::as_str)
                .unwrap_or_else(|| region_or_filter.unwrap_or("unknown"))
                .to_owned();
            let status = item
                .get("status")
                .and_then(Value::as_str)
                .or_else(|| item.get("provisioningState").and_then(Value::as_str))
                .or_else(|| item.pointer("/powerState/code").and_then(Value::as_str));
            if let Some(s) = status.map(str::trim).filter(|s| !s.is_empty()) {
                status_by_key.insert((region.clone(), name.to_owned()), s.to_owned());
            }
            let ver = item
                .get("kubernetesVersion")
                .or_else(|| item.get("currentMasterVersion"))
                .or_else(|| item.get("version"))
                .and_then(Value::as_str);
            if let Some(v) = ver.map(str::trim).filter(|v| !v.is_empty()) {
                version_by_key.insert((region, name.to_owned()), v.to_owned());
            }
        }
    }

    Ok(clusters
        .into_iter()
        .map(|cluster| {
            let key = (cluster.region.clone(), cluster.name.clone());
            let k8s_version = cluster
                .version
                .clone()
                .or_else(|| version_by_key.get(&key).cloned());
            let status = status_by_key.get(&key).cloned();
            let already_in_kubeconfig = cluster.already_imported;
            CloudClusterDiffMetadata {
                cluster,
                k8s_version,
                status,
                already_in_kubeconfig,
            }
        })
        .collect())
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
        let already_imported = existing_contexts
            .iter()
            .any(|c| context_matches_cluster_name(c, name));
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
            .and_then(|f| sanitize_https_external_url(&format!("https://{}", f.trim())));
        let already_imported = existing_contexts
            .iter()
            .any(|c| context_matches_cluster_name(c, name));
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
            .and_then(|e| sanitize_https_external_url(&format!("https://{}", e.trim())));
        let already_imported = existing_contexts
            .iter()
            .any(|c| context_matches_cluster_name(c, name));
        let location_flag = if is_gke_zonal_location(location) {
            "--zone"
        } else {
            "--region"
        };
        out.push(DiscoveredCloudCluster {
            provider: CloudProviderKind::GcpGke,
            name: name.to_owned(),
            region: location.to_owned(),
            account_or_project: project.clone(),
            version,
            endpoint,
            already_imported,
            import_command_hint: format!(
                "gcloud container clusters get-credentials {name} {location_flag} {location} --project {project}"
            ),
        });
    }
    Ok(out)
}

/// Validated `(binary, argv, optional_env_pair)` tuple for non-destructive cloud cluster import.
pub type CloudImportCommandArgs = (&'static str, Vec<String>, Option<(&'static str, String)>);

/// Builds the validated, non-destructive CLI command targeting an isolated kubeconfig path
/// (never mutating `~/.kube/config`) (`DR-29`).
pub fn build_import_command_args(
    cluster: &DiscoveredCloudCluster,
    target_kubeconfig: &Path,
) -> Result<CloudImportCommandArgs, AppError> {
    validate_discovered_cloud_cluster(cluster)?;
    let target_str = target_kubeconfig.display().to_string();
    Ok(match cluster.provider {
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
        CloudProviderKind::GcpGke => {
            let location_flag = if is_gke_zonal_location(&cluster.region) {
                "--zone"
            } else {
                "--region"
            };
            (
                "gcloud",
                vec![
                    "container".to_owned(),
                    "clusters".to_owned(),
                    "get-credentials".to_owned(),
                    location_flag.to_owned(),
                    cluster.region.clone(),
                    "--project".to_owned(),
                    cluster.account_or_project.clone(),
                    "--".to_owned(),
                    cluster.name.clone(),
                ],
                Some(("KUBECONFIG", target_str)),
            )
        }
    })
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

    let (default_bin, args, extra_env) = build_import_command_args(cluster, &target_file)?;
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

    let mut child = cmd.spawn().map_err(|err| {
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

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let (status, stdout_bytes, stderr_bytes) = tokio::time::timeout(CLOUD_CLI_TIMEOUT, async {
        let (out_res, err_res, status_res) = tokio::join!(
            read_cloud_pipe_bounded(stdout_pipe, MAX_CLOUD_CLI_STDOUT_BYTES),
            read_cloud_pipe_bounded(stderr_pipe, MAX_CLOUD_CLI_STDERR_BYTES),
            child.wait()
        );
        Ok::<_, std::io::Error>((status_res?, out_res?, err_res?))
    })
    .await
    .map_err(|_| AppError::internal("cloud CLI command timed out"))?
    .map_err(|err| AppError::internal(format!("cloud CLI wait failed: {err}")))?;

    if !status.success() {
        let stderr_raw = String::from_utf8_lossy(&stderr_bytes).trim().to_owned();
        let stderr = SafetyGuard::redact_text_secrets(&stderr_raw);
        return Err(AppError::new(
            ErrorKind::Auth,
            format!("cloud CLI command failed: {stderr}"),
        ));
    }

    Ok(String::from_utf8_lossy(&stdout_bytes).into_owned())
}

async fn read_cloud_pipe_bounded<R: tokio::io::AsyncRead + Unpin>(
    reader: Option<R>,
    limit: usize,
) -> std::io::Result<Vec<u8>> {
    let Some(mut r) = reader else {
        return Ok(Vec::new());
    };
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let n = r.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        if buf.len() < limit {
            let take = (limit - buf.len()).min(n);
            buf.extend_from_slice(&chunk[..take]);
        }
    }
    Ok(buf)
}

fn extract_gcp_project_from_self_link(link: &str) -> Option<String> {
    let parts: Vec<&str> = link.split('/').collect();
    parts
        .windows(2)
        .find(|w| w[0] == "projects")
        .map(|w| w[1].to_owned())
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::path::Path;

    use clustivo_types::{CloudProviderKind, DiscoveredCloudCluster};

    use super::{
        build_import_command_args, context_matches_cluster_name, is_gke_zonal_location,
        parse_eks_clusters_json, parse_gke_clusters_json,
    };

    #[test]
    fn t3_10_gke_zonal_vs_regional_flag_and_exact_already_imported_matching() {
        assert!(is_gke_zonal_location("us-central1-a"));
        assert!(is_gke_zonal_location("europe-west4-c"));
        assert!(!is_gke_zonal_location("us-central1"));
        assert!(!is_gke_zonal_location("asia-northeast1"));

        let zonal = DiscoveredCloudCluster {
            provider: CloudProviderKind::GcpGke,
            name: "gke-zonal".to_owned(),
            region: "us-central1-a".to_owned(),
            account_or_project: "demo-proj".to_owned(),
            ..DiscoveredCloudCluster::default()
        };
        let (_, zonal_args, _) =
            build_import_command_args(&zonal, Path::new("isolated.yaml")).unwrap();
        assert!(zonal_args.iter().any(|a| a == "--zone"));
        assert!(!zonal_args.iter().any(|a| a == "--region"));

        let regional = DiscoveredCloudCluster {
            region: "us-central1".to_owned(),
            ..zonal
        };
        let (_, regional_args, _) =
            build_import_command_args(&regional, Path::new("isolated.yaml")).unwrap();
        assert!(regional_args.iter().any(|a| a == "--region"));
        assert!(!regional_args.iter().any(|a| a == "--zone"));

        // DR-29: Reject untrimmed whitespace/newlines in tokens and validate inside build_import_command_args.
        let untrimmed = DiscoveredCloudCluster {
            provider: CloudProviderKind::AwsEks,
            name: " prod-eks\n".to_owned(),
            region: "us-east-1".to_owned(),
            account_or_project: "default".to_owned(),
            ..DiscoveredCloudCluster::default()
        };
        assert!(build_import_command_args(&untrimmed, Path::new("isolated.yaml")).is_err());

        // DR-25: Sanitize cloud cluster endpoint URLs (reject userinfo, bad chars).
        let bad_gke = parse_gke_clusters_json(
            r#"[{"name":"c1","location":"us-central1","endpoint":"user:pass@evil.example/x"}]"#,
            None,
            &HashSet::new(),
        )
        .unwrap();
        assert_eq!(bad_gke[0].endpoint, None);

        // Exact/delimited matching must NOT treat `prod` as imported when only `prod-canary` exists.
        assert!(!context_matches_cluster_name("prod-canary", "prod"));
        assert!(context_matches_cluster_name("prod", "prod"));
        assert!(context_matches_cluster_name(
            "arn:aws:eks:us-east-1:123456789012:cluster/prod",
            "prod"
        ));
        assert!(context_matches_cluster_name(
            "gke_demo-proj_us-central1-a_prod",
            "prod"
        ));

        let existing = HashSet::from(["prod-canary".to_owned()]);
        let eks = parse_eks_clusters_json(
            r#"{"clusters":["prod","prod-canary"]}"#,
            "us-east-1",
            "default",
            &existing,
        )
        .unwrap();
        assert!(!eks[0].already_imported);
        assert!(eks[1].already_imported);

        let gke = parse_gke_clusters_json(
            r#"[{"name":"prod","location":"us-central1-a","selfLink":"https://container.googleapis.com/v1/projects/p1/zones/us-central1-a/clusters/prod"}]"#,
            None,
            &existing,
        )
        .unwrap();
        assert!(!gke[0].already_imported);
        assert!(gke[0].import_command_hint.contains("--zone us-central1-a"));
    }

    #[test]
    fn parse_cloud_clusters_with_metadata_surfaces_version_status_and_kubeconfig_diff() {
        let existing = HashSet::from(["gke_demo-proj_us-central1_running-prod".to_owned()]);
        let gke_json = r#"[
            {"name":"running-prod","location":"us-central1","currentMasterVersion":"1.31.2","status":"RUNNING","selfLink":"https://container.googleapis.com/v1/projects/demo-proj/locations/us-central1/clusters/running-prod"},
            {"name":"staging-new","location":"us-central1","currentMasterVersion":"1.32.0","status":"PROVISIONING"}
        ]"#;
        let gke_meta = super::parse_cloud_clusters_with_metadata(
            CloudProviderKind::GcpGke,
            gke_json,
            None,
            None,
            &existing,
        )
        .unwrap();
        assert_eq!(gke_meta.len(), 2);
        assert_eq!(gke_meta[0].k8s_version.as_deref(), Some("1.31.2"));
        assert_eq!(gke_meta[0].status.as_deref(), Some("RUNNING"));
        assert!(gke_meta[0].already_in_kubeconfig);
        assert_eq!(gke_meta[1].k8s_version.as_deref(), Some("1.32.0"));
        assert_eq!(gke_meta[1].status.as_deref(), Some("PROVISIONING"));
        assert!(!gke_meta[1].already_in_kubeconfig);

        let aks_json = r#"[
            {"name":"aks-eu","location":"westeurope","resourceGroup":"rg-eu","kubernetesVersion":"1.30.9","provisioningState":"Succeeded"}
        ]"#;
        let aks_meta = super::parse_cloud_clusters_with_metadata(
            CloudProviderKind::AzureAks,
            aks_json,
            None,
            None,
            &HashSet::new(),
        )
        .unwrap();
        assert_eq!(aks_meta[0].k8s_version.as_deref(), Some("1.30.9"));
        assert_eq!(aks_meta[0].status.as_deref(), Some("Succeeded"));
        assert!(!aks_meta[0].already_in_kubeconfig);
    }
}

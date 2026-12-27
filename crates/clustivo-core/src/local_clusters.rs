//! Local Kubernetes Cluster Lifecycle & Non-Destructive Kubeconfig Manager (`F-23.5`).
//!
//! Supports `k3d`, `kind`, `minikube`, and `vcluster` with:
//! - Strict RFC 1123 DNS label cluster names (`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`).
//! - Bounded worker counts (`0..=8`).
//! - Mandatory typed cluster-name confirmation for `Delete` and `Reset`.
//! - Isolated Clustivo-managed kubeconfig output (`<config_dir>/kubeconfigs/<provider>-<name>.yaml`,
//!   `0o600` atomic write) so `~/.kube/config` is never silently mutated.
//! - Pure-Rust `PATH` probing (plus macOS login-shell `PATH` and Windows `.exe`/`.cmd`/`.bat`)
//!   with zero `which` crate dependency and `command_no_window` child spawning.

use std::ffi::OsStr;
use std::io::ErrorKind as IoErrorKind;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use clustivo_k8s::{
    build_devpod_delete_argv, build_devpod_ssh_argv, build_devpod_stop_argv, build_devpod_up_argv,
    build_vcluster_sleep_argv, build_vcluster_wakeup_argv, parse_devpod_workspaces,
    parse_vcluster_sleep_statuses,
};
use clustivo_platform::process::{command_no_window, resolve_login_shell_path};
use clustivo_platform::{
    StandardPaths, enforce_private_file_permissions, ensure_private_dir, write_export_file_atomic,
};
use clustivo_types::{
    AppError, DevPodWorkspaceSummary, ErrorKind, LocalClusterActionKind, LocalClusterActionResult,
    LocalClusterActionSpec, LocalClusterProvider, LocalClusterProviderStatus, VClusterSleepSummary,
    shell_quote_if_needed,
};
use serde_json::Value;
use tokio::io::AsyncReadExt;

use crate::safety::SafetyGuard;

/// Maximum worker node count permitted when provisioning local Kubernetes clusters (`F-23.5`).
pub const MAX_LOCAL_CLUSTER_WORKERS: u8 = 8;

const PROBE_VERSION_TIMEOUT: Duration = Duration::from_secs(5);
const PROBE_LIST_TIMEOUT: Duration = Duration::from_secs(20);
const ACTION_CLI_TIMEOUT: Duration = Duration::from_secs(180);
const MAX_CLI_STDOUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_CLI_STDERR_BYTES: usize = 256 * 1024;

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const MACOS_FALLBACK_BIN_DIRS: &[&str] = &["/opt/homebrew/bin", "/usr/local/bin"];

/// Strictly validates a local cluster name against RFC 1123 DNS label rules:
/// `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$` (1..=63 characters, lowercase alphanumeric and `-`,
/// never starting or ending with `-`).
pub fn validate_local_cluster_name(name: &str) -> Result<&str, AppError> {
    validate_rfc1123_label(name, "local cluster name")
}

/// Validates every field of a [`LocalClusterActionSpec`], enforcing:
/// - Strict RFC 1123 `cluster_name`
/// - `workers <= MAX_LOCAL_CLUSTER_WORKERS` (`8`)
/// - Safe `k8s_image_or_version` (no leading `-`, whitespace, control chars, or shell metachars)
/// - Strict RFC 1123 `host_namespace` (when present)
/// - Mandatory typed `confirmation_name == Some(cluster_name)` on `Delete` and `Reset`
///   (returning [`ErrorKind::ConfirmationRequired`]).
pub fn validate_local_cluster_action(spec: &LocalClusterActionSpec) -> Result<(), AppError> {
    validate_local_cluster_name(&spec.cluster_name)?;

    if spec.workers > MAX_LOCAL_CLUSTER_WORKERS {
        return Err(AppError::validation(format!(
            "local cluster worker count {} exceeds maximum allowed ({MAX_LOCAL_CLUSTER_WORKERS})",
            spec.workers
        )));
    }

    if let Some(ref image_or_ver) = spec.k8s_image_or_version {
        validate_k8s_image_or_version(image_or_ver)?;
    }

    if let Some(ref ns) = spec.host_namespace {
        let _ = validate_rfc1123_label(ns, "host_namespace")?;
    }

    if matches!(spec.provider, LocalClusterProvider::VCluster) {
        let host_ok = spec
            .host_cluster_id
            .as_ref()
            .is_some_and(|cid| !cid.0.trim().is_empty());
        if !host_ok {
            return Err(AppError::validation(
                "vcluster actions require an explicit host_cluster_id",
            ));
        }
    }

    if matches!(
        spec.action,
        LocalClusterActionKind::Delete | LocalClusterActionKind::Reset
    ) && spec.confirmation_name.as_deref() != Some(spec.cluster_name.as_str())
    {
        return Err(AppError::confirmation_required(format!(
            "type `{}` to confirm {:?} on local cluster `{}`",
            spec.cluster_name, spec.action, spec.cluster_name
        )));
    }

    Ok(())
}

/// Returns the isolated Clustivo-managed kubeconfig path
/// (`<paths.config_dir>/kubeconfigs/<provider>-<cluster_name>.yaml`) after validating
/// `cluster_name`. Never returns `~/.kube/config`.
pub fn managed_local_kubeconfig_path(
    paths: &StandardPaths,
    provider: LocalClusterProvider,
    cluster_name: &str,
) -> Result<PathBuf, AppError> {
    let valid_name = validate_local_cluster_name(cluster_name)?;
    let slug = provider_slug(provider);
    Ok(paths
        .config_dir
        .join("kubeconfigs")
        .join(format!("{slug}-{valid_name}.yaml")))
}

/// Builds the exact, safe CLI binary name and explicit `argv` vector for `k3d`, `kind`,
/// `minikube`, and `vcluster` across lifecycle actions without mutating `~/.kube/config`.
pub fn build_local_cluster_command(
    spec: &LocalClusterActionSpec,
    kubeconfig_out_path: &Path,
) -> Result<(&'static str, Vec<String>), AppError> {
    validate_local_cluster_action(spec)?;

    let out_str = kubeconfig_out_path.to_string_lossy().into_owned();
    if out_str.is_empty() || out_str.starts_with('-') || out_str.chars().any(char::is_control) {
        return Err(AppError::validation(format!(
            "invalid managed kubeconfig output path `{out_str}`"
        )));
    }

    let name = spec.cluster_name.clone();
    match spec.provider {
        LocalClusterProvider::K3d => {
            let args = match spec.action {
                LocalClusterActionKind::Create => {
                    let mut a = vec![
                        "cluster".to_owned(),
                        "create".to_owned(),
                        name,
                        "--kubeconfig-update-default=false".to_owned(),
                        "--kubeconfig-switch-context=false".to_owned(),
                    ];
                    if spec.workers > 0 {
                        a.push("--agents".to_owned());
                        a.push(spec.workers.to_string());
                    }
                    if let Some(ref img) = spec.k8s_image_or_version {
                        a.push("--image".to_owned());
                        a.push(img.clone());
                    }
                    a
                }
                LocalClusterActionKind::Start => {
                    vec!["cluster".to_owned(), "start".to_owned(), name]
                }
                LocalClusterActionKind::Stop => vec!["cluster".to_owned(), "stop".to_owned(), name],
                LocalClusterActionKind::Reset | LocalClusterActionKind::Delete => {
                    vec!["cluster".to_owned(), "delete".to_owned(), name]
                }
                LocalClusterActionKind::ImportKubeconfig => {
                    vec!["kubeconfig".to_owned(), "get".to_owned(), name]
                }
                LocalClusterActionKind::Sleep
                | LocalClusterActionKind::WakeUp
                | LocalClusterActionKind::DevPodSsh => {
                    return Err(AppError::unsupported(format!(
                        "k3d does not support action {:?}",
                        spec.action
                    )));
                }
            };
            Ok(("k3d", args))
        }
        LocalClusterProvider::Kind => match spec.action {
            LocalClusterActionKind::Create => {
                let mut args = vec![
                    "create".to_owned(),
                    "cluster".to_owned(),
                    "--name".to_owned(),
                    name,
                    "--kubeconfig".to_owned(),
                    out_str,
                ];
                if let Some(ref img) = spec.k8s_image_or_version {
                    args.push("--image".to_owned());
                    args.push(img.clone());
                }
                Ok(("kind", args))
            }
            LocalClusterActionKind::Start
            | LocalClusterActionKind::Stop
            | LocalClusterActionKind::Sleep
            | LocalClusterActionKind::WakeUp
            | LocalClusterActionKind::DevPodSsh => Err(AppError::unsupported(format!(
                "kind does not support action {:?}; use Create, Reset, Delete, or ImportKubeconfig",
                spec.action
            ))),
            LocalClusterActionKind::Reset | LocalClusterActionKind::Delete => Ok((
                "kind",
                vec![
                    "delete".to_owned(),
                    "cluster".to_owned(),
                    "--name".to_owned(),
                    name,
                ],
            )),
            LocalClusterActionKind::ImportKubeconfig => Ok((
                "kind",
                vec![
                    "get".to_owned(),
                    "kubeconfig".to_owned(),
                    "--name".to_owned(),
                    name,
                ],
            )),
        },
        LocalClusterProvider::Minikube => {
            let args = match spec.action {
                LocalClusterActionKind::Create => {
                    let mut a = vec!["start".to_owned(), "--profile".to_owned(), name];
                    if spec.workers > 0 {
                        a.push("--nodes".to_owned());
                        a.push(u16::from(spec.workers).saturating_add(1).to_string());
                    }
                    if let Some(ref ver) = spec.k8s_image_or_version {
                        a.push("--kubernetes-version".to_owned());
                        a.push(ver.clone());
                    }
                    a
                }
                LocalClusterActionKind::Start => {
                    vec!["start".to_owned(), "--profile".to_owned(), name]
                }
                LocalClusterActionKind::Stop => {
                    vec!["stop".to_owned(), "--profile".to_owned(), name]
                }
                LocalClusterActionKind::Reset | LocalClusterActionKind::Delete => {
                    vec!["delete".to_owned(), "--profile".to_owned(), name]
                }
                LocalClusterActionKind::ImportKubeconfig => vec![
                    "kubectl".to_owned(),
                    "--profile".to_owned(),
                    name,
                    "--".to_owned(),
                    "config".to_owned(),
                    "view".to_owned(),
                    "--raw".to_owned(),
                    "--minify".to_owned(),
                ],
                LocalClusterActionKind::Sleep
                | LocalClusterActionKind::WakeUp
                | LocalClusterActionKind::DevPodSsh => {
                    return Err(AppError::unsupported(format!(
                        "minikube does not support action {:?}",
                        spec.action
                    )));
                }
            };
            Ok(("minikube", args))
        }
        LocalClusterProvider::VCluster => {
            let mut namespace_already_emitted = false;
            let mut args = match spec.action {
                LocalClusterActionKind::Create => {
                    let mut a = vec!["create".to_owned(), name, "--connect=false".to_owned()];
                    if let Some(ref ver) = spec.k8s_image_or_version {
                        a.push("--kubernetes-version".to_owned());
                        a.push(ver.clone());
                    }
                    a
                }
                LocalClusterActionKind::Start => vec!["resume".to_owned(), name],
                LocalClusterActionKind::Stop => vec!["pause".to_owned(), name],
                LocalClusterActionKind::Sleep => {
                    if let Some(ref ns) = spec.host_namespace {
                        namespace_already_emitted = true;
                        build_vcluster_sleep_argv(&name, ns)?.1
                    } else {
                        vec!["sleep".to_owned(), name]
                    }
                }
                LocalClusterActionKind::WakeUp => {
                    if let Some(ref ns) = spec.host_namespace {
                        namespace_already_emitted = true;
                        build_vcluster_wakeup_argv(&name, ns)?.1
                    } else {
                        vec!["wakeup".to_owned(), name]
                    }
                }
                LocalClusterActionKind::Reset | LocalClusterActionKind::Delete => {
                    vec!["delete".to_owned(), name]
                }
                LocalClusterActionKind::ImportKubeconfig => {
                    vec!["connect".to_owned(), name, "--print".to_owned()]
                }
                LocalClusterActionKind::DevPodSsh => {
                    return Err(AppError::unsupported(
                        "vcluster does not support DevPodSsh; use the devpod provider",
                    ));
                }
            };
            if !namespace_already_emitted && let Some(ref ns) = spec.host_namespace {
                args.push("--namespace".to_owned());
                args.push(ns.clone());
            }
            Ok(("vcluster", args))
        }
        LocalClusterProvider::DevPod => match spec.action {
            LocalClusterActionKind::Create | LocalClusterActionKind::Start => {
                build_devpod_up_argv(&name)
            }
            LocalClusterActionKind::Stop => build_devpod_stop_argv(&name),
            LocalClusterActionKind::Reset | LocalClusterActionKind::Delete => {
                build_devpod_delete_argv(&name)
            }
            LocalClusterActionKind::DevPodSsh => build_devpod_ssh_argv(&name, None),
            LocalClusterActionKind::Sleep
            | LocalClusterActionKind::WakeUp
            | LocalClusterActionKind::ImportKubeconfig => Err(AppError::unsupported(format!(
                "devpod does not support action {:?}",
                spec.action
            ))),
        },
    }
}

/// Local container runtime liveness & version probe result (`docker`, `podman`, `colima`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainerRuntimeStatus {
    pub runtime: String,
    pub available: bool,
    pub daemon_alive: bool,
    pub version: Option<String>,
}

/// Probes `docker`, `podman`, and `colima` CLI versions and daemon liveness with bounded timeouts.
pub async fn probe_container_runtimes() -> Vec<ContainerRuntimeStatus> {
    let search_path = resolve_effective_search_path().await;
    let (docker, podman, colima) = tokio::join!(
        probe_single_runtime(
            "docker",
            &["--version"],
            &["info", "--format", "{{.ServerVersion}}"],
            &search_path
        ),
        probe_single_runtime(
            "podman",
            &["--version"],
            &["info", "--format", "{{.Version.Version}}"],
            &search_path
        ),
        probe_single_runtime("colima", &["version"], &["status"], &search_path),
    );
    vec![docker, podman, colima]
}

async fn probe_single_runtime(
    bin_name: &str,
    version_args: &[&str],
    liveness_args: &[&str],
    search_path: &OsStr,
) -> ContainerRuntimeStatus {
    let Some(bin_path) = find_provider_binary(bin_name, search_path) else {
        return ContainerRuntimeStatus {
            runtime: bin_name.to_owned(),
            available: false,
            daemon_alive: false,
            version: None,
        };
    };
    let ver_owned: Vec<String> = version_args.iter().map(|s| (*s).to_owned()).collect();
    let live_owned: Vec<String> = liveness_args.iter().map(|s| (*s).to_owned()).collect();
    let (ver_res, live_res) = tokio::join!(
        run_cli_bounded(&bin_path, &ver_owned, None, PROBE_VERSION_TIMEOUT),
        run_cli_bounded(&bin_path, &live_owned, None, PROBE_VERSION_TIMEOUT),
    );
    let version = ver_res
        .ok()
        .filter(|(code, _, _)| *code == 0)
        .and_then(|(_, out, _)| {
            out.lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .map(str::to_owned)
        });
    let daemon_alive = live_res.ok().is_some_and(|(code, _, _)| code == 0);
    ContainerRuntimeStatus {
        runtime: bin_name.to_owned(),
        available: true,
        daemon_alive,
        version,
    }
}

/// Probes local availability, version, and existing clusters for `k3d`, `kind`, `minikube`,
/// `vcluster`, and `devpod` on `PATH` (hydrating macOS login-shell `PATH` when applicable).
///
/// Individual CLI failures or timeouts degrade gracefully and never fail the overall probe.
pub async fn probe_local_cluster_providers() -> Vec<LocalClusterProviderStatus> {
    let search_path = resolve_effective_search_path().await;
    let (k3d, kind, minikube, vcluster, devpod) = tokio::join!(
        probe_single_provider(LocalClusterProvider::K3d, &search_path),
        probe_single_provider(LocalClusterProvider::Kind, &search_path),
        probe_single_provider(LocalClusterProvider::Minikube, &search_path),
        probe_single_provider(LocalClusterProvider::VCluster, &search_path),
        probe_single_provider(LocalClusterProvider::DevPod, &search_path),
    );
    vec![k3d, kind, minikube, vcluster, devpod]
}

/// Executes a validated local cluster lifecycle action via [`command_no_window`] with bounded
/// timeout and isolated `KUBECONFIG` environment (never mutating `~/.kube/config`).
///
/// Writes managed kubeconfigs atomically with `0o600` permissions under
/// `<paths.config_dir>/kubeconfigs/` when importing or creating clusters.
pub async fn run_local_cluster_action(
    spec: &LocalClusterActionSpec,
    paths: &StandardPaths,
    binary_override: Option<&Path>,
) -> Result<LocalClusterActionResult, AppError> {
    run_local_cluster_action_with_host_kubeconfig(spec, paths, binary_override, None, None).await
}

/// Executes a validated local cluster lifecycle action with an optional scoped host kubeconfig
/// (required for [`LocalClusterProvider::VCluster`] so ambient `~/.kube/config` is never touched).
pub async fn run_local_cluster_action_with_host_kubeconfig(
    spec: &LocalClusterActionSpec,
    paths: &StandardPaths,
    binary_override: Option<&Path>,
    host_kubeconfig: Option<&Path>,
    host_context: Option<&str>,
) -> Result<LocalClusterActionResult, AppError> {
    validate_local_cluster_action(spec)?;

    // Never execute interactive `devpod ssh` through `run_cli_bounded` (`Stdio::null()` would
    // hang until the 180s timeout). Return the validated safe argv for embedded PTY execution.
    if matches!(spec.provider, LocalClusterProvider::DevPod)
        && matches!(spec.action, LocalClusterActionKind::DevPodSsh)
    {
        let (bin, args) = build_devpod_ssh_argv(&spec.cluster_name, None)?;
        let mut command_parts = Vec::with_capacity(args.len() + 1);
        command_parts.push(bin.to_owned());
        command_parts.extend(args.into_iter().map(|a| shell_quote_if_needed(&a)));
        let safe_cmd = command_parts.join(" ");
        return Ok(LocalClusterActionResult {
            provider: spec.provider,
            action: spec.action,
            cluster_name: spec.cluster_name.clone(),
            exit_code: 0,
            summary: format!("Open DevPod SSH in embedded terminal: {safe_cmd}"),
            imported_kubeconfig_path: None,
            stdout: safe_cmd,
            stderr: String::new(),
        });
    }

    let kubeconfig_path = managed_local_kubeconfig_path(paths, spec.provider, &spec.cluster_name)?;
    let kubeconfig_dir = kubeconfig_path
        .parent()
        .ok_or_else(|| AppError::config("managed kubeconfig path missing parent directory"))?;
    ensure_private_dir(kubeconfig_dir)?;

    let (default_bin, mut args) = build_local_cluster_command(spec, &kubeconfig_path)?;
    let bin = resolve_action_binary(default_bin, binary_override).await;

    // Isolate KUBECONFIG for every provider so ambient `~/.kube/config` is NEVER read or mutated.
    // `vcluster` MUST receive a scoped kubeconfig bound to `spec.host_cluster_id`.
    let validated_host_ctx = match host_context {
        Some(ctx) if matches!(spec.provider, LocalClusterProvider::VCluster) => {
            let trimmed = ctx.trim();
            if trimmed.is_empty()
                || trimmed.starts_with('-')
                || trimmed.chars().any(char::is_control)
            {
                return Err(AppError::validation(format!(
                    "invalid vcluster host context `{ctx}`"
                )));
            }
            Some(trimmed.to_owned())
        }
        _ => None,
    };

    let isolated_kubeconfig_env = match spec.provider {
        LocalClusterProvider::K3d | LocalClusterProvider::Kind | LocalClusterProvider::Minikube => {
            Some(kubeconfig_path.as_path())
        }
        LocalClusterProvider::DevPod => None,
        LocalClusterProvider::VCluster => {
            let Some(host_kc) = host_kubeconfig else {
                return Err(AppError::validation(
                    "vcluster actions require a scoped host KUBECONFIG bound to host_cluster_id",
                ));
            };
            if let Some(ref ctx) = validated_host_ctx {
                args.push("--context".to_owned());
                args.push(ctx.clone());
            }
            Some(host_kc)
        }
    };

    let (exit_code, mut stdout, mut stderr) =
        run_cli_bounded(&bin, &args, isolated_kubeconfig_env, ACTION_CLI_TIMEOUT).await?;

    let mut final_exit_code = exit_code;

    // For `Reset`, follow a successful delete with a fresh create of the same cluster spec.
    if spec.action == LocalClusterActionKind::Reset && exit_code == 0 {
        let create_spec = LocalClusterActionSpec {
            action: LocalClusterActionKind::Create,
            ..spec.clone()
        };
        let (_, mut create_args) = build_local_cluster_command(&create_spec, &kubeconfig_path)?;
        if let Some(ref ctx) = validated_host_ctx {
            create_args.push("--context".to_owned());
            create_args.push(ctx.clone());
        }
        let (create_code, create_out, create_err) = run_cli_bounded(
            &bin,
            &create_args,
            isolated_kubeconfig_env,
            ACTION_CLI_TIMEOUT,
        )
        .await?;
        final_exit_code = create_code;
        if !create_out.is_empty() {
            if !stdout.is_empty() && !stdout.ends_with('\n') {
                stdout.push('\n');
            }
            stdout.push_str(&create_out);
        }
        if !create_err.is_empty() {
            if !stderr.is_empty() && !stderr.ends_with('\n') {
                stderr.push('\n');
            }
            stderr.push_str(&create_err);
        }
    }

    let mut imported_kubeconfig_path = None;
    let mut persisted_kubeconfig_from_stdout = false;
    if final_exit_code == 0 {
        match spec.action {
            LocalClusterActionKind::ImportKubeconfig => {
                if !stdout.trim().is_empty() {
                    write_export_file_atomic(&kubeconfig_path, stdout.as_bytes())?;
                    enforce_private_file_permissions(&kubeconfig_path)?;
                    imported_kubeconfig_path = Some(kubeconfig_path.display().to_string());
                    persisted_kubeconfig_from_stdout = true;
                }
            }
            LocalClusterActionKind::Create | LocalClusterActionKind::Reset => {
                if kubeconfig_path.is_file() {
                    enforce_private_file_permissions(&kubeconfig_path)?;
                    imported_kubeconfig_path = Some(kubeconfig_path.display().to_string());
                } else if looks_like_kubeconfig_yaml(&stdout) {
                    write_export_file_atomic(&kubeconfig_path, stdout.as_bytes())?;
                    enforce_private_file_permissions(&kubeconfig_path)?;
                    imported_kubeconfig_path = Some(kubeconfig_path.display().to_string());
                    persisted_kubeconfig_from_stdout = true;
                }
            }
            LocalClusterActionKind::Start
            | LocalClusterActionKind::Stop
            | LocalClusterActionKind::Sleep
            | LocalClusterActionKind::WakeUp
            | LocalClusterActionKind::DevPodSsh
            | LocalClusterActionKind::Delete => {}
        }
    }

    // Never return raw kubeconfig credentials (tokens, client-key-data) over CoreEvent / IPC.
    if persisted_kubeconfig_from_stdout || looks_like_kubeconfig_yaml(&stdout) {
        stdout = match &imported_kubeconfig_path {
            Some(kc) => format!(
                "Managed kubeconfig persisted to `{kc}` with private permissions; raw credentials redacted."
            ),
            None => "[REDACTED kubeconfig output]".to_owned(),
        };
    } else {
        stdout = SafetyGuard::redact_text_secrets(&stdout);
    }
    stderr = SafetyGuard::redact_text_secrets(&stderr);

    let summary = if final_exit_code == 0 {
        match &imported_kubeconfig_path {
            Some(kc) => format!(
                "{} {:?} succeeded for `{}` (managed kubeconfig: {kc})",
                provider_slug(spec.provider),
                spec.action,
                spec.cluster_name
            ),
            None => format!(
                "{} {:?} succeeded for `{}`",
                provider_slug(spec.provider),
                spec.action,
                spec.cluster_name
            ),
        }
    } else {
        let first_err = stderr
            .lines()
            .find(|l| !l.trim().is_empty())
            .or_else(|| stdout.lines().find(|l| !l.trim().is_empty()))
            .unwrap_or("command returned non-zero exit status")
            .trim();
        format!(
            "{} {:?} failed for `{}` (exit {final_exit_code}): {first_err}",
            provider_slug(spec.provider),
            spec.action,
            spec.cluster_name
        )
    };
    let summary = SafetyGuard::redact_text_secrets(&summary);

    Ok(LocalClusterActionResult {
        provider: spec.provider,
        action: spec.action,
        cluster_name: spec.cluster_name.clone(),
        exit_code: final_exit_code,
        summary,
        imported_kubeconfig_path,
        stdout,
        stderr,
    })
}

fn provider_slug(provider: LocalClusterProvider) -> &'static str {
    match provider {
        LocalClusterProvider::K3d => "k3d",
        LocalClusterProvider::Kind => "kind",
        LocalClusterProvider::Minikube => "minikube",
        LocalClusterProvider::VCluster => "vcluster",
        LocalClusterProvider::DevPod => "devpod",
    }
}

fn validate_rfc1123_label<'a>(value: &'a str, label: &str) -> Result<&'a str, AppError> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return Err(AppError::validation(format!(
            "{label} must be 1..=63 characters matching ^[a-z0-9]([a-z0-9-]{{0,61}}[a-z0-9])?$"
        )));
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(AppError::validation(format!(
            "{label} `{value}` must start with [a-z0-9]"
        )));
    }
    if !(bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit()) {
        return Err(AppError::validation(format!(
            "{label} `{value}` must end with [a-z0-9]"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(AppError::validation(format!(
            "{label} `{value}` may only contain lowercase ASCII letters, digits, and `-`"
        )));
    }
    Ok(value)
}

fn validate_k8s_image_or_version(value: &str) -> Result<(), AppError> {
    if value.is_empty() || value.len() > 256 {
        return Err(AppError::validation(
            "k8s_image_or_version must be 1..=256 characters",
        ));
    }
    if value.starts_with('-')
        || value.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(
                    c,
                    ';' | '|' | '&' | '$' | '`' | '(' | ')' | '<' | '>' | '\\' | '\'' | '"'
                )
        })
    {
        return Err(AppError::validation(format!(
            "invalid k8s_image_or_version `{value}`"
        )));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'@' | b'-'))
    {
        return Err(AppError::validation(format!(
            "k8s_image_or_version `{value}` contains disallowed characters"
        )));
    }
    Ok(())
}

fn looks_like_kubeconfig_yaml(text: &str) -> bool {
    text.contains("apiVersion:") && (text.contains("clusters:") || text.contains("contexts:"))
}

async fn resolve_effective_search_path() -> std::ffi::OsString {
    if cfg!(target_os = "macos")
        && let Some(login_path) = resolve_login_shell_path().await
    {
        return std::ffi::OsString::from(login_path);
    }
    std::env::var_os("PATH").unwrap_or_default()
}

async fn resolve_action_binary(default_bin: &str, binary_override: Option<&Path>) -> PathBuf {
    if let Some(override_path) = binary_override {
        return override_path.to_path_buf();
    }
    let search_path = resolve_effective_search_path().await;
    find_provider_binary(default_bin, &search_path).unwrap_or_else(|| PathBuf::from(default_bin))
}

fn find_provider_binary(binary: &str, path_env: &OsStr) -> Option<PathBuf> {
    if let Some(found) = find_executable_in_path_for_mode(binary, path_env, cfg!(windows)) {
        return Some(found);
    }
    #[cfg(target_os = "macos")]
    {
        for dir in MACOS_FALLBACK_BIN_DIRS {
            let candidate = Path::new(dir).join(binary);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn find_executable_in_path_for_mode(
    binary: &str,
    path_env: &OsStr,
    windows_mode: bool,
) -> Option<PathBuf> {
    for dir in std::env::split_paths(path_env) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate);
        }
        if windows_mode {
            for ext in ["exe", "cmd", "bat"] {
                let with_ext = dir.join(format!("{binary}.{ext}"));
                if with_ext.is_file() {
                    return Some(with_ext);
                }
            }
        }
    }
    None
}

async fn probe_single_provider(
    provider: LocalClusterProvider,
    search_path: &OsStr,
) -> LocalClusterProviderStatus {
    let bin_name = provider_slug(provider);
    let Some(bin_path) = find_provider_binary(bin_name, search_path) else {
        return LocalClusterProviderStatus {
            provider,
            available: false,
            binary_path: None,
            version: None,
            existing_clusters: Vec::new(),
            sleep_statuses: Vec::new(),
            devpod_workspaces: Vec::new(),
        };
    };

    let version_args: &[&str] = match provider {
        LocalClusterProvider::K3d | LocalClusterProvider::Kind | LocalClusterProvider::DevPod => {
            &["version"]
        }
        LocalClusterProvider::Minikube => &["version", "--short"],
        LocalClusterProvider::VCluster => &["--version"],
    };
    let list_args: &[&str] = match provider {
        LocalClusterProvider::K3d => &["cluster", "list", "-o", "json"],
        LocalClusterProvider::Kind => &["get", "clusters"],
        LocalClusterProvider::Minikube => &["profile", "list", "-o", "json"],
        LocalClusterProvider::VCluster | LocalClusterProvider::DevPod => {
            &["list", "--output", "json"]
        }
    };

    let version_args_owned: Vec<String> = version_args.iter().map(|s| (*s).to_owned()).collect();
    let list_args_owned: Vec<String> = list_args.iter().map(|s| (*s).to_owned()).collect();

    let (ver_res, list_res) = tokio::join!(
        run_cli_bounded(&bin_path, &version_args_owned, None, PROBE_VERSION_TIMEOUT),
        run_cli_bounded(&bin_path, &list_args_owned, None, PROBE_LIST_TIMEOUT),
    );

    let version = ver_res
        .ok()
        .filter(|(code, _, _)| *code == 0)
        .and_then(|(_, out, _)| {
            out.lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .map(str::to_owned)
        });

    let list_stdout = list_res
        .ok()
        .filter(|(code, _, _)| *code == 0)
        .map(|(_, out, _)| out)
        .unwrap_or_default();

    let existing_clusters = parse_existing_clusters_output(provider, &list_stdout);
    let sleep_statuses: Vec<VClusterSleepSummary> =
        if matches!(provider, LocalClusterProvider::VCluster) {
            parse_vcluster_sleep_statuses(&list_stdout).unwrap_or_default()
        } else {
            Vec::new()
        };
    let devpod_workspaces: Vec<DevPodWorkspaceSummary> =
        if matches!(provider, LocalClusterProvider::DevPod) {
            parse_devpod_workspaces(&list_stdout).unwrap_or_default()
        } else {
            Vec::new()
        };

    LocalClusterProviderStatus {
        provider,
        available: true,
        binary_path: Some(bin_path.display().to_string()),
        version,
        existing_clusters,
        sleep_statuses,
        devpod_workspaces,
    }
}

fn parse_existing_clusters_output(provider: LocalClusterProvider, stdout: &str) -> Vec<String> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut names = Vec::new();
    match provider {
        LocalClusterProvider::K3d | LocalClusterProvider::VCluster => {
            if let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(trimmed) {
                for item in arr {
                    if let Some(name) = item
                        .get("name")
                        .or_else(|| item.get("Name"))
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        names.push(name.to_owned());
                    }
                }
            }
        }
        LocalClusterProvider::Kind => {
            for line in trimmed.lines() {
                let l = line.trim();
                if !l.is_empty() && !l.to_ascii_lowercase().contains("no kind clusters") {
                    names.push(l.to_owned());
                }
            }
        }
        LocalClusterProvider::Minikube => {
            if let Ok(val) = serde_json::from_str::<Value>(trimmed)
                && let Some(valid) = val.get("valid").and_then(Value::as_array)
            {
                for item in valid {
                    if let Some(name) = item
                        .get("Name")
                        .or_else(|| item.get("name"))
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        names.push(name.to_owned());
                    }
                }
            }
        }
        LocalClusterProvider::DevPod => {
            if let Ok(workspaces) = parse_devpod_workspaces(trimmed) {
                names.extend(workspaces.into_iter().map(|w| w.id));
            }
        }
    }
    names.sort();
    names.dedup();
    names
}

async fn read_stream_bounded<R: tokio::io::AsyncRead + Unpin>(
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

async fn run_cli_bounded(
    binary: &Path,
    args: &[String],
    isolated_kubeconfig: Option<&Path>,
    timeout: Duration,
) -> Result<(i32, String, String), AppError> {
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
    if let Some(kc) = isolated_kubeconfig {
        cmd.env("KUBECONFIG", kc);
    }

    let mut child = cmd.spawn().map_err(|err| {
        if err.kind() == IoErrorKind::NotFound {
            AppError::unsupported(format!(
                "Local cluster CLI `{}` is not installed or not in PATH",
                binary.display()
            ))
        } else {
            AppError::internal(format!(
                "failed spawning local cluster CLI `{}`: {err}",
                binary.display()
            ))
        }
    })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let res = tokio::time::timeout(timeout, async {
        let (out_res, err_res, status_res) = tokio::join!(
            read_stream_bounded(stdout_pipe, MAX_CLI_STDOUT_BYTES),
            read_stream_bounded(stderr_pipe, MAX_CLI_STDERR_BYTES),
            child.wait()
        );
        Ok::<_, std::io::Error>((out_res?, err_res?, status_res?))
    })
    .await;

    match res {
        Ok(Ok((out_bytes, err_bytes, status))) => Ok((
            status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out_bytes).into_owned(),
            String::from_utf8_lossy(&err_bytes).into_owned(),
        )),
        Ok(Err(err)) => Err(AppError::internal(format!(
            "local cluster CLI `{}` I/O error: {err}",
            binary.display()
        ))),
        Err(_) => {
            drop(child.kill().await);
            drop(child.wait().await);
            Err(AppError::new(
                ErrorKind::Network,
                format!(
                    "local cluster CLI `{}` timed out after {}s",
                    binary.display(),
                    timeout.as_secs()
                ),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_local_cluster_name_enforces_strict_rfc1123() {
        for valid in ["a", "0", "dev-1", "my-local-cluster-01", &"a".repeat(63)] {
            assert_eq!(validate_local_cluster_name(valid).unwrap(), valid);
        }

        let too_long = "a".repeat(64);
        for invalid in [
            "",
            too_long.as_str(),
            "-leading",
            "trailing-",
            "UpperCase",
            "under_score",
            "dot.name",
            "has space",
            "dev;rm",
            "../escape",
            " dev",
        ] {
            assert!(
                validate_local_cluster_name(invalid).is_err(),
                "invalid RFC 1123 name `{invalid}` must be rejected"
            );
        }
    }

    #[test]
    fn validate_local_cluster_action_enforces_worker_cap_and_confirmations() {
        let mut spec = LocalClusterActionSpec {
            provider: LocalClusterProvider::K3d,
            action: LocalClusterActionKind::Create,
            cluster_name: "dev-local".to_owned(),
            workers: MAX_LOCAL_CLUSTER_WORKERS,
            k8s_image_or_version: Some("rancher/k3s:v1.31.2-k3s1".to_owned()),
            host_cluster_id: None,
            host_namespace: Some("vcluster-ns".to_owned()),
            confirmation_name: None,
        };
        validate_local_cluster_action(&spec).unwrap();

        // workers > 8 rejected
        spec.workers = MAX_LOCAL_CLUSTER_WORKERS + 1;
        assert_eq!(
            validate_local_cluster_action(&spec).unwrap_err().kind,
            ErrorKind::Validation
        );
        spec.workers = 2;

        // Option injection in image/version rejected
        spec.k8s_image_or_version = Some("--privileged".to_owned());
        assert_eq!(
            validate_local_cluster_action(&spec).unwrap_err().kind,
            ErrorKind::Validation
        );
        spec.k8s_image_or_version = None;

        // Delete and Reset demand exact confirmation_name == cluster_name
        for action in [
            LocalClusterActionKind::Delete,
            LocalClusterActionKind::Reset,
        ] {
            spec.action = action;
            spec.confirmation_name = None;
            assert_eq!(
                validate_local_cluster_action(&spec).unwrap_err().kind,
                ErrorKind::ConfirmationRequired
            );

            spec.confirmation_name = Some("wrong-name".to_owned());
            assert_eq!(
                validate_local_cluster_action(&spec).unwrap_err().kind,
                ErrorKind::ConfirmationRequired
            );

            spec.confirmation_name = Some("dev-local".to_owned());
            validate_local_cluster_action(&spec).unwrap();
        }
    }

    #[test]
    fn managed_local_kubeconfig_path_is_isolated_under_config_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let kc = managed_local_kubeconfig_path(&paths, LocalClusterProvider::Kind, "staging-local")
            .unwrap();

        assert_eq!(
            kc,
            paths
                .config_dir
                .join("kubeconfigs")
                .join("kind-staging-local.yaml")
        );
        assert_ne!(kc, paths.default_kubeconfig_path());
    }

    #[test]
    fn build_local_cluster_command_constructs_safe_argv_without_mutating_default_kubeconfig() {
        let tmp = tempfile::tempdir().unwrap();
        let out_path = tmp.path().join("kubeconfigs").join("cluster.yaml");

        // k3d create never updates default ~/.kube/config
        let (bin, args) = build_local_cluster_command(
            &LocalClusterActionSpec {
                provider: LocalClusterProvider::K3d,
                action: LocalClusterActionKind::Create,
                cluster_name: "demo-k3d".to_owned(),
                workers: 2,
                k8s_image_or_version: Some("rancher/k3s:v1.31.2-k3s1".to_owned()),
                ..LocalClusterActionSpec::default()
            },
            &out_path,
        )
        .unwrap();
        assert_eq!(bin, "k3d");
        assert!(args.contains(&"--kubeconfig-update-default=false".to_owned()));
        assert!(args.contains(&"--kubeconfig-switch-context=false".to_owned()));
        assert!(args.windows(2).any(|w| w[0] == "--agents" && w[1] == "2"));

        // k3d import
        let (bin, args) = build_local_cluster_command(
            &LocalClusterActionSpec {
                provider: LocalClusterProvider::K3d,
                action: LocalClusterActionKind::ImportKubeconfig,
                cluster_name: "demo-k3d".to_owned(),
                ..LocalClusterActionSpec::default()
            },
            &out_path,
        )
        .unwrap();
        assert_eq!(bin, "k3d");
        assert_eq!(args, vec!["kubeconfig", "get", "demo-k3d"]);

        // kind create & import
        let (bin, args) = build_local_cluster_command(
            &LocalClusterActionSpec {
                provider: LocalClusterProvider::Kind,
                action: LocalClusterActionKind::Create,
                cluster_name: "demo-kind".to_owned(),
                ..LocalClusterActionSpec::default()
            },
            &out_path,
        )
        .unwrap();
        assert_eq!(bin, "kind");
        assert!(args.contains(&"--kubeconfig".to_owned()));
        assert!(args.contains(&out_path.to_string_lossy().into_owned()));

        let (bin, args) = build_local_cluster_command(
            &LocalClusterActionSpec {
                provider: LocalClusterProvider::Kind,
                action: LocalClusterActionKind::ImportKubeconfig,
                cluster_name: "demo-kind".to_owned(),
                ..LocalClusterActionSpec::default()
            },
            &out_path,
        )
        .unwrap();
        assert_eq!(bin, "kind");
        assert_eq!(args, vec!["get", "kubeconfig", "--name", "demo-kind"]);

        // vcluster create & import use --connect=false / --print and require host_cluster_id
        let (bin, args) = build_local_cluster_command(
            &LocalClusterActionSpec {
                provider: LocalClusterProvider::VCluster,
                action: LocalClusterActionKind::ImportKubeconfig,
                cluster_name: "tenant-a".to_owned(),
                host_cluster_id: Some(clustivo_types::ClusterId::new("host-dev")),
                host_namespace: Some("vc-ns".to_owned()),
                ..LocalClusterActionSpec::default()
            },
            &out_path,
        )
        .unwrap();
        assert_eq!(bin, "vcluster");
        assert_eq!(
            args,
            vec!["connect", "tenant-a", "--print", "--namespace", "vc-ns"]
        );

        // minikube import
        let (bin, args) = build_local_cluster_command(
            &LocalClusterActionSpec {
                provider: LocalClusterProvider::Minikube,
                action: LocalClusterActionKind::ImportKubeconfig,
                cluster_name: "mini-dev".to_owned(),
                ..LocalClusterActionSpec::default()
            },
            &out_path,
        )
        .unwrap();
        assert_eq!(bin, "minikube");
        assert_eq!(
            args,
            vec![
                "kubectl",
                "--profile",
                "mini-dev",
                "--",
                "config",
                "view",
                "--raw",
                "--minify",
            ]
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn run_local_cluster_action_writes_isolated_private_kubeconfig() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let fake_cli = tmp.path().join("fake-k3d.sh");
        let script = concat!(
            "#!/bin/sh\n",
            "printf 'apiVersion: v1\\nkind: Config\\nclusters: []\\ncontexts: []\\nusers:\\n- name: admin\\n  user:\\n    token: super-secret-k3d-token-xyz\\n    client-key-data: c2VjcmV0LWtleQ==\\n'\n",
            "printf 'stderr warning: Bearer leaked-bearer-token-999\\n' >&2\n",
        );
        std::fs::write(&fake_cli, script).unwrap();
        std::fs::set_permissions(&fake_cli, std::fs::Permissions::from_mode(0o755)).unwrap();

        let spec = LocalClusterActionSpec {
            provider: LocalClusterProvider::K3d,
            action: LocalClusterActionKind::ImportKubeconfig,
            cluster_name: "dev-k3d".to_owned(),
            ..LocalClusterActionSpec::default()
        };

        let result = run_local_cluster_action(&spec, &paths, Some(&fake_cli))
            .await
            .unwrap();
        assert_eq!(result.exit_code, 0);
        assert!(
            !result.stdout.contains("super-secret-k3d-token-xyz"),
            "DR-26: raw kubeconfig token must be redacted from result.stdout"
        );
        assert!(
            !result.stdout.contains("c2VjcmV0LWtleQ=="),
            "DR-26: raw client-key-data must be redacted from result.stdout"
        );
        assert!(
            !result.stderr.contains("leaked-bearer-token-999"),
            "DR-26: bearer token must be redacted from result.stderr"
        );
        let expected_path =
            managed_local_kubeconfig_path(&paths, LocalClusterProvider::K3d, "dev-k3d").unwrap();
        assert_eq!(
            result.imported_kubeconfig_path.as_deref(),
            Some(expected_path.to_string_lossy().as_ref())
        );
        let written = std::fs::read_to_string(&expected_path).unwrap();
        assert!(written.contains("apiVersion: v1"));
        assert!(written.contains("super-secret-k3d-token-xyz"));
        let mode = std::fs::symlink_metadata(&expected_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        assert!(!paths.default_kubeconfig_path().exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn vcluster_requires_host_cluster_id_and_uses_scoped_host_kubeconfig() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());

        // DR-02: Missing host_cluster_id must fail validation.
        let missing_host = LocalClusterActionSpec {
            provider: LocalClusterProvider::VCluster,
            action: LocalClusterActionKind::Create,
            cluster_name: "tenant-vc".to_owned(),
            host_cluster_id: None,
            ..LocalClusterActionSpec::default()
        };
        assert_eq!(
            validate_local_cluster_action(&missing_host)
                .unwrap_err()
                .kind,
            ErrorKind::Validation
        );

        let fake_vc = tmp.path().join("fake-vcluster.sh");
        let captured_kc = tmp.path().join("captured-kc.txt");
        let script = format!(
            "#!/bin/sh\nprintf '%s' \"$KUBECONFIG\" > \"{}\"\nprintf 'ARGS=%s\\n' \"$*\"\n",
            captured_kc.display()
        );
        std::fs::write(&fake_vc, script).unwrap();
        std::fs::set_permissions(&fake_vc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let with_host = LocalClusterActionSpec {
            provider: LocalClusterProvider::VCluster,
            action: LocalClusterActionKind::Create,
            cluster_name: "tenant-vc".to_owned(),
            host_cluster_id: Some(clustivo_types::ClusterId::new("dev-host")),
            ..LocalClusterActionSpec::default()
        };

        // Calling without a scoped host kubeconfig must fail closed (never ambient ~/.kube/config).
        assert_eq!(
            run_local_cluster_action(&with_host, &paths, Some(&fake_vc))
                .await
                .unwrap_err()
                .kind,
            ErrorKind::Validation
        );

        let scoped_kc = tmp.path().join("scoped-host.yaml");
        std::fs::write(&scoped_kc, "apiVersion: v1\nkind: Config\n").unwrap();
        let res = run_local_cluster_action_with_host_kubeconfig(
            &with_host,
            &paths,
            Some(&fake_vc),
            Some(&scoped_kc),
            Some("dev-host-ctx"),
        )
        .await
        .unwrap();
        assert_eq!(res.exit_code, 0);
        assert_eq!(
            std::fs::read_to_string(&captured_kc).unwrap(),
            scoped_kc.to_string_lossy().as_ref()
        );
        assert!(res.stdout.contains("--context dev-host-ctx"));
    }

    #[tokio::test]
    async fn probe_single_runtime_reports_missing_runtime_cleanly() {
        let st = super::probe_single_runtime(
            "clustivo-nonexistent-runtime-xyz",
            &["--version"],
            &["info"],
            std::ffi::OsStr::new(""),
        )
        .await;
        assert!(!st.available);
        assert!(!st.daemon_alive);
        assert!(st.version.is_none());
    }

    #[test]
    fn build_local_cluster_command_supports_vcluster_sleep_wakeup_and_devpod() {
        let out_path = PathBuf::from("/tmp/clustivo-test-kc.yaml");

        let (bin, args) = build_local_cluster_command(
            &LocalClusterActionSpec {
                provider: LocalClusterProvider::VCluster,
                action: LocalClusterActionKind::Sleep,
                cluster_name: "tenant-a".to_owned(),
                host_cluster_id: Some(clustivo_types::ClusterId::new("host-dev")),
                host_namespace: Some("vc-ns".to_owned()),
                ..LocalClusterActionSpec::default()
            },
            &out_path,
        )
        .unwrap();
        assert_eq!(bin, "vcluster");
        assert_eq!(args, vec!["sleep", "tenant-a", "--namespace", "vc-ns"]);

        let (bin, args) = build_local_cluster_command(
            &LocalClusterActionSpec {
                provider: LocalClusterProvider::VCluster,
                action: LocalClusterActionKind::WakeUp,
                cluster_name: "tenant-a".to_owned(),
                host_cluster_id: Some(clustivo_types::ClusterId::new("host-dev")),
                host_namespace: Some("vc-ns".to_owned()),
                ..LocalClusterActionSpec::default()
            },
            &out_path,
        )
        .unwrap();
        assert_eq!(bin, "vcluster");
        assert_eq!(args, vec!["wakeup", "tenant-a", "--namespace", "vc-ns"]);

        let (bin, args) = build_local_cluster_command(
            &LocalClusterActionSpec {
                provider: LocalClusterProvider::DevPod,
                action: LocalClusterActionKind::Start,
                cluster_name: "my-devpod".to_owned(),
                host_cluster_id: None,
                ..LocalClusterActionSpec::default()
            },
            &out_path,
        )
        .unwrap();
        assert_eq!(bin, "devpod");
        assert_eq!(args, vec!["up", "my-devpod"]);

        let (bin, args) = build_local_cluster_command(
            &LocalClusterActionSpec {
                provider: LocalClusterProvider::DevPod,
                action: LocalClusterActionKind::Stop,
                cluster_name: "my-devpod".to_owned(),
                ..LocalClusterActionSpec::default()
            },
            &out_path,
        )
        .unwrap();
        assert_eq!(bin, "devpod");
        assert_eq!(args, vec!["stop", "my-devpod"]);

        let (bin, args) = build_local_cluster_command(
            &LocalClusterActionSpec {
                provider: LocalClusterProvider::DevPod,
                action: LocalClusterActionKind::Delete,
                cluster_name: "my-devpod".to_owned(),
                confirmation_name: Some("my-devpod".to_owned()),
                ..LocalClusterActionSpec::default()
            },
            &out_path,
        )
        .unwrap();
        assert_eq!(bin, "devpod");
        assert_eq!(args, vec!["delete", "my-devpod"]);

        let unsupported = build_local_cluster_command(
            &LocalClusterActionSpec {
                provider: LocalClusterProvider::K3d,
                action: LocalClusterActionKind::Sleep,
                cluster_name: "dev-k3d".to_owned(),
                ..LocalClusterActionSpec::default()
            },
            &out_path,
        );
        assert_eq!(unsupported.unwrap_err().kind, ErrorKind::Unsupported);
    }

    #[tokio::test]
    async fn devpod_ssh_returns_safe_pty_argv_without_spawning_blocking_cli() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let missing_bin = tmp.path().join("definitely-missing-devpod-binary");

        let spec = LocalClusterActionSpec {
            provider: LocalClusterProvider::DevPod,
            action: LocalClusterActionKind::DevPodSsh,
            cluster_name: "ws-alpha".to_owned(),
            host_cluster_id: None,
            ..LocalClusterActionSpec::default()
        };
        let res = run_local_cluster_action(&spec, &paths, Some(&missing_bin))
            .await
            .unwrap();
        assert_eq!(res.exit_code, 0);
        assert_eq!(res.stdout, "devpod ssh ws-alpha");
        assert!(res.summary.contains("devpod ssh ws-alpha"));
        assert!(res.imported_kubeconfig_path.is_none());
    }
}

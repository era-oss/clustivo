//! Safe binary detection, JSON status listing, and argv builders for `vcluster` sleep/wakeup
//! and `devpod` workspace bridge operations (`P1-4`).
//!
//! Security invariants:
//! - Zero shell string concatenation: every helper emits an explicit `(binary, Vec<String>)` argv.
//! - Every cluster, namespace, and workspace name is strictly validated as an RFC 1123 DNS label
//!   (rejecting leading `-` flag injection, whitespace, control characters, and shell metachars).
//! - Child processes are always spawned via [`command_no_window`] with bounded timeout and
//!   stdout/stderr read caps so Windows GUI builds never flash a console window.
//! - `devpod ssh` only returns an argv helper for PTY terminal execution rather than hanging a
//!   non-interactive bounded CLI call.

use std::io::ErrorKind as IoErrorKind;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use clustivo_platform::process::{command_no_window, find_binary_in_path};
use clustivo_types::{AppError, DevPodWorkspaceSummary, ErrorKind, VClusterSleepSummary};
use serde_json::Value;
use tokio::io::AsyncReadExt;

const PROBE_LIST_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_CLI_STDOUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_CLI_STDERR_BYTES: usize = 256 * 1024;

/// Detects the `vcluster` CLI binary on `PATH` (or macOS Homebrew fallback dirs).
#[must_use]
pub fn detect_vcluster_binary() -> Option<PathBuf> {
    find_binary_in_path("vcluster")
}

/// Detects the `devpod` CLI binary on `PATH` (or macOS Homebrew fallback dirs).
#[must_use]
pub fn detect_devpod_binary() -> Option<PathBuf> {
    find_binary_in_path("devpod")
}

/// Strictly validates a target cluster, namespace, or workspace name against RFC 1123 DNS label
/// rules (`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`), rejecting leading `-` flag injection, control
/// characters, whitespace, and path separators.
pub fn validate_local_target_name<'a>(
    name: &'a str,
    field_label: &str,
) -> Result<&'a str, AppError> {
    if name.is_empty() {
        return Err(AppError::validation(format!(
            "{field_label} must not be empty"
        )));
    }
    if name.starts_with('-') {
        return Err(AppError::validation(format!(
            "{field_label} `{name}` must not start with `-` (flag injection rejected)"
        )));
    }
    if name.len() > 63 {
        return Err(AppError::validation(format!(
            "{field_label} `{name}` exceeds 63 characters (RFC 1123)"
        )));
    }
    let bytes = name.as_bytes();
    let is_alnum_lower = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if !is_alnum_lower(bytes[0]) || !is_alnum_lower(bytes[bytes.len() - 1]) {
        return Err(AppError::validation(format!(
            "{field_label} `{name}` must start and end with lowercase ASCII letter or digit (RFC 1123)"
        )));
    }
    if !bytes.iter().all(|&b| is_alnum_lower(b) || b == b'-') {
        return Err(AppError::validation(format!(
            "{field_label} `{name}` may only contain lowercase ASCII letters, digits, and `-` (RFC 1123)"
        )));
    }
    Ok(name)
}

/// Builds safe argv for `vcluster sleep <name> --namespace <ns>`.
pub fn build_vcluster_sleep_argv(
    name: &str,
    namespace: &str,
) -> Result<(&'static str, Vec<String>), AppError> {
    let valid_name = validate_local_target_name(name, "vcluster name")?;
    let valid_ns = validate_local_target_name(namespace, "vcluster namespace")?;
    Ok((
        "vcluster",
        vec![
            "sleep".to_owned(),
            valid_name.to_owned(),
            "--namespace".to_owned(),
            valid_ns.to_owned(),
        ],
    ))
}

/// Builds safe argv for `vcluster wakeup <name> --namespace <ns>`.
pub fn build_vcluster_wakeup_argv(
    name: &str,
    namespace: &str,
) -> Result<(&'static str, Vec<String>), AppError> {
    let valid_name = validate_local_target_name(name, "vcluster name")?;
    let valid_ns = validate_local_target_name(namespace, "vcluster namespace")?;
    Ok((
        "vcluster",
        vec![
            "wakeup".to_owned(),
            valid_name.to_owned(),
            "--namespace".to_owned(),
            valid_ns.to_owned(),
        ],
    ))
}

/// Builds safe argv for `devpod up <workspace_id>`.
pub fn build_devpod_up_argv(workspace_id: &str) -> Result<(&'static str, Vec<String>), AppError> {
    let valid_id = validate_local_target_name(workspace_id, "devpod workspace id")?;
    Ok(("devpod", vec!["up".to_owned(), valid_id.to_owned()]))
}

/// Builds safe argv for `devpod stop <workspace_id>`.
pub fn build_devpod_stop_argv(workspace_id: &str) -> Result<(&'static str, Vec<String>), AppError> {
    let valid_id = validate_local_target_name(workspace_id, "devpod workspace id")?;
    Ok(("devpod", vec!["stop".to_owned(), valid_id.to_owned()]))
}

/// Builds safe argv for `devpod delete <workspace_id>`.
pub fn build_devpod_delete_argv(
    workspace_id: &str,
) -> Result<(&'static str, Vec<String>), AppError> {
    let valid_id = validate_local_target_name(workspace_id, "devpod workspace id")?;
    Ok(("devpod", vec!["delete".to_owned(), valid_id.to_owned()]))
}

/// Builds safe argv for interactive PTY execution of `devpod ssh <workspace_id>` (never run via
/// a non-interactive bounded CLI helper that would hang waiting for stdin).
///
/// When `command` is `Some(args)` and non-empty, appends `--` followed by the validated command
/// arguments (rejecting ASCII control characters).
pub fn build_devpod_ssh_argv(
    workspace_id: &str,
    command: Option<&[String]>,
) -> Result<(&'static str, Vec<String>), AppError> {
    let valid_id = validate_local_target_name(workspace_id, "devpod workspace id")?;
    let mut args = vec!["ssh".to_owned(), valid_id.to_owned()];
    if let Some(cmd) = command
        && !cmd.is_empty()
    {
        args.push("--".to_owned());
        for token in cmd {
            if token.chars().any(char::is_control) {
                return Err(AppError::validation(
                    "devpod ssh command argument contains forbidden control characters",
                ));
            }
            args.push(token.clone());
        }
    }
    Ok(("devpod", args))
}

/// Parses `vcluster list --output json` output into structured [`VClusterSleepSummary`] entries.
pub fn parse_vcluster_sleep_statuses(
    json_str: &str,
) -> Result<Vec<VClusterSleepSummary>, AppError> {
    let trimmed = json_str.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let parsed: Value = serde_json::from_str(trimmed).map_err(|err| {
        AppError::validation(format!("failed to parse vcluster list JSON: {err}"))
    })?;
    let Some(items) = parsed.as_array() else {
        return Ok(Vec::new());
    };

    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(name) = item
            .get("Name")
            .or_else(|| item.get("name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let namespace = item
            .get("Namespace")
            .or_else(|| item.get("namespace"))
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default()
            .to_owned();
        let status = item
            .get("Status")
            .or_else(|| item.get("status"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Unknown")
            .to_owned();
        let explicit_sleeping = item
            .get("Sleeping")
            .or_else(|| item.get("sleeping"))
            .or_else(|| item.get("Paused"))
            .or_else(|| item.get("paused"))
            .and_then(Value::as_bool);
        let status_lower = status.to_ascii_lowercase();
        let sleeping = explicit_sleeping.unwrap_or_else(|| {
            status_lower.contains("sleep")
                || status_lower.contains("pause")
                || status_lower.contains("scaled down")
        });
        out.push(VClusterSleepSummary {
            name: name.to_owned(),
            namespace,
            status,
            sleeping,
        });
    }
    Ok(out)
}

/// Parses `devpod list --output json` output into structured [`DevPodWorkspaceSummary`] entries.
pub fn parse_devpod_workspaces(json_str: &str) -> Result<Vec<DevPodWorkspaceSummary>, AppError> {
    let trimmed = json_str.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let parsed: Value = serde_json::from_str(trimmed)
        .map_err(|err| AppError::validation(format!("failed to parse devpod list JSON: {err}")))?;
    let Some(items) = parsed.as_array() else {
        return Ok(Vec::new());
    };

    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(id) = item
            .get("id")
            .or_else(|| item.get("ID"))
            .or_else(|| item.get("name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let provider = item
            .get("provider")
            .map(extract_string_or_named_field)
            .unwrap_or_default();
        let status = item
            .get("status")
            .or_else(|| item.get("Status"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Unknown")
            .to_owned();
        let source = item
            .get("source")
            .map(extract_source_field)
            .unwrap_or_default();
        let ide = item
            .get("ide")
            .map(extract_string_or_named_field)
            .unwrap_or_default();
        out.push(DevPodWorkspaceSummary {
            id: id.to_owned(),
            provider,
            status,
            source,
            ide,
        });
    }
    Ok(out)
}

fn extract_string_or_named_field(val: &Value) -> String {
    match val {
        Value::String(s) => s.trim().to_owned(),
        Value::Object(map) => map
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default()
            .to_owned(),
        _ => String::new(),
    }
}

fn extract_source_field(val: &Value) -> String {
    match val {
        Value::String(s) => s.trim().to_owned(),
        Value::Object(map) => ["gitRepository", "localFolder", "image", "repo"]
            .into_iter()
            .find_map(|k| {
                map.get(k)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            })
            .unwrap_or_default(),
        _ => String::new(),
    }
}

/// Runs `vcluster list --output json` (optionally scoped to `host_kubeconfig`) with bounded
/// timeout and `command_no_window` on Windows.
pub async fn list_vcluster_sleep_statuses(
    host_kubeconfig: Option<&Path>,
) -> Result<Vec<VClusterSleepSummary>, AppError> {
    let bin = detect_vcluster_binary()
        .ok_or_else(|| AppError::not_found("`vcluster` binary not found on PATH"))?;
    let mut cmd = command_no_window(&bin);
    cmd.args(["list", "--output", "json"]);
    if let Some(kc) = host_kubeconfig {
        cmd.env("KUBECONFIG", kc);
    }
    let (code, stdout, stderr) = run_probe_bounded(cmd, "vcluster", PROBE_LIST_TIMEOUT).await?;
    if code != 0 {
        return Err(AppError::new(
            ErrorKind::Internal,
            format!("vcluster list exited with code {code}: {}", stderr.trim()),
        ));
    }
    parse_vcluster_sleep_statuses(&stdout)
}

/// Runs `devpod list --output json` with bounded timeout and `command_no_window` on Windows.
pub async fn list_devpod_workspaces() -> Result<Vec<DevPodWorkspaceSummary>, AppError> {
    let bin = detect_devpod_binary()
        .ok_or_else(|| AppError::not_found("`devpod` binary not found on PATH"))?;
    let mut cmd = command_no_window(&bin);
    cmd.args(["list", "--output", "json"]);
    let (code, stdout, stderr) = run_probe_bounded(cmd, "devpod", PROBE_LIST_TIMEOUT).await?;
    if code != 0 {
        return Err(AppError::new(
            ErrorKind::Internal,
            format!("devpod list exited with code {code}: {}", stderr.trim()),
        ));
    }
    parse_devpod_workspaces(&stdout)
}

async fn run_probe_bounded(
    mut cmd: tokio::process::Command,
    label: &str,
    timeout: Duration,
) -> Result<(i32, String, String), AppError> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd.spawn().map_err(|err| match err.kind() {
        IoErrorKind::NotFound => AppError::not_found(format!("`{label}` binary not found on PATH")),
        _ => AppError::internal(format!("failed to spawn `{label}`: {err}")),
    })?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let wait_res = tokio::time::timeout(timeout, async {
        let out_fut = async {
            match stdout_pipe.take() {
                Some(pipe) => read_capped(pipe, MAX_CLI_STDOUT_BYTES).await,
                None => Vec::new(),
            }
        };
        let err_fut = async {
            match stderr_pipe.take() {
                Some(pipe) => read_capped(pipe, MAX_CLI_STDERR_BYTES).await,
                None => Vec::new(),
            }
        };
        let (out_bytes, err_bytes) = tokio::join!(out_fut, err_fut);
        let status = child.wait().await;
        (status, out_bytes, err_bytes)
    })
    .await;

    match wait_res {
        Ok((Ok(status), out_bytes, err_bytes)) => Ok((
            status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out_bytes).into_owned(),
            String::from_utf8_lossy(&err_bytes).into_owned(),
        )),
        Ok((Err(err), _, _)) => Err(AppError::internal(format!(
            "failed waiting for `{label}`: {err}"
        ))),
        Err(_) => {
            drop(child.kill().await);
            Err(AppError::new(
                ErrorKind::Network,
                format!("`{label}` timed out after {}s", timeout.as_secs()),
            ))
        }
    }
}

async fn read_capped<R: tokio::io::AsyncRead + Unpin>(mut reader: R, max_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    while out.len() < max_bytes {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let remaining = max_bytes.saturating_sub(out.len());
                out.extend_from_slice(&chunk[..n.min(remaining)]);
            }
        }
    }
    out
}

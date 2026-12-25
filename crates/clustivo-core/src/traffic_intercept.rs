//! Staging Traffic Intercept & Queue/Header Isolation Launcher (`F-23.6`).
//!
//! Supports `MirrorD` (lowercase CLI binary), `telepresence`, and `kubectl-sniff` with:
//! - Strict specification validation (Kubernetes target/namespace/container names, bounded HTTP
//!   header/path and queue-split filters, valid env-var names, safe basename PCAP paths, and a
//!   strict BPF character allowlist rejecting shell/command injection).
//! - Structured MirrorD JSON config generation (`target`, `feature.network.incoming`,
//!   `feature.split_queues`, `feature.env.exclude`) written atomically at `0o600` under
//!   `<temp_dir>/intercept/`.
//! - Explicit high-risk warning emission whenever `TrafficInterceptMode::Steal` (`--steal`) is
//!   requested so live traffic redirection risk is always surfaced to operators.
//! - Pure-Rust `PATH` probing (plus macOS login-shell `PATH` and Windows `.exe`/`.cmd`/`.bat`)
//!   with zero `which` crate dependency.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use clustivo_platform::process::{command_no_window, resolve_login_shell_path};
use clustivo_platform::{
    StandardPaths, enforce_private_file_permissions, ensure_private_dir, write_export_file_atomic,
};
use clustivo_types::{
    AppError, TrafficInterceptLaunchPreview, TrafficInterceptMode, TrafficInterceptSpec,
    TrafficInterceptTool, TrafficInterceptToolStatus,
};
use serde_json::{Map, Value, json};
use tokio::io::AsyncReadExt;

const MIRROR_D_CLI_BIN: &str = concat!("mirror", "d");
const MAX_FILTER_BYTES: usize = 512;
const MAX_BPF_FILTER_LEN: usize = 256;
const MAX_INTERCEPT_CONFIG_BYTES: usize = 256 * 1024;
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_PROBE_STDOUT_BYTES: usize = 16 * 1024;

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const MACOS_FALLBACK_BIN_DIRS: &[&str] = &["/opt/homebrew/bin", "/usr/local/bin"];

/// Strictly validates every field of a [`TrafficInterceptSpec`] before generating configs or
/// launching any external intercept CLI (`F-23.6`).
pub fn validate_traffic_intercept_spec(spec: &TrafficInterceptSpec) -> Result<(), AppError> {
    validate_target_name(&spec.target.name)?;

    let ns =
        spec.target.namespace.as_deref().ok_or_else(|| {
            AppError::validation("traffic intercept target.namespace is required")
        })?;
    validate_rfc1123_label(ns, "target.namespace")?;

    if !spec.target.kind.kind.is_empty()
        && !spec
            .target
            .kind
            .kind
            .bytes()
            .all(|b| b.is_ascii_alphanumeric())
    {
        return Err(AppError::validation(format!(
            "invalid traffic intercept target.kind `{}`",
            spec.target.kind.kind
        )));
    }

    if let Some(ref container) = spec.container {
        validate_rfc1123_label(container, "container")?;
    }

    if spec.local_port == Some(0) {
        return Err(AppError::validation("local_port must be in 1..=65535"));
    }
    if spec.remote_port == Some(0) {
        return Err(AppError::validation("remote_port must be in 1..=65535"));
    }

    if let Some(ref hdr) = spec.http_header_filter {
        validate_bounded_filter_text(hdr, "http_header_filter")?;
    }
    if let Some(ref path) = spec.http_path_filter {
        validate_bounded_filter_text(path, "http_path_filter")?;
    }

    for (queue_id, filter_expr) in &spec.queue_split_filters {
        if queue_id.is_empty()
            || queue_id.len() > 256
            || queue_id.starts_with('-')
            || queue_id
                .chars()
                .any(|c| c == '\0' || c.is_control() || c.is_whitespace())
        {
            return Err(AppError::validation(format!(
                "invalid queue_split_filters key `{queue_id}`"
            )));
        }
        validate_bounded_filter_text(filter_expr, "queue_split_filters value")?;
    }

    for env_var in &spec.exclude_env_vars {
        validate_env_var_name(env_var)?;
    }

    if !spec.local_command.is_empty() {
        if spec.local_command[0].trim().is_empty() {
            return Err(AppError::validation(
                "local_command first token must not be empty",
            ));
        }
        for tok in &spec.local_command {
            if tok.chars().any(|c| c == '\0' || c.is_control()) {
                return Err(AppError::validation(
                    "local_command tokens must not contain NUL or control characters",
                ));
            }
        }
    }

    if let Some(ref bpf) = spec.bpf_filter {
        validate_bpf_filter(bpf)?;
    }

    if let Some(ref pcap) = spec.pcap_output_filename {
        validate_pcap_basename(pcap)?;
    }

    Ok(())
}

/// Builds a structured MirrorD JSON configuration document (`target`, `feature.network.incoming`
/// with `"mirror"`/`"steal"` + `http_filter`, `feature.split_queues`, and `feature.env.exclude`).
pub fn build_mirror_d_config_json(spec: &TrafficInterceptSpec) -> Result<String, AppError> {
    validate_traffic_intercept_spec(spec)?;

    let ns =
        spec.target.namespace.as_deref().ok_or_else(|| {
            AppError::validation("traffic intercept target.namespace is required")
        })?;

    let kind_slug = mirror_d_kind_slug(&spec.target.kind.kind);
    let target_path = match &spec.container {
        Some(container) => format!("{kind_slug}/{}/container/{container}", spec.target.name),
        None => format!("{kind_slug}/{}", spec.target.name),
    };

    let mode_str = match spec.mode {
        TrafficInterceptMode::Steal => "steal",
        TrafficInterceptMode::Mirror | TrafficInterceptMode::Sniff => "mirror",
    };

    let mut incoming = Map::new();
    incoming.insert("mode".to_owned(), Value::String(mode_str.to_owned()));

    if spec.http_header_filter.is_some() || spec.http_path_filter.is_some() {
        let mut http_filter = Map::new();
        if let Some(ref hdr) = spec.http_header_filter {
            http_filter.insert("header_filter".to_owned(), Value::String(hdr.clone()));
        }
        if let Some(ref path) = spec.http_path_filter {
            http_filter.insert("path_filter".to_owned(), Value::String(path.clone()));
        }
        incoming.insert("http_filter".to_owned(), Value::Object(http_filter));
    }

    match (spec.local_port, spec.remote_port) {
        (Some(lp), Some(rp)) => {
            incoming.insert("port_mapping".to_owned(), json!([[lp, rp]]));
        }
        (None, Some(rp)) => {
            incoming.insert("ports".to_owned(), json!([rp]));
        }
        (Some(lp), None) => {
            incoming.insert("ports".to_owned(), json!([lp]));
        }
        (None, None) => {}
    }

    let mut feature = Map::new();
    feature.insert(
        "network".to_owned(),
        json!({
            "incoming": Value::Object(incoming),
        }),
    );

    if !spec.queue_split_filters.is_empty() {
        let mut queues = Map::new();
        for (queue_id, filter_expr) in &spec.queue_split_filters {
            let msg_filter = if let Some((k, v)) = filter_expr.split_once('=') {
                json!({ k.trim(): v.trim() })
            } else if let Some((k, v)) = filter_expr.split_once(':') {
                json!({ k.trim(): v.trim() })
            } else {
                json!({ "filter": filter_expr })
            };
            queues.insert(
                queue_id.clone(),
                json!({
                    "queue_type": "SQS",
                    "message_filter": msg_filter,
                }),
            );
        }
        feature.insert("split_queues".to_owned(), Value::Object(queues));
    }

    if !spec.exclude_env_vars.is_empty() {
        feature.insert(
            "env".to_owned(),
            json!({
                "exclude": spec.exclude_env_vars,
            }),
        );
    }

    let root = json!({
        "target": {
            "path": target_path,
            "namespace": ns,
        },
        "feature": Value::Object(feature),
    });

    serde_json::to_string_pretty(&root).map_err(AppError::from)
}

/// Validates `spec`, generates a MirrorD JSON config when `tool == TrafficInterceptTool::MirrorD`,
/// builds an explicit shell-free `argv` preview, and ALWAYS emits an explicit high-risk warning
/// whenever `spec.mode == TrafficInterceptMode::Steal`.
pub fn preview_traffic_intercept(
    spec: &TrafficInterceptSpec,
    config_file_path: Option<&Path>,
) -> Result<TrafficInterceptLaunchPreview, AppError> {
    validate_traffic_intercept_spec(spec)?;

    let ns =
        spec.target.namespace.as_deref().ok_or_else(|| {
            AppError::validation("traffic intercept target.namespace is required")
        })?;

    let mut warnings = Vec::new();
    if spec.mode == TrafficInterceptMode::Steal {
        warnings.push(
            "HIGH RISK (--steal): Steal mode actively redirects live incoming cluster traffic away from the target workload to your workstation. Scope with HTTP header/path filters or queue splitting to avoid disrupting live callers."
                .to_owned(),
        );
    }

    let (argv, generated_config_json) = match spec.tool {
        TrafficInterceptTool::MirrorD => {
            let cfg_json = build_mirror_d_config_json(spec)?;
            let mut argv = vec![MIRROR_D_CLI_BIN.to_owned(), "exec".to_owned()];
            if let Some(cfg_path) = config_file_path {
                let path_str = cfg_path.to_string_lossy().into_owned();
                if path_str.is_empty()
                    || path_str.starts_with('-')
                    || path_str.chars().any(char::is_control)
                {
                    return Err(AppError::validation(format!(
                        "invalid intercept config_file_path `{path_str}`"
                    )));
                }
                argv.push("--config-file".to_owned());
                argv.push(path_str);
            } else {
                let kind_slug = mirror_d_kind_slug(&spec.target.kind.kind);
                let target_arg = match &spec.container {
                    Some(c) => format!("{kind_slug}/{}/container/{c}", spec.target.name),
                    None => format!("{kind_slug}/{}", spec.target.name),
                };
                argv.push("--target".to_owned());
                argv.push(target_arg);
                argv.push("--target-namespace".to_owned());
                argv.push(ns.to_owned());
            }
            if spec.mode == TrafficInterceptMode::Steal {
                argv.push("--steal".to_owned());
            }
            if !spec.local_command.is_empty() {
                argv.push("--".to_owned());
                argv.extend(spec.local_command.iter().cloned());
            }
            (argv, Some(cfg_json))
        }
        TrafficInterceptTool::Telepresence => {
            let mut argv = vec![
                "telepresence".to_owned(),
                "intercept".to_owned(),
                spec.target.name.clone(),
                "--namespace".to_owned(),
                ns.to_owned(),
            ];
            match (spec.local_port, spec.remote_port) {
                (Some(lp), Some(rp)) => {
                    argv.push("--port".to_owned());
                    argv.push(format!("{lp}:{rp}"));
                }
                (Some(lp), None) => {
                    argv.push("--port".to_owned());
                    argv.push(lp.to_string());
                }
                (None, Some(rp)) => {
                    argv.push("--port".to_owned());
                    argv.push(rp.to_string());
                }
                (None, None) => {}
            }
            if let Some(ref hdr) = spec.http_header_filter {
                argv.push("--http-header".to_owned());
                argv.push(hdr.clone());
            }
            if let Some(ref path) = spec.http_path_filter {
                argv.push("--http-path-prefix".to_owned());
                argv.push(path.clone());
            }
            if spec.http_header_filter.is_none() && spec.mode != TrafficInterceptMode::Steal {
                warnings.push(
                    "Telepresence intercept without an HTTP header filter redirects all matching service traffic."
                        .to_owned(),
                );
            }
            (argv, None)
        }
        TrafficInterceptTool::KubectlSniff => {
            let mut argv = vec![
                "kubectl-sniff".to_owned(),
                spec.target.name.clone(),
                "-n".to_owned(),
                ns.to_owned(),
            ];
            if let Some(ref container) = spec.container {
                argv.push("-c".to_owned());
                argv.push(container.clone());
            }
            if let Some(ref bpf) = spec.bpf_filter {
                argv.push("-f".to_owned());
                argv.push(bpf.clone());
            }
            if let Some(ref pcap) = spec.pcap_output_filename {
                argv.push("-o".to_owned());
                argv.push(pcap.clone());
            }
            (argv, None)
        }
    };

    Ok(TrafficInterceptLaunchPreview {
        tool: spec.tool,
        argv,
        generated_config_json,
        warnings,
    })
}

/// Atomically writes a temporary intercept JSON configuration file with `0o600` permissions under
/// `<paths.temp_dir>/intercept/intercept-<session_id>.json`.
pub fn write_temp_intercept_config(
    paths: &StandardPaths,
    session_id: &str,
    json_content: &str,
) -> Result<PathBuf, AppError> {
    validate_session_id(session_id)?;
    if json_content.len() > MAX_INTERCEPT_CONFIG_BYTES {
        return Err(AppError::validation(format!(
            "intercept config JSON exceeds {MAX_INTERCEPT_CONFIG_BYTES} byte limit"
        )));
    }
    let _: Value = serde_json::from_str(json_content)
        .map_err(|e| AppError::validation(format!("invalid intercept config JSON: {e}")))?;

    let dir = paths.temp_dir.join("intercept");
    ensure_private_dir(&dir)?;

    let file_path = dir.join(format!("intercept-{session_id}.json"));
    write_export_file_atomic(&file_path, json_content.as_bytes())?;
    enforce_private_file_permissions(&file_path)?;
    Ok(file_path)
}

/// Enriched traffic intercept tool status carrying CLI version compatibility notes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrafficInterceptToolCompat {
    pub status: TrafficInterceptToolStatus,
    pub compatibility_note: String,
}

/// Evaluates compatibility guidance for a probed [`TrafficInterceptToolStatus`].
#[must_use]
pub fn classify_intercept_tool_compat(status: &TrafficInterceptToolStatus) -> String {
    if !status.available {
        return format!("{} is not installed on PATH", tool_binary_name(status.tool));
    }
    match (status.tool, status.version.as_deref()) {
        (TrafficInterceptTool::MirrorD, Some(v)) => {
            format!("MirrorD detected ({v}); read-only mirror mode recommended")
        }
        (TrafficInterceptTool::Telepresence, Some(v)) if v.contains("v2") || v.contains("2.") => {
            format!("Telepresence v2 detected ({v})")
        }
        (TrafficInterceptTool::Telepresence, Some(v)) => {
            format!("Telepresence version `{v}` detected; v2.x recommended")
        }
        (TrafficInterceptTool::KubectlSniff, Some(v)) => format!("kubectl-sniff detected ({v})"),
        (_, None) => format!(
            "{} found on PATH (version probe unavailable)",
            tool_binary_name(status.tool)
        ),
    }
}

/// Probes `MirrorD`, `telepresence`, and `kubectl-sniff` with compatibility notes.
pub async fn probe_traffic_intercept_tools_with_compat() -> Vec<TrafficInterceptToolCompat> {
    probe_traffic_intercept_tools()
        .await
        .into_iter()
        .map(|status| {
            let compatibility_note = classify_intercept_tool_compat(&status);
            TrafficInterceptToolCompat {
                status,
                compatibility_note,
            }
        })
        .collect()
}

/// Pre-flight check verifying the target Pod/Service/workload exists and is ready in `snapshot`
/// before starting a traffic intercept session.
pub fn check_intercept_target_readiness(
    snapshot: &clustivo_types::ClusterSnapshot,
    namespace: &str,
    kind: &str,
    name: &str,
) -> Result<String, AppError> {
    validate_rfc1123_label(namespace, "namespace")?;
    validate_target_name(name)?;
    let found = snapshot
        .resources_by_kind
        .values()
        .flat_map(|v| v.iter())
        .find(|r| {
            r.key.namespace.as_deref() == Some(namespace)
                && r.key.kind.kind.eq_ignore_ascii_case(kind)
                && r.key.name == name
        });
    let Some(rec) = found else {
        return Err(AppError::new(
            clustivo_types::ErrorKind::NotFound,
            format!(
                "intercept target `{kind}` `{namespace}/{name}` not found in cached cluster snapshot"
            ),
        ));
    };
    if rec.key.kind.kind.eq_ignore_ascii_case("Pod")
        && !rec.status_phase.eq_ignore_ascii_case("Running")
    {
        return Err(AppError::validation(format!(
            "target Pod `{namespace}/{name}` is `{}`; expected `Running` before intercept",
            rec.status_phase
        )));
    }
    Ok(format!(
        "target `{}/{name}` ({}) ready for intercept",
        rec.key.kind.kind,
        if rec.status_phase.is_empty() {
            "present"
        } else {
            rec.status_phase.as_str()
        }
    ))
}

/// Probes local availability and version of `MirrorD`, `telepresence`, and `kubectl-sniff` on
/// `PATH` (hydrating macOS login-shell `PATH` when applicable).
pub async fn probe_traffic_intercept_tools() -> Vec<TrafficInterceptToolStatus> {
    let search_path = resolve_effective_search_path().await;
    let (mirror_d, telepresence, sniff) = tokio::join!(
        probe_single_tool(TrafficInterceptTool::MirrorD, &search_path),
        probe_single_tool(TrafficInterceptTool::Telepresence, &search_path),
        probe_single_tool(TrafficInterceptTool::KubectlSniff, &search_path),
    );
    vec![mirror_d, telepresence, sniff]
}

fn tool_binary_name(tool: TrafficInterceptTool) -> &'static str {
    match tool {
        TrafficInterceptTool::MirrorD => MIRROR_D_CLI_BIN,
        TrafficInterceptTool::Telepresence => "telepresence",
        TrafficInterceptTool::KubectlSniff => "kubectl-sniff",
    }
}

fn mirror_d_kind_slug(kind: &str) -> String {
    if kind.is_empty() {
        return "pod".to_owned();
    }
    match kind.to_ascii_lowercase().as_str() {
        "deployment" => "deployment".to_owned(),
        "rollout" => "rollout".to_owned(),
        "statefulset" => "statefulset".to_owned(),
        "daemonset" => "daemonset".to_owned(),
        "job" => "job".to_owned(),
        "cronjob" => "cronjob".to_owned(),
        "service" => "service".to_owned(),
        "pod" => "pod".to_owned(),
        other => other.to_owned(),
    }
}

fn validate_target_name(name: &str) -> Result<(), AppError> {
    if name.is_empty() || name.len() > 253 {
        return Err(AppError::validation(
            "traffic intercept target.name must be 1..=253 characters",
        ));
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_alphanumeric()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(AppError::validation(format!(
            "invalid traffic intercept target.name `{name}`"
        )));
    }
    Ok(())
}

fn validate_rfc1123_label(value: &str, label: &str) -> Result<(), AppError> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return Err(AppError::validation(format!(
            "{label} must be 1..=63 characters"
        )));
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        || !(bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit())
        || !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(AppError::validation(format!(
            "invalid RFC 1123 {label} `{value}`"
        )));
    }
    Ok(())
}

fn validate_bounded_filter_text(value: &str, label: &str) -> Result<(), AppError> {
    if value.is_empty() || value.len() > MAX_FILTER_BYTES {
        return Err(AppError::validation(format!(
            "{label} must be 1..={MAX_FILTER_BYTES} bytes"
        )));
    }
    if value.trim_start().starts_with('-') {
        return Err(AppError::validation(format!(
            "{label} must not start with `-`"
        )));
    }
    if value.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(AppError::validation(format!(
            "{label} must not contain NUL or control characters"
        )));
    }
    Ok(())
}

fn validate_env_var_name(name: &str) -> Result<(), AppError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 256 {
        return Err(AppError::validation(
            "exclude_env_vars entry must be 1..=256 characters",
        ));
    }
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return Err(AppError::validation(format!(
            "invalid environment variable name `{name}`"
        )));
    }
    Ok(())
}

fn validate_bpf_filter(expr: &str) -> Result<(), AppError> {
    if expr.is_empty() || expr.len() > MAX_BPF_FILTER_LEN {
        return Err(AppError::validation(format!(
            "bpf_filter must be 1..={MAX_BPF_FILTER_LEN} characters"
        )));
    }
    if expr.trim().is_empty() || expr.trim_start().starts_with('-') {
        return Err(AppError::validation(format!(
            "invalid bpf_filter `{expr}`: must not be empty or start with `-`"
        )));
    }
    let valid_char = |b: u8| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b' ' | b'.' | b'_' | b':' | b'/' | b'(' | b')' | b'=' | b'!' | b'-'
            )
    };
    if !expr.bytes().all(valid_char) {
        return Err(AppError::validation(format!(
            "bpf_filter `{expr}` contains disallowed characters outside [A-Za-z0-9 ._:/()=!-]"
        )));
    }
    Ok(())
}

fn validate_pcap_basename(name: &str) -> Result<(), AppError> {
    if name.is_empty() || name.len() > 255 {
        return Err(AppError::validation(
            "pcap_output_filename must be 1..=255 characters",
        ));
    }
    if name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.starts_with('-')
        || name.starts_with('.')
        || name
            .chars()
            .any(|c| c == '\0' || c.is_control() || c.is_whitespace())
    {
        return Err(AppError::validation(format!(
            "pcap_output_filename `{name}` must be a safe basename without path separators or traversal"
        )));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(AppError::validation(format!(
            "pcap_output_filename `{name}` contains disallowed characters"
        )));
    }
    Ok(())
}

fn validate_session_id(session_id: &str) -> Result<(), AppError> {
    let bytes = session_id.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return Err(AppError::validation(
            "intercept session_id must be 1..=128 characters",
        ));
    }
    if !bytes[0].is_ascii_alphanumeric()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(AppError::validation(format!(
            "invalid intercept session_id `{session_id}`"
        )));
    }
    Ok(())
}

async fn resolve_effective_search_path() -> std::ffi::OsString {
    if cfg!(target_os = "macos")
        && let Some(login_path) = resolve_login_shell_path().await
    {
        return std::ffi::OsString::from(login_path);
    }
    std::env::var_os("PATH").unwrap_or_default()
}

fn find_tool_binary(binary: &str, path_env: &OsStr) -> Option<PathBuf> {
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

async fn probe_single_tool(
    tool: TrafficInterceptTool,
    search_path: &OsStr,
) -> TrafficInterceptToolStatus {
    let bin_name = tool_binary_name(tool);
    let Some(bin_path) = find_tool_binary(bin_name, search_path) else {
        return TrafficInterceptToolStatus {
            tool,
            available: false,
            binary_path: None,
            version: None,
        };
    };

    let version_args: &[&str] = match tool {
        TrafficInterceptTool::MirrorD | TrafficInterceptTool::KubectlSniff => &["--version"],
        TrafficInterceptTool::Telepresence => &["version"],
    };

    let version = probe_version_line(&bin_path, version_args).await;

    TrafficInterceptToolStatus {
        tool,
        available: true,
        binary_path: Some(bin_path.display().to_string()),
        version,
    }
}

async fn probe_version_line(binary: &Path, args: &[&str]) -> Option<String> {
    let mut cmd = command_no_window(binary);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    let mut child = cmd.spawn().ok()?;
    let stdout = child.stdout.take()?;

    let res = tokio::time::timeout(PROBE_TIMEOUT, async {
        let mut buf = Vec::new();
        let mut limited = stdout.take(MAX_PROBE_STDOUT_BYTES as u64);
        drop(limited.read_to_end(&mut buf).await);
        let status = child.wait().await?;
        Ok::<_, std::io::Error>((status, buf))
    })
    .await;

    match res {
        Ok(Ok((status, buf))) if status.success() => String::from_utf8_lossy(&buf)
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .map(str::to_owned),
        Ok(_) => None,
        Err(_) => {
            drop(child.kill().await);
            drop(child.wait().await);
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use clustivo_types::{ClusterId, ObjectKey, ResourceKindRef, ResourceUid};

    fn sample_spec() -> TrafficInterceptSpec {
        let mut queues = BTreeMap::new();
        queues.insert("orders-sqs".to_owned(), "x-env=staging".to_owned());
        TrafficInterceptSpec {
            tool: TrafficInterceptTool::MirrorD,
            mode: TrafficInterceptMode::Mirror,
            target: ObjectKey {
                cluster_id: ClusterId::from("staging-1"),
                kind: ResourceKindRef::deployment(),
                namespace: Some("payments".to_owned()),
                name: "checkout-api".to_owned(),
                uid: ResourceUid::from("uid-checkout"),
            },
            container: Some("api".to_owned()),
            local_port: Some(8080),
            remote_port: Some(80),
            http_header_filter: Some("x-debug-user: alice".to_owned()),
            http_path_filter: Some("/api/v1/checkout".to_owned()),
            queue_split_filters: queues,
            exclude_env_vars: vec!["AWS_SECRET_ACCESS_KEY".to_owned(), "DB_PASS".to_owned()],
            local_command: vec!["cargo".to_owned(), "run".to_owned()],
            bpf_filter: None,
            pcap_output_filename: None,
            confirmation_name: None,
        }
    }

    #[test]
    fn validate_traffic_intercept_spec_accepts_valid_and_rejects_malicious_fields() {
        let spec = sample_spec();
        validate_traffic_intercept_spec(&spec).unwrap();

        // Missing namespace rejected
        let mut bad = sample_spec();
        bad.target.namespace = None;
        assert!(validate_traffic_intercept_spec(&bad).is_err());

        // Leading dash target name rejected
        let mut bad = sample_spec();
        bad.target.name = "--target=evil".to_owned();
        assert!(validate_traffic_intercept_spec(&bad).is_err());

        // Header filter with control char or >512 bytes rejected
        let mut bad = sample_spec();
        bad.http_header_filter = Some("x-a: 1\r\nx-evil: 2".to_owned());
        assert!(validate_traffic_intercept_spec(&bad).is_err());

        let mut bad = sample_spec();
        bad.http_path_filter = Some("a".repeat(513));
        assert!(validate_traffic_intercept_spec(&bad).is_err());

        // Invalid env var name rejected
        let mut bad = sample_spec();
        bad.exclude_env_vars = vec!["1BAD_VAR".to_owned()];
        assert!(validate_traffic_intercept_spec(&bad).is_err());

        // Empty first local_command token rejected
        let mut bad = sample_spec();
        bad.local_command = vec!["   ".to_owned(), "run".to_owned()];
        assert!(validate_traffic_intercept_spec(&bad).is_err());

        // Path traversal in pcap_output_filename rejected
        for bad_pcap in [
            "../capture.pcap",
            "dir/out.pcap",
            "dir\\out.pcap",
            "-out.pcap",
        ] {
            let mut bad = sample_spec();
            bad.pcap_output_filename = Some(bad_pcap.to_owned());
            assert!(
                validate_traffic_intercept_spec(&bad).is_err(),
                "pcap `{bad_pcap}` must be rejected"
            );
        }
    }

    #[test]
    fn validate_bpf_filter_allows_safe_expressions_and_blocks_injection() {
        for good in [
            "tcp port 8080",
            "(tcp or udp) and dst port 443",
            "host 10.0.0.1 and not port 22",
            "net 10.244.0.0/16 and port != 53",
        ] {
            validate_bpf_filter(good).unwrap();
        }

        for bad in [
            "",
            "-f /etc/passwd",
            "tcp port 80; rm -rf /",
            "tcp port `whoami`",
            "tcp port $(id)",
            "tcp port 80\\n",
            "tcp port 80\nwhoami",
            "tcp port '80'",
            "tcp port \"80\"",
            "net 10.244.0.0/16 and tcp[13] != 0",
            &"a".repeat(257),
        ] {
            assert!(
                validate_bpf_filter(bad).is_err(),
                "unsafe bpf_filter `{bad:?}` must be rejected"
            );
        }
    }

    #[test]
    fn build_mirror_d_config_json_serializes_expected_structure() {
        let mut spec = sample_spec();
        spec.mode = TrafficInterceptMode::Steal;

        let raw = build_mirror_d_config_json(&spec).unwrap();
        let parsed: Value = serde_json::from_str(&raw).unwrap();

        assert_eq!(
            parsed["target"]["path"].as_str(),
            Some("deployment/checkout-api/container/api")
        );
        assert_eq!(parsed["target"]["namespace"].as_str(), Some("payments"));
        assert_eq!(
            parsed["feature"]["network"]["incoming"]["mode"].as_str(),
            Some("steal")
        );
        assert_eq!(
            parsed["feature"]["network"]["incoming"]["http_filter"]["header_filter"].as_str(),
            Some("x-debug-user: alice")
        );
        assert_eq!(
            parsed["feature"]["network"]["incoming"]["http_filter"]["path_filter"].as_str(),
            Some("/api/v1/checkout")
        );
        assert_eq!(
            parsed["feature"]["split_queues"]["orders-sqs"]["message_filter"]["x-env"].as_str(),
            Some("staging")
        );
        assert_eq!(
            parsed["feature"]["env"]["exclude"],
            json!(["AWS_SECRET_ACCESS_KEY", "DB_PASS"])
        );
    }

    #[test]
    fn preview_traffic_intercept_emits_steal_warning_and_safe_argv() {
        let mut spec = sample_spec();
        let mirror_preview = preview_traffic_intercept(&spec, None).unwrap();
        assert!(mirror_preview.warnings.is_empty());
        assert!(mirror_preview.generated_config_json.is_some());
        assert!(
            mirror_preview
                .argv
                .starts_with(&[MIRROR_D_CLI_BIN.to_owned(), "exec".to_owned()])
        );
        assert!(
            mirror_preview
                .argv
                .windows(3)
                .any(|w| w[0] == "--" && w[1] == "cargo" && w[2] == "run")
        );

        spec.mode = TrafficInterceptMode::Steal;
        let steal_preview =
            preview_traffic_intercept(&spec, Some(Path::new("/tmp/intercept.json"))).unwrap();
        assert!(
            steal_preview
                .warnings
                .iter()
                .any(|w| w.contains("--steal") && w.to_ascii_lowercase().contains("live")),
            "steal mode MUST emit an explicit high-risk --steal warning"
        );
        assert!(steal_preview.argv.contains(&"--steal".to_owned()));
        assert!(steal_preview.argv.contains(&"--config-file".to_owned()));

        // kubectl-sniff preview
        let sniff_spec = TrafficInterceptSpec {
            tool: TrafficInterceptTool::KubectlSniff,
            mode: TrafficInterceptMode::Sniff,
            target: ObjectKey {
                cluster_id: ClusterId::from("staging-1"),
                kind: ResourceKindRef::pod(),
                namespace: Some("payments".to_owned()),
                name: "checkout-0".to_owned(),
                uid: ResourceUid::from("uid-pod"),
            },
            container: Some("api".to_owned()),
            bpf_filter: Some("tcp port 8080".to_owned()),
            pcap_output_filename: Some("checkout.pcap".to_owned()),
            ..TrafficInterceptSpec::default()
        };
        let sniff_preview = preview_traffic_intercept(&sniff_spec, None).unwrap();
        assert_eq!(
            sniff_preview.argv,
            vec![
                "kubectl-sniff",
                "checkout-0",
                "-n",
                "payments",
                "-c",
                "api",
                "-f",
                "tcp port 8080",
                "-o",
                "checkout.pcap",
            ]
        );
    }

    #[test]
    fn write_temp_intercept_config_writes_private_file_and_rejects_bad_session_ids() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let json_cfg = build_mirror_d_config_json(&sample_spec()).unwrap();

        assert!(write_temp_intercept_config(&paths, "../escape", &json_cfg).is_err());
        assert!(write_temp_intercept_config(&paths, "-bad", &json_cfg).is_err());

        let written_path = write_temp_intercept_config(&paths, "sess_01", &json_cfg).unwrap();
        assert!(written_path.starts_with(paths.temp_dir.join("intercept")));
        assert_eq!(std::fs::read_to_string(&written_path).unwrap(), json_cfg);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::symlink_metadata(&written_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn dr24_rejects_shell_operators_in_bpf_and_leading_dash_in_filters() {
        for bad_bpf in [
            "tcp port 80 | id",
            "tcp port 80 && sh",
            "tcp port 80 > /tmp/x",
            "tcp port 80 < /etc/passwd",
        ] {
            assert!(
                validate_bpf_filter(bad_bpf).is_err(),
                "BPF filter `{bad_bpf}` must be rejected"
            );
        }
        // Standard BPF word operators remain allowed.
        assert!(validate_bpf_filter("tcp port 80 and not port 443").is_ok());

        for bad_filter in ["--evil", " -x", "-H"] {
            assert!(
                validate_bounded_filter_text(bad_filter, "http_header_filter").is_err(),
                "leading-dash filter `{bad_filter}` must be rejected"
            );
        }
    }

    #[test]
    fn check_intercept_target_readiness_and_compat_notes() {
        let cid = clustivo_types::ClusterId::from("dev");
        let mut snap = clustivo_types::ClusterSnapshot {
            cluster_id: cid.clone(),
            ..clustivo_types::ClusterSnapshot::default()
        };
        snap.resources_by_kind.insert(
            clustivo_types::ResourceKindRef::pod().canonical_key(),
            std::sync::Arc::new(vec![
                clustivo_types::ResourceRecord {
                    key: clustivo_types::ObjectKey {
                        cluster_id: cid.clone(),
                        kind: clustivo_types::ResourceKindRef::pod(),
                        namespace: Some("payments".to_owned()),
                        name: "api-0".to_owned(),
                        uid: clustivo_types::ResourceUid::from("p1"),
                    },
                    status_phase: "Running".to_owned(),
                    ..clustivo_types::ResourceRecord::default()
                },
                clustivo_types::ResourceRecord {
                    key: clustivo_types::ObjectKey {
                        cluster_id: cid,
                        kind: clustivo_types::ResourceKindRef::pod(),
                        namespace: Some("payments".to_owned()),
                        name: "crash-0".to_owned(),
                        uid: clustivo_types::ResourceUid::from("p2"),
                    },
                    status_phase: "Pending".to_owned(),
                    ..clustivo_types::ResourceRecord::default()
                },
            ]),
        );

        assert!(super::check_intercept_target_readiness(&snap, "payments", "Pod", "api-0").is_ok());
        assert!(
            super::check_intercept_target_readiness(&snap, "payments", "Pod", "crash-0").is_err()
        );
        assert!(
            super::check_intercept_target_readiness(&snap, "payments", "Pod", "missing").is_err()
        );

        let compat = super::classify_intercept_tool_compat(&TrafficInterceptToolStatus {
            tool: TrafficInterceptTool::Telepresence,
            available: true,
            binary_path: Some("/usr/local/bin/telepresence".to_owned()),
            version: Some("Client: v2.20.0".to_owned()),
        });
        assert!(compat.contains("v2"), "got: {compat}");
    }
}

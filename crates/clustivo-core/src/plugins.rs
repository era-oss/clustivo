//! Declarative action plugin loader, validator, and safe executor (`plugins.toml`, `F-15.1`).
//!
//! Security guarantees:
//! - Never executes commands through `sh -c` / `cmd /c`; rejects shell wrapper invocations.
//! - Passes `$CONTEXT`, `$NAMESPACE`, `$NAME`, `$KIND`, `$CONTAINER` via explicit argv tokens
//!   and environment variables.
//! - Spawns all child processes via `clustivo_platform::process::command_no_window` (`CREATE_NO_WINDOW`).
//! - Enforces [`SafetyGuard`] read-only locks when executing mutating (`confirm = true`) plugins.

use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, Instant};

use clustivo_platform::process::{command_no_window, resolve_login_shell_path};
use clustivo_platform::{PluginsFile, StandardPaths, load_plugins_or_default, save_plugins_atomic};
use clustivo_types::{
    AppConfig, AppError, ClusterId, ErrorKind, ObjectKey, PluginActionDef, PluginExecutionResult,
    PluginScope,
};
use tokio::io::AsyncReadExt;

use crate::safety::SafetyGuard;

/// Maximum runtime allowed for a synchronous foreground plugin execution.
pub const DEFAULT_PLUGIN_TIMEOUT: Duration = Duration::from_secs(60);

/// Maximum stdout/stderr capture size per stream (2 MiB).
const MAX_PLUGIN_OUTPUT_BYTES: usize = 2 * 1024 * 1024;

/// Context variables substituted into plugin arguments and injected as environment variables.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PluginContext {
    pub context: Option<String>,
    pub namespace: Option<String>,
    pub name: Option<String>,
    pub kind: Option<String>,
    pub group: Option<String>,
    pub plural: Option<String>,
    pub api_version: Option<String>,
    pub uid: Option<String>,
    pub container: Option<String>,
    pub kubeconfig_path: Option<PathBuf>,
}

impl PluginContext {
    /// Builds a [`PluginContext`] from an optional cluster ID, target [`ObjectKey`], and container.
    #[must_use]
    pub fn from_target(
        cluster_id: Option<&ClusterId>,
        target: Option<&ObjectKey>,
        container: Option<&str>,
    ) -> Self {
        let context = cluster_id
            .map(|c| c.0.clone())
            .or_else(|| target.map(|k| k.cluster_id.0.clone()));
        Self {
            context,
            namespace: target.and_then(|k| k.namespace.clone()),
            name: target.map(|k| k.name.clone()),
            kind: target.map(|k| k.kind.kind.clone()),
            group: target.map(|k| k.kind.group.clone()),
            plural: target.map(|k| k.kind.plural.clone()),
            api_version: target.map(|k| k.kind.api_version()),
            uid: target.map(|k| k.uid.0.clone()),
            container: container.map(str::to_owned),
            kubeconfig_path: None,
        }
    }
}

/// Built-in fallback declarative plugins (`kubectl-neat`, `kubeshark-tap`) exposed when
/// absent from `plugins.toml` so fresh installations work out of the box (`T3-24`).
#[must_use]
pub fn builtin_fallback_plugins() -> Vec<PluginActionDef> {
    vec![
        PluginActionDef {
            id: "kubectl-neat".to_owned(),
            name: "kubectl neat".to_owned(),
            description:
                "Strip cluster-generated boilerplate fields from the selected Kubernetes manifest"
                    .to_owned(),
            shortcut: Some("ctrl+shift+n".to_owned()),
            scope: PluginScope::Resource,
            kinds: Vec::new(),
            command: "kubectl".to_owned(),
            args: vec![
                "neat".to_owned(),
                "get".to_owned(),
                "-n".to_owned(),
                "$NAMESPACE".to_owned(),
                "--".to_owned(),
                "$KIND".to_owned(),
                "$NAME".to_owned(),
            ],
            confirm: false,
            background: false,
            read_only_safe: true,
        },
        PluginActionDef {
            id: "kubeshark-tap".to_owned(),
            name: "Kubeshark API Tap".to_owned(),
            description: "Launch Kubeshark L4/L7 traffic tap against the active namespace"
                .to_owned(),
            shortcut: None,
            scope: PluginScope::Namespace,
            kinds: vec!["Pod".to_owned(), "Service".to_owned()],
            command: "kubeshark".to_owned(),
            args: vec!["tap".to_owned(), "-n".to_owned(), "$NAMESPACE".to_owned()],
            confirm: true,
            background: true,
            read_only_safe: false,
        },
    ]
}

/// Loads declarative action plugins from `paths.plugins_toml_path()`.
pub fn load_plugins(paths: &StandardPaths) -> Result<Vec<PluginActionDef>, AppError> {
    Ok(load_plugins_or_default(paths)?.plugins)
}

/// Loads user plugins from `paths.plugins_toml_path()` and appends any missing built-in fallback
/// plugins (`kubectl-neat`, `kubeshark-tap`) without overwriting user overrides (`T3-24`).
pub fn load_plugins_with_builtins(paths: &StandardPaths) -> Result<Vec<PluginActionDef>, AppError> {
    let mut plugins = load_plugins(paths)?;
    for builtin in builtin_fallback_plugins() {
        if !plugins.iter().any(|p| p.id == builtin.id) {
            plugins.push(builtin);
        }
    }
    Ok(plugins)
}

/// Persists declarative action plugins atomically to `paths.plugins_toml_path()`.
pub fn save_plugins(paths: &StandardPaths, plugins: &[PluginActionDef]) -> Result<(), AppError> {
    for def in plugins {
        validate_plugin(def)?;
    }
    save_plugins_atomic(
        paths,
        &PluginsFile {
            plugins: plugins.to_vec(),
        },
    )
}

/// Validates a [`PluginActionDef`] to prevent shell injection (`sh -c`, `bash -ec`, `cmd /c`,
/// `env sh -c`, script interpreter one-liners, etc.) (`SEC-06`).
pub fn validate_plugin(def: &PluginActionDef) -> Result<(), AppError> {
    if def.id.trim().is_empty() {
        return Err(AppError::validation("plugin `id` must not be empty"));
    }
    let cmd = def.command.trim();
    if cmd.is_empty() {
        return Err(AppError::validation(format!(
            "plugin `{}` has an empty `command`",
            def.id
        )));
    }
    if cmd
        .chars()
        .any(|c| matches!(c, ';' | '|' | '&' | '`' | '\n' | '\r' | '\0'))
    {
        return Err(AppError::validation(format!(
            "plugin `{}` command contains disallowed shell metacharacters",
            def.id
        )));
    }
    if def.args.iter().any(|a| a.contains('\0')) {
        return Err(AppError::validation(format!(
            "plugin `{}` args contain NUL byte",
            def.id
        )));
    }

    let raw_bin = cmd.rsplit(['/', '\\']).next().unwrap_or(cmd).trim();
    let bin_lower = raw_bin.to_ascii_lowercase();
    let bin_stem = bin_lower
        .strip_suffix(".exe")
        .or_else(|| bin_lower.strip_suffix(".cmd"))
        .or_else(|| bin_lower.strip_suffix(".bat"))
        .or_else(|| bin_lower.strip_suffix(".com"))
        .unwrap_or(&bin_lower);

    let is_disallowed_wrapper_or_interpreter = matches!(
        bin_stem,
        "env" | "xargs" | "perl" | "ruby" | "node" | "nodejs" | "osascript" | "python"
    ) || bin_stem.starts_with("python2")
        || bin_stem.starts_with("python3");

    if is_disallowed_wrapper_or_interpreter {
        return Err(AppError::validation(format!(
            "plugin `{}` cannot invoke wrapper or script interpreter `{raw_bin}`; specify the target CLI executable directly",
            def.id
        )));
    }

    let is_posix_shell = matches!(
        bin_stem,
        "sh" | "bash" | "zsh" | "dash" | "fish" | "ash" | "ksh" | "csh" | "tcsh"
    );
    let is_cmd_shell = bin_stem == "cmd";
    let is_powershell = matches!(bin_stem, "powershell" | "pwsh");

    if is_posix_shell && def.args.iter().any(|a| is_posix_shell_eval_flag(a)) {
        return Err(AppError::validation(format!(
            "plugin `{}` cannot invoke shell wrapper `{raw_bin}` with eval flag; pass executable and explicit `args` instead",
            def.id
        )));
    }
    if is_cmd_shell && def.args.iter().any(|a| is_cmd_eval_flag(a)) {
        return Err(AppError::validation(format!(
            "plugin `{}` cannot invoke shell wrapper `{raw_bin}` with eval flag; pass executable and explicit `args` instead",
            def.id
        )));
    }
    if is_powershell && def.args.iter().any(|a| is_powershell_eval_flag(a)) {
        return Err(AppError::validation(format!(
            "plugin `{}` cannot invoke shell wrapper `{raw_bin}` with eval flag; pass executable and explicit `args` instead",
            def.id
        )));
    }
    Ok(())
}

fn is_posix_shell_eval_flag(arg: &str) -> bool {
    let lower = arg.trim().to_ascii_lowercase();
    if matches!(lower.as_str(), "-c" | "--command") || lower.starts_with("-c=") {
        return true;
    }
    // Combined short flags like `-ec`, `-xc`, `-lc`, `-ic`, `-ceu`
    if let Some(short) = lower.strip_prefix('-')
        && !short.starts_with('-')
        && !short.is_empty()
        && short.bytes().all(|b| b.is_ascii_alphabetic())
        && short.contains('c')
    {
        return true;
    }
    false
}

fn is_cmd_eval_flag(arg: &str) -> bool {
    let lower = arg.trim().to_ascii_lowercase();
    matches!(lower.as_str(), "/c" | "/k" | "/r" | "-c" | "-k" | "-r")
        || lower.starts_with("/c")
        || lower.starts_with("/k")
        || lower.starts_with("/r")
}

fn is_powershell_eval_flag(arg: &str) -> bool {
    let lower = arg.trim().to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "-c" | "-e" | "-ec" | "-enc" | "-command" | "-encodedcommand" | "/c" | "/e"
    ) {
        return true;
    }
    let normalized = lower.strip_prefix('/').map_or(lower.as_str(), |_| &lower);
    if let Some(flag_body) = normalized
        .strip_prefix('-')
        .or_else(|| normalized.strip_prefix('/'))
    {
        let body = flag_body.strip_prefix('-').unwrap_or(flag_body);
        if !body.is_empty() && ("command".starts_with(body) || "encodedcommand".starts_with(body)) {
            return true;
        }
    }
    false
}

/// Expands `$CONTEXT`, `$NAMESPACE`, `$NAME`, `$KIND`, `$GROUP`, `$PLURAL`, `$API_VERSION`,
/// `$UID`, and `$CONTAINER` placeholders inside an explicit argument token in a single pass
/// (never re-expanding substituted values and never interpreted by a shell) (`SEC-06`).
#[must_use]
pub fn expand_plugin_arg(template: &str, ctx: &PluginContext) -> String {
    let placeholders: &[(&str, &str)] = &[
        ("$API_VERSION", ctx.api_version.as_deref().unwrap_or("")),
        ("$NAMESPACE", ctx.namespace.as_deref().unwrap_or("")),
        ("$CONTAINER", ctx.container.as_deref().unwrap_or("")),
        ("$CONTEXT", ctx.context.as_deref().unwrap_or("")),
        ("$PLURAL", ctx.plural.as_deref().unwrap_or("")),
        ("$GROUP", ctx.group.as_deref().unwrap_or("")),
        ("$NAME", ctx.name.as_deref().unwrap_or("")),
        ("$KIND", ctx.kind.as_deref().unwrap_or("")),
        ("$UID", ctx.uid.as_deref().unwrap_or("")),
    ];

    let mut out = String::with_capacity(template.len());
    let mut idx = 0_usize;
    while idx < template.len() {
        let rest = &template[idx..];
        if rest.starts_with('$')
            && let Some((needle, val)) = placeholders.iter().find(|(n, _)| rest.starts_with(*n))
        {
            out.push_str(val);
            idx += needle.len();
            continue;
        }
        let Some(ch) = rest.chars().next() else {
            break;
        };
        out.push(ch);
        idx += ch.len_utf8();
    }
    out
}

/// Safely truncates plugin output at or below `max_bytes` on a valid UTF-8 character boundary,
/// appending a truncation marker without ever panicking on multi-byte characters (`SEC-06`).
#[must_use]
pub fn truncate_plugin_output(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_owned();
    }
    let mut end = max_bytes.min(raw.len());
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + 16);
    out.push_str(&raw[..end]);
    out.push_str("\n...[truncated]");
    out
}

async fn read_bounded_stream<R: tokio::io::AsyncRead + Unpin>(
    reader: Option<R>,
    max_bytes: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    let Some(r) = reader else {
        return Ok((Vec::new(), false));
    };
    let mut buf = Vec::new();
    let mut limited = r.take((max_bytes + 1) as u64);
    limited.read_to_end(&mut buf).await?;
    let truncated = buf.len() > max_bytes;
    if truncated {
        buf.truncate(max_bytes);
    }
    Ok((buf, truncated))
}

/// Executes a validated declarative action plugin with explicit argv and environment variables.
///
/// Enforces [`SafetyGuard`] global and per-cluster Read-Only locks (honoring an explicit
/// Break-Glass unlock flag for per-cluster Read-Only while NEVER bypassing Global Read-Only or
/// `replay:*` locks) on ALL plugins unless `def.read_only_safe == true`, and requires explicit
/// caller-supplied `confirmation_name` for Production `confirm = true` plugins (`SEC-06`).
pub async fn execute_plugin_action(
    def: &PluginActionDef,
    ctx: &PluginContext,
    config: &AppConfig,
    cluster_id: Option<&ClusterId>,
    confirmation_name: Option<&str>,
    is_break_glass_unlocked: bool,
    timeout: Duration,
) -> Result<PluginExecutionResult, AppError> {
    validate_plugin(def)?;

    if !def.read_only_safe {
        if config.global_read_only {
            return Err(AppError::read_only_blocked(format!(
                "plugin `{}` blocked: global read-only mode is enabled",
                def.id
            )));
        }
        if let Some(cid) = cluster_id {
            let now_ms = crate::real_helpers::current_epoch_ms();
            let bg_store = crate::safety::BreakGlassStore::new();
            if is_break_glass_unlocked
                && !config.global_read_only
                && !SafetyGuard::is_replay_cluster_id(cid)
            {
                drop(bg_store.unlock(
                    cid,
                    cid.as_str(),
                    cid.as_str(),
                    clustivo_types::BreakGlassDuration::Minutes15,
                    None,
                    config,
                    now_ms,
                ));
            }
            if SafetyGuard::is_effective_read_only_with_break_glass(cid, config, &bg_store, now_ms)
            {
                return Err(AppError::read_only_blocked(format!(
                    "plugin `{}` blocked: cluster `{cid}` is in read-only mode",
                    def.id
                )));
            }
        }
    }

    if def.confirm
        && let Some(cid) = cluster_id
        && SafetyGuard::is_effective_production(cid, config)
    {
        let expected = ctx.name.as_deref().unwrap_or(def.id.as_str());
        if confirmation_name != Some(expected) {
            return Err(AppError::confirmation_required(format!(
                "type `{expected}` to confirm plugin `{}` in Production cluster `{cid}`",
                def.id
            )));
        }
    }

    let expanded_args: Vec<String> = def
        .args
        .iter()
        .map(|arg| expand_plugin_arg(arg, ctx))
        .collect();

    let mut cmd = command_no_window(&def.command);
    cmd.args(&expanded_args).stdin(Stdio::null());
    if def.background {
        // Background plugins must stay alive after returning and must not inherit closed pipes
        // (`CONC-16`).
        cmd.stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(false);
    } else {
        cmd.stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
    }

    if cfg!(target_os = "macos")
        && let Some(path) = resolve_login_shell_path().await
    {
        cmd.env("PATH", path);
    }

    if let Some(ref c) = ctx.context {
        cmd.env("CONTEXT", c);
        cmd.env("CLUSTIVO_CONTEXT", c);
    }
    if let Some(ref ns) = ctx.namespace {
        cmd.env("NAMESPACE", ns);
        cmd.env("CLUSTIVO_NAMESPACE", ns);
    }
    if let Some(ref n) = ctx.name {
        cmd.env("NAME", n);
        cmd.env("CLUSTIVO_NAME", n);
    }
    if let Some(ref k) = ctx.kind {
        cmd.env("KIND", k);
        cmd.env("CLUSTIVO_KIND", k);
    }
    if let Some(ref g) = ctx.group {
        cmd.env("GROUP", g);
        cmd.env("CLUSTIVO_GROUP", g);
    }
    if let Some(ref p) = ctx.plural {
        cmd.env("PLURAL", p);
        cmd.env("CLUSTIVO_PLURAL", p);
    }
    if let Some(ref av) = ctx.api_version {
        cmd.env("API_VERSION", av);
        cmd.env("CLUSTIVO_API_VERSION", av);
    }
    if let Some(ref uid) = ctx.uid {
        // Avoid setting POSIX `UID` (collides with numeric shell `$UID`).
        cmd.env("CLUSTIVO_UID", uid);
    }
    if let Some(ref container) = ctx.container {
        cmd.env("CONTAINER", container);
        cmd.env("CLUSTIVO_CONTAINER", container);
    }
    if let Some(ref kc) = ctx.kubeconfig_path {
        cmd.env("KUBECONFIG", kc);
    }

    let started = Instant::now();
    let mut child = cmd.spawn().map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            AppError::new(
                ErrorKind::Unsupported,
                format!(
                    "plugin `{}` executable `{}` not found in PATH",
                    def.id, def.command
                ),
            )
        } else {
            AppError::internal(format!(
                "failed spawning plugin `{}` (`{}`): {err}",
                def.id, def.command
            ))
        }
    })?;

    if def.background {
        // Spawn a detached reaper task so background children stay alive without leaving Unix
        // zombies behind (`CONC-16`).
        tokio::spawn(async move {
            drop(child.wait().await);
        });
        return Ok(PluginExecutionResult {
            plugin_id: def.id.clone(),
            exit_code: 0,
            stdout: format!("Launched background plugin `{}`", def.name),
            stderr: String::new(),
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(0),
        });
    }

    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();

    let wait_res = tokio::time::timeout(timeout, async {
        let (out_res, err_res, status_res) = tokio::join!(
            read_bounded_stream(child_stdout, MAX_PLUGIN_OUTPUT_BYTES),
            read_bounded_stream(child_stderr, MAX_PLUGIN_OUTPUT_BYTES),
            child.wait()
        );
        Ok::<_, std::io::Error>((out_res?, err_res?, status_res?))
    })
    .await;

    let ((stdout_bytes, stdout_truncated), (stderr_bytes, stderr_truncated), status) =
        match wait_res {
            Ok(Ok(tuple)) => tuple,
            Ok(Err(err)) => {
                return Err(AppError::internal(format!(
                    "plugin `{}` wait error: {err}",
                    def.id
                )));
            }
            Err(_) => {
                drop(child.kill().await);
                return Err(AppError::new(
                    ErrorKind::Internal,
                    format!("plugin `{}` timed out after {}s", def.id, timeout.as_secs()),
                ));
            }
        };

    let stdout_raw = String::from_utf8_lossy(&stdout_bytes);
    let mut stdout = truncate_plugin_output(&stdout_raw, MAX_PLUGIN_OUTPUT_BYTES);
    if stdout_truncated && !stdout.ends_with("\n...[truncated]") {
        stdout.push_str("\n...[truncated]");
    }
    let stderr_raw = String::from_utf8_lossy(&stderr_bytes);
    let mut stderr = truncate_plugin_output(&stderr_raw, MAX_PLUGIN_OUTPUT_BYTES);
    if stderr_truncated && !stderr.ends_with("\n...[truncated]") {
        stderr.push_str("\n...[truncated]");
    }

    Ok(PluginExecutionResult {
        plugin_id: def.id.clone(),
        exit_code: status.code().unwrap_or(-1),
        stdout: SafetyGuard::redact_text_secrets(&stdout),
        stderr: SafetyGuard::redact_text_secrets(&stderr),
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(0),
    })
}

#[cfg(test)]
mod tests {
    use clustivo_platform::StandardPaths;

    use super::{
        builtin_fallback_plugins, load_plugins_with_builtins, save_plugins, validate_plugin,
    };

    #[test]
    fn t3_24_builtin_fallback_plugins_validate_and_merge_without_overwriting_user_defs() {
        let builtins = builtin_fallback_plugins();
        assert_eq!(builtins.len(), 2);
        assert!(
            builtins
                .iter()
                .any(|p| p.id == "kubectl-neat" && p.read_only_safe)
        );
        assert!(
            builtins
                .iter()
                .any(|p| p.id == "kubeshark-tap" && p.confirm && p.background)
        );
        for p in &builtins {
            validate_plugin(p).unwrap();
        }

        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let loaded = load_plugins_with_builtins(&paths).unwrap();
        assert_eq!(loaded.len(), 2);

        // User override of kubectl-neat takes precedence while kubeshark-tap remains available.
        let mut custom = builtins[0].clone();
        custom.name = "Custom Neat".to_owned();
        save_plugins(&paths, &[custom]).unwrap();
        let merged = load_plugins_with_builtins(&paths).unwrap();
        assert_eq!(merged.len(), 2);
        assert_eq!(
            merged
                .iter()
                .find(|p| p.id == "kubectl-neat")
                .map(|p| p.name.as_str()),
            Some("Custom Neat")
        );
        assert!(merged.iter().any(|p| p.id == "kubeshark-tap"));
    }
}

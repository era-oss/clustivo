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
};

use crate::safety::{MutationAction, SafetyGuard};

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
            container: container.map(str::to_owned),
            kubeconfig_path: None,
        }
    }
}

/// Loads declarative action plugins from `paths.plugins_toml_path()`.
pub fn load_plugins(paths: &StandardPaths) -> Result<Vec<PluginActionDef>, AppError> {
    Ok(load_plugins_or_default(paths)?.plugins)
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

/// Validates a [`PluginActionDef`] to prevent shell injection (`sh -c`, `cmd /c`, etc.).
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
    let bin_name = std::path::Path::new(cmd)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(cmd)
        .to_ascii_lowercase();
    let is_shell_wrapper = matches!(
        bin_name.as_str(),
        "sh" | "bash" | "zsh" | "dash" | "fish" | "cmd" | "cmd.exe" | "powershell" | "pwsh"
    );
    let has_shell_eval_flag = def.args.iter().any(|a| {
        let lower = a.trim().to_ascii_lowercase();
        matches!(
            lower.as_str(),
            "-c" | "-lc" | "-ic" | "/c" | "/k" | "-command" | "-encodedcommand"
        )
    });
    if is_shell_wrapper && has_shell_eval_flag {
        return Err(AppError::validation(format!(
            "plugin `{}` cannot invoke shell wrapper `{bin_name}` with eval flag; pass executable and explicit `args` instead",
            def.id
        )));
    }
    Ok(())
}

/// Expands `$CONTEXT`, `$NAMESPACE`, `$NAME`, `$KIND`, and `$CONTAINER` placeholders
/// inside an explicit argument token (never interpreted by a shell).
#[must_use]
pub fn expand_plugin_arg(template: &str, ctx: &PluginContext) -> String {
    let mut out = template.to_owned();
    let pairs: &[(&str, &str)] = &[
        ("$CONTEXT", ctx.context.as_deref().unwrap_or("")),
        ("$NAMESPACE", ctx.namespace.as_deref().unwrap_or("")),
        ("$NAME", ctx.name.as_deref().unwrap_or("")),
        ("$KIND", ctx.kind.as_deref().unwrap_or("")),
        ("$CONTAINER", ctx.container.as_deref().unwrap_or("")),
    ];
    for (needle, val) in pairs {
        if out.contains(needle) {
            out = out.replace(needle, val);
        }
    }
    out
}

/// Executes a validated declarative action plugin with explicit argv and environment variables.
///
/// When `def.confirm` is `true` (indicating a mutating plugin action), enforces [`SafetyGuard`]
/// global and per-cluster Read-Only locks before spawning.
pub async fn execute_plugin_action(
    def: &PluginActionDef,
    ctx: &PluginContext,
    config: &AppConfig,
    cluster_id: Option<&ClusterId>,
    timeout: Duration,
) -> Result<PluginExecutionResult, AppError> {
    validate_plugin(def)?;

    if def.confirm {
        if let Some(cid) = cluster_id {
            SafetyGuard::check_mutation_action(
                MutationAction::ApplyYaml {
                    force_conflicts: false,
                },
                cid,
                ctx.name.as_deref(),
                ctx.name.as_deref(),
                config,
            )?;
        } else if config.global_read_only {
            return Err(AppError::read_only_blocked(format!(
                "mutating plugin `{}` blocked: global read-only mode is enabled",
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
    cmd.args(&expanded_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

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
    if let Some(ref container) = ctx.container {
        cmd.env("CONTAINER", container);
        cmd.env("CLUSTIVO_CONTAINER", container);
    }
    if let Some(ref kc) = ctx.kubeconfig_path {
        cmd.env("KUBECONFIG", kc);
    }

    let started = Instant::now();
    let child = cmd.spawn().map_err(|err| {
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
        drop(child);
        return Ok(PluginExecutionResult {
            plugin_id: def.id.clone(),
            exit_code: 0,
            stdout: format!("Launched background plugin `{}`", def.name),
            stderr: String::new(),
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(0),
        });
    }

    let output = tokio::time::timeout(timeout, child.wait_with_output())
        .await
        .map_err(|_| {
            AppError::new(
                ErrorKind::Internal,
                format!("plugin `{}` timed out after {}s", def.id, timeout.as_secs()),
            )
        })?
        .map_err(|err| AppError::internal(format!("plugin `{}` wait error: {err}", def.id)))?;

    let mut stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let mut stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    if stdout.len() > MAX_PLUGIN_OUTPUT_BYTES {
        stdout.truncate(MAX_PLUGIN_OUTPUT_BYTES);
        stdout.push_str("\n...[truncated]");
    }
    if stderr.len() > MAX_PLUGIN_OUTPUT_BYTES {
        stderr.truncate(MAX_PLUGIN_OUTPUT_BYTES);
        stderr.push_str("\n...[truncated]");
    }

    Ok(PluginExecutionResult {
        plugin_id: def.id.clone(),
        exit_code: output.status.code().unwrap_or(-1),
        stdout: SafetyGuard::redact_text_secrets(&stdout),
        stderr: SafetyGuard::redact_text_secrets(&stderr),
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(0),
    })
}

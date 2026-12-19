//! Safe async wrapper around the `helm` CLI binary.
//!
//! Spawns `helm` with explicit argument vectors (zero shell invocation), pins
//! `--kubeconfig` / `--kube-context` / `--namespace` on cluster operations, sets
//! `CREATE_NO_WINDOW` on Windows via `clustivo_platform::process::command_no_window`,
//! and hydrates macOS login-shell `PATH` when discovering the default binary.

use std::ffi::OsStr;
use std::io::ErrorKind as IoErrorKind;
use std::path::PathBuf;
use std::process::Stdio;

use clustivo_platform::process::{command_no_window, resolve_login_shell_path};
use clustivo_types::{AppError, ErrorKind};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;

/// Cluster/namespace scoping flags explicitly pinned on every cluster-facing `helm` invocation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HelmCliScope {
    pub kubeconfig: Option<PathBuf>,
    pub kube_context: Option<String>,
    pub namespace: Option<String>,
}

/// Options shared across `helm install`, `helm upgrade`, and `helm template`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HelmChartOptions {
    pub version: Option<String>,
    /// Inline YAML values passed via `-f -` on stdin (never interpolated onto command line).
    pub values_yaml: Option<String>,
    /// Key-value overrides passed via `--set <key=val>` as discrete arguments.
    pub set_values: Vec<(String, String)>,
    pub create_namespace: bool,
    pub dry_run: bool,
    pub wait: bool,
    pub atomic: bool,
    pub install_if_missing: bool,
}

/// Parsed entry from `helm repo list -o json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelmRepoEntry {
    pub name: String,
    pub url: String,
}

/// Parsed entry from `helm search repo -o json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelmSearchEntry {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub app_version: String,
    #[serde(default)]
    pub description: String,
}

/// Output captured from a `helm` subprocess execution.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HelmCommandOutput {
    pub stdout: String,
    pub stderr: String,
}

/// Explicit error type returned by [`HelmCli`] so callers can distinguish missing `helm`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HelmCliError {
    NotInstalled {
        binary: String,
    },
    CommandFailed {
        args: Vec<String>,
        exit_code: Option<i32>,
        stderr: String,
    },
    ParseError {
        context: String,
        message: String,
    },
    Io {
        message: String,
    },
}

impl std::fmt::Display for HelmCliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotInstalled { binary } => {
                write!(
                    f,
                    "helm CLI binary `{binary}` is not installed or not in PATH"
                )
            }
            Self::CommandFailed {
                exit_code, stderr, ..
            } => {
                let code = exit_code.map_or_else(|| "unknown".to_owned(), |c| c.to_string());
                write!(f, "helm command failed (exit {code}): {}", stderr.trim())
            }
            Self::ParseError { context, message } => {
                write!(f, "failed to parse helm {context}: {message}")
            }
            Self::Io { message } => write!(f, "helm I/O error: {message}"),
        }
    }
}

impl std::error::Error for HelmCliError {}

impl From<HelmCliError> for AppError {
    fn from(err: HelmCliError) -> Self {
        match err {
            HelmCliError::NotInstalled { binary } => AppError::new(
                ErrorKind::Helm,
                format!("helm CLI binary `{binary}` is not installed or not in PATH"),
            )
            .with_detail("Install Helm v3+ or configure a custom helm binary path in settings."),
            other => AppError::new(ErrorKind::Helm, other.to_string()),
        }
    }
}

/// Async orchestrator wrapping a local `helm` binary without shell execution.
#[derive(Clone, Debug)]
pub struct HelmCli {
    binary: PathBuf,
}

impl Default for HelmCli {
    fn default() -> Self {
        Self::new()
    }
}

impl HelmCli {
    /// Creates an orchestrator resolving `helm` from `PATH`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            binary: PathBuf::from("helm"),
        }
    }

    /// Creates an orchestrator targeting an explicit `helm` executable path.
    #[must_use]
    pub fn with_binary(path: impl Into<PathBuf>) -> Self {
        Self {
            binary: path.into(),
        }
    }

    /// Returns the configured binary path.
    #[must_use]
    pub fn binary(&self) -> &OsStr {
        self.binary.as_os_str()
    }

    /// Executes `helm version --short`.
    pub async fn version(&self) -> Result<String, HelmCliError> {
        let out = self
            .run(&["version".to_owned(), "--short".to_owned()], None)
            .await?;
        Ok(out.stdout.trim().to_owned())
    }

    /// Executes `helm repo list -o json`.
    pub async fn repo_list(&self) -> Result<Vec<HelmRepoEntry>, HelmCliError> {
        let out = self
            .run(
                &[
                    "repo".to_owned(),
                    "list".to_owned(),
                    "-o".to_owned(),
                    "json".to_owned(),
                ],
                None,
            )
            .await?;
        let trimmed = out.stdout.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        serde_json::from_str(trimmed).map_err(|err| HelmCliError::ParseError {
            context: "repo list JSON".to_owned(),
            message: err.to_string(),
        })
    }

    /// Executes `helm repo add <name> <url>`.
    pub async fn repo_add(
        &self,
        name: &str,
        url: &str,
        force_update: bool,
    ) -> Result<HelmCommandOutput, HelmCliError> {
        let args = build_repo_add_args(name, url, force_update);
        self.run(&args, None).await
    }

    /// Executes `helm repo update [name]`.
    pub async fn repo_update(&self, name: Option<&str>) -> Result<HelmCommandOutput, HelmCliError> {
        let mut args = vec!["repo".to_owned(), "update".to_owned()];
        if let Some(n) = name
            && !n.is_empty()
        {
            args.push(n.to_owned());
        }
        self.run(&args, None).await
    }

    /// Executes `helm search repo <query> -o json`.
    pub async fn search_repo(
        &self,
        query: &str,
        versions: bool,
    ) -> Result<Vec<HelmSearchEntry>, HelmCliError> {
        let mut args = vec![
            "search".to_owned(),
            "repo".to_owned(),
            query.to_owned(),
            "-o".to_owned(),
            "json".to_owned(),
        ];
        if versions {
            args.push("--versions".to_owned());
        }
        let out = self.run(&args, None).await?;
        let trimmed = out.stdout.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        serde_json::from_str(trimmed).map_err(|err| HelmCliError::ParseError {
            context: "search repo JSON".to_owned(),
            message: err.to_string(),
        })
    }

    /// Executes `helm install <release> <chart> ...`.
    pub async fn install(
        &self,
        scope: &HelmCliScope,
        release: &str,
        chart: &str,
        opts: &HelmChartOptions,
    ) -> Result<HelmCommandOutput, HelmCliError> {
        let args = build_install_args(scope, release, chart, opts);
        self.run(&args, opts.values_yaml.as_deref()).await
    }

    /// Executes `helm upgrade <release> <chart> ...`.
    pub async fn upgrade(
        &self,
        scope: &HelmCliScope,
        release: &str,
        chart: &str,
        opts: &HelmChartOptions,
    ) -> Result<HelmCommandOutput, HelmCliError> {
        let args = build_upgrade_args(scope, release, chart, opts);
        self.run(&args, opts.values_yaml.as_deref()).await
    }

    /// Executes `helm rollback <release> <revision> ...`.
    pub async fn rollback(
        &self,
        scope: &HelmCliScope,
        release: &str,
        revision: u32,
        dry_run: bool,
        wait: bool,
    ) -> Result<HelmCommandOutput, HelmCliError> {
        let args = build_rollback_args(scope, release, revision, dry_run, wait);
        self.run(&args, None).await
    }

    /// Executes `helm uninstall <release> ...`.
    pub async fn uninstall(
        &self,
        scope: &HelmCliScope,
        release: &str,
        keep_history: bool,
        dry_run: bool,
    ) -> Result<HelmCommandOutput, HelmCliError> {
        let args = build_uninstall_args(scope, release, keep_history, dry_run);
        self.run(&args, None).await
    }

    /// Executes `helm template <release> <chart> --dry-run ...`.
    pub async fn template_dry_run(
        &self,
        scope: &HelmCliScope,
        release: &str,
        chart: &str,
        opts: &HelmChartOptions,
    ) -> Result<String, HelmCliError> {
        let args = build_template_args(scope, release, chart, opts);
        let out = self.run(&args, opts.values_yaml.as_deref()).await?;
        Ok(out.stdout)
    }

    async fn run(
        &self,
        args: &[String],
        stdin_payload: Option<&str>,
    ) -> Result<HelmCommandOutput, HelmCliError> {
        let mut cmd = command_no_window(&self.binary);
        cmd.args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(if stdin_payload.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            });

        // Hydrate login-shell PATH on macOS GUI launches so Homebrew `helm` is discovered.
        if cfg!(target_os = "macos")
            && let Some(path) = resolve_login_shell_path().await
        {
            cmd.env("PATH", path);
        }

        let mut child = cmd.spawn().map_err(|err| {
            if err.kind() == IoErrorKind::NotFound {
                HelmCliError::NotInstalled {
                    binary: self.binary.display().to_string(),
                }
            } else {
                HelmCliError::Io {
                    message: err.to_string(),
                }
            }
        })?;

        if let Some(payload) = stdin_payload
            && let Some(mut stdin) = child.stdin.take()
        {
            let write_res = stdin.write_all(payload.as_bytes()).await;
            if let Err(err) = write_res {
                tracing::debug!(error = %err, "failed writing values YAML to helm stdin");
            }
            drop(stdin);
        }

        let output = child
            .wait_with_output()
            .await
            .map_err(|err| HelmCliError::Io {
                message: err.to_string(),
            })?;

        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();

        if !output.status.success() {
            return Err(HelmCliError::CommandFailed {
                args: args.to_vec(),
                exit_code: output.status.code(),
                stderr,
            });
        }

        Ok(HelmCommandOutput { stdout, stderr })
    }
}

/// Builds explicit args for `helm repo add`.
#[must_use]
pub fn build_repo_add_args(name: &str, url: &str, force_update: bool) -> Vec<String> {
    let mut args = vec![
        "repo".to_owned(),
        "add".to_owned(),
        name.to_owned(),
        url.to_owned(),
    ];
    if force_update {
        args.push("--force-update".to_owned());
    }
    args
}

/// Builds explicit args for `helm install`.
#[must_use]
pub fn build_install_args(
    scope: &HelmCliScope,
    release: &str,
    chart: &str,
    opts: &HelmChartOptions,
) -> Vec<String> {
    let mut args = vec!["install".to_owned(), release.to_owned(), chart.to_owned()];
    append_scope_args(&mut args, scope);
    append_chart_options(&mut args, opts, false);
    args
}

/// Builds explicit args for `helm upgrade`.
#[must_use]
pub fn build_upgrade_args(
    scope: &HelmCliScope,
    release: &str,
    chart: &str,
    opts: &HelmChartOptions,
) -> Vec<String> {
    let mut args = vec!["upgrade".to_owned(), release.to_owned(), chart.to_owned()];
    if opts.install_if_missing {
        args.push("--install".to_owned());
    }
    append_scope_args(&mut args, scope);
    append_chart_options(&mut args, opts, false);
    args
}

/// Builds explicit args for `helm rollback`.
#[must_use]
pub fn build_rollback_args(
    scope: &HelmCliScope,
    release: &str,
    revision: u32,
    dry_run: bool,
    wait: bool,
) -> Vec<String> {
    let mut args = vec![
        "rollback".to_owned(),
        release.to_owned(),
        revision.to_string(),
    ];
    append_scope_args(&mut args, scope);
    if dry_run {
        args.push("--dry-run".to_owned());
    }
    if wait {
        args.push("--wait".to_owned());
    }
    args
}

/// Builds explicit args for `helm uninstall`.
#[must_use]
pub fn build_uninstall_args(
    scope: &HelmCliScope,
    release: &str,
    keep_history: bool,
    dry_run: bool,
) -> Vec<String> {
    let mut args = vec!["uninstall".to_owned(), release.to_owned()];
    append_scope_args(&mut args, scope);
    if keep_history {
        args.push("--keep-history".to_owned());
    }
    if dry_run {
        args.push("--dry-run".to_owned());
    }
    args
}

/// Builds explicit args for `helm template <release> <chart> --dry-run`.
#[must_use]
pub fn build_template_args(
    scope: &HelmCliScope,
    release: &str,
    chart: &str,
    opts: &HelmChartOptions,
) -> Vec<String> {
    let mut args = vec!["template".to_owned(), release.to_owned(), chart.to_owned()];
    append_scope_args(&mut args, scope);
    append_chart_options(&mut args, opts, true);
    args
}

fn append_scope_args(args: &mut Vec<String>, scope: &HelmCliScope) {
    if let Some(kubeconfig) = &scope.kubeconfig {
        args.push("--kubeconfig".to_owned());
        args.push(kubeconfig.display().to_string());
    }
    if let Some(ctx) = &scope.kube_context
        && !ctx.is_empty()
    {
        args.push("--kube-context".to_owned());
        args.push(ctx.clone());
    }
    if let Some(ns) = &scope.namespace
        && !ns.is_empty()
    {
        args.push("--namespace".to_owned());
        args.push(ns.clone());
    }
}

fn append_chart_options(args: &mut Vec<String>, opts: &HelmChartOptions, is_template: bool) {
    if let Some(ver) = &opts.version
        && !ver.is_empty()
    {
        args.push("--version".to_owned());
        args.push(ver.clone());
    }
    if opts.values_yaml.is_some() {
        args.push("-f".to_owned());
        args.push("-".to_owned());
    }
    for (k, v) in &opts.set_values {
        args.push("--set".to_owned());
        args.push(format!("{k}={v}"));
    }
    if is_template || opts.dry_run {
        args.push("--dry-run".to_owned());
    }
    if !is_template {
        if opts.create_namespace {
            args.push("--create-namespace".to_owned());
        }
        if opts.wait {
            args.push("--wait".to_owned());
        }
        if opts.atomic {
            args.push("--atomic".to_owned());
        }
    }
}

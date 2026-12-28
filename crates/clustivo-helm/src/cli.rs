//! Safe async wrapper around the `helm` CLI binary.
//!
//! Spawns `helm` with explicit argument vectors (zero shell invocation), pins
//! `--kubeconfig` / `--kube-context` / `--namespace` on cluster operations, sets
//! `CREATE_NO_WINDOW` on Windows via `clustivo_platform::process::command_no_window`,
//! and hydrates macOS login-shell `PATH` when discovering the default binary.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::future::{Future, poll_fn};
use std::io::{ErrorKind as IoErrorKind, Read};
use std::path::{Path, PathBuf};
use std::pin::{Pin, pin};
use std::process::Stdio;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use clustivo_platform::process::{command_no_window, resolve_login_shell_path};
use clustivo_types::{
    AppError, ErrorKind, HelmChartReadme, HelmDiffLine, HelmTemplateDryRunResult,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

use crate::diff::diff_text_and_unified;

/// Maximum cumulative bytes read when rendering a plain YAML directory locally (`16 MiB`).
const MAX_LOCAL_YAML_DIR_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum size read for a local chart `values.schema.json` file (`1 MiB`, `DR-43`).
const MAX_VALUES_SCHEMA_BYTES: u64 = 1024 * 1024;
/// Default timeout for mutating Helm CLI commands (`install`, `upgrade`, `rollback`, `uninstall`).
const DEFAULT_HELM_MUTATION_TIMEOUT: Duration = Duration::from_secs(120);
/// Default timeout for read-only/metadata/template Helm & Kustomize CLI commands.
const DEFAULT_HELM_QUERY_TIMEOUT: Duration = Duration::from_secs(30);
/// Default maximum stdout/stderr capture size (`32 MiB`) per subprocess stream (`SEC-21`).
const DEFAULT_MAX_HELM_OUTPUT_BYTES: usize = 32 * 1024 * 1024;
/// Maximum number of binary-keyed major version entries retained in the process-wide cache.
const MAX_HELM_VERSION_CACHE_ENTRIES: usize = 64;

type HelmMajorVersionCacheKey = (PathBuf, Option<SystemTime>, Option<u64>);

fn helm_major_version_cache() -> &'static Mutex<HashMap<HelmMajorVersionCacheKey, u8>> {
    static CACHE: OnceLock<Mutex<HashMap<HelmMajorVersionCacheKey, u8>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn helm_binary_cache_key(binary: &Path) -> HelmMajorVersionCacheKey {
    match std::fs::metadata(binary) {
        Ok(meta) => (binary.to_path_buf(), meta.modified().ok(), Some(meta.len())),
        Err(_) => (binary.to_path_buf(), None, None),
    }
}

/// Cluster/namespace scoping flags explicitly pinned on every cluster-facing `helm` invocation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HelmCliScope {
    pub kubeconfig: Option<PathBuf>,
    pub kube_context: Option<String>,
    pub namespace: Option<String>,
    pub kube_as_user: Option<String>,
    pub kube_as_groups: Vec<String>,
    pub kube_as_uid: Option<String>,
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

/// Rendered `helm template --dry-run` output diffed against a live or previous release manifest.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HelmTemplateDryRunDiff {
    pub result: HelmTemplateDryRunResult,
    pub diff_lines: Vec<HelmDiffLine>,
    pub added: usize,
    pub removed: usize,
    pub unified_diff: String,
}

/// Detected local manifest source inside a directory (`F-06.9`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocalManifestSource {
    HelmChart(PathBuf),
    KustomizeDir(PathBuf),
    PlainYamlDir(PathBuf),
}

/// Parsed semantic version (`major.minor.patch`) for CLI/cluster skew detection (`F-08.5`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SemVer {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl std::fmt::Display for SemVer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "v{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Compatibility classification between a local CLI tool and a target Kubernetes cluster.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionSkewLevel {
    Compatible,
    MinorSkewWarning,
    UnsupportedSkew,
    Unknown,
}

/// Result of comparing local `kubectl` or `helm` CLI version against cluster minor version (`F-08.5`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliVersionSkewReport {
    pub tool: String,
    pub local_version: Option<SemVer>,
    pub cluster_version: Option<SemVer>,
    pub minor_delta: Option<i32>,
    pub level: VersionSkewLevel,
    pub message: String,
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
    timeout_override: Option<Duration>,
    max_output_bytes: usize,
    cached_major_version: Arc<AtomicU8>,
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
            timeout_override: None,
            max_output_bytes: DEFAULT_MAX_HELM_OUTPUT_BYTES,
            cached_major_version: Arc::new(AtomicU8::new(0)),
        }
    }

    /// Creates an orchestrator targeting an explicit `helm` executable path.
    #[must_use]
    pub fn with_binary(path: impl Into<PathBuf>) -> Self {
        Self {
            binary: path.into(),
            timeout_override: None,
            max_output_bytes: DEFAULT_MAX_HELM_OUTPUT_BYTES,
            cached_major_version: Arc::new(AtomicU8::new(0)),
        }
    }

    /// Overrides the per-command subprocess execution timeout.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout_override = Some(timeout.max(Duration::from_millis(1)));
        self
    }

    /// Overrides the maximum stdout/stderr bytes captured per stream.
    #[must_use]
    pub fn with_max_output_bytes(mut self, max_bytes: usize) -> Self {
        self.max_output_bytes = max_bytes.max(1);
        self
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

    async fn detect_major_version(&self) -> Option<u32> {
        let cached = self.cached_major_version.load(Ordering::Relaxed);
        if cached > 0 {
            return Some(u32::from(cached));
        }
        let cache_key = helm_binary_cache_key(&self.binary);
        if let Ok(guard) = helm_major_version_cache().lock()
            && let Some(&major) = guard.get(&cache_key)
            && major > 0
        {
            self.cached_major_version.store(major, Ordering::Relaxed);
            return Some(u32::from(major));
        }
        let raw = self.version().await.ok()?;
        let semver = parse_semver(&raw)?;
        let stored = u8::try_from(semver.major.min(u32::from(u8::MAX))).unwrap_or(0);
        if stored > 0 {
            self.cached_major_version.store(stored, Ordering::Relaxed);
            if let Ok(mut guard) = helm_major_version_cache().lock() {
                if guard.len() >= MAX_HELM_VERSION_CACHE_ENTRIES && !guard.contains_key(&cache_key)
                {
                    guard.clear();
                }
                guard.insert(cache_key, stored);
            }
        }
        Some(semver.major)
    }

    /// Executes `helm repo list -o json`.
    pub async fn repo_list(&self) -> Result<Vec<HelmRepoEntry>, HelmCliError> {
        let out = match self
            .run(
                &[
                    "repo".to_owned(),
                    "list".to_owned(),
                    "-o".to_owned(),
                    "json".to_owned(),
                ],
                None,
            )
            .await
        {
            Ok(out) => out,
            Err(HelmCliError::CommandFailed { stderr, .. })
                if stderr
                    .to_ascii_lowercase()
                    .contains("no repositories to show") =>
            {
                return Ok(Vec::new());
            }
            Err(err) => return Err(err),
        };
        let trimmed = out.stdout.trim();
        if trimmed.is_empty() || trimmed == "null" {
            return Ok(Vec::new());
        }
        serde_json::from_str(trimmed).map_err(|err| HelmCliError::ParseError {
            context: "repo list JSON".to_owned(),
            message: err.to_string(),
        })
    }

    /// Executes `helm repo add [flags...] -- <name> <url>`.
    pub async fn repo_add(
        &self,
        name: &str,
        url: &str,
        force_update: bool,
    ) -> Result<HelmCommandOutput, HelmCliError> {
        validate_helm_arg("repo name", name)?;
        validate_helm_arg("repo url", url)?;
        let args = build_repo_add_args(name, url, force_update);
        self.run(&args, None).await
    }

    /// Executes `helm repo update [-- <name>]`.
    pub async fn repo_update(&self, name: Option<&str>) -> Result<HelmCommandOutput, HelmCliError> {
        let mut args = vec!["repo".to_owned(), "update".to_owned()];
        if let Some(n) = name {
            validate_helm_arg("repo name", n)?;
            args.push("--".to_owned());
            args.push(n.to_owned());
        }
        self.run(&args, None).await
    }

    /// Executes `helm search repo -o json [--versions] -- <query>`.
    pub async fn search_repo(
        &self,
        query: &str,
        versions: bool,
    ) -> Result<Vec<HelmSearchEntry>, HelmCliError> {
        validate_helm_arg("search query", query)?;
        let mut args = vec![
            "search".to_owned(),
            "repo".to_owned(),
            "-o".to_owned(),
            "json".to_owned(),
        ];
        if versions {
            args.push("--versions".to_owned());
        }
        args.push("--".to_owned());
        args.push(query.to_owned());
        let out = self.run(&args, None).await?;
        let trimmed = out.stdout.trim();
        if trimmed.is_empty() || trimmed == "null" {
            return Ok(Vec::new());
        }
        serde_json::from_str(trimmed).map_err(|err| HelmCliError::ParseError {
            context: "search repo JSON".to_owned(),
            message: err.to_string(),
        })
    }

    /// Executes `helm install [flags...] -- <release> <chart>`.
    pub async fn install(
        &self,
        scope: &HelmCliScope,
        release: &str,
        chart: &str,
        opts: &HelmChartOptions,
    ) -> Result<HelmCommandOutput, HelmCliError> {
        validate_helm_scope(scope)?;
        validate_helm_arg("release", release)?;
        validate_helm_arg("chart", chart)?;
        validate_helm_chart_options(opts)?;
        let helm_major = if opts.atomic || opts.dry_run {
            self.detect_major_version().await
        } else {
            None
        };
        let args = build_install_args_for_major(scope, release, chart, opts, helm_major);
        self.run(&args, opts.values_yaml.as_deref()).await
    }

    /// Executes `helm upgrade [flags...] -- <release> <chart>`.
    pub async fn upgrade(
        &self,
        scope: &HelmCliScope,
        release: &str,
        chart: &str,
        opts: &HelmChartOptions,
    ) -> Result<HelmCommandOutput, HelmCliError> {
        validate_helm_scope(scope)?;
        validate_helm_arg("release", release)?;
        validate_helm_arg("chart", chart)?;
        validate_helm_chart_options(opts)?;
        let helm_major = if opts.atomic || opts.dry_run {
            self.detect_major_version().await
        } else {
            None
        };
        let args = build_upgrade_args_for_major(scope, release, chart, opts, helm_major);
        self.run(&args, opts.values_yaml.as_deref()).await
    }

    /// Executes `helm rollback [flags...] -- <release> <revision>`.
    pub async fn rollback(
        &self,
        scope: &HelmCliScope,
        release: &str,
        revision: u32,
        dry_run: bool,
        wait: bool,
    ) -> Result<HelmCommandOutput, HelmCliError> {
        validate_helm_scope(scope)?;
        validate_helm_arg("release", release)?;
        let args = build_rollback_args(scope, release, revision, dry_run, wait);
        self.run(&args, None).await
    }

    /// Executes `helm uninstall [flags...] -- <release>`.
    pub async fn uninstall(
        &self,
        scope: &HelmCliScope,
        release: &str,
        keep_history: bool,
        dry_run: bool,
    ) -> Result<HelmCommandOutput, HelmCliError> {
        validate_helm_scope(scope)?;
        validate_helm_arg("release", release)?;
        let args = build_uninstall_args(scope, release, keep_history, dry_run);
        self.run(&args, None).await
    }

    /// Executes `helm template [flags...] -- <release> <chart>`.
    pub async fn template_dry_run(
        &self,
        scope: &HelmCliScope,
        release: &str,
        chart: &str,
        opts: &HelmChartOptions,
    ) -> Result<String, HelmCliError> {
        let out = self
            .template_dry_run_result(scope, release, chart, opts)
            .await?;
        Ok(out.rendered_yaml)
    }

    /// Executes `helm template [flags...] -- <release> <chart>`, returning rendered YAML and
    /// any parsed stderr warnings (`F-12.2`).
    pub async fn template_dry_run_result(
        &self,
        scope: &HelmCliScope,
        release: &str,
        chart: &str,
        opts: &HelmChartOptions,
    ) -> Result<HelmTemplateDryRunResult, HelmCliError> {
        validate_helm_scope(scope)?;
        validate_helm_arg("release", release)?;
        validate_helm_arg("chart", chart)?;
        validate_helm_chart_options(opts)?;
        let args = build_template_args(scope, release, chart, opts);
        let out = self.run(&args, opts.values_yaml.as_deref()).await?;
        Ok(HelmTemplateDryRunResult {
            release_name: release.to_owned(),
            rendered_yaml: out.stdout,
            warnings: parse_cli_warnings(&out.stderr),
        })
    }

    /// Executes `helm template --dry-run` and diffs the rendered manifest against a live or
    /// previous release manifest (`F-12.2`, `F-06.9`).
    pub async fn template_dry_run_diff(
        &self,
        scope: &HelmCliScope,
        release: &str,
        chart: &str,
        opts: &HelmChartOptions,
        baseline_manifest_yaml: &str,
    ) -> Result<HelmTemplateDryRunDiff, HelmCliError> {
        let result = self
            .template_dry_run_result(scope, release, chart, opts)
            .await?;
        let (diff_lines, added, removed, unified_diff) = diff_text_and_unified(
            "current",
            "rendered",
            baseline_manifest_yaml,
            &result.rendered_yaml,
            3,
        );
        Ok(HelmTemplateDryRunDiff {
            result,
            diff_lines,
            added,
            removed,
            unified_diff,
        })
    }

    /// Executes `helm show readme [--version <v>] -- <chart>` (`F-12.2`).
    pub async fn show_readme(
        &self,
        chart: &str,
        version: Option<&str>,
    ) -> Result<String, HelmCliError> {
        validate_helm_arg("chart", chart)?;
        if let Some(ver) = version {
            validate_helm_arg("version", ver)?;
        }
        let args = build_show_args("readme", chart, version);
        let out = self.run(&args, None).await?;
        Ok(out.stdout)
    }

    /// Executes `helm show values [--version <v>] -- <chart>` (`F-12.2`).
    pub async fn show_values(
        &self,
        chart: &str,
        version: Option<&str>,
    ) -> Result<String, HelmCliError> {
        validate_helm_arg("chart", chart)?;
        if let Some(ver) = version {
            validate_helm_arg("version", ver)?;
        }
        let args = build_show_args("values", chart, version);
        let out = self.run(&args, None).await?;
        Ok(out.stdout)
    }

    /// Executes `helm show chart [--version <v>] -- <chart>` (`F-12.2`).
    pub async fn show_chart(
        &self,
        chart: &str,
        version: Option<&str>,
    ) -> Result<String, HelmCliError> {
        validate_helm_arg("chart", chart)?;
        if let Some(ver) = version {
            validate_helm_arg("version", ver)?;
        }
        let args = build_show_args("chart", chart, version);
        let out = self.run(&args, None).await?;
        Ok(out.stdout)
    }

    /// Loads `values.schema.json` from a local chart directory when present, or attempts to
    /// extract a JSON Schema document from `helm show all` (`F-12.5`).
    pub async fn show_schema(
        &self,
        chart: &str,
        version: Option<&str>,
    ) -> Result<Option<Value>, HelmCliError> {
        validate_helm_arg("chart", chart)?;
        if let Some(ver) = version {
            validate_helm_arg("version", ver)?;
        }
        let local_path = Path::new(chart);
        match std::fs::symlink_metadata(local_path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(HelmCliError::Io {
                    message: format!(
                        "refusing to read symlink chart directory `{}`",
                        local_path.display()
                    ),
                });
            }
            Ok(meta) if meta.file_type().is_dir() => {
                let schema_path = local_path.join("values.schema.json");
                let schema_meta = match std::fs::symlink_metadata(&schema_path) {
                    Ok(m) => m,
                    Err(err) if err.kind() == IoErrorKind::NotFound => return Ok(None),
                    Err(err) => {
                        return Err(HelmCliError::Io {
                            message: format!("failed inspecting {}: {err}", schema_path.display()),
                        });
                    }
                };
                if schema_meta.file_type().is_symlink() {
                    return Err(HelmCliError::Io {
                        message: format!(
                            "refusing to read symlink schema file `{}`",
                            schema_path.display()
                        ),
                    });
                }
                if !schema_meta.file_type().is_file() {
                    return Err(HelmCliError::Io {
                        message: format!(
                            "refusing to read non-regular schema file `{}`",
                            schema_path.display()
                        ),
                    });
                }
                if schema_meta.len() > MAX_VALUES_SCHEMA_BYTES {
                    return Err(HelmCliError::Io {
                        message: format!(
                            "values.schema.json `{}` exceeds maximum size limit of {MAX_VALUES_SCHEMA_BYTES} bytes",
                            schema_path.display()
                        ),
                    });
                }
                let file = std::fs::File::open(&schema_path).map_err(|err| HelmCliError::Io {
                    message: format!("failed opening {}: {err}", schema_path.display()),
                })?;
                let fd_meta = file.metadata().map_err(|err| HelmCliError::Io {
                    message: format!("failed inspecting {}: {err}", schema_path.display()),
                })?;
                if !fd_meta.file_type().is_file() {
                    return Err(HelmCliError::Io {
                        message: format!(
                            "refusing to read non-regular schema file `{}`",
                            schema_path.display()
                        ),
                    });
                }
                let mut raw_bytes = Vec::new();
                file.take(MAX_VALUES_SCHEMA_BYTES.saturating_add(1))
                    .read_to_end(&mut raw_bytes)
                    .map_err(|err| HelmCliError::Io {
                        message: format!("failed reading {}: {err}", schema_path.display()),
                    })?;
                if raw_bytes.len() as u64 > MAX_VALUES_SCHEMA_BYTES {
                    return Err(HelmCliError::Io {
                        message: format!(
                            "values.schema.json `{}` exceeds maximum size limit of {MAX_VALUES_SCHEMA_BYTES} bytes",
                            schema_path.display()
                        ),
                    });
                }
                let raw = String::from_utf8(raw_bytes).map_err(|err| HelmCliError::Io {
                    message: format!("failed decoding UTF-8 in {}: {err}", schema_path.display()),
                })?;
                let parsed: Value =
                    serde_json::from_str(&raw).map_err(|err| HelmCliError::ParseError {
                        context: "values.schema.json".to_owned(),
                        message: err.to_string(),
                    })?;
                return Ok(Some(parsed));
            }
            Ok(_) | Err(_) => {}
        }

        let args = build_show_args("all", chart, version);
        let out = self.run(&args, None).await?;
        Ok(extract_schema_json_from_show_all(&out.stdout))
    }

    /// Fetches chart README, default values YAML, and optional `values.schema.json` (`F-12.2`).
    ///
    /// For remote/non-directory charts, executes `helm show all` once and parses the combined
    /// sections from stdout, falling back to individual `helm show` invocations if parsing finds
    /// nothing usable.
    pub async fn show_chart_readme(
        &self,
        chart: &str,
        version: Option<&str>,
    ) -> Result<HelmChartReadme, HelmCliError> {
        validate_helm_arg("chart", chart)?;
        if let Some(ver) = version {
            validate_helm_arg("version", ver)?;
        }
        let local_path = Path::new(chart);
        let is_local_dir_or_symlink = matches!(
            std::fs::symlink_metadata(local_path),
            Ok(meta) if meta.file_type().is_symlink() || meta.file_type().is_dir()
        );
        if !is_local_dir_or_symlink {
            let args = build_show_args("all", chart, version);
            match self.run(&args, None).await {
                Ok(out) => {
                    let parsed = parse_helm_show_all(&out.stdout);
                    if parsed.has_content() {
                        return Ok(HelmChartReadme {
                            chart_ref: chart.to_owned(),
                            version: version.map(str::to_owned),
                            readme_markdown: parsed.readme_markdown,
                            default_values_yaml: parsed.values_yaml,
                            values_schema_json: parsed.schema_json,
                        });
                    }
                }
                Err(err @ HelmCliError::NotInstalled { .. }) => return Err(err),
                Err(_) => {}
            }
        }
        let (readme_markdown, default_values_yaml, values_schema_json) =
            join_chart_readme_short_circuit(
                self.show_readme(chart, version),
                self.show_values(chart, version),
                self.show_schema(chart, version),
            )
            .await?;
        Ok(HelmChartReadme {
            chart_ref: chart.to_owned(),
            version: version.map(str::to_owned),
            readme_markdown,
            default_values_yaml,
            values_schema_json,
        })
    }

    /// Renders a local Helm chart, Kustomize overlay, or plain YAML directory into manifests
    /// suitable for live cluster drift diffing (`F-06.9`).
    pub async fn render_local_directory(
        &self,
        dir: &Path,
        release_name: &str,
        scope: &HelmCliScope,
        opts: &HelmChartOptions,
    ) -> Result<HelmTemplateDryRunResult, HelmCliError> {
        let canonical_dir = crate::local_drift::validate_local_dir(dir)?;
        match detect_local_manifest_source(&canonical_dir)? {
            LocalManifestSource::HelmChart(path) => {
                let chart_str = path.display().to_string();
                self.template_dry_run_result(scope, release_name, &chart_str, opts)
                    .await
            }
            LocalManifestSource::KustomizeDir(path) => {
                let args = build_kustomize_args(&path);
                let out = self.run_binary(OsStr::new("kubectl"), &args, None).await?;
                Ok(HelmTemplateDryRunResult {
                    release_name: release_name.to_owned(),
                    rendered_yaml: out.stdout,
                    warnings: parse_cli_warnings(&out.stderr),
                })
            }
            LocalManifestSource::PlainYamlDir(path) => {
                let rendered_yaml = read_plain_yaml_directory(&path)?;
                Ok(HelmTemplateDryRunResult {
                    release_name: release_name.to_owned(),
                    rendered_yaml,
                    warnings: Vec::new(),
                })
            }
        }
    }

    /// Detects version skew between the configured local `helm` binary and the cluster (`F-08.5`).
    pub async fn check_helm_version_skew(
        &self,
        cluster_version: &str,
    ) -> Result<CliVersionSkewReport, HelmCliError> {
        let local_raw = self.version().await?;
        Ok(detect_version_skew("helm", &local_raw, cluster_version))
    }

    /// Detects version skew between a local `kubectl` binary and the cluster (`F-08.5`).
    pub async fn check_kubectl_version_skew(
        &self,
        kubectl_binary: Option<&Path>,
        cluster_version: &str,
    ) -> Result<CliVersionSkewReport, HelmCliError> {
        let bin = kubectl_binary
            .map(Path::as_os_str)
            .unwrap_or_else(|| OsStr::new("kubectl"));
        let args = vec![
            "version".to_owned(),
            "--client".to_owned(),
            "-o".to_owned(),
            "json".to_owned(),
        ];
        let out = self.run_binary(bin, &args, None).await?;
        Ok(detect_version_skew("kubectl", &out.stdout, cluster_version))
    }

    async fn run(
        &self,
        args: &[String],
        stdin_payload: Option<&str>,
    ) -> Result<HelmCommandOutput, HelmCliError> {
        self.run_binary(self.binary.as_os_str(), args, stdin_payload)
            .await
    }

    async fn run_binary(
        &self,
        binary: &OsStr,
        args: &[String],
        stdin_payload: Option<&str>,
    ) -> Result<HelmCommandOutput, HelmCliError> {
        let mut cmd = command_no_window(binary);
        cmd.args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(if stdin_payload.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .kill_on_drop(true);

        // Hydrate login-shell PATH on macOS GUI launches so Homebrew `helm`/`kubectl` are discovered.
        if cfg!(target_os = "macos")
            && let Some(path) = resolve_login_shell_path().await
        {
            cmd.env("PATH", path);
        }

        let mut child = cmd.spawn().map_err(|err| {
            if err.kind() == IoErrorKind::NotFound {
                HelmCliError::NotInstalled {
                    binary: Path::new(binary).display().to_string(),
                }
            } else {
                HelmCliError::Io {
                    message: err.to_string(),
                }
            }
        })?;

        let effective_timeout = self.timeout_override.unwrap_or_else(|| {
            if args.first().is_some_and(|a| {
                matches!(a.as_str(), "install" | "upgrade" | "rollback" | "uninstall")
            }) {
                DEFAULT_HELM_MUTATION_TIMEOUT
            } else {
                DEFAULT_HELM_QUERY_TIMEOUT
            }
        });
        let max_bytes = self.max_output_bytes;

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let stdin_pipe = child.stdin.take();

        let mut stdin_task = stdin_payload.zip(stdin_pipe).map(|(payload, mut stdin)| {
            let payload_bytes = payload.as_bytes().to_vec();
            AbortOnDrop::new(tokio::spawn(async move {
                if let Err(err) = stdin.write_all(&payload_bytes).await {
                    tracing::debug!(error = %err, "failed writing values YAML to helm stdin");
                }
                drop(stdin);
            }))
        });
        let mut stdout_task = AbortOnDrop::new(tokio::spawn(async move {
            read_pipe_capped(stdout_pipe, max_bytes).await
        }));
        let mut stderr_task = AbortOnDrop::new(tokio::spawn(async move {
            read_pipe_capped(stderr_pipe, max_bytes).await
        }));

        let mut status: Option<std::process::ExitStatus> = None;
        let mut stdout_done: Option<Vec<u8>> = None;
        let mut stderr_done: Option<Vec<u8>> = None;

        let exec_res = tokio::time::timeout(effective_timeout, async {
            let mut wait_fut = pin!(child.wait());
            poll_fn(|cx| {
                if stdout_done.is_none()
                    && let Poll::Ready(res) = stdout_task.poll_join(cx, "helm stdout reader")
                {
                    match res {
                        Ok(Ok((bytes, false))) => stdout_done = Some(bytes),
                        Ok(Ok((_, true))) => {
                            return Poll::Ready(Err(HelmCliError::Io {
                                message: format!(
                                    "helm command output exceeded maximum capture limit of {max_bytes} bytes"
                                ),
                            }));
                        }
                        Ok(Err(err)) => {
                            return Poll::Ready(Err(HelmCliError::Io {
                                message: err.to_string(),
                            }));
                        }
                        Err(err) => return Poll::Ready(Err(err)),
                    }
                }

                if stderr_done.is_none()
                    && let Poll::Ready(res) = stderr_task.poll_join(cx, "helm stderr reader")
                {
                    match res {
                        Ok(Ok((bytes, false))) => stderr_done = Some(bytes),
                        Ok(Ok((_, true))) => {
                            return Poll::Ready(Err(HelmCliError::Io {
                                message: format!(
                                    "helm command output exceeded maximum capture limit of {max_bytes} bytes"
                                ),
                            }));
                        }
                        Ok(Err(err)) => {
                            return Poll::Ready(Err(HelmCliError::Io {
                                message: err.to_string(),
                            }));
                        }
                        Err(err) => return Poll::Ready(Err(err)),
                    }
                }

                if status.is_none()
                    && let Poll::Ready(wait_res) = wait_fut.as_mut().poll(cx)
                {
                    match wait_res {
                        Ok(s) => status = Some(s),
                        Err(err) => {
                            return Poll::Ready(Err(HelmCliError::Io {
                                message: err.to_string(),
                            }));
                        }
                    }
                }

                if status.is_some() && stdout_done.is_some() && stderr_done.is_some() {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Pending
                }
            })
            .await
        })
        .await;

        match exec_res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                if let Some(task) = stdin_task.as_mut() {
                    task.abort();
                }
                stdout_task.abort();
                stderr_task.abort();
                if status.is_none() {
                    drop(child.start_kill());
                    drop(tokio::time::timeout(Duration::from_secs(2), child.wait()).await);
                }
                return Err(err);
            }
            Err(_) => {
                if let Some(task) = stdin_task.as_mut() {
                    task.abort();
                }
                stdout_task.abort();
                stderr_task.abort();
                if status.is_none() {
                    drop(child.start_kill());
                    drop(tokio::time::timeout(Duration::from_secs(2), child.wait()).await);
                }
                return Err(HelmCliError::Io {
                    message: format!(
                        "helm command timed out after {}ms",
                        effective_timeout.as_millis()
                    ),
                });
            }
        }

        let status = status.ok_or_else(|| HelmCliError::Io {
            message: "helm command completed without exit status".to_owned(),
        })?;
        let stdout_bytes = stdout_done.unwrap_or_default();
        let stderr_bytes = stderr_done.unwrap_or_default();

        let stdout = String::from_utf8_lossy(&stdout_bytes).into_owned();
        let stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();

        if !status.success() {
            return Err(HelmCliError::CommandFailed {
                args: args.to_vec(),
                exit_code: status.code(),
                stderr,
            });
        }

        Ok(HelmCommandOutput { stdout, stderr })
    }
}

/// Polls README, values, and schema futures concurrently without `tokio/macros`, short-circuiting
/// immediately if the required `values_fut` returns an error.
async fn join_chart_readme_short_circuit<F1, F2, F3>(
    readme_fut: F1,
    values_fut: F2,
    schema_fut: F3,
) -> Result<(String, String, Option<serde_json::Value>), HelmCliError>
where
    F1: Future<Output = Result<String, HelmCliError>>,
    F2: Future<Output = Result<String, HelmCliError>>,
    F3: Future<Output = Result<Option<serde_json::Value>, HelmCliError>>,
{
    let mut f1 = pin!(readme_fut);
    let mut f2 = pin!(values_fut);
    let mut f3 = pin!(schema_fut);
    let mut o1 = None;
    let mut o2 = None;
    let mut o3 = None;
    poll_fn(|cx| {
        if o2.is_none()
            && let Poll::Ready(v) = f2.as_mut().poll(cx)
        {
            match v {
                Ok(values) => o2 = Some(values),
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
        if o1.is_none()
            && let Poll::Ready(v) = f1.as_mut().poll(cx)
        {
            o1 = Some(v.unwrap_or_default());
        }
        if o3.is_none()
            && let Poll::Ready(v) = f3.as_mut().poll(cx)
        {
            o3 = Some(v.unwrap_or(None));
        }
        if o1.is_some()
            && o2.is_some()
            && o3.is_some()
            && let (Some(v1), Some(v2), Some(v3)) = (o1.take(), o2.take(), o3.take())
        {
            return Poll::Ready(Ok((v1, v2, v3)));
        }
        Poll::Pending
    })
    .await
}

/// RAII guard that aborts a spawned pipe-reader task on timeout or future cancellation (`CONC-16`).
struct AbortOnDrop<T>(Option<tokio::task::JoinHandle<T>>);

impl<T> AbortOnDrop<T> {
    fn new(handle: tokio::task::JoinHandle<T>) -> Self {
        Self(Some(handle))
    }

    fn abort(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }

    fn poll_join(&mut self, cx: &mut Context<'_>, label: &str) -> Poll<Result<T, HelmCliError>> {
        let Some(handle) = self.0.as_mut() else {
            return Poll::Ready(Err(HelmCliError::Io {
                message: format!("{label} already awaited or aborted"),
            }));
        };
        match Pin::new(handle).poll(cx) {
            Poll::Ready(res) => {
                self.0 = None;
                Poll::Ready(res.map_err(|err| HelmCliError::Io {
                    message: format!("{label} failed: {err}"),
                }))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.abort();
    }
}

async fn read_pipe_capped<R>(pipe: Option<R>, max_bytes: usize) -> std::io::Result<(Vec<u8>, bool)>
where
    R: AsyncRead + Unpin,
{
    let Some(mut reader) = pipe else {
        return Ok((Vec::new(), false));
    };
    let mut out = Vec::new();
    let mut buf = [0_u8; 8192];
    let cap_plus_one = max_bytes.saturating_add(1);
    while out.len() < cap_plus_one {
        let to_read = buf.len().min(cap_plus_one - out.len());
        let n = reader.read(&mut buf[..to_read]).await?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    let exceeded = out.len() > max_bytes;
    if exceeded {
        out.truncate(max_bytes);
    }
    Ok((out, exceeded))
}

fn validate_helm_arg(label: &str, value: &str) -> Result<(), HelmCliError> {
    if value.trim().is_empty() {
        return Err(HelmCliError::Io {
            message: format!("invalid helm {label}: must not be empty"),
        });
    }
    if value.starts_with('-') || value.trim_start().starts_with('-') {
        return Err(HelmCliError::Io {
            message: format!("invalid helm {label} `{value}`: must not start with `-`"),
        });
    }
    if value.contains('\0') || value.contains('\r') || value.contains('\n') {
        return Err(HelmCliError::Io {
            message: format!("invalid helm {label}: contains forbidden NUL/CR/LF characters"),
        });
    }
    Ok(())
}

fn validate_helm_scope(scope: &HelmCliScope) -> Result<(), HelmCliError> {
    if let Some(kubeconfig) = &scope.kubeconfig {
        let raw = kubeconfig.to_string_lossy();
        if raw.trim().is_empty() || raw.contains('\0') || raw.contains('\r') || raw.contains('\n') {
            return Err(HelmCliError::Io {
                message: "invalid helm kubeconfig path".to_owned(),
            });
        }
    }
    if let Some(ctx) = &scope.kube_context {
        validate_helm_arg("kube_context", ctx)?;
    }
    if let Some(ns) = &scope.namespace {
        validate_helm_arg("namespace", ns)?;
    }
    if let Some(user) = &scope.kube_as_user {
        validate_helm_arg("kube_as_user", user)?;
    }
    for group in &scope.kube_as_groups {
        validate_helm_arg("kube_as_group", group)?;
    }
    if let Some(uid) = &scope.kube_as_uid {
        validate_helm_arg("kube_as_uid", uid)?;
    }
    Ok(())
}

fn validate_helm_chart_options(opts: &HelmChartOptions) -> Result<(), HelmCliError> {
    if let Some(ver) = &opts.version {
        validate_helm_arg("version", ver)?;
    }
    for (k, v) in &opts.set_values {
        validate_helm_arg("set key", k)?;
        if v.contains('\0') || v.contains('\r') || v.contains('\n') {
            return Err(HelmCliError::Io {
                message: format!("invalid helm --set value for `{k}`: contains NUL/CR/LF"),
            });
        }
    }
    Ok(())
}

/// Builds explicit args for `helm repo add [flags...] -- <name> <url>`.
#[must_use]
pub fn build_repo_add_args(name: &str, url: &str, force_update: bool) -> Vec<String> {
    let mut args = vec!["repo".to_owned(), "add".to_owned()];
    if force_update {
        args.push("--force-update".to_owned());
    }
    args.push("--".to_owned());
    args.push(name.to_owned());
    args.push(url.to_owned());
    args
}

/// Builds explicit args for `helm install [flags...] -- <release> <chart>`.
#[must_use]
pub fn build_install_args(
    scope: &HelmCliScope,
    release: &str,
    chart: &str,
    opts: &HelmChartOptions,
) -> Vec<String> {
    build_install_args_for_major(scope, release, chart, opts, None)
}

fn build_install_args_for_major(
    scope: &HelmCliScope,
    release: &str,
    chart: &str,
    opts: &HelmChartOptions,
    helm_major: Option<u32>,
) -> Vec<String> {
    let mut args = vec!["install".to_owned()];
    append_scope_args(&mut args, scope);
    append_chart_options_with_major(&mut args, opts, false, helm_major);
    args.push("--".to_owned());
    args.push(release.to_owned());
    args.push(chart.to_owned());
    args
}

/// Builds explicit args for `helm upgrade [flags...] -- <release> <chart>`.
#[must_use]
pub fn build_upgrade_args(
    scope: &HelmCliScope,
    release: &str,
    chart: &str,
    opts: &HelmChartOptions,
) -> Vec<String> {
    build_upgrade_args_for_major(scope, release, chart, opts, None)
}

fn build_upgrade_args_for_major(
    scope: &HelmCliScope,
    release: &str,
    chart: &str,
    opts: &HelmChartOptions,
    helm_major: Option<u32>,
) -> Vec<String> {
    let mut args = vec!["upgrade".to_owned()];
    if opts.install_if_missing {
        args.push("--install".to_owned());
    }
    append_scope_args(&mut args, scope);
    append_chart_options_with_major(&mut args, opts, false, helm_major);
    args.push("--".to_owned());
    args.push(release.to_owned());
    args.push(chart.to_owned());
    args
}

/// Builds explicit args for `helm rollback [flags...] -- <release> <revision>`.
#[must_use]
pub fn build_rollback_args(
    scope: &HelmCliScope,
    release: &str,
    revision: u32,
    dry_run: bool,
    wait: bool,
) -> Vec<String> {
    let mut args = vec!["rollback".to_owned()];
    append_scope_args(&mut args, scope);
    if dry_run {
        args.push("--dry-run".to_owned());
    }
    if wait {
        args.push("--wait".to_owned());
    }
    args.push("--".to_owned());
    args.push(release.to_owned());
    args.push(revision.to_string());
    args
}

/// Builds explicit args for `helm uninstall [flags...] -- <release>`.
#[must_use]
pub fn build_uninstall_args(
    scope: &HelmCliScope,
    release: &str,
    keep_history: bool,
    dry_run: bool,
) -> Vec<String> {
    let mut args = vec!["uninstall".to_owned()];
    append_scope_args(&mut args, scope);
    if keep_history {
        args.push("--keep-history".to_owned());
    }
    if dry_run {
        args.push("--dry-run".to_owned());
    }
    args.push("--".to_owned());
    args.push(release.to_owned());
    args
}

/// Builds explicit args for `helm template [flags...] -- <release> <chart>`.
#[must_use]
pub fn build_template_args(
    scope: &HelmCliScope,
    release: &str,
    chart: &str,
    opts: &HelmChartOptions,
) -> Vec<String> {
    let mut args = vec!["template".to_owned()];
    append_scope_args(&mut args, scope);
    append_chart_options_with_major(&mut args, opts, true, None);
    args.push("--".to_owned());
    args.push(release.to_owned());
    args.push(chart.to_owned());
    args
}

/// Builds explicit args for `helm show <subcommand> [--version <v>] -- <chart>`.
#[must_use]
pub fn build_show_args(subcommand: &str, chart: &str, version: Option<&str>) -> Vec<String> {
    let mut args = vec!["show".to_owned(), subcommand.to_owned()];
    if let Some(ver) = version
        && !ver.is_empty()
    {
        args.push("--version".to_owned());
        args.push(ver.to_owned());
    }
    args.push("--".to_owned());
    args.push(chart.to_owned());
    args
}

/// Builds explicit args for `kubectl kustomize -- <dir>` (`DR-28`).
#[must_use]
pub fn build_kustomize_args(dir: &Path) -> Vec<String> {
    vec![
        "kustomize".to_owned(),
        "--".to_owned(),
        dir.display().to_string(),
    ]
}

/// Extracts warning lines from `helm` (v3 and v4 `slog`) or `kubectl` stderr output.
#[must_use]
pub fn parse_cli_warnings(stderr: &str) -> Vec<String> {
    stderr
        .lines()
        .map(str::trim)
        .filter(|line| {
            let lower = line.to_ascii_lowercase();
            lower.starts_with("warning")
                || lower.contains("warning:")
                || contains_slog_warn_level(&lower)
        })
        .map(str::to_owned)
        .collect()
}

fn contains_slog_warn_level(lower: &str) -> bool {
    const NEEDLE: &str = "level=warn";
    let bytes = lower.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = lower[start..].find(NEEDLE) {
        let idx = start + rel;
        let before_ok = idx == 0 || bytes[idx - 1].is_ascii_whitespace();
        let after_idx = idx + NEEDLE.len();
        let after_ok = after_idx == bytes.len()
            || bytes[after_idx].is_ascii_whitespace()
            || (lower[after_idx..].starts_with("ing")
                && (after_idx + 3 == bytes.len() || bytes[after_idx + 3].is_ascii_whitespace()));
        if before_ok && after_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ParsedHelmShowAll {
    values_yaml: String,
    readme_markdown: String,
    schema_json: Option<Value>,
}

impl ParsedHelmShowAll {
    fn has_content(&self) -> bool {
        !self.values_yaml.is_empty()
            || !self.readme_markdown.is_empty()
            || self.schema_json.is_some()
    }
}

fn split_show_all_sections(show_all_stdout: &str) -> Vec<String> {
    let mut sections: Vec<String> = Vec::new();
    let mut current = String::new();
    for line in show_all_stdout.lines() {
        if line.trim() == "---" {
            sections.push(std::mem::take(&mut current));
        } else {
            if !current.is_empty() {
                current.push('\n');
            }
            current.push_str(line);
        }
    }
    sections.push(current);
    sections
}

fn extract_schema_json_and_ranges(sections: &[String]) -> (Option<Value>, Vec<(usize, usize)>) {
    let mut last_with_dollar_schema: Option<Value> = None;
    let mut last_schema_like: Option<Value> = None;
    let mut schema_ranges: Vec<(usize, usize)> = Vec::new();

    let mut idx = 0usize;
    while idx < sections.len() {
        let trimmed = sections[idx].trim();
        if !trimmed.starts_with('{') {
            idx += 1;
            continue;
        }

        // First try the single section directly; if a schema description contained a literal
        // `\n---\n` line, re-join consecutive sections until the JSON object parses cleanly.
        let mut parsed: Option<(Value, usize)> = None;
        if trimmed.ends_with('}')
            && let Ok(val) = serde_json::from_str::<Value>(trimmed)
        {
            parsed = Some((val, idx));
        } else {
            let mut combined = sections[idx].clone();
            let max_end = (idx + 16).min(sections.len());
            for (end_idx, next_sec) in sections.iter().enumerate().take(max_end).skip(idx + 1) {
                combined.push_str("\n---\n");
                combined.push_str(next_sec);
                let cand = combined.trim();
                if cand.ends_with('}')
                    && let Ok(val) = serde_json::from_str::<Value>(cand)
                {
                    parsed = Some((val, end_idx));
                    break;
                }
            }
        }

        if let Some((val, end_idx)) = parsed {
            if val.is_object() {
                if val.get("$schema").is_some() {
                    last_with_dollar_schema = Some(val);
                    schema_ranges.push((idx, end_idx));
                } else if val.get("properties").is_some()
                    || val.get("$defs").is_some()
                    || val.get("definitions").is_some()
                {
                    last_schema_like = Some(val);
                    schema_ranges.push((idx, end_idx));
                }
            }
            idx = end_idx + 1;
        } else {
            idx += 1;
        }
    }

    (last_with_dollar_schema.or(last_schema_like), schema_ranges)
}

fn looks_like_yaml_mapping_line(line: &str) -> bool {
    let Some((key, _rest)) = line.split_once(':') else {
        return false;
    };
    let key = key.trim();
    !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn looks_like_markdown_readme(section: &str) -> bool {
    let trimmed = section.trim_start();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with("[![")
        || trimmed.starts_with("<div")
        || trimmed.starts_with("<p")
        || trimmed.starts_with("<h1")
        || trimmed.starts_with("<h2")
        || trimmed.starts_with("<!--")
    {
        return true;
    }
    let first_non_comment = section.lines().find(|line| {
        let t = line.trim();
        !t.is_empty() && !t.starts_with('#')
    });
    match first_non_comment {
        Some(line) => !looks_like_yaml_mapping_line(line.trim()),
        None => trimmed.starts_with("# ") || trimmed.starts_with("## "),
    }
}

/// Parses `Chart.yaml`, `values.yaml`, `README.md`, and optional `values.schema.json` sections
/// from a single `helm show all` stdout stream.
fn parse_helm_show_all(show_all_stdout: &str) -> ParsedHelmShowAll {
    if show_all_stdout.trim().is_empty() {
        return ParsedHelmShowAll::default();
    }
    let sections = split_show_all_sections(show_all_stdout);
    let (schema_json, schema_ranges) = extract_schema_json_and_ranges(&sections);
    let non_schema: Vec<&str> = sections
        .iter()
        .enumerate()
        .filter_map(|(idx, sec)| {
            let in_schema = schema_ranges
                .iter()
                .any(|&(start, end)| idx >= start && idx <= end);
            (!in_schema).then_some(sec.as_str())
        })
        .collect();

    if non_schema.is_empty() {
        return ParsedHelmShowAll {
            schema_json,
            ..ParsedHelmShowAll::default()
        };
    }

    let (values_yaml, readme_markdown) = match non_schema.len() {
        0 | 1 => (String::new(), String::new()),
        2 => {
            if looks_like_markdown_readme(non_schema[1]) {
                (String::new(), non_schema[1].trim_matches('\n').to_owned())
            } else {
                (non_schema[1].trim_matches('\n').to_owned(), String::new())
            }
        }
        _ => {
            if looks_like_markdown_readme(non_schema[1]) {
                let readme = non_schema[1..].join("\n---\n");
                (String::new(), readme.trim_matches('\n').to_owned())
            } else {
                let values = non_schema[1].trim_matches('\n').to_owned();
                let readme = non_schema[2..].join("\n---\n");
                (values, readme.trim_matches('\n').to_owned())
            }
        }
    };

    ParsedHelmShowAll {
        values_yaml,
        readme_markdown,
        schema_json,
    }
}

/// Scans `helm show all` output for an embedded JSON Schema document (`values.schema.json`).
///
/// Only accepts standalone JSON document sections (ignoring JSON code blocks inside `README.md`),
/// survives `---` lines inside JSON string descriptions, and prefers the last section declaring
/// `"$schema"` (falling back to the last standalone JSON Schema section).
#[must_use]
pub fn extract_schema_json_from_show_all(show_all_stdout: &str) -> Option<Value> {
    let sections = split_show_all_sections(show_all_stdout);
    extract_schema_json_and_ranges(&sections).0
}

/// Classifies a local directory as a Helm chart, Kustomize overlay, or plain YAML directory (`F-06.9`).
pub fn detect_local_manifest_source(dir: &Path) -> Result<LocalManifestSource, HelmCliError> {
    if !dir.is_dir() {
        return Err(HelmCliError::Io {
            message: format!("path `{}` is not a directory", dir.display()),
        });
    }
    if dir.join("Chart.yaml").is_file() || dir.join("Chart.yml").is_file() {
        return Ok(LocalManifestSource::HelmChart(dir.to_path_buf()));
    }
    if dir.join("kustomization.yaml").is_file()
        || dir.join("kustomization.yml").is_file()
        || dir.join("Kustomization").is_file()
    {
        return Ok(LocalManifestSource::KustomizeDir(dir.to_path_buf()));
    }
    Ok(LocalManifestSource::PlainYamlDir(dir.to_path_buf()))
}

fn read_plain_yaml_directory(dir: &Path) -> Result<String, HelmCliError> {
    let entries = std::fs::read_dir(dir).map_err(|err| HelmCliError::Io {
        message: format!("failed reading directory `{}`: {err}", dir.display()),
    })?;
    let mut files = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| HelmCliError::Io {
            message: err.to_string(),
        })?;
        let path = entry.path();
        let sym_meta = std::fs::symlink_metadata(&path).map_err(|err| HelmCliError::Io {
            message: format!("failed inspecting `{}`: {err}", path.display()),
        })?;
        let file_type = sym_meta.file_type();
        if file_type.is_dir() {
            continue;
        }
        let is_yaml = path
            .extension()
            .and_then(OsStr::to_str)
            .is_some_and(|ext| ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml"));
        if !is_yaml {
            continue;
        }
        if file_type.is_symlink() {
            return Err(HelmCliError::Io {
                message: format!(
                    "refusing to read symlink `{}` in local YAML directory",
                    path.display()
                ),
            });
        }
        if !file_type.is_file() {
            return Err(HelmCliError::Io {
                message: format!(
                    "refusing to read non-regular file `{}` in local YAML directory",
                    path.display()
                ),
            });
        }
        files.push(path);
    }
    files.sort();
    let mut combined = String::new();
    let mut total_bytes: u64 = 0;
    for path in files {
        let file = std::fs::File::open(&path).map_err(|err| HelmCliError::Io {
            message: format!("failed opening `{}`: {err}", path.display()),
        })?;
        let fd_meta = file.metadata().map_err(|err| HelmCliError::Io {
            message: format!("failed inspecting open file `{}`: {err}", path.display()),
        })?;
        if !fd_meta.file_type().is_file() {
            return Err(HelmCliError::Io {
                message: format!(
                    "refusing to read non-regular file `{}` in local YAML directory",
                    path.display()
                ),
            });
        }
        let remaining = MAX_LOCAL_YAML_DIR_BYTES.saturating_sub(total_bytes);
        let mut raw = Vec::new();
        file.take(remaining.saturating_add(1))
            .read_to_end(&mut raw)
            .map_err(|err| HelmCliError::Io {
                message: format!("failed reading `{}`: {err}", path.display()),
            })?;
        total_bytes = total_bytes.saturating_add(raw.len() as u64);
        if total_bytes > MAX_LOCAL_YAML_DIR_BYTES {
            return Err(HelmCliError::Io {
                message: format!(
                    "local YAML directory exceeds maximum size limit of {MAX_LOCAL_YAML_DIR_BYTES} bytes"
                ),
            });
        }
        let content = String::from_utf8(raw).map_err(|err| HelmCliError::Io {
            message: format!("failed decoding UTF-8 in `{}`: {err}", path.display()),
        })?;
        if !combined.is_empty() {
            if !combined.ends_with('\n') {
                combined.push('\n');
            }
            combined.push_str("---\n");
        }
        combined.push_str(&content);
    }
    Ok(combined)
}

/// Parses a semantic version (`major.minor[.patch]`) out of CLI or Kubernetes version output (`F-08.5`).
#[must_use]
pub fn parse_semver(raw: &str) -> Option<SemVer> {
    if let Ok(json) = serde_json::from_str::<Value>(raw)
        && let Some(git_ver) = json
            .pointer("/clientVersion/gitVersion")
            .or_else(|| json.pointer("/serverVersion/gitVersion"))
            .or_else(|| json.get("gitVersion"))
            .and_then(Value::as_str)
        && let Some(sv) = parse_semver(git_ver)
    {
        return Some(sv);
    }

    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            let mut end = i;
            while end < bytes.len() && (bytes[end].is_ascii_digit() || bytes[end] == b'.') {
                end += 1;
            }
            let token = raw.get(start..end)?;
            let mut parts = token.split('.');
            if let (Some(maj_s), Some(min_s)) = (parts.next(), parts.next())
                && let (Ok(major), Ok(minor)) = (maj_s.parse::<u32>(), min_s.parse::<u32>())
            {
                let patch = parts
                    .next()
                    .and_then(|p| p.parse::<u32>().ok())
                    .unwrap_or(0);
                return Some(SemVer {
                    major,
                    minor,
                    patch,
                });
            }
            i = end;
        } else {
            i += 1;
        }
    }
    None
}

/// Compares a local `kubectl` or `helm` CLI version against a target Kubernetes cluster version (`F-08.5`).
///
/// - For `kubectl`: follows Kubernetes's `±1` minor version skew policy.
/// - For `helm`: maps Helm v3 minor versions (`3.x`) to supported Kubernetes minors (`[x+12, x+15]`).
#[must_use]
pub fn detect_version_skew(tool: &str, local_raw: &str, cluster_raw: &str) -> CliVersionSkewReport {
    let local_version = parse_semver(local_raw);
    let cluster_version = parse_semver(cluster_raw);

    let (Some(local), Some(cluster)) = (local_version, cluster_version) else {
        return CliVersionSkewReport {
            tool: tool.to_owned(),
            local_version,
            cluster_version,
            minor_delta: None,
            level: VersionSkewLevel::Unknown,
            message: format!("unable to parse `{tool}` or cluster version for skew check"),
        };
    };

    let is_helm = tool.eq_ignore_ascii_case("helm");
    if is_helm {
        if local.major < 3 {
            return CliVersionSkewReport {
                tool: tool.to_owned(),
                local_version,
                cluster_version,
                minor_delta: None,
                level: VersionSkewLevel::UnsupportedSkew,
                message: format!(
                    "Helm {local} is unsupported for Kubernetes {cluster}; upgrade to Helm v3+"
                ),
            };
        }
        if (local.major == 3 || local.major == 4) && cluster.major == 1 {
            // Helm v3 supports roughly Kubernetes minor versions [helm.minor + 12, helm.minor + 15]
            // (e.g. Helm 3.16 <-> K8s 1.28–1.31, Helm 3.17 <-> K8s 1.29–1.32).
            // Helm v4 follows the same n..n-3 skew window anchored at Helm 4.0 <-> K8s 1.31–1.34
            // (e.g. Helm 4.3 <-> K8s 1.34–1.37).
            let max_offset = if local.major == 3 { 15 } else { 34 };
            let max_supported = local.minor.saturating_add(max_offset) as i32;
            let min_supported = max_supported.saturating_sub(3);
            let cluster_minor = cluster.minor as i32;
            let minor_delta = max_supported - cluster_minor;
            let (level, message) = if cluster_minor >= min_supported
                && cluster_minor <= max_supported
            {
                (
                    VersionSkewLevel::Compatible,
                    format!("Helm {local} is compatible with Kubernetes {cluster}"),
                )
            } else if cluster_minor == min_supported - 1 || cluster_minor == max_supported + 1 {
                (
                    VersionSkewLevel::MinorSkewWarning,
                    format!(
                        "Helm {local} is slightly skewed from Kubernetes {cluster} (expected 1.{min_supported}–1.{max_supported})"
                    ),
                )
            } else {
                (
                    VersionSkewLevel::UnsupportedSkew,
                    format!(
                        "Helm {local} is outside the supported range for Kubernetes {cluster} (expected 1.{min_supported}–1.{max_supported})"
                    ),
                )
            };
            return CliVersionSkewReport {
                tool: tool.to_owned(),
                local_version,
                cluster_version,
                minor_delta: Some(minor_delta),
                level,
                message,
            };
        }
        return CliVersionSkewReport {
            tool: tool.to_owned(),
            local_version,
            cluster_version,
            minor_delta: None,
            level: VersionSkewLevel::Compatible,
            message: format!("Helm {local} checked against Kubernetes {cluster}"),
        };
    }

    if local.major != cluster.major {
        return CliVersionSkewReport {
            tool: tool.to_owned(),
            local_version,
            cluster_version,
            minor_delta: None,
            level: VersionSkewLevel::UnsupportedSkew,
            message: format!("{tool} {local} major version does not match cluster {cluster}"),
        };
    }

    let delta = local.minor as i32 - cluster.minor as i32;
    let abs_delta = delta.unsigned_abs();
    let (level, message) = match abs_delta {
        0 | 1 => (
            VersionSkewLevel::Compatible,
            format!("{tool} {local} is compatible with cluster {cluster} (skew {delta:+})"),
        ),
        2 => (
            VersionSkewLevel::MinorSkewWarning,
            format!(
                "{tool} {local} is skewed by {delta:+} minor versions from cluster {cluster} (recommended ±1)"
            ),
        ),
        _ => (
            VersionSkewLevel::UnsupportedSkew,
            format!(
                "{tool} {local} is skewed by {delta:+} minor versions from cluster {cluster} (unsupported; policy is ±1)"
            ),
        ),
    };

    CliVersionSkewReport {
        tool: tool.to_owned(),
        local_version,
        cluster_version,
        minor_delta: Some(delta),
        level,
        message,
    }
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
    if let Some(user) = &scope.kube_as_user
        && !user.is_empty()
    {
        args.push("--kube-as".to_owned());
        args.push(user.clone());
    }
    for group in &scope.kube_as_groups {
        if !group.is_empty() {
            args.push("--kube-as-group".to_owned());
            args.push(group.clone());
        }
    }
    if let Some(uid) = &scope.kube_as_uid
        && !uid.is_empty()
    {
        args.push("--kube-as-uid".to_owned());
        args.push(uid.clone());
    }
}

/// Escapes Helm `--set` value metacharacters (`\`, `,`, `{`, `}`).
fn escape_helm_set_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if matches!(ch, '\\' | ',' | '{' | '}') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn append_chart_options_with_major(
    args: &mut Vec<String>,
    opts: &HelmChartOptions,
    is_template: bool,
    helm_major: Option<u32>,
) {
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
        args.push(format!("{k}={}", escape_helm_set_value(v)));
    }
    if is_template {
        args.push("--dry-run=client".to_owned());
    } else if opts.dry_run {
        if helm_major.is_some_and(|m| m >= 4) {
            args.push("--dry-run=client".to_owned());
        } else {
            args.push("--dry-run".to_owned());
        }
    }
    if !is_template {
        if opts.create_namespace {
            args.push("--create-namespace".to_owned());
        }
        if opts.wait {
            args.push("--wait".to_owned());
        }
        if opts.atomic {
            if helm_major.is_some_and(|m| m >= 4) {
                args.push("--rollback-on-failure".to_owned());
            } else {
                args.push("--atomic".to_owned());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_helm_show_all_splits_chart_values_readme_and_schema() {
        let full = "\
apiVersion: v2
name: demo
version: 1.0.0
---
# Default values for demo.
replicaCount: 2
image:
  tag: latest
---
# Demo Chart

Intro paragraph.
---
## Configuration
---
{\"$schema\":\"https://json-schema.org/draft-07/schema#\",\"properties\":{\"replicaCount\":{\"type\":\"integer\"}}}
";
        let parsed = parse_helm_show_all(full);
        assert!(parsed.has_content());
        assert!(parsed.values_yaml.contains("replicaCount: 2"));
        assert!(parsed.readme_markdown.contains("# Demo Chart"));
        assert!(parsed.readme_markdown.contains("## Configuration"));
        assert!(parsed.schema_json.is_some());

        let values_only = "name: demo\nversion: 1.0.0\n---\nreplicaCount: 3\n";
        let p_vals = parse_helm_show_all(values_only);
        assert_eq!(p_vals.values_yaml, "replicaCount: 3");
        assert!(p_vals.readme_markdown.is_empty());

        let readme_only = "name: demo\nversion: 1.0.0\n---\n# Demo\n\nDocs without values.\n";
        let p_readme = parse_helm_show_all(readme_only);
        assert!(p_readme.values_yaml.is_empty());
        assert!(p_readme.readme_markdown.contains("# Demo"));

        assert!(!parse_helm_show_all("").has_content());
    }

    #[cfg(unix)]
    #[test]
    fn detect_major_version_uses_process_wide_cache_and_show_chart_readme_runs_once() {
        use std::os::unix::fs::PermissionsExt;

        let dir =
            std::env::temp_dir().join(format!("clustivo-helm-cli-cache-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::create_dir_all(&dir).expect("create temp dir");

        let count_file = dir.join("calls.log");
        let mock_helm = dir.join("mock-helm");
        let script = format!(
            "#!/bin/sh\n\
echo \"$*\" >> '{}'\n\
if [ \"$1\" = \"version\" ]; then\n\
  echo \"v4.1.0+g000000\"\n\
  exit 0\n\
fi\n\
if [ \"$1\" = \"show\" ] && [ \"$2\" = \"all\" ]; then\n\
  printf 'apiVersion: v2\\nname: demo\\n---\\nreplicaCount: 1\\n---\\n# Demo\\n\\nHello\\n---\\n{{\"$schema\":\"https://json-schema.org/draft-07/schema#\",\"properties\":{{}}}}\\n'\n\
  exit 0\n\
fi\n\
exit 1\n",
            count_file.display()
        );
        std::fs::write(&mock_helm, script).expect("write mock helm");
        let mut perms = std::fs::metadata(&mock_helm).expect("stat").permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&mock_helm, perms).expect("chmod");

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        rt.block_on(async {
            let cli1 = HelmCli::with_binary(&mock_helm);
            let cli2 = HelmCli::with_binary(&mock_helm);
            assert_eq!(cli1.detect_major_version().await, Some(4));
            assert_eq!(cli2.detect_major_version().await, Some(4));

            let readme = cli1
                .show_chart_readme("oci://example.invalid/charts/demo", Some("1.0.0"))
                .await
                .expect("show_chart_readme");
            assert_eq!(readme.default_values_yaml, "replicaCount: 1");
            assert!(readme.readme_markdown.contains("# Demo"));
            assert!(readme.values_schema_json.is_some());
        });

        let calls = std::fs::read_to_string(&count_file).expect("read calls log");
        let lines: Vec<&str> = calls.lines().collect();
        let version_calls = lines.iter().filter(|l| l.starts_with("version ")).count();
        let show_calls = lines.iter().filter(|l| l.starts_with("show ")).count();
        assert_eq!(version_calls, 1, "calls: {lines:?}");
        assert_eq!(show_calls, 1, "calls: {lines:?}");
        assert!(lines.iter().any(|l| l.starts_with("show all ")));

        drop(std::fs::remove_dir_all(&dir));
    }
}

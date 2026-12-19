//! Safe local manifest renderer & live cluster drift engine (`F-06.9`).
//!
//! Inspects a local directory containing:
//! - a Helm chart (`Chart.yaml` / `Chart.yml`) → `helm template`
//! - a Kustomize overlay (`kustomization.yaml` / `kustomization.yml` / `Kustomization`) →
//!   `kustomize build`, falling back to `kubectl kustomize` when `kustomize` is not installed
//! - plain multi-document `.yaml` / `.yml` files
//!
//! All subprocess calls use explicit argument vectors via `command_no_window` (zero shell
//! invocation, zero shell injection). Rendered YAML documents are parsed with `serde-saphyr`,
//! volatile cluster-managed fields are stripped, and structured [`LocalDriftEntry`] diffs are
//! computed against live cluster manifests using `similar`.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::io::ErrorKind as IoErrorKind;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use clustivo_platform::process::{command_no_window, resolve_login_shell_path};
use clustivo_types::{LocalDriftEntry, LocalDriftStatus, LocalManifestSourceKind};
use serde_json::{Map, Value};

use crate::cli::{
    HelmChartOptions, HelmCli, HelmCliError, HelmCliScope, LocalManifestSource,
    build_kustomize_args, detect_local_manifest_source, parse_cli_warnings,
};
use crate::diff::format_unified_diff;

/// Maximum cumulative bytes read when loading plain YAML manifests from a local directory (`16 MiB`).
pub const MAX_LOCAL_DRIFT_YAML_BYTES: u64 = 16 * 1024 * 1024;

/// Volatile `metadata.*` keys stripped before local-vs-live drift comparison.
const VOLATILE_METADATA_FIELDS: &[&str] = &[
    "uid",
    "resourceVersion",
    "generation",
    "creationTimestamp",
    "managedFields",
    "selfLink",
    "deletionTimestamp",
    "deletionGracePeriodSeconds",
];

/// Volatile annotation keys stripped before local-vs-live drift comparison.
const VOLATILE_ANNOTATIONS: &[&str] = &[
    "deployment.kubernetes.io/revision",
    "kubectl.kubernetes.io/last-applied-configuration",
    "control-plane.alpha.kubernetes.io/leader",
    "autoscaling.alpha.kubernetes.io/current-metrics",
];

/// Well-known cluster-scoped Kubernetes kinds that must not inherit `default_namespace`.
const CLUSTER_SCOPED_KINDS: &[&str] = &[
    "Namespace",
    "Node",
    "PersistentVolume",
    "StorageClass",
    "ClusterRole",
    "ClusterRoleBinding",
    "CustomResourceDefinition",
    "MutatingWebhookConfiguration",
    "ValidatingWebhookConfiguration",
    "ValidatingAdmissionPolicy",
    "ValidatingAdmissionPolicyBinding",
    "IngressClass",
    "PriorityClass",
    "RuntimeClass",
    "APIService",
    "ClusterIssuer",
    "ClusterSecretStore",
    "NodePool",
    "NodeClaim",
    "EC2NodeClass",
];

/// Configuration for rendering a local manifest directory and diffing against live objects.
#[derive(Clone, Debug)]
pub struct LocalDriftOptions {
    pub helm_binary: PathBuf,
    /// Optional explicit `kustomize` executable. When `None`, tries `kustomize` then `kubectl kustomize`.
    pub kustomize_binary: Option<PathBuf>,
    pub kubectl_binary: PathBuf,
    pub release_name: String,
    pub scope: HelmCliScope,
    pub chart_opts: HelmChartOptions,
    pub include_cluster_only: bool,
}

impl Default for LocalDriftOptions {
    fn default() -> Self {
        Self {
            helm_binary: PathBuf::from("helm"),
            kustomize_binary: None,
            kubectl_binary: PathBuf::from("kubectl"),
            release_name: "local".to_owned(),
            scope: HelmCliScope::default(),
            chart_opts: HelmChartOptions::default(),
            include_cluster_only: true,
        }
    }
}

/// Complete drift diff report comparing a local manifest directory against live cluster state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalDriftReport {
    pub source_kind: LocalManifestSourceKind,
    pub source_dir: PathBuf,
    pub entries: Vec<LocalDriftEntry>,
    pub warnings: Vec<String>,
    pub in_sync_count: usize,
    pub drifted_count: usize,
    pub local_only_count: usize,
    pub cluster_only_count: usize,
    pub parse_error_count: usize,
}

/// Rendered local documents returned by [`render_local_manifests`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderedLocalManifests {
    pub source_kind: LocalManifestSourceKind,
    /// Pairs of `(source_file_or_label, yaml_content)`.
    pub documents: Vec<(String, String)>,
    pub warnings: Vec<String>,
}

/// Builds explicit argument vector for `kustomize build <dir>`.
#[must_use]
pub fn build_kustomize_build_args(dir: &Path) -> Vec<String> {
    vec!["build".to_owned(), dir.display().to_string()]
}

/// Renders a local directory (Helm chart, Kustomize overlay, or plain YAML files) safely without
/// shell execution and returns raw YAML document chunks with their source file labels (`F-06.9`).
pub async fn render_local_manifests(
    dir: &Path,
    opts: &LocalDriftOptions,
) -> Result<RenderedLocalManifests, HelmCliError> {
    let canonical_dir = validate_local_dir(dir)?;
    let source = detect_local_manifest_source(&canonical_dir)?;

    match source {
        LocalManifestSource::HelmChart(path) => {
            let cli = HelmCli::with_binary(&opts.helm_binary);
            let chart_str = path.display().to_string();
            let release = if opts.release_name.trim().is_empty() {
                "local"
            } else {
                opts.release_name.trim()
            };
            let res = cli
                .template_dry_run_result(&opts.scope, release, &chart_str, &opts.chart_opts)
                .await?;
            Ok(RenderedLocalManifests {
                source_kind: LocalManifestSourceKind::HelmChart,
                documents: vec![("Chart.yaml".to_owned(), res.rendered_yaml)],
                warnings: res.warnings,
            })
        }
        LocalManifestSource::KustomizeDir(path) => {
            let (stdout, stderr) = render_kustomize_dir(&path, opts).await?;
            let label = detect_kustomization_filename(&path);
            Ok(RenderedLocalManifests {
                source_kind: LocalManifestSourceKind::Kustomize,
                documents: vec![(label, stdout)],
                warnings: parse_cli_warnings(&stderr),
            })
        }
        LocalManifestSource::PlainYamlDir(path) => {
            let docs = read_plain_yaml_files(&path)?;
            Ok(RenderedLocalManifests {
                source_kind: LocalManifestSourceKind::RawYaml,
                documents: docs,
                warnings: Vec::new(),
            })
        }
    }
}

/// Renders a local directory and computes structured drift entries against `live_manifests` (`F-06.9`).
pub async fn diff_local_directory_against_cluster(
    dir: &Path,
    live_manifests: &[Value],
    opts: &LocalDriftOptions,
) -> Result<LocalDriftReport, HelmCliError> {
    let rendered = render_local_manifests(dir, opts).await?;
    let entries = compute_local_drift(
        rendered.source_kind,
        &rendered.documents,
        live_manifests,
        opts.scope.namespace.as_deref(),
        opts.include_cluster_only,
    );

    let mut report = LocalDriftReport {
        source_kind: rendered.source_kind,
        source_dir: dir.to_path_buf(),
        warnings: rendered.warnings,
        entries,
        ..LocalDriftReport::default()
    };

    for entry in &report.entries {
        match entry.status {
            LocalDriftStatus::InSync => report.in_sync_count += 1,
            LocalDriftStatus::Drifted => report.drifted_count += 1,
            LocalDriftStatus::LocalOnly => report.local_only_count += 1,
            LocalDriftStatus::ClusterOnly => report.cluster_only_count += 1,
            LocalDriftStatus::ParseError => report.parse_error_count += 1,
        }
    }

    Ok(report)
}

/// Pure function that parses rendered local YAML documents, strips volatile cluster fields, and
/// computes structured [`LocalDriftEntry`] records against live cluster manifest JSON objects.
#[must_use]
pub fn compute_local_drift(
    source_kind: LocalManifestSourceKind,
    local_docs: &[(String, String)],
    live_manifests: &[Value],
    default_namespace: Option<&str>,
    include_cluster_only: bool,
) -> Vec<LocalDriftEntry> {
    let mut local_index: BTreeMap<DriftKey, (String, Value)> = BTreeMap::new();
    let mut entries = Vec::new();

    for (source_file, raw_yaml) in local_docs {
        match parse_yaml_documents(raw_yaml) {
            Ok(values) => {
                for doc in values {
                    let key = manifest_drift_key(&doc, default_namespace);
                    if key.kind.is_empty() && key.name.is_empty() {
                        continue;
                    }
                    let mut stripped = strip_volatile_manifest_fields(&doc);
                    apply_effective_namespace(&mut stripped, key.namespace.as_deref());
                    let stripped = canonicalize_manifest_json(&stripped);
                    local_index.insert(key, (source_file.clone(), stripped));
                }
            }
            Err(err) => {
                entries.push(LocalDriftEntry {
                    api_version: String::new(),
                    kind: "Manifest".to_owned(),
                    namespace: None,
                    name: source_file.clone(),
                    status: LocalDriftStatus::ParseError,
                    source_kind,
                    source_file: source_file.clone(),
                    local_yaml: raw_yaml.clone(),
                    live_yaml: None,
                    summary: format!("Failed to parse YAML in `{source_file}`: {err}"),
                });
            }
        }
    }

    let mut live_index: BTreeMap<DriftKey, Value> = BTreeMap::new();
    for live in live_manifests {
        if live.is_null() {
            continue;
        }
        let key = manifest_drift_key(live, default_namespace);
        if key.kind.is_empty() && key.name.is_empty() {
            continue;
        }
        let mut stripped = strip_volatile_manifest_fields(live);
        apply_effective_namespace(&mut stripped, key.namespace.as_deref());
        live_index.insert(key, canonicalize_manifest_json(&stripped));
    }

    let mut all_keys: BTreeSet<&DriftKey> = BTreeSet::new();
    all_keys.extend(local_index.keys());
    if include_cluster_only {
        all_keys.extend(live_index.keys());
    }

    for key in all_keys {
        match (local_index.get(key), live_index.get(key)) {
            (Some((source_file, local_val)), Some(live_val)) => {
                let local_yaml = render_canonical_manifest_yaml(local_val);
                let live_yaml = render_canonical_manifest_yaml(live_val);
                if local_val == live_val {
                    entries.push(LocalDriftEntry {
                        api_version: key.api_version.clone(),
                        kind: key.kind.clone(),
                        namespace: key.namespace.clone(),
                        name: key.name.clone(),
                        status: LocalDriftStatus::InSync,
                        source_kind,
                        source_file: source_file.clone(),
                        local_yaml,
                        live_yaml: Some(live_yaml),
                        summary: "In sync with live cluster".to_owned(),
                    });
                } else {
                    let unified = format_drift_unified_diff(&live_yaml, &local_yaml);
                    entries.push(LocalDriftEntry {
                        api_version: key.api_version.clone(),
                        kind: key.kind.clone(),
                        namespace: key.namespace.clone(),
                        name: key.name.clone(),
                        status: LocalDriftStatus::Drifted,
                        source_kind,
                        source_file: source_file.clone(),
                        local_yaml,
                        live_yaml: Some(live_yaml),
                        summary: unified,
                    });
                }
            }
            (Some((source_file, local_val)), None) => {
                let local_yaml = render_canonical_manifest_yaml(local_val);
                entries.push(LocalDriftEntry {
                    api_version: key.api_version.clone(),
                    kind: key.kind.clone(),
                    namespace: key.namespace.clone(),
                    name: key.name.clone(),
                    status: LocalDriftStatus::LocalOnly,
                    source_kind,
                    source_file: source_file.clone(),
                    local_yaml,
                    live_yaml: None,
                    summary: "Present locally only (not found in live cluster)".to_owned(),
                });
            }
            (None, Some(live_val)) => {
                if include_cluster_only {
                    let live_yaml = render_canonical_manifest_yaml(live_val);
                    entries.push(LocalDriftEntry {
                        api_version: key.api_version.clone(),
                        kind: key.kind.clone(),
                        namespace: key.namespace.clone(),
                        name: key.name.clone(),
                        status: LocalDriftStatus::ClusterOnly,
                        source_kind,
                        source_file: String::new(),
                        local_yaml: String::new(),
                        live_yaml: Some(live_yaml),
                        summary: "Present in live cluster only (absent from local manifests)"
                            .to_owned(),
                    });
                }
            }
            (None, None) => {}
        }
    }

    entries
}

/// Parses one or more YAML documents (separated by `---`) into JSON [`Value`]s, omitting null
/// comment-only documents and expanding `kind: List` objects into individual items.
pub fn parse_yaml_documents(yaml: &str) -> Result<Vec<Value>, String> {
    let trimmed = yaml.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let raw_docs: Vec<Value> =
        serde_saphyr::from_str_multiple(trimmed).map_err(|err| err.to_string())?;
    let mut out = Vec::new();
    for doc in raw_docs {
        if doc.is_null() {
            continue;
        }
        if doc.get("kind").and_then(Value::as_str) == Some("List")
            && let Some(items) = doc.get("items").and_then(Value::as_array)
        {
            for item in items {
                if !item.is_null() {
                    out.push(item.clone());
                }
            }
        } else {
            out.push(doc);
        }
    }
    Ok(out)
}

/// Strips volatile cluster-managed fields (`status`, `uid`, `resourceVersion`, `generation`,
/// `creationTimestamp`, `managedFields`, `last-applied-configuration`, non-headless `clusterIP`)
/// and canonicalizes object key ordering for deterministic drift diffing.
#[must_use]
pub fn strip_volatile_manifest_fields(value: &Value) -> Value {
    let mut cloned = value.clone();
    if let Value::Object(ref mut root) = cloned {
        let is_service = root
            .get("kind")
            .and_then(Value::as_str)
            .is_some_and(|k| k == "Service");

        root.remove("status");

        if let Some(Value::Object(meta)) = root.get_mut("metadata") {
            for field in VOLATILE_METADATA_FIELDS {
                meta.remove(*field);
            }
            if let Some(Value::Object(anns)) = meta.get_mut("annotations") {
                for ann in VOLATILE_ANNOTATIONS {
                    anns.remove(*ann);
                }
                if anns.is_empty() {
                    meta.remove("annotations");
                }
            }
            if let Some(Value::Object(lbls)) = meta.get("labels")
                && lbls.is_empty()
            {
                meta.remove("labels");
            }
        }

        if is_service && let Some(Value::Object(spec)) = root.get_mut("spec") {
            let is_headless = spec.get("clusterIP").and_then(Value::as_str) == Some("None");
            if !is_headless {
                spec.remove("clusterIP");
                spec.remove("clusterIPs");
            }
        }
    }
    canonicalize_manifest_json(&cloned)
}

/// Recursively sorts JSON object keys so semantically identical manifests serialize identically.
#[must_use]
pub fn canonicalize_manifest_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted: BTreeMap<&String, &Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k, v);
            }
            let mut out = Map::new();
            for (k, v) in sorted {
                out.insert(k.clone(), canonicalize_manifest_json(v));
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_manifest_json).collect()),
        other => other.clone(),
    }
}

/// Formats a unified diff between canonical live and local YAML strings using `similar`.
#[must_use]
pub fn format_drift_unified_diff(live_yaml: &str, local_yaml: &str) -> String {
    format_unified_diff("live", "local", live_yaml, local_yaml, 3)
}

fn render_canonical_manifest_yaml(value: &Value) -> String {
    serde_saphyr::to_string(value)
        .unwrap_or_else(|_| serde_json::to_string_pretty(value).unwrap_or_default())
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct DriftKey {
    api_version: String,
    kind: String,
    namespace: Option<String>,
    name: String,
}

fn manifest_drift_key(value: &Value, default_namespace: Option<&str>) -> DriftKey {
    let api_version = value
        .get("apiVersion")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let kind = value
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let name = value
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let explicit_ns = value
        .pointer("/metadata/namespace")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let namespace = if is_cluster_scoped_kind(&kind) {
        None
    } else {
        explicit_ns.or_else(|| {
            default_namespace
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        })
    };

    DriftKey {
        api_version,
        kind,
        namespace,
        name,
    }
}

fn is_cluster_scoped_kind(kind: &str) -> bool {
    CLUSTER_SCOPED_KINDS.contains(&kind)
}

fn apply_effective_namespace(value: &mut Value, effective_ns: Option<&str>) {
    let Some(ns) = effective_ns.filter(|s| !s.is_empty()) else {
        return;
    };
    if let Value::Object(root) = value {
        let meta = root
            .entry("metadata".to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Value::Object(meta_map) = meta {
            let needs_ns = meta_map
                .get("namespace")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty);
            if needs_ns {
                meta_map.insert("namespace".to_owned(), Value::String(ns.to_owned()));
            }
        }
    }
}

fn validate_local_dir(dir: &Path) -> Result<PathBuf, HelmCliError> {
    let raw = dir.as_os_str().to_string_lossy();
    if raw.trim().is_empty() {
        return Err(HelmCliError::Io {
            message: "local manifest directory path cannot be empty".to_owned(),
        });
    }
    if raw.contains('\0') {
        return Err(HelmCliError::Io {
            message: "local manifest directory path contains a NUL byte".to_owned(),
        });
    }
    if !dir.exists() {
        return Err(HelmCliError::Io {
            message: format!(
                "local manifest directory `{}` does not exist",
                dir.display()
            ),
        });
    }
    if !dir.is_dir() {
        return Err(HelmCliError::Io {
            message: format!("path `{}` is not a directory", dir.display()),
        });
    }
    std::fs::canonicalize(dir).map_err(|err| HelmCliError::Io {
        message: format!(
            "failed to canonicalize local manifest directory `{}`: {err}",
            dir.display()
        ),
    })
}

fn detect_kustomization_filename(dir: &Path) -> String {
    for candidate in ["kustomization.yaml", "kustomization.yml", "Kustomization"] {
        if dir.join(candidate).is_file() {
            return candidate.to_owned();
        }
    }
    "kustomization.yaml".to_owned()
}

async fn render_kustomize_dir(
    dir: &Path,
    opts: &LocalDriftOptions,
) -> Result<(String, String), HelmCliError> {
    if let Some(custom_bin) = &opts.kustomize_binary {
        let args = build_kustomize_build_args(dir);
        return run_external_binary(custom_bin.as_os_str(), &args).await;
    }

    // Prefer standalone `kustomize build`, falling back to `kubectl kustomize` when absent.
    let kustomize_args = build_kustomize_build_args(dir);
    match run_external_binary(OsStr::new("kustomize"), &kustomize_args).await {
        Ok(out) => Ok(out),
        Err(HelmCliError::NotInstalled { .. }) => {
            let kubectl_args = build_kustomize_args(dir);
            run_external_binary(opts.kubectl_binary.as_os_str(), &kubectl_args).await
        }
        Err(err) => Err(err),
    }
}

async fn run_external_binary(
    binary: &OsStr,
    args: &[String],
) -> Result<(String, String), HelmCliError> {
    let mut cmd = command_no_window(binary);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::null());

    if cfg!(target_os = "macos")
        && let Some(path) = resolve_login_shell_path().await
    {
        cmd.env("PATH", path);
    }

    let output = cmd.output().await.map_err(|err| {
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

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();

    if !output.status.success() {
        return Err(HelmCliError::CommandFailed {
            args: args.to_vec(),
            exit_code: output.status.code(),
            stderr,
        });
    }

    Ok((stdout, stderr))
}

fn read_plain_yaml_files(canonical_dir: &Path) -> Result<Vec<(String, String)>, HelmCliError> {
    let entries = std::fs::read_dir(canonical_dir).map_err(|err| HelmCliError::Io {
        message: format!(
            "failed reading directory `{}`: {err}",
            canonical_dir.display()
        ),
    })?;

    let mut files = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| HelmCliError::Io {
            message: err.to_string(),
        })?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(ext) = path.extension().and_then(OsStr::to_str) else {
            continue;
        };
        if !ext.eq_ignore_ascii_case("yaml") && !ext.eq_ignore_ascii_case("yml") {
            continue;
        }
        // Prevent symlink escape outside the validated directory.
        let canonical_file = std::fs::canonicalize(&path).map_err(|err| HelmCliError::Io {
            message: format!("failed resolving `{}`: {err}", path.display()),
        })?;
        if !canonical_file.starts_with(canonical_dir) {
            return Err(HelmCliError::Io {
                message: format!(
                    "refusing to read manifest `{}` outside directory `{}`",
                    path.display(),
                    canonical_dir.display()
                ),
            });
        }
        files.push((path, canonical_file));
    }

    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out = Vec::with_capacity(files.len());
    let mut total_bytes: u64 = 0;

    for (display_path, canonical_file) in files {
        let meta = std::fs::metadata(&canonical_file).map_err(|err| HelmCliError::Io {
            message: err.to_string(),
        })?;
        total_bytes = total_bytes.saturating_add(meta.len());
        if total_bytes > MAX_LOCAL_DRIFT_YAML_BYTES {
            return Err(HelmCliError::Io {
                message: format!(
                    "local YAML directory exceeds maximum size limit of {MAX_LOCAL_DRIFT_YAML_BYTES} bytes"
                ),
            });
        }
        let content = std::fs::read_to_string(&canonical_file).map_err(|err| HelmCliError::Io {
            message: format!("failed reading `{}`: {err}", display_path.display()),
        })?;
        let rel = display_path
            .strip_prefix(canonical_dir)
            .unwrap_or(&display_path)
            .display()
            .to_string();
        out.push((rel, content));
    }

    Ok(out)
}

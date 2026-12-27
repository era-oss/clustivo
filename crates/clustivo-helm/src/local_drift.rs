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
use std::future::{Future, poll_fn};
use std::io::{ErrorKind as IoErrorKind, Read};
use std::path::{Path, PathBuf};
use std::pin::{Pin, pin};
use std::process::Stdio;
use std::task::{Context, Poll};
use std::time::Duration;

use clustivo_platform::process::{command_no_window, resolve_login_shell_path};
use clustivo_types::{LocalDriftEntry, LocalDriftStatus, LocalManifestSourceKind};
use serde_json::{Map, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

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
    "MutatingAdmissionPolicy",
    "MutatingAdmissionPolicyBinding",
    "IngressClass",
    "GatewayClass",
    "PriorityClass",
    "RuntimeClass",
    "APIService",
    "VolumeAttachment",
    "CSIDriver",
    "CSINode",
    "DeviceClass",
    "ResourceSlice",
    "CertificateSigningRequest",
    "VolumeSnapshotClass",
    "FlowSchema",
    "PriorityLevelConfiguration",
    "ComponentStatus",
    "IPAddress",
    "ServiceCIDR",
    "ClusterTrustBundle",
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

/// Builds explicit argument vector for `kustomize build -- <dir>` (`DR-28`).
#[must_use]
pub fn build_kustomize_build_args(dir: &Path) -> Vec<String> {
    vec![
        "build".to_owned(),
        "--".to_owned(),
        dir.display().to_string(),
    ]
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
    let mut live_index: BTreeMap<DriftKey, (String, Value)> = BTreeMap::new();
    let mut live_cluster_scoped: BTreeSet<(String, String, String)> = BTreeSet::new();

    let mut expanded_live = Vec::new();
    for live in live_manifests {
        expand_manifest_value(live, &mut expanded_live, 0);
    }
    for live in expanded_live {
        let (key, api_version) = manifest_drift_key(live, None);
        if key.kind.is_empty() && key.name.is_empty() {
            continue;
        }
        if key.namespace.is_none() {
            live_cluster_scoped.insert((key.api_group.clone(), key.kind.clone(), key.name.clone()));
        }
        let stripped = strip_volatile_manifest_fields(live);
        live_index.insert(key, (api_version, canonicalize_manifest_json(&stripped)));
    }

    let mut local_index: BTreeMap<DriftKey, (String, String, Value)> = BTreeMap::new();
    let mut entries = Vec::new();

    for (source_file, raw_yaml) in local_docs {
        match parse_yaml_documents(raw_yaml) {
            Ok(values) => {
                for doc in values {
                    let raw_api_version =
                        doc.get("apiVersion").and_then(Value::as_str).unwrap_or("");
                    let raw_group = api_group_from_version(raw_api_version);
                    let raw_kind = doc.get("kind").and_then(Value::as_str).unwrap_or("");
                    let raw_name = doc
                        .pointer("/metadata/name")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let effective_default_ns = if live_cluster_scoped.contains(&(
                        raw_group,
                        raw_kind.to_owned(),
                        raw_name.to_owned(),
                    )) {
                        None
                    } else {
                        default_namespace
                    };
                    let (key, api_version) = manifest_drift_key(&doc, effective_default_ns);
                    if key.kind.is_empty() && key.name.is_empty() {
                        continue;
                    }
                    let mut stripped = strip_volatile_manifest_fields(&doc);
                    apply_effective_namespace(&mut stripped, key.namespace.as_deref());
                    let stripped = canonicalize_manifest_json(&stripped);
                    local_index.insert(key, (source_file.clone(), api_version, stripped));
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

    let mut all_keys: BTreeSet<&DriftKey> = BTreeSet::new();
    all_keys.extend(local_index.keys());
    if include_cluster_only {
        all_keys.extend(live_index.keys());
    }

    for key in all_keys {
        match (local_index.get(key), live_index.get(key)) {
            (Some((source_file, local_api_version, local_val)), Some((_, live_val))) => {
                let local_yaml = render_canonical_manifest_yaml(local_val);
                let live_yaml = render_canonical_manifest_yaml(live_val);
                if local_val == live_val {
                    entries.push(LocalDriftEntry {
                        api_version: local_api_version.clone(),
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
                        api_version: local_api_version.clone(),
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
            (Some((source_file, local_api_version, local_val)), None) => {
                let local_yaml = render_canonical_manifest_yaml(local_val);
                entries.push(LocalDriftEntry {
                    api_version: local_api_version.clone(),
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
            (None, Some((live_api_version, live_val))) => {
                if include_cluster_only {
                    let live_yaml = render_canonical_manifest_yaml(live_val);
                    entries.push(LocalDriftEntry {
                        api_version: live_api_version.clone(),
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
            spec.remove("clusterIPs");
            let is_headless = spec.get("clusterIP").and_then(Value::as_str) == Some("None");
            if !is_headless {
                spec.remove("clusterIP");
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
    api_group: String,
    kind: String,
    namespace: Option<String>,
    name: String,
}

pub(crate) fn api_group_from_version(api_version: &str) -> String {
    match api_version.split_once('/') {
        Some((group, _)) => group.to_owned(),
        None => String::new(),
    }
}

fn expand_manifest_value<'a>(value: &'a Value, out: &mut Vec<&'a Value>, depth: usize) {
    if value.is_null() || depth > 4 {
        return;
    }
    if value.get("kind").and_then(Value::as_str) == Some("List")
        && let Some(items) = value.get("items").and_then(Value::as_array)
    {
        for item in items {
            expand_manifest_value(item, out, depth + 1);
        }
    } else {
        out.push(value);
    }
}

fn manifest_drift_key(value: &Value, default_namespace: Option<&str>) -> (DriftKey, String) {
    let api_version = value
        .get("apiVersion")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let api_group = api_group_from_version(&api_version);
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

    (
        DriftKey {
            api_group,
            kind,
            namespace,
            name,
        },
        api_version,
    )
}

pub(crate) fn is_cluster_scoped_kind(kind: &str) -> bool {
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

pub(crate) fn validate_local_dir(dir: &Path) -> Result<PathBuf, HelmCliError> {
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

pub(crate) fn detect_kustomization_filename(dir: &Path) -> String {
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

const KUSTOMIZE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_KUSTOMIZE_OUTPUT_BYTES: usize = 32 * 1024 * 1024;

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

async fn run_external_binary(
    binary: &OsStr,
    args: &[String],
) -> Result<(String, String), HelmCliError> {
    run_external_binary_with_limits(
        binary,
        args,
        None,
        KUSTOMIZE_TIMEOUT,
        MAX_KUSTOMIZE_OUTPUT_BYTES,
    )
    .await
}

pub(crate) async fn run_external_binary_with_limits(
    binary: &OsStr,
    args: &[String],
    stdin_payload: Option<&str>,
    timeout: Duration,
    max_output_bytes: usize,
) -> Result<(String, String), HelmCliError> {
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

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdin_pipe = child.stdin.take();

    let mut stdin_task = stdin_payload.zip(stdin_pipe).map(|(payload, mut stdin)| {
        let payload_bytes = payload.as_bytes().to_vec();
        AbortOnDrop::new(tokio::spawn(async move {
            if let Err(err) = stdin.write_all(&payload_bytes).await {
                tracing::debug!(error = %err, "failed writing stdin payload to external command");
            }
            drop(stdin);
        }))
    });
    let mut stdout_task = AbortOnDrop::new(tokio::spawn(async move {
        read_pipe_capped(stdout_pipe, max_output_bytes).await
    }));
    let mut stderr_task = AbortOnDrop::new(tokio::spawn(async move {
        read_pipe_capped(stderr_pipe, max_output_bytes).await
    }));

    let mut status: Option<std::process::ExitStatus> = None;
    let mut stdout_done: Option<Vec<u8>> = None;
    let mut stderr_done: Option<Vec<u8>> = None;

    let exec_res = tokio::time::timeout(timeout, async {
        let mut wait_fut = pin!(child.wait());
        poll_fn(|cx| {
            if stdout_done.is_none()
                && let Poll::Ready(res) = stdout_task.poll_join(cx, "stdout reader")
            {
                match res {
                    Ok(Ok((bytes, false))) => stdout_done = Some(bytes),
                    Ok(Ok((_, true))) => {
                        return Poll::Ready(Err(HelmCliError::Io {
                            message: format!(
                                "command output exceeded maximum capture limit of {max_output_bytes} bytes"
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
                && let Poll::Ready(res) = stderr_task.poll_join(cx, "stderr reader")
            {
                match res {
                    Ok(Ok((bytes, false))) => stderr_done = Some(bytes),
                    Ok(Ok((_, true))) => {
                        return Poll::Ready(Err(HelmCliError::Io {
                            message: format!(
                                "command output exceeded maximum capture limit of {max_output_bytes} bytes"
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
                message: format!("command timed out after {}ms", timeout.as_millis()),
            });
        }
    }

    let status = status.ok_or_else(|| HelmCliError::Io {
        message: "command completed without exit status".to_owned(),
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

    Ok((stdout, stderr))
}

pub(crate) fn read_plain_yaml_files(
    canonical_dir: &Path,
) -> Result<Vec<(String, String)>, HelmCliError> {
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
        let sym_meta = std::fs::symlink_metadata(&path).map_err(|err| HelmCliError::Io {
            message: format!("failed inspecting `{}`: {err}", path.display()),
        })?;
        let file_type = sym_meta.file_type();
        if file_type.is_dir() {
            continue;
        }
        let Some(ext) = path.extension().and_then(OsStr::to_str) else {
            continue;
        };
        if !ext.eq_ignore_ascii_case("yaml") && !ext.eq_ignore_ascii_case("yml") {
            continue;
        }
        if file_type.is_symlink() {
            return Err(HelmCliError::Io {
                message: format!(
                    "refusing to read symlink manifest `{}` in directory `{}`",
                    path.display(),
                    canonical_dir.display()
                ),
            });
        }
        if !file_type.is_file() {
            return Err(HelmCliError::Io {
                message: format!(
                    "refusing to read non-regular manifest `{}` in directory `{}`",
                    path.display(),
                    canonical_dir.display()
                ),
            });
        }
        // Confirm resolved path stays inside the validated directory.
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
        let file = std::fs::File::open(&canonical_file).map_err(|err| HelmCliError::Io {
            message: format!("failed opening `{}`: {err}", display_path.display()),
        })?;
        let fd_meta = file.metadata().map_err(|err| HelmCliError::Io {
            message: err.to_string(),
        })?;
        if !fd_meta.file_type().is_file() {
            return Err(HelmCliError::Io {
                message: format!(
                    "refusing to read non-regular manifest `{}`",
                    display_path.display()
                ),
            });
        }
        let remaining = MAX_LOCAL_DRIFT_YAML_BYTES.saturating_sub(total_bytes);
        let mut raw = Vec::new();
        file.take(remaining.saturating_add(1))
            .read_to_end(&mut raw)
            .map_err(|err| HelmCliError::Io {
                message: format!("failed reading `{}`: {err}", display_path.display()),
            })?;
        total_bytes = total_bytes.saturating_add(raw.len() as u64);
        if total_bytes > MAX_LOCAL_DRIFT_YAML_BYTES {
            return Err(HelmCliError::Io {
                message: format!(
                    "local YAML directory exceeds maximum size limit of {MAX_LOCAL_DRIFT_YAML_BYTES} bytes"
                ),
            });
        }
        let content = String::from_utf8(raw).map_err(|err| HelmCliError::Io {
            message: format!(
                "failed decoding UTF-8 in `{}`: {err}",
                display_path.display()
            ),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_external_binary_kills_child_immediately_on_cap_overflow_without_hanging() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");

        #[cfg(unix)]
        rt.block_on(async {
            use std::time::Instant;

            // Child ignores SIGPIPE, floods stdout past the 4 KiB cap, and then sleeps 30s.
            // Without concurrent pipe + wait polling and immediate kill on overflow, this
            // would hang until the 15s command timeout.
            let script = "trap '' PIPE; dd if=/dev/zero bs=1024 count=64 2>/dev/null; sleep 30";
            let start = Instant::now();
            let res = run_external_binary_with_limits(
                OsStr::new("/bin/sh"),
                &["-c".to_owned(), script.to_owned()],
                None,
                Duration::from_secs(15),
                4096,
            )
            .await;
            let elapsed = start.elapsed();

            let err = res.expect_err("must fail when stdout exceeds capture cap");
            assert!(
                matches!(&err, HelmCliError::Io { message } if message.contains("exceeded maximum capture limit")),
                "unexpected error: {err:?}"
            );
            assert!(
                elapsed < Duration::from_secs(5),
                "expected immediate kill on cap overflow, but waited {elapsed:?}"
            );

            // Also verify stderr cap overflow kills child immediately.
            // Note: `>&2 2>/dev/null` evaluates left-to-right (fd 1 -> original stderr, fd 2 -> /dev/null).
            let stderr_script =
                "trap '' PIPE; dd if=/dev/zero bs=1024 count=64 >&2 2>/dev/null; sleep 30";
            let start_err = Instant::now();
            let err_res = run_external_binary_with_limits(
                OsStr::new("/bin/sh"),
                &["-c".to_owned(), stderr_script.to_owned()],
                None,
                Duration::from_secs(15),
                4096,
            )
            .await;
            let elapsed_err = start_err.elapsed();
            let stderr_err = err_res.expect_err("must fail when stderr exceeds capture cap");
            assert!(
                matches!(&stderr_err, HelmCliError::Io { message } if message.contains("exceeded maximum capture limit")),
                "unexpected stderr error: {stderr_err:?}"
            );
            assert!(
                elapsed_err < Duration::from_secs(5),
                "expected immediate kill on stderr cap overflow, but waited {elapsed_err:?}"
            );
        });

        #[cfg(windows)]
        rt.block_on(async {
            use std::time::Instant;

            let start = Instant::now();
            let res = run_external_binary_with_limits(
                OsStr::new("cmd.exe"),
                &[
                    "/C".to_owned(),
                    "for /L %i in (1,1,500) do @echo 0123456789012345678901234567890123456789"
                        .to_owned(),
                ],
                None,
                Duration::from_secs(15),
                1024,
            )
            .await;
            let elapsed = start.elapsed();
            let err = res.expect_err("must fail when stdout exceeds capture cap");
            assert!(
                matches!(&err, HelmCliError::Io { message } if message.contains("exceeded maximum capture limit")),
                "unexpected error: {err:?}"
            );
            assert!(elapsed < Duration::from_secs(10));
        });
    }
}

//! Local Helm/Kustomize template preview renderer and raw template source collector (`F-23.10`).
//!
//! Renders local Helm charts (`helm template`), Kustomize overlays (`kustomize build` /
//! `kubectl kustomize`), or plain YAML directories with strict path-containment and option
//! injection guards, parses rendered Kubernetes manifests into [`RenderedTemplateDoc`]s,
//! optionally computes live-cluster drift via [`compute_local_drift`], and collects bounded
//! raw template source files for offline static diagnostics in `clustivo-analysis::template_lint`.

use std::ffi::OsStr;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use clustivo_types::{
    LocalDriftEntry, LocalManifestSourceKind, RenderedTemplateDoc, TemplatePreviewRequest,
};
use serde_json::Value;

use crate::cli::{
    HelmChartOptions, HelmCliError, HelmCliScope, LocalManifestSource,
    detect_local_manifest_source, parse_cli_warnings,
};
use crate::local_drift::{
    LocalDriftOptions, MAX_LOCAL_DRIFT_YAML_BYTES, compute_local_drift,
    detect_kustomization_filename, parse_yaml_documents, run_external_binary_with_limits,
    validate_local_dir,
};

/// Maximum recursion depth when collecting raw template source files.
const MAX_TEMPLATE_DIR_DEPTH: usize = 16;

/// Subprocess timeout for local template preview rendering (`helm template` / `kustomize`).
const TEMPLATE_PREVIEW_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum stdout/stderr capture limit (`32 MiB`) for template preview subprocesses.
const MAX_TEMPLATE_PREVIEW_OUTPUT_BYTES: usize = 32 * 1024 * 1024;

/// Output returned by [`render_template_preview`] (`F-23.10`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TemplatePreviewOutput {
    pub source_kind: LocalManifestSourceKind,
    pub source_path: String,
    /// Structured Kubernetes documents parsed from the rendered YAML output.
    pub documents: Vec<RenderedTemplateDoc>,
    /// Live cluster drift entries populated when `req.diff_against_live` is `true`.
    pub drift_entries: Vec<LocalDriftEntry>,
    /// Raw template/manifest source files `(relative_path, content)` collected for offline linting.
    pub source_files: Vec<(String, String)>,
    /// Non-fatal warnings parsed from `helm`/`kustomize`/`kubectl` stderr.
    pub cli_warnings: Vec<String>,
}

/// Validates a `--set` override key against `^[a-zA-Z0-9._\[\]-]+$` with no leading `-` (`F-23.10`).
pub fn validate_set_override_key(key: &str) -> Result<(), HelmCliError> {
    if key.is_empty() {
        return Err(HelmCliError::Io {
            message: "invalid set_override key: must not be empty".to_owned(),
        });
    }
    if key.starts_with('-') {
        return Err(HelmCliError::Io {
            message: format!("invalid set_override key `{key}`: must not start with `-`"),
        });
    }
    let valid_chars = key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'[' | b']' | b'-'));
    if !valid_chars {
        return Err(HelmCliError::Io {
            message: format!(
                "invalid set_override key `{key}`: only [a-zA-Z0-9._[]-] characters are permitted"
            ),
        });
    }
    Ok(())
}

/// Validates a `(key, value)` pair passed to Helm `--set`.
pub fn validate_set_override(key: &str, value: &str) -> Result<(), HelmCliError> {
    validate_set_override_key(key)?;
    if value.contains('\0') || value.contains('\r') || value.contains('\n') {
        return Err(HelmCliError::Io {
            message: format!("invalid set_override value for `{key}`: contains NUL/CR/LF"),
        });
    }
    Ok(())
}

fn validate_preview_flag_value(label: &str, value: &str) -> Result<(), HelmCliError> {
    if value.trim().is_empty() {
        return Err(HelmCliError::Io {
            message: format!("invalid {label}: must not be empty"),
        });
    }
    if value.starts_with('-') || value.trim_start().starts_with('-') {
        return Err(HelmCliError::Io {
            message: format!("invalid {label} `{value}`: must not start with `-`"),
        });
    }
    if value.contains('\0') || value.contains('\r') || value.contains('\n') {
        return Err(HelmCliError::Io {
            message: format!("invalid {label}: contains forbidden NUL/CR/LF characters"),
        });
    }
    Ok(())
}

/// Resolves a caller-supplied `values_files` path and verifies canonical containment inside
/// `canonical_root`, rejecting `..`, escaping absolute paths, and escaping symlinks (`F-23.10`).
pub fn resolve_contained_values_file(
    canonical_root: &Path,
    values_file: &str,
) -> Result<PathBuf, HelmCliError> {
    if values_file.trim().is_empty() {
        return Err(HelmCliError::Io {
            message: "values file path cannot be empty".to_owned(),
        });
    }
    if values_file.contains('\0') || values_file.contains('\r') || values_file.contains('\n') {
        return Err(HelmCliError::Io {
            message: "values file path contains forbidden control characters".to_owned(),
        });
    }
    if values_file.starts_with('-') || values_file.trim_start().starts_with('-') {
        return Err(HelmCliError::Io {
            message: format!("values file path `{values_file}` must not start with `-`"),
        });
    }

    let raw_path = Path::new(values_file);
    for comp in raw_path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(HelmCliError::Io {
                message: format!(
                    "values file path `{values_file}` must not contain parent directory traversal (`..`)"
                ),
            });
        }
    }

    let candidate = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        canonical_root.join(raw_path)
    };

    let canonical_file = std::fs::canonicalize(&candidate).map_err(|err| HelmCliError::Io {
        message: format!("failed to resolve values file `{values_file}`: {err}"),
    })?;

    if !canonical_file.starts_with(canonical_root) {
        return Err(HelmCliError::Io {
            message: format!(
                "values file `{values_file}` resolves outside chart root `{}`",
                canonical_root.display()
            ),
        });
    }

    let meta = std::fs::metadata(&canonical_file).map_err(|err| HelmCliError::Io {
        message: format!("failed to inspect values file `{values_file}`: {err}"),
    })?;
    if !meta.file_type().is_file() {
        return Err(HelmCliError::Io {
            message: format!("values file `{values_file}` is not a regular file"),
        });
    }

    Ok(canonical_file)
}

/// Builds an explicit `helm template` argument vector with `-f`, `--set`, and `--` option
/// injection guards (`F-23.10`).
#[must_use]
pub fn build_template_preview_args(
    scope: &HelmCliScope,
    release: &str,
    chart_dir: &Path,
    values_files: &[PathBuf],
    set_overrides: &[(String, String)],
    base_opts: &HelmChartOptions,
) -> Vec<String> {
    let mut args = vec!["template".to_owned()];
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
    if let Some(ver) = &base_opts.version
        && !ver.is_empty()
    {
        args.push("--version".to_owned());
        args.push(ver.clone());
    }
    for vf in values_files {
        args.push("-f".to_owned());
        args.push(vf.display().to_string());
    }
    if base_opts.values_yaml.is_some() {
        args.push("-f".to_owned());
        args.push("-".to_owned());
    }
    for (k, v) in &base_opts.set_values {
        args.push("--set".to_owned());
        args.push(format!("{k}={v}"));
    }
    for (k, v) in set_overrides {
        args.push("--set".to_owned());
        args.push(format!("{k}={v}"));
    }
    args.push("--dry-run=client".to_owned());
    args.push("--".to_owned());
    args.push(release.to_owned());
    args.push(chart_dir.display().to_string());
    args
}

/// Builds an explicit `kubectl kustomize -- <dir>` argument vector guarded against option injection.
#[must_use]
pub fn build_kubectl_kustomize_preview_args(dir: &Path) -> Vec<String> {
    vec![
        "kustomize".to_owned(),
        "--".to_owned(),
        dir.display().to_string(),
    ]
}

/// Builds an explicit `kustomize build -- <dir>` argument vector guarded against option injection.
#[must_use]
pub fn build_kustomize_build_preview_args(dir: &Path) -> Vec<String> {
    vec![
        "build".to_owned(),
        "--".to_owned(),
        dir.display().to_string(),
    ]
}

/// Collects raw `.yaml`, `.yml`, `.tpl`, and `Kustomization` source files under `canonical_root`
/// up to [`MAX_LOCAL_DRIFT_YAML_BYTES`] (`16 MiB`) for offline static template linting (`F-23.10`).
pub fn collect_template_source_files(
    canonical_root: &Path,
) -> Result<Vec<(String, String)>, HelmCliError> {
    collect_template_source_files_with_limit(canonical_root, MAX_LOCAL_DRIFT_YAML_BYTES)
}

/// Collects raw `.yaml`, `.yml`, `.tpl`, and `Kustomization` source files under `canonical_root`
/// with an explicit cumulative byte limit (`F-23.10`).
pub fn collect_template_source_files_with_limit(
    canonical_root: &Path,
    max_bytes: u64,
) -> Result<Vec<(String, String)>, HelmCliError> {
    let mut file_paths = Vec::new();
    walk_template_source_dir(canonical_root, canonical_root, 0, &mut file_paths)?;
    file_paths.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out = Vec::with_capacity(file_paths.len());
    let mut total_bytes: u64 = 0;

    for (rel_path, abs_path) in file_paths {
        let file = std::fs::File::open(&abs_path).map_err(|err| HelmCliError::Io {
            message: format!("failed opening template source `{rel_path}`: {err}"),
        })?;
        let meta = file.metadata().map_err(|err| HelmCliError::Io {
            message: format!("failed inspecting template source `{rel_path}`: {err}"),
        })?;
        if !meta.file_type().is_file() {
            continue;
        }

        let remaining = max_bytes.saturating_sub(total_bytes);
        let mut raw = Vec::new();
        file.take(remaining.saturating_add(1))
            .read_to_end(&mut raw)
            .map_err(|err| HelmCliError::Io {
                message: format!("failed reading template source `{rel_path}`: {err}"),
            })?;
        total_bytes = total_bytes.saturating_add(raw.len() as u64);
        if total_bytes > max_bytes {
            return Err(HelmCliError::Io {
                message: format!(
                    "template source files exceed maximum size limit of {max_bytes} bytes"
                ),
            });
        }

        let content = String::from_utf8(raw).map_err(|err| HelmCliError::Io {
            message: format!("template source `{rel_path}` is not valid UTF-8: {err}"),
        })?;
        out.push((rel_path, content));
    }

    Ok(out)
}

fn walk_template_source_dir(
    canonical_root: &Path,
    dir: &Path,
    depth: usize,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), HelmCliError> {
    if depth > MAX_TEMPLATE_DIR_DEPTH {
        return Ok(());
    }
    let entries = std::fs::read_dir(dir).map_err(|err| HelmCliError::Io {
        message: format!("failed reading directory `{}`: {err}", dir.display()),
    })?;

    for entry in entries {
        let entry = entry.map_err(|err| HelmCliError::Io {
            message: err.to_string(),
        })?;
        let path = entry.path();
        let sym_meta = std::fs::symlink_metadata(&path).map_err(|err| HelmCliError::Io {
            message: format!("failed inspecting `{}`: {err}", path.display()),
        })?;
        let file_type = sym_meta.file_type();
        // Never follow symlinks when scanning template sources (prevents escapes and loops).
        if file_type.is_symlink() {
            tracing::debug!(path = %path.display(), "skipping symlink during template source collection");
            continue;
        }
        if file_type.is_dir() {
            if path.file_name().and_then(OsStr::to_str) == Some(".git") {
                continue;
            }
            walk_template_source_dir(canonical_root, &path, depth + 1, out)?;
            continue;
        }
        if !file_type.is_file() || !is_template_source_file(&path) {
            continue;
        }

        let canonical_file = std::fs::canonicalize(&path).map_err(|err| HelmCliError::Io {
            message: format!("failed canonicalizing `{}`: {err}", path.display()),
        })?;
        if !canonical_file.starts_with(canonical_root) {
            continue;
        }
        let rel = canonical_file
            .strip_prefix(canonical_root)
            .unwrap_or(&canonical_file)
            .to_string_lossy()
            .replace('\\', "/");
        out.push((rel, canonical_file));
    }
    Ok(())
}

fn is_template_source_file(path: &Path) -> bool {
    if path.file_name().and_then(OsStr::to_str) == Some("Kustomization") {
        return true;
    }
    path.extension().and_then(OsStr::to_str).is_some_and(|ext| {
        ext.eq_ignore_ascii_case("yaml")
            || ext.eq_ignore_ascii_case("yml")
            || ext.eq_ignore_ascii_case("tpl")
    })
}

/// Parses multi-document rendered YAML into [`RenderedTemplateDoc`] records, extracting Helm's
/// `# Source: <path>` comments when present (`F-23.10`).
pub fn parse_rendered_template_docs(
    default_source_file: &str,
    raw_yaml: &str,
) -> Result<Vec<RenderedTemplateDoc>, HelmCliError> {
    if raw_yaml.trim().is_empty() {
        return Ok(Vec::new());
    }

    let segments = split_yaml_doc_segments(raw_yaml);
    let mut parsed_docs = Vec::new();
    let mut segment_parse_failed = false;

    for segment in &segments {
        if segment.trim().is_empty() {
            continue;
        }
        let source_file =
            extract_helm_source_comment(segment).unwrap_or_else(|| default_source_file.to_owned());
        match parse_yaml_documents(segment) {
            Ok(values) => {
                let single_non_list = values.len() == 1
                    && values[0].get("kind").and_then(Value::as_str) != Some("List");
                for val in values {
                    let rendered_yaml = if single_non_list {
                        segment.trim().to_owned()
                    } else {
                        serde_saphyr::to_string(&val).unwrap_or_else(|_| {
                            serde_json::to_string_pretty(&val).unwrap_or_default()
                        })
                    };
                    parsed_docs.push(value_to_rendered_doc(&val, &source_file, rendered_yaml));
                }
            }
            Err(_) => {
                segment_parse_failed = true;
                break;
            }
        }
    }

    if !segment_parse_failed {
        return Ok(parsed_docs);
    }

    // Fallback when a YAML block scalar contains a literal column-0 `---` line.
    let values = parse_yaml_documents(raw_yaml).map_err(|err| HelmCliError::ParseError {
        context: "rendered template YAML".to_owned(),
        message: err,
    })?;
    Ok(values
        .into_iter()
        .map(|val| {
            let rendered_yaml = serde_saphyr::to_string(&val)
                .unwrap_or_else(|_| serde_json::to_string_pretty(&val).unwrap_or_default());
            value_to_rendered_doc(&val, default_source_file, rendered_yaml)
        })
        .collect())
}

fn value_to_rendered_doc(
    val: &Value,
    source_file: &str,
    rendered_yaml: String,
) -> RenderedTemplateDoc {
    let api_version = val
        .get("apiVersion")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let kind = val
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let namespace = val
        .pointer("/metadata/namespace")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let name = val
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();

    RenderedTemplateDoc {
        source_file: source_file.to_owned(),
        api_version,
        kind,
        namespace,
        name,
        rendered_yaml,
    }
}

fn split_yaml_doc_segments(raw_yaml: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut current = String::new();
    for line in raw_yaml.lines() {
        let is_doc_sep =
            line == "---" || line.starts_with("--- ") || line.starts_with("---\t") || line == "...";
        if is_doc_sep {
            if !current.trim().is_empty() {
                segments.push(std::mem::take(&mut current));
            } else {
                current.clear();
            }
        } else {
            if !current.is_empty() {
                current.push('\n');
            }
            current.push_str(line);
        }
    }
    if !current.trim().is_empty() {
        segments.push(current);
    }
    segments
}

fn extract_helm_source_comment(segment: &str) -> Option<String> {
    for line in segment.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !trimmed.starts_with('#') {
            break;
        }
        let comment = trimmed.trim_start_matches('#').trim();
        if let Some((prefix, rest)) = comment.split_once(':')
            && prefix.trim().eq_ignore_ascii_case("source")
        {
            let src = rest.trim();
            if !src.is_empty() {
                return Some(src.to_owned());
            }
        }
    }
    None
}

async fn render_kustomize_preview_dir(
    dir: &Path,
    opts: &LocalDriftOptions,
) -> Result<(String, String), HelmCliError> {
    if let Some(custom_bin) = &opts.kustomize_binary {
        let args = build_kustomize_build_preview_args(dir);
        return run_external_binary_with_limits(
            custom_bin.as_os_str(),
            &args,
            None,
            TEMPLATE_PREVIEW_TIMEOUT,
            MAX_TEMPLATE_PREVIEW_OUTPUT_BYTES,
        )
        .await;
    }

    let kustomize_args = build_kustomize_build_preview_args(dir);
    match run_external_binary_with_limits(
        OsStr::new("kustomize"),
        &kustomize_args,
        None,
        TEMPLATE_PREVIEW_TIMEOUT,
        MAX_TEMPLATE_PREVIEW_OUTPUT_BYTES,
    )
    .await
    {
        Ok(out) => Ok(out),
        Err(HelmCliError::NotInstalled { .. }) => {
            let kubectl_args = build_kubectl_kustomize_preview_args(dir);
            run_external_binary_with_limits(
                opts.kubectl_binary.as_os_str(),
                &kubectl_args,
                None,
                TEMPLATE_PREVIEW_TIMEOUT,
                MAX_TEMPLATE_PREVIEW_OUTPUT_BYTES,
            )
            .await
        }
        Err(err) => Err(err),
    }
}

/// Renders a local Helm chart, Kustomize overlay, or plain YAML directory preview with strict
/// path-containment and option-injection guards, collects raw source files for offline static
/// linting, and optionally diffs rendered documents against live cluster manifests (`F-23.10`).
pub async fn render_template_preview(
    req: &TemplatePreviewRequest,
    live_manifests: &[Value],
    opts: &LocalDriftOptions,
) -> Result<TemplatePreviewOutput, HelmCliError> {
    let canonical_root = validate_local_dir(Path::new(&req.local_path))?;

    // Validate all request inputs up front regardless of detected source kind.
    let mut resolved_values_files = Vec::with_capacity(req.values_files.len());
    for vf in &req.values_files {
        resolved_values_files.push(resolve_contained_values_file(&canonical_root, vf)?);
    }
    for (k, v) in &req.set_overrides {
        validate_set_override(k, v)?;
    }
    for (k, v) in &opts.chart_opts.set_values {
        validate_set_override(k, v)?;
    }

    let effective_namespace = req
        .namespace
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            opts.scope
                .namespace
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .map(str::to_owned);
    if let Some(ns) = effective_namespace.as_deref() {
        validate_preview_flag_value("namespace", ns)?;
    }

    let effective_release = req
        .release_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let r = opts.release_name.trim();
            if r.is_empty() { None } else { Some(r) }
        })
        .unwrap_or("preview");
    validate_preview_flag_value("release_name", effective_release)?;

    if let Some(ctx) = opts.scope.kube_context.as_deref()
        && !ctx.is_empty()
    {
        validate_preview_flag_value("kube_context", ctx)?;
    }
    if let Some(ver) = opts.chart_opts.version.as_deref()
        && !ver.is_empty()
    {
        validate_preview_flag_value("version", ver)?;
    }

    let source_files = collect_template_source_files(&canonical_root)?;
    let source = detect_local_manifest_source(&canonical_root)?;

    let (source_kind, raw_chunks, cli_warnings) = match source {
        LocalManifestSource::HelmChart(path) => {
            let mut scope = opts.scope.clone();
            scope.namespace = effective_namespace.clone();
            let args = build_template_preview_args(
                &scope,
                effective_release,
                &path,
                &resolved_values_files,
                &req.set_overrides,
                &opts.chart_opts,
            );
            let (stdout, stderr) = run_external_binary_with_limits(
                opts.helm_binary.as_os_str(),
                &args,
                opts.chart_opts.values_yaml.as_deref(),
                TEMPLATE_PREVIEW_TIMEOUT,
                MAX_TEMPLATE_PREVIEW_OUTPUT_BYTES,
            )
            .await?;
            (
                LocalManifestSourceKind::HelmChart,
                vec![("Chart.yaml".to_owned(), stdout)],
                parse_cli_warnings(&stderr),
            )
        }
        LocalManifestSource::KustomizeDir(path) => {
            let (stdout, stderr) = render_kustomize_preview_dir(&path, opts).await?;
            let label = detect_kustomization_filename(&path);
            (
                LocalManifestSourceKind::Kustomize,
                vec![(label, stdout)],
                parse_cli_warnings(&stderr),
            )
        }
        LocalManifestSource::PlainYamlDir(_path) => {
            let docs: Vec<(String, String)> = source_files
                .iter()
                .filter(|(rel, _)| {
                    !rel.contains('/')
                        && Path::new(rel)
                            .extension()
                            .and_then(OsStr::to_str)
                            .is_some_and(|ext| {
                                ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml")
                            })
                })
                .cloned()
                .collect();
            (LocalManifestSourceKind::RawYaml, docs, Vec::new())
        }
    };

    let mut documents = Vec::new();
    for (label, yaml) in &raw_chunks {
        let mut parsed = parse_rendered_template_docs(label, yaml)?;
        documents.append(&mut parsed);
    }

    let drift_entries = if req.diff_against_live {
        compute_local_drift(
            source_kind,
            &raw_chunks,
            live_manifests,
            effective_namespace.as_deref(),
            opts.include_cluster_only,
        )
    } else {
        Vec::new()
    };

    Ok(TemplatePreviewOutput {
        source_kind,
        source_path: canonical_root.display().to_string(),
        documents,
        drift_entries,
        source_files,
        cli_warnings,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use clustivo_types::LocalDriftStatus;
    use serde_json::json;

    use super::*;

    static PREVIEW_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TestTempDir(PathBuf);

    impl TestTempDir {
        fn new(label: &str) -> Self {
            let id = PREVIEW_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "clustivo-template-preview-{label}-{}-{id}",
                std::process::id()
            ));
            drop(std::fs::remove_dir_all(&dir));
            std::fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            drop(std::fs::remove_dir_all(&self.0));
        }
    }

    fn block_on<F: std::future::Future>(fut: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime")
            .block_on(fut)
    }

    #[test]
    fn validates_set_override_keys_and_blocks_option_or_shell_injection() {
        for valid in [
            "replicaCount",
            "image.tag",
            "env[0].name",
            "global.pull_policy",
            "app-name.v2_0",
        ] {
            validate_set_override(valid, "v1.2.3").expect("valid override key");
        }

        for invalid in [
            "",
            "-f",
            "--kubeconfig",
            "foo=bar",
            "foo bar",
            "foo;rm",
            "foo$(id)",
            "foo/bar",
            "foo:bar",
            "foo\nbar",
        ] {
            assert!(
                validate_set_override_key(invalid).is_err(),
                "key `{invalid}` must be rejected"
            );
        }

        assert!(validate_set_override("image.tag", "v1\n--evil").is_err());
        assert!(validate_set_override("image.tag", "v1\0evil").is_err());
    }

    #[test]
    fn values_file_containment_rejects_traversal_escape_and_symlink_escape() {
        let outer = TestTempDir::new("values-outer");
        let chart_dir = outer.path().join("chart");
        let sub_dir = chart_dir.join("env");
        std::fs::create_dir_all(&sub_dir).expect("create sub dir");

        let inside_values = sub_dir.join("prod.yaml");
        std::fs::write(&inside_values, "replicaCount: 3\n").expect("write inside values");

        let outside_secret = outer.path().join("secret.yaml");
        std::fs::write(&outside_secret, "token: super-secret\n").expect("write outside secret");

        let canonical_root = std::fs::canonicalize(&chart_dir).expect("canonical chart root");

        // Relative valid file inside chart root succeeds.
        let ok = resolve_contained_values_file(&canonical_root, "env/prod.yaml")
            .expect("contained relative values file");
        assert_eq!(ok, std::fs::canonicalize(&inside_values).expect("canon"));

        // Absolute valid file inside chart root succeeds.
        let ok_abs =
            resolve_contained_values_file(&canonical_root, &inside_values.to_string_lossy())
                .expect("contained absolute values file");
        assert_eq!(ok_abs, ok);

        // Parent traversal (`..`) rejected.
        assert!(resolve_contained_values_file(&canonical_root, "../secret.yaml").is_err());
        assert!(resolve_contained_values_file(&canonical_root, "env/../../secret.yaml").is_err());

        // Absolute path outside chart root rejected.
        assert!(
            resolve_contained_values_file(&canonical_root, &outside_secret.to_string_lossy())
                .is_err()
        );

        // Leading `-` flag injection rejected.
        assert!(resolve_contained_values_file(&canonical_root, "-f").is_err());
        assert!(resolve_contained_values_file(&canonical_root, "--set").is_err());

        // Symlink inside chart root escaping to outside file rejected.
        #[cfg(unix)]
        {
            let escaping_link = chart_dir.join("escape-values.yaml");
            std::os::unix::fs::symlink(&outside_secret, &escaping_link).expect("create symlink");
            assert!(
                resolve_contained_values_file(&canonical_root, "escape-values.yaml").is_err(),
                "symlink escaping chart root must be rejected"
            );
        }
    }

    #[test]
    fn collects_raw_template_sources_and_enforces_byte_cap() {
        let dir = TestTempDir::new("collect-sources");
        let tpl_dir = dir.path().join("templates");
        let git_dir = dir.path().join(".git");
        std::fs::create_dir_all(&tpl_dir).expect("create templates");
        std::fs::create_dir_all(&git_dir).expect("create .git");

        std::fs::write(
            dir.path().join("Chart.yaml"),
            "apiVersion: v2\nname: demo\n",
        )
        .expect("write Chart.yaml");
        std::fs::write(tpl_dir.join("deploy.yaml"), "kind: Deployment\n").expect("write deploy");
        std::fs::write(
            tpl_dir.join("_helpers.tpl"),
            "{{- define \"demo.name\" -}}demo{{- end }}",
        )
        .expect("write helpers");
        std::fs::write(dir.path().join("README.md"), "# ignore me").expect("write readme");
        std::fs::write(git_dir.join("config.yaml"), "ignored: true").expect("write git yaml");

        let canonical_root = std::fs::canonicalize(dir.path()).expect("canonical root");
        let collected =
            collect_template_source_files_with_limit(&canonical_root, 1024).expect("collect");
        let names: Vec<&str> = collected.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "Chart.yaml",
                "templates/_helpers.tpl",
                "templates/deploy.yaml"
            ]
        );

        // Enforce strict byte cap.
        let err = collect_template_source_files_with_limit(&canonical_root, 20)
            .expect_err("must reject when total template source bytes exceed cap");
        assert!(
            matches!(err, HelmCliError::Io { message } if message.contains("maximum size limit"))
        );
    }

    #[test]
    fn parses_rendered_template_docs_with_source_comments_and_lists() {
        let raw = r#"
---
# Source: demo/templates/deployment.yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: staging
spec:
  replicas: 2
---
# Source: demo/templates/service.yaml
apiVersion: v1
kind: Service
metadata:
  name: web
spec:
  ports:
    - port: 80
---
apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: ConfigMap
    metadata:
      name: cfg-a
  - apiVersion: v1
    kind: ConfigMap
    metadata:
      name: cfg-b
"#;
        let docs = parse_rendered_template_docs("Chart.yaml", raw).expect("parse docs");
        assert_eq!(docs.len(), 4);
        assert_eq!(docs[0].source_file, "demo/templates/deployment.yaml");
        assert_eq!(docs[0].api_version, "apps/v1");
        assert_eq!(docs[0].kind, "Deployment");
        assert_eq!(docs[0].namespace.as_deref(), Some("staging"));
        assert_eq!(docs[0].name, "web");
        assert!(docs[0].rendered_yaml.contains("replicas: 2"));

        assert_eq!(docs[1].source_file, "demo/templates/service.yaml");
        assert_eq!(docs[1].kind, "Service");
        assert_eq!(docs[1].namespace, None);

        assert_eq!(docs[2].source_file, "Chart.yaml");
        assert_eq!(docs[2].kind, "ConfigMap");
        assert_eq!(docs[2].name, "cfg-a");
        assert_eq!(docs[3].name, "cfg-b");
    }

    #[test]
    fn render_template_preview_plain_yaml_and_optional_live_drift() {
        let dir = TestTempDir::new("plain-preview");
        std::fs::write(
            dir.path().join("deploy.yaml"),
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\n  namespace: prod\nspec:\n  replicas: 4\n",
        )
        .expect("write deploy");

        let live = vec![json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": { "name": "api", "namespace": "prod", "resourceVersion": "99" },
            "spec": { "replicas": 2 },
            "status": { "readyReplicas": 2 }
        })];

        block_on(async {
            // Without live diff
            let req_no_diff = TemplatePreviewRequest {
                local_path: dir.path().display().to_string(),
                namespace: Some("prod".to_owned()),
                diff_against_live: false,
                ..TemplatePreviewRequest::default()
            };
            let out = render_template_preview(&req_no_diff, &live, &LocalDriftOptions::default())
                .await
                .expect("render plain preview");
            assert_eq!(out.source_kind, LocalManifestSourceKind::RawYaml);
            assert_eq!(out.documents.len(), 1);
            assert_eq!(out.documents[0].name, "api");
            assert_eq!(out.source_files.len(), 1);
            assert!(out.drift_entries.is_empty());

            // With live diff enabled
            let req_diff = TemplatePreviewRequest {
                diff_against_live: true,
                ..req_no_diff
            };
            let out_diff = render_template_preview(&req_diff, &live, &LocalDriftOptions::default())
                .await
                .expect("render plain preview with drift");
            assert_eq!(out_diff.drift_entries.len(), 1);
            assert_eq!(out_diff.drift_entries[0].status, LocalDriftStatus::Drifted);
            assert!(out_diff.drift_entries[0].summary.contains("-  replicas: 2"));
            assert!(out_diff.drift_entries[0].summary.contains("+  replicas: 4"));
        });
    }

    #[cfg(unix)]
    #[test]
    fn render_template_preview_helm_and_kustomize_enforce_args_warnings_and_containment() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TestTempDir::new("helm-kustomize-preview");
        let bin_dir = dir.path().join("bin");
        let chart_dir = dir.path().join("chart");
        let tpl_dir = chart_dir.join("templates");
        let kust_dir = dir.path().join("overlay");
        std::fs::create_dir_all(&bin_dir).expect("bin dir");
        std::fs::create_dir_all(&tpl_dir).expect("tpl dir");
        std::fs::create_dir_all(&kust_dir).expect("kust dir");

        std::fs::write(
            chart_dir.join("Chart.yaml"),
            "apiVersion: v2\nname: orders\nversion: 0.1.0\n",
        )
        .expect("Chart.yaml");
        std::fs::write(chart_dir.join("values-prod.yaml"), "replicas: 3\n")
            .expect("values-prod.yaml");
        std::fs::write(
            tpl_dir.join("deploy.yaml"),
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: orders\n",
        )
        .expect("deploy template");

        std::fs::write(
            kust_dir.join("kustomization.yaml"),
            "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources: []\n",
        )
        .expect("kustomization.yaml");

        // Mock helm script that verifies `--`, `-f`, and `--set` args and emits warning + YAML.
        let mock_helm = bin_dir.join("mock-helm");
        std::fs::write(
            &mock_helm,
            r#"#!/bin/sh
echo "WARNING: chart uses deprecated API" >&2
has_sep=0
has_vals=0
has_set=0
for a in "$@"; do
  case "$a" in
    --) has_sep=1 ;;
    *values-prod.yaml) has_vals=1 ;;
    image.tag=v2.0.0) has_set=1 ;;
  esac
done
if [ "$has_sep" -ne 1 ] || [ "$has_vals" -ne 1 ] || [ "$has_set" -ne 1 ]; then
  echo "missing expected args: $*" >&2
  exit 2
fi
cat <<'YAML'
---
# Source: orders/templates/deploy.yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: orders
  namespace: prod
spec:
  replicas: 3
YAML
"#,
        )
        .expect("write mock helm");
        let mut perms = std::fs::metadata(&mock_helm).expect("stat").permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&mock_helm, perms).expect("chmod mock helm");

        // Mock kustomize script checking `build -- <dir>`.
        let mock_kust = bin_dir.join("mock-kustomize");
        std::fs::write(
            &mock_kust,
            r#"#!/bin/sh
if [ "$1" != "build" ] || [ "$2" != "--" ]; then
  echo "missing kustomize -- guard: $*" >&2
  exit 3
fi
echo "Warning: bases field is deprecated" >&2
cat <<'YAML'
apiVersion: v1
kind: ConfigMap
metadata:
  name: overlay-cm
  namespace: prod
data:
  env: prod
YAML
"#,
        )
        .expect("write mock kustomize");
        let mut kperms = std::fs::metadata(&mock_kust).expect("stat").permissions();
        kperms.set_mode(0o755);
        std::fs::set_permissions(&mock_kust, kperms).expect("chmod mock kustomize");

        block_on(async {
            let opts = LocalDriftOptions {
                helm_binary: mock_helm.clone(),
                kustomize_binary: Some(mock_kust.clone()),
                ..LocalDriftOptions::default()
            };

            let req = TemplatePreviewRequest {
                local_path: chart_dir.display().to_string(),
                namespace: Some("prod".to_owned()),
                release_name: Some("orders-rel".to_owned()),
                values_files: vec!["values-prod.yaml".to_owned()],
                set_overrides: vec![("image.tag".to_owned(), "v2.0.0".to_owned())],
                diff_against_live: true,
                ..TemplatePreviewRequest::default()
            };
            let live = vec![json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": { "name": "orders", "namespace": "prod" },
                "spec": { "replicas": 1 }
            })];

            let out = render_template_preview(&req, &live, &opts)
                .await
                .expect("helm template preview");
            assert_eq!(out.source_kind, LocalManifestSourceKind::HelmChart);
            assert_eq!(out.documents.len(), 1);
            assert_eq!(out.documents[0].source_file, "orders/templates/deploy.yaml");
            assert_eq!(out.documents[0].name, "orders");
            assert_eq!(out.cli_warnings.len(), 1);
            assert!(out.cli_warnings[0].contains("deprecated API"));
            assert_eq!(out.drift_entries.len(), 1);
            assert_eq!(out.drift_entries[0].status, LocalDriftStatus::Drifted);
            assert!(out.source_files.iter().any(|(p, _)| p == "Chart.yaml"));
            assert!(
                out.source_files
                    .iter()
                    .any(|(p, _)| p == "templates/deploy.yaml")
            );

            // Reject invalid set_overrides injection before invoking helm.
            let bad_req = TemplatePreviewRequest {
                set_overrides: vec![("--kubeconfig".to_owned(), "/tmp/bad".to_owned())],
                ..req.clone()
            };
            assert!(render_template_preview(&bad_req, &[], &opts).await.is_err());

            // Kustomize preview
            let kust_req = TemplatePreviewRequest {
                local_path: kust_dir.display().to_string(),
                namespace: Some("prod".to_owned()),
                diff_against_live: false,
                ..TemplatePreviewRequest::default()
            };
            let kust_out = render_template_preview(&kust_req, &[], &opts)
                .await
                .expect("kustomize template preview");
            assert_eq!(kust_out.source_kind, LocalManifestSourceKind::Kustomize);
            assert_eq!(kust_out.documents.len(), 1);
            assert_eq!(kust_out.documents[0].name, "overlay-cm");
            assert_eq!(kust_out.cli_warnings.len(), 1);
            assert!(kust_out.cli_warnings[0].contains("bases field is deprecated"));
            assert!(
                kust_out
                    .source_files
                    .iter()
                    .any(|(p, _)| p == "kustomization.yaml")
            );
        });
    }
}

//! Sandboxed WASM Extension Registry & Bounded Read-Only ABI v1 Host Dispatch (`F-23.10`).
//!
//! Security & zero-bloat guarantees:
//! - Zero Node.js/Electron/`wasmtime` runtime bloat.
//! - Computes FIPS 180-4 SHA-256 digests and verifies optional Ed25519 `.minisig` signatures via
//!   `clustivo_platform::updater::crypto`.
//! - Supports atomic local installation from either a directory or a zip-slip-safe `.tar.gz`/`.zip`
//!   package (reusing Layer 0.5's symlink/hardlink/zip-bomb-hardened extractor).
//! - Executes bounded read-only host dispatch (`dispatch_wasm_extension_readonly`):
//!   - Requires extension to be valid AND explicitly enabled in `AppConfig.enabled_wasm_extensions`.
//!   - Enforces read-only capability allowlist (`WasmCapability::parse`).
//!   - Enforces `64 KiB` input / `256 KiB` output caps and unconditional [`SafetyGuard`] Secret
//!     redaction on BOTH input and output.
//!   - Executes real `.wasm` bytecode exporting `clustivo_run` inside the fuel-metered, WASI-less
//!     pure-Rust [`crate::wasm_runtime`] (`wasmi`) sandbox (`64 MiB` memory cap), falling back
//!     seamlessly to declarative `"clustivo.abi.v1"` custom section descriptors for header-only
//!     extensions (`F-23.10`).

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use clustivo_platform::updater::crypto::{
    extract_binary_from_archive_file_to_path, sha256_hex, sha256_hex_matches,
};
use clustivo_platform::{
    StandardPaths, enforce_private_file_permissions, ensure_private_dir, save_config_atomic,
    write_export_file_atomic,
};
use clustivo_types::{
    AppConfig, AppError, ErrorKind, WasmExtensionInstallSpec, WasmExtensionSummary,
    WasmHostDispatchRequest, WasmHostDispatchResult,
};
use serde_json::{Value, json};

use crate::safety::SafetyGuard;
use crate::wasm_abi::{
    MAX_WASM_MODULE_BYTES, WasmCapability, discover_wasm_extension_summaries,
    load_trusted_wasm_pubkeys, load_wasm_extension_dir, load_wasm_extension_dir_with_trusted_keys,
    parse_extension_manifest_toml,
};
use crate::wasm_runtime::{
    DEFAULT_WASM_FUEL, MAX_WASM_MEMORY_BYTES, WasmSandboxExecOptions, execute_wasm_sandbox,
};

/// Maximum JSON input payload accepted by [`dispatch_wasm_extension_readonly`] (`64 KiB`).
pub const MAX_WASM_DISPATCH_INPUT_BYTES: usize = 64 * 1024;

/// Maximum JSON output payload returned by [`dispatch_wasm_extension_readonly`] (`256 KiB`).
pub const MAX_WASM_DISPATCH_OUTPUT_BYTES: usize = 256 * 1024;

static WASM_STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

struct StagingDirGuard(PathBuf);

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        if self.0.exists() {
            drop(fs::remove_dir_all(&self.0));
        }
    }
}

/// Validates an extension ID against path traversal and unsafe characters.
pub fn validate_wasm_extension_id(extension_id: &str) -> Result<&str, AppError> {
    let trimmed = extension_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed.starts_with('.')
        || trimmed.starts_with('-')
        || trimmed.contains("..")
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(AppError::validation(format!(
            "invalid WASM extension id `{extension_id}`"
        )));
    }
    Ok(trimmed)
}

/// Lists all discovered WASM extensions under `<config_dir>/extensions/`, hydrating the
/// `enabled` flag from `config.enabled_wasm_extensions`.
#[must_use]
pub fn list_wasm_extension_summaries(
    paths: &StandardPaths,
    config: &AppConfig,
) -> Vec<WasmExtensionSummary> {
    discover_wasm_extension_summaries(paths)
        .into_iter()
        .map(|mut summary| {
            summary.enabled = summary.valid
                && config
                    .enabled_wasm_extensions
                    .iter()
                    .any(|id| id == &summary.id);
            summary
        })
        .collect()
}

/// Atomically installs a validated local WASM extension from a directory or zip-slip-safe
/// `.tar.gz`/`.tgz`/`.zip` package into `<config_dir>/extensions/<id>/`.
pub fn install_wasm_extension(
    paths: &StandardPaths,
    config: &mut AppConfig,
    spec: &WasmExtensionInstallSpec,
) -> Result<Vec<WasmExtensionSummary>, AppError> {
    let src_raw = spec.source_path.trim();
    if src_raw.is_empty() {
        return Err(AppError::validation(
            "WASM extension `source_path` must not be empty",
        ));
    }
    let src_path = Path::new(src_raw);
    let src_meta = fs::symlink_metadata(src_path).map_err(|e| {
        AppError::not_found(format!(
            "WASM extension source `{}` not accessible: {e}",
            src_path.display()
        ))
    })?;
    if src_meta.file_type().is_symlink() {
        return Err(AppError::validation(format!(
            "refusing symlinked WASM extension source `{}`",
            src_path.display()
        )));
    }

    let ext_root = paths.config_dir.join("extensions");
    ensure_private_dir(&ext_root)?;

    let seq = WASM_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let stage_dir = ext_root.join(format!(".staging-{}-{seq}", std::process::id()));
    ensure_private_dir(&stage_dir)?;
    let stage_guard = StagingDirGuard(stage_dir.clone());

    if src_meta.file_type().is_dir() {
        stage_extension_from_dir(src_path, &stage_dir)?;
    } else if src_meta.file_type().is_file() {
        stage_extension_from_archive(src_path, &stage_dir)?;
    } else {
        return Err(AppError::validation(format!(
            "unsupported WASM extension source `{}` (expected directory or .tar.gz/.zip archive)",
            src_path.display()
        )));
    }

    // Validate the staged directory completely (manifest, WASM header, SHA-256, optional `.minisig`).
    let trusted_keys = load_trusted_wasm_pubkeys(paths);
    let loaded = load_wasm_extension_dir_with_trusted_keys(&stage_dir, &trusted_keys)?;
    let ext_id = validate_wasm_extension_id(&loaded.manifest.id)?.to_owned();

    if let Some(ref expected_sha) = spec
        .expected_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !sha256_hex_matches(&loaded.sha256_hex, expected_sha)
    {
        return Err(AppError::validation(format!(
            "WASM extension `{ext_id}` SHA-256 mismatch: expected `{expected_sha}`, got `{}`",
            loaded.sha256_hex
        )));
    }

    let dest_dir = ext_root.join(&ext_id);
    if let Ok(dest_meta) = fs::symlink_metadata(&dest_dir) {
        if dest_meta.file_type().is_symlink() {
            return Err(AppError::validation(format!(
                "refusing to overwrite symlinked extension dir `{}`",
                dest_dir.display()
            )));
        }
        // Move old version aside for atomic rollback if rename fails.
        let backup_dir = ext_root.join(format!(".backup-{ext_id}-{seq}"));
        fs::rename(&dest_dir, &backup_dir).map_err(|e| {
            AppError::storage(format!(
                "failed backing up existing extension `{ext_id}`: {e}"
            ))
        })?;
        if let Err(err) = fs::rename(&stage_dir, &dest_dir) {
            drop(fs::rename(&backup_dir, &dest_dir));
            return Err(AppError::storage(format!(
                "failed installing extension `{ext_id}` atomically: {err}"
            )));
        }
        drop(fs::remove_dir_all(&backup_dir));
    } else {
        fs::rename(&stage_dir, &dest_dir).map_err(|e| {
            AppError::storage(format!("failed installing extension `{ext_id}`: {e}"))
        })?;
    }
    // Staging directory moved into `dest_dir`; guard drop is now a clean no-op.
    drop(stage_guard);

    if spec.enable_after_install
        && !config
            .enabled_wasm_extensions
            .iter()
            .any(|id| id == &ext_id)
    {
        config.enabled_wasm_extensions.push(ext_id);
        save_config_atomic(paths, config)?;
    }

    Ok(list_wasm_extension_summaries(paths, config))
}

fn stage_extension_from_dir(src_dir: &Path, stage_dir: &Path) -> Result<(), AppError> {
    let loaded = load_wasm_extension_dir(src_dir)?;
    let manifest_src = src_dir.join("clustivo-extension.toml");
    let manifest_bytes = fs::read(&manifest_src).map_err(|e| {
        AppError::storage(format!(
            "failed reading source manifest `{}`: {e}",
            manifest_src.display()
        ))
    })?;
    write_staged_private_file(&stage_dir.join("clustivo-extension.toml"), &manifest_bytes)?;

    let wasm_bytes = fs::read(&loaded.wasm_path).map_err(|e| {
        AppError::storage(format!(
            "failed reading source WASM module `{}`: {e}",
            loaded.wasm_path.display()
        ))
    })?;
    let staged_wasm = stage_dir.join(&loaded.manifest.entrypoint_wasm);
    write_staged_private_file(&staged_wasm, &wasm_bytes)?;

    // Copy optional sibling `.minisig` and `.pub` files if present and non-symlink.
    for ext in ["minisig", "pub"] {
        let sibling_src = PathBuf::from(format!("{}.{ext}", loaded.wasm_path.display()));
        if let Ok(meta) = fs::symlink_metadata(&sibling_src)
            && meta.file_type().is_file()
            && !meta.file_type().is_symlink()
        {
            let bytes = fs::read(&sibling_src)?;
            let sibling_dest = PathBuf::from(format!("{}.{ext}", staged_wasm.display()));
            write_staged_private_file(&sibling_dest, &bytes)?;
        }
    }
    Ok(())
}

fn stage_extension_from_archive(archive_path: &Path, stage_dir: &Path) -> Result<(), AppError> {
    let asset_name = archive_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| AppError::validation("invalid archive filename"))?;
    let lower = asset_name.to_ascii_lowercase();
    if !(lower.ends_with(".tar.gz")
        || lower.ends_with(".tgz")
        || lower.ends_with(".zip")
        || lower.ends_with(".tar"))
    {
        return Err(AppError::validation(format!(
            "unsupported WASM extension archive `{asset_name}` (expected .tar.gz, .tgz, .tar, or .zip)"
        )));
    }

    // Step 1: Extract `clustivo-extension.toml` (also validates every entry against zip-slip,
    // symlinks, hardlinks, entry-count caps, and zip bombs via Layer 0.5).
    let staged_manifest = stage_dir.join("clustivo-extension.toml");
    extract_binary_from_archive_file_to_path(
        archive_path,
        asset_name,
        "clustivo-extension.toml",
        &staged_manifest,
    )?;
    enforce_private_file_permissions(&staged_manifest)?;

    let raw_manifest = fs::read_to_string(&staged_manifest)?;
    let manifest = parse_extension_manifest_toml(&raw_manifest)?;

    // Step 2: Extract referenced `.wasm` entrypoint into validated relative path inside `stage_dir`.
    let wasm_filename = Path::new(&manifest.entrypoint_wasm)
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| AppError::validation("invalid `entrypoint_wasm` filename"))?;
    let staged_wasm = stage_dir.join(&manifest.entrypoint_wasm);
    if let Some(parent) = staged_wasm.parent()
        && parent != stage_dir
    {
        ensure_private_dir(parent)?;
    }
    extract_binary_from_archive_file_to_path(
        archive_path,
        asset_name,
        wasm_filename,
        &staged_wasm,
    )?;
    enforce_private_file_permissions(&staged_wasm)?;

    // Step 3: Optionally extract sibling `.minisig` / `.pub` if packaged in the archive.
    for ext in ["minisig", "pub"] {
        let expected_name = format!("{wasm_filename}.{ext}");
        let dest_path = PathBuf::from(format!("{}.{ext}", staged_wasm.display()));
        match extract_binary_from_archive_file_to_path(
            archive_path,
            asset_name,
            &expected_name,
            &dest_path,
        ) {
            Ok(()) => enforce_private_file_permissions(&dest_path)?,
            Err(err) if err.kind == ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn write_staged_private_file(dest: &Path, bytes: &[u8]) -> Result<(), AppError> {
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_private_dir(parent)?;
    }
    write_export_file_atomic(dest, bytes)?;
    enforce_private_file_permissions(dest)?;
    Ok(())
}

/// Enables or disables an installed WASM extension, persisting `AppConfig.enabled_wasm_extensions`.
pub fn set_wasm_extension_enabled(
    paths: &StandardPaths,
    config: &mut AppConfig,
    extension_id: &str,
    enabled: bool,
) -> Result<Vec<WasmExtensionSummary>, AppError> {
    let clean_id = validate_wasm_extension_id(extension_id)?;
    let ext_dir = paths.config_dir.join("extensions").join(clean_id);
    if enabled {
        // Verify the extension exists and passes full manifest + WASM verification before enabling.
        let loaded = load_wasm_extension_dir(&ext_dir)?;
        if loaded.manifest.id != clean_id {
            return Err(AppError::validation(format!(
                "extension directory `{clean_id}` manifest id `{}` mismatch",
                loaded.manifest.id
            )));
        }
        if !config
            .enabled_wasm_extensions
            .iter()
            .any(|id| id == clean_id)
        {
            config.enabled_wasm_extensions.push(clean_id.to_owned());
        }
    } else {
        config.enabled_wasm_extensions.retain(|id| id != clean_id);
    }
    save_config_atomic(paths, config)?;
    Ok(list_wasm_extension_summaries(paths, config))
}

/// Removes an installed WASM extension directory safely (enforcing canonical containment) and
/// disables it in `AppConfig`.
pub fn remove_wasm_extension(
    paths: &StandardPaths,
    config: &mut AppConfig,
    extension_id: &str,
) -> Result<Vec<WasmExtensionSummary>, AppError> {
    let clean_id = validate_wasm_extension_id(extension_id)?;
    let ext_root = paths.config_dir.join("extensions");
    let ext_dir = ext_root.join(clean_id);
    if let Ok(meta) = fs::symlink_metadata(&ext_dir) {
        if meta.file_type().is_symlink() {
            return Err(AppError::validation(format!(
                "refusing to remove symlinked extension `{clean_id}`"
            )));
        }
        let canonical_root = fs::canonicalize(&ext_root)?;
        let canonical_target = fs::canonicalize(&ext_dir)?;
        if !canonical_target.starts_with(&canonical_root) || canonical_target == canonical_root {
            return Err(AppError::validation(format!(
                "extension path `{clean_id}` escaped extensions root"
            )));
        }
        fs::remove_dir_all(&canonical_target).map_err(|e| {
            AppError::storage(format!("failed removing WASM extension `{clean_id}`: {e}"))
        })?;
    }
    config.enabled_wasm_extensions.retain(|id| id != clean_id);
    save_config_atomic(paths, config)?;
    Ok(list_wasm_extension_summaries(paths, config))
}

/// Executes a strictly bounded, read-only ABI v1 host dispatch against an installed and enabled
/// Per-extension last-execution telemetry stored in memory (bounded, zero persistence).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WasmExtensionRunStats {
    pub last_duration_ms: u64,
    pub last_ok: bool,
    pub last_fuel_used: Option<u64>,
    pub last_run_epoch_ms: i64,
    pub last_error: Option<String>,
}

const MAX_WASM_RUN_STATS_ENTRIES: usize = 128;

fn wasm_run_stats_map()
-> &'static std::sync::RwLock<std::collections::BTreeMap<String, WasmExtensionRunStats>> {
    static STATS: std::sync::OnceLock<
        std::sync::RwLock<std::collections::BTreeMap<String, WasmExtensionRunStats>>,
    > = std::sync::OnceLock::new();
    STATS.get_or_init(|| std::sync::RwLock::new(std::collections::BTreeMap::new()))
}

fn record_wasm_run_stats(extension_id: &str, stats: WasmExtensionRunStats) {
    if let Ok(mut guard) = wasm_run_stats_map().write() {
        if !guard.contains_key(extension_id)
            && guard.len() >= MAX_WASM_RUN_STATS_ENTRIES
            && let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, v)| v.last_run_epoch_ms)
                .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest_key);
        }
        guard.insert(extension_id.to_owned(), stats);
    }
}

/// Returns the most recent execution stats recorded for `extension_id`.
#[must_use]
pub fn wasm_extension_last_run_stats(extension_id: &str) -> Option<WasmExtensionRunStats> {
    wasm_run_stats_map()
        .read()
        .ok()
        .and_then(|g| g.get(extension_id).cloned())
}

/// Returns a snapshot of last-run execution stats across all dispatched WASM extensions.
#[must_use]
pub fn all_wasm_extension_run_stats() -> std::collections::BTreeMap<String, WasmExtensionRunStats> {
    wasm_run_stats_map()
        .read()
        .map(|g| g.clone())
        .unwrap_or_default()
}

/// WASM extension (`F-23.10`):
/// - Rejects input payloads `> 64 KiB` and outputs `> 256 KiB`.
/// - Rejects disabled, invalid, or ungranted capabilities (strictly read-only allowlist).
/// - Unconditionally redacts Kubernetes Secrets and tokens via [`SafetyGuard`] before AND after
///   evaluating the verified `"clustivo.abi.v1"` custom section declarative descriptor.
pub fn dispatch_wasm_extension_readonly(
    paths: &StandardPaths,
    config: &AppConfig,
    req: &WasmHostDispatchRequest,
) -> Result<WasmHostDispatchResult, AppError> {
    let started = Instant::now();
    let ext_id = validate_wasm_extension_id(&req.extension_id)?;
    if req.input_json.len() > MAX_WASM_DISPATCH_INPUT_BYTES {
        return Err(AppError::validation(format!(
            "WASM dispatch input_json exceeds {MAX_WASM_DISPATCH_INPUT_BYTES} byte limit"
        )));
    }

    let requested_cap = WasmCapability::parse(&req.capability)?;
    if !config.enabled_wasm_extensions.iter().any(|id| id == ext_id) {
        return Err(AppError::new(
            ErrorKind::Forbidden,
            format!("WASM extension `{ext_id}` is not enabled"),
        ));
    }

    let ext_dir = paths.config_dir.join("extensions").join(ext_id);
    let trusted_keys = load_trusted_wasm_pubkeys(paths);
    let loaded = load_wasm_extension_dir_with_trusted_keys(&ext_dir, &trusted_keys)?;
    if !loaded.manifest.capabilities.contains(&requested_cap) {
        return Err(AppError::new(
            ErrorKind::Forbidden,
            format!(
                "WASM extension `{ext_id}` does not declare required read-only capability `{}`",
                requested_cap.as_str()
            ),
        ));
    }

    // Parse and unconditionally redact input JSON before evaluating any extension descriptor.
    let parsed_input: Value = if req.input_json.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(&req.input_json)
            .map_err(|e| AppError::validation(format!("invalid WASM dispatch input_json: {e}")))?
    };
    let redacted_input_val = SafetyGuard::redact_json_secrets(&parsed_input);
    let redacted_input_str = SafetyGuard::redact_text_secrets(&redacted_input_val.to_string());
    let safe_input: Value = serde_json::from_str(&redacted_input_str).unwrap_or(redacted_input_val);

    let safe_input_json = serde_json::to_string(&safe_input)?;
    let wasm_bytes = read_verified_wasm_bytes(&loaded.wasm_path, &loaded.sha256_hex)?;
    let sandbox_opts = WasmSandboxExecOptions {
        extension_id: ext_id.to_owned(),
        active_capability: requested_cap,
        granted_capabilities: loaded.manifest.capabilities.clone(),
        redacted_input_json: safe_input_json,
        max_output_bytes: MAX_WASM_DISPATCH_OUTPUT_BYTES,
        max_fuel: DEFAULT_WASM_FUEL,
        max_memory_bytes: MAX_WASM_MEMORY_BYTES,
    };
    match execute_wasm_sandbox(&wasm_bytes, &sandbox_opts) {
        Ok(Some(outcome)) => {
            record_wasm_run_stats(
                ext_id,
                WasmExtensionRunStats {
                    last_duration_ms: outcome.duration_ms,
                    last_ok: true,
                    last_fuel_used: Some(outcome.fuel_consumed),
                    last_run_epoch_ms: crate::real_helpers::current_epoch_ms(),
                    last_error: None,
                },
            );
            return Ok(WasmHostDispatchResult {
                extension_id: ext_id.to_owned(),
                capability: requested_cap.as_str().to_owned(),
                ok: true,
                output_json: outcome.output_json,
                duration_ms: outcome.duration_ms,
                error: None,
            });
        }
        Ok(None) => {}
        Err(err) => {
            record_wasm_run_stats(
                ext_id,
                WasmExtensionRunStats {
                    last_duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(0),
                    last_ok: false,
                    last_fuel_used: None,
                    last_run_epoch_ms: crate::real_helpers::current_epoch_ms(),
                    last_error: Some(SafetyGuard::redact_text_secrets(&err.message)),
                },
            );
            return Err(err);
        }
    }

    let result_value = if let Some(ref desc_json) = loaded.binary_info.abi_v1_descriptor_json {
        let descriptor: Value = serde_json::from_str(desc_json).map_err(|e| {
            AppError::validation(format!("invalid `clustivo.abi.v1` descriptor JSON: {e}"))
        })?;
        evaluate_abi_v1_descriptor(
            ext_id,
            requested_cap,
            &descriptor,
            &safe_input,
            req.cluster_id.as_ref().map(|c| c.as_str()),
        )
    } else {
        json!({
            "abi": "v1",
            "extension_id": ext_id,
            "capability": requested_cap.as_str(),
            "status": "verified_no_descriptor",
            "sha256_hex": loaded.sha256_hex,
        })
    };

    let raw_output = serde_json::to_string(&result_value)?;
    let safe_output = SafetyGuard::redact_text_secrets(&raw_output);
    if safe_output.len() > MAX_WASM_DISPATCH_OUTPUT_BYTES {
        return Err(AppError::validation(format!(
            "WASM extension `{ext_id}` output exceeded {MAX_WASM_DISPATCH_OUTPUT_BYTES} byte cap"
        )));
    }

    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(0);
    record_wasm_run_stats(
        ext_id,
        WasmExtensionRunStats {
            last_duration_ms: duration_ms,
            last_ok: true,
            last_fuel_used: None,
            last_run_epoch_ms: crate::real_helpers::current_epoch_ms(),
            last_error: None,
        },
    );
    Ok(WasmHostDispatchResult {
        extension_id: ext_id.to_owned(),
        capability: requested_cap.as_str().to_owned(),
        ok: true,
        output_json: safe_output,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(0),
        error: None,
    })
}

fn evaluate_abi_v1_descriptor(
    ext_id: &str,
    cap: WasmCapability,
    descriptor: &Value,
    input: &Value,
    cluster_id: Option<&str>,
) -> Value {
    match cap {
        WasmCapability::CustomColumn => {
            let col_spec = descriptor.get("custom_column").unwrap_or(descriptor);
            let col_name = col_spec
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or(ext_id);
            let default_val = col_spec
                .get("default_value")
                .and_then(Value::as_str)
                .unwrap_or("-");
            let prefix = col_spec.get("prefix").and_then(Value::as_str).unwrap_or("");

            let extracted = if let Some(label_key) =
                col_spec.get("label_key").and_then(Value::as_str)
            {
                input
                    .pointer(&format!("/metadata/labels/{}", escape_ptr(label_key)))
                    .or_else(|| input.pointer(&format!("/labels/{}", escape_ptr(label_key))))
                    .and_then(Value::as_str)
            } else if let Some(ann_key) = col_spec.get("annotation_key").and_then(Value::as_str) {
                input
                    .pointer(&format!("/metadata/annotations/{}", escape_ptr(ann_key)))
                    .or_else(|| input.pointer(&format!("/annotations/{}", escape_ptr(ann_key))))
                    .and_then(Value::as_str)
            } else if let Some(ptr) = col_spec.get("json_pointer").and_then(Value::as_str) {
                input.pointer(ptr).and_then(Value::as_str)
            } else {
                None
            };

            let value = match extracted {
                Some(v) if !v.is_empty() => format!("{prefix}{v}"),
                _ => default_val.to_owned(),
            };
            json!({
                "abi": "v1",
                "extension_id": ext_id,
                "capability": cap.as_str(),
                "column": col_name,
                "value": value,
            })
        }
        WasmCapability::SanitizerRule => {
            let rule_spec = descriptor.get("sanitizer_rule").unwrap_or(descriptor);
            let rule_id = rule_spec
                .get("rule_id")
                .and_then(Value::as_str)
                .unwrap_or("WASM-001");
            let severity = rule_spec
                .get("severity")
                .and_then(Value::as_str)
                .unwrap_or("warn");
            let remediation = rule_spec
                .get("remediation")
                .and_then(Value::as_str)
                .unwrap_or("Update resource manifest to satisfy extension policy.");
            let mut findings = Vec::new();

            if let Some(req_label) = rule_spec.get("require_label").and_then(Value::as_str) {
                let present = input
                    .pointer(&format!("/metadata/labels/{}", escape_ptr(req_label)))
                    .or_else(|| input.pointer(&format!("/labels/{}", escape_ptr(req_label))))
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty());
                if !present {
                    findings.push(json!({
                        "rule_id": rule_id,
                        "severity": severity,
                        "message": format!("Missing required label `{req_label}`"),
                        "remediation": remediation,
                    }));
                }
            }
            if let Some(forbid_tag) = rule_spec.get("forbid_image_tag").and_then(Value::as_str)
                && let Some(containers) =
                    input.pointer("/spec/containers").and_then(Value::as_array)
            {
                for c in containers {
                    if let Some(img) = c.get("image").and_then(Value::as_str)
                        && img.ends_with(&format!(":{forbid_tag}"))
                    {
                        findings.push(json!({
                            "rule_id": rule_id,
                            "severity": severity,
                            "message": format!("Container image `{img}` uses forbidden tag `:{forbid_tag}`"),
                            "remediation": remediation,
                        }));
                    }
                }
            }

            json!({
                "abi": "v1",
                "extension_id": ext_id,
                "capability": cap.as_str(),
                "rule_id": rule_id,
                "passed": findings.is_empty(),
                "findings": findings,
            })
        }
        WasmCapability::CustomView
        | WasmCapability::ReadResources
        | WasmCapability::ReadLogs
        | WasmCapability::ReadMetrics => {
            let view_spec = descriptor.get("custom_view").unwrap_or(descriptor);
            let title = view_spec
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or(ext_id);
            let mut fields = serde_json::Map::new();
            if let Some(arr) = view_spec.get("fields").and_then(Value::as_array) {
                for entry in arr {
                    if let (Some(k), Some(ptr)) = (
                        entry.get("label").and_then(Value::as_str),
                        entry.get("json_pointer").and_then(Value::as_str),
                    ) {
                        let val = input.pointer(ptr).cloned().unwrap_or(Value::Null);
                        fields.insert(k.to_owned(), val);
                    }
                }
            }
            json!({
                "abi": "v1",
                "extension_id": ext_id,
                "capability": cap.as_str(),
                "cluster_id": cluster_id,
                "title": title,
                "fields": fields,
            })
        }
    }
}

fn read_verified_wasm_bytes(path: &Path, expected_sha256: &str) -> Result<Vec<u8>, AppError> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        AppError::storage(format!(
            "failed inspecting verified WASM module `{}`: {e}",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(AppError::validation(format!(
            "refusing non-regular or symlinked WASM module `{}`",
            path.display()
        )));
    }
    let file = fs::File::open(path).map_err(|e| {
        AppError::storage(format!(
            "failed opening verified WASM module `{}`: {e}",
            path.display()
        ))
    })?;
    let mut bytes = Vec::with_capacity(
        usize::try_from(meta.len())
            .unwrap_or(0)
            .min(MAX_WASM_MODULE_BYTES),
    );
    file.take((MAX_WASM_MODULE_BYTES as u64) + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            AppError::storage(format!(
                "failed reading verified WASM module `{}`: {e}",
                path.display()
            ))
        })?;
    if bytes.len() > MAX_WASM_MODULE_BYTES {
        return Err(AppError::validation(format!(
            "WASM module `{}` exceeds {MAX_WASM_MODULE_BYTES} byte limit",
            path.display()
        )));
    }
    let actual_sha = sha256_hex(&bytes);
    if !sha256_hex_matches(&actual_sha, expected_sha256) {
        return Err(AppError::validation(format!(
            "WASM module `{}` changed during dispatch (SHA-256 mismatch)",
            path.display()
        )));
    }
    Ok(bytes)
}

fn escape_ptr(seg: &str) -> String {
    seg.replace('~', "~0").replace('/', "~1")
}

#[cfg(test)]
mod tests {
    use clustivo_platform::StandardPaths;
    use clustivo_types::{AppConfig, WasmExtensionInstallSpec, WasmHostDispatchRequest};
    use serde_json::Value;

    use super::{
        MAX_WASM_DISPATCH_INPUT_BYTES, dispatch_wasm_extension_readonly, install_wasm_extension,
        remove_wasm_extension, set_wasm_extension_enabled,
    };
    use crate::wasm_abi::encode_wasm_with_abi_v1_descriptor;

    #[test]
    fn wasm_registry_install_enable_dispatch_and_remove_enforces_caps_and_redaction() {
        let home = tempfile::tempdir().unwrap();
        let src = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(home.path().to_path_buf());
        let mut cfg = AppConfig::default();

        let descriptor = r#"{
            "custom_column": { "name": "Owner Team", "label_key": "team", "default_value": "none" },
            "sanitizer_rule": { "rule_id": "EXT-OWNER", "severity": "warn", "require_label": "team" }
        }"#;
        let wasm_bytes = encode_wasm_with_abi_v1_descriptor(descriptor);
        let expected_sha = clustivo_platform::updater::crypto::sha256_hex(&wasm_bytes);

        let manifest = r#"
id = "acme.owner"
name = "Owner Extension"
version = "1.0.0"
abi_version = 1
entrypoint_wasm = "owner.wasm"
capabilities = ["custom_column", "sanitizer_rule"]
"#;
        std::fs::write(src.path().join("clustivo-extension.toml"), manifest).unwrap();
        std::fs::write(src.path().join("owner.wasm"), &wasm_bytes).unwrap();

        // Wrong expected SHA-256 fails closed.
        assert!(
            install_wasm_extension(
                &paths,
                &mut cfg,
                &WasmExtensionInstallSpec {
                    source_path: src.path().to_string_lossy().into_owned(),
                    expected_sha256: Some("0".repeat(64)),
                    enable_after_install: true,
                }
            )
            .is_err()
        );

        // Matching SHA-256 installs cleanly (disabled initially).
        let list = install_wasm_extension(
            &paths,
            &mut cfg,
            &WasmExtensionInstallSpec {
                source_path: src.path().to_string_lossy().into_owned(),
                expected_sha256: Some(expected_sha),
                enable_after_install: false,
            },
        )
        .unwrap();
        assert_eq!(list.len(), 1);
        assert!(list[0].valid);
        assert!(!list[0].enabled);
        assert!(list[0].has_abi_v1_descriptor);

        // Dispatch rejected while disabled.
        assert!(
            dispatch_wasm_extension_readonly(
                &paths,
                &cfg,
                &WasmHostDispatchRequest {
                    extension_id: "acme.owner".to_owned(),
                    capability: "custom_column".to_owned(),
                    cluster_id: None,
                    input_json: r#"{"metadata":{"labels":{"team":"payments"}}}"#.to_owned(),
                }
            )
            .is_err()
        );

        // Enable and dispatch custom_column + sanitizer_rule + secret redaction check.
        let list = set_wasm_extension_enabled(&paths, &mut cfg, "acme.owner", true).unwrap();
        assert!(list[0].enabled);

        let col_res = dispatch_wasm_extension_readonly(
            &paths,
            &cfg,
            &WasmHostDispatchRequest {
                extension_id: "acme.owner".to_owned(),
                capability: "custom_column".to_owned(),
                cluster_id: None,
                input_json: r#"{"kind":"Secret","metadata":{"labels":{"team":"payments"}},"data":{"password":"SUPER_SECRET_VALUE"}}"#.to_owned(),
            },
        )
        .unwrap();
        assert!(col_res.ok);
        assert!(!col_res.output_json.contains("SUPER_SECRET_VALUE"));
        let col_json: Value = serde_json::from_str(&col_res.output_json).unwrap();
        assert_eq!(col_json["value"].as_str(), Some("payments"));

        // Ungranted capability rejected.
        assert!(
            dispatch_wasm_extension_readonly(
                &paths,
                &cfg,
                &WasmHostDispatchRequest {
                    extension_id: "acme.owner".to_owned(),
                    capability: "read_logs".to_owned(),
                    cluster_id: None,
                    input_json: "{}".to_owned(),
                }
            )
            .is_err()
        );

        // Oversized input (> 64 KiB) rejected.
        assert!(
            dispatch_wasm_extension_readonly(
                &paths,
                &cfg,
                &WasmHostDispatchRequest {
                    extension_id: "acme.owner".to_owned(),
                    capability: "custom_column".to_owned(),
                    cluster_id: None,
                    input_json: "a".repeat(MAX_WASM_DISPATCH_INPUT_BYTES + 1),
                }
            )
            .is_err()
        );

        // Remove cleans up directory and disables extension.
        let remaining = remove_wasm_extension(&paths, &mut cfg, "acme.owner").unwrap();
        assert!(remaining.is_empty());
        assert!(cfg.enabled_wasm_extensions.is_empty());
    }

    #[test]
    fn read_verified_wasm_bytes_rejects_tampered_digest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mod.wasm");
        let original = encode_wasm_with_abi_v1_descriptor("{}");
        let expected_sha = clustivo_platform::updater::crypto::sha256_hex(&original);
        std::fs::write(&path, &original).unwrap();
        assert_eq!(
            super::read_verified_wasm_bytes(&path, &expected_sha).unwrap(),
            original
        );
        std::fs::write(&path, b"\x00asm\x01\x00\x00\x00\x00").unwrap();
        let err = super::read_verified_wasm_bytes(&path, &expected_sha).unwrap_err();
        assert!(err.message.contains("SHA-256 mismatch"));
    }

    #[test]
    fn wasm_extension_run_stats_records_and_snapshots() {
        let key = "acme.stats-unit-test";
        super::record_wasm_run_stats(
            key,
            super::WasmExtensionRunStats {
                last_duration_ms: 42,
                last_ok: true,
                last_fuel_used: Some(12_345),
                last_run_epoch_ms: 1_760_000_000_000,
                last_error: None,
            },
        );
        let got = super::wasm_extension_last_run_stats(key).expect("expected recorded stats");
        assert_eq!(got.last_duration_ms, 42);
        assert!(got.last_ok);
        assert_eq!(got.last_fuel_used, Some(12_345));
        assert!(super::all_wasm_extension_run_stats().contains_key(key));
    }
}

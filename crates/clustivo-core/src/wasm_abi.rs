//! Lightweight sandboxed WASM extension manifest & ABI loader (`F-15.4`).
//!
//! Ships a clean, zero-heavy-runtime ABI & manifest verifier ready for future SDK expansion:
//! - Parses `clustivo-extension.toml` manifests from `<config_dir>/extensions/<id>/`.
//! - Enforces ABI version `1` and strictly read-only capability grants (rejecting privileged
//!   capabilities like raw secret access, network mutation, or host process execution).
//! - Verifies `.wasm` binary magic (`\0asm`), WASM v1 header (`01 00 00 00`), size bounds,
//!   and structural section framing without executing untrusted bytecode.

use std::io::Read;
use std::path::{Component, Path, PathBuf};

use clustivo_platform::StandardPaths;
use clustivo_types::{AppError, ErrorKind, WasmExtensionSummary};

/// Standard WebAssembly binary magic header (`\0asm`).
pub const WASM_MAGIC: [u8; 4] = [0x00, 0x61, 0x73, 0x6d];

/// Standard WebAssembly MVP / v1 binary format version (`1`).
pub const WASM_BINARY_VERSION_1: [u8; 4] = [0x01, 0x00, 0x00, 0x00];

/// Current Clustivo WASM extension ABI contract version.
pub const CLUSTIVO_WASM_ABI_VERSION: u32 = 1;

/// Maximum `.wasm` module binary size accepted by the loader (16 MiB).
pub const MAX_WASM_MODULE_BYTES: usize = 16 * 1024 * 1024;

/// Strictly read-only capability tokens grantable to a WASM extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WasmCapability {
    ReadResources,
    ReadLogs,
    ReadMetrics,
    CustomColumn,
    CustomView,
    SanitizerRule,
}

impl WasmCapability {
    /// Parses a capability token from `clustivo-extension.toml`.
    /// Rejects unknown or privileged tokens (e.g. `read_secrets_raw`, `exec_process`, `mutate`).
    pub fn parse(raw: &str) -> Result<Self, AppError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "read_resources" => Ok(Self::ReadResources),
            "read_logs" => Ok(Self::ReadLogs),
            "read_metrics" => Ok(Self::ReadMetrics),
            "custom_column" => Ok(Self::CustomColumn),
            "custom_view" => Ok(Self::CustomView),
            "sanitizer_rule" => Ok(Self::SanitizerRule),
            other => Err(AppError::validation(format!(
                "WASM extension capability `{other}` is unsupported or disallowed (only read-only UI/analysis capabilities are permitted)"
            ))),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadResources => "read_resources",
            Self::ReadLogs => "read_logs",
            Self::ReadMetrics => "read_metrics",
            Self::CustomColumn => "custom_column",
            Self::CustomView => "custom_view",
            Self::SanitizerRule => "sanitizer_rule",
        }
    }
}

/// Parsed `clustivo-extension.toml` manifest descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WasmExtensionManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub abi_version: u32,
    pub entrypoint_wasm: String,
    pub description: String,
    pub author: Option<String>,
    pub capabilities: Vec<WasmCapability>,
}

/// Structural metadata extracted from a verified `.wasm` module binary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WasmBinaryInfo {
    pub byte_len: usize,
    pub version: u32,
    pub section_ids: Vec<u8>,
}

/// Validated WASM extension ready for future host runtime instantiation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedWasmExtension {
    pub manifest: WasmExtensionManifest,
    pub wasm_path: PathBuf,
    pub binary_info: WasmBinaryInfo,
}

/// Parses and validates a `clustivo-extension.toml` manifest document.
pub fn parse_extension_manifest_toml(raw: &str) -> Result<WasmExtensionManifest, AppError> {
    let mut id = None;
    let mut name = None;
    let mut version = None;
    let mut abi_version = None;
    let mut entrypoint_wasm = None;
    let mut description = String::new();
    let mut author = None;
    let mut capabilities = Vec::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('[') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "id" => id = Some(unquote(val)),
            "name" => name = Some(unquote(val)),
            "version" => version = Some(unquote(val)),
            "abi_version" => {
                let parsed = val
                    .parse::<u32>()
                    .map_err(|_| AppError::validation(format!("invalid `abi_version`: `{val}`")))?;
                abi_version = Some(parsed);
            }
            "entrypoint_wasm" => entrypoint_wasm = Some(unquote(val)),
            "description" => description = unquote(val),
            "author" => {
                let a = unquote(val);
                if !a.is_empty() {
                    author = Some(a);
                }
            }
            "capabilities" => {
                let inner = val.trim_start_matches('[').trim_end_matches(']').trim();
                if !inner.is_empty() {
                    for item in inner.split(',') {
                        let tok = unquote(item.trim());
                        if !tok.is_empty() {
                            capabilities.push(WasmCapability::parse(&tok)?);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let id = id
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::validation("extension manifest missing `id`"))?;
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(AppError::validation(format!(
            "extension `id` `{id}` contains invalid characters"
        )));
    }
    let name = name
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::validation("extension manifest missing `name`"))?;
    let version = version
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::validation("extension manifest missing `version`"))?;
    let abi_version = abi_version.unwrap_or(CLUSTIVO_WASM_ABI_VERSION);
    if abi_version != CLUSTIVO_WASM_ABI_VERSION {
        return Err(AppError::validation(format!(
            "unsupported WASM extension `abi_version` {abi_version} (expected {CLUSTIVO_WASM_ABI_VERSION})"
        )));
    }
    let entrypoint_wasm = entrypoint_wasm
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::validation("extension manifest missing `entrypoint_wasm`"))?;
    validate_entrypoint_wasm_path(&entrypoint_wasm)?;

    Ok(WasmExtensionManifest {
        id,
        name,
        version,
        abi_version,
        entrypoint_wasm,
        description,
        author,
        capabilities,
    })
}

/// Verifies a `.wasm` binary header (`\0asm` magic + version `1`) and walks WASM section
/// framing to verify structural integrity without executing untrusted bytecode.
pub fn verify_wasm_binary_header(bytes: &[u8]) -> Result<WasmBinaryInfo, AppError> {
    if bytes.len() < 8 {
        return Err(AppError::validation(
            "WASM binary too short (must be at least 8 bytes)",
        ));
    }
    if bytes.len() > MAX_WASM_MODULE_BYTES {
        return Err(AppError::validation(format!(
            "WASM binary exceeds max allowed size ({MAX_WASM_MODULE_BYTES} bytes)"
        )));
    }
    if bytes[0..4] != WASM_MAGIC {
        return Err(AppError::validation(
            "invalid WASM magic bytes (expected \\0asm)",
        ));
    }
    if bytes[4..8] != WASM_BINARY_VERSION_1 {
        let ver = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        return Err(AppError::validation(format!(
            "unsupported WASM binary version {ver} (expected 1)"
        )));
    }

    let mut section_ids = Vec::new();
    let mut pos = 8_usize;
    while pos < bytes.len() {
        let sec_id = bytes[pos];
        pos += 1;
        if sec_id > 12 {
            return Err(AppError::validation(format!(
                "invalid WASM section id {sec_id}"
            )));
        }
        let (sec_len, consumed) = decode_leb128_u32(&bytes[pos..])?;
        pos = pos.saturating_add(consumed);
        let end = pos.saturating_add(sec_len as usize);
        if end > bytes.len() {
            return Err(AppError::validation(format!(
                "truncated WASM section {sec_id} (declared {sec_len} bytes)"
            )));
        }
        section_ids.push(sec_id);
        pos = end;
    }

    Ok(WasmBinaryInfo {
        byte_len: bytes.len(),
        version: 1,
        section_ids,
    })
}

/// Loads and validates a single extension directory containing `clustivo-extension.toml`
/// and its referenced `.wasm` module binary, enforcing symlink rejection, canonical directory
/// containment, and bounded streaming reads (`SEC-14`).
pub fn load_wasm_extension_dir(dir: &Path) -> Result<LoadedWasmExtension, AppError> {
    let canonical_dir = std::fs::canonicalize(dir).map_err(|e| {
        AppError::new(
            ErrorKind::Config,
            format!(
                "failed resolving WASM extension dir `{}`: {e}",
                dir.display()
            ),
        )
    })?;
    let manifest_path = dir.join("clustivo-extension.toml");
    ensure_regular_non_symlink(&manifest_path, "WASM extension manifest")?;
    let canonical_manifest = std::fs::canonicalize(&manifest_path).map_err(|e| {
        AppError::new(
            ErrorKind::Config,
            format!(
                "failed resolving WASM extension manifest `{}`: {e}",
                manifest_path.display()
            ),
        )
    })?;
    if !canonical_manifest.starts_with(&canonical_dir) {
        return Err(AppError::validation(format!(
            "WASM extension manifest `{}` escapes extension directory",
            manifest_path.display()
        )));
    }
    let raw = std::fs::read_to_string(&canonical_manifest).map_err(|e| {
        AppError::new(
            ErrorKind::Config,
            format!(
                "failed reading WASM extension manifest `{}`: {e}",
                manifest_path.display()
            ),
        )
    })?;
    let manifest = parse_extension_manifest_toml(&raw)?;
    let wasm_path = dir.join(&manifest.entrypoint_wasm);
    ensure_regular_non_symlink(&wasm_path, "WASM module")?;
    let canonical_wasm = std::fs::canonicalize(&wasm_path).map_err(|e| {
        AppError::new(
            ErrorKind::Config,
            format!(
                "failed resolving WASM module `{}`: {e}",
                wasm_path.display()
            ),
        )
    })?;
    if !canonical_wasm.starts_with(&canonical_dir) {
        return Err(AppError::validation(format!(
            "WASM module `{}` escapes extension directory",
            wasm_path.display()
        )));
    }

    let file = std::fs::File::open(&canonical_wasm).map_err(|e| {
        AppError::new(
            ErrorKind::Config,
            format!("failed opening WASM module `{}`: {e}", wasm_path.display()),
        )
    })?;
    let mut wasm_bytes = Vec::new();
    file.take((MAX_WASM_MODULE_BYTES + 1) as u64)
        .read_to_end(&mut wasm_bytes)
        .map_err(|e| {
            AppError::new(
                ErrorKind::Config,
                format!("failed reading WASM module `{}`: {e}", wasm_path.display()),
            )
        })?;
    if wasm_bytes.len() > MAX_WASM_MODULE_BYTES {
        return Err(AppError::validation(format!(
            "WASM binary exceeds max allowed size ({MAX_WASM_MODULE_BYTES} bytes)"
        )));
    }
    let binary_info = verify_wasm_binary_header(&wasm_bytes)?;
    Ok(LoadedWasmExtension {
        manifest,
        wasm_path: canonical_wasm,
        binary_info,
    })
}

fn validate_entrypoint_wasm_path(entrypoint_wasm: &str) -> Result<(), AppError> {
    if entrypoint_wasm.is_empty()
        || !entrypoint_wasm.ends_with(".wasm")
        || entrypoint_wasm.contains('\\')
        || entrypoint_wasm.contains(':')
        || entrypoint_wasm.chars().any(char::is_control)
    {
        return Err(AppError::validation(format!(
            "extension `entrypoint_wasm` `{entrypoint_wasm}` must be a relative `.wasm` filename"
        )));
    }
    let mut saw_normal = false;
    for comp in Path::new(entrypoint_wasm).components() {
        match comp {
            Component::Normal(_) => saw_normal = true,
            Component::CurDir => {}
            Component::Prefix(_) | Component::RootDir | Component::ParentDir => {
                return Err(AppError::validation(format!(
                    "extension `entrypoint_wasm` `{entrypoint_wasm}` contains disallowed path component"
                )));
            }
        }
    }
    if !saw_normal {
        return Err(AppError::validation(format!(
            "extension `entrypoint_wasm` `{entrypoint_wasm}` must name a `.wasm` file"
        )));
    }
    Ok(())
}

fn ensure_regular_non_symlink(path: &Path, label: &str) -> Result<(), AppError> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| {
        AppError::new(
            ErrorKind::Config,
            format!("failed inspecting {label} `{}`: {e}", path.display()),
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(AppError::validation(format!(
            "{label} `{}` must not be a symlink",
            path.display()
        )));
    }
    if !meta.file_type().is_file() {
        return Err(AppError::validation(format!(
            "{label} `{}` must be a regular file",
            path.display()
        )));
    }
    Ok(())
}

/// Converts a validated [`LoadedWasmExtension`] into a UI-ready [`WasmExtensionSummary`].
#[must_use]
pub fn loaded_extension_to_summary(loaded: &LoadedWasmExtension) -> WasmExtensionSummary {
    WasmExtensionSummary {
        id: loaded.manifest.id.clone(),
        name: loaded.manifest.name.clone(),
        version: loaded.manifest.version.clone(),
        abi_version: loaded.manifest.abi_version,
        description: loaded.manifest.description.clone(),
        author: loaded.manifest.author.clone(),
        capabilities: loaded
            .manifest
            .capabilities
            .iter()
            .map(|c| c.as_str().to_owned())
            .collect(),
        entrypoint_wasm: loaded.manifest.entrypoint_wasm.clone(),
        wasm_bytes: loaded.binary_info.byte_len,
        valid: true,
        error: None,
        ..WasmExtensionSummary::default()
    }
}

fn sorted_extension_dirs(paths: &StandardPaths) -> Vec<PathBuf> {
    let ext_root = paths.config_dir.join("extensions");
    let Ok(entries) = std::fs::read_dir(&ext_root) else {
        return Vec::new();
    };
    let mut dirs: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    dirs
}

/// Discovers all WASM extensions installed under `<config_dir>/extensions/`.
#[must_use]
pub fn discover_wasm_extensions(
    paths: &StandardPaths,
) -> Vec<Result<LoadedWasmExtension, AppError>> {
    sorted_extension_dirs(paths)
        .into_iter()
        .map(|dir| load_wasm_extension_dir(&dir))
        .collect()
}

/// Discovers all WASM extensions under `<config_dir>/extensions/` and projects both valid and
/// invalid extension directories into [`WasmExtensionSummary`] rows for Settings/UI display (`F-15.4`).
#[must_use]
pub fn discover_wasm_extension_summaries(paths: &StandardPaths) -> Vec<WasmExtensionSummary> {
    sorted_extension_dirs(paths)
        .into_iter()
        .map(|dir| {
            let folder_id = dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "unknown".to_owned());
            match load_wasm_extension_dir(&dir) {
                Ok(loaded) => loaded_extension_to_summary(&loaded),
                Err(err) => WasmExtensionSummary {
                    id: folder_id.clone(),
                    name: folder_id,
                    version: String::new(),
                    abi_version: CLUSTIVO_WASM_ABI_VERSION,
                    description: String::new(),
                    author: None,
                    capabilities: Vec::new(),
                    entrypoint_wasm: String::new(),
                    wasm_bytes: 0,
                    valid: false,
                    error: Some(err.message),
                    ..WasmExtensionSummary::default()
                },
            }
        })
        .collect()
}

fn unquote(val: &str) -> String {
    val.trim().trim_matches('"').trim_matches('\'').to_owned()
}

fn decode_leb128_u32(input: &[u8]) -> Result<(u32, usize), AppError> {
    let mut result = 0_u32;
    let mut shift = 0_u32;
    for (idx, &byte) in input.iter().enumerate().take(5) {
        if idx == 4 && (byte & 0xf0) != 0 {
            return Err(AppError::validation(
                "LEB128 u32 overflow in WASM section length",
            ));
        }
        result |= u32::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Ok((result, idx + 1));
        }
        shift += 7;
    }
    Err(AppError::validation(
        "invalid LEB128 section length in WASM module",
    ))
}

//! Lightweight sandboxed WASM extension manifest & ABI loader (`F-15.4`, `F-23.10`, `T3-26`).
//!
//! Ships a clean, zero-heavy-runtime ABI & manifest verifier ready for bounded host dispatch:
//! - Parses `clustivo-extension.toml` manifests via serde-deserialized TOML (`[metadata]` tables,
//!   multi-line `capabilities = [...]`, inline comments).
//! - Enforces ABI version `1` and strictly read-only capability grants (rejecting privileged
//!   capabilities like raw secret access, network mutation, or host process execution).
//! - Verifies `.wasm` binary magic (`\0asm`), WASM v1 header (`01 00 00 00`), size bounds,
//!   strictly ascending section IDs for non-custom sections (`sec_id > 0`), and parses optional
//!   `"clustivo.abi.v1"` custom section declarative descriptors without executing untrusted bytecode.
//! - Computes FIPS 180-4 SHA-256 digests and verifies optional Ed25519 `.minisig` signatures.

use std::io::Read;
use std::path::{Component, Path, PathBuf};

use clustivo_platform::StandardPaths;
use clustivo_platform::updater::crypto::{
    MinisignPublicKey, sha256_hex, verify_minisign_signature,
};
use clustivo_types::{AppError, ErrorKind, WasmExtensionSummary};
use serde::Deserialize;

use crate::presets::parse_toml_document;

/// Standard WebAssembly binary magic header (`\0asm`).
pub const WASM_MAGIC: [u8; 4] = [0x00, 0x61, 0x73, 0x6d];

/// Standard WebAssembly MVP / v1 binary format version (`1`).
pub const WASM_BINARY_VERSION_1: [u8; 4] = [0x01, 0x00, 0x00, 0x00];

/// Current Clustivo WASM extension ABI contract version.
pub const CLUSTIVO_WASM_ABI_VERSION: u32 = 1;

/// Custom WASM section name carrying declarative read-only ABI v1 descriptors (`F-23.10`).
pub const WASM_ABI_V1_CUSTOM_SECTION: &str = "clustivo.abi.v1";

/// Maximum `.wasm` module binary size accepted by the loader (16 MiB).
pub const MAX_WASM_MODULE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum UTF-8 JSON bytes permitted inside a `"clustivo.abi.v1"` custom section (64 KiB).
pub const MAX_WASM_ABI_DESCRIPTOR_BYTES: usize = 64 * 1024;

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
    /// Optional pinned lowercase SHA-256 hex digest declared in the manifest.
    pub sha256: Option<String>,
    /// Optional inline Minisign public key (`RW...`) used to verify `<entrypoint>.minisig`.
    pub minisign_pubkey: Option<String>,
}

/// Structural metadata extracted from a verified `.wasm` module binary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WasmBinaryInfo {
    pub byte_len: usize,
    pub version: u32,
    pub section_ids: Vec<u8>,
    pub sha256_hex: String,
    pub has_abi_v1_descriptor: bool,
    pub abi_v1_descriptor_json: Option<String>,
}

/// Validated WASM extension ready for bounded host inspection & ABI v1 dispatch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedWasmExtension {
    pub manifest: WasmExtensionManifest,
    pub wasm_path: PathBuf,
    pub binary_info: WasmBinaryInfo,
    pub sha256_hex: String,
    /// `true` ONLY when `<entrypoint>.minisig` verified against a user-pinned trusted publisher
    /// key (never from an untrusted archive-bundled self-signed key) (`DR-30`).
    pub signature_verified: bool,
    /// `true` when `<entrypoint>.minisig` cryptographically verified against an archive-bundled
    /// self-signed key (`manifest.minisign_pubkey` or `<entrypoint>.pub`) (`DR-30`).
    pub self_signed_valid: bool,
}

const MAX_WASM_MANIFEST_BYTES: usize = 64 * 1024;
const MAX_WASM_SIGNATURE_BYTES: usize = 64 * 1024;

#[derive(Debug, Default, Deserialize)]
struct RawExtensionMetadata {
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    author: Option<String>,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    minisign_pubkey: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct RawExtensionManifest {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    abi_version: Option<u32>,
    #[serde(default)]
    entrypoint_wasm: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    author: Option<String>,
    #[serde(default)]
    capabilities: Vec<String>,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    minisign_pubkey: Option<String>,
    #[serde(default)]
    metadata: Option<RawExtensionMetadata>,
}

/// Parses and validates a `clustivo-extension.toml` manifest document using structured TOML
/// deserialization (supporting multi-line arrays, inline comments, and `[metadata]` headers, `T3-26`).
pub fn parse_extension_manifest_toml(raw: &str) -> Result<WasmExtensionManifest, AppError> {
    let doc_value = parse_toml_document(raw).map_err(|e| {
        AppError::validation(format!("invalid extension manifest TOML: {}", e.message))
    })?;
    let parsed: RawExtensionManifest = serde_json::from_value(doc_value).map_err(|e| {
        AppError::validation(format!("invalid extension manifest TOML fields: {e}"))
    })?;

    let id = parsed
        .id
        .map(|s| s.trim().to_owned())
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
    let name = parsed
        .name
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::validation("extension manifest missing `name`"))?;
    let version = parsed
        .version
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::validation("extension manifest missing `version`"))?;
    let abi_version = parsed.abi_version.unwrap_or(CLUSTIVO_WASM_ABI_VERSION);
    if abi_version != CLUSTIVO_WASM_ABI_VERSION {
        return Err(AppError::validation(format!(
            "unsupported WASM extension `abi_version` {abi_version} (expected {CLUSTIVO_WASM_ABI_VERSION})"
        )));
    }
    let entrypoint_wasm = parsed
        .entrypoint_wasm
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::validation("extension manifest missing `entrypoint_wasm`"))?;
    validate_entrypoint_wasm_path(&entrypoint_wasm)?;

    let mut capabilities = Vec::with_capacity(parsed.capabilities.len());
    for raw_cap in &parsed.capabilities {
        let cap = WasmCapability::parse(raw_cap)?;
        if !capabilities.contains(&cap) {
            capabilities.push(cap);
        }
    }

    let meta = parsed.metadata.unwrap_or_default();
    let description = parsed.description.or(meta.description).unwrap_or_default();
    let author = parsed
        .author
        .or(meta.author)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let sha256 = parsed
        .sha256
        .or(meta.sha256)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    if let Some(ref digest) = sha256
        && (digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(AppError::validation(format!(
            "extension manifest `sha256` `{digest}` is not a valid 64-character hex digest"
        )));
    }
    let minisign_pubkey = parsed
        .minisign_pubkey
        .or(meta.minisign_pubkey)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    Ok(WasmExtensionManifest {
        id,
        name,
        version,
        abi_version,
        entrypoint_wasm,
        description,
        author,
        capabilities,
        sha256,
        minisign_pubkey,
    })
}

/// Verifies a `.wasm` binary header (`\0asm` magic + version `1`), enforces strictly ascending
/// section IDs for non-custom sections (`sec_id > 0`, `T3-26`), computes SHA-256, and extracts
/// any optional `"clustivo.abi.v1"` custom section declarative JSON descriptor (`F-23.10`).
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
    let mut last_non_custom_rank: Option<(u8, u8)> = None;
    let mut abi_v1_descriptor_json: Option<String> = None;
    let mut pos = 8_usize;

    // WebAssembly Binary Specification §5.5.2 canonical section order:
    // Type(1)..Element(9) -> DataCount(12) -> Code(10) -> Data(11) (`BUG-22`).
    let section_order_rank = |id: u8| -> u8 {
        match id {
            1..=9 => id,
            12 => 10,
            10 => 11,
            11 => 12,
            other => other,
        }
    };

    while pos < bytes.len() {
        let sec_id = bytes[pos];
        pos += 1;
        if sec_id > 12 {
            return Err(AppError::validation(format!(
                "invalid WASM section id {sec_id}"
            )));
        }
        if sec_id > 0 {
            let rank = section_order_rank(sec_id);
            if let Some((prev_id, prev_rank)) = last_non_custom_rank
                && rank <= prev_rank
            {
                return Err(AppError::validation(format!(
                    "out-of-order or duplicate WASM section id {sec_id} after {prev_id}"
                )));
            }
            last_non_custom_rank = Some((sec_id, rank));
        }

        let (sec_len, consumed) = decode_leb128_u32(&bytes[pos..])?;
        pos = pos.saturating_add(consumed);
        let end = pos.saturating_add(sec_len as usize);
        if end > bytes.len() {
            return Err(AppError::validation(format!(
                "truncated WASM section {sec_id} (declared {sec_len} bytes)"
            )));
        }

        if sec_id == 0 {
            let section_payload = &bytes[pos..end];
            if let Some(desc_json) = parse_custom_abi_v1_section(section_payload)? {
                abi_v1_descriptor_json = Some(desc_json);
            }
        }

        section_ids.push(sec_id);
        pos = end;
    }

    let has_abi_v1_descriptor = abi_v1_descriptor_json.is_some();
    Ok(WasmBinaryInfo {
        byte_len: bytes.len(),
        version: 1,
        section_ids,
        sha256_hex: sha256_hex(bytes),
        has_abi_v1_descriptor,
        abi_v1_descriptor_json,
    })
}

fn parse_custom_abi_v1_section(payload: &[u8]) -> Result<Option<String>, AppError> {
    if payload.is_empty() {
        // Minimal/placeholder custom section (`id=0, len=0`) has no `"clustivo.abi.v1"` descriptor.
        return Ok(None);
    }
    let (name_len, consumed) = decode_leb128_u32(payload)?;
    let name_end = consumed.saturating_add(name_len as usize);
    if name_end > payload.len() {
        return Err(AppError::validation(
            "truncated WASM custom section name length",
        ));
    }
    let name = std::str::from_utf8(&payload[consumed..name_end])
        .map_err(|_| AppError::validation("non-UTF-8 WASM custom section name"))?;
    if name != WASM_ABI_V1_CUSTOM_SECTION {
        return Ok(None);
    }
    let body = &payload[name_end..];
    if body.len() > MAX_WASM_ABI_DESCRIPTOR_BYTES {
        return Err(AppError::validation(format!(
            "WASM `{WASM_ABI_V1_CUSTOM_SECTION}` descriptor exceeds {MAX_WASM_ABI_DESCRIPTOR_BYTES} bytes"
        )));
    }
    let json_str = std::str::from_utf8(body).map_err(|_| {
        AppError::validation(format!(
            "WASM `{WASM_ABI_V1_CUSTOM_SECTION}` custom section is not valid UTF-8"
        ))
    })?;
    // Validate JSON syntax eagerly without executing bytecode.
    let _: serde_json::Value = serde_json::from_str(json_str).map_err(|e| {
        AppError::validation(format!(
            "WASM `{WASM_ABI_V1_CUSTOM_SECTION}` descriptor is invalid JSON: {e}"
        ))
    })?;
    Ok(Some(json_str.to_owned()))
}

/// Encodes a minimal valid WASM v1 module embedding a `"clustivo.abi.v1"` custom section
/// carrying `descriptor_json` (useful for declarative extensions & tests).
#[must_use]
pub fn encode_wasm_with_abi_v1_descriptor(descriptor_json: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&WASM_MAGIC);
    out.extend_from_slice(&WASM_BINARY_VERSION_1);

    let name_bytes = WASM_ABI_V1_CUSTOM_SECTION.as_bytes();
    let desc_bytes = descriptor_json.as_bytes();
    let mut custom_body = Vec::new();
    encode_leb128_u32(name_bytes.len() as u32, &mut custom_body);
    custom_body.extend_from_slice(name_bytes);
    custom_body.extend_from_slice(desc_bytes);

    out.push(0x00); // custom section ID
    encode_leb128_u32(custom_body.len() as u32, &mut out);
    out.extend_from_slice(&custom_body);
    out
}

fn encode_leb128_u32(mut val: u32, out: &mut Vec<u8>) {
    loop {
        let mut byte = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn read_bounded_utf8_file(path: &Path, max_bytes: usize, label: &str) -> Result<String, AppError> {
    let file = std::fs::File::open(path).map_err(|e| {
        AppError::new(
            ErrorKind::Config,
            format!("failed opening {label} `{}`: {e}", path.display()),
        )
    })?;
    let mut bytes = Vec::new();
    file.take((max_bytes + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            AppError::new(
                ErrorKind::Config,
                format!("failed reading {label} `{}`: {e}", path.display()),
            )
        })?;
    if bytes.len() > max_bytes {
        return Err(AppError::validation(format!(
            "{label} `{}` exceeds max allowed size ({max_bytes} bytes)",
            path.display()
        )));
    }
    String::from_utf8(bytes).map_err(|e| {
        AppError::validation(format!(
            "{label} `{}` is not valid UTF-8: {e}",
            path.display()
        ))
    })
}

/// Loads user-pinned trusted Minisign publisher public keys from
/// `<paths.config_dir>/trusted-extension-keys/*.pub` (ignoring symlinks and dot-files) (`DR-30`).
#[must_use]
pub fn load_trusted_wasm_pubkeys(paths: &StandardPaths) -> Vec<MinisignPublicKey> {
    let keys_dir = paths.config_dir.join("trusted-extension-keys");
    let Ok(dir_meta) = std::fs::symlink_metadata(&keys_dir) else {
        return Vec::new();
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(&keys_dir) else {
        return Vec::new();
    };
    let mut keys = Vec::new();
    for entry in entries.filter_map(Result::ok) {
        let p = entry.path();
        let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if fname.starts_with('.') || !fname.ends_with(".pub") {
            continue;
        }
        if ensure_regular_non_symlink(&p, "trusted WASM pubkey").is_err() {
            continue;
        }
        if let Ok(raw) = read_bounded_utf8_file(&p, MAX_WASM_SIGNATURE_BYTES, "trusted WASM pubkey")
            && let Ok(pk) = MinisignPublicKey::parse(&raw)
        {
            keys.push(pk);
        }
    }
    keys
}

/// Loads and validates a single extension directory containing `clustivo-extension.toml`
/// and its referenced `.wasm` module binary, enforcing symlink rejection, canonical directory
/// containment, bounded streaming reads (`SEC-14`, `DR-43`), optional SHA-256 pinning, and
/// Ed25519 `.minisig` verification (`F-23.10`, `DR-30`).
///
/// Without pinned trusted publisher keys, archive-bundled signatures validate integrity into
/// `self_signed_valid` while keeping `signature_verified == false`.
pub fn load_wasm_extension_dir(dir: &Path) -> Result<LoadedWasmExtension, AppError> {
    load_wasm_extension_dir_with_trusted_keys(dir, &[])
}

/// Loads and validates a WASM extension directory against an explicit list of user-pinned
/// trusted Minisign publisher public keys (`DR-30`).
pub fn load_wasm_extension_dir_with_trusted_keys(
    dir: &Path,
    trusted_pubkeys: &[MinisignPublicKey],
) -> Result<LoadedWasmExtension, AppError> {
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
    let raw = read_bounded_utf8_file(
        &canonical_manifest,
        MAX_WASM_MANIFEST_BYTES,
        "WASM extension manifest",
    )?;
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
    let actual_sha = binary_info.sha256_hex.clone();

    if let Some(ref pinned_sha) = manifest.sha256
        && !clustivo_platform::updater::crypto::sha256_hex_matches(&actual_sha, pinned_sha)
    {
        return Err(AppError::validation(format!(
            "WASM module `{}` SHA-256 mismatch: expected `{pinned_sha}`, got `{actual_sha}`",
            manifest.id
        )));
    }

    // Optional sibling Ed25519 `.minisig` verification (`F-23.10`, `DR-30`):
    // - `signature_verified = true` ONLY when verified against a user-pinned key in `trusted_pubkeys`.
    // - Archive-bundled keys (`manifest.minisign_pubkey` or `<entrypoint>.pub`) still fail closed
    //   when the signature is invalid, setting `self_signed_valid = true` without granting
    //   `signature_verified = true` unless that key is also pinned in `trusted_pubkeys`.
    let sig_path = PathBuf::from(format!("{}.minisig", canonical_wasm.display()));
    let pub_path = PathBuf::from(format!("{}.pub", canonical_wasm.display()));
    let (signature_verified, self_signed_valid) = if sig_path.exists() {
        ensure_regular_non_symlink(&sig_path, "WASM minisig signature")?;
        let sig_text = read_bounded_utf8_file(
            &sig_path,
            MAX_WASM_SIGNATURE_BYTES,
            "WASM minisig signature",
        )?;

        let trusted_ok = trusted_pubkeys
            .iter()
            .any(|tpk| verify_minisign_signature(tpk, &wasm_bytes, &sig_text).is_ok());

        let bundled_pubkey_raw = if let Some(ref pk) = manifest.minisign_pubkey {
            Some(pk.clone())
        } else if pub_path.exists() {
            ensure_regular_non_symlink(&pub_path, "WASM minisig public key")?;
            Some(read_bounded_utf8_file(
                &pub_path,
                MAX_WASM_SIGNATURE_BYTES,
                "WASM minisig public key",
            )?)
        } else {
            None
        };

        let self_ok = if let Some(raw_pk) = bundled_pubkey_raw {
            let pk = MinisignPublicKey::parse(&raw_pk)?;
            verify_minisign_signature(&pk, &wasm_bytes, &sig_text)?;
            true
        } else {
            false
        };

        (trusted_ok, self_ok)
    } else {
        (false, false)
    };

    Ok(LoadedWasmExtension {
        manifest,
        wasm_path: canonical_wasm,
        binary_info,
        sha256_hex: actual_sha,
        signature_verified,
        self_signed_valid,
    })
}

pub(crate) fn validate_entrypoint_wasm_path(entrypoint_wasm: &str) -> Result<(), AppError> {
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
        sha256_hex: loaded.sha256_hex.clone(),
        enabled: false,
        signature_verified: loaded.signature_verified,
        has_abi_v1_descriptor: loaded.binary_info.has_abi_v1_descriptor,
    }
}

pub(crate) fn sorted_extension_dirs(paths: &StandardPaths) -> Vec<PathBuf> {
    let ext_root = paths.config_dir.join("extensions");
    let Ok(root_meta) = std::fs::symlink_metadata(&ext_root) else {
        return Vec::new();
    };
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(&ext_root) else {
        return Vec::new();
    };
    let mut dirs: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            let is_dot_dir = p
                .file_name()
                .and_then(|n| n.to_str())
                .is_none_or(|name| name.starts_with('.'));
            if is_dot_dir {
                return false;
            }
            std::fs::symlink_metadata(p)
                .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_dir())
        })
        .collect();
    dirs.sort();
    dirs
}

/// Discovers all WASM extensions installed under `<config_dir>/extensions/`.
#[must_use]
pub fn discover_wasm_extensions(
    paths: &StandardPaths,
) -> Vec<Result<LoadedWasmExtension, AppError>> {
    let trusted_keys = load_trusted_wasm_pubkeys(paths);
    sorted_extension_dirs(paths)
        .into_iter()
        .map(|dir| load_wasm_extension_dir_with_trusted_keys(&dir, &trusted_keys))
        .collect()
}

/// Discovers all WASM extensions under `<config_dir>/extensions/` and projects both valid and
/// invalid extension directories into [`WasmExtensionSummary`] rows for Settings/UI display (`F-15.4`).
#[must_use]
pub fn discover_wasm_extension_summaries(paths: &StandardPaths) -> Vec<WasmExtensionSummary> {
    let trusted_keys = load_trusted_wasm_pubkeys(paths);
    sorted_extension_dirs(paths)
        .into_iter()
        .map(|dir| {
            let folder_id = dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "unknown".to_owned());
            match load_wasm_extension_dir_with_trusted_keys(&dir, &trusted_keys) {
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

#[cfg(test)]
mod tests {
    use clustivo_platform::updater::crypto::{
        Ed25519Keypair, MinisignAlgorithm, MinisignPublicKey, sign_minisig_document,
    };

    use super::{
        WASM_BINARY_VERSION_1, WASM_MAGIC, WasmCapability, encode_wasm_with_abi_v1_descriptor,
        load_wasm_extension_dir, loaded_extension_to_summary, parse_extension_manifest_toml,
        verify_wasm_binary_header,
    };

    #[test]
    fn t3_26_multiline_toml_comments_metadata_and_ascending_wasm_sections() {
        let manifest_toml = r#"
# Extension manifest with multiline array and metadata table
id = "acme.pod-badges" # inline comment
name = "Acme Pod Badges"
version = "1.2.0"
abi_version = 1
entrypoint_wasm = "badges.wasm"
capabilities = [
    "read_resources", # read-only
    "custom_column",
    "sanitizer_rule",
]

[metadata]
author = "Platform Team"
description = "Displays owner badge column"
"#;
        let parsed = parse_extension_manifest_toml(manifest_toml).unwrap();
        assert_eq!(parsed.id, "acme.pod-badges");
        assert_eq!(parsed.author.as_deref(), Some("Platform Team"));
        assert_eq!(parsed.description, "Displays owner badge column");
        assert_eq!(
            parsed.capabilities,
            vec![
                WasmCapability::ReadResources,
                WasmCapability::CustomColumn,
                WasmCapability::SanitizerRule,
            ]
        );

        // Non-custom sections strictly ascending: [1, 3] passes; [3, 1] and [1, 1] fail!
        let mut valid_wasm = Vec::new();
        valid_wasm.extend_from_slice(&WASM_MAGIC);
        valid_wasm.extend_from_slice(&WASM_BINARY_VERSION_1);
        valid_wasm.extend_from_slice(&[1, 1, 0, 3, 1, 0]);
        assert_eq!(
            verify_wasm_binary_header(&valid_wasm).unwrap().section_ids,
            vec![1, 3]
        );

        let mut out_of_order = Vec::new();
        out_of_order.extend_from_slice(&WASM_MAGIC);
        out_of_order.extend_from_slice(&WASM_BINARY_VERSION_1);
        out_of_order.extend_from_slice(&[3, 1, 0, 1, 1, 0]);
        assert!(verify_wasm_binary_header(&out_of_order).is_err());

        let mut duplicate_sec = Vec::new();
        duplicate_sec.extend_from_slice(&WASM_MAGIC);
        duplicate_sec.extend_from_slice(&WASM_BINARY_VERSION_1);
        duplicate_sec.extend_from_slice(&[1, 1, 0, 1, 1, 0]);
        assert!(verify_wasm_binary_header(&duplicate_sec).is_err());
    }

    #[test]
    fn f23_10_parses_abi_v1_custom_section_sha256_and_minisig_verification() {
        let tmp = tempfile::tempdir().unwrap();
        let desc = r#"{"custom_column":{"label_key":"team","default_value":"unassigned"}}"#;
        let wasm_bytes = encode_wasm_with_abi_v1_descriptor(desc);

        let kp = Ed25519Keypair::from_seed_bytes([0x33; 32]);
        let key_id = [1, 2, 3, 4, 5, 6, 7, 8];
        let pubkey = MinisignPublicKey::from_parts(key_id, kp.public_key());
        let sig_doc = sign_minisig_document(
            &kp,
            key_id,
            MinisignAlgorithm::LegacyEd,
            &wasm_bytes,
            "clustivo ext",
            "file:ext.wasm",
        );

        let manifest = format!(
            "id = \"ext.signed\"\nname = \"Signed Ext\"\nversion = \"0.1.0\"\nabi_version = 1\nentrypoint_wasm = \"ext.wasm\"\ncapabilities = [\"custom_column\"]\nminisign_pubkey = \"{}\"\n",
            pubkey.to_minisign_string()
        );
        std::fs::write(tmp.path().join("clustivo-extension.toml"), manifest).unwrap();
        std::fs::write(tmp.path().join("ext.wasm"), &wasm_bytes).unwrap();
        std::fs::write(tmp.path().join("ext.wasm.minisig"), sig_doc).unwrap();

        // DR-30: Self-signed archive-bundled pubkey validates integrity (`self_signed_valid = true`)
        // without granting trusted `signature_verified = true`.
        let loaded_self = load_wasm_extension_dir(tmp.path()).unwrap();
        assert!(loaded_self.self_signed_valid);
        assert!(!loaded_self.signature_verified);
        assert!(loaded_self.binary_info.has_abi_v1_descriptor);
        assert_eq!(
            loaded_self.binary_info.abi_v1_descriptor_json.as_deref(),
            Some(desc)
        );
        let self_summary = loaded_extension_to_summary(&loaded_self);
        assert_eq!(self_summary.sha256_hex.len(), 64);
        assert!(!self_summary.signature_verified);
        assert!(self_summary.has_abi_v1_descriptor);

        // With user-pinned trusted publisher key, `signature_verified` becomes `true`.
        let loaded_trusted =
            super::load_wasm_extension_dir_with_trusted_keys(tmp.path(), &[pubkey]).unwrap();
        assert!(loaded_trusted.signature_verified);
        let trusted_summary = loaded_extension_to_summary(&loaded_trusted);
        assert!(trusted_summary.signature_verified);
    }

    #[test]
    fn dr30_and_dr43_sorted_extension_dirs_skips_symlinks_and_dot_dirs_and_caps_manifest_size() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = clustivo_platform::StandardPaths::for_home(tmp.path().to_path_buf());
        let ext_root = paths.config_dir.join("extensions");
        std::fs::create_dir_all(ext_root.join("valid-ext")).unwrap();
        std::fs::create_dir_all(ext_root.join(".staging-123")).unwrap();
        std::fs::create_dir_all(ext_root.join(".backup-456")).unwrap();

        #[cfg(unix)]
        {
            let outside = tmp.path().join("outside-ext");
            std::fs::create_dir_all(&outside).unwrap();
            std::os::unix::fs::symlink(&outside, ext_root.join("symlink-ext")).unwrap();
        }

        let dirs = super::sorted_extension_dirs(&paths);
        assert_eq!(dirs.len(), 1);
        assert_eq!(
            dirs[0].file_name().and_then(|n| n.to_str()),
            Some("valid-ext")
        );

        // DR-43: Oversized clustivo-extension.toml (> 64 KiB) is rejected.
        let huge_dir = tmp.path().join("huge-manifest");
        std::fs::create_dir_all(&huge_dir).unwrap();
        std::fs::write(
            huge_dir.join("clustivo-extension.toml"),
            "a".repeat(super::MAX_WASM_MANIFEST_BYTES + 128),
        )
        .unwrap();
        assert!(load_wasm_extension_dir(&huge_dir).is_err());
    }
}

//! Signed WASM Extension Catalog & Trusted Publisher Key Pinning (`P2-1`).
//!
//! Security & fail-closed guarantees:
//! - Supports **local file / directory** catalogs (allowed even when `AppConfig.air_gapped == true`)
//!   and **user-configured HTTPS catalog URLs** (strictly blocked by
//!   [`SafetyGuard::check_network_egress`] when `air_gapped == true`).
//! - Blocks SSRF, loopback, private RFC 1918, link-local, cloud-metadata (`169.254.169.254`),
//!   IPv4-mapped IPv6 bypasses, embedded URL credentials, and non-HTTPS (`http://`, `file://`,
//!   `ftp://`) catalog/artifact URLs via [`clustivo_platform::updater::http::SsrfPolicy`].
//! - **Fail-closed two-layer verification**:
//!   1. `catalog.json` must pass strict Ed25519 `.minisig` verification
//!      (`verify_checksum_manifest_minisig_with_keys`) against a user-pinned publisher key BEFORE
//!      its JSON contents are parsed.
//!   2. Every installed artifact must match BOTH `artifact_sha256` (checked before unpacking any
//!      archive) AND `wasm_sha256`, pass `.wasm.minisig` verification against a user-pinned
//!      trusted publisher key (`loaded.signature_verified == true`), match `entry.id` and ABI v1,
//!      and declare only a subset of the signed catalog entry's read-only capabilities.
//! - Zero new external crates: reuses `clustivo_platform::updater::{crypto, http}`,
//!   `clustivo_platform::read_bounded_local_file`, `crate::safety::SafetyGuard`,
//!   `crate::wasm_abi`, and `crate::wasm_registry`.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use clustivo_platform::updater::crypto::{
    MinisignPublicKey, encode_hex, extract_binary_from_archive_file_to_path, sha256_hex,
    sha256_hex_matches, verify_checksum_manifest_minisig_with_keys,
};
use clustivo_platform::updater::http::{HttpClientError, HttpRequestOptions, SsrfPolicy};
use clustivo_platform::{
    StandardPaths, enforce_private_file_permissions, ensure_private_dir, read_bounded_local_file,
    save_config_atomic, write_export_file_atomic,
};
use clustivo_types::{
    AppConfig, AppError, ErrorKind, TrustedWasmPublisherKey, WasmCatalogEntry,
    WasmCatalogInstallRequest, WasmCatalogSnapshot, WasmCatalogSource, WasmCatalogSourceKind,
    WasmExtensionSummary,
};
use serde::Deserialize;
use tokio_util::sync::CancellationToken;

use crate::real_helpers::current_epoch_ms;
use crate::safety::SafetyGuard;
use crate::wasm_abi::{
    CLUSTIVO_WASM_ABI_VERSION, MAX_WASM_MODULE_BYTES, WasmCapability, load_trusted_wasm_pubkeys,
    load_wasm_extension_dir_with_trusted_keys, parse_extension_manifest_toml,
};
use crate::wasm_registry::{list_wasm_extension_summaries, validate_wasm_extension_id};

/// Maximum size of a signed `catalog.json` manifest (`2 MiB`).
pub const MAX_WASM_CATALOG_MANIFEST_BYTES: usize = 2 * 1024 * 1024;

/// Maximum size of a detached `.minisig` signature document (`64 KiB`).
pub const MAX_WASM_CATALOG_SIG_BYTES: usize = 64 * 1024;

/// Maximum size of a catalog `.wasm` or archive artifact (`16 MiB`).
pub const MAX_WASM_CATALOG_ARTIFACT_BYTES: usize = MAX_WASM_MODULE_BYTES;

/// Maximum number of entries accepted in a single signed catalog manifest.
pub const MAX_WASM_CATALOG_ENTRIES: usize = 512;

/// Maximum HTTPS redirects permitted when fetching a remote catalog or artifact.
pub const MAX_WASM_CATALOG_REDIRECTS: u32 = 3;

/// Supported `catalog.json` schema version.
pub const WASM_CATALOG_SCHEMA_VERSION: u32 = 1;

/// Default HTTP request timeout for remote signed WASM catalogs and artifacts.
pub const WASM_CATALOG_HTTP_TIMEOUT: Duration = Duration::from_secs(20);

/// Default manifest filename inside a local catalog directory.
pub const WASM_CATALOG_FILENAME: &str = "catalog.json";

/// Subdirectory under `<config_dir>` holding pinned publisher `.pub` files.
pub const WASM_TRUSTED_KEYS_DIR_NAME: &str = "trusted-extension-keys";

const MAX_PUBLISHER_LABEL_LEN: usize = 128;
const MINISIGN_KEY_ID_HEX_LEN: usize = 16;

static CATALOG_STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

struct StagingDirGuard(PathBuf);

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        if self.0.exists() {
            drop(fs::remove_dir_all(&self.0));
        }
    }
}

#[derive(Debug, Deserialize)]
struct RawWasmCatalogManifest {
    #[serde(default)]
    catalog_version: u32,
    #[serde(default)]
    entries: Vec<WasmCatalogEntry>,
}

// ---------------------------------------------------------------------------------------------
// Trusted Publisher Public Key Pinning
// ---------------------------------------------------------------------------------------------

/// Adds or updates a pinned trusted WASM publisher Minisign public key (`RW...`), writing
/// `<config_dir>/trusted-extension-keys/<key_id_hex>.pub` atomically with `0o600` permissions
/// and persisting metadata in `AppConfig.trusted_wasm_publishers`.
pub(crate) fn add_trusted_publisher_key(
    paths: &StandardPaths,
    config: &mut AppConfig,
    label: &str,
    minisign_pubkey: &str,
) -> Result<Vec<TrustedWasmPublisherKey>, AppError> {
    let clean_label = validate_publisher_label(label)?;
    let parsed_pk = MinisignPublicKey::parse(minisign_pubkey)?;
    let key_id_hex = parsed_pk.key_id_hex().to_ascii_lowercase();
    let canonical_pubkey = parsed_pk.to_minisign_string();

    let keys_dir = paths.config_dir.join(WASM_TRUSTED_KEYS_DIR_NAME);
    ensure_private_dir(&keys_dir)?;
    let key_path = keys_dir.join(format!("{key_id_hex}.pub"));
    let pub_doc = format!(
        "untrusted comment: clustivo trusted publisher {clean_label}\n{canonical_pubkey}\n"
    );
    write_export_file_atomic(&key_path, pub_doc.as_bytes())?;
    enforce_private_file_permissions(&key_path)?;

    let entry = TrustedWasmPublisherKey {
        key_id_hex: key_id_hex.clone(),
        label: clean_label,
        minisign_pubkey: canonical_pubkey,
        added_at_epoch_ms: current_epoch_ms(),
    };
    if let Some(existing) = config
        .trusted_wasm_publishers
        .iter_mut()
        .find(|k| k.key_id_hex.eq_ignore_ascii_case(&key_id_hex))
    {
        *existing = entry;
    } else {
        config.trusted_wasm_publishers.push(entry);
    }
    save_config_atomic(paths, config)?;

    Ok(list_trusted_publisher_keys(paths, config))
}

/// Removes a pinned trusted WASM publisher key by its 16-hex-char `key_id_hex`.
pub(crate) fn remove_trusted_publisher_key(
    paths: &StandardPaths,
    config: &mut AppConfig,
    key_id_hex: &str,
) -> Result<Vec<TrustedWasmPublisherKey>, AppError> {
    let clean_id = validate_key_id_hex(key_id_hex)?;
    let keys_dir = paths.config_dir.join(WASM_TRUSTED_KEYS_DIR_NAME);
    let key_path = keys_dir.join(format!("{clean_id}.pub"));

    if let Ok(meta) = fs::symlink_metadata(&key_path) {
        if meta.file_type().is_symlink() {
            return Err(AppError::validation(format!(
                "refusing to remove symlinked trusted publisher key `{clean_id}`"
            )));
        }
        let canonical_dir = fs::canonicalize(&keys_dir)?;
        let canonical_key = fs::canonicalize(&key_path)?;
        if !canonical_key.starts_with(&canonical_dir) || canonical_key == canonical_dir {
            return Err(AppError::validation(format!(
                "trusted publisher key path `{clean_id}` escaped keys directory"
            )));
        }
        fs::remove_file(&canonical_key).map_err(|e| {
            AppError::storage(format!(
                "failed removing trusted publisher key `{clean_id}`: {e}"
            ))
        })?;
    }

    config
        .trusted_wasm_publishers
        .retain(|k| !k.key_id_hex.eq_ignore_ascii_case(&clean_id));
    save_config_atomic(paths, config)?;

    Ok(list_trusted_publisher_keys(paths, config))
}

/// Lists all pinned trusted WASM publisher public keys, merging `AppConfig` metadata with any
/// `.pub` files discovered in `<config_dir>/trusted-extension-keys/`.
pub(crate) fn list_trusted_publisher_keys(
    paths: &StandardPaths,
    config: &AppConfig,
) -> Vec<TrustedWasmPublisherKey> {
    let mut by_id: BTreeMap<String, TrustedWasmPublisherKey> = BTreeMap::new();

    for entry in &config.trusted_wasm_publishers {
        if let Ok(pk) = MinisignPublicKey::parse(&entry.minisign_pubkey) {
            let key_id_hex = pk.key_id_hex().to_ascii_lowercase();
            by_id.insert(
                key_id_hex.clone(),
                TrustedWasmPublisherKey {
                    key_id_hex,
                    label: entry.label.trim().to_owned(),
                    minisign_pubkey: pk.to_minisign_string(),
                    added_at_epoch_ms: entry.added_at_epoch_ms,
                },
            );
        }
    }

    for pk in load_trusted_wasm_pubkeys(paths) {
        let key_id_hex = pk.key_id_hex().to_ascii_lowercase();
        by_id
            .entry(key_id_hex.clone())
            .or_insert_with(|| TrustedWasmPublisherKey {
                label: format!("Pinned key {key_id_hex}"),
                key_id_hex,
                minisign_pubkey: pk.to_minisign_string(),
                added_at_epoch_ms: 0,
            });
    }

    let mut out: Vec<TrustedWasmPublisherKey> = by_id.into_values().collect();
    out.sort_by(|a, b| a.label.cmp(&b.label).then(a.key_id_hex.cmp(&b.key_id_hex)));
    out
}

fn resolve_trusted_keys_with_labels(
    paths: &StandardPaths,
    config: &AppConfig,
) -> (Vec<MinisignPublicKey>, BTreeMap<String, String>) {
    let mut keys = Vec::new();
    let mut labels = BTreeMap::new();
    for entry in list_trusted_publisher_keys(paths, config) {
        if let Ok(pk) = MinisignPublicKey::parse(&entry.minisign_pubkey) {
            let id = pk.key_id_hex().to_ascii_lowercase();
            labels.insert(id, entry.label);
            keys.push(pk);
        }
    }
    (keys, labels)
}

// ---------------------------------------------------------------------------------------------
// Catalog Refresh & Fail-Closed Signature Verification
// ---------------------------------------------------------------------------------------------

/// Refreshes either a single configured WASM catalog (`source_id = Some(id)`) or all enabled
/// configured sources (`source_id = None`). Returns an empty list when no sources are configured
/// (zero network calls).
pub(crate) fn refresh_wasm_catalogs(
    paths: &StandardPaths,
    config: &AppConfig,
    source_id: Option<&str>,
    cancel: &CancellationToken,
) -> Result<Vec<WasmCatalogSnapshot>, AppError> {
    if cancel.is_cancelled() {
        return Err(AppError::cancelled());
    }

    let targets: Vec<&WasmCatalogSource> = if let Some(raw_id) = source_id {
        let clean_id = validate_catalog_source_id(raw_id)?;
        let src = config
            .wasm_catalog_sources
            .iter()
            .find(|s| s.id == clean_id)
            .ok_or_else(|| {
                AppError::not_found(format!("WASM catalog source `{clean_id}` not found"))
            })?;
        vec![src]
    } else {
        config
            .wasm_catalog_sources
            .iter()
            .filter(|s| s.enabled)
            .collect()
    };

    if targets.is_empty() {
        return Ok(Vec::new());
    }

    let mut snapshots = Vec::with_capacity(targets.len());
    for source in targets {
        if cancel.is_cancelled() {
            return Err(AppError::cancelled());
        }
        snapshots.push(refresh_wasm_catalog_source(paths, config, source, cancel)?);
    }
    Ok(snapshots)
}

/// Fetches, verifies (fail-closed Ed25519 `.minisig` + trusted publisher pinning), and parses a
/// single [`WasmCatalogSource`].
///
/// Local file/directory catalogs remain accessible when `config.air_gapped == true`.
/// Remote HTTPS catalogs are strictly blocked by [`SafetyGuard::check_network_egress`].
pub(crate) fn refresh_wasm_catalog_source(
    paths: &StandardPaths,
    config: &AppConfig,
    source: &WasmCatalogSource,
    cancel: &CancellationToken,
) -> Result<WasmCatalogSnapshot, AppError> {
    let (snapshot, _local_root) = load_and_verify_catalog_source(paths, config, source, cancel)?;
    Ok(snapshot)
}

fn load_and_verify_catalog_source(
    paths: &StandardPaths,
    config: &AppConfig,
    source: &WasmCatalogSource,
    cancel: &CancellationToken,
) -> Result<(WasmCatalogSnapshot, Option<PathBuf>), AppError> {
    if cancel.is_cancelled() {
        return Err(AppError::cancelled());
    }
    let clean_source_id = validate_catalog_source_id(&source.id)?;

    // Check Air-Gapped egress lock before anything else on remote sources so air-gapped policy
    // always reports a clear Forbidden error.
    let is_local = matches!(source.source, WasmCatalogSourceKind::LocalPath { .. });
    if !is_local {
        SafetyGuard::check_network_egress("Signed WASM remote catalog refresh", config)?;
    }

    let (trusted_keys, key_labels) = resolve_trusted_keys_with_labels(paths, config);
    if trusted_keys.is_empty() {
        return Err(AppError::validation(
            "no trusted WASM publisher keys are pinned; add a publisher public key before loading a signed catalog",
        ));
    }

    let (manifest_bytes, sig_text, expected_filename, local_root) = match &source.source {
        WasmCatalogSourceKind::LocalPath { path } => {
            let (manifest_path, root_dir, expected_name) = resolve_local_catalog_paths(path)?;
            let sig_path = PathBuf::from(format!("{}.minisig", manifest_path.display()));
            let manifest =
                read_bounded_local_file(&manifest_path, MAX_WASM_CATALOG_MANIFEST_BYTES as u64)?;
            let sig_bytes = read_bounded_local_file(&sig_path, MAX_WASM_CATALOG_SIG_BYTES as u64)?;
            let sig = decode_sig_utf8(sig_bytes, "local catalog .minisig")?;
            (manifest, sig, expected_name, Some(root_dir))
        }
        WasmCatalogSourceKind::HttpsUrl { url } => {
            let clean_url = validate_https_catalog_url(url)?;
            let sig_url = derive_sig_url(&clean_url)?;
            let expected_name = extract_url_filename(&clean_url)?;
            let manifest = fetch_https_catalog_bytes(
                &clean_url,
                MAX_WASM_CATALOG_MANIFEST_BYTES,
                WASM_CATALOG_HTTP_TIMEOUT,
                cancel,
            )?;
            let sig_bytes = fetch_https_catalog_bytes(
                &sig_url,
                MAX_WASM_CATALOG_SIG_BYTES,
                WASM_CATALOG_HTTP_TIMEOUT,
                cancel,
            )?;
            let sig = decode_sig_utf8(sig_bytes, "remote catalog .minisig")?;
            (manifest, sig, expected_name, None)
        }
    };

    // Fail-closed cryptographic verification BEFORE parsing any untrusted catalog JSON.
    let verified = verify_checksum_manifest_minisig_with_keys(
        &manifest_bytes,
        &sig_text,
        &expected_filename,
        None,
        &trusted_keys,
    )?;
    let verified_key_id = encode_hex(&verified.key_id).to_ascii_lowercase();
    let verified_label = key_labels
        .get(&verified_key_id)
        .cloned()
        .unwrap_or_else(|| format!("Pinned key {verified_key_id}"));

    let catalog_sha256 = sha256_hex(&manifest_bytes);
    let raw_manifest: RawWasmCatalogManifest =
        serde_json::from_slice(&manifest_bytes).map_err(|e| {
            AppError::validation(format!("invalid signed WASM catalog manifest JSON: {e}"))
        })?;
    if raw_manifest.catalog_version != WASM_CATALOG_SCHEMA_VERSION {
        return Err(AppError::validation(format!(
            "unsupported WASM catalog version {} (expected {WASM_CATALOG_SCHEMA_VERSION})",
            raw_manifest.catalog_version
        )));
    }
    if raw_manifest.entries.len() > MAX_WASM_CATALOG_ENTRIES {
        return Err(AppError::validation(format!(
            "WASM catalog contains {} entries (max {MAX_WASM_CATALOG_ENTRIES})",
            raw_manifest.entries.len()
        )));
    }

    let installed_versions: BTreeMap<String, String> = list_wasm_extension_summaries(paths, config)
        .into_iter()
        .filter(|s| s.valid && !s.version.is_empty())
        .map(|s| (s.id, s.version))
        .collect();

    let mut seen_ids = BTreeSet::new();
    let mut entries = Vec::with_capacity(raw_manifest.entries.len());
    for mut entry in raw_manifest.entries {
        validate_catalog_entry(&mut entry, is_local)?;
        if !seen_ids.insert(entry.id.clone()) {
            return Err(AppError::validation(format!(
                "duplicate WASM catalog entry id `{}`",
                entry.id
            )));
        }
        // Always stamp verified provenance from host verification, never from raw JSON.
        entry.catalog_source_id = clean_source_id.to_owned();
        entry.verified_publisher_key_id = verified_key_id.clone();
        entry.installed_version = installed_versions.get(&entry.id).cloned();
        entries.push(entry);
    }

    let snapshot = WasmCatalogSnapshot {
        source_id: clean_source_id.to_owned(),
        source_name: source.name.trim().to_owned(),
        is_local,
        catalog_version: raw_manifest.catalog_version,
        verified_publisher_key_id: verified_key_id,
        verified_publisher_label: verified_label,
        catalog_sha256,
        entries,
        refreshed_at_epoch_ms: current_epoch_ms(),
    };
    Ok((snapshot, local_root))
}

// ---------------------------------------------------------------------------------------------
// Fail-Closed 1-Click Catalog Install
// ---------------------------------------------------------------------------------------------

/// Re-verifies the target signed catalog, fetches the requested artifact + `.minisig`, enforces
/// pre-unpack SHA-256 + Ed25519 publisher pinning + inner `.wasm` SHA-256 + capability subset
/// checks, and atomically installs the extension into `<config_dir>/extensions/<id>/`.
pub(crate) fn install_wasm_from_catalog(
    paths: &StandardPaths,
    config: &mut AppConfig,
    req: &WasmCatalogInstallRequest,
    cancel: &CancellationToken,
) -> Result<Vec<WasmExtensionSummary>, AppError> {
    if cancel.is_cancelled() {
        return Err(AppError::cancelled());
    }

    let clean_source_id = validate_catalog_source_id(&req.source_id)?;
    let clean_ext_id = validate_wasm_extension_id(&req.extension_id)?.to_owned();
    let source = config
        .wasm_catalog_sources
        .iter()
        .find(|s| s.id == clean_source_id)
        .cloned()
        .ok_or_else(|| {
            AppError::not_found(format!("WASM catalog source `{clean_source_id}` not found"))
        })?;

    // Always re-verify the signed catalog manifest instead of trusting stale UI state.
    let (snapshot, local_root) = load_and_verify_catalog_source(paths, config, &source, cancel)?;
    let entry = snapshot
        .entries
        .into_iter()
        .find(|e| e.id == clean_ext_id)
        .ok_or_else(|| {
            AppError::not_found(format!(
                "WASM extension `{clean_ext_id}` not found in catalog `{clean_source_id}`"
            ))
        })?;

    let (trusted_keys, _) = resolve_trusted_keys_with_labels(paths, config);
    if trusted_keys.is_empty() {
        return Err(AppError::validation(
            "no trusted WASM publisher keys are pinned; refusing catalog install",
        ));
    }

    // Re-check egress lock before artifact download for remote catalogs.
    if !snapshot.is_local {
        SafetyGuard::check_network_egress("Signed WASM artifact download", config)?;
    }

    let artifact_bytes = match &local_root {
        Some(root_dir) => {
            let artifact_path = resolve_contained_local_path(
                root_dir,
                &entry.artifact_location,
                "WASM catalog artifact",
            )?;
            read_bounded_local_file(&artifact_path, MAX_WASM_CATALOG_ARTIFACT_BYTES as u64)?
        }
        None => fetch_https_catalog_bytes(
            &entry.artifact_location,
            MAX_WASM_CATALOG_ARTIFACT_BYTES,
            WASM_CATALOG_HTTP_TIMEOUT,
            cancel,
        )?,
    };

    if artifact_bytes.len() > MAX_WASM_CATALOG_ARTIFACT_BYTES {
        return Err(AppError::validation(format!(
            "WASM catalog artifact `{}` exceeds {MAX_WASM_CATALOG_ARTIFACT_BYTES} byte limit",
            entry.id
        )));
    }

    // Pre-unpack integrity check against the signed catalog manifest.
    let actual_artifact_sha = sha256_hex(&artifact_bytes);
    if !sha256_hex_matches(&actual_artifact_sha, &entry.artifact_sha256) {
        return Err(AppError::validation(format!(
            "WASM catalog artifact `{}` SHA-256 mismatch: expected `{}`, got `{actual_artifact_sha}`",
            entry.id, entry.artifact_sha256
        )));
    }

    // Resolve required `.minisig` signature document (inline or referenced location).
    let minisig_text = resolve_entry_minisig(&entry, local_root.as_deref(), config, cancel)?;

    let ext_root = paths.config_dir.join("extensions");
    ensure_private_dir(&ext_root)?;
    let seq = CATALOG_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let stage_dir = ext_root.join(format!(".catalog-staging-{}-{seq}", std::process::id()));
    ensure_private_dir(&stage_dir)?;
    let stage_guard = StagingDirGuard(stage_dir.clone());

    let staged_wasm_path = stage_catalog_artifact(&entry, &artifact_bytes, &stage_dir, seq)?;

    // Write the detached signature next to the staged `.wasm` so full directory verification runs.
    let staged_sig_path = PathBuf::from(format!("{}.minisig", staged_wasm_path.display()));
    write_staged_private_file(&staged_sig_path, minisig_text.as_bytes())?;

    // Full manifest + WASM header + SHA-256 + Ed25519 `.minisig` verification against pinned keys.
    let loaded = load_wasm_extension_dir_with_trusted_keys(&stage_dir, &trusted_keys)?;
    if !loaded.signature_verified {
        return Err(AppError::validation(format!(
            "WASM extension `{}` rejected: `.wasm.minisig` did not verify against any pinned trusted publisher key",
            entry.id
        )));
    }
    if !sha256_hex_matches(&loaded.sha256_hex, &entry.wasm_sha256) {
        return Err(AppError::validation(format!(
            "WASM extension `{}` inner `.wasm` SHA-256 mismatch: expected `{}`, got `{}`",
            entry.id, entry.wasm_sha256, loaded.sha256_hex
        )));
    }
    if loaded.manifest.id != entry.id {
        return Err(AppError::validation(format!(
            "WASM extension archive manifest id `{}` does not match catalog entry `{}`",
            loaded.manifest.id, entry.id
        )));
    }
    if loaded.manifest.abi_version != CLUSTIVO_WASM_ABI_VERSION {
        return Err(AppError::validation(format!(
            "WASM extension `{}` ABI version {} is unsupported (expected {CLUSTIVO_WASM_ABI_VERSION})",
            entry.id, loaded.manifest.abi_version
        )));
    }

    // Ensure the packaged manifest cannot claim capabilities beyond the signed catalog entry.
    let allowed_caps: HashSet<WasmCapability> = entry
        .capabilities
        .iter()
        .filter_map(|raw| WasmCapability::parse(raw).ok())
        .collect();
    for cap in &loaded.manifest.capabilities {
        if !allowed_caps.contains(cap) {
            return Err(AppError::validation(format!(
                "WASM extension `{}` manifest requests capability `{}` not approved in signed catalog entry",
                entry.id,
                cap.as_str()
            )));
        }
    }

    // Atomic swap into `<config_dir>/extensions/<id>` with backup & rollback.
    let dest_dir = ext_root.join(&clean_ext_id);
    let mut backup_dir: Option<PathBuf> = None;
    let mut created_new_dest = false;
    if let Ok(dest_meta) = fs::symlink_metadata(&dest_dir) {
        if dest_meta.file_type().is_symlink() {
            return Err(AppError::validation(format!(
                "refusing to overwrite symlinked extension dir `{}`",
                dest_dir.display()
            )));
        }
        let backup = ext_root.join(format!(".backup-{clean_ext_id}-{seq}"));
        fs::rename(&dest_dir, &backup).map_err(|e| {
            AppError::storage(format!(
                "failed backing up existing extension `{clean_ext_id}`: {e}"
            ))
        })?;
        if let Err(err) = fs::rename(&stage_dir, &dest_dir) {
            drop(fs::rename(&backup, &dest_dir));
            return Err(AppError::storage(format!(
                "failed installing catalog extension `{clean_ext_id}` atomically: {err}"
            )));
        }
        backup_dir = Some(backup);
    } else {
        fs::rename(&stage_dir, &dest_dir).map_err(|e| {
            AppError::storage(format!(
                "failed installing catalog extension `{clean_ext_id}`: {e}"
            ))
        })?;
        created_new_dest = true;
    }
    drop(stage_guard);

    if req.enable_after_install
        && !config
            .enabled_wasm_extensions
            .iter()
            .any(|id| id == &clean_ext_id)
    {
        config.enabled_wasm_extensions.push(clean_ext_id);
        if let Err(err) = save_config_atomic(paths, config) {
            config.enabled_wasm_extensions.pop();
            if let Some(backup) = backup_dir.take() {
                drop(fs::remove_dir_all(&dest_dir));
                drop(fs::rename(&backup, &dest_dir));
            } else if created_new_dest {
                drop(fs::remove_dir_all(&dest_dir));
            }
            return Err(err);
        }
    }
    if let Some(backup) = backup_dir {
        drop(fs::remove_dir_all(&backup));
    }

    Ok(list_wasm_extension_summaries(paths, config))
}

fn resolve_entry_minisig(
    entry: &WasmCatalogEntry,
    local_root: Option<&Path>,
    config: &AppConfig,
    cancel: &CancellationToken,
) -> Result<String, AppError> {
    if let Some(inline) = entry
        .wasm_minisig
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if inline.len() > MAX_WASM_CATALOG_SIG_BYTES {
            return Err(AppError::validation(format!(
                "WASM catalog entry `{}` inline `.minisig` exceeds {MAX_WASM_CATALOG_SIG_BYTES} bytes",
                entry.id
            )));
        }
        return Ok(inline.to_owned());
    }

    if let Some(sig_loc) = entry
        .wasm_minisig_location
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let sig_bytes = match local_root {
            Some(root_dir) => {
                let sig_path =
                    resolve_contained_local_path(root_dir, sig_loc, "WASM catalog .minisig")?;
                read_bounded_local_file(&sig_path, MAX_WASM_CATALOG_SIG_BYTES as u64)?
            }
            None => {
                SafetyGuard::check_network_egress("Signed WASM signature download", config)?;
                fetch_https_catalog_bytes(
                    sig_loc,
                    MAX_WASM_CATALOG_SIG_BYTES,
                    WASM_CATALOG_HTTP_TIMEOUT,
                    cancel,
                )?
            }
        };
        return decode_sig_utf8(sig_bytes, "WASM catalog artifact .minisig");
    }

    Err(AppError::validation(format!(
        "WASM catalog entry `{}` is missing required `.minisig` signature (unsigned extensions are rejected)",
        entry.id
    )))
}

fn stage_catalog_artifact(
    entry: &WasmCatalogEntry,
    artifact_bytes: &[u8],
    stage_dir: &Path,
    seq: u64,
) -> Result<PathBuf, AppError> {
    let loc_lower = entry
        .artifact_location
        .split(['?', '#'])
        .next()
        .unwrap_or(&entry.artifact_location)
        .to_ascii_lowercase();

    if loc_lower.ends_with(".wasm") {
        let entrypoint = format!("{}.wasm", entry.id);
        let manifest_toml = synthesize_manifest_toml(entry, &entrypoint)?;
        write_staged_private_file(
            &stage_dir.join("clustivo-extension.toml"),
            manifest_toml.as_bytes(),
        )?;
        let staged_wasm = stage_dir.join(&entrypoint);
        write_staged_private_file(&staged_wasm, artifact_bytes)?;
        return Ok(staged_wasm);
    }

    if !(loc_lower.ends_with(".tar.gz")
        || loc_lower.ends_with(".tgz")
        || loc_lower.ends_with(".tar")
        || loc_lower.ends_with(".zip"))
    {
        return Err(AppError::validation(format!(
            "unsupported WASM catalog artifact format `{}` (expected .wasm, .tar.gz, .tgz, .tar, or .zip)",
            entry.artifact_location
        )));
    }

    let archive_name = entry
        .artifact_location
        .split(['?', '#'])
        .next()
        .unwrap_or(&entry.artifact_location)
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::validation("invalid catalog artifact filename"))?;

    let tmp_archive_dir = stage_dir.join(format!(".archive-{}-{seq}", std::process::id()));
    ensure_private_dir(&tmp_archive_dir)?;
    let archive_guard = StagingDirGuard(tmp_archive_dir.clone());
    let tmp_archive_path = tmp_archive_dir.join(archive_name);
    write_staged_private_file(&tmp_archive_path, artifact_bytes)?;

    let staged_manifest = stage_dir.join("clustivo-extension.toml");
    extract_binary_from_archive_file_to_path(
        &tmp_archive_path,
        archive_name,
        "clustivo-extension.toml",
        &staged_manifest,
    )?;
    enforce_private_file_permissions(&staged_manifest)?;

    let raw_manifest = fs::read_to_string(&staged_manifest)?;
    let manifest = parse_extension_manifest_toml(&raw_manifest)?;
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
        &tmp_archive_path,
        archive_name,
        wasm_filename,
        &staged_wasm,
    )?;
    enforce_private_file_permissions(&staged_wasm)?;

    // Optionally extract sibling `.pub` if bundled in the archive (never trusted on its own).
    let expected_pub = format!("{wasm_filename}.pub");
    let dest_pub = PathBuf::from(format!("{}.pub", staged_wasm.display()));
    match extract_binary_from_archive_file_to_path(
        &tmp_archive_path,
        archive_name,
        &expected_pub,
        &dest_pub,
    ) {
        Ok(()) => enforce_private_file_permissions(&dest_pub)?,
        Err(err) if err.kind == ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    drop(archive_guard);
    Ok(staged_wasm)
}

fn synthesize_manifest_toml(
    entry: &WasmCatalogEntry,
    entrypoint: &str,
) -> Result<String, AppError> {
    let mut lines = vec![
        format!("id = {}", toml_basic_string(&entry.id)?),
        format!("name = {}", toml_basic_string(&entry.name)?),
        format!("version = {}", toml_basic_string(&entry.version)?),
        format!("abi_version = {}", entry.abi_version),
        format!("entrypoint_wasm = {}", toml_basic_string(entrypoint)?),
        format!(
            "description = {}",
            toml_basic_string(entry.description.trim())?
        ),
        format!("sha256 = {}", toml_basic_string(&entry.wasm_sha256)?),
    ];
    if let Some(ref author) = entry.author
        && !author.trim().is_empty()
    {
        lines.push(format!("author = {}", toml_basic_string(author.trim())?));
    }
    let mut caps = Vec::with_capacity(entry.capabilities.len());
    for cap in &entry.capabilities {
        caps.push(toml_basic_string(WasmCapability::parse(cap)?.as_str())?);
    }
    lines.push(format!("capabilities = [{}]", caps.join(", ")));
    lines.push(String::new());
    Ok(lines.join("\n"))
}

fn toml_basic_string(value: &str) -> Result<String, AppError> {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                return Err(AppError::validation(
                    "WASM catalog string field contains disallowed control character",
                ));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    Ok(out)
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

// ---------------------------------------------------------------------------------------------
// Validation & Bounded Local / HTTPS Transport Helpers
// ---------------------------------------------------------------------------------------------

fn validate_publisher_label(label: &str) -> Result<String, AppError> {
    let trimmed = label.trim();
    if trimmed.is_empty() {
        return Err(AppError::validation(
            "trusted WASM publisher label must not be empty",
        ));
    }
    if trimmed.chars().count() > MAX_PUBLISHER_LABEL_LEN {
        return Err(AppError::validation(format!(
            "trusted WASM publisher label exceeds {MAX_PUBLISHER_LABEL_LEN} characters"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(AppError::validation(
            "trusted WASM publisher label must not contain control characters",
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_key_id_hex(key_id_hex: &str) -> Result<String, AppError> {
    let trimmed = key_id_hex.trim();
    if trimmed.len() != MINISIGN_KEY_ID_HEX_LEN || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppError::validation(format!(
            "invalid Minisign key_id_hex `{key_id_hex}` (expected {MINISIGN_KEY_ID_HEX_LEN} hex characters)"
        )));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Validates a catalog source ID against path traversal and unsafe characters.
pub fn validate_catalog_source_id(source_id: &str) -> Result<&str, AppError> {
    let trimmed = source_id.trim();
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
            "invalid WASM catalog source id `{source_id}`"
        )));
    }
    Ok(trimmed)
}

/// Validates a required 64-character SHA-256 hex digest and normalizes it to lowercase.
pub fn validate_sha256_hex(raw_hex: &str, label: &str) -> Result<String, AppError> {
    let trimmed = raw_hex.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppError::validation(format!(
            "invalid {label} `{raw_hex}` (expected 64-character hex SHA-256 digest)"
        )));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Validates a user-configured remote WASM catalog or artifact URL (`https://` ONLY).
///
/// Rejects:
/// - Non-HTTPS schemes (`http://`, `file://`, `ftp://`, etc.)
/// - Control characters, whitespace, fragments (`#`), and embedded credentials (`user:pass@host`)
/// - Literal loopback, RFC 1918 private, link-local, cloud-metadata (`169.254.169.254`), and
///   IPv4-mapped IPv6 bypass hosts via [`SsrfPolicy::public_only`].
pub fn validate_https_catalog_url(raw_url: &str) -> Result<String, AppError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(AppError::validation(
            "WASM catalog URL must be non-empty without whitespace or control characters",
        ));
    }
    if trimmed.contains('#') {
        return Err(AppError::validation(
            "WASM catalog URL must not contain URL fragments (`#`)",
        ));
    }
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err(AppError::validation(format!(
            "WASM catalog URL must use https:// (non-HTTPS rejected): `{trimmed}`"
        )));
    };
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    if authority.is_empty() {
        return Err(AppError::validation("WASM catalog URL is missing host"));
    }
    if authority.contains('@') {
        return Err(AppError::validation(
            "WASM catalog URL must not contain embedded credentials",
        ));
    }

    let host = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6_host, after_close)) = after_open.split_once(']') else {
            return Err(AppError::validation(
                "WASM catalog URL has unclosed IPv6 host bracket",
            ));
        };
        if !after_close.is_empty() {
            let Some(port_str) = after_close.strip_prefix(':') else {
                return Err(AppError::validation(
                    "WASM catalog URL has invalid IPv6 authority suffix",
                ));
            };
            validate_url_port(port_str)?;
        }
        ipv6_host
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        if h.is_empty() {
            return Err(AppError::validation("WASM catalog URL is missing host"));
        }
        validate_url_port(port_str)?;
        h
    } else {
        authority
    };

    if host.is_empty() {
        return Err(AppError::validation("WASM catalog URL is missing host"));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        SsrfPolicy::public_only().check_ip(ip).map_err(|reason| {
            AppError::forbidden(format!(
                "WASM catalog URL host `{host}` blocked by SSRF policy: {reason}"
            ))
        })?;
    }

    Ok(trimmed.to_owned())
}

fn validate_url_port(port_str: &str) -> Result<u16, AppError> {
    let port = port_str
        .parse::<u16>()
        .map_err(|_| AppError::validation(format!("invalid URL port `{port_str}`")))?;
    if port == 0 {
        return Err(AppError::validation("URL port must be non-zero"));
    }
    Ok(port)
}

fn derive_sig_url(catalog_url: &str) -> Result<String, AppError> {
    let sig_url = if let Some((base, query)) = catalog_url.split_once('?') {
        format!("{base}.minisig?{query}")
    } else {
        format!("{catalog_url}.minisig")
    };
    validate_https_catalog_url(&sig_url)
}

fn extract_url_filename(url: &str) -> Result<String, AppError> {
    let without_query = url.split('?').next().unwrap_or(url);
    let path_part = without_query
        .strip_prefix("https://")
        .and_then(|rest| rest.split_once('/').map(|(_, p)| p))
        .unwrap_or("");
    let name = path_part
        .rsplit('/')
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains(".."))
        .unwrap_or(WASM_CATALOG_FILENAME);
    if name.chars().any(char::is_control) {
        return Err(AppError::validation("invalid catalog URL filename"));
    }
    Ok(name.to_owned())
}

/// Resolves a relative path inside `root_dir`, strictly rejecting traversal (`..`), absolute
/// paths, backslashes, drive prefixes, control characters, symlinks, and non-regular files.
pub fn resolve_contained_local_path(
    root_dir: &Path,
    relative_path: &str,
    label: &str,
) -> Result<PathBuf, AppError> {
    let trimmed = relative_path.trim();
    if trimmed.is_empty()
        || trimmed.contains('\\')
        || trimmed.contains(':')
        || trimmed.chars().any(char::is_control)
    {
        return Err(AppError::validation(format!(
            "{label} path `{relative_path}` must be a clean relative path"
        )));
    }
    let rel = Path::new(trimmed);
    let mut saw_normal = false;
    for comp in rel.components() {
        match comp {
            Component::Normal(_) => saw_normal = true,
            Component::CurDir => {}
            Component::Prefix(_) | Component::RootDir | Component::ParentDir => {
                return Err(AppError::validation(format!(
                    "{label} path `{relative_path}` contains disallowed traversal or absolute component"
                )));
            }
        }
    }
    if !saw_normal {
        return Err(AppError::validation(format!(
            "{label} path `{relative_path}` must reference a file"
        )));
    }

    let canonical_root = fs::canonicalize(root_dir).map_err(|e| {
        AppError::not_found(format!(
            "catalog root directory `{}` not accessible: {e}",
            root_dir.display()
        ))
    })?;
    let candidate = root_dir.join(rel);
    let meta = fs::symlink_metadata(&candidate).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => {
            AppError::not_found(format!("{label} `{}` not found", candidate.display()))
        }
        _ => AppError::storage(format!(
            "failed inspecting {label} `{}`: {e}",
            candidate.display()
        )),
    })?;
    if meta.file_type().is_symlink() {
        return Err(AppError::validation(format!(
            "refusing symlinked {label} `{}`",
            candidate.display()
        )));
    }
    if !meta.file_type().is_file() {
        return Err(AppError::validation(format!(
            "{label} `{}` must be a regular file",
            candidate.display()
        )));
    }
    let canonical_target = fs::canonicalize(&candidate).map_err(|e| {
        AppError::storage(format!(
            "failed resolving {label} `{}`: {e}",
            candidate.display()
        ))
    })?;
    if !canonical_target.starts_with(&canonical_root) || canonical_target == canonical_root {
        return Err(AppError::validation(format!(
            "{label} `{relative_path}` escaped catalog root directory"
        )));
    }
    Ok(canonical_target)
}

fn resolve_local_catalog_paths(raw_path: &str) -> Result<(PathBuf, PathBuf, String), AppError> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err(AppError::validation(
            "local WASM catalog path must not be empty",
        ));
    }
    let input = Path::new(trimmed);
    let meta = fs::symlink_metadata(input).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => AppError::not_found(format!(
            "local WASM catalog not found: `{}`",
            input.display()
        )),
        _ => AppError::storage(format!(
            "failed inspecting local WASM catalog `{}`: {e}",
            input.display()
        )),
    })?;
    if meta.file_type().is_symlink() {
        return Err(AppError::validation(format!(
            "refusing symlinked local WASM catalog `{}`",
            input.display()
        )));
    }
    if meta.file_type().is_dir() {
        let root_dir = fs::canonicalize(input)?;
        let manifest_path =
            resolve_contained_local_path(&root_dir, WASM_CATALOG_FILENAME, "local WASM catalog")?;
        Ok((manifest_path, root_dir, WASM_CATALOG_FILENAME.to_owned()))
    } else if meta.file_type().is_file() {
        let manifest_path = fs::canonicalize(input)?;
        let root_dir = manifest_path
            .parent()
            .ok_or_else(|| AppError::validation("local WASM catalog file has no parent directory"))?
            .to_path_buf();
        let filename = manifest_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| AppError::validation("local WASM catalog filename is not valid UTF-8"))?
            .to_owned();
        Ok((manifest_path, root_dir, filename))
    } else {
        Err(AppError::validation(format!(
            "local WASM catalog `{}` must be a regular file or directory",
            input.display()
        )))
    }
}

fn validate_catalog_entry(entry: &mut WasmCatalogEntry, is_local: bool) -> Result<(), AppError> {
    entry.id = validate_wasm_extension_id(&entry.id)?.to_owned();
    entry.name = entry.name.trim().to_owned();
    entry.version = entry.version.trim().to_owned();
    if entry.name.is_empty() {
        return Err(AppError::validation(format!(
            "WASM catalog entry `{}` missing `name`",
            entry.id
        )));
    }
    if entry.version.is_empty() {
        return Err(AppError::validation(format!(
            "WASM catalog entry `{}` missing `version`",
            entry.id
        )));
    }
    if entry.abi_version != CLUSTIVO_WASM_ABI_VERSION {
        return Err(AppError::validation(format!(
            "WASM catalog entry `{}` uses unsupported abi_version {} (expected {CLUSTIVO_WASM_ABI_VERSION})",
            entry.id, entry.abi_version
        )));
    }
    if entry.size_bytes > MAX_WASM_CATALOG_ARTIFACT_BYTES as u64 {
        return Err(AppError::validation(format!(
            "WASM catalog entry `{}` size_bytes {} exceeds {MAX_WASM_CATALOG_ARTIFACT_BYTES} byte cap",
            entry.id, entry.size_bytes
        )));
    }

    let mut clean_caps = Vec::with_capacity(entry.capabilities.len());
    for raw_cap in &entry.capabilities {
        let cap = WasmCapability::parse(raw_cap)?;
        let cap_str = cap.as_str().to_owned();
        if !clean_caps.contains(&cap_str) {
            clean_caps.push(cap_str);
        }
    }
    entry.capabilities = clean_caps;

    entry.artifact_sha256 = validate_sha256_hex(
        &entry.artifact_sha256,
        &format!("catalog entry `{}` artifact_sha256", entry.id),
    )?;
    entry.wasm_sha256 = validate_sha256_hex(
        &entry.wasm_sha256,
        &format!("catalog entry `{}` wasm_sha256", entry.id),
    )?;

    entry.artifact_location = entry.artifact_location.trim().to_owned();
    if is_local {
        validate_relative_location_syntax(
            &entry.artifact_location,
            &format!("catalog entry `{}` artifact_location", entry.id),
        )?;
        if let Some(ref sig_loc) = entry.wasm_minisig_location {
            let trimmed = sig_loc.trim();
            if !trimmed.is_empty() {
                validate_relative_location_syntax(
                    trimmed,
                    &format!("catalog entry `{}` wasm_minisig_location", entry.id),
                )?;
            }
        }
    } else {
        entry.artifact_location = validate_https_catalog_url(&entry.artifact_location)?;
        if let Some(ref mut sig_loc) = entry.wasm_minisig_location {
            let trimmed = sig_loc.trim();
            if !trimmed.is_empty() {
                *sig_loc = validate_https_catalog_url(trimmed)?;
            }
        }
    }

    Ok(())
}

fn validate_relative_location_syntax(raw: &str, label: &str) -> Result<(), AppError> {
    if raw.is_empty()
        || raw.contains('\\')
        || raw.contains(':')
        || raw.chars().any(char::is_control)
    {
        return Err(AppError::validation(format!(
            "{label} `{raw}` must be a clean relative path"
        )));
    }
    let mut saw_normal = false;
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(_) => saw_normal = true,
            Component::CurDir => {}
            Component::Prefix(_) | Component::RootDir | Component::ParentDir => {
                return Err(AppError::validation(format!(
                    "{label} `{raw}` contains disallowed traversal or absolute component"
                )));
            }
        }
    }
    if !saw_normal {
        return Err(AppError::validation(format!(
            "{label} `{raw}` must reference a file"
        )));
    }
    Ok(())
}

fn fetch_https_catalog_bytes(
    url: &str,
    max_bytes: usize,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, AppError> {
    let clean_url = validate_https_catalog_url(url)?;
    let opts = HttpRequestOptions {
        url: clean_url.clone(),
        headers: Vec::new(),
        timeout,
        connect_timeout: Some(Duration::from_secs(10)),
        max_response_bytes: max_bytes as u64,
        max_redirects: MAX_WASM_CATALOG_REDIRECTS,
        https_only: true,
        ssrf_policy: SsrfPolicy::public_only(),
        user_agent: concat!("clustivo/", env!("CARGO_PKG_VERSION")).to_owned(),
        allowed_redirect_hosts: None,
        proxy_url: None,
    };
    let resp = clustivo_platform::updater::http::execute(&opts, cancel)
        .map_err(|err| map_http_client_error(&clean_url, err))?;
    if !(200..300).contains(&resp.status) {
        return Err(AppError::new(
            ErrorKind::Network,
            format!(
                "WASM catalog HTTPS request to `{clean_url}` returned HTTP {}",
                resp.status
            ),
        ));
    }
    Ok(resp.body)
}

fn map_http_client_error(url: &str, err: HttpClientError) -> AppError {
    match err {
        HttpClientError::Cancelled => AppError::cancelled(),
        HttpClientError::HttpsRequired(_)
        | HttpClientError::InvalidUrl(_)
        | HttpClientError::ResponseTooLarge { .. } => {
            AppError::validation(format!("WASM catalog request rejected for `{url}`: {err}"))
        }
        HttpClientError::SsrfBlocked { .. } | HttpClientError::RedirectHostNotAllowed { .. } => {
            AppError::forbidden(format!("WASM catalog request blocked for `{url}`: {err}"))
        }
        other => AppError::new(
            ErrorKind::Network,
            format!("WASM catalog HTTPS fetch failed for `{url}`: {other}"),
        ),
    }
}

fn decode_sig_utf8(bytes: Vec<u8>, label: &str) -> Result<String, AppError> {
    String::from_utf8(bytes)
        .map_err(|e| AppError::validation(format!("{label} is not valid UTF-8: {e}")))
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use clustivo_platform::updater::crypto::{
        Ed25519Keypair, MinisignAlgorithm, MinisignPublicKey, sha256_hex, sign_minisig_document,
    };

    use super::*;
    use crate::wasm_abi::encode_wasm_with_abi_v1_descriptor;

    fn test_keypair(
        seed_byte: u8,
        key_id_byte: u8,
    ) -> (Ed25519Keypair, [u8; 8], MinisignPublicKey) {
        let kp = Ed25519Keypair::from_seed_bytes([seed_byte; 32]);
        let key_id = [key_id_byte; 8];
        let pk = MinisignPublicKey::from_parts(key_id, kp.public_key());
        (kp, key_id, pk)
    }

    fn sign_doc(kp: &Ed25519Keypair, key_id: [u8; 8], bytes: &[u8], filename: &str) -> String {
        sign_minisig_document(
            kp,
            key_id,
            MinisignAlgorithm::LegacyEd,
            bytes,
            "signature from clustivo test publisher",
            &format!("file:{filename}"),
        )
    }

    fn write_signed_wasm_catalog_dir(
        dir: &Path,
        kp: &Ed25519Keypair,
        key_id: [u8; 8],
        ext_id: &str,
        wasm_bytes: &[u8],
        caps: &[&str],
    ) -> String {
        let wasm_filename = format!("{ext_id}.wasm");
        fs::write(dir.join(&wasm_filename), wasm_bytes).unwrap();
        let wasm_sha = sha256_hex(wasm_bytes);
        let wasm_sig = sign_doc(kp, key_id, wasm_bytes, &wasm_filename);
        let sig_filename = format!("{wasm_filename}.minisig");
        fs::write(dir.join(&sig_filename), &wasm_sig).unwrap();

        let catalog_json = serde_json::json!({
            "catalog_version": 1,
            "entries": [{
                "id": ext_id,
                "name": "Acme Owner Column",
                "version": "1.2.3",
                "abi_version": 1,
                "description": "Adds owner label column",
                "author": "Acme",
                "capabilities": caps,
                "artifact_location": wasm_filename,
                "artifact_sha256": wasm_sha,
                "wasm_sha256": wasm_sha,
                "wasm_minisig_location": sig_filename,
                "size_bytes": wasm_bytes.len() as u64,
            }]
        });
        let catalog_bytes = serde_json::to_vec_pretty(&catalog_json).unwrap();
        fs::write(dir.join("catalog.json"), &catalog_bytes).unwrap();
        let catalog_sig = sign_doc(kp, key_id, &catalog_bytes, "catalog.json");
        fs::write(dir.join("catalog.json.minisig"), catalog_sig).unwrap();
        wasm_sha
    }

    #[test]
    fn add_list_remove_trusted_publisher_key_round_trip_and_rejects_bad_input() {
        let home = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(home.path().to_path_buf());
        let mut config = AppConfig::default();
        let (_, _, pk) = test_keypair(7, 0xA1);
        let pk_str = pk.to_minisign_string();

        // Reject malformed key & empty label.
        assert!(add_trusted_publisher_key(&paths, &mut config, "Acme", "not-a-key").is_err());
        assert!(add_trusted_publisher_key(&paths, &mut config, "   ", &pk_str).is_err());

        let listed =
            add_trusted_publisher_key(&paths, &mut config, "Acme Publisher", &pk_str).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].key_id_hex, pk.key_id_hex().to_ascii_lowercase());
        assert_eq!(listed[0].label, "Acme Publisher");

        let key_file = paths
            .config_dir
            .join(WASM_TRUSTED_KEYS_DIR_NAME)
            .join(format!("{}.pub", listed[0].key_id_hex));
        assert!(key_file.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&key_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Reject traversal in key_id_hex removal.
        assert!(remove_trusted_publisher_key(&paths, &mut config, "../../config").is_err());
        assert!(remove_trusted_publisher_key(&paths, &mut config, "abc").is_err());

        let after_remove =
            remove_trusted_publisher_key(&paths, &mut config, &listed[0].key_id_hex).unwrap();
        assert!(after_remove.is_empty());
        assert!(!key_file.exists());
    }

    #[test]
    fn local_signed_catalog_refresh_and_install_succeeds_even_when_air_gapped() {
        let home = tempfile::tempdir().unwrap();
        let catalog_dir = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(home.path().to_path_buf());
        let mut config = AppConfig {
            air_gapped: true,
            ..AppConfig::default()
        };
        let (kp, key_id, pk) = test_keypair(11, 0xB2);
        add_trusted_publisher_key(
            &paths,
            &mut config,
            "Trusted Corp",
            &pk.to_minisign_string(),
        )
        .unwrap();

        let wasm = encode_wasm_with_abi_v1_descriptor(r#"{"custom_column":{"name":"Owner"}}"#);
        write_signed_wasm_catalog_dir(
            catalog_dir.path(),
            &kp,
            key_id,
            "acme.owner",
            &wasm,
            &["custom_column"],
        );

        config.wasm_catalog_sources.push(WasmCatalogSource {
            id: "local-airgap".to_owned(),
            name: "Local Air-Gapped Catalog".to_owned(),
            source: WasmCatalogSourceKind::LocalPath {
                path: catalog_dir.path().to_string_lossy().into_owned(),
            },
            enabled: true,
        });

        let cancel = CancellationToken::new();
        let snapshots = refresh_wasm_catalogs(&paths, &config, None, &cancel).unwrap();
        assert_eq!(snapshots.len(), 1);
        assert!(snapshots[0].is_local);
        assert_eq!(snapshots[0].verified_publisher_label, "Trusted Corp");
        assert_eq!(snapshots[0].entries.len(), 1);
        assert_eq!(snapshots[0].entries[0].id, "acme.owner");

        let installed = install_wasm_from_catalog(
            &paths,
            &mut config,
            &WasmCatalogInstallRequest {
                source_id: "local-airgap".to_owned(),
                extension_id: "acme.owner".to_owned(),
                enable_after_install: true,
            },
            &cancel,
        )
        .unwrap();
        assert_eq!(installed.len(), 1);
        assert!(installed[0].valid);
        assert!(installed[0].enabled);
        assert!(installed[0].signature_verified);
        assert_eq!(installed[0].id, "acme.owner");
    }

    fn append_tar_entry(out: &mut Vec<u8>, name: &str, data: &[u8]) {
        let mut hdr = [0u8; 512];
        let name_bytes = name.as_bytes();
        hdr[..name_bytes.len()].copy_from_slice(name_bytes);
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let size_octal = format!("{:011o}\0", data.len());
        hdr[124..136].copy_from_slice(size_octal.as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].copy_from_slice(b"        ");
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let cksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        let cksum_octal = format!("{cksum:06o}\0 ");
        hdr[148..156].copy_from_slice(cksum_octal.as_bytes());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        let pad = (512 - (data.len() % 512)) % 512;
        out.resize(out.len() + pad, 0);
    }

    #[test]
    fn catalog_install_from_tar_archive_succeeds_and_blocks_capability_escalation() {
        let home = tempfile::tempdir().unwrap();
        let catalog_dir = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(home.path().to_path_buf());
        let mut config = AppConfig::default();
        let (kp, key_id, pk) = test_keypair(23, 0xC3);
        add_trusted_publisher_key(&paths, &mut config, "Archive Pub", &pk.to_minisign_string())
            .unwrap();

        let wasm = encode_wasm_with_abi_v1_descriptor(r#"{"custom_column":{"name":"Team"}}"#);
        let wasm_sha = sha256_hex(&wasm);
        let wasm_sig = sign_doc(&kp, key_id, &wasm, "team.wasm");

        let build_archive = |archive_path: &Path, caps_toml: &str| {
            let manifest = format!(
                "id = \"acme.team\"\nname = \"Team\"\nversion = \"1.0.0\"\nabi_version = 1\nentrypoint_wasm = \"team.wasm\"\ncapabilities = [{caps_toml}]\n"
            );
            let mut tar_bytes = Vec::new();
            append_tar_entry(
                &mut tar_bytes,
                "clustivo-extension.toml",
                manifest.as_bytes(),
            );
            append_tar_entry(&mut tar_bytes, "team.wasm", &wasm);
            tar_bytes.resize(tar_bytes.len() + 1024, 0);
            fs::write(archive_path, &tar_bytes).unwrap();
            tar_bytes
        };

        let archive_path = catalog_dir.path().join("acme-team.tar");
        config.wasm_catalog_sources.push(WasmCatalogSource {
            id: "tar-src".to_owned(),
            name: "Archive Source".to_owned(),
            source: WasmCatalogSourceKind::LocalPath {
                path: catalog_dir.path().to_string_lossy().into_owned(),
            },
            enabled: true,
        });

        let write_catalog = |archive_bytes: &[u8]| {
            let archive_sha = sha256_hex(archive_bytes);
            let catalog_bytes = serde_json::to_vec(&serde_json::json!({
                "catalog_version": 1,
                "entries": [{
                    "id": "acme.team",
                    "name": "Team",
                    "version": "1.0.0",
                    "abi_version": 1,
                    "capabilities": ["custom_column"],
                    "artifact_location": "acme-team.tar",
                    "artifact_sha256": archive_sha,
                    "wasm_sha256": wasm_sha,
                    "wasm_minisig": wasm_sig,
                    "size_bytes": archive_bytes.len() as u64,
                }]
            }))
            .unwrap();
            fs::write(catalog_dir.path().join("catalog.json"), &catalog_bytes).unwrap();
            fs::write(
                catalog_dir.path().join("catalog.json.minisig"),
                sign_doc(&kp, key_id, &catalog_bytes, "catalog.json"),
            )
            .unwrap();
        };

        // 1. Valid archive matching signed capabilities installs cleanly.
        let ok_bytes = build_archive(&archive_path, "\"custom_column\"");
        write_catalog(&ok_bytes);
        let installed = install_wasm_from_catalog(
            &paths,
            &mut config,
            &WasmCatalogInstallRequest {
                source_id: "tar-src".to_owned(),
                extension_id: "acme.team".to_owned(),
                enable_after_install: false,
            },
            &CancellationToken::new(),
        )
        .unwrap();
        assert_eq!(installed.len(), 1);
        assert!(installed[0].signature_verified);
        assert_eq!(installed[0].id, "acme.team");

        // 2. Archive manifest declaring an unapproved extra capability is rejected.
        let escalated_bytes = build_archive(&archive_path, "\"custom_column\", \"read_logs\"");
        write_catalog(&escalated_bytes);
        let err = install_wasm_from_catalog(
            &paths,
            &mut config,
            &WasmCatalogInstallRequest {
                source_id: "tar-src".to_owned(),
                extension_id: "acme.team".to_owned(),
                enable_after_install: false,
            },
            &CancellationToken::new(),
        )
        .unwrap_err();
        assert!(err.message.contains("not approved in signed catalog entry"));
    }

    #[test]
    fn catalog_rejects_unpinned_unsigned_tampered_traversal_and_oversized() {
        let home = tempfile::tempdir().unwrap();
        let catalog_dir = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(home.path().to_path_buf());
        let mut config = AppConfig::default();
        let (trusted_kp, trusted_id, trusted_pk) = test_keypair(31, 0xD4);
        let (rogue_kp, rogue_id, _) = test_keypair(99, 0xEE);
        let wasm = encode_wasm_with_abi_v1_descriptor(r#"{"custom_column":{"name":"X"}}"#);
        write_signed_wasm_catalog_dir(
            catalog_dir.path(),
            &trusted_kp,
            trusted_id,
            "acme.x",
            &wasm,
            &["custom_column"],
        );
        config.wasm_catalog_sources.push(WasmCatalogSource {
            id: "sec-cat".to_owned(),
            name: "Security Catalog".to_owned(),
            source: WasmCatalogSourceKind::LocalPath {
                path: catalog_dir.path().to_string_lossy().into_owned(),
            },
            enabled: true,
        });
        let cancel = CancellationToken::new();

        // 1. Fails closed when zero trusted publisher keys are pinned.
        assert!(refresh_wasm_catalogs(&paths, &config, None, &cancel).is_err());

        // Pin trusted key now.
        add_trusted_publisher_key(
            &paths,
            &mut config,
            "Pinned",
            &trusted_pk.to_minisign_string(),
        )
        .unwrap();

        // 2. Rejects tampered artifact bytes even when catalog.json itself is validly signed.
        let mut tampered_wasm = wasm.clone();
        tampered_wasm.push(0x00);
        fs::write(catalog_dir.path().join("acme.x.wasm"), &tampered_wasm).unwrap();
        let err = install_wasm_from_catalog(
            &paths,
            &mut config,
            &WasmCatalogInstallRequest {
                source_id: "sec-cat".to_owned(),
                extension_id: "acme.x".to_owned(),
                enable_after_install: false,
            },
            &cancel,
        )
        .unwrap_err();
        assert!(err.message.contains("SHA-256 mismatch"));
        fs::write(catalog_dir.path().join("acme.x.wasm"), &wasm).unwrap();

        // 3. Rejects tampered catalog.json.
        let orig_cat = fs::read(catalog_dir.path().join("catalog.json")).unwrap();
        let mut bad_cat = orig_cat.clone();
        writeln!(&mut bad_cat, " ").unwrap();
        fs::write(catalog_dir.path().join("catalog.json"), &bad_cat).unwrap();
        assert!(refresh_wasm_catalogs(&paths, &config, None, &cancel).is_err());

        // 4. Rejects unknown (rogue) publisher signature.
        fs::write(catalog_dir.path().join("catalog.json"), &orig_cat).unwrap();
        fs::write(
            catalog_dir.path().join("catalog.json.minisig"),
            sign_doc(&rogue_kp, rogue_id, &orig_cat, "catalog.json"),
        )
        .unwrap();
        assert!(refresh_wasm_catalogs(&paths, &config, None, &cancel).is_err());

        // 5. Rejects artifact signed by rogue key even when catalog.json is signed by trusted key.
        let wasm_sha = sha256_hex(&wasm);
        let rogue_wasm_sig = sign_doc(&rogue_kp, rogue_id, &wasm, "acme.x.wasm");
        let cat_with_rogue_wasm = serde_json::to_vec(&serde_json::json!({
            "catalog_version": 1,
            "entries": [{
                "id": "acme.x",
                "name": "X",
                "version": "1.0.0",
                "abi_version": 1,
                "capabilities": ["custom_column"],
                "artifact_location": "acme.x.wasm",
                "artifact_sha256": wasm_sha,
                "wasm_sha256": wasm_sha,
                "wasm_minisig": rogue_wasm_sig,
                "size_bytes": wasm.len() as u64,
            }]
        }))
        .unwrap();
        fs::write(
            catalog_dir.path().join("catalog.json"),
            &cat_with_rogue_wasm,
        )
        .unwrap();
        fs::write(
            catalog_dir.path().join("catalog.json.minisig"),
            sign_doc(
                &trusted_kp,
                trusted_id,
                &cat_with_rogue_wasm,
                "catalog.json",
            ),
        )
        .unwrap();
        assert!(
            install_wasm_from_catalog(
                &paths,
                &mut config,
                &WasmCatalogInstallRequest {
                    source_id: "sec-cat".to_owned(),
                    extension_id: "acme.x".to_owned(),
                    enable_after_install: false,
                },
                &cancel,
            )
            .is_err()
        );

        // 6. Rejects path traversal in artifact_location.
        let cat_traversal = serde_json::to_vec(&serde_json::json!({
            "catalog_version": 1,
            "entries": [{
                "id": "acme.x",
                "name": "X",
                "version": "1.0.0",
                "abi_version": 1,
                "capabilities": ["custom_column"],
                "artifact_location": "../escape.wasm",
                "artifact_sha256": wasm_sha,
                "wasm_sha256": wasm_sha,
                "size_bytes": 8,
            }]
        }))
        .unwrap();
        fs::write(catalog_dir.path().join("catalog.json"), &cat_traversal).unwrap();
        fs::write(
            catalog_dir.path().join("catalog.json.minisig"),
            sign_doc(&trusted_kp, trusted_id, &cat_traversal, "catalog.json"),
        )
        .unwrap();
        assert!(refresh_wasm_catalogs(&paths, &config, None, &cancel).is_err());

        // 7. Rejects oversized declared size_bytes.
        let cat_big = serde_json::to_vec(&serde_json::json!({
            "catalog_version": 1,
            "entries": [{
                "id": "acme.x",
                "name": "X",
                "version": "1.0.0",
                "abi_version": 1,
                "capabilities": ["custom_column"],
                "artifact_location": "acme.x.wasm",
                "artifact_sha256": wasm_sha,
                "wasm_sha256": wasm_sha,
                "size_bytes": (MAX_WASM_CATALOG_ARTIFACT_BYTES as u64) + 1,
            }]
        }))
        .unwrap();
        fs::write(catalog_dir.path().join("catalog.json"), &cat_big).unwrap();
        fs::write(
            catalog_dir.path().join("catalog.json.minisig"),
            sign_doc(&trusted_kp, trusted_id, &cat_big, "catalog.json"),
        )
        .unwrap();
        assert!(refresh_wasm_catalogs(&paths, &config, None, &cancel).is_err());
    }

    #[test]
    fn https_catalog_blocked_when_air_gapped_and_rejects_ssrf_and_http() {
        let home = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(home.path().to_path_buf());
        let config = AppConfig {
            air_gapped: true,
            wasm_catalog_sources: vec![WasmCatalogSource {
                id: "remote-cat".to_owned(),
                name: "Remote".to_owned(),
                source: WasmCatalogSourceKind::HttpsUrl {
                    url: "https://extensions.example.com/catalog.json".to_owned(),
                },
                enabled: true,
            }],
            ..AppConfig::default()
        };

        let err =
            refresh_wasm_catalogs(&paths, &config, None, &CancellationToken::new()).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Forbidden);
        assert!(err.message.contains("Air-Gapped"));

        for bad in [
            "http://extensions.example.com/catalog.json",
            "http://127.0.0.1/catalog.json",
            "file:///etc/passwd",
            "ftp://extensions.example.com/catalog.json",
            "https://user:pass@extensions.example.com/catalog.json",
            "https://extensions.example.com/catalog.json#frag",
            "https://127.0.0.1/catalog.json",
            "https://[::1]/catalog.json",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.5/catalog.json",
            "https://192.168.1.1/catalog.json",
            "https://172.16.0.1/catalog.json",
            "https://[::ffff:169.254.169.254]/catalog.json",
            "https:///catalog.json",
            "https://extensions.example.com:0/catalog.json",
        ] {
            assert!(
                validate_https_catalog_url(bad).is_err(),
                "expected URL rejection for `{bad}`"
            );
        }

        assert_eq!(
            validate_https_catalog_url("https://extensions.example.com/v1/catalog.json").unwrap(),
            "https://extensions.example.com/v1/catalog.json"
        );
    }

    #[test]
    fn resolve_contained_local_path_blocks_traversal_and_symlinks() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let outside_file = outside.path().join("secret.wasm");
        fs::write(&outside_file, b"secret").unwrap();
        fs::write(root.path().join("ok.wasm"), b"ok").unwrap();

        assert!(resolve_contained_local_path(root.path(), "ok.wasm", "artifact").is_ok());
        assert!(resolve_contained_local_path(root.path(), "../escape.wasm", "artifact").is_err());
        assert!(resolve_contained_local_path(root.path(), "/etc/passwd", "artifact").is_err());
        assert!(resolve_contained_local_path(root.path(), "a\\b.wasm", "artifact").is_err());
        assert!(resolve_contained_local_path(root.path(), "C:foo.wasm", "artifact").is_err());
        assert!(resolve_contained_local_path(root.path(), "bad\0.wasm", "artifact").is_err());

        #[cfg(unix)]
        {
            let link = root.path().join("link.wasm");
            std::os::unix::fs::symlink(&outside_file, &link).unwrap();
            assert!(resolve_contained_local_path(root.path(), "link.wasm", "artifact").is_err());
        }
    }
}

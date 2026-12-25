//! Encrypted Team/Org Sync & Shared Spaces engine (`F-23.1`).
//!
//! Security & local-first guarantees:
//! - Disabled by default (`TeamSyncConfig.enabled == false`); zero telemetry or SaaS servers.
//! - Composes `presets::export_workspace_preset` + sanitized `AppConfig.cluster_workspaces` and
//!   verifies ZERO forbidden secret patterns survive BEFORE sealing.
//! - Encrypts payloads using Layer 0.5 `clustivo_platform::sync_crypto` (PBKDF2-HMAC-SHA256 +
//!   HKDF-SHA256 + RFC 8439 ChaCha20 + Encrypt-then-MAC HMAC-SHA256).
//! - Stores team passphrases and backend credentials strictly via [`KeychainBackend`] (never
//!   written in plaintext to `config.toml` or logs).
//! - Enforces `allow_import_plugins = false` by default (`SEC-06`) so pulled spaces never
//!   silently overwrite executable `plugins.toml` commands without explicit opt-in.

use std::collections::BTreeMap;
use std::path::Path;

use clustivo_platform::sync_crypto::{
    DEFAULT_SYNC_KDF_ITERATIONS, open_sync_envelope, seal_sync_envelope,
};
use clustivo_platform::sync_transport::{
    git_sync_pull_and_read, git_sync_write_and_push, list_local_sync_envelopes,
    read_local_sync_envelope, s3_get_envelope, s3_put_envelope, validate_sync_space_id,
    webdav_get_envelope, webdav_put_envelope, write_local_sync_envelope,
};
use clustivo_platform::updater::crypto::sha256_hex;
use clustivo_platform::{
    CLUSTIVO_KEYCHAIN_SERVICE, KeychainBackend, LocalStore, StandardPaths, save_config_atomic,
};
use clustivo_types::{
    AppConfig, AppError, ClusterWorkspaceDef, EncryptedSyncEnvelope, ErrorKind, RedactedSecret,
    SyncConflictResolution, TeamSpacePayload, TeamSyncBackendKind, TeamSyncConfig,
    TeamSyncSpaceSummary, TeamSyncStatusReport,
};

use crate::presets::{
    contains_forbidden_secret_fields, export_workspace_preset, import_workspace_preset_with_options,
};
use crate::safety::SafetyGuard;

/// Schema version for [`TeamSpacePayload`].
pub const TEAM_SPACE_PAYLOAD_SCHEMA_VERSION: u32 = 1;

/// Returns the canonical OS Keychain account name storing the sync passphrase for `space_id`.
#[must_use]
pub fn team_sync_passphrase_keychain_ref(space_id: &str) -> String {
    format!("team-sync:{space_id}:passphrase")
}

/// Returns the canonical OS Keychain account name storing a backend credential for `space_id`.
#[must_use]
pub fn team_sync_backend_secret_keychain_ref(space_id: &str) -> String {
    format!("team-sync:{space_id}:backend-secret")
}

/// Stores optional team sync passphrase and backend secret strictly inside `keychain`, updating
/// the Keychain reference fields on `config` (never persisting plaintext secrets in TOML).
pub fn store_team_sync_secrets(
    config: &mut TeamSyncConfig,
    passphrase: Option<&RedactedSecret>,
    backend_secret: Option<&RedactedSecret>,
    keychain: &dyn KeychainBackend,
) -> Result<(), AppError> {
    if !config.space_id.trim().is_empty() {
        validate_sync_space_id(config.space_id.trim())?;
    }
    let space_id = config.space_id.trim().to_owned();

    if let Some(pass) = passphrase {
        let raw = pass.expose_secret();
        if raw.is_empty() {
            return Err(AppError::validation(
                "team sync encryption passphrase must not be empty",
            ));
        }
        let key_ref = config
            .keychain_passphrase_ref
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| team_sync_passphrase_keychain_ref(&space_id));
        keychain.set_secret(CLUSTIVO_KEYCHAIN_SERVICE, &key_ref, raw)?;
        config.keychain_passphrase_ref = Some(key_ref);
    }

    if let Some(secret) = backend_secret {
        let raw = secret.expose_secret();
        if !raw.is_empty() {
            match &mut config.backend {
                TeamSyncBackendKind::WebDav {
                    keychain_secret_ref,
                    ..
                } => {
                    let key_ref = keychain_secret_ref
                        .clone()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| team_sync_backend_secret_keychain_ref(&space_id));
                    keychain.set_secret(CLUSTIVO_KEYCHAIN_SERVICE, &key_ref, raw)?;
                    *keychain_secret_ref = Some(key_ref);
                }
                TeamSyncBackendKind::S3Compatible {
                    keychain_access_key_ref,
                    keychain_secret_key_ref,
                    ..
                } => {
                    // Accept either `access_key:secret_key` pair or secret key alone.
                    if let Some((ak, sk)) = raw.split_once(':')
                        && !ak.trim().is_empty()
                        && !sk.is_empty()
                    {
                        let ak_ref = keychain_access_key_ref
                            .clone()
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or_else(|| format!("team-sync:{space_id}:s3-access-key"));
                        let sk_ref = keychain_secret_key_ref
                            .clone()
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or_else(|| format!("team-sync:{space_id}:s3-secret-key"));
                        keychain.set_secret(CLUSTIVO_KEYCHAIN_SERVICE, &ak_ref, ak.trim())?;
                        keychain.set_secret(CLUSTIVO_KEYCHAIN_SERVICE, &sk_ref, sk)?;
                        *keychain_access_key_ref = Some(ak_ref);
                        *keychain_secret_key_ref = Some(sk_ref);
                    } else {
                        let sk_ref = keychain_secret_key_ref
                            .clone()
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or_else(|| format!("team-sync:{space_id}:s3-secret-key"));
                        keychain.set_secret(CLUSTIVO_KEYCHAIN_SERVICE, &sk_ref, raw)?;
                        *keychain_secret_key_ref = Some(sk_ref);
                    }
                }
                TeamSyncBackendKind::LocalDirectory { .. }
                | TeamSyncBackendKind::GitRepo { .. } => {}
            }
        }
    }

    Ok(())
}

/// Resolves the team sync passphrase strictly from `keychain`.
pub fn resolve_team_sync_passphrase(
    config: &TeamSyncConfig,
    keychain: &dyn KeychainBackend,
) -> Result<RedactedSecret, AppError> {
    let key_ref = config
        .keychain_passphrase_ref
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AppError::new(
                ErrorKind::Auth,
                "team sync passphrase is not configured in OS Keychain",
            )
        })?;
    let secret = keychain
        .get_secret(CLUSTIVO_KEYCHAIN_SERVICE, key_ref)?
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AppError::new(
                ErrorKind::Auth,
                format!("team sync passphrase missing from OS Keychain (`{key_ref}`)"),
            )
        })?;
    Ok(RedactedSecret::new(secret))
}

/// Sanitizes a list of [`ClusterWorkspaceDef`] entries so zero credentials or tokens leak.
#[must_use]
pub fn sanitize_cluster_workspaces(workspaces: &[ClusterWorkspaceDef]) -> Vec<ClusterWorkspaceDef> {
    workspaces
        .iter()
        .map(|ws| {
            let mut clean = ws.clone();
            clean.name = SafetyGuard::redact_text_secrets(&clean.name);
            clean.default_namespaces = clean
                .default_namespaces
                .into_iter()
                .map(|ns| SafetyGuard::redact_text_secrets(&ns))
                .collect();
            clean.color_hex = clean
                .color_hex
                .map(|c| SafetyGuard::redact_text_secrets(&c));
            clean
        })
        .collect()
}

/// Builds a strictly sanitized [`TeamSpacePayload`] ready for authenticated encryption,
/// failing closed if any forbidden secret pattern is detected pre-seal (`F-23.1`).
pub fn build_sanitized_team_payload(
    config: &AppConfig,
    paths: &StandardPaths,
    store: &LocalStore,
    space_id: &str,
    space_name: &str,
    revision: u64,
    updated_by_label: &str,
    now_epoch_ms: i64,
) -> Result<TeamSpacePayload, AppError> {
    validate_sync_space_id(space_id)?;
    let effective_name = if space_name.trim().is_empty() {
        space_id
    } else {
        space_name.trim()
    };
    let (preset_bundle, _toml) =
        export_workspace_preset(effective_name, config, paths, store, now_epoch_ms)?;
    let cluster_workspaces = sanitize_cluster_workspaces(&config.cluster_workspaces);

    let payload = TeamSpacePayload {
        schema_version: TEAM_SPACE_PAYLOAD_SCHEMA_VERSION,
        space_id: space_id.to_owned(),
        space_name: SafetyGuard::redact_text_secrets(effective_name),
        revision,
        updated_by_label: SafetyGuard::redact_text_secrets(updated_by_label),
        updated_at_epoch_ms: now_epoch_ms,
        preset_bundle,
        cluster_workspaces,
    };

    verify_payload_contains_no_secrets(&payload)?;
    Ok(payload)
}

/// Fails closed if a serialized [`TeamSpacePayload`] contains any forbidden secret or credential
/// pattern before sealing (`F-23.1`).
pub fn verify_payload_contains_no_secrets(payload: &TeamSpacePayload) -> Result<(), AppError> {
    let serialized = serde_json::to_string(payload)?;
    if contains_forbidden_secret_fields(&serialized) {
        return Err(AppError::validation(
            "refusing to seal team sync payload: detected forbidden secret or credential pattern",
        ));
    }
    Ok(())
}

/// Computes the deterministic SHA-256 hex digest of an [`EncryptedSyncEnvelope`].
pub fn envelope_sha256_hex(envelope: &EncryptedSyncEnvelope) -> Result<String, AppError> {
    let bytes = serde_json::to_vec(envelope)?;
    Ok(sha256_hex(&bytes))
}

/// Seals a verified [`TeamSpacePayload`] into an [`EncryptedSyncEnvelope`] using
/// [`DEFAULT_SYNC_KDF_ITERATIONS`].
pub fn seal_team_payload(
    payload: &TeamSpacePayload,
    passphrase: &str,
) -> Result<EncryptedSyncEnvelope, AppError> {
    seal_team_payload_with_iterations(payload, passphrase, DEFAULT_SYNC_KDF_ITERATIONS)
}

/// Seals a verified [`TeamSpacePayload`] with explicit PBKDF2 iteration count (enforcing Layer 0.5
/// minimum iteration floor and pre-seal secret sanitization).
pub fn seal_team_payload_with_iterations(
    payload: &TeamSpacePayload,
    passphrase: &str,
    iterations: u32,
) -> Result<EncryptedSyncEnvelope, AppError> {
    validate_sync_space_id(&payload.space_id)?;
    verify_payload_contains_no_secrets(payload)?;
    let plaintext = serde_json::to_vec(payload)?;
    seal_sync_envelope(
        &payload.space_id,
        payload.revision,
        payload.updated_at_epoch_ms,
        &plaintext,
        passphrase,
        iterations,
    )
}

/// Authenticates and decrypts an [`EncryptedSyncEnvelope`] into a [`TeamSpacePayload`],
/// verifying schema version and space ID binding.
pub fn open_team_payload(
    envelope: &EncryptedSyncEnvelope,
    passphrase: &str,
) -> Result<TeamSpacePayload, AppError> {
    let plaintext = open_sync_envelope(envelope, passphrase)?;
    let payload: TeamSpacePayload = serde_json::from_slice(&plaintext).map_err(|e| {
        AppError::validation(format!("corrupt decrypted team space payload JSON: {e}"))
    })?;
    if payload.schema_version != TEAM_SPACE_PAYLOAD_SCHEMA_VERSION {
        return Err(AppError::validation(format!(
            "unsupported team space payload schema_version {}",
            payload.schema_version
        )));
    }
    if payload.space_id != envelope.space_id {
        return Err(AppError::new(
            ErrorKind::Auth,
            format!(
                "decrypted team space_id `{}` does not match envelope space_id `{}`",
                payload.space_id, envelope.space_id
            ),
        ));
    }
    Ok(payload)
}

/// Item-level diff breakdown (`added`, `modified`, `removed` names) for one Team Sync section.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TeamSyncSectionItemDiff {
    pub section: String,
    pub added: Vec<String>,
    pub modified: Vec<String>,
    pub removed: Vec<String>,
}

fn diff_named_items<K: Ord>(
    section: &str,
    local: &BTreeMap<String, K>,
    remote: &BTreeMap<String, K>,
) -> Option<TeamSyncSectionItemDiff> {
    let mut added = Vec::new();
    let mut modified = Vec::new();
    let mut removed = Vec::new();
    for (name, lval) in local {
        match remote.get(name) {
            None => added.push(name.clone()),
            Some(rval) if lval != rval => modified.push(name.clone()),
            Some(_) => {}
        }
    }
    for name in remote.keys() {
        if !local.contains_key(name) {
            removed.push(name.clone());
        }
    }
    if added.is_empty() && modified.is_empty() && removed.is_empty() {
        None
    } else {
        Some(TeamSyncSectionItemDiff {
            section: section.to_owned(),
            added,
            modified,
            removed,
        })
    }
}

/// Computes per-section added/modified/removed item names between `local` and `remote` payloads
/// (local relative to remote: `added` exists only locally, `removed` exists only remotely).
#[must_use]
pub fn compute_payload_diff_item_details(
    local: &TeamSpacePayload,
    remote: &TeamSpacePayload,
) -> Vec<TeamSyncSectionItemDiff> {
    let mut out = Vec::new();
    if let Some(d) = diff_named_items(
        "aliases",
        &local.preset_bundle.aliases,
        &remote.preset_bundle.aliases,
    ) {
        out.push(d);
    }
    if let Some(d) = diff_named_items(
        "custom_label_columns",
        &local.preset_bundle.custom_label_columns,
        &remote.preset_bundle.custom_label_columns,
    ) {
        out.push(d);
    }
    let l_links: BTreeMap<String, String> = local
        .preset_bundle
        .external_links
        .iter()
        .map(|v| (v.id.clone(), serde_json::to_string(v).unwrap_or_default()))
        .collect();
    let r_links: BTreeMap<String, String> = remote
        .preset_bundle
        .external_links
        .iter()
        .map(|v| (v.id.clone(), serde_json::to_string(v).unwrap_or_default()))
        .collect();
    if let Some(d) = diff_named_items("external_links", &l_links, &r_links) {
        out.push(d);
    }
    let l_prom: BTreeMap<String, String> = local
        .preset_bundle
        .promql_snippets
        .iter()
        .map(|v| (v.id.clone(), serde_json::to_string(v).unwrap_or_default()))
        .collect();
    let r_prom: BTreeMap<String, String> = remote
        .preset_bundle
        .promql_snippets
        .iter()
        .map(|v| (v.id.clone(), serde_json::to_string(v).unwrap_or_default()))
        .collect();
    if let Some(d) = diff_named_items("promql_snippets", &l_prom, &r_prom) {
        out.push(d);
    }
    let l_plugins: BTreeMap<String, String> = local
        .preset_bundle
        .plugins
        .iter()
        .map(|v| (v.id.clone(), serde_json::to_string(v).unwrap_or_default()))
        .collect();
    let r_plugins: BTreeMap<String, String> = remote
        .preset_bundle
        .plugins
        .iter()
        .map(|v| (v.id.clone(), serde_json::to_string(v).unwrap_or_default()))
        .collect();
    if let Some(d) = diff_named_items("plugins", &l_plugins, &r_plugins) {
        out.push(d);
    }
    let l_packs: BTreeMap<String, String> = local
        .preset_bundle
        .policy_packs
        .iter()
        .map(|v| (v.id.clone(), serde_json::to_string(v).unwrap_or_default()))
        .collect();
    let r_packs: BTreeMap<String, String> = remote
        .preset_bundle
        .policy_packs
        .iter()
        .map(|v| (v.id.clone(), serde_json::to_string(v).unwrap_or_default()))
        .collect();
    if let Some(d) = diff_named_items("policy_packs", &l_packs, &r_packs) {
        out.push(d);
    }
    let l_proj: BTreeMap<String, String> = local
        .preset_bundle
        .app_projects
        .iter()
        .map(|v| (v.id.clone(), serde_json::to_string(v).unwrap_or_default()))
        .collect();
    let r_proj: BTreeMap<String, String> = remote
        .preset_bundle
        .app_projects
        .iter()
        .map(|v| (v.id.clone(), serde_json::to_string(v).unwrap_or_default()))
        .collect();
    if let Some(d) = diff_named_items("app_projects", &l_proj, &r_proj) {
        out.push(d);
    }
    let l_keys: BTreeMap<String, String> = local
        .preset_bundle
        .keymaps
        .iter()
        .map(|v| (v.action.clone(), v.chord.clone()))
        .collect();
    let r_keys: BTreeMap<String, String> = remote
        .preset_bundle
        .keymaps
        .iter()
        .map(|v| (v.action.clone(), v.chord.clone()))
        .collect();
    if let Some(d) = diff_named_items("keymaps", &l_keys, &r_keys) {
        out.push(d);
    }
    let l_ws: BTreeMap<String, String> = local
        .cluster_workspaces
        .iter()
        .map(|v| (v.id.clone(), serde_json::to_string(v).unwrap_or_default()))
        .collect();
    let r_ws: BTreeMap<String, String> = remote
        .cluster_workspaces
        .iter()
        .map(|v| (v.id.clone(), serde_json::to_string(v).unwrap_or_default()))
        .collect();
    if let Some(d) = diff_named_items("cluster_workspaces", &l_ws, &r_ws) {
        out.push(d);
    }
    out
}

fn format_diff_item_summary(details: &[TeamSyncSectionItemDiff]) -> String {
    details
        .iter()
        .map(|d| {
            let mut parts = Vec::new();
            if !d.added.is_empty() {
                parts.push(format!("+{}", d.added.join(",")));
            }
            if !d.modified.is_empty() {
                parts.push(format!("~{}", d.modified.join(",")));
            }
            if !d.removed.is_empty() {
                parts.push(format!("-{}", d.removed.join(",")));
            }
            format!("{}: {}", d.section, parts.join(" "))
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Lists human-readable section names that differ between `local` and `remote` team payloads.
#[must_use]
pub fn compute_payload_diff_sections(
    local: &TeamSpacePayload,
    remote: &TeamSpacePayload,
) -> Vec<String> {
    let mut changed = Vec::new();
    if local.preset_bundle.aliases != remote.preset_bundle.aliases {
        changed.push("aliases".to_owned());
    }
    if local.preset_bundle.custom_label_columns != remote.preset_bundle.custom_label_columns {
        changed.push("custom_label_columns".to_owned());
    }
    if local.preset_bundle.external_links != remote.preset_bundle.external_links {
        changed.push("external_links".to_owned());
    }
    if local.preset_bundle.promql_snippets != remote.preset_bundle.promql_snippets {
        changed.push("promql_snippets".to_owned());
    }
    if local.preset_bundle.plugins != remote.preset_bundle.plugins {
        changed.push("plugins".to_owned());
    }
    if local.preset_bundle.policy_packs != remote.preset_bundle.policy_packs {
        changed.push("policy_packs".to_owned());
    }
    if local.preset_bundle.app_projects != remote.preset_bundle.app_projects {
        changed.push("app_projects".to_owned());
    }
    if local.preset_bundle.keymaps != remote.preset_bundle.keymaps {
        changed.push("keymaps".to_owned());
    }
    if local.cluster_workspaces != remote.cluster_workspaces {
        changed.push("cluster_workspaces".to_owned());
    }
    changed
}

/// Returns `true` when `remote` diverged from the last synced revision/digest recorded in `cfg`.
#[must_use]
pub fn has_sync_conflict(cfg: &TeamSyncConfig, remote_revision: u64, remote_sha256: &str) -> bool {
    if remote_revision == 0 {
        return false;
    }
    if remote_revision > cfg.last_synced_revision {
        return true;
    }
    if let Some(ref last_sha) = cfg.last_synced_sha256
        && !last_sha.is_empty()
        && last_sha != remote_sha256
    {
        return true;
    }
    false
}

/// Reads an encrypted envelope for `space_id` from the configured sync backend.
pub async fn fetch_remote_envelope(
    backend: &TeamSyncBackendKind,
    space_id: &str,
    keychain: &dyn KeychainBackend,
) -> Result<Option<EncryptedSyncEnvelope>, AppError> {
    validate_sync_space_id(space_id)?;
    match backend {
        TeamSyncBackendKind::LocalDirectory { path } => {
            if path.trim().is_empty() {
                return Err(AppError::validation(
                    "local directory team sync path must not be empty",
                ));
            }
            read_local_sync_envelope(Path::new(path), space_id)
        }
        TeamSyncBackendKind::GitRepo {
            repo_path,
            remote_name,
            branch,
            subdir,
        } => {
            git_sync_pull_and_read(Path::new(repo_path), remote_name, branch, subdir, space_id)
                .await
        }
        TeamSyncBackendKind::WebDav {
            endpoint_url,
            username,
            keychain_secret_ref,
            allow_insecure_http,
        } => {
            let password = keychain_secret_ref
                .as_deref()
                .and_then(|r| keychain.get_secret(CLUSTIVO_KEYCHAIN_SERVICE, r).ok())
                .flatten();
            let ep = endpoint_url.clone();
            let sid = space_id.to_owned();
            let user = username.clone();
            let allow_http = *allow_insecure_http;
            tokio::task::spawn_blocking(move || {
                webdav_get_envelope(&ep, &sid, user.as_deref(), password.as_deref(), allow_http)
            })
            .await
            .map_err(|e| AppError::internal(format!("WebDAV sync task failed: {e}")))?
        }
        TeamSyncBackendKind::S3Compatible {
            endpoint_url,
            bucket,
            region,
            object_prefix,
            keychain_access_key_ref,
            keychain_secret_key_ref,
            allow_insecure_http,
        } => {
            let ak = keychain_access_key_ref
                .as_deref()
                .and_then(|r| keychain.get_secret(CLUSTIVO_KEYCHAIN_SERVICE, r).ok())
                .flatten()
                .ok_or_else(|| {
                    AppError::new(
                        ErrorKind::Auth,
                        "S3 sync access key missing from OS Keychain",
                    )
                })?;
            let sk = keychain_secret_key_ref
                .as_deref()
                .and_then(|r| keychain.get_secret(CLUSTIVO_KEYCHAIN_SERVICE, r).ok())
                .flatten()
                .ok_or_else(|| {
                    AppError::new(
                        ErrorKind::Auth,
                        "S3 sync secret key missing from OS Keychain",
                    )
                })?;
            let ep = endpoint_url.clone();
            let bkt = bucket.clone();
            let reg = region.clone();
            let pref = object_prefix.clone();
            let sid = space_id.to_owned();
            let allow_http = *allow_insecure_http;
            tokio::task::spawn_blocking(move || {
                s3_get_envelope(&ep, &bkt, &reg, &pref, &sid, &ak, &sk, allow_http)
            })
            .await
            .map_err(|e| AppError::internal(format!("S3 sync task failed: {e}")))?
        }
    }
}

/// Uploads an encrypted envelope to the configured sync backend.
pub async fn write_remote_envelope(
    backend: &TeamSyncBackendKind,
    envelope: &EncryptedSyncEnvelope,
    keychain: &dyn KeychainBackend,
) -> Result<(), AppError> {
    validate_sync_space_id(&envelope.space_id)?;
    match backend {
        TeamSyncBackendKind::LocalDirectory { path } => {
            if path.trim().is_empty() {
                return Err(AppError::validation(
                    "local directory team sync path must not be empty",
                ));
            }
            let _ = write_local_sync_envelope(Path::new(path), envelope)?;
            Ok(())
        }
        TeamSyncBackendKind::GitRepo {
            repo_path,
            remote_name,
            branch,
            subdir,
        } => {
            let _ = git_sync_write_and_push(
                Path::new(repo_path),
                remote_name,
                branch,
                subdir,
                envelope,
            )
            .await?;
            Ok(())
        }
        TeamSyncBackendKind::WebDav {
            endpoint_url,
            username,
            keychain_secret_ref,
            allow_insecure_http,
        } => {
            let password = keychain_secret_ref
                .as_deref()
                .and_then(|r| keychain.get_secret(CLUSTIVO_KEYCHAIN_SERVICE, r).ok())
                .flatten();
            let ep = endpoint_url.clone();
            let env_clone = envelope.clone();
            let user = username.clone();
            let allow_http = *allow_insecure_http;
            tokio::task::spawn_blocking(move || {
                webdav_put_envelope(
                    &ep,
                    &env_clone,
                    user.as_deref(),
                    password.as_deref(),
                    allow_http,
                )
            })
            .await
            .map_err(|e| AppError::internal(format!("WebDAV sync task failed: {e}")))?
        }
        TeamSyncBackendKind::S3Compatible {
            endpoint_url,
            bucket,
            region,
            object_prefix,
            keychain_access_key_ref,
            keychain_secret_key_ref,
            allow_insecure_http,
        } => {
            let ak = keychain_access_key_ref
                .as_deref()
                .and_then(|r| keychain.get_secret(CLUSTIVO_KEYCHAIN_SERVICE, r).ok())
                .flatten()
                .ok_or_else(|| {
                    AppError::new(
                        ErrorKind::Auth,
                        "S3 sync access key missing from OS Keychain",
                    )
                })?;
            let sk = keychain_secret_key_ref
                .as_deref()
                .and_then(|r| keychain.get_secret(CLUSTIVO_KEYCHAIN_SERVICE, r).ok())
                .flatten()
                .ok_or_else(|| {
                    AppError::new(
                        ErrorKind::Auth,
                        "S3 sync secret key missing from OS Keychain",
                    )
                })?;
            let ep = endpoint_url.clone();
            let bkt = bucket.clone();
            let reg = region.clone();
            let pref = object_prefix.clone();
            let env_clone = envelope.clone();
            let allow_http = *allow_insecure_http;
            tokio::task::spawn_blocking(move || {
                s3_put_envelope(&ep, &bkt, &reg, &pref, &env_clone, &ak, &sk, allow_http)
            })
            .await
            .map_err(|e| AppError::internal(format!("S3 sync task failed: {e}")))?
        }
    }
}

/// Lists discovered encrypted spaces for the configured team sync backend.
pub async fn list_team_sync_spaces(
    config: &AppConfig,
    keychain: &dyn KeychainBackend,
) -> Result<Vec<TeamSyncSpaceSummary>, AppError> {
    let sync_cfg = &config.team_sync;
    let mut out = Vec::new();
    match &sync_cfg.backend {
        TeamSyncBackendKind::LocalDirectory { path } => {
            if path.trim().is_empty() {
                return Ok(out);
            }
            for env in list_local_sync_envelopes(Path::new(path))? {
                let sha = envelope_sha256_hex(&env)?;
                let is_active = env.space_id == sync_cfg.space_id;
                let conflict = is_active && has_sync_conflict(sync_cfg, env.revision, &sha);
                out.push(TeamSyncSpaceSummary {
                    space_id: env.space_id.clone(),
                    space_name: if is_active && !sync_cfg.space_name.is_empty() {
                        sync_cfg.space_name.clone()
                    } else {
                        env.space_id
                    },
                    local_revision: if is_active {
                        sync_cfg.last_synced_revision
                    } else {
                        0
                    },
                    remote_revision: env.revision,
                    remote_sha256: sha,
                    updated_at_epoch_ms: env.updated_at_epoch_ms,
                    has_conflict: conflict,
                    diff_summary: Vec::new(),
                });
            }
        }
        _ => {
            if !sync_cfg.space_id.trim().is_empty()
                && let Some(env) =
                    fetch_remote_envelope(&sync_cfg.backend, &sync_cfg.space_id, keychain).await?
            {
                let sha = envelope_sha256_hex(&env)?;
                let conflict = has_sync_conflict(sync_cfg, env.revision, &sha);
                out.push(TeamSyncSpaceSummary {
                    space_id: env.space_id.clone(),
                    space_name: if !sync_cfg.space_name.is_empty() {
                        sync_cfg.space_name.clone()
                    } else {
                        env.space_id
                    },
                    local_revision: sync_cfg.last_synced_revision,
                    remote_revision: env.revision,
                    remote_sha256: sha,
                    updated_at_epoch_ms: env.updated_at_epoch_ms,
                    has_conflict: conflict,
                    diff_summary: Vec::new(),
                });
            }
        }
    }
    Ok(out)
}

/// Previews section-level diffs and conflict status between local state and remote encrypted space.
pub async fn preview_team_sync_diff(
    space_id: &str,
    config: &AppConfig,
    paths: &StandardPaths,
    store: &LocalStore,
    keychain: &dyn KeychainBackend,
    now_epoch_ms: i64,
) -> Result<TeamSyncStatusReport, AppError> {
    validate_sync_space_id(space_id)?;
    let passphrase = resolve_team_sync_passphrase(&config.team_sync, keychain)?;
    let local_payload = build_sanitized_team_payload(
        config,
        paths,
        store,
        space_id,
        &config.team_sync.space_name,
        config.team_sync.last_synced_revision,
        "local",
        now_epoch_ms,
    )?;

    let Some(remote_env) =
        fetch_remote_envelope(&config.team_sync.backend, space_id, keychain).await?
    else {
        return Ok(TeamSyncStatusReport {
            space_id: space_id.to_owned(),
            revision: config.team_sync.last_synced_revision,
            bundle_sha256: String::new(),
            action: "preview".to_owned(),
            conflict_detected: false,
            changed_sections: vec!["new_remote_space".to_owned()],
            message: Some(
                "Remote space does not exist yet; pushing will initialize revision 1.".to_owned(),
            ),
        });
    };

    let remote_sha = envelope_sha256_hex(&remote_env)?;
    let remote_payload = open_team_payload_async(remote_env, passphrase).await?;
    let changed_sections = compute_payload_diff_sections(&local_payload, &remote_payload);
    let item_details = compute_payload_diff_item_details(&local_payload, &remote_payload);
    let detail_summary = format_diff_item_summary(&item_details);
    let conflict = has_sync_conflict(&config.team_sync, remote_payload.revision, &remote_sha);

    Ok(TeamSyncStatusReport {
        space_id: space_id.to_owned(),
        revision: remote_payload.revision,
        bundle_sha256: remote_sha,
        action: if conflict { "conflict" } else { "preview" }.to_owned(),
        conflict_detected: conflict,
        changed_sections,
        message: Some(if conflict {
            if detail_summary.is_empty() {
                format!(
                    "Remote revision {} diverged from local revision {}; choose a conflict resolution strategy.",
                    remote_payload.revision, config.team_sync.last_synced_revision
                )
            } else {
                format!(
                    "Remote revision {} diverged from local revision {} ({detail_summary}); choose a conflict resolution strategy.",
                    remote_payload.revision, config.team_sync.last_synced_revision
                )
            }
        } else if detail_summary.is_empty() {
            format!(
                "Previewed diff against remote revision {}.",
                remote_payload.revision
            )
        } else {
            format!(
                "Previewed diff against remote revision {} ({detail_summary}).",
                remote_payload.revision
            )
        }),
    })
}

async fn open_team_payload_async(
    envelope: EncryptedSyncEnvelope,
    passphrase: RedactedSecret,
) -> Result<TeamSpacePayload, AppError> {
    tokio::task::spawn_blocking(move || open_team_payload(&envelope, passphrase.expose_secret()))
        .await
        .map_err(|e| AppError::internal(format!("team sync decrypt task failed: {e}")))?
}

async fn seal_team_payload_async(
    payload: TeamSpacePayload,
    passphrase: RedactedSecret,
    iterations: u32,
) -> Result<EncryptedSyncEnvelope, AppError> {
    tokio::task::spawn_blocking(move || {
        seal_team_payload_with_iterations(&payload, passphrase.expose_secret(), iterations)
    })
    .await
    .map_err(|e| AppError::internal(format!("team sync encrypt task failed: {e}")))?
}

/// Applies a decrypted [`TeamSpacePayload`] non-destructively into local config, TOML files, and
/// SQLite `app_projects`, strictly respecting `allow_import_plugins` (`SEC-06`).
pub fn apply_team_payload_locally(
    payload: &TeamSpacePayload,
    allow_import_plugins: bool,
    config: &mut AppConfig,
    paths: &StandardPaths,
    store: &LocalStore,
) -> Result<String, AppError> {
    let (_exported_tmp, preset_toml) = serialize_preset_bundle_for_import(&payload.preset_bundle)?;
    let (_, import_summary) = import_workspace_preset_with_options(
        &preset_toml,
        config,
        paths,
        store,
        true,
        allow_import_plugins,
    )?;

    for ws in sanitize_cluster_workspaces(&payload.cluster_workspaces) {
        if let Some(existing) = config.cluster_workspaces.iter_mut().find(|w| w.id == ws.id) {
            *existing = ws;
        } else {
            config.cluster_workspaces.push(ws);
        }
    }
    save_config_atomic(paths, config)?;
    Ok(import_summary)
}

fn serialize_preset_bundle_for_import(
    bundle: &clustivo_types::WorkspacePresetBundle,
) -> Result<(usize, String), AppError> {
    let val = serde_json::to_value(bundle)?;
    let Some(map) = val.as_object() else {
        return Err(AppError::config(
            "preset bundle must serialize as an object",
        ));
    };
    let mut out = String::new();
    emit_toml_object(&mut out, &[], map);
    Ok((out.len(), out))
}

fn emit_toml_object(
    out: &mut String,
    prefix: &[String],
    map: &serde_json::Map<String, serde_json::Value>,
) {
    use serde_json::Value;

    let is_aot = |arr: &[Value]| !arr.is_empty() && arr.iter().all(Value::is_object);
    for (k, v) in map {
        match v {
            Value::Null | Value::Object(_) => {}
            Value::Array(arr) if is_aot(arr) => {}
            other => {
                if let Some(rendered) = format_toml_inline(other) {
                    out.push_str(&format!("{} = {rendered}\n", format_key(k)));
                }
            }
        }
    }
    for (k, v) in map {
        if let Value::Object(sub) = v {
            let mut next = prefix.to_vec();
            next.push(k.clone());
            if !out.is_empty() && !out.ends_with("\n\n") {
                out.push('\n');
            }
            let header = next
                .iter()
                .map(|s| format_key(s))
                .collect::<Vec<_>>()
                .join(".");
            out.push_str(&format!("[{header}]\n"));
            emit_toml_object(out, &next, sub);
        }
    }
    for (k, v) in map {
        if let Value::Array(arr) = v
            && is_aot(arr)
        {
            let mut next = prefix.to_vec();
            next.push(k.clone());
            let header = next
                .iter()
                .map(|s| format_key(s))
                .collect::<Vec<_>>()
                .join(".");
            for item in arr {
                if let Some(sub) = item.as_object() {
                    if !out.is_empty() && !out.ends_with("\n\n") {
                        out.push('\n');
                    }
                    out.push_str(&format!("[[{header}]]\n"));
                    emit_toml_object(out, &next, sub);
                }
            }
        }
    }
}

fn format_key(k: &str) -> String {
    if !k.is_empty()
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        k.to_owned()
    } else {
        format_str(k)
    }
}

fn format_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn format_toml_inline(val: &serde_json::Value) -> Option<String> {
    use serde_json::Value;
    match val {
        Value::Null => None,
        Value::Bool(b) => Some(if *b { "true" } else { "false" }.to_owned()),
        Value::Number(n) => Some(n.to_string()),
        Value::String(s) => Some(format_str(s)),
        Value::Array(items) => {
            let rendered: Vec<String> = items.iter().filter_map(format_toml_inline).collect();
            Some(format!("[{}]", rendered.join(", ")))
        }
        Value::Object(map) => {
            let rendered: Vec<String> = map
                .iter()
                .filter_map(|(k, v)| {
                    format_toml_inline(v).map(|rv| format!("{} = {rv}", format_key(k)))
                })
                .collect();
            Some(format!("{{ {} }}", rendered.join(", ")))
        }
    }
}

/// Pulls and decrypts an encrypted team sync space, applying it locally while respecting
/// `allow_import_plugins` (`false` by default, `SEC-06`).
pub async fn pull_team_sync_space(
    space_id: &str,
    allow_import_plugins: bool,
    config: &mut AppConfig,
    paths: &StandardPaths,
    store: &LocalStore,
    keychain: &dyn KeychainBackend,
    now_epoch_ms: i64,
) -> Result<TeamSyncStatusReport, AppError> {
    validate_sync_space_id(space_id)?;
    let passphrase = resolve_team_sync_passphrase(&config.team_sync, keychain)?;
    let local_before = build_sanitized_team_payload(
        config,
        paths,
        store,
        space_id,
        &config.team_sync.space_name,
        config.team_sync.last_synced_revision,
        "local",
        now_epoch_ms,
    )?;

    let remote_env = fetch_remote_envelope(&config.team_sync.backend, space_id, keychain)
        .await?
        .ok_or_else(|| AppError::not_found(format!("team sync space `{space_id}` not found")))?;
    let remote_sha = envelope_sha256_hex(&remote_env)?;
    let remote_payload = open_team_payload_async(remote_env, passphrase).await?;
    let changed_sections = compute_payload_diff_sections(&local_before, &remote_payload);

    let effective_allow_plugins = allow_import_plugins && config.team_sync.allow_import_plugins;
    let summary = apply_team_payload_locally(
        &remote_payload,
        effective_allow_plugins,
        config,
        paths,
        store,
    )?;
    config.team_sync.space_id = space_id.to_owned();
    if !remote_payload.space_name.is_empty() {
        config.team_sync.space_name = remote_payload.space_name.clone();
    }
    config.team_sync.last_synced_revision = remote_payload.revision;
    config.team_sync.last_synced_sha256 = Some(remote_sha.clone());
    save_config_atomic(paths, config)?;

    Ok(TeamSyncStatusReport {
        space_id: space_id.to_owned(),
        revision: remote_payload.revision,
        bundle_sha256: remote_sha,
        action: "pulled".to_owned(),
        conflict_detected: false,
        changed_sections,
        message: Some(summary),
    })
}

/// Encrypts and pushes the local sanitized workspace state to the configured team sync backend.
///
/// When `force == false` and the remote envelope has diverged from `last_synced_revision` /
/// `last_synced_sha256`, returns `action = "conflict"` with `conflict_detected = true` without
/// overwriting remote changes.
pub async fn push_team_sync_space(
    space_id: &str,
    force: bool,
    config: &mut AppConfig,
    paths: &StandardPaths,
    store: &LocalStore,
    keychain: &dyn KeychainBackend,
    now_epoch_ms: i64,
) -> Result<TeamSyncStatusReport, AppError> {
    push_team_sync_space_with_iterations(
        space_id,
        force,
        DEFAULT_SYNC_KDF_ITERATIONS,
        config,
        paths,
        store,
        keychain,
        now_epoch_ms,
    )
    .await
}

/// Parameterized variant of [`push_team_sync_space`] allowing explicit KDF iterations (must be
/// `>= MIN_SYNC_KDF_ITERATIONS`).
#[allow(clippy::too_many_arguments)]
pub async fn push_team_sync_space_with_iterations(
    space_id: &str,
    force: bool,
    iterations: u32,
    config: &mut AppConfig,
    paths: &StandardPaths,
    store: &LocalStore,
    keychain: &dyn KeychainBackend,
    now_epoch_ms: i64,
) -> Result<TeamSyncStatusReport, AppError> {
    validate_sync_space_id(space_id)?;
    let passphrase = resolve_team_sync_passphrase(&config.team_sync, keychain)?;

    let mut base_revision = config.team_sync.last_synced_revision;
    if let Some(remote_env) =
        fetch_remote_envelope(&config.team_sync.backend, space_id, keychain).await?
    {
        let remote_sha = envelope_sha256_hex(&remote_env)?;
        let conflict = has_sync_conflict(&config.team_sync, remote_env.revision, &remote_sha);
        if conflict && !force {
            let local_preview = build_sanitized_team_payload(
                config,
                paths,
                store,
                space_id,
                &config.team_sync.space_name,
                config.team_sync.last_synced_revision,
                "local",
                now_epoch_ms,
            )?;
            let changed_sections = open_team_payload_async(remote_env.clone(), passphrase.clone())
                .await
                .map(|rem| compute_payload_diff_sections(&local_preview, &rem))
                .unwrap_or_else(|_| vec!["remote_changed".to_owned()]);
            return Ok(TeamSyncStatusReport {
                space_id: space_id.to_owned(),
                revision: remote_env.revision,
                bundle_sha256: remote_sha,
                action: "conflict".to_owned(),
                conflict_detected: true,
                changed_sections,
                message: Some(format!(
                    "Sync conflict: remote space `{space_id}` is at revision {} (local synced revision {}); resolve before pushing.",
                    remote_env.revision, config.team_sync.last_synced_revision
                )),
            });
        }
        base_revision = base_revision.max(remote_env.revision);
    }

    let next_revision = base_revision.saturating_add(1);
    let payload = build_sanitized_team_payload(
        config,
        paths,
        store,
        space_id,
        &config.team_sync.space_name,
        next_revision,
        "clustivo-user",
        now_epoch_ms,
    )?;
    let envelope = seal_team_payload_async(payload, passphrase, iterations).await?;
    let new_sha = envelope_sha256_hex(&envelope)?;

    write_remote_envelope(&config.team_sync.backend, &envelope, keychain).await?;

    config.team_sync.space_id = space_id.to_owned();
    config.team_sync.last_synced_revision = next_revision;
    config.team_sync.last_synced_sha256 = Some(new_sha.clone());
    save_config_atomic(paths, config)?;

    Ok(TeamSyncStatusReport {
        space_id: space_id.to_owned(),
        revision: next_revision,
        bundle_sha256: new_sha,
        action: "pushed".to_owned(),
        conflict_detected: false,
        changed_sections: Vec::new(),
        message: Some(format!(
            "Encrypted and pushed team sync space `{space_id}` at revision {next_revision}."
        )),
    })
}

/// Resolves a detected team sync conflict according to `resolution` (`AcceptRemote`,
/// `KeepLocalForcePush`, or `MergeNonConflicting`).
pub async fn resolve_team_sync_conflict(
    space_id: &str,
    resolution: SyncConflictResolution,
    config: &mut AppConfig,
    paths: &StandardPaths,
    store: &LocalStore,
    keychain: &dyn KeychainBackend,
    now_epoch_ms: i64,
) -> Result<TeamSyncStatusReport, AppError> {
    resolve_team_sync_conflict_with_iterations(
        space_id,
        resolution,
        DEFAULT_SYNC_KDF_ITERATIONS,
        config,
        paths,
        store,
        keychain,
        now_epoch_ms,
    )
    .await
}

/// Parameterized variant of [`resolve_team_sync_conflict`] allowing explicit KDF iterations.
#[allow(clippy::too_many_arguments)]
pub async fn resolve_team_sync_conflict_with_iterations(
    space_id: &str,
    resolution: SyncConflictResolution,
    iterations: u32,
    config: &mut AppConfig,
    paths: &StandardPaths,
    store: &LocalStore,
    keychain: &dyn KeychainBackend,
    now_epoch_ms: i64,
) -> Result<TeamSyncStatusReport, AppError> {
    match resolution {
        SyncConflictResolution::AcceptRemote => {
            pull_team_sync_space(
                space_id,
                config.team_sync.allow_import_plugins,
                config,
                paths,
                store,
                keychain,
                now_epoch_ms,
            )
            .await
        }
        SyncConflictResolution::KeepLocalForcePush => {
            push_team_sync_space_with_iterations(
                space_id,
                true,
                iterations,
                config,
                paths,
                store,
                keychain,
                now_epoch_ms,
            )
            .await
        }
        SyncConflictResolution::MergeNonConflicting => {
            validate_sync_space_id(space_id)?;
            let passphrase = resolve_team_sync_passphrase(&config.team_sync, keychain)?;
            if let Some(remote_env) =
                fetch_remote_envelope(&config.team_sync.backend, space_id, keychain).await?
            {
                let remote_payload = open_team_payload_async(remote_env, passphrase).await?;
                // Merge remote non-destructively into local state first (keeping local aliases
                // for colliding keys and preserving SEC-06 plugin opt-in default).
                let local_aliases = config.aliases.clone();
                let allow_plugins = config.team_sync.allow_import_plugins;
                let _ = apply_team_payload_locally(
                    &remote_payload,
                    allow_plugins,
                    config,
                    paths,
                    store,
                )?;
                for (k, v) in local_aliases {
                    config.aliases.insert(k, v);
                }
                save_config_atomic(paths, config)?;
            }
            push_team_sync_space_with_iterations(
                space_id,
                true,
                iterations,
                config,
                paths,
                store,
                keychain,
                now_epoch_ms,
            )
            .await
        }
    }
}

#[cfg(test)]
mod tests {
    use clustivo_platform::sync_crypto::MIN_SYNC_KDF_ITERATIONS;
    use clustivo_platform::{
        LocalStore, MockKeychainBackend, PluginsFile, StandardPaths, load_plugins_or_default,
        save_plugins_atomic,
    };
    use clustivo_types::{
        AppConfig, PluginActionDef, PluginScope, RedactedSecret, SyncConflictResolution,
        TeamSyncBackendKind, TeamSyncConfig,
    };

    use super::{
        pull_team_sync_space, push_team_sync_space_with_iterations,
        resolve_team_sync_conflict_with_iterations, store_team_sync_secrets,
    };

    #[tokio::test]
    async fn team_sync_encrypt_push_pull_conflict_and_plugin_sec06_gate() {
        let sync_dir = tempfile::tempdir().unwrap();
        let home_a = tempfile::tempdir().unwrap();
        let home_b = tempfile::tempdir().unwrap();
        let paths_a = StandardPaths::for_home(home_a.path().to_path_buf());
        let paths_b = StandardPaths::for_home(home_b.path().to_path_buf());
        let store_a = LocalStore::open(&paths_a).unwrap();
        let store_b = LocalStore::open(&paths_b).unwrap();

        let kc = MockKeychainBackend::new();
        let mut cfg_a = AppConfig::default();
        cfg_a.aliases.insert("po".to_owned(), "pods".to_owned());
        cfg_a.team_sync = TeamSyncConfig {
            enabled: true,
            space_id: "platform-core".to_owned(),
            space_name: "Platform Core".to_owned(),
            backend: TeamSyncBackendKind::LocalDirectory {
                path: sync_dir.path().to_string_lossy().into_owned(),
            },
            allow_import_plugins: false,
            ..TeamSyncConfig::default()
        };
        store_team_sync_secrets(
            &mut cfg_a.team_sync,
            Some(&RedactedSecret::new("correct-horse-battery-staple")),
            None,
            &kc,
        )
        .unwrap();

        save_plugins_atomic(
            &paths_a,
            &PluginsFile {
                plugins: vec![PluginActionDef {
                    id: "team-neat".to_owned(),
                    name: "Team Neat".to_owned(),
                    description: "Neat YAML".to_owned(),
                    shortcut: None,
                    scope: PluginScope::Resource,
                    kinds: Vec::new(),
                    command: "kubectl".to_owned(),
                    args: vec!["neat".to_owned()],
                    confirm: false,
                    background: false,
                    read_only_safe: true,
                }],
            },
        )
        .unwrap();

        // 1. Push rev 1 from A
        let pushed = push_team_sync_space_with_iterations(
            "platform-core",
            false,
            MIN_SYNC_KDF_ITERATIONS,
            &mut cfg_a,
            &paths_a,
            &store_a,
            &kc,
            1_760_000_000_000,
        )
        .await
        .unwrap();
        assert_eq!(pushed.action, "pushed");
        assert_eq!(pushed.revision, 1);

        // 2. Pull on B with default allow_import_plugins = false -> alias synced, plugin NOT imported (`SEC-06`)
        let mut cfg_b = AppConfig {
            team_sync: TeamSyncConfig {
                enabled: true,
                space_id: "platform-core".to_owned(),
                space_name: "Platform Core".to_owned(),
                backend: cfg_a.team_sync.backend.clone(),
                keychain_passphrase_ref: cfg_a.team_sync.keychain_passphrase_ref.clone(),
                allow_import_plugins: false,
                ..TeamSyncConfig::default()
            },
            ..AppConfig::default()
        };
        let pulled = pull_team_sync_space(
            "platform-core",
            false,
            &mut cfg_b,
            &paths_b,
            &store_b,
            &kc,
            1_760_000_010_000,
        )
        .await
        .unwrap();
        assert_eq!(pulled.action, "pulled");
        assert_eq!(cfg_b.aliases.get("po").map(String::as_str), Some("pods"));
        assert!(
            load_plugins_or_default(&paths_b)
                .unwrap()
                .plugins
                .is_empty()
        );

        // 3. Push rev 2 from B, then A tries non-forced push -> conflict detected!
        cfg_b
            .aliases
            .insert("dp".to_owned(), "deployments".to_owned());
        let pushed_b = push_team_sync_space_with_iterations(
            "platform-core",
            false,
            MIN_SYNC_KDF_ITERATIONS,
            &mut cfg_b,
            &paths_b,
            &store_b,
            &kc,
            1_760_000_020_000,
        )
        .await
        .unwrap();
        assert_eq!(pushed_b.revision, 2);

        cfg_a.aliases.insert("sv".to_owned(), "services".to_owned());
        let conflict = push_team_sync_space_with_iterations(
            "platform-core",
            false,
            MIN_SYNC_KDF_ITERATIONS,
            &mut cfg_a,
            &paths_a,
            &store_a,
            &kc,
            1_760_000_030_000,
        )
        .await
        .unwrap();
        assert!(conflict.conflict_detected);
        assert_eq!(conflict.action, "conflict");

        // 4. Resolve with MergeNonConflicting -> merges both `dp` and `sv` at revision 3!
        let merged = resolve_team_sync_conflict_with_iterations(
            "platform-core",
            SyncConflictResolution::MergeNonConflicting,
            MIN_SYNC_KDF_ITERATIONS,
            &mut cfg_a,
            &paths_a,
            &store_a,
            &kc,
            1_760_000_040_000,
        )
        .await
        .unwrap();
        assert_eq!(merged.action, "pushed");
        assert_eq!(merged.revision, 3);
        assert_eq!(
            cfg_a.aliases.get("dp").map(String::as_str),
            Some("deployments")
        );
        assert_eq!(
            cfg_a.aliases.get("sv").map(String::as_str),
            Some("services")
        );
    }

    #[test]
    fn compute_payload_diff_item_details_reports_added_modified_removed_names() {
        let mut local = super::TeamSpacePayload {
            schema_version: super::TEAM_SPACE_PAYLOAD_SCHEMA_VERSION,
            space_id: "s1".to_owned(),
            space_name: "S1".to_owned(),
            revision: 2,
            updated_at_epoch_ms: 0,
            updated_by_label: "a".to_owned(),
            preset_bundle: clustivo_types::WorkspacePresetBundle::default(),
            cluster_workspaces: Vec::new(),
        };
        let mut remote = local.clone();
        local
            .preset_bundle
            .aliases
            .insert("dp".to_owned(), "deployments".to_owned());
        local
            .preset_bundle
            .aliases
            .insert("po".to_owned(), "pods-v2".to_owned());
        remote
            .preset_bundle
            .aliases
            .insert("po".to_owned(), "pods".to_owned());
        remote
            .preset_bundle
            .aliases
            .insert("cm".to_owned(), "configmaps".to_owned());

        let details = super::compute_payload_diff_item_details(&local, &remote);
        assert_eq!(details.len(), 1);
        assert_eq!(details[0].section, "aliases");
        assert_eq!(details[0].added, vec!["dp"]);
        assert_eq!(details[0].modified, vec!["po"]);
        assert_eq!(details[0].removed, vec!["cm"]);
        assert_eq!(
            super::format_diff_item_summary(&details),
            "aliases: +dp ~po -cm"
        );
    }
}

//! Read-only OCI / Docker-save archive reader, OCI Distribution v2 registry puller,
//! and local Docker/Podman/containerd credential discovery (`P0-2`, zero `pods/exec`).
//!
//! Security & reliability posture:
//! - Zero `unsafe` code, zero new C toolchains (`flate2` gzip + pure-Rust `ruzstd` zstd + `tar`).
//! - Hard byte and entry-count limits defend against zip/tar bombs and memory exhaustion.
//! - Rejects symlinks on local archives and rejects `..` / control-char path traversal.
//! - Blocks link-local / cloud-metadata SSRF targets (`169.254.0.0/16`, `fe80::/10`, etc.).
//! - Configures `ureq` with `RedirectAuthHeaders::Never` and additionally strips
//!   `Authorization` on cross-origin hops inside an explicit bounded redirect loop.
//! - Verifies SHA-256 digests of manifests (when digest-pinned), configs, and layer blobs
//!   using [`crate::updater::crypto::Sha256Hasher`].
//! - Never writes credentials, never mutates Docker/Podman auth files, and never logs secrets.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use clustivo_types::{AppError, ErrorKind, OciImageParsedData, OciLayerRaw, OciLayerTarEntry};
use flate2::read::GzDecoder;
use ruzstd::decoding::StreamingDecoder as ZstdStreamingDecoder;
use serde::Deserialize;
use ureq::Agent;
use ureq::config::{Config, RedirectAuthHeaders};
use ureq::http::Uri;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::DefaultConnector;

use crate::paths::resolve_os_home_dir;
use crate::process::{find_binary_in_path, std_command_no_window};
use crate::updater::crypto::{Sha256Hasher, decode_base64, sha256_hex, sha256_hex_matches};
use crate::updater::http::{is_always_blocked_ip, is_link_local_ip};

/// Hard safety bounds defending against OCI zip/tar bombs & OOM.
pub const MAX_OCI_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_OCI_LAYER_COMPRESSED_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_OCI_LAYER_UNCOMPRESSED_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_OCI_TOTAL_UNCOMPRESSED_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_OCI_ENTRIES_PER_LAYER: usize = 50_000;
pub const MAX_OCI_TOTAL_ENTRIES: usize = 100_000;

const MAX_OCI_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const MAX_OCI_CONFIG_BYTES: u64 = 4 * 1024 * 1024;
const MAX_OCI_TOKEN_RESPONSE_BYTES: u64 = 1024 * 1024;
const MAX_OCI_ARCHIVE_OUTER_ENTRIES: usize = 4_096;
const MAX_OCI_LAYER_COUNT: usize = 128;
const MAX_OCI_REDIRECTS: usize = 5;
const MAX_OCI_CRED_HELPER_OUTPUT_BYTES: u64 = 64 * 1024;
const MAX_OCI_AUTH_FILE_BYTES: u64 = 1024 * 1024;
const OCI_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const OCI_CRED_HELPER_TIMEOUT: Duration = Duration::from_secs(3);
const OCI_STREAM_CHUNK_BYTES: usize = 32 * 1024;

const MEDIA_TYPE_OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
const MEDIA_TYPE_DOCKER_LIST: &str = "application/vnd.docker.distribution.manifest.list.v2+json";
const MEDIA_TYPE_OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const MEDIA_TYPE_DOCKER_MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";

/// Credentials passed into the read-only OCI Registry v2 client (Debug-redacted).
#[derive(Clone, Default)]
pub struct OciPullCredentials {
    pub username: Option<String>,
    pub password: Option<String>,
    pub bearer_token: Option<String>,
}

impl fmt::Debug for OciPullCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OciPullCredentials")
            .field("username", &self.username.as_deref().map(|_| "[SET]"))
            .field("password", &self.password.as_deref().map(|_| "[REDACTED]"))
            .field(
                "bearer_token",
                &self.bearer_token.as_deref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl OciPullCredentials {
    #[must_use]
    fn is_empty(&self) -> bool {
        self.username.as_deref().is_none_or(str::is_empty)
            && self.password.as_deref().is_none_or(str::is_empty)
            && self.bearer_token.as_deref().is_none_or(str::is_empty)
    }

    fn authorization_header(&self) -> Option<String> {
        if let Some(tok) = self
            .bearer_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(format!("Bearer {tok}"));
        }
        let user = self.username.as_deref().unwrap_or("");
        let pass = self.password.as_deref().unwrap_or("");
        if user.is_empty() && pass.is_empty() {
            return None;
        }
        let raw = format!("{user}:{pass}");
        Some(format!(
            "Basic {}",
            crate::updater::crypto::encode_base64(raw.as_bytes())
        ))
    }

    fn basic_auth_header(&self) -> Option<String> {
        let user = self.username.as_deref().unwrap_or("");
        let pass = self.password.as_deref().unwrap_or("");
        if user.is_empty() && pass.is_empty() {
            return None;
        }
        let raw = format!("{user}:{pass}");
        Some(format!(
            "Basic {}",
            crate::updater::crypto::encode_base64(raw.as_bytes())
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BearerChallenge {
    realm: String,
    service: Option<String>,
    scope: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct OciDescriptor {
    #[serde(rename = "mediaType", default)]
    media_type: String,
    digest: String,
    #[serde(default)]
    platform: Option<OciPlatform>,
}

type OciHttpResponse = (u16, BTreeMap<String, String>, Vec<u8>);
type OciFetchResult = (Vec<u8>, String, String, Option<String>);

#[derive(Clone, Debug, Deserialize)]
struct OciPlatform {
    #[serde(default)]
    os: String,
    #[serde(default)]
    architecture: String,
}

#[derive(Clone, Debug, Deserialize)]
struct OciIndexDocument {
    #[serde(default)]
    manifests: Vec<OciDescriptor>,
}

#[derive(Clone, Debug, Deserialize)]
struct OciManifestDocument {
    config: OciDescriptor,
    #[serde(default)]
    layers: Vec<OciDescriptor>,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct OciImageConfigDocument {
    #[serde(default)]
    os: String,
    #[serde(default)]
    architecture: String,
    #[serde(default)]
    config: OciImageContainerConfig,
    #[serde(default)]
    history: Vec<OciHistoryEntry>,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct OciImageContainerConfig {
    #[serde(rename = "User", default)]
    user: String,
    #[serde(rename = "Env", default)]
    env: Vec<String>,
    #[serde(rename = "ExposedPorts", default)]
    exposed_ports: BTreeMap<String, serde_json::Value>,
    #[serde(rename = "Entrypoint", default)]
    entrypoint: Vec<String>,
    #[serde(rename = "Cmd", default)]
    cmd: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct OciHistoryEntry {
    #[serde(default)]
    created_by: String,
    #[serde(default)]
    empty_layer: bool,
}

#[derive(Clone, Debug, Deserialize)]
struct DockerSaveManifestEntry {
    #[serde(rename = "Config")]
    config: String,
    #[serde(rename = "RepoTags", default)]
    repo_tags: Option<Vec<String>>,
    #[serde(rename = "Layers", default)]
    layers: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct DockerConfigJson {
    #[serde(default)]
    auths: BTreeMap<String, DockerAuthEntry>,
    #[serde(rename = "credsStore", default)]
    creds_store: Option<String>,
    #[serde(rename = "credHelpers", default)]
    cred_helpers: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Deserialize)]
struct DockerAuthEntry {
    #[serde(default)]
    auth: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    identitytoken: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct CredentialHelperResponse {
    #[serde(rename = "Username", default)]
    username: String,
    #[serde(rename = "Secret", default)]
    secret: String,
}

#[derive(Clone, Debug, Deserialize)]
struct RegistryTokenResponse {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LayerCompression {
    Uncompressed,
    Gzip,
    Zstd,
    Unsupported(&'static str),
}

/// Reads an already-local Docker `save` tar or OCI Image Layout tar archive from disk.
///
/// Refuses symlinks, enforces [`MAX_OCI_ARCHIVE_BYTES`] and per-layer/total decompression bounds,
/// verifies SHA-256 digests for OCI layout blobs, and handles gzip, zstd (`ruzstd`), and
/// uncompressed tar layers cleanly. 100% offline — ALLOWED in Air-Gapped mode.
pub fn parse_local_oci_tar_archive(path: &Path) -> Result<OciImageParsedData, AppError> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        AppError::validation(format!(
            "cannot inspect local OCI archive `{}`: {e}",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() {
        return Err(AppError::validation(format!(
            "refusing symlink OCI archive `{}`",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(AppError::validation(format!(
            "OCI archive path `{}` is not a regular file",
            path.display()
        )));
    }
    if meta.len() > MAX_OCI_ARCHIVE_BYTES {
        return Err(AppError::validation(format!(
            "OCI archive exceeds max size of {} bytes (got {} bytes)",
            MAX_OCI_ARCHIVE_BYTES,
            meta.len()
        )));
    }

    let file = File::open(path).map_err(|e| {
        AppError::validation(format!(
            "failed opening local OCI archive `{}`: {e}",
            path.display()
        ))
    })?;
    let mut archive = tar::Archive::new(BufReader::new(file));
    let mut entries_data: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut outer_count: usize = 0;
    let mut outer_total_bytes: u64 = 0;

    let tar_entries = archive
        .entries()
        .map_err(|e| AppError::validation(format!("invalid OCI tar archive header: {e}")))?;

    for item in tar_entries {
        let mut entry =
            item.map_err(|e| AppError::validation(format!("invalid OCI tar entry: {e}")))?;
        outer_count = outer_count.saturating_add(1);
        if outer_count > MAX_OCI_ARCHIVE_OUTER_ENTRIES {
            return Err(AppError::validation(format!(
                "OCI archive exceeds max outer entry count ({MAX_OCI_ARCHIVE_OUTER_ENTRIES})"
            )));
        }
        let entry_type = entry.header().entry_type();
        if entry_type.is_dir() {
            continue;
        }
        if !entry_type.is_file() {
            // Do not read symlinks/hardlinks/devices from the outer archive.
            continue;
        }
        let raw_path = entry
            .path()
            .map_err(|e| AppError::validation(format!("invalid UTF-8/path in OCI tar: {e}")))?
            .to_string_lossy()
            .into_owned();
        let norm_path = normalize_tar_path(&raw_path, true)?;
        if norm_path.is_empty() {
            continue;
        }
        let entry_limit = if is_oci_metadata_path(&norm_path) {
            MAX_OCI_MANIFEST_BYTES
        } else {
            MAX_OCI_LAYER_COMPRESSED_BYTES
        };
        let bytes = read_bounded_bytes(&mut entry, entry_limit, &norm_path)?;
        outer_total_bytes = outer_total_bytes.saturating_add(bytes.len() as u64);
        if outer_total_bytes > MAX_OCI_ARCHIVE_BYTES {
            return Err(AppError::validation(format!(
                "OCI archive extracted blobs exceed {MAX_OCI_ARCHIVE_BYTES} bytes"
            )));
        }
        entries_data.insert(norm_path, bytes);
    }

    let source_label = format!("local-archive:{}", path.display());
    if entries_data.contains_key("index.json") {
        parse_oci_layout_from_map(&entries_data, &source_label)
    } else if entries_data.contains_key("manifest.json") {
        parse_docker_save_from_map(&entries_data, &source_label)
    } else {
        Err(AppError::validation(
            "unrecognized archive layout: expected OCI `index.json` or Docker-save `manifest.json`",
        ))
    }
}

/// Pure-Rust OCI Distribution Spec v2 puller over `ureq` + `rustls` (`platform-verifier`).
///
/// - Rejects link-local / cloud-metadata hosts (`169.254.0.0/16`, `fe80::/10`, `metadata.google.internal`).
/// - Rejects insecure `http://` for non-loopback registries.
/// - Uses `RedirectAuthHeaders::Never` plus an explicit bounded redirect loop stripping
///   `Authorization` on cross-origin redirects (S3/GCS/CloudFront CDN blobs never see registry creds).
/// - Handles `WWW-Authenticate: Bearer realm="...",service="...",scope="..."` token exchange
///   (enforcing `https://` token realm).
/// - Resolves OCI Image Index / Docker Manifest List v2 to `preferred_arch` (default `"amd64"`, os `"linux"`).
/// - Verifies SHA-256 digest of every pinned manifest, config, and layer blob via [`Sha256Hasher`].
/// - Unpacks gzip (`flate2`), zstd (`ruzstd`), and uncompressed tar streams with streaming per-file SHA-256.
/// - Redacts sensitive `ENV` values before returning [`OciImageParsedData`].
pub fn fetch_oci_image_from_registry(
    registry: &str,
    repository: &str,
    reference: &str,
    preferred_arch: Option<&str>,
    creds: Option<&OciPullCredentials>,
    timeout: Duration,
) -> Result<OciImageParsedData, AppError> {
    let base_url = normalize_registry_base_url(registry)?;
    let repo = validate_repository_path(repository)?;
    let reference = validate_oci_reference(reference)?;
    let arch = preferred_arch
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("amd64");
    let effective_timeout = if timeout.is_zero() {
        Duration::from_secs(30)
    } else {
        timeout
    };
    let deadline = Instant::now() + effective_timeout;
    let agent = build_oci_http_agent(effective_timeout);

    let accept_header = [
        MEDIA_TYPE_OCI_INDEX,
        MEDIA_TYPE_DOCKER_LIST,
        MEDIA_TYPE_OCI_MANIFEST,
        MEDIA_TYPE_DOCKER_MANIFEST,
    ]
    .join(", ");

    let mut auth_header = creds.and_then(OciPullCredentials::authorization_header);
    let manifest_url = format!("{base_url}/v2/{repo}/manifests/{reference}");

    let (manifest_bytes, manifest_digest, content_type, updated_auth) =
        fetch_with_bearer_and_redirects(
            &agent,
            &manifest_url,
            &accept_header,
            creds,
            auth_header.as_deref(),
            MAX_OCI_MANIFEST_BYTES,
            deadline,
        )?;
    if let Some(new_auth) = updated_auth {
        auth_header = Some(new_auth);
    }

    if reference.starts_with("sha256:") {
        verify_sha256_digest(&manifest_bytes, &reference, "manifest")?;
    }

    let (resolved_manifest_bytes, resolved_digest) = if is_index_media_type(&content_type)
        || looks_like_manifest_index(&manifest_bytes)
    {
        let index: OciIndexDocument = serde_json::from_slice(&manifest_bytes)
            .map_err(|e| AppError::validation(format!("invalid OCI manifest index JSON: {e}")))?;
        let selected =
            select_platform_descriptor(&index.manifests, "linux", arch).ok_or_else(|| {
                AppError::validation(format!(
                    "no manifest matching linux/{arch} found in index for `{repo}:{reference}`"
                ))
            })?;
        let child_url = format!("{base_url}/v2/{repo}/manifests/{}", selected.digest);
        let child_accept = format!("{MEDIA_TYPE_OCI_MANIFEST}, {MEDIA_TYPE_DOCKER_MANIFEST}");
        let (child_bytes, child_digest, _ct, child_auth) = fetch_with_bearer_and_redirects(
            &agent,
            &child_url,
            &child_accept,
            creds,
            auth_header.as_deref(),
            MAX_OCI_MANIFEST_BYTES,
            deadline,
        )?;
        if let Some(new_auth) = child_auth {
            auth_header = Some(new_auth);
        }
        verify_sha256_digest(&child_bytes, &selected.digest, "selected platform manifest")?;
        (child_bytes, child_digest)
    } else {
        (manifest_bytes, manifest_digest)
    };

    let manifest: OciManifestDocument = serde_json::from_slice(&resolved_manifest_bytes)
        .map_err(|e| AppError::validation(format!("invalid OCI image manifest JSON: {e}")))?;
    if manifest.layers.len() > MAX_OCI_LAYER_COUNT {
        return Err(AppError::validation(format!(
            "OCI image exceeds maximum layer count ({MAX_OCI_LAYER_COUNT})"
        )));
    }

    // Fetch & verify image config blob
    let config_url = format!("{base_url}/v2/{repo}/blobs/{}", manifest.config.digest);
    let (config_bytes, _cfg_digest, _cfg_ct, cfg_auth) = fetch_with_bearer_and_redirects(
        &agent,
        &config_url,
        "application/octet-stream, application/vnd.oci.image.config.v1+json",
        creds,
        auth_header.as_deref(),
        MAX_OCI_CONFIG_BYTES,
        deadline,
    )?;
    if let Some(new_auth) = cfg_auth {
        auth_header = Some(new_auth);
    }
    verify_sha256_digest(&config_bytes, &manifest.config.digest, "image config")?;
    let image_cfg: OciImageConfigDocument = serde_json::from_slice(&config_bytes)
        .map_err(|e| AppError::validation(format!("invalid OCI image config JSON: {e}")))?;

    let history_commands = align_history_commands(&image_cfg.history, manifest.layers.len());
    let mut layers = Vec::with_capacity(manifest.layers.len());
    let mut notices = Vec::new();
    let mut total_uncompressed: u64 = 0;
    let mut total_entries: usize = 0;

    for (idx, desc) in manifest.layers.iter().enumerate() {
        let blob_url = format!("{base_url}/v2/{repo}/blobs/{}", desc.digest);
        let (blob_bytes, _blob_digest, _blob_ct, blob_auth) = fetch_with_bearer_and_redirects(
            &agent,
            &blob_url,
            "application/octet-stream",
            creds,
            auth_header.as_deref(),
            MAX_OCI_LAYER_COMPRESSED_BYTES,
            deadline,
        )?;
        if let Some(new_auth) = blob_auth {
            auth_header = Some(new_auth);
        }
        verify_sha256_digest(&blob_bytes, &desc.digest, &format!("layer #{idx}"))?;

        let created_by = history_commands.get(idx).cloned().unwrap_or_default();
        let compressed_bytes = blob_bytes.len() as u64;
        let compression = detect_layer_compression(&desc.media_type, &blob_bytes);
        let layer_raw = unpack_layer_bytes(
            idx,
            &desc.digest,
            &desc.media_type,
            created_by,
            compressed_bytes,
            compression,
            &blob_bytes,
            &mut total_uncompressed,
            &mut total_entries,
        )?;
        if let Some(reason) = &layer_raw.decompression_skipped_reason {
            notices.push(format!("Layer #{idx} ({}): {reason}", desc.digest));
        }
        layers.push(layer_raw);
    }

    let display_registry = base_url
        .strip_prefix("https://")
        .or_else(|| base_url.strip_prefix("http://"))
        .unwrap_or(&base_url);
    let image_ref = if reference.starts_with("sha256:") {
        format!("{display_registry}/{repo}@{reference}")
    } else {
        format!("{display_registry}/{repo}:{reference}")
    };

    Ok(build_parsed_data(
        image_ref,
        resolved_digest,
        format!("registry:{display_registry}"),
        &image_cfg,
        layers,
        notices,
    ))
}

/// Discovers read-only local container registry credentials from standard Docker, Podman,
/// Buildah, Skopeo, and containerd configuration paths without mutating any file or logging secrets.
#[must_use]
pub fn discover_local_oci_credentials(registry: &str) -> Option<OciPullCredentials> {
    let paths = standard_local_auth_config_paths();
    discover_local_oci_credentials_from_paths(registry, &paths)
}

/// Discovers read-only local registry credentials from an explicit ordered list of auth JSON files.
#[must_use]
pub fn discover_local_oci_credentials_from_paths(
    registry: &str,
    config_paths: &[PathBuf],
) -> Option<OciPullCredentials> {
    let normalized_host = normalize_registry_lookup_host(registry);
    if normalized_host.is_empty() {
        return None;
    }
    let candidates = registry_auth_lookup_keys(&normalized_host);

    for path in config_paths {
        let Some(cfg) = read_docker_config_json(path) else {
            continue;
        };

        // 1. Per-registry credential helper (`credHelpers[host]`)
        for key in &candidates {
            if let Some(helper) = cfg.cred_helpers.get(key)
                && !helper.trim().is_empty()
                && let Some(creds) = run_credential_helper_readonly(helper.trim(), key)
            {
                return Some(creds);
            }
        }

        // 2. Inline `auths` map
        for key in &candidates {
            if let Some(entry) = cfg.auths.get(key)
                && let Some(creds) = decode_docker_auth_entry(entry)
                && !creds.is_empty()
            {
                return Some(creds);
            }
        }
        // Fallback: match keys after normalizing scheme/trailing slash
        for (raw_key, entry) in &cfg.auths {
            let entry_host = normalize_registry_lookup_host(raw_key);
            if entry_host == normalized_host
                && let Some(creds) = decode_docker_auth_entry(entry)
                && !creds.is_empty()
            {
                return Some(creds);
            }
        }

        // 3. Global credential store (`credsStore`)
        if let Some(store_helper) = cfg
            .creds_store
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            for key in &candidates {
                if let Some(creds) = run_credential_helper_readonly(store_helper, key) {
                    return Some(creds);
                }
            }
        }
    }

    None
}

fn standard_local_auth_config_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(docker_cfg_dir) = std::env::var_os("DOCKER_CONFIG").filter(|v| !v.is_empty()) {
        paths.push(PathBuf::from(docker_cfg_dir).join("config.json"));
    } else if let Some(home) = resolve_os_home_dir() {
        paths.push(home.join(".docker").join("config.json"));
    }
    if let Some(auth_file) = std::env::var_os("REGISTRY_AUTH_FILE").filter(|v| !v.is_empty()) {
        paths.push(PathBuf::from(auth_file));
    }
    if let Some(xdg_runtime) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        paths.push(
            PathBuf::from(xdg_runtime)
                .join("containers")
                .join("auth.json"),
        );
    }
    if let Some(home) = resolve_os_home_dir() {
        paths.push(home.join(".config").join("containers").join("auth.json"));
    }
    paths
}

fn read_docker_config_json(path: &Path) -> Option<DockerConfigJson> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_OCI_AUTH_FILE_BYTES {
        return None;
    }
    let file = File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(MAX_OCI_AUTH_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > MAX_OCI_AUTH_FILE_BYTES {
        return None;
    }
    serde_json::from_slice(&buf).ok()
}

fn decode_docker_auth_entry(entry: &DockerAuthEntry) -> Option<OciPullCredentials> {
    if let Some(tok) = entry
        .identitytoken
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(OciPullCredentials {
            bearer_token: Some(tok.to_owned()),
            ..OciPullCredentials::default()
        });
    }
    if let Some(b64) = entry
        .auth
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && let Ok(decoded) = decode_base64(b64)
        && let Ok(text) = String::from_utf8(decoded)
        && let Some((user, pass)) = text.split_once(':')
    {
        return Some(OciPullCredentials {
            username: Some(user.to_owned()),
            password: Some(pass.to_owned()),
            bearer_token: None,
        });
    }
    if entry.username.is_some() || entry.password.is_some() {
        return Some(OciPullCredentials {
            username: entry.username.clone(),
            password: entry.password.clone(),
            bearer_token: None,
        });
    }
    None
}

fn run_credential_helper_readonly(helper: &str, registry_key: &str) -> Option<OciPullCredentials> {
    // Strictly validate helper suffix to prevent command/path injection.
    if helper.is_empty()
        || helper.len() > 64
        || !helper
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return None;
    }
    let bin_name = format!("docker-credential-{helper}");
    let bin_path = find_binary_in_path(&bin_name)?;
    let mut cmd: Command = std_command_no_window(&bin_path);
    cmd.arg("get")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        drop(stdin.write_all(registry_key.as_bytes()));
    }
    let deadline = Instant::now() + OCI_CRED_HELPER_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return None;
                }
                let stdout = child.stdout.take()?;
                let mut buf = Vec::new();
                stdout
                    .take(MAX_OCI_CRED_HELPER_OUTPUT_BYTES + 1)
                    .read_to_end(&mut buf)
                    .ok()?;
                if buf.len() as u64 > MAX_OCI_CRED_HELPER_OUTPUT_BYTES {
                    return None;
                }
                let parsed: CredentialHelperResponse = serde_json::from_slice(&buf).ok()?;
                if parsed.username.is_empty() && parsed.secret.is_empty() {
                    return None;
                }
                return Some(OciPullCredentials {
                    username: Some(parsed.username),
                    password: Some(parsed.secret),
                    bearer_token: None,
                });
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    drop(child.kill());
                    drop(child.wait());
                    return None;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                drop(child.kill());
                drop(child.wait());
                return None;
            }
        }
    }
}

fn normalize_registry_lookup_host(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let host = without_scheme
        .split('/')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if matches!(
        host.as_str(),
        "docker.io" | "index.docker.io" | "registry-1.docker.io"
    ) {
        "index.docker.io".to_owned()
    } else {
        host
    }
}

fn registry_auth_lookup_keys(normalized_host: &str) -> Vec<String> {
    if normalized_host == "index.docker.io" {
        vec![
            "https://index.docker.io/v1/".to_owned(),
            "index.docker.io".to_owned(),
            "registry-1.docker.io".to_owned(),
            "docker.io".to_owned(),
        ]
    } else {
        vec![
            normalized_host.to_owned(),
            format!("https://{normalized_host}"),
            format!("https://{normalized_host}/"),
        ]
    }
}

fn parse_oci_layout_from_map(
    entries: &BTreeMap<String, Vec<u8>>,
    source_label: &str,
) -> Result<OciImageParsedData, AppError> {
    let index_bytes = entries
        .get("index.json")
        .ok_or_else(|| AppError::validation("OCI layout missing `index.json`"))?;
    let index: OciIndexDocument = serde_json::from_slice(index_bytes)
        .map_err(|e| AppError::validation(format!("invalid OCI `index.json`: {e}")))?;
    let first = index
        .manifests
        .first()
        .ok_or_else(|| AppError::validation("OCI `index.json` contains no manifests"))?;

    let mut manifest_bytes = lookup_oci_blob(entries, &first.digest)?;
    verify_sha256_digest(manifest_bytes, &first.digest, "OCI manifest")?;
    let mut manifest_digest = first.digest.clone();

    if is_index_media_type(&first.media_type) || looks_like_manifest_index(manifest_bytes) {
        let nested: OciIndexDocument = serde_json::from_slice(manifest_bytes)
            .map_err(|e| AppError::validation(format!("invalid nested OCI index JSON: {e}")))?;
        let selected = select_platform_descriptor(&nested.manifests, "linux", "amd64")
            .or_else(|| nested.manifests.first())
            .ok_or_else(|| AppError::validation("nested OCI index has no manifests"))?;
        manifest_bytes = lookup_oci_blob(entries, &selected.digest)?;
        verify_sha256_digest(manifest_bytes, &selected.digest, "selected OCI manifest")?;
        manifest_digest = selected.digest.clone();
    }

    let manifest: OciManifestDocument = serde_json::from_slice(manifest_bytes)
        .map_err(|e| AppError::validation(format!("invalid OCI manifest JSON: {e}")))?;
    if manifest.layers.len() > MAX_OCI_LAYER_COUNT {
        return Err(AppError::validation(format!(
            "OCI image exceeds maximum layer count ({MAX_OCI_LAYER_COUNT})"
        )));
    }

    let config_bytes = lookup_oci_blob(entries, &manifest.config.digest)?;
    verify_sha256_digest(config_bytes, &manifest.config.digest, "OCI image config")?;
    let image_cfg: OciImageConfigDocument = serde_json::from_slice(config_bytes)
        .map_err(|e| AppError::validation(format!("invalid OCI image config JSON: {e}")))?;

    let history_commands = align_history_commands(&image_cfg.history, manifest.layers.len());
    let mut layers = Vec::with_capacity(manifest.layers.len());
    let mut notices = Vec::new();
    let mut total_uncompressed: u64 = 0;
    let mut total_entries: usize = 0;

    for (idx, desc) in manifest.layers.iter().enumerate() {
        let blob_bytes = lookup_oci_blob(entries, &desc.digest)?;
        verify_sha256_digest(blob_bytes, &desc.digest, &format!("OCI layer #{idx}"))?;
        let created_by = history_commands.get(idx).cloned().unwrap_or_default();
        let compression = detect_layer_compression(&desc.media_type, blob_bytes);
        let layer_raw = unpack_layer_bytes(
            idx,
            &desc.digest,
            &desc.media_type,
            created_by,
            blob_bytes.len() as u64,
            compression,
            blob_bytes,
            &mut total_uncompressed,
            &mut total_entries,
        )?;
        if let Some(reason) = &layer_raw.decompression_skipped_reason {
            notices.push(format!("Layer #{idx} ({}): {reason}", desc.digest));
        }
        layers.push(layer_raw);
    }

    Ok(build_parsed_data(
        manifest_digest.clone(),
        manifest_digest,
        source_label.to_owned(),
        &image_cfg,
        layers,
        notices,
    ))
}

fn parse_docker_save_from_map(
    entries: &BTreeMap<String, Vec<u8>>,
    source_label: &str,
) -> Result<OciImageParsedData, AppError> {
    let manifest_bytes = entries
        .get("manifest.json")
        .ok_or_else(|| AppError::validation("Docker-save archive missing `manifest.json`"))?;
    let manifests: Vec<DockerSaveManifestEntry> = serde_json::from_slice(manifest_bytes)
        .map_err(|e| AppError::validation(format!("invalid Docker-save `manifest.json`: {e}")))?;
    let entry = manifests
        .first()
        .ok_or_else(|| AppError::validation("Docker-save `manifest.json` is empty"))?;

    let config_path = normalize_tar_path(&entry.config, true)?;
    let config_bytes = entries.get(&config_path).ok_or_else(|| {
        AppError::validation(format!(
            "Docker-save archive missing config blob `{config_path}`"
        ))
    })?;
    if config_bytes.len() as u64 > MAX_OCI_CONFIG_BYTES {
        return Err(AppError::validation(format!(
            "Docker-save config exceeds max size ({MAX_OCI_CONFIG_BYTES} bytes)"
        )));
    }
    let image_cfg: OciImageConfigDocument = serde_json::from_slice(config_bytes)
        .map_err(|e| AppError::validation(format!("invalid Docker-save config JSON: {e}")))?;

    if entry.layers.len() > MAX_OCI_LAYER_COUNT {
        return Err(AppError::validation(format!(
            "Docker-save image exceeds maximum layer count ({MAX_OCI_LAYER_COUNT})"
        )));
    }

    let manifest_digest = format!("sha256:{}", sha256_hex(manifest_bytes));
    let image_ref = entry
        .repo_tags
        .as_ref()
        .and_then(|tags| tags.first())
        .cloned()
        .unwrap_or_else(|| manifest_digest.clone());
    let history_commands = align_history_commands(&image_cfg.history, entry.layers.len());

    let mut layers = Vec::with_capacity(entry.layers.len());
    let mut notices = Vec::new();
    let mut total_uncompressed: u64 = 0;
    let mut total_entries: usize = 0;

    for (idx, raw_layer_path) in entry.layers.iter().enumerate() {
        let layer_path = normalize_tar_path(raw_layer_path, true)?;
        let blob_bytes = entries.get(&layer_path).ok_or_else(|| {
            AppError::validation(format!(
                "Docker-save archive missing layer blob `{layer_path}`"
            ))
        })?;
        let digest = format!("sha256:{}", sha256_hex(blob_bytes));
        let created_by = history_commands.get(idx).cloned().unwrap_or_default();
        let compression = detect_layer_compression(&layer_path, blob_bytes);
        let media_type = match compression {
            LayerCompression::Gzip => "application/vnd.oci.image.layer.v1.tar+gzip",
            LayerCompression::Zstd => "application/vnd.oci.image.layer.v1.tar+zstd",
            LayerCompression::Uncompressed => "application/vnd.oci.image.layer.v1.tar",
            LayerCompression::Unsupported(label) => label,
        }
        .to_owned();
        let layer_raw = unpack_layer_bytes(
            idx,
            &digest,
            &media_type,
            created_by,
            blob_bytes.len() as u64,
            compression,
            blob_bytes,
            &mut total_uncompressed,
            &mut total_entries,
        )?;
        if let Some(reason) = &layer_raw.decompression_skipped_reason {
            notices.push(format!("Layer #{idx} ({layer_path}): {reason}"));
        }
        layers.push(layer_raw);
    }

    Ok(build_parsed_data(
        image_ref,
        manifest_digest,
        source_label.to_owned(),
        &image_cfg,
        layers,
        notices,
    ))
}

fn lookup_oci_blob<'a>(
    entries: &'a BTreeMap<String, Vec<u8>>,
    digest: &str,
) -> Result<&'a [u8], AppError> {
    let hex = digest.strip_prefix("sha256:").ok_or_else(|| {
        AppError::validation(format!("unsupported OCI digest algorithm in `{digest}`"))
    })?;
    validate_sha256_hex(hex, "OCI blob digest")?;
    let blob_path = format!("blobs/sha256/{hex}");
    entries
        .get(&blob_path)
        .map(Vec::as_slice)
        .ok_or_else(|| AppError::validation(format!("OCI archive missing blob `{blob_path}`")))
}

fn build_parsed_data(
    image_ref: String,
    manifest_digest: String,
    source_label: String,
    cfg: &OciImageConfigDocument,
    layers: Vec<OciLayerRaw>,
    notices: Vec<String>,
) -> OciImageParsedData {
    let exposed_ports = cfg.config.exposed_ports.keys().cloned().collect();
    OciImageParsedData {
        image_ref,
        manifest_digest,
        os: if cfg.os.is_empty() {
            "linux".to_owned()
        } else {
            cfg.os.clone()
        },
        architecture: if cfg.architecture.is_empty() {
            "amd64".to_owned()
        } else {
            cfg.architecture.clone()
        },
        default_user: cfg.config.user.clone(),
        env_vars_redacted: redact_oci_env_vars(&cfg.config.env),
        exposed_ports,
        entrypoint: cfg.config.entrypoint.clone(),
        cmd: cfg.config.cmd.clone(),
        source_label,
        layers,
        notices,
    }
}

fn align_history_commands(history: &[OciHistoryEntry], layer_count: usize) -> Vec<String> {
    let non_empty: Vec<String> = history
        .iter()
        .filter(|h| !h.empty_layer)
        .map(|h| h.created_by.trim().to_owned())
        .collect();
    if non_empty.len() == layer_count {
        non_empty
    } else {
        (0..layer_count)
            .map(|i| non_empty.get(i).cloned().unwrap_or_default())
            .collect()
    }
}

fn redact_oci_env_vars(env: &[String]) -> Vec<String> {
    env.iter()
        .map(|entry| {
            let Some((key, _val)) = entry.split_once('=') else {
                return entry.clone();
            };
            let upper = key.to_ascii_uppercase();
            if upper.contains("SECRET")
                || upper.contains("TOKEN")
                || upper.contains("PASS")
                || upper.contains("KEY")
                || upper.contains("CREDENTIAL")
                || upper.contains("DSN")
                || upper.contains("AUTH")
            {
                format!("{key}=[REDACTED]")
            } else {
                entry.clone()
            }
        })
        .collect()
}

fn detect_layer_compression(hint: &str, bytes: &[u8]) -> LayerCompression {
    // Prefer magic bytes when available.
    if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
        return LayerCompression::Gzip;
    }
    if bytes.len() >= 4 && bytes[0..4] == [0x28, 0xb5, 0x2f, 0xfd] {
        return LayerCompression::Zstd;
    }
    let lower = hint.to_ascii_lowercase();
    if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") || lower.contains("+gzip") {
        LayerCompression::Gzip
    } else if lower.ends_with(".tar.zst") || lower.contains("+zstd") {
        LayerCompression::Zstd
    } else if lower.contains("+lz4") || lower.ends_with(".tar.lz4") {
        LayerCompression::Unsupported("lz4")
    } else if lower.contains("+br") || lower.ends_with(".tar.br") {
        LayerCompression::Unsupported("brotli")
    } else {
        LayerCompression::Uncompressed
    }
}

#[allow(clippy::too_many_arguments)]
fn unpack_layer_bytes(
    index: usize,
    digest: &str,
    media_type: &str,
    created_by: String,
    compressed_bytes: u64,
    compression: LayerCompression,
    bytes: &[u8],
    total_uncompressed: &mut u64,
    total_entries: &mut usize,
) -> Result<OciLayerRaw, AppError> {
    if bytes.is_empty() {
        return Ok(OciLayerRaw {
            index,
            digest: digest.to_owned(),
            media_type: media_type.to_owned(),
            created_by,
            compressed_bytes,
            empty_layer: true,
            decompression_skipped_reason: None,
            entries: Vec::new(),
        });
    }

    let remaining_total = MAX_OCI_TOTAL_UNCOMPRESSED_BYTES.saturating_sub(*total_uncompressed);
    let layer_byte_cap = MAX_OCI_LAYER_UNCOMPRESSED_BYTES.min(remaining_total);

    let (entries, layer_uncompressed, skipped_reason) = match compression {
        LayerCompression::Uncompressed => {
            let (e, u) = unpack_tar_stream(
                BoundedRead::new(bytes, layer_byte_cap),
                index,
                layer_byte_cap,
                total_entries,
            )?;
            (e, u, None)
        }
        LayerCompression::Gzip => {
            let decoder = GzDecoder::new(bytes);
            let (e, u) = unpack_tar_stream(
                BoundedRead::new(decoder, layer_byte_cap),
                index,
                layer_byte_cap,
                total_entries,
            )?;
            (e, u, None)
        }
        LayerCompression::Zstd => {
            let decoder = ZstdStreamingDecoder::new(bytes).map_err(|e| {
                AppError::validation(format!(
                    "failed initializing zstd decoder for layer #{index}: {e}"
                ))
            })?;
            let (e, u) = unpack_tar_stream(
                BoundedRead::new(decoder, layer_byte_cap),
                index,
                layer_byte_cap,
                total_entries,
            )?;
            (e, u, None)
        }
        LayerCompression::Unsupported(codec) => (
            Vec::new(),
            0,
            Some(format!("unsupported layer compression codec `{codec}`")),
        ),
    };

    *total_uncompressed = total_uncompressed.saturating_add(layer_uncompressed);
    if *total_uncompressed > MAX_OCI_TOTAL_UNCOMPRESSED_BYTES {
        return Err(AppError::validation(format!(
            "OCI image exceeds total uncompressed limit ({MAX_OCI_TOTAL_UNCOMPRESSED_BYTES} bytes)"
        )));
    }

    Ok(OciLayerRaw {
        index,
        digest: digest.to_owned(),
        media_type: media_type.to_owned(),
        created_by,
        compressed_bytes,
        empty_layer: entries.is_empty() && skipped_reason.is_none(),
        decompression_skipped_reason: skipped_reason,
        entries,
    })
}

fn unpack_tar_stream<R: Read>(
    reader: R,
    layer_index: usize,
    layer_byte_cap: u64,
    total_entries: &mut usize,
) -> Result<(Vec<OciLayerTarEntry>, u64), AppError> {
    let mut archive = tar::Archive::new(reader);
    let mut out = Vec::new();
    let mut layer_uncompressed: u64 = 0;
    let mut layer_entries: usize = 0;
    let mut chunk = vec![0u8; OCI_STREAM_CHUNK_BYTES];

    let entries = archive.entries().map_err(|e| {
        AppError::validation(format!("invalid tar stream in layer #{layer_index}: {e}"))
    })?;

    for item in entries {
        let mut entry = item.map_err(|e| {
            AppError::validation(format!(
                "failed reading tar entry in layer #{layer_index}: {e}"
            ))
        })?;
        layer_entries = layer_entries.saturating_add(1);
        *total_entries = total_entries.saturating_add(1);
        if layer_entries > MAX_OCI_ENTRIES_PER_LAYER {
            return Err(AppError::validation(format!(
                "layer #{layer_index} exceeds max entries per layer ({MAX_OCI_ENTRIES_PER_LAYER})"
            )));
        }
        if *total_entries > MAX_OCI_TOTAL_ENTRIES {
            return Err(AppError::validation(format!(
                "OCI image exceeds max total entry count ({MAX_OCI_TOTAL_ENTRIES})"
            )));
        }

        let raw_path = entry
            .path()
            .map_err(|e| {
                AppError::validation(format!("invalid path in layer #{layer_index}: {e}"))
            })?
            .to_string_lossy()
            .into_owned();
        let path = normalize_tar_path(&raw_path, false)?;
        if path.is_empty() {
            continue;
        }

        let header = entry.header();
        let entry_type = header.entry_type();
        let mode = header.mode().unwrap_or(0);
        let is_dir = entry_type.is_dir();
        let is_symlink = entry_type.is_symlink() || entry_type.is_hard_link();
        let link_target = if is_symlink {
            entry
                .link_name()
                .ok()
                .flatten()
                .map(|p| p.to_string_lossy().into_owned())
        } else {
            None
        };

        let (size_bytes, content_sha256) = if entry_type.is_file() {
            let mut hasher = Sha256Hasher::new();
            let mut file_bytes: u64 = 0;
            loop {
                let n = entry.read(&mut chunk).map_err(|e| {
                    AppError::validation(format!(
                        "failed decompressing/reading `{path}` in layer #{layer_index}: {e}"
                    ))
                })?;
                if n == 0 {
                    break;
                }
                file_bytes = file_bytes.saturating_add(n as u64);
                layer_uncompressed = layer_uncompressed.saturating_add(n as u64);
                if layer_uncompressed > layer_byte_cap {
                    return Err(AppError::validation(format!(
                        "layer #{layer_index} exceeds uncompressed byte limit ({layer_byte_cap} bytes)"
                    )));
                }
                hasher.update(&chunk[..n]);
            }
            (file_bytes, hasher.finalize_hex())
        } else {
            (0, String::new())
        };

        out.push(OciLayerTarEntry {
            path,
            size_bytes,
            is_dir,
            is_symlink,
            link_target,
            mode,
            content_sha256,
        });
    }

    Ok((out, layer_uncompressed))
}

struct BoundedRead<R> {
    inner: R,
    remaining: u64,
}

impl<R> BoundedRead<R> {
    const fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            remaining: limit,
        }
    }
}

impl<R: Read> Read for BoundedRead<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let max_read = if buf.len() as u64 > self.remaining {
            self.remaining.saturating_add(1) as usize
        } else {
            buf.len()
        };
        let n = self.inner.read(&mut buf[..max_read])?;
        if n as u64 > self.remaining {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decompressed OCI layer exceeded safety size limit",
            ));
        }
        self.remaining -= n as u64;
        Ok(n)
    }
}

fn read_bounded_bytes<R: Read>(
    reader: &mut R,
    limit: u64,
    label: &str,
) -> Result<Vec<u8>, AppError> {
    let mut out = Vec::new();
    let mut limited = reader.take(limit.saturating_add(1));
    limited
        .read_to_end(&mut out)
        .map_err(|e| AppError::validation(format!("failed reading `{label}`: {e}")))?;
    if out.len() as u64 > limit {
        return Err(AppError::validation(format!(
            "`{label}` exceeded maximum allowed size ({limit} bytes)"
        )));
    }
    Ok(out)
}

fn normalize_tar_path(raw: &str, reject_absolute: bool) -> Result<String, AppError> {
    if raw.contains('\0') || raw.chars().any(char::is_control) {
        return Err(AppError::validation(
            "tar entry path contains control or NUL characters",
        ));
    }
    if raw.contains('\\') {
        return Err(AppError::validation(format!(
            "tar entry path contains unsafe backslash: `{raw}`"
        )));
    }
    if raw.len() >= 2 && raw.as_bytes()[0].is_ascii_alphabetic() && raw.as_bytes()[1] == b':' {
        return Err(AppError::validation(format!(
            "tar entry path contains Windows drive prefix: `{raw}`"
        )));
    }
    if reject_absolute && raw.starts_with('/') {
        return Err(AppError::validation(format!(
            "tar archive contains unsafe absolute path: `{raw}`"
        )));
    }
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(AppError::validation(format!(
                "tar entry path contains traversal segment `..`: `{raw}`"
            )));
        }
        parts.push(seg);
    }
    Ok(parts.join("/"))
}

fn is_oci_metadata_path(norm_path: &str) -> bool {
    matches!(norm_path, "oci-layout" | "index.json" | "manifest.json")
        || norm_path.ends_with(".json")
}

fn is_index_media_type(media_type: &str) -> bool {
    let base = media_type.split(';').next().unwrap_or("").trim();
    base.eq_ignore_ascii_case(MEDIA_TYPE_OCI_INDEX)
        || base.eq_ignore_ascii_case(MEDIA_TYPE_DOCKER_LIST)
}

fn looks_like_manifest_index(bytes: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(bytes)
        .ok()
        .is_some_and(|v| v.get("manifests").is_some_and(serde_json::Value::is_array))
}

fn select_platform_descriptor<'a>(
    manifests: &'a [OciDescriptor],
    target_os: &str,
    target_arch: &str,
) -> Option<&'a OciDescriptor> {
    manifests
        .iter()
        .find(|d| {
            d.platform.as_ref().is_some_and(|p| {
                p.os.eq_ignore_ascii_case(target_os)
                    && p.architecture.eq_ignore_ascii_case(target_arch)
            })
        })
        .or_else(|| {
            manifests
                .iter()
                .find(|d| d.platform.as_ref().is_none_or(|p| p.os != "unknown"))
        })
}

fn validate_sha256_hex(hex: &str, label: &str) -> Result<(), AppError> {
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppError::validation(format!(
            "invalid SHA-256 hex digest for {label}"
        )));
    }
    Ok(())
}

fn verify_sha256_digest(bytes: &[u8], expected: &str, label: &str) -> Result<(), AppError> {
    let expected_hex = expected.strip_prefix("sha256:").ok_or_else(|| {
        AppError::validation(format!(
            "unsupported digest algorithm for {label}: `{expected}`"
        ))
    })?;
    validate_sha256_hex(expected_hex, label)?;
    let actual_hex = sha256_hex(bytes);
    if !sha256_hex_matches(&actual_hex, expected_hex) {
        return Err(AppError::validation(format!(
            "SHA-256 digest mismatch for {label}: expected `{expected_hex}`, got `{actual_hex}`"
        )));
    }
    Ok(())
}

#[derive(Debug)]
struct OciSsrfBlockedError(String);

impl fmt::Display for OciSsrfBlockedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for OciSsrfBlockedError {}

/// DNS-resolving SSRF guard attached to [`build_oci_http_agent`] so every hop and redirect
/// validates all resolved IP addresses before `ureq` opens a socket to those verified IPs.
#[derive(Debug, Default)]
struct OciSsrfSafeResolver {
    inner: DefaultResolver,
}

impl Resolver for OciSsrfSafeResolver {
    fn resolve(
        &self,
        uri: &Uri,
        config: &Config,
        timeout: ureq::unversioned::transport::NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let host = uri.host().unwrap_or_default();
        if let Err(err) = validate_oci_host_not_metadata(host) {
            return Err(ureq::Error::Other(Box::new(OciSsrfBlockedError(
                err.message,
            ))));
        }
        let resolved = self.inner.resolve(uri, config, timeout)?;
        for addr in &resolved {
            if let Err(reason) = check_oci_ip_allowed(addr.ip()) {
                return Err(ureq::Error::Other(Box::new(OciSsrfBlockedError(format!(
                    "SSRF blocked OCI target `{host}` ({}): {reason}",
                    addr.ip()
                )))));
            }
        }
        Ok(resolved)
    }
}

fn build_oci_http_agent(timeout: Duration) -> Agent {
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .root_certs(RootCerts::PlatformVerifier)
        .build();
    let config = Config::builder()
        .tls_config(tls)
        .timeout_global(Some(timeout))
        .timeout_connect(Some(OCI_CONNECT_TIMEOUT.min(timeout)))
        // Belt-and-suspenders: ureq itself will never forward auth headers on redirect,
        // and our explicit redirect loop also validates every hop and strips Authorization
        // on cross-origin redirects.
        .max_redirects(0)
        .redirect_auth_headers(RedirectAuthHeaders::Never)
        .http_status_as_error(false)
        .user_agent(concat!("clustivo/", env!("CARGO_PKG_VERSION")))
        .build();
    Agent::with_parts(
        config,
        DefaultConnector::default(),
        OciSsrfSafeResolver::default(),
    )
}

fn normalize_registry_base_url(registry: &str) -> Result<String, AppError> {
    let trimmed = registry.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(AppError::validation(
            "OCI registry host must not be empty or contain whitespace/controls",
        ));
    }
    let with_scheme = if trimmed.contains("://") {
        trimmed.to_owned()
    } else {
        format!("https://{trimmed}")
    };
    let uri = validate_oci_url(&with_scheme, false)?;
    let scheme = uri.scheme_str().unwrap_or("https").to_ascii_lowercase();
    let authority = uri
        .authority()
        .ok_or_else(|| AppError::validation("OCI registry URL missing host"))?;
    Ok(format!("{scheme}://{authority}"))
}

fn validate_repository_path(repository: &str) -> Result<String, AppError> {
    let trimmed = repository.trim().trim_matches('/');
    if trimmed.is_empty()
        || trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(AppError::validation("invalid OCI repository path"));
    }
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(AppError::validation("invalid OCI repository segment"));
        }
    }
    Ok(trimmed.to_owned())
}

fn validate_oci_reference(reference: &str) -> Result<String, AppError> {
    let trimmed = reference.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains("..")
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(AppError::validation("invalid OCI tag or digest reference"));
    }
    if let Some(hex) = trimmed.strip_prefix("sha256:") {
        validate_sha256_hex(hex, "manifest reference")?;
    }
    Ok(trimmed.to_owned())
}

fn validate_oci_url(url: &str, force_https: bool) -> Result<Uri, AppError> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(AppError::validation(
            "OCI URL must not be empty or contain whitespace/controls",
        ));
    }
    let uri: Uri = trimmed
        .parse()
        .map_err(|e| AppError::validation(format!("invalid OCI URL: {e}")))?;
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| AppError::validation("OCI URL missing scheme"))?;
    let authority = uri
        .authority()
        .ok_or_else(|| AppError::validation("OCI URL missing host"))?;
    if authority.as_str().contains('@') {
        return Err(AppError::validation(
            "OCI URL must not embed userinfo credentials",
        ));
    }
    let host = uri
        .host()
        .ok_or_else(|| AppError::validation("OCI URL missing host"))?;
    validate_oci_host_not_metadata(host)?;

    if scheme.eq_ignore_ascii_case("https") {
        return Ok(uri);
    }
    if scheme.eq_ignore_ascii_case("http") {
        if !force_https && is_loopback_host(host) {
            return Ok(uri);
        }
        return Err(AppError::validation(format!(
            "insecure http:// OCI URL is disallowed for host `{host}`"
        )));
    }
    Err(AppError::validation(format!(
        "unsupported OCI URL scheme `{scheme}`"
    )))
}

fn check_oci_ip_allowed(ip: IpAddr) -> Result<(), &'static str> {
    let normalized = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    };
    if is_always_blocked_ip(normalized) || is_link_local_ip(normalized) {
        return Err("non-routable, unspecified, link-local, or cloud-metadata IP");
    }
    Ok(())
}

fn validate_oci_host_not_metadata(host: &str) -> Result<(), AppError> {
    let clean = host.trim_matches(['[', ']']).to_ascii_lowercase();
    if clean == "metadata.google.internal"
        || clean == "metadata.goog"
        || clean == "metadata.azure.internal"
    {
        return Err(AppError::new(
            ErrorKind::Forbidden,
            format!("refusing cloud metadata host `{host}`"),
        ));
    }
    if let Ok(ip) = clean.parse::<IpAddr>()
        && let Err(reason) = check_oci_ip_allowed(ip)
    {
        return Err(AppError::new(
            ErrorKind::Forbidden,
            format!("refusing blocked IP `{host}`: {reason}"),
        ));
    }
    Ok(())
}

fn is_loopback_host(host: &str) -> bool {
    let clean = host.trim_matches(['[', ']']).to_ascii_lowercase();
    if clean == "localhost" {
        return true;
    }
    clean.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn origin_key(uri: &Uri) -> (String, String, u16) {
    let scheme = uri.scheme_str().unwrap_or("").to_ascii_lowercase();
    let host = uri
        .host()
        .unwrap_or("")
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    let port = uri
        .port_u16()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    (scheme, host, port)
}

fn resolve_redirect_url(current: &Uri, location: &str) -> Result<String, AppError> {
    let loc = location.trim();
    if loc.contains("://") {
        return Ok(loc.to_owned());
    }
    let scheme = current
        .scheme_str()
        .ok_or_else(|| AppError::validation("redirect source URL missing scheme"))?;
    let authority = current
        .authority()
        .ok_or_else(|| AppError::validation("redirect source URL missing authority"))?;
    if loc.starts_with('/') {
        Ok(format!("{scheme}://{authority}{loc}"))
    } else {
        Ok(format!("{scheme}://{authority}/{loc}"))
    }
}

fn fetch_with_bearer_and_redirects(
    agent: &Agent,
    initial_url: &str,
    accept: &str,
    creds: Option<&OciPullCredentials>,
    initial_auth: Option<&str>,
    max_bytes: u64,
    deadline: Instant,
) -> Result<OciFetchResult, AppError> {
    let mut updated_auth: Option<String> = None;
    let mut current_auth: Option<String> = initial_auth.map(str::to_owned);
    let mut exchanged_bearer = false;

    loop {
        let (status, headers, bytes) = execute_get_with_redirects(
            agent,
            initial_url,
            accept,
            current_auth.as_deref(),
            max_bytes,
            deadline,
        )?;
        if (200..300).contains(&status) {
            let content_type = headers.get("content-type").cloned().unwrap_or_default();
            let digest = headers
                .get("docker-content-digest")
                .filter(|d| d.starts_with("sha256:"))
                .cloned()
                .unwrap_or_else(|| format!("sha256:{}", sha256_hex(&bytes)));
            return Ok((bytes, digest, content_type, updated_auth));
        }
        if status == 401
            && !exchanged_bearer
            && let Some(www_auth) = headers.get("www-authenticate")
            && let Some(challenge) = parse_www_authenticate_bearer(www_auth)
        {
            exchanged_bearer = true;
            let token = exchange_bearer_token(agent, &challenge, creds, deadline)?;
            let header_val = format!("Bearer {token}");
            updated_auth = Some(header_val.clone());
            current_auth = Some(header_val);
            continue;
        }
        return Err(AppError::new(
            if status == 401 || status == 403 {
                ErrorKind::Forbidden
            } else if status == 404 {
                ErrorKind::NotFound
            } else {
                ErrorKind::Network
            },
            format!("OCI registry returned HTTP {status} for `{initial_url}`"),
        ));
    }
}

fn execute_get_with_redirects(
    agent: &Agent,
    initial_url: &str,
    accept: &str,
    initial_auth: Option<&str>,
    max_bytes: u64,
    deadline: Instant,
) -> Result<OciHttpResponse, AppError> {
    let mut url = initial_url.to_owned();
    let initial_uri = validate_oci_url(&url, false)?;
    let initial_origin = origin_key(&initial_uri);
    let mut send_auth = initial_auth.map(str::to_owned);

    for hop in 0..=MAX_OCI_REDIRECTS {
        let now = Instant::now();
        if now >= deadline {
            return Err(AppError::new(
                ErrorKind::Network,
                "OCI registry request timed out",
            ));
        }
        let remaining = deadline.saturating_duration_since(now);
        let uri = validate_oci_url(&url, false)?;
        // Never leak Authorization headers across origin boundaries (e.g. CDN blob redirects).
        if hop > 0 && origin_key(&uri) != initial_origin {
            send_auth = None;
        }

        let mut req = agent
            .get(&url)
            .config()
            .timeout_global(Some(remaining))
            .build()
            .header("Accept", accept);
        if let Some(auth) = send_auth.as_deref() {
            req = req.header("Authorization", auth);
        }

        let mut resp = req.call().map_err(|e| {
            AppError::new(ErrorKind::Network, format!("OCI HTTP request failed: {e}"))
        })?;
        let status = resp.status().as_u16();
        let mut hdr_map = BTreeMap::new();
        for (name, val) in resp.headers() {
            if let Ok(s) = val.to_str() {
                hdr_map.insert(name.as_str().to_ascii_lowercase(), s.to_owned());
            }
        }

        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if hop == MAX_OCI_REDIRECTS {
                return Err(AppError::new(
                    ErrorKind::Network,
                    format!("OCI registry exceeded max redirects ({MAX_OCI_REDIRECTS})"),
                ));
            }
            let location = hdr_map.get("location").ok_or_else(|| {
                AppError::new(
                    ErrorKind::Network,
                    "OCI redirect response missing Location header",
                )
            })?;
            url = resolve_redirect_url(&uri, location)?;
            continue;
        }

        let mut reader = resp.body_mut().as_reader();
        let bytes = read_bounded_bytes(&mut reader, max_bytes, "OCI HTTP response")?;
        return Ok((status, hdr_map, bytes));
    }

    Err(AppError::new(
        ErrorKind::Network,
        format!("OCI registry exceeded max redirects ({MAX_OCI_REDIRECTS})"),
    ))
}

fn exchange_bearer_token(
    agent: &Agent,
    challenge: &BearerChallenge,
    creds: Option<&OciPullCredentials>,
    deadline: Instant,
) -> Result<String, AppError> {
    // Strictly enforce HTTPS on Bearer token exchange realms.
    let _realm_uri = validate_oci_url(&challenge.realm, true)?;
    let mut query_parts = Vec::new();
    if let Some(svc) = &challenge.service {
        query_parts.push(format!("service={}", percent_encode_query(svc)));
    }
    if let Some(scope) = &challenge.scope {
        query_parts.push(format!("scope={}", percent_encode_query(scope)));
    }
    let token_url = if query_parts.is_empty() {
        challenge.realm.clone()
    } else if challenge.realm.contains('?') {
        format!("{}&{}", challenge.realm, query_parts.join("&"))
    } else {
        format!("{}?{}", challenge.realm, query_parts.join("&"))
    };

    let now = Instant::now();
    if now >= deadline {
        return Err(AppError::new(
            ErrorKind::Network,
            "OCI Bearer token exchange timed out",
        ));
    }
    let remaining = deadline.saturating_duration_since(now);
    let mut req = agent
        .get(&token_url)
        .config()
        .timeout_global(Some(remaining))
        .https_only(true)
        .build()
        .header("Accept", "application/json");
    if let Some(basic) = creds.and_then(OciPullCredentials::basic_auth_header) {
        req = req.header("Authorization", &basic);
    }

    let mut resp = req.call().map_err(|e| {
        AppError::new(
            ErrorKind::Network,
            format!("OCI Bearer token request failed: {e}"),
        )
    })?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(AppError::new(
            ErrorKind::Forbidden,
            format!("OCI Bearer token server returned HTTP {status}"),
        ));
    }
    let mut reader = resp.body_mut().as_reader();
    let body = read_bounded_bytes(
        &mut reader,
        MAX_OCI_TOKEN_RESPONSE_BYTES,
        "OCI Bearer token response",
    )?;
    let parsed: RegistryTokenResponse = serde_json::from_slice(&body)
        .map_err(|e| AppError::validation(format!("invalid OCI Bearer token JSON: {e}")))?;
    parsed
        .token
        .or(parsed.access_token)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            AppError::validation("OCI Bearer token response missing `token`/`access_token`")
        })
}

fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            let hi = char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0');
            let lo = char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0');
            out.push(hi.to_ascii_uppercase());
            out.push(lo.to_ascii_uppercase());
        }
    }
    out
}

fn parse_www_authenticate_bearer(header_value: &str) -> Option<BearerChallenge> {
    let bytes = header_value.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        while pos < bytes.len() && (bytes[pos].is_ascii_whitespace() || bytes[pos] == b',') {
            pos += 1;
        }
        let start = pos;
        while pos < bytes.len() && !bytes[pos].is_ascii_whitespace() && bytes[pos] != b',' {
            pos += 1;
        }
        let scheme = header_value.get(start..pos)?;
        if !scheme.eq_ignore_ascii_case("bearer") {
            // Skip until next comma outside quotes
            let mut in_quotes = false;
            while pos < bytes.len() {
                if bytes[pos] == b'\\' && in_quotes {
                    pos = (pos + 2).min(bytes.len());
                    continue;
                }
                if bytes[pos] == b'"' {
                    in_quotes = !in_quotes;
                } else if bytes[pos] == b',' && !in_quotes {
                    pos += 1;
                    break;
                }
                pos += 1;
            }
            continue;
        }

        let mut realm = None;
        let mut service = None;
        let mut scope = None;

        while pos < bytes.len() {
            while pos < bytes.len() && (bytes[pos].is_ascii_whitespace() || bytes[pos] == b',') {
                pos += 1;
            }
            if pos >= bytes.len() {
                break;
            }
            let k_start = pos;
            while pos < bytes.len() && bytes[pos] != b'=' && !bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            let key = header_value.get(k_start..pos)?.trim();
            while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos >= bytes.len() || bytes[pos] != b'=' {
                break;
            }
            pos += 1;
            while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            let value = if pos < bytes.len() && bytes[pos] == b'"' {
                pos += 1;
                let mut val = String::new();
                while pos < bytes.len() {
                    let b = bytes[pos];
                    if b == b'\\' && pos + 1 < bytes.len() {
                        val.push(bytes[pos + 1] as char);
                        pos += 2;
                        continue;
                    }
                    if b == b'"' {
                        pos += 1;
                        break;
                    }
                    val.push(b as char);
                    pos += 1;
                }
                val
            } else {
                let v_start = pos;
                while pos < bytes.len() && bytes[pos] != b',' && !bytes[pos].is_ascii_whitespace() {
                    pos += 1;
                }
                header_value.get(v_start..pos)?.to_owned()
            };

            if key.eq_ignore_ascii_case("realm") {
                realm = Some(value);
            } else if key.eq_ignore_ascii_case("service") {
                service = Some(value);
            } else if key.eq_ignore_ascii_case("scope") {
                scope = Some(value);
            }
        }

        return realm.filter(|r| !r.is_empty()).map(|r| BearerChallenge {
            realm: r,
            service,
            scope,
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_challenge_parser_handles_quoted_params() {
        let hdr = r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/alpine:pull""#;
        let parsed = parse_www_authenticate_bearer(hdr).unwrap();
        assert_eq!(parsed.realm, "https://auth.docker.io/token");
        assert_eq!(parsed.service.as_deref(), Some("registry.docker.io"));
        assert_eq!(
            parsed.scope.as_deref(),
            Some("repository:library/alpine:pull")
        );
    }

    #[test]
    fn bearer_challenge_parser_skips_preceding_basic_challenge() {
        let hdr = r#"Basic realm="internal", Bearer realm="https://ghcr.io/token", service="ghcr.io", scope="repository:org/app:pull""#;
        let parsed = parse_www_authenticate_bearer(hdr).unwrap();
        assert_eq!(parsed.realm, "https://ghcr.io/token");
        assert_eq!(parsed.service.as_deref(), Some("ghcr.io"));
    }

    #[test]
    fn credentials_debug_redacts_secrets() {
        let creds = OciPullCredentials {
            username: Some("robot".to_owned()),
            password: Some("super-secret-password".to_owned()),
            bearer_token: Some("eyJhbGciOi...".to_owned()),
        };
        let dbg = format!("{creds:?}");
        assert!(!dbg.contains("super-secret-password"));
        assert!(!dbg.contains("eyJhbGciOi"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn env_redaction_masks_sensitive_keys() {
        let envs = vec![
            "PATH=/usr/bin".to_owned(),
            "DATABASE_DSN=postgres://u:p@h/db".to_owned(),
            "API_TOKEN=tok-123".to_owned(),
            "AWS_SECRET_ACCESS_KEY=xyz".to_owned(),
            "APP_ENV=production".to_owned(),
        ];
        assert_eq!(
            redact_oci_env_vars(&envs),
            vec![
                "PATH=/usr/bin",
                "DATABASE_DSN=[REDACTED]",
                "API_TOKEN=[REDACTED]",
                "AWS_SECRET_ACCESS_KEY=[REDACTED]",
                "APP_ENV=production",
            ]
        );
    }

    #[test]
    fn normalize_tar_path_rejects_traversal_and_controls() {
        assert_eq!(
            normalize_tar_path("./etc/hosts", true).unwrap(),
            "etc/hosts"
        );
        assert_eq!(
            normalize_tar_path("/usr/bin/app", false).unwrap(),
            "usr/bin/app"
        );
        assert!(normalize_tar_path("/etc/passwd", true).is_err());
        assert!(normalize_tar_path("../escape", false).is_err());
        assert!(normalize_tar_path("a/../../b", false).is_err());
        assert!(normalize_tar_path("a\\b", false).is_err());
        assert!(normalize_tar_path("C:/Windows/win.ini", false).is_err());
        assert!(normalize_tar_path("bad\0name", false).is_err());
    }

    #[test]
    fn ssrf_validator_blocks_metadata_and_non_loopback_http() {
        assert!(validate_oci_url("https://ghcr.io/v2/org/app/manifests/latest", false).is_ok());
        assert!(validate_oci_url("http://127.0.0.1:5000/v2/app/manifests/latest", false).is_ok());
        assert!(validate_oci_url("http://127.0.0.1:5000/token", true).is_err());
        assert!(validate_oci_url("http://ghcr.io/v2/app/manifests/latest", false).is_err());
        assert!(validate_oci_url("https://169.254.169.254/latest/meta-data/", false).is_err());
        assert!(validate_oci_url("https://[fe80::1]/v2/", false).is_err());
        assert!(
            validate_oci_url(
                "https://metadata.google.internal/computeMetadata/v1/",
                false
            )
            .is_err()
        );
        assert!(validate_oci_url("https://user:pass@ghcr.io/v2/", false).is_err());
    }

    #[test]
    fn ssrf_validator_blocks_ipv6_metadata_nat64_compat_and_6to4() {
        for blocked in [
            "https://[fd00:ec2::254]/latest/meta-data/",
            "https://[64:ff9b::169.254.169.254]/v2/",
            "https://[::169.254.169.254]/v2/",
            "https://[2002:a9fe:a9fe::1]/v2/",
            "https://[::ffff:169.254.169.254]/v2/",
            "https://100.100.100.200/latest/meta-data/",
        ] {
            assert!(
                validate_oci_url(blocked, false).is_err(),
                "expected SSRF guard to reject `{blocked}`"
            );
        }
        assert!(validate_oci_url("http://[::1]:5000/v2/app/manifests/latest", false).is_ok());

        let resolver = OciSsrfSafeResolver::default();
        let cfg = Config::default();
        let uri: Uri = "https://[fd00:ec2::254]/v2/".parse().unwrap();
        let err = resolver
            .resolve(
                &uri,
                &cfg,
                ureq::unversioned::transport::NextTimeout::default(),
            )
            .unwrap_err();
        assert!(
            err.to_string().contains("refusing"),
            "unexpected err: {err}"
        );
    }

    #[test]
    fn bounded_read_rejects_oversized_payload() {
        let data = vec![b'x'; 32];
        let mut reader = BoundedRead::new(data.as_slice(), 16);
        let mut out = Vec::new();
        let err = reader.read_to_end(&mut out).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}

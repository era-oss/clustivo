//! Encrypted Team/Org Sync transports (`F-23.1`): Local Directory, Git Repository, WebDAV, and
//! S3-compatible object storage.
//!
//! Security & hardening invariants:
//! - Strict `space_id` regex (`^[a-z0-9][a-z0-9_-]{0,62}$`) rejecting path traversal and leading `-`.
//! - Local directory transport enforces canonical containment, symlink refusal, `0o600` atomic
//!   writes, and an 8 MiB envelope size cap.
//! - Git transport executes `git` via [`command_no_window`] with `--` option guards, strict ref
//!   name validation, and bounded timeouts.
//! - WebDAV and S3 transports use `ureq` + `rustls` + `platform-verifier`, refuse non-loopback
//!   `http://` unless `allow_insecure_http == true`, never forward auth headers across redirects,
//!   and enforce an 8 MiB response size cap.

use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clustivo_types::{AppError, EncryptedSyncEnvelope, ErrorKind};
use ureq::Agent;
use ureq::config::{Config, RedirectAuthHeaders};
use ureq::http::Uri;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

use crate::os_utils::write_export_file_atomic;
use crate::paths::{enforce_private_file_permissions, ensure_private_dir};
use crate::process::command_no_window;
use crate::sync_crypto::sign_aws_sigv4_headers;
use crate::updater::crypto::{encode_base64, sha256_hex};

/// Hard 8 MiB size limit for any local or remote encrypted sync envelope (`F-23.1`).
pub const MAX_SYNC_ENVELOPE_BYTES: u64 = 8 * 1024 * 1024;

const SYNC_ENVELOPE_SUFFIX: &str = ".clvsync.json";
const GIT_SYNC_TIMEOUT: Duration = Duration::from_secs(30);
const HTTP_SYNC_TIMEOUT: Duration = Duration::from_secs(30);
const HTTP_SYNC_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const EMPTY_PAYLOAD_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Validates a team sync space identifier against `^[a-z0-9][a-z0-9_-]{0,62}$`.
pub fn validate_sync_space_id(space_id: &str) -> Result<(), AppError> {
    let bytes = space_id.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return Err(AppError::validation(
            "sync space_id must be 1..=63 characters matching ^[a-z0-9][a-z0-9_-]{0,62}$",
        ));
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(AppError::validation(format!(
            "sync space_id `{space_id}` must begin with [a-z0-9]"
        )));
    }
    if !bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err(AppError::validation(format!(
            "sync space_id `{space_id}` contains disallowed characters"
        )));
    }
    Ok(())
}

/// Returns the canonical envelope filename (`<space_id>.clvsync.json`).
#[must_use]
pub fn sync_envelope_filename(space_id: &str) -> String {
    format!("{space_id}{SYNC_ENVELOPE_SUFFIX}")
}

fn validate_dir_not_symlink(dir: &Path, label: &str) -> Result<bool, AppError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() => Err(AppError::validation(format!(
            "refusing symlink {label} `{}`",
            dir.display()
        ))),
        Ok(meta) if !meta.file_type().is_dir() => Err(AppError::validation(format!(
            "{label} `{}` is not a directory",
            dir.display()
        ))),
        Ok(_) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(AppError::storage(format!(
            "failed inspecting {label} `{}`: {err}",
            dir.display()
        ))),
    }
}

/// Reads an [`EncryptedSyncEnvelope`] from `<dir>/<space_id>.clvsync.json`, enforcing canonical
/// directory containment, symlink refusal, and the 8 MiB file size cap.
pub fn read_local_sync_envelope(
    dir: &Path,
    space_id: &str,
) -> Result<Option<EncryptedSyncEnvelope>, AppError> {
    validate_sync_space_id(space_id)?;
    if !validate_dir_not_symlink(dir, "sync directory")? {
        return Ok(None);
    }

    let canonical_dir = fs::canonicalize(dir).map_err(|e| {
        AppError::storage(format!(
            "failed canonicalizing sync directory `{}`: {e}",
            dir.display()
        ))
    })?;
    let path = dir.join(sync_envelope_filename(space_id));
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(AppError::storage(format!(
                "failed inspecting sync envelope `{}`: {err}",
                path.display()
            )));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(AppError::validation(format!(
            "refusing symlink or non-regular sync envelope `{}`",
            path.display()
        )));
    }
    if meta.len() > MAX_SYNC_ENVELOPE_BYTES {
        return Err(AppError::validation(format!(
            "sync envelope `{}` exceeds {MAX_SYNC_ENVELOPE_BYTES} byte limit",
            path.display()
        )));
    }

    let canonical_file = fs::canonicalize(&path).map_err(|e| {
        AppError::storage(format!(
            "failed canonicalizing sync envelope `{}`: {e}",
            path.display()
        ))
    })?;
    if !canonical_file.starts_with(&canonical_dir) {
        return Err(AppError::validation(format!(
            "sync envelope `{}` escaped sync root `{}`",
            path.display(),
            dir.display()
        )));
    }

    let mut file = fs::File::open(&canonical_file).map_err(|e| {
        AppError::storage(format!(
            "failed opening sync envelope `{}`: {e}",
            path.display()
        ))
    })?;
    let bytes = read_bounded_bytes(&mut file, MAX_SYNC_ENVELOPE_BYTES)?;
    let env: EncryptedSyncEnvelope = serde_json::from_slice(&bytes)
        .map_err(|e| AppError::validation(format!("corrupt sync envelope JSON: {e}")))?;
    Ok(Some(env))
}

/// Atomically writes `envelope` to `<dir>/<space_id>.clvsync.json` with `0o600` permissions,
/// refusing symlink directories/targets and enforcing the 8 MiB cap.
pub fn write_local_sync_envelope(
    dir: &Path,
    envelope: &EncryptedSyncEnvelope,
) -> Result<PathBuf, AppError> {
    validate_sync_space_id(&envelope.space_id)?;
    let _ = validate_dir_not_symlink(dir, "sync directory")?;
    ensure_private_dir(dir)?;
    let _ = validate_dir_not_symlink(dir, "sync directory")?;

    let bytes = serde_json::to_vec_pretty(envelope)?;
    if bytes.len() as u64 > MAX_SYNC_ENVELOPE_BYTES {
        return Err(AppError::validation(format!(
            "serialized sync envelope exceeds {MAX_SYNC_ENVELOPE_BYTES} byte limit"
        )));
    }

    let dest = dir.join(sync_envelope_filename(&envelope.space_id));
    write_export_file_atomic(&dest, &bytes)?;
    enforce_private_file_permissions(&dest)?;
    Ok(dest)
}

/// Lists all valid, regular, non-symlink `.clvsync.json` envelopes in `dir`.
pub fn list_local_sync_envelopes(dir: &Path) -> Result<Vec<EncryptedSyncEnvelope>, AppError> {
    if !validate_dir_not_symlink(dir, "sync directory")? {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let entries = fs::read_dir(dir).map_err(|e| {
        AppError::storage(format!(
            "failed listing sync directory `{}`: {e}",
            dir.display()
        ))
    })?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(space_id) = name_str.strip_suffix(SYNC_ENVELOPE_SUFFIX) else {
            continue;
        };
        if validate_sync_space_id(space_id).is_err() {
            continue;
        }
        if let Ok(Some(env)) = read_local_sync_envelope(dir, space_id) {
            out.push(env);
        }
    }
    out.sort_by(|a, b| a.space_id.cmp(&b.space_id));
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Git Repository Sync Transport (`command_no_window` + `--` guards + ref regex)
// ---------------------------------------------------------------------------------------------

/// Validates a Git remote or branch ref name against injection, option flags, and unsafe refs.
pub fn validate_git_ref_name(name: &str, label: &str) -> Result<(), AppError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(AppError::validation(format!(
            "git {label} must be 1..=128 characters"
        )));
    }
    if trimmed.starts_with('-')
        || trimmed.starts_with('/')
        || trimmed.ends_with('/')
        || trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || trimmed.ends_with(".lock")
        || trimmed.contains("..")
        || trimmed.contains("//")
        || trimmed.contains("@{")
    {
        return Err(AppError::validation(format!(
            "invalid git {label} `{trimmed}`"
        )));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
    {
        return Err(AppError::validation(format!(
            "git {label} `{trimmed}` contains disallowed characters"
        )));
    }
    Ok(())
}

fn validate_safe_subdir(subdir: &str) -> Result<PathBuf, AppError> {
    let trimmed = subdir.trim().trim_matches('/');
    if trimmed.is_empty() {
        return Ok(PathBuf::new());
    }
    if trimmed.contains('\\') || trimmed.chars().any(char::is_control) {
        return Err(AppError::validation(format!(
            "invalid git sync subdir `{subdir}`"
        )));
    }
    let mut rel = PathBuf::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.starts_with('-') {
            return Err(AppError::validation(format!(
                "unsafe git sync subdir segment `{seg}`"
            )));
        }
        rel.push(seg);
    }
    if rel.components().any(|c| !matches!(c, Component::Normal(_))) {
        return Err(AppError::validation(format!(
            "git sync subdir `{subdir}` must be relative"
        )));
    }
    Ok(rel)
}

async fn run_git_checked(repo_path: &Path, args: &[&str]) -> Result<String, AppError> {
    let mut cmd = command_no_window("git");
    cmd.arg("-C")
        .arg(repo_path)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let output = tokio::time::timeout(GIT_SYNC_TIMEOUT, cmd.output())
        .await
        .map_err(|_| {
            AppError::new(
                ErrorKind::Network,
                format!(
                    "git sync command timed out after {}s",
                    GIT_SYNC_TIMEOUT.as_secs()
                ),
            )
        })?
        .map_err(|e| AppError::internal(format!("failed running git for team sync: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(AppError::storage(format!(
            "git sync failed (exit {:?}): {stderr}",
            output.status.code()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Walks every component of `rel_subdir` beneath `repo_path` with `symlink_metadata`,
/// rejecting symlinks or non-directory intermediate entries, optionally creating missing
/// directories when `create_if_missing` is true, and verifying canonical containment inside
/// `repo_path` (`DR-23`).
///
/// Returns `Ok(None)` when `create_if_missing == false` and an intermediate component does not
/// exist yet.
fn resolve_safe_git_target_dir(
    repo_path: &Path,
    rel_subdir: &Path,
    create_if_missing: bool,
) -> Result<Option<PathBuf>, AppError> {
    let canonical_repo = fs::canonicalize(repo_path).map_err(|e| {
        AppError::storage(format!(
            "failed canonicalizing git sync repository `{}`: {e}",
            repo_path.display()
        ))
    })?;

    let mut cur = repo_path.to_path_buf();
    for comp in rel_subdir.components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(AppError::validation(format!(
                    "refusing symlink component `{}` inside git sync subdir",
                    cur.display()
                )));
            }
            Ok(meta) if !meta.file_type().is_dir() => {
                return Err(AppError::validation(format!(
                    "git sync subdir component `{}` is not a directory",
                    cur.display()
                )));
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if !create_if_missing {
                    return Ok(None);
                }
                ensure_private_dir(&cur)?;
                let post_meta = fs::symlink_metadata(&cur).map_err(|e| {
                    AppError::storage(format!(
                        "failed verifying created git sync subdir `{}`: {e}",
                        cur.display()
                    ))
                })?;
                if post_meta.file_type().is_symlink() || !post_meta.file_type().is_dir() {
                    return Err(AppError::validation(format!(
                        "refusing symlink or non-directory git sync subdir `{}`",
                        cur.display()
                    )));
                }
            }
            Err(err) => {
                return Err(AppError::storage(format!(
                    "failed inspecting git sync subdir `{}`: {err}",
                    cur.display()
                )));
            }
        }
    }

    let canonical_target = fs::canonicalize(&cur).map_err(|e| {
        AppError::storage(format!(
            "failed canonicalizing git sync target directory `{}`: {e}",
            cur.display()
        ))
    })?;
    if !canonical_target.starts_with(&canonical_repo) {
        return Err(AppError::validation(format!(
            "git sync target directory `{}` escaped repository root `{}`",
            cur.display(),
            repo_path.display()
        )));
    }
    Ok(Some(cur))
}

async fn run_git_status_ok(repo_path: &Path, args: &[&str]) -> Result<bool, AppError> {
    let status = tokio::time::timeout(
        GIT_SYNC_TIMEOUT,
        command_no_window("git")
            .arg("-C")
            .arg(repo_path)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .status(),
    )
    .await
    .map_err(|_| {
        AppError::new(
            ErrorKind::Network,
            format!(
                "git sync command timed out after {}s",
                GIT_SYNC_TIMEOUT.as_secs()
            ),
        )
    })?
    .map_err(|e| AppError::internal(format!("failed running git for team sync: {e}")))?;
    Ok(status.success())
}

async fn git_remote_branch_exists(
    repo_path: &Path,
    remote: &str,
    branch: &str,
) -> Result<bool, AppError> {
    let stdout =
        run_git_checked(repo_path, &["ls-remote", "--heads", "--", remote, branch]).await?;
    let expected_ref = format!("refs/heads/{branch}");
    Ok(stdout.lines().any(|line| {
        line.split_whitespace()
            .nth(1)
            .is_some_and(|ref_name| ref_name == expected_ref)
    }))
}

async fn git_current_branch(repo_path: &Path) -> Result<Option<String>, AppError> {
    let output = tokio::time::timeout(
        GIT_SYNC_TIMEOUT,
        command_no_window("git")
            .arg("-C")
            .arg(repo_path)
            .args(["symbolic-ref", "--short", "-q", "HEAD"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| AppError::new(ErrorKind::Network, "git symbolic-ref timed out"))?
    .map_err(|e| AppError::internal(format!("failed running git symbolic-ref: {e}")))?;

    if !output.status.success() {
        return Ok(None);
    }
    let name = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    Ok((!name.is_empty()).then_some(name))
}

/// Ensures `repo_path` has `branch` checked out before pulling or committing so team sync never
/// mutates whatever unrelated branch happened to be checked out (`BUG-P5-02`).
async fn ensure_git_branch_checked_out(
    repo_path: &Path,
    branch: &str,
    start_point: Option<&str>,
) -> Result<(), AppError> {
    let local_ref = format!("refs/heads/{branch}");
    let local_branch_exists =
        run_git_status_ok(repo_path, &["show-ref", "--verify", "--quiet", &local_ref]).await?;

    if local_branch_exists {
        if git_current_branch(repo_path).await?.as_deref() != Some(branch) {
            let _ = run_git_checked(repo_path, &["checkout", branch]).await?;
        }
        return Ok(());
    }

    if let Some(start) = start_point {
        let _ = run_git_checked(repo_path, &["checkout", "-B", branch, start]).await?;
        return Ok(());
    }

    let has_head_commit =
        run_git_status_ok(repo_path, &["rev-parse", "--verify", "--quiet", "HEAD"]).await?;
    if has_head_commit {
        let _ = run_git_checked(repo_path, &["checkout", "-B", branch]).await?;
    } else {
        // Fresh repository with unborn HEAD: point HEAD directly at the new sync branch.
        let _ = run_git_checked(repo_path, &["symbolic-ref", "HEAD", &local_ref]).await?;
    }
    Ok(())
}

/// Pulls fast-forward updates from `remote`/`branch` in `repo_path` and reads the encrypted
/// envelope for `space_id` inside `subdir`.
///
/// Probes `git ls-remote --heads` first so bootstrapping a brand-new sync branch that does not yet
/// exist on `remote` returns `Ok(None)` cleanly instead of failing with `git fetch` exit 128
/// (`BUG-P5-02`).
pub async fn git_sync_pull_and_read(
    repo_path: &Path,
    remote: &str,
    branch: &str,
    subdir: &str,
    space_id: &str,
) -> Result<Option<EncryptedSyncEnvelope>, AppError> {
    validate_sync_space_id(space_id)?;
    validate_git_ref_name(remote, "remote")?;
    validate_git_ref_name(branch, "branch")?;
    let rel_subdir = validate_safe_subdir(subdir)?;
    if !validate_dir_not_symlink(repo_path, "git sync repository")? {
        return Err(AppError::not_found(format!(
            "git sync repository not found at `{}`",
            repo_path.display()
        )));
    }
    let _ = resolve_safe_git_target_dir(repo_path, &rel_subdir, false)?;

    if !git_remote_branch_exists(repo_path, remote, branch).await? {
        return Ok(None);
    }

    let _ = run_git_checked(repo_path, &["fetch", "--", remote, branch]).await?;
    ensure_git_branch_checked_out(repo_path, branch, Some("FETCH_HEAD")).await?;
    let _ = run_git_checked(repo_path, &["pull", "--ff-only", "--", remote, branch]).await?;

    let Some(target_dir) = resolve_safe_git_target_dir(repo_path, &rel_subdir, false)? else {
        return Ok(None);
    };
    read_local_sync_envelope(&target_dir, space_id)
}

/// Atomically writes `envelope` inside `repo_path`/`subdir`, commits it if changed, and pushes
/// to `remote`/`branch` via `git` (`command_no_window` + `--` option guards).
pub async fn git_sync_write_and_push(
    repo_path: &Path,
    remote: &str,
    branch: &str,
    subdir: &str,
    envelope: &EncryptedSyncEnvelope,
) -> Result<PathBuf, AppError> {
    validate_sync_space_id(&envelope.space_id)?;
    validate_git_ref_name(remote, "remote")?;
    validate_git_ref_name(branch, "branch")?;
    let rel_subdir = validate_safe_subdir(subdir)?;
    if !validate_dir_not_symlink(repo_path, "git sync repository")? {
        return Err(AppError::not_found(format!(
            "git sync repository not found at `{}`",
            repo_path.display()
        )));
    }
    // Fail closed on symlink subdir escapes before invoking git.
    let _ = resolve_safe_git_target_dir(repo_path, &rel_subdir, false)?;
    ensure_git_branch_checked_out(repo_path, branch, None).await?;

    let target_dir = resolve_safe_git_target_dir(repo_path, &rel_subdir, true)?
        .ok_or_else(|| AppError::storage("failed resolving git sync target directory"))?;
    let written = write_local_sync_envelope(&target_dir, envelope)?;

    let rel_file = if rel_subdir.as_os_str().is_empty() {
        PathBuf::from(sync_envelope_filename(&envelope.space_id))
    } else {
        rel_subdir.join(sync_envelope_filename(&envelope.space_id))
    };
    let rel_file_str = rel_file.to_string_lossy().replace('\\', "/");

    let _ = run_git_checked(repo_path, &["add", "--", &rel_file_str]).await?;

    // Only commit when staged diff is non-empty.
    let clean_staged = run_git_status_ok(
        repo_path,
        &["diff", "--cached", "--quiet", "--", &rel_file_str],
    )
    .await?;

    if !clean_staged {
        let msg = format!(
            "chore(clustivo-sync): update space {} rev {}",
            envelope.space_id, envelope.revision
        );
        let _ = run_git_checked(repo_path, &["commit", "-m", &msg, "--", &rel_file_str]).await?;
    }

    let push_ref = format!("HEAD:refs/heads/{branch}");
    let _ = run_git_checked(repo_path, &["push", "--", remote, &push_ref]).await?;
    Ok(written)
}

// ---------------------------------------------------------------------------------------------
// WebDAV & S3-Compatible HTTP/TLS Transports (`ureq` + `rustls` + `platform-verifier`)
// ---------------------------------------------------------------------------------------------

fn is_loopback_host(host: &str) -> bool {
    let clean = host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host.trim());
    clean.eq_ignore_ascii_case("localhost")
        || clean
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Validates a WebDAV or S3 endpoint URL, refusing non-loopback `http://` unless
/// `allow_insecure_http == true`.
pub fn validate_sync_endpoint_url(
    endpoint_url: &str,
    allow_insecure_http: bool,
    label: &str,
) -> Result<Uri, AppError> {
    let trimmed = endpoint_url.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(AppError::validation(format!(
            "{label} endpoint URL must be non-empty without whitespace or control characters"
        )));
    }
    let uri: Uri = trimmed
        .parse()
        .map_err(|e| AppError::validation(format!("invalid {label} endpoint URL: {e}")))?;
    let Some(scheme) = uri.scheme_str() else {
        return Err(AppError::validation(format!(
            "{label} endpoint URL missing scheme"
        )));
    };
    let Some(authority) = uri.authority() else {
        return Err(AppError::validation(format!(
            "{label} endpoint URL missing host"
        )));
    };
    if authority.as_str().contains('@') {
        return Err(AppError::validation(format!(
            "{label} endpoint URL must not embed credentials in URL userinfo"
        )));
    }
    let host = uri.host().unwrap_or("");
    if host.is_empty() {
        return Err(AppError::validation(format!(
            "{label} endpoint URL missing host"
        )));
    }
    if scheme.eq_ignore_ascii_case("https") {
        return Ok(uri);
    }
    if scheme.eq_ignore_ascii_case("http") {
        if allow_insecure_http || is_loopback_host(host) {
            return Ok(uri);
        }
        return Err(AppError::validation(format!(
            "refusing non-loopback insecure http:// {label} endpoint `{trimmed}` without allow_insecure_http"
        )));
    }
    Err(AppError::validation(format!(
        "unsupported {label} endpoint URL scheme `{scheme}`"
    )))
}

fn build_sync_http_agent() -> &'static Agent {
    static SHARED_AGENT: std::sync::OnceLock<Agent> = std::sync::OnceLock::new();
    SHARED_AGENT.get_or_init(|| {
        let tls = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .root_certs(RootCerts::PlatformVerifier)
            .build();
        let config = Config::builder()
            .tls_config(tls)
            .timeout_global(Some(HTTP_SYNC_TIMEOUT))
            .timeout_connect(Some(HTTP_SYNC_CONNECT_TIMEOUT))
            .max_redirects(0)
            .redirect_auth_headers(RedirectAuthHeaders::Never)
            .http_status_as_error(false)
            .user_agent(concat!("clustivo/", env!("CARGO_PKG_VERSION")))
            .build();
        config.new_agent()
    })
}

/// Executes a synchronous HTTP/HTTPS request through the shared pooled `ureq::Agent`
/// (`rustls` + `RootCerts::PlatformVerifier`, zero redirects, no auth-header redirect leak,
/// strict response byte cap). Supports `GET`, `HEAD`, `DELETE`, `POST`, `PUT`, and `PATCH`.
///
/// Intended to be invoked inside `tokio::task::spawn_blocking` from async callers.
pub fn pooled_http_request(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    timeout: Duration,
    max_response_bytes: u64,
    https_only: bool,
) -> Result<(u16, Vec<u8>), AppError> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(AppError::validation(
            "HTTP URL must not be empty or contain whitespace/controls",
        ));
    }
    let uri: Uri = trimmed
        .parse()
        .map_err(|e| AppError::validation(format!("invalid HTTP URL `{trimmed}`: {e}")))?;
    let Some(scheme) = uri.scheme_str() else {
        return Err(AppError::validation("HTTP URL missing scheme"));
    };
    if https_only {
        if !scheme.eq_ignore_ascii_case("https") {
            return Err(AppError::validation(format!(
                "HTTPS is required, got scheme `{scheme}`"
            )));
        }
    } else if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return Err(AppError::validation(format!(
            "unsupported HTTP URL scheme `{scheme}`"
        )));
    }
    let Some(authority) = uri.authority() else {
        return Err(AppError::validation("HTTP URL missing host"));
    };
    if authority.as_str().contains('@') {
        return Err(AppError::validation(
            "HTTP URL must not embed credentials in URL userinfo",
        ));
    }

    let agent = build_sync_http_agent();
    let method_upper = method.trim().to_ascii_uppercase();
    let has_body = matches!(method_upper.as_str(), "POST" | "PUT" | "PATCH");
    let mut resp = if has_body {
        let mut req = match method_upper.as_str() {
            "POST" => agent.post(trimmed),
            "PUT" => agent.put(trimmed),
            _ => agent.patch(trimmed),
        }
        .config()
        .timeout_global(Some(timeout))
        .https_only(https_only)
        .build();
        for (k, v) in headers {
            req = req.header(k.as_str(), v.as_str());
        }
        req.send(body.unwrap_or(&[]))
    } else {
        let mut req = match method_upper.as_str() {
            "GET" => agent.get(trimmed),
            "HEAD" => agent.head(trimmed),
            "DELETE" => agent.delete(trimmed),
            other => {
                return Err(AppError::validation(format!(
                    "unsupported HTTP method `{other}`"
                )));
            }
        }
        .config()
        .timeout_global(Some(timeout))
        .https_only(https_only)
        .build();
        for (k, v) in headers {
            req = req.header(k.as_str(), v.as_str());
        }
        req.call()
    }
    .map_err(|e| AppError::new(ErrorKind::Network, format!("HTTP request failed: {e}")))?;

    let status = resp.status().as_u16();
    if method_upper == "HEAD" || matches!(status, 204 | 304) {
        return Ok((status, Vec::new()));
    }
    let mut reader = resp.body_mut().as_reader();
    let bytes = read_bounded_bytes(&mut reader, max_response_bytes)?;
    Ok((status, bytes))
}

fn read_bounded_bytes<R: Read>(reader: &mut R, limit: u64) -> Result<Vec<u8>, AppError> {
    let mut out = Vec::new();
    let mut limited = reader.take(limit.saturating_add(1));
    limited.read_to_end(&mut out).map_err(|e| {
        AppError::new(
            ErrorKind::Network,
            format!("failed reading sync payload: {e}"),
        )
    })?;
    if out.len() as u64 > limit {
        return Err(AppError::validation(format!(
            "sync payload exceeded {limit} byte limit"
        )));
    }
    Ok(out)
}

fn basic_auth_header(username: Option<&str>, password: Option<&str>) -> Option<String> {
    let user = username.map(str::trim).filter(|s| !s.is_empty());
    let pass = password.unwrap_or("");
    user.map(|u| {
        let token = encode_base64(format!("{u}:{pass}").as_bytes());
        format!("Basic {token}")
    })
}

/// Fetches an [`EncryptedSyncEnvelope`] from a WebDAV endpoint (`<endpoint>/<space_id>.clvsync.json`).
///
/// Returns `Ok(None)` on HTTP `404 Not Found`. Refuses non-loopback `http://` unless
/// `allow_insecure_http == true` and caps response bodies at [`MAX_SYNC_ENVELOPE_BYTES`] (8 MiB).
pub fn webdav_get_envelope(
    endpoint_url: &str,
    space_id: &str,
    username: Option<&str>,
    password: Option<&str>,
    allow_insecure_http: bool,
) -> Result<Option<EncryptedSyncEnvelope>, AppError> {
    validate_sync_space_id(space_id)?;
    let _ = validate_sync_endpoint_url(endpoint_url, allow_insecure_http, "WebDAV")?;

    let target_url = format!(
        "{}/{}",
        endpoint_url.trim().trim_end_matches('/'),
        sync_envelope_filename(space_id)
    );
    let agent = build_sync_http_agent();
    let mut req = agent.get(&target_url);
    if let Some(auth) = basic_auth_header(username, password) {
        req = req.header("Authorization", &auth);
    }

    let mut resp = req.call().map_err(|e| {
        AppError::new(
            ErrorKind::Network,
            format!("WebDAV GET sync envelope failed: {e}"),
        )
    })?;
    let status = resp.status().as_u16();
    if status == 404 {
        return Ok(None);
    }
    if !(200..300).contains(&status) {
        return Err(AppError::new(
            ErrorKind::Network,
            format!("WebDAV GET sync envelope returned HTTP {status}"),
        ));
    }

    let mut reader = resp.body_mut().as_reader();
    let bytes = read_bounded_bytes(&mut reader, MAX_SYNC_ENVELOPE_BYTES)?;
    let env: EncryptedSyncEnvelope = serde_json::from_slice(&bytes)
        .map_err(|e| AppError::validation(format!("invalid WebDAV sync envelope JSON: {e}")))?;
    Ok(Some(env))
}

/// Uploads an [`EncryptedSyncEnvelope`] to a WebDAV endpoint via HTTP `PUT`.
pub fn webdav_put_envelope(
    endpoint_url: &str,
    envelope: &EncryptedSyncEnvelope,
    username: Option<&str>,
    password: Option<&str>,
    allow_insecure_http: bool,
) -> Result<(), AppError> {
    validate_sync_space_id(&envelope.space_id)?;
    let _ = validate_sync_endpoint_url(endpoint_url, allow_insecure_http, "WebDAV")?;

    let bytes = serde_json::to_vec_pretty(envelope)?;
    if bytes.len() as u64 > MAX_SYNC_ENVELOPE_BYTES {
        return Err(AppError::validation(format!(
            "serialized sync envelope exceeds {MAX_SYNC_ENVELOPE_BYTES} byte limit"
        )));
    }

    let target_url = format!(
        "{}/{}",
        endpoint_url.trim().trim_end_matches('/'),
        sync_envelope_filename(&envelope.space_id)
    );
    let agent = build_sync_http_agent();
    let mut req = agent
        .put(&target_url)
        .header("Content-Type", "application/json");
    if let Some(auth) = basic_auth_header(username, password) {
        req = req.header("Authorization", &auth);
    }

    let resp = req.send(&bytes[..]).map_err(|e| {
        AppError::new(
            ErrorKind::Network,
            format!("WebDAV PUT sync envelope failed: {e}"),
        )
    })?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(AppError::new(
            ErrorKind::Network,
            format!("WebDAV PUT sync envelope returned HTTP {status}"),
        ));
    }
    Ok(())
}

fn validate_s3_bucket_and_region(bucket: &str, region: &str) -> Result<(), AppError> {
    let b = bucket.trim();
    if b.is_empty()
        || b.len() > 63
        || !b
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'.')
    {
        return Err(AppError::validation(format!(
            "invalid S3 bucket `{bucket}`"
        )));
    }
    let r = region.trim();
    if r.is_empty()
        || r.len() > 64
        || !r
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return Err(AppError::validation(format!(
            "invalid S3 region `{region}`"
        )));
    }
    Ok(())
}

fn build_s3_object_uri_and_url(
    endpoint_url: &str,
    uri: &Uri,
    bucket: &str,
    object_prefix: &str,
    space_id: &str,
) -> Result<(String, String, String), AppError> {
    let prefix = object_prefix.trim().trim_matches('/');
    if prefix.contains("..") || prefix.contains('\\') || prefix.chars().any(char::is_control) {
        return Err(AppError::validation(format!(
            "invalid S3 object_prefix `{object_prefix}`"
        )));
    }
    let base_path = uri.path().trim_end_matches('/');
    let filename = sync_envelope_filename(space_id);
    let canonical_uri = if prefix.is_empty() {
        format!("{base_path}/{}/{filename}", bucket.trim())
    } else {
        format!("{base_path}/{}/{prefix}/{filename}", bucket.trim())
    };
    let host_header = uri
        .authority()
        .map(|a| a.as_str().to_owned())
        .ok_or_else(|| AppError::validation("S3 endpoint URL missing authority"))?;
    let scheme = uri.scheme_str().unwrap_or("https");
    let full_url = format!("{scheme}://{host_header}{canonical_uri}");
    let _ = endpoint_url;
    Ok((host_header, canonical_uri, full_url))
}

/// Formats the current UTC timestamp as AWS SigV4 `YYYYMMDDTHHMMSSZ` (without external crates).
#[must_use]
fn current_amz_date_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format_unix_secs_as_amz_date(secs)
}

fn format_unix_secs_as_amz_date(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Howard Hinnant's civil_from_days algorithm (exact proleptic Gregorian UTC date).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z")
}

/// Downloads an [`EncryptedSyncEnvelope`] from an S3-compatible object store signed with pure-Rust
/// AWS Signature Version 4. Returns `Ok(None)` on HTTP `404`.
#[allow(clippy::too_many_arguments)]
pub fn s3_get_envelope(
    endpoint_url: &str,
    bucket: &str,
    region: &str,
    object_prefix: &str,
    space_id: &str,
    access_key: &str,
    secret_key: &str,
    allow_insecure_http: bool,
) -> Result<Option<EncryptedSyncEnvelope>, AppError> {
    validate_sync_space_id(space_id)?;
    validate_s3_bucket_and_region(bucket, region)?;
    if access_key.trim().is_empty() || secret_key.is_empty() {
        return Err(AppError::new(
            ErrorKind::Auth,
            "S3 access_key and secret_key are required",
        ));
    }
    let uri = validate_sync_endpoint_url(endpoint_url, allow_insecure_http, "S3")?;
    let (host_header, canonical_uri, full_url) =
        build_s3_object_uri_and_url(endpoint_url, &uri, bucket, object_prefix, space_id)?;

    let amz_date = current_amz_date_utc();
    let headers = sign_aws_sigv4_headers(
        "GET",
        &host_header,
        &canonical_uri,
        region.trim(),
        access_key.trim(),
        secret_key,
        EMPTY_PAYLOAD_SHA256,
        &amz_date,
    );

    let agent = build_sync_http_agent();
    let mut req = agent.get(&full_url);
    for (k, v) in &headers {
        if !k.eq_ignore_ascii_case("Host") {
            req = req.header(k, v);
        }
    }

    let mut resp = req.call().map_err(|e| {
        AppError::new(
            ErrorKind::Network,
            format!("S3 GET sync envelope failed: {e}"),
        )
    })?;
    let status = resp.status().as_u16();
    if status == 404 {
        return Ok(None);
    }
    if !(200..300).contains(&status) {
        return Err(AppError::new(
            ErrorKind::Network,
            format!("S3 GET sync envelope returned HTTP {status}"),
        ));
    }

    let mut reader = resp.body_mut().as_reader();
    let bytes = read_bounded_bytes(&mut reader, MAX_SYNC_ENVELOPE_BYTES)?;
    let env: EncryptedSyncEnvelope = serde_json::from_slice(&bytes)
        .map_err(|e| AppError::validation(format!("invalid S3 sync envelope JSON: {e}")))?;
    Ok(Some(env))
}

/// Uploads an [`EncryptedSyncEnvelope`] to an S3-compatible object store signed with pure-Rust
/// AWS Signature Version 4.
#[allow(clippy::too_many_arguments)]
pub fn s3_put_envelope(
    endpoint_url: &str,
    bucket: &str,
    region: &str,
    object_prefix: &str,
    envelope: &EncryptedSyncEnvelope,
    access_key: &str,
    secret_key: &str,
    allow_insecure_http: bool,
) -> Result<(), AppError> {
    validate_sync_space_id(&envelope.space_id)?;
    validate_s3_bucket_and_region(bucket, region)?;
    if access_key.trim().is_empty() || secret_key.is_empty() {
        return Err(AppError::new(
            ErrorKind::Auth,
            "S3 access_key and secret_key are required",
        ));
    }
    let uri = validate_sync_endpoint_url(endpoint_url, allow_insecure_http, "S3")?;
    let (host_header, canonical_uri, full_url) = build_s3_object_uri_and_url(
        endpoint_url,
        &uri,
        bucket,
        object_prefix,
        &envelope.space_id,
    )?;

    let bytes = serde_json::to_vec_pretty(envelope)?;
    if bytes.len() as u64 > MAX_SYNC_ENVELOPE_BYTES {
        return Err(AppError::validation(format!(
            "serialized sync envelope exceeds {MAX_SYNC_ENVELOPE_BYTES} byte limit"
        )));
    }
    let payload_sha256 = sha256_hex(&bytes);
    let amz_date = current_amz_date_utc();
    let headers = sign_aws_sigv4_headers(
        "PUT",
        &host_header,
        &canonical_uri,
        region.trim(),
        access_key.trim(),
        secret_key,
        &payload_sha256,
        &amz_date,
    );

    let agent = build_sync_http_agent();
    let mut req = agent
        .put(&full_url)
        .header("Content-Type", "application/json");
    for (k, v) in &headers {
        if !k.eq_ignore_ascii_case("Host") {
            req = req.header(k, v);
        }
    }

    let resp = req.send(&bytes[..]).map_err(|e| {
        AppError::new(
            ErrorKind::Network,
            format!("S3 PUT sync envelope failed: {e}"),
        )
    })?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(AppError::new(
            ErrorKind::Network,
            format!("S3 PUT sync envelope returned HTTP {status}"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::net::TcpListener;

    use super::*;
    use crate::sync_crypto::{MIN_SYNC_KDF_ITERATIONS, open_sync_envelope, seal_sync_envelope};

    fn sample_envelope(space_id: &str) -> EncryptedSyncEnvelope {
        seal_sync_envelope(
            space_id,
            3,
            1_770_000_000_000,
            br#"{"ok":true}"#,
            "team-secret-passphrase-123",
            MIN_SYNC_KDF_ITERATIONS,
        )
        .unwrap()
    }

    #[test]
    fn validates_sync_space_id_and_git_refs() {
        assert!(validate_sync_space_id("platform-prod_01").is_ok());
        assert!(validate_sync_space_id("a").is_ok());
        for bad in [
            "",
            "-leading-dash",
            "UpperCase",
            "../escape",
            "a/b",
            "a\\b",
            "has space",
            &"a".repeat(64),
        ] {
            assert!(
                validate_sync_space_id(bad).is_err(),
                "expected space_id rejection: {bad:?}"
            );
        }

        assert!(validate_git_ref_name("origin", "remote").is_ok());
        assert!(validate_git_ref_name("team/sync-main", "branch").is_ok());
        for bad_ref in [
            "",
            "-u",
            "--upload-pack=evil",
            "a..b",
            "refs@{0}",
            "branch.lock",
            "/leading",
            "trailing/",
            "bad space",
        ] {
            assert!(
                validate_git_ref_name(bad_ref, "branch").is_err(),
                "expected git ref rejection: {bad_ref:?}"
            );
        }
    }

    #[test]
    fn local_sync_envelope_round_trip_permissions_and_symlink_refusal() {
        let tmp = tempfile::tempdir().unwrap();
        let sync_dir = tmp.path().join("team-sync");

        assert_eq!(
            read_local_sync_envelope(&sync_dir, "platform").unwrap(),
            None
        );

        let env = sample_envelope("platform");
        let path = write_local_sync_envelope(&sync_dir, &env).unwrap();
        assert!(path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let loaded = read_local_sync_envelope(&sync_dir, "platform")
            .unwrap()
            .expect("envelope must exist");
        assert_eq!(loaded, env);
        let plain = open_sync_envelope(&loaded, "team-secret-passphrase-123").unwrap();
        assert_eq!(plain.as_slice(), br#"{"ok":true}"#);

        let listed = list_local_sync_envelopes(&sync_dir).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].space_id, "platform");

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = tmp.path().join("outside.json");
            fs::write(&outside, "{}").unwrap();
            let sym_env = sync_dir.join("evil.clvsync.json");
            symlink(&outside, &sym_env).unwrap();
            assert!(read_local_sync_envelope(&sync_dir, "evil").is_err());

            let sym_dir = tmp.path().join("sym-dir");
            symlink(&sync_dir, &sym_dir).unwrap();
            assert!(read_local_sync_envelope(&sym_dir, "platform").is_err());
        }
    }

    #[test]
    fn endpoint_url_validation_refuses_non_loopback_http_unless_allowed() {
        assert!(
            validate_sync_endpoint_url("https://dav.example.com/clustivo", false, "WebDAV").is_ok()
        );
        assert!(validate_sync_endpoint_url("http://127.0.0.1:9000/sync", false, "WebDAV").is_ok());
        assert!(validate_sync_endpoint_url("http://127.0.0.2:9000/sync", false, "WebDAV").is_ok());
        assert!(validate_sync_endpoint_url("http://[::1]:9000/sync", false, "S3").is_ok());
        assert!(validate_sync_endpoint_url("http://localhost:9000/sync", false, "S3").is_ok());
        assert!(
            validate_sync_endpoint_url("http://dav.example.com/sync", false, "WebDAV").is_err()
        );
        // DR-07: Hostnames starting with `127.` are NOT loopback IPs and must be rejected over HTTP.
        assert!(
            validate_sync_endpoint_url("http://127.evil.example/sync", false, "WebDAV").is_err()
        );
        assert!(validate_sync_endpoint_url("http://127.evil.example/sync", false, "S3").is_err());
        assert!(
            validate_sync_endpoint_url("http://127.0.0.1.evil.example/sync", false, "WebDAV")
                .is_err()
        );
        assert!(validate_sync_endpoint_url("http://dav.example.com/sync", true, "WebDAV").is_ok());
        assert!(
            validate_sync_endpoint_url("https://user:pass@dav.example.com/sync", false, "WebDAV")
                .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn git_sync_rejects_intermediate_symlink_subdir_escape() {
        use std::os::unix::fs::symlink;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let tmp = tempfile::tempdir().unwrap();
            let repo = tmp.path().join("repo");
            let outside = tmp.path().join("outside");
            fs::create_dir_all(&repo).unwrap();
            fs::create_dir_all(outside.join("nested")).unwrap();

            // Intermediate symlink component `repo/link -> outside` with non-symlink leaf `nested`.
            symlink(&outside, repo.join("link")).unwrap();

            let rel = validate_safe_subdir("link/nested").unwrap();
            let err_read = resolve_safe_git_target_dir(&repo, &rel, false)
                .expect_err("intermediate symlink in git subdir must be rejected on read");
            assert_eq!(err_read.kind, ErrorKind::Validation);

            let err_write = resolve_safe_git_target_dir(&repo, &rel, true)
                .expect_err("intermediate symlink in git subdir must be rejected on write");
            assert_eq!(err_write.kind, ErrorKind::Validation);

            let env = sample_envelope("team-escape");
            let push_err = git_sync_write_and_push(&repo, "origin", "main", "link/nested", &env)
                .await
                .expect_err("git_sync_write_and_push must reject intermediate symlink subdir");
            assert_eq!(push_err.kind, ErrorKind::Validation);

            let pull_err =
                git_sync_pull_and_read(&repo, "origin", "main", "link/nested", "team-escape")
                    .await
                    .expect_err("git_sync_pull_and_read must reject intermediate symlink subdir");
            assert_eq!(pull_err.kind, ErrorKind::Validation);
        });
    }

    #[test]
    fn sync_http_agent_refuses_redirects_preventing_downgrade() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        target_listener.set_nonblocking(true).unwrap();

        let redirect_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let redirect_addr = redirect_listener.local_addr().unwrap();
        let target_hit = Arc::new(AtomicBool::new(false));
        let target_hit_srv = Arc::clone(&target_hit);

        let server = std::thread::spawn(move || {
            let (mut stream, _) = redirect_listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            drop(stream.read(&mut buf));
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/downgraded\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(resp.as_bytes()).unwrap();
            if target_listener.accept().is_ok() {
                target_hit_srv.store(true, Ordering::SeqCst);
            }
        });

        let err = webdav_get_envelope(
            &format!("http://{redirect_addr}/dav"),
            "team-a",
            Some("alice"),
            Some("secret"),
            false,
        )
        .expect_err("302 redirect must not be followed by sync HTTP transport");
        assert_eq!(err.kind, ErrorKind::Network);

        server.join().unwrap();
        assert!(
            !target_hit.load(Ordering::SeqCst),
            "redirect target must never be contacted"
        );
    }

    #[test]
    fn format_unix_secs_as_amz_date_matches_known_epoch_timestamps() {
        assert_eq!(format_unix_secs_as_amz_date(0), "19700101T000000Z");
        // 2013-05-24T00:00:00Z = 1369353600
        assert_eq!(
            format_unix_secs_as_amz_date(1_369_353_600),
            "20130524T000000Z"
        );
    }

    #[test]
    fn webdav_and_s3_loopback_http_put_and_get_round_trip() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stored: std::sync::Arc<std::sync::Mutex<Option<Vec<u8>>>> =
            std::sync::Arc::new(std::sync::Mutex::new(None));
        let stored_srv = stored.clone();

        let server = std::thread::spawn(move || {
            // Serve 3 requests: WebDAV PUT, WebDAV GET, S3 GET (404)
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    let n = stream.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if header_end.is_none()
                        && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let hdr_str = String::from_utf8_lossy(&raw[..pos]);
                        for line in hdr_str.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(hend) = header_end
                        && raw.len() >= hend + content_len
                    {
                        break;
                    }
                }
                let hend = header_end.unwrap_or(raw.len());
                let head = String::from_utf8_lossy(&raw[..hend]);
                let first_line = head.lines().next().unwrap_or("");
                if first_line.starts_with("PUT ") {
                    let body = raw[hend..hend + content_len].to_vec();
                    *stored_srv.lock().unwrap() = Some(body);
                    let resp =
                        "HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    stream.write_all(resp.as_bytes()).unwrap();
                } else if first_line.contains("/missing-space.clvsync.json") {
                    let resp =
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    stream.write_all(resp.as_bytes()).unwrap();
                } else {
                    let body = stored_srv.lock().unwrap().clone().unwrap_or_default();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    stream.write_all(resp.as_bytes()).unwrap();
                    stream.write_all(&body).unwrap();
                }
            }
        });

        let env = sample_envelope("team-a");
        let base_url = format!("http://{addr}/dav");
        webdav_put_envelope(&base_url, &env, Some("alice"), Some("secret"), false).unwrap();
        let fetched =
            webdav_get_envelope(&base_url, "team-a", Some("alice"), Some("secret"), false)
                .unwrap()
                .expect("must return uploaded envelope");
        assert_eq!(fetched, env);

        let missing = s3_get_envelope(
            &format!("http://{addr}"),
            "clustivo-sync",
            "us-east-1",
            "spaces",
            "missing-space",
            "AKIAEXAMPLE",
            "SECRETKEY",
            false,
        )
        .unwrap();
        assert_eq!(missing, None);

        server.join().unwrap();
    }

    #[test]
    fn git_sync_bootstraps_new_remote_branch_without_mutating_unrelated_branch() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let tmp = tempfile::tempdir().unwrap();
            let bare_remote = tmp.path().join("remote.git");
            let work_a = tmp.path().join("work-a");
            let work_b = tmp.path().join("work-b");
            fs::create_dir_all(&bare_remote).unwrap();
            fs::create_dir_all(&work_a).unwrap();

            let _ = run_git_checked(&bare_remote, &["init", "--bare"])
                .await
                .unwrap();
            let _ = run_git_checked(&work_a, &["init", "-b", "main"])
                .await
                .unwrap();
            let _ = run_git_checked(&work_a, &["config", "user.email", "ci@clustivo.dev"])
                .await
                .unwrap();
            let _ = run_git_checked(&work_a, &["config", "user.name", "Clustivo Test"])
                .await
                .unwrap();
            let _ = run_git_checked(
                &work_a,
                &["remote", "add", "origin", &bare_remote.to_string_lossy()],
            )
            .await
            .unwrap();

            // 1. Fresh bare repo with unborn HEAD: probing non-existent `clustivo-sync` returns Ok(None)
            let initial =
                git_sync_pull_and_read(&work_a, "origin", "clustivo-sync", "spaces", "team-1")
                    .await
                    .unwrap();
            assert_eq!(initial, None);

            // 2. Pushing revision 1 checks out `clustivo-sync` cleanly and creates the remote branch
            let env_rev1 = seal_sync_envelope(
                "team-1",
                1,
                1_770_000_000_000,
                br#"{"rev":1}"#,
                "team-secret-passphrase-123",
                MIN_SYNC_KDF_ITERATIONS,
            )
            .unwrap();
            let written =
                git_sync_write_and_push(&work_a, "origin", "clustivo-sync", "spaces", &env_rev1)
                    .await
                    .unwrap();
            assert!(written.exists());
            assert_eq!(
                git_current_branch(&work_a).await.unwrap().as_deref(),
                Some("clustivo-sync")
            );

            // 3. Second clone starts on an unrelated `main` branch with its own commit; pulling
            //    `clustivo-sync` checks out `clustivo-sync` cleanly without mutating `main`.
            fs::create_dir_all(&work_b).unwrap();
            let _ = run_git_checked(&work_b, &["init", "-b", "main"])
                .await
                .unwrap();
            let _ = run_git_checked(&work_b, &["config", "user.email", "ci@clustivo.dev"])
                .await
                .unwrap();
            let _ = run_git_checked(&work_b, &["config", "user.name", "Clustivo Test"])
                .await
                .unwrap();
            let _ = run_git_checked(
                &work_b,
                &["remote", "add", "origin", &bare_remote.to_string_lossy()],
            )
            .await
            .unwrap();
            fs::write(work_b.join("README.md"), "unrelated main work\n").unwrap();
            let _ = run_git_checked(&work_b, &["add", "--", "README.md"])
                .await
                .unwrap();
            let _ = run_git_checked(&work_b, &["commit", "-m", "init main"])
                .await
                .unwrap();
            let main_sha_before = run_git_checked(&work_b, &["rev-parse", "refs/heads/main"])
                .await
                .unwrap();

            let pulled =
                git_sync_pull_and_read(&work_b, "origin", "clustivo-sync", "spaces", "team-1")
                    .await
                    .unwrap()
                    .expect("rev 1 envelope must be fetched from newly bootstrapped remote branch");
            assert_eq!(pulled, env_rev1);
            assert_eq!(
                git_current_branch(&work_b).await.unwrap().as_deref(),
                Some("clustivo-sync")
            );
            let main_sha_after = run_git_checked(&work_b, &["rev-parse", "refs/heads/main"])
                .await
                .unwrap();
            assert_eq!(
                main_sha_before.trim(),
                main_sha_after.trim(),
                "unrelated `main` branch must never be mutated by team sync"
            );
        });
    }
}

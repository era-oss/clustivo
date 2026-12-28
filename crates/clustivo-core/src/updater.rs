//! Layer 2 cross-platform fail-closed auto-updater engine (`F-17`):
//! - GitHub Releases discovery (`era-oss/clustivo`) with SemVer 2.0.0 §11.4.3 `Stable`/`Beta` channels
//! - 12-hour atomic JSON cache + HTTP `If-None-Match` (`304 Not Modified`) + rate-limit formatting
//! - Silent offline throttling (`ErrorKind::UpdateCheckUnavailable`) & `CLUSTIVO_NO_UPDATE_CHECK` opt-out
//! - Fail-closed Ed25519 Minisign + streaming SHA-256 + safe archive extraction + pure-Rust trampoline handoff
//! - K8s active-session warning check before restart (terminals & port-forwards)

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clustivo_k8s::resolve_network_endpoint;
use clustivo_platform::updater::crypto::{
    MAX_SELF_UPDATE_DOWNLOAD_BYTES, MinisignPublicKey, Sha256Hasher,
    compiled_release_minisign_public_keys, extract_binary_from_archive_file_to_path,
    is_elf_payload, is_macho_payload, is_msi_payload, is_pe_payload, parse_sha256_checksum,
    read_file_head, verify_checksum_manifest_minisig_with_keys,
    verify_checksum_manifest_minisig_with_tag, verify_download,
};
use clustivo_platform::updater::http::{
    HttpClientError, HttpRequestOptions, HttpResponse, HttpStreamSummary, execute as http_execute,
    parse_retry_after_secs, stream_to_writer as http_stream_to_writer, validate_https_update_url,
};
use clustivo_platform::updater::macos_signing::{
    MacosCodeSignature, MacosSigningKind, MacosSigningOps, SystemMacosSigningOps,
    inspect_app_bundle_signature,
};
use clustivo_platform::updater::origin::detect_install_origin;
use clustivo_platform::updater::trampoline::{
    StageUpdateRequest, handoff_manifest_path, read_handoff_manifest,
    spawn_staged_update_trampoline, stage_and_verify_update, write_handoff_manifest_atomic,
};
use clustivo_platform::{
    CLUSTIVO_KEYCHAIN_SERVICE, KeychainBackend, StandardPaths, ensure_private_dir,
    read_bounded_local_file, write_export_file_atomic,
};
use clustivo_types::{
    AppConfig, AppError, CLUSTIVO_NO_UPDATE_CHECK_ENV, DEFAULT_UPDATE_REPO, InstallOrigin,
    NetworkProfile, NetworkTransport, OsKind, PlatformProfile, ReleaseAsset, RollbackState,
    UpdateChannel, UpdateHandoffManifest, UpdateProgress, UpdateReleaseInfo, UpdateSettings,
    UpdateStage, UpdateState, UpdateStatusSnapshot,
};
use tokio_util::sync::CancellationToken;

const UPDATE_CHECK_CACHE_FILENAME: &str = "update_check_cache.json";
const MAX_UPDATE_CACHE_BYTES: u64 = 1024 * 1024;
const STALE_UPDATE_STAGE_MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_NOTES_EXCERPT_CHARS: usize = 4096;
const GITHUB_API_MAX_BYTES: u64 = 4 * 1024 * 1024;
const CHECKSUM_DOC_MAX_BYTES: u64 = 1024 * 1024;
const MINISIG_DOC_MAX_BYTES: u64 = 64 * 1024;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(1800);
const PROGRESS_EMIT_INTERVAL: Duration = Duration::from_millis(120);
const MAX_TRANSIENT_HTTP_RETRIES: usize = 2;
const RETRY_BACKOFF_MS: [u64; MAX_TRANSIENT_HTTP_RETRIES] = [250, 750];
const MAX_RETRY_AFTER_WAIT_SECS: u64 = 5;

/// Reads the last `max_lines` lines of the self-update trampoline log (secret-redacted,
/// symlink-safe, capped at 64 KiB via `clustivo-platform`).
#[must_use]
pub fn read_trampoline_log_tail(paths: &StandardPaths, max_lines: usize) -> Option<String> {
    clustivo_platform::diagnostics::read_trampoline_log_tail(paths, max_lines)
}

/// Checks available free disk space on the filesystem hosting `dir` before downloading a release
/// archive or installer.
///
/// Returns:
/// - `Ok(Some(available_bytes))` when free space was queried and meets `required_bytes`.
/// - `Ok(None)` when the platform does not expose a POSIX `df -kP` check or querying failed
///   benignly (never falsely blocks legitimate updates).
/// - `Err(AppError::validation)` when free space is confirmed below `required_bytes`.
pub fn check_free_disk_space_for_update(
    dir: &Path,
    required_bytes: u64,
) -> Result<Option<u64>, AppError> {
    let available = probe_available_disk_bytes(dir);
    if let Some(avail) = available
        && required_bytes > 0
        && avail < required_bytes
    {
        let need_mib = required_bytes.div_ceil(1024 * 1024).max(1);
        let avail_mib = avail / (1024 * 1024);
        return Err(AppError::validation(format!(
            "insufficient free disk space for update in `{}`: need ~{need_mib} MiB, only {avail_mib} MiB available",
            dir.display()
        )));
    }
    Ok(available)
}

#[cfg(unix)]
fn probe_available_disk_bytes(dir: &Path) -> Option<u64> {
    clustivo_platform::updater::origin::probe_available_disk_bytes_statvfs(dir)
        .or_else(|| probe_df_available_disk_bytes(dir))
}

#[cfg(unix)]
fn probe_df_available_disk_bytes(dir: &Path) -> Option<u64> {
    use std::io::Read;
    use std::process::Stdio;

    let mut child = clustivo_platform::process::std_command_no_window("df")
        .arg("-kP")
        .arg("--")
        .arg(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + Duration::from_secs(3);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Ok(None) | Err(_) => {
                // Explicitly kill and reap hung `df` child (e.g. stalled NFS/FUSE mount).
                let _kill = child.kill();
                let _wait = child.wait();
                return None;
            }
        }
    };
    if !status.success() {
        return None;
    }
    let mut stdout = child.stdout.take()?;
    let mut buf = Vec::with_capacity(512);
    let _read = stdout.by_ref().take(16 * 1024).read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf);
    let data_line = text.lines().nth(1)?;
    let cols: Vec<&str> = data_line.split_whitespace().collect();
    // Anchor on `<Capacity%>` so spaces in either `<fs>` or `<Mounted on>` never shift columns.
    let pct_idx = cols.iter().rposition(|c| c.ends_with('%'))?;
    if pct_idx < 1 {
        return None;
    }
    let avail_kib = cols[pct_idx - 1].parse::<u64>().ok()?;
    Some(avail_kib.saturating_mul(1024))
}

#[cfg(not(unix))]
fn probe_available_disk_bytes(_dir: &Path) -> Option<u64> {
    None
}

/// Strips a single leading `v`/`V` prefix and outer whitespace from a version string.
#[must_use]
pub fn strip_v_prefix(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed)
}

struct ParsedSemver<'a> {
    triple: (u64, u64, u64),
    prerelease: Option<&'a str>,
}

const MAX_SEMVER_LEN: usize = 64;
static UPDATE_STAGE_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn is_valid_semver_ident_list(raw: &str) -> bool {
    !raw.is_empty()
        && raw.split('.').all(|seg| {
            !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn split_semver_parts(raw: &str) -> Option<ParsedSemver<'_>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_SEMVER_LEN {
        return None;
    }
    let without_v = strip_v_prefix(trimmed);
    if without_v.is_empty()
        || without_v
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }

    let (without_build, build_opt) = match without_v.split_once('+') {
        Some((before, build)) => (before, Some(build)),
        None => (without_v, None),
    };
    if let Some(build) = build_opt
        && !is_valid_semver_ident_list(build)
    {
        return None;
    }

    let (core, prerelease) = match without_build.split_once('-') {
        Some((c, p)) => {
            if !is_valid_semver_ident_list(p) {
                return None;
            }
            (c, Some(p))
        }
        None => (without_build, None),
    };
    let mut parts = core.split('.');
    let major_s = parts.next()?;
    let minor_s = parts.next()?;
    let patch_s = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if ![major_s, minor_s, patch_s]
        .iter()
        .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let major = major_s.parse::<u64>().ok()?;
    let minor = minor_s.parse::<u64>().ok()?;
    let patch = patch_s.parse::<u64>().ok()?;
    Some(ParsedSemver {
        triple: (major, minor, patch),
        prerelease,
    })
}

fn compare_prerelease_ident(a: &str, b: &str) -> Ordering {
    match (a.parse::<u64>(), b.parse::<u64>()) {
        (Ok(na), Ok(nb)) => na.cmp(&nb),
        // SemVer 2.0.0 §11.4.3: numeric identifiers always have lower precedence than non-numeric.
        (Ok(_), Err(_)) => Ordering::Less,
        (Err(_), Ok(_)) => Ordering::Greater,
        (Err(_), Err(_)) => a.cmp(b),
    }
}

fn compare_prerelease(a: Option<&str>, b: Option<&str>) -> Ordering {
    match (a, b) {
        (None, None) => Ordering::Equal,
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (Some(pa), Some(pb)) => {
            let mut ia = pa.split('.');
            let mut ib = pb.split('.');
            loop {
                match (ia.next(), ib.next()) {
                    (None, None) => return Ordering::Equal,
                    (None, Some(_)) => return Ordering::Less,
                    (Some(_), None) => return Ordering::Greater,
                    (Some(sa), Some(sb)) => {
                        let ord = compare_prerelease_ident(sa, sb);
                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                }
            }
        }
    }
}

/// Parses a SemVer `major.minor.patch` triple from `raw`.
#[must_use]
pub fn parse_semver_triple(raw: &str) -> Option<(u64, u64, u64)> {
    split_semver_parts(raw).map(|p| p.triple)
}

/// Returns `true` if `latest` is strictly newer than `current` per SemVer 2.0.0 §11.4.3.
#[must_use]
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    let Some(cur) = split_semver_parts(current) else {
        return false;
    };
    let Some(lat) = split_semver_parts(latest) else {
        return false;
    };
    match lat.triple.cmp(&cur.triple) {
        Ordering::Greater => true,
        Ordering::Less => false,
        Ordering::Equal => compare_prerelease(lat.prerelease, cur.prerelease) == Ordering::Greater,
    }
}

/// Maps the detected [`PlatformProfile`] OS & CPU arch to a `cargo-dist` target triple.
#[must_use]
pub fn host_dist_target_triple(profile: &PlatformProfile) -> Option<&'static str> {
    let is_arm64 = match profile.arch.to_ascii_lowercase().as_str() {
        "x86_64" | "amd64" | "x64" => false,
        "aarch64" | "arm64" => true,
        _ => return None,
    };
    match profile.os {
        OsKind::Linux => Some(if is_arm64 {
            "aarch64-unknown-linux-gnu"
        } else {
            "x86_64-unknown-linux-gnu"
        }),
        OsKind::MacOs => Some(if is_arm64 {
            "aarch64-apple-darwin"
        } else {
            "x86_64-apple-darwin"
        }),
        OsKind::Windows => Some(if is_arm64 {
            "aarch64-pc-windows-msvc"
        } else {
            "x86_64-pc-windows-msvc"
        }),
        OsKind::Other => None,
    }
}

fn is_checksum_or_sig_asset(lower: &str) -> bool {
    lower.ends_with(".sha256")
        || lower.ends_with(".sha256sum")
        || lower.ends_with(".sha512")
        || lower.ends_with(".sig")
        || lower.ends_with(".minisig")
        || lower.ends_with(".asc")
        || lower.ends_with(".cosign.bundle")
        || lower.ends_with(".pub")
        || lower.ends_with(".spdx.json")
        || lower.ends_with(".cdx.json")
}

fn is_archive_asset(lower: &str) -> bool {
    lower.ends_with(".tar.xz")
        || lower.ends_with(".txz")
        || lower.ends_with(".tar.gz")
        || lower.ends_with(".tgz")
        || lower.ends_with(".tar")
        || lower.ends_with(".zip")
}

fn is_installer_script(lower: &str) -> bool {
    lower.ends_with(".sh") || lower.ends_with(".ps1")
}

fn is_desktop_bundle_asset(lower: &str) -> bool {
    lower.ends_with(".dmg")
        || lower.ends_with(".appimage")
        || lower.ends_with(".msi")
        || lower.ends_with(".pkg")
        || lower.ends_with(".deb")
        || lower.ends_with(".rpm")
}

fn is_manifest_checksum_name(lower: &str) -> bool {
    matches!(
        lower,
        "sha256sums"
            | "sha256sums.txt"
            | "sha256sum.txt"
            | "sha256.sum"
            | "sha256.txt"
            | "checksums.txt"
    )
}

/// Returns `true` when `assets` publishes `<checksum_name>.minisig` (case-insensitive).
#[must_use]
pub fn has_matching_minisig_asset(assets: &[ReleaseAsset], checksum_name: &str) -> bool {
    let trimmed = checksum_name.trim();
    if trimmed.is_empty() {
        return false;
    }
    let expected = format!("{}.minisig", trimmed.to_ascii_lowercase());
    assets
        .iter()
        .any(|a| a.name.trim().to_ascii_lowercase() == expected)
}

/// Returns the `.minisig` asset URL strictly paired with the exact checksum filename in `sha256_url`.
#[must_use]
pub fn select_minisig_url(assets: &[ReleaseAsset], sha256_url: &str) -> Option<String> {
    let checksum_file = sha256_url
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .rsplit('/')
        .next()
        .map(str::trim)
        .unwrap_or("")
        .to_ascii_lowercase();
    if checksum_file.is_empty() {
        return None;
    }
    let exact = format!("{checksum_file}.minisig");
    assets
        .iter()
        .find(|a| a.name.trim().to_ascii_lowercase() == exact)
        .map(|a| a.url.clone())
}

/// Selects the best checksum URL for `asset_name`, preferring checksum documents that publish a
/// matching `.minisig` signature before falling back to unsigned checksums.
#[must_use]
pub fn select_checksum_url(assets: &[ReleaseAsset], asset_name: &str) -> Option<String> {
    let exact_sha = format!("{asset_name}.sha256");
    let exact_sum = format!("{asset_name}.sha256sum");
    let find_matching = |require_minisig: bool| -> Option<String> {
        let sig_ok = |name: &str| !require_minisig || has_matching_minisig_asset(assets, name);
        assets
            .iter()
            .find(|a| (a.name == exact_sha || a.name == exact_sum) && sig_ok(&a.name))
            .or_else(|| {
                assets.iter().find(|a| {
                    is_manifest_checksum_name(&a.name.to_ascii_lowercase()) && sig_ok(&a.name)
                })
            })
            .map(|a| a.url.clone())
    };
    find_matching(true).or_else(|| find_matching(false))
}

/// Selects a desktop bundle asset (`.dmg`, `.AppImage`, `.msi`) matching `target_triple` and `ext`.
#[must_use]
pub fn select_bundle_asset<'a>(
    assets: &'a [ReleaseAsset],
    prefixes: &[&str],
    target_triple: &str,
    extension: &str,
) -> Option<&'a ReleaseAsset> {
    let ext = extension.to_ascii_lowercase();
    for prefix in prefixes {
        if let Some(hit) = assets.iter().find(|a| {
            let lower = a.name.to_ascii_lowercase();
            lower.starts_with(prefix)
                && a.name.contains(target_triple)
                && lower.ends_with(&ext)
                && !is_checksum_or_sig_asset(&lower)
        }) {
            return Some(hit);
        }
    }
    None
}

/// Strips CI-appended installation/supply-chain boilerplate from release notes before UI rendering.
#[must_use]
pub fn strip_release_install_boilerplate(raw: &str) -> &str {
    let mut offset = 0usize;
    let mut last_non_empty: Option<(usize, &str)> = None;
    for segment in raw.split_inclusive('\n') {
        let line_start = offset;
        offset += segment.len();
        let trimmed = segment.trim_end_matches(['\r', '\n']).trim();
        if trimmed.starts_with("## Installation, License & Supply-Chain Verification Notes")
            || trimmed.starts_with("## Desktop GUI Installation")
        {
            let cut = match last_non_empty {
                Some((hr_start, "---" | "***" | "___")) => hr_start,
                _ => line_start,
            };
            return raw[..cut].trim();
        }
        if !trimmed.is_empty() {
            last_non_empty = Some((line_start, trimmed));
        }
    }
    raw.trim()
}

/// Sanitizes a GitHub Release HTML URL, enforcing `https://github.com/<repo>/` with no control
/// characters or whitespace and falling back to the canonical `repo` release URL.
#[must_use]
pub fn sanitize_release_url(raw: Option<&str>, repo: &str, raw_tag: &str) -> String {
    let clean_repo = repo.trim().trim_matches('/');
    let expected_prefix = format!("https://github.com/{}/", clean_repo.to_ascii_lowercase());
    if let Some(candidate) = raw.map(str::trim).filter(|s| !s.is_empty())
        && validate_https_update_url(candidate, "release page").is_ok()
        && candidate.to_ascii_lowercase().starts_with(&expected_prefix)
    {
        return candidate.to_owned();
    }
    let clean_tag = raw_tag.trim();
    if !clean_tag.is_empty()
        && clean_tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
    {
        format!("https://github.com/{clean_repo}/releases/tag/{clean_tag}")
    } else {
        format!("https://github.com/{clean_repo}/releases")
    }
}

fn is_bidi_or_unsafe_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    ) || (ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
}

fn strip_ansi_and_unsafe_chars(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            continue;
        }
        if is_bidi_or_unsafe_control(ch) {
            continue;
        }
        if ch != '\r' {
            out.push(ch);
        }
    }
    out
}

fn strip_raw_html_tags(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<'
            && i + 1 < bytes.len()
            && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'/' || bytes[i + 1] == b'!')
            && let Some(rel_end) = raw[i + 1..].find('>')
        {
            let tag_inner = &raw[i + 1..i + 1 + rel_end];
            if !tag_inner.contains('\n') && tag_inner.len() <= 512 {
                i += rel_end + 2;
                continue;
            }
        }
        if let Some(ch) = raw[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn is_safe_markdown_href(href: &str) -> bool {
    let trimmed = href.trim().trim_matches(|c| c == '<' || c == '>');
    let target = trimmed.split_whitespace().next().unwrap_or("");
    target.len() > "https://".len()
        && target
            .get(.."https://".len())
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
        && !target.chars().any(char::is_control)
}

/// Sanitizes Markdown links and remote image embeds outside fenced code blocks:
/// - Strips `![alt](url)` image embeds to plain alt text (zero remote image fetches / pixels).
/// - Keeps `[label](https://...)` links; downgrades non-HTTPS (`javascript:`, `file:`, `data:`,
///   `http:`) links to plain `label`.
fn sanitize_markdown_links_and_images(raw: &str) -> String {
    let mut result = String::with_capacity(raw.len());
    let mut in_fence = false;
    for (idx, line) in raw.lines().enumerate() {
        if idx > 0 {
            result.push('\n');
        }
        let trimmed_start = line.trim_start();
        if trimmed_start.starts_with("```") || trimmed_start.starts_with("~~~") {
            in_fence = !in_fence;
            result.push_str(line);
            continue;
        }
        if in_fence {
            result.push_str(line);
            continue;
        }
        result.push_str(&sanitize_markdown_line_links(line));
    }
    result
}

fn sanitize_markdown_line_links(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let is_image = bytes[i] == b'!' && i + 1 < bytes.len() && bytes[i + 1] == b'[';
        let is_link = bytes[i] == b'[';
        if is_image || is_link {
            let label_start = if is_image { i + 2 } else { i + 1 };
            if let Some(rel_close_bracket) = line[label_start..].find(']') {
                let close_bracket = label_start + rel_close_bracket;
                if close_bracket + 1 < bytes.len()
                    && bytes[close_bracket + 1] == b'('
                    && let Some(rel_close_paren) = line[close_bracket + 2..].find(')')
                {
                    let label = &line[label_start..close_bracket];
                    let href = &line[close_bracket + 2..close_bracket + 2 + rel_close_paren];
                    let end = close_bracket + 2 + rel_close_paren + 1;
                    if is_image {
                        // Never render remote image embeds in release notes (prevents tracking pixels).
                        if !label.trim().is_empty() {
                            out.push_str(label.trim());
                        }
                    } else if is_safe_markdown_href(href) {
                        out.push_str(&line[i..end]);
                    } else {
                        out.push_str(label);
                    }
                    i = end;
                    continue;
                }
            }
        }
        if let Some(ch) = line[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

/// Sanitizes GitHub release notes Markdown for safe, zero-telemetry desktop UI rendering:
/// strips CI boilerplate, ANSI escapes, BiDi/control chars, raw HTML tags, remote image embeds,
/// and non-`https://` links, then truncates cleanly at a line boundary while closing any open
/// fenced code block.
#[must_use]
pub fn sanitize_release_notes_markdown(raw: &str) -> String {
    let stripped = strip_release_install_boilerplate(raw);
    let clean_chars = strip_ansi_and_unsafe_chars(stripped);
    let no_html = strip_raw_html_tags(&clean_chars);
    let safe_md = sanitize_markdown_links_and_images(&no_html);
    let trimmed = safe_md.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.chars().count() <= MAX_NOTES_EXCERPT_CHARS {
        return trimmed.to_owned();
    }
    let mut prefix: String = trimmed.chars().take(MAX_NOTES_EXCERPT_CHARS).collect();
    if let Some(last_nl) = prefix.rfind('\n')
        && last_nl >= prefix.len() / 2
    {
        prefix.truncate(last_nl);
    }
    let body = prefix.trim_end();
    let mut open_fence = false;
    for line in body.lines() {
        let t = line.trim_start();
        if t.starts_with("```") {
            open_fence = !open_fence;
        }
    }
    if open_fence {
        format!("{body}\n```\n\n...")
    } else {
        format!("{body}\n\n...")
    }
}

fn excerpt_release_notes(body: Option<&str>) -> Option<String> {
    let sanitized = sanitize_release_notes_markdown(body?);
    (!sanitized.is_empty()).then_some(sanitized)
}

/// Parses GitHub Releases JSON (single release object or releases array) honoring `channel`.
pub fn parse_github_releases_json_for_channel(
    raw: &str,
    current_version: &str,
    target_triple: &str,
    channel: UpdateChannel,
) -> Result<UpdateReleaseInfo, AppError> {
    let val: serde_json::Value = serde_json::from_str(raw.trim())
        .map_err(|e| AppError::validation(format!("failed parsing GitHub release JSON: {e}")))?;
    match val {
        serde_json::Value::Object(ref obj) => {
            if obj.get("draft").and_then(serde_json::Value::as_bool) == Some(true) {
                return Err(AppError::validation("GitHub release is marked as draft"));
            }
            if channel == UpdateChannel::Stable
                && obj.get("prerelease").and_then(serde_json::Value::as_bool) == Some(true)
            {
                return Err(AppError::validation(
                    "GitHub release is a prerelease and channel is Stable",
                ));
            }
            parse_single_release_object(obj, current_version, target_triple, channel)
        }
        serde_json::Value::Array(items) => {
            let mut best: Option<UpdateReleaseInfo> = None;
            for item in items {
                let Some(obj) = item.as_object() else {
                    continue;
                };
                if obj.get("draft").and_then(serde_json::Value::as_bool) == Some(true) {
                    continue;
                }
                if channel == UpdateChannel::Stable
                    && obj.get("prerelease").and_then(serde_json::Value::as_bool) == Some(true)
                {
                    continue;
                }
                let Ok(parsed) =
                    parse_single_release_object(obj, current_version, target_triple, channel)
                else {
                    continue;
                };
                let replace = match &best {
                    None => true,
                    Some(prev) => is_newer_version(&prev.latest_version, &parsed.latest_version),
                };
                if replace {
                    best = Some(parsed);
                }
            }
            best.ok_or_else(|| {
                AppError::not_found(format!(
                    "no matching non-draft GitHub releases found for {channel:?} channel"
                ))
            })
        }
        _ => Err(AppError::validation(
            "expected JSON object or array from GitHub Releases API",
        )),
    }
}

fn parse_single_release_object(
    obj: &serde_json::Map<String, serde_json::Value>,
    current_version: &str,
    target_triple: &str,
    channel: UpdateChannel,
) -> Result<UpdateReleaseInfo, AppError> {
    let raw_tag = obj
        .get("tag_name")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::validation("GitHub release JSON missing `tag_name`"))?;
    let latest_version = strip_v_prefix(raw_tag).to_owned();
    let update_available = is_newer_version(current_version, &latest_version);
    let release_url = sanitize_release_url(
        obj.get("html_url").and_then(serde_json::Value::as_str),
        DEFAULT_UPDATE_REPO,
        raw_tag,
    );
    let notes_excerpt = excerpt_release_notes(obj.get("body").and_then(serde_json::Value::as_str));

    let mut all_assets = Vec::new();
    if let Some(arr) = obj.get("assets").and_then(serde_json::Value::as_array) {
        for item in arr {
            let Some(name) = item
                .get("name")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let Some(url) = item
                .get("browser_download_url")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            all_assets.push(ReleaseAsset {
                name: name.to_owned(),
                url: url.to_owned(),
                size: item.get("size").and_then(serde_json::Value::as_u64),
            });
        }
    }

    let selected = all_assets
        .iter()
        .find(|a| {
            let lower = a.name.to_ascii_lowercase();
            (lower.starts_with("clustivo-gui-") || lower.starts_with("clustivo-"))
                && a.name.contains(target_triple)
                && is_archive_asset(&lower)
        })
        .or_else(|| {
            all_assets.iter().find(|a| {
                let lower = a.name.to_ascii_lowercase();
                (lower.starts_with("clustivo-gui-") || lower.starts_with("clustivo-"))
                    && a.name.contains(target_triple)
                    && !is_checksum_or_sig_asset(&lower)
                    && !is_installer_script(&lower)
                    && !is_desktop_bundle_asset(&lower)
            })
        });

    let asset_name = selected.map(|a| a.name.clone());
    let asset_url = selected.map(|a| a.url.clone());
    let asset_size = selected.and_then(|a| a.size);
    let sha256_url = asset_name
        .as_deref()
        .and_then(|name| select_checksum_url(&all_assets, name));
    let minisig_url = sha256_url
        .as_deref()
        .and_then(|u| select_minisig_url(&all_assets, u));

    Ok(UpdateReleaseInfo {
        current_version: strip_v_prefix(current_version).to_owned(),
        latest_version,
        update_available,
        channel,
        release_url,
        asset_name,
        asset_url,
        sha256_url,
        minisig_url,
        asset_size,
        notes_excerpt,
        checked_at_epoch_ms: None,
        next_check_at_epoch_ms: None,
        from_cache: false,
        etag: None,
        assets: all_assets,
    })
}

/// Validates a plain release asset filename (no traversal, separators, or leading `-`/`.`).
#[must_use]
pub fn is_safe_asset_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && !name.starts_with('-')
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
}

/// Resolved download & verification plan for an in-app self-update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateInstallPlan {
    pub asset_name: String,
    pub asset_url: String,
    pub sha256_url: String,
    pub minisig_url: Option<String>,
    pub asset_size: Option<u64>,
}

/// Resolves the exact release asset, checksum manifest, and paired `.minisig` for `origin`.
pub fn plan_update_install(
    info: &UpdateReleaseInfo,
    origin: &InstallOrigin,
    target_triple: &str,
) -> Result<UpdateInstallPlan, AppError> {
    if !info.update_available {
        return Err(AppError::validation(format!(
            "no update available (current={}, latest={})",
            info.current_version, info.latest_version
        )));
    }
    if !origin.is_self_updatable() {
        let mgr = origin.manager_name().unwrap_or("external package manager");
        let cmd = origin
            .guided_upgrade_command()
            .unwrap_or_else(|| info.release_url.clone());
        return Err(AppError::unsupported(format!(
            "installation is managed by {mgr} and cannot be swapped in place; run `{cmd}`"
        )));
    }
    if matches!(origin, InstallOrigin::HomebrewFormula { .. }) {
        return Ok(UpdateInstallPlan {
            asset_name: String::new(),
            asset_url: String::new(),
            sha256_url: String::new(),
            minisig_url: None,
            asset_size: None,
        });
    }

    let (asset_name, asset_url, sha256_url, asset_size) = match origin {
        InstallOrigin::StandaloneBinary { .. } => {
            let name = info
                .asset_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AppError::not_found(format!(
                        "release v{} publishes no standalone archive for `{target_triple}`; download manually from {}",
                        info.latest_version, info.release_url
                    ))
                })?;
            let url = info
                .asset_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AppError::validation("missing `asset_url`; refusing unverified update")
                })?;
            let sha = select_checksum_url(&info.assets, name)
                .or_else(|| info.sha256_url.clone())
                .ok_or_else(|| {
                    AppError::validation("missing SHA-256 checksum URL; refusing unverified update")
                })?;
            let size = info
                .assets
                .iter()
                .find(|a| a.name == name)
                .and_then(|a| a.size)
                .or(info.asset_size);
            (name.to_owned(), url.to_owned(), sha, size)
        }
        InstallOrigin::MacAppBundle { .. }
        | InstallOrigin::LinuxAppImage { .. }
        | InstallOrigin::WindowsInstaller { .. } => {
            let (prefixes, ext): (&[&str], &str) = match origin {
                InstallOrigin::MacAppBundle { .. } => (&["clustivo-gui-", "clustivo-"], ".dmg"),
                InstallOrigin::LinuxAppImage { .. } => {
                    (&["clustivo-gui-", "clustivo-"], ".appimage")
                }
                _ => (&["clustivo-gui-", "clustivo-"], ".msi"),
            };
            let asset = select_bundle_asset(&info.assets, prefixes, target_triple, ext).ok_or_else(
                || {
                    AppError::not_found(format!(
                        "release v{} publishes no `*{target_triple}*{ext}` asset; download manually from {}",
                        info.latest_version, info.release_url
                    ))
                },
            )?;
            let sha = select_checksum_url(&info.assets, &asset.name).ok_or_else(|| {
                AppError::validation(format!(
                    "release v{} publishes no SHA-256 checksum for `{}`; refusing unverified update",
                    info.latest_version, asset.name
                ))
            })?;
            (asset.name.clone(), asset.url.clone(), sha, asset.size)
        }
        _ => {
            return Err(AppError::unsupported("unsupported self-update origin"));
        }
    };

    validate_https_update_url(&asset_url, "asset").map_err(map_http_err)?;
    validate_https_update_url(&sha256_url, "sha256").map_err(map_http_err)?;
    if !is_safe_asset_file_name(&asset_name) {
        return Err(AppError::validation(format!(
            "refusing release asset with unsafe filename `{asset_name}`"
        )));
    }
    let minisig_url = select_minisig_url(&info.assets, &sha256_url);
    if let Some(ref sig_u) = minisig_url {
        validate_https_update_url(sig_u, "minisig").map_err(map_http_err)?;
    }

    Ok(UpdateInstallPlan {
        asset_name,
        asset_url,
        sha256_url,
        minisig_url,
        asset_size,
    })
}

// ---------------------------------------------------------------------------------------------
// 12-Hour Persistent Cache + Conditional ETag (`304 Not Modified`) + Rate-Limit Handling
// ---------------------------------------------------------------------------------------------

type UpdateCheckCacheMap = BTreeMap<String, UpdateReleaseInfo>;

/// Outcome of a conditional GitHub Releases HTTP fetch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConditionalReleaseFetch {
    NotModified { etag: Option<String> },
    Fresh(Box<UpdateReleaseInfo>),
}

fn cache_path(paths: &StandardPaths) -> PathBuf {
    paths.state_dir.join(UPDATE_CHECK_CACHE_FILENAME)
}

fn cache_key(repo: &str, channel: UpdateChannel) -> String {
    match channel {
        UpdateChannel::Stable => format!("gui:{}", repo.trim()),
        UpdateChannel::Beta => format!("gui:{}:beta", repo.trim()),
    }
}

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn sanitize_etag(etag: Option<&str>) -> Option<String> {
    etag.map(str::trim)
        .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
        .map(ToOwned::to_owned)
}

fn is_no_update_check_env_set() -> bool {
    std::env::var(CLUSTIVO_NO_UPDATE_CHECK_ENV)
        .ok()
        .is_some_and(|raw| {
            matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"
            )
        })
}

fn read_update_cache_map(path: &Path) -> Option<UpdateCheckCacheMap> {
    let bytes = read_bounded_local_file(path, MAX_UPDATE_CACHE_BYTES).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn load_cached_entry_any_age(
    paths: &StandardPaths,
    repo: &str,
    channel: UpdateChannel,
) -> Option<UpdateReleaseInfo> {
    let store = read_update_cache_map(&cache_path(paths))?;
    store.get(&cache_key(repo, channel)).cloned()
}

fn save_cached_entry(
    paths: &StandardPaths,
    repo: &str,
    channel: UpdateChannel,
    info: &UpdateReleaseInfo,
) -> Result<(), AppError> {
    let path = cache_path(paths);
    let mut store: UpdateCheckCacheMap = read_update_cache_map(&path).unwrap_or_default();
    store.insert(cache_key(repo, channel), info.clone());
    let serialized = serde_json::to_vec_pretty(&store)?;
    write_export_file_atomic(&path, &serialized)
}

/// Best-effort cleanup of orphaned updater staging directories older than 24 hours.
pub fn sweep_stale_update_stage_dirs(paths: &StandardPaths) {
    let staging_root = paths.cache_dir.join("updates");
    let Ok(entries) = std::fs::read_dir(&staging_root) else {
        return;
    };
    let now = SystemTime::now();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !name.starts_with("clustivo-update-") {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_dir() {
            continue;
        }
        let is_stale = meta
            .modified()
            .ok()
            .and_then(|mtime| now.duration_since(mtime).ok())
            .is_some_and(|age| age > STALE_UPDATE_STAGE_MAX_AGE);
        if is_stale {
            drop(std::fs::remove_dir_all(&path));
        }
    }
}

/// Interprets HTTP status, headers, and body from GitHub Releases into [`ConditionalReleaseFetch`].
#[allow(clippy::too_many_arguments)]
pub fn interpret_github_http_response(
    status: u16,
    headers: &[(String, String)],
    body: &str,
    current_version: &str,
    target_triple: &str,
    channel: UpdateChannel,
    prior_etag: Option<&str>,
    now_ms: i64,
) -> Result<ConditionalReleaseFetch, AppError> {
    let header_val = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim())
    };
    let etag = sanitize_etag(header_val("etag"));
    match status {
        304 => Ok(ConditionalReleaseFetch::NotModified {
            etag: etag.or_else(|| sanitize_etag(prior_etag)),
        }),
        200..=299 => {
            let mut info = parse_github_releases_json_for_channel(
                body,
                current_version,
                target_triple,
                channel,
            )?;
            info.etag = etag;
            Ok(ConditionalReleaseFetch::Fresh(Box::new(info)))
        }
        403 | 429 => {
            let remaining = header_val("x-ratelimit-remaining").and_then(|v| v.parse::<u64>().ok());
            let reset_epoch = header_val("x-ratelimit-reset").and_then(|v| v.parse::<i64>().ok());
            let retry_after = header_val("retry-after").and_then(|v| v.parse::<u64>().ok());
            let is_rl = status == 429
                || remaining == Some(0)
                || body.to_ascii_lowercase().contains("rate limit");
            if is_rl {
                let now_secs = now_ms / 1000;
                let wait_secs = retry_after
                    .filter(|s| *s > 0)
                    .or_else(|| reset_epoch.map(|ep| (ep - now_secs).max(1) as u64));
                let wait = match wait_secs {
                    Some(s) if s < 60 => format!("in {s} sec"),
                    Some(s) => format!("in {} min", s.div_ceil(60)),
                    None => "later".to_owned(),
                };
                return Err(AppError::update_check_unavailable(format!(
                    "GitHub release check rate-limited; try again {wait}"
                )));
            }
            Err(AppError::internal(format!(
                "GitHub release check returned HTTP {status}"
            )))
        }
        other => Err(AppError::internal(format!(
            "GitHub release check returned HTTP {other}"
        ))),
    }
}

/// Checks GitHub Releases with 12h atomic caching, `If-None-Match` (`304`), and `CLUSTIVO_NO_UPDATE_CHECK`.
#[allow(clippy::too_many_arguments)]
pub fn check_github_release_cached_with<F>(
    paths: &StandardPaths,
    repo: &str,
    current_version: &str,
    channel: UpdateChannel,
    interval_secs: u64,
    force: bool,
    no_update_check: bool,
    now_ms: i64,
    fetch_fn: F,
) -> Result<UpdateReleaseInfo, AppError>
where
    F: FnOnce(Option<&str>) -> Result<ConditionalReleaseFetch, AppError>,
{
    let interval_ms = i64::try_from(interval_secs.saturating_mul(1000)).unwrap_or(i64::MAX);
    let prior_entry = load_cached_entry_any_age(paths, repo, channel);

    if !force {
        if let Some(mut entry) = prior_entry.clone()
            && strip_v_prefix(&entry.current_version) == strip_v_prefix(current_version)
            && let Some(checked_at) = entry.checked_at_epoch_ms
        {
            let age_ms = now_ms.saturating_sub(checked_at);
            if age_ms >= 0 && age_ms < interval_ms {
                entry.from_cache = true;
                entry.next_check_at_epoch_ms = Some(checked_at.saturating_add(interval_ms));
                return Ok(entry);
            }
        }
        if no_update_check {
            let ver = strip_v_prefix(current_version).to_owned();
            return Ok(UpdateReleaseInfo {
                current_version: ver.clone(),
                latest_version: ver,
                update_available: false,
                channel,
                release_url: format!("https://github.com/{}/releases", repo.trim()),
                ..UpdateReleaseInfo::default()
            });
        }
    }

    let prior_etag = prior_entry
        .as_ref()
        .and_then(|e| sanitize_etag(e.etag.as_deref()));

    let mut result = match fetch_fn(prior_etag.as_deref())? {
        ConditionalReleaseFetch::Fresh(info) => *info,
        ConditionalReleaseFetch::NotModified { etag } => {
            let mut reused = prior_entry.ok_or_else(|| {
                AppError::internal("GitHub returned HTTP 304 without a prior cached entry")
            })?;
            reused.current_version = strip_v_prefix(current_version).to_owned();
            reused.update_available = is_newer_version(current_version, &reused.latest_version);
            if etag.is_some() {
                reused.etag = etag;
            }
            reused
        }
    };

    result.checked_at_epoch_ms = Some(now_ms);
    result.from_cache = false;
    result.next_check_at_epoch_ms = Some(now_ms.saturating_add(interval_ms));
    if let Err(err) = save_cached_entry(paths, repo, channel, &result) {
        tracing::warn!(%err, "failed persisting update check cache");
    }
    Ok(result)
}

fn map_http_err(err: HttpClientError) -> AppError {
    match err {
        HttpClientError::Cancelled => AppError::cancelled(),
        HttpClientError::Tls(detail) => AppError::internal(format!(
            "TLS certificate or handshake error contacting GitHub: {detail}"
        )),
        HttpClientError::HttpStatus {
            status: 403 | 429,
            retry_after_secs,
            ..
        } => {
            let wait = match retry_after_secs {
                Some(s) if s < 60 => format!("; try again in {s} sec"),
                Some(s) => format!("; try again in {} min", s.div_ceil(60)),
                None => "; try again later".to_owned(),
            };
            AppError::update_check_unavailable(format!("GitHub update request rate-limited{wait}"))
        }
        HttpClientError::HttpStatus {
            status: 404, url, ..
        } => AppError::not_found(format!(
            "Release artifact or metadata not found (HTTP 404) at `{url}`"
        )),
        HttpClientError::HttpStatus { status, .. } if (500..=599).contains(&status) => {
            AppError::update_check_unavailable(format!(
                "GitHub Releases temporarily unavailable (HTTP {status}); try again shortly"
            ))
        }
        HttpClientError::HttpStatus { status, url, .. } => AppError::internal(format!(
            "Update request to `{url}` failed with HTTP {status}"
        )),
        other
            if other.is_network_unavailable()
                || matches!(
                    other,
                    HttpClientError::Timeout(_)
                        | HttpClientError::Transport(_)
                        | HttpClientError::DnsResolutionFailed(_)
                ) =>
        {
            AppError::update_check_unavailable(format!(
                "Unable to reach GitHub Releases (offline, proxy, or timeout): {other}"
            ))
        }
        other => AppError::internal(other.to_string()),
    }
}

fn is_retryable_http_status(status: u16) -> bool {
    matches!(status, 408 | 500 | 502 | 503 | 504)
}

fn wait_backoff_cancellable(
    delay: Duration,
    cancel: &CancellationToken,
) -> Result<(), HttpClientError> {
    if delay.is_zero() {
        return if cancel.is_cancelled() {
            Err(HttpClientError::Cancelled)
        } else {
            Ok(())
        };
    }
    let deadline = Instant::now() + delay;
    while Instant::now() < deadline {
        if cancel.is_cancelled() {
            return Err(HttpClientError::Cancelled);
        }
        let step =
            Duration::from_millis(25).min(deadline.saturating_duration_since(Instant::now()));
        std::thread::park_timeout(step);
    }
    if cancel.is_cancelled() {
        Err(HttpClientError::Cancelled)
    } else {
        Ok(())
    }
}

fn retry_delay_for_attempt(
    attempt: usize,
    retry_after_secs: Option<u64>,
    scale_override: Option<Duration>,
) -> Duration {
    if let Some(fixed) = scale_override {
        return fixed;
    }
    let base_ms = RETRY_BACKOFF_MS.get(attempt).copied().unwrap_or(750);
    if let Some(ra) = retry_after_secs {
        Duration::from_secs(ra.min(MAX_RETRY_AFTER_WAIT_SECS)).max(Duration::from_millis(base_ms))
    } else {
        Duration::from_millis(base_ms)
    }
}

fn execute_http_with_retry_opts(
    opts: &HttpRequestOptions,
    cancel: &CancellationToken,
    backoff_override: Option<Duration>,
) -> Result<HttpResponse, HttpClientError> {
    for attempt in 0..=MAX_TRANSIENT_HTTP_RETRIES {
        match http_execute(opts, cancel) {
            Ok(resp)
                if is_retryable_http_status(resp.status)
                    && attempt < MAX_TRANSIENT_HTTP_RETRIES =>
            {
                let delay = retry_delay_for_attempt(
                    attempt,
                    parse_retry_after_secs(&resp.headers),
                    backoff_override,
                );
                wait_backoff_cancellable(delay, cancel)?;
            }
            Ok(resp) => return Ok(resp),
            Err(err) if err.is_transient_retryable() && attempt < MAX_TRANSIENT_HTTP_RETRIES => {
                let ra = match &err {
                    HttpClientError::HttpStatus {
                        retry_after_secs, ..
                    } => *retry_after_secs,
                    _ => None,
                };
                let delay = retry_delay_for_attempt(attempt, ra, backoff_override);
                wait_backoff_cancellable(delay, cancel)?;
            }
            Err(err) => return Err(err),
        }
    }
    unreachable!("loop always returns on final attempt")
}

fn stream_file_with_retry_opts(
    opts: &HttpRequestOptions,
    download_path: &Path,
    asset_name: &str,
    expected_size: Option<u64>,
    cancel: &CancellationToken,
    backoff_override: Option<Duration>,
    on_progress: &mut dyn FnMut(UpdateProgress),
) -> Result<(HttpStreamSummary, String), AppError> {
    for attempt in 0..=MAX_TRANSIENT_HTTP_RETRIES {
        if attempt > 0 {
            drop(std::fs::remove_file(download_path));
        }
        let mut dl_file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(download_path)?;
        let mut writer = HashingProgressWriter {
            inner: &mut dl_file,
            hasher: Sha256Hasher::new(),
            total_bytes: 0,
            expected_size,
            asset_label: asset_name,
            last_emit: None,
            on_progress,
        };
        match http_stream_to_writer(opts, &mut writer, cancel) {
            Ok(summary) => {
                let actual_sha = writer.hasher.finalize_hex();
                dl_file.sync_all()?;
                return Ok((summary, actual_sha));
            }
            Err(err) if err.is_transient_retryable() && attempt < MAX_TRANSIENT_HTTP_RETRIES => {
                drop(dl_file);
                drop(std::fs::remove_file(download_path));
                let ra = match &err {
                    HttpClientError::HttpStatus {
                        retry_after_secs, ..
                    } => *retry_after_secs,
                    _ => None,
                };
                let delay = retry_delay_for_attempt(attempt, ra, backoff_override);
                wait_backoff_cancellable(delay, cancel).map_err(map_http_err)?;
            }
            Err(err) => {
                drop(dl_file);
                drop(std::fs::remove_file(download_path));
                return Err(map_http_err(err));
            }
        }
    }
    unreachable!("loop always returns on final attempt")
}

/// Extracts the validated filename basename from a release asset / checksum URL, stripping any
/// `?query` or `#fragment` suffix (`BUG-03`).
pub fn extract_url_basename(url: &str) -> Result<String, AppError> {
    let trimmed = url.trim();
    let without_frag = trimmed.split('#').next().unwrap_or("");
    let without_query = without_frag.split('?').next().unwrap_or("");
    let cleaned = without_query.trim_end_matches('/');
    let base = cleaned.rsplit('/').next().unwrap_or("").trim();
    if base.is_empty()
        || base == "."
        || base == ".."
        || base.contains('\\')
        || base.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(AppError::validation(format!(
            "invalid checksum manifest URL basename in `{url}`"
        )));
    }
    Ok(base.to_owned())
}

/// Resolves an active HTTP/HTTPS/SOCKS5 proxy URL from `config.network_profiles` for outbound
/// auto-updater requests to `target_url`, honoring `no_proxy` rules and optional Keychain proxy
/// credentials (`BUG-05`).
#[must_use]
pub fn resolve_updater_proxy_url(
    config: &AppConfig,
    target_url: &str,
    keychain: Option<&dyn KeychainBackend>,
) -> Option<String> {
    if config.network_profiles.is_empty() {
        return None;
    }

    // Prefer profiles actively referenced by cluster overrides, then remaining configured profiles.
    let mut ordered: Vec<&NetworkProfile> = Vec::with_capacity(config.network_profiles.len());
    let mut seen_ids = std::collections::HashSet::new();
    for ov in config.cluster_overrides.values() {
        if let Some(pid) = ov.network_profile_id.as_deref()
            && seen_ids.insert(pid)
            && let Some(prof) = config.network_profiles.iter().find(|p| p.id == pid)
        {
            ordered.push(prof);
        }
    }
    for prof in &config.network_profiles {
        if seen_ids.insert(prof.id.as_str()) {
            ordered.push(prof);
        }
    }

    for prof in ordered {
        if !matches!(
            prof.transport,
            NetworkTransport::HttpProxy { .. } | NetworkTransport::Socks5 { .. }
        ) {
            continue;
        }
        let secret_pw = prof.keychain_secret_ref.as_deref().and_then(|key| {
            keychain.and_then(|kc| kc.get_secret(CLUSTIVO_KEYCHAIN_SERVICE, key).ok().flatten())
        });
        if let Ok(resolved) = resolve_network_endpoint(target_url, prof, secret_pw.as_deref(), None)
        {
            if resolved.bypassed_by_no_proxy {
                return None;
            }
            if let Some(uri) = resolved.proxy_uri {
                return Some(uri.to_string().trim_end_matches('/').to_owned());
            }
        }
    }
    None
}

fn fetch_live_github_release(
    repo: &str,
    current_version: &str,
    profile: &PlatformProfile,
    channel: UpdateChannel,
    if_none_match: Option<&str>,
    proxy_url: Option<&str>,
    cancel: &CancellationToken,
) -> Result<ConditionalReleaseFetch, AppError> {
    let url = match channel {
        UpdateChannel::Stable => format!("https://api.github.com/repos/{repo}/releases/latest"),
        UpdateChannel::Beta => format!("https://api.github.com/repos/{repo}/releases?per_page=20"),
    };
    validate_https_update_url(&url, "release API").map_err(map_http_err)?;
    let triple = host_dist_target_triple(profile).ok_or_else(|| {
        AppError::unsupported(format!(
            "unsupported CPU architecture `{}` for self-update",
            profile.arch
        ))
    })?;
    let mut opts = HttpRequestOptions::updater_get(url, GITHUB_API_MAX_BYTES)
        .with_proxy_url(proxy_url.map(str::to_owned));
    opts.timeout = Duration::from_secs(15);
    opts.headers = vec![
        (
            "Accept".to_owned(),
            "application/vnd.github+json".to_owned(),
        ),
        ("X-GitHub-Api-Version".to_owned(), "2022-11-28".to_owned()),
    ];
    if let Some(etag) = sanitize_etag(if_none_match) {
        opts.headers.push(("If-None-Match".to_owned(), etag));
    } else {
        opts.headers
            .push(("Cache-Control".to_owned(), "no-cache".to_owned()));
    }
    let resp = execute_http_with_retry_opts(&opts, cancel, None).map_err(map_http_err)?;
    let body = String::from_utf8_lossy(&resp.body);
    interpret_github_http_response(
        resp.status,
        &resp.headers,
        &body,
        current_version,
        triple,
        channel,
        if_none_match,
        now_epoch_ms(),
    )
}

// ---------------------------------------------------------------------------------------------
// Stateful UpdateEngine (held inside RealCoreBackend)
// ---------------------------------------------------------------------------------------------

struct HashingProgressWriter<'a, W: Write> {
    inner: &'a mut W,
    hasher: Sha256Hasher,
    total_bytes: u64,
    expected_size: Option<u64>,
    asset_label: &'a str,
    last_emit: Option<Instant>,
    on_progress: &'a mut dyn FnMut(UpdateProgress),
}

impl<W: Write> Write for HashingProgressWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.write_all(buf)?;
        self.hasher.update(buf);
        self.total_bytes = self.total_bytes.saturating_add(buf.len() as u64);
        if self
            .last_emit
            .is_none_or(|t| t.elapsed() >= PROGRESS_EMIT_INTERVAL)
        {
            self.last_emit = Some(Instant::now());
            (self.on_progress)(UpdateProgress {
                stage: UpdateStage::Downloading,
                downloaded_bytes: self.total_bytes,
                total_bytes: self.expected_size,
                detail: self.asset_label.to_owned(),
            });
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// RAII cleanup guard for per-download staging directories so cancelled or failed updates never
/// leave orphaned archives or partial files on disk.
struct StageDirGuard {
    dir: Option<PathBuf>,
}

impl StageDirGuard {
    fn new(dir: PathBuf) -> Self {
        Self { dir: Some(dir) }
    }

    fn disarm(&mut self) {
        self.dir = None;
    }
}

impl Drop for StageDirGuard {
    fn drop(&mut self) {
        if let Some(ref dir) = self.dir {
            drop(std::fs::remove_dir_all(dir));
        }
    }
}

/// Evaluates a parsed macOS `.app` bundle signature against available local keychain signing
/// identities and returns any user-facing `F-17.5` TCC/Gatekeeper signing warning.
#[must_use]
pub fn evaluate_macos_signing_warning(
    sig: &MacosCodeSignature,
    available_local_identities: &[(String, String)],
) -> Option<String> {
    match &sig.kind {
        MacosSigningKind::AppleDeveloperId { .. } | MacosSigningKind::OtherSigned { .. } => None,
        MacosSigningKind::Unsigned => Some(
            "Current macOS app bundle is unsigned; Gatekeeper or TCC permissions may prompt after updates."
                .to_owned(),
        ),
        MacosSigningKind::AdHoc => Some(
            "Current macOS app bundle is ad-hoc signed; macOS Keychain and TCC permissions may re-prompt after updates unless signed with a persistent certificate."
                .to_owned(),
        ),
        MacosSigningKind::LocalPersistentCert {
            common_name,
            sha1_fingerprint,
        } => {
            let has_identity = available_local_identities.iter().any(|(sha1, cn)| {
                sha1_fingerprint
                    .as_deref()
                    .is_some_and(|fp| sha1.eq_ignore_ascii_case(fp))
                    || cn == common_name
            });
            if has_identity {
                None
            } else {
                Some(format!(
                    "Local code-signing certificate `{common_name}` was not found in the login keychain; macOS Keychain or TCC permissions may prompt again after update."
                ))
            }
        }
    }
}

/// Inspects `bundle_path` using `ops` and produces any `F-17.5` signing warning string.
#[must_use]
pub fn inspect_macos_signing_warning_with(
    bundle_path: &Path,
    ops: &dyn MacosSigningOps,
) -> Option<String> {
    let sig = inspect_app_bundle_signature(bundle_path, ops).ok()?;
    let identities = if matches!(sig.kind, MacosSigningKind::LocalPersistentCert { .. }) {
        ops.find_local_signing_identities().unwrap_or_default()
    } else {
        Vec::new()
    };
    evaluate_macos_signing_warning(&sig, &identities)
}

fn detect_initial_signing_warning(origin: &InstallOrigin) -> Option<String> {
    let InstallOrigin::MacAppBundle { bundle_path, .. } = origin else {
        return None;
    };
    if !cfg!(target_os = "macos") {
        return None;
    }
    let path = Path::new(bundle_path);
    if !path.exists() {
        return None;
    }
    inspect_macos_signing_warning_with(path, &SystemMacosSigningOps)
}

#[derive(Default)]
struct UpdaterRuntimeState {
    last_release: Option<UpdateReleaseInfo>,
    staged_handoff_path: Option<PathBuf>,
    last_auto_attempt: Option<Instant>,
    last_checked_epoch_ms: Option<i64>,
    next_check_epoch_ms: Option<i64>,
    signing_warning: Option<String>,
    next_download_token_id: u64,
    active_download_cancel: Option<(u64, CancellationToken)>,
    override_minisign_pubkey: Option<MinisignPublicKey>,
    disable_compiled_minisign_pubkeys: bool,
}

/// Thread-safe auto-updater engine composed inside [`crate::RealCoreBackend`].
pub struct UpdateEngine {
    repo: String,
    origin: InstallOrigin,
    inner: RwLock<UpdaterRuntimeState>,
}

impl UpdateEngine {
    /// Installs a test-only Minisign verifying key override for deterministic staging tests.
    pub fn set_test_minisign_pubkey(&self, pubkey: Option<MinisignPublicKey>) {
        if let Ok(mut guard) = self.inner.write() {
            guard.override_minisign_pubkey = pubkey;
        }
    }

    /// Simulates a build compiled without any release Minisign public key in integration tests.
    #[doc(hidden)]
    pub fn set_test_no_minisign_pubkeys(&self, disabled: bool) {
        if let Ok(mut guard) = self.inner.write() {
            guard.disable_compiled_minisign_pubkeys = disabled;
        }
    }

    fn effective_minisign_pubkeys(
        &self,
    ) -> Result<(Option<MinisignPublicKey>, Vec<MinisignPublicKey>), AppError> {
        if let Ok(guard) = self.inner.read() {
            if let Some(pk) = guard.override_minisign_pubkey.clone() {
                return Ok((Some(pk), Vec::new()));
            }
            if guard.disable_compiled_minisign_pubkeys {
                return Ok((None, Vec::new()));
            }
        }
        let compiled = compiled_release_minisign_public_keys()?;
        Ok((None, compiled))
    }
    /// Creates an updater engine targeting `era-oss/clustivo` and detecting the current install origin.
    #[must_use]
    pub fn new(profile: &PlatformProfile) -> Self {
        let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("clustivo"));
        let origin = detect_install_origin(&exe, profile);
        let signing_warning = detect_initial_signing_warning(&origin);
        Self::with_origin_and_signing_warning(origin, signing_warning)
    }

    /// Creates an updater engine with an explicit [`InstallOrigin`] and optional macOS `F-17.5`
    /// signing warning (useful for cross-OS diagnostics and deterministic tests).
    #[must_use]
    pub fn with_origin_and_signing_warning(
        origin: InstallOrigin,
        signing_warning: Option<String>,
    ) -> Self {
        Self {
            repo: DEFAULT_UPDATE_REPO.to_owned(),
            origin,
            inner: RwLock::new(UpdaterRuntimeState {
                signing_warning,
                ..UpdaterRuntimeState::default()
            }),
        }
    }

    #[must_use]
    pub fn origin(&self) -> InstallOrigin {
        self.origin.clone()
    }

    /// Returns any currently recorded macOS `F-17.5` code-signing warning.
    #[must_use]
    pub fn signing_warning(&self) -> Option<String> {
        self.inner
            .read()
            .ok()
            .and_then(|g| g.signing_warning.clone())
    }

    /// Updates the cached macOS `F-17.5` signing warning.
    pub fn set_signing_warning(&self, warning: Option<String>) {
        if let Ok(mut guard) = self.inner.write() {
            guard.signing_warning = warning;
        }
    }

    /// Builds a complete [`UpdateStatusSnapshot`] combining `state`, detected [`InstallOrigin`],
    /// 12-hour check schedule timestamps, and any macOS `F-17.5` `signing_warning`.
    #[must_use]
    pub fn status_snapshot(&self, state: UpdateState) -> UpdateStatusSnapshot {
        let (cached_last, cached_next, signing_warning) = self
            .inner
            .read()
            .map(|g| {
                (
                    g.last_checked_epoch_ms,
                    g.next_check_epoch_ms,
                    g.signing_warning.clone(),
                )
            })
            .unwrap_or((None, None, None));
        let mut snap = UpdateStatusSnapshot::from_state_and_origin(
            state,
            self.origin.clone(),
            signing_warning,
        );
        if snap.last_checked_epoch_ms.is_none() {
            snap.last_checked_epoch_ms = cached_last;
        }
        if snap.next_check_epoch_ms.is_none() {
            snap.next_check_epoch_ms = cached_next;
        }
        snap
    }

    /// Registers and returns a generation-tagged child [`CancellationToken`] for an active
    /// download so [`CoreCommand::CancelUpdate`] can abort it cleanly and an older download's
    /// cleanup can never clobber a newer download's token (`CONC-17`).
    #[must_use]
    pub fn begin_download_cancel_token(
        &self,
        parent: &CancellationToken,
    ) -> (u64, CancellationToken) {
        let child = parent.child_token();
        let mut token_id = 1_u64;
        if let Ok(mut guard) = self.inner.write() {
            guard.next_download_token_id = guard.next_download_token_id.wrapping_add(1).max(1);
            token_id = guard.next_download_token_id;
            if let Some((_, prev)) = guard
                .active_download_cancel
                .replace((token_id, child.clone()))
            {
                prev.cancel();
            }
        }
        (token_id, child)
    }

    /// Clears the active download [`CancellationToken`] ONLY when `token_id` matches the
    /// currently registered generation (`CONC-17`).
    pub fn clear_download_cancel_token(&self, token_id: u64) {
        if let Ok(mut guard) = self.inner.write()
            && matches!(guard.active_download_cancel, Some((id, _)) if id == token_id)
        {
            guard.active_download_cancel = None;
        }
    }

    /// Cancels any active updater download and transitions back to `Available` (if a non-skipped
    /// release is cached) or `Idle` (`F-17.6`).
    #[must_use]
    pub fn cancel_active_update(&self, settings: &UpdateSettings) -> UpdateState {
        let last_release = if let Ok(mut guard) = self.inner.write() {
            if let Some((_, tok)) = guard.active_download_cancel.take() {
                tok.cancel();
            }
            guard.last_release.clone()
        } else {
            None
        };
        match last_release {
            Some(info) => self.restored_state_after_cancel(info, settings),
            None => UpdateState::Idle,
        }
    }

    /// Seeds a cached release info (used by unit/integration tests verifying cancellation & snapshot state).
    pub fn seed_cached_release(&self, info: UpdateReleaseInfo) {
        if let Ok(mut guard) = self.inner.write() {
            guard.last_checked_epoch_ms = info.checked_at_epoch_ms;
            guard.next_check_epoch_ms = info.next_check_at_epoch_ms;
            guard.last_release = Some(info);
        }
    }

    /// Applies an [`UpdateSettings`] change safely:
    /// - If `channel` changed (`Stable <-> Beta`), cancels any active download for the previous
    ///   channel, invalidates the cached release from the previous channel, and returns
    ///   `Some(UpdateState::Idle)` so the caller can emit the reset state (or trigger a check).
    /// - If `skipped_version` changed, re-evaluates any cached release for the active channel.
    /// - If only `auto_check` or `check_interval_hours` changed, preserves any active download,
    ///   `UpToDate`, or `StagedReady` state without interrupting transfers (`Some` only when a
    ///   cached release matches and no download is active, or `None` to leave current state).
    #[must_use]
    pub fn apply_settings_update(
        &self,
        prev: &UpdateSettings,
        next: &UpdateSettings,
    ) -> Option<UpdateState> {
        if prev.channel != next.channel {
            if let Ok(mut guard) = self.inner.write() {
                if let Some((_, tok)) = guard.active_download_cancel.take() {
                    tok.cancel();
                }
                guard.last_release = None;
                guard.last_auto_attempt = None;
                guard.staged_handoff_path = None;
            }
            return Some(UpdateState::Idle);
        }
        if prev.skipped_version != next.skipped_version {
            return Some(self.state_after_skip_change(next));
        }
        None
    }

    /// Recomputes the [`UpdateState`] after `skipped_version` is set or cleared, restoring
    /// `Available(info)` when the user clears a skipped version and preserving
    /// `ExternallyManaged` installs.
    #[must_use]
    pub fn state_after_skip_change(&self, settings: &UpdateSettings) -> UpdateState {
        let last_release = self
            .inner
            .read()
            .ok()
            .and_then(|g| g.last_release.clone())
            .filter(|rel| rel.channel == settings.channel);
        match last_release {
            Some(info) => self.state_from_release(info, settings),
            None => {
                if !self.origin.is_self_updatable() {
                    UpdateState::ExternallyManaged {
                        origin: self.origin.clone(),
                        release: None,
                    }
                } else {
                    UpdateState::Idle
                }
            }
        }
    }

    fn restored_state_after_cancel(
        &self,
        info: UpdateReleaseInfo,
        settings: &UpdateSettings,
    ) -> UpdateState {
        if info.channel != settings.channel {
            return UpdateState::Idle;
        }
        if !self.origin.is_self_updatable() {
            UpdateState::ExternallyManaged {
                origin: self.origin.clone(),
                release: Some(Box::new(info)),
            }
        } else if info.update_available && !settings.is_version_skipped(&info.latest_version) {
            UpdateState::Available(Box::new(info))
        } else {
            UpdateState::UpToDate {
                current_version: info.current_version,
                checked_at_epoch_ms: info.checked_at_epoch_ms,
                from_cache: info.from_cache,
            }
        }
    }

    /// Runs a rate-limited, ETag-cached GitHub Releases check (or forced refresh).
    pub fn check_for_updates(
        &self,
        paths: &StandardPaths,
        profile: &PlatformProfile,
        settings: &UpdateSettings,
        force: bool,
        cancel: &CancellationToken,
    ) -> Result<UpdateState, AppError> {
        self.check_for_updates_with_proxy(paths, profile, settings, force, None, cancel)
    }

    /// Runs a rate-limited, ETag-cached GitHub Releases check routing through an optional
    /// corporate `NetworkProfile` proxy URL (`BUG-05`).
    pub fn check_for_updates_with_proxy(
        &self,
        paths: &StandardPaths,
        profile: &PlatformProfile,
        settings: &UpdateSettings,
        force: bool,
        proxy_url: Option<&str>,
        cancel: &CancellationToken,
    ) -> Result<UpdateState, AppError> {
        let current_ver = env!("CARGO_PKG_VERSION");

        // Zero-telemetry opt-out and automatic offline retry throttling (T3-30)
        if !force {
            if !settings.auto_check || is_no_update_check_env_set() {
                return Ok(UpdateState::Idle);
            }
            if let Ok(guard) = self.inner.read()
                && let Some(prev) = guard.last_auto_attempt
            {
                if prev.elapsed() < Duration::from_secs(settings.check_interval_secs())
                    && let Some(rel) = &guard.last_release
                    && rel.channel == settings.channel
                {
                    return Ok(self.state_from_release(rel.clone(), settings));
                }
                if guard.last_release.is_none() && prev.elapsed() < OFFLINE_AUTO_CHECK_BACKOFF {
                    return Ok(UpdateState::Unavailable {
                        reason: "Update check throttled after recent offline attempt (30-minute backoff)"
                            .to_owned(),
                    });
                }
            }
            if let Ok(mut guard) = self.inner.write() {
                guard.last_auto_attempt = Some(Instant::now());
            }
        }

        let res = check_github_release_cached_with(
            paths,
            &self.repo,
            current_ver,
            settings.channel,
            settings.check_interval_secs(),
            force,
            is_no_update_check_env_set(),
            now_epoch_ms(),
            |prior_etag| {
                fetch_live_github_release(
                    &self.repo,
                    current_ver,
                    profile,
                    settings.channel,
                    prior_etag,
                    proxy_url,
                    cancel,
                )
            },
        );

        match res {
            Ok(info) => {
                let interval_ms =
                    i64::try_from(settings.check_interval_secs().saturating_mul(1000))
                        .unwrap_or(i64::MAX);
                let next_ms = info.next_check_at_epoch_ms.or_else(|| {
                    info.checked_at_epoch_ms
                        .map(|ts| ts.saturating_add(interval_ms))
                });
                if let Ok(mut guard) = self.inner.write() {
                    guard.last_checked_epoch_ms = info.checked_at_epoch_ms;
                    guard.next_check_epoch_ms = next_ms;
                    guard.last_release = Some(info.clone());
                }
                Ok(self.state_from_release(info, settings))
            }
            Err(err) if err.kind == clustivo_types::ErrorKind::UpdateCheckUnavailable => {
                tracing::debug!(%err, "update check unavailable (offline or rate-limited)");
                Ok(UpdateState::Unavailable {
                    reason: err.message,
                })
            }
            Err(err) => Err(err),
        }
    }

    fn state_from_release(
        &self,
        info: UpdateReleaseInfo,
        settings: &UpdateSettings,
    ) -> UpdateState {
        if !self.origin.is_self_updatable() {
            return UpdateState::ExternallyManaged {
                origin: self.origin.clone(),
                release: Some(Box::new(info)),
            };
        }
        if info.update_available && !settings.is_version_skipped(&info.latest_version) {
            UpdateState::Available(Box::new(info))
        } else {
            UpdateState::UpToDate {
                current_version: info.current_version,
                checked_at_epoch_ms: info.checked_at_epoch_ms,
                from_cache: info.from_cache,
            }
        }
    }

    /// Downloads, cryptographically verifies, extracts, smoke-probes, and stages the update.
    pub fn download_and_stage(
        &self,
        paths: &StandardPaths,
        profile: &PlatformProfile,
        cancel: &CancellationToken,
        on_progress: &mut dyn FnMut(UpdateProgress),
    ) -> Result<UpdateState, AppError> {
        self.download_and_stage_with_proxy(paths, profile, None, cancel, on_progress)
    }

    /// Downloads, cryptographically verifies, extracts, smoke-probes, and stages the update,
    /// routing outbound HTTP requests through an optional corporate `NetworkProfile` proxy URL
    /// (`BUG-03`, `BUG-04`, `BUG-05`).
    pub fn download_and_stage_with_proxy(
        &self,
        paths: &StandardPaths,
        profile: &PlatformProfile,
        proxy_url: Option<&str>,
        cancel: &CancellationToken,
        on_progress: &mut dyn FnMut(UpdateProgress),
    ) -> Result<UpdateState, AppError> {
        if !self.origin.is_self_updatable() {
            let rel = self.inner.read().ok().and_then(|g| g.last_release.clone());
            return Ok(UpdateState::ExternallyManaged {
                origin: self.origin.clone(),
                release: rel.map(Box::new),
            });
        }
        let info = self
            .inner
            .read()
            .ok()
            .and_then(|g| g.last_release.clone())
            .ok_or_else(|| {
                AppError::validation("no cached update release found; run CheckForUpdates first")
            })?;
        let triple = host_dist_target_triple(profile).ok_or_else(|| {
            AppError::unsupported(format!("unsupported CPU architecture `{}`", profile.arch))
        })?;
        let plan = plan_update_install(&info, &self.origin, triple)?;

        if let InstallOrigin::HomebrewFormula {
            formula,
            relaunch_exe,
        } = &self.origin
        {
            on_progress(UpdateProgress::stage(
                UpdateStage::Installing,
                format!("brew upgrade --formula {formula}"),
            ));
            let brew = [
                "/opt/homebrew/bin/brew",
                "/usr/local/bin/brew",
                "/home/linuxbrew/.linuxbrew/bin/brew",
            ]
            .into_iter()
            .find(|p| Path::new(p).is_file())
            .unwrap_or("brew");
            run_cancellable_blocking_command(
                brew,
                &["upgrade", "--formula", formula.as_str()],
                cancel,
                "brew upgrade",
            )?;
            let target_exe = PathBuf::from(relaunch_exe);
            let staged_bin = if target_exe.is_file() {
                target_exe.clone()
            } else {
                std::env::current_exe().unwrap_or_else(|_| target_exe.clone())
            };
            let manifest = stage_and_verify_update(&StageUpdateRequest {
                state_dir: paths.state_dir.clone(),
                previous_version: info.current_version.clone(),
                target_version: info.latest_version.clone(),
                sha256_verified: String::new(),
                origin: self.origin.clone(),
                staged_binary: staged_bin,
                target_binary: target_exe.clone(),
                relaunch_target: Some(target_exe),
                relaunch_args: vec!["--post-update-handoff".to_owned()],
                pending_msi: None,
                pending_dmg: None,
                macos_app_bundle: None,
                run_smoke_probe: false,
                already_swapped: true,
            })?;
            let mpath = handoff_manifest_path(&paths.state_dir);
            if let Ok(mut guard) = self.inner.write() {
                guard.staged_handoff_path = Some(mpath.clone());
            }
            on_progress(UpdateProgress::stage(
                UpdateStage::Completed,
                format!(
                    "v{} -> v{}",
                    manifest.previous_version, manifest.target_version
                ),
            ));
            return Ok(UpdateState::StagedReady {
                target_version: manifest.target_version,
                handoff_path: mpath.to_string_lossy().into_owned(),
                sha256_verified: String::new(),
                restart_required: true,
            });
        }

        // Fail closed when no release Minisign public key is compiled into this build (`SEC-04`).
        let (override_pk, compiled_pks) = self.effective_minisign_pubkeys()?;
        if override_pk.is_none() && compiled_pks.is_empty() {
            return Err(AppError::validation(
                "This build has no compiled release signing key; download updates manually from GitHub Releases",
            ));
        }

        on_progress(UpdateProgress::stage(
            UpdateStage::Verifying,
            format!("Fetching checksum manifest for {}", plan.asset_name),
        ));

        let checksum_filename = extract_url_basename(&plan.sha256_url)?;
        let expected_tag = format!("v{}", strip_v_prefix(&info.latest_version));

        self.download_and_stage_plan(
            paths,
            profile,
            &info,
            &plan,
            &checksum_filename,
            &expected_tag,
            proxy_url,
            None,
            cancel,
            on_progress,
            |url, max_bytes, proxy| {
                HttpRequestOptions::updater_get(url, max_bytes)
                    .with_proxy_url(proxy.map(str::to_owned))
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn download_and_stage_plan<B>(
        &self,
        paths: &StandardPaths,
        profile: &PlatformProfile,
        info: &UpdateReleaseInfo,
        plan: &UpdateInstallPlan,
        checksum_filename: &str,
        expected_tag: &str,
        proxy_url: Option<&str>,
        backoff_override: Option<Duration>,
        cancel: &CancellationToken,
        on_progress: &mut dyn FnMut(UpdateProgress),
        build_http_opts: B,
    ) -> Result<UpdateState, AppError>
    where
        B: Fn(&str, u64, Option<&str>) -> HttpRequestOptions,
    {
        let (override_pk, compiled_pks) = self.effective_minisign_pubkeys()?;
        if override_pk.is_none() && compiled_pks.is_empty() {
            return Err(AppError::validation(
                "This build has no compiled release signing key; download updates manually from GitHub Releases",
            ));
        }

        let sha_opts = build_http_opts(&plan.sha256_url, CHECKSUM_DOC_MAX_BYTES, proxy_url);
        let sha_resp = execute_http_with_retry_opts(&sha_opts, cancel, backoff_override)
            .map_err(map_http_err)?;
        if !(200..300).contains(&sha_resp.status) {
            return Err(AppError::internal(format!(
                "checksum manifest fetch returned HTTP {}",
                sha_resp.status
            )));
        }
        let sha_text = String::from_utf8_lossy(&sha_resp.body);
        let expected_sha = parse_sha256_checksum(&sha_text, &plan.asset_name).ok_or_else(|| {
            AppError::validation(format!(
                "checksum document missing valid SHA-256 digest for `{}`",
                plan.asset_name
            ))
        })?;

        // Fail-closed Minisign verification over dynamic checksum manifest with release-tag binding
        // (`BUG-03`, `BUG-04`).
        let sig_url = plan.minisig_url.as_deref().ok_or_else(|| {
            AppError::validation(format!(
                "release v{} publishes no paired `.minisig` signature for `{}`; refusing unverified update",
                info.latest_version, plan.asset_name
            ))
        })?;
        let sig_opts = build_http_opts(sig_url, MINISIG_DOC_MAX_BYTES, proxy_url);
        let sig_resp = execute_http_with_retry_opts(&sig_opts, cancel, backoff_override)
            .map_err(map_http_err)?;
        if !(200..300).contains(&sig_resp.status) {
            return Err(AppError::validation(format!(
                "Minisign signature fetch returned HTTP {}",
                sig_resp.status
            )));
        }
        let sig_text = String::from_utf8(sig_resp.body)
            .map_err(|e| AppError::validation(format!("invalid UTF-8 in .minisig: {e}")))?;
        if let Some(pk) = override_pk {
            verify_checksum_manifest_minisig_with_keys(
                &sha_resp.body,
                &sig_text,
                checksum_filename,
                Some(expected_tag),
                &[pk],
            )?;
        } else {
            verify_checksum_manifest_minisig_with_tag(
                &sha_resp.body,
                &sig_text,
                checksum_filename,
                Some(expected_tag),
                None,
            )?;
        }

        if plan.asset_name.is_empty()
            || plan.asset_name.contains('/')
            || plan.asset_name.contains('\\')
            || plan.asset_name.contains("..")
            || plan.asset_name.chars().any(char::is_control)
        {
            return Err(AppError::validation(format!(
                "invalid release asset filename `{}`",
                plan.asset_name
            )));
        }

        let staging_root = paths.cache_dir.join("updates");
        ensure_private_dir(&staging_root)?;
        // Compressed archives & macOS `.dmg` bundles expand ~3-4x on disk across staging,
        // `$TMPDIR`, and `/Applications`; require 4x headroom for archives/DMGs and 2x otherwise.
        let lower_asset = plan.asset_name.to_ascii_lowercase();
        let multiplier = if lower_asset.ends_with(".dmg")
            || lower_asset.ends_with(".tar.gz")
            || lower_asset.ends_with(".tar.xz")
            || lower_asset.ends_with(".zip")
        {
            4u64
        } else {
            2u64
        };
        let required_bytes = plan.asset_size.unwrap_or(0).saturating_mul(multiplier);
        let _ = check_free_disk_space_for_update(&staging_root, required_bytes)?;
        let temp_dir = std::env::temp_dir();
        if temp_dir != staging_root && temp_dir.exists() {
            let _ = check_free_disk_space_for_update(&temp_dir, required_bytes)?;
        }
        if let InstallOrigin::MacAppBundle {
            ref bundle_path, ..
        } = self.origin
            && let Some(parent) = Path::new(bundle_path).parent()
            && !parent.as_os_str().is_empty()
            && parent != staging_root
            && parent != temp_dir
            && parent.exists()
        {
            let _ = check_free_disk_space_for_update(parent, required_bytes)?;
        }
        let stage_dir = create_unique_private_stage_dir(&staging_root)?;
        let mut stage_guard = StageDirGuard::new(stage_dir.clone());
        let download_path = stage_dir.join(&plan.asset_name);

        on_progress(UpdateProgress {
            stage: UpdateStage::Downloading,
            downloaded_bytes: 0,
            total_bytes: plan.asset_size,
            detail: plan.asset_name.clone(),
        });

        let mut dl_opts =
            build_http_opts(&plan.asset_url, MAX_SELF_UPDATE_DOWNLOAD_BYTES, proxy_url);
        dl_opts.timeout = DOWNLOAD_TIMEOUT;
        let (summary, actual_sha) = stream_file_with_retry_opts(
            &dl_opts,
            &download_path,
            &plan.asset_name,
            plan.asset_size,
            cancel,
            backoff_override,
            on_progress,
        )?;

        on_progress(UpdateProgress {
            stage: UpdateStage::Verifying,
            downloaded_bytes: summary.bytes_written,
            total_bytes: Some(summary.bytes_written),
            detail: format!("SHA-256 {expected_sha}"),
        });
        verify_download(
            &plan.asset_name,
            summary.bytes_written,
            &actual_sha,
            plan.asset_size,
            &expected_sha,
        )?;

        let target_exe = resolve_update_target_binary(&self.origin);
        let (staged_binary, handoff_sha256, pending_msi, pending_dmg, macos_bundle, run_smoke) =
            match &self.origin {
                InstallOrigin::StandaloneBinary { .. } => {
                    let extracted = stage_dir.join(if cfg!(windows) {
                        "clustivo.exe"
                    } else {
                        "clustivo"
                    });
                    extract_binary_from_archive_file_to_path(
                        &download_path,
                        &plan.asset_name,
                        "clustivo",
                        &extracted,
                    )?;
                    verify_standalone_binary_magic(&extracted, profile.os, &plan.asset_name)?;
                    // T3-03: Persist the SHA-256 of the EXTRACTED binary (not the outer archive)
                    // so trampoline pre-swap verification matches `staged_binary`.
                    let extracted_sha = sha256_file(&extracted)?;
                    (extracted, extracted_sha, None, None, None, true)
                }
                InstallOrigin::LinuxAppImage { .. } => {
                    let head = read_file_head(&download_path, 4)?;
                    if !is_elf_payload(&head) {
                        return Err(AppError::validation(format!(
                            "verified asset `{}` is not an ELF AppImage",
                            plan.asset_name
                        )));
                    }
                    (
                        download_path.clone(),
                        expected_sha.clone(),
                        None,
                        None,
                        None,
                        true,
                    )
                }
                InstallOrigin::WindowsInstaller { .. } => {
                    let head = read_file_head(&download_path, 8)?;
                    if !is_msi_payload(&head) {
                        return Err(AppError::validation(format!(
                            "verified asset `{}` is not a Windows MSI package",
                            plan.asset_name
                        )));
                    }
                    // T3-04: Copy target_exe into stage_dir so the trampoline never self-locks
                    // the live `Program Files` binary while msiexec upgrades it.
                    let trampoline_copy =
                        clustivo_platform::updater::trampoline::stage_trampoline_copy(
                            &target_exe,
                            &stage_dir,
                        )?;
                    (
                        trampoline_copy,
                        expected_sha.clone(),
                        Some(download_path.clone()),
                        None,
                        None,
                        false,
                    )
                }
                InstallOrigin::MacAppBundle { bundle_path, .. } => {
                    // Stage a detached trampoline copy outside the `.app` bundle being replaced so
                    // the trampoline never executes from inside the bundle directory being moved.
                    // Fail closed if the copy cannot be staged rather than silently running from
                    // inside the live `.app` bundle.
                    let trampoline_bin =
                        clustivo_platform::updater::trampoline::stage_trampoline_copy(
                            &target_exe,
                            &stage_dir,
                        )?;
                    (
                        trampoline_bin,
                        expected_sha.clone(),
                        None,
                        Some(download_path.clone()),
                        Some(PathBuf::from(bundle_path)),
                        false,
                    )
                }
                other => {
                    return Err(AppError::unsupported(format!(
                        "in-app staging is unsupported for install origin `{}`",
                        other.method_label()
                    )));
                }
            };

        on_progress(UpdateProgress::stage(
            UpdateStage::Finalizing,
            "Writing atomic update handoff manifest",
        ));

        let manifest = stage_and_verify_update(&StageUpdateRequest {
            state_dir: paths.state_dir.clone(),
            previous_version: info.current_version.clone(),
            target_version: info.latest_version.clone(),
            sha256_verified: handoff_sha256.clone(),
            origin: self.origin.clone(),
            staged_binary,
            target_binary: target_exe.clone(),
            relaunch_target: macos_bundle.clone().or(Some(target_exe)),
            relaunch_args: vec!["--post-update-handoff".to_owned()],
            pending_msi,
            pending_dmg,
            macos_app_bundle: macos_bundle,
            run_smoke_probe: run_smoke,
            already_swapped: false,
        })?;
        // Staging committed to `update_handoff.json`; disarm RAII cleanup so trampoline owns it.
        stage_guard.disarm();
        let mpath = handoff_manifest_path(&paths.state_dir);
        if let Ok(mut guard) = self.inner.write() {
            guard.staged_handoff_path = Some(mpath.clone());
        }

        on_progress(UpdateProgress {
            stage: UpdateStage::Completed,
            downloaded_bytes: summary.bytes_written,
            total_bytes: Some(summary.bytes_written),
            detail: format!(
                "v{} -> v{}",
                manifest.previous_version, manifest.target_version
            ),
        });

        Ok(UpdateState::StagedReady {
            target_version: manifest.target_version,
            handoff_path: mpath.to_string_lossy().into_owned(),
            sha256_verified: handoff_sha256,
            restart_required: true,
        })
    }

    /// Validates that a staged update handoff manifest and all referenced payloads
    /// (`staged_binary`, optional `pending_dmg`, optional `pending_msi`) exist as non-empty
    /// regular files and are in [`RollbackState::PendingSwap`] before stopping the daemon or
    /// quitting the GUI.
    pub fn validate_staged_update(
        &self,
        paths: &StandardPaths,
    ) -> Result<(PathBuf, UpdateHandoffManifest), AppError> {
        let mpath = self
            .inner
            .read()
            .ok()
            .and_then(|g| g.staged_handoff_path.clone())
            .unwrap_or_else(|| handoff_manifest_path(&paths.state_dir));
        let manifest = read_handoff_manifest(&mpath)?.ok_or_else(|| {
            AppError::not_found(format!(
                "no staged update handoff manifest at `{}`",
                mpath.display()
            ))
        })?;
        if manifest.state != RollbackState::PendingSwap {
            return Err(AppError::validation(format!(
                "staged update manifest is in state {:?}, expected PendingSwap",
                manifest.state
            )));
        }
        verify_non_empty_regular_artifact(Path::new(&manifest.staged_binary), "staged_binary")?;
        if let Some(ref dmg) = manifest.pending_dmg {
            verify_non_empty_regular_artifact(Path::new(dmg), "pending_dmg")?;
        }
        if let Some(ref msi) = manifest.pending_msi {
            verify_non_empty_regular_artifact(Path::new(msi), "pending_msi")?;
        }
        Ok((mpath, manifest))
    }

    /// Refreshes `parent_pid` to the current process, persists the updated manifest atomically,
    /// spawns the detached pure-Rust trampoline, and returns the manifest path plus any K8s
    /// active-session warning string.
    pub fn apply_staged_update(
        &self,
        paths: &StandardPaths,
        active_terminals: usize,
        active_port_forwards: usize,
    ) -> Result<(String, Option<String>), AppError> {
        let (mpath, mut manifest) = self.validate_staged_update(paths)?;
        // Refresh `parent_pid` so a user who staged in an earlier session and clicked Restart
        // after reopening always has the trampoline wait for the ACTUAL exiting GUI process.
        manifest.parent_pid = std::process::id();
        manifest.updated_at_ms = crate::real_helpers::current_epoch_ms();
        manifest.failure_reason = None;
        write_handoff_manifest_atomic(&mpath, &manifest)?;

        spawn_staged_update_trampoline(&mpath, Path::new(&manifest.staged_binary))?;
        let warning = build_active_sessions_warning(active_terminals, active_port_forwards);
        Ok((mpath.to_string_lossy().into_owned(), warning))
    }
}

fn verify_non_empty_regular_artifact(path: &Path, role: &str) -> Result<(), AppError> {
    let meta = std::fs::symlink_metadata(path).map_err(|err| {
        AppError::validation(format!(
            "staged update {role} `{}` unavailable: {err}",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(AppError::validation(format!(
            "refusing non-regular or symlinked {role} `{}`",
            path.display()
        )));
    }
    if meta.len() == 0 {
        return Err(AppError::validation(format!(
            "staged update {role} `{}` is empty",
            path.display()
        )));
    }
    Ok(())
}

/// Runs a blocking external upgrade command (such as `brew upgrade`) while polling
/// `cancel.is_cancelled()` so cancelling an active update terminates and reaps the child
/// promptly (`CONC-17`).
pub(crate) fn run_cancellable_blocking_command(
    program: &str,
    args: &[&str],
    cancel: &CancellationToken,
    label: &str,
) -> Result<(), AppError> {
    use std::io::Read as _;
    use std::process::Stdio;

    if cancel.is_cancelled() {
        return Err(AppError::cancelled());
    }

    let mut child = clustivo_platform::std_command_no_window(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| AppError::internal(format!("failed running `{program}`: {e}")))?;

    let stderr_handle = child.stderr.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let mut chunk = [0_u8; 4096];
            while buf.len() < 64 * 1024 {
                match pipe.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let take = n.min(64 * 1024 - buf.len());
                        buf.extend_from_slice(&chunk[..take]);
                    }
                }
            }
            buf
        })
    });

    let status = loop {
        if cancel.is_cancelled() {
            drop(child.kill());
            drop(child.wait());
            if let Some(h) = stderr_handle {
                drop(h.join());
            }
            return Err(AppError::cancelled());
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => std::thread::park_timeout(Duration::from_millis(25)),
            Err(err) => {
                drop(child.kill());
                drop(child.wait());
                if let Some(h) = stderr_handle {
                    drop(h.join());
                }
                return Err(AppError::internal(format!(
                    "failed waiting on `{program}`: {err}"
                )));
            }
        }
    };

    let stderr_bytes = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    if !status.success() {
        return Err(AppError::internal(format!(
            "{label} failed: {}",
            String::from_utf8_lossy(&stderr_bytes).trim()
        )));
    }
    Ok(())
}

/// Verifies that an extracted standalone executable matches the target OS native binary magic
/// (ELF on Linux, Mach-O on macOS, PE/MZ on Windows).
fn verify_standalone_binary_magic(
    extracted: &Path,
    os: OsKind,
    asset_name: &str,
) -> Result<(), AppError> {
    let head = read_file_head(extracted, 4)?;
    let valid = match os {
        OsKind::Linux => is_elf_payload(&head),
        OsKind::MacOs => is_macho_payload(&head),
        OsKind::Windows => is_pe_payload(&head),
        OsKind::Other => !head.is_empty(),
    };
    if !valid {
        return Err(AppError::validation(format!(
            "extracted binary from `{asset_name}` does not match expected {os:?} executable magic"
        )));
    }
    Ok(())
}

/// Resolves the on-disk binary path that the update trampoline should replace and relaunch.
///
/// Prefers the canonical path recorded in [`InstallOrigin`] so symlinked launchers (e.g.
/// `/usr/local/bin/clustivo -> ~/.local/bin/clustivo`) and Linux AppImages (`$APPIMAGE` vs
/// read-only FUSE mount, `SEC-05`) always target the real backing executable.
#[must_use]
pub fn resolve_update_target_binary(origin: &InstallOrigin) -> PathBuf {
    match origin {
        InstallOrigin::LinuxAppImage { appimage_path } if !appimage_path.trim().is_empty() => {
            PathBuf::from(appimage_path)
        }
        InstallOrigin::StandaloneBinary { exe_path }
        | InstallOrigin::WindowsInstaller { exe_path }
            if !exe_path.trim().is_empty() =>
        {
            PathBuf::from(exe_path)
        }
        InstallOrigin::MacAppBundle {
            bundle_path,
            exe_name,
        } if !bundle_path.trim().is_empty() => {
            let name = if exe_name.trim().is_empty() {
                "clustivo"
            } else {
                exe_name.as_str()
            };
            PathBuf::from(bundle_path)
                .join("Contents")
                .join("MacOS")
                .join(name)
        }
        InstallOrigin::HomebrewFormula { relaunch_exe, .. } if !relaunch_exe.trim().is_empty() => {
            PathBuf::from(relaunch_exe)
        }
        _ => std::env::current_exe()
            .map(|p| std::fs::canonicalize(&p).unwrap_or(p))
            .unwrap_or_else(|_| PathBuf::from("clustivo")),
    }
}

fn create_unique_private_stage_dir(staging_root: &Path) -> Result<PathBuf, AppError> {
    let pid = std::process::id();
    for attempt in 0..64_u64 {
        let seq = UPDATE_STAGE_DIR_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut hasher = Sha256Hasher::new();
        hasher.update(&pid.to_le_bytes());
        hasher.update(&seq.to_le_bytes());
        hasher.update(&nanos.to_le_bytes());
        hasher.update(&attempt.to_le_bytes());
        let token = &hasher.finalize_hex()[..24];
        let candidate = staging_root.join(format!("clustivo-update-{token}"));

        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(AppError::internal(format!(
                    "failed creating private update stage dir `{}`: {err}",
                    candidate.display()
                )));
            }
        }
    }
    Err(AppError::internal(
        "failed allocating unique private update staging directory after 64 attempts",
    ))
}

/// Backoff window applied to repeated offline/failed automatic update checks when no cached
/// release metadata is available yet (`T3-30`).
const OFFLINE_AUTO_CHECK_BACKOFF: Duration = Duration::from_secs(30 * 60);

/// Computes the streaming FIPS 180-4 SHA-256 hex digest of an on-disk regular file (`T3-03`).
pub fn sha256_file(path: &Path) -> Result<String, AppError> {
    use std::io::Read as _;
    let mut file = std::fs::File::open(path).map_err(|err| {
        AppError::internal(format!(
            "failed opening `{}` for SHA-256 verification: {err}",
            path.display()
        ))
    })?;
    let mut hasher = Sha256Hasher::new();
    let mut buf = [0_u8; 64 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(AppError::internal(format!(
                    "failed reading `{}` for SHA-256 verification: {err}",
                    path.display()
                )));
            }
        }
    }
    Ok(hasher.finalize_hex())
}

/// Builds a concise K8s active-session restart warning when live terminals or port-forwards exist.
#[must_use]
pub fn build_active_sessions_warning(
    active_terminals: usize,
    active_port_forwards: usize,
) -> Option<String> {
    build_active_sessions_warning_with_dirty(active_terminals, active_port_forwards, false)
}

/// Builds a concise restart warning covering active terminal sessions, port-forward tunnels,
/// and unsaved YAML editor drafts (`T3-35`).
#[must_use]
pub fn build_active_sessions_warning_with_dirty(
    active_terminals: usize,
    active_port_forwards: usize,
    has_unsaved_yaml: bool,
) -> Option<String> {
    let base = match (active_terminals, active_port_forwards) {
        (0, 0) => None,
        (t, 0) => Some(format!(
            "{t} active terminal session(s) will disconnect when Clustivo restarts."
        )),
        (0, p) => Some(format!(
            "{p} active port-forward tunnel(s) will disconnect when Clustivo restarts."
        )),
        (t, p) => Some(format!(
            "{t} active terminal session(s) and {p} active port-forward tunnel(s) will disconnect when Clustivo restarts."
        )),
    };
    match (base, has_unsaved_yaml) {
        (None, false) => None,
        (Some(msg), false) => Some(msg),
        (None, true) => {
            Some("Unsaved YAML editor changes will be lost when Clustivo restarts.".to_owned())
        }
        (Some(msg), true) => Some(format!(
            "{msg} Unsaved YAML editor changes will also be lost."
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_and_timeout_http_errors_classify_as_update_check_unavailable() {
        use clustivo_platform::updater::http::HttpClientError;
        let unavailable = [
            HttpClientError::DnsResolutionFailed("dns down".to_owned()),
            HttpClientError::Timeout("timed out".to_owned()),
            HttpClientError::Transport("connection reset".to_owned()),
            HttpClientError::Io(std::io::Error::from(std::io::ErrorKind::NetworkUnreachable)),
        ];
        for err in unavailable {
            let mapped = map_http_err(err);
            assert_eq!(
                mapped.kind,
                clustivo_types::ErrorKind::UpdateCheckUnavailable,
                "network failure must map to UpdateCheckUnavailable: {mapped:?}"
            );
        }
        let cancelled = map_http_err(HttpClientError::Cancelled);
        assert_eq!(cancelled.kind, clustivo_types::ErrorKind::Cancelled);
        let policy = map_http_err(HttpClientError::RedirectHostNotAllowed {
            host: "evil.example".to_owned(),
        });
        assert_ne!(
            policy.kind,
            clustivo_types::ErrorKind::UpdateCheckUnavailable
        );
    }

    #[test]
    fn semver_comparison_handles_prerelease_precedence() {
        assert!(is_newer_version("0.1.0", "0.2.0"));
        assert!(is_newer_version("0.1.0", "v0.1.1"));
        assert!(is_newer_version("0.2.0-beta.2", "0.2.0-beta.10"));
        assert!(is_newer_version("0.2.0-1", "0.2.0-alpha"));
        assert!(is_newer_version("0.2.0-rc.1", "0.2.0"));
        assert!(!is_newer_version("0.2.0", "0.2.0"));
        assert!(!is_newer_version("0.2.0", "0.2.0-rc.1"));
        assert!(!is_newer_version("0.2.0", "0.1.9"));
        assert_eq!(parse_semver_triple("v1.2.3+build.9"), Some((1, 2, 3)));
    }

    #[test]
    fn channel_discovery_separates_stable_and_beta_and_strips_boilerplate() {
        let json = r###"[
            {
                "tag_name": "v0.3.0-beta.1",
                "prerelease": true,
                "draft": false,
                "html_url": "https://github.com/era-oss/clustivo/releases/tag/v0.3.0-beta.1",
                "body": "## Beta Highlights\n- New topology zoom\n\n---\n\n## Installation, License & Supply-Chain Verification Notes\nLong boilerplate",
                "assets": [
                    {"name": "clustivo-gui-x86_64-unknown-linux-gnu.tar.xz", "browser_download_url": "https://github.com/era-oss/clustivo/releases/download/v0.3.0-beta.1/clustivo-gui-x86_64-unknown-linux-gnu.tar.xz", "size": 1024},
                    {"name": "SHA256SUMS", "browser_download_url": "https://github.com/era-oss/clustivo/releases/download/v0.3.0-beta.1/SHA256SUMS"},
                    {"name": "SHA256SUMS.minisig", "browser_download_url": "https://github.com/era-oss/clustivo/releases/download/v0.3.0-beta.1/SHA256SUMS.minisig"}
                ]
            },
            {
                "tag_name": "v0.2.0",
                "prerelease": false,
                "draft": false,
                "html_url": "https://github.com/era-oss/clustivo/releases/tag/v0.2.0",
                "body": "## What's New\n- Auto-updater\n\n---\n\n## Installation, License & Supply-Chain Verification Notes\nBoilerplate",
                "assets": [
                    {"name": "clustivo-gui-x86_64-unknown-linux-gnu.tar.xz", "browser_download_url": "https://github.com/era-oss/clustivo/releases/download/v0.2.0/clustivo-gui-x86_64-unknown-linux-gnu.tar.xz", "size": 2048},
                    {"name": "clustivo-gui-x86_64-unknown-linux-gnu.tar.xz.sha256", "browser_download_url": "https://github.com/era-oss/clustivo/releases/download/v0.2.0/clustivo-gui-x86_64-unknown-linux-gnu.tar.xz.sha256"},
                    {"name": "SHA256SUMS", "browser_download_url": "https://github.com/era-oss/clustivo/releases/download/v0.2.0/SHA256SUMS"},
                    {"name": "SHA256SUMS.minisig", "browser_download_url": "https://github.com/era-oss/clustivo/releases/download/v0.2.0/SHA256SUMS.minisig"}
                ]
            }
        ]"###;

        let stable = parse_github_releases_json_for_channel(
            json,
            "0.1.0",
            "x86_64-unknown-linux-gnu",
            UpdateChannel::Stable,
        )
        .unwrap();
        assert_eq!(stable.latest_version, "0.2.0");
        assert!(stable.update_available);
        // Must prefer signed SHA256SUMS + SHA256SUMS.minisig over unsigned per-asset .sha256!
        assert!(
            stable
                .sha256_url
                .as_deref()
                .unwrap()
                .ends_with("/SHA256SUMS")
        );
        assert!(
            stable
                .minisig_url
                .as_deref()
                .unwrap()
                .ends_with("/SHA256SUMS.minisig")
        );
        assert!(
            !stable
                .notes_excerpt
                .as_deref()
                .unwrap()
                .contains("Boilerplate")
        );

        let beta = parse_github_releases_json_for_channel(
            json,
            "0.2.0",
            "x86_64-unknown-linux-gnu",
            UpdateChannel::Beta,
        )
        .unwrap();
        assert_eq!(beta.latest_version, "0.3.0-beta.1");
        assert!(beta.update_available);
    }

    #[test]
    fn cache_ttl_etag_304_and_rate_limit_formatting() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let now_ms = 1_760_000_000_000i64;
        let mut fetch_calls = 0usize;

        // 1. Initial fresh fetch persists ETag
        let first = check_github_release_cached_with(
            &paths,
            DEFAULT_UPDATE_REPO,
            "0.1.0",
            UpdateChannel::Stable,
            12 * 3600,
            false,
            false,
            now_ms,
            |etag| {
                fetch_calls += 1;
                assert!(etag.is_none());
                Ok(ConditionalReleaseFetch::Fresh(Box::new(
                    UpdateReleaseInfo {
                        current_version: "0.1.0".to_owned(),
                        latest_version: "0.2.0".to_owned(),
                        update_available: true,
                        etag: Some("\"etag-v020\"".to_owned()),
                        ..UpdateReleaseInfo::default()
                    },
                )))
            },
        )
        .unwrap();
        assert!(!first.from_cache);
        assert_eq!(fetch_calls, 1);

        // 2. Within 12h returns cached result with 0 network calls
        let second = check_github_release_cached_with(
            &paths,
            DEFAULT_UPDATE_REPO,
            "0.1.0",
            UpdateChannel::Stable,
            12 * 3600,
            false,
            false,
            now_ms + 60_000,
            |_| panic!("should not hit network while cache is fresh"),
        )
        .unwrap();
        assert!(second.from_cache);
        assert_eq!(second.latest_version, "0.2.0");

        // 3. Forced refresh sends If-None-Match and reuses entry on 304 Not Modified
        let third = check_github_release_cached_with(
            &paths,
            DEFAULT_UPDATE_REPO,
            "0.1.0",
            UpdateChannel::Stable,
            12 * 3600,
            true,
            false,
            now_ms + 120_000,
            |etag| {
                assert_eq!(etag, Some("\"etag-v020\""));
                Ok(ConditionalReleaseFetch::NotModified {
                    etag: Some("\"etag-v020\"".to_owned()),
                })
            },
        )
        .unwrap();
        assert!(!third.from_cache);
        assert_eq!(third.latest_version, "0.2.0");

        // 4. HTTP 403 rate limit parses X-RateLimit-Reset cleanly
        let rl_err = interpret_github_http_response(
            403,
            &[
                ("X-RateLimit-Remaining".to_owned(), "0".to_owned()),
                (
                    "X-RateLimit-Reset".to_owned(),
                    ((now_ms / 1000) + 600).to_string(),
                ),
            ],
            "API rate limit exceeded",
            "0.1.0",
            "x86_64-unknown-linux-gnu",
            UpdateChannel::Stable,
            None,
            now_ms,
        )
        .unwrap_err();
        assert_eq!(
            rl_err.kind,
            clustivo_types::ErrorKind::UpdateCheckUnavailable
        );
        assert!(rl_err.message.contains("10 min"));
    }

    #[test]
    fn active_sessions_warning_formats_correctly() {
        assert!(build_active_sessions_warning(0, 0).is_none());
        assert!(
            build_active_sessions_warning(2, 0)
                .unwrap()
                .contains("2 active terminal")
        );
        assert!(
            build_active_sessions_warning(0, 3)
                .unwrap()
                .contains("3 active port-forward")
        );
        assert!(
            build_active_sessions_warning(1, 2)
                .unwrap()
                .contains("1 active terminal")
        );
    }

    #[test]
    fn macos_signing_warning_and_status_snapshot_and_cancel_work_cleanly() {
        // 1. Apple Developer ID produces no signing warning.
        let dev_id = MacosCodeSignature {
            kind: MacosSigningKind::AppleDeveloperId {
                team_id: "TEAM123456".to_owned(),
                authority: "Developer ID Application: Clustivo Inc".to_owned(),
            },
            ..MacosCodeSignature::default()
        };
        assert!(evaluate_macos_signing_warning(&dev_id, &[]).is_none());

        // 2. Ad-hoc & unsigned bundles emit a clear F-17.5 TCC warning.
        let adhoc = MacosCodeSignature {
            kind: MacosSigningKind::AdHoc,
            ..MacosCodeSignature::default()
        };
        assert!(
            evaluate_macos_signing_warning(&adhoc, &[])
                .unwrap()
                .contains("ad-hoc")
        );
        let unsigned = MacosCodeSignature::default();
        assert!(
            evaluate_macos_signing_warning(&unsigned, &[])
                .unwrap()
                .contains("unsigned")
        );

        // 3. Local persistent cert warns only when missing from login keychain.
        let local_cert = MacosCodeSignature {
            kind: MacosSigningKind::LocalPersistentCert {
                common_name: "Clustivo Local Sign".to_owned(),
                sha1_fingerprint: None,
            },
            ..MacosCodeSignature::default()
        };
        assert!(
            evaluate_macos_signing_warning(&local_cert, &[])
                .unwrap()
                .contains("Clustivo Local Sign")
        );
        assert!(
            evaluate_macos_signing_warning(
                &local_cert,
                &[(
                    "0123456789ABCDEF0123456789ABCDEF01234567".to_owned(),
                    "Clustivo Local Sign".to_owned()
                )]
            )
            .is_none()
        );

        // 4. UpdateEngine status_snapshot + CancelUpdate token transition cleanly back to Available/Idle.
        let engine = UpdateEngine::with_origin_and_signing_warning(
            InstallOrigin::MacAppBundle {
                bundle_path: "/Applications/Clustivo.app".to_owned(),
                exe_name: "clustivo".to_owned(),
            },
            Some("ad-hoc bundle warning".to_owned()),
        );
        let settings = UpdateSettings::default();
        assert_eq!(engine.cancel_active_update(&settings), UpdateState::Idle);

        let release = UpdateReleaseInfo {
            current_version: "0.1.0".to_owned(),
            latest_version: "0.2.0".to_owned(),
            update_available: true,
            checked_at_epoch_ms: Some(1_760_000_000_000),
            next_check_at_epoch_ms: Some(1_760_043_200_000),
            ..UpdateReleaseInfo::default()
        };
        engine.seed_cached_release(release);

        let parent = CancellationToken::new();
        let (_token_id, child) = engine.begin_download_cancel_token(&parent);
        assert!(!child.is_cancelled());

        let restored = engine.cancel_active_update(&settings);
        assert!(child.is_cancelled());
        assert!(!parent.is_cancelled());
        assert!(
            matches!(restored, UpdateState::Available(ref info) if info.latest_version == "0.2.0")
        );

        let snap = engine.status_snapshot(restored);
        assert!(matches!(
            snap.install_origin,
            InstallOrigin::MacAppBundle { .. }
        ));
        assert_eq!(snap.last_checked_epoch_ms, Some(1_760_000_000_000));
        assert_eq!(snap.next_check_epoch_ms, Some(1_760_043_200_000));
        assert_eq!(
            snap.signing_warning.as_deref(),
            Some("ad-hoc bundle warning")
        );
    }

    #[test]
    fn t3_30_t3_35_offline_backoff_and_unsaved_yaml_warning() {
        assert!(build_active_sessions_warning_with_dirty(0, 0, false).is_none());
        let dirty_only = build_active_sessions_warning_with_dirty(0, 0, true).unwrap();
        assert!(dirty_only.contains("Unsaved YAML"));
        let combined = build_active_sessions_warning_with_dirty(2, 1, true).unwrap();
        assert!(combined.contains("2 active terminal"));
        assert!(combined.contains("1 active port-forward"));
        assert!(combined.contains("Unsaved YAML"));

        // T3-30: When last_auto_attempt is recent and last_release is None, automatic check
        // returns Unavailable throttled without hitting the network.
        let engine = UpdateEngine::with_origin_and_signing_warning(
            InstallOrigin::StandaloneBinary {
                exe_path: "/tmp/clustivo".to_owned(),
            },
            None,
        );
        if let Ok(mut guard) = engine.inner.write() {
            guard.last_auto_attempt = Some(Instant::now());
            guard.last_release = None;
        }
        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let profile = PlatformProfile::default();
        let settings = UpdateSettings::default();
        let state = engine
            .check_for_updates(
                &paths,
                &profile,
                &settings,
                false,
                &CancellationToken::new(),
            )
            .unwrap();
        assert!(
            matches!(state, UpdateState::Unavailable { ref reason } if reason.contains("30-minute backoff")),
            "expected throttled Unavailable state, got {state:?}"
        );

        // T3-03 helper sanity: sha256_file computes exact digest of extracted binary
        let bin = tmp.path().join("clustivo-bin");
        std::fs::write(&bin, b"abc").unwrap();
        assert_eq!(
            sha256_file(&bin).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn sanitize_release_url_and_markdown_notes_block_unsafe_schemes_html_images_and_bidi() {
        assert_eq!(
            sanitize_release_url(
                Some("https://github.com/era-oss/clustivo/releases/tag/v0.3.0"),
                DEFAULT_UPDATE_REPO,
                "v0.3.0"
            ),
            "https://github.com/era-oss/clustivo/releases/tag/v0.3.0"
        );
        // Non-GitHub, wrong-repo, prefix-spoofed, HTTP, javascript:, and empty URLs fall back safely
        for bad in [
            Some("javascript:alert(1)"),
            Some("http://github.com/era-oss/clustivo/releases/tag/v0.3.0"),
            Some("https://evil.example/phish"),
            Some("https://github.com/other-org/other-repo/releases/tag/v0.3.0"),
            Some("https://github.com/era-oss/clustivo-fork/releases/tag/v0.3.0"),
            Some("https://github.com/era-oss/clustivo"),
            Some("https://github.com/era-oss/clustivo\r\nX-Injected: 1"),
            None,
        ] {
            assert_eq!(
                sanitize_release_url(bad, DEFAULT_UPDATE_REPO, "v0.3.0"),
                "https://github.com/era-oss/clustivo/releases/tag/v0.3.0"
            );
        }
        assert_eq!(
            sanitize_release_url(None, DEFAULT_UPDATE_REPO, "../bad tag"),
            "https://github.com/era-oss/clustivo/releases"
        );

        let raw_notes = concat!(
            "## Highlights\n",
            "- Safe link: [Changelog](https://github.com/era-oss/clustivo/compare/v0.2.0...v0.3.0)\n",
            "- Bad JS link: [Click me](javascript:alert(1))\n",
            "- Bad file link: [Local](file:///etc/passwd)\n",
            "- Bad HTTP link: [Plain](http://example.com/a)\n",
            "- Remote tracking pixel: ![badge](https://tracker.evil/pixel.png)\n",
            "- Raw HTML: <script>alert(1)</script><img src=\"https://evil/p.png\">SafeText\n",
            "- BiDi & ANSI: \x1b[31mred\x1b[0m \u{202E}spoof\n",
            "```rust\nlet x = \"[not-a-link](javascript:ok-in-code)\";\n```\n",
            "\n---\n\n## Installation, License & Supply-Chain Verification Notes\nBoilerplate\n"
        );
        let clean = sanitize_release_notes_markdown(raw_notes);
        assert!(
            clean.contains(
                "[Changelog](https://github.com/era-oss/clustivo/compare/v0.2.0...v0.3.0)"
            )
        );
        assert!(!clean.contains("javascript:alert(1)"));
        assert!(clean.contains("Click me"));
        assert!(!clean.contains("file:///etc/passwd"));
        assert!(!clean.contains("http://example.com/a"));
        assert!(!clean.contains("tracker.evil"));
        assert!(clean.contains("badge"));
        assert!(!clean.contains("<script>"));
        assert!(!clean.contains("<img"));
        assert!(clean.contains("SafeText"));
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\u{202E}'));
        assert!(clean.contains("red spoof"));
        // Code fence content preserved verbatim
        assert!(clean.contains("let x = \"[not-a-link](javascript:ok-in-code)\";"));
        assert!(!clean.contains("Boilerplate"));
    }

    #[test]
    fn settings_channel_switch_and_skip_clear_preserve_and_restore_states_correctly() {
        let engine = UpdateEngine::with_origin_and_signing_warning(
            InstallOrigin::StandaloneBinary {
                exe_path: "/home/dev/.local/bin/clustivo".to_owned(),
            },
            None,
        );
        let stable_rel = UpdateReleaseInfo {
            current_version: "0.2.0".to_owned(),
            latest_version: "0.3.0".to_owned(),
            update_available: true,
            channel: UpdateChannel::Stable,
            checked_at_epoch_ms: Some(1_760_000_000_000),
            next_check_at_epoch_ms: Some(1_760_043_200_000),
            ..UpdateReleaseInfo::default()
        };
        engine.seed_cached_release(stable_rel);

        let stable_settings = UpdateSettings::default();
        // 1. Toggling auto_check does NOT cancel active download or reset cached state
        let parent = CancellationToken::new();
        let (_tid, child) = engine.begin_download_cancel_token(&parent);
        let toggled = UpdateSettings {
            auto_check: false,
            ..stable_settings.clone()
        };
        assert_eq!(
            engine.apply_settings_update(&stable_settings, &toggled),
            None
        );
        assert!(
            !child.is_cancelled(),
            "toggling auto_check must not cancel an active download"
        );

        // 2. Skipping v0.3.0 -> UpToDate; clearing skipped_version -> restores Available(0.3.0)
        let skipped = UpdateSettings {
            skipped_version: Some("0.3.0".to_owned()),
            ..stable_settings.clone()
        };
        assert!(matches!(
            engine.state_after_skip_change(&skipped),
            UpdateState::UpToDate { .. }
        ));
        assert!(matches!(
            engine.state_after_skip_change(&stable_settings),
            UpdateState::Available(ref info) if info.latest_version == "0.3.0"
        ));

        // 3. Switching channel Stable -> Beta cancels stale download, clears stale Stable release, returns Idle
        let beta_settings = UpdateSettings {
            channel: UpdateChannel::Beta,
            ..stable_settings.clone()
        };
        assert_eq!(
            engine.apply_settings_update(&stable_settings, &beta_settings),
            Some(UpdateState::Idle)
        );
        assert!(
            child.is_cancelled(),
            "switching channel must cancel in-flight download from old channel"
        );
        assert_eq!(
            engine.state_after_skip_change(&beta_settings),
            UpdateState::Idle
        );

        // 4. ExternallyManaged preserves ExternallyManaged across SkipUpdateVersion
        let ext_engine = UpdateEngine::with_origin_and_signing_warning(
            InstallOrigin::LinuxFlatpak {
                app_id: "dev.clustivo.app".to_owned(),
            },
            None,
        );
        assert!(matches!(
            ext_engine.state_after_skip_change(&skipped),
            UpdateState::ExternallyManaged { .. }
        ));
    }

    #[test]
    fn resolve_update_target_binary_prefers_canonical_origin_paths() {
        assert_eq!(
            resolve_update_target_binary(&InstallOrigin::StandaloneBinary {
                exe_path: "/home/dev/.local/bin/clustivo".to_owned(),
            }),
            PathBuf::from("/home/dev/.local/bin/clustivo")
        );
        assert_eq!(
            resolve_update_target_binary(&InstallOrigin::LinuxAppImage {
                appimage_path: "/home/dev/Apps/Clustivo.AppImage".to_owned(),
            }),
            PathBuf::from("/home/dev/Apps/Clustivo.AppImage")
        );
        assert_eq!(
            resolve_update_target_binary(&InstallOrigin::MacAppBundle {
                bundle_path: "/Applications/Clustivo.app".to_owned(),
                exe_name: "clustivo".to_owned(),
            }),
            PathBuf::from("/Applications/Clustivo.app/Contents/MacOS/clustivo")
        );
        assert_eq!(
            resolve_update_target_binary(&InstallOrigin::HomebrewFormula {
                formula: "clustivo".to_owned(),
                relaunch_exe: "/opt/homebrew/opt/clustivo/bin/clustivo".to_owned(),
            }),
            PathBuf::from("/opt/homebrew/opt/clustivo/bin/clustivo")
        );
    }

    #[test]
    fn loopback_mock_http_download_retry_verify_stage_and_cleanup_on_failure() {
        use std::io::Read as _;
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::atomic::AtomicUsize;

        use clustivo_platform::updater::crypto::{
            Ed25519Keypair, MinisignAlgorithm, sha256_hex, sign_minisig_document,
        };

        fn compile_test_binary(dir: &Path, name: &str, ver: &str) -> PathBuf {
            let rs = dir.join(format!("{name}.rs"));
            let exe = dir.join(if cfg!(windows) {
                format!("{name}.exe")
            } else {
                name.to_owned()
            });
            std::fs::write(
                &rs,
                format!(
                    "fn main() {{ if std::env::args().any(|a| a == \"--version\") {{ println!(\"clustivo {ver}\"); }} }}\n"
                ),
            )
            .unwrap();
            let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned());
            let out = std::process::Command::new(rustc)
                .args(["--edition", "2021"])
                .arg(&rs)
                .arg("-o")
                .arg(&exe)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "rustc failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            exe
        }

        fn build_posix_tar(bin_path: &Path, entry_name: &str) -> Vec<u8> {
            let payload = std::fs::read(bin_path).unwrap();
            let mut header = [0u8; 512];
            let name_bytes = entry_name.as_bytes();
            assert!(name_bytes.len() <= 100);
            header[..name_bytes.len()].copy_from_slice(name_bytes);
            header[100..108].copy_from_slice(b"0000755\0");
            header[108..116].copy_from_slice(b"0000000\0");
            header[116..124].copy_from_slice(b"0000000\0");
            let size_octal = format!("{:011o}\0", payload.len());
            header[124..136].copy_from_slice(size_octal.as_bytes());
            header[136..148].copy_from_slice(b"00000000000\0");
            header[148..156].fill(b' ');
            header[156] = b'0'; // regular file
            header[257..263].copy_from_slice(b"ustar\0");
            header[263..265].copy_from_slice(b"00");
            let cksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
            let cksum_str = format!("{cksum:06o}\0 ");
            header[148..156].copy_from_slice(cksum_str.as_bytes());

            let mut tar_buf = Vec::with_capacity(512 + payload.len() + 1536);
            tar_buf.extend_from_slice(&header);
            tar_buf.extend_from_slice(&payload);
            let rem = payload.len() % 512;
            if rem != 0 {
                tar_buf.resize(tar_buf.len() + (512 - rem), 0);
            }
            tar_buf.resize(tar_buf.len() + 1024, 0);
            tar_buf
        }

        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let bin_dir = tmp.path().join("bin");
        let build_dir = tmp.path().join("build");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&build_dir).unwrap();

        let target_exe = compile_test_binary(&bin_dir, "clustivo", "0.2.0");
        let new_bin = compile_test_binary(&build_dir, "clustivo_v3", "0.3.0");
        let entry_name = if cfg!(windows) {
            "clustivo-dist/clustivo.exe"
        } else {
            "clustivo-dist/clustivo"
        };
        let archive_bytes = build_posix_tar(&new_bin, entry_name);
        let archive_sha = sha256_hex(&archive_bytes);
        let asset_name = "clustivo-gui-test.tar".to_owned();
        let sums_body = format!("{archive_sha}  {asset_name}\n").into_bytes();

        let kp = Ed25519Keypair::from_seed_bytes([0x77; 32]);
        let key_id = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
        let pubkey = MinisignPublicKey::from_parts(key_id, kp.public_key());
        let valid_sig = sign_minisig_document(
            &kp,
            key_id,
            MinisignAlgorithm::PrehashedBlake2b,
            &sums_body,
            "clustivo test",
            "clustivo v0.3.0 SHA256SUMS",
        )
        .into_bytes();
        let wrong_tag_sig = sign_minisig_document(
            &kp,
            key_id,
            MinisignAlgorithm::PrehashedBlake2b,
            &sums_body,
            "clustivo test",
            "clustivo v0.2.0 SHA256SUMS",
        )
        .into_bytes();

        // Spin up a loopback HTTP server that serves:
        // - `/SHA256SUMS`: fails once with 503 (proving retry!), then 200
        // - `/SHA256SUMS.minisig`: 200 valid sig
        // - `/bad-tag.minisig`: 200 wrong release tag sig
        // - `/asset.tar.gz`: fails once with 502 (proving stream retry!), then 200
        // - `/corrupt.tar.gz`: 200 wrong bytes (proving SHA-256 mismatch + stage_dir cleanup!)
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let sums_hits = Arc::new(AtomicUsize::new(0));
        let asset_hits = Arc::new(AtomicUsize::new(0));
        let sums_hits_srv = Arc::clone(&sums_hits);
        let asset_hits_srv = Arc::clone(&asset_hits);
        let sums_srv = sums_body.clone();
        let valid_sig_srv = valid_sig.clone();
        let wrong_tag_srv = wrong_tag_sig.clone();
        let archive_srv = archive_bytes.clone();

        let server = std::thread::spawn(move || {
            for _ in 0..10 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut req_buf = [0u8; 2048];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                let path = req_str
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (status_line, body): (&str, Vec<u8>) = match path {
                    "/SHA256SUMS" => {
                        if sums_hits_srv.fetch_add(1, AtomicOrdering::SeqCst) == 0 {
                            ("HTTP/1.1 503 Service Unavailable", b"retry".to_vec())
                        } else {
                            ("HTTP/1.1 200 OK", sums_srv.clone())
                        }
                    }
                    "/SHA256SUMS.minisig" => ("HTTP/1.1 200 OK", valid_sig_srv.clone()),
                    "/bad-tag.minisig" => ("HTTP/1.1 200 OK", wrong_tag_srv.clone()),
                    "/asset.tar.gz" => {
                        if asset_hits_srv.fetch_add(1, AtomicOrdering::SeqCst) == 0 {
                            ("HTTP/1.1 502 Bad Gateway", b"partial-err".to_vec())
                        } else {
                            ("HTTP/1.1 200 OK", archive_srv.clone())
                        }
                    }
                    "/corrupt.tar.gz" => ("HTTP/1.1 200 OK", vec![0xAA; archive_srv.len()]),
                    _ => ("HTTP/1.1 404 Not Found", Vec::new()),
                };
                let header = format!(
                    "{status_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                drop(stream.write_all(header.as_bytes()));
                drop(stream.write_all(&body));
            }
        });

        let host_os = if cfg!(target_os = "macos") {
            OsKind::MacOs
        } else if cfg!(windows) {
            OsKind::Windows
        } else {
            OsKind::Linux
        };
        let profile = PlatformProfile {
            os: host_os,
            arch: std::env::consts::ARCH.to_owned(),
            hostname: "test-host".to_owned(),
            has_helm_cli: false,
            has_kubectl_cli: false,
        };
        let engine = UpdateEngine::with_origin_and_signing_warning(
            InstallOrigin::StandaloneBinary {
                exe_path: target_exe.to_string_lossy().into_owned(),
            },
            None,
        );
        engine.set_test_minisign_pubkey(Some(pubkey));

        let loopback_opts = |url: &str, max_bytes: u64, _proxy: Option<&str>| {
            let mut o = HttpRequestOptions::updater_get(url, max_bytes);
            o.https_only = false;
            o.ssrf_policy.block_loopback = false;
            o
        };

        let release = UpdateReleaseInfo {
            current_version: "0.2.0".to_owned(),
            latest_version: "0.3.0".to_owned(),
            update_available: true,
            ..UpdateReleaseInfo::default()
        };

        // 1. Happy path with automatic retries on 503 (SHA256SUMS) + 502 (asset.tar.gz)
        let good_plan = UpdateInstallPlan {
            asset_name: asset_name.clone(),
            asset_url: format!("http://{addr}/asset.tar.gz"),
            sha256_url: format!("http://{addr}/SHA256SUMS"),
            minisig_url: Some(format!("http://{addr}/SHA256SUMS.minisig")),
            asset_size: Some(archive_bytes.len() as u64),
        };
        let mut progress_events = Vec::new();
        let state = engine
            .download_and_stage_plan(
                &paths,
                &profile,
                &release,
                &good_plan,
                "SHA256SUMS",
                "v0.3.0",
                None,
                Some(Duration::ZERO),
                &CancellationToken::new(),
                &mut |p| progress_events.push(p),
                loopback_opts,
            )
            .expect("full loopback download/retry/verify/extract/smoke-probe should succeed");
        assert!(
            matches!(state, UpdateState::StagedReady { ref target_version, .. } if target_version == "0.3.0"),
            "expected StagedReady v0.3.0, got {state:?}"
        );
        assert_eq!(sums_hits.load(AtomicOrdering::SeqCst), 2);
        assert_eq!(asset_hits.load(AtomicOrdering::SeqCst), 2);
        assert!(
            progress_events
                .iter()
                .filter(|p| p.stage == UpdateStage::Downloading)
                .all(|p| p.detail == asset_name),
            "all Downloading progress events must preserve asset_name detail"
        );

        // 2. Wrong release tag in trusted comment fails closed BEFORE creating stage dir
        let bad_tag_plan = UpdateInstallPlan {
            minisig_url: Some(format!("http://{addr}/bad-tag.minisig")),
            ..good_plan.clone()
        };
        let err = engine
            .download_and_stage_plan(
                &paths,
                &profile,
                &release,
                &bad_tag_plan,
                "SHA256SUMS",
                "v0.3.0",
                None,
                Some(Duration::ZERO),
                &CancellationToken::new(),
                &mut |_| {},
                loopback_opts,
            )
            .expect_err("wrong release tag must fail closed");
        assert!(err.message.contains("release tag"), "got: {err}");

        // 3. Corrupted asset fails SHA-256 check AND RAII StageDirGuard removes failed stage dir
        let updates_dir = paths.cache_dir.join("updates");
        let dirs_before = std::fs::read_dir(&updates_dir).unwrap().count();
        let corrupt_plan = UpdateInstallPlan {
            asset_url: format!("http://{addr}/corrupt.tar.gz"),
            ..good_plan
        };
        let err = engine
            .download_and_stage_plan(
                &paths,
                &profile,
                &release,
                &corrupt_plan,
                "SHA256SUMS",
                "v0.3.0",
                None,
                Some(Duration::ZERO),
                &CancellationToken::new(),
                &mut |_| {},
                loopback_opts,
            )
            .expect_err("corrupted download must fail SHA-256 verification");
        assert!(err.message.contains("SHA-256"), "got: {err}");
        let dirs_after = std::fs::read_dir(&updates_dir).unwrap().count();
        assert_eq!(
            dirs_after, dirs_before,
            "failed download stage_dir must be cleaned up by RAII StageDirGuard"
        );

        drop(server.join());
    }

    #[test]
    fn validate_staged_update_rejects_non_pending_or_missing_artifacts() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        paths.ensure_private_dirs().unwrap();
        let engine = UpdateEngine::new(&PlatformProfile::default());

        // Missing manifest fails cleanly.
        assert!(engine.validate_staged_update(&paths).is_err());

        let staged_bin = tmp.path().join("clustivo-trampoline");
        let dmg_path = tmp.path().join("clustivo-v0.3.1.dmg");
        std::fs::write(&staged_bin, b"binary-bytes").unwrap();
        std::fs::write(&dmg_path, b"dmg-bytes").unwrap();

        let mpath = handoff_manifest_path(&paths.state_dir);
        let base_manifest = UpdateHandoffManifest {
            schema_version: 1,
            state: RollbackState::PendingSwap,
            created_at_ms: 1_000,
            updated_at_ms: 1_000,
            parent_pid: 999_999,
            previous_version: "0.3.0".to_owned(),
            target_version: "0.3.1".to_owned(),
            sha256_verified: "abc".to_owned(),
            origin: InstallOrigin::MacAppBundle {
                bundle_path: "/Applications/Clustivo.app".to_owned(),
                exe_name: "clustivo".to_owned(),
            },
            staged_binary: staged_bin.to_string_lossy().into_owned(),
            target_binary: "/Applications/Clustivo.app/Contents/MacOS/clustivo".to_owned(),
            backup_binary: None,
            relaunch_target: Some("/Applications/Clustivo.app".to_owned()),
            relaunch_args: vec!["--post-update-handoff".to_owned()],
            pending_msi: None,
            pending_dmg: Some(dmg_path.to_string_lossy().into_owned()),
            macos_app_bundle: Some("/Applications/Clustivo.app".to_owned()),
            already_swapped: false,
            failure_reason: None,
        };

        // 1. Valid PendingSwap passes.
        write_handoff_manifest_atomic(&mpath, &base_manifest).unwrap();
        assert!(engine.validate_staged_update(&paths).is_ok());

        // 2. Non-PendingSwap state is rejected.
        let mut wrong_state = base_manifest.clone();
        wrong_state.state = RollbackState::RolledBack;
        write_handoff_manifest_atomic(&mpath, &wrong_state).unwrap();
        let err = engine.validate_staged_update(&paths).unwrap_err();
        assert!(err.message.contains("PendingSwap"), "got: {err}");

        // 3. Empty pending_dmg is rejected.
        write_handoff_manifest_atomic(&mpath, &base_manifest).unwrap();
        std::fs::write(&dmg_path, b"").unwrap();
        let err = engine.validate_staged_update(&paths).unwrap_err();
        assert!(err.message.contains("pending_dmg"), "got: {err}");

        // 4. Missing staged_binary is rejected.
        std::fs::write(&dmg_path, b"dmg-bytes").unwrap();
        std::fs::remove_file(&staged_bin).unwrap();
        let err = engine.validate_staged_update(&paths).unwrap_err();
        assert!(err.message.contains("staged_binary"), "got: {err}");
    }

    #[test]
    fn check_free_disk_space_and_trampoline_log_tail_helpers() {
        let tmp = tempfile::tempdir().unwrap();
        // Tiny requirement passes on all platforms.
        let avail = super::check_free_disk_space_for_update(tmp.path(), 1024).unwrap();
        #[cfg(unix)]
        {
            assert!(avail.is_some_and(|b| b > 0));
            let err =
                super::check_free_disk_space_for_update(tmp.path(), u64::MAX / 2).unwrap_err();
            assert!(
                err.message.contains("insufficient free disk space"),
                "got: {err}"
            );
        }
        #[cfg(not(unix))]
        let _ = avail;

        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        assert!(super::read_trampoline_log_tail(&paths, 20).is_none());
        let log_path =
            clustivo_platform::updater::trampoline::trampoline_log_path(&paths.state_dir);
        std::fs::create_dir_all(log_path.parent().unwrap()).unwrap();
        std::fs::write(&log_path, "line-1\nline-2\nline-3\n").unwrap();
        let tail = super::read_trampoline_log_tail(&paths, 2).expect("expected trampoline tail");
        assert!(tail.contains("line-2"));
        assert!(tail.contains("line-3"));
    }

    #[test]
    fn read_update_cache_map_rejects_oversized_files_and_sweep_ignores_non_stage_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let cache_file = super::cache_path(&paths);
        std::fs::create_dir_all(cache_file.parent().unwrap()).unwrap();
        let oversized = vec![b' '; (super::MAX_UPDATE_CACHE_BYTES as usize) + 16];
        std::fs::write(&cache_file, &oversized).unwrap();
        assert!(super::read_update_cache_map(&cache_file).is_none());

        let updates_dir = paths.cache_dir.join("updates");
        let keep_dir = updates_dir.join("unrelated-dir");
        std::fs::create_dir_all(&keep_dir).unwrap();
        super::sweep_stale_update_stage_dirs(&paths);
        assert!(keep_dir.is_dir());
    }
}

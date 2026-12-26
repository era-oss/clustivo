//! Runtime diagnostics engine for Clustivo (Layer 0.5):
//! - Process session identity (`<frontend>-<pid>-<6hex>`)
//! - Symlink-safe 5 MiB rotating `clustivo.log` opener (`0o700` dir, `0o600` file on Unix)
//! - Zero-allocation fast-path capture-time secret scrubber (`scrub_platform_secrets`)
//! - Deadlock-safe, recursion-guarded panic hook (`install_diagnostic_panic_hook`)
//! - Bounded live diagnostic ring buffer (500-cap, 60 s burst collapse) & breadcrumb buffer (15-cap)
//! - `TracingDiagnosticLayer` & `SuppressBenignUpstreamLayer`
//! - Atomic `diagnostics_state.json` clear watermark & `256 KiB` `clustivo.log` tail parser

use std::cell::Cell;
use std::collections::VecDeque;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, Once, OnceLock, TryLockError};
use std::time::{SystemTime, UNIX_EPOCH};

use clustivo_types::{
    AppError, AppErrorLogEntry, AppErrorLogOrigin, AppErrorSeverity, AppErrorSource, ClusterId,
    DiagnosticBreadcrumb, DiagnosticBreadcrumbKind,
};
use serde::{Deserialize, Serialize};
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;
use tracing_subscriber::registry::LookupSpan;

use crate::paths::{StandardPaths, enforce_private_file_permissions, ensure_private_dir};
use crate::store::{LATEST_SCHEMA_VERSION, merge_burst_detail};

/// Maximum `clustivo.log` size before startup rotation to `clustivo.log.1` (5 MiB).
pub const DEFAULT_LOG_ROTATE_BYTES: u64 = 5 * 1024 * 1024;

/// Maximum number of entries retained in the in-memory live diagnostic ring buffer.
pub const DEFAULT_DIAGNOSTIC_RING_CAPACITY: usize = 500;

/// Maximum number of recent user/runtime breadcrumbs attached to exported reports.
pub const DEFAULT_BREADCRUMB_CAPACITY: usize = 15;

/// Maximum number of saved diagnostic report files kept in `<state_dir>/reports`.
pub const MAX_SAVED_DIAGNOSTIC_REPORTS: usize = 30;

/// Maximum tail window read from `clustivo.log` during log history merge (256 KiB).
pub const LOG_TAIL_MAX_BYTES: u64 = 256 * 1024;

/// Sliding window (milliseconds) for burst collapse in the live diagnostic ring buffer.
pub const BURST_DEDUP_WINDOW_MS: i64 = 60_000;

/// Number of newest live ring entries inspected when collapsing a burst.
const BURST_DEDUP_SCAN_DEPTH: usize = 32;

/// Maximum active span frames recorded on a diagnostic entry.
const MAX_SPAN_FRAMES: usize = 6;

/// Maximum characters stored per span frame summary.
const MAX_SPAN_FRAME_CHARS: usize = 128;

/// Maximum characters stored per breadcrumb summary.
const MAX_BREADCRUMB_CHARS: usize = 160;

/// Redaction placeholder matching `clustivo_core::REDACTED_MARKER`.
const REDACTED: &str = "[REDACTED]";

static PROCESS_SESSION_ID: OnceLock<String> = OnceLock::new();
static DIAGNOSTIC_PANIC_HOOK_ONCE: Once = Once::new();
static GLOBAL_DIAGNOSTIC_RING: OnceLock<DiagnosticRingBuffer> = OnceLock::new();
static GLOBAL_BREADCRUMBS: OnceLock<BreadcrumbRingBuffer> = OnceLock::new();

thread_local! {
    static IN_DIAGNOSTIC_PANIC_HOOK: Cell<bool> = const { Cell::new(false) };
    static DIAGNOSTIC_REENTRY_DEPTH: Cell<usize> = const { Cell::new(0) };
}

struct DiagnosticReentryGuard;

impl DiagnosticReentryGuard {
    fn enter() -> Self {
        DIAGNOSTIC_REENTRY_DEPTH.with(|d| d.set(d.get().saturating_add(1)));
        Self
    }
}

impl Drop for DiagnosticReentryGuard {
    fn drop(&mut self) {
        DIAGNOSTIC_REENTRY_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
    }
}

struct PanicHookFlagGuard;

impl PanicHookFlagGuard {
    fn enter() -> Self {
        IN_DIAGNOSTIC_PANIC_HOOK.with(|f| f.set(true));
        Self
    }
}

impl Drop for PanicHookFlagGuard {
    fn drop(&mut self) {
        IN_DIAGNOSTIC_PANIC_HOOK.with(|f| f.set(false));
    }
}

/// Returns the current wall-clock UTC timestamp in epoch milliseconds.
#[must_use]
pub fn current_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

/// Initializes the process-wide diagnostic session ID once (`<frontend>-<pid>-<6hex>`).
pub fn init_process_session(frontend: &str) -> &'static str {
    PROCESS_SESSION_ID
        .get_or_init(|| {
            let clean_frontend: String = frontend
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .take(16)
                .collect();
            let prefix = if clean_frontend.is_empty() {
                "app"
            } else {
                &clean_frontend
            };
            let pid = std::process::id();
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0_u64, |d| d.as_nanos() as u64);
            // SplitMix64 mixing of wall-clock nanos and PID for a compact 6-hex tag.
            let mut z = nanos
                .wrapping_add(u64::from(pid).wrapping_mul(0x9e37_79b9_7f4a_7c15))
                .wrapping_add(0x9e37_79b9_7f4a_7c15);
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            let hex6 = z & 0x00ff_ffff;
            format!("{prefix}-{pid}-{hex6:06x}")
        })
        .as_str()
}

/// Returns the active process diagnostic session ID if [`init_process_session`] was called.
#[must_use]
pub fn current_session_id() -> Option<&'static str> {
    PROCESS_SESSION_ID.get().map(String::as_str)
}

/// Returns the build target triple (`CLUSTIVO_BUILD_TARGET` if set, otherwise `<arch>-<os>`).
#[must_use]
pub fn current_build_target() -> String {
    if let Some(val) = option_env!("CLUSTIVO_BUILD_TARGET")
        && !val.trim().is_empty()
    {
        return val.trim().to_owned();
    }
    if let Ok(val) = std::env::var("CLUSTIVO_BUILD_TARGET")
        && !val.trim().is_empty()
    {
        return val.trim().to_owned();
    }
    format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS)
}

/// Returns the optional build git SHA (`CLUSTIVO_GIT_SHA` compile-time or runtime env).
#[must_use]
pub fn current_git_sha() -> Option<String> {
    if let Some(val) = option_env!("CLUSTIVO_GIT_SHA")
        && !val.trim().is_empty()
    {
        return Some(val.trim().to_owned());
    }
    std::env::var("CLUSTIVO_GIT_SHA")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// Rotates `path` to `<path>.1` when it is a regular non-symlink file larger than `max_bytes`.
///
/// Refuses symlinks and non-regular files cleanly (`Ok(false)`), and removes any pre-existing
/// symlink (or destination file on Windows) at `<path>.1` before renaming.
pub fn rotate_log_file_if_oversized(path: &Path, max_bytes: u64) -> std::io::Result<bool> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Ok(false);
    }
    if meta.len() <= max_bytes {
        return Ok(false);
    }

    let mut rotated_os = path.as_os_str().to_os_string();
    rotated_os.push(".1");
    let rotated = std::path::PathBuf::from(rotated_os);

    if let Ok(rot_meta) = fs::symlink_metadata(&rotated)
        && (rot_meta.file_type().is_symlink() || (cfg!(windows) && rot_meta.file_type().is_file()))
    {
        fs::remove_file(&rotated)?;
    }

    fs::rename(path, &rotated)?;
    Ok(true)
}

/// Ensures `log_path`'s parent directory exists (`0o700` on Unix), rotates `log_path` if larger
/// than [`DEFAULT_LOG_ROTATE_BYTES`] (5 MiB), refuses symlinks, and opens `log_path` for append
/// (`0o600` on Unix).
#[must_use]
pub fn try_open_log_file(log_path: &Path) -> Option<File> {
    if let Some(parent) = log_path.parent()
        && !parent.as_os_str().is_empty()
        && ensure_private_dir(parent).is_err()
    {
        return None;
    }

    if let Ok(meta) = fs::symlink_metadata(log_path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return None;
    }

    drop(rotate_log_file_if_oversized(
        log_path,
        DEFAULT_LOG_ROTATE_BYTES,
    ));

    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }

    let file = opts.open(log_path).ok()?;
    drop(enforce_private_file_permissions(log_path));
    Some(file)
}

/// Zero-allocation prefilter returning `false` for ordinary log lines that cannot contain
/// credentials, tokens, PEM blocks, or sensitive key/value pairs.
#[must_use]
pub fn may_contain_secret(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() < 6 {
        return false;
    }
    if raw.contains("-----") || raw.contains("eyJ") || raw.contains("k8s-aws-v1.") {
        return true;
    }
    if raw.contains("://") && raw.contains('@') {
        return true;
    }
    for prefix in [
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "sk-",
        "gsk_",
        "xai-",
        "hf_",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "AIza",
        "AKIA",
        "ASIA",
    ] {
        if raw.contains(prefix) {
            return true;
        }
    }

    let has_kv_delim = bytes
        .iter()
        .any(|&b| matches!(b, b'=' | b':' | b'?' | b'&'));
    let has_space = bytes.contains(&b' ');
    if !has_kv_delim && !has_space {
        return false;
    }

    // Case-insensitive ASCII scan without allocating a lowercased String.
    contains_ascii_icase(bytes, b"bearer ")
        || contains_ascii_icase(bytes, b"basic ")
        || (has_kv_delim
            && (contains_ascii_icase(bytes, b"key")
                || contains_ascii_icase(bytes, b"token")
                || contains_ascii_icase(bytes, b"secret")
                || contains_ascii_icase(bytes, b"auth")
                || contains_ascii_icase(bytes, b"pass")
                || contains_ascii_icase(bytes, b"pwd")
                || contains_ascii_icase(bytes, b"sig")
                || contains_ascii_icase(bytes, b"cred")
                || contains_ascii_icase(bytes, b"certificate")
                || contains_ascii_icase(bytes, b"dockerconfig")
                || contains_ascii_icase(bytes, b"kubeconfig")
                || contains_ascii_icase(bytes, b"cookie")))
}

fn contains_ascii_icase(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return false;
    }
    haystack
        .windows(needle_lower.len())
        .any(|win| win.eq_ignore_ascii_case(needle_lower))
}

/// Capture-time inline secret redactor (Layer 0.5, zero dependency on `clustivo-core`).
///
/// Strips URL userinfo, sensitive query params, `Bearer`/`Basic` auth headers, JWTs,
/// EKS `k8s-aws-v1.*` tokens, provider API keys, PEM private key blocks, and sensitive
/// Kubernetes/config `key=value` or `key: value` pairs while keeping local file paths usable.
#[must_use]
pub fn scrub_platform_secrets(raw: &str) -> String {
    if !may_contain_secret(raw) {
        return raw.to_owned();
    }

    let mut out_lines = Vec::new();
    let mut in_pem = false;
    let mut yaml_block_parent_indent: Option<usize> = None;
    for line in raw.lines() {
        let upper = line.to_ascii_uppercase();
        if upper.contains("-----BEGIN ")
            && (upper.contains("PRIVATE KEY-----") || upper.contains("CERTIFICATE-----"))
        {
            in_pem = true;
            yaml_block_parent_indent = None;
            out_lines.push(REDACTED.to_owned());
            if upper.contains("-----END ") {
                in_pem = false;
            }
            continue;
        }
        if in_pem {
            let trimmed = line.trim();
            if trimmed.starts_with("```") || trimmed == "---" || trimmed.starts_with("##") {
                in_pem = false;
            } else {
                out_lines.push(REDACTED.to_owned());
                if upper.contains("-----END ") {
                    in_pem = false;
                }
                continue;
            }
        }

        if let Some(parent_indent) = yaml_block_parent_indent {
            if line.trim().is_empty() {
                out_lines.push(String::new());
                continue;
            }
            let cur_indent = leading_indent_bytes(line);
            if cur_indent > parent_indent {
                let mut redacted_line = String::with_capacity(cur_indent + REDACTED.len());
                redacted_line.push_str(&line[..cur_indent]);
                redacted_line.push_str(REDACTED);
                out_lines.push(redacted_line);
                continue;
            }
            yaml_block_parent_indent = None;
        }

        if let Some(block_indent) = detect_sensitive_yaml_block_scalar(line) {
            yaml_block_parent_indent = Some(block_indent);
        }

        let mut s = std::borrow::Cow::Borrowed(line);
        if s.contains("://") && s.contains('@') {
            s = std::borrow::Cow::Owned(scrub_url_userinfo(&s));
        }
        if s.contains('?') || s.contains('&') {
            s = std::borrow::Cow::Owned(scrub_sensitive_query_params(&s));
        }
        if line_has_http_auth_scheme(&s) {
            s = std::borrow::Cow::Owned(scrub_http_auth_schemes(&s));
        }
        if line_has_known_token_prefix(&s) {
            s = std::borrow::Cow::Owned(scrub_known_token_prefixes(&s));
        }
        if s.contains("eyJ") {
            s = std::borrow::Cow::Owned(scrub_jwts(&s));
        }
        if s.contains('=') || s.contains(':') {
            s = std::borrow::Cow::Owned(scrub_sensitive_kv_pairs(&s));
        }
        out_lines.push(s.into_owned());
    }

    let mut joined = out_lines.join("\n");
    if raw.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

fn line_has_http_auth_scheme(line: &str) -> bool {
    let bytes = line.as_bytes();
    bytes.windows(7).any(|w| w.eq_ignore_ascii_case(b"bearer "))
        || bytes.windows(6).any(|w| w.eq_ignore_ascii_case(b"basic "))
}

fn line_has_known_token_prefix(line: &str) -> bool {
    const MARKERS: &[&str] = &[
        "k8s-aws-v1.",
        "github_pat_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "sk-",
        "gsk_",
        "xai-",
        "hf_",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "AIza",
        "AKIA",
        "ASIA",
    ];
    MARKERS.iter().any(|m| line.contains(m))
}

fn leading_indent_bytes(line: &str) -> usize {
    line.bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .count()
}

fn is_yaml_block_scalar_indicator(val: &str) -> bool {
    let bytes = val.as_bytes();
    if bytes.is_empty() || bytes.len() > 3 {
        return false;
    }
    if bytes[0] != b'|' && bytes[0] != b'>' {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| matches!(b, b'-' | b'+' | b'1'..=b'9'))
}

fn detect_sensitive_yaml_block_scalar(line: &str) -> Option<usize> {
    let base_indent = leading_indent_bytes(line);
    let mut trimmed = &line[base_indent..];
    if let Some(after_dash) = trimmed.strip_prefix("- ") {
        trimmed = after_dash.trim_start();
    }
    let colon_idx = trimmed.find(':')?;
    if trimmed[colon_idx..].starts_with("://") {
        return None;
    }
    let key = trimmed[..colon_idx].trim();
    if !is_sensitive_kv_key(key) {
        return None;
    }
    let after_colon = trimmed[colon_idx + 1..].trim_start();
    let indicator = after_colon
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_end_matches('#');
    if is_yaml_block_scalar_indicator(indicator) {
        Some(base_indent)
    } else {
        None
    }
}

fn is_url_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'"' | b'\'' | b'<' | b'>' | b')' | b']' | b'}' | b',' | b';'
        )
}

fn scrub_url_userinfo(line: &str) -> String {
    if !line.contains("://") || !line.contains('@') {
        return line.to_owned();
    }
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < bytes.len() {
        if let Some(rel) = line[i..].find("://") {
            let scheme_end = i + rel + 3;
            out.push_str(&line[i..scheme_end]);
            let mut authority_end = scheme_end;
            while authority_end < bytes.len()
                && !is_url_delimiter(bytes[authority_end])
                && bytes[authority_end] != b'/'
                && bytes[authority_end] != b'?'
                && bytes[authority_end] != b'#'
            {
                authority_end += 1;
            }
            let authority = &line[scheme_end..authority_end];
            if let Some(at_pos) = authority.rfind('@') {
                out.push_str(REDACTED);
                out.push_str(&authority[at_pos..]);
            } else {
                out.push_str(authority);
            }
            i = authority_end;
        } else {
            out.push_str(&line[i..]);
            break;
        }
    }
    out
}

fn is_sensitive_query_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "x-amz-signature"
            | "x-amz-credential"
            | "x-amz-security-token"
            | "access_token"
            | "refresh_token"
            | "id_token"
            | "api_key"
            | "apikey"
            | "token"
            | "sig"
            | "signature"
            | "secret"
            | "client_secret"
            | "password"
            | "passwd"
            | "pwd"
            | "auth"
            | "key"
    )
}

fn scrub_sensitive_query_params(line: &str) -> String {
    if !line.contains('?') && !line.contains('&') {
        return line.to_owned();
    }
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'?' || b == b'&' {
            out.push(b as char);
            i += 1;
            let key_start = i;
            while i < bytes.len()
                && bytes[i] != b'='
                && bytes[i] != b'&'
                && !is_url_delimiter(bytes[i])
                && bytes[i] != b'#'
            {
                i += 1;
            }
            let key = &line[key_start..i];
            out.push_str(key);
            if i < bytes.len() && bytes[i] == b'=' {
                out.push('=');
                i += 1;
                let val_start = i;
                while i < bytes.len()
                    && bytes[i] != b'&'
                    && !is_url_delimiter(bytes[i])
                    && bytes[i] != b'#'
                {
                    i += 1;
                }
                if is_sensitive_query_key(key) && i > val_start {
                    out.push_str(REDACTED);
                } else {
                    out.push_str(&line[val_start..i]);
                }
            }
        } else {
            let ch = line[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/' | b'=' | b'~')
}

fn scrub_http_auth_schemes(line: &str) -> String {
    let mut current = line.to_owned();
    for scheme in ["Bearer ", "Basic "] {
        current = scrub_scheme_token(&current, scheme);
    }
    current
}

fn scrub_scheme_token(line: &str, scheme: &str) -> String {
    let scheme_bytes = scheme.as_bytes();
    let bytes = line.as_bytes();
    if bytes.len() < scheme_bytes.len() + 4 {
        return line.to_owned();
    }
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < bytes.len() {
        let boundary_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if boundary_ok
            && i + scheme_bytes.len() <= bytes.len()
            && bytes[i..i + scheme_bytes.len()].eq_ignore_ascii_case(scheme_bytes)
        {
            out.push_str(&line[i..i + scheme_bytes.len()]);
            let mut j = i + scheme_bytes.len();
            while j < bytes.len() && bytes[j] == b' ' {
                out.push(' ');
                j += 1;
            }
            let tok_start = j;
            while j < bytes.len() && is_token_char(bytes[j]) {
                j += 1;
            }
            let token = &line[tok_start..j];
            if token.len() >= 6 && token != REDACTED {
                out.push_str(REDACTED);
            } else {
                out.push_str(token);
            }
            i = j;
        } else {
            let ch = line[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn scrub_known_token_prefixes(line: &str) -> String {
    const PREFIXES: &[(&str, usize)] = &[
        ("k8s-aws-v1.", 8),
        ("github_pat_", 10),
        ("ghp_", 10),
        ("gho_", 10),
        ("ghu_", 10),
        ("ghs_", 10),
        ("ghr_", 10),
        ("sk-", 10),
        ("gsk_", 10),
        ("xai-", 10),
        ("hf_", 10),
        ("xoxb-", 8),
        ("xoxp-", 8),
        ("xoxa-", 8),
        ("AIza", 12),
        ("AKIA", 12),
        ("ASIA", 12),
    ];

    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < bytes.len() {
        let boundary_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        let mut matched = None;
        if boundary_ok {
            for &(prefix, min_tail) in PREFIXES {
                if line[i..].starts_with(prefix) {
                    let mut j = i + prefix.len();
                    while j < bytes.len() && is_token_char(bytes[j]) {
                        j += 1;
                    }
                    if j - (i + prefix.len()) >= min_tail {
                        matched = Some(j);
                        break;
                    }
                }
            }
        }
        if let Some(end) = matched {
            out.push_str(REDACTED);
            i = end;
        } else {
            let ch = line[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn scrub_jwts(line: &str) -> String {
    if !line.contains("eyJ") {
        return line.to_owned();
    }
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < bytes.len() {
        if line[i..].starts_with("eyJ") {
            let mut j = i;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric()
                    || matches!(bytes[j], b'-' | b'_' | b'.' | b'='))
            {
                j += 1;
            }
            let cand = &line[i..j];
            let mut parts = cand.split('.');
            if let (Some(p1), Some(p2), Some(p3), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
                && p1.len() >= 8
                && p2.len() >= 8
                && p3.len() >= 8
            {
                out.push_str(REDACTED);
                i = j;
                continue;
            }
        }
        let ch = line[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_sensitive_kv_key(key: &str) -> bool {
    let clean = key
        .trim()
        .trim_matches(|c: char| matches!(c, '"' | '\'' | '{' | '[' | '(' | ',' | ';'));
    let lower = clean.to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    matches!(
        lower.as_str(),
        "password"
            | "passwd"
            | "pwd"
            | "token"
            | "id-token"
            | "id_token"
            | "refresh-token"
            | "refresh_token"
            | "access-token"
            | "access_token"
            | "client-secret"
            | "client_secret"
            | "api-key"
            | "api_key"
            | "apikey"
            | "x-api-key"
            | "secret"
            | "secret-key"
            | "secret_key"
            | "private-key"
            | "private_key"
            | "authorization"
            | "cookie"
            | "set-cookie"
            | "aws_secret_access_key"
            | "certificate-authority-data"
            | "client-certificate-data"
            | "client-key-data"
            | "tls.key"
            | ".dockerconfigjson"
            | ".dockercfg"
            | "kubeconfig"
    ) || lower.ends_with("_secret")
        || lower.ends_with("-secret")
        || lower.ends_with("_token")
        || lower.ends_with("-token")
        || lower.ends_with("_password")
        || lower.ends_with("-password")
        || lower.ends_with("_pass")
        || lower.ends_with("-pass")
        || lower.ends_with("-key-data")
        || lower.ends_with("_private_key")
        || lower.ends_with("-private-key")
        || lower.ends_with(".key")
}

fn scrub_sensitive_kv_pairs(line: &str) -> String {
    let mut current = line.to_owned();
    for _ in 0..8 {
        let Some(next) = scrub_one_sensitive_kv_pair(&current) else {
            break;
        };
        if next == current {
            break;
        }
        current = next;
    }
    current
}

fn scrub_one_sensitive_kv_pair(line: &str) -> Option<String> {
    let bytes = line.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'=' || bytes[idx] == b':' {
            // Do not treat `://` URL schemes as key:value.
            if bytes[idx] == b':' && line[idx..].starts_with("://") {
                idx += 3;
                continue;
            }
            // Walk backwards to capture the key token (supporting optional quotes around JSON keys).
            let mut key_end = idx;
            while key_end > 0 && bytes[key_end - 1].is_ascii_whitespace() {
                key_end -= 1;
            }
            let mut key_start = key_end;
            while key_start > 0
                && (bytes[key_start - 1].is_ascii_alphanumeric()
                    || matches!(bytes[key_start - 1], b'_' | b'-' | b'.' | b'"' | b'\''))
            {
                key_start -= 1;
            }
            let raw_key = &line[key_start..key_end];
            if is_sensitive_kv_key(raw_key) {
                let mut val_start = idx + 1;
                while val_start < bytes.len() && bytes[val_start].is_ascii_whitespace() {
                    val_start += 1;
                }
                if val_start >= bytes.len() {
                    idx += 1;
                    continue;
                }
                // Check if quoted string value
                let (val_inner_start, val_inner_end) =
                    if bytes[val_start] == b'"' || bytes[val_start] == b'\'' {
                        let quote = bytes[val_start];
                        let mut j = val_start + 1;
                        while j < bytes.len() {
                            if bytes[j] == b'\\' && j + 1 < bytes.len() {
                                j += 2;
                                continue;
                            }
                            if bytes[j] == quote {
                                break;
                            }
                            j += 1;
                        }
                        (val_start + 1, j)
                    } else {
                        let mut j = val_start;
                        while j < bytes.len()
                            && !bytes[j].is_ascii_whitespace()
                            && !matches!(bytes[j], b',' | b';' | b')' | b']' | b'}' | b'&')
                        {
                            j += 1;
                        }
                        (val_start, j)
                    };

                let val = &line[val_inner_start..val_inner_end];
                if !val.is_empty()
                    && val != REDACTED
                    && val != "null"
                    && val != "None"
                    && val != "true"
                    && val != "false"
                    && !is_yaml_block_scalar_indicator(val)
                    && !val.starts_with('{')
                    && !val.starts_with('[')
                {
                    let mut rebuilt = String::with_capacity(line.len());
                    rebuilt.push_str(&line[..val_inner_start]);
                    rebuilt.push_str(REDACTED);
                    rebuilt.push_str(&line[val_inner_end..]);
                    return Some(rebuilt);
                }
            }
        }
        idx += 1;
    }
    None
}

/// Redacts OS home-directory usernames (`/Users/<name>`, `/home/<name>`, `<drive>:\Users\<name>`)
/// to `<user>`.
#[must_use]
pub fn redact_home_path_segments(raw: &str) -> String {
    let mut s = redact_prefix_username(raw, "/Users/", false);
    s = redact_prefix_username(&s, "/home/", false);
    s = redact_windows_users_path(&s);
    s
}

fn is_path_sep(b: u8) -> bool {
    b == b'/' || b == b'\\'
}

fn is_path_terminator(b: u8) -> bool {
    is_path_sep(b)
        || b.is_ascii_whitespace()
        || matches!(
            b,
            b'"' | b'\'' | b'`' | b':' | b';' | b',' | b')' | b']' | b'}' | b'>'
        )
}

fn redact_prefix_username(input: &str, prefix: &str, case_insensitive: bool) -> String {
    let bytes = input.as_bytes();
    let p_bytes = prefix.as_bytes();
    if bytes.len() <= p_bytes.len() {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        let matched = i + p_bytes.len() <= bytes.len()
            && if case_insensitive {
                bytes[i..i + p_bytes.len()].eq_ignore_ascii_case(p_bytes)
            } else {
                &bytes[i..i + p_bytes.len()] == p_bytes
            };
        if matched {
            out.push_str(&input[i..i + p_bytes.len()]);
            let seg_start = i + p_bytes.len();
            // Already redacted: skip `<user>` verbatim so `>` in `is_path_terminator`
            // never turns `/Users/<user>/...` into `/Users/<user>>/...` on a second pass.
            if input[seg_start..].starts_with("<user>") {
                out.push_str("<user>");
                i = seg_start + "<user>".len();
                continue;
            }
            let mut seg_end = seg_start;
            while seg_end < bytes.len() && !is_path_terminator(bytes[seg_end]) {
                seg_end += 1;
            }
            let seg = &input[seg_start..seg_end];
            if !seg.is_empty() && seg != "<user>" && seg != "Shared" && seg != "Public" {
                out.push_str("<user>");
            } else {
                out.push_str(seg);
            }
            i = seg_end;
        } else {
            let ch = input[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn redact_windows_users_path(input: &str) -> String {
    let bytes = input.as_bytes();
    if bytes.len() < 10 {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 9 <= bytes.len()
            && bytes[i].is_ascii_alphabetic()
            && bytes[i + 1] == b':'
            && is_path_sep(bytes[i + 2])
            && bytes[i + 3..i + 8].eq_ignore_ascii_case(b"users")
            && is_path_sep(bytes[i + 8])
        {
            out.push_str(&input[i..i + 9]);
            let seg_start = i + 9;
            if input[seg_start..].starts_with("<user>") {
                out.push_str("<user>");
                i = seg_start + "<user>".len();
                continue;
            }
            let mut seg_end = seg_start;
            while seg_end < bytes.len() && !is_path_terminator(bytes[seg_end]) {
                seg_end += 1;
            }
            let seg = &input[seg_start..seg_end];
            if !seg.is_empty() && seg != "<user>" && !seg.eq_ignore_ascii_case("Public") {
                out.push_str("<user>");
            } else {
                out.push_str(seg);
            }
            i = seg_end;
        } else {
            let ch = input[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Normalizes a Rust source callsite (`file:line`) relative to workspace `crates/` or scrubs
/// home-directory segments on external paths.
#[must_use]
pub fn normalize_callsite(file: &str, line: u32) -> String {
    let slash_norm = file.replace('\\', "/");
    if let Some(pos) = slash_norm.find("crates/") {
        return format!("{}:{line}", &slash_norm[pos..]);
    }
    format!("{}:{line}", redact_home_path_segments(&slash_norm))
}

/// Infers an [`AppErrorSource`] from a `tracing` target module path and optional `error_code`.
#[must_use]
pub fn infer_app_error_source(target: &str, error_code: Option<&str>) -> AppErrorSource {
    if error_code.is_some_and(|c| c.eq_ignore_ascii_case("PANIC")) {
        return AppErrorSource::Panic;
    }
    let lower = target.to_ascii_lowercase();
    if lower.contains("updater") {
        AppErrorSource::Updater
    } else if lower.contains("mcp") {
        AppErrorSource::Mcp
    } else if lower.contains("ai_acp") || lower.contains("::ai") {
        AppErrorSource::Ai
    } else if lower.contains("plugin") || lower.contains("wasm_abi") {
        AppErrorSource::Plugin
    } else if lower.starts_with("clustivo_k8s") {
        AppErrorSource::K8s
    } else if lower.starts_with("clustivo_helm") {
        AppErrorSource::Helm
    } else if lower.starts_with("clustivo_terminal") {
        AppErrorSource::Terminal
    } else if lower.starts_with("clustivo_platform") {
        AppErrorSource::Platform
    } else if lower.starts_with("clustivo_gui") {
        AppErrorSource::Gui
    } else if lower.starts_with("clustivo_core") {
        AppErrorSource::Core
    } else {
        AppErrorSource::Tracing
    }
}

/// Returns `true` for routine startup session banners written to `clustivo.log` but suppressed
/// from the live in-app Error Logs UI.
#[must_use]
pub fn is_routine_session_banner(message: &str) -> bool {
    let trimmed = message.trim();
    trimmed.starts_with("clustivo-gui session started")
        || trimmed.starts_with("clustivo-cli session started")
        || trimmed.starts_with("clustivo-daemon session started")
}

/// Returns `true` for known benign upstream library noise suppressed before file/UI capture.
#[must_use]
pub fn is_benign_upstream_warning(target: &str, level: &Level, message: &str) -> bool {
    if *level == Level::WARN
        && target.starts_with("winit::platform_impl::macos::window_delegate")
        && message.contains("got screen with invalid display ID")
    {
        return true;
    }
    // `kube-client`'s tower HTTP middleware logs `tracing::error!("failed with status ...")`
    // and `tracing::error!("failed with error ...")` on EVERY non-2xx or transport error —
    // including optional discovery/Prometheus probes that Clustivo degrades gracefully on, and
    // real K8s failures that Clustivo already records via `clustivo_k8s` with cluster_id,
    // error_code, and full root-cause error chain.
    if target == "kube_client::client::builder"
        && (message.starts_with("failed with status ") || message.starts_with("failed with error "))
    {
        return true;
    }
    // Kubernetes API servers / ingress proxies routinely close long-lived watch connections
    // without a TLS `close_notify` frame; `kube-runtime::watcher` transparently reconnects
    // from the last `resourceVersion`, so `kube_client::client`'s `eof in poll` WARN is benign.
    *level == Level::WARN
        && target == "kube_client::client"
        && message.starts_with("eof in poll:")
        && (message.contains("UnexpectedEof")
            || message.contains("peer closed connection without sending TLS close_notify"))
}

/// Bounded, thread-safe live diagnostic ring buffer with 60-second burst deduplication.
pub struct DiagnosticRingBuffer {
    capacity: usize,
    next_id: AtomicU64,
    entries: Mutex<VecDeque<AppErrorLogEntry>>,
}

impl DiagnosticRingBuffer {
    /// Creates a ring buffer with the given `capacity` (clamped to at least 1).
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            next_id: AtomicU64::new(1),
            entries: Mutex::new(VecDeque::with_capacity(capacity.max(1))),
        }
    }

    /// Returns the highest assigned monotonic ID (`0` if empty/unused).
    #[must_use]
    pub fn latest_id(&self) -> u64 {
        self.next_id.load(Ordering::Acquire).saturating_sub(1)
    }

    /// Records `entry` into the ring buffer, collapsing matching live bursts within 60 seconds.
    ///
    /// When called from inside the diagnostic panic hook, uses non-blocking `try_lock()` so a
    /// panic while holding the ring lock can never deadlock.
    pub fn record_entry(&self, mut entry: AppErrorLogEntry) -> Option<AppErrorLogEntry> {
        let _reentry = DiagnosticReentryGuard::enter();
        let in_panic = IN_DIAGNOSTIC_PANIC_HOOK.with(Cell::get);

        let mut guard = if in_panic {
            match self.entries.try_lock() {
                Ok(g) => g,
                Err(TryLockError::Poisoned(p)) => p.into_inner(),
                Err(TryLockError::WouldBlock) => return None,
            }
        } else {
            match self.entries.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            }
        };

        entry.occurrence_count = entry.occurrence_count.max(1);
        if entry.first_seen_epoch_ms.is_none() {
            entry.first_seen_epoch_ms = Some(entry.timestamp_epoch_ms);
        }
        if entry.last_seen_epoch_ms.is_none() {
            entry.last_seen_epoch_ms = Some(entry.timestamp_epoch_ms);
        }

        if entry.origin == AppErrorLogOrigin::Live {
            let scan_start = guard.len().saturating_sub(BURST_DEDUP_SCAN_DEPTH);
            let match_pos = (scan_start..guard.len()).rev().find(|&idx| {
                let prev = &guard[idx];
                prev.origin == AppErrorLogOrigin::Live
                    && prev.severity == entry.severity
                    && prev.source == entry.source
                    && prev.target == entry.target
                    && prev.message == entry.message
                    && prev.callsite == entry.callsite
                    && prev.cluster_id == entry.cluster_id
                    && (entry.timestamp_epoch_ms - prev.timestamp_epoch_ms).abs()
                        <= BURST_DEDUP_WINDOW_MS
            });

            if let Some(pos) = match_pos
                && let Some(mut existing) = guard.remove(pos)
            {
                let fresh_id = self.next_id.fetch_add(1, Ordering::AcqRel);
                existing.id = fresh_id;
                existing.occurrence_count = existing
                    .occurrence_count
                    .saturating_add(entry.occurrence_count);
                let prev_first = existing
                    .first_seen_epoch_ms
                    .unwrap_or(existing.timestamp_epoch_ms);
                let inc_first = entry
                    .first_seen_epoch_ms
                    .unwrap_or(entry.timestamp_epoch_ms);
                let prev_last = existing
                    .last_seen_epoch_ms
                    .unwrap_or(existing.timestamp_epoch_ms);
                let inc_last = entry.last_seen_epoch_ms.unwrap_or(entry.timestamp_epoch_ms);
                existing.first_seen_epoch_ms = Some(prev_first.min(inc_first));
                existing.last_seen_epoch_ms = Some(prev_last.max(inc_last));
                existing.timestamp_epoch_ms =
                    existing.timestamp_epoch_ms.max(entry.timestamp_epoch_ms);

                if existing.error_kind.is_none() {
                    existing.error_kind = entry.error_kind;
                }
                if existing.error_code.is_none() {
                    existing.error_code = entry.error_code;
                }
                if existing.os_errno.is_none() {
                    existing.os_errno = entry.os_errno;
                }
                if existing.thread_name.is_none() {
                    existing.thread_name = entry.thread_name;
                }
                if existing.span_trace.is_empty() && !entry.span_trace.is_empty() {
                    existing.span_trace = entry.span_trace;
                }
                if existing.session_id.is_none() {
                    existing.session_id = entry.session_id;
                }
                if existing.app_version.is_none() {
                    existing.app_version = entry.app_version;
                }
                if existing.schema_version.is_none() {
                    existing.schema_version = entry.schema_version;
                }
                existing.detail =
                    merge_burst_detail(existing.detail.as_deref(), entry.detail.as_deref());

                let out = existing.clone();
                guard.push_back(existing);
                return Some(out);
            }
        }

        let fresh_id = self.next_id.fetch_add(1, Ordering::AcqRel);
        entry.id = fresh_id;
        while guard.len() >= self.capacity {
            let _ = guard.pop_front();
        }
        let out = entry.clone();
        guard.push_back(entry);
        Some(out)
    }

    /// Returns all entries with `id > after_id`, ordered oldest-to-newest by monotonic ID.
    #[must_use]
    pub fn entries_since(&self, after_id: u64) -> Vec<AppErrorLogEntry> {
        let guard = match self.entries.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        guard.iter().filter(|e| e.id > after_id).cloned().collect()
    }

    /// Returns a snapshot of all entries currently in the ring buffer (newest-first).
    #[must_use]
    pub fn snapshot(&self) -> Vec<AppErrorLogEntry> {
        let guard = match self.entries.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        guard.iter().rev().cloned().collect()
    }

    /// Removes all entries from the ring buffer.
    pub fn clear(&self) {
        let mut guard = match self.entries.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        guard.clear();
    }
}

/// Returns the process-wide 500-entry [`DiagnosticRingBuffer`].
#[must_use]
pub fn global_diagnostic_ring() -> &'static DiagnosticRingBuffer {
    GLOBAL_DIAGNOSTIC_RING
        .get_or_init(|| DiagnosticRingBuffer::with_capacity(DEFAULT_DIAGNOSTIC_RING_CAPACITY))
}

/// Bounded ring buffer retaining the most recent 15 sanitized user/runtime breadcrumbs.
pub struct BreadcrumbRingBuffer {
    capacity: usize,
    items: Mutex<VecDeque<DiagnosticBreadcrumb>>,
}

impl BreadcrumbRingBuffer {
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            items: Mutex::new(VecDeque::with_capacity(capacity.max(1))),
        }
    }

    /// Pushes a scrubbed single-line breadcrumb summary (capped at 160 chars).
    pub fn record(&self, kind: DiagnosticBreadcrumbKind, summary: &str) {
        let scrubbed = scrub_platform_secrets(summary);
        let single_line: String = scrubbed
            .replace(['\r', '\n'], " ")
            .trim()
            .chars()
            .take(MAX_BREADCRUMB_CHARS)
            .collect();
        if single_line.is_empty() {
            return;
        }
        let mut guard = match self.items.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let now = current_epoch_ms();
        // Coalesce consecutive identical navigation breadcrumbs so repeated clicks or
        // re-dispatched view activations do not spam the 15-entry ring buffer.
        if kind == DiagnosticBreadcrumbKind::Nav
            && let Some(last) = guard.back_mut()
            && last.kind == kind
            && last.summary == single_line
        {
            last.timestamp_epoch_ms = now;
            return;
        }
        while guard.len() >= self.capacity {
            let _ = guard.pop_front();
        }
        guard.push_back(DiagnosticBreadcrumb {
            timestamp_epoch_ms: now,
            kind,
            summary: single_line,
        });
    }

    /// Returns all stored breadcrumbs oldest-to-newest.
    #[must_use]
    pub fn snapshot(&self) -> Vec<DiagnosticBreadcrumb> {
        let guard = match self.items.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        guard.iter().cloned().collect()
    }

    /// Clears all stored breadcrumbs.
    pub fn clear(&self) {
        let mut guard = match self.items.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        guard.clear();
    }
}

/// Returns the process-wide 15-entry [`BreadcrumbRingBuffer`].
#[must_use]
pub fn global_breadcrumbs() -> &'static BreadcrumbRingBuffer {
    GLOBAL_BREADCRUMBS
        .get_or_init(|| BreadcrumbRingBuffer::with_capacity(DEFAULT_BREADCRUMB_CAPACITY))
}

/// Convenience helper recording a scrubbed breadcrumb into [`global_breadcrumbs()`].
pub fn record_breadcrumb(kind: DiagnosticBreadcrumbKind, summary: &str) {
    global_breadcrumbs().record(kind, summary);
}

/// Installs an idempotent, deadlock-safe panic hook that scrubs panic payloads and locations,
/// emits `tracing::error!(error_code = "PANIC", ...)` (and ensures capture in
/// [`global_diagnostic_ring()`] via `try_lock`), and chains onto the previous panic hook.
pub fn install_diagnostic_panic_hook() {
    DIAGNOSTIC_PANIC_HOOK_ONCE.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let payload_str = if let Some(s) = info.payload().downcast_ref::<&str>() {
                (*s).to_owned()
            } else if let Some(s) = info.payload().downcast_ref::<String>() {
                s.clone()
            } else {
                "non-string panic payload".to_owned()
            };
            let location = info
                .location()
                .map(|loc| (loc.file(), loc.line(), loc.column()));
            let thread_name = std::thread::current().name().map(str::to_owned);
            record_panic_diagnostic(&payload_str, location, thread_name.as_deref());
            prev(info);
        }));
    });
}

/// Scrubs and records a panic into `tracing` + [`global_diagnostic_ring()`] with recursion and
/// deadlock protection (`IN_DIAGNOSTIC_PANIC_HOOK` + `DIAGNOSTIC_REENTRY_DEPTH` + `try_lock`).
pub fn record_panic_diagnostic(
    raw_payload: &str,
    location: Option<(&str, u32, u32)>,
    thread_name: Option<&str>,
) {
    let already_in_panic = IN_DIAGNOSTIC_PANIC_HOOK.with(Cell::get);
    let in_reentry = DIAGNOSTIC_REENTRY_DEPTH.with(|d| d.get() > 0);
    if already_in_panic || in_reentry {
        return;
    }

    let _panic_guard = PanicHookFlagGuard::enter();
    let scrubbed_payload =
        redact_home_path_segments(&scrub_platform_secrets(raw_payload)).replace(['\r', '\n'], " ");
    let callsite =
        location.map(|(file, line, col)| format!("{}:{col}", normalize_callsite(file, line)));
    let location_str = callsite.as_deref().unwrap_or("<unknown>");
    let thread_str = thread_name.unwrap_or("unnamed");

    let ring = global_diagnostic_ring();
    let before_id = ring.latest_id();

    tracing::error!(
        error_code = "PANIC",
        location = %location_str,
        payload = %scrubbed_payload,
        thread = %thread_str,
        "unhandled panic: {scrubbed_payload}"
    );

    // If no TracingDiagnosticLayer was installed in this process/test, record directly via try_lock.
    if ring.latest_id() == before_id {
        let now = current_epoch_ms();
        let entry = AppErrorLogEntry {
            id: 0,
            timestamp_epoch_ms: now,
            severity: AppErrorSeverity::Panic,
            source: AppErrorSource::Panic,
            target: "panic".to_owned(),
            error_kind: None,
            error_code: Some("PANIC".to_owned()),
            os_errno: None,
            cluster_id: None,
            message: format!("unhandled panic: {scrubbed_payload}"),
            detail: Some(format!(
                "location={location_str}\nthread={thread_str}\npayload={scrubbed_payload}"
            )),
            callsite,
            thread_name: Some(thread_str.to_owned()),
            span_trace: Vec::new(),
            session_id: current_session_id().map(str::to_owned),
            app_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            schema_version: Some(LATEST_SCHEMA_VERSION),
            origin: AppErrorLogOrigin::Live,
            occurrence_count: 1,
            first_seen_epoch_ms: Some(now),
            last_seen_epoch_ms: Some(now),
        };
        let _ = ring.record_entry(entry);
    }
}

#[derive(Clone, Debug)]
struct SpanSummary {
    text: String,
}

#[derive(Default)]
struct FieldCollector {
    message: Option<String>,
    error_code: Option<String>,
    os_errno: Option<i32>,
    cluster_id: Option<String>,
    extras: Vec<(String, String)>,
}

impl FieldCollector {
    fn push_value(&mut self, field: &Field, value: String) {
        let name = field.name();
        let scrubbed = scrub_platform_secrets(&value);
        match name {
            "message" => self.message = Some(scrubbed),
            "error_code" => self.error_code = Some(scrubbed),
            "os_errno" => {
                if let Ok(n) = scrubbed.parse::<i32>() {
                    self.os_errno = Some(n);
                }
            }
            "cluster_id" => {
                if !scrubbed.is_empty() {
                    self.cluster_id = Some(scrubbed);
                }
            }
            _ => self.extras.push((name.to_owned(), scrubbed)),
        }
    }

    fn format_span(&self, span_name: &str) -> String {
        let mut out = span_name.to_owned();
        if !self.extras.is_empty() || self.cluster_id.is_some() {
            out.push('{');
            let mut first = true;
            if let Some(ref cid) = self.cluster_id {
                let _ = write!(out, "cluster_id={cid}").ok();
                first = false;
            }
            for (k, v) in &self.extras {
                if !first {
                    out.push_str(", ");
                }
                let _ = write!(out, "{k}={v}").ok();
                first = false;
            }
            out.push('}');
        }
        out.chars().take(MAX_SPAN_FRAME_CHARS).collect()
    }
}

impl Visit for FieldCollector {
    fn record_i64(&mut self, field: &Field, value: i64) {
        if field.name() == "os_errno" {
            self.os_errno = i32::try_from(value).ok();
        } else {
            self.push_value(field, value.to_string());
        }
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.push_value(field, value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.push_value(field, value.to_string());
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.push_value(field, value.to_owned());
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.push_value(field, value.to_string());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.push_value(field, format!("{value:?}"));
    }
}

/// `tracing_subscriber::Layer` capturing `ERROR`, `WARN`, and `clustivo*` `INFO` events into
/// [`DiagnosticRingBuffer`] with scrubbed fields, span traces, and normalized callsites.
pub struct TracingDiagnosticLayer {
    ring: &'static DiagnosticRingBuffer,
}

impl TracingDiagnosticLayer {
    /// Creates a layer backed by [`global_diagnostic_ring()`].
    #[must_use]
    pub fn global() -> Self {
        Self {
            ring: global_diagnostic_ring(),
        }
    }

    /// Creates a layer backed by an explicit static ring buffer (useful for isolated tests).
    #[must_use]
    pub const fn with_ring(ring: &'static DiagnosticRingBuffer) -> Self {
        Self { ring }
    }
}

impl<S> Layer<S> for TracingDiagnosticLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_new_span(
        &self,
        attrs: &tracing::span::Attributes<'_>,
        id: &tracing::span::Id,
        ctx: Context<'_, S>,
    ) {
        let _reentry = DiagnosticReentryGuard::enter();
        if let Some(span) = ctx.span(id) {
            let mut collector = FieldCollector::default();
            attrs.record(&mut collector);
            let text = collector.format_span(attrs.metadata().name());
            span.extensions_mut().insert(SpanSummary { text });
        }
    }

    fn on_record(
        &self,
        id: &tracing::span::Id,
        values: &tracing::span::Record<'_>,
        ctx: Context<'_, S>,
    ) {
        let _reentry = DiagnosticReentryGuard::enter();
        if let Some(span) = ctx.span(id) {
            let mut collector = FieldCollector::default();
            values.record(&mut collector);
            let name = span.metadata().name();
            let updated = collector.format_span(name);
            let mut exts = span.extensions_mut();
            if let Some(existing) = exts.get_mut::<SpanSummary>() {
                if !collector.extras.is_empty() || collector.cluster_id.is_some() {
                    existing.text = updated;
                }
            } else {
                exts.insert(SpanSummary { text: updated });
            }
        }
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        if DIAGNOSTIC_REENTRY_DEPTH.with(|d| d.get() > 0) {
            return;
        }
        let _reentry = DiagnosticReentryGuard::enter();

        let meta = event.metadata();
        let level = *meta.level();
        let target = meta.target();

        let capture = match level {
            Level::ERROR | Level::WARN => true,
            Level::INFO => target.starts_with("clustivo"),
            Level::DEBUG | Level::TRACE => false,
        };
        if !capture {
            return;
        }

        let mut collector = FieldCollector::default();
        event.record(&mut collector);

        let message = collector
            .message
            .clone()
            .filter(|m| !m.trim().is_empty())
            .unwrap_or_else(|| meta.name().to_owned());

        if is_routine_session_banner(&message)
            || is_benign_upstream_warning(target, &level, &message)
        {
            return;
        }

        let severity = if collector
            .error_code
            .as_deref()
            .is_some_and(|c| c.eq_ignore_ascii_case("PANIC"))
        {
            AppErrorSeverity::Panic
        } else {
            match level {
                Level::ERROR => AppErrorSeverity::Error,
                Level::WARN => AppErrorSeverity::Warn,
                _ => AppErrorSeverity::Info,
            }
        };

        let source = infer_app_error_source(target, collector.error_code.as_deref());
        let callsite = meta
            .file()
            .zip(meta.line())
            .map(|(f, l)| normalize_callsite(f, l));
        let thread_name = std::thread::current().name().map(str::to_owned);

        let mut span_trace = Vec::new();
        if let Some(scope) = ctx.event_scope(event) {
            for span in scope.from_root() {
                if let Some(summary) = span.extensions().get::<SpanSummary>() {
                    span_trace.push(summary.text.clone());
                } else {
                    span_trace.push(span.metadata().name().to_owned());
                }
            }
            if span_trace.len() > MAX_SPAN_FRAMES {
                let drop_count = span_trace.len() - MAX_SPAN_FRAMES;
                span_trace.drain(..drop_count);
            }
        }

        let detail = if collector.extras.is_empty() {
            None
        } else {
            let mut buf = String::new();
            for (k, v) in &collector.extras {
                if !buf.is_empty() {
                    buf.push('\n');
                }
                let _ = write!(buf, "{k}={v}").ok();
            }
            Some(buf)
        };

        let now = current_epoch_ms();
        let entry = AppErrorLogEntry {
            id: 0,
            timestamp_epoch_ms: now,
            severity,
            source,
            target: target.to_owned(),
            error_kind: None,
            error_code: collector.error_code,
            os_errno: collector.os_errno,
            cluster_id: collector.cluster_id.map(ClusterId),
            message,
            detail,
            callsite,
            thread_name,
            span_trace,
            session_id: current_session_id().map(str::to_owned),
            app_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            schema_version: Some(LATEST_SCHEMA_VERSION),
            origin: AppErrorLogOrigin::Live,
            occurrence_count: 1,
            first_seen_epoch_ms: Some(now),
            last_seen_epoch_ms: Some(now),
        };
        let _ = self.ring.record_entry(entry);
    }
}

/// Line-buffering secret-scrubbing writer (`T1-03`) for `clustivo.log` and tracing file layers.
///
/// Implements both [`Write`] and [`tracing_subscriber::fmt::MakeWriter`], scrubbing every
/// complete log event/line with [`scrub_platform_secrets`] before bytes reach the underlying sink
/// so Bearer tokens, URL userinfo, private keys, and sensitive YAML values never touch disk.
pub struct ScrubbingLogWriter<W: Write> {
    inner: Mutex<ScrubbingWriterState<W>>,
}

struct ScrubbingWriterState<W: Write> {
    writer: W,
    pending: Vec<u8>,
}

/// Hard cap for an un-terminated buffered line before forcing a scrubbed flush (64 KiB).
const MAX_SCRUBBING_LINE_BUFFER_BYTES: usize = 64 * 1024;

impl<W: Write> ScrubbingLogWriter<W> {
    /// Wraps `writer` so all emitted log bytes are scrubbed through [`scrub_platform_secrets`].
    #[must_use]
    pub fn new(writer: W) -> Self {
        Self {
            inner: Mutex::new(ScrubbingWriterState {
                writer,
                pending: Vec::new(),
            }),
        }
    }

    /// Flushes any pending buffered bytes (scrubbed) and unwraps the inner writer.
    pub fn into_inner(self) -> std::io::Result<W> {
        let mut state = match self.inner.into_inner() {
            Ok(s) => s,
            Err(poisoned) => poisoned.into_inner(),
        };
        flush_scrubbed_buffer(&mut state.writer, &mut state.pending)?;
        state.writer.flush()?;
        Ok(state.writer)
    }
}

fn flush_scrubbed_buffer<W: Write>(writer: &mut W, buf: &mut Vec<u8>) -> std::io::Result<()> {
    if buf.is_empty() {
        return Ok(());
    }
    let raw = String::from_utf8_lossy(buf);
    let scrubbed = scrub_platform_secrets(&raw);
    writer.write_all(scrubbed.as_bytes())?;
    buf.clear();
    Ok(())
}

impl<W: Write> Write for ScrubbingLogWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut state = match self.inner.lock() {
            Ok(s) => s,
            Err(poisoned) => poisoned.into_inner(),
        };
        state.pending.extend_from_slice(buf);
        if let Some(last_nl) = state.pending.iter().rposition(|&b| b == b'\n') {
            let mut ready = state.pending.drain(..=last_nl).collect::<Vec<u8>>();
            flush_scrubbed_buffer(&mut state.writer, &mut ready)?;
        } else if state.pending.len() >= MAX_SCRUBBING_LINE_BUFFER_BYTES {
            let mut ready = std::mem::take(&mut state.pending);
            flush_scrubbed_buffer(&mut state.writer, &mut ready)?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let mut state = match self.inner.lock() {
            Ok(s) => s,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut ready = std::mem::take(&mut state.pending);
        flush_scrubbed_buffer(&mut state.writer, &mut ready)?;
        state.writer.flush()
    }
}

/// Per-event writer guard produced by [`ScrubbingLogWriter`]'s `MakeWriter` implementation.
pub struct ScrubbingLogGuard<'a, W: Write> {
    inner: &'a Mutex<ScrubbingWriterState<W>>,
    event_buf: Vec<u8>,
}

impl<W: Write> ScrubbingLogGuard<'_, W> {
    fn commit_event(&mut self) -> std::io::Result<()> {
        if self.event_buf.is_empty() {
            return Ok(());
        }
        let raw = String::from_utf8_lossy(&self.event_buf);
        let scrubbed = scrub_platform_secrets(&raw);
        let mut state = match self.inner.lock() {
            Ok(s) => s,
            Err(poisoned) => poisoned.into_inner(),
        };
        let res = state.writer.write_all(scrubbed.as_bytes());
        self.event_buf.clear();
        res
    }
}

impl<W: Write> Write for ScrubbingLogGuard<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.event_buf.extend_from_slice(buf);
        if self.event_buf.len() >= MAX_SCRUBBING_LINE_BUFFER_BYTES {
            if let Some(last_nl) = self.event_buf.iter().rposition(|&b| b == b'\n') {
                let tail = self.event_buf.split_off(last_nl + 1);
                let res = self.commit_event();
                self.event_buf = tail;
                res?;
            }
            if self.event_buf.len() >= MAX_SCRUBBING_LINE_BUFFER_BYTES {
                self.commit_event()?;
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.commit_event()?;
        let mut state = match self.inner.lock() {
            Ok(s) => s,
            Err(poisoned) => poisoned.into_inner(),
        };
        state.writer.flush()
    }
}

impl<W: Write> Drop for ScrubbingLogGuard<'_, W> {
    fn drop(&mut self) {
        drop(self.commit_event());
    }
}

impl<'a, W: Write + 'a> tracing_subscriber::fmt::MakeWriter<'a> for ScrubbingLogWriter<W> {
    type Writer = ScrubbingLogGuard<'a, W>;

    fn make_writer(&'a self) -> Self::Writer {
        ScrubbingLogGuard {
            inner: &self.inner,
            event_buf: Vec::with_capacity(256),
        }
    }
}

/// Wrapper `tracing_subscriber::Layer` suppressing known benign upstream warnings (such as
/// macOS `winit` invalid display ID warnings) before formatting or disk output.
pub struct SuppressBenignUpstreamLayer<L> {
    inner: L,
}

impl<L> SuppressBenignUpstreamLayer<L> {
    /// Wraps `inner` to filter out known benign upstream warning noise.
    #[must_use]
    pub const fn new(inner: L) -> Self {
        Self { inner }
    }
}

struct MessageOnlyVisitor {
    message: Option<String>,
}

impl Visit for MessageOnlyVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_owned());
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = Some(format!("{value:?}"));
        }
    }
}

impl<S, L> Layer<S> for SuppressBenignUpstreamLayer<L>
where
    S: Subscriber,
    L: Layer<S>,
{
    fn on_register_dispatch(&self, collector: &tracing::Dispatch) {
        self.inner.on_register_dispatch(collector);
    }

    fn on_layer(&mut self, subscriber: &mut S) {
        self.inner.on_layer(subscriber);
    }

    fn register_callsite(
        &self,
        metadata: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        self.inner.register_callsite(metadata)
    }

    fn enabled(&self, metadata: &tracing::Metadata<'_>, ctx: Context<'_, S>) -> bool {
        self.inner.enabled(metadata, ctx)
    }

    fn on_new_span(
        &self,
        attrs: &tracing::span::Attributes<'_>,
        id: &tracing::span::Id,
        ctx: Context<'_, S>,
    ) {
        self.inner.on_new_span(attrs, id, ctx);
    }

    fn on_record(
        &self,
        span: &tracing::span::Id,
        values: &tracing::span::Record<'_>,
        ctx: Context<'_, S>,
    ) {
        self.inner.on_record(span, values, ctx);
    }

    fn on_follows_from(
        &self,
        span: &tracing::span::Id,
        follows: &tracing::span::Id,
        ctx: Context<'_, S>,
    ) {
        self.inner.on_follows_from(span, follows, ctx);
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        let meta = event.metadata();
        let target = meta.target();
        let maybe_benign = (*meta.level() == Level::WARN
            && (target.starts_with("winit::platform_impl::macos::window_delegate")
                || target == "kube_client::client"))
            || target == "kube_client::client::builder";
        if maybe_benign {
            let mut visitor = MessageOnlyVisitor { message: None };
            event.record(&mut visitor);
            if visitor
                .message
                .as_deref()
                .is_some_and(|m| is_benign_upstream_warning(target, meta.level(), m))
            {
                return;
            }
        }
        self.inner.on_event(event, ctx);
    }

    fn on_enter(&self, id: &tracing::span::Id, ctx: Context<'_, S>) {
        self.inner.on_enter(id, ctx);
    }

    fn on_exit(&self, id: &tracing::span::Id, ctx: Context<'_, S>) {
        self.inner.on_exit(id, ctx);
    }

    fn on_close(&self, id: tracing::span::Id, ctx: Context<'_, S>) {
        self.inner.on_close(id, ctx);
    }

    fn on_id_change(&self, old: &tracing::span::Id, new: &tracing::span::Id, ctx: Context<'_, S>) {
        self.inner.on_id_change(old, new, ctx);
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct DiagnosticsStateFile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    logs_cleared_after_epoch_ms: Option<i64>,
}

/// Loads the persisted `logs_cleared_after_epoch_ms` watermark from `diagnostics_state.json`.
#[must_use]
pub fn load_logs_cleared_after(paths: &StandardPaths) -> Option<i64> {
    let path = paths.diagnostics_state_path();
    let meta = fs::symlink_metadata(&path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    let raw = fs::read_to_string(&path).ok()?;
    let state: DiagnosticsStateFile = serde_json::from_str(&raw).ok()?;
    state.logs_cleared_after_epoch_ms
}

/// Atomically persists `logs_cleared_after_epoch_ms` to `diagnostics_state.json` (`0o600` on
/// Unix), refusing symlink targets.
pub fn save_logs_cleared_after(paths: &StandardPaths, epoch_ms: i64) -> Result<(), AppError> {
    ensure_private_dir(&paths.state_dir)?;
    let target = paths.diagnostics_state_path();
    if let Ok(meta) = fs::symlink_metadata(&target)
        && meta.file_type().is_symlink()
    {
        return Err(AppError::validation(format!(
            "refusing to overwrite symlink `{}`",
            target.display()
        )));
    }
    let payload = serde_json::to_vec_pretty(&DiagnosticsStateFile {
        logs_cleared_after_epoch_ms: Some(epoch_ms),
    })?;

    let mut tmp = tempfile::NamedTempFile::new_in(&paths.state_dir).map_err(|e| {
        AppError::storage(format!("failed creating temp diagnostics_state file: {e}"))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                AppError::storage(format!("failed enforcing 0600 on diagnostics_state: {e}"))
            })?;
    }
    tmp.write_all(&payload)
        .map_err(|e| AppError::storage(format!("failed writing diagnostics_state: {e}")))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| AppError::storage(format!("failed syncing diagnostics_state: {e}")))?;
    tmp.persist(&target).map_err(|e| {
        AppError::storage(format!(
            "failed atomically replacing `{}`: {e}",
            target.display()
        ))
    })?;
    enforce_private_file_permissions(&target)?;
    Ok(())
}

/// Best-effort truncates `clustivo.log` and `clustivo-daemon.log` (ignoring Windows open-file
/// lock errors) and atomically persists the `cleared_at_epoch_ms` watermark so cleared entries
/// never resurrect on reload.
pub fn clear_persisted_log_file(
    paths: &StandardPaths,
    cleared_at_epoch_ms: i64,
) -> Result<(), AppError> {
    for log_path in [paths.clustivo_log_file(), paths.clustivo_daemon_log_file()] {
        if let Ok(meta) = fs::symlink_metadata(&log_path)
            && !meta.file_type().is_symlink()
            && meta.file_type().is_file()
        {
            // Best-effort truncation: on Windows an actively open tracing file handle may reject
            // truncation with sharing violation; the durable watermark guarantees clean hiding.
            drop(
                OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(&log_path),
            );
        }
    }
    save_logs_cleared_after(paths, cleared_at_epoch_ms)
}

/// Reads and merges the newest `256 KiB` tails of multiple log files (e.g. `clustivo.log` and
/// `clustivo-daemon.log`), returning `>= Warn` / `Panic` entries newer than `after_epoch_ms`
/// sorted chronologically (newest first, matching [`read_recent_log_file_after`]) with unique
/// synthetic IDs across all merged files (`BUG-07`, `F-18.1`).
#[must_use]
pub fn read_recent_log_files_after(
    paths: &[PathBuf],
    after_epoch_ms: Option<i64>,
) -> Vec<AppErrorLogEntry> {
    let mut merged = Vec::new();
    for path in paths {
        merged.extend(read_recent_log_file_after(
            path,
            after_epoch_ms,
            DEFAULT_DIAGNOSTIC_RING_CAPACITY,
        ));
    }
    merged.sort_by(|a, b| {
        b.timestamp_epoch_ms
            .cmp(&a.timestamp_epoch_ms)
            .then_with(|| a.target.cmp(&b.target))
            .then_with(|| a.message.cmp(&b.message))
    });
    if merged.len() > DEFAULT_DIAGNOSTIC_RING_CAPACITY {
        merged.truncate(DEFAULT_DIAGNOSTIC_RING_CAPACITY);
    }
    for (idx, entry) in merged.iter_mut().enumerate() {
        entry.id = (1_u64 << 62) | ((idx as u64).saturating_add(1));
    }
    merged
}

/// Optional platform-level diagnostics appended to exported diagnostic bundles.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlatformBundleExtras {
    pub storage_stats: Option<crate::store::LocalStoreStorageStats>,
    pub storage_summary: Option<String>,
    pub trampoline_log_tail: Option<String>,
}

/// Formats a [`crate::store::LocalStoreStorageStats`] snapshot as a concise diagnostic summary.
#[must_use]
pub fn format_storage_stats_summary(stats: &crate::store::LocalStoreStorageStats) -> String {
    format!(
        "db_bytes={} wal_bytes={} audit_logs={} timeline_events={} error_logs={} snapshots={} favorites={}",
        stats.db_bytes,
        stats.wal_bytes,
        stats.audit_log_rows,
        stats.timeline_event_rows,
        stats.app_error_log_rows,
        stats.config_snapshot_rows,
        stats.favorite_rows
    )
}

/// Collects local SQLite storage stats and a redacted trampoline log tail for diagnostic bundles.
#[must_use]
pub fn collect_platform_bundle_extras(
    paths: &StandardPaths,
    store: Option<&crate::store::LocalStore>,
    max_trampoline_lines: usize,
) -> PlatformBundleExtras {
    let storage_stats = store.and_then(|s| s.storage_stats().ok());
    let storage_summary = storage_stats.as_ref().map(format_storage_stats_summary);
    let trampoline_log_tail = read_trampoline_log_tail(paths, max_trampoline_lines);
    PlatformBundleExtras {
        storage_stats,
        storage_summary,
        trampoline_log_tail,
    }
}

#[cfg(unix)]
fn open_regular_file_no_follow(path: &Path) -> Option<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() || meta.len() == 0 {
        return None;
    }
    Some(file)
}

#[cfg(not(unix))]
fn open_regular_file_no_follow(path: &Path) -> Option<File> {
    let link_meta = fs::symlink_metadata(path).ok()?;
    if link_meta.file_type().is_symlink()
        || !link_meta.file_type().is_file()
        || link_meta.len() == 0
    {
        return None;
    }
    let file = File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() || meta.len() == 0 {
        return None;
    }
    Some(file)
}

/// Reads and secret-scrubs the newest `max_lines` lines from `<state_dir>/update-trampoline.log`
/// (refusing symlinks and bounding reads to 64 KiB) for diagnostic bundle inclusion.
#[must_use]
pub fn read_trampoline_log_tail(paths: &StandardPaths, max_lines: usize) -> Option<String> {
    if max_lines == 0 {
        return None;
    }
    let log_path = crate::updater::trampoline::trampoline_log_path(&paths.state_dir);
    let mut file = open_regular_file_no_follow(&log_path)?;
    let len = file.metadata().ok()?.len();
    const MAX_TAIL_BYTES: u64 = 64 * 1024;
    let truncated_head = len > MAX_TAIL_BYTES;
    if truncated_head {
        file.seek(SeekFrom::Start(len - MAX_TAIL_BYTES)).ok()?;
    }
    let mut bytes = Vec::with_capacity(len.min(MAX_TAIL_BYTES) as usize);
    file.read_to_end(&mut bytes).ok()?;
    let slice = if truncated_head {
        // Discard partial leading line so secret redaction never misses a split prefix
        // (e.g. `Bearer ` or `token=`) and UTF-8 decoding starts on a line boundary.
        let nl_pos = bytes.iter().position(|&b| b == b'\n')?;
        &bytes[nl_pos + 1..]
    } else {
        &bytes[..]
    };
    let text = String::from_utf8_lossy(slice);
    let mut lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.is_empty() {
        return None;
    }
    if lines.len() > max_lines {
        lines = lines.split_off(lines.len() - max_lines);
    }
    let joined = lines.join("\n");
    Some(redact_home_path_segments(&scrub_platform_secrets(&joined)))
}

/// Reads and parses the newest `256 KiB` tail of `clustivo.log` without creating or mutating
/// the file, returning parsed `>= Warn` / `Panic` entries newer than `cleared_after_epoch_ms`.
#[must_use]
pub fn read_recent_log_file_after(
    log_path: &Path,
    cleared_after_epoch_ms: Option<i64>,
    max_entries: usize,
) -> Vec<AppErrorLogEntry> {
    if max_entries == 0 {
        return Vec::new();
    }
    let Ok(meta) = fs::symlink_metadata(log_path) else {
        return Vec::new();
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Vec::new();
    }
    let Ok(mut file) = File::open(log_path) else {
        return Vec::new();
    };

    let len = meta.len();
    let truncated_head = len > LOG_TAIL_MAX_BYTES;
    if truncated_head
        && file
            .seek(SeekFrom::End(-(LOG_TAIL_MAX_BYTES as i64)))
            .is_err()
    {
        return Vec::new();
    }

    let mut raw_bytes = Vec::new();
    if file.read_to_end(&mut raw_bytes).is_err() {
        return Vec::new();
    }
    let raw_text = String::from_utf8_lossy(&raw_bytes);
    let mut lines = raw_text.lines();
    if truncated_head {
        // Discard partial first line when seeking mid-file.
        let _ = lines.next();
    }

    let mut parsed: Vec<AppErrorLogEntry> = Vec::new();
    let mut active_session_id: Option<String> = None;
    let mut active_version: Option<String> = None;
    let mut synthetic_seq: u64 = 1;

    for raw_line in lines {
        let clean = strip_ansi_escapes(raw_line);
        let trimmed = clean.trim_end();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(header) = parse_tracing_fmt_line(trimmed) {
            if is_routine_session_banner(&header.message) {
                if let Some(sess) = extract_kv_field(&header.raw_rest, "session_id") {
                    active_session_id = Some(sess);
                }
                if let Some(ver) = extract_kv_field(&header.raw_rest, "version") {
                    active_version = Some(ver);
                }
                continue;
            }

            if header.severity < AppErrorSeverity::Warn {
                continue;
            }

            let scrubbed_msg = scrub_platform_secrets(&header.message);
            let error_code = extract_kv_field(&header.raw_rest, "error_code");
            let severity = if error_code
                .as_deref()
                .is_some_and(|c| c.eq_ignore_ascii_case("PANIC"))
            {
                AppErrorSeverity::Panic
            } else {
                header.severity
            };
            let source = infer_app_error_source(&header.target, error_code.as_deref());
            let cluster_id = extract_kv_field(&header.raw_rest, "cluster_id").map(ClusterId);

            parsed.push(AppErrorLogEntry {
                id: (1_u64 << 62) | synthetic_seq,
                timestamp_epoch_ms: header.timestamp_epoch_ms,
                severity,
                source,
                target: header.target,
                error_kind: None,
                error_code,
                os_errno: extract_kv_field(&header.raw_rest, "os_errno")
                    .and_then(|v| v.parse::<i32>().ok()),
                cluster_id,
                message: scrubbed_msg,
                detail: None,
                callsite: header.callsite,
                thread_name: extract_kv_field(&header.raw_rest, "thread"),
                span_trace: header.span_trace,
                session_id: active_session_id.clone(),
                app_version: active_version.clone(),
                schema_version: Some(LATEST_SCHEMA_VERSION),
                origin: AppErrorLogOrigin::LogFile,
                occurrence_count: 1,
                first_seen_epoch_ms: Some(header.timestamp_epoch_ms),
                last_seen_epoch_ms: Some(header.timestamp_epoch_ms),
            });
            synthetic_seq = synthetic_seq.saturating_add(1);
        } else if let Some(last) = parsed.last_mut() {
            let cont = scrub_platform_secrets(trimmed);
            match &mut last.detail {
                Some(d) => {
                    if d.len() < 4096 {
                        d.push('\n');
                        d.push_str(&cont);
                    }
                }
                None => last.detail = Some(cont),
            }
        }
    }

    if let Some(cutoff) = cleared_after_epoch_ms {
        parsed.retain(|e| e.timestamp_epoch_ms > cutoff);
    }

    parsed.reverse();
    if parsed.len() > max_entries {
        parsed.truncate(max_entries);
    }
    parsed
}

struct ParsedFmtLine {
    timestamp_epoch_ms: i64,
    severity: AppErrorSeverity,
    span_trace: Vec<String>,
    target: String,
    callsite: Option<String>,
    message: String,
    raw_rest: String,
}

fn parse_tracing_fmt_line(line: &str) -> Option<ParsedFmtLine> {
    let first_ws = line.find(char::is_whitespace)?;
    let ts_str = &line[..first_ws];
    let timestamp_epoch_ms = parse_rfc3339_to_epoch_ms(ts_str)?;
    let rest = line[first_ws..].trim_start();

    let level_end = rest.find(char::is_whitespace)?;
    let level_tok = &rest[..level_end];
    let severity = AppErrorSeverity::parse_str(level_tok)?;
    let after_level = rest[level_end..].trim_start();

    // Format produced by `tracing_subscriber::fmt` with `.with_file(true).with_line_number(true)`:
    // `[span1{k=v}:span2: ]<target>: [<file.rs>:<line>: ]<message...>`
    // Iteratively peel `: `-delimited prefix tokens (tracking `{...}` braces so colons inside
    // span field values are preserved) to locate `<target>` and optional `<file.rs>:<line>`.
    let (prefix_tokens, tail) = split_tracing_header_tokens(after_level, 12);
    if prefix_tokens.is_empty() {
        return None;
    }

    // Case 1: Explicit callsite `<file.rs>:<line>` present in prefix tokens.
    if let Some(cs_idx) = prefix_tokens
        .iter()
        .enumerate()
        .skip(1)
        .find_map(|(i, (tok, _))| looks_like_callsite(tok).then_some(i))
    {
        let target_idx = cs_idx - 1;
        let mut span_trace = Vec::new();
        for (raw_span, _) in &prefix_tokens[..target_idx] {
            push_span_chain(&mut span_trace, raw_span);
        }
        let target = prefix_tokens[target_idx].0.trim().to_owned();
        let callsite = Some(redact_home_path_segments(prefix_tokens[cs_idx].0.trim()));
        let msg_start = prefix_tokens[cs_idx].1;
        let msg_body = after_level.get(msg_start..).unwrap_or(tail).trim();
        return Some(ParsedFmtLine {
            timestamp_epoch_ms,
            severity,
            span_trace,
            target,
            callsite,
            message: msg_body.to_owned(),
            raw_rest: msg_body.to_owned(),
        });
    }

    // Case 2: No callsite segment. Peel leading span chains until we reach `<target>`.
    let mut target_idx = 0usize;
    while target_idx + 1 < prefix_tokens.len() {
        let cur = prefix_tokens[target_idx].0.trim();
        if looks_like_span_chain(cur) {
            target_idx += 1;
            continue;
        }
        // Bare span name without fields (e.g. `outer: inner: clustivo_k8s::pool: msg`):
        // peel only if `cur` has no `::` and a subsequent prefix token is a module path with `::`
        // (and all intermediate tokens look like spans).
        if !cur.contains("::")
            && is_plain_span_or_ident(cur)
            && let Some(rel_mod_idx) =
                prefix_tokens[target_idx + 1..].iter().position(|(tok, _)| {
                    let t = tok.trim();
                    t.contains("::") && is_tracing_target_token(t)
                })
        {
            let mod_idx = target_idx + 1 + rel_mod_idx;
            if prefix_tokens[target_idx..mod_idx]
                .iter()
                .all(|(t, _)| looks_like_span_chain(t.trim()) || is_plain_span_or_ident(t.trim()))
            {
                target_idx = mod_idx;
            }
        }
        break;
    }

    let mut span_trace = Vec::new();
    for (raw_span, _) in &prefix_tokens[..target_idx] {
        push_span_chain(&mut span_trace, raw_span);
    }
    let target = prefix_tokens[target_idx].0.trim().to_owned();
    let msg_start = prefix_tokens[target_idx].1;
    let msg_body = after_level.get(msg_start..).unwrap_or(tail).trim();

    Some(ParsedFmtLine {
        timestamp_epoch_ms,
        severity,
        span_trace,
        target,
        callsite: None,
        message: msg_body.to_owned(),
        raw_rest: msg_body.to_owned(),
    })
}

/// Splits up to `max_tokens` top-level `": "`-delimited header segments from `input`, returning
/// `(segment_str, byte_offset_after_delim)` pairs plus the unparsed remainder.
///
/// Colons inside `{...}` span field blocks or `"..."` quoted strings do not split segments.
fn split_tracing_header_tokens(input: &str, max_tokens: usize) -> (Vec<(&str, usize)>, &str) {
    let bytes = input.as_bytes();
    let mut tokens = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut brace_depth = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;

    while i + 1 < bytes.len() && tokens.len() < max_tokens {
        let b = bytes[i];
        if in_quotes {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => in_quotes = true,
            b'{' => brace_depth += 1,
            b'}' => brace_depth = brace_depth.saturating_sub(1),
            b':' if brace_depth == 0 && bytes[i + 1] == b' ' => {
                let next_start = i + 2;
                tokens.push((&input[start..i], next_start));
                start = next_start;
                i = next_start;
                continue;
            }
            _ => {}
        }
        i += 1;
    }

    (tokens, &input[start..])
}

fn push_span_chain(out: &mut Vec<String>, chain: &str) {
    let bytes = chain.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut brace_depth = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_quotes {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => in_quotes = true,
            b'{' => brace_depth += 1,
            b'}' => brace_depth = brace_depth.saturating_sub(1),
            b':' if brace_depth == 0 => {
                if bytes.get(i + 1) == Some(&b':') {
                    // Keep `::` inside a span name intact.
                    i += 2;
                    continue;
                }
                let frame = chain[start..i].trim();
                if !frame.is_empty() {
                    out.push(frame.chars().take(MAX_SPAN_FRAME_CHARS).collect());
                }
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    let last = chain[start..].trim();
    if !last.is_empty() {
        out.push(last.chars().take(MAX_SPAN_FRAME_CHARS).collect());
    }
}

fn looks_like_span_chain(token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    if token.contains('{') && token.ends_with('}') {
        return true;
    }
    // Nested span chain without spaces (`outer:inner` or `outer{a=1}:inner`), containing a single
    // `:` (not `::`) at brace depth 0.
    let bytes = token.as_bytes();
    let mut i = 0usize;
    let mut brace_depth = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => brace_depth += 1,
            b'}' => brace_depth = brace_depth.saturating_sub(1),
            b':' if brace_depth == 0 => {
                if bytes.get(i + 1) == Some(&b':') {
                    i += 2;
                    continue;
                }
                return true;
            }
            _ => {}
        }
        i += 1;
    }
    false
}

fn is_plain_span_or_ident(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn is_tracing_target_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':'))
}

fn looks_like_callsite(token: &str) -> bool {
    if token.contains(' ') {
        return false;
    }
    let Some((file, line_str)) = token.rsplit_once(':') else {
        return false;
    };
    file.ends_with(".rs") && !line_str.is_empty() && line_str.bytes().all(|b| b.is_ascii_digit())
}

fn extract_kv_field(raw: &str, key: &str) -> Option<String> {
    let needle = format!("{key}=");
    let pos = raw.find(&needle)?;
    if pos > 0 {
        let prev = raw.as_bytes()[pos - 1];
        if prev.is_ascii_alphanumeric() || prev == b'_' {
            return None;
        }
    }
    let after = &raw[pos + needle.len()..];
    if let Some(quoted) = after.strip_prefix('"') {
        let end = quoted.find('"')?;
        return Some(quoted[..end].to_owned());
    }
    let end = after
        .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';'))
        .unwrap_or(after.len());
    let val = &after[..end];
    if val.is_empty() {
        None
    } else {
        Some(val.to_owned())
    }
}

fn strip_ansi_escapes(input: &str) -> String {
    if !input.as_bytes().contains(&0x1b) {
        return input.to_owned();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            i += 2;
            while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
        } else {
            let ch = input[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Pure-integer RFC 3339 timestamp parser (`YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)`) -> epoch ms.
#[must_use]
pub fn parse_rfc3339_to_epoch_ms(raw: &str) -> Option<i64> {
    let b = raw.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b't') {
        return None;
    }
    if b[13] != b':' || b[16] != b':' {
        return None;
    }
    let year: i64 = raw.get(0..4)?.parse().ok()?;
    let month: u32 = raw.get(5..7)?.parse().ok()?;
    let day: u32 = raw.get(8..10)?.parse().ok()?;
    let hour: i64 = raw.get(11..13)?.parse().ok()?;
    let min: i64 = raw.get(14..16)?.parse().ok()?;
    let sec: i64 = raw.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }

    let mut rest = &raw[19..];
    let mut millis: i64 = 0;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if digits_len == 0 {
            return None;
        }
        let frac = &after_dot[..digits_len];
        let mut scale = 100_i64;
        for ch in frac.bytes().take(3) {
            millis += i64::from(ch - b'0') * scale;
            scale /= 10;
        }
        rest = &after_dot[digits_len..];
    }

    let tz_offset_secs: i64 = if rest.eq_ignore_ascii_case("Z") {
        0
    } else if (rest.starts_with('+') || rest.starts_with('-')) && rest.len() == 6 {
        let sign = if rest.starts_with('+') { 1_i64 } else { -1_i64 };
        if rest.as_bytes()[3] != b':' {
            return None;
        }
        let oh: i64 = rest.get(1..3)?.parse().ok()?;
        let om: i64 = rest.get(4..6)?.parse().ok()?;
        sign * (oh * 3600 + om * 60)
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day);
    let total_secs = days
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + min * 60 + sec)?
        .checked_sub(tz_offset_secs)?;
    total_secs.checked_mul(1000)?.checked_add(millis)
}

/// Howard Hinnant's proleptic Gregorian algorithm: civil date -> days since 1970-01-01.
const fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m_u64 = m as u64;
    let doy = (153 * (if m_u64 > 2 { m_u64 - 3 } else { m_u64 + 9 }) + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_id_and_build_metadata_are_stable() {
        let s1 = init_process_session("test");
        let s2 = init_process_session("other");
        assert_eq!(s1, s2);
        assert_eq!(current_session_id(), Some(s1));
        assert!(s1.contains(&std::process::id().to_string()));
        assert!(!current_build_target().is_empty());
    }

    #[test]
    fn rotate_log_file_rotates_oversized_and_refuses_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("clustivo.log");

        // Missing file -> Ok(false)
        assert!(!rotate_log_file_if_oversized(&log_path, 128).unwrap());

        // Small file -> no rotation
        fs::write(&log_path, vec![b'a'; 64]).unwrap();
        assert!(!rotate_log_file_if_oversized(&log_path, 128).unwrap());

        // Oversized file -> rotated to .1
        fs::write(&log_path, vec![b'b'; 256]).unwrap();
        assert!(rotate_log_file_if_oversized(&log_path, 128).unwrap());
        assert!(!log_path.exists());
        let backup = tmp.path().join("clustivo.log.1");
        assert_eq!(fs::metadata(&backup).unwrap().len(), 256);

        // Symlink -> refused cleanly
        #[cfg(unix)]
        {
            let target = tmp.path().join("real.log");
            fs::write(&target, vec![b'c'; 512]).unwrap();
            let link = tmp.path().join("sym.log");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(!rotate_log_file_if_oversized(&link, 128).unwrap());
            assert!(target.exists());
            assert!(try_open_log_file(&link).is_none());
        }
    }

    #[cfg(unix)]
    #[test]
    fn try_open_log_file_enforces_0700_dir_and_0600_file() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let log_path = paths.clustivo_log_file();

        let mut f = try_open_log_file(&log_path).expect("should open clustivo.log");
        writeln!(f, "test line").unwrap();
        drop(f);

        let dir_mode = fs::metadata(&paths.state_dir).unwrap().permissions().mode() & 0o777;
        let file_mode = fs::metadata(&log_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);

        // Dangling symlink must also be refused by symlink_metadata + O_NOFOLLOW.
        let dangling = tmp.path().join("dangling.log");
        std::os::unix::fs::symlink(tmp.path().join("nonexistent-target.log"), &dangling).unwrap();
        assert!(try_open_log_file(&dangling).is_none());
    }

    #[test]
    fn scrubbing_log_guard_flushes_unconditionally_at_cap_without_newline() {
        use std::sync::{Arc, Mutex as StdMutex};
        use tracing_subscriber::fmt::MakeWriter;

        #[derive(Clone, Default)]
        struct SharedBuf(Arc<StdMutex<Vec<u8>>>);
        impl Write for SharedBuf {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let sink = SharedBuf::default();
        let writer = ScrubbingLogWriter::new(sink.clone());

        {
            let mut guard = writer.make_writer();
            let mut payload = "token=ghp_1234567890abcdef1234567890 ".as_bytes().to_vec();
            payload.resize(MAX_SCRUBBING_LINE_BUFFER_BYTES + 128, b'A');
            guard.write_all(&payload).unwrap();

            // Must have flushed before Drop even though there is zero '\n' in payload.
            assert!(
                guard.event_buf.is_empty(),
                "event_buf must be flushed at MAX_SCRUBBING_LINE_BUFFER_BYTES without newline"
            );
            let written = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
            assert!(
                !written.is_empty(),
                "sink must receive flushed bytes before drop"
            );
            assert!(
                !written.contains("ghp_1234567890abcdef1234567890"),
                "flushed chunk must still be secret-scrubbed"
            );
            assert!(written.contains(REDACTED));

            // Also verify newline followed by oversized tail without trailing newline flushes tail.
            let mut mixed = b"head\n".to_vec();
            mixed.resize(mixed.len() + MAX_SCRUBBING_LINE_BUFFER_BYTES + 64, b'B');
            guard.write_all(&mixed).unwrap();
            assert!(
                guard.event_buf.is_empty(),
                "oversized post-newline tail must also flush immediately"
            );
        }
    }

    #[test]
    fn scrub_platform_secrets_fast_path_and_k8s_corpus() {
        let benign = "Pod default/nginx-0 restarted 2 times";
        assert!(!may_contain_secret(benign));
        assert_eq!(scrub_platform_secrets(benign), benign);

        let jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1c2VyOTk5In0.c2lnbmF0dXJlOTk5OTk";
        let eks = "k8s-aws-v1.aHR0cHM6Ly9zdHMuYW1hem9uYXdzLmNvbS8_QWN0aW9uPUdldENhbGxlcklkZW50aXR5";
        let input = format!(
            "https://admin:superpass123@api.k8s.internal/v1?x-amz-signature=deadbeef99&ok=1\n\
             Authorization: Bearer {jwt}\n\
             eks_token: {eks}\n\
             client-key-data: LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVk=\n\
             certificate-authority-data: LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0t\n\
             id-token: oidc-secret-token-9999\n\
             refresh-token: oidc-refresh-9999\n\
             .dockerconfigjson: e30K\n\
             aws=AKIAIOSFODNN7EXAMPLE gh=ghp_1234567890abcdef123456\n\
             -----BEGIN RSA PRIVATE KEY-----\n\
             MIIEowIBAAKCAQEAt0estSecretPayload\n\
             -----END RSA PRIVATE KEY-----\n"
        );

        let scrubbed = scrub_platform_secrets(&input);
        for leaked in [
            "superpass123",
            "deadbeef99",
            jwt,
            eks,
            "LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVk=",
            "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0t",
            "oidc-secret-token-9999",
            "oidc-refresh-9999",
            "e30K",
            "AKIAIOSFODNN7EXAMPLE",
            "ghp_1234567890abcdef123456",
            "MIIEowIBAAKCAQEAt0estSecretPayload",
        ] {
            assert!(
                !scrubbed.contains(leaked),
                "scrub_platform_secrets leaked `{leaked}` in:\n{scrubbed}"
            );
        }
        assert!(scrubbed.contains("ok=1"));
        assert!(scrubbed.contains(REDACTED));
    }

    #[test]
    fn redact_home_path_segments_covers_unix_macos_and_windows() {
        assert_eq!(
            redact_home_path_segments("/Users/alice/.kube/config"),
            "/Users/<user>/.kube/config"
        );
        assert_eq!(
            redact_home_path_segments("/home/bob/work/clustivo"),
            "/home/<user>/work/clustivo"
        );
        assert_eq!(
            redact_home_path_segments(r"C:\Users\carol\AppData\Local\clustivo"),
            r"C:\Users\<user>\AppData\Local\clustivo"
        );
    }

    #[test]
    fn ring_buffer_burst_collapse_and_entries_since_work() {
        let ring = DiagnosticRingBuffer::with_capacity(4);
        let mk = |ts: i64, msg: &str, detail: Option<&str>| AppErrorLogEntry {
            id: 0,
            timestamp_epoch_ms: ts,
            severity: AppErrorSeverity::Error,
            source: AppErrorSource::K8s,
            target: "clustivo_k8s::watch".to_owned(),
            error_kind: None,
            error_code: None,
            os_errno: None,
            cluster_id: Some(ClusterId::from("prod")),
            message: msg.to_owned(),
            detail: detail.map(str::to_owned),
            callsite: None,
            thread_name: None,
            span_trace: Vec::new(),
            session_id: Some("gui-1-abc".to_owned()),
            app_version: None,
            schema_version: Some(3),
            origin: AppErrorLogOrigin::Live,
            occurrence_count: 1,
            first_seen_epoch_ms: Some(ts),
            last_seen_epoch_ms: Some(ts),
        };

        let e1 = ring
            .record_entry(mk(1_000_000, "watch 403", Some("d1")))
            .unwrap();
        assert_eq!(e1.occurrence_count, 1);
        let after_first = e1.id;

        let e2 = ring
            .record_entry(mk(1_020_000, "watch 403", Some("d2")))
            .unwrap();
        assert!(e2.id > after_first);
        assert_eq!(e2.occurrence_count, 2);
        assert_eq!(e2.first_seen_epoch_ms, Some(1_000_000));
        assert_eq!(e2.last_seen_epoch_ms, Some(1_020_000));

        let delta = ring.entries_since(after_first);
        assert_eq!(delta.len(), 1);
        assert_eq!(delta[0].occurrence_count, 2);
    }

    #[test]
    fn panic_capture_is_non_deadlocking_and_scrubs_secrets() {
        let before_id = global_diagnostic_ring().latest_id();
        record_panic_diagnostic(
            "kubeconfig parse failed Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJlOTk5 for /Users/alice/.kube/config",
            Some(("/Users/alice/src/crates/clustivo-k8s/src/pool.rs", 42, 7)),
            Some("panic-test-thread"),
        );

        let captured = global_diagnostic_ring().entries_since(before_id);
        let panic_entry = captured
            .iter()
            .find(|e| e.error_code.as_deref() == Some("PANIC"))
            .expect("panic entry must be captured");
        assert_eq!(panic_entry.severity, AppErrorSeverity::Panic);
        assert!(!panic_entry.message.contains("eyJhbGciOiJSUzI1NiJ9"));
        assert!(!panic_entry.message.contains("/Users/alice"));
        assert_eq!(
            panic_entry.callsite.as_deref(),
            Some("crates/clustivo-k8s/src/pool.rs:42:7")
        );

        // Simulate panic while global ring mutex is ALREADY locked on the same thread:
        // must NOT deadlock thanks to try_lock()!
        let _lock = global_diagnostic_ring().entries.lock().unwrap();
        record_panic_diagnostic("locked ring panic", None, Some("deadlock-check"));
        drop(_lock);
    }

    #[test]
    fn clear_watermark_and_tail_parser_respect_cutoff_and_redact_secrets() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        paths.ensure_private_dirs().unwrap();
        let log_path = paths.clustivo_log_file();

        let log_contents = "\
2026-04-12T10:00:00.000Z  INFO clustivo_gui: clustivo-gui session started version=\"0.1.0\" session_id=\"gui-99-abcdef\"\n\
2026-04-12T10:01:00.000Z  WARN clustivo_k8s::watch: crates/clustivo-k8s/src/watch.rs:55: slow reconnect cluster_id=\"prod-1\"\n\
2026-04-12T10:02:00.500Z ERROR clustivo_core::real: crates/clustivo-core/src/real.rs:99: auth failed token=ghp_1234567890abcdef123456 error_code=\"AUTH_401\"\n\
  continuation detail with password=hunter2secret\n";
        fs::write(&log_path, log_contents).unwrap();

        let entries = read_recent_log_file_after(&log_path, None, 50);
        assert_eq!(entries.len(), 2);
        // Newest first
        assert_eq!(entries[0].severity, AppErrorSeverity::Error);
        assert_eq!(entries[0].error_code.as_deref(), Some("AUTH_401"));
        assert_eq!(entries[0].session_id.as_deref(), Some("gui-99-abcdef"));
        assert!(!entries[0].message.contains("ghp_1234567890abcdef123456"));
        assert!(
            entries[0]
                .detail
                .as_deref()
                .is_some_and(|d| !d.contains("hunter2secret") && d.contains(REDACTED))
        );
        assert_eq!(entries[1].severity, AppErrorSeverity::Warn);
        assert_eq!(
            entries[1].cluster_id.as_ref().map(ClusterId::as_str),
            Some("prod-1")
        );

        // Save watermark after first warning; only the newer error should remain.
        let cutoff = parse_rfc3339_to_epoch_ms("2026-04-12T10:01:30.000Z").unwrap();
        save_logs_cleared_after(&paths, cutoff).unwrap();
        assert_eq!(load_logs_cleared_after(&paths), Some(cutoff));

        let filtered = read_recent_log_file_after(&log_path, Some(cutoff), 50);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].severity, AppErrorSeverity::Error);

        // Clear persisted log file truncates and advances watermark.
        let clear_ts = parse_rfc3339_to_epoch_ms("2026-04-12T10:05:00.000Z").unwrap();
        clear_persisted_log_file(&paths, clear_ts).unwrap();
        assert_eq!(load_logs_cleared_after(&paths), Some(clear_ts));
        assert!(read_recent_log_file_after(&log_path, Some(clear_ts), 50).is_empty());
    }

    #[test]
    fn parse_tracing_fmt_line_peels_nested_spans_and_callsites() {
        let nested_with_cs = "2026-04-12T10:02:00.500Z ERROR outer{cluster=\"prod\"}:inner{url=\"https://api:6443\"}: clustivo_k8s::pool: crates/clustivo-k8s/src/pool.rs:99: dial failed: connection refused";
        let parsed = parse_tracing_fmt_line(nested_with_cs).expect("must parse spanned line");
        assert_eq!(parsed.severity, AppErrorSeverity::Error);
        assert_eq!(
            parsed.span_trace,
            vec![
                "outer{cluster=\"prod\"}".to_owned(),
                "inner{url=\"https://api:6443\"}".to_owned(),
            ]
        );
        assert_eq!(parsed.target, "clustivo_k8s::pool");
        assert_eq!(
            parsed.callsite.as_deref(),
            Some("crates/clustivo-k8s/src/pool.rs:99")
        );
        assert_eq!(parsed.message, "dial failed: connection refused");

        let space_separated_spans = "2026-04-12T10:03:00.000Z  WARN sync_loop: refresh_ns: clustivo_core::real: timed out: retry later";
        let parsed2 =
            parse_tracing_fmt_line(space_separated_spans).expect("must parse bare nested spans");
        assert_eq!(
            parsed2.span_trace,
            vec!["sync_loop".to_owned(), "refresh_ns".to_owned()]
        );
        assert_eq!(parsed2.target, "clustivo_core::real");
        assert_eq!(parsed2.callsite, None);
        assert_eq!(parsed2.message, "timed out: retry later");
    }

    #[test]
    fn scrubbing_log_writer_never_writes_bearer_tokens_or_url_userinfo_to_disk() {
        use tracing_subscriber::fmt::MakeWriter as _;

        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("scrubbed.log");
        let file = File::create(&log_path).unwrap();
        let writer = ScrubbingLogWriter::new(file);

        // Simulate split writes across a single tracing event via MakeWriter guard.
        {
            let mut guard = writer.make_writer();
            guard
                .write_all(
                    b"2026-04-12T10:00:00Z ERROR clustivo_k8s: auth header Authorization: Bearer ",
                )
                .unwrap();
            guard
                .write_all(b"eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.sig1234567890\n")
                .unwrap();
        }
        {
            let mut guard = writer.make_writer();
            guard.write_all(b"2026-04-12T10:00:01Z WARN clustivo_k8s: proxy https://alice:supersecretpass@proxy.internal:8443/v1\n").unwrap();
        }
        drop(writer.into_inner().unwrap());

        let on_disk = fs::read_to_string(&log_path).unwrap();
        assert!(!on_disk.contains("eyJhbGciOiJSUzI1NiJ9"));
        assert!(!on_disk.contains("supersecretpass"));
        assert!(!on_disk.contains("alice:supersecretpass"));
        assert!(on_disk.contains(REDACTED));
        assert!(on_disk.contains("@proxy.internal:8443/v1"));
    }

    #[test]
    fn scrub_platform_secrets_redacts_yaml_block_scalar_continuations() {
        let yaml = "\
apiVersion: v1
data:
  password: |
    top-secret-line-one
    top-secret-line-two
  username: alice
  token: |-
    multiline-token-part-a
    multiline-token-part-b
  kubeconfig: |2
    apiVersion: v1
    clusters:
      - name: prod-secret
  safe_key: visible-value
";
        let scrubbed = scrub_platform_secrets(yaml);
        assert!(!scrubbed.contains("top-secret-line-one"));
        assert!(!scrubbed.contains("top-secret-line-two"));
        assert!(!scrubbed.contains("multiline-token-part-a"));
        assert!(!scrubbed.contains("multiline-token-part-b"));
        assert!(!scrubbed.contains("prod-secret"));
        assert!(scrubbed.contains("username: alice"));
        assert!(scrubbed.contains("safe_key: visible-value"));
        assert!(scrubbed.contains("password: |"));
        assert!(scrubbed.contains("token: |-"));
        assert!(scrubbed.contains(REDACTED));
    }

    #[test]
    fn redact_home_path_segments_is_idempotent_without_double_angle_bracket() {
        let cases = [
            (
                "/Users/alice/.cargo/registry/src/kube-client/src/builder.rs:416",
                "/Users/<user>/.cargo/registry/src/kube-client/src/builder.rs:416",
            ),
            ("/home/bob/.kube/config", "/home/<user>/.kube/config"),
            (
                r"C:\Users\carol\.cargo\registry\kube.rs:10",
                r"C:\Users\<user>\.cargo\registry\kube.rs:10",
            ),
        ];
        for (input, expected) in cases {
            let once = redact_home_path_segments(input);
            assert_eq!(once, expected, "first pass failed for {input}");
            let twice = redact_home_path_segments(&once);
            assert_eq!(twice, expected, "second pass must not emit `<user>>`");
        }
    }

    #[test]
    fn suppresses_noisy_kube_client_http_status_builder_errors() {
        assert!(is_benign_upstream_warning(
            "kube_client::client::builder",
            &Level::ERROR,
            "failed with status 503 Service Unavailable"
        ));
        assert!(is_benign_upstream_warning(
            "kube_client::client::builder",
            &Level::ERROR,
            "failed with status 404 Not Found"
        ));
        assert!(is_benign_upstream_warning(
            "kube_client::client::builder",
            &Level::ERROR,
            "failed with error client error (Connect)"
        ));
        assert!(is_benign_upstream_warning(
            "kube_client::client",
            &Level::WARN,
            r#"eof in poll: Custom { kind: UnexpectedEof, error: "peer closed connection without sending TLS close_notify" }"#
        ));
        assert!(!is_benign_upstream_warning(
            "clustivo_k8s",
            &Level::ERROR,
            "failed with status 503 Service Unavailable"
        ));
        assert!(!is_benign_upstream_warning(
            "clustivo_k8s",
            &Level::ERROR,
            "failed with error client error (Connect)"
        ));
    }

    #[test]
    fn breadcrumb_ring_coalesces_consecutive_duplicate_nav_entries() {
        let ring = BreadcrumbRingBuffer::with_capacity(8);
        ring.record(DiagnosticBreadcrumbKind::Nav, "global:Settings");
        ring.record(DiagnosticBreadcrumbKind::Nav, "global:Settings");
        ring.record(DiagnosticBreadcrumbKind::Nav, "global:Settings");
        ring.record(DiagnosticBreadcrumbKind::Nav, "global:ErrorLogs");
        ring.record(DiagnosticBreadcrumbKind::Nav, "global:ErrorLogs");
        ring.record(DiagnosticBreadcrumbKind::Nav, "global:Settings");
        // Distinct repeated Action breadcrumbs remain preserved.
        ring.record(DiagnosticBreadcrumbKind::Action, "clear_app_error_logs");
        ring.record(DiagnosticBreadcrumbKind::Action, "clear_app_error_logs");

        let snap = ring.snapshot();
        let summaries: Vec<(DiagnosticBreadcrumbKind, &str)> =
            snap.iter().map(|b| (b.kind, b.summary.as_str())).collect();
        assert_eq!(
            summaries,
            vec![
                (DiagnosticBreadcrumbKind::Nav, "global:Settings"),
                (DiagnosticBreadcrumbKind::Nav, "global:ErrorLogs"),
                (DiagnosticBreadcrumbKind::Nav, "global:Settings"),
                (DiagnosticBreadcrumbKind::Action, "clear_app_error_logs"),
                (DiagnosticBreadcrumbKind::Action, "clear_app_error_logs"),
            ]
        );
    }

    #[test]
    fn read_trampoline_log_tail_redacts_secrets_and_caps_lines() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        std::fs::create_dir_all(&paths.state_dir).unwrap();
        let log_path = crate::updater::trampoline::trampoline_log_path(&paths.state_dir);
        std::fs::write(
            &log_path,
            "line-1\nline-2\nline-3\nline-4 Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.abc\n",
        )
        .unwrap();
        let tail = read_trampoline_log_tail(&paths, 2).expect("tail should exist");
        assert!(!tail.contains("line-1"));
        assert!(!tail.contains("line-2"));
        assert!(tail.contains("line-3"));
        assert!(!tail.contains("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"));
    }

    #[test]
    fn read_trampoline_log_tail_discards_partial_first_line_after_seek() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        std::fs::create_dir_all(&paths.state_dir).unwrap();
        let log_path = crate::updater::trampoline::trampoline_log_path(&paths.state_dir);
        let padding = "x".repeat(64 * 1024);
        // Secret placed so `len - 64 KiB` cuts right after `Bearer `.
        let secret_fragment = "SUPER_SECRET_TAIL_VALUE_987654";
        let content = format!("header Bearer {secret_fragment}\n{padding}\nfinal clean line\n");
        std::fs::write(&log_path, content).unwrap();

        let tail = read_trampoline_log_tail(&paths, 100).expect("tail should exist");
        assert!(tail.contains("final clean line"));
        assert!(!tail.contains(secret_fragment));
    }

    #[cfg(unix)]
    #[test]
    fn read_trampoline_log_tail_rejects_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        std::fs::create_dir_all(&paths.state_dir).unwrap();
        let target = tmp.path().join("outside-secret.log");
        std::fs::write(&target, "top-secret-line\n").unwrap();
        let log_path = crate::updater::trampoline::trampoline_log_path(&paths.state_dir);
        std::os::unix::fs::symlink(&target, &log_path).unwrap();

        assert!(read_trampoline_log_tail(&paths, 10).is_none());
    }

    #[test]
    fn collect_platform_bundle_extras_includes_storage_stats_and_redacted_trampoline_tail() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        paths.ensure_private_dirs().unwrap();
        let store = crate::store::LocalStore::open(&paths).unwrap();
        let log_path = crate::updater::trampoline::trampoline_log_path(&paths.state_dir);
        std::fs::write(&log_path, "swap ok\nBearer secret-token-value-123456\n").unwrap();

        let extras = collect_platform_bundle_extras(&paths, Some(&store), 10);
        let summary = extras.storage_summary.expect("storage summary");
        assert!(summary.contains("db_bytes="));
        assert!(summary.contains("wal_bytes="));
        assert!(summary.contains("error_logs="));
        let tail = extras.trampoline_log_tail.expect("trampoline tail");
        assert!(tail.contains("swap ok"));
        assert!(!tail.contains("secret-token-value-123456"));
    }

    #[test]
    fn read_recent_log_files_after_merges_gui_and_daemon_logs_chronologically() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        paths.ensure_private_dirs().unwrap();
        let gui_log = paths.clustivo_log_file();
        let daemon_log = paths.clustivo_daemon_log_file();
        let missing_log = paths.state_dir.join("missing.log");

        fs::write(
            &gui_log,
            "\
2026-04-12T10:00:00.000Z  INFO clustivo_gui: clustivo-gui session started version=\"0.1.0\" session_id=\"gui-1-aaaaaa\"\n\
2026-04-12T10:01:00.000Z  WARN clustivo_gui::host: gui warning one\n\
2026-04-12T10:03:00.000Z ERROR clustivo_gui::host: gui error three\n",
        )
        .unwrap();
        fs::write(
            &daemon_log,
            "\
2026-04-12T10:00:01.000Z  INFO clustivo_daemon: clustivo-daemon session started version=\"0.1.0\" session_id=\"daemon-2-bbbbbb\"\n\
2026-04-12T10:02:00.000Z ERROR clustivo_core::daemon: daemon error two\n",
        )
        .unwrap();

        let merged =
            read_recent_log_files_after(&[gui_log.clone(), daemon_log.clone(), missing_log], None);
        assert_eq!(merged.len(), 3);
        // Newest-first chronological merge across both files
        assert_eq!(merged[0].message, "gui error three");
        assert_eq!(merged[0].session_id.as_deref(), Some("gui-1-aaaaaa"));
        assert_eq!(merged[1].message, "daemon error two");
        assert_eq!(merged[1].session_id.as_deref(), Some("daemon-2-bbbbbb"));
        assert_eq!(merged[2].message, "gui warning one");

        // All synthetic IDs must be unique across merged files
        let unique_ids: std::collections::HashSet<u64> = merged.iter().map(|e| e.id).collect();
        assert_eq!(unique_ids.len(), 3);

        // Watermark filters both files consistently
        let cutoff = parse_rfc3339_to_epoch_ms("2026-04-12T10:01:30.000Z").unwrap();
        let filtered = read_recent_log_files_after(&[gui_log, daemon_log], Some(cutoff));
        assert_eq!(filtered.len(), 2);
        assert_eq!(filtered[0].message, "gui error three");
        assert_eq!(filtered[1].message, "daemon error two");
    }
}

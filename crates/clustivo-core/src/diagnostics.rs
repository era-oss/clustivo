//! Layer 2 Application Error Logs & Diagnostics engine:
//! - Kubernetes-hardened two-tier secret & home-path redaction (`redact_diagnostic_text`)
//! - Structured Markdown & JSON diagnostic bundle formatters (`ClustivoDiagnosticEnv`)
//! - OS-budget-aware prefilled GitHub Issue URL builder (`1950` Win / `7500` Unix bytes)
//! - Symlink-safe, `0o600`-permissioned report file persistence with 30-file retention cap
//! - Multi-source (SQLite + live ring + `clustivo.log` tail) merge & 2-second echo deduplication

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use clustivo_platform::diagnostics::{
    MAX_SAVED_DIAGNOSTIC_REPORTS, redact_home_path_segments, scrub_platform_secrets,
};
use clustivo_platform::{
    LATEST_SCHEMA_VERSION, MAX_STORED_APP_ERROR_LOGS, app_error_entry_matches_filter,
    enforce_private_file_permissions, ensure_private_dir, validate_external_url,
    write_export_file_atomic,
};
use clustivo_types::{
    AppError, AppErrorLogEntry, AppErrorLogFilter, AppErrorLogOrigin, DiagnosticBreadcrumb,
    PlatformProfile,
};
use serde_json::json;

use crate::safety::{REDACTED_MARKER, SafetyGuard};

/// Canonical GitHub new-issue URL for Clustivo bug reports.
pub const CLUSTIVO_GITHUB_ISSUES_URL: &str = "https://github.com/era-oss/clustivo/issues/new";

/// Conservative OS command-line/URL length budget for Windows (`rundll32`/`ShellExecute`).
pub const GITHUB_ISSUE_URL_BUDGET_WINDOWS: usize = 1_950;

/// Conservative URL length budget for macOS/Linux browsers.
pub const GITHUB_ISSUE_URL_BUDGET_UNIX: usize = 7_500;

/// Dedup window (milliseconds) for suppressing `clustivo.log` / DB / live echoes.
const MERGE_ECHO_WINDOW_MS: i64 = 2_000;

/// Sanitizable environment snapshot embedded in exported diagnostic reports.
///
/// Never includes kubeconfig paths containing OS usernames, cluster credentials, raw endpoints
/// with userinfo, or decoded Kubernetes Secret payloads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClustivoDiagnosticEnv {
    pub app_version: String,
    pub build_target: String,
    pub git_sha: Option<String>,
    pub session_id: Option<String>,
    pub sqlite_schema_version: u32,
    pub os_arch: String,
    pub connected_clusters: usize,
    pub global_read_only: bool,
    pub theme: String,
    pub locale: String,
    pub active_view: Option<String>,
    pub breadcrumbs: Vec<DiagnosticBreadcrumb>,
}

impl Default for ClustivoDiagnosticEnv {
    fn default() -> Self {
        Self {
            app_version: env!("CARGO_PKG_VERSION").to_owned(),
            build_target: clustivo_platform::current_build_target(),
            git_sha: clustivo_platform::current_git_sha(),
            session_id: clustivo_platform::current_session_id().map(str::to_owned),
            sqlite_schema_version: LATEST_SCHEMA_VERSION,
            os_arch: format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH),
            connected_clusters: 0,
            global_read_only: false,
            theme: "adaptive".to_owned(),
            locale: "en".to_owned(),
            active_view: None,
            breadcrumbs: Vec::new(),
        }
    }
}

/// Composes [`SafetyGuard::redact_text_secrets`], [`scrub_platform_secrets`], Kubernetes
/// certificate/EKS-token scrubbing, and optional OS home-directory username scrubbing
/// (`/Users/<user>`, `/home/<user>`, `<drive>:\Users\<user>`).
///
/// Returns `(redacted_text, redacted_line_count)`.
#[must_use]
pub fn redact_diagnostic_text(raw: &str, redact_home_paths: bool) -> (String, usize) {
    if raw.is_empty() {
        return (String::new(), 0);
    }

    let step1 = SafetyGuard::redact_text_secrets(raw);
    let step2 = scrub_platform_secrets(&step1);
    let step3 = scrub_kube_cert_and_eks_lines(&step2);
    let final_text = if redact_home_paths {
        redact_home_path_segments(&step3)
    } else {
        step3
    };

    let orig_lines: Vec<&str> = raw.lines().collect();
    let final_lines: Vec<&str> = final_text.lines().collect();
    let mut redacted_lines = 0_usize;
    for (idx, final_line) in final_lines.iter().enumerate() {
        let changed = orig_lines.get(idx).is_none_or(|orig| orig != final_line);
        if changed {
            redacted_lines += 1;
        }
    }
    if orig_lines.len() > final_lines.len() {
        redacted_lines += orig_lines.len() - final_lines.len();
    }

    (final_text, redacted_lines)
}

fn scrub_kube_cert_and_eks_lines(input: &str) -> String {
    let mut out = Vec::new();
    for line in input.lines() {
        let lower = line.to_ascii_lowercase();
        let has_kube_blob_key = lower.contains("certificate-authority-data")
            || lower.contains("client-certificate-data")
            || lower.contains("client-key-data");
        if has_kube_blob_key
            && let Some((lhs, rhs)) = line.split_once(':')
            && !rhs.trim().is_empty()
            && rhs.trim() != REDACTED_MARKER
            && rhs.trim() != format!("\"{REDACTED_MARKER}\"")
        {
            out.push(format!("{lhs}: {REDACTED_MARKER}"));
            continue;
        }
        if line.contains("k8s-aws-v1.") {
            out.push(scrub_platform_secrets(line));
            continue;
        }
        out.push(line.to_owned());
    }
    let mut joined = out.join("\n");
    if input.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

/// Pure-integer Gregorian UTC breakdown for `epoch_ms` (clamped at Unix epoch for negatives).
const fn epoch_ms_to_utc_parts(epoch_ms: i64) -> (i64, u32, u32, u32, u32, u32) {
    let total_secs = if epoch_ms <= 0 {
        0_u64
    } else {
        (epoch_ms as u64) / 1000
    };
    let days = (total_secs / 86_400) as i64;
    let secs_of_day = (total_secs % 86_400) as u32;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if month <= 2 { y + 1 } else { y };
    (year, month, day, hour, minute, second)
}

/// Formats `epoch_ms` as `YYYY-MM-DD HH:MM:SS UTC`.
#[must_use]
pub fn format_utc_timestamp(epoch_ms: i64) -> String {
    let (y, m, d, hh, mm, ss) = epoch_ms_to_utc_parts(epoch_ms);
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02} UTC")
}

/// Formats `epoch_ms` as compact filename timestamp `YYYYMMDD-HHMMSS`.
#[must_use]
fn format_filename_timestamp(epoch_ms: i64) -> String {
    let (y, m, d, hh, mm, ss) = epoch_ms_to_utc_parts(epoch_ms);
    format!("{y:04}{m:02}{d:02}-{hh:02}{mm:02}{ss:02}")
}

/// Formats a single [`AppErrorLogEntry`] into a sanitized, copy-ready Markdown bug report.
///
/// Returns `(redacted_markdown, redacted_line_count)`.
#[must_use]
pub fn format_single_error_markdown(
    entry: &AppErrorLogEntry,
    profile: &PlatformProfile,
    env: &ClustivoDiagnosticEnv,
) -> (String, usize) {
    let mut raw = String::with_capacity(1024);
    raw.push_str("## Clustivo Diagnostic Report\n\n");
    write_env_markdown(&mut raw, profile, env);

    raw.push_str("### Entry Metadata\n");
    let _ = writeln!(raw, "- **Severity:** `{}`", entry.severity.as_str()).ok();
    let _ = writeln!(raw, "- **Subsystem:** `{}`", entry.source.as_str()).ok();
    let _ = writeln!(raw, "- **Origin:** `{}`", entry.origin.as_str()).ok();
    let _ = writeln!(raw, "- **Target:** `{}`", entry.target).ok();
    if let Some(ref ver) = entry.app_version
        && ver != &env.app_version
    {
        let _ = writeln!(raw, "- **App Version:** `{ver}`").ok();
    }
    if let Some(ref sid) = entry.session_id
        && env.session_id.as_deref() != Some(sid.as_str())
    {
        let _ = writeln!(raw, "- **Session:** `{sid}`").ok();
    }
    let _ = writeln!(
        raw,
        "- **Timestamp:** `{}`",
        format_utc_timestamp(entry.timestamp_epoch_ms)
    )
    .ok();
    if let Some(ref cid) = entry.cluster_id {
        let _ = writeln!(raw, "- **Cluster:** `{}`", cid.as_str()).ok();
    }
    if let Some(ref code) = entry.error_code {
        let _ = writeln!(raw, "- **Error Code:** `{code}`").ok();
    }
    if let Some(errno) = entry.os_errno {
        let _ = writeln!(raw, "- **OS Errno:** `{errno}`").ok();
    }
    if let Some(ref callsite) = entry.callsite {
        let _ = writeln!(raw, "- **Callsite:** `{callsite}`").ok();
    }
    if let Some(ref thread) = entry.thread_name {
        let _ = writeln!(raw, "- **Thread:** `{thread}`").ok();
    }
    if entry.occurrence_count > 1 {
        let first = format_utc_timestamp(
            entry
                .first_seen_epoch_ms
                .unwrap_or(entry.timestamp_epoch_ms),
        );
        let last =
            format_utc_timestamp(entry.last_seen_epoch_ms.unwrap_or(entry.timestamp_epoch_ms));
        let _ = writeln!(
            raw,
            "- **Occurrences:** `{}x ({first} - {last})`",
            entry.occurrence_count
        )
        .ok();
    }
    if !entry.span_trace.is_empty() {
        let _ = writeln!(raw, "- **Span Trace:** `{}`", entry.span_trace.join(" > ")).ok();
    }

    raw.push_str("\n### Message\n\n");
    raw.push_str(&entry.message);
    raw.push('\n');

    if let Some(ref detail) = entry.detail
        && !detail.trim().is_empty()
    {
        raw.push_str("\n### Details\n\n```text\n");
        raw.push_str(detail);
        if !detail.ends_with('\n') {
            raw.push('\n');
        }
        raw.push_str("```\n");
    }

    write_breadcrumbs_markdown(&mut raw, &env.breadcrumbs);

    redact_diagnostic_text(&raw, true)
}

/// Formats a filtered collection of [`AppErrorLogEntry`] records into a redacted Markdown bundle.
///
/// Formats a sanitized Markdown diagnostic bundle, optionally embedding local DB/WAL storage
/// stats and redacted `update-trampoline.log` tail collected via
/// [`clustivo_platform::diagnostics::collect_platform_bundle_extras`].
///
/// Returns `(redacted_markdown, redacted_line_count)`.
#[must_use]
pub fn format_bundle_markdown_with_extras(
    entries: &[AppErrorLogEntry],
    profile: &PlatformProfile,
    env: &ClustivoDiagnosticEnv,
    filter_summary: &str,
    extras: Option<&clustivo_platform::diagnostics::PlatformBundleExtras>,
) -> (String, usize) {
    let mut raw = String::with_capacity(2048);
    raw.push_str("## Clustivo Diagnostic Bundle\n\n");
    let _ = writeln!(raw, "- **Entries Included:** `{}`", entries.len()).ok();
    if !filter_summary.trim().is_empty() {
        let _ = writeln!(raw, "- **Filter:** `{}`", filter_summary.trim()).ok();
    }
    write_env_markdown(&mut raw, profile, env);

    if let Some(ext) = extras
        && (ext.storage_stats.is_some() || ext.trampoline_log_tail.is_some())
    {
        raw.push_str("### Local Storage & Updater Diagnostics\n");
        if let Some(ref st) = ext.storage_stats {
            let summary = clustivo_platform::diagnostics::format_storage_stats_summary(st);
            let _ = writeln!(raw, "- **Storage:** `{summary}`").ok();
        }
        if let Some(ref tail) = ext.trampoline_log_tail
            && !tail.trim().is_empty()
        {
            raw.push_str("- **update-trampoline.log (tail):**\n\n```text\n");
            raw.push_str(tail);
            if !tail.ends_with('\n') {
                raw.push('\n');
            }
            raw.push_str("```\n");
        }
        raw.push('\n');
    }

    raw.push_str("### Captured Entries\n\n");
    if entries.is_empty() {
        raw.push_str("_No diagnostic entries matched the selected filter._\n");
    } else {
        for (idx, entry) in entries.iter().enumerate() {
            let _ = write!(
                raw,
                "#### {}. [{}] `{}` — {}",
                idx + 1,
                entry.severity.as_str(),
                entry.source.as_str(),
                format_utc_timestamp(entry.timestamp_epoch_ms)
            )
            .ok();
            if entry.occurrence_count > 1 {
                let _ = write!(raw, " (`×{}`)", entry.occurrence_count).ok();
            }
            raw.push('\n');
            let _ = writeln!(raw, "- **Target:** `{}`", entry.target).ok();
            if let Some(ref ver) = entry.app_version
                && ver != &env.app_version
            {
                let _ = writeln!(raw, "- **App Version:** `{ver}`").ok();
            }
            if let Some(ref sid) = entry.session_id
                && env.session_id.as_deref() != Some(sid.as_str())
            {
                let _ = writeln!(raw, "- **Session:** `{sid}`").ok();
            }
            if let Some(ref cid) = entry.cluster_id {
                let _ = writeln!(raw, "- **Cluster:** `{}`", cid.as_str()).ok();
            }
            if let Some(ref code) = entry.error_code {
                let _ = writeln!(raw, "- **Error Code:** `{code}`").ok();
            }
            if let Some(ref callsite) = entry.callsite {
                let _ = writeln!(raw, "- **Callsite:** `{callsite}`").ok();
            }
            if !entry.span_trace.is_empty() {
                let _ = writeln!(raw, "- **Spans:** `{}`", entry.span_trace.join(" > ")).ok();
            }
            let _ = writeln!(raw, "- **Message:** {}", entry.message).ok();
            if let Some(ref detail) = entry.detail
                && !detail.trim().is_empty()
            {
                raw.push_str("\n```text\n");
                raw.push_str(detail);
                if !detail.ends_with('\n') {
                    raw.push('\n');
                }
                raw.push_str("```\n");
            }
            raw.push('\n');
        }
    }

    write_breadcrumbs_markdown(&mut raw, &env.breadcrumbs);

    redact_diagnostic_text(&raw, true)
}

/// Returns `(redacted_markdown, redacted_line_count)`.
#[must_use]
pub fn format_bundle_markdown(
    entries: &[AppErrorLogEntry],
    profile: &PlatformProfile,
    env: &ClustivoDiagnosticEnv,
    filter_summary: &str,
) -> (String, usize) {
    format_bundle_markdown_with_extras(entries, profile, env, filter_summary, None)
}

/// Formats a sanitized JSON diagnostic bundle (`version: 1`) where every string field has passed
/// [`redact_diagnostic_text`] with home-path scrubbing enabled.
///
/// Returns `Ok((pretty_json, total_redacted_lines))`.
pub fn format_bundle_json(
    entries: &[AppErrorLogEntry],
    profile: &PlatformProfile,
    env: &ClustivoDiagnosticEnv,
    filter_summary: &str,
    generated_at_epoch_ms: i64,
) -> Result<(String, usize), AppError> {
    format_bundle_json_with_extras(
        entries,
        profile,
        env,
        filter_summary,
        generated_at_epoch_ms,
        None,
    )
}

/// Variant of [`format_bundle_json`] that additionally embeds `storage_stats` and redacted
/// `trampoline_log_tail` from [`clustivo_platform::diagnostics::PlatformBundleExtras`].
pub fn format_bundle_json_with_extras(
    entries: &[AppErrorLogEntry],
    profile: &PlatformProfile,
    env: &ClustivoDiagnosticEnv,
    filter_summary: &str,
    generated_at_epoch_ms: i64,
    extras: Option<&clustivo_platform::diagnostics::PlatformBundleExtras>,
) -> Result<(String, usize), AppError> {
    let mut total_redacted = 0_usize;

    let mut clean_env = env.clone();
    let (v, r) = redact_diagnostic_text(&clean_env.build_target, true);
    clean_env.build_target = v;
    total_redacted += r;
    if let Some(ref view) = clean_env.active_view {
        let (v, r) = redact_diagnostic_text(view, true);
        clean_env.active_view = Some(v);
        total_redacted += r;
    }
    for bc in &mut clean_env.breadcrumbs {
        let (v, r) = redact_diagnostic_text(&bc.summary, true);
        bc.summary = v;
        total_redacted += r;
    }

    let mut clean_entries = Vec::with_capacity(entries.len());
    for entry in entries {
        let mut item = entry.clone();
        let (msg, r_msg) = redact_diagnostic_text(&item.message, true);
        item.message = msg;
        total_redacted += r_msg;

        // T3-29: Redact target, thread_name, cluster_id, and session_id so secrets or OS home
        // path segments embedded in log metadata never leak into JSON bundles.
        let (target, r_target) = redact_diagnostic_text(&item.target, true);
        item.target = target;
        total_redacted += r_target;

        if let Some(ref thread) = item.thread_name {
            let (t, r_t) = redact_diagnostic_text(thread, true);
            item.thread_name = Some(t);
            total_redacted += r_t;
        }
        if let Some(ref cid) = item.cluster_id {
            let (c, r_cid) = redact_diagnostic_text(cid.as_str(), true);
            item.cluster_id = Some(clustivo_types::ClusterId(c));
            total_redacted += r_cid;
        }
        if let Some(ref sess) = item.session_id {
            let (s, r_sess) = redact_diagnostic_text(sess, true);
            item.session_id = Some(s);
            total_redacted += r_sess;
        }
        if let Some(ref ver) = item.app_version {
            let (v, r_ver) = redact_diagnostic_text(ver, true);
            item.app_version = Some(v);
            total_redacted += r_ver;
        }

        if let Some(ref detail) = item.detail {
            let (d, r_det) = redact_diagnostic_text(detail, true);
            item.detail = Some(d);
            total_redacted += r_det;
        }
        if let Some(ref cs) = item.callsite {
            let (c, r_cs) = redact_diagnostic_text(cs, true);
            item.callsite = Some(c);
            total_redacted += r_cs;
        }
        if let Some(ref code) = item.error_code {
            let (c, r_c) = redact_diagnostic_text(code, true);
            item.error_code = Some(c);
            total_redacted += r_c;
        }
        for sp in &mut item.span_trace {
            let (s, r_s) = redact_diagnostic_text(sp, true);
            *sp = s;
            total_redacted += r_s;
        }
        clean_entries.push(item);
    }

    let (clean_filter, r_filter) = redact_diagnostic_text(filter_summary, true);
    total_redacted += r_filter;

    let mut clean_trampoline_tail: Option<String> = None;
    let storage_stats_json = extras.and_then(|e| e.storage_stats.as_ref()).map(|st| {
        json!({
            "db_bytes": st.db_bytes,
            "wal_bytes": st.wal_bytes,
            "app_error_log_rows": st.app_error_log_rows,
            "audit_log_rows": st.audit_log_rows,
            "summary": clustivo_platform::diagnostics::format_storage_stats_summary(st),
        })
    });
    if let Some(tail) = extras.and_then(|e| e.trampoline_log_tail.as_deref()) {
        let (clean_tail, r_tail) = redact_diagnostic_text(tail, true);
        total_redacted += r_tail;
        if !clean_tail.trim().is_empty() {
            clean_trampoline_tail = Some(clean_tail);
        }
    }

    let doc = json!({
        "version": 1,
        "generated_at_epoch_ms": generated_at_epoch_ms,
        "generated_at_utc": format_utc_timestamp(generated_at_epoch_ms),
        "filter_summary": clean_filter,
        "platform": {
            "os": format!("{:?}", profile.os),
            "arch": profile.arch,
            "has_helm_cli": profile.has_helm_cli,
            "has_kubectl_cli": profile.has_kubectl_cli,
        },
        "environment": {
            "app_version": clean_env.app_version,
            "build_target": clean_env.build_target,
            "git_sha": clean_env.git_sha,
            "session_id": clean_env.session_id,
            "sqlite_schema_version": clean_env.sqlite_schema_version,
            "os_arch": clean_env.os_arch,
            "connected_clusters": clean_env.connected_clusters,
            "global_read_only": clean_env.global_read_only,
            "theme": clean_env.theme,
            "locale": clean_env.locale,
            "active_view": clean_env.active_view,
            "breadcrumbs": clean_env.breadcrumbs,
        },
        "storage_stats": storage_stats_json,
        "trampoline_log_tail": clean_trampoline_tail,
        "entries": clean_entries,
    });

    let json = serde_json::to_string_pretty(&doc)?;
    Ok((json, total_redacted))
}

fn write_env_markdown(out: &mut String, profile: &PlatformProfile, env: &ClustivoDiagnosticEnv) {
    out.push_str("### Environment\n");
    let _ = writeln!(out, "- **Version:** `{}`", env.app_version).ok();
    let _ = writeln!(out, "- **Build Target:** `{}`", env.build_target).ok();
    if let Some(ref sha) = env.git_sha {
        let _ = writeln!(out, "- **Git SHA:** `{sha}`").ok();
    }
    if let Some(ref sess) = env.session_id {
        let _ = writeln!(out, "- **Session:** `{sess}`").ok();
    }
    let _ = writeln!(
        out,
        "- **OS / Arch:** `{:?} / {}` (`{}`)",
        profile.os, profile.arch, env.os_arch
    )
    .ok();
    let _ = writeln!(out, "- **SQLite Schema:** `v{}`", env.sqlite_schema_version).ok();
    let _ = writeln!(
        out,
        "- **Connected Clusters:** `{}` (Global Read-Only: `{}`)",
        env.connected_clusters, env.global_read_only
    )
    .ok();
    let _ = writeln!(
        out,
        "- **Theme / Locale:** `{}` / `{}`",
        env.theme, env.locale
    )
    .ok();
    if let Some(ref view) = env.active_view {
        let _ = writeln!(out, "- **Active View:** `{view}`").ok();
    }
    out.push('\n');
}

fn write_breadcrumbs_markdown(out: &mut String, breadcrumbs: &[DiagnosticBreadcrumb]) {
    if breadcrumbs.is_empty() {
        return;
    }
    out.push_str("\n### Recent Breadcrumbs\n");
    for bc in breadcrumbs {
        let _ = writeln!(
            out,
            "- `{}` [{}] {}",
            format_utc_timestamp(bc.timestamp_epoch_ms),
            bc.kind.as_str(),
            bc.summary
        )
        .ok();
    }
}

/// Builds a validated, secret-redacted prefilled GitHub Issue URL targeting
/// [`CLUSTIVO_GITHUB_ISSUES_URL`], respecting host OS URL length limits (`1950` bytes on
/// Windows, `7500` bytes on Unix).
pub fn build_prefilled_github_issue_url(
    entry: &AppErrorLogEntry,
    report_md: &str,
) -> Result<String, AppError> {
    let budget = if cfg!(windows) {
        GITHUB_ISSUE_URL_BUDGET_WINDOWS
    } else {
        GITHUB_ISSUE_URL_BUDGET_UNIX
    };
    build_prefilled_github_issue_url_with_budget(entry, report_md, budget)
}

/// Parameterized helper for [`build_prefilled_github_issue_url`] allowing deterministic tests
/// of both the `1950`-byte Windows and `7500`-byte Unix URL budgets on any host OS.
pub fn build_prefilled_github_issue_url_with_budget(
    entry: &AppErrorLogEntry,
    report_md: &str,
    max_bytes: usize,
) -> Result<String, AppError> {
    let (redacted_msg, _) = redact_diagnostic_text(&entry.message, true);
    let single_line_msg: String = redacted_msg
        .replace(['\r', '\n'], " ")
        .trim()
        .chars()
        .take(96)
        .collect();
    let title = format!("[{}] {}", entry.severity.as_str(), single_line_msg);
    let (redacted_body, _) = redact_diagnostic_text(report_md, true);

    let encoded_title = percent_encode_query_component(&title);
    let prefix = format!("{CLUSTIVO_GITHUB_ISSUES_URL}?title={encoded_title}&body=");

    let encoded_full_body = percent_encode_query_component(&redacted_body);
    let url = if prefix.len() + encoded_full_body.len() <= max_bytes {
        format!("{prefix}{encoded_full_body}")
    } else {
        let suffix_text =
            "\n\n_(Truncated to fit OS URL limit — paste full report from clipboard)_";
        let encoded_suffix = percent_encode_query_component(suffix_text);
        let available = max_bytes.saturating_sub(prefix.len() + encoded_suffix.len());

        // Binary-search largest char boundary whose percent-encoded length fits in `available`.
        let boundaries: Vec<usize> = redacted_body
            .char_indices()
            .map(|(idx, _)| idx)
            .chain(std::iter::once(redacted_body.len()))
            .collect();
        let mut lo = 0_usize;
        let mut hi = boundaries.len().saturating_sub(1);
        while lo < hi {
            let mid = lo + (hi - lo).div_ceil(2);
            let slice = &redacted_body[..boundaries[mid]];
            if percent_encode_query_component(slice).len() <= available {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        let clipped = percent_encode_query_component(&redacted_body[..boundaries[lo]]);
        let candidate = format!("{prefix}{clipped}{encoded_suffix}");
        if candidate.len() <= max_bytes {
            candidate
        } else {
            format!("{prefix}{clipped}")
        }
    };

    let validated = validate_external_url(&url)?;
    if !validated.starts_with(CLUSTIVO_GITHUB_ISSUES_URL) {
        return Err(AppError::validation(
            "prefilled GitHub issue URL failed prefix validation",
        ));
    }
    Ok(validated)
}

fn percent_encode_query_component(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len() + input.len() / 4);
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Saves a sanitized diagnostic report into `reports_dir` (`0o700` dir, `0o600` file on Unix,
/// `create_new` collision handling, symlink refusal) and prunes oldest reports beyond
/// [`MAX_SAVED_DIAGNOSTIC_REPORTS`] (30).
pub fn save_diagnostic_report_to_dir(
    reports_dir: &Path,
    content: &str,
    ext: &str,
    now_epoch_ms: i64,
) -> Result<PathBuf, AppError> {
    if let Ok(meta) = fs::symlink_metadata(reports_dir)
        && meta.file_type().is_symlink()
    {
        return Err(AppError::validation(format!(
            "refusing to write diagnostic reports into symlink directory `{}`",
            reports_dir.display()
        )));
    }
    ensure_private_dir(reports_dir)?;

    let clean_ext = match ext.trim().trim_start_matches('.') {
        "json" => "json",
        _ => "md",
    };
    let stamp = format_filename_timestamp(now_epoch_ms);

    let mut chosen_path = None;
    for suffix in 0_u32..100 {
        let filename = if suffix == 0 {
            format!("diagnostic-report-{stamp}.{clean_ext}")
        } else {
            format!("diagnostic-report-{stamp}-{suffix:02}.{clean_ext}")
        };
        let candidate = reports_dir.join(&filename);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(mut file) => {
                file.write_all(content.as_bytes()).map_err(|e| {
                    AppError::storage(format!("failed writing diagnostic report: {e}"))
                })?;
                file.sync_all().map_err(|e| {
                    AppError::storage(format!("failed syncing diagnostic report: {e}"))
                })?;
                drop(file);
                enforce_private_file_permissions(&candidate)?;
                chosen_path = Some(candidate);
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(AppError::storage(format!(
                    "failed creating diagnostic report `{}`: {err}",
                    candidate.display()
                )));
            }
        }
    }

    let saved_path = chosen_path.ok_or_else(|| {
        AppError::storage("failed allocating unique diagnostic report filename after 100 attempts")
    })?;

    prune_old_diagnostic_reports(reports_dir, MAX_SAVED_DIAGNOSTIC_REPORTS);
    Ok(saved_path)
}

/// Saves a sanitized diagnostic report to an explicit user-chosen `path`, refusing symlinks
/// and enforcing `0o600` permissions on Unix.
pub fn save_diagnostic_report_to_path(path: &Path, content: &str) -> Result<PathBuf, AppError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(AppError::validation(format!(
            "refusing to overwrite symlink `{}`",
            path.display()
        )));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if let Ok(meta) = fs::symlink_metadata(parent)
        && meta.file_type().is_symlink()
    {
        return Err(AppError::validation(format!(
            "refusing to write diagnostic report inside symlink directory `{}`",
            parent.display()
        )));
    }
    write_export_file_atomic(path, content.as_bytes())?;
    enforce_private_file_permissions(path)?;
    Ok(path.to_path_buf())
}

fn prune_old_diagnostic_reports(reports_dir: &Path, max_keep: usize) {
    let Ok(read_dir) = fs::read_dir(reports_dir) else {
        return;
    };
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    for entry in read_dir.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with("diagnostic-report-") {
            files.push((name.to_owned(), path));
        }
    }
    if files.len() <= max_keep {
        return;
    }
    // Filenames embed ISO-like YYYYMMDD-HHMMSS[-NN], so lexicographical order is chronological.
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let to_remove = files.len() - max_keep;
    for (_, path) in files.into_iter().take(to_remove) {
        drop(fs::remove_file(path));
    }
}

/// Merges SQLite entries, live ring-buffer entries, and `clustivo.log` tail entries,
/// deduplicating echoes within ±2 seconds (preferring structured Live/Database records over
/// LogFile echoes), applying `cleared_after` and `filter`, and sorting newest-first.
#[must_use]
pub fn merge_error_log_sources(
    db_entries: Vec<AppErrorLogEntry>,
    live_entries: Vec<AppErrorLogEntry>,
    file_entries: Vec<AppErrorLogEntry>,
    cleared_after: Option<i64>,
    filter: &AppErrorLogFilter,
    current_session_id: Option<&str>,
) -> Vec<AppErrorLogEntry> {
    let mut merged: Vec<AppErrorLogEntry> =
        Vec::with_capacity(db_entries.len() + live_entries.len() + file_entries.len());

    let keep_after_watermark = |e: &AppErrorLogEntry| -> bool {
        cleared_after.is_none_or(|cutoff| e.timestamp_epoch_ms > cutoff)
    };

    // 1. Seed with structured DB entries first.
    for entry in db_entries {
        if keep_after_watermark(&entry) {
            merged.push(entry);
        }
    }

    // 2. Merge live ring entries, collapsing against matching DB records within ±2s.
    for live in live_entries {
        if !keep_after_watermark(&live) {
            continue;
        }
        if let Some(existing) = merged.iter_mut().find(|e| is_echo_match(e, &live)) {
            existing.occurrence_count = existing.occurrence_count.max(live.occurrence_count);
            existing.timestamp_epoch_ms = existing.timestamp_epoch_ms.max(live.timestamp_epoch_ms);
            if existing.span_trace.is_empty() && !live.span_trace.is_empty() {
                existing.span_trace = live.span_trace;
            }
            if existing.callsite.is_none() {
                existing.callsite = live.callsite;
            }
            if existing.detail.is_none() {
                existing.detail = live.detail;
            }
        } else {
            merged.push(live);
        }
    }

    // 3. Append `clustivo.log` tail entries only when no Live/DB entry echoes them within ±2s.
    for file_entry in file_entries {
        if !keep_after_watermark(&file_entry) {
            continue;
        }
        let echoed = merged.iter().any(|e| is_echo_match(e, &file_entry));
        if !echoed {
            merged.push(file_entry);
        }
    }

    merged.retain(|e| app_error_entry_matches_filter(e, filter, current_session_id));
    merged.sort_by(|a, b| {
        b.timestamp_epoch_ms
            .cmp(&a.timestamp_epoch_ms)
            .then_with(|| b.id.cmp(&a.id))
    });
    let limit = filter.limit.clamp(1, MAX_STORED_APP_ERROR_LOGS);
    if merged.len() > limit {
        merged.truncate(limit);
    }
    merged
}

fn is_echo_match(a: &AppErrorLogEntry, b: &AppErrorLogEntry) -> bool {
    if a.severity != b.severity {
        return false;
    }
    if (a.timestamp_epoch_ms - b.timestamp_epoch_ms).abs() > MERGE_ECHO_WINDOW_MS {
        return false;
    }
    if a.message == b.message {
        return true;
    }
    if a.origin == AppErrorLogOrigin::LogFile || b.origin == AppErrorLogOrigin::LogFile {
        let a_msg = a.message.trim();
        let b_msg = b.message.trim();
        if !a_msg.is_empty() && !b_msg.is_empty() {
            return a_msg.starts_with(b_msg) || b_msg.starts_with(a_msg);
        }
    }
    false
}

/// Builds a concise human-readable summary of active query filters for report headers.
#[must_use]
pub fn describe_filter_summary(filter: &AppErrorLogFilter) -> String {
    let mut parts = Vec::new();
    if let Some(exact) = filter.exact_severity {
        parts.push(format!("severity={}", exact.as_str()));
    } else if let Some(min) = filter.min_severity {
        parts.push(format!("min_severity={}", min.as_str()));
    }
    if let Some(src) = filter.source {
        parts.push(format!("source={}", src.as_str()));
    }
    if let Some(ref cid) = filter.cluster_id {
        parts.push(format!("cluster={}", cid.as_str()));
    }
    if let Some(ref q) = filter.search_query
        && !q.trim().is_empty()
    {
        parts.push(format!("search={}", q.trim()));
    }
    if parts.is_empty() {
        "all".to_owned()
    } else {
        parts.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::{
        AppErrorSeverity, AppErrorSource, ClusterId, DiagnosticBreadcrumbKind, ErrorKind, OsKind,
    };

    fn test_profile() -> PlatformProfile {
        PlatformProfile {
            os: OsKind::Linux,
            arch: "x86_64".to_owned(),
            hostname: "workstation".to_owned(),
            has_helm_cli: true,
            has_kubectl_cli: true,
        }
    }

    fn adversarial_entry() -> AppErrorLogEntry {
        let jwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiJ9.c2lnbmF0dXJlOTk5OTk";
        let eks = "k8s-aws-v1.aHR0cHM6Ly9zdHMuYW1hem9uYXdzLmNvbS8_QWN0aW9uPUdldENhbGxlcklkZW50aXR5";
        AppErrorLogEntry {
            id: 9,
            timestamp_epoch_ms: 1_750_000_000_000,
            severity: AppErrorSeverity::Error,
            source: AppErrorSource::K8s,
            target: "clustivo_k8s::pool".to_owned(),
            error_kind: Some(ErrorKind::Auth),
            error_code: Some("K8S_AUTH_401".to_owned()),
            os_errno: Some(13),
            cluster_id: Some(ClusterId::from("prod-us-east")),
            message: format!(
                "Auth failed for /Users/alice/.kube/config and C:\\Users\\bob\\kube.yaml Bearer {jwt}"
            ),
            detail: Some(format!(
                concat!(
                    "apiVersion: v1\n",
                    "kind: Secret\n",
                    "metadata:\n",
                    "  name: prod-creds\n",
                    "data:\n",
                    "  db_pass: c3VwZXJzZWNyZXRwYXNz\n",
                    "stringData:\n",
                    "  api_key: super-plain-secret-key\n",
                    "---\n",
                    "users:\n",
                    "- user:\n",
                    "    client-key-data: LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVk=\n",
                    "    certificate-authority-data: LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0t\n",
                    "    token: {eks}\n",
                    "    id-token: oidc-id-token-secret-42\n",
                    "url: https://ops:topsecretpwd@k8s.corp.local/api?x-amz-signature=sig998877\n",
                    "-----BEGIN PRIVATE KEY-----\n",
                    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ\n",
                    "-----END PRIVATE KEY-----\n",
                ),
                eks = eks
            )),
            callsite: Some(
                "/home/charlie/src/clustivo/crates/clustivo-k8s/src/pool.rs:77".to_owned(),
            ),
            thread_name: Some("tokio-worker-0".to_owned()),
            span_trace: vec!["connect_cluster".to_owned(), "load_kubeconfig".to_owned()],
            session_id: Some("gui-1234-a1b2c3".to_owned()),
            app_version: Some("0.1.0".to_owned()),
            schema_version: Some(3),
            origin: AppErrorLogOrigin::Live,
            occurrence_count: 4,
            first_seen_epoch_ms: Some(1_749_999_950_000),
            last_seen_epoch_ms: Some(1_750_000_000_000),
        }
    }

    #[test]
    fn adversarial_secret_redaction_leaves_zero_secrets_in_markdown_json_and_github_url() {
        let entry = adversarial_entry();
        let profile = test_profile();
        let env = ClustivoDiagnosticEnv {
            breadcrumbs: vec![DiagnosticBreadcrumb {
                timestamp_epoch_ms: 1_749_999_990_000,
                kind: DiagnosticBreadcrumbKind::Action,
                summary: "Loaded /Users/alice/.kube/config with token=ghp_1234567890abcdef123456"
                    .to_owned(),
            }],
            ..ClustivoDiagnosticEnv::default()
        };

        let (single_md, single_redacted) = format_single_error_markdown(&entry, &profile, &env);
        assert!(single_redacted > 0);
        let (bundle_md, bundle_redacted) = format_bundle_markdown(
            std::slice::from_ref(&entry),
            &profile,
            &env,
            "severity=ERROR",
        );
        assert!(bundle_redacted > 0);
        let (bundle_json, json_redacted) = format_bundle_json(
            std::slice::from_ref(&entry),
            &profile,
            &env,
            "severity=ERROR",
            1_750_000_000_000,
        )
        .unwrap();
        assert!(json_redacted > 0);

        let gh_win = build_prefilled_github_issue_url_with_budget(
            &entry,
            &single_md,
            GITHUB_ISSUE_URL_BUDGET_WINDOWS,
        )
        .unwrap();
        let gh_unix = build_prefilled_github_issue_url_with_budget(
            &entry,
            &single_md,
            GITHUB_ISSUE_URL_BUDGET_UNIX,
        )
        .unwrap();
        assert!(gh_win.len() <= GITHUB_ISSUE_URL_BUDGET_WINDOWS);
        assert!(gh_unix.len() <= GITHUB_ISSUE_URL_BUDGET_UNIX);
        assert!(gh_win.starts_with(CLUSTIVO_GITHUB_ISSUES_URL));
        assert!(gh_unix.starts_with(CLUSTIVO_GITHUB_ISSUES_URL));

        let forbidden = [
            "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9",
            "k8s-aws-v1.",
            "c3VwZXJzZWNyZXRwYXNz",
            "super-plain-secret-key",
            "LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVk=",
            "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0t",
            "oidc-id-token-secret-42",
            "topsecretpwd",
            "sig998877",
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ",
            "ghp_1234567890abcdef123456",
            "/Users/alice",
            "Users\\bob",
            "Users%5Cbob",
            "/home/charlie",
        ];

        for (label, payload) in [
            ("single_md", single_md.as_str()),
            ("bundle_md", bundle_md.as_str()),
            ("bundle_json", bundle_json.as_str()),
            ("gh_win", gh_win.as_str()),
            ("gh_unix", gh_unix.as_str()),
        ] {
            for secret in forbidden {
                assert!(
                    !payload.contains(secret),
                    "{label} leaked sensitive token `{secret}`:\n{payload}"
                );
            }
        }
    }

    #[test]
    fn save_diagnostic_report_enforces_retention_cap_and_permissions() {
        let tmp = tempfile::tempdir().unwrap();
        let reports_dir = tmp.path().join("reports");

        // Save 35 reports; only 30 newest must remain.
        let base_ts = 1_750_000_000_000_i64;
        for i in 0..35_i64 {
            let p = save_diagnostic_report_to_dir(
                &reports_dir,
                &format!("report #{i}"),
                "md",
                base_ts + i * 1_000,
            )
            .unwrap();
            assert!(p.is_file());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600);
            }
        }

        let remaining: Vec<_> = fs::read_dir(&reports_dir)
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert_eq!(remaining.len(), MAX_SAVED_DIAGNOSTIC_REPORTS);

        #[cfg(unix)]
        {
            let link_dir = tmp.path().join("symlink-reports");
            std::os::unix::fs::symlink(&reports_dir, &link_dir).unwrap();
            assert!(save_diagnostic_report_to_dir(&link_dir, "x", "md", base_ts).is_err());
        }
    }

    #[test]
    fn merge_error_log_sources_deduplicates_file_echoes_within_2s() {
        let base = 1_750_000_000_000_i64;
        let db = vec![AppErrorLogEntry {
            id: 10,
            timestamp_epoch_ms: base,
            severity: AppErrorSeverity::Error,
            source: AppErrorSource::K8s,
            target: "clustivo_k8s::watch".to_owned(),
            error_kind: Some(ErrorKind::Forbidden),
            error_code: Some("K8S_403".to_owned()),
            os_errno: None,
            cluster_id: Some(ClusterId::from("prod")),
            message: "watch forbidden".to_owned(),
            detail: None,
            callsite: None,
            thread_name: None,
            span_trace: Vec::new(),
            session_id: Some("s1".to_owned()),
            app_version: None,
            schema_version: Some(3),
            origin: AppErrorLogOrigin::Database,
            occurrence_count: 3,
            first_seen_epoch_ms: Some(base),
            last_seen_epoch_ms: Some(base),
        }];
        let file = vec![
            // Echo within 1s -> suppressed
            AppErrorLogEntry {
                id: (1 << 62) | 1,
                timestamp_epoch_ms: base + 1_000,
                origin: AppErrorLogOrigin::LogFile,
                occurrence_count: 1,
                ..db[0].clone()
            },
            // Distinct panic outside echo -> kept
            AppErrorLogEntry {
                id: (1 << 62) | 2,
                timestamp_epoch_ms: base + 5_000,
                severity: AppErrorSeverity::Panic,
                source: AppErrorSource::Panic,
                message: "unhandled panic: boom".to_owned(),
                origin: AppErrorLogOrigin::LogFile,
                occurrence_count: 1,
                ..db[0].clone()
            },
        ];

        let merged = merge_error_log_sources(
            db,
            Vec::new(),
            file,
            None,
            &AppErrorLogFilter::default(),
            Some("s1"),
        );
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].severity, AppErrorSeverity::Panic);
        assert_eq!(merged[1].occurrence_count, 3);
    }

    #[test]
    fn t3_29_format_bundle_json_and_markdown_redact_target_thread_and_cluster_id() {
        let entry = AppErrorLogEntry {
            id: 42,
            timestamp_epoch_ms: 1_750_000_000_000,
            severity: AppErrorSeverity::Error,
            source: AppErrorSource::K8s,
            target: "clustivo::/Users/alice/secret-dir".to_owned(),
            error_kind: Some(ErrorKind::Network),
            error_code: None,
            os_errno: None,
            cluster_id: Some(ClusterId::from("https://user:superpass@prod.example.com")),
            message: "connect failed".to_owned(),
            detail: None,
            callsite: None,
            thread_name: Some("worker-Bearer secret_tok_123456".to_owned()),
            span_trace: Vec::new(),
            session_id: Some("sess-1".to_owned()),
            app_version: None,
            schema_version: Some(3),
            origin: AppErrorLogOrigin::Live,
            occurrence_count: 1,
            first_seen_epoch_ms: None,
            last_seen_epoch_ms: None,
        };
        let profile = PlatformProfile::default();
        let env = ClustivoDiagnosticEnv::default();

        let (json_str, redacted_count) = format_bundle_json(
            std::slice::from_ref(&entry),
            &profile,
            &env,
            "",
            1_750_000_000_000,
        )
        .unwrap();
        assert!(
            redacted_count >= 3,
            "expected redactions across metadata fields"
        );
        assert!(!json_str.contains("/Users/alice"));
        assert!(!json_str.contains("superpass"));
        assert!(!json_str.contains("secret_tok_123456"));

        let (md_str, _) = format_bundle_markdown(&[entry], &profile, &env, "");
        assert!(!md_str.contains("/Users/alice"));
        assert!(!md_str.contains("superpass"));
        assert!(!md_str.contains("secret_tok_123456"));
    }

    #[test]
    fn format_bundle_with_extras_includes_storage_stats_and_redacted_trampoline_tail() {
        let profile = PlatformProfile::default();
        let env = ClustivoDiagnosticEnv::default();
        let extras = clustivo_platform::diagnostics::PlatformBundleExtras {
            storage_stats: Some(clustivo_platform::store::LocalStoreStorageStats {
                db_bytes: 2 * 1024 * 1024,
                wal_bytes: 64 * 1024,
                app_error_log_rows: 12,
                audit_log_rows: 5,
                ..clustivo_platform::store::LocalStoreStorageStats::default()
            }),
            storage_summary: Some("db=2.0 MiB".to_owned()),
            trampoline_log_tail: Some(
                "ok step\nBearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhIn0.c2ln\n".to_owned(),
            ),
        };

        let (md, _) = format_bundle_markdown_with_extras(&[], &profile, &env, "", Some(&extras));
        assert!(md.contains("Local Storage & Updater Diagnostics"));
        assert!(md.contains("update-trampoline.log"));
        assert!(!md.contains("eyJhbGciOiJSUzI1NiJ9"));

        let (json_str, _) = format_bundle_json_with_extras(
            &[],
            &profile,
            &env,
            "",
            1_750_000_000_000,
            Some(&extras),
        )
        .unwrap();
        assert!(json_str.contains("\"app_error_log_rows\": 12"));
        assert!(!json_str.contains("eyJhbGciOiJSUzI1NiJ9"));
    }

    #[test]
    fn format_bundle_markdown_includes_per_entry_app_version_and_session() {
        let entry = AppErrorLogEntry {
            id: 42,
            timestamp_epoch_ms: 1_750_000_000_000,
            severity: AppErrorSeverity::Warn,
            source: AppErrorSource::K8s,
            target: "clustivo_k8s::metrics".to_owned(),
            error_kind: None,
            error_code: None,
            os_errno: None,
            cluster_id: Some(ClusterId::from("nonprod")),
            message: "old persisted entry".to_owned(),
            detail: None,
            callsite: None,
            thread_name: None,
            span_trace: Vec::new(),
            session_id: Some("gui-1234-old".to_owned()),
            app_version: Some("0.4.0".to_owned()),
            schema_version: Some(4),
            origin: AppErrorLogOrigin::Live,
            occurrence_count: 1,
            first_seen_epoch_ms: None,
            last_seen_epoch_ms: None,
        };
        let profile = PlatformProfile::default();
        let env = ClustivoDiagnosticEnv {
            app_version: "0.4.2".to_owned(),
            session_id: Some("gui-7988-new".to_owned()),
            ..ClustivoDiagnosticEnv::default()
        };

        let (md, _) = format_bundle_markdown(std::slice::from_ref(&entry), &profile, &env, "");
        assert!(md.contains("- **App Version:** `0.4.0`"));
        assert!(md.contains("- **Session:** `gui-1234-old`"));

        let (single_md, _) = format_single_error_markdown(&entry, &profile, &env);
        assert!(single_md.contains("- **App Version:** `0.4.0`"));
        assert!(single_md.contains("- **Session:** `gui-1234-old`"));

        let matching_env = ClustivoDiagnosticEnv {
            app_version: "0.4.0".to_owned(),
            session_id: Some("gui-1234-old".to_owned()),
            ..ClustivoDiagnosticEnv::default()
        };
        let (matching_md, _) =
            format_bundle_markdown(std::slice::from_ref(&entry), &profile, &matching_env, "");
        let (_, matching_captured) = matching_md
            .split_once("### Captured Entries")
            .expect("Captured Entries heading");
        assert!(!matching_captured.contains("- **App Version:**"));
        assert!(!matching_captured.contains("- **Session:**"));

        let (matching_single_md, _) = format_single_error_markdown(&entry, &profile, &matching_env);
        let (_, matching_meta) = matching_single_md
            .split_once("### Entry Metadata")
            .expect("Entry Metadata heading");
        assert!(!matching_meta.contains("- **App Version:**"));
        assert!(!matching_meta.contains("- **Session:**"));

        let mut secret_ver_entry = entry;
        secret_ver_entry.app_version =
            Some("0.4.0-token-ghp_abcdefghijklmnopqrstuvwxyz0123456789".to_owned());
        let (json_out, _) =
            format_bundle_json(&[secret_ver_entry], &profile, &env, "", 1_750_000_000_000).unwrap();
        assert!(!json_out.contains("ghp_abcdefghijklmnopqrstuvwxyz0123456789"));
    }
}

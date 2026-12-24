//! Security Center engine (`F-13.6`): local `trivy` CLI scanner (`command_no_window` with
//! graceful `TrivyNotInstalled` handling) and Trivy Operator CRD parsers (`VulnerabilityReport`,
//! `ConfigAuditReport`, `RbacAssessmentReport`, `SbomReport`).

use std::fs::OpenOptions;
use std::io::{ErrorKind as IoErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use clustivo_platform::process::{command_no_window, resolve_login_shell_path};
use clustivo_platform::validate_external_url;
use clustivo_types::{
    AppError, ClusterId, ClusterSnapshot, ErrorKind, SecurityReportKind, SecurityReportSummary,
    SecuritySeverity, VulnerabilityItem,
};
use serde_json::Value;
use tokio::io::AsyncReadExt;

use crate::safety::SafetyGuard;

/// Stable prefix included when the local `trivy` binary is not installed.
pub const TRIVY_NOT_INSTALLED_CODE: &str = "TrivyNotInstalled";

const TRIVY_SCAN_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_TRIVY_STDOUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_TRIVY_STDERR_BYTES: usize = 256 * 1024;
static TRIVY_TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Strictly validates an untrusted external reference URL as `https://`-only, non-empty host,
/// zero authority userinfo (`@`), zero control/shell characters, and passing
/// [`clustivo_platform::validate_external_url`] (`DR-25`).
pub(crate) fn sanitize_https_external_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let after_scheme = trimmed.strip_prefix("https://")?;
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    if trimmed.chars().any(|c| {
        c.is_whitespace()
            || c.is_control()
            || matches!(c, '"' | '\'' | '`' | '\\' | '<' | '>' | '{' | '}')
    }) {
        return None;
    }
    validate_external_url(trimmed).ok()?;
    Some(trimmed.to_owned())
}

async fn read_stream_bounded<R: tokio::io::AsyncRead + Unpin>(
    reader: Option<R>,
    limit: usize,
) -> std::io::Result<Vec<u8>> {
    let Some(mut r) = reader else {
        return Ok(Vec::new());
    };
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let n = r.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        if buf.len() < limit {
            let take = (limit - buf.len()).min(n);
            buf.extend_from_slice(&chunk[..take]);
        }
    }
    Ok(buf)
}

async fn wait_child_bounded(
    mut child: tokio::process::Child,
    timeout: Duration,
    stdout_limit: usize,
    stderr_limit: usize,
) -> Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>), AppError> {
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let res = tokio::time::timeout(timeout, async {
        let (out_res, err_res, status_res) = tokio::join!(
            read_stream_bounded(stdout_pipe, stdout_limit),
            read_stream_bounded(stderr_pipe, stderr_limit),
            child.wait()
        );
        Ok::<_, std::io::Error>((status_res?, out_res?, err_res?))
    })
    .await;

    match res {
        Ok(Ok(tuple)) => Ok(tuple),
        Ok(Err(err)) => Err(AppError::internal(format!("trivy wait failed: {err}"))),
        Err(_) => {
            drop(child.kill().await);
            drop(child.wait().await);
            Err(AppError::internal("trivy scan timed out"))
        }
    }
}

/// RAII cleanup guard ensuring temporary Trivy manifest files are always deleted on drop,
/// including when the enclosing async task is cancelled (`CONC-16`).
struct TempManifestGuard(PathBuf);

impl Drop for TempManifestGuard {
    fn drop(&mut self) {
        drop(std::fs::remove_file(&self.0));
    }
}

/// Maps a Trivy / Aqua severity string into [`SecuritySeverity`].
#[must_use]
pub fn parse_security_severity(raw: &str) -> SecuritySeverity {
    match raw.trim().to_ascii_uppercase().as_str() {
        "CRITICAL" => SecuritySeverity::Critical,
        "HIGH" => SecuritySeverity::High,
        "MEDIUM" => SecuritySeverity::Medium,
        "LOW" => SecuritySeverity::Low,
        _ => SecuritySeverity::Unknown,
    }
}

/// Runs a local `trivy` CLI scan against a container image or YAML manifest using
/// `command_no_window` and explicit argument vectors (zero shell invocation).
pub async fn run_trivy_cli_scan(
    cluster_id: &ClusterId,
    target_image: Option<&str>,
    manifest_yaml: Option<&str>,
    include_sbom: bool,
    trivy_binary: Option<&Path>,
    now_epoch_ms: i64,
) -> Result<SecurityReportSummary, AppError> {
    run_trivy_cli_scan_with_mode(
        cluster_id,
        target_image,
        manifest_yaml,
        include_sbom,
        false,
        trivy_binary,
        now_epoch_ms,
    )
    .await
}

/// Runs a local `trivy` CLI scan supporting `CveOnly` (`!include_sbom && !skip_cve`),
/// `Both` (`include_sbom && !skip_cve`), and `SbomOnly` (`skip_cve == true`, `BUG-13`).
pub async fn run_trivy_cli_scan_with_mode(
    cluster_id: &ClusterId,
    target_image: Option<&str>,
    manifest_yaml: Option<&str>,
    include_sbom: bool,
    skip_cve: bool,
    trivy_binary: Option<&Path>,
    now_epoch_ms: i64,
) -> Result<SecurityReportSummary, AppError> {
    let bin = trivy_binary
        .map(Path::as_os_str)
        .unwrap_or_else(|| std::ffi::OsStr::new("trivy"));

    let mut temp_file_path = None;
    let (args, report_kind, resource_name, image_opt) = if skip_cve {
        let Some(img) = target_image.map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(AppError::validation(
                "SBOM-only Trivy scan requires a non-empty `target_image`",
            ));
        };
        if img.starts_with('-') || img.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(AppError::validation(format!(
                "invalid Trivy target image `{img}`: must not start with `-` or contain whitespace/control characters"
            )));
        }
        let args = vec![
            "image".to_owned(),
            "--format".to_owned(),
            "cyclonedx".to_owned(),
            "--quiet".to_owned(),
            "--".to_owned(),
            img.to_owned(),
        ];
        (
            args,
            SecurityReportKind::SbomReport,
            img.to_owned(),
            Some(img.to_owned()),
        )
    } else if let Some(img) = target_image.map(str::trim).filter(|s| !s.is_empty()) {
        if img.starts_with('-') || img.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(AppError::validation(format!(
                "invalid Trivy target image `{img}`: must not start with `-` or contain whitespace/control characters"
            )));
        }
        let args = vec![
            "image".to_owned(),
            "--format".to_owned(),
            "json".to_owned(),
            "--quiet".to_owned(),
            "--".to_owned(),
            img.to_owned(),
        ];
        (
            args,
            SecurityReportKind::TrivyCliImage,
            img.to_owned(),
            Some(img.to_owned()),
        )
    } else if let Some(yaml) = manifest_yaml.filter(|s| !s.trim().is_empty()) {
        let redacted_yaml = SafetyGuard::redact_yaml_secrets(yaml);
        let seq = TRIVY_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = std::env::temp_dir().join(format!(
            "clustivo-trivy-{}-{now_epoch_ms}-{seq}.yaml",
            std::process::id(),
        ));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path).map_err(|err| {
            AppError::internal(format!("failed creating temp manifest for trivy: {err}"))
        })?;
        // Arm RAII guard ONLY after `create_new(true)` succeeds so a pre-existing file is never deleted (`DR-42`).
        let tmp_guard = TempManifestGuard(tmp_path.clone());
        if let Err(err) = file
            .write_all(redacted_yaml.as_bytes())
            .and_then(|()| file.flush())
        {
            drop(file);
            return Err(AppError::internal(format!(
                "failed writing temp manifest for trivy: {err}"
            )));
        }
        drop(file);
        let args = vec![
            "config".to_owned(),
            "--format".to_owned(),
            "json".to_owned(),
            "--quiet".to_owned(),
            "--".to_owned(),
            tmp_path.display().to_string(),
        ];
        temp_file_path = Some(tmp_guard);
        (
            args,
            SecurityReportKind::TrivyCliManifest,
            "manifest-scan".to_owned(),
            None,
        )
    } else {
        return Err(AppError::validation(
            "Trivy scan requires either `target_image` or `manifest_yaml`",
        ));
    };

    let mut cmd = command_no_window(bin);
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    if cfg!(target_os = "macos")
        && let Some(path) = resolve_login_shell_path().await
    {
        cmd.env("PATH", path);
    }

    let spawn_result = cmd.spawn();
    let child = match spawn_result {
        Ok(c) => c,
        Err(err) => {
            drop(temp_file_path);
            if err.kind() == IoErrorKind::NotFound {
                return Err(AppError::new(
                    ErrorKind::Unsupported,
                    format!(
                        "{TRIVY_NOT_INSTALLED_CODE}: local `trivy` CLI is not installed or not in PATH"
                    ),
                )
                .with_detail(
                    "Install Trivy (https://trivy.dev) to run local image/manifest scans, or view in-cluster Trivy Operator CRDs.",
                ));
            }
            return Err(AppError::internal(format!(
                "failed spawning trivy CLI: {err}"
            )));
        }
    };

    let wait_res = wait_child_bounded(
        child,
        TRIVY_SCAN_TIMEOUT,
        MAX_TRIVY_STDOUT_BYTES,
        MAX_TRIVY_STDERR_BYTES,
    )
    .await;
    drop(temp_file_path);

    let (status, stdout_bytes, stderr_bytes) = wait_res?;

    if !status.success() {
        let stderr_raw = String::from_utf8_lossy(&stderr_bytes).trim().to_owned();
        let stderr = SafetyGuard::redact_text_secrets(&stderr_raw);
        return Err(AppError::internal(format!(
            "trivy scan exited with {:?}: {stderr}",
            status.code()
        )));
    }

    let stdout = String::from_utf8_lossy(&stdout_bytes);
    let mut summary = parse_trivy_cli_json(
        cluster_id,
        &resource_name,
        image_opt.as_deref(),
        report_kind,
        &stdout,
        now_epoch_ms,
    )?;

    // T3-21: Always preserve real CVE findings from the primary JSON scan; when `include_sbom`
    // is requested on an image scan (and not already `skip_cve` SBOM-only), run a secondary
    // CycloneDX SBOM pass and attach its component count without wiping `critical`/`high`/`items`.
    if include_sbom
        && !skip_cve
        && let Some(img) = image_opt.as_deref()
        && summary.sbom_component_count.is_none()
    {
        let sbom_args = vec![
            "image".to_owned(),
            "--format".to_owned(),
            "cyclonedx".to_owned(),
            "--quiet".to_owned(),
            "--".to_owned(),
            img.to_owned(),
        ];
        let mut sbom_cmd = command_no_window(bin);
        sbom_cmd
            .args(&sbom_args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if cfg!(target_os = "macos")
            && let Some(path) = resolve_login_shell_path().await
        {
            sbom_cmd.env("PATH", path);
        }
        if let Ok(sbom_child) = sbom_cmd.spawn()
            && let Ok((sbom_status, sbom_stdout_bytes, _)) = wait_child_bounded(
                sbom_child,
                TRIVY_SCAN_TIMEOUT,
                MAX_TRIVY_STDOUT_BYTES,
                MAX_TRIVY_STDERR_BYTES,
            )
            .await
            && sbom_status.success()
        {
            let sbom_stdout = String::from_utf8_lossy(&sbom_stdout_bytes);
            if let Ok(sbom_report) = parse_trivy_cli_json(
                cluster_id,
                &resource_name,
                Some(img),
                SecurityReportKind::SbomReport,
                &sbom_stdout,
                now_epoch_ms,
            ) {
                summary.sbom_component_count = sbom_report.sbom_component_count;
            }
        }
    }

    Ok(summary)
}

/// Parses JSON output produced by `trivy image --format json`, `trivy config --format json`,
/// or CycloneDX SBOM JSON into a [`SecurityReportSummary`].
pub fn parse_trivy_cli_json(
    cluster_id: &ClusterId,
    resource_name: &str,
    image: Option<&str>,
    kind: SecurityReportKind,
    raw_json: &str,
    now_epoch_ms: i64,
) -> Result<SecurityReportSummary, AppError> {
    let val: Value = serde_json::from_str(raw_json)
        .map_err(|err| AppError::validation(format!("failed parsing trivy JSON output: {err}")))?;

    // CycloneDX or SPDX-JSON SBOM format (T3-21)
    let is_cyclonedx = val.get("bomFormat").and_then(Value::as_str) == Some("CycloneDX");
    let is_spdx = val.get("spdxVersion").and_then(Value::as_str).is_some()
        || val.get("SPDXID").and_then(Value::as_str) == Some("SPDXRef-DOCUMENT");
    if is_cyclonedx
        || is_spdx
        || (kind == SecurityReportKind::SbomReport && val.get("Results").is_none())
    {
        let comp_count = if is_spdx {
            val.get("packages")
                .and_then(Value::as_array)
                .map_or(0, |a| u32::try_from(a.len()).unwrap_or(u32::MAX))
        } else {
            val.get("components")
                .and_then(Value::as_array)
                .map_or(0, |a| u32::try_from(a.len()).unwrap_or(u32::MAX))
        };
        let mut items = Vec::new();
        let mut critical = 0_u32;
        let mut high = 0_u32;
        let mut medium = 0_u32;
        let mut low = 0_u32;
        let mut unknown = 0_u32;
        // Preserve CycloneDX embedded vulnerabilities when present.
        if let Some(vulns) = val.get("vulnerabilities").and_then(Value::as_array) {
            for v in vulns {
                let sev_raw = v
                    .get("ratings")
                    .and_then(Value::as_array)
                    .and_then(|r| r.first())
                    .and_then(|r| r.get("severity"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let sev = parse_security_severity(sev_raw);
                bump_severity_counter(
                    sev,
                    &mut critical,
                    &mut high,
                    &mut medium,
                    &mut low,
                    &mut unknown,
                );
                items.push(VulnerabilityItem {
                    vuln_id: str_field(v, "id"),
                    pkg_name: v
                        .pointer("/affects/0/ref")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    installed_version: String::new(),
                    fixed_version: None,
                    severity: sev,
                    title: opt_str_field(v, "description").unwrap_or_default(),
                    primary_url: v
                        .pointer("/source/url")
                        .and_then(Value::as_str)
                        .or_else(|| v.get("source").and_then(Value::as_str))
                        .and_then(sanitize_https_external_url),
                });
            }
        }
        return Ok(SecurityReportSummary {
            id: format!("trivy-sbom-{now_epoch_ms}"),
            cluster_id: cluster_id.clone(),
            namespace: None,
            resource_name: resource_name.to_owned(),
            image: image.map(str::to_owned),
            kind: SecurityReportKind::SbomReport,
            critical,
            high,
            medium,
            low,
            unknown,
            items,
            sbom_component_count: Some(comp_count),
            scanned_at_epoch_ms: now_epoch_ms,
        });
    }

    let mut items = Vec::new();
    let mut critical = 0_u32;
    let mut high = 0_u32;
    let mut medium = 0_u32;
    let mut low = 0_u32;
    let mut unknown = 0_u32;

    if let Some(results) = val.get("Results").and_then(Value::as_array) {
        for res in results {
            if let Some(vulns) = res.get("Vulnerabilities").and_then(Value::as_array) {
                for v in vulns {
                    let sev = parse_security_severity(
                        v.get("Severity").and_then(Value::as_str).unwrap_or(""),
                    );
                    bump_severity_counter(
                        sev,
                        &mut critical,
                        &mut high,
                        &mut medium,
                        &mut low,
                        &mut unknown,
                    );
                    items.push(VulnerabilityItem {
                        vuln_id: str_field(v, "VulnerabilityID"),
                        pkg_name: str_field(v, "PkgName"),
                        installed_version: str_field(v, "InstalledVersion"),
                        fixed_version: opt_str_field(v, "FixedVersion"),
                        severity: sev,
                        title: opt_str_field(v, "Title")
                            .or_else(|| opt_str_field(v, "Description"))
                            .unwrap_or_default(),
                        primary_url: opt_str_field(v, "PrimaryURL")
                            .and_then(|u| sanitize_https_external_url(&u)),
                    });
                }
            }
            if let Some(misconfigs) = res.get("Misconfigurations").and_then(Value::as_array) {
                for m in misconfigs {
                    let status = m.get("Status").and_then(Value::as_str).unwrap_or("FAIL");
                    if status.eq_ignore_ascii_case("PASS") {
                        continue;
                    }
                    let sev = parse_security_severity(
                        m.get("Severity").and_then(Value::as_str).unwrap_or(""),
                    );
                    bump_severity_counter(
                        sev,
                        &mut critical,
                        &mut high,
                        &mut medium,
                        &mut low,
                        &mut unknown,
                    );
                    items.push(VulnerabilityItem {
                        vuln_id: str_field(m, "ID"),
                        pkg_name: opt_str_field(m, "Type").unwrap_or_else(|| "k8s".to_owned()),
                        installed_version: String::new(),
                        fixed_version: opt_str_field(m, "Resolution"),
                        severity: sev,
                        title: opt_str_field(m, "Title")
                            .or_else(|| opt_str_field(m, "Message"))
                            .unwrap_or_default(),
                        primary_url: opt_str_field(m, "PrimaryURL")
                            .and_then(|u| sanitize_https_external_url(&u)),
                    });
                }
            }
        }
    }

    Ok(SecurityReportSummary {
        id: format!("trivy-cli-{now_epoch_ms}"),
        cluster_id: cluster_id.clone(),
        namespace: None,
        resource_name: resource_name.to_owned(),
        image: image.map(str::to_owned),
        kind,
        critical,
        high,
        medium,
        low,
        unknown,
        items,
        sbom_component_count: None,
        scanned_at_epoch_ms: now_epoch_ms,
    })
}

/// Extracts all Trivy Operator CRD reports (`VulnerabilityReport`, `ConfigAuditReport`,
/// `RbacAssessmentReport`, `SbomReport`) cached in `snapshot`.
#[must_use]
pub fn extract_trivy_operator_reports(
    snapshot: &ClusterSnapshot,
    namespace: Option<&str>,
    now_epoch_ms: i64,
) -> Vec<SecurityReportSummary> {
    let mut reports = Vec::new();
    for records in snapshot.resources_by_kind.values() {
        for rec in records.iter() {
            if let Some(ns_filter) = namespace
                && rec.key.namespace.as_deref() != Some(ns_filter)
            {
                continue;
            }
            let kind = match rec.key.kind.kind.as_str() {
                "VulnerabilityReport" => SecurityReportKind::VulnerabilityReport,
                "ConfigAuditReport" => SecurityReportKind::ConfigAuditReport,
                "RbacAssessmentReport" => SecurityReportKind::RbacAssessmentReport,
                "SbomReport" => SecurityReportKind::SbomReport,
                _ => continue,
            };
            let Some(raw) = rec.summary_json.as_ref() else {
                continue;
            };
            reports.push(parse_trivy_operator_crd(
                &snapshot.cluster_id,
                rec.key.namespace.clone(),
                &rec.key.name,
                kind,
                raw,
                now_epoch_ms,
            ));
        }
    }
    reports.sort_by(|a, b| {
        b.critical
            .cmp(&a.critical)
            .then_with(|| b.high.cmp(&a.high))
            .then_with(|| a.resource_name.cmp(&b.resource_name))
    });
    reports
}

/// Parses a single Trivy Operator CRD JSON object into a [`SecurityReportSummary`].
#[must_use]
pub fn parse_trivy_operator_crd(
    cluster_id: &ClusterId,
    namespace: Option<String>,
    name: &str,
    kind: SecurityReportKind,
    raw: &Value,
    now_epoch_ms: i64,
) -> SecurityReportSummary {
    let report = raw.get("report").unwrap_or(raw);
    let summary = report.get("summary");

    let image = report.get("artifact").and_then(|a| {
        let repo = a.get("repository").and_then(Value::as_str)?;
        let tag = a.get("tag").and_then(Value::as_str).unwrap_or("latest");
        Some(format!("{repo}:{tag}"))
    });

    let mut critical = summary_u32(summary, "criticalCount");
    let mut high = summary_u32(summary, "highCount");
    let mut medium = summary_u32(summary, "mediumCount");
    let mut low = summary_u32(summary, "lowCount");
    let mut unknown = summary_u32(summary, "unknownCount");

    let mut items = Vec::new();
    if let Some(vulns) = report.get("vulnerabilities").and_then(Value::as_array) {
        for v in vulns {
            let sev =
                parse_security_severity(v.get("severity").and_then(Value::as_str).unwrap_or(""));
            items.push(VulnerabilityItem {
                vuln_id: str_field(v, "vulnerabilityID"),
                pkg_name: str_field(v, "resource"),
                installed_version: str_field(v, "installedVersion"),
                fixed_version: opt_str_field(v, "fixedVersion"),
                severity: sev,
                title: str_field(v, "title"),
                primary_url: opt_str_field(v, "primaryLink")
                    .and_then(|u| sanitize_https_external_url(&u)),
            });
        }
    }

    if let Some(checks) = report.get("checks").and_then(Value::as_array) {
        for c in checks {
            if c.get("success").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            let sev =
                parse_security_severity(c.get("severity").and_then(Value::as_str).unwrap_or(""));
            items.push(VulnerabilityItem {
                vuln_id: opt_str_field(c, "checkID")
                    .or_else(|| opt_str_field(c, "id"))
                    .unwrap_or_default(),
                pkg_name: opt_str_field(c, "category").unwrap_or_else(|| "audit".to_owned()),
                installed_version: String::new(),
                fixed_version: opt_str_field(c, "remediation"),
                severity: sev,
                title: opt_str_field(c, "title")
                    .or_else(|| opt_str_field(c, "description"))
                    .unwrap_or_default(),
                primary_url: None,
            });
        }
    }

    // Recompute counters from parsed items if the CRD omitted `.report.summary`.
    if summary.is_none() && !items.is_empty() {
        for item in &items {
            bump_severity_counter(
                item.severity,
                &mut critical,
                &mut high,
                &mut medium,
                &mut low,
                &mut unknown,
            );
        }
    }

    let sbom_component_count = if kind == SecurityReportKind::SbomReport {
        report
            .pointer("/components/components")
            .and_then(Value::as_array)
            .map(|a| u32::try_from(a.len()).unwrap_or(u32::MAX))
            .or_else(|| Some(summary_u32(summary, "componentsCount")))
    } else {
        None
    };

    SecurityReportSummary {
        id: format!("crd-{}-{name}", namespace.as_deref().unwrap_or("cluster")),
        cluster_id: cluster_id.clone(),
        namespace,
        resource_name: name.to_owned(),
        image,
        kind,
        critical,
        high,
        medium,
        low,
        unknown,
        items,
        sbom_component_count,
        scanned_at_epoch_ms: now_epoch_ms,
    }
}

fn summary_u32(summary: Option<&Value>, key: &str) -> u32 {
    summary
        .and_then(|s| s.get(key))
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0)
}

fn str_field(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

fn opt_str_field(v: &Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn bump_severity_counter(
    sev: SecuritySeverity,
    critical: &mut u32,
    high: &mut u32,
    medium: &mut u32,
    low: &mut u32,
    unknown: &mut u32,
) {
    match sev {
        SecuritySeverity::Critical => *critical = critical.saturating_add(1),
        SecuritySeverity::High => *high = high.saturating_add(1),
        SecuritySeverity::Medium => *medium = medium.saturating_add(1),
        SecuritySeverity::Low => *low = low.saturating_add(1),
        SecuritySeverity::Unknown => *unknown = unknown.saturating_add(1),
    }
}

#[cfg(test)]
mod tests {
    use clustivo_types::{ClusterId, SecurityReportKind};

    use super::parse_trivy_cli_json;

    #[test]
    fn t3_21_parses_spdx_json_and_preserves_cyclonedx_vulnerabilities() {
        let cid = ClusterId::from("sec-cluster");
        let spdx = r#"{
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "packages": [
                {"name": "openssl", "SPDXID": "SPDXRef-1"},
                {"name": "zlib", "SPDXID": "SPDXRef-2"},
                {"name": "musl", "SPDXID": "SPDXRef-3"}
            ]
        }"#;
        let report = parse_trivy_cli_json(
            &cid,
            "alpine:3.20",
            Some("alpine:3.20"),
            SecurityReportKind::SbomReport,
            spdx,
            1_760_000_000_000,
        )
        .unwrap();
        assert_eq!(report.kind, SecurityReportKind::SbomReport);
        assert_eq!(report.sbom_component_count, Some(3));

        let cdx_with_vuln = r#"{
            "bomFormat": "CycloneDX",
            "components": [{"name": "openssl"}, {"name": "curl"}],
            "vulnerabilities": [
                {"id": "CVE-2025-0001", "ratings": [{"severity": "critical"}], "description": "RCE"}
            ]
        }"#;
        let cdx = parse_trivy_cli_json(
            &cid,
            "alpine:3.20",
            Some("alpine:3.20"),
            SecurityReportKind::SbomReport,
            cdx_with_vuln,
            1_760_000_000_000,
        )
        .unwrap();
        assert_eq!(cdx.sbom_component_count, Some(2));
        assert_eq!(cdx.critical, 1);
        assert_eq!(cdx.items.len(), 1);
    }

    #[test]
    fn dr25_sanitizes_trivy_and_cyclonedx_external_urls() {
        let cid = ClusterId::from("sec-cluster");
        let cdx = r#"{
            "bomFormat": "CycloneDX",
            "components": [],
            "vulnerabilities": [
                {
                    "id": "CVE-2025-1001",
                    "ratings": [{"severity": "high"}],
                    "description": "good url",
                    "source": {"name": "NVD", "url": "https://nvd.nist.gov/vuln/detail/CVE-2025-1001"}
                },
                {
                    "id": "CVE-2025-1002",
                    "ratings": [{"severity": "high"}],
                    "description": "bad scheme",
                    "source": {"name": "Evil", "url": "javascript:alert(1)"}
                },
                {
                    "id": "CVE-2025-1003",
                    "ratings": [{"severity": "high"}],
                    "description": "http scheme",
                    "source": {"name": "Insecure", "url": "http://example.com/cve"}
                }
            ]
        }"#;
        let report = parse_trivy_cli_json(
            &cid,
            "app:1.0",
            None,
            SecurityReportKind::SbomReport,
            cdx,
            1_760_000_000_000,
        )
        .unwrap();
        assert_eq!(
            report.items[0].primary_url.as_deref(),
            Some("https://nvd.nist.gov/vuln/detail/CVE-2025-1001")
        );
        assert_eq!(report.items[1].primary_url, None);
        assert_eq!(report.items[2].primary_url, None);

        assert!(super::sanitize_https_external_url("https://user:pass@evil.example/a").is_none());
        assert!(super::sanitize_https_external_url("https:///no-host").is_none());
        assert!(super::sanitize_https_external_url("https://trivy.dev/docs").is_some());
    }
}

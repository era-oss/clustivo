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
use clustivo_types::{
    AppError, ClusterId, ClusterSnapshot, ErrorKind, SecurityReportKind, SecurityReportSummary,
    SecuritySeverity, VulnerabilityItem,
};
use serde_json::Value;

use crate::safety::SafetyGuard;

/// Stable prefix included when the local `trivy` binary is not installed.
pub const TRIVY_NOT_INSTALLED_CODE: &str = "TrivyNotInstalled";

const TRIVY_SCAN_TIMEOUT: Duration = Duration::from_secs(120);
static TRIVY_TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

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
    let bin = trivy_binary
        .map(Path::as_os_str)
        .unwrap_or_else(|| std::ffi::OsStr::new("trivy"));

    let mut temp_file_path = None;
    let (args, report_kind, resource_name, image_opt) = if let Some(img) =
        target_image.map(str::trim).filter(|s| !s.is_empty())
    {
        if img.starts_with('-') || img.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(AppError::validation(format!(
                "invalid Trivy target image `{img}`: must not start with `-` or contain whitespace/control characters"
            )));
        }
        let format = if include_sbom { "cyclonedx" } else { "json" };
        let args = vec![
            "image".to_owned(),
            "--format".to_owned(),
            format.to_owned(),
            "--quiet".to_owned(),
            "--".to_owned(),
            img.to_owned(),
        ];
        (
            args,
            if include_sbom {
                SecurityReportKind::SbomReport
            } else {
                SecurityReportKind::TrivyCliImage
            },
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
        let tmp_guard = TempManifestGuard(tmp_path.clone());
        let mut file = opts.open(&tmp_path).map_err(|err| {
            AppError::internal(format!("failed creating temp manifest for trivy: {err}"))
        })?;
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

    let output = tokio::time::timeout(TRIVY_SCAN_TIMEOUT, child.wait_with_output()).await;
    drop(temp_file_path);

    let output = output
        .map_err(|_| AppError::internal("trivy scan timed out"))?
        .map_err(|err| AppError::internal(format!("trivy wait failed: {err}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(AppError::internal(format!(
            "trivy scan exited with {:?}: {stderr}",
            output.status.code()
        )));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_trivy_cli_json(
        cluster_id,
        &resource_name,
        image_opt.as_deref(),
        report_kind,
        &stdout,
        now_epoch_ms,
    )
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

    // CycloneDX SBOM format
    if kind == SecurityReportKind::SbomReport
        || val.get("bomFormat").and_then(Value::as_str) == Some("CycloneDX")
    {
        let comp_count = val
            .get("components")
            .and_then(Value::as_array)
            .map_or(0, |a| u32::try_from(a.len()).unwrap_or(u32::MAX));
        return Ok(SecurityReportSummary {
            id: format!("trivy-sbom-{now_epoch_ms}"),
            cluster_id: cluster_id.clone(),
            namespace: None,
            resource_name: resource_name.to_owned(),
            image: image.map(str::to_owned),
            kind: SecurityReportKind::SbomReport,
            critical: 0,
            high: 0,
            medium: 0,
            low: 0,
            unknown: 0,
            items: Vec::new(),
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
                        primary_url: opt_str_field(v, "PrimaryURL"),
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
                        primary_url: opt_str_field(m, "PrimaryURL"),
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
        for rec in records {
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
                primary_url: opt_str_field(v, "primaryLink"),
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

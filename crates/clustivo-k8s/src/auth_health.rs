//! Read-only Offline Multi-Cluster Kubeconfig Auth Health & Expiry Hygiene Analyzer
//! (`:auth-health`).
//!
//! Strict guarantees:
//! - **100% Read-Only**: NEVER mutates kubeconfig files, NEVER executes exec credential binaries,
//!   and makes ZERO network calls.
//! - **Zero Secret Leakage**: NEVER logs, stores, or returns plaintext tokens, private keys, or
//!   raw PEM/certificate payloads — only extracts expiry metadata, Subject CN/O, binary names, and
//!   actionable copyable remediation commands.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use clustivo_platform::{find_binary_in_path, read_bounded_local_file};
use clustivo_types::{
    AuthContextHealthRow, AuthHealthSeverity, AuthHygieneIssue, AuthIssueKind,
    KubeconfigAuthHealthReport,
};
use kube::config::{AuthInfo, Cluster, Kubeconfig};

use crate::kubeconfig::{
    DetectedAuthProvider, KubeconfigCatalog, MAX_KUBECONFIG_FILE_BYTES, detect_auth_provider,
};

const MS_PER_DAY: i64 = 86_400_000;
const MS_PER_HOUR: i64 = 3_600_000;
const MAX_LOCAL_CERT_FILE_BYTES: u64 = 4 * 1024 * 1024;
const CERT_CRITICAL_DAYS: i64 = 7;
const CERT_WARN_DAYS: i64 = 30;
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_O: &[u8] = &[0x55, 0x04, 0x0A];

/// Inspects kubeconfig files (explicit paths if non-empty, else default `$KUBECONFIG` + `~/.kube`)
/// completely offline without executing any credential binary or modifying any file.
#[must_use]
pub fn inspect_kubeconfig_auth_health(
    explicit_paths: &[PathBuf],
    now_epoch_ms: i64,
) -> KubeconfigAuthHealthReport {
    let catalog = if explicit_paths.is_empty() {
        KubeconfigCatalog::new()
    } else {
        KubeconfigCatalog::from_paths(explicit_paths.iter().cloned())
    };
    let files = catalog.discover_files();
    inspect_kubeconfig_files(&files, now_epoch_ms)
}

/// Groups distinct kubeconfig contexts that point at the same normalized API server URL
/// (e.g. multiple RBAC roles or duplicate imports targeting one cluster).
#[must_use]
pub fn find_shared_server_urls(report: &KubeconfigAuthHealthReport) -> Vec<(String, Vec<String>)> {
    let mut by_url: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for row in &report.contexts {
        if let Some(url) = row.server_url.as_deref() {
            let norm = url.trim().trim_end_matches('/').to_ascii_lowercase();
            if !norm.is_empty() {
                by_url
                    .entry(norm)
                    .or_default()
                    .push(row.context_name.clone());
            }
        }
    }
    by_url
        .into_iter()
        .filter(|(_, ctxs)| ctxs.len() > 1)
        .collect()
}

/// Inspects a specific ordered list of kubeconfig file paths completely offline.
#[must_use]
pub fn inspect_kubeconfig_files(
    files: &[PathBuf],
    now_epoch_ms: i64,
) -> KubeconfigAuthHealthReport {
    let mut scanned_files = Vec::new();
    let mut contexts: Vec<AuthContextHealthRow> = Vec::new();
    let mut seen_context_names: HashMap<String, Vec<String>> = HashMap::new();

    for path in files {
        let display_path = path.display().to_string();
        scanned_files.push(display_path.clone());

        let raw_bytes = match read_bounded_local_file(path, MAX_KUBECONFIG_FILE_BYTES) {
            Ok(b) => b,
            Err(err) => {
                contexts.push(parse_error_row(
                    &display_path,
                    format!("Cannot read kubeconfig file: {}", err.message),
                ));
                continue;
            }
        };
        let raw = match String::from_utf8(raw_bytes) {
            Ok(s) => s,
            Err(err) => {
                contexts.push(parse_error_row(
                    &display_path,
                    format!("Kubeconfig is not valid UTF-8: {err}"),
                ));
                continue;
            }
        };
        let raw_yaml: serde_json::Value = match serde_saphyr::from_str(&raw) {
            Ok(v) => v,
            Err(err) => {
                contexts.push(parse_error_row(
                    &display_path,
                    format!("YAML parse error: {err}"),
                ));
                continue;
            }
        };
        let raw_tokens_by_user = extract_raw_user_tokens(&raw_yaml);
        let kc: Kubeconfig = match serde_json::from_value(raw_yaml) {
            Ok(k) => k,
            Err(err) => {
                contexts.push(parse_error_row(
                    &display_path,
                    format!("YAML parse error: {err}"),
                ));
                continue;
            }
        };

        let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
        let current_ctx = kc.current_context.as_deref();

        let clusters_by_name: BTreeMap<&str, Option<&Cluster>> = kc
            .clusters
            .iter()
            .map(|c| (c.name.as_str(), c.cluster.as_ref()))
            .collect();
        let users_by_name: BTreeMap<&str, Option<&AuthInfo>> = kc
            .auth_infos
            .iter()
            .map(|u| (u.name.as_str(), u.auth_info.as_ref()))
            .collect();

        for named_ctx in &kc.contexts {
            let ctx_name = named_ctx.name.clone();
            seen_context_names
                .entry(ctx_name.clone())
                .or_default()
                .push(display_path.clone());

            let row = analyze_single_context(
                &ctx_name,
                named_ctx.context.as_ref(),
                &clusters_by_name,
                &users_by_name,
                &raw_tokens_by_user,
                base_dir,
                &display_path,
                current_ctx == Some(ctx_name.as_str()),
                now_epoch_ms,
            );
            contexts.push(row);
        }
    }

    // Flag duplicate context names across or within scanned kubeconfig files.
    let mut duplicate_contexts_count = 0_usize;
    for row in &mut contexts {
        if let Some(files_with_name) = seen_context_names.get(&row.context_name)
            && files_with_name.len() > 1
        {
            duplicate_contexts_count += 1;
            row.issues.push(AuthHygieneIssue {
                kind: AuthIssueKind::DuplicateContext,
                severity: AuthHealthSeverity::Warning,
                title: format!(
                    "Duplicate context `{}` defined {} times",
                    row.context_name,
                    files_with_name.len()
                ),
                detail: format!(
                    "Found in: {}. Duplicate context names cause ambiguous kubectl/kubeconfig precedence.",
                    files_with_name.join(", ")
                ),
                remediation_command: Some(format!(
                    "kubectl config rename-context '{}' '{}-alt'",
                    sanitize_shell_arg(&row.context_name),
                    sanitize_shell_arg(&row.context_name)
                )),
            });
            row.severity = row.severity.max(AuthHealthSeverity::Warning);
        }
    }

    // Sort Critical -> Warning -> Healthy, then current-context first, then name.
    contexts.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.is_current_context.cmp(&a.is_current_context))
            .then_with(|| a.context_name.cmp(&b.context_name))
    });

    let total_contexts = contexts.len();
    let healthy_count = contexts
        .iter()
        .filter(|c| c.severity == AuthHealthSeverity::Healthy)
        .count();
    let warning_count = contexts
        .iter()
        .filter(|c| c.severity == AuthHealthSeverity::Warning)
        .count();
    let critical_count = contexts
        .iter()
        .filter(|c| c.severity == AuthHealthSeverity::Critical)
        .count();
    let expired_certs_count = contexts
        .iter()
        .filter(|c| {
            c.issues.iter().any(|i| {
                matches!(
                    i.kind,
                    AuthIssueKind::CertExpired | AuthIssueKind::CaCertExpired
                )
            })
        })
        .count();
    let expiring_soon_certs_count = contexts
        .iter()
        .filter(|c| {
            c.issues.iter().any(|i| {
                matches!(
                    i.kind,
                    AuthIssueKind::CertExpiringUnder7d
                        | AuthIssueKind::CertExpiringUnder30d
                        | AuthIssueKind::CaCertExpiringSoon
                )
            })
        })
        .count();
    let missing_exec_binaries_count = contexts
        .iter()
        .filter(|c| c.exec_binary_found == Some(false))
        .count();
    let insecure_tls_count = contexts
        .iter()
        .filter(|c| c.insecure_skip_tls_verify)
        .count();

    KubeconfigAuthHealthReport {
        scanned_files,
        contexts,
        total_contexts,
        healthy_count,
        warning_count,
        critical_count,
        expired_certs_count,
        expiring_soon_certs_count,
        missing_exec_binaries_count,
        insecure_tls_count,
        duplicate_contexts_count,
        scanned_at_epoch_ms: now_epoch_ms,
        permission_findings: clustivo_platform::inspect_kubeconfig_permissions(files),
    }
}

#[allow(clippy::too_many_arguments)]
fn analyze_single_context(
    context_name: &str,
    ctx_opt: Option<&kube::config::Context>,
    clusters_by_name: &BTreeMap<&str, Option<&Cluster>>,
    users_by_name: &BTreeMap<&str, Option<&AuthInfo>>,
    raw_tokens_by_user: &BTreeMap<String, String>,
    base_dir: &Path,
    display_path: &str,
    is_current_context: bool,
    now_epoch_ms: i64,
) -> AuthContextHealthRow {
    let mut issues: Vec<AuthHygieneIssue> = Vec::new();
    let cluster_name = ctx_opt.map(|c| c.cluster.clone()).unwrap_or_default();
    let user_name = ctx_opt.and_then(|c| c.user.clone());

    let mut server_url: Option<String> = None;
    let mut insecure_skip_tls_verify = false;
    let mut ca_not_after_epoch_ms: Option<i64> = None;
    let mut ca_days_remaining: Option<i64> = None;

    // 1. Validate Cluster reference & TLS/CA hygiene
    if cluster_name.is_empty() || !clusters_by_name.contains_key(cluster_name.as_str()) {
        issues.push(AuthHygieneIssue {
            kind: AuthIssueKind::StaleOrDanglingContext,
            severity: AuthHealthSeverity::Critical,
            title: format!("Dangling cluster reference `{cluster_name}`"),
            detail: format!(
                "Context `{context_name}` references cluster `{cluster_name}`, which does not exist in `{display_path}`."
            ),
            remediation_command: Some(format!(
                "kubectl config delete-context '{}'",
                sanitize_shell_arg(context_name)
            )),
        });
    } else if let Some(Some(cluster)) = clusters_by_name.get(cluster_name.as_str()) {
        server_url = cluster.server.clone();
        insecure_skip_tls_verify = cluster.insecure_skip_tls_verify.unwrap_or(false);
        if insecure_skip_tls_verify {
            issues.push(AuthHygieneIssue {
                kind: AuthIssueKind::InsecureSkipTlsVerify,
                severity: AuthHealthSeverity::Warning,
                title: "TLS certificate verification disabled (`insecure-skip-tls-verify: true`)"
                    .to_owned(),
                detail: format!(
                    "Cluster `{cluster_name}` skips API server TLS verification, exposing credentials to MITM attacks."
                ),
                remediation_command: Some(format!(
                    "kubectl config set-cluster '{}' --insecure-skip-tls-verify=false --certificate-authority=/path/to/ca.crt",
                    sanitize_shell_arg(&cluster_name)
                )),
            });
        }

        // Check CA certificate (inline base64 or file path)
        if let Some(ca_data) = cluster.certificate_authority_data.as_deref() {
            if let Ok(parsed) = parse_x509_validity_and_subject(ca_data.as_bytes()) {
                let days = parsed.days_remaining(now_epoch_ms);
                ca_not_after_epoch_ms = Some(parsed.not_after_epoch_ms);
                ca_days_remaining = Some(days);
                if parsed.not_after_epoch_ms <= now_epoch_ms {
                    issues.push(AuthHygieneIssue {
                        kind: AuthIssueKind::CaCertExpired,
                        severity: AuthHealthSeverity::Critical,
                        title: format!("Cluster CA certificate expired ({}d ago)", days.abs()),
                        detail: format!(
                            "CA certificate for `{cluster_name}` expired; TLS handshakes will fail."
                        ),
                        remediation_command: Some(format!(
                            "kubectl config view --raw -o jsonpath='{{.clusters[?(@.name==\"{}\")]}}'",
                            sanitize_shell_arg(&cluster_name)
                        )),
                    });
                } else if days < CERT_WARN_DAYS {
                    issues.push(AuthHygieneIssue {
                        kind: AuthIssueKind::CaCertExpiringSoon,
                        severity: AuthHealthSeverity::Warning,
                        title: format!("Cluster CA certificate expires in {days}d"),
                        detail: format!(
                            "CA certificate for `{cluster_name}` is nearing expiry (<{CERT_WARN_DAYS} days)."
                        ),
                        remediation_command: Some(format!(
                            "# Refresh cluster CA bundle for `{}` from your platform/cloud provider",
                            sanitize_shell_arg(&cluster_name)
                        )),
                    });
                }
            }
        } else if let Some(ca_file) = cluster.certificate_authority.as_deref() {
            let resolved = resolve_relative_path(base_dir, ca_file);
            if !resolved.is_file() {
                issues.push(AuthHygieneIssue {
                    kind: AuthIssueKind::MissingCaFile,
                    severity: AuthHealthSeverity::Critical,
                    title: format!("Missing CA file `{ca_file}`"),
                    detail: format!(
                        "Referenced `certificate-authority` path `{}` does not exist on disk.",
                        resolved.display()
                    ),
                    remediation_command: Some(format!(
                        "kubectl config set-cluster '{}' --certificate-authority=/path/to/ca.crt --embed-certs=true",
                        sanitize_shell_arg(&cluster_name)
                    )),
                });
            } else if let Ok(bytes) = read_bounded_local_file(&resolved, MAX_LOCAL_CERT_FILE_BYTES)
                && let Ok(parsed) = parse_x509_validity_and_subject(&bytes)
            {
                let days = parsed.days_remaining(now_epoch_ms);
                ca_not_after_epoch_ms = Some(parsed.not_after_epoch_ms);
                ca_days_remaining = Some(days);
                if parsed.not_after_epoch_ms <= now_epoch_ms {
                    issues.push(AuthHygieneIssue {
                        kind: AuthIssueKind::CaCertExpired,
                        severity: AuthHealthSeverity::Critical,
                        title: format!("Cluster CA file expired ({}d ago)", days.abs()),
                        detail: format!("CA file `{}` has expired.", resolved.display()),
                        remediation_command: None,
                    });
                } else if days < CERT_WARN_DAYS {
                    issues.push(AuthHygieneIssue {
                        kind: AuthIssueKind::CaCertExpiringSoon,
                        severity: AuthHealthSeverity::Warning,
                        title: format!("Cluster CA file expires in {days}d"),
                        detail: format!("CA file `{}` expires in {days} days.", resolved.display()),
                        remediation_command: None,
                    });
                }
            }
        }
    }

    // 2. Validate User / AuthInfo
    let mut auth_mechanism = "Anonymous".to_owned();
    let mut exec_binary: Option<String> = None;
    let mut exec_binary_found: Option<bool> = None;
    let mut exec_binary_resolved_path: Option<String> = None;
    let mut cert_subject: Option<String> = None;
    let mut cert_not_after_epoch_ms: Option<i64> = None;
    let mut cert_days_remaining: Option<i64> = None;

    if let Some(uname) = user_name.as_deref() {
        if !users_by_name.contains_key(uname) {
            issues.push(AuthHygieneIssue {
                kind: AuthIssueKind::StaleOrDanglingContext,
                severity: AuthHealthSeverity::Critical,
                title: format!("Dangling user reference `{uname}`"),
                detail: format!(
                    "Context `{context_name}` references user `{uname}`, which is missing from `users:` in `{display_path}`."
                ),
                remediation_command: Some(format!(
                    "kubectl config delete-context '{}'",
                    sanitize_shell_arg(context_name)
                )),
            });
        } else if let Some(Some(auth)) = users_by_name.get(uname) {
            let (detected, _, _, _) = detect_auth_provider(Some(auth));
            auth_mechanism = detected
                .display_badge()
                .unwrap_or_else(|| "Anonymous".to_owned());

            // 2a. Exec credential binary check (PATH lookup only — NEVER executed!)
            if let Some(exec) = auth.exec.as_ref()
                && let Some(cmd) = exec.command.as_deref()
                && !cmd.trim().is_empty()
            {
                exec_binary = Some(cmd.to_owned());
                match find_binary_in_path(cmd) {
                    Some(found_path) => {
                        exec_binary_found = Some(true);
                        exec_binary_resolved_path = Some(found_path.display().to_string());
                    }
                    None => {
                        exec_binary_found = Some(false);
                        issues.push(AuthHygieneIssue {
                            kind: AuthIssueKind::MissingExecBinary,
                            severity: AuthHealthSeverity::Critical,
                            title: format!("Missing exec credential binary `{cmd}` on PATH"),
                            detail: format!(
                                "User `{uname}` relies on exec credential plugin `{cmd}`, which was not found on PATH."
                            ),
                            remediation_command: Some(suggest_exec_install_command(cmd, &detected)),
                        });
                    }
                }
            }

            // 2b. Client certificate (inline base64 or file path)
            let cert_bytes = if let Some(inline) = auth.client_certificate_data.as_deref() {
                Some(inline.as_bytes().to_vec())
            } else if let Some(cert_file) = auth.client_certificate.as_deref() {
                let resolved = resolve_relative_path(base_dir, cert_file);
                if !resolved.is_file() {
                    issues.push(AuthHygieneIssue {
                        kind: AuthIssueKind::MissingClientCertFile,
                        severity: AuthHealthSeverity::Critical,
                        title: format!("Missing client certificate file `{cert_file}`"),
                        detail: format!(
                            "Referenced `client-certificate` path `{}` does not exist.",
                            resolved.display()
                        ),
                        remediation_command: Some(format!(
                            "kubectl config set-credentials '{}' --client-certificate=/path/to/client.crt --embed-certs=true",
                            sanitize_shell_arg(uname)
                        )),
                    });
                    None
                } else {
                    read_bounded_local_file(&resolved, MAX_LOCAL_CERT_FILE_BYTES).ok()
                }
            } else {
                None
            };

            if let Some(bytes) = cert_bytes
                && let Ok(parsed) = parse_x509_validity_and_subject(&bytes)
            {
                let days = parsed.days_remaining(now_epoch_ms);
                cert_subject = parsed.subject_cn.or(parsed.subject_org);
                cert_not_after_epoch_ms = Some(parsed.not_after_epoch_ms);
                cert_days_remaining = Some(days);

                if parsed.not_after_epoch_ms <= now_epoch_ms {
                    issues.push(AuthHygieneIssue {
                        kind: AuthIssueKind::CertExpired,
                        severity: AuthHealthSeverity::Critical,
                        title: format!("Client certificate expired ({}d ago)", days.abs()),
                        detail: format!(
                            "X.509 client certificate for `{uname}` expired; API requests will return 401 Unauthorized."
                        ),
                        remediation_command: Some(format!(
                            "# Renew client cert or refresh kubeconfig for context `{}`",
                            sanitize_shell_arg(context_name)
                        )),
                    });
                } else if days < CERT_CRITICAL_DAYS {
                    issues.push(AuthHygieneIssue {
                        kind: AuthIssueKind::CertExpiringUnder7d,
                        severity: AuthHealthSeverity::Critical,
                        title: format!("Client certificate expires in {days}d (<7 days)"),
                        detail: format!(
                            "X.509 client certificate for `{uname}` will expire within 7 days."
                        ),
                        remediation_command: Some(format!(
                            "# Rotate client certificate for `{}` immediately",
                            sanitize_shell_arg(uname)
                        )),
                    });
                } else if days < CERT_WARN_DAYS {
                    issues.push(AuthHygieneIssue {
                        kind: AuthIssueKind::CertExpiringUnder30d,
                        severity: AuthHealthSeverity::Warning,
                        title: format!("Client certificate expires in {days}d (<30 days)"),
                        detail: format!(
                            "X.509 client certificate for `{uname}` will expire in {days} days."
                        ),
                        remediation_command: Some(format!(
                            "# Schedule client certificate rotation for `{}`",
                            sanitize_shell_arg(uname)
                        )),
                    });
                }
            }

            // 2c. Client key file existence check (never reads key material!)
            if let Some(key_file) = auth.client_key.as_deref() {
                let resolved = resolve_relative_path(base_dir, key_file);
                if !resolved.is_file() {
                    issues.push(AuthHygieneIssue {
                        kind: AuthIssueKind::MissingClientKeyFile,
                        severity: AuthHealthSeverity::Critical,
                        title: format!("Missing client key file `{key_file}`"),
                        detail: format!(
                            "Referenced `client-key` path `{}` does not exist.",
                            resolved.display()
                        ),
                        remediation_command: Some(format!(
                            "kubectl config set-credentials '{}' --client-key=/path/to/client.key",
                            sanitize_shell_arg(uname)
                        )),
                    });
                }
            }

            // 2d. Token file existence check
            if let Some(token_file) = auth.token_file.as_deref() {
                if auth_mechanism == "Anonymous" {
                    auth_mechanism = "Token File".to_owned();
                }
                let resolved = resolve_relative_path(base_dir, token_file);
                if !resolved.is_file() {
                    issues.push(AuthHygieneIssue {
                        kind: AuthIssueKind::MissingTokenFile,
                        severity: AuthHealthSeverity::Critical,
                        title: format!("Missing tokenFile `{token_file}`"),
                        detail: format!(
                            "Referenced `tokenFile` path `{}` does not exist.",
                            resolved.display()
                        ),
                        remediation_command: Some(format!(
                            "kubectl config set-credentials '{}' --token=<new-token>",
                            sanitize_shell_arg(uname)
                        )),
                    });
                } else if std::fs::metadata(&resolved).is_ok_and(|m| m.len() == 0) {
                    issues.push(AuthHygieneIssue {
                        kind: AuthIssueKind::MissingTokenFile,
                        severity: AuthHealthSeverity::Warning,
                        title: format!("Empty tokenFile `{token_file}`"),
                        detail: format!(
                            "Referenced `tokenFile` path `{}` is 0 bytes; API requests will fail with 401 Unauthorized.",
                            resolved.display()
                        ),
                        remediation_command: Some(format!(
                            "kubectl config set-credentials '{}' --token=<new-token>",
                            sanitize_shell_arg(uname)
                        )),
                    });
                }
            }

            // 2e. Static JWT / OIDC id-token expiry check (reads `exp` claim only; NEVER logs token!)
            let token_candidate = raw_tokens_by_user
                .get(uname)
                .map(String::as_str)
                .or_else(|| {
                    auth.auth_provider
                        .as_ref()
                        .and_then(|ap| ap.config.get("id-token"))
                        .map(String::as_str)
                });
            if let Some(tok) = token_candidate
                && let Some(exp_epoch_ms) = extract_jwt_exp_epoch_ms(tok)
            {
                let rem_ms = exp_epoch_ms.saturating_sub(now_epoch_ms);
                if rem_ms <= 0 {
                    issues.push(AuthHygieneIssue {
                        kind: AuthIssueKind::ExpiredJwtToken,
                        severity: AuthHealthSeverity::Critical,
                        title: "Embedded JWT/OIDC token is expired".to_owned(),
                        detail: format!(
                            "Static bearer/OIDC JWT token for user `{uname}` has passed its `exp` claim."
                        ),
                        remediation_command: Some(format!(
                            "# Re-authenticate OIDC session for context `{}`",
                            sanitize_shell_arg(context_name)
                        )),
                    });
                } else if rem_ms < 24 * MS_PER_HOUR {
                    let hrs = (rem_ms / MS_PER_HOUR).max(1);
                    issues.push(AuthHygieneIssue {
                        kind: AuthIssueKind::ExpiringJwtToken,
                        severity: AuthHealthSeverity::Warning,
                        title: format!("Embedded JWT/OIDC token expires in ~{hrs}h"),
                        detail: format!(
                            "Static bearer/OIDC JWT token for user `{uname}` expires in less than 24 hours."
                        ),
                        remediation_command: Some(format!(
                            "# Refresh OIDC token for context `{}`",
                            sanitize_shell_arg(context_name)
                        )),
                    });
                }
            }
        }
    }

    let severity = issues
        .iter()
        .map(|i| i.severity)
        .max()
        .unwrap_or(AuthHealthSeverity::Healthy);

    AuthContextHealthRow {
        context_name: context_name.to_owned(),
        cluster_name,
        user_name,
        server_url,
        kubeconfig_path: display_path.to_owned(),
        is_current_context,
        auth_mechanism,
        exec_binary,
        exec_binary_found,
        exec_binary_resolved_path,
        insecure_skip_tls_verify,
        cert_subject,
        cert_not_after_epoch_ms,
        cert_days_remaining,
        ca_not_after_epoch_ms,
        ca_days_remaining,
        severity,
        issues,
    }
}

/// Reads raw `users[].user.token` strings purely in memory for local JWT `exp` parsing
/// (never persisted, logged, or returned in any report).
fn extract_raw_user_tokens(root: &serde_json::Value) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if let Some(users) = root.get("users").and_then(serde_json::Value::as_array) {
        for u in users {
            if let (Some(name), Some(tok)) = (
                u.get("name").and_then(serde_json::Value::as_str),
                u.get("user")
                    .and_then(|us| us.get("token"))
                    .and_then(serde_json::Value::as_str),
            ) {
                map.insert(name.to_owned(), tok.to_owned());
            }
        }
    }
    map
}

fn parse_error_row(display_path: &str, err_msg: String) -> AuthContextHealthRow {
    AuthContextHealthRow {
        context_name: format!("<unreadable: {display_path}>"),
        cluster_name: "-".to_owned(),
        kubeconfig_path: display_path.to_owned(),
        auth_mechanism: "Invalid YAML".to_owned(),
        severity: AuthHealthSeverity::Critical,
        issues: vec![AuthHygieneIssue {
            kind: AuthIssueKind::ParseError,
            severity: AuthHealthSeverity::Critical,
            title: "Kubeconfig file could not be parsed".to_owned(),
            detail: err_msg,
            remediation_command: Some(format!(
                "KUBECONFIG='{}' kubectl config view",
                sanitize_shell_arg(display_path)
            )),
        }],
        ..AuthContextHealthRow::default()
    }
}

fn resolve_relative_path(base_dir: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base_dir.join(p)
    }
}

fn sanitize_shell_arg(s: &str) -> String {
    s.replace('\'', "'\\''")
}

fn suggest_exec_install_command(cmd: &str, detected: &DetectedAuthProvider) -> String {
    let base = Path::new(cmd)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(cmd)
        .to_ascii_lowercase();
    match (base.as_str(), detected) {
        ("aws", _) | (_, DetectedAuthProvider::AwsEks { .. }) => {
            "brew install awscli  # or https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html".to_owned()
        }
        ("gke-gcloud-auth-plugin", _) => {
            "gcloud components install gke-gcloud-auth-plugin".to_owned()
        }
        ("gcloud", _) | (_, DetectedAuthProvider::GcpGke { .. }) => {
            "brew install --cask google-cloud-sdk && gcloud components install gke-gcloud-auth-plugin".to_owned()
        }
        ("kubelogin", _) => "brew install Azure/kubelogin/kubelogin".to_owned(),
        ("az", _) | (_, DetectedAuthProvider::AzureAks { .. }) => {
            "brew install azure-cli && az aks install-cli".to_owned()
        }
        ("kubectl-oidc_login", _) | ("oidc-login", _) => {
            "kubectl krew install oidc-login".to_owned()
        }
        ("tsh", _) | (_, DetectedAuthProvider::Teleport { .. }) => {
            "brew install teleport".to_owned()
        }
        _ => format!("which '{base}' || echo 'Install {base} and add it to PATH'"),
    }
}

// ============================================================================
// Minimal Pure-Rust X.509 PEM/DER Subject + Validity Parser & JWT `exp` Parser
// ============================================================================

/// Extracted non-secret X.509 metadata (`Subject CN/O` and `NotAfter` UTC epoch ms).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedKubeCert {
    pub subject_cn: Option<String>,
    pub subject_org: Option<String>,
    pub not_before_epoch_ms: i64,
    pub not_after_epoch_ms: i64,
}

impl ParsedKubeCert {
    #[must_use]
    pub const fn days_remaining(&self, now_epoch_ms: i64) -> i64 {
        self.not_after_epoch_ms.saturating_sub(now_epoch_ms) / MS_PER_DAY
    }
}

/// Parses PEM, Base64-encoded PEM, or raw DER X.509 certificate bytes for Subject & Validity.
pub fn parse_x509_validity_and_subject(raw: &[u8]) -> Result<ParsedKubeCert, String> {
    let der = extract_first_der(raw)?;
    parse_der_cert(&der)
}

fn extract_first_der(raw: &[u8]) -> Result<Vec<u8>, String> {
    // 1. Check PEM directly
    if let Some(der) = decode_pem_block(raw) {
        return Ok(der);
    }
    // 2. Check raw DER SEQUENCE (0x30)
    if raw.first() == Some(&0x30) && raw.len() > 16 {
        return Ok(raw.to_vec());
    }
    // 3. Base64 decode once (kubeconfig `*-data` fields hold base64(PEM) or base64(DER))
    let as_str = std::str::from_utf8(raw).map_err(|_| "non-UTF8 base64 cert payload")?;
    let decoded = decode_base64_relaxed(as_str).ok_or("invalid base64 cert data")?;
    if let Some(der) = decode_pem_block(&decoded) {
        return Ok(der);
    }
    if decoded.first() == Some(&0x30) && decoded.len() > 16 {
        return Ok(decoded);
    }
    Err("unrecognized X.509 PEM/DER certificate payload".to_owned())
}

fn decode_pem_block(raw: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(raw).ok()?;
    let start_marker = "-----BEGIN CERTIFICATE-----";
    let end_marker = "-----END CERTIFICATE-----";
    let start = text.find(start_marker)? + start_marker.len();
    let end = text[start..].find(end_marker)? + start;
    decode_base64_relaxed(&text[start..end])
}

fn parse_der_cert(der: &[u8]) -> Result<ParsedKubeCert, String> {
    let (cert_tag, cert_val, _) = read_der_tlv(der, 0)?;
    if cert_tag != 0x30 {
        return Err("X.509 root is not SEQUENCE".to_owned());
    }
    let (tbs_tag, tbs, _) = read_der_tlv(cert_val, 0)?;
    if tbs_tag != 0x30 {
        return Err("X.509 TBSCertificate is not SEQUENCE".to_owned());
    }
    let mut pos = 0_usize;
    // Optional [0] EXPLICIT version (tag 0xA0)
    let (tag, _, next) = read_der_tlv(tbs, pos)?;
    if tag == 0xA0 {
        pos = next;
    }
    // serialNumber
    let (_, _, next) = read_der_tlv(tbs, pos)?;
    pos = next;
    // signature AlgorithmIdentifier
    let (_, _, next) = read_der_tlv(tbs, pos)?;
    pos = next;
    // issuer Name
    let (_, _, next) = read_der_tlv(tbs, pos)?;
    pos = next;
    // validity SEQUENCE { notBefore, notAfter }
    let (val_tag, val_body, next) = read_der_tlv(tbs, pos)?;
    if val_tag != 0x30 {
        return Err("X.509 Validity is not SEQUENCE".to_owned());
    }
    pos = next;
    let (nb_tag, nb_bytes, nb_next) = read_der_tlv(val_body, 0)?;
    let (na_tag, na_bytes, _) = read_der_tlv(val_body, nb_next)?;
    let not_before_epoch_ms = parse_asn1_time_ms(nb_tag, nb_bytes)?;
    let not_after_epoch_ms = parse_asn1_time_ms(na_tag, na_bytes)?;

    // subject Name
    let mut subject_cn = None;
    let mut subject_org = None;
    if pos < tbs.len()
        && let Ok((subj_tag, subj_body, _)) = read_der_tlv(tbs, pos)
        && subj_tag == 0x30
    {
        let (cn, org) = parse_x509_name(subj_body);
        subject_cn = cn;
        subject_org = org;
    }

    Ok(ParsedKubeCert {
        subject_cn,
        subject_org,
        not_before_epoch_ms,
        not_after_epoch_ms,
    })
}

fn parse_x509_name(name_seq: &[u8]) -> (Option<String>, Option<String>) {
    let mut cn = None;
    let mut org = None;
    let mut pos = 0_usize;
    while pos < name_seq.len() {
        let Ok((set_tag, set_body, next)) = read_der_tlv(name_seq, pos) else {
            break;
        };
        pos = next;
        if set_tag != 0x31 {
            continue;
        }
        let mut rdn_pos = 0_usize;
        while rdn_pos < set_body.len() {
            let Ok((seq_tag, atv, rdn_next)) = read_der_tlv(set_body, rdn_pos) else {
                break;
            };
            rdn_pos = rdn_next;
            if seq_tag != 0x30 {
                continue;
            }
            if let Ok((oid_tag, oid_bytes, vpos)) = read_der_tlv(atv, 0)
                && oid_tag == 0x06
                && let Ok((_, val_bytes, _)) = read_der_tlv(atv, vpos)
            {
                let val_str = String::from_utf8_lossy(val_bytes).into_owned();
                if oid_bytes == OID_CN {
                    cn = Some(val_str);
                } else if oid_bytes == OID_O {
                    org = Some(val_str);
                }
            }
        }
    }
    (cn, org)
}

fn read_der_tlv(data: &[u8], offset: usize) -> Result<(u8, &[u8], usize), String> {
    if offset + 2 > data.len() {
        return Err("truncated DER TLV".to_owned());
    }
    let tag = data[offset];
    let first_len = data[offset + 1];
    let (len, hdr_len) = if first_len & 0x80 == 0 {
        (usize::from(first_len), 2_usize)
    } else {
        let num_bytes = usize::from(first_len & 0x7f);
        if num_bytes == 0 || num_bytes > 4 || offset + 2 + num_bytes > data.len() {
            return Err("invalid DER length".to_owned());
        }
        let mut l = 0_usize;
        for i in 0..num_bytes {
            l = (l << 8) | usize::from(data[offset + 2 + i]);
        }
        (l, 2 + num_bytes)
    };
    let val_start = offset + hdr_len;
    let val_end = val_start
        .checked_add(len)
        .ok_or_else(|| "DER length overflow".to_owned())?;
    if val_end > data.len() {
        return Err("DER value exceeds slice bounds".to_owned());
    }
    Ok((tag, &data[val_start..val_end], val_end))
}

fn parse_asn1_time_ms(tag: u8, bytes: &[u8]) -> Result<i64, String> {
    let s = std::str::from_utf8(bytes).map_err(|_| "non-UTF8 ASN.1 time")?;
    let (year, rest) = match tag {
        0x17 => {
            // UTCTime: YYMMDDHHMMSSZ
            if s.len() < 12 {
                return Err("truncated UTCTime".to_owned());
            }
            let yy: i32 = s[0..2].parse().map_err(|_| "bad UTCTime year")?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &s[2..])
        }
        0x18 => {
            // GeneralizedTime: YYYYMMDDHHMMSSZ
            if s.len() < 14 {
                return Err("truncated GeneralizedTime".to_owned());
            }
            let year: i32 = s[0..4].parse().map_err(|_| "bad GeneralizedTime year")?;
            (year, &s[4..])
        }
        other => return Err(format!("unexpected ASN.1 time tag 0x{other:02x}")),
    };
    let month: u32 = rest[0..2].parse().map_err(|_| "bad ASN.1 month")?;
    let day: u32 = rest[2..4].parse().map_err(|_| "bad ASN.1 day")?;
    let hour: u32 = rest[4..6].parse().map_err(|_| "bad ASN.1 hour")?;
    let min: u32 = rest[6..8].parse().map_err(|_| "bad ASN.1 min")?;
    let sec: u32 = rest[8..10].parse().map_err(|_| "bad ASN.1 sec")?;
    let days_since_epoch = civil_days_since_unix_epoch(year, month, day)?;
    let total_secs = days_since_epoch
        .saturating_mul(86_400)
        .saturating_add(i64::from(hour) * 3_600 + i64::from(min) * 60 + i64::from(sec));
    Ok(total_secs.saturating_mul(1_000))
}

/// Howard Hinnant's civil-from-days algorithm (inverse): days since 1970-01-01.
fn civil_days_since_unix_epoch(year: i32, month: u32, day: u32) -> Result<i64, String> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err("invalid calendar date".to_owned());
    }
    let y = i64::from(year) - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Ok(era * 146_097 + doe - 719_468)
}

/// Extracts ONLY the `exp` claim (epoch ms) from a JWT without retaining or logging the token.
fn extract_jwt_exp_epoch_ms(token: &str) -> Option<i64> {
    let mut parts = token.trim().split('.');
    let _hdr = parts.next()?;
    let payload_b64 = parts.next()?;
    let _sig = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let payload_bytes = decode_base64_relaxed(payload_b64)?;
    let val: serde_json::Value = serde_json::from_slice(&payload_bytes).ok()?;
    let exp_secs = val.get("exp")?.as_i64()?;
    Some(exp_secs.saturating_mul(1_000))
}

/// Decodes standard or URL-safe Base64 (ignoring whitespace and optional `=` padding).
fn decode_base64_relaxed(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0_u32;
    let mut bits = 0_u8;
    for b in input.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::base64_encode;

    fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if val.len() < 128 {
            out.push(val.len() as u8);
        } else {
            let len = val.len();
            if len < 256 {
                out.push(0x81);
                out.push(len as u8);
            } else {
                out.push(0x82);
                out.push((len >> 8) as u8);
                out.push((len & 0xff) as u8);
            }
        }
        out.extend_from_slice(val);
        out
    }

    fn build_synthetic_x509_pem(cn: &str, not_before_utc: &str, not_after_utc: &str) -> String {
        let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
        let serial = der_tlv(0x02, &[0x01]);
        let sig_alg = der_tlv(0x30, &der_tlv(0x06, &[0x2A, 0x86, 0x48]));
        let cn_atv = der_tlv(
            0x30,
            &[der_tlv(0x06, OID_CN), der_tlv(0x0C, cn.as_bytes())].concat(),
        );
        let name = der_tlv(0x30, &der_tlv(0x31, &cn_atv));
        let validity = der_tlv(
            0x30,
            &[
                der_tlv(0x17, not_before_utc.as_bytes()),
                der_tlv(0x17, not_after_utc.as_bytes()),
            ]
            .concat(),
        );
        let tbs = der_tlv(
            0x30,
            &[
                version,
                serial,
                sig_alg.clone(),
                name.clone(),
                validity,
                name,
            ]
            .concat(),
        );
        let cert_der = der_tlv(0x30, &[tbs, sig_alg, der_tlv(0x03, &[0x00, 0x01])].concat());
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64_encode(&cert_der)
        )
    }

    #[test]
    fn flags_expired_and_expiring_x509_certs_missing_exec_insecure_tls_and_duplicates() {
        let tmp = tempfile::tempdir().expect("tempdir");
        // Reference date: 2026-06-01T00:00:00Z
        let now_ms = civil_days_since_unix_epoch(2026, 6, 1).expect("date") * MS_PER_DAY;

        let expired_pem =
            build_synthetic_x509_pem("admin-expired", "240101000000Z", "260501000000Z");
        let expiring_5d_pem =
            build_synthetic_x509_pem("dev-soon", "250101000000Z", "260606000000Z");
        let expiring_20d_pem =
            build_synthetic_x509_pem("staging-warn", "250101000000Z", "260621000000Z");
        let valid_pem = build_synthetic_x509_pem("prod-ok", "250101000000Z", "270601000000Z");

        let kc1 = tmp.path().join("config-a.yaml");
        let kc2 = tmp.path().join("config-b.yaml");

        let yaml1 = format!(
            r#"apiVersion: v1
kind: Config
current-context: prod-expired
clusters:
- name: c-expired
  cluster:
    server: https://10.0.0.1:6443
    insecure-skip-tls-verify: true
- name: c-soon
  cluster:
    server: https://10.0.0.2:6443
- name: c-warn
  cluster:
    server: https://10.0.0.3:6443
- name: c-exec
  cluster:
    server: https://10.0.0.4:6443
users:
- name: u-expired
  user:
    client-certificate-data: {}
- name: u-soon
  user:
    client-certificate-data: {}
- name: u-warn
  user:
    client-certificate-data: {}
- name: u-exec
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      command: definitely-missing-gke-gcloud-auth-plugin-xyz
contexts:
- name: prod-expired
  context:
    cluster: c-expired
    user: u-expired
- name: dev-5d
  context:
    cluster: c-soon
    user: u-soon
- name: staging-20d
  context:
    cluster: c-warn
    user: u-warn
- name: gke-missing-bin
  context:
    cluster: c-exec
    user: u-exec
"#,
            base64_encode(expired_pem.as_bytes()),
            base64_encode(expiring_5d_pem.as_bytes()),
            base64_encode(expiring_20d_pem.as_bytes()),
        );
        std::fs::write(&kc1, yaml1).expect("write kc1");

        // Second kubeconfig duplicates `dev-5d` and includes a healthy context + missing tokenFile
        let yaml2 = format!(
            r#"apiVersion: v1
kind: Config
clusters:
- name: c-ok
  cluster:
    server: https://10.0.0.5:6443
users:
- name: u-ok
  user:
    client-certificate-data: {}
- name: u-broken-tok
  user:
    tokenFile: ./does-not-exist.token
contexts:
- name: dev-5d
  context:
    cluster: c-ok
    user: u-ok
- name: broken-token-file
  context:
    cluster: c-ok
    user: u-broken-tok
"#,
            base64_encode(valid_pem.as_bytes()),
        );
        std::fs::write(&kc2, yaml2).expect("write kc2");

        let before_bytes_1 = std::fs::read(&kc1).expect("read kc1");
        let report = inspect_kubeconfig_files(&[kc1.clone(), kc2], now_ms);
        let after_bytes_1 = std::fs::read(&kc1).expect("re-read kc1");
        assert_eq!(
            before_bytes_1, after_bytes_1,
            "analyzer must NEVER mutate kubeconfig"
        );

        assert_eq!(report.total_contexts, 6);
        assert_eq!(report.expired_certs_count, 1);
        assert_eq!(report.expiring_soon_certs_count, 2);
        assert_eq!(report.missing_exec_binaries_count, 1);
        assert_eq!(report.insecure_tls_count, 1);
        assert_eq!(report.duplicate_contexts_count, 2);

        let expired_row = report
            .contexts
            .iter()
            .find(|c| c.context_name == "prod-expired")
            .expect("prod-expired");
        assert_eq!(expired_row.severity, AuthHealthSeverity::Critical);
        assert!(expired_row.is_current_context);
        assert_eq!(expired_row.cert_subject.as_deref(), Some("admin-expired"));
        assert!(
            expired_row
                .issues
                .iter()
                .any(|i| i.kind == AuthIssueKind::CertExpired)
        );
        assert!(
            expired_row
                .issues
                .iter()
                .any(|i| i.kind == AuthIssueKind::InsecureSkipTlsVerify)
        );

        let exec_row = report
            .contexts
            .iter()
            .find(|c| c.context_name == "gke-missing-bin")
            .expect("gke-missing-bin");
        assert_eq!(exec_row.exec_binary_found, Some(false));
        assert!(
            exec_row
                .issues
                .iter()
                .any(|i| i.kind == AuthIssueKind::MissingExecBinary
                    && i.remediation_command.is_some())
        );

        let tok_row = report
            .contexts
            .iter()
            .find(|c| c.context_name == "broken-token-file")
            .expect("broken-token-file");
        assert!(
            tok_row
                .issues
                .iter()
                .any(|i| i.kind == AuthIssueKind::MissingTokenFile)
        );
    }

    #[test]
    fn jwt_exp_parser_detects_expired_without_exposing_token() {
        // {"alg":"none"}.{"sub":"user","exp":1700000000}.sig
        let header = base64_encode(br#"{"alg":"none"}"#);
        let payload = base64_encode(br#"{"sub":"user","exp":1700000000}"#);
        let jwt = format!("{header}.{payload}.sig");
        assert_eq!(extract_jwt_exp_epoch_ms(&jwt), Some(1_700_000_000_000));
    }

    #[test]
    fn find_shared_server_urls_groups_duplicate_endpoints() {
        let report = KubeconfigAuthHealthReport {
            contexts: vec![
                AuthContextHealthRow {
                    context_name: "prod-admin".to_owned(),
                    server_url: Some("https://k8s.example.com:6443/".to_owned()),
                    ..AuthContextHealthRow::default()
                },
                AuthContextHealthRow {
                    context_name: "prod-ro".to_owned(),
                    server_url: Some("https://K8S.EXAMPLE.COM:6443".to_owned()),
                    ..AuthContextHealthRow::default()
                },
                AuthContextHealthRow {
                    context_name: "dev".to_owned(),
                    server_url: Some("https://dev.example.com:6443".to_owned()),
                    ..AuthContextHealthRow::default()
                },
            ],
            ..KubeconfigAuthHealthReport::default()
        };
        let shared = find_shared_server_urls(&report);
        assert_eq!(shared.len(), 1);
        assert_eq!(shared[0].0, "https://k8s.example.com:6443");
        assert_eq!(shared[0].1, vec!["prod-admin", "prod-ro"]);
    }
}

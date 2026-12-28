//! Read-only local kubeconfig filesystem permission inspection (`SEC-KC`).
//!
//! Strictly inspects filesystem metadata without ever modifying or `chmod`-ing any kubeconfig
//! file. On Unix, follows symlinks via [`std::fs::metadata`] so dummy `0777` symlink bits never
//! trigger false positives while broken symlinks report [`KubeconfigPermissionStatus::Unreadable`].
//! On Windows, returns [`KubeconfigPermissionStatus::NotApplicable`] gracefully.

use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};

use clustivo_types::{KubeconfigPermissionFinding, KubeconfigPermissionStatus};

use crate::paths::resolve_os_home_dir;
use crate::process::split_kubeconfig_env;

const MAX_KUBECONFIG_SNIFF_BYTES: u64 = 256 * 1024;
const SKIP_EXACT_NAMES: &[&str] = &[
    ".ds_store",
    "thumbs.db",
    "desktop.ini",
    "kubectx",
    "kubens",
    "known_hosts",
    "readme",
    "readme.txt",
    "license",
];
const SKIP_SUFFIXES: &[&str] = &[
    ".bak", ".backup", ".orig", ".swp", ".swo", ".swn", ".tmp", ".temp", ".lock", ".lck", ".log",
    ".txt", ".md", ".toml", ".ini", ".sh", ".ps1", ".bat", ".png", ".jpg", ".jpeg", ".gif",
    ".webp", ".svg", ".ico", ".pdf", ".zip", ".tar", ".gz", ".xz", ".bz2", ".zst", ".exe", ".dll",
    ".so", ".dylib", ".dmg", ".bin", ".db", ".sqlite", ".sqlite3", ".crt", ".cer", ".der", ".key",
    ".pem", ".p12", ".pfx", ".jks", ".pub",
];

fn is_skipped_kube_entry_name(path: &Path) -> bool {
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return true;
    };
    if file_name.is_empty()
        || file_name.starts_with('.')
        || file_name.ends_with('~')
        || (file_name.starts_with('#') && file_name.ends_with('#'))
    {
        return true;
    }
    let lower = file_name.to_ascii_lowercase();
    SKIP_EXACT_NAMES.contains(&lower.as_str())
        || SKIP_SUFFIXES.iter().any(|suffix| lower.ends_with(suffix))
}

fn looks_like_kubeconfig_json(text: &str) -> bool {
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    if !trimmed.starts_with('{') {
        return false;
    }
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(trimmed)
    else {
        return false;
    };
    let kind = map.get("kind").and_then(serde_json::Value::as_str);
    let has_other_kind = kind.is_some_and(|k| !k.is_empty() && k != "Config");
    if has_other_kind {
        return false;
    }
    let has_kind_config = kind == Some("Config");
    let has_api_version = map
        .get("apiVersion")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|v| !v.is_empty());
    let has_clusters = map.contains_key("clusters");
    let has_contexts = map.contains_key("contexts");
    let has_users = map.contains_key("users");
    let has_current_context = map.contains_key("current-context");
    let kube_sections = u8::from(has_clusters)
        + u8::from(has_contexts)
        + u8::from(has_users)
        + u8::from(has_current_context);

    (has_kind_config && (has_clusters || has_contexts || has_current_context))
        || (has_api_version && kube_sections >= 1)
        || kube_sections >= 2
}

/// Returns `true` when `path` is a non-hidden, non-excluded regular file (or symlink to one)
/// whose content looks like a YAML or JSON Kubernetes kubeconfig document.
///
/// Inspects up to 256 KiB of text strictly read-only, rejecting non-regular files (such as FIFOs)
/// before opening, binary files (NUL byte or invalid UTF-8), non-`Config` Kubernetes manifests
/// (e.g. `kind: Deployment`), non-kubeconfig JSON files (such as caches), and OS metadata files
/// such as macOS `.DS_Store`.
#[must_use]
pub fn is_kubeconfig_yaml_file(path: &Path) -> bool {
    if is_skipped_kube_entry_name(path) {
        return false;
    }
    if !std::fs::metadata(path).is_ok_and(|m| m.is_file()) {
        return false;
    }
    let Ok(file) = std::fs::File::open(path) else {
        return false;
    };
    let mut buf = Vec::new();
    if file
        .take(MAX_KUBECONFIG_SNIFF_BYTES)
        .read_to_end(&mut buf)
        .is_err()
        || buf.is_empty()
        || buf.contains(&0u8)
    {
        return false;
    }
    let text = match std::str::from_utf8(&buf) {
        Ok(s) => s,
        Err(err) if err.error_len().is_none() => {
            // Valid UTF-8 truncated mid-codepoint at the sniff cap.
            let Ok(prefix) = std::str::from_utf8(&buf[..err.valid_up_to()]) else {
                return false;
            };
            prefix
        }
        Err(_) => return false,
    };

    let is_json_ext = path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));
    let trimmed_doc = text.trim_start_matches('\u{feff}').trim_start();
    if is_json_ext || trimmed_doc.starts_with('{') {
        return looks_like_kubeconfig_json(text);
    }

    let mut has_api_version = false;
    let mut has_kind_config = false;
    let mut has_other_kind = false;
    let mut has_clusters = false;
    let mut has_contexts = false;
    let mut has_users = false;
    let mut has_current_context = false;

    for (idx, raw_line) in text.lines().enumerate() {
        let line = if idx == 0 {
            raw_line.strip_prefix('\u{feff}').unwrap_or(raw_line)
        } else {
            raw_line
        };
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed == "---" || trimmed == "..." {
            continue;
        }
        // Only examine top-level YAML mapping keys.
        if line.starts_with(' ') || line.starts_with('\t') || line.starts_with('-') {
            continue;
        }
        let Some((raw_key, raw_val)) = line.split_once(':') else {
            continue;
        };
        let raw_key_trimmed = raw_key.trim();
        let key = raw_key_trimmed
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| {
                raw_key_trimmed
                    .strip_prefix('\'')
                    .and_then(|s| s.strip_suffix('\''))
            })
            .unwrap_or(raw_key_trimmed);
        let val_no_comment = raw_val
            .split(" #")
            .next()
            .unwrap_or(raw_val)
            .split("\t#")
            .next()
            .unwrap_or(raw_val)
            .trim();
        let val = val_no_comment
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| {
                val_no_comment
                    .strip_prefix('\'')
                    .and_then(|s| s.strip_suffix('\''))
            })
            .unwrap_or(val_no_comment)
            .trim();

        match key {
            "apiVersion" if !val.is_empty() => has_api_version = true,
            "kind" if val == "Config" => has_kind_config = true,
            "kind" if !val.is_empty() => has_other_kind = true,
            "clusters" => has_clusters = true,
            "contexts" => has_contexts = true,
            "users" => has_users = true,
            "current-context" => has_current_context = true,
            _ => {}
        }
    }

    let kube_sections = u8::from(has_clusters)
        + u8::from(has_contexts)
        + u8::from(has_users)
        + u8::from(has_current_context);

    !has_other_kind
        && (has_kind_config || (has_api_version && kube_sections >= 1) || kube_sections >= 2)
}

/// Discovers kubeconfig candidate paths from `KUBECONFIG`, `~/.kube/*`, and explicit paths,
/// deduplicating while preserving first-seen order.
///
/// Inside `~/.kube/`, dotfiles (such as macOS `.DS_Store`), known non-kubeconfig extensions, and
/// non-YAML/non-kubeconfig files are skipped. Only top-level YAML kubeconfig files (plus
/// non-hidden, non-excluded broken symlinks so they surface as
/// [`KubeconfigPermissionStatus::Unreadable`]) are included.
#[must_use]
pub fn discover_kubeconfig_permission_paths(
    kubeconfig_env: Option<&str>,
    home_dir: Option<&Path>,
    extra_paths: &[PathBuf],
) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut push_unique = |path: PathBuf| {
        if !path.as_os_str().is_empty() && seen.insert(path.clone()) {
            out.push(path);
        }
    };

    if let Some(raw_env) = kubeconfig_env {
        for path in split_kubeconfig_env(raw_env) {
            push_unique(path);
        }
    }

    if let Some(home) = home_dir {
        let kube_dir = home.join(".kube");
        if let Ok(entries) = std::fs::read_dir(&kube_dir) {
            let mut discovered = Vec::new();
            for entry in entries.flatten() {
                let candidate = entry.path();
                if is_skipped_kube_entry_name(&candidate) {
                    continue;
                }
                let Ok(link_meta) = std::fs::symlink_metadata(&candidate) else {
                    continue;
                };
                let ft = link_meta.file_type();
                if ft.is_file() {
                    if is_kubeconfig_yaml_file(&candidate) {
                        discovered.push(candidate);
                    }
                } else if ft.is_symlink() {
                    match std::fs::metadata(&candidate) {
                        Ok(target_meta) => {
                            if target_meta.is_file() && is_kubeconfig_yaml_file(&candidate) {
                                discovered.push(candidate);
                            }
                        }
                        Err(_) => {
                            // Keep non-hidden broken symlinks so they report Unreadable.
                            discovered.push(candidate);
                        }
                    }
                }
            }
            discovered.sort();
            for path in discovered {
                push_unique(path);
            }
        }
    }

    for path in extra_paths {
        push_unique(path.clone());
    }

    out
}

/// Formats `path` for human display, shortening a leading `home_dir` component prefix to `~/`.
#[must_use]
pub fn format_display_path(path: &Path, home_dir: Option<&Path>) -> String {
    if let Some(home) = home_dir
        && let Ok(rel) = path.strip_prefix(home)
    {
        if rel.as_os_str().is_empty() {
            return "~".to_owned();
        }
        return format!("~/{}", rel.to_string_lossy().replace('\\', "/"));
    }
    path.to_string_lossy().into_owned()
}

/// Inspects filesystem permissions of the given kubeconfig paths using the current OS home
/// directory for `~/` shortening. Duplicate entries are inspected once.
///
/// Never modifies any file or directory.
#[must_use]
pub fn inspect_kubeconfig_permissions(paths: &[PathBuf]) -> Vec<KubeconfigPermissionFinding> {
    let home = resolve_os_home_dir();
    inspect_kubeconfig_permissions_with_home(paths, home.as_deref())
}

/// Inspects filesystem permissions of `paths` using an explicit `home_dir` for `~/` shortening.
/// Duplicate entries are inspected once in first-seen order.
///
/// Never modifies any file or directory.
#[must_use]
pub fn inspect_kubeconfig_permissions_with_home(
    paths: &[PathBuf],
    home_dir: Option<&Path>,
) -> Vec<KubeconfigPermissionFinding> {
    let mut seen = HashSet::new();
    let mut findings = Vec::new();
    for path in paths {
        if path.as_os_str().is_empty() || !seen.insert(path.clone()) {
            continue;
        }
        findings.push(inspect_single_kubeconfig_path(path, home_dir));
    }
    findings
}

/// Classifies a Unix permission mode (masked with `0o777`) for a kubeconfig file path.
///
/// Modes with no group/other bits set (`mode & 0o077 == 0`, such as `0600` and `0400`) return
/// [`KubeconfigPermissionStatus::Ok`]. Otherwise returns
/// [`KubeconfigPermissionStatus::OverlyPermissive`] with deterministic reason codes and a
/// copy-safe `chmod 600` remediation command generated by
/// [`clustivo_types::format_chmod_600_command`].
#[cfg(unix)]
#[must_use]
pub fn classify_unix_mode(
    path: &Path,
    mode: u32,
    home_dir: Option<&Path>,
) -> KubeconfigPermissionFinding {
    let perm_bits = mode & 0o777;
    let full_path = path.to_string_lossy().into_owned();
    let display_path = format_display_path(path, home_dir);
    let mode_octal = Some(format!("{perm_bits:04o}"));

    if perm_bits & 0o077 == 0 {
        return KubeconfigPermissionFinding {
            path: full_path,
            display_path,
            status: KubeconfigPermissionStatus::Ok,
            mode_octal,
            reasons: Vec::new(),
            remediation_command: None,
        };
    }

    let mut reasons = Vec::new();
    if perm_bits & 0o002 != 0 {
        reasons.push("world-writable".to_owned());
    }
    if perm_bits & 0o004 != 0 {
        reasons.push("world-readable".to_owned());
    }
    if perm_bits & 0o020 != 0 {
        reasons.push("group-writable".to_owned());
    }
    if perm_bits & 0o040 != 0 {
        reasons.push("group-readable".to_owned());
    }
    if reasons.is_empty() {
        if perm_bits & 0o001 != 0 {
            reasons.push("other-exec".to_owned());
        }
        if perm_bits & 0o010 != 0 {
            reasons.push("group-exec".to_owned());
        }
    }

    let remediation_command = Some(clustivo_types::format_chmod_600_command(
        &full_path,
        Some(&display_path),
    ));

    KubeconfigPermissionFinding {
        path: full_path,
        display_path,
        status: KubeconfigPermissionStatus::OverlyPermissive,
        mode_octal,
        reasons,
        remediation_command,
    }
}

fn inspect_single_kubeconfig_path(
    path: &Path,
    home_dir: Option<&Path>,
) -> KubeconfigPermissionFinding {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let Ok(meta) = std::fs::metadata(path) else {
            return KubeconfigPermissionFinding {
                path: path.to_string_lossy().into_owned(),
                display_path: format_display_path(path, home_dir),
                status: KubeconfigPermissionStatus::Unreadable,
                mode_octal: None,
                reasons: Vec::new(),
                remediation_command: None,
            };
        };

        if meta.is_dir() {
            return KubeconfigPermissionFinding {
                path: path.to_string_lossy().into_owned(),
                display_path: format_display_path(path, home_dir),
                status: KubeconfigPermissionStatus::Unreadable,
                mode_octal: None,
                reasons: Vec::new(),
                remediation_command: None,
            };
        }

        classify_unix_mode(path, meta.permissions().mode(), home_dir)
    }

    #[cfg(windows)]
    {
        KubeconfigPermissionFinding {
            path: path.to_string_lossy().into_owned(),
            display_path: format_display_path(path, home_dir),
            status: KubeconfigPermissionStatus::NotApplicable,
            mode_octal: None,
            reasons: Vec::new(),
            remediation_command: None,
        }
    }

    #[cfg(not(any(unix, windows)))]
    {
        KubeconfigPermissionFinding {
            path: path.to_string_lossy().into_owned(),
            display_path: format_display_path(path, home_dir),
            status: KubeconfigPermissionStatus::NotApplicable,
            mode_octal: None,
            reasons: Vec::new(),
            remediation_command: None,
        }
    }
}

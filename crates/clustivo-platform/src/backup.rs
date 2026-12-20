//! Safe local YAML backup bundle writer for destructive Orphan Sweeper operations (`F-20.2`).
//!
//! Guarantees:
//! - Strict cluster ID filename sanitization (`[A-Za-z0-9._-]`, no path traversal, fallback `"cluster"`).
//! - Private `0o700` parent directory and `0o600` file permissions on Unix.
//! - Symlink refusal on both `backups_dir` and the target file (`O_NOFOLLOW` + `symlink_metadata`).
//! - Collision-safe creation (`create_new(true)` with `-01`..`-99` suffixes within the same ms) + `sync_all()`.
//! - Bounded retention pruning keeping at most [`MAX_ORPHAN_BACKUP_BUNDLES`] newest regular files
//!   without ever following symlinks.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use clustivo_types::AppError;

use crate::paths::ensure_private_dir;

/// Maximum number of `orphans-*.yaml` backup bundles retained in `backups_dir`.
pub const MAX_ORPHAN_BACKUP_BUNDLES: usize = 50;

/// Maximum length (in ASCII bytes) of the sanitized cluster identifier segment in a filename.
const MAX_CLUSTER_ID_LEN: usize = 64;

/// Maximum collision suffix tried when multiple bundles are written within the same millisecond.
const MAX_COLLISION_SUFFIX: u8 = 99;

/// Sanitizes an arbitrary cluster ID into a safe single-segment ASCII filename token.
///
/// Only `[A-Za-z0-9._-]` characters are retained; disallowed characters and `..` sequences are
/// collapsed to `-`, leading/trailing `.`/`_`/`-` are trimmed, length is bounded, and empty
/// results fall back to `"cluster"`.
#[must_use]
fn sanitize_cluster_id(cluster_id: &str) -> String {
    let mut out = String::with_capacity(cluster_id.len().min(MAX_CLUSTER_ID_LEN));
    let mut prev_dash = false;
    let mut prev_dot = false;

    for ch in cluster_id.chars() {
        if out.len() >= MAX_CLUSTER_ID_LEN {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
            prev_dash = false;
            prev_dot = false;
        } else if ch == '.' {
            if prev_dot {
                // Collapse `..` traversal sequences into a single separator.
                if out.ends_with('.') {
                    out.pop();
                }
                if !out.is_empty() && !prev_dash {
                    out.push('-');
                    prev_dash = true;
                }
                prev_dot = false;
            } else if !out.is_empty() {
                out.push('.');
                prev_dot = true;
                prev_dash = false;
            }
        } else if !out.is_empty() && !prev_dash {
            out.push('-');
            prev_dash = true;
            prev_dot = false;
        }
    }

    let trimmed = out.trim_matches(|c: char| matches!(c, '.' | '_' | '-'));
    if trimmed.is_empty() {
        "cluster".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Validates that `backups_dir` is not a symlink and (if present) is a directory.
fn validate_backups_dir_not_symlink(backups_dir: &Path) -> Result<(), AppError> {
    match fs::symlink_metadata(backups_dir) {
        Ok(meta) if meta.file_type().is_symlink() => Err(AppError::validation(format!(
            "refusing symlink backup directory `{}`",
            backups_dir.display()
        ))),
        Ok(meta) if !meta.file_type().is_dir() => Err(AppError::validation(format!(
            "backup directory path `{}` is not a directory",
            backups_dir.display()
        ))),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(AppError::storage(format!(
            "failed inspecting backup directory `{}`: {err}",
            backups_dir.display()
        ))),
    }
}

/// Writes `yaml_bundle` to `<backups_dir>/orphans-<sanitized_cluster>-<now_ms>[-NN].yaml`.
///
/// Enforces `0o700` on `backups_dir` and `0o600` on the created file on Unix, refuses symlinks
/// on both the directory and target file, creates the file exclusively (`create_new(true)`),
/// calls `sync_all()`, prunes oldest `orphans-*.yaml` regular files beyond
/// [`MAX_ORPHAN_BACKUP_BUNDLES`], and returns the written (canonicalized when possible) path.
pub fn write_orphan_backup_bundle(
    backups_dir: &Path,
    cluster_id: &str,
    yaml_bundle: &str,
    now_ms: i64,
) -> Result<PathBuf, AppError> {
    validate_backups_dir_not_symlink(backups_dir)?;
    ensure_private_dir(backups_dir)?;

    // Re-check after creation/chmod to reject a symlink swapped in during directory setup.
    match fs::symlink_metadata(backups_dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
            return Err(AppError::validation(format!(
                "refusing symlink or non-directory backup path `{}`",
                backups_dir.display()
            )));
        }
        Ok(_) => {}
        Err(err) => {
            return Err(AppError::storage(format!(
                "failed verifying backup directory `{}`: {err}",
                backups_dir.display()
            )));
        }
    }

    let safe_cluster = sanitize_cluster_id(cluster_id);
    let ts = now_ms.max(0);
    let start_attempt = next_collision_attempt(backups_dir, &safe_cluster, ts);
    let mut written_path: Option<PathBuf> = None;

    for attempt in (start_attempt..=MAX_COLLISION_SUFFIX).chain(0..start_attempt) {
        let filename = if attempt == 0 {
            format!("orphans-{safe_cluster}-{ts}.yaml")
        } else {
            format!("orphans-{safe_cluster}-{ts}-{attempt:02}.yaml")
        };
        let candidate = backups_dir.join(&filename);

        if let Ok(meta) = fs::symlink_metadata(&candidate)
            && meta.file_type().is_symlink()
        {
            return Err(AppError::validation(format!(
                "refusing symlink backup target `{}`",
                candidate.display()
            )));
        }

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }

        match opts.open(&candidate) {
            Ok(mut file) => {
                if let Err(err) = file
                    .write_all(yaml_bundle.as_bytes())
                    .and_then(|()| file.sync_all())
                {
                    drop(fs::remove_file(&candidate));
                    return Err(AppError::storage(format!(
                        "failed writing orphan backup bundle `{}`: {err}",
                        candidate.display()
                    )));
                }
                written_path = Some(candidate);
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                if let Ok(meta) = fs::symlink_metadata(&candidate)
                    && meta.file_type().is_symlink()
                {
                    return Err(AppError::validation(format!(
                        "refusing symlink backup target `{}`",
                        candidate.display()
                    )));
                }
            }
            Err(err) => {
                return Err(AppError::storage(format!(
                    "failed creating orphan backup bundle `{}`: {err}",
                    candidate.display()
                )));
            }
        }
    }

    let path = written_path.ok_or_else(|| {
        AppError::storage(format!(
            "exhausted orphan backup collision suffixes for `{safe_cluster}` at {ts}ms"
        ))
    })?;

    prune_old_orphan_bundles(backups_dir, &path, MAX_ORPHAN_BACKUP_BUNDLES);

    Ok(fs::canonicalize(&path).unwrap_or(path))
}

/// Returns the next collision suffix to try for `(safe_cluster, ts)` so writes within the same
/// millisecond remain monotonically ordered even after older files have been pruned.
fn next_collision_attempt(backups_dir: &Path, safe_cluster: &str, ts: i64) -> u8 {
    let base_stem = format!("orphans-{safe_cluster}-{ts}");
    let base_name = format!("{base_stem}.yaml");
    let suffix_prefix = format!("{base_stem}-");

    let Ok(read_dir) = fs::read_dir(backups_dir) else {
        return 0;
    };

    let mut max_seen: Option<u8> = None;
    for entry in read_dir.flatten() {
        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if name == base_name {
            max_seen = Some(max_seen.unwrap_or(0));
        } else if let Some(rest) = name.strip_prefix(&suffix_prefix)
            && let Some(digits) = rest.strip_suffix(".yaml")
            && digits.len() == 2
            && digits.bytes().all(|b| b.is_ascii_digit())
            && let Ok(seq) = digits.parse::<u8>()
            && seq <= MAX_COLLISION_SUFFIX
        {
            max_seen = Some(max_seen.map_or(seq, |m| m.max(seq)));
        }
    }

    match max_seen {
        None => 0,
        Some(m) if m < MAX_COLLISION_SUFFIX => m + 1,
        Some(_) => 0,
    }
}

/// Parses `(timestamp_ms, collision_suffix)` from `orphans-<cluster>-<ts>[-NN].yaml`.
fn parse_orphan_filename_order(name: &str) -> Option<(i64, u8)> {
    let stem = name.strip_prefix("orphans-")?.strip_suffix(".yaml")?;
    let (prefix, last) = stem.rsplit_once('-')?;
    if last.is_empty() || !last.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }

    // Treat a 2-digit trailing segment (`01`..=`99`) as a collision suffix whenever preceded by a
    // numeric timestamp segment (supporting both full epoch-ms and shorter synthetic timestamps).
    if last.len() == 2
        && let Some((cluster_part, prev)) = prefix.rsplit_once('-')
        && !cluster_part.is_empty()
        && !prev.is_empty()
        && prev.bytes().all(|b| b.is_ascii_digit())
        && let (Ok(ts), Ok(seq)) = (prev.parse::<i64>(), last.parse::<u8>())
        && (1..=MAX_COLLISION_SUFFIX).contains(&seq)
    {
        return Some((ts, seq));
    }

    last.parse::<i64>().ok().map(|ts| (ts, 0))
}

/// Removes the oldest regular non-symlink `orphans-*.yaml` files beyond `max_keep`.
///
/// The newly written `protected_path` is never pruned even if its timestamp is older than
/// pre-existing bundles. Symlinks and non-regular files are always ignored.
fn prune_old_orphan_bundles(backups_dir: &Path, protected_path: &Path, max_keep: usize) {
    let Ok(read_dir) = fs::read_dir(backups_dir) else {
        return;
    };

    let protected_name = protected_path.file_name();
    let mut others: Vec<((i64, u8, i64, String), PathBuf)> = Vec::new();
    let mut has_protected = false;

    for entry in read_dir.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let Some(name_os) = path.file_name() else {
            continue;
        };
        let Some(name) = name_os.to_str() else {
            continue;
        };
        if !name.starts_with("orphans-") || !name.ends_with(".yaml") {
            continue;
        }
        if Some(name_os) == protected_name {
            has_protected = true;
            continue;
        }

        let mtime_ms = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
        let (ts, seq) = parse_orphan_filename_order(name).unwrap_or((mtime_ms, 0));
        others.push(((ts, seq, mtime_ms, name.to_owned()), path));
    }

    let keep_others = if has_protected {
        max_keep.saturating_sub(1)
    } else {
        max_keep
    };
    if others.len() <= keep_others {
        return;
    }

    others.sort_by(|a, b| a.0.cmp(&b.0));
    let remove_count = others.len() - keep_others;
    for (_, path) in others.into_iter().take(remove_count) {
        drop(fs::remove_file(path));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_bundle_with_exact_content_permissions_and_collision_suffixes() {
        let tmp = tempfile::tempdir().unwrap();
        let backups_dir = tmp.path().join("backups");
        let yaml = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: stale-cm\n";
        let ts = 1_760_000_000_123_i64;

        let first = write_orphan_backup_bundle(&backups_dir, "prod.eu-1_a", yaml, ts).unwrap();
        assert_eq!(
            first.file_name().and_then(|s| s.to_str()),
            Some("orphans-prod.eu-1_a-1760000000123.yaml")
        );
        assert_eq!(fs::read_to_string(&first).unwrap(), yaml);

        let second =
            write_orphan_backup_bundle(&backups_dir, "prod.eu-1_a", "second: true\n", ts).unwrap();
        assert_eq!(
            second.file_name().and_then(|s| s.to_str()),
            Some("orphans-prod.eu-1_a-1760000000123-01.yaml")
        );
        assert_eq!(fs::read_to_string(&second).unwrap(), "second: true\n");

        let third =
            write_orphan_backup_bundle(&backups_dir, "prod.eu-1_a", "third: true\n", ts).unwrap();
        assert_eq!(
            third.file_name().and_then(|s| s.to_str()),
            Some("orphans-prod.eu-1_a-1760000000123-02.yaml")
        );
        assert_eq!(fs::read_to_string(&third).unwrap(), "third: true\n");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::symlink_metadata(&backups_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700, "backups dir must be 0700");

            for path in [&first, &second, &third] {
                let file_mode = fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777;
                assert_eq!(file_mode, 0o600, "backup bundle must be 0600");
            }
        }
    }

    #[test]
    fn sanitizes_path_traversal_and_empty_cluster_ids() {
        let tmp = tempfile::tempdir().unwrap();
        let backups_dir = tmp.path().join("backups");
        let canonical_dir = {
            fs::create_dir_all(&backups_dir).unwrap();
            fs::canonicalize(&backups_dir).unwrap()
        };

        let traversal =
            write_orphan_backup_bundle(&backups_dir, "../../etc/passwd", "a: 1\n", 100).unwrap();
        assert_eq!(traversal.parent(), Some(canonical_dir.as_path()));
        let traversal_name = traversal.file_name().and_then(|s| s.to_str()).unwrap();
        assert_eq!(traversal_name, "orphans-etc-passwd-100.yaml");
        assert!(!traversal_name.contains(".."));
        assert!(!traversal_name.contains('/'));
        assert!(!traversal_name.contains('\\'));

        let fallback =
            write_orphan_backup_bundle(&backups_dir, "///...///", "b: 2\n", 101).unwrap();
        assert_eq!(fallback.parent(), Some(canonical_dir.as_path()));
        assert_eq!(
            fallback.file_name().and_then(|s| s.to_str()),
            Some("orphans-cluster-101.yaml")
        );

        let win_traversal =
            write_orphan_backup_bundle(&backups_dir, r"..\Windows\System32", "c: 3\n", 102)
                .unwrap();
        assert_eq!(win_traversal.parent(), Some(canonical_dir.as_path()));
        assert_eq!(
            win_traversal.file_name().and_then(|s| s.to_str()),
            Some("orphans-Windows-System32-102.yaml")
        );
    }

    #[test]
    fn sanitize_cluster_id_bounds_length_and_charset() {
        let long_id = format!("{}..{}", "a".repeat(50), "b".repeat(50));
        let sanitized = sanitize_cluster_id(&long_id);
        assert!(sanitized.len() <= MAX_CLUSTER_ID_LEN);
        assert!(!sanitized.contains(".."));
        assert!(
            sanitized
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        );
        assert_eq!(sanitize_cluster_id(""), "cluster");
        assert_eq!(sanitize_cluster_id("   "), "cluster");
        assert_eq!(sanitize_cluster_id(".."), "cluster");
        assert_eq!(sanitize_cluster_id("prod/east..1"), "prod-east-1");
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_backups_dir_and_symlink_target() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let real_dir = tmp.path().join("real");
        fs::create_dir_all(&real_dir).unwrap();
        let sym_dir = tmp.path().join("sym-backups");
        symlink(&real_dir, &sym_dir).unwrap();

        let err = write_orphan_backup_bundle(&sym_dir, "prod", "x: 1\n", 1_760_000_000_000)
            .expect_err("symlink backups_dir must be rejected");
        assert!(
            err.to_string().contains("symlink"),
            "unexpected error: {err}"
        );
        assert_eq!(fs::read_dir(&real_dir).unwrap().count(), 0);

        let backups_dir = tmp.path().join("backups");
        fs::create_dir_all(&backups_dir).unwrap();
        let victim = tmp.path().join("victim.yaml");
        fs::write(&victim, "original").unwrap();
        let sym_target = backups_dir.join("orphans-prod-1760000000000.yaml");
        symlink(&victim, &sym_target).unwrap();

        let err =
            write_orphan_backup_bundle(&backups_dir, "prod", "overwritten", 1_760_000_000_000)
                .expect_err("symlink target file must be rejected");
        assert!(
            err.to_string().contains("symlink"),
            "unexpected error: {err}"
        );
        assert_eq!(fs::read_to_string(&victim).unwrap(), "original");
    }

    #[test]
    fn prunes_oldest_bundles_keeping_newest_fifty_and_ignoring_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let backups_dir = tmp.path().join("backups");
        fs::create_dir_all(&backups_dir).unwrap();

        // Unrelated regular file must be left untouched.
        let unrelated = backups_dir.join("notes.txt");
        fs::write(&unrelated, "keep me").unwrap();

        #[cfg(unix)]
        let symlink_entry = {
            let outside = tmp.path().join("outside.yaml");
            fs::write(&outside, "external").unwrap();
            let link = backups_dir.join("orphans-link-1.yaml");
            std::os::unix::fs::symlink(&outside, &link).unwrap();
            (outside, link)
        };

        let base_ts = 1_760_000_000_000_i64;
        for i in 0..55_i64 {
            write_orphan_backup_bundle(&backups_dir, "prod", &format!("seq: {i}\n"), base_ts + i)
                .unwrap();
        }

        let mut remaining_names: Vec<String> = fs::read_dir(&backups_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|e| {
                let meta = fs::symlink_metadata(e.path()).ok()?;
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return None;
                }
                let name = e.file_name().into_string().ok()?;
                (name.starts_with("orphans-") && name.ends_with(".yaml")).then_some(name)
            })
            .collect();
        remaining_names.sort();

        assert_eq!(remaining_names.len(), MAX_ORPHAN_BACKUP_BUNDLES);
        for i in 0..5_i64 {
            let pruned = format!("orphans-prod-{}.yaml", base_ts + i);
            assert!(
                !remaining_names.contains(&pruned),
                "expected old bundle {pruned} to be pruned"
            );
        }
        for i in 5..55_i64 {
            let kept = format!("orphans-prod-{}.yaml", base_ts + i);
            assert!(
                remaining_names.contains(&kept),
                "expected recent bundle {kept} to be kept"
            );
        }
        assert!(unrelated.exists());

        #[cfg(unix)]
        {
            assert!(symlink_entry.0.exists());
            assert!(fs::symlink_metadata(&symlink_entry.1).is_ok());
            assert_eq!(fs::read_to_string(&symlink_entry.0).unwrap(), "external");
        }
    }

    #[test]
    fn prunes_same_millisecond_collision_bundles_by_suffix_order() {
        let tmp = tempfile::tempdir().unwrap();
        let backups_dir = tmp.path().join("backups");
        let ts = 1_760_000_000_999_i64;

        for i in 0..55_u8 {
            write_orphan_backup_bundle(&backups_dir, "prod", &format!("idx: {i}\n"), ts).unwrap();
        }

        let remaining: Vec<String> = fs::read_dir(&backups_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.starts_with("orphans-") && n.ends_with(".yaml"))
            .collect();

        assert_eq!(remaining.len(), MAX_ORPHAN_BACKUP_BUNDLES);
        assert!(
            !remaining.contains(&format!("orphans-prod-{ts}.yaml")),
            "oldest base file should have been pruned"
        );
        for suffix in 1..=4_u8 {
            assert!(
                !remaining.contains(&format!("orphans-prod-{ts}-{suffix:02}.yaml")),
                "oldest suffix -{suffix:02} should have been pruned"
            );
        }
        assert!(
            remaining.contains(&format!("orphans-prod-{ts}-54.yaml")),
            "newest suffix -54 must be kept"
        );
    }

    #[test]
    fn parse_orphan_filename_order_handles_short_and_epoch_timestamps() {
        assert_eq!(
            parse_orphan_filename_order("orphans-prod-1760000000123.yaml"),
            Some((1_760_000_000_123, 0))
        );
        assert_eq!(
            parse_orphan_filename_order("orphans-prod-1760000000123-07.yaml"),
            Some((1_760_000_000_123, 7))
        );
        assert_eq!(
            parse_orphan_filename_order("orphans-dev-1000-01.yaml"),
            Some((1000, 1))
        );
        assert_eq!(
            parse_orphan_filename_order("orphans-dev-0-02.yaml"),
            Some((0, 2))
        );
        assert_eq!(
            parse_orphan_filename_order("orphans-prod-eu-1-420-12.yaml"),
            Some((420, 12))
        );
    }
}

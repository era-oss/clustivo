//! Safe atomic multi-file GitOps export writer (`F-21.6`) with strict relative path
//! validation and symlink refusal.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use clustivo_types::{AppError, SlicedExportResult};

/// Validates a relative output path for sliced GitOps exports, returning normalized path segments.
///
/// Rejects:
/// - empty paths or NUL/control characters
/// - absolute Unix paths (`/etc/passwd`)
/// - backslashes (`\`), UNC paths (`\\server\share`), and Windows drive prefixes (`C:\...`, `C:...`)
/// - traversal or current-dir segments (`.`, `..`)
/// - empty internal segments (`a//b`) or trailing slashes
pub fn validate_relative_slice_path(raw: &str) -> Result<Vec<String>, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::validation("slice export path must not be empty"));
    }
    if trimmed.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
        return Err(AppError::validation(
            "slice export path contains forbidden control characters",
        ));
    }
    if trimmed.contains('\\') {
        return Err(AppError::validation(format!(
            "slice export path `{trimmed}` must not contain backslashes"
        )));
    }
    if trimmed.starts_with('/') {
        return Err(AppError::validation(format!(
            "slice export path `{trimmed}` must be relative"
        )));
    }
    // Reject Windows drive prefixes (e.g. `C:foo`, `C:/foo`, `d:bar`).
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(AppError::validation(format!(
            "slice export path `{trimmed}` must not contain a Windows drive prefix"
        )));
    }

    let mut segments = Vec::new();
    for segment in trimmed.split('/') {
        if segment.is_empty() {
            return Err(AppError::validation(format!(
                "slice export path `{trimmed}` contains an empty path segment"
            )));
        }
        if segment == "." || segment == ".." {
            return Err(AppError::validation(format!(
                "slice export path `{trimmed}` must not contain `.` or `..` segments"
            )));
        }
        if segment.contains(':') {
            return Err(AppError::validation(format!(
                "slice export path `{trimmed}` contains forbidden `:` character"
            )));
        }
        segments.push(segment.to_owned());
    }

    Ok(segments)
}

fn reject_if_symlink(path: &Path) -> Result<(), AppError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(AppError::validation(format!(
            "refusing to traverse or overwrite symlink `{}`",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(AppError::storage(format!(
            "failed inspecting `{}`: {err}",
            path.display()
        ))),
    }
}

#[cfg(unix)]
fn is_likely_secret_filename(filename: &str) -> bool {
    let lower = filename.to_ascii_lowercase();
    lower.contains("secret")
}

/// Writes sliced GitOps YAML documents into `output_dir` atomically.
///
/// Refuses symlinks at `output_dir`, any intermediate subdirectory, or any target file.
/// Validates every relative path via [`validate_relative_slice_path`]. On Unix, writes files
/// containing `"secret"` in their filename with mode `0o600` and other manifests with `0o644`.
pub fn write_sliced_gitops_directory(
    output_dir: &Path,
    files: &[(String, String)],
    overwrite: bool,
) -> Result<SlicedExportResult, AppError> {
    if output_dir.as_os_str().is_empty() {
        return Err(AppError::validation(
            "slice export output directory must not be empty",
        ));
    }

    reject_if_symlink(output_dir)?;
    fs::create_dir_all(output_dir).map_err(|err| {
        AppError::storage(format!(
            "failed creating export directory `{}`: {err}",
            output_dir.display()
        ))
    })?;

    let mut files_written = 0usize;
    let mut documents_skipped = 0usize;
    let mut written_paths = Vec::new();

    for (rel_path, content) in files {
        let segments = validate_relative_slice_path(rel_path)?;
        let Some((file_name, parent_segments)) = segments.split_last() else {
            continue;
        };

        let mut cur_dir = PathBuf::from(output_dir);
        for seg in parent_segments {
            cur_dir.push(seg);
            reject_if_symlink(&cur_dir)?;
            if !cur_dir.exists() {
                fs::create_dir(&cur_dir).map_err(|err| {
                    AppError::storage(format!(
                        "failed creating export subdirectory `{}`: {err}",
                        cur_dir.display()
                    ))
                })?;
            } else if !cur_dir.is_dir() {
                return Err(AppError::validation(format!(
                    "export parent path `{}` exists and is not a directory",
                    cur_dir.display()
                )));
            }
        }

        let target = cur_dir.join(file_name);
        reject_if_symlink(&target)?;

        if target.exists() && !overwrite {
            documents_skipped += 1;
            continue;
        }

        let mut tmp = tempfile::NamedTempFile::new_in(&cur_dir).map_err(|err| {
            AppError::storage(format!(
                "failed creating temp file in `{}`: {err}",
                cur_dir.display()
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if is_likely_secret_filename(file_name) {
                0o600
            } else {
                0o644
            };
            tmp.as_file()
                .set_permissions(fs::Permissions::from_mode(mode))
                .map_err(|err| {
                    AppError::storage(format!("failed setting permissions on temp file: {err}"))
                })?;
        }
        tmp.write_all(content.as_bytes()).map_err(|err| {
            AppError::storage(format!(
                "failed writing export temp file for `{}`: {err}",
                target.display()
            ))
        })?;
        tmp.as_file()
            .sync_all()
            .map_err(|err| AppError::storage(format!("failed syncing export temp file: {err}")))?;
        tmp.persist(&target).map_err(|err| {
            AppError::storage(format!(
                "failed atomically replacing `{}`: {err}",
                target.display()
            ))
        })?;

        files_written += 1;
        written_paths.push(target.to_string_lossy().into_owned());
    }

    Ok(SlicedExportResult {
        output_dir: output_dir.to_string_lossy().into_owned(),
        files_written,
        documents_skipped,
        written_paths,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal_absolute_and_windows_drive_paths() {
        for bad in [
            "",
            "   ",
            "/etc/passwd",
            "../secret.yaml",
            "ns/../../escape.yaml",
            "./deploy.yaml",
            "ns/./deploy.yaml",
            "C:\\Windows\\System32\\foo.yaml",
            "C:/Windows/foo.yaml",
            "d:relative.yaml",
            "\\\\server\\share\\file.yaml",
            "ns//double-slash.yaml",
            "ns/",
            "bad\0name.yaml",
            "ns/a:b.yaml",
        ] {
            let res = validate_relative_slice_path(bad);
            assert!(res.is_err(), "expected rejection for `{bad}`, got {res:?}");
        }

        assert_eq!(
            validate_relative_slice_path("prod/deployment-api.yaml").unwrap(),
            vec!["prod", "deployment-api.yaml"]
        );
    }

    #[test]
    fn writes_files_atomically_and_respects_overwrite_flag() {
        let dir = tempfile::tempdir().unwrap();
        let files = vec![
            (
                "ns-a/deploy.yaml".to_owned(),
                "kind: Deployment\n".to_owned(),
            ),
            (
                "ns-a/secret-db.yaml".to_owned(),
                "kind: Secret\n".to_owned(),
            ),
        ];

        let first = write_sliced_gitops_directory(dir.path(), &files, false).unwrap();
        assert_eq!(first.files_written, 2);
        assert_eq!(first.documents_skipped, 0);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let secret_mode = fs::metadata(dir.path().join("ns-a/secret-db.yaml"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let deploy_mode = fs::metadata(dir.path().join("ns-a/deploy.yaml"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(secret_mode, 0o600);
            assert_eq!(deploy_mode, 0o644);
        }

        let second = write_sliced_gitops_directory(dir.path(), &files, false).unwrap();
        assert_eq!(second.files_written, 0);
        assert_eq!(second.documents_skipped, 2);

        let third = write_sliced_gitops_directory(dir.path(), &files, true).unwrap();
        assert_eq!(third.files_written, 2);
        assert_eq!(third.documents_skipped, 0);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_target_and_parent() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let outside_file = outside.path().join("target.yaml");
        fs::write(&outside_file, "original").unwrap();

        let link_file = dir.path().join("evil.yaml");
        symlink(&outside_file, &link_file).unwrap();

        let err = write_sliced_gitops_directory(
            dir.path(),
            &[("evil.yaml".to_owned(), "pwned".to_owned())],
            true,
        )
        .unwrap_err();
        assert!(err.message.contains("symlink"));
        assert_eq!(fs::read_to_string(&outside_file).unwrap(), "original");

        let link_dir = dir.path().join("linked-dir");
        symlink(outside.path(), &link_dir).unwrap();
        let err = write_sliced_gitops_directory(
            dir.path(),
            &[("linked-dir/new.yaml".to_owned(), "pwned".to_owned())],
            true,
        )
        .unwrap_err();
        assert!(err.message.contains("symlink"));
    }
}

//! Cross-platform OS utilities:
//! - System clipboard (`pbcopy`, `wl-copy`/`xclip`/`xsel`, `clip.exe`) with Secret auto-clear
//!   and an in-memory mock backend for headless tests
//! - Safe external URL browser opener (strict `http://` / `https://` validation, zero shell injection)
//! - Atomic export file writer (`NamedTempFile` + `sync_all` + `persist`)

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clustivo_types::{AppError, ErrorKind};

use crate::process::std_command_no_window;

/// Abstraction over the system clipboard so headless tests never touch OS display servers.
pub trait ClipboardBackend: Send + Sync {
    fn copy_text(&self, text: &str) -> Result<(), AppError>;
    fn clear(&self) -> Result<(), AppError> {
        self.copy_text("")
    }
}

/// Thread-safe in-memory clipboard backend for deterministic unit and GUI smoke tests.
#[derive(Debug, Default)]
pub struct InMemoryClipboard {
    content: Mutex<String>,
}

impl InMemoryClipboard {
    #[must_use]
    pub fn current_text(&self) -> String {
        self.content
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

impl ClipboardBackend for InMemoryClipboard {
    fn copy_text(&self, text: &str) -> Result<(), AppError> {
        let mut guard = self
            .content
            .lock()
            .map_err(|_| AppError::internal("in-memory clipboard mutex poisoned"))?;
        *guard = text.to_owned();
        Ok(())
    }
}

/// Native OS clipboard backend backed by standard OS CLI tools via `std_command_no_window`.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsClipboardBackend;

impl ClipboardBackend for OsClipboardBackend {
    fn copy_text(&self, text: &str) -> Result<(), AppError> {
        copy_to_clipboard(text)
    }
}

/// Writes `text` to the host OS clipboard using lightweight standard OS tools without heavy
/// C/X11 native dependencies (`pbcopy`, `wl-copy`/`xclip`/`xsel`, or `clip.exe`).
pub fn copy_to_clipboard(text: &str) -> Result<(), AppError> {
    #[cfg(target_os = "macos")]
    {
        run_clipboard_cmd("pbcopy", &[], text)
    }

    #[cfg(target_os = "windows")]
    {
        run_clipboard_cmd("clip.exe", &[], text)
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let candidates: [(&str, &[&str]); 3] = [
            ("wl-copy", &[]),
            ("xclip", &["-selection", "clipboard"]),
            ("xsel", &["--clipboard", "--input"]),
        ];
        let mut last_err = None;
        for (prog, args) in candidates {
            if which::which(prog).is_ok() {
                match run_clipboard_cmd(prog, args, text) {
                    Ok(()) => return Ok(()),
                    Err(err) => last_err = Some(err),
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            AppError::unsupported(
                "no clipboard utility found (install wl-copy, xclip, or xsel on Linux)",
            )
        }))
    }
}

fn run_clipboard_cmd(program: &str, args: &[&str], text: &str) -> Result<(), AppError> {
    let mut child = std_command_no_window(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            AppError::internal(format!("failed spawning clipboard tool {program}: {e}"))
        })?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(text.as_bytes())
            .map_err(|e| AppError::internal(format!("failed writing to {program} stdin: {e}")))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| AppError::internal(format!("failed waiting on {program}: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(AppError::internal(format!(
            "clipboard tool {program} exited with {}: {stderr}",
            output.status
        )));
    }
    Ok(())
}

/// Copies a sensitive value (e.g. Kubernetes Secret) via `backend` and schedules an asynchronous
/// clipboard clear after `clear_after` on the active Tokio runtime.
pub fn copy_with_auto_clear_using(
    backend: Arc<dyn ClipboardBackend>,
    text: &str,
    clear_after: Duration,
) -> Result<tokio::task::JoinHandle<()>, AppError> {
    backend.copy_text(text)?;
    let handle = tokio::spawn(async move {
        tokio::time::sleep(clear_after).await;
        if let Err(err) = backend.clear() {
            tracing::debug!("clipboard auto-clear failed: {err}");
        }
    });
    Ok(handle)
}

/// Copies `text` to the OS clipboard and clears it automatically after `clear_after`
/// (intended for decoded Kubernetes Secret values).
pub fn copy_to_clipboard_with_auto_clear(
    text: &str,
    clear_after: Duration,
) -> Result<tokio::task::JoinHandle<()>, AppError> {
    copy_with_auto_clear_using(Arc::new(OsClipboardBackend), text, clear_after)
}

/// Strictly validates that `raw_url` is a safe `http://` or `https://` URL before invoking any OS
/// browser launcher, blocking scheme smuggling (`file://`, `javascript:`), option flags (`-...`),
/// and control/shell characters.
pub fn validate_external_url(raw_url: &str) -> Result<String, AppError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(AppError::validation("external URL must not be empty"));
    }
    if trimmed.starts_with('-') {
        return Err(AppError::validation("external URL must not start with '-'"));
    }
    let lower = trimmed.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("http://") {
        r
    } else if let Some(r) = lower.strip_prefix("https://") {
        r
    } else {
        return Err(AppError::new(
            ErrorKind::Validation,
            "only http:// and https:// URLs may be opened externally",
        ));
    };

    if rest.is_empty() || rest.starts_with('/') {
        return Err(AppError::validation("external URL is missing a host"));
    }

    for ch in trimmed.chars() {
        if ch.is_control()
            || ch.is_whitespace()
            || matches!(ch, '"' | '\'' | '`' | '<' | '>' | '\\' | '|' | ';' | '\0')
        {
            return Err(AppError::validation(format!(
                "external URL contains disallowed character: {ch:?}"
            )));
        }
    }

    Ok(trimmed.to_owned())
}

/// Validates `raw_url` (`http://` or `https://` only) and opens it in the default OS web browser.
pub fn open_external_url(raw_url: &str) -> Result<(), AppError> {
    let safe_url = validate_external_url(raw_url)?;

    #[cfg(target_os = "macos")]
    let status = std_command_no_window("open")
        .args(["--", &safe_url])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| AppError::internal(format!("failed launching browser via open: {e}")))?;

    #[cfg(target_os = "windows")]
    let status = std_command_no_window("rundll32.exe")
        .args(["url.dll,FileProtocolHandler", &safe_url])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| AppError::internal(format!("failed launching browser via rundll32: {e}")))?;

    #[cfg(all(unix, not(target_os = "macos")))]
    let status = std_command_no_window("xdg-open")
        .arg(&safe_url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| AppError::internal(format!("failed launching browser via xdg-open: {e}")))?;

    let _ = status;
    Ok(())
}

/// Atomically writes exported bytes (YAML, CSV, JSON, SARIF, PNG, PDF, logs) via a sibling
/// temporary file + `sync_all` + rename so partial exports are never left on disk.
pub fn write_export_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), AppError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| AppError::storage(format!("failed creating export directory: {e}")))?;

    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| AppError::storage(format!("failed creating temp export file: {e}")))?;
    tmp.write_all(bytes)
        .map_err(|e| AppError::storage(format!("failed writing temp export file: {e}")))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| AppError::storage(format!("failed syncing temp export file: {e}")))?;
    tmp.persist(path).map_err(|e| {
        AppError::storage(format!(
            "failed atomically replacing export file {}: {e}",
            path.display()
        ))
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_http_and_https_urls_and_blocks_injection() {
        assert_eq!(
            validate_external_url("http://127.0.0.1:8080/healthz?a=1&b=2").unwrap(),
            "http://127.0.0.1:8080/healthz?a=1&b=2"
        );
        assert_eq!(
            validate_external_url("  https://grafana.internal/d/abc#panel-2  ").unwrap(),
            "https://grafana.internal/d/abc#panel-2"
        );

        for bad in [
            "",
            "   ",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "ftp://example.com",
            "-a Safari https://example.com",
            "https://example.com/foo bar",
            "https://example.com/a;rm -rf /",
            "https://example.com/a\nhttps://evil.test",
            "https://example.com/`whoami`",
            "https://",
        ] {
            assert!(
                validate_external_url(bad).is_err(),
                "expected URL to be rejected: {bad:?}"
            );
        }
    }

    #[test]
    fn in_memory_clipboard_supports_auto_clear() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            let clipboard = Arc::new(InMemoryClipboard::default());
            let handle = copy_with_auto_clear_using(
                clipboard.clone(),
                "super-secret-token",
                Duration::from_millis(15),
            )
            .unwrap();
            assert_eq!(clipboard.current_text(), "super-secret-token");
            handle.await.unwrap();
            assert_eq!(clipboard.current_text(), "");
        });
    }

    #[test]
    fn write_export_file_atomic_creates_parents_and_replaces_target() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp
            .path()
            .join("exports")
            .join("nested")
            .join("report.json");
        write_export_file_atomic(&target, br#"{"v":1}"#).unwrap();
        assert_eq!(fs::read(&target).unwrap(), br#"{"v":1}"#);

        write_export_file_atomic(&target, br#"{"v":2}"#).unwrap();
        assert_eq!(fs::read(&target).unwrap(), br#"{"v":2}"#);
    }
}

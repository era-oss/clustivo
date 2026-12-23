//! Cross-platform OS utilities:
//! - System clipboard (`pbcopy`, `wl-copy`/`xclip`/`xsel`, `clip.exe`) with Secret auto-clear
//!   and an in-memory mock backend for headless tests
//! - Safe external URL browser opener (strict `http://` / `https://` validation, zero shell injection)
//! - Atomic export file writer (`NamedTempFile` + `sync_all` + `persist`)

use std::fs;
use std::future::{Future, poll_fn};
use std::io::Write;
use std::path::Path;
use std::pin::pin;
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant};

use clustivo_types::{AppError, ErrorKind};
use tokio_util::sync::CancellationToken;

use crate::process::std_command_no_window;

/// Upper bound for a clipboard CLI command (`pbcopy`, `wl-copy`, `xclip`, `xsel`, `clip.exe`)
/// to exit after stdin closes before being terminated.
const CLIPBOARD_CMD_TIMEOUT: Duration = Duration::from_secs(2);

static OS_CLIPBOARD_GEN: AtomicU64 = AtomicU64::new(0);
static OS_CLIPBOARD_CANCEL: Mutex<Option<CancellationToken>> = Mutex::new(None);

/// Races a future against a [`CancellationToken`] without requiring `tokio/macros`.
async fn race_cancel<F: Future>(cancel: &CancellationToken, fut: F) -> Option<F::Output> {
    let mut cancelled = pin!(cancel.cancelled());
    let mut fut = pin!(fut);
    poll_fn(|cx| {
        if cancelled.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        fut.as_mut().poll(cx).map(Some)
    })
    .await
}

/// Returns the current monotonic OS clipboard copy generation.
#[must_use]
pub fn current_clipboard_generation() -> u64 {
    OS_CLIPBOARD_GEN.load(Ordering::Acquire)
}

/// Advances the OS clipboard copy generation and cancels any pending auto-clear timer.
pub fn bump_clipboard_generation() -> u64 {
    let next = OS_CLIPBOARD_GEN.fetch_add(1, Ordering::AcqRel) + 1;
    if let Ok(mut guard) = OS_CLIPBOARD_CANCEL.lock()
        && let Some(prev) = guard.take()
    {
        prev.cancel();
    }
    next
}

/// Abstraction over the system clipboard so headless tests never touch OS display servers.
pub trait ClipboardBackend: Send + Sync {
    fn copy_text(&self, text: &str) -> Result<(), AppError>;
    fn clear(&self) -> Result<(), AppError> {
        self.copy_text("")
    }

    /// Returns the monotonic copy generation for this backend so stale auto-clear timers
    /// never overwrite newer clipboard contents.
    fn current_generation(&self) -> u64 {
        current_clipboard_generation()
    }

    /// Registers a fresh auto-clear timer generation and cancellation token, cancelling any
    /// previously scheduled timer on this backend.
    fn register_auto_clear_timer(&self) -> (u64, CancellationToken) {
        let next = OS_CLIPBOARD_GEN.fetch_add(1, Ordering::AcqRel) + 1;
        let token = CancellationToken::new();
        if let Ok(mut guard) = OS_CLIPBOARD_CANCEL.lock()
            && let Some(prev) = guard.replace(token.clone())
        {
            prev.cancel();
        }
        (next, token)
    }
}

/// Thread-safe in-memory clipboard backend for deterministic unit and GUI smoke tests.
#[derive(Debug, Default)]
pub struct InMemoryClipboard {
    content: Mutex<String>,
    generation: AtomicU64,
    auto_clear_cancel: Mutex<Option<CancellationToken>>,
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
        drop(guard);
        self.generation.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut cancel_guard) = self.auto_clear_cancel.lock()
            && let Some(prev) = cancel_guard.take()
        {
            prev.cancel();
        }
        Ok(())
    }

    fn clear(&self) -> Result<(), AppError> {
        let mut guard = self
            .content
            .lock()
            .map_err(|_| AppError::internal("in-memory clipboard mutex poisoned"))?;
        guard.clear();
        Ok(())
    }

    fn current_generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    fn register_auto_clear_timer(&self) -> (u64, CancellationToken) {
        let next = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        let token = CancellationToken::new();
        if let Ok(mut cancel_guard) = self.auto_clear_cancel.lock()
            && let Some(prev) = cancel_guard.replace(token.clone())
        {
            prev.cancel();
        }
        (next, token)
    }
}

/// Native OS clipboard backend backed by standard OS CLI tools via `std_command_no_window`.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsClipboardBackend;

impl ClipboardBackend for OsClipboardBackend {
    fn copy_text(&self, text: &str) -> Result<(), AppError> {
        copy_to_clipboard(text)
    }

    fn clear(&self) -> Result<(), AppError> {
        copy_to_clipboard_raw("")
    }
}

/// Writes `text` to the host OS clipboard using lightweight standard OS tools without heavy
/// C/X11 native dependencies (`pbcopy`, `wl-copy`/`xclip`/`xsel`, or `clip.exe`).
///
/// Advances the monotonic OS clipboard generation so any prior secret auto-clear timer is
/// superseded and cannot overwrite `text`.
pub fn copy_to_clipboard(text: &str) -> Result<(), AppError> {
    let _ = bump_clipboard_generation();
    copy_to_clipboard_raw(text)
}

fn copy_to_clipboard_raw(text: &str) -> Result<(), AppError> {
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
    run_clipboard_cmd_with_timeout(program, args, text, CLIPBOARD_CMD_TIMEOUT)
}

fn run_clipboard_cmd_with_timeout(
    program: &str,
    args: &[&str],
    text: &str,
    timeout: Duration,
) -> Result<(), AppError> {
    // Never pipe stderr for clipboard tools: on Linux X11/Wayland, `xclip` and `wl-copy` fork
    // a background daemon to serve the selection that inherits open FDs; a piped stderr would
    // never reach EOF and would hang `wait_with_output()` indefinitely (`CONC-07`).
    let mut cmd = std_command_no_window(program);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(target_os = "macos")]
    {
        // Finder/Spotlight-launched macOS `.app` bundles omit LANG/LC_ALL, causing `pbcopy` to
        // interpret UTF-8 stdin as MacRoman (corrupting Vietnamese and symbols like `›` -> `‚Ä∫`).
        cmd.env("LANG", "en_US.UTF-8")
            .env("LC_ALL", "en_US.UTF-8")
            .env("LC_CTYPE", "UTF-8");
    }
    let mut child = cmd.spawn().map_err(|e| {
        AppError::internal(format!("failed spawning clipboard tool {program}: {e}"))
    })?;

    if let Some(mut stdin) = child.stdin.take() {
        let write_res = stdin.write_all(text.as_bytes());
        drop(stdin);
        if let Err(e) = write_res {
            drop(child.kill());
            drop(child.wait());
            return Err(AppError::internal(format!(
                "failed writing to {program} stdin: {e}"
            )));
        }
    }

    let status = wait_child_bounded(&mut child, program, timeout)?;
    if !status.success() {
        return Err(AppError::internal(format!(
            "clipboard tool {program} exited with {status}"
        )));
    }
    Ok(())
}

fn wait_child_bounded(
    child: &mut Child,
    program: &str,
    timeout: Duration,
) -> Result<std::process::ExitStatus, AppError> {
    let deadline = Instant::now() + timeout;
    let mut poll_step = Duration::from_millis(1);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    drop(child.kill());
                    drop(child.wait());
                    return Err(AppError::internal(format!(
                        "clipboard tool {program} timed out after {}ms",
                        timeout.as_millis()
                    )));
                }
                let remaining = deadline.saturating_duration_since(now);
                std::thread::park_timeout(poll_step.min(remaining));
                poll_step = (poll_step * 2).min(Duration::from_millis(10));
            }
            Err(e) => {
                drop(child.kill());
                drop(child.wait());
                return Err(AppError::internal(format!(
                    "failed waiting on {program}: {e}"
                )));
            }
        }
    }
}

/// Copies a sensitive value (e.g. Kubernetes Secret) via `backend` and schedules an asynchronous
/// clipboard clear after `clear_after` on the active Tokio runtime.
///
/// Any subsequent copy on the same backend supersedes and cancels this timer so newer clipboard
/// contents are never wiped (`CONC-07`), and `backend.clear()` executes inside `spawn_blocking`.
pub fn copy_with_auto_clear_using(
    backend: Arc<dyn ClipboardBackend>,
    text: &str,
    clear_after: Duration,
) -> Result<tokio::task::JoinHandle<()>, AppError> {
    backend.copy_text(text)?;
    let (expected_gen, cancel) = backend.register_auto_clear_timer();
    let handle = tokio::spawn(async move {
        if race_cancel(&cancel, tokio::time::sleep(clear_after))
            .await
            .is_none()
        {
            return;
        }
        if cancel.is_cancelled() || backend.current_generation() != expected_gen {
            return;
        }
        let clear_res = tokio::task::spawn_blocking(move || {
            if cancel.is_cancelled() || backend.current_generation() != expected_gen {
                return Ok(());
            }
            backend.clear()
        })
        .await;
        match clear_res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => tracing::debug!("clipboard auto-clear failed: {err}"),
            Err(err) => tracing::debug!("clipboard auto-clear task failed: {err}"),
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
    let child = std_command_no_window("open")
        .args(["--", &safe_url])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| AppError::internal(format!("failed launching browser via open: {e}")))?;

    #[cfg(target_os = "windows")]
    let child = std_command_no_window("rundll32.exe")
        .args(["url.dll,FileProtocolHandler", &safe_url])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| AppError::internal(format!("failed launching browser via rundll32: {e}")))?;

    #[cfg(all(unix, not(target_os = "macos")))]
    let child = std_command_no_window("xdg-open")
        .arg(&safe_url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| AppError::internal(format!("failed launching browser via xdg-open: {e}")))?;

    reap_child_async(child);
    Ok(())
}

/// Validates that `path` is an absolute, existing regular non-symlink file and opens it in the
/// host OS default viewer without invoking a shell or flashing a console window on Windows.
pub fn open_local_file_in_os(path: &Path) -> Result<(), AppError> {
    if !path.is_absolute() || path.to_string_lossy().starts_with('-') {
        return Err(AppError::validation(format!(
            "refusing non-absolute or option-like local file path `{}`",
            path.display()
        )));
    }
    let meta = fs::symlink_metadata(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            AppError::not_found(format!("log file not found at `{}`", path.display()))
        } else {
            AppError::storage(format!(
                "failed inspecting local file `{}`: {e}",
                path.display()
            ))
        }
    })?;
    if meta.file_type().is_symlink() {
        return Err(AppError::validation(format!(
            "refusing to open symlink `{}`",
            path.display()
        )));
    }
    if !meta.file_type().is_file() {
        return Err(AppError::validation(format!(
            "refusing to open non-regular file `{}`",
            path.display()
        )));
    }

    #[cfg(target_os = "macos")]
    let child = std_command_no_window("open")
        .arg("--")
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| AppError::internal(format!("failed opening local file via open: {e}")))?;

    #[cfg(target_os = "windows")]
    let child = std_command_no_window("explorer.exe")
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| {
            AppError::internal(format!("failed opening local file via explorer.exe: {e}"))
        })?;

    #[cfg(all(unix, not(target_os = "macos")))]
    let child = std_command_no_window("xdg-open")
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| AppError::internal(format!("failed opening local file via xdg-open: {e}")))?;

    reap_child_async(child);
    Ok(())
}

fn reap_child_async(mut child: Child) {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        drop(handle.spawn_blocking(move || {
            drop(child.wait());
        }));
    } else {
        drop(
            std::thread::Builder::new()
                .name("clustivo-url-reaper".to_owned())
                .spawn(move || {
                    drop(child.wait());
                }),
        );
    }
}

/// Fills `dest` with cryptographically secure random bytes from the host OS CSPRNG
/// (`/dev/urandom` on Unix, `BCryptGenRandom` with `BCRYPT_USE_SYSTEM_PREFERRED_RNG` on Windows).
///
/// Always fails closed if OS entropy cannot be obtained.
pub fn fill_os_random(dest: &mut [u8]) -> Result<(), AppError> {
    if dest.is_empty() {
        return Ok(());
    }

    #[cfg(unix)]
    {
        use std::io::Read;
        let mut file = fs::File::open("/dev/urandom").map_err(|e| {
            AppError::internal(format!("failed opening /dev/urandom for OS CSPRNG: {e}"))
        })?;
        file.read_exact(dest).map_err(|e| {
            AppError::internal(format!(
                "failed reading OS CSPRNG bytes from /dev/urandom: {e}"
            ))
        })?;
        Ok(())
    }

    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::STATUS_SUCCESS;
        use windows_sys::Win32::Security::Cryptography::{
            BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
        };

        // Chunk to 1 MiB so every call fits cleanly in u32 on both 32-bit and 64-bit targets.
        for chunk in dest.chunks_mut(1024 * 1024) {
            let chunk_len = u32::try_from(chunk.len())
                .map_err(|_| AppError::internal("OS CSPRNG chunk length exceeded u32::MAX"))?;
            // SAFETY: `chunk` is a valid writable byte slice of length `chunk_len`, and a null
            // algorithm handle is required when `BCRYPT_USE_SYSTEM_PREFERRED_RNG` is specified.
            let status = unsafe {
                BCryptGenRandom(
                    std::ptr::null_mut(),
                    chunk.as_mut_ptr(),
                    chunk_len,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                )
            };
            if status != STATUS_SUCCESS {
                return Err(AppError::internal(format!(
                    "BCryptGenRandom failed with NTSTATUS 0x{:08x}",
                    status.cast_unsigned()
                )));
            }
        }
        Ok(())
    }

    #[cfg(not(any(unix, windows)))]
    {
        Err(AppError::unsupported(
            "OS CSPRNG is not supported on this target platform",
        ))
    }
}

/// Atomically writes exported bytes (YAML, CSV, JSON, SARIF, PNG, PDF, logs) via a sibling
/// temporary file + `sync_all` + rename so partial exports are never left on disk.
///
/// Refuses symlink targets and symlinked parent directories (`F-16.3`).
pub fn write_export_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), AppError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(AppError::validation(format!(
                "refusing to overwrite symlink export target `{}`",
                path.display()
            )));
        }
        if !meta.file_type().is_file() {
            return Err(AppError::validation(format!(
                "refusing to overwrite non-regular export target `{}`",
                path.display()
            )));
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if let Ok(pmeta) = fs::symlink_metadata(parent)
        && pmeta.file_type().is_symlink()
    {
        return Err(AppError::validation(format!(
            "refusing symlink export directory `{}`",
            parent.display()
        )));
    }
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

/// Safely decompresses a gzip byte slice up to `max_bytes` (zip-bomb guarded).
pub fn gunzip_bounded(compressed: &[u8], max_bytes: usize) -> Result<Vec<u8>, AppError> {
    use std::io::Read as _;
    let decoder = flate2::read::GzDecoder::new(compressed);
    let mut limited = decoder.take((max_bytes as u64).saturating_add(1));
    let mut out = Vec::new();
    limited
        .read_to_end(&mut out)
        .map_err(|e| AppError::new(ErrorKind::Validation, format!("invalid gzip payload: {e}")))?;
    if out.len() > max_bytes {
        return Err(AppError::new(
            ErrorKind::Validation,
            format!("gzip payload exceeds maximum allowed size of {max_bytes} bytes"),
        ));
    }
    Ok(out)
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
    fn clipboard_auto_clear_cancels_stale_timer_on_newer_copy() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            let clipboard = Arc::new(InMemoryClipboard::default());
            let first_handle =
                copy_with_auto_clear_using(clipboard.clone(), "secret-a", Duration::from_secs(30))
                    .unwrap();
            assert_eq!(clipboard.current_text(), "secret-a");

            // A newer plain copy supersedes and cancels the first timer immediately.
            clipboard.copy_text("newer-plain-text").unwrap();
            tokio::time::timeout(Duration::from_secs(1), first_handle)
                .await
                .expect("stale timer should exit promptly on cancellation")
                .unwrap();
            assert_eq!(clipboard.current_text(), "newer-plain-text");

            // A newer auto-clear copy supersedes an earlier auto-clear timer and clears only at its own expiry.
            let second_handle =
                copy_with_auto_clear_using(clipboard.clone(), "secret-b", Duration::from_secs(30))
                    .unwrap();
            let third_handle = copy_with_auto_clear_using(
                clipboard.clone(),
                "secret-c",
                Duration::from_millis(20),
            )
            .unwrap();
            tokio::time::timeout(Duration::from_secs(1), second_handle)
                .await
                .expect("superseded auto-clear timer must exit promptly")
                .unwrap();
            assert_eq!(clipboard.current_text(), "secret-c");

            tokio::time::timeout(Duration::from_secs(1), third_handle)
                .await
                .expect("latest auto-clear timer must complete")
                .unwrap();
            assert_eq!(clipboard.current_text(), "");
        });
    }

    #[cfg(unix)]
    #[test]
    fn clipboard_cmd_does_not_hang_when_grandchild_keeps_fds_open() {
        let started = Instant::now();
        // Simulate xclip / wl-copy forking a long-lived background daemon that inherits
        // open stdout/stderr FDs while the parent exits 0 immediately.
        run_clipboard_cmd(
            "/bin/sh",
            &["-c", "cat >/dev/null; (sleep 10) & exit 0"],
            "copied-payload",
        )
        .expect("clipboard cmd must succeed promptly even with background grandchild");
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "clipboard command hung for {:?}",
            started.elapsed()
        );
    }

    #[cfg(unix)]
    #[test]
    fn clipboard_cmd_kills_hung_process_on_timeout() {
        let started = Instant::now();
        let err = run_clipboard_cmd_with_timeout(
            "/bin/sh",
            &["-c", "sleep 10"],
            "payload",
            Duration::from_millis(60),
        )
        .expect_err("hung clipboard tool should time out");
        assert!(err.message.contains("timed out"));
        assert!(started.elapsed() < Duration::from_secs(1));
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

    #[test]
    fn open_local_file_rejects_relative_and_option_like_paths() {
        let err = open_local_file_in_os(Path::new("-evil.log"))
            .expect_err("leading dash relative path must be rejected");
        assert!(err.message.contains("non-absolute"));

        let err2 = open_local_file_in_os(Path::new("relative/report.log"))
            .expect_err("relative path must be rejected");
        assert!(err2.message.contains("non-absolute"));
    }

    #[cfg(unix)]
    #[test]
    fn write_export_file_atomic_refuses_symlink_target_and_parent() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let victim = tmp.path().join("victim.txt");
        fs::write(&victim, b"original").unwrap();

        let sym_target = tmp.path().join("export-link.txt");
        symlink(&victim, &sym_target).unwrap();
        let err = write_export_file_atomic(&sym_target, b"overwritten")
            .expect_err("symlink export target must be refused");
        assert!(err.message.contains("symlink"));
        assert_eq!(fs::read(&victim).unwrap(), b"original");

        let real_dir = tmp.path().join("real-dir");
        fs::create_dir_all(&real_dir).unwrap();
        let sym_dir = tmp.path().join("sym-dir");
        symlink(&real_dir, &sym_dir).unwrap();
        let err_dir = write_export_file_atomic(&sym_dir.join("out.txt"), b"data")
            .expect_err("symlink parent directory must be refused");
        assert!(err_dir.message.contains("symlink"));
    }

    #[test]
    fn fill_os_random_produces_nonzero_unique_outputs() {
        let mut empty = [];
        fill_os_random(&mut empty).unwrap();

        let mut buf_a = [0_u8; 32];
        let mut buf_b = [0_u8; 32];
        fill_os_random(&mut buf_a).unwrap();
        fill_os_random(&mut buf_b).unwrap();

        assert!(
            buf_a.iter().any(|&b| b != 0),
            "CSPRNG output must be non-zero"
        );
        assert!(
            buf_b.iter().any(|&b| b != 0),
            "CSPRNG output must be non-zero"
        );
        assert_ne!(
            buf_a, buf_b,
            "consecutive 32-byte CSPRNG outputs must be unique"
        );
    }

    #[test]
    fn open_local_file_in_os_rejects_missing_dir_and_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("does-not-exist.log");
        let err = open_local_file_in_os(&missing).unwrap_err();
        assert_eq!(err.kind, ErrorKind::NotFound);

        let dir_err = open_local_file_in_os(tmp.path()).unwrap_err();
        assert_eq!(dir_err.kind, ErrorKind::Validation);

        #[cfg(unix)]
        {
            let target = tmp.path().join("real.log");
            fs::write(&target, b"hello").unwrap();
            let link = tmp.path().join("link.log");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let link_err = open_local_file_in_os(&link).unwrap_err();
            assert_eq!(link_err.kind, ErrorKind::Validation);
        }
    }
}

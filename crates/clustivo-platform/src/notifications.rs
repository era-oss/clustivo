//! Zero-dependency OS desktop notification helper (`F-22.4`) with quiet-hours evaluation.

use clustivo_types::AppError;

const MAX_TITLE_CHARS: usize = 120;
const MAX_BODY_CHARS: usize = 500;

/// Returns `true` when `hour_utc` (0..=23) falls inside the half-open quiet-hours window
/// `[start, end)`. Handles overnight wrap-around windows such as `22 -> 7`.
///
/// Returns `false` when either bound is `None`, when `start == end`, or when any hour is `>= 24`.
#[must_use]
pub fn is_within_quiet_hours(hour_utc: u8, start: Option<u8>, end: Option<u8>) -> bool {
    let (Some(start), Some(end)) = (start, end) else {
        return false;
    };
    if hour_utc >= 24 || start >= 24 || end >= 24 || start == end {
        return false;
    }
    if start < end {
        hour_utc >= start && hour_utc < end
    } else {
        // Overnight wrap, e.g. 22 -> 7 matches 22, 23, 0, 1, ..., 6.
        hour_utc >= start || hour_utc < end
    }
}

fn sanitize_notification_text(raw: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_chars));
    let mut last_space = true;
    for c in raw.chars() {
        let mapped = if matches!(c, '\n' | '\r' | '\t' | ' ') {
            Some(' ')
        } else if c == '\0' || c.is_control() {
            None
        } else {
            Some(c)
        };
        if let Some(ch) = mapped {
            if ch == ' ' {
                if last_space {
                    continue;
                }
                last_space = true;
            } else {
                last_space = false;
            }
            if out.chars().count() >= max_chars {
                break;
            }
            out.push(ch);
        }
    }
    out.trim().to_owned()
}

/// Sends a best-effort native OS desktop notification without adding external crate dependencies.
///
/// - **Linux**: invokes `notify-send` (`Ok(false)` if not installed).
/// - **macOS**: invokes `osascript` passing `title` and `body` strictly via `argv` (never
///   interpolated into AppleScript source).
/// - **Windows**: invokes PowerShell toast notification via [`crate::process::std_command_no_window`]
///   passing `title` and `body` via environment variables.
///
/// Returns `Ok(true)` when the notifier exited successfully, `Ok(false)` when no supported
/// notifier binary is present on the host.
pub fn send_desktop_notification(title: &str, body: &str) -> Result<bool, AppError> {
    let safe_title = sanitize_notification_text(title, MAX_TITLE_CHARS);
    let safe_body = sanitize_notification_text(body, MAX_BODY_CHARS);
    if safe_title.is_empty() && safe_body.is_empty() {
        return Ok(false);
    }

    const NOTIFY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    fn run_notifier_with_timeout(
        cmd: &mut std::process::Command,
        label: &str,
        timeout: std::time::Duration,
    ) -> Result<bool, AppError> {
        use std::process::Stdio;
        let mut child = match cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => child,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => {
                return Err(AppError::internal(format!(
                    "failed invoking {label}: {err}"
                )));
            }
        };
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return Ok(status.success()),
                Ok(None) => {
                    if std::time::Instant::now() >= deadline {
                        drop(child.kill());
                        drop(child.wait());
                        tracing::debug!(notifier = label, "desktop notification timed out");
                        return Ok(false);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
                Err(err) => {
                    drop(child.kill());
                    drop(child.wait());
                    return Err(AppError::internal(format!(
                        "failed waiting for {label}: {err}"
                    )));
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        use crate::process::std_command_no_window;
        let mut cmd = std_command_no_window("notify-send");
        cmd.args(["--", &safe_title, &safe_body]);
        run_notifier_with_timeout(&mut cmd, "notify-send", NOTIFY_TIMEOUT)
    }

    #[cfg(target_os = "macos")]
    {
        use crate::process::std_command_no_window;
        let mut cmd = std_command_no_window("osascript");
        cmd.args([
            "-e",
            "on run argv",
            "-e",
            "display notification (item 2 of argv) with title (item 1 of argv)",
            "-e",
            "end run",
            "--",
            &safe_title,
            &safe_body,
        ]);
        run_notifier_with_timeout(&mut cmd, "osascript", NOTIFY_TIMEOUT)
    }

    #[cfg(target_os = "windows")]
    {
        use crate::process::std_command_no_window;
        const PS_SCRIPT: &str = "\
$ErrorActionPreference = 'Stop'; \
$t = $env:CLUSTIVO_NOTIF_TITLE; \
$b = $env:CLUSTIVO_NOTIF_BODY; \
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null; \
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null; \
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument; \
$escT = [System.Security.SecurityElement]::Escape($t); \
$escB = [System.Security.SecurityElement]::Escape($b); \
$xml.LoadXml(\"<toast><visual><binding template='ToastGeneric'><text>$escT</text><text>$escB</text></binding></visual></toast>\"); \
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml); \
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('Clustivo').Show($toast)";

        let mut cmd = std_command_no_window("powershell.exe");
        cmd.args(["-NoProfile", "-NonInteractive", "-Command", PS_SCRIPT])
            .env("CLUSTIVO_NOTIF_TITLE", &safe_title)
            .env("CLUSTIVO_NOTIF_BODY", &safe_body);
        run_notifier_with_timeout(&mut cmd, "powershell toast notification", NOTIFY_TIMEOUT)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (safe_title, safe_body);
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quiet_hours_handles_same_day_and_overnight_wrap() {
        assert!(!is_within_quiet_hours(12, None, None));
        assert!(!is_within_quiet_hours(12, Some(22), None));
        assert!(!is_within_quiet_hours(12, Some(10), Some(10)));
        assert!(!is_within_quiet_hours(24, Some(0), Some(23)));

        // Same-day window [9, 17)
        assert!(!is_within_quiet_hours(8, Some(9), Some(17)));
        assert!(is_within_quiet_hours(9, Some(9), Some(17)));
        assert!(is_within_quiet_hours(16, Some(9), Some(17)));
        assert!(!is_within_quiet_hours(17, Some(9), Some(17)));

        // Overnight wrap window [22, 7)
        assert!(!is_within_quiet_hours(21, Some(22), Some(7)));
        assert!(is_within_quiet_hours(22, Some(22), Some(7)));
        assert!(is_within_quiet_hours(23, Some(22), Some(7)));
        assert!(is_within_quiet_hours(0, Some(22), Some(7)));
        assert!(is_within_quiet_hours(6, Some(22), Some(7)));
        assert!(!is_within_quiet_hours(7, Some(22), Some(7)));
        assert!(!is_within_quiet_hours(12, Some(22), Some(7)));
    }

    #[test]
    fn sanitize_strips_control_chars_and_truncates() {
        assert_eq!(
            sanitize_notification_text("Alert\0\n\rPod crash", 10),
            "Alert Pod"
        );
    }
}

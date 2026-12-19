//! Cross-platform OS process helpers:
//! - `CREATE_NO_WINDOW` (`0x0800_0000`) on Windows GUI subsystem child processes
//! - Cross-OS `KUBECONFIG` path separator splitting (`;` on Windows, `:` on Unix)
//! - Asynchronous macOS login-shell `PATH` hydration for Finder/Spotlight GUI launches

use std::ffi::OsStr;
use std::path::PathBuf;

use clustivo_types::{OsKind, PlatformProfile};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Pure lexical cross-OS `KUBECONFIG` splitter (`windows_mode = true` splits on `;`, else `:`).
#[must_use]
pub fn split_kubeconfig_env_for_mode(raw: &str, windows_mode: bool) -> Vec<PathBuf> {
    let sep = if windows_mode { ';' } else { ':' };
    raw.split(sep)
        .map(str::trim)
        .filter(|segment| !segment.is_empty())
        .map(PathBuf::from)
        .collect()
}

/// Splits a `KUBECONFIG` environment variable value using the current host OS separator.
#[must_use]
pub fn split_kubeconfig_env(raw: &str) -> Vec<PathBuf> {
    split_kubeconfig_env_for_mode(raw, cfg!(windows))
}

/// Creates a `tokio::process::Command` that never flashes a console window on Windows GUI builds.
#[must_use]
pub fn command_no_window<S: AsRef<OsStr>>(program: S) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(program);
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let _ = &mut cmd;
    cmd
}

/// Creates a `std::process::Command` that never flashes a console window on Windows GUI builds.
#[must_use]
pub fn std_command_no_window<S: AsRef<OsStr>>(program: S) -> std::process::Command {
    let mut cmd = std::process::Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let _ = &mut cmd;
    cmd
}

/// Resolves the user's login-shell `PATH` asynchronously on macOS (2 s bounded timeout) so
/// Finder-launched GUI builds can discover Homebrew `aws`, `gcloud`, `kubelogin`, `helm`, and
/// `kubectl`. On Linux and Windows this returns the current process `PATH`.
pub async fn resolve_login_shell_path() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        use std::process::Stdio;
        use std::time::Duration;
        let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/zsh".to_owned());
        let mut cmd = command_no_window(&shell);
        cmd.args(["-lc", "printf '%s' \"$PATH\""])
            .stdin(Stdio::null())
            .kill_on_drop(true);
        let output = tokio::time::timeout(Duration::from_secs(2), cmd.output())
            .await
            .ok()?
            .ok()?;
        if output.status.success() {
            let resolved = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            if !resolved.is_empty() {
                return Some(resolved);
            }
        }
        std::env::var("PATH").ok()
    }
    #[cfg(not(target_os = "macos"))]
    {
        std::env::var("PATH").ok()
    }
}

/// Detects basic host OS/architecture/CLI availability for [`PlatformProfile`].
#[must_use]
pub fn detect_platform_profile() -> PlatformProfile {
    let os = if cfg!(target_os = "linux") {
        OsKind::Linux
    } else if cfg!(target_os = "macos") {
        OsKind::MacOs
    } else if cfg!(target_os = "windows") {
        OsKind::Windows
    } else {
        OsKind::Other
    };
    let hostname = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| "localhost".to_owned());

    PlatformProfile {
        os,
        arch: std::env::consts::ARCH.to_owned(),
        hostname,
        has_helm_cli: which::which("helm").is_ok(),
        has_kubectl_cli: which::which("kubectl").is_ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_kubeconfig_for_posix_and_windows_modes() {
        let posix = split_kubeconfig_env_for_mode("/home/u/.kube/a:/home/u/.kube/b:", false);
        assert_eq!(
            posix,
            vec![
                PathBuf::from("/home/u/.kube/a"),
                PathBuf::from("/home/u/.kube/b"),
            ]
        );

        let win = split_kubeconfig_env_for_mode(
            r"C:\Users\dev\.kube\config;D:\clusters\prod.yaml;",
            true,
        );
        assert_eq!(
            win,
            vec![
                PathBuf::from(r"C:\Users\dev\.kube\config"),
                PathBuf::from(r"D:\clusters\prod.yaml"),
            ]
        );
    }

    #[test]
    fn detects_platform_profile() {
        let profile = detect_platform_profile();
        assert!(!profile.arch.is_empty());
        assert!(!profile.hostname.is_empty());
    }
}

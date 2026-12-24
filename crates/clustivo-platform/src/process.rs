//! Cross-platform OS process helpers:
//! - `CREATE_NO_WINDOW` (`0x0800_0000`) on Windows GUI subsystem child processes
//! - Cross-OS `KUBECONFIG` path separator splitting (`;` on Windows, `:` on Unix)
//! - Asynchronous macOS login-shell `PATH` hydration for Finder/Spotlight GUI launches

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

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

/// Resolves the user's login-shell `PATH` asynchronously on macOS (2 s bounded timeout, cached
/// process-wide) so Finder-launched GUI builds can discover Homebrew `aws`, `gcloud`, `kubelogin`,
/// `helm`, and `kubectl`. On Linux and Windows this returns the current process `PATH`.
pub async fn resolve_login_shell_path() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        use std::process::Stdio;
        use std::time::Duration;
        static CACHED_LOGIN_PATH: tokio::sync::OnceCell<Option<String>> =
            tokio::sync::OnceCell::const_new();
        if tokio::runtime::Handle::try_current().is_err() {
            return std::env::var("PATH").ok();
        }
        CACHED_LOGIN_PATH
            .get_or_init(|| async {
                let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/zsh".to_owned());
                let mut cmd = command_no_window(&shell);
                cmd.args(["-lc", "printf '%s' \"$PATH\""])
                    .stdin(Stdio::null())
                    .kill_on_drop(true);
                if let Ok(Ok(output)) =
                    tokio::time::timeout(Duration::from_secs(2), cmd.output()).await
                    && output.status.success()
                {
                    let resolved = String::from_utf8_lossy(&output.stdout).trim().to_owned();
                    if !resolved.is_empty() {
                        return Some(resolved);
                    }
                }
                std::env::var("PATH").ok()
            })
            .await
            .clone()
    }
    #[cfg(not(target_os = "macos"))]
    {
        std::env::var("PATH").ok()
    }
}

/// Standard macOS Homebrew binary prefixes checked when Finder/Spotlight launches provide a
/// minimal system `PATH`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const MACOS_HOMEBREW_BIN_PREFIXES: &[&str] = &["/opt/homebrew/bin", "/usr/local/bin"];

#[cfg(test)]
fn cli_exists_in_prefixes(name: &str, prefixes: &[&Path]) -> bool {
    prefixes.iter().any(|dir| dir.join(name).is_file())
}

fn has_cli_binary(name: &str) -> bool {
    find_binary_in_path(name).is_some()
}

/// Resolves an executable binary on `PATH` (or direct filesystem path / macOS Homebrew fallback
/// directories) without executing it.
#[must_use]
pub fn find_binary_in_path(name: &str) -> Option<PathBuf> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return None;
    }
    let as_path = Path::new(trimmed);
    if as_path.is_absolute() || trimmed.contains(std::path::MAIN_SEPARATOR) || trimmed.contains('/')
    {
        return as_path.is_file().then(|| as_path.to_path_buf());
    }
    if let Ok(found) = which::which(trimmed) {
        return Some(found);
    }
    #[cfg(target_os = "macos")]
    {
        for prefix in MACOS_HOMEBREW_BIN_PREFIXES {
            let candidate = Path::new(prefix).join(trimmed);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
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
        has_helm_cli: has_cli_binary("helm"),
        has_kubectl_cli: has_cli_binary("kubectl"),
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

    #[test]
    fn cli_prefix_fallback_finds_binaries_in_homebrew_style_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let opt_hb = tmp.path().join("opt-homebrew-bin");
        let usr_local = tmp.path().join("usr-local-bin");
        std::fs::create_dir_all(&opt_hb).unwrap();
        std::fs::create_dir_all(&usr_local).unwrap();

        let prefixes = [opt_hb.as_path(), usr_local.as_path()];
        assert!(!cli_exists_in_prefixes("helm", &prefixes));
        assert!(!cli_exists_in_prefixes("kubectl", &prefixes));

        std::fs::write(opt_hb.join("helm"), b"#!/bin/sh\n").unwrap();
        std::fs::write(usr_local.join("kubectl"), b"#!/bin/sh\n").unwrap();

        assert!(cli_exists_in_prefixes("helm", &prefixes));
        assert!(cli_exists_in_prefixes("kubectl", &prefixes));
        assert!(!cli_exists_in_prefixes("missing-cli", &prefixes));
    }

    #[test]
    fn resolve_login_shell_path_does_not_panic_without_tokio_runtime() {
        use std::future::Future;
        use std::pin::pin;
        use std::task::{Context, Poll, Waker};

        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut fut = pin!(resolve_login_shell_path());
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(resolved) => assert_eq!(resolved, std::env::var("PATH").ok()),
            Poll::Pending => panic!("resolve_login_shell_path must not pend without Tokio runtime"),
        }
    }
}

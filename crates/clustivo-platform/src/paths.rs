//! Cross-platform OS-standard directory resolution with hermetic `CLUSTIVO_HOME` support.

use std::env;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use clustivo_types::{AppError, ErrorKind};
use directories::BaseDirs;
#[cfg(not(target_os = "linux"))]
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};

/// Environment variable overriding all Clustivo directories for hermetic tests and sandboxes.
pub const CLUSTIVO_HOME_ENV: &str = "CLUSTIVO_HOME";

/// Resolved standard paths for Clustivo configuration, data, cache, and runtime state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StandardPaths {
    pub home: PathBuf,
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub state_dir: PathBuf,
    pub temp_dir: PathBuf,
}

impl StandardPaths {
    /// Resolves OS-standard paths, honoring an absolute `CLUSTIVO_HOME` override first.
    pub fn resolve() -> Result<Self, AppError> {
        if let Some(override_home) = env::var_os(CLUSTIVO_HOME_ENV)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
        {
            return Ok(Self::for_home(override_home));
        }

        let base = BaseDirs::new().ok_or_else(|| {
            AppError::new(ErrorKind::Config, "unable to locate user home directory")
        })?;
        let home = base.home_dir().to_path_buf();

        #[cfg(target_os = "linux")]
        {
            let xdg_config = env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .unwrap_or_else(|| home.join(".config"));
            let xdg_data = env::var_os("XDG_DATA_HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .unwrap_or_else(|| home.join(".local").join("share"));
            let xdg_cache = env::var_os("XDG_CACHE_HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .unwrap_or_else(|| home.join(".cache"));
            let xdg_state = env::var_os("XDG_STATE_HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .unwrap_or_else(|| home.join(".local").join("state"));

            Ok(Self {
                home,
                config_dir: xdg_config.join("clustivo"),
                data_dir: xdg_data.join("clustivo"),
                cache_dir: xdg_cache.join("clustivo"),
                state_dir: xdg_state.join("clustivo"),
                temp_dir: env::temp_dir(),
            })
        }

        #[cfg(not(target_os = "linux"))]
        {
            let proj = ProjectDirs::from("dev", "clustivo", "clustivo");
            let compat_config = home.join(".config").join("clustivo");
            let config_dir = if compat_config.join("config.toml").exists() {
                compat_config
            } else if let Some(ref p) = proj {
                p.config_dir().to_path_buf()
            } else {
                compat_config
            };
            let data_dir = proj
                .as_ref()
                .map(|p| p.data_local_dir().to_path_buf())
                .unwrap_or_else(|| home.join(".local").join("share").join("clustivo"));
            let cache_dir = proj
                .as_ref()
                .map(|p| p.cache_dir().to_path_buf())
                .unwrap_or_else(|| home.join(".cache").join("clustivo"));
            let state_dir = proj
                .as_ref()
                .and_then(|p| p.state_dir().map(Path::to_path_buf))
                .unwrap_or_else(|| data_dir.join("state"));

            Ok(Self {
                home,
                config_dir,
                data_dir,
                cache_dir,
                state_dir,
                temp_dir: env::temp_dir(),
            })
        }
    }

    /// Hermetic fixture constructor rooted strictly under `home`.
    #[must_use]
    pub fn for_home(home: PathBuf) -> Self {
        Self {
            config_dir: home.join(".config").join("clustivo"),
            data_dir: home.join(".local").join("share").join("clustivo"),
            cache_dir: home.join(".cache").join("clustivo"),
            state_dir: home.join(".local").join("state").join("clustivo"),
            temp_dir: home.join("tmp"),
            home,
        }
    }

    /// Returns `true` when `self.home` matches the real host home and is not a `CLUSTIVO_HOME` sandbox.
    #[must_use]
    pub fn is_real_home(&self) -> bool {
        if env::var_os(CLUSTIVO_HOME_ENV)
            .map(PathBuf::from)
            .is_some_and(|p| p.is_absolute())
        {
            return false;
        }
        resolve_os_home_dir().is_some_and(|real| real == self.home)
    }

    #[must_use]
    pub fn config_toml_path(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }

    #[must_use]
    pub fn aliases_toml_path(&self) -> PathBuf {
        self.config_dir.join("aliases.toml")
    }

    #[must_use]
    pub fn keymaps_toml_path(&self) -> PathBuf {
        self.config_dir.join("keymaps.toml")
    }

    #[must_use]
    pub fn plugins_toml_path(&self) -> PathBuf {
        self.config_dir.join("plugins.toml")
    }

    #[must_use]
    pub fn promql_toml_path(&self) -> PathBuf {
        self.config_dir.join("promql.toml")
    }

    #[must_use]
    pub fn policies_toml_path(&self) -> PathBuf {
        self.config_dir.join("policies.toml")
    }

    #[must_use]
    pub fn views_toml_path(&self) -> PathBuf {
        self.config_dir.join("views.toml")
    }

    #[must_use]
    pub fn themes_dir(&self) -> PathBuf {
        self.config_dir.join("themes")
    }

    #[must_use]
    pub fn sqlite_db_path(&self) -> PathBuf {
        self.data_dir.join("clustivo.db")
    }

    #[must_use]
    pub fn log_file_path(&self) -> PathBuf {
        self.state_dir.join("clustivo.log")
    }

    /// Canonical application log file (`<state_dir>/clustivo.log`).
    #[must_use]
    pub fn clustivo_log_file(&self) -> PathBuf {
        self.log_file_path()
    }

    /// Separate background daemon log file (`<state_dir>/clustivo-daemon.log`) so the GUI and
    /// user-space daemon never race rotating the same log file (`BUG-07`, `F-18.1`).
    #[must_use]
    pub fn clustivo_daemon_log_file(&self) -> PathBuf {
        self.state_dir.join("clustivo-daemon.log")
    }

    /// Directory storing exported sanitized diagnostic reports (`<state_dir>/reports`).
    #[must_use]
    pub fn diagnostic_reports_dir(&self) -> PathBuf {
        self.state_dir.join("reports")
    }

    /// Directory storing local YAML backup bundles written before orphan deletion (`F-20.2`).
    #[must_use]
    pub fn orphan_backups_dir(&self) -> PathBuf {
        self.state_dir.join("backups")
    }

    /// Persisted diagnostics metadata watermark (`<state_dir>/diagnostics_state.json`).
    #[must_use]
    pub fn diagnostics_state_path(&self) -> PathBuf {
        self.state_dir.join("diagnostics_state.json")
    }

    /// Default `~/.kube/config` path relative to `self.home`.
    #[must_use]
    pub fn default_kubeconfig_path(&self) -> PathBuf {
        self.home.join(".kube").join("config")
    }

    /// Resolved IPC endpoint path for the local User-Space Daemon (`F-19`), respecting
    /// `CLUSTIVO_DAEMON_SOCKET`, `CLUSTIVO_HOME` sandbox isolation, and Unix `sun_path <= 100`.
    #[must_use]
    pub fn daemon_socket_path(&self) -> PathBuf {
        crate::daemon_transport::default_daemon_socket_path(self)
    }

    /// Exclusive advisory lockfile guarding daemon auto-spawn races (`F-19`).
    #[must_use]
    pub fn daemon_lock_path(&self) -> PathBuf {
        crate::daemon_transport::default_daemon_lock_path(self)
    }

    /// Diagnostic PID file (`<state_dir>/daemon.pid`, `0o600` atomic write on bind).
    #[must_use]
    pub fn daemon_pid_path(&self) -> PathBuf {
        self.state_dir.join("daemon.pid")
    }

    /// Creates `config_dir`, `data_dir`, `state_dir`, `cache_dir`, and (when scoped under `home`,
    /// e.g. `CLUSTIVO_HOME` sandboxes) `temp_dir`, enforcing `0o700` directory permissions on Unix
    /// (`SEC-19`, `F-19.1`).
    pub fn ensure_private_dirs(&self) -> Result<(), AppError> {
        ensure_private_dir(&self.config_dir)?;
        ensure_private_dir(&self.data_dir)?;
        ensure_private_dir(&self.state_dir)?;
        ensure_private_dir(&self.cache_dir)?;
        if self.temp_dir.starts_with(&self.home) && self.temp_dir != self.home {
            ensure_private_dir(&self.temp_dir)?;
        }
        Ok(())
    }
}

/// Resolves the current OS user's home directory using platform-native precedence:
/// `USERPROFILE` before `HOME` on Windows (avoiding Git Bash/MSYS2 `HOME` divergence),
/// and `HOME` before `USERPROFILE` on Unix.
#[must_use]
pub fn resolve_os_home_dir() -> Option<PathBuf> {
    resolve_os_home_dir_from(
        env::var_os("HOME").as_deref(),
        env::var_os("USERPROFILE").as_deref(),
        cfg!(windows),
    )
}

fn resolve_os_home_dir_from(
    home: Option<&OsStr>,
    userprofile: Option<&OsStr>,
    windows_mode: bool,
) -> Option<PathBuf> {
    let non_empty = |v: Option<&OsStr>| v.filter(|s| !s.is_empty()).map(PathBuf::from);
    if windows_mode {
        non_empty(userprofile).or_else(|| non_empty(home))
    } else {
        non_empty(home).or_else(|| non_empty(userprofile))
    }
}

/// Creates `dir` (including missing parents) and enforces `0o700` permissions on `dir` on Unix.
pub fn ensure_private_dir(dir: &Path) -> Result<(), AppError> {
    std::fs::create_dir_all(dir).map_err(|e| {
        AppError::storage(format!(
            "failed creating directory `{}`: {e}",
            dir.display()
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(|e| {
            AppError::storage(format!(
                "failed enforcing 0700 permissions on `{}`: {e}",
                dir.display()
            ))
        })?;
    }
    Ok(())
}

/// Enforces `0o600` permissions on a regular non-symlink file on Unix (`SEC-19`).
pub fn enforce_private_file_permissions(path: &Path) -> Result<(), AppError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::symlink_metadata(path).map_err(|e| {
            AppError::storage(format!(
                "failed inspecting permissions for `{}`: {e}",
                path.display()
            ))
        })?;
        if meta.file_type().is_file() && !meta.file_type().is_symlink() {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(
                |e| {
                    AppError::storage(format!(
                        "failed enforcing 0600 permissions on `{}`: {e}",
                        path.display()
                    ))
                },
            )?;
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn for_home_roots_all_directories_under_home() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        assert_eq!(
            paths.config_toml_path(),
            tmp.path()
                .join(".config")
                .join("clustivo")
                .join("config.toml")
        );
        assert_eq!(
            paths.sqlite_db_path(),
            tmp.path()
                .join(".local")
                .join("share")
                .join("clustivo")
                .join("clustivo.db")
        );
        assert_eq!(
            paths.default_kubeconfig_path(),
            tmp.path().join(".kube").join("config")
        );
        assert_eq!(
            paths.daemon_pid_path(),
            tmp.path()
                .join(".local")
                .join("state")
                .join("clustivo")
                .join("daemon.pid")
        );
        assert_eq!(
            paths.clustivo_daemon_log_file(),
            tmp.path()
                .join(".local")
                .join("state")
                .join("clustivo")
                .join("clustivo-daemon.log")
        );
        assert_eq!(
            paths.orphan_backups_dir(),
            tmp.path()
                .join(".local")
                .join("state")
                .join("clustivo")
                .join("backups")
        );
        let sock = paths.daemon_socket_path();
        let lock = paths.daemon_lock_path();
        assert!(!sock.as_os_str().is_empty());
        assert!(!lock.as_os_str().is_empty());
        #[cfg(unix)]
        assert!(
            sock.to_string_lossy().len() <= crate::daemon_transport::MAX_UNIX_SOCKET_PATH_BYTES
        );
        assert!(!paths.is_real_home());
    }

    #[test]
    fn resolve_os_home_dir_respects_platform_precedence() {
        let unix_home = OsStr::new("/home/alice");
        let win_profile = OsStr::new(r"C:\Users\alice");

        assert_eq!(
            resolve_os_home_dir_from(Some(unix_home), Some(win_profile), false),
            Some(PathBuf::from("/home/alice"))
        );
        assert_eq!(
            resolve_os_home_dir_from(Some(unix_home), Some(win_profile), true),
            Some(PathBuf::from(r"C:\Users\alice"))
        );
        // Empty primary falls back to secondary.
        assert_eq!(
            resolve_os_home_dir_from(Some(unix_home), Some(OsStr::new("")), true),
            Some(PathBuf::from("/home/alice"))
        );
        assert_eq!(
            resolve_os_home_dir_from(Some(OsStr::new("")), Some(win_profile), false),
            Some(PathBuf::from(r"C:\Users\alice"))
        );
        assert_eq!(resolve_os_home_dir_from(None, None, true), None);
    }

    #[cfg(unix)]
    #[test]
    fn ensure_private_dirs_clamps_preexisting_sandbox_temp_dir_to_0700() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        std::fs::create_dir_all(&paths.temp_dir).unwrap();
        std::fs::set_permissions(&paths.temp_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        paths.ensure_private_dirs().unwrap();

        let mode = std::fs::symlink_metadata(&paths.temp_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
        crate::daemon_transport::ensure_secure_socket_dir(&paths.temp_dir).unwrap();
    }
}

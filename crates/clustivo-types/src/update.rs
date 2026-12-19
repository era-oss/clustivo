//! Pure DTOs for Clustivo's cross-platform fail-closed auto-updater (`F-17`).
//!
//! Zero async runtime, zero network, zero filesystem I/O.

use serde::{Deserialize, Serialize};

/// Canonical GitHub repository slug queried for Clustivo releases.
pub const DEFAULT_UPDATE_REPO: &str = "era-oss/clustivo";

/// Default minimum interval between automatic GitHub Releases checks (12 hours).
pub const DEFAULT_UPDATE_CHECK_INTERVAL_HOURS: u32 = 12;

/// Environment variable that disables non-forced update checks when set to `1`, `true`, or `yes`.
pub const CLUSTIVO_NO_UPDATE_CHECK_ENV: &str = "CLUSTIVO_NO_UPDATE_CHECK";

/// Canonical macOS `CFBundleIdentifier` and Linux Flatpak/AppStream reverse-DNS ID.
pub const CLUSTIVO_BUNDLE_ID: &str = "dev.clustivo.app";

/// Release channel selected by the user.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateChannel {
    /// Official non-prerelease GitHub Releases (`/releases/latest`).
    #[default]
    Stable,
    /// Stable and prerelease builds discovered via `/releases?per_page=10`.
    Beta,
}

impl UpdateChannel {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Stable => "Stable",
            Self::Beta => "Beta",
        }
    }
}

/// Detected installation origin of the running Clustivo binary (14 cross-OS origins).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InstallOrigin {
    /// Homebrew formula inside `.../Cellar/<formula>/...`.
    HomebrewFormula {
        formula: String,
        relaunch_exe: String,
    },
    /// macOS Homebrew Cask inside `.../Caskroom/<cask>/...` or linked to `/Applications/Clustivo.app`.
    HomebrewCask { cask: String },
    /// Mutable macOS `.app` bundle (e.g. `/Applications/Clustivo.app`).
    MacAppBundle {
        bundle_path: String,
        exe_name: String,
    },
    /// macOS App Translocation (`/AppTranslocation/...`) — must be moved to `/Applications`.
    MacAppTranslocation { bundle_path: String },
    /// Running directly from a read-only mounted macOS disk image (`/Volumes/...`).
    MacReadOnlyDmg { bundle_path: String },
    /// Linux Flatpak sandbox (`$FLATPAK_ID`, `/.flatpak-info`, or `/app/bin/`).
    LinuxFlatpak { app_id: String },
    /// Linux Snap package (`$SNAP` or `/snap/`).
    LinuxSnap { package: String },
    /// Nix store package (`/nix/store/...`).
    LinuxNix { package: String },
    /// Mutable Linux `.AppImage` pointed to by absolute `$APPIMAGE`.
    LinuxAppImage { appimage_path: String },
    /// Linux distribution package (`AUR/pacman`, `pacman`, `apt/dpkg`, `dnf/zypper/rpm`, or `/usr/bin/*`).
    LinuxDistroPackage {
        manager: String,
        package: String,
        upgrade_command: String,
    },
    /// Windows Scoop installation (`.../scoop/apps/<pkg>/...`).
    WindowsScoop { package: String },
    /// Windows MSI / Program Files installation (`C:\Program Files\...`).
    WindowsInstaller { exe_path: String },
    /// Installed via Cargo (`~/.cargo/bin/...`).
    CargoInstall { crate_name: String },
    /// Standalone mutable executable or portable archive extract.
    StandaloneBinary { exe_path: String },
}

impl Default for InstallOrigin {
    fn default() -> Self {
        Self::StandaloneBinary {
            exe_path: String::new(),
        }
    }
}

impl InstallOrigin {
    /// Returns `true` when Clustivo can safely perform an in-app self-update for this origin.
    #[must_use]
    pub const fn is_self_updatable(&self) -> bool {
        matches!(
            self,
            Self::HomebrewFormula { .. }
                | Self::MacAppBundle { .. }
                | Self::LinuxAppImage { .. }
                | Self::WindowsInstaller { .. }
                | Self::StandaloneBinary { .. }
        )
    }

    /// Returns the human-readable package manager / environment label when externally managed.
    #[must_use]
    pub fn manager_name(&self) -> Option<&str> {
        match self {
            Self::HomebrewCask { .. } => Some("Homebrew Cask"),
            Self::MacAppTranslocation { .. } => Some("macOS App Translocation"),
            Self::MacReadOnlyDmg { .. } => Some("mounted disk image"),
            Self::LinuxFlatpak { .. } => Some("Flatpak"),
            Self::LinuxSnap { .. } => Some("Snap"),
            Self::LinuxNix { .. } => Some("Nix"),
            Self::LinuxDistroPackage { manager, .. } => Some(manager.as_str()),
            Self::WindowsScoop { .. } => Some("Scoop"),
            Self::CargoInstall { .. } => Some("cargo"),
            Self::HomebrewFormula { .. }
            | Self::MacAppBundle { .. }
            | Self::LinuxAppImage { .. }
            | Self::WindowsInstaller { .. }
            | Self::StandaloneBinary { .. } => None,
        }
    }

    /// Returns the copyable CLI upgrade command or manual guidance for externally managed origins.
    #[must_use]
    pub fn guided_upgrade_command(&self) -> Option<String> {
        match self {
            Self::HomebrewFormula { formula, .. } => Some(format!("brew upgrade {formula}")),
            Self::HomebrewCask { cask } => Some(format!("brew upgrade --cask {cask}")),
            Self::MacAppTranslocation { .. } => Some(
                "Move Clustivo.app into /Applications (and run `xattr -dr com.apple.quarantine /Applications/Clustivo.app` if needed) before updating."
                    .to_owned(),
            ),
            Self::MacReadOnlyDmg { .. } => Some(
                "Drag Clustivo.app into /Applications before running in-app updates.".to_owned(),
            ),
            Self::LinuxFlatpak { app_id } => Some(format!("flatpak update {app_id}")),
            Self::LinuxSnap { package } => Some(format!("snap refresh {package}")),
            Self::LinuxNix { .. } => Some(
                "Upgrade via your Nix profile or system configuration (`nix profile upgrade`)."
                    .to_owned(),
            ),
            Self::LinuxDistroPackage {
                upgrade_command, ..
            } => Some(upgrade_command.clone()),
            Self::WindowsScoop { package } => Some(format!("scoop update {package}")),
            Self::CargoInstall { crate_name } => Some(format!(
                "cargo install --git https://github.com/{DEFAULT_UPDATE_REPO} {crate_name}"
            )),
            Self::MacAppBundle { .. }
            | Self::LinuxAppImage { .. }
            | Self::WindowsInstaller { .. }
            | Self::StandaloneBinary { .. } => None,
        }
    }

    /// Short English description of the installation update strategy.
    #[must_use]
    pub const fn method_label(&self) -> &'static str {
        match self {
            Self::HomebrewFormula { .. } => "Homebrew formula (brew upgrade)",
            Self::HomebrewCask { .. } => "Homebrew Cask (external upgrade)",
            Self::MacAppBundle { .. } => "macOS app bundle (verified DMG -> atomic .app swap)",
            Self::MacAppTranslocation { .. } => "macOS App Translocation (move to /Applications)",
            Self::MacReadOnlyDmg { .. } => "Read-only macOS disk image (move to /Applications)",
            Self::LinuxFlatpak { .. } => "Flatpak sandbox (external upgrade)",
            Self::LinuxSnap { .. } => "Snap package (external upgrade)",
            Self::LinuxNix { .. } => "Nix store package (external upgrade)",
            Self::LinuxAppImage { .. } => "Linux AppImage (atomic in-place swap)",
            Self::LinuxDistroPackage { .. } => "Linux package manager (external upgrade)",
            Self::WindowsScoop { .. } => "Scoop package (external upgrade)",
            Self::WindowsInstaller { .. } => "Windows installer (verified MSI)",
            Self::CargoInstall { .. } => "Cargo install (manual upgrade)",
            Self::StandaloneBinary { .. } => "Standalone binary (atomic in-place swap)",
        }
    }
}

/// A single downloadable asset attached to a GitHub release.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseAsset {
    pub name: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
}

/// Release discovery payload returned by the GitHub Releases checker.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateReleaseInfo {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    #[serde(default)]
    pub channel: UpdateChannel,
    pub release_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minisig_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes_excerpt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_at_epoch_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_check_at_epoch_ms: Option<i64>,
    #[serde(default)]
    pub from_cache: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default)]
    pub assets: Vec<ReleaseAsset>,
}

/// Stage of an active self-update download/verification/staging workflow.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateStage {
    #[default]
    Checking,
    Downloading,
    Verifying,
    Installing,
    Finalizing,
    Completed,
}

/// Live progress snapshot streamed during download and verification.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateProgress {
    pub stage: UpdateStage,
    pub downloaded_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    pub detail: String,
}

impl UpdateProgress {
    #[must_use]
    pub fn stage(stage: UpdateStage, detail: impl Into<String>) -> Self {
        Self {
            stage,
            downloaded_bytes: 0,
            total_bytes: None,
            detail: detail.into(),
        }
    }

    /// Download completion fraction in `0.0..=1.0` when `total_bytes` is known and non-zero.
    #[must_use]
    pub fn download_fraction(&self) -> Option<f32> {
        let total = self.total_bytes.filter(|t| *t > 0)?;
        Some((self.downloaded_bytes as f64 / total as f64).clamp(0.0, 1.0) as f32)
    }

    /// Overall update progress in `0.0..=1.0`.
    #[must_use]
    pub fn overall_fraction(&self) -> f32 {
        match self.stage {
            UpdateStage::Checking => 0.02,
            UpdateStage::Downloading => 0.05 + 0.80 * self.download_fraction().unwrap_or(0.0),
            UpdateStage::Verifying => 0.87,
            UpdateStage::Installing => 0.92,
            UpdateStage::Finalizing => 0.97,
            UpdateStage::Completed => 1.0,
        }
    }
}

/// High-level state machine for the auto-updater reported to the UI via [`crate::CoreEvent::UpdateStateChanged`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "data", rename_all = "snake_case")]
pub enum UpdateState {
    #[default]
    Idle,
    Checking,
    UpToDate {
        current_version: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        checked_at_epoch_ms: Option<i64>,
        #[serde(default)]
        from_cache: bool,
    },
    Available(Box<UpdateReleaseInfo>),
    Downloading(UpdateProgress),
    Verifying {
        detail: String,
    },
    StagedReady {
        target_version: String,
        handoff_path: String,
        sha256_verified: String,
        restart_required: bool,
    },
    ExternallyManaged {
        origin: InstallOrigin,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        release: Option<Box<UpdateReleaseInfo>>,
    },
    Unavailable {
        reason: String,
    },
    Error {
        message: String,
    },
}

/// Full updater status snapshot combining state, detected install origin, 12h check schedule
/// timestamps, and macOS code-signing diagnostics (`F-17.1`, `F-17.2`, `F-17.5`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateStatusSnapshot {
    #[serde(default)]
    pub state: UpdateState,
    #[serde(default)]
    pub install_origin: InstallOrigin,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checked_epoch_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_check_epoch_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_warning: Option<String>,
}

impl UpdateStatusSnapshot {
    /// Builds a snapshot from an [`UpdateState`] and detected [`InstallOrigin`], extracting
    /// check schedule timestamps automatically when present on the state variant.
    #[must_use]
    pub fn from_state_and_origin(
        state: UpdateState,
        install_origin: InstallOrigin,
        signing_warning: Option<String>,
    ) -> Self {
        let (last_checked_epoch_ms, next_check_epoch_ms) = match &state {
            UpdateState::UpToDate {
                checked_at_epoch_ms,
                ..
            } => (*checked_at_epoch_ms, None),
            UpdateState::Available(info) => (info.checked_at_epoch_ms, info.next_check_at_epoch_ms),
            UpdateState::ExternallyManaged {
                release: Some(info),
                ..
            } => (info.checked_at_epoch_ms, info.next_check_at_epoch_ms),
            _ => (None, None),
        };
        Self {
            state,
            install_origin,
            last_checked_epoch_ms,
            next_check_epoch_ms,
            signing_warning,
        }
    }
}

/// Lifecycle state persisted atomically inside `state_dir/update_handoff.json`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RollbackState {
    #[default]
    PendingSwap,
    AppliedUnverified,
    Confirmed,
    RolledBack,
}

/// Atomic state manifest persisted to `state_dir/update_handoff.json` (`0o600` on Unix)
/// to coordinate the pure-Rust post-exit trampoline and 3-second crash-rollback watchdog.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateHandoffManifest {
    pub schema_version: u32,
    pub state: RollbackState,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub parent_pid: u32,
    pub previous_version: String,
    pub target_version: String,
    pub sha256_verified: String,
    pub origin: InstallOrigin,
    pub staged_binary: String,
    pub target_binary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_binary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relaunch_target: Option<String>,
    #[serde(default)]
    pub relaunch_args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_msi: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_dmg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macos_app_bundle: Option<String>,
    #[serde(default)]
    pub already_swapped: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
}

const fn default_auto_check() -> bool {
    true
}

const fn default_check_interval_hours() -> u32 {
    DEFAULT_UPDATE_CHECK_INTERVAL_HOURS
}

/// Persistent auto-update user preferences embedded in [`crate::AppConfig`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateSettings {
    #[serde(default = "default_auto_check")]
    pub auto_check: bool,
    #[serde(default)]
    pub channel: UpdateChannel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_version: Option<String>,
    #[serde(default = "default_check_interval_hours")]
    pub check_interval_hours: u32,
}

impl Default for UpdateSettings {
    fn default() -> Self {
        Self {
            auto_check: true,
            channel: UpdateChannel::Stable,
            skipped_version: None,
            check_interval_hours: DEFAULT_UPDATE_CHECK_INTERVAL_HOURS,
        }
    }
}

impl UpdateSettings {
    /// Clamps `check_interval_hours` into `1..=168` (1 hour to 7 days) and returns seconds.
    #[must_use]
    pub fn check_interval_secs(&self) -> u64 {
        u64::from(self.check_interval_hours.clamp(1, 168)) * 3600
    }

    /// Returns `true` when `version` (with or without leading `v`) matches `skipped_version`.
    #[must_use]
    pub fn is_version_skipped(&self, version: &str) -> bool {
        let Some(skipped) = self.skipped_version.as_deref() else {
            return false;
        };
        fn norm(s: &str) -> &str {
            let t = s.trim();
            t.strip_prefix('v')
                .or_else(|| t.strip_prefix('V'))
                .unwrap_or(t)
        }
        let a = norm(skipped);
        let b = norm(version);
        !a.is_empty() && a.eq_ignore_ascii_case(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_origin_self_updatable_and_guided_commands_match_matrix() {
        let updatable = [
            InstallOrigin::HomebrewFormula {
                formula: "clustivo".to_owned(),
                relaunch_exe: "/opt/homebrew/opt/clustivo/bin/clustivo".to_owned(),
            },
            InstallOrigin::MacAppBundle {
                bundle_path: "/Applications/Clustivo.app".to_owned(),
                exe_name: "clustivo".to_owned(),
            },
            InstallOrigin::LinuxAppImage {
                appimage_path: "/home/u/Clustivo.AppImage".to_owned(),
            },
            InstallOrigin::WindowsInstaller {
                exe_path: r"C:\Program Files\Clustivo\clustivo.exe".to_owned(),
            },
            InstallOrigin::StandaloneBinary {
                exe_path: "/home/u/.local/bin/clustivo".to_owned(),
            },
        ];
        for origin in updatable {
            assert!(origin.is_self_updatable(), "expected updatable: {origin:?}");
        }

        let external = [
            InstallOrigin::HomebrewCask {
                cask: "clustivo".to_owned(),
            },
            InstallOrigin::MacAppTranslocation {
                bundle_path: "/private/var/folders/x/AppTranslocation/abc/d/Clustivo.app"
                    .to_owned(),
            },
            InstallOrigin::MacReadOnlyDmg {
                bundle_path: "/Volumes/Clustivo/Clustivo.app".to_owned(),
            },
            InstallOrigin::LinuxFlatpak {
                app_id: CLUSTIVO_BUNDLE_ID.to_owned(),
            },
            InstallOrigin::LinuxSnap {
                package: "clustivo".to_owned(),
            },
            InstallOrigin::LinuxNix {
                package: "clustivo".to_owned(),
            },
            InstallOrigin::LinuxDistroPackage {
                manager: "AUR (pacman)".to_owned(),
                package: "clustivo-bin".to_owned(),
                upgrade_command: "paru -Syu clustivo-bin".to_owned(),
            },
            InstallOrigin::WindowsScoop {
                package: "clustivo".to_owned(),
            },
            InstallOrigin::CargoInstall {
                crate_name: "clustivo-gui".to_owned(),
            },
        ];
        for origin in external {
            assert!(
                !origin.is_self_updatable(),
                "expected externally managed: {origin:?}"
            );
            assert!(origin.manager_name().is_some());
            assert!(origin.guided_upgrade_command().is_some());
        }
    }

    #[test]
    fn update_settings_defaults_clamping_and_skip_matching() {
        let mut settings = UpdateSettings::default();
        assert!(settings.auto_check);
        assert_eq!(settings.channel, UpdateChannel::Stable);
        assert_eq!(settings.check_interval_hours, 12);
        assert_eq!(settings.check_interval_secs(), 12 * 3600);

        settings.check_interval_hours = 0;
        assert_eq!(settings.check_interval_secs(), 3600);
        settings.check_interval_hours = 999;
        assert_eq!(settings.check_interval_secs(), 168 * 3600);

        settings.skipped_version = Some("v0.2.0".to_owned());
        assert!(settings.is_version_skipped("0.2.0"));
        assert!(settings.is_version_skipped("V0.2.0"));
        assert!(!settings.is_version_skipped("0.2.1"));
    }

    #[test]
    fn update_progress_fractions_clamp_safely() {
        let p = UpdateProgress {
            stage: UpdateStage::Downloading,
            downloaded_bytes: 50,
            total_bytes: Some(100),
            detail: "clustivo.tar.xz".to_owned(),
        };
        assert_eq!(p.download_fraction(), Some(0.5));
        assert!((p.overall_fraction() - 0.45).abs() < 1e-5);
        assert_eq!(
            UpdateProgress::stage(UpdateStage::Completed, "done").overall_fraction(),
            1.0
        );
    }
}

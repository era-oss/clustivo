//! 14-origin cross-platform installation origin & package-manager detection (`F-17.1`).
//!
//! Canonicalizes `current_exe()` so symlinked launchers resolve to their true backing origin,
//! and exposes [`detect_install_origin_with_probes`] for deterministic cross-OS unit tests.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use clustivo_types::{CLUSTIVO_BUNDLE_ID, InstallOrigin, OsKind, PlatformProfile};

use crate::process::std_command_no_window;

/// Detects how the executable at `exe` was installed on the current host.
#[must_use]
pub fn detect_install_origin(exe: &Path, profile: &PlatformProfile) -> InstallOrigin {
    let appimage_env = std::env::var_os("APPIMAGE").map(|v| v.to_string_lossy().into_owned());
    let flatpak_id = live_flatpak_id();
    let snap_active = std::env::var_os("SNAP").is_some_and(|v| !v.is_empty());
    let canonical = std::fs::canonicalize(exe).unwrap_or_else(|_| exe.to_path_buf());
    let detected = detect_install_origin_with_probes(
        &canonical,
        profile,
        appimage_env.as_deref(),
        flatpak_id.as_deref(),
        snap_active,
        live_homebrew_cask_for_bundle,
        is_live_readonly_macos_volume,
        |can| probe_linux_package_owner(exe, can),
    );
    if !matches!(detected, InstallOrigin::CargoInstall { .. }) {
        return detected;
    }
    // `cargo-dist` installer.sh/ps1 places binaries in `$CARGO_HOME/bin` (default
    // `~/.cargo/bin`) and writes `clustivo-gui-receipt.json`; `cargo binstall` installs from
    // the same prebuilt artifacts without Cargo build metadata. Treat those as standalone so
    // the in-app atomic swap works instead of misclassifying them as `cargo install` (which
    // would disable self-update and print a `cargo install` command).
    if cargo_dist_receipt_matches_exe(&canonical, &live_cargo_dist_receipt_paths()) {
        return InstallOrigin::StandaloneBinary {
            exe_path: canonical.to_string_lossy().into_owned(),
        };
    }
    detected
}

/// Parses the cargo-dist install receipt JSON and returns its `install_prefix` when the
/// receipt belongs to Clustivo.
#[must_use]
pub fn cargo_dist_install_prefix_from_receipt(receipt_json: &str) -> Option<PathBuf> {
    let value: serde_json::Value = serde_json::from_str(receipt_json).ok()?;
    let source_name = value
        .get("source")
        .and_then(|source| source.get("name"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    if !source_name.eq_ignore_ascii_case("clustivo") {
        return None;
    }
    let raw_prefix = value
        .get("install_prefix")
        .and_then(serde_json::Value::as_str)?
        .trim();
    if raw_prefix.is_empty() {
        return None;
    }
    Some(PathBuf::from(raw_prefix))
}

/// Returns `true` when `exe` lives in `<install_prefix>/bin` (cargo-home layout) or
/// `<install_prefix>` (flat layout) for any Clustivo cargo-dist receipt path.
#[must_use]
pub fn cargo_dist_receipt_matches_exe(exe: &Path, receipt_paths: &[PathBuf]) -> bool {
    let Some(parent) = exe.parent() else {
        return false;
    };
    let parent_norm = parent
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_ascii_lowercase();
    for path in receipt_paths {
        let Ok(raw) = std::fs::read_to_string(path) else {
            continue;
        };
        let Some(prefix) = cargo_dist_install_prefix_from_receipt(&raw) else {
            continue;
        };
        let prefix_norm = prefix
            .to_string_lossy()
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_ascii_lowercase();
        if prefix_norm.is_empty() {
            continue;
        }
        let bin_dir = format!("{prefix_norm}/bin");
        if parent_norm == bin_dir || parent_norm == prefix_norm {
            return true;
        }
    }
    false
}

fn live_cargo_dist_receipt_paths() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
    {
        dirs.push(xdg);
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
    {
        dirs.push(local);
    }
    if let Some(home) = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
    {
        dirs.push(home.join(".config"));
    }
    let mut paths = Vec::new();
    for dir in dirs {
        let candidate = dir.join("clustivo-gui").join("clustivo-gui-receipt.json");
        if !paths.contains(&candidate) {
            paths.push(candidate);
        }
    }
    paths
}

/// Full injectable-probe variant of [`detect_install_origin`] for deterministic cross-OS tests.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn detect_install_origin_with_probes<C, V, F>(
    exe: &Path,
    profile: &PlatformProfile,
    appimage_env: Option<&str>,
    flatpak_id: Option<&str>,
    snap_active: bool,
    mut homebrew_cask_probe: C,
    mut readonly_volume_probe: V,
    mut linux_pkg_probe: F,
) -> InstallOrigin
where
    C: FnMut(&Path) -> Option<String>,
    V: FnMut(&Path) -> bool,
    F: FnMut(&Path) -> Option<(String, String, String)>,
{
    // 1. Homebrew Cellar formula (macOS & Linuxbrew)
    if profile.os != OsKind::Windows
        && let Some((formula, relaunch_exe)) = homebrew_formula_for_exe(exe)
    {
        return InstallOrigin::HomebrewFormula {
            formula,
            relaunch_exe: relaunch_exe.to_string_lossy().replace('\\', "/"),
        };
    }

    match profile.os {
        OsKind::MacOs => {
            if let Some(bundle) = enclosing_app_bundle(exe) {
                let norm_bundle = bundle.to_string_lossy().replace('\\', "/");
                let norm_lower = norm_bundle.to_ascii_lowercase();
                // 2. macOS App Translocation
                if norm_lower.contains("/apptranslocation/") {
                    return InstallOrigin::MacAppTranslocation {
                        bundle_path: norm_bundle,
                    };
                }
                // 3. Read-only mounted DMG under /Volumes/*
                if norm_lower.starts_with("/volumes/") && readonly_volume_probe(&bundle) {
                    return InstallOrigin::MacReadOnlyDmg {
                        bundle_path: norm_bundle,
                    };
                }
                // 4. Homebrew Cask
                if let Some(cask) =
                    homebrew_cask_for_bundle_path(&bundle).or_else(|| homebrew_cask_probe(&bundle))
                {
                    return InstallOrigin::HomebrewCask { cask };
                }
                // 5. Mutable macOS .app bundle
                let exe_name = exe
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "clustivo".to_owned());
                return InstallOrigin::MacAppBundle {
                    bundle_path: norm_bundle,
                    exe_name,
                };
            }
        }
        OsKind::Linux => {
            let norm = exe.to_string_lossy().replace('\\', "/");
            // 6. Flatpak
            if let Some(app_id) = flatpak_package_for_exe(&norm, flatpak_id) {
                return InstallOrigin::LinuxFlatpak { app_id };
            }
            // 7. Snap
            if snap_active || norm.starts_with("/snap/") {
                let pkg = std::env::var("SNAP_NAME")
                    .ok()
                    .map(|v| v.trim().to_owned())
                    .filter(|v| is_valid_linux_pkg_name(v))
                    .unwrap_or_else(|| "clustivo".to_owned());
                return InstallOrigin::LinuxSnap { package: pkg };
            }
            // 8. Nix store
            if norm.starts_with("/nix/store/") {
                let pkg = exe
                    .file_stem()
                    .or_else(|| exe.file_name())
                    .map(|s| s.to_string_lossy().into_owned())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "clustivo".to_owned());
                return InstallOrigin::LinuxNix { package: pkg };
            }
            // 9. Linux AppImage (must be absolute, clean path with no traversal or control chars!)
            if let Some(raw) = appimage_env.map(str::trim).filter(|v| !v.is_empty())
                && is_safe_absolute_appimage_path(raw)
            {
                return InstallOrigin::LinuxAppImage {
                    appimage_path: raw.to_owned(),
                };
            }
        }
        OsKind::Windows => {
            // 10. Windows Scoop
            if let Some(pkg) = detect_scoop_install(exe) {
                return InstallOrigin::WindowsScoop { package: pkg };
            }
            // 11. Windows MSI / Program Files, WinGet per-user packages, & per-user MSI (UNC `\\?\` aware)
            if is_windows_program_files_path(exe)
                || detect_winget_install(exe).is_some()
                || is_windows_per_user_msi_path(exe)
            {
                return InstallOrigin::WindowsInstaller {
                    exe_path: exe.to_string_lossy().into_owned(),
                };
            }
        }
        OsKind::Other => {}
    }

    // 12. Cargo install (`~/.cargo/bin/...`)
    if let Some(crate_name) = detect_cargo_install(exe) {
        return InstallOrigin::CargoInstall { crate_name };
    }

    // 13 & 14. Linux distro packages (AUR/pacman, apt/dpkg, dnf/zypper/rpm) & `/usr/bin/*` fallback
    if profile.os == OsKind::Linux {
        if let Some((manager, package, upgrade_command)) = linux_pkg_probe(exe) {
            return InstallOrigin::LinuxDistroPackage {
                manager,
                package,
                upgrade_command,
            };
        }
        if is_linux_system_bin_path(exe) {
            let package = exe
                .file_stem()
                .or_else(|| exe.file_name())
                .map(|s| s.to_string_lossy().into_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "clustivo".to_owned());
            return InstallOrigin::LinuxDistroPackage {
                manager: "system package".to_owned(),
                package,
                upgrade_command: "Upgrade via your Linux distribution package manager or download from GitHub Releases.".to_owned(),
            };
        }
    }

    InstallOrigin::StandaloneBinary {
        exe_path: exe.to_string_lossy().into_owned(),
    }
}

/// Returns the outermost `*.app` ancestor directory of `exe`, if any.
#[must_use]
pub fn enclosing_app_bundle(exe: &Path) -> Option<PathBuf> {
    let mut acc = PathBuf::new();
    for comp in exe.components() {
        acc.push(comp.as_os_str());
        if comp
            .as_os_str()
            .to_string_lossy()
            .to_ascii_lowercase()
            .ends_with(".app")
            && acc != exe
        {
            return Some(acc);
        }
    }
    None
}

fn is_valid_formula_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('-')
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@' | b'+'))
}

fn is_safe_absolute_appimage_path(raw: &str) -> bool {
    raw.starts_with('/')
        && !raw.chars().any(char::is_control)
        && !raw.contains('\\')
        && !raw.split('/').any(|seg| seg == "..")
}

fn is_valid_linux_pkg_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('-')
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'@'))
}

/// Parses `<prefix>/Cellar/<formula>/<version>/bin/<exe>` into `(formula, <prefix>/opt/<formula>/bin/<exe>)`.
#[must_use]
pub fn homebrew_formula_for_exe(exe: &Path) -> Option<(String, PathBuf)> {
    let norm = exe.to_string_lossy().replace('\\', "/");
    let idx = norm.find("/Cellar/")?;
    let prefix = &norm[..idx];
    let rest = &norm[idx + "/Cellar/".len()..];
    let formula = rest.split('/').next()?;
    if !is_valid_formula_name(formula) || prefix.is_empty() {
        return None;
    }
    let exe_name = norm.rsplit('/').next().filter(|s| !s.is_empty())?;
    let relaunch = PathBuf::from(format!("{prefix}/opt/{formula}/bin/{exe_name}"));
    Some((formula.to_owned(), relaunch))
}

fn homebrew_cask_for_bundle_path(bundle: &Path) -> Option<String> {
    let norm = bundle.to_string_lossy().replace('\\', "/");
    let lower = norm.to_ascii_lowercase();
    let idx = lower.find("/caskroom/")?;
    let rest = &norm[idx + "/Caskroom/".len()..];
    let cask = rest.split('/').next()?;
    is_valid_formula_name(cask).then(|| cask.to_owned())
}

fn has_visible_cask_version_dir(root: &Path) -> bool {
    root.is_dir()
        && std::fs::read_dir(root).ok().is_some_and(|mut entries| {
            entries.any(|entry| {
                entry
                    .ok()
                    .is_some_and(|e| !e.file_name().to_string_lossy().starts_with('.'))
            })
        })
}

fn live_homebrew_cask_for_bundle(bundle: &Path) -> Option<String> {
    let file_name = bundle.file_name()?.to_string_lossy();
    if !file_name.eq_ignore_ascii_case("Clustivo.app") {
        return None;
    }
    let norm = bundle.to_string_lossy().replace('\\', "/");
    if !norm.starts_with("/Applications/") && !norm.contains("/Applications/Clustivo.app") {
        return None;
    }
    for cask_root in [
        "/opt/homebrew/Caskroom/clustivo",
        "/usr/local/Caskroom/clustivo",
    ] {
        if has_visible_cask_version_dir(Path::new(cask_root)) {
            return Some("clustivo".to_owned());
        }
    }
    None
}

fn live_flatpak_id() -> Option<String> {
    if let Some(raw) = std::env::var_os("FLATPAK_ID") {
        let trimmed = raw.to_string_lossy().trim().to_owned();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    if Path::new("/.flatpak-info").exists() {
        return Some(CLUSTIVO_BUNDLE_ID.to_owned());
    }
    None
}

fn flatpak_package_for_exe(norm_exe: &str, flatpak_id: Option<&str>) -> Option<String> {
    let explicit = flatpak_id
        .map(str::trim)
        .filter(|id| !id.is_empty() && is_valid_linux_pkg_name(id));
    if explicit.is_some() || norm_exe.starts_with("/app/bin/") {
        return Some(explicit.unwrap_or(CLUSTIVO_BUNDLE_ID).to_owned());
    }
    None
}

/// Detects Windows Scoop installations (`...\scoop\apps\clustivo\...`).
#[must_use]
pub fn detect_scoop_install(exe: &Path) -> Option<String> {
    let norm_lower = exe
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let idx = norm_lower.find("/scoop/apps/")?;
    let rest = &norm_lower[idx + "/scoop/apps/".len()..];
    let pkg = rest.split('/').next()?.trim();
    if pkg == "clustivo" || pkg == "clustivo-gui" {
        Some(pkg.to_owned())
    } else {
        None
    }
}

/// Returns `true` when `exe` is located under Windows `Program Files` (normalizing `\` and `\\?\`).
#[must_use]
pub fn is_windows_program_files_path(exe: &Path) -> bool {
    let norm = exe
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let trimmed = norm.strip_prefix("//?/").unwrap_or(&norm);
    let after_drive = if trimmed.as_bytes().get(1).is_some_and(|&b| b == b':') {
        &trimmed[2..]
    } else {
        trimmed
    };
    // Exclude Microsoft Store / MSIX sandboxed WindowsApps directories (read-only Store-managed).
    if after_drive.starts_with("/program files/windowsapps/") {
        return false;
    }
    if after_drive.starts_with("/program files/")
        || after_drive.starts_with("/program files (x86)/")
    {
        return true;
    }
    ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"]
        .iter()
        .filter_map(std::env::var_os)
        .map(|v| {
            v.to_string_lossy()
                .replace('\\', "/")
                .trim_end_matches('/')
                .to_ascii_lowercase()
        })
        .filter(|p| !p.is_empty())
        .any(|pf| trimmed == pf || trimmed.starts_with(&format!("{pf}/")))
}

/// Detects Windows WinGet per-user installs (`%LOCALAPPDATA%\Microsoft\WinGet\Packages\<id>\...`).
#[must_use]
pub fn detect_winget_install(exe: &Path) -> Option<String> {
    let norm = exe.to_string_lossy().replace('\\', "/");
    let trimmed = norm.strip_prefix("//?/").unwrap_or(&norm);
    let lower = trimmed.to_ascii_lowercase();
    if let Some(idx) = lower.find("/microsoft/winget/packages/") {
        let rest = &trimmed[idx + "/microsoft/winget/packages/".len()..];
        let pkg_dir = rest.split('/').next()?.trim();
        if !pkg_dir.is_empty() {
            let pkg_id = pkg_dir
                .split_once("__")
                .map_or(pkg_dir, |(id, _)| id)
                .trim();
            if !pkg_id.is_empty() {
                return Some(pkg_id.to_owned());
            }
        }
    }
    if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") {
        let prefix = format!(
            "{}/microsoft/winget/packages/",
            local_app_data
                .to_string_lossy()
                .replace('\\', "/")
                .trim_end_matches('/')
                .to_ascii_lowercase()
        );
        if lower.starts_with(&prefix) {
            let rest = &trimmed[prefix.len()..];
            let pkg_dir = rest.split('/').next()?.trim();
            if !pkg_dir.is_empty() {
                let pkg_id = pkg_dir
                    .split_once("__")
                    .map_or(pkg_dir, |(id, _)| id)
                    .trim();
                if !pkg_id.is_empty() {
                    return Some(pkg_id.to_owned());
                }
            }
        }
    }
    None
}

/// Returns `true` when `exe` is located under a per-user Windows MSI install directory
/// (`%LOCALAPPDATA%\Programs\Clustivo\...`).
#[must_use]
pub fn is_windows_per_user_msi_path(exe: &Path) -> bool {
    let norm = exe
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let trimmed = norm.strip_prefix("//?/").unwrap_or(&norm);
    if trimmed.contains("/appdata/local/programs/clustivo/") {
        return true;
    }
    if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") {
        let prefix = format!(
            "{}/programs/clustivo/",
            local_app_data
                .to_string_lossy()
                .replace('\\', "/")
                .trim_end_matches('/')
                .to_ascii_lowercase()
        );
        if trimmed.starts_with(&prefix) {
            return true;
        }
    }
    false
}

/// Detects binaries installed by `cargo install` (`~/.cargo/bin/...` listed in Cargo's
/// `.crates.toml` / `.crates2.json` metadata).
///
/// Prebuilt `cargo-dist` installers also place binaries under `$CARGO_HOME/bin`, but without
/// Cargo install metadata; those must stay self-updatable standalone binaries.
#[must_use]
pub fn detect_cargo_install(exe: &Path) -> Option<String> {
    let norm = exe.to_string_lossy().replace('\\', "/");
    let lower = norm.to_ascii_lowercase();
    let cargo_home = if let Some(idx) = lower.find("/.cargo/bin/") {
        PathBuf::from(&norm[..idx + "/.cargo".len()])
    } else {
        let env_home = std::env::var_os("CARGO_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)?;
        let home_norm = env_home
            .to_string_lossy()
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_ascii_lowercase();
        let bin_prefix = format!("{home_norm}/bin/");
        if !home_norm.is_empty() && lower.starts_with(&bin_prefix) {
            env_home
        } else {
            return None;
        }
    };
    let bin_name = exe.file_name().map(|n| {
        n.to_string_lossy()
            .trim_end_matches(".exe")
            .to_ascii_lowercase()
    })?;
    if bin_name.is_empty() {
        return None;
    }
    let crates2 = cargo_home.join(".crates2.json");
    if let Ok(raw) = std::fs::read_to_string(&crates2)
        && let Ok(value) = serde_json::from_str::<serde_json::Value>(&raw)
        && let Some(installs) = value.get("installs").and_then(serde_json::Value::as_object)
    {
        for (spec, install) in installs {
            let listed = install
                .get("bins")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|bins| {
                    bins.iter().any(|bin| {
                        bin.as_str().is_some_and(|name| {
                            name.trim_end_matches(".exe").to_ascii_lowercase() == bin_name
                        })
                    })
                });
            if listed {
                let pkg = spec.split_whitespace().next().unwrap_or("clustivo-gui");
                return Some(pkg.to_owned());
            }
        }
        return None;
    }
    let crates_toml = cargo_home.join(".crates.toml");
    if let Ok(raw) = std::fs::read_to_string(&crates_toml)
        && let Ok(value) = raw.parse::<toml::Value>()
        && let Some(table) = value.get("v1").and_then(toml::Value::as_table)
    {
        for (spec, bins) in table {
            let listed = bins.as_array().is_some_and(|bins| {
                bins.iter().any(|bin| {
                    bin.as_str().is_some_and(|name| {
                        name.trim_end_matches(".exe").to_ascii_lowercase() == bin_name
                    })
                })
            });
            if listed {
                let pkg = spec.split_whitespace().next().unwrap_or("clustivo-gui");
                return Some(pkg.to_owned());
            }
        }
        return None;
    }
    None
}

/// Returns `true` when `exe` sits inside a root-owned Linux system bin directory.
#[must_use]
pub fn is_linux_system_bin_path(exe: &Path) -> bool {
    let norm = exe.to_string_lossy().replace('\\', "/");
    norm.starts_with("/usr/bin/")
        || norm.starts_with("/usr/sbin/")
        || norm.starts_with("/bin/")
        || norm.starts_with("/sbin/")
}

/// Parses `<path> is owned by <pkg> <ver>` from `pacman -Qo`.
#[must_use]
pub fn parse_pacman_qo_package(stdout: &str) -> Option<String> {
    let line = stdout.lines().map(str::trim).find(|l| !l.is_empty())?;
    let idx = line.find(" is owned by ")?;
    let rest = &line[idx + " is owned by ".len()..];
    let pkg = rest.split_whitespace().next()?.trim();
    is_valid_linux_pkg_name(pkg).then(|| pkg.to_owned())
}

/// Parses `<pkg>[:arch]: <path>` from `dpkg -S` / `dpkg-query -S`.
#[must_use]
pub fn parse_dpkg_s_package(stdout: &str) -> Option<String> {
    let line = stdout.lines().map(str::trim).find(|l| !l.is_empty())?;
    let (lhs, _) = line.split_once(':')?;
    let first_entry = lhs.split(',').next()?.trim();
    let pkg = first_entry.split(':').next()?.trim();
    is_valid_linux_pkg_name(pkg).then(|| pkg.to_owned())
}

/// Parses `<pkg>` from `rpm -qf --queryformat '%{NAME}\n'`.
#[must_use]
pub fn parse_rpm_qf_package(stdout: &str) -> Option<String> {
    let pkg = stdout.lines().map(str::trim).find(|l| !l.is_empty())?;
    if pkg.contains(' ') {
        return None;
    }
    is_valid_linux_pkg_name(pkg).then(|| pkg.to_owned())
}

/// Returns `true` if a file can be created in `dir` by the current user.
#[must_use]
pub fn is_dir_writable(dir: &Path) -> bool {
    tempfile::Builder::new()
        .prefix(".clustivo-write-probe-")
        .tempfile_in(dir)
        .is_ok()
}

#[cfg(target_os = "macos")]
fn is_macos_mount_readonly(path: &Path) -> Option<bool> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let probe_path = if path.exists() {
        path
    } else if let Some(parent) = path.parent() {
        parent
    } else {
        path
    };
    let cstr = CString::new(probe_path.as_os_str().as_bytes()).ok()?;
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: `cstr` is a valid NUL-terminated path and `stat` is a valid stack buffer.
    let rc = unsafe { libc::statfs(cstr.as_ptr(), stat.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    // SAFETY: `statfs` returned 0, guaranteeing `stat` was initialized by the kernel.
    let stat = unsafe { stat.assume_init() };
    Some((u64::from(stat.f_flags) & (libc::MNT_RDONLY as u64)) != 0)
}

#[cfg(not(target_os = "macos"))]
fn is_macos_mount_readonly(_path: &Path) -> Option<bool> {
    None
}

fn is_live_readonly_macos_volume(bundle: &Path) -> bool {
    match is_macos_mount_readonly(bundle) {
        Some(readonly) => readonly,
        None => bundle
            .parent()
            .is_some_and(|parent| parent.exists() && !is_dir_writable(parent)),
    }
}

/// Queries available free bytes on the filesystem containing `dir` via `libc::statvfs` on Unix
/// (avoiding spawning `df` subprocesses). Returns `None` on non-Unix or on `statvfs` failure.
#[cfg(unix)]
#[must_use]
pub fn probe_available_disk_bytes_statvfs(dir: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;

    let c_path = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    // SAFETY: `libc::statvfs` is a plain C POD struct where all-zero bytes are valid.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path` is a valid NUL-terminated path and `stat` is a properly aligned writable
    // `libc::statvfs` struct.
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return None;
    }
    // `f_bavail` and `f_frsize` are `u32` on macOS/32-bit Unix and `u64` on Linux x86_64.
    #[allow(clippy::useless_conversion)]
    let avail = u64::from(stat.f_bavail);
    #[allow(clippy::useless_conversion)]
    let frsize = u64::from(stat.f_frsize);
    Some(avail.saturating_mul(frsize))
}

#[cfg(not(unix))]
#[must_use]
pub fn probe_available_disk_bytes_statvfs(_dir: &Path) -> Option<u64> {
    None
}

fn probe_command_output(program: &str, args: &[&str], timeout: Duration) -> Option<(bool, String)> {
    use std::io::Read as _;

    let mut child = std_command_no_window(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    // Drain stdout concurrently to EOF over a bounded channel so >64 KiB output cannot deadlock
    // the OS pipe buffer and a surviving grandchild holding stdout open can never hang `join()`.
    let (tx, rx) = std::sync::mpsc::sync_channel::<Option<Vec<u8>>>(1);
    std::thread::spawn(move || {
        const MAX_PROBE_STDOUT_BYTES: usize = 256 * 1024;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut read_ok = true;
        loop {
            match stdout.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len() < MAX_PROBE_STDOUT_BYTES {
                        let room = MAX_PROBE_STDOUT_BYTES - buf.len();
                        buf.extend_from_slice(&chunk[..n.min(room)]);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    read_ok = false;
                    break;
                }
            }
        }
        drop(tx.send(read_ok.then_some(buf)));
    });

    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let bytes = rx.recv_timeout(Duration::from_millis(500)).ok().flatten()?;
                return Some((
                    status.success(),
                    String::from_utf8_lossy(&bytes).into_owned(),
                ));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    drop(child.kill());
                    drop(child.wait());
                    drop(rx);
                    return None;
                }
                std::thread::park_timeout(Duration::from_millis(15));
            }
            Err(_) => {
                drop(child.kill());
                drop(child.wait());
                drop(rx);
                return None;
            }
        }
    }
}

fn probe_linux_package_owner(
    orig_exe: &Path,
    canonical_exe: &Path,
) -> Option<(String, String, String)> {
    const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
    let mut probe_paths = Vec::with_capacity(2);
    let can_str = canonical_exe.to_string_lossy().into_owned();
    probe_paths.push(can_str.clone());
    let orig_str = orig_exe.to_string_lossy().into_owned();
    if orig_str != can_str {
        probe_paths.push(orig_str);
    }

    if which::which("pacman").is_ok() {
        for p in &probe_paths {
            if let Some((true, stdout)) =
                probe_command_output("pacman", &["-Qo", p.as_str()], PROBE_TIMEOUT)
                && let Some(pkg) = parse_pacman_qo_package(&stdout)
            {
                let is_foreign =
                    probe_command_output("pacman", &["-Qm", pkg.as_str()], PROBE_TIMEOUT)
                        .is_some_and(|(ok, _)| ok);
                if is_foreign {
                    let cmd = if which::which("paru").is_ok() {
                        format!("paru -Syu {pkg}")
                    } else if which::which("yay").is_ok() {
                        format!("yay -Syu {pkg}")
                    } else {
                        format!("paru -Syu {pkg}")
                    };
                    return Some(("AUR (pacman)".to_owned(), pkg, cmd));
                }
                return Some((
                    "pacman".to_owned(),
                    pkg.clone(),
                    format!("sudo pacman -Syu {pkg}"),
                ));
            }
        }
    }

    let dpkg_bin = if which::which("dpkg-query").is_ok() {
        Some("dpkg-query")
    } else if which::which("dpkg").is_ok() {
        Some("dpkg")
    } else {
        None
    };
    if let Some(bin) = dpkg_bin {
        for p in &probe_paths {
            if let Some((true, stdout)) =
                probe_command_output(bin, &["-S", p.as_str()], PROBE_TIMEOUT)
                && let Some(pkg) = parse_dpkg_s_package(&stdout)
            {
                return Some((
                    "apt / dpkg".to_owned(),
                    pkg.clone(),
                    format!("sudo apt update && sudo apt install --only-upgrade {pkg}"),
                ));
            }
        }
    }

    if which::which("rpm").is_ok() {
        for p in &probe_paths {
            if let Some((true, stdout)) = probe_command_output(
                "rpm",
                &["-qf", "--queryformat", "%{NAME}\\n", p.as_str()],
                PROBE_TIMEOUT,
            ) && let Some(pkg) = parse_rpm_qf_package(&stdout)
            {
                let cmd = if which::which("dnf").is_ok() {
                    format!("sudo dnf upgrade {pkg}")
                } else if which::which("zypper").is_ok() {
                    format!("sudo zypper update {pkg}")
                } else {
                    format!("sudo rpm -Uvh {pkg}")
                };
                return Some(("dnf / rpm".to_owned(), pkg, cmd));
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(os: OsKind, arch: &str) -> PlatformProfile {
        PlatformProfile {
            os,
            arch: arch.to_owned(),
            hostname: "test-host".to_owned(),
            has_helm_cli: false,
            has_kubectl_cli: false,
        }
    }

    #[test]
    fn detects_all_14_install_origins_deterministically() {
        let mac = profile(OsKind::MacOs, "aarch64");
        let linux = profile(OsKind::Linux, "x86_64");
        let win = profile(OsKind::Windows, "x86_64");

        // 1. Homebrew Formula
        assert_eq!(
            detect_install_origin_with_probes(
                Path::new("/opt/homebrew/Cellar/clustivo/0.1.0/bin/clustivo"),
                &mac,
                None,
                None,
                false,
                |_| None,
                |_| false,
                |_| None,
            ),
            InstallOrigin::HomebrewFormula {
                formula: "clustivo".to_owned(),
                relaunch_exe: "/opt/homebrew/opt/clustivo/bin/clustivo".to_owned(),
            }
        );

        // 2. macOS App Translocation
        assert!(matches!(
            detect_install_origin_with_probes(
                Path::new(
                    "/private/var/folders/xx/T/AppTranslocation/ABC/d/Clustivo.app/Contents/MacOS/clustivo"
                ),
                &mac,
                None,
                None,
                false,
                |_| None,
                |_| false,
                |_| None,
            ),
            InstallOrigin::MacAppTranslocation { .. }
        ));

        // 3. macOS read-only DMG (/Volumes/*)
        assert!(matches!(
            detect_install_origin_with_probes(
                Path::new("/Volumes/Clustivo/Clustivo.app/Contents/MacOS/clustivo"),
                &mac,
                None,
                None,
                false,
                |_| None,
                |_| true,
                |_| None,
            ),
            InstallOrigin::MacReadOnlyDmg { .. }
        ));

        // 4. Homebrew Cask (via Caskroom path or probe)
        assert_eq!(
            detect_install_origin_with_probes(
                Path::new("/Applications/Clustivo.app/Contents/MacOS/clustivo"),
                &mac,
                None,
                None,
                false,
                |_| Some("clustivo".to_owned()),
                |_| false,
                |_| None,
            ),
            InstallOrigin::HomebrewCask {
                cask: "clustivo".to_owned(),
            }
        );

        // 5. Mutable macOS .app bundle
        assert_eq!(
            detect_install_origin_with_probes(
                Path::new("/Applications/Clustivo.app/Contents/MacOS/clustivo"),
                &mac,
                None,
                None,
                false,
                |_| None,
                |_| false,
                |_| None,
            ),
            InstallOrigin::MacAppBundle {
                bundle_path: "/Applications/Clustivo.app".to_owned(),
                exe_name: "clustivo".to_owned(),
            }
        );

        // 6. Flatpak
        assert_eq!(
            detect_install_origin_with_probes(
                Path::new("/app/bin/clustivo"),
                &linux,
                None,
                Some("dev.clustivo.app"),
                false,
                |_| None,
                |_| false,
                |_| None,
            ),
            InstallOrigin::LinuxFlatpak {
                app_id: "dev.clustivo.app".to_owned(),
            }
        );

        // 7. Snap
        assert_eq!(
            detect_install_origin_with_probes(
                Path::new("/snap/clustivo/current/bin/clustivo"),
                &linux,
                None,
                None,
                true,
                |_| None,
                |_| false,
                |_| None,
            ),
            InstallOrigin::LinuxSnap {
                package: "clustivo".to_owned(),
            }
        );

        // 8. Nix
        assert_eq!(
            detect_install_origin_with_probes(
                Path::new("/nix/store/abc123-clustivo-0.1.0/bin/clustivo"),
                &linux,
                None,
                None,
                false,
                |_| None,
                |_| false,
                |_| None,
            ),
            InstallOrigin::LinuxNix {
                package: "clustivo".to_owned(),
            }
        );

        // 9. AppImage (absolute accepted, relative ignored fail-safe)
        assert_eq!(
            detect_install_origin_with_probes(
                Path::new("/tmp/.mount_ClustiXYZ/usr/bin/clustivo"),
                &linux,
                Some("/home/dev/Apps/clustivo.AppImage"),
                None,
                false,
                |_| None,
                |_| false,
                |_| None,
            ),
            InstallOrigin::LinuxAppImage {
                appimage_path: "/home/dev/Apps/clustivo.AppImage".to_owned(),
            }
        );
        assert!(matches!(
            detect_install_origin_with_probes(
                Path::new("/home/dev/.local/bin/clustivo"),
                &linux,
                Some("relative.AppImage"),
                None,
                false,
                |_| None,
                |_| false,
                |_| None,
            ),
            InstallOrigin::StandaloneBinary { .. }
        ));
        // AppImage env with `..` traversal or control chars must be rejected fail-safe
        assert!(matches!(
            detect_install_origin_with_probes(
                Path::new("/home/dev/.local/bin/clustivo"),
                &linux,
                Some("/home/dev/../../etc/evil.AppImage"),
                None,
                false,
                |_| None,
                |_| false,
                |_| None,
            ),
            InstallOrigin::StandaloneBinary { .. }
        ));
        // Microsoft Store WindowsApps path must NOT be misclassified as WindowsInstaller MSI
        assert!(!is_windows_program_files_path(Path::new(
            r"C:\Program Files\WindowsApps\Clustivo_0.2.0\clustivo.exe"
        )));

        // 10. Windows Scoop
        assert_eq!(
            detect_install_origin_with_probes(
                Path::new(r"C:\Users\dev\scoop\apps\clustivo\current\clustivo.exe"),
                &win,
                None,
                None,
                false,
                |_| None,
                |_| false,
                |_| None,
            ),
            InstallOrigin::WindowsScoop {
                package: "clustivo".to_owned(),
            }
        );

        // 11. Windows Installer / Program Files (with \\?\ UNC prefix)
        assert!(matches!(
            detect_install_origin_with_probes(
                Path::new(r"\\?\C:\Program Files\Clustivo\bin\clustivo.exe"),
                &win,
                None,
                None,
                false,
                |_| None,
                |_| false,
                |_| None,
            ),
            InstallOrigin::WindowsInstaller { .. }
        ));

        // 12. Binaries under `~/.cargo/bin` without Cargo install metadata are prebuilt
        // cargo-dist / cargo-binstall payloads and must stay self-updatable standalone binaries.
        assert_eq!(
            detect_install_origin_with_probes(
                Path::new("/home/dev/.cargo/bin/clustivo"),
                &linux,
                None,
                None,
                false,
                |_| None,
                |_| false,
                |_| None,
            ),
            InstallOrigin::StandaloneBinary {
                exe_path: "/home/dev/.cargo/bin/clustivo".to_owned(),
            }
        );

        // 12b. cargo-dist shell/ps1 installer writes a receipt in $CARGO_HOME/bin; the
        // hosted installer must remain self-updatable even though the path contains `/.cargo/bin/`.
        let receipt = r#"{"install_prefix":"/home/dev/.cargo","install_layout":"cargo-home","binaries":["clustivo"],"source":{"release_type":"github","owner":"era-oss","name":"clustivo","app_name":"clustivo-gui"},"version":"0.1.3"}"#;
        assert_eq!(
            cargo_dist_install_prefix_from_receipt(receipt),
            Some(PathBuf::from("/home/dev/.cargo"))
        );
        let tmp = tempfile::tempdir().unwrap();
        let receipt_path = tmp.path().join("clustivo-gui-receipt.json");
        std::fs::write(&receipt_path, receipt).unwrap();
        assert!(cargo_dist_receipt_matches_exe(
            Path::new("/home/dev/.cargo/bin/clustivo"),
            std::slice::from_ref(&receipt_path),
        ));
        assert!(!cargo_dist_receipt_matches_exe(
            Path::new("/home/dev/.local/bin/clustivo"),
            std::slice::from_ref(&receipt_path),
        ));
        assert_eq!(
            cargo_dist_install_prefix_from_receipt(
                r#"{"source":{"name":"other"},"install_prefix":"/x"}"#
            ),
            None
        );

        // 12c. `cargo install` metadata marks the binary as externally managed (cargo install).
        let cargo_home = tmp.path().join(".cargo");
        let cargo_bin = cargo_home.join("bin");
        std::fs::create_dir_all(&cargo_bin).unwrap();
        let exe = cargo_bin.join("clustivo");
        std::fs::write(&exe, b"bin").unwrap();
        assert_eq!(detect_cargo_install(&exe), None);
        std::fs::write(
            cargo_home.join(".crates2.json"),
            r#"{"installs":{"clustivo-gui 0.1.3 (path+file:///repo)":{"bins":["clustivo"]}}}"#,
        )
        .unwrap();
        assert_eq!(detect_cargo_install(&exe), Some("clustivo-gui".to_owned()));
        assert_eq!(
            detect_install_origin_with_probes(
                &exe,
                &linux,
                None,
                None,
                false,
                |_| None,
                |_| false,
                |_| None,
            ),
            InstallOrigin::CargoInstall {
                crate_name: "clustivo-gui".to_owned(),
            }
        );

        // 13. Linux Distro Packages (AUR/pacman, apt/dpkg, dnf/rpm) + `/usr/bin/*` fallback
        assert_eq!(
            detect_install_origin_with_probes(
                Path::new("/usr/bin/clustivo"),
                &linux,
                None,
                None,
                false,
                |_| None,
                |_| false,
                |_| Some((
                    "AUR (pacman)".to_owned(),
                    "clustivo-bin".to_owned(),
                    "paru -Syu clustivo-bin".to_owned(),
                )),
            ),
            InstallOrigin::LinuxDistroPackage {
                manager: "AUR (pacman)".to_owned(),
                package: "clustivo-bin".to_owned(),
                upgrade_command: "paru -Syu clustivo-bin".to_owned(),
            }
        );
        assert!(matches!(
            detect_install_origin_with_probes(
                Path::new("/usr/bin/clustivo"),
                &linux,
                None,
                None,
                false,
                |_| None,
                |_| false,
                |_| None,
            ),
            InstallOrigin::LinuxDistroPackage { .. }
        ));

        // 11b. Windows WinGet per-user & per-user MSI installs (`T1-15`)
        assert!(matches!(
            detect_install_origin_with_probes(
                Path::new(r"C:\Users\dev\AppData\Local\Programs\Clustivo\clustivo.exe"),
                &win,
                None,
                None,
                false,
                |_| None,
                |_| false,
                |_| None,
            ),
            InstallOrigin::WindowsInstaller { .. }
        ));
        let winget_exe = Path::new(
            r"C:\Users\dev\AppData\Local\Microsoft\WinGet\Packages\Clustivo.Clustivo_Microsoft.Winget.Source_8wekyb3d8bbwe\clustivo.exe",
        );
        assert_eq!(
            detect_winget_install(winget_exe).as_deref(),
            Some("Clustivo.Clustivo_Microsoft.Winget.Source_8wekyb3d8bbwe")
        );
        assert!(matches!(
            detect_install_origin_with_probes(
                winget_exe,
                &win,
                None,
                None,
                false,
                |_| None,
                |_| false,
                |_| None,
            ),
            InstallOrigin::WindowsInstaller { .. }
        ));

        // 14. Standalone Binary (Linux ~/.local/bin & Windows portable)
        assert!(matches!(
            detect_install_origin_with_probes(
                Path::new("/home/dev/.local/bin/clustivo"),
                &linux,
                None,
                None,
                false,
                |_| None,
                |_| false,
                |_| None,
            ),
            InstallOrigin::StandaloneBinary { .. }
        ));
        assert!(matches!(
            detect_install_origin_with_probes(
                Path::new(r"C:\Users\dev\Tools\clustivo\clustivo.exe"),
                &win,
                None,
                None,
                false,
                |_| None,
                |_| false,
                |_| None,
            ),
            InstallOrigin::StandaloneBinary { .. }
        ));
    }

    #[test]
    fn parses_linux_pkg_manager_outputs_and_rejects_bad_names() {
        assert_eq!(
            parse_pacman_qo_package("/usr/bin/clustivo is owned by clustivo-bin 0.1.0-1\n"),
            Some("clustivo-bin".to_owned())
        );
        assert_eq!(
            parse_dpkg_s_package("clustivo:amd64: /usr/bin/clustivo\n"),
            Some("clustivo".to_owned())
        );
        assert_eq!(
            parse_rpm_qf_package("clustivo-gui\n"),
            Some("clustivo-gui".to_owned())
        );
        assert_eq!(
            homebrew_formula_for_exe(Path::new("/opt/homebrew/Cellar/-evil/1.0/bin/x")),
            None
        );
        assert_eq!(
            homebrew_formula_for_exe(Path::new(
                "/opt/homebrew/Cellar/clustivo/0.1.0/bin/clustivo"
            )),
            Some((
                "clustivo".to_owned(),
                PathBuf::from("/opt/homebrew/opt/clustivo/bin/clustivo"),
            ))
        );
    }
}

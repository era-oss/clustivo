//! Pure-Rust self-updating trampoline, atomic `0o600` handoff manifest (`update_handoff.json`),
//! 3-OS atomic swap/rollback, 3-second crash-rollback watchdog, and single-instance retry helper
//! (`F-17.4`). Zero `/bin/sh -c` or Windows `.ps1` scripts.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clustivo_types::{AppError, ErrorKind, InstallOrigin, RollbackState, UpdateHandoffManifest};

use crate::StandardPaths;
use crate::process::std_command_no_window;
use crate::updater::crypto::{Sha256Hasher, sha256_hex_matches, validate_app_bundle};
use crate::updater::origin::enclosing_app_bundle;
use crate::updater::plist::plist_string_values_bytes;

/// Filename inside `state_dir` holding the atomic self-update handoff manifest.
pub const UPDATE_HANDOFF_FILENAME: &str = "update_handoff.json";

/// Filename inside `state_dir` holding the persistent self-update trampoline diagnostic log.
pub const UPDATE_TRAMPOLINE_LOG_FILENAME: &str = "update-trampoline.log";

const MAX_TRAMPOLINE_LOG_BYTES: u64 = 256 * 1024;

/// Maximum duration waiting for `parent_pid` to exit gracefully before escalating signals.
pub const DEFAULT_PARENT_WAIT_TIMEOUT: Duration = Duration::from_secs(10);

/// Post-launch crash watchdog duration for direct binary relaunches (`3 seconds`): non-zero exits
/// inside this window trigger automatic `.old` rollback.
pub const DEFAULT_CRASH_WATCHDOG_DURATION: Duration = Duration::from_secs(3);

/// Post-launch confirmation watchdog duration for macOS `.app` bundle relaunches via
/// `/usr/bin/open -n` (`30 seconds`), comfortably exceeding [`POST_UPDATE_LOCK_RETRY_MAX`] (`5s`)
/// and cold Gatekeeper/LaunchServices startup latency (`DR-46`).
pub const DEFAULT_MACOS_APP_WATCHDOG_DURATION: Duration = Duration::from_secs(30);

/// Single-instance lock retry budget for normal launches (`3 seconds`).
pub const NORMAL_LAUNCH_LOCK_RETRY_MAX: Duration = Duration::from_secs(3);

/// Widened single-instance lock retry budget when launched with `--post-update-handoff` (`5 seconds`).
pub const POST_UPDATE_LOCK_RETRY_MAX: Duration = Duration::from_secs(5);

const LOCK_RETRY_BACKOFF_INITIAL_MS: u64 = 50;
const LOCK_RETRY_BACKOFF_MAX_MS: u64 = 250;
const LOCK_RETRY_BACKOFF_STEP_MS: u64 = 50;
const SMOKE_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const STALE_UPDATE_DIR_MAX_AGE: Duration = Duration::from_secs(24 * 3600);
const STALE_BUNDLE_BACKUP_MAX_AGE: Duration = Duration::from_secs(3600);

/// Request parameters passed to [`stage_and_verify_update`].
#[derive(Clone, Debug)]
pub struct StageUpdateRequest {
    pub state_dir: PathBuf,
    pub previous_version: String,
    pub target_version: String,
    pub sha256_verified: String,
    pub origin: InstallOrigin,
    pub staged_binary: PathBuf,
    pub target_binary: PathBuf,
    pub relaunch_target: Option<PathBuf>,
    pub relaunch_args: Vec<String>,
    pub pending_msi: Option<PathBuf>,
    pub pending_dmg: Option<PathBuf>,
    pub macos_app_bundle: Option<PathBuf>,
    pub run_smoke_probe: bool,
    pub already_swapped: bool,
}

/// Tunable runtime knobs for [`run_staged_update_trampoline_with_options`].
#[derive(Clone, Copy, Debug)]
pub struct TrampolineOptions {
    pub parent_wait_timeout: Duration,
    pub crash_watchdog_duration: Duration,
}

impl Default for TrampolineOptions {
    fn default() -> Self {
        Self {
            parent_wait_timeout: DEFAULT_PARENT_WAIT_TIMEOUT,
            crash_watchdog_duration: DEFAULT_CRASH_WATCHDOG_DURATION,
        }
    }
}

/// Outcome returned when [`run_staged_update_trampoline_with_options`] finishes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrampolineOutcome {
    pub state: RollbackState,
    pub backup_path: Option<PathBuf>,
    pub launched_pid: Option<u32>,
    pub detail: String,
}

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Returns `state_dir/update_handoff.json`.
#[must_use]
pub fn handoff_manifest_path(state_dir: &Path) -> PathBuf {
    state_dir.join(UPDATE_HANDOFF_FILENAME)
}

/// Reads and validates [`UpdateHandoffManifest`] from `manifest_path`, refusing symlinks.
pub fn read_handoff_manifest(
    manifest_path: &Path,
) -> Result<Option<UpdateHandoffManifest>, AppError> {
    let Ok(meta) = std::fs::symlink_metadata(manifest_path) else {
        return Ok(None);
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(AppError::validation(format!(
            "refusing non-regular or symlinked update handoff manifest `{}`",
            manifest_path.display()
        )));
    }
    let raw = std::fs::read_to_string(manifest_path)?;
    let parsed: UpdateHandoffManifest = serde_json::from_str(&raw)
        .map_err(|e| AppError::validation(format!("corrupt update handoff manifest JSON: {e}")))?;
    Ok(Some(parsed))
}

/// Atomically persists [`UpdateHandoffManifest`] with restrictive `0o600` file permissions
/// (`0o700` parent dir) on Unix, rejecting symlink paths.
pub fn write_handoff_manifest_atomic(
    manifest_path: &Path,
    manifest: &UpdateHandoffManifest,
) -> Result<(), AppError> {
    if let Ok(meta) = std::fs::symlink_metadata(manifest_path)
        && meta.file_type().is_symlink()
    {
        return Err(AppError::validation(format!(
            "refusing to overwrite symlink `{}`",
            manifest_path.display()
        )));
    }
    let parent = manifest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| AppError::validation("manifest path missing parent directory"))?;
    std::fs::create_dir_all(parent)?;
    clamp_dir_0700(parent);

    let json = serde_json::to_vec_pretty(manifest)?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".clustivo-handoff-")
        .suffix(".tmp")
        .tempfile_in(parent)?;
    tmp.write_all(&json)?;
    tmp.as_file().sync_all()?;
    clamp_file_0600(tmp.path());
    tmp.persist(manifest_path)
        .map_err(|e| AppError::from(e.error))?;
    clamp_file_0600(manifest_path);
    Ok(())
}

/// Stages an already-verified update, optionally runs a pre-quit `--version` smoke probe on the
/// staged binary, and atomically writes `update_handoff.json`.
pub fn stage_and_verify_update(
    req: &StageUpdateRequest,
) -> Result<UpdateHandoffManifest, AppError> {
    ensure_regular_non_symlink(&req.staged_binary, "staged_binary")?;
    #[cfg(unix)]
    ensure_executable_mode(&req.staged_binary)?;

    if req.run_smoke_probe {
        run_version_smoke_probe(&req.staged_binary)?;
    }

    let now_ms = now_epoch_ms();
    let backup_binary = if req.already_swapped {
        default_backup_path(&req.target_binary)
            .filter(|p| std::fs::symlink_metadata(p).is_ok())
            .map(|p| p.to_string_lossy().into_owned())
    } else {
        None
    };
    let manifest = UpdateHandoffManifest {
        schema_version: 1,
        state: if req.already_swapped {
            RollbackState::AppliedUnverified
        } else {
            RollbackState::PendingSwap
        },
        created_at_ms: now_ms,
        updated_at_ms: now_ms,
        parent_pid: std::process::id(),
        previous_version: req.previous_version.clone(),
        target_version: req.target_version.clone(),
        sha256_verified: req.sha256_verified.clone(),
        origin: req.origin.clone(),
        staged_binary: req.staged_binary.to_string_lossy().into_owned(),
        target_binary: req.target_binary.to_string_lossy().into_owned(),
        backup_binary,
        relaunch_target: req
            .relaunch_target
            .as_ref()
            .or(Some(&req.target_binary))
            .map(|p| p.to_string_lossy().into_owned()),
        relaunch_args: req.relaunch_args.clone(),
        pending_msi: req
            .pending_msi
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        pending_dmg: req
            .pending_dmg
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        macos_app_bundle: req
            .macos_app_bundle
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        already_swapped: req.already_swapped,
        failure_reason: None,
    };

    let mpath = handoff_manifest_path(&req.state_dir);
    write_handoff_manifest_atomic(&mpath, &manifest)?;
    Ok(manifest)
}

/// Runs a bounded `5s` pre-quit `--version` smoke probe against `staged_bin`.
pub fn run_version_smoke_probe(staged_bin: &Path) -> Result<(), AppError> {
    let mut child = std_command_no_window(staged_bin)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| {
            AppError::internal(format!(
                "pre-quit smoke probe failed spawning `{}` --version: {err}",
                staged_bin.display()
            ))
        })?;

    // Drain stdout and stderr concurrently to EOF (discarding bytes past `MAX_PIPE_BYTES` to avoid
    // triggering `SIGPIPE` on large output) and report over bounded channels so a surviving
    // grandchild holding a pipe open can never deadlock `join()`.
    let spawn_pipe_drainer = |pipe: Option<std::process::ChildStdout>,
                              err_pipe: Option<std::process::ChildStderr>|
     -> std::sync::mpsc::Receiver<Option<Vec<u8>>> {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        std::thread::spawn(move || {
            const MAX_PIPE_BYTES: usize = 64 * 1024;
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let mut read_ok = true;
            let mut drain = |reader: &mut dyn std::io::Read| {
                loop {
                    match reader.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            if buf.len() < MAX_PIPE_BYTES {
                                let room = MAX_PIPE_BYTES - buf.len();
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
            };
            if let Some(mut p) = pipe {
                drain(&mut p);
            }
            if let Some(mut p) = err_pipe {
                drain(&mut p);
            }
            drop(tx.send(read_ok.then_some(buf)));
        });
        rx
    };
    let stdout_rx = spawn_pipe_drainer(child.stdout.take(), None);
    let stderr_rx = spawn_pipe_drainer(None, child.stderr.take());

    let deadline = Instant::now() + SMOKE_PROBE_TIMEOUT;
    loop {
        if let Some(status) = child.try_wait()? {
            let drain_wait = Duration::from_millis(500);
            let stdout_bytes = stdout_rx
                .recv_timeout(drain_wait)
                .ok()
                .flatten()
                .unwrap_or_default();
            let stderr_bytes = stderr_rx
                .recv_timeout(drain_wait)
                .ok()
                .flatten()
                .unwrap_or_default();
            if !status.success() {
                let stderr = String::from_utf8_lossy(&stderr_bytes);
                return Err(AppError::validation(format!(
                    "staged binary `{}` failed pre-quit `--version` smoke probe (exit {:?}): {}",
                    staged_bin.display(),
                    status.code(),
                    stderr.trim()
                )));
            }
            if stdout_bytes.is_empty() {
                return Err(AppError::validation(format!(
                    "staged binary `{}` emitted empty stdout on `--version` smoke probe",
                    staged_bin.display()
                )));
            }
            return Ok(());
        }
        if Instant::now() >= deadline {
            drop(child.kill());
            drop(child.wait());
            drop(stdout_rx);
            drop(stderr_rx);
            return Err(AppError::internal(format!(
                "staged binary `{}` timed out during `--version` smoke probe",
                staged_bin.display()
            )));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Copies `target_exe` to an isolated trampoline copy inside `stage_dir` so Windows MSI
/// self-updates never execute the trampoline directly from a locked `Program Files` binary
/// (`T1-11`).
pub fn stage_trampoline_copy(target_exe: &Path, stage_dir: &Path) -> Result<PathBuf, AppError> {
    ensure_regular_non_symlink(target_exe, "target_exe")?;
    if let Ok(meta) = std::fs::symlink_metadata(stage_dir)
        && meta.file_type().is_symlink()
    {
        return Err(AppError::validation(format!(
            "refusing symlinked trampoline stage_dir `{}`",
            stage_dir.display()
        )));
    }
    crate::paths::ensure_private_dir(stage_dir)?;

    let has_exe_ext = target_exe
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
    let copy_name = if cfg!(windows) || has_exe_ext {
        "clustivo-trampoline.exe"
    } else {
        "clustivo-trampoline"
    };
    let dest = stage_dir.join(copy_name);
    if let Ok(meta) = std::fs::symlink_metadata(&dest)
        && meta.file_type().is_symlink()
    {
        return Err(AppError::validation(format!(
            "refusing symlinked trampoline copy destination `{}`",
            dest.display()
        )));
    }
    ensure_trampoline_not_target_exe(&dest, target_exe)?;

    let mut src = open_regular_non_symlink(target_exe, "target_exe")?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".clustivo-trampoline-")
        .suffix(".tmp")
        .tempfile_in(stage_dir)?;
    std::io::copy(&mut src, tmp.as_file_mut())?;
    tmp.as_file().sync_all()?;
    #[cfg(unix)]
    ensure_executable_mode(tmp.path())?;
    tmp.persist(&dest).map_err(|e| AppError::from(e.error))?;
    #[cfg(unix)]
    ensure_executable_mode(&dest)?;
    #[cfg(target_os = "macos")]
    drop(
        std_command_no_window("/usr/bin/xattr")
            .args(["-d", "com.apple.quarantine", "--"])
            .arg(&dest)
            .output(),
    );
    Ok(dest)
}

/// Guards Windows MSI trampoline execution against running from the live `target_exe` binary
/// (which would hold an exclusive OS file lock that blocks `msiexec.exe` overwrite, `T1-11`).
pub fn ensure_trampoline_not_target_exe(
    current_exe: &Path,
    target_exe: &Path,
) -> Result<(), AppError> {
    let normalize = |p: &Path| -> String {
        let can = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        let s = can.to_string_lossy().replace('\\', "/");
        let stripped = s.strip_prefix("//?/").unwrap_or(&s);
        if cfg!(windows) {
            stripped.to_ascii_lowercase()
        } else {
            stripped.to_owned()
        }
    };
    let cur = normalize(current_exe);
    let tgt = normalize(target_exe);
    if !cur.is_empty() && cur == tgt {
        return Err(AppError::validation(format!(
            "refusing to execute Windows MSI trampoline from live target executable `{}`; copy trampoline into stage_dir via stage_trampoline_copy first",
            target_exe.display()
        )));
    }
    Ok(())
}

/// Spawns the detached pure-Rust trampoline (`<staged_binary> --apply-staged-update --manifest <path>`)
/// with zero shell scripts and `CREATE_NO_WINDOW` on Windows.
pub fn spawn_staged_update_trampoline(
    manifest_path: &Path,
    staged_binary: &Path,
) -> Result<(), AppError> {
    ensure_regular_non_symlink(staged_binary, "staged_binary")?;
    ensure_regular_non_symlink(manifest_path, "manifest_path")?;

    let mut cmd = Command::new(staged_binary);
    cmd.arg("--apply-staged-update")
        .arg("--manifest")
        .arg(manifest_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(open_trampoline_stderr_stdio(manifest_path));
    configure_detached(&mut cmd);

    append_trampoline_log(
        manifest_path,
        &format!(
            "spawning detached trampoline `{}` for manifest `{}`",
            staged_binary.display(),
            manifest_path.display()
        ),
    );
    let mut child = cmd.spawn().map_err(|err| {
        let app_err = AppError::internal(format!(
            "failed spawning staged update trampoline `{}`: {err}",
            staged_binary.display()
        ));
        append_trampoline_log(manifest_path, &format!("SPAWN FAILED: {app_err}"));
        app_err
    })?;
    // Brief grace check: catch immediate dyld/codesign/CLI failures before the parent app quits.
    std::thread::sleep(Duration::from_millis(25));
    if let Ok(Some(status)) = child.try_wait()
        && !status.success()
    {
        let err = AppError::internal(format!(
            "staged update trampoline `{}` exited immediately with {status} (see update-trampoline.log)",
            staged_binary.display()
        ));
        append_trampoline_log(manifest_path, &format!("IMMEDIATE EXIT: {err}"));
        return Err(err);
    }
    Ok(())
}

/// Executes the pure-Rust staged-update trampoline lifecycle using production timeouts.
pub fn run_staged_update_trampoline(manifest_path: &Path) -> Result<TrampolineOutcome, AppError> {
    run_staged_update_trampoline_with_options(manifest_path, TrampolineOptions::default())
}

/// Returns `state_dir/update-trampoline.log`.
#[must_use]
pub fn trampoline_log_path(state_dir: &Path) -> PathBuf {
    state_dir.join(UPDATE_TRAMPOLINE_LOG_FILENAME)
}

/// Best-effort append of a timestamped diagnostic line to `<state_dir>/update-trampoline.log`
/// (`0o600` on Unix) so detached trampoline failures are never lost to `/dev/null`.
pub fn append_trampoline_log(manifest_path: &Path, message: &str) {
    let Some(parent) = manifest_path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return;
    };
    drop(std::fs::create_dir_all(parent));
    clamp_dir_0700(parent);
    let log_path = trampoline_log_path(parent);
    if let Ok(meta) = std::fs::symlink_metadata(&log_path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return;
        }
        if meta.len() >= MAX_TRAMPOLINE_LOG_BYTES {
            let rotated = append_path_suffix(&log_path, ".old");
            drop(std::fs::rename(&log_path, &rotated));
        }
    }
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
    {
        let ts_ms = now_epoch_ms();
        let pid = std::process::id();
        let single_line = message.replace(['\r', '\n'], " ");
        drop(writeln!(file, "[{ts_ms}] [pid={pid}] {single_line}"));
        drop(file.flush());
        clamp_file_0600(&log_path);
    }
}

fn map_bundle_io_error(context: &str, err: std::io::Error) -> AppError {
    let kind = if err.kind() == std::io::ErrorKind::PermissionDenied {
        ErrorKind::Forbidden
    } else {
        ErrorKind::Internal
    };
    AppError::new(kind, format!("{context}: {err}"))
}

/// Persists a pre-relaunch failure onto `manifest` (`RolledBack` + `failure_reason`) and
/// best-effort relaunches the untouched previous target so clicking Restart never silently exits.
fn record_trampoline_failure_and_relaunch(
    manifest_path: &Path,
    manifest: &mut UpdateHandoffManifest,
    err: &AppError,
) {
    append_trampoline_log(manifest_path, &format!("FATAL: {err}"));
    manifest.state = RollbackState::RolledBack;
    manifest.updated_at_ms = now_epoch_ms();
    manifest.failure_reason = Some(err.to_string());
    drop(write_handoff_manifest_atomic(manifest_path, manifest));

    // Only attempt recovery relaunch when the original binary/bundle was NOT left swapped into a
    // broken state (pre-swap failure or completed rollback).
    if let Some(relaunch_str) = manifest
        .relaunch_target
        .clone()
        .or_else(|| Some(manifest.target_binary.clone()))
        .filter(|s| !s.is_empty())
    {
        let relaunch_exe = PathBuf::from(&relaunch_str);
        match spawn_relaunched_target(&relaunch_exe, &manifest.relaunch_args) {
            Ok(_) => append_trampoline_log(
                manifest_path,
                &format!(
                    "recovery relaunch spawned for previous target `{}`",
                    relaunch_exe.display()
                ),
            ),
            Err(relaunch_err) => append_trampoline_log(
                manifest_path,
                &format!(
                    "recovery relaunch failed for `{}`: {relaunch_err}",
                    relaunch_exe.display()
                ),
            ),
        }
    }
}

/// Executes the pure-Rust staged-update trampoline with configurable timeouts:
/// 1. Waits for `parent_pid` to exit cleanly (`kill(0)` → `SIGTERM` → `SIGKILL` on Unix;
///    `WaitForSingleObject` → `TerminateProcess` on Windows).
/// 2. Applies 3-OS atomic swap (`.old` backup) or Windows MSI (`/passive /norestart`).
/// 3. Persists `AppliedUnverified` to `update_handoff.json` (`0o600`).
/// 4. Relaunches the updated binary and watches 3 seconds for early non-zero exit; any crash
///    automatically rolls back `.old` and marks `RolledBack`.
pub fn run_staged_update_trampoline_with_options(
    manifest_path: &Path,
    opts: TrampolineOptions,
) -> Result<TrampolineOutcome, AppError> {
    append_trampoline_log(
        manifest_path,
        &format!("trampoline start manifest=`{}`", manifest_path.display()),
    );
    let mut manifest = match read_handoff_manifest(manifest_path) {
        Ok(Some(m)) => m,
        Ok(None) => {
            let err = AppError::not_found(format!(
                "update handoff manifest not found at `{}`",
                manifest_path.display()
            ));
            append_trampoline_log(manifest_path, &format!("FATAL: {err}"));
            return Err(err);
        }
        Err(err) => {
            append_trampoline_log(manifest_path, &format!("FATAL: {err}"));
            return Err(err);
        }
    };

    if !matches!(
        manifest.state,
        RollbackState::PendingSwap | RollbackState::AppliedUnverified
    ) {
        let detail = format!("handoff manifest already finalized in {:?}", manifest.state);
        append_trampoline_log(manifest_path, &detail);
        return Ok(TrampolineOutcome {
            state: manifest.state,
            backup_path: manifest.backup_binary.as_ref().map(PathBuf::from),
            launched_pid: None,
            detail,
        });
    }

    if manifest.parent_pid == 1 {
        let err = AppError::validation("refusing unsafe parent_pid `1` in update handoff manifest");
        append_trampoline_log(manifest_path, &format!("FATAL: {err}"));
        return Err(err);
    }
    if manifest.parent_pid != 0 && manifest.parent_pid != std::process::id() {
        append_trampoline_log(
            manifest_path,
            &format!("waiting for parent_pid={}", manifest.parent_pid),
        );
        if let Err(err) = wait_and_stop_parent_pid(manifest.parent_pid, opts.parent_wait_timeout) {
            record_trampoline_failure_and_relaunch(manifest_path, &mut manifest, &err);
            return Err(err);
        }
        append_trampoline_log(
            manifest_path,
            &format!("parent_pid={} exited", manifest.parent_pid),
        );
    }

    if !manifest.already_swapped {
        let staged_path = PathBuf::from(&manifest.staged_binary);
        let target_path = PathBuf::from(&manifest.target_binary);
        let swap_res: Result<Option<PathBuf>, AppError> = (|| {
            ensure_regular_non_symlink(&staged_path, "staged_binary")?;
            if let Some(ref msi_str) = manifest.pending_msi {
                verify_file_sha256(Path::new(msi_str), &manifest.sha256_verified, "pending_msi")?;
                #[cfg(windows)]
                {
                    run_windows_msi_direct(Path::new(msi_str), &target_path)?;
                    Ok(None)
                }
                #[cfg(not(windows))]
                {
                    Err(AppError::unsupported(format!(
                        "Windows MSI `{msi_str}` can only be installed on Windows"
                    )))
                }
            } else if let Some(ref dmg_str) = manifest.pending_dmg {
                let bundle_str = manifest.macos_app_bundle.as_deref().ok_or_else(|| {
                    AppError::validation(
                        "macOS .dmg handoff manifest missing `macos_app_bundle` target",
                    )
                })?;
                verify_file_sha256(Path::new(dmg_str), &manifest.sha256_verified, "pending_dmg")?;
                let exe_name = match &manifest.origin {
                    InstallOrigin::MacAppBundle { exe_name, .. } if !exe_name.is_empty() => {
                        exe_name.as_str()
                    }
                    _ => "clustivo",
                };
                append_trampoline_log(
                    manifest_path,
                    &format!(
                        "installing macOS dmg=`{dmg_str}` -> bundle=`{bundle_str}` exe=`{exe_name}`"
                    ),
                );
                install_macos_dmg_bundle(Path::new(dmg_str), Path::new(bundle_str), exe_name)
            } else if manifest.macos_app_bundle.is_some()
                || matches!(manifest.origin, InstallOrigin::MacAppBundle { .. })
            {
                Err(AppError::validation(
                    "macOS .app bundle update manifest missing verified `pending_dmg` payload; refusing self-copy",
                ))
            } else {
                let staged_can =
                    std::fs::canonicalize(&staged_path).unwrap_or_else(|_| staged_path.clone());
                let target_can =
                    std::fs::canonicalize(&target_path).unwrap_or_else(|_| target_path.clone());
                if staged_can == target_can {
                    return Err(AppError::validation(format!(
                        "refusing no-op self-copy where staged_binary equals target_binary (`{}`)",
                        target_path.display()
                    )));
                }
                atomic_swap_file_from_path_verified(
                    &staged_path,
                    &target_path,
                    Some(&manifest.sha256_verified),
                )
            }
        })();
        match swap_res {
            Ok(backup) => {
                append_trampoline_log(
                    manifest_path,
                    &format!(
                        "swap succeeded v{} -> v{} backup={:?}",
                        manifest.previous_version, manifest.target_version, backup
                    ),
                );
                manifest.backup_binary = backup.map(|p| p.to_string_lossy().into_owned());
            }
            Err(err) => {
                record_trampoline_failure_and_relaunch(manifest_path, &mut manifest, &err);
                return Err(err);
            }
        }
        manifest.state = RollbackState::AppliedUnverified;
        manifest.updated_at_ms = now_epoch_ms();
        if let Err(err) = write_handoff_manifest_atomic(manifest_path, &manifest) {
            append_trampoline_log(
                manifest_path,
                &format!("failed persisting AppliedUnverified manifest: {err}"),
            );
            return Err(err);
        }
    } else if let Some(ref msi_str) = manifest.pending_msi {
        let msi_res: Result<(), AppError> = (|| {
            verify_file_sha256(Path::new(msi_str), &manifest.sha256_verified, "pending_msi")?;
            #[cfg(windows)]
            {
                run_windows_msi_direct(Path::new(msi_str), Path::new(&manifest.target_binary))
            }
            #[cfg(not(windows))]
            {
                Err(AppError::unsupported(format!(
                    "Windows MSI `{msi_str}` can only be installed on Windows"
                )))
            }
        })();
        if let Err(err) = msi_res {
            record_trampoline_failure_and_relaunch(manifest_path, &mut manifest, &err);
            return Err(err);
        }
    }

    let Some(relaunch_str) = manifest
        .relaunch_target
        .clone()
        .or_else(|| Some(manifest.target_binary.clone()))
        .filter(|s| !s.is_empty())
    else {
        return Ok(TrampolineOutcome {
            state: manifest.state,
            backup_path: manifest.backup_binary.as_ref().map(PathBuf::from),
            launched_pid: None,
            detail: "swapped successfully (no relaunch target configured)".to_owned(),
        });
    };

    let relaunch_exe = PathBuf::from(&relaunch_str);
    append_trampoline_log(
        manifest_path,
        &format!("spawning relaunched target `{}`", relaunch_exe.display()),
    );
    let mut child = match spawn_relaunched_target(&relaunch_exe, &manifest.relaunch_args) {
        Ok(c) => c,
        Err(err) => {
            append_trampoline_log(manifest_path, &format!("relaunch spawn failed: {err}"));
            manifest.failure_reason = Some(err.to_string());
            manifest.updated_at_ms = now_epoch_ms();
            drop(write_handoff_manifest_atomic(manifest_path, &manifest));
            return Err(err);
        }
    };
    let launched_pid = Some(child.id());

    let is_macos_bundle = cfg!(target_os = "macos") && is_macos_app_bundle_path(&relaunch_exe);
    let effective_watchdog =
        effective_relaunch_watchdog_duration(is_macos_bundle, opts.crash_watchdog_duration);
    let verdict = if is_macos_bundle {
        monitor_macos_app_relaunch_watchdog(manifest_path, &mut child, effective_watchdog)?
    } else {
        monitor_post_launch_watchdog(&mut child, effective_watchdog)?
    };
    match verdict {
        WatchdogVerdict::Healthy => {
            // Preserve `Confirmed` if the newly launched app already confirmed boot while the
            // watchdog was running.
            if let Ok(Some(current)) = read_handoff_manifest(manifest_path)
                && current.state == RollbackState::Confirmed
            {
                append_trampoline_log(manifest_path, "updated target confirmed startup");
                return Ok(TrampolineOutcome {
                    state: RollbackState::Confirmed,
                    backup_path: current.backup_binary.as_ref().map(PathBuf::from),
                    launched_pid,
                    detail: format!(
                        "updated target `{}` confirmed clean startup within {}ms watchdog",
                        relaunch_exe.display(),
                        effective_watchdog.as_millis()
                    ),
                });
            }
            manifest.updated_at_ms = now_epoch_ms();
            write_handoff_manifest_atomic(manifest_path, &manifest)?;
            append_trampoline_log(
                manifest_path,
                &format!(
                    "updated target passed {}ms watchdog",
                    effective_watchdog.as_millis()
                ),
            );
            Ok(TrampolineOutcome {
                state: RollbackState::AppliedUnverified,
                backup_path: manifest.backup_binary.as_ref().map(PathBuf::from),
                launched_pid,
                detail: format!(
                    "updated binary `{}` passed {}ms post-launch watchdog",
                    relaunch_exe.display(),
                    effective_watchdog.as_millis()
                ),
            })
        }
        WatchdogVerdict::Crashed(reason) => {
            append_trampoline_log(
                manifest_path,
                &format!("watchdog detected failure: {reason}; rolling back"),
            );
            // Release the OS child handle before rolling back the executable or `.app` directory
            // (prevents Windows handle-retention conflicts during directory/binary rename).
            drop(child);
            let mut rollback_err: Option<AppError> = None;
            if let Some(ref bkp_str) = manifest.backup_binary {
                let bkp = Path::new(bkp_str);
                if let Some(ref bundle_str) = manifest.macos_app_bundle
                    && std::fs::symlink_metadata(bkp)
                        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
                {
                    let bundle_path = Path::new(bundle_str);
                    if let Err(err) = rollback_app_bundle_directory(bkp, bundle_path) {
                        #[cfg(target_os = "macos")]
                        let fallback_res = if err.kind == ErrorKind::Forbidden {
                            rollback_app_bundle_privileged(bkp, bundle_path)
                        } else {
                            Err(err)
                        };
                        #[cfg(not(target_os = "macos"))]
                        let fallback_res: Result<(), AppError> = Err(err);
                        if let Err(final_err) = fallback_res {
                            rollback_err = Some(final_err);
                        }
                    }
                } else if bkp.exists() {
                    let target = Path::new(&manifest.target_binary);
                    if let Err(err) = rollback_binary_from_backup(bkp, target) {
                        rollback_err = Some(err);
                    }
                }
            }
            if let Some(rb_err) = rollback_err {
                append_trampoline_log(manifest_path, &format!("rollback FAILED: {rb_err}"));
                manifest.updated_at_ms = now_epoch_ms();
                manifest.failure_reason = Some(format!("{reason}; rollback failed: {rb_err}"));
                drop(write_handoff_manifest_atomic(manifest_path, &manifest));
                return Err(rb_err);
            }
            manifest.state = RollbackState::RolledBack;
            manifest.updated_at_ms = now_epoch_ms();
            manifest.failure_reason = Some(reason.clone());
            write_handoff_manifest_atomic(manifest_path, &manifest)?;
            append_trampoline_log(
                manifest_path,
                &format!("rollback complete ({reason}); relaunching restored app"),
            );
            // Only auto-relaunch the restored bundle on macOS production path when `relaunch_exe`
            // is a `.app` bundle; direct binary test watchdogs already assert no extra process.
            if is_macos_bundle
                && let Err(relaunch_err) =
                    spawn_relaunched_target(&relaunch_exe, &manifest.relaunch_args)
            {
                append_trampoline_log(
                    manifest_path,
                    &format!("failed relaunching rolled-back .app bundle: {relaunch_err}"),
                );
            }
            Ok(TrampolineOutcome {
                state: RollbackState::RolledBack,
                backup_path: manifest.backup_binary.as_ref().map(PathBuf::from),
                launched_pid,
                detail: format!(
                    "updated binary crashed during watchdog ({reason}); rolled back from .old backup"
                ),
            })
        }
    }
}

/// Confirms clean boot of an updated binary (`AppliedUnverified -> Confirmed`) and cleans up `.old`
/// binary or `.app` directory backups.
pub fn confirm_post_update_boot(
    state_dir: &Path,
) -> Result<Option<UpdateHandoffManifest>, AppError> {
    let mpath = handoff_manifest_path(state_dir);
    let Some(mut manifest) = read_handoff_manifest(&mpath)? else {
        return Ok(None);
    };
    if manifest.state != RollbackState::AppliedUnverified {
        return Ok(Some(manifest));
    }

    manifest.state = RollbackState::Confirmed;
    manifest.updated_at_ms = now_epoch_ms();
    write_handoff_manifest_atomic(&mpath, &manifest)?;

    if let Some(ref bkp_str) = manifest.backup_binary {
        let bkp = Path::new(bkp_str);
        if let Ok(meta) = std::fs::symlink_metadata(bkp)
            && !meta.file_type().is_symlink()
        {
            if meta.file_type().is_file() {
                if let Err(err) = std::fs::remove_file(bkp) {
                    tracing::debug!(?bkp, %err, "best-effort cleanup of .old backup failed");
                }
            } else if meta.file_type().is_dir()
                && let Err(err) = std::fs::remove_dir_all(bkp)
            {
                tracing::debug!(?bkp, %err, "best-effort cleanup of .app .old backup failed");
            }
        }
    }
    Ok(Some(manifest))
}

/// Retries single-instance lock acquisition with bounded backoff (`3s` normal / `5s` post-update).
pub fn acquire_single_instance_with_retry<F, S>(
    max_wait: Duration,
    mut try_acquire: F,
    mut sleep_fn: S,
) -> bool
where
    F: FnMut() -> bool,
    S: FnMut(Duration),
{
    if try_acquire() {
        return true;
    }
    if max_wait.is_zero() {
        return false;
    }
    let start = Instant::now();
    let mut delay_ms = LOCK_RETRY_BACKOFF_INITIAL_MS;
    loop {
        let elapsed = start.elapsed();
        if elapsed >= max_wait {
            return false;
        }
        let remaining = max_wait.saturating_sub(elapsed);
        let sleep_dur = Duration::from_millis(delay_ms).min(remaining);
        if sleep_dur.is_zero() {
            return false;
        }
        sleep_fn(sleep_dur);
        if try_acquire() {
            return true;
        }
        delay_ms = (delay_ms + LOCK_RETRY_BACKOFF_STEP_MS).min(LOCK_RETRY_BACKOFF_MAX_MS);
    }
}

/// Atomically replaces `current_exe` with the verified regular file `new_file` using `<exe>.old`
/// backup, same-filesystem randomized staging, `sync_all()`, and rollback on swap failure.
pub fn atomic_swap_file_from_path(
    new_file: &Path,
    current_exe: &Path,
) -> Result<Option<PathBuf>, AppError> {
    atomic_swap_file_from_path_verified(new_file, current_exe, None)
}

fn atomic_swap_file_from_path_verified(
    new_file: &Path,
    current_exe: &Path,
    expected_sha256: Option<&str>,
) -> Result<Option<PathBuf>, AppError> {
    let mut src = open_regular_non_symlink(new_file, "staged_binary")?;
    let new_meta = src.metadata()?;
    if !new_meta.file_type().is_file() || new_meta.len() == 0 {
        return Err(AppError::validation(format!(
            "staged update payload `{}` is not a non-empty regular file",
            new_file.display()
        )));
    }
    let orig_meta = std::fs::symlink_metadata(current_exe)?;
    if orig_meta.file_type().is_symlink() || !orig_meta.file_type().is_file() {
        return Err(AppError::validation(format!(
            "refusing to replace symlinked or non-regular executable `{}`",
            current_exe.display()
        )));
    }

    let parent = current_exe
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let backup_path = append_path_suffix(current_exe, ".old");

    let mut staged = tempfile::NamedTempFile::new_in(parent)?;
    let mut hasher = Sha256Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = match src.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(AppError::from(err)),
        };
        hasher.update(&buf[..n]);
        staged.as_file_mut().write_all(&buf[..n])?;
    }
    // Release the OS file handle on `new_file` immediately after copying/hashing so Windows never
    // fails with `ERROR_SHARING_VIOLATION` if `new_file == backup_path` (`XPLAT-03`).
    drop(src);
    if let Some(expected) = expected_sha256 {
        let actual_sha = hasher.finalize_hex();
        if !sha256_hex_matches(&actual_sha, expected) {
            return Err(AppError::validation(format!(
                "staged binary `{}` failed pre-swap SHA-256 verification (expected {}, got {actual_sha})",
                new_file.display(),
                expected.trim()
            )));
        }
    }
    staged.as_file().sync_all()?;
    let staged_path = staged.into_temp_path();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = (orig_meta.permissions().mode() & 0o755) | 0o755;
        std::fs::set_permissions(&staged_path, std::fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    {
        drop(std::fs::set_permissions(
            &staged_path,
            orig_meta.permissions(),
        ));
    }

    match std::fs::remove_file(&backup_path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            tracing::warn!(
                error = %err,
                backup = %backup_path.display(),
                "failed removing previous backup binary before swap"
            );
            return Err(AppError::internal(format!(
                "failed removing previous backup binary `{}` before swap: {err}",
                backup_path.display()
            )));
        }
    }

    #[cfg(unix)]
    {
        if std::fs::hard_link(current_exe, &backup_path).is_err() {
            std::fs::copy(current_exe, &backup_path)?;
        }
        if let Err(err) = std::fs::rename(&staged_path, current_exe) {
            drop(std::fs::remove_file(&backup_path));
            return Err(AppError::internal(format!(
                "failed swapping binary into `{}` (preserved original): {err}",
                current_exe.display()
            )));
        }
        drop(staged_path.keep());
        Ok(Some(backup_path))
    }

    #[cfg(not(unix))]
    {
        std::fs::rename(current_exe, &backup_path)?;
        if let Err(err) = std::fs::rename(&staged_path, current_exe) {
            if let Err(rb_err) = std::fs::rename(&backup_path, current_exe) {
                tracing::error!(%rb_err, path = %current_exe.display(), "rollback from .old binary failed");
            }
            return Err(AppError::internal(format!(
                "failed swapping binary into `{}` (rolled back from .old): {err}",
                current_exe.display()
            )));
        }
        drop(staged_path.keep());
        Ok(Some(backup_path))
    }
}

/// Restores a previously swapped executable from `backup_path` into `target_exe` without
/// self-colliding on `<target_exe>.old` (safe on Windows where open handles block rename/unlink,
/// `XPLAT-03`).
pub fn rollback_binary_from_backup(backup_path: &Path, target_exe: &Path) -> Result<(), AppError> {
    ensure_regular_non_symlink(backup_path, "backup_binary")?;
    let bkp_meta = std::fs::symlink_metadata(backup_path)?;
    if bkp_meta.len() == 0 {
        return Err(AppError::validation(format!(
            "backup binary `{}` is empty; refusing rollback",
            backup_path.display()
        )));
    }

    let mut displaced: Option<PathBuf> = None;
    if let Ok(cur_meta) = std::fs::symlink_metadata(target_exe) {
        if cur_meta.file_type().is_symlink() || !cur_meta.file_type().is_file() {
            return Err(AppError::validation(format!(
                "refusing rollback into non-regular or symlinked executable `{}`",
                target_exe.display()
            )));
        }
        let parent = target_exe
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let name = target_exe
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| AppError::validation("target executable has no file name"))?;
        let failed = parent.join(format!(
            ".{name}.failed-{}-{:x}",
            std::process::id(),
            now_epoch_ms()
        ));
        std::fs::rename(target_exe, &failed)?;
        displaced = Some(failed);
    }

    if let Err(err) = std::fs::rename(backup_path, target_exe) {
        if let Some(ref failed) = displaced {
            drop(std::fs::rename(failed, target_exe));
        }
        return Err(AppError::internal(format!(
            "failed restoring backup binary `{}` into `{}`: {err}",
            backup_path.display(),
            target_exe.display()
        )));
    }

    if let Some(failed) = displaced {
        drop(std::fs::remove_file(&failed));
    }
    Ok(())
}

/// Parses the mount point from `hdiutil attach -plist` output (XML or binary `bplist00`).
#[must_use]
pub fn parse_hdiutil_mount_point_bytes(plist_bytes: &[u8]) -> Option<PathBuf> {
    plist_string_values_bytes(plist_bytes, "mount-point")
        .into_iter()
        .map(|s| s.trim().to_owned())
        .find(|s| s.starts_with('/'))
        .map(PathBuf::from)
}

/// Locates the `*.app` bundle at the top level of a mounted DMG directory, refusing symlinks.
pub fn find_app_bundle_in_dir(
    dir: &Path,
    preferred_name: Option<&str>,
) -> Result<PathBuf, AppError> {
    let mut candidates = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.to_ascii_lowercase().ends_with(".app") {
            continue;
        }
        let meta = std::fs::symlink_metadata(entry.path())?;
        if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
            candidates.push(entry.path());
        }
    }
    if let Some(pref) = preferred_name
        && let Some(hit) = candidates
            .iter()
            .find(|p| p.file_name().is_some_and(|n| n.to_string_lossy() == pref))
    {
        return Ok(hit.clone());
    }
    match candidates.len() {
        1 => Ok(candidates.remove(0)),
        0 => Err(AppError::not_found(format!(
            "no .app bundle found in `{}`",
            dir.display()
        ))),
        _ => Err(AppError::validation(format!(
            "ambiguous update image: multiple .app bundles in `{}`",
            dir.display()
        ))),
    }
}

/// Atomically swaps a macOS `.app` bundle with sibling staging and automatic rollback on failure.
pub fn swap_app_bundle_with<C, R>(
    new_bundle_src: &Path,
    current_bundle: &Path,
    exe_name: &str,
    expected_id: &str,
    mut copy_fn: C,
    mut rename_fn: R,
) -> Result<Option<PathBuf>, AppError>
where
    C: FnMut(&Path, &Path) -> Result<(), AppError>,
    R: FnMut(&Path, &Path) -> std::io::Result<()>,
{
    validate_app_bundle(new_bundle_src, exe_name, expected_id)?;
    let cur_meta = std::fs::symlink_metadata(current_bundle)?;
    if cur_meta.file_type().is_symlink() || !cur_meta.file_type().is_dir() {
        return Err(AppError::validation(format!(
            "refusing to replace non-directory or symlinked bundle `{}`",
            current_bundle.display()
        )));
    }
    let parent = current_bundle
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| AppError::validation("current bundle has no parent directory"))?;
    let name = current_bundle
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| AppError::validation("current bundle has no file name"))?;
    let suffix = format!("{}-{:x}", std::process::id(), now_epoch_ms());
    let staged = parent.join(format!(".{name}.update-{suffix}"));
    let backup = parent.join(format!(".{name}.old-{suffix}"));

    if let Err(err) = std::fs::create_dir(&staged) {
        return Err(map_bundle_io_error(
            &format!("failed creating staged bundle dir `{}`", staged.display()),
            err,
        ));
    }
    if let Err(err) = copy_fn(new_bundle_src, &staged) {
        drop(std::fs::remove_dir_all(&staged));
        return Err(err);
    }
    if let Err(err) = validate_app_bundle(&staged, exe_name, expected_id) {
        drop(std::fs::remove_dir_all(&staged));
        return Err(err);
    }

    if let Err(err) = rename_fn(current_bundle, &backup) {
        drop(std::fs::remove_dir_all(&staged));
        return Err(map_bundle_io_error(
            "failed moving current bundle aside",
            err,
        ));
    }
    if let Err(err) = rename_fn(&staged, current_bundle) {
        drop(std::fs::rename(&backup, current_bundle));
        drop(std::fs::remove_dir_all(&staged));
        return Err(map_bundle_io_error(
            &format!(
                "failed installing new bundle into `{}` (rolled back)",
                current_bundle.display()
            ),
            err,
        ));
    }

    // Preserve the `.old` backup directory until `confirm_post_update_boot` so the 3-second
    // crash-rollback watchdog can restore the previous `.app` bundle on early exit (`SEC-05`).
    Ok(Some(backup))
}

/// Restores a previously swapped `.app` bundle directory from `backup_bundle` into `target_bundle`.
pub fn rollback_app_bundle_directory(
    backup_bundle: &Path,
    target_bundle: &Path,
) -> Result<(), AppError> {
    let bkp_meta = std::fs::symlink_metadata(backup_bundle).map_err(|err| {
        AppError::validation(format!(
            "backup .app bundle `{}` unavailable for rollback: {err}",
            backup_bundle.display()
        ))
    })?;
    if bkp_meta.file_type().is_symlink() || !bkp_meta.file_type().is_dir() {
        return Err(AppError::validation(format!(
            "refusing non-directory or symlinked backup bundle `{}`",
            backup_bundle.display()
        )));
    }

    let mut displaced: Option<PathBuf> = None;
    if let Ok(cur_meta) = std::fs::symlink_metadata(target_bundle) {
        if cur_meta.file_type().is_symlink() || !cur_meta.file_type().is_dir() {
            return Err(AppError::validation(format!(
                "refusing rollback into non-directory or symlinked target `{}`",
                target_bundle.display()
            )));
        }
        let parent = target_bundle
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| AppError::validation("target bundle has no parent directory"))?;
        let name = target_bundle
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| AppError::validation("target bundle has no file name"))?;
        let failed = parent.join(format!(
            ".{name}.failed-{}-{:x}",
            std::process::id(),
            now_epoch_ms()
        ));
        if let Err(err) = std::fs::rename(target_bundle, &failed) {
            return Err(map_bundle_io_error(
                &format!(
                    "failed moving failed bundle `{}` aside for rollback",
                    target_bundle.display()
                ),
                err,
            ));
        }
        displaced = Some(failed);
    }

    if let Err(err) = std::fs::rename(backup_bundle, target_bundle) {
        if let Some(ref failed) = displaced {
            drop(std::fs::rename(failed, target_bundle));
        }
        return Err(map_bundle_io_error(
            &format!(
                "failed restoring backup bundle `{}` into `{}`",
                backup_bundle.display(),
                target_bundle.display()
            ),
            err,
        ));
    }
    if let Some(failed) = displaced {
        drop(std::fs::remove_dir_all(&failed));
    }
    Ok(())
}

/// Best-effort startup cleanup pruning `<exe>.old`, stale `.Clustivo.app.old-*` backups,
/// and aged `<cache_dir>/updates/clustivo-update-*` staging directories.
pub fn cleanup_stale_update_artifacts(paths: &StandardPaths, current_exe: Option<&Path>) -> usize {
    let now = SystemTime::now();
    let mut removed = 0usize;

    if let Some(exe) = current_exe
        && let Some(exe_name) = exe.file_name().and_then(|n| n.to_str())
        && exe_name.to_ascii_lowercase().starts_with("clustivo")
    {
        let old_path = append_path_suffix(exe, ".old");
        if let Ok(meta) = std::fs::symlink_metadata(&old_path)
            && meta.file_type().is_file()
            && std::fs::remove_file(&old_path).is_ok()
        {
            removed += 1;
        }
        // Also prune leftover `.clustivo.failed-*` displaced binaries from prior crash rollbacks.
        if let Some(parent) = exe.parent() {
            let failed_prefix = format!(".{exe_name}.failed-");
            if let Ok(entries) = std::fs::read_dir(parent) {
                for entry in entries.flatten() {
                    let fname = entry.file_name().to_string_lossy().into_owned();
                    if fname.starts_with(&failed_prefix)
                        && let Ok(meta) = std::fs::symlink_metadata(entry.path())
                        && meta.file_type().is_file()
                        && std::fs::remove_file(entry.path()).is_ok()
                    {
                        removed += 1;
                    }
                }
            }
        }
        if let Some(bundle) = enclosing_app_bundle(exe)
            && let Some(parent) = bundle.parent()
            && let Some(bname) = bundle.file_name().and_then(|n| n.to_str())
        {
            let old_prefix = format!(".{bname}.old-");
            let stage_prefix = format!(".{bname}.update-");
            let failed_prefix = format!(".{bname}.failed-");
            if let Ok(entries) = std::fs::read_dir(parent) {
                for entry in entries.flatten() {
                    let fname = entry.file_name().to_string_lossy().into_owned();
                    if (fname.starts_with(&old_prefix)
                        || fname.starts_with(&stage_prefix)
                        || fname.starts_with(&failed_prefix))
                        && let Ok(meta) = entry.metadata()
                        && meta.is_dir()
                        && is_older_than(&meta, STALE_BUNDLE_BACKUP_MAX_AGE, now)
                        && std::fs::remove_dir_all(entry.path()).is_ok()
                    {
                        removed += 1;
                    }
                }
            }
        }
    }

    let updates_dir = paths.cache_dir.join("updates");
    if let Ok(entries) = std::fs::read_dir(&updates_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_dir()
                && (name.starts_with("clustivo-update-") || name.starts_with("clustivo-app-stage-"))
                && is_older_than(&meta, STALE_UPDATE_DIR_MAX_AGE, now)
                && std::fs::remove_dir_all(&path).is_ok()
            {
                removed += 1;
            }
        }
    }
    removed
}

fn is_older_than(meta: &std::fs::Metadata, max_age: Duration, now: SystemTime) -> bool {
    meta.modified()
        .ok()
        .is_some_and(|m| now.duration_since(m).is_ok_and(|age| age >= max_age))
}

enum WatchdogVerdict {
    Healthy,
    Crashed(String),
}

fn monitor_post_launch_watchdog(
    child: &mut Child,
    watchdog_duration: Duration,
) -> Result<WatchdogVerdict, AppError> {
    if watchdog_duration.is_zero() {
        return Ok(WatchdogVerdict::Healthy);
    }
    let deadline = Instant::now() + watchdog_duration;
    loop {
        if let Some(status) = child.try_wait()? {
            if status.success() {
                return Ok(WatchdogVerdict::Healthy);
            }
            return Ok(WatchdogVerdict::Crashed(format!("exit status {status}")));
        }
        if Instant::now() >= deadline {
            return Ok(WatchdogVerdict::Healthy);
        }
        std::thread::sleep(Duration::from_millis(25).min(deadline - Instant::now()));
    }
}

fn is_macos_app_bundle_path(path: &Path) -> bool {
    path.to_string_lossy()
        .trim_end_matches('/')
        .to_ascii_lowercase()
        .ends_with(".app")
}

/// Resolves the effective relaunch watchdog budget: macOS `.app` bundle relaunches using the
/// default 3-second [`DEFAULT_CRASH_WATCHDOG_DURATION`] are widened to
/// [`DEFAULT_MACOS_APP_WATCHDOG_DURATION`] (`15s`), while direct binary relaunches keep `3s`
/// and explicit caller overrides (e.g., short durations in tests) are preserved verbatim.
#[must_use]
fn effective_relaunch_watchdog_duration(is_macos_bundle: bool, configured: Duration) -> Duration {
    if is_macos_bundle && configured == DEFAULT_CRASH_WATCHDOG_DURATION {
        DEFAULT_MACOS_APP_WATCHDOG_DURATION
    } else {
        configured
    }
}

/// Post-launch watchdog for macOS `.app` bundle relaunches via `/usr/bin/open -n` (`T1-01`).
///
/// `/usr/bin/open -n` exits `0` immediately (~20 ms) after handing off to LaunchServices, so
/// exit `0` from `open` does NOT prove the updated `.app` survived launch. Instead, we monitor
/// `update_handoff.json` for up to `watchdog_duration` waiting for the newly launched `.app`
/// to confirm startup (`RollbackState::Confirmed`), rolling back if `open` fails or if the
/// bundle fails to confirm before the deadline.
fn monitor_macos_app_relaunch_watchdog(
    manifest_path: &Path,
    open_child: &mut Child,
    watchdog_duration: Duration,
) -> Result<WatchdogVerdict, AppError> {
    if watchdog_duration.is_zero() {
        return Ok(WatchdogVerdict::Healthy);
    }
    let deadline = Instant::now() + watchdog_duration;
    let mut open_exited = false;
    loop {
        if !open_exited && let Some(status) = open_child.try_wait()? {
            open_exited = true;
            if !status.success() {
                return Ok(WatchdogVerdict::Crashed(format!(
                    "macOS open -n exited with {status}"
                )));
            }
        }
        if let Ok(Some(current)) = read_handoff_manifest(manifest_path) {
            if current.state == RollbackState::Confirmed {
                return Ok(WatchdogVerdict::Healthy);
            }
            if current.state == RollbackState::RolledBack {
                return Ok(WatchdogVerdict::Crashed(
                    "handoff manifest transitioned to RolledBack".to_owned(),
                ));
            }
        }
        let now = Instant::now();
        if now >= deadline {
            return Ok(WatchdogVerdict::Crashed(format!(
                "macOS .app bundle did not confirm startup in update_handoff.json within {}ms",
                watchdog_duration.as_millis()
            )));
        }
        std::thread::park_timeout(Duration::from_millis(25).min(deadline - now));
    }
}

fn spawn_relaunched_target(exe: &Path, args: &[String]) -> Result<Child, AppError> {
    let mut cmd = if cfg!(target_os = "macos") && is_macos_app_bundle_path(exe) {
        ensure_non_option_cli_path(exe, "relaunch_target")?;
        let mut c = Command::new("/usr/bin/open");
        c.arg("-n").arg(exe);
        if !args.is_empty() {
            c.arg("--args").args(args);
        }
        c
    } else {
        ensure_regular_non_symlink(exe, "relaunch_target")?;
        let mut c = Command::new(exe);
        c.args(args);
        c
    };
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    configure_detached(&mut cmd);
    cmd.spawn().map_err(|err| {
        AppError::internal(format!(
            "failed launching updated executable `{}`: {err}",
            exe.display()
        ))
    })
}

#[cfg(unix)]
fn wait_and_stop_parent_pid(pid: u32, timeout: Duration) -> Result<(), AppError> {
    if pid <= 1 {
        return Err(AppError::validation(format!(
            "refusing unsafe parent_pid `{pid}` in update handoff manifest"
        )));
    }
    let raw_pid = i32::try_from(pid).map_err(|_| {
        AppError::validation(format!(
            "refusing out-of-range parent_pid `{pid}` in update handoff manifest"
        ))
    })?;
    if raw_pid <= 1 {
        return Err(AppError::validation(format!(
            "refusing unsafe parent_pid `{pid}` in update handoff manifest"
        )));
    }
    let term_at = Instant::now() + (timeout / 2);
    let kill_at = Instant::now() + timeout;
    let mut sent_term = false;

    loop {
        // SAFETY: `kill(pid, 0)` performs a POSIX liveness probe with no signal delivered.
        let rc = unsafe { libc::kill(raw_pid, 0) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ESRCH) {
                return Ok(());
            }
        }
        let now = Instant::now();
        if !sent_term && now >= term_at {
            // SAFETY: Escalating graceful termination to parent PID after half wait timeout.
            unsafe {
                let _ = libc::kill(raw_pid, libc::SIGTERM);
            }
            sent_term = true;
        } else if now >= kill_at {
            // SAFETY: Parent failed to exit within timeout; force-kill before file swap.
            unsafe {
                let _ = libc::kill(raw_pid, libc::SIGKILL);
            }
            std::thread::sleep(Duration::from_millis(50));
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[cfg(windows)]
fn wait_and_stop_parent_pid(pid: u32, timeout: Duration) -> Result<(), AppError> {
    if pid <= 1 {
        return Err(AppError::validation(format!(
            "refusing unsafe parent_pid `{pid}` in update handoff manifest"
        )));
    }
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, TerminateProcess, WaitForSingleObject,
    };

    // SAFETY: OpenProcess opens the parent PID solely to wait for exit and terminate if hung.
    let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE | PROCESS_TERMINATE, 0, pid) };
    if handle.is_null() {
        return Ok(());
    }
    let wait_ms = u32::try_from(timeout.as_millis()).unwrap_or(10_000);
    // SAFETY: `handle` is valid with PROCESS_SYNCHRONIZE access.
    let rc = unsafe { WaitForSingleObject(handle, wait_ms) };
    if rc != WAIT_OBJECT_0 {
        // SAFETY: `handle` has PROCESS_TERMINATE access and timed out exiting gracefully.
        unsafe {
            TerminateProcess(handle, 1);
        }
    }
    // SAFETY: Close valid Win32 handle before returning.
    unsafe {
        CloseHandle(handle);
    }
    Ok(())
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn ensure_non_option_cli_path(path: &Path, label: &str) -> Result<(), AppError> {
    let raw = path.as_os_str().to_string_lossy();
    if raw.is_empty() {
        return Err(AppError::validation(format!(
            "{label} path must not be empty"
        )));
    }
    if raw.starts_with('-') {
        return Err(AppError::validation(format!(
            "refusing {label} path starting with `-`: `{raw}`"
        )));
    }
    Ok(())
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn build_hdiutil_attach_args(mount_root: &Path, dmg: &Path) -> Result<Vec<OsString>, AppError> {
    ensure_non_option_cli_path(mount_root, "mount_root")?;
    ensure_non_option_cli_path(dmg, "pending_dmg")?;
    Ok(vec![
        OsString::from("attach"),
        OsString::from("-nobrowse"),
        OsString::from("-readonly"),
        OsString::from("-noautoopen"),
        OsString::from("-mountrandom"),
        mount_root.as_os_str().to_os_string(),
        OsString::from("-plist"),
        dmg.as_os_str().to_os_string(),
    ])
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn build_hdiutil_detach_args(mount_point: &Path, force: bool) -> Result<Vec<OsString>, AppError> {
    ensure_non_option_cli_path(mount_point, "mount_point")?;
    let mut args = vec![
        OsString::from("detach"),
        mount_point.as_os_str().to_os_string(),
        OsString::from("-quiet"),
    ];
    if force {
        args.push(OsString::from("-force"));
    }
    Ok(args)
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn build_ditto_copy_args(src: &Path, dst: &Path) -> Result<Vec<OsString>, AppError> {
    ensure_non_option_cli_path(src, "ditto_src")?;
    ensure_non_option_cli_path(dst, "ditto_dst")?;
    Ok(vec![
        src.as_os_str().to_os_string(),
        dst.as_os_str().to_os_string(),
    ])
}

#[cfg(target_os = "macos")]
struct DmgMount {
    mount_point: PathBuf,
}

#[cfg(target_os = "macos")]
impl Drop for DmgMount {
    fn drop(&mut self) {
        for force in [false, true] {
            let Ok(args) = build_hdiutil_detach_args(&self.mount_point, force) else {
                return;
            };
            let mut cmd = std_command_no_window("/usr/bin/hdiutil");
            cmd.args(args);
            if cmd.output().is_ok_and(|o| o.status.success()) {
                return;
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn install_macos_dmg_bundle(
    dmg: &Path,
    bundle: &Path,
    exe_name: &str,
) -> Result<Option<PathBuf>, AppError> {
    use clustivo_types::CLUSTIVO_BUNDLE_ID;

    use crate::updater::macos_signing::{
        MacosSigningOps, SystemMacosSigningOps, finalize_swapped_app_bundle,
        prepare_staged_app_bundle_signing,
    };

    ensure_regular_non_symlink(dmg, "pending_dmg")?;
    let mount_root = tempfile::Builder::new().prefix("clustivo-dmg-").tempdir()?;
    let attach_args = build_hdiutil_attach_args(mount_root.path(), dmg)?;
    let attach_out = std_command_no_window("/usr/bin/hdiutil")
        .args(attach_args)
        .output()
        .map_err(|e| AppError::internal(format!("failed running hdiutil attach: {e}")))?;
    if !attach_out.status.success() {
        return Err(AppError::internal(format!(
            "hdiutil attach failed: {}",
            String::from_utf8_lossy(&attach_out.stderr).trim()
        )));
    }
    let mount_point = parse_hdiutil_mount_point_bytes(&attach_out.stdout)
        .ok_or_else(|| AppError::validation("hdiutil attach returned no mount-point"))?;
    let mount = DmgMount { mount_point };

    let preferred = bundle.file_name().map(|n| n.to_string_lossy().into_owned());
    let new_app = find_app_bundle_in_dir(&mount.mount_point, preferred.as_deref())
        .or_else(|_| find_app_bundle_in_dir(&mount.mount_point, Some("Clustivo.app")))?;
    validate_app_bundle(&new_app, exe_name, CLUSTIVO_BUNDLE_ID)?;

    let ditto_copy = |src: &Path, dst: &Path| -> Result<(), AppError> {
        let ditto_args = build_ditto_copy_args(src, dst)?;
        let out = std_command_no_window("/usr/bin/ditto")
            .args(ditto_args)
            .output()
            .map_err(|e| AppError::internal(format!("failed running ditto: {e}")))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let kind = if stderr.to_ascii_lowercase().contains("permission denied") {
                ErrorKind::Forbidden
            } else {
                ErrorKind::Internal
            };
            return Err(AppError::new(
                kind,
                format!("ditto failed: {}", stderr.trim()),
            ));
        }
        Ok(())
    };

    // Stage incoming .app into a user-owned temp dir before signing checks/re-signing so
    // `login.keychain-db` is accessible even if `/Applications` requires admin elevation.
    let signing_stage_dir = tempfile::Builder::new()
        .prefix("clustivo-app-sign-")
        .tempdir()?;
    let staged_bundle_name = preferred.as_deref().unwrap_or("Clustivo.app");
    let staged_app = signing_stage_dir.path().join(staged_bundle_name);
    ditto_copy(&new_app, &staged_app)?;

    let signing_ops = SystemMacosSigningOps;
    // Strip quarantine before verification/swap so copied DMG xattrs never disrupt codesign/launch.
    drop(signing_ops.clear_quarantine(&staged_app));
    let mut signing_outcome = prepare_staged_app_bundle_signing(bundle, &staged_app, &signing_ops)?;

    let swap_res = swap_app_bundle_with(
        &staged_app,
        bundle,
        exe_name,
        CLUSTIVO_BUNDLE_ID,
        ditto_copy,
        |a, b| std::fs::rename(a, b),
    );
    let backup = match swap_res {
        Ok(b) => b,
        Err(err) if err.kind == ErrorKind::Forbidden => {
            let bkp = swap_app_bundle_privileged(&staged_app, bundle)?;
            validate_app_bundle(bundle, exe_name, CLUSTIVO_BUNDLE_ID)?;
            bkp
        }
        Err(err) => return Err(err),
    };
    drop(mount);
    finalize_swapped_app_bundle(bundle, &mut signing_outcome, &signing_ops);
    Ok(backup)
}

#[cfg(target_os = "macos")]
fn swap_app_bundle_privileged(new_app: &Path, bundle: &Path) -> Result<Option<PathBuf>, AppError> {
    let parent = bundle
        .parent()
        .ok_or_else(|| AppError::validation("app bundle has no parent directory"))?;
    let name = bundle
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| AppError::validation("app bundle has no file name"))?;
    let suffix = format!("{}-{:x}", std::process::id(), now_epoch_ms());
    let staged = parent.join(format!(".{name}.update-{suffix}"));
    let backup = parent.join(format!(".{name}.old-{suffix}"));
    ensure_non_option_cli_path(new_app, "new_app")?;
    ensure_non_option_cli_path(bundle, "target_bundle")?;
    ensure_non_option_cli_path(&staged, "staged_bundle")?;
    ensure_non_option_cli_path(&backup, "backup_bundle")?;
    let script = [
        "on run argv",
        "set srcApp to quoted form of (item 1 of argv)",
        "set dstApp to quoted form of (item 2 of argv)",
        "set stageApp to quoted form of (item 3 of argv)",
        "set backupApp to quoted form of (item 4 of argv)",
        "do shell script \"/usr/bin/ditto \" & srcApp & \" \" & stageApp & \" || { /bin/rm -rf -- \" & stageApp & \"; exit 1; }; /bin/mv -- \" & dstApp & \" \" & backupApp & \" || { /bin/rm -rf -- \" & stageApp & \"; exit 1; }; if /bin/mv -- \" & stageApp & \" \" & dstApp & \"; then true; else /bin/mv -- \" & backupApp & \" \" & dstApp & \"; /bin/rm -rf -- \" & stageApp & \"; exit 1; fi\" with prompt \"Clustivo needs administrator access to install the update.\" with administrator privileges",
        "end run",
    ];
    let mut cmd = std_command_no_window("/usr/bin/osascript");
    for line in script {
        cmd.arg("-e").arg(line);
    }
    cmd.arg("--")
        .arg(new_app)
        .arg(bundle)
        .arg(&staged)
        .arg(&backup);
    let out = cmd
        .output()
        .map_err(|e| AppError::internal(format!("failed launching osascript: {e}")))?;
    if !out.status.success() {
        return Err(AppError::forbidden(format!(
            "administrator authorization for updating `{}` failed: {}",
            bundle.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(Some(backup))
}

#[cfg(target_os = "macos")]
fn rollback_app_bundle_privileged(
    backup_bundle: &Path,
    target_bundle: &Path,
) -> Result<(), AppError> {
    let parent = target_bundle
        .parent()
        .ok_or_else(|| AppError::validation("target bundle has no parent directory"))?;
    let name = target_bundle
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| AppError::validation("target bundle has no file name"))?;
    let failed = parent.join(format!(
        ".{name}.failed-{}-{:x}",
        std::process::id(),
        now_epoch_ms()
    ));
    let script = [
        "on run argv",
        "set bkpApp to quoted form of (item 1 of argv)",
        "set dstApp to quoted form of (item 2 of argv)",
        "set failedApp to quoted form of (item 3 of argv)",
        "do shell script \"if [ -e \" & dstApp & \" ]; then /bin/mv -- \" & dstApp & \" \" & failedApp & \" || exit 1; fi; if /bin/mv -- \" & bkpApp & \" \" & dstApp & \"; then /bin/rm -rf -- \" & failedApp & \"; else if [ -e \" & failedApp & \" ]; then /bin/mv -- \" & failedApp & \" \" & dstApp & \"; fi; exit 1; fi\" with prompt \"Clustivo needs administrator access to roll back a failed update.\" with administrator privileges",
        "end run",
    ];
    let mut cmd = std_command_no_window("/usr/bin/osascript");
    for line in script {
        cmd.arg("-e").arg(line);
    }
    cmd.arg("--")
        .arg(backup_bundle)
        .arg(target_bundle)
        .arg(&failed);
    let out = cmd
        .output()
        .map_err(|e| AppError::internal(format!("failed launching osascript rollback: {e}")))?;
    if !out.status.success() {
        return Err(AppError::forbidden(format!(
            "administrator authorization for rolling back `{}` failed: {}",
            target_bundle.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn install_macos_dmg_bundle(
    dmg: &Path,
    _bundle: &Path,
    _exe_name: &str,
) -> Result<Option<PathBuf>, AppError> {
    Err(AppError::unsupported(format!(
        "macOS .dmg `{}` can only be installed on macOS",
        dmg.display()
    )))
}

#[cfg_attr(not(windows), allow(dead_code))]
fn normalize_windows_msi_path(path: &Path) -> Result<PathBuf, AppError> {
    let raw = path.to_string_lossy();
    if raw.starts_with(r"\\?\UNC\") || raw.starts_with(r"\\?\unc\") {
        return Err(AppError::validation(format!(
            "refusing UNC network MSI path `{raw}`"
        )));
    }
    if let Some(stripped) = raw.strip_prefix(r"\\?\") {
        return Ok(PathBuf::from(stripped));
    }
    Ok(path.to_path_buf())
}

#[cfg_attr(not(windows), allow(dead_code))]
fn resolve_windows_msiexec_path(system_root: Option<&str>) -> PathBuf {
    let root = system_root
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(r"C:\Windows");
    PathBuf::from(root).join("System32").join("msiexec.exe")
}

#[cfg(windows)]
fn run_windows_msi_direct(msi: &Path, target_exe: &Path) -> Result<(), AppError> {
    if let Ok(current_exe) = std::env::current_exe() {
        ensure_trampoline_not_target_exe(&current_exe, target_exe)?;
    }
    ensure_regular_non_symlink(msi, "pending_msi")?;
    let clean_msi = normalize_windows_msi_path(msi)?;
    let system_root = std::env::var("SystemRoot").ok();
    let msiexec = resolve_windows_msiexec_path(system_root.as_deref());
    let status = std_command_no_window(&msiexec)
        .arg("/i")
        .arg(&clean_msi)
        .arg("/passive")
        .arg("/norestart")
        .status()
        .map_err(|e| {
            AppError::internal(format!("failed launching `{}`: {e}", msiexec.display()))
        })?;
    let code = status.code().unwrap_or(-1);
    if code == 0 || code == 3010 {
        Ok(())
    } else {
        Err(AppError::internal(format!(
            "msiexec.exe exited with code {code}"
        )))
    }
}

fn open_trampoline_stderr_stdio(manifest_path: &Path) -> Stdio {
    let Some(parent) = manifest_path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Stdio::null();
    };
    drop(std::fs::create_dir_all(parent));
    clamp_dir_0700(parent);
    let log_path = trampoline_log_path(parent);
    if std::fs::symlink_metadata(&log_path)
        .is_ok_and(|m| m.file_type().is_symlink() || !m.file_type().is_file())
    {
        return Stdio::null();
    }
    match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
    {
        Ok(file) => {
            clamp_file_0600(&log_path);
            Stdio::from(file)
        }
        Err(_) => Stdio::null(),
    }
}

#[cfg(unix)]
fn configure_detached(cmd: &mut Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: `libc::setsid()` is async-signal-safe and detaches the trampoline from the
    // parent app's controlling session/process group so LaunchServices teardown cannot SIGHUP it.
    unsafe {
        cmd.pre_exec(|| {
            let _ = libc::setsid();
            Ok(())
        });
    }
}

#[cfg(windows)]
fn configure_detached(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
}

fn append_path_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn default_backup_path(target: &Path) -> Option<PathBuf> {
    let name = target.file_name()?.to_string_lossy();
    let mut backup = target.to_path_buf();
    backup.set_file_name(format!("{name}.old"));
    Some(backup)
}

fn ensure_regular_non_symlink(path: &Path, role: &str) -> Result<(), AppError> {
    let meta = std::fs::symlink_metadata(path).map_err(|err| {
        AppError::validation(format!("{role} `{}` unavailable: {err}", path.display()))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(AppError::validation(format!(
            "refusing non-regular or symlinked {role} `{}`",
            path.display()
        )));
    }
    Ok(())
}

fn open_regular_non_symlink(path: &Path, role: &str) -> Result<std::fs::File, AppError> {
    ensure_regular_non_symlink(path, role)?;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path).map_err(|err| {
        AppError::validation(format!(
            "failed opening {role} `{}` without following symlinks: {err}",
            path.display()
        ))
    })?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(AppError::validation(format!(
            "refusing non-regular {role} `{}`",
            path.display()
        )));
    }
    Ok(file)
}

fn verify_file_sha256(path: &Path, expected_sha256: &str, role: &str) -> Result<(), AppError> {
    let expected = expected_sha256.trim();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppError::validation(format!(
            "handoff manifest missing valid 64-hex `sha256_verified` for {role}"
        )));
    }
    let mut file = open_regular_non_symlink(path, role)?;
    let mut hasher = Sha256Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(AppError::from(err)),
        };
        total = total.saturating_add(n as u64);
        hasher.update(&buf[..n]);
    }
    if total == 0 {
        return Err(AppError::validation(format!(
            "{role} `{}` is empty",
            path.display()
        )));
    }
    let actual = hasher.finalize_hex();
    if !sha256_hex_matches(&actual, expected) {
        return Err(AppError::validation(format!(
            "{role} `{}` failed pre-install SHA-256 verification (expected {expected}, got {actual})",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn ensure_executable_mode(path: &Path) -> Result<(), AppError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path)?.permissions().mode();
    if (mode & 0o111) == 0 {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode | 0o755))?;
    }
    Ok(())
}

#[cfg(unix)]
fn clamp_file_0600(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    drop(std::fs::set_permissions(
        path,
        std::fs::Permissions::from_mode(0o600),
    ));
}

#[cfg(not(unix))]
fn clamp_file_0600(_path: &Path) {}

#[cfg(unix)]
fn clamp_dir_0700(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    drop(std::fs::set_permissions(
        path,
        std::fs::Permissions::from_mode(0o700),
    ));
}

#[cfg(not(unix))]
fn clamp_dir_0700(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn compile_mock_bin(dir: &Path, name: &str, ver: &str, exit_code: i32) -> PathBuf {
        let rs = dir.join(format!("{name}.rs"));
        let exe_name = if cfg!(windows) {
            format!("{name}.exe")
        } else {
            name.to_owned()
        };
        let out_bin = dir.join(exe_name);
        let src = format!(
            r#"
fn main() {{
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version") {{
        println!("clustivo {ver}");
        return;
    }}
    let code: i32 = {exit_code};
    if code != 0 {{
        std::process::exit(code);
    }}
}}
"#
        );
        std::fs::write(&rs, src).unwrap();
        let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned());
        let out = Command::new(rustc)
            .args(["--edition", "2021"])
            .arg(&rs)
            .arg("-o")
            .arg(&out_bin)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "rustc failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out_bin
    }

    #[test]
    fn trampoline_healthy_swap_confirm_and_crash_rollback_state_machine() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let bin_dir = tmp.path().join("bin");
        let stage_dir = tmp.path().join("stage");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&stage_dir).unwrap();

        let v1_bin = compile_mock_bin(&bin_dir, "clustivo", "0.1.0", 0);
        let v2_good = compile_mock_bin(&stage_dir, "clustivo_good", "0.2.0", 0);
        let v2_sha = crate::updater::crypto::sha256_hex(&std::fs::read(&v2_good).unwrap());

        // 1. Healthy swap -> AppliedUnverified -> confirm_post_update_boot -> Confirmed
        let manifest = stage_and_verify_update(&StageUpdateRequest {
            state_dir: state_dir.clone(),
            previous_version: "0.1.0".to_owned(),
            target_version: "0.2.0".to_owned(),
            sha256_verified: v2_sha,
            origin: InstallOrigin::StandaloneBinary {
                exe_path: v1_bin.to_string_lossy().into_owned(),
            },
            staged_binary: v2_good,
            target_binary: v1_bin.clone(),
            relaunch_target: Some(v1_bin.clone()),
            relaunch_args: vec!["--post-update-handoff".to_owned()],
            pending_msi: None,
            pending_dmg: None,
            macos_app_bundle: None,
            run_smoke_probe: true,
            already_swapped: false,
        })
        .unwrap();
        assert_eq!(manifest.state, RollbackState::PendingSwap);

        let mpath = handoff_manifest_path(&state_dir);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&mpath).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "handoff manifest must be 0o600");
        }

        // Clear parent_pid to 0 so trampoline skips waiting on current test process
        let mut m_no_parent = read_handoff_manifest(&mpath).unwrap().unwrap();
        m_no_parent.parent_pid = 0;
        write_handoff_manifest_atomic(&mpath, &m_no_parent).unwrap();

        let outcome = run_staged_update_trampoline_with_options(
            &mpath,
            TrampolineOptions {
                parent_wait_timeout: Duration::from_millis(200),
                crash_watchdog_duration: Duration::from_millis(150),
            },
        )
        .unwrap();
        assert_eq!(outcome.state, RollbackState::AppliedUnverified);

        let ver_out = Command::new(&v1_bin).arg("--version").output().unwrap();
        assert!(String::from_utf8_lossy(&ver_out.stdout).contains("0.2.0"));

        let confirmed = confirm_post_update_boot(&state_dir).unwrap().unwrap();
        assert_eq!(confirmed.state, RollbackState::Confirmed);

        // 2. Crash-on-boot triggers automatic .old rollback -> RolledBack (back to 0.2.0!)
        let v3_crash = compile_mock_bin(&stage_dir, "clustivo_crash", "0.3.0", 42);
        let v3_sha = crate::updater::crypto::sha256_hex(&std::fs::read(&v3_crash).unwrap());
        let mut crash_manifest = stage_and_verify_update(&StageUpdateRequest {
            state_dir: state_dir.clone(),
            previous_version: "0.2.0".to_owned(),
            target_version: "0.3.0".to_owned(),
            sha256_verified: v3_sha,
            origin: InstallOrigin::StandaloneBinary {
                exe_path: v1_bin.to_string_lossy().into_owned(),
            },
            staged_binary: v3_crash,
            target_binary: v1_bin.clone(),
            relaunch_target: Some(v1_bin.clone()),
            relaunch_args: Vec::new(),
            pending_msi: None,
            pending_dmg: None,
            macos_app_bundle: None,
            run_smoke_probe: true,
            already_swapped: false,
        })
        .unwrap();
        crash_manifest.parent_pid = 0;
        write_handoff_manifest_atomic(&mpath, &crash_manifest).unwrap();

        let rolled = run_staged_update_trampoline_with_options(
            &mpath,
            TrampolineOptions {
                parent_wait_timeout: Duration::from_millis(200),
                crash_watchdog_duration: Duration::from_millis(400),
            },
        )
        .unwrap();
        assert_eq!(rolled.state, RollbackState::RolledBack);

        let restored_out = Command::new(&v1_bin).arg("--version").output().unwrap();
        assert!(
            String::from_utf8_lossy(&restored_out.stdout).contains("0.2.0"),
            "binary should be restored to v0.2.0 after v0.3.0 crash"
        );
    }

    #[test]
    fn single_instance_lock_retry_succeeds_after_backoff() {
        let mut attempts = 0usize;
        let mut slept = Vec::new();
        let acquired = acquire_single_instance_with_retry(
            POST_UPDATE_LOCK_RETRY_MAX,
            || {
                attempts += 1;
                attempts >= 3
            },
            |d| slept.push(d),
        );
        assert!(acquired);
        assert_eq!(attempts, 3);
        assert_eq!(slept.len(), 2);
    }

    #[test]
    fn trampoline_fails_closed_on_missing_dmg_or_self_copy() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let bin_dir = tmp.path().join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let target_bin = bin_dir.join("clustivo");
        std::fs::write(&target_bin, b"original-v1").unwrap();

        let fake_bundle = tmp.path().join("Applications").join("Clustivo.app");
        // 1. MacAppBundle without pending_dmg must fail closed rather than self-copying target_bin
        let mut mac_manifest = stage_and_verify_update(&StageUpdateRequest {
            state_dir: state_dir.clone(),
            previous_version: "0.1.0".to_owned(),
            target_version: "0.2.0".to_owned(),
            sha256_verified: "c".repeat(64),
            origin: InstallOrigin::MacAppBundle {
                bundle_path: fake_bundle.to_string_lossy().into_owned(),
                exe_name: "clustivo".to_owned(),
            },
            staged_binary: target_bin.clone(),
            target_binary: target_bin.clone(),
            relaunch_target: Some(fake_bundle.clone()),
            relaunch_args: Vec::new(),
            pending_msi: None,
            pending_dmg: None,
            macos_app_bundle: Some(fake_bundle),
            run_smoke_probe: false,
            already_swapped: false,
        })
        .unwrap();
        mac_manifest.parent_pid = 0;
        let mpath = handoff_manifest_path(&state_dir);
        write_handoff_manifest_atomic(&mpath, &mac_manifest).unwrap();
        let err = run_staged_update_trampoline_with_options(
            &mpath,
            TrampolineOptions {
                parent_wait_timeout: Duration::from_millis(50),
                crash_watchdog_duration: Duration::from_millis(50),
            },
        )
        .unwrap_err();
        assert!(err.message.contains("pending_dmg"), "got: {err}");
        assert_eq!(std::fs::read(&target_bin).unwrap(), b"original-v1");

        // 2. StandaloneBinary where staged_binary == target_binary fails closed
        let mut self_copy = stage_and_verify_update(&StageUpdateRequest {
            state_dir: state_dir.clone(),
            previous_version: "0.1.0".to_owned(),
            target_version: "0.2.0".to_owned(),
            sha256_verified: "d".repeat(64),
            origin: InstallOrigin::StandaloneBinary {
                exe_path: target_bin.to_string_lossy().into_owned(),
            },
            staged_binary: target_bin.clone(),
            target_binary: target_bin.clone(),
            relaunch_target: Some(target_bin.clone()),
            relaunch_args: Vec::new(),
            pending_msi: None,
            pending_dmg: None,
            macos_app_bundle: None,
            run_smoke_probe: false,
            already_swapped: false,
        })
        .unwrap();
        self_copy.parent_pid = 0;
        write_handoff_manifest_atomic(&mpath, &self_copy).unwrap();
        let err = run_staged_update_trampoline_with_options(
            &mpath,
            TrampolineOptions {
                parent_wait_timeout: Duration::from_millis(50),
                crash_watchdog_duration: Duration::from_millis(50),
            },
        )
        .unwrap_err();
        assert!(err.message.contains("self-copy"), "got: {err}");
        assert_eq!(std::fs::read(&target_bin).unwrap(), b"original-v1");
    }

    #[test]
    fn trampoline_rejects_tampered_staged_binary_sha256_mismatch() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let bin_dir = tmp.path().join("bin");
        let stage_dir = tmp.path().join("stage");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&stage_dir).unwrap();

        let target_bin = bin_dir.join("clustivo");
        let staged_bin = stage_dir.join("clustivo_new");
        std::fs::write(&target_bin, b"original-v1").unwrap();
        std::fs::write(&staged_bin, b"verified-v2").unwrap();
        let verified_sha = crate::updater::crypto::sha256_hex(b"verified-v2");

        let mut manifest = stage_and_verify_update(&StageUpdateRequest {
            state_dir: state_dir.clone(),
            previous_version: "0.1.0".to_owned(),
            target_version: "0.2.0".to_owned(),
            sha256_verified: verified_sha,
            origin: InstallOrigin::StandaloneBinary {
                exe_path: target_bin.to_string_lossy().into_owned(),
            },
            staged_binary: staged_bin.clone(),
            target_binary: target_bin.clone(),
            relaunch_target: Some(target_bin.clone()),
            relaunch_args: Vec::new(),
            pending_msi: None,
            pending_dmg: None,
            macos_app_bundle: None,
            run_smoke_probe: false,
            already_swapped: false,
        })
        .unwrap();
        manifest.parent_pid = 0;
        let mpath = handoff_manifest_path(&state_dir);
        write_handoff_manifest_atomic(&mpath, &manifest).unwrap();

        // Simulate TOCTOU tampering between staging and trampoline execution
        std::fs::write(&staged_bin, b"tampered-evil-v2").unwrap();

        let err = run_staged_update_trampoline_with_options(
            &mpath,
            TrampolineOptions {
                parent_wait_timeout: Duration::from_millis(50),
                crash_watchdog_duration: Duration::from_millis(50),
            },
        )
        .unwrap_err();
        assert!(
            err.message.contains("SHA-256"),
            "expected SHA-256 mismatch error, got: {err}"
        );
        // Original binary must remain completely untouched
        assert_eq!(std::fs::read(&target_bin).unwrap(), b"original-v1");
    }

    #[test]
    fn trampoline_rejects_parent_pid_one() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let bin_dir = tmp.path().join("bin");
        let stage_dir = tmp.path().join("stage");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&stage_dir).unwrap();

        let target_bin = bin_dir.join("clustivo");
        let staged_bin = stage_dir.join("clustivo_new");
        std::fs::write(&target_bin, b"v1").unwrap();
        std::fs::write(&staged_bin, b"v2").unwrap();
        let sha = crate::updater::crypto::sha256_hex(b"v2");

        let mut manifest = stage_and_verify_update(&StageUpdateRequest {
            state_dir: state_dir.clone(),
            previous_version: "0.1.0".to_owned(),
            target_version: "0.2.0".to_owned(),
            sha256_verified: sha,
            origin: InstallOrigin::StandaloneBinary {
                exe_path: target_bin.to_string_lossy().into_owned(),
            },
            staged_binary: staged_bin,
            target_binary: target_bin.clone(),
            relaunch_target: Some(target_bin.clone()),
            relaunch_args: Vec::new(),
            pending_msi: None,
            pending_dmg: None,
            macos_app_bundle: None,
            run_smoke_probe: false,
            already_swapped: false,
        })
        .unwrap();
        manifest.parent_pid = 1;
        let mpath = handoff_manifest_path(&state_dir);
        write_handoff_manifest_atomic(&mpath, &manifest).unwrap();

        let err = run_staged_update_trampoline_with_options(
            &mpath,
            TrampolineOptions {
                parent_wait_timeout: Duration::from_millis(50),
                crash_watchdog_duration: Duration::from_millis(50),
            },
        )
        .unwrap_err();
        assert!(
            err.message.contains("parent_pid"),
            "expected parent_pid rejection, got: {err}"
        );
        assert!(wait_and_stop_parent_pid(0, Duration::from_millis(10)).is_err());
        assert!(wait_and_stop_parent_pid(1, Duration::from_millis(10)).is_err());
        assert_eq!(std::fs::read(&target_bin).unwrap(), b"v1");
    }

    #[test]
    fn macos_bundle_watchdog_crash_rolls_back_app_directory() {
        use clustivo_types::CLUSTIVO_BUNDLE_ID;

        fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), AppError> {
            std::fs::create_dir_all(dst)?;
            for entry in std::fs::read_dir(src)? {
                let entry = entry?;
                let target = dst.join(entry.file_name());
                if entry.file_type()?.is_dir() {
                    copy_dir_recursive(&entry.path(), &target)?;
                } else {
                    std::fs::copy(entry.path(), &target)?;
                }
            }
            Ok(())
        }

        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let apps_dir = tmp.path().join("Applications");
        let dmg_dir = tmp.path().join("dmg");
        std::fs::create_dir_all(&apps_dir).unwrap();
        std::fs::create_dir_all(&dmg_dir).unwrap();

        let plist_xml = "<plist><dict><key>CFBundleIdentifier</key><string>dev.clustivo.app</string></dict></plist>";

        // Build existing v1 Clustivo.app
        let cur_bundle = apps_dir.join("Clustivo.app");
        std::fs::create_dir_all(cur_bundle.join("Contents/MacOS")).unwrap();
        std::fs::write(cur_bundle.join("Contents/Info.plist"), plist_xml).unwrap();
        let v1_exe = compile_mock_bin(&cur_bundle.join("Contents/MacOS"), "clustivo", "0.1.0", 0);
        let exe_name = v1_exe
            .file_name()
            .and_then(|n| n.to_str())
            .expect("mock executable file name");

        // Build incoming v2 Clustivo.app with a crashing executable
        let new_bundle = dmg_dir.join("Clustivo.app");
        std::fs::create_dir_all(new_bundle.join("Contents/MacOS")).unwrap();
        std::fs::write(new_bundle.join("Contents/Info.plist"), plist_xml).unwrap();
        let _v2_exe = compile_mock_bin(&new_bundle.join("Contents/MacOS"), "clustivo", "0.2.0", 42);

        // Swap bundle and verify .old backup directory is preserved (NOT deleted prematurely!)
        let backup = swap_app_bundle_with(
            &new_bundle,
            &cur_bundle,
            exe_name,
            CLUSTIVO_BUNDLE_ID,
            copy_dir_recursive,
            |a, b| std::fs::rename(a, b),
        )
        .unwrap()
        .expect("swap_app_bundle_with must preserve .old backup dir until boot confirmation");
        assert!(
            backup.is_dir(),
            "backup .app directory must exist after swap"
        );

        // Verify v2 is currently installed
        let ver_v2 = Command::new(&v1_exe).arg("--version").output().unwrap();
        assert!(String::from_utf8_lossy(&ver_v2.stdout).contains("0.2.0"));

        // Run trampoline watchdog against the already-swapped bundle -> v2 crashes -> rolls back .app dir!
        let mpath = handoff_manifest_path(&state_dir);
        let manifest = UpdateHandoffManifest {
            schema_version: 1,
            state: RollbackState::AppliedUnverified,
            created_at_ms: now_epoch_ms(),
            updated_at_ms: now_epoch_ms(),
            parent_pid: 0,
            previous_version: "0.1.0".to_owned(),
            target_version: "0.2.0".to_owned(),
            sha256_verified: "a".repeat(64),
            origin: InstallOrigin::MacAppBundle {
                bundle_path: cur_bundle.to_string_lossy().into_owned(),
                exe_name: exe_name.to_owned(),
            },
            staged_binary: v1_exe.to_string_lossy().into_owned(),
            target_binary: v1_exe.to_string_lossy().into_owned(),
            backup_binary: Some(backup.to_string_lossy().into_owned()),
            relaunch_target: Some(v1_exe.clone().to_string_lossy().into_owned()),
            relaunch_args: Vec::new(),
            pending_msi: None,
            pending_dmg: None,
            macos_app_bundle: Some(cur_bundle.to_string_lossy().into_owned()),
            already_swapped: true,
            failure_reason: None,
        };
        write_handoff_manifest_atomic(&mpath, &manifest).unwrap();

        let outcome = run_staged_update_trampoline_with_options(
            &mpath,
            TrampolineOptions {
                parent_wait_timeout: Duration::from_millis(50),
                crash_watchdog_duration: Duration::from_millis(400),
            },
        )
        .unwrap();
        assert_eq!(outcome.state, RollbackState::RolledBack);

        // Original v1 Clustivo.app bundle must be restored!
        let restored = Command::new(&v1_exe).arg("--version").output().unwrap();
        assert!(
            String::from_utf8_lossy(&restored.stdout).contains("0.1.0"),
            "expected restored v0.1.0 bundle, got: {}",
            String::from_utf8_lossy(&restored.stdout)
        );
    }

    #[test]
    fn windows_msi_path_normalization_and_system32_msiexec_resolution() {
        assert_eq!(
            normalize_windows_msi_path(Path::new(r"\\?\C:\Users\ops\clustivo.msi")).unwrap(),
            PathBuf::from(r"C:\Users\ops\clustivo.msi")
        );
        assert!(normalize_windows_msi_path(Path::new(r"\\?\UNC\server\share\evil.msi")).is_err());
        assert!(normalize_windows_msi_path(Path::new(r"\\?\unc\server\share\evil.msi")).is_err());

        let msiexec = resolve_windows_msiexec_path(Some(r"D:\Windows"));
        assert!(msiexec.ends_with("msiexec.exe"));
        assert!(msiexec.to_string_lossy().contains("System32"));
    }

    #[test]
    fn rollback_binary_from_backup_restores_when_backup_equals_target_old() {
        let tmp = tempfile::tempdir().unwrap();
        let target_exe = tmp.path().join(if cfg!(windows) {
            "clustivo.exe"
        } else {
            "clustivo"
        });
        let backup_path = append_path_suffix(&target_exe, ".old");

        std::fs::write(&target_exe, b"crashing-v0.2.0").unwrap();
        std::fs::write(&backup_path, b"healthy-v0.1.0").unwrap();

        rollback_binary_from_backup(&backup_path, &target_exe).unwrap();

        assert_eq!(std::fs::read(&target_exe).unwrap(), b"healthy-v0.1.0");
        assert!(
            !backup_path.exists(),
            "backup .old should be moved into target_exe"
        );
        let leftovers: Vec<String> = std::fs::read_dir(tmp.path())
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".failed-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "expected no leftover .failed-* files, found: {leftovers:?}"
        );

        // Also verify `atomic_swap_file_from_path` succeeds when `new_file == <target>.old`
        // (src handle is dropped before removing/renaming backup_path).
        std::fs::write(&backup_path, b"restored-via-swap").unwrap();
        let new_backup = atomic_swap_file_from_path(&backup_path, &target_exe)
            .unwrap()
            .unwrap();
        assert_eq!(new_backup, backup_path);
        assert_eq!(std::fs::read(&target_exe).unwrap(), b"restored-via-swap");
        assert_eq!(std::fs::read(&backup_path).unwrap(), b"healthy-v0.1.0");
    }

    #[test]
    fn stage_trampoline_copy_and_self_lock_guard_work() {
        let tmp = tempfile::tempdir().unwrap();
        let target_exe = tmp.path().join("clustivo.exe");
        std::fs::write(&target_exe, b"MZ-fake-pe-binary").unwrap();
        let stage_dir = tmp.path().join("stage");

        let copied = stage_trampoline_copy(&target_exe, &stage_dir).unwrap();
        assert_eq!(
            copied.file_name().and_then(|s| s.to_str()),
            Some("clustivo-trampoline.exe")
        );
        assert_eq!(std::fs::read(&copied).unwrap(), b"MZ-fake-pe-binary");

        // Staged copy is distinct from target_exe -> allowed.
        ensure_trampoline_not_target_exe(&copied, &target_exe).unwrap();

        // Running directly from target_exe -> refused.
        let err = ensure_trampoline_not_target_exe(&target_exe, &target_exe)
            .expect_err("self-locked target_exe must be rejected");
        assert!(err.message.contains("stage_trampoline_copy"));
    }

    #[test]
    fn macos_app_default_watchdog_budget_is_30s_while_binary_stays_3s() {
        assert_eq!(DEFAULT_CRASH_WATCHDOG_DURATION, Duration::from_secs(3));
        assert_eq!(DEFAULT_MACOS_APP_WATCHDOG_DURATION, Duration::from_secs(30));
        assert!(DEFAULT_MACOS_APP_WATCHDOG_DURATION > POST_UPDATE_LOCK_RETRY_MAX);

        assert_eq!(
            effective_relaunch_watchdog_duration(true, DEFAULT_CRASH_WATCHDOG_DURATION),
            Duration::from_secs(30)
        );
        assert_eq!(
            effective_relaunch_watchdog_duration(false, DEFAULT_CRASH_WATCHDOG_DURATION),
            Duration::from_secs(3)
        );
        // Explicit caller overrides (e.g. fast tests or zero-duration bypass) remain untouched.
        assert_eq!(
            effective_relaunch_watchdog_duration(true, Duration::from_millis(80)),
            Duration::from_millis(80)
        );
        assert_eq!(
            effective_relaunch_watchdog_duration(true, Duration::ZERO),
            Duration::ZERO
        );
    }

    #[cfg(unix)]
    #[test]
    fn macos_app_watchdog_does_not_trust_immediate_open_exit_zero_without_confirmation() {
        let Some(true_bin) = ["/usr/bin/true", "/bin/true"]
            .into_iter()
            .map(PathBuf::from)
            .find(|p| p.exists())
        else {
            return;
        };

        let tmp = tempfile::tempdir().unwrap();
        let manifest_path = handoff_manifest_path(tmp.path());
        let mut manifest = UpdateHandoffManifest {
            schema_version: 1,
            state: RollbackState::AppliedUnverified,
            created_at_ms: 1,
            updated_at_ms: 1,
            parent_pid: 0,
            previous_version: "0.1.0".to_owned(),
            target_version: "0.2.0".to_owned(),
            sha256_verified: "a".repeat(64),
            origin: InstallOrigin::MacAppBundle {
                bundle_path: "/Applications/Clustivo.app".to_owned(),
                exe_name: "clustivo".to_owned(),
            },
            staged_binary: "/tmp/staged".to_owned(),
            target_binary: "/Applications/Clustivo.app/Contents/MacOS/clustivo".to_owned(),
            backup_binary: None,
            relaunch_target: Some("/Applications/Clustivo.app".to_owned()),
            relaunch_args: Vec::new(),
            pending_msi: None,
            pending_dmg: None,
            macos_app_bundle: Some("/Applications/Clustivo.app".to_owned()),
            already_swapped: true,
            failure_reason: None,
        };
        write_handoff_manifest_atomic(&manifest_path, &manifest).unwrap();

        // 1. `open -n` exits 0 immediately, but manifest never confirms -> must report Crashed.
        let mut fast_exit_child = Command::new(&true_bin).spawn().unwrap();
        let verdict = monitor_macos_app_relaunch_watchdog(
            &manifest_path,
            &mut fast_exit_child,
            Duration::from_millis(80),
        )
        .unwrap();
        assert!(
            matches!(verdict, WatchdogVerdict::Crashed(_)),
            "unconfirmed .app relaunch must trigger rollback even when open -n exits 0"
        );

        // 2. When updated app confirms `update_handoff.json` -> Healthy promptly.
        manifest.state = RollbackState::Confirmed;
        write_handoff_manifest_atomic(&manifest_path, &manifest).unwrap();
        let mut fast_exit_child2 = Command::new(&true_bin).spawn().unwrap();
        let verdict2 = monitor_macos_app_relaunch_watchdog(
            &manifest_path,
            &mut fast_exit_child2,
            Duration::from_secs(2),
        )
        .unwrap();
        assert!(matches!(verdict2, WatchdogVerdict::Healthy));
    }

    #[test]
    fn cleanup_stale_update_artifacts_prunes_old_and_failed_backups() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let bin_dir = tmp.path().join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let exe = bin_dir.join("clustivo");
        let old = bin_dir.join("clustivo.old");
        let failed = bin_dir.join(".clustivo.failed-999-abc");
        let keep = bin_dir.join("other-tool");
        std::fs::write(&exe, b"v2").unwrap();
        std::fs::write(&old, b"v1").unwrap();
        std::fs::write(&failed, b"bad-v2").unwrap();
        std::fs::write(&keep, b"untouched").unwrap();

        let removed = cleanup_stale_update_artifacts(&paths, Some(&exe));
        assert_eq!(removed, 2);
        assert!(exe.exists());
        assert!(keep.exists());
        assert!(!old.exists());
        assert!(!failed.exists());
    }

    #[test]
    fn map_bundle_io_error_preserves_forbidden_for_permission_denied() {
        let perm = map_bundle_io_error(
            "create staged",
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied"),
        );
        assert_eq!(perm.kind, ErrorKind::Forbidden);

        let other = map_bundle_io_error("create staged", std::io::Error::other("boom"));
        assert_eq!(other.kind, ErrorKind::Internal);
    }

    #[test]
    fn trampoline_records_failure_reason_and_log_on_pre_swap_error() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let bin_dir = tmp.path().join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let target_bin = bin_dir.join("clustivo");
        let staged_bin = bin_dir.join("clustivo-new");
        std::fs::write(&target_bin, b"v1").unwrap();
        std::fs::write(&staged_bin, b"v2").unwrap();

        let mut manifest = stage_and_verify_update(&StageUpdateRequest {
            state_dir: state_dir.clone(),
            previous_version: "0.2.0".to_owned(),
            target_version: "0.3.0".to_owned(),
            sha256_verified: "0".repeat(64), // deliberate SHA-256 mismatch
            origin: InstallOrigin::StandaloneBinary {
                exe_path: target_bin.to_string_lossy().into_owned(),
            },
            staged_binary: staged_bin,
            target_binary: target_bin.clone(),
            relaunch_target: Some(tmp.path().join("nonexistent-relaunch")),
            relaunch_args: Vec::new(),
            pending_msi: None,
            pending_dmg: None,
            macos_app_bundle: None,
            run_smoke_probe: false,
            already_swapped: false,
        })
        .unwrap();
        manifest.parent_pid = 0;
        let mpath = handoff_manifest_path(&state_dir);
        write_handoff_manifest_atomic(&mpath, &manifest).unwrap();

        let err = run_staged_update_trampoline_with_options(
            &mpath,
            TrampolineOptions {
                parent_wait_timeout: Duration::from_millis(50),
                crash_watchdog_duration: Duration::from_millis(50),
            },
        )
        .expect_err("SHA-256 mismatch must fail");
        assert!(err.message.contains("SHA-256"));

        let updated = read_handoff_manifest(&mpath).unwrap().unwrap();
        assert_eq!(updated.state, RollbackState::RolledBack);
        assert!(
            updated
                .failure_reason
                .as_deref()
                .is_some_and(|r| r.contains("SHA-256")),
            "manifest must persist failure_reason, got: {:?}",
            updated.failure_reason
        );

        let log_path = trampoline_log_path(&state_dir);
        let log_text = std::fs::read_to_string(&log_path).expect("trampoline log must exist");
        assert!(log_text.contains("FATAL:"), "log missing FATAL: {log_text}");
        assert!(
            log_text.contains("SHA-256"),
            "log missing cause: {log_text}"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&log_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "trampoline log must be 0o600");
        }
        assert_eq!(std::fs::read(&target_bin).unwrap(), b"v1");
    }

    #[cfg(unix)]
    #[test]
    fn swap_app_bundle_with_returns_forbidden_on_unwritable_parent_dir() {
        use clustivo_types::CLUSTIVO_BUNDLE_ID;
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let apps_dir = tmp.path().join("Applications");
        let incoming_dir = tmp.path().join("incoming");
        std::fs::create_dir_all(&apps_dir).unwrap();
        std::fs::create_dir_all(&incoming_dir).unwrap();

        let plist_xml = "<plist><dict><key>CFBundleIdentifier</key><string>dev.clustivo.app</string></dict></plist>";
        let cur_bundle = apps_dir.join("Clustivo.app");
        let new_bundle = incoming_dir.join("Clustivo.app");
        for b in [&cur_bundle, &new_bundle] {
            std::fs::create_dir_all(b.join("Contents/MacOS")).unwrap();
            std::fs::write(b.join("Contents/Info.plist"), plist_xml).unwrap();
            std::fs::write(b.join("Contents/MacOS/clustivo"), b"mach-o").unwrap();
        }

        // Make parent dir read-only to simulate non-admin `/Applications` on macOS.
        std::fs::set_permissions(&apps_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        // Skip test gracefully if running as root (UID 0 bypasses POSIX mode 0o555).
        let probe = apps_dir.join(".write-probe");
        let is_writable_anyway = std::fs::write(&probe, b"").is_ok();
        if is_writable_anyway {
            drop(std::fs::remove_file(&probe));
            std::fs::set_permissions(&apps_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            return;
        }

        let err = swap_app_bundle_with(
            &new_bundle,
            &cur_bundle,
            "clustivo",
            CLUSTIVO_BUNDLE_ID,
            |_, _| Ok(()),
            |a, b| std::fs::rename(a, b),
        )
        .expect_err("unwritable parent dir must fail");
        std::fs::set_permissions(&apps_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            err.kind,
            ErrorKind::Forbidden,
            "PermissionDenied on create_dir must map to Forbidden so privileged osascript fallback fires, got: {err:?}"
        );
    }

    #[test]
    fn macos_hdiutil_and_ditto_args_omit_double_dash_and_reject_leading_dash_paths() {
        let mount_root = Path::new("/tmp/clustivo-dmg-xyz");
        let dmg = Path::new("/Users/ops/Library/Caches/clustivo.dmg");
        let attach = build_hdiutil_attach_args(mount_root, dmg).unwrap();
        assert_eq!(
            attach,
            vec![
                OsString::from("attach"),
                OsString::from("-nobrowse"),
                OsString::from("-readonly"),
                OsString::from("-noautoopen"),
                OsString::from("-mountrandom"),
                OsString::from("/tmp/clustivo-dmg-xyz"),
                OsString::from("-plist"),
                OsString::from("/Users/ops/Library/Caches/clustivo.dmg"),
            ]
        );
        assert!(!attach.iter().any(|a| a == "--"));

        let mp = Path::new("/tmp/clustivo-dmg-xyz/dmg.123");
        let detach = build_hdiutil_detach_args(mp, false).unwrap();
        assert_eq!(
            detach,
            vec![
                OsString::from("detach"),
                OsString::from("/tmp/clustivo-dmg-xyz/dmg.123"),
                OsString::from("-quiet"),
            ]
        );
        let detach_force = build_hdiutil_detach_args(mp, true).unwrap();
        assert_eq!(
            detach_force,
            vec![
                OsString::from("detach"),
                OsString::from("/tmp/clustivo-dmg-xyz/dmg.123"),
                OsString::from("-quiet"),
                OsString::from("-force"),
            ]
        );
        assert!(!detach_force.iter().any(|a| a == "--"));

        let ditto = build_ditto_copy_args(
            Path::new("/tmp/dmg/Clustivo.app"),
            Path::new("/tmp/stage/Clustivo.app"),
        )
        .unwrap();
        assert_eq!(
            ditto,
            vec![
                OsString::from("/tmp/dmg/Clustivo.app"),
                OsString::from("/tmp/stage/Clustivo.app"),
            ]
        );

        assert!(build_hdiutil_attach_args(mount_root, Path::new("-evil.dmg")).is_err());
        assert!(build_hdiutil_attach_args(Path::new("-mount"), dmg).is_err());
        assert!(build_hdiutil_detach_args(Path::new("-vol"), false).is_err());
        assert!(build_ditto_copy_args(Path::new("-src"), Path::new("/tmp/dst")).is_err());
        assert!(build_ditto_copy_args(Path::new("/tmp/src"), Path::new("-dst")).is_err());
        assert!(ensure_non_option_cli_path(Path::new(""), "empty").is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_hdiutil_attach_detach_and_ditto_smoke() {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        let app_dir = src_dir.join("Clustivo.app/Contents");
        std::fs::create_dir_all(&app_dir).unwrap();
        std::fs::write(app_dir.join("Info.plist"), "test-plist").unwrap();

        let dmg_path = tmp.path().join("clustivo-smoke.dmg");
        let create_out = std_command_no_window("/usr/bin/hdiutil")
            .args(["create", "-volname", "ClustivoSmoke", "-srcfolder"])
            .arg(&src_dir)
            .args(["-ov", "-format", "UDZO"])
            .arg(&dmg_path)
            .output()
            .expect("hdiutil create must run");
        assert!(
            create_out.status.success(),
            "hdiutil create failed: {}",
            String::from_utf8_lossy(&create_out.stderr)
        );

        let mount_root = tempfile::tempdir().unwrap();
        let attach_args = build_hdiutil_attach_args(mount_root.path(), &dmg_path).unwrap();
        let attach_out = std_command_no_window("/usr/bin/hdiutil")
            .args(attach_args)
            .output()
            .expect("hdiutil attach must run");
        assert!(
            attach_out.status.success(),
            "hdiutil attach failed: {}",
            String::from_utf8_lossy(&attach_out.stderr)
        );
        let mount_point = parse_hdiutil_mount_point_bytes(&attach_out.stdout)
            .expect("hdiutil attach plist must contain mount-point");
        let mount = DmgMount {
            mount_point: mount_point.clone(),
        };

        let copied = tmp.path().join("copied.app");
        let ditto_args = build_ditto_copy_args(&mount_point.join("Clustivo.app"), &copied).unwrap();
        let ditto_out = std_command_no_window("/usr/bin/ditto")
            .args(ditto_args)
            .output()
            .expect("ditto must run");
        assert!(
            ditto_out.status.success(),
            "ditto failed: {}",
            String::from_utf8_lossy(&ditto_out.stderr)
        );
        assert_eq!(
            std::fs::read_to_string(copied.join("Contents/Info.plist")).unwrap(),
            "test-plist"
        );

        // Verify explicit detach succeeds cleanly without `--`
        let detach_args = build_hdiutil_detach_args(&mount_point, false).unwrap();
        let detach_out = std_command_no_window("/usr/bin/hdiutil")
            .args(detach_args)
            .output()
            .expect("hdiutil detach must run");
        assert!(
            detach_out.status.success(),
            "hdiutil detach failed: {}",
            String::from_utf8_lossy(&detach_out.stderr)
        );
        drop(mount);
    }
}

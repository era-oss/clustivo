//! Cross-platform hardened local IPC transport, spawn lock, detached process launcher,
//! and PID lifecycle helpers for Clustivo's User-Space Daemon (`F-19`).
//!
//! All `#[cfg(unix)]` (`libc`) and `#[cfg(windows)]` (`windows-sys`) FFI lives exclusively
//! in this Layer 0.5 module so Layer 2 `clustivo-core` remains 100% OS-agnostic async Rust.

use std::borrow::Cow;
use std::ffi::OsStr;
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use clustivo_types::{AppError, ErrorKind};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::paths::{StandardPaths, enforce_private_file_permissions, ensure_private_dir};
use crate::updater::crypto::sha256_hex;

/// Environment variable disabling daemon auto-connect/auto-spawn (`1` / `true` / `yes`).
pub const CLUSTIVO_NO_DAEMON_ENV: &str = "CLUSTIVO_NO_DAEMON";
/// Environment variable overriding the daemon IPC socket or Windows named pipe path.
pub const CLUSTIVO_DAEMON_SOCKET_ENV: &str = "CLUSTIVO_DAEMON_SOCKET";
/// Environment variable set on spawned daemon child processes to prevent recursive auto-spawn.
pub const CLUSTIVO_DAEMON_CHILD_ENV: &str = "CLUSTIVO_DAEMON_CHILD";
/// Maximum safe `sockaddr_un.sun_path` UTF-8 byte length across Linux (108) and macOS (104).
pub const MAX_UNIX_SOCKET_PATH_BYTES: usize = 100;

static STARTUP_EXE: OnceLock<PathBuf> = OnceLock::new();

/// Captures and caches the current executable path once at startup.
///
/// Calling this early ensures daemon spawning continues to resolve the binary path even if
/// the executable on disk is replaced during an update (e.g. Linux `/proc/self/exe (deleted)`).
pub fn init_startup_exe() -> PathBuf {
    startup_exe()
}

/// Returns the cached executable path captured via [`init_startup_exe`] (or `std::env::current_exe()`).
pub fn startup_exe() -> PathBuf {
    STARTUP_EXE
        .get_or_init(|| std::env::current_exe().unwrap_or_else(|_| PathBuf::from("clustivo")))
        .clone()
}

/// Returns `true` when `CLUSTIVO_NO_DAEMON` is set to a truthy value (`1`, `true`, `yes`).
#[must_use]
pub fn is_no_daemon_env_set() -> bool {
    std::env::var(CLUSTIVO_NO_DAEMON_ENV)
        .ok()
        .is_some_and(|v| is_truthy_env(&v))
}

/// Returns `true` when running inside a spawned daemon child (`CLUSTIVO_DAEMON_CHILD=1`).
#[must_use]
pub fn is_daemon_child_env_set() -> bool {
    std::env::var(CLUSTIVO_DAEMON_CHILD_ENV)
        .ok()
        .is_some_and(|v| is_truthy_env(&v))
}

fn is_truthy_env(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed == "1" || trimmed.eq_ignore_ascii_case("true") || trimmed.eq_ignore_ascii_case("yes")
}

fn short_hash_8(bytes: &[u8]) -> String {
    let hex = sha256_hex(bytes);
    hex.get(..8).unwrap_or(&hex).to_owned()
}

/// Cross-platform IPC endpoint for the Clustivo User-Space Daemon (`F-19`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum DaemonEndpoint {
    /// Unix domain socket path (`sun_path <= 100` UTF-8 bytes).
    Unix(PathBuf),
    /// Windows named pipe path (`\\.\pipe\...` or `\\?\pipe\...`).
    WindowsPipe(String),
}

impl DaemonEndpoint {
    /// Returns the endpoint as a `&Path` (suitable for env vars, display, and OS APIs).
    #[must_use]
    pub fn as_path(&self) -> &Path {
        match self {
            Self::Unix(path) => path.as_path(),
            Self::WindowsPipe(pipe) => Path::new(pipe),
        }
    }

    /// Returns a lossy string representation of the endpoint.
    #[must_use]
    pub fn as_str_lossy(&self) -> Cow<'_, str> {
        match self {
            Self::Unix(path) => path.to_string_lossy(),
            Self::WindowsPipe(pipe) => Cow::Borrowed(pipe.as_str()),
        }
    }

    /// Parses and validates an explicit endpoint override string for the current OS.
    pub fn from_override(raw: &str) -> Result<Self, AppError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(AppError::validation(format!(
                "{CLUSTIVO_DAEMON_SOCKET_ENV} cannot be empty"
            )));
        }

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;

            let path = PathBuf::from(trimmed);
            if !path.is_absolute() {
                return Err(AppError::validation(format!(
                    "{CLUSTIVO_DAEMON_SOCKET_ENV} must be an absolute path: {trimmed}"
                )));
            }
            if path.as_os_str().as_bytes().len() > MAX_UNIX_SOCKET_PATH_BYTES {
                return Err(AppError::validation(format!(
                    "{CLUSTIVO_DAEMON_SOCKET_ENV} exceeds {MAX_UNIX_SOCKET_PATH_BYTES} byte sun_path limit: {trimmed}"
                )));
            }
            Ok(Self::Unix(path))
        }

        #[cfg(windows)]
        {
            validate_windows_pipe_override(trimmed)?;
            Ok(Self::WindowsPipe(trimmed.to_owned()))
        }
    }

    /// Computes the advisory spawn lockfile path associated with this endpoint.
    #[must_use]
    pub fn lock_path_for(&self, paths: &StandardPaths) -> PathBuf {
        match self {
            Self::Unix(socket_path) => {
                let _ = paths;
                unix_lock_path_for_socket(socket_path)
            }
            Self::WindowsPipe(pipe_name) => {
                #[cfg(windows)]
                {
                    if *pipe_name == windows_platform::default_pipe_name(paths) {
                        return paths.state_dir.join("daemon.lock");
                    }
                }
                let hash = short_hash_8(pipe_name.as_bytes());
                paths.state_dir.join(format!("daemon-{hash}.lock"))
            }
        }
    }
}

impl fmt::Display for DaemonEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_str_lossy())
    }
}

/// Validates an explicit Windows named pipe path (`\\.\pipe\<name>` or `\\?\pipe\<name>`),
/// rejecting empty pipe names, control characters, trailing backslashes, and unsafe segments.
#[cfg_attr(not(windows), allow(dead_code))]
fn validate_windows_pipe_override(trimmed: &str) -> Result<(), AppError> {
    let pipe_name = trimmed
        .strip_prefix(r"\\.\pipe\")
        .or_else(|| trimmed.strip_prefix(r"\\?\pipe\"))
        .ok_or_else(|| {
            AppError::validation(format!(
                "{CLUSTIVO_DAEMON_SOCKET_ENV} must be a Windows named pipe path (\\\\.\\pipe\\...): {trimmed}"
            ))
        })?;
    if pipe_name.is_empty()
        || pipe_name.len() > 240
        || pipe_name.starts_with('\\')
        || pipe_name.ends_with('\\')
        || pipe_name.contains("\\\\")
        || pipe_name.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
        || pipe_name
            .split('\\')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(AppError::validation(format!(
            "{CLUSTIVO_DAEMON_SOCKET_ENV} contains an invalid Windows named pipe name: {trimmed}"
        )));
    }
    Ok(())
}

fn unix_lock_path_for_socket(socket_path: &Path) -> PathBuf {
    if socket_path.extension().and_then(OsStr::to_str) == Some("sock") {
        socket_path.with_extension("lock")
    } else {
        let mut os = socket_path.as_os_str().to_os_string();
        os.push(".lock");
        PathBuf::from(os)
    }
}

/// Resolves the IPC socket/named-pipe endpoint for the current user and `StandardPaths`.
///
/// Honors `CLUSTIVO_DAEMON_SOCKET` when set and non-empty. Respects `CLUSTIVO_HOME` sandbox
/// isolation and enforces `sun_path <= 100` UTF-8 bytes on Unix and owner-scoped pipe naming
/// on Windows.
pub fn resolve_daemon_endpoint(paths: &StandardPaths) -> Result<DaemonEndpoint, AppError> {
    if let Some(override_val) = std::env::var_os(CLUSTIVO_DAEMON_SOCKET_ENV) {
        let raw = override_val.to_string_lossy();
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return DaemonEndpoint::from_override(trimmed);
        }
    }

    #[cfg(unix)]
    {
        let uid = current_euid();
        let xdg_env = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
        let socket_path = resolve_unix_socket_path_for(
            xdg_env.as_deref(),
            &paths.temp_dir,
            &paths.state_dir,
            paths.is_real_home(),
            uid,
        )?;
        Ok(DaemonEndpoint::Unix(socket_path))
    }

    #[cfg(windows)]
    {
        Ok(DaemonEndpoint::WindowsPipe(
            windows_platform::default_pipe_name(paths),
        ))
    }
}

/// Helper used by [`StandardPaths::daemon_socket_path`] to return the resolved socket/pipe path.
pub(crate) fn default_daemon_socket_path(paths: &StandardPaths) -> PathBuf {
    if let Ok(endpoint) = resolve_daemon_endpoint(paths) {
        return endpoint.as_path().to_path_buf();
    }

    #[cfg(unix)]
    {
        let uid = current_euid();
        if paths.is_real_home() {
            PathBuf::from(format!("/tmp/clustivo-{uid}/daemon.sock"))
        } else {
            let hash = short_hash_8(paths.state_dir.as_os_str().as_encoded_bytes());
            PathBuf::from(format!("/tmp/clustivo-{uid}-{hash}/daemon.sock"))
        }
    }

    #[cfg(windows)]
    {
        PathBuf::from(windows_platform::default_pipe_name(paths))
    }
}

/// Helper used by [`StandardPaths::daemon_lock_path`] to return the resolved spawn lockfile path.
pub(crate) fn default_daemon_lock_path(paths: &StandardPaths) -> PathBuf {
    if let Ok(endpoint) = resolve_daemon_endpoint(paths) {
        return endpoint.lock_path_for(paths);
    }

    #[cfg(unix)]
    {
        unix_lock_path_for_socket(&default_daemon_socket_path(paths))
    }

    #[cfg(windows)]
    {
        paths.state_dir.join("daemon.lock")
    }
}

#[cfg(unix)]
fn current_euid() -> u32 {
    // SAFETY: `libc::geteuid()` is thread-safe, has no preconditions, and never fails.
    unsafe { libc::geteuid() }
}

/// Resolves the Unix daemon socket path for explicit inputs, enforcing `sun_path <= 100` bytes
/// and hermetic isolation when `is_real_home == false` (`CLUSTIVO_HOME` sandboxes).
#[cfg(unix)]
pub fn resolve_unix_socket_path_for(
    xdg_runtime_dir: Option<&Path>,
    temp_dir: &Path,
    state_dir: &Path,
    is_real_home: bool,
    uid: u32,
) -> Result<PathBuf, AppError> {
    let (candidate_sock, fallback_sock) = if !is_real_home {
        let hash = short_hash_8(state_dir.as_os_str().as_encoded_bytes());
        let candidate = temp_dir.join("daemon.sock");
        let fallback = PathBuf::from(format!("/tmp/clustivo-{uid}-{hash}/daemon.sock"));
        (candidate, fallback)
    } else {
        let candidate_dir = resolve_unix_runtime_dir(xdg_runtime_dir, uid, temp_dir);
        let candidate = candidate_dir.join("daemon.sock");
        let fallback = PathBuf::from(format!("/tmp/clustivo-{uid}/daemon.sock"));
        (candidate, fallback)
    };

    use std::os::unix::ffi::OsStrExt;

    if candidate_sock.as_os_str().as_bytes().len() <= MAX_UNIX_SOCKET_PATH_BYTES {
        return Ok(candidate_sock);
    }

    if fallback_sock.as_os_str().as_bytes().len() > MAX_UNIX_SOCKET_PATH_BYTES {
        return Err(AppError::validation(format!(
            "Unix daemon socket path exceeds {MAX_UNIX_SOCKET_PATH_BYTES} bytes: {}",
            fallback_sock.display()
        )));
    }
    Ok(fallback_sock)
}

#[cfg(unix)]
fn resolve_unix_runtime_dir(xdg_runtime_dir: Option<&Path>, uid: u32, temp_dir: &Path) -> PathBuf {
    use std::os::unix::fs::MetadataExt;

    if let Some(p) = xdg_runtime_dir
        && p.is_absolute()
        && std::fs::symlink_metadata(p)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir() && m.uid() == uid)
    {
        return p.join("clustivo");
    }

    #[cfg(target_os = "linux")]
    {
        let run_user = PathBuf::from(format!("/run/user/{uid}"));
        if std::fs::symlink_metadata(&run_user)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir() && m.uid() == uid)
        {
            return run_user.join("clustivo");
        }
    }

    let base_temp = if temp_dir.is_absolute() {
        temp_dir.to_path_buf()
    } else {
        std::env::temp_dir()
    };
    base_temp.join(format!("clustivo-{uid}"))
}

/// Ensures `dir` exists as a real `0o700` directory owned by the current effective UID.
///
/// Fails closed if `dir` is a symlink, not a directory, owned by another user, or grants any
/// group/other permission bits (`mode & 0o077 != 0`).
pub fn ensure_secure_socket_dir(dir: &Path) -> Result<(), AppError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;

        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                validate_unix_dir_metadata(dir, &meta)?;
                return Ok(());
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(AppError::from(err)),
        }

        if let Some(parent) = dir.parent()
            && !parent.as_os_str().is_empty()
            && !parent.exists()
        {
            std::fs::create_dir_all(parent)?;
        }

        match std::fs::DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(AppError::from(err)),
        }

        let meta = std::fs::symlink_metadata(dir)?;
        validate_unix_dir_metadata(dir, &meta)?;
        Ok(())
    }

    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)?;
        Ok(())
    }
}

#[cfg(unix)]
fn validate_unix_dir_metadata(dir: &Path, meta: &std::fs::Metadata) -> Result<(), AppError> {
    use std::os::unix::fs::MetadataExt;

    if meta.file_type().is_symlink() {
        return Err(AppError::validation(format!(
            "refusing symlink daemon socket directory: {}",
            dir.display()
        )));
    }
    if !meta.is_dir() {
        return Err(AppError::validation(format!(
            "daemon socket directory path is not a directory: {}",
            dir.display()
        )));
    }
    let euid = current_euid();
    if meta.uid() != euid {
        return Err(AppError::forbidden(format!(
            "daemon socket directory {} is owned by UID {}, expected {euid}",
            dir.display(),
            meta.uid()
        )));
    }
    let perm = meta.mode() & 0o777;
    if (perm & 0o077) != 0 {
        return Err(AppError::validation(format!(
            "insecure permissions {perm:#o} on daemon socket directory {} (expected 0o700)",
            dir.display()
        )));
    }
    Ok(())
}

/// Validates an existing socket directory and socket path before connecting on Unix.
#[cfg(unix)]
pub fn validate_unix_connect_target(socket_path: &Path) -> Result<(), AppError> {
    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        let meta = std::fs::symlink_metadata(parent)?;
        validate_unix_dir_metadata(parent, &meta)?;
    }
    match std::fs::symlink_metadata(socket_path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(AppError::validation(format!(
            "refusing symlink daemon socket: {}",
            socket_path.display()
        ))),
        Ok(_) | Err(_) => Ok(()),
    }
}

/// Cross-platform async duplex IPC stream wrapping Unix domain sockets or Windows named pipes.
pub enum DaemonStream {
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
    #[cfg(windows)]
    PipeServer(tokio::net::windows::named_pipe::NamedPipeServer),
    #[cfg(windows)]
    PipeClient(tokio::net::windows::named_pipe::NamedPipeClient),
}

const _: fn() = || {
    fn assert_stream_traits<T: AsyncRead + AsyncWrite + Unpin + Send>() {}
    assert_stream_traits::<DaemonStream>();
};

impl AsyncRead for DaemonStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(windows)]
            Self::PipeServer(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(windows)]
            Self::PipeClient(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for DaemonStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_write(cx, data),
            #[cfg(windows)]
            Self::PipeServer(s) => Pin::new(s).poll_write(cx, data),
            #[cfg(windows)]
            Self::PipeClient(s) => Pin::new(s).poll_write(cx, data),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_flush(cx),
            #[cfg(windows)]
            Self::PipeServer(s) => Pin::new(s).poll_flush(cx),
            #[cfg(windows)]
            Self::PipeClient(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(windows)]
            Self::PipeServer(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(windows)]
            Self::PipeClient(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Exclusive advisory lockfile guarding daemon auto-spawn against concurrent client races.
pub struct DaemonLock {
    _file: std::fs::File,
}

impl DaemonLock {
    /// Attempts a non-blocking exclusive lock on `lock_path`, returning `Ok(None)` if held elsewhere.
    pub fn try_acquire(lock_path: &Path) -> Result<Option<Self>, AppError> {
        prepare_lock_parent(lock_path)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            use std::os::unix::io::AsRawFd;

            let file = std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(lock_path)?;

            // SAFETY: `file.as_raw_fd()` is a live open descriptor owned by `file`;
            // `LOCK_EX | LOCK_NB` requests a non-blocking exclusive advisory lock.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc == 0 {
                return Ok(Some(Self { _file: file }));
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock {
                Ok(None)
            } else {
                Err(AppError::from(err))
            }
        }

        #[cfg(windows)]
        {
            windows_platform::try_acquire_lock(lock_path)
        }
    }

    /// Acquires the exclusive daemon lock within `timeout`, offloading blocking filesystem lock
    /// probes to `spawn_blocking` and yielding between attempts.
    pub async fn acquire_with_timeout(
        lock_path: &Path,
        timeout: Duration,
    ) -> Result<Self, AppError> {
        let deadline = Instant::now() + timeout;
        let owned_path = lock_path.to_path_buf();
        loop {
            let attempt_path = owned_path.clone();
            let acquired = tokio::task::spawn_blocking(move || Self::try_acquire(&attempt_path))
                .await
                .map_err(|e| {
                    AppError::internal(format!("daemon lock worker join failed: {e}"))
                })??;
            if let Some(lock) = acquired {
                return Ok(lock);
            }
            if Instant::now() >= deadline {
                return Err(AppError::new(
                    ErrorKind::Conflict,
                    format!("timed out waiting for daemon lock {}", lock_path.display()),
                ));
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

fn prepare_lock_parent(lock_path: &Path) -> Result<(), AppError> {
    if let Some(parent) = lock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        #[cfg(unix)]
        ensure_secure_socket_dir(parent)?;
        #[cfg(not(unix))]
        std::fs::create_dir_all(parent)?;
    }
    Ok(())
}

/// Returns `true` if `err` is a transient IPC accept/peer-probe error (such as macOS
/// `ENOTCONN` / os error 57 when a client disconnects before `getpeereid` / `peer_cred`).
#[must_use]
pub fn is_transient_accept_error(err: &std::io::Error) -> bool {
    let common = matches!(
        err.kind(),
        std::io::ErrorKind::NotConnected
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::Interrupted
    );
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{ERROR_NO_DATA, ERROR_PIPE_NOT_CONNECTED};
        common
            || matches!(
                err.raw_os_error(),
                Some(code)
                    if code == ERROR_NO_DATA as i32 || code == ERROR_PIPE_NOT_CONNECTED as i32
            )
    }
    #[cfg(not(windows))]
    {
        common
    }
}

/// Bound IPC listener that verifies peer identity and cleans up its Unix socket only if
/// `(st_dev, st_ino)` still matches.
pub struct DaemonListener {
    endpoint: DaemonEndpoint,
    #[cfg(unix)]
    inner: tokio::net::UnixListener,
    #[cfg(unix)]
    socket_path: PathBuf,
    #[cfg(unix)]
    bound_inode: Option<(u64, u64)>,
    #[cfg(unix)]
    cleaned_up: bool,
    #[cfg(windows)]
    pipe_path: PathBuf,
    #[cfg(windows)]
    next_server: Option<tokio::net::windows::named_pipe::NamedPipeServer>,
    #[cfg(windows)]
    sddl: String,
}

impl DaemonListener {
    /// Returns the endpoint this listener is bound to.
    #[must_use]
    pub fn endpoint(&self) -> &DaemonEndpoint {
        &self.endpoint
    }

    /// Binds a hardened daemon listener on `endpoint`, recovering from stale Unix sockets if dead.
    pub async fn bind(endpoint: &DaemonEndpoint) -> Result<Self, AppError> {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

            let DaemonEndpoint::Unix(socket_path) = endpoint else {
                return Err(AppError::unsupported(
                    "Windows named pipe endpoints are not supported on Unix",
                ));
            };

            if socket_path.as_os_str().as_bytes().len() > MAX_UNIX_SOCKET_PATH_BYTES {
                return Err(AppError::validation(format!(
                    "Unix daemon socket path exceeds {MAX_UNIX_SOCKET_PATH_BYTES} bytes: {}",
                    socket_path.display()
                )));
            }

            if let Some(parent) = socket_path.parent()
                && !parent.as_os_str().is_empty()
            {
                ensure_secure_socket_dir(parent)?;
            }

            if let Ok(meta) = std::fs::symlink_metadata(socket_path) {
                if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                    return Err(AppError::validation(format!(
                        "existing path {} is not a Unix socket",
                        socket_path.display()
                    )));
                }
                match std::os::unix::net::UnixStream::connect(socket_path) {
                    Ok(_) => {
                        return Err(AppError::new(
                            ErrorKind::Conflict,
                            format!("daemon already listening on {}", socket_path.display()),
                        ));
                    }
                    Err(err)
                        if matches!(
                            err.kind(),
                            std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                        ) =>
                    {
                        match std::fs::remove_file(socket_path) {
                            Ok(()) => {}
                            Err(rm_err) if rm_err.kind() == std::io::ErrorKind::NotFound => {}
                            Err(rm_err) => return Err(AppError::from(rm_err)),
                        }
                    }
                    Err(err) => return Err(AppError::from(err)),
                }
            }

            let listener = tokio::net::UnixListener::bind(socket_path)?;
            std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
            let meta = std::fs::symlink_metadata(socket_path)?;
            let bound_inode = Some((meta.dev(), meta.ino()));

            Ok(Self {
                endpoint: endpoint.clone(),
                inner: listener,
                socket_path: socket_path.clone(),
                bound_inode,
                cleaned_up: false,
            })
        }

        #[cfg(windows)]
        {
            let DaemonEndpoint::WindowsPipe(pipe_name) = endpoint else {
                return Err(AppError::unsupported(
                    "Unix domain socket endpoints are not supported on Windows",
                ));
            };
            let pipe_path = PathBuf::from(pipe_name);
            let sddl = windows_platform::build_pipe_sddl()?;
            let first = windows_platform::create_pipe_instance(&pipe_path, &sddl, true)?;
            Ok(Self {
                endpoint: endpoint.clone(),
                pipe_path,
                next_server: Some(first),
                sddl,
            })
        }
    }

    /// Accepts one incoming IPC client and verifies peer identity before returning the stream.
    pub async fn accept(&mut self) -> Result<DaemonStream, AppError> {
        #[cfg(unix)]
        {
            loop {
                let stream = match self.inner.accept().await {
                    Ok((stream, _addr)) => stream,
                    Err(err) if is_transient_accept_error(&err) => {
                        tracing::debug!(%err, "ignoring transient daemon listener accept error");
                        continue;
                    }
                    Err(err) => return Err(AppError::from(err)),
                };
                match verify_peer_uid_io(&stream) {
                    Ok(()) => return Ok(DaemonStream::Unix(stream)),
                    Err(err) if is_transient_accept_error(&err) => {
                        tracing::debug!(%err, "ignoring transient peer_cred error on closed probe");
                        continue;
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                        return Err(AppError::forbidden(err.to_string()));
                    }
                    Err(err) => return Err(AppError::from(err)),
                }
            }
        }

        #[cfg(windows)]
        {
            loop {
                let pending = match self.next_server.take() {
                    Some(server) => server,
                    None => {
                        windows_platform::create_pipe_instance(&self.pipe_path, &self.sddl, false)?
                    }
                };
                // Keep pending instance inside `self.next_server` while awaiting `connect()` so
                // losing a `tokio::select!` race stays cancel-safe without dropping a live pipe.
                let pending = self.next_server.insert(pending);
                let connect_res = pending.connect().await;
                let finished = self.next_server.take();
                let has_replacement = match windows_platform::create_pipe_instance(
                    &self.pipe_path,
                    &self.sddl,
                    false,
                ) {
                    Ok(replacement) => {
                        self.next_server = Some(replacement);
                        true
                    }
                    Err(err) => {
                        tracing::warn!(
                            %err,
                            "failed to stage replacement named pipe instance; will retry on next accept"
                        );
                        false
                    }
                };
                let connected = finished.ok_or_else(|| {
                    AppError::internal("named pipe listener lost pending instance")
                })?;
                match connect_res {
                    Ok(()) => return Ok(DaemonStream::PipeServer(connected)),
                    Err(err) if is_transient_accept_error(&err) && has_replacement => {
                        drop(connected);
                        tracing::debug!(
                            %err,
                            "ignoring transient Windows named pipe accept error"
                        );
                        continue;
                    }
                    Err(err) => {
                        drop(connected);
                        return Err(AppError::from(err));
                    }
                }
            }
        }
    }

    /// Removes the bound Unix socket only if its `(st_dev, st_ino)` still matches this listener.
    pub fn cleanup(&mut self) {
        #[cfg(unix)]
        {
            if self.cleaned_up {
                return;
            }
            self.cleaned_up = true;
            if let Some((dev, ino)) = self.bound_inode {
                use std::os::unix::fs::MetadataExt;
                if let Ok(meta) = std::fs::symlink_metadata(&self.socket_path)
                    && !meta.file_type().is_symlink()
                    && meta.dev() == dev
                    && meta.ino() == ino
                {
                    drop(std::fs::remove_file(&self.socket_path));
                }
            }
        }
        #[cfg(windows)]
        {
            self.next_server = None;
        }
    }
}

impl Drop for DaemonListener {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Verifies that the connected Unix peer runs under the same effective UID as this process.
#[cfg(unix)]
pub fn verify_peer_uid(stream: &tokio::net::UnixStream) -> Result<(), AppError> {
    verify_peer_uid_io(stream).map_err(|err| {
        if err.kind() == std::io::ErrorKind::PermissionDenied {
            AppError::forbidden(err.to_string())
        } else {
            AppError::from(err)
        }
    })
}

#[cfg(unix)]
fn verify_peer_uid_io(stream: &tokio::net::UnixStream) -> Result<(), std::io::Error> {
    let cred = stream.peer_cred()?;
    let expected = current_euid();
    if cred.uid() != expected {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "rejected daemon IPC peer UID {} (expected {expected})",
                cred.uid()
            ),
        ));
    }
    Ok(())
}

/// Connects to an existing daemon listener over Unix socket or Windows named pipe and verifies
/// peer ownership before returning the stream.
pub async fn connect_stream(endpoint: &DaemonEndpoint) -> Result<DaemonStream, std::io::Error> {
    #[cfg(unix)]
    {
        let DaemonEndpoint::Unix(socket_path) = endpoint else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "Windows named pipe endpoints are not supported on Unix",
            ));
        };
        if let Err(err) = validate_unix_connect_target(socket_path) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                err.to_string(),
            ));
        }
        let stream = tokio::net::UnixStream::connect(socket_path).await?;
        verify_peer_uid_io(&stream)?;
        Ok(DaemonStream::Unix(stream))
    }

    #[cfg(windows)]
    {
        let DaemonEndpoint::WindowsPipe(pipe_name) = endpoint else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "Unix domain socket endpoints are not supported on Windows",
            ));
        };
        windows_platform::connect_named_pipe(Path::new(pipe_name)).await
    }
}

/// Removes a stale Unix socket file when a synchronous connect probe reports `ConnectionRefused`.
pub fn remove_stale_socket_if_dead(endpoint: &DaemonEndpoint) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if let DaemonEndpoint::Unix(socket_path) = endpoint
            && let Ok(meta) = std::fs::symlink_metadata(socket_path)
            && !meta.file_type().is_symlink()
            && meta.file_type().is_socket()
            && matches!(
                std::os::unix::net::UnixStream::connect(socket_path),
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused
            )
        {
            drop(std::fs::remove_file(socket_path));
        }
    }
    #[cfg(not(unix))]
    let _ = endpoint;
}

/// Spawns a detached daemon child process with `CLUSTIVO_DAEMON_CHILD=1` and null stdio.
///
/// On Unix, detaches via async-signal-safe `setsid()` in `pre_exec` and reaps the child in a
/// lightweight background thread to avoid `<defunct>` zombies. On Windows, suppresses parent
/// stdio handle inheritance (`StdioInheritGuard`) and passes
/// `CREATE_NO_WINDOW | DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP`.
pub fn spawn_detached_daemon<I, S>(
    exe: &Path,
    extra_args: I,
    endpoint_override: Option<&DaemonEndpoint>,
) -> Result<u32, AppError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut cmd = Command::new(exe);
    cmd.args(extra_args);
    cmd.env(CLUSTIVO_DAEMON_CHILD_ENV, "1");
    if let Some(ep) = endpoint_override {
        cmd.env(CLUSTIVO_DAEMON_SOCKET_ENV, ep.as_path());
    }
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;

        // SAFETY: `libc::setsid()` is async-signal-safe per POSIX and places the spawned child
        // into a new session before `exec` without sharing parent TTY signals.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let mut child = cmd.spawn()?;
        let pid = child.id();
        if let Err(err) = std::thread::Builder::new()
            .name("clustivo-daemon-reaper".to_owned())
            .spawn(move || {
                if let Err(wait_err) = child.wait() {
                    tracing::debug!(error = %wait_err, "daemon reaper wait failed");
                }
            })
        {
            tracing::warn!(error = %err, "failed to spawn daemon reaper thread");
        }
        Ok(pid)
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::Threading::{
            CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, DETACHED_PROCESS,
        };

        cmd.creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
        let _stdio_guard = windows_platform::StdioInheritGuard::suppress();
        let child = cmd.spawn()?;
        Ok(child.id())
    }
}

/// Cross-platform OS process liveness probe.
///
/// Returns `false` for `pid == 0` or exited processes.
#[must_use]
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }

    #[cfg(unix)]
    {
        let Ok(raw_pid) = i32::try_from(pid) else {
            return false;
        };
        if raw_pid <= 0 {
            return false;
        }
        // SAFETY: `kill(pid, 0)` performs a POSIX liveness probe without delivering any signal.
        let rc = unsafe { libc::kill(raw_pid, 0) };
        if rc == 0 {
            return true;
        }
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }

    #[cfg(windows)]
    {
        windows_platform::is_pid_alive(pid)
    }
}

/// Cross-platform process termination helper refusing `pid <= 1` and the current process ID.
///
/// On Unix, sends `SIGTERM` when `force == false` and `SIGKILL` when `force == true`.
/// On Windows, calls `TerminateProcess(handle, 1)`. Returns `Ok(())` if the PID already exited.
pub fn terminate_pid(pid: u32, force: bool) -> Result<(), AppError> {
    if pid <= 1 || pid == std::process::id() {
        return Err(AppError::validation(format!(
            "refusing to terminate unsafe or self PID {pid}"
        )));
    }

    #[cfg(unix)]
    {
        let raw_pid = i32::try_from(pid)
            .map_err(|_| AppError::validation(format!("PID {pid} exceeds POSIX pid_t range")))?;
        if raw_pid <= 1 {
            return Err(AppError::validation(format!(
                "refusing to terminate unsafe PID {pid}"
            )));
        }
        let sig = if force { libc::SIGKILL } else { libc::SIGTERM };
        // SAFETY: `raw_pid > 1` and `raw_pid != self` was validated above; `sig` is a valid POSIX signal.
        let rc = unsafe { libc::kill(raw_pid, sig) };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            return Ok(());
        }
        if err.raw_os_error() == Some(libc::EPERM) {
            return Err(AppError::forbidden(format!(
                "permission denied signaling PID {pid}: {err}"
            )));
        }
        Err(AppError::from(err))
    }

    #[cfg(windows)]
    {
        let _ = force;
        windows_platform::terminate_pid(pid)
    }
}

/// Atomically writes `daemon.pid` (`0o600`, symlink-refusing) and removes it on drop only if the
/// file still records this process's PID.
pub struct PidFileGuard {
    path: PathBuf,
    pid: u32,
}

impl PidFileGuard {
    /// Atomically creates/replaces `path` with the current process ID.
    pub fn write(path: &Path) -> Result<Self, AppError> {
        if let Ok(meta) = std::fs::symlink_metadata(path)
            && meta.file_type().is_symlink()
        {
            return Err(AppError::validation(format!(
                "refusing symlink daemon PID file: {}",
                path.display()
            )));
        }
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| AppError::validation("daemon PID file path missing parent directory"))?;
        if let Ok(pmeta) = std::fs::symlink_metadata(parent) {
            if pmeta.file_type().is_symlink() {
                return Err(AppError::validation(format!(
                    "refusing symlink daemon PID parent directory: {}",
                    parent.display()
                )));
            }
            if !pmeta.file_type().is_dir() {
                return Err(AppError::validation(format!(
                    "daemon PID parent path is not a directory: {}",
                    parent.display()
                )));
            }
        }
        ensure_private_dir(parent)?;
        if let Ok(pmeta) = std::fs::symlink_metadata(parent)
            && pmeta.file_type().is_symlink()
        {
            return Err(AppError::validation(format!(
                "refusing symlink daemon PID parent directory: {}",
                parent.display()
            )));
        }

        let pid = std::process::id();
        let mut tmp = tempfile::Builder::new()
            .prefix(".clustivo-pid-")
            .suffix(".tmp")
            .tempfile_in(parent)?;
        writeln!(tmp, "{pid}")?;
        tmp.as_file().sync_all()?;
        enforce_private_file_permissions(tmp.path())?;
        tmp.persist(path).map_err(|e| AppError::from(e.error))?;
        enforce_private_file_permissions(path)?;

        Ok(Self {
            path: path.to_path_buf(),
            pid,
        })
    }

    /// Returns the PID recorded in this guard.
    #[must_use]
    pub const fn pid(&self) -> u32 {
        self.pid
    }
}

impl Drop for PidFileGuard {
    fn drop(&mut self) {
        if let Ok(meta) = std::fs::symlink_metadata(&self.path)
            && !meta.file_type().is_symlink()
            && meta.file_type().is_file()
            && let Ok(raw) = std::fs::read_to_string(&self.path)
            && raw.trim().parse::<u32>().ok() == Some(self.pid)
        {
            drop(std::fs::remove_file(&self.path));
        }
    }
}

#[cfg(windows)]
mod windows_platform {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::time::Duration;

    use clustivo_types::AppError;
    use tokio::net::windows::named_pipe::{
        ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
    };
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_LOCK_VIOLATION, ERROR_PIPE_BUSY,
        GetHandleInformation, GetLastError, HANDLE, HANDLE_FLAG_INHERIT, HLOCAL,
        INVALID_HANDLE_VALUE, LocalFree, STILL_ACTIVE, SetHandleInformation, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetSecurityInfo, SDDL_REVISION_1, SE_KERNEL_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT,
    };
    use windows_sys::Win32::System::Console::{
        GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    };
    use windows_sys::Win32::System::IO::OVERLAPPED;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetExitCodeProcess, OpenProcess, OpenProcessToken,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
        TerminateProcess, WaitForSingleObject,
    };

    use super::{DaemonLock, DaemonStream, short_hash_8};
    use crate::paths::StandardPaths;
    use crate::updater::crypto::sha256_hex;

    /// Temporarily clears `HANDLE_FLAG_INHERIT` on the current process's standard handles
    /// across a detached child `spawn()`, restoring any previously-inheritable handles on drop.
    pub struct StdioInheritGuard {
        _lock: std::sync::MutexGuard<'static, ()>,
        restore: Vec<HANDLE>,
    }

    impl StdioInheritGuard {
        pub fn suppress() -> Self {
            static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
            let lock = LOCK
                .get_or_init(|| std::sync::Mutex::new(()))
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut restore = Vec::with_capacity(3);
            for std_id in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
                // SAFETY: `GetStdHandle` is safe for standard handle constants; we validate
                // non-null / non-invalid before calling `GetHandleInformation` and `SetHandleInformation`.
                unsafe {
                    let handle = GetStdHandle(std_id);
                    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                        continue;
                    }
                    let mut flags: u32 = 0;
                    if GetHandleInformation(handle, &mut flags) != 0
                        && (flags & HANDLE_FLAG_INHERIT) != 0
                        && SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) != 0
                    {
                        restore.push(handle);
                    }
                }
            }
            Self {
                _lock: lock,
                restore,
            }
        }
    }

    impl Drop for StdioInheritGuard {
        fn drop(&mut self) {
            for &handle in &self.restore {
                // SAFETY: `handle` is one of this process's standard handles whose
                // `HANDLE_FLAG_INHERIT` bit was set before `suppress()` cleared it.
                unsafe {
                    SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
                }
            }
        }
    }

    struct LocalAllocGuard(*mut c_void);
    impl Drop for LocalAllocGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`,
                // `ConvertSidToStringSidW`, or `GetSecurityInfo` and must be freed once via `LocalFree`.
                unsafe {
                    LocalFree(self.0 as HLOCAL);
                }
            }
        }
    }

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is a valid Win32 kernel handle opened by `OpenProcessToken` or `OpenProcess`.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    pub fn default_pipe_name(paths: &StandardPaths) -> String {
        let user_key = current_user_sid_string()
            .or_else(|| std::env::var("USERNAME").ok())
            .unwrap_or_else(|| "user".to_owned());
        let user_hex = sha256_hex(user_key.as_bytes());
        let user_short = user_hex.get(..16).unwrap_or(&user_hex);
        if paths.is_real_home() {
            format!(r"\\.\pipe\clustivo-daemon-{user_short}")
        } else {
            let sandbox_hash = short_hash_8(paths.state_dir.as_os_str().as_encoded_bytes());
            format!(r"\\.\pipe\clustivo-daemon-{user_short}-{sandbox_hash}")
        }
    }

    fn sid_to_string(sid: PSID) -> Option<String> {
        if sid.is_null() {
            return None;
        }
        let mut sid_wide: *mut u16 = std::ptr::null_mut();
        // SAFETY: `sid` is a valid non-null SID pointer for the duration of this call.
        let conv = unsafe { ConvertSidToStringSidW(sid, &mut sid_wide) };
        if conv == 0 || sid_wide.is_null() {
            return None;
        }
        let _sid_guard = LocalAllocGuard(sid_wide.cast::<c_void>());
        let mut len = 0usize;
        // SAFETY: `ConvertSidToStringSidW` guarantees a null-terminated UTF-16 string.
        unsafe {
            while *sid_wide.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(sid_wide, len);
            Some(String::from_utf16_lossy(slice))
        }
    }

    fn current_user_sid_string() -> Option<String> {
        const _: () = assert!(std::mem::align_of::<u64>() >= std::mem::align_of::<TOKEN_USER>());
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: `GetCurrentProcess()` returns a pseudo-handle and `token` receives the opened handle.
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == 0 || token.is_null() {
            return None;
        }
        let _guard = HandleGuard(token);

        let mut needed: u32 = 0;
        // SAFETY: Querying required buffer length for `TokenUser` with null buffer.
        unsafe {
            GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        }
        if (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
            return None;
        }
        let words = (needed as usize).div_ceil(std::mem::size_of::<u64>());
        let mut buf = vec![0u64; words];
        let buf_bytes = buf.len() * std::mem::size_of::<u64>();
        let mut returned: u32 = 0;
        // SAFETY: `buf` is 8-byte aligned and has at least `needed` bytes allocated for `TOKEN_USER`.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr().cast::<c_void>(),
                buf_bytes as u32,
                &mut returned,
            )
        };
        if ok == 0 || (returned as usize) < std::mem::size_of::<TOKEN_USER>() {
            return None;
        }
        // SAFETY: `buf` is `u64`-aligned (>= `align_of::<TOKEN_USER>()`), has `>= size_of::<TOKEN_USER>()`
        // bytes, and `GetTokenInformation(TokenUser)` populated `TOKEN_USER` at the start of `buf`.
        let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
        sid_to_string(token_user.User.Sid)
    }

    fn is_process_elevated() -> bool {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: `GetCurrentProcess()` returns a pseudo-handle and `token` receives the opened handle.
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == 0 || token.is_null() {
            return false;
        }
        let _guard = HandleGuard(token);
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut out_len: u32 = 0;
        // SAFETY: `elevation` is sized to `size_of::<TOKEN_ELEVATION>()`.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                (&mut elevation as *mut TOKEN_ELEVATION).cast::<c_void>(),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut out_len,
            )
        };
        ok != 0 && elevation.TokenIsElevated != 0
    }

    pub fn build_pipe_sddl() -> Result<String, AppError> {
        let sid = current_user_sid_string().ok_or_else(|| {
            AppError::internal(
                "failed to resolve current user SID for named pipe security descriptor",
            )
        })?;
        let integrity = if is_process_elevated() { "HI" } else { "ME" };
        Ok(format!(
            "O:{sid}D:P(A;;GA;;;SY)(A;;GA;;;{sid})S:(ML;;NRNW;;;{integrity})"
        ))
    }

    pub fn create_pipe_instance(
        pipe_path: &Path,
        sddl: &str,
        first_instance: bool,
    ) -> Result<NamedPipeServer, AppError> {
        let sddl_wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `sddl_wide` is a valid null-terminated UTF-16 SDDL string and `sd` receives the descriptor.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(AppError::from(std::io::Error::last_os_error()));
        }
        let _sd_guard = LocalAllocGuard(sd);

        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };

        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first_instance)
            .reject_remote_clients(true)
            .in_buffer_size(64 * 1024)
            .out_buffer_size(64 * 1024);

        // SAFETY: `sa` points to a valid `SECURITY_ATTRIBUTES` with live `sd` for the duration of `create_with_security_attributes_raw`.
        let server = unsafe {
            opts.create_with_security_attributes_raw(
                pipe_path.as_os_str(),
                (&mut sa as *mut SECURITY_ATTRIBUTES).cast::<c_void>(),
            )?
        };
        Ok(server)
    }

    fn verify_pipe_owner(client: &NamedPipeClient) -> Result<(), std::io::Error> {
        let expected_sid = current_user_sid_string().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "failed to resolve current user SID for pipe owner verification",
            )
        })?;
        let handle = client.as_raw_handle() as HANDLE;
        let mut owner_sid: PSID = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `handle` is an open named pipe client handle; `GetSecurityInfo` writes `owner_sid`
        // pointing inside the `LocalAlloc`-allocated `sd` which is freed by `LocalAllocGuard`.
        let status = unsafe {
            GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner_sid,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        let _sd_guard = LocalAllocGuard(sd);
        if status != 0 || owner_sid.is_null() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("failed to query named pipe owner SID (error {status})"),
            ));
        }
        let actual_sid = sid_to_string(owner_sid).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "failed to convert named pipe owner SID to string",
            )
        })?;
        const BUILTIN_ADMINISTRATORS_SID: &str = "S-1-5-32-544";
        let owner_allowed = actual_sid == expected_sid
            || (is_process_elevated() && actual_sid == BUILTIN_ADMINISTRATORS_SID);
        if !owner_allowed {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "rejected daemon named pipe owned by SID {actual_sid} (expected {expected_sid})"
                ),
            ));
        }
        Ok(())
    }

    pub async fn connect_named_pipe(pipe_path: &Path) -> Result<DaemonStream, std::io::Error> {
        let mut opts = ClientOptions::new();
        opts.security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION);

        for attempt in 0..8u32 {
            match opts.open(pipe_path) {
                Ok(client) => {
                    verify_pipe_owner(&client)?;
                    return Ok(DaemonStream::PipeClient(client));
                }
                Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && attempt < 7 => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(err) => return Err(err),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "named pipe remained busy",
        ))
    }

    pub fn try_acquire_lock(lock_path: &Path) -> Result<Option<DaemonLock>, AppError> {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

        if let Ok(meta) = std::fs::symlink_metadata(lock_path) {
            if meta.file_type().is_symlink()
                || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            {
                return Err(AppError::validation(format!(
                    "refusing symlink or reparse-point daemon lockfile: {}",
                    lock_path.display()
                )));
            }
            if !meta.file_type().is_file() {
                return Err(AppError::validation(format!(
                    "refusing non-regular daemon lockfile: {}",
                    lock_path.display()
                )));
            }
        }
        let file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)?;
        let handle = file.as_raw_handle() as HANDLE;
        // SAFETY: Zeroed `OVERLAPPED` is valid for synchronous `LockFileEx` at byte offset 0.
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        // SAFETY: `handle` is an open file handle and `overlapped` is valid for the duration of the call.
        let ok = unsafe {
            LockFileEx(
                handle,
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0,
                1,
                0,
                &mut overlapped,
            )
        };
        if ok != 0 {
            return Ok(Some(DaemonLock { _file: file }));
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_LOCK_VIOLATION as i32)
            || err.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32)
        {
            Ok(None)
        } else {
            Err(AppError::from(err))
        }
    }

    pub fn is_pid_alive(pid: u32) -> bool {
        // SAFETY: `OpenProcess` with read-only query & synchronize rights probes process liveness.
        let handle = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                pid,
            )
        };
        if handle.is_null() {
            // SAFETY: `GetLastError` reads the calling thread's last Win32 error code.
            return unsafe { GetLastError() == ERROR_ACCESS_DENIED };
        }
        let _guard = HandleGuard(handle);
        const WAIT_FAILED_CODE: u32 = 0xFFFF_FFFF;
        // SAFETY: `handle` is a valid process handle opened with `PROCESS_SYNCHRONIZE`.
        let wait_rc = unsafe { WaitForSingleObject(handle, 0) };
        if wait_rc == WAIT_FAILED_CODE {
            // SAFETY: `GetLastError` reads the calling thread's last Win32 error code.
            return unsafe { GetLastError() == ERROR_ACCESS_DENIED };
        }
        if wait_rc != WAIT_TIMEOUT {
            return false;
        }
        let mut exit_code: u32 = 0;
        // SAFETY: `handle` is a valid process handle opened with `PROCESS_QUERY_LIMITED_INFORMATION`.
        let ok = unsafe { GetExitCodeProcess(handle, &mut exit_code) };
        ok != 0 && exit_code == STILL_ACTIVE as u32
    }

    pub fn terminate_pid(pid: u32) -> Result<(), AppError> {
        // SAFETY: `OpenProcess` opens `pid` with `PROCESS_TERMINATE` to stop an unresponsive daemon.
        let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
        if handle.is_null() {
            // SAFETY: `GetLastError` reads the calling thread's last Win32 error code.
            let code = unsafe { GetLastError() };
            if code == ERROR_ACCESS_DENIED {
                return Err(AppError::forbidden(format!(
                    "permission denied opening PID {pid} for termination"
                )));
            }
            return Ok(());
        }
        let _guard = HandleGuard(handle);
        // SAFETY: `handle` is a valid process handle opened with `PROCESS_TERMINATE`.
        let ok = unsafe { TerminateProcess(handle, 1) };
        if ok == 0 {
            if !is_pid_alive(pid) {
                return Ok(());
            }
            return Err(AppError::from(std::io::Error::last_os_error()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Error as IoError, ErrorKind as IoErrorKind};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    fn run_async<F: std::future::Future<Output = ()>>(fut: F) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build current-thread tokio runtime");
        rt.block_on(fut);
    }

    #[test]
    fn startup_exe_caches_current_executable() {
        let first = init_startup_exe();
        let second = startup_exe();
        assert_eq!(first, second);
        assert!(!first.as_os_str().is_empty());
    }

    #[test]
    fn is_transient_accept_error_matches_expected_io_kinds() {
        for kind in [
            IoErrorKind::NotConnected,
            IoErrorKind::ConnectionAborted,
            IoErrorKind::ConnectionReset,
            IoErrorKind::BrokenPipe,
            IoErrorKind::Interrupted,
        ] {
            let err = IoError::new(kind, "transient");
            assert!(
                is_transient_accept_error(&err),
                "expected {kind:?} to be treated as transient accept error"
            );
        }

        for kind in [
            IoErrorKind::PermissionDenied,
            IoErrorKind::AddrInUse,
            IoErrorKind::NotFound,
            IoErrorKind::Other,
        ] {
            let err = IoError::new(kind, "fatal");
            assert!(
                !is_transient_accept_error(&err),
                "expected {kind:?} not to be treated as transient accept error"
            );
        }
    }

    #[test]
    fn is_pid_alive_and_terminate_pid_guardrails() {
        let me = std::process::id();
        assert!(is_pid_alive(me));
        assert!(!is_pid_alive(0));

        assert!(terminate_pid(0, false).is_err());
        assert!(terminate_pid(1, true).is_err());
        assert!(terminate_pid(me, false).is_err());
    }

    #[test]
    fn endpoint_override_validation_rejects_bad_paths() {
        assert!(DaemonEndpoint::from_override("").is_err());
        assert!(DaemonEndpoint::from_override("   ").is_err());

        #[cfg(unix)]
        {
            assert!(DaemonEndpoint::from_override("relative/daemon.sock").is_err());
            let too_long = format!("/{}/daemon.sock", "a".repeat(MAX_UNIX_SOCKET_PATH_BYTES));
            assert!(DaemonEndpoint::from_override(&too_long).is_err());
            let valid = DaemonEndpoint::from_override("/tmp/clustivo-test.sock").unwrap();
            assert_eq!(
                valid,
                DaemonEndpoint::Unix(PathBuf::from("/tmp/clustivo-test.sock"))
            );
        }

        #[cfg(windows)]
        {
            assert!(DaemonEndpoint::from_override(r"C:\temp\daemon.sock").is_err());
            let valid = DaemonEndpoint::from_override(r"\\.\pipe\clustivo-test").unwrap();
            assert_eq!(
                valid,
                DaemonEndpoint::WindowsPipe(r"\\.\pipe\clustivo-test".to_owned())
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_endpoint_resolution_enforces_sun_path_and_sandbox_isolation() {
        let long_tmp = PathBuf::from(format!("/tmp/{}", "x".repeat(120)));
        let state_a = PathBuf::from("/sandbox/alpha/state");
        let state_b = PathBuf::from("/sandbox/beta/state");

        let sock_a = resolve_unix_socket_path_for(None, &long_tmp, &state_a, false, 1000).unwrap();
        let sock_b = resolve_unix_socket_path_for(None, &long_tmp, &state_b, false, 1000).unwrap();
        assert!(sock_a.to_string_lossy().len() <= MAX_UNIX_SOCKET_PATH_BYTES);
        assert!(sock_b.to_string_lossy().len() <= MAX_UNIX_SOCKET_PATH_BYTES);
        assert_ne!(sock_a, sock_b, "distinct sandboxes must not collide");

        // Use a UID without a host `/run/user/<uid>` directory to exercise the `/tmp` fallback deterministically.
        let synthetic_uid = 999_999;
        let real_fallback =
            resolve_unix_socket_path_for(None, &long_tmp, &state_a, true, synthetic_uid).unwrap();
        assert_eq!(
            real_fallback,
            PathBuf::from(format!("/tmp/clustivo-{synthetic_uid}/daemon.sock"))
        );
        assert!(real_fallback.to_string_lossy().len() <= MAX_UNIX_SOCKET_PATH_BYTES);

        // Short sandbox temp dir fits directly without fallback.
        let short_tmp = PathBuf::from("/tmp/c-sbx");
        let direct = resolve_unix_socket_path_for(None, &short_tmp, &state_a, false, 1000).unwrap();
        assert_eq!(direct, PathBuf::from("/tmp/c-sbx/daemon.sock"));
    }

    #[cfg(unix)]
    #[test]
    fn ensure_secure_socket_dir_enforces_0700_and_refuses_symlinks_and_loose_perms() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let tmp = tempfile::tempdir().unwrap();
        let secure_dir = tmp.path().join("sockdir");
        ensure_secure_socket_dir(&secure_dir).unwrap();
        let mode = std::fs::symlink_metadata(&secure_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);

        // Second call on already-secure dir succeeds.
        ensure_secure_socket_dir(&secure_dir).unwrap();

        // Loose permissions (0o755) must be rejected.
        let loose_dir = tmp.path().join("loose");
        std::fs::create_dir(&loose_dir).unwrap();
        std::fs::set_permissions(&loose_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(ensure_secure_socket_dir(&loose_dir).is_err());

        // Symlinked directory must be rejected.
        let link_dir = tmp.path().join("link");
        symlink(&secure_dir, &link_dir).unwrap();
        assert!(ensure_secure_socket_dir(&link_dir).is_err());

        // Regular file at directory path must be rejected.
        let file_path = tmp.path().join("not-a-dir");
        std::fs::write(&file_path, b"x").unwrap();
        assert!(ensure_secure_socket_dir(&file_path).is_err());
    }

    #[cfg(unix)]
    fn short_test_endpoint(dir: &Path, name: &str) -> DaemonEndpoint {
        DaemonEndpoint::Unix(dir.join(name))
    }

    #[cfg(windows)]
    fn short_test_endpoint(_dir: &Path, name: &str) -> DaemonEndpoint {
        let hash =
            short_hash_8(format!("{}-{name}-{:?}", std::process::id(), Instant::now()).as_bytes());
        DaemonEndpoint::WindowsPipe(format!(r"\\.\pipe\clustivo-test-{hash}"))
    }

    #[test]
    fn daemon_listener_bind_accept_connect_echo_roundtrip() {
        run_async(async {
            #[cfg(unix)]
            let tmp = tempfile::Builder::new()
                .prefix("clt-")
                .tempdir_in("/tmp")
                .unwrap();
            #[cfg(windows)]
            let tmp = tempfile::tempdir().unwrap();

            let sock_dir = tmp.path().join("d");
            ensure_secure_socket_dir(&sock_dir).unwrap();
            let endpoint = short_test_endpoint(&sock_dir, "echo.sock");

            let mut listener = DaemonListener::bind(&endpoint).await.unwrap();
            assert_eq!(listener.endpoint(), &endpoint);

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::symlink_metadata(endpoint.as_path())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o600);
            }

            let server = tokio::spawn(async move {
                let mut stream = listener.accept().await.unwrap();
                let mut buf = [0u8; 5];
                stream.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"ping\n");
                stream.write_all(b"pong\n").await.unwrap();
                stream.flush().await.unwrap();
                listener
            });

            let mut client = connect_stream(&endpoint).await.unwrap();
            client.write_all(b"ping\n").await.unwrap();
            client.flush().await.unwrap();
            let mut resp = [0u8; 5];
            client.read_exact(&mut resp).await.unwrap();
            assert_eq!(&resp, b"pong\n");
            drop(client);

            let mut listener = server.await.unwrap();
            listener.cleanup();
            #[cfg(unix)]
            assert!(!endpoint.as_path().exists());
        });
    }

    #[cfg(unix)]
    #[test]
    fn unix_listener_cleanup_is_inode_safe_and_recovers_stale_socket() {
        run_async(async {
            let tmp = tempfile::Builder::new()
                .prefix("cli-")
                .tempdir_in("/tmp")
                .unwrap();
            let sock_dir = tmp.path().join("s");
            ensure_secure_socket_dir(&sock_dir).unwrap();
            let endpoint = DaemonEndpoint::Unix(sock_dir.join("daemon.sock"));

            // 1. Live listener rejects a second bind with Conflict.
            let mut listener_a = DaemonListener::bind(&endpoint).await.unwrap();
            let dup_err = DaemonListener::bind(&endpoint)
                .await
                .err()
                .expect("duplicate bind must fail");
            assert_eq!(dup_err.kind, ErrorKind::Conflict);

            // 2. Replace socket file at the same path with a brand new listener B (new inode).
            std::fs::remove_file(endpoint.as_path()).unwrap();
            let mut listener_b = DaemonListener::bind(&endpoint).await.unwrap();

            // Cleaning up & dropping listener A must NOT delete listener B's replacement socket.
            listener_a.cleanup();
            drop(listener_a);
            assert!(
                endpoint.as_path().exists(),
                "old listener cleanup must not delete replacement socket with different inode"
            );

            let accept_task = tokio::spawn(async move {
                let _s = listener_b.accept().await.unwrap();
                listener_b
            });
            let _conn = connect_stream(&endpoint).await.unwrap();
            let mut listener_b = accept_task.await.unwrap();
            listener_b.cleanup();
            assert!(!endpoint.as_path().exists());

            // 3. Stale socket left on disk after an unclean crash is recovered cleanly on bind.
            {
                let _raw_dead = std::os::unix::net::UnixListener::bind(endpoint.as_path()).unwrap();
                // Dropping std::os::unix::net::UnixListener leaves the socket file behind on disk.
            }
            assert!(endpoint.as_path().exists());
            let mut recovered = DaemonListener::bind(&endpoint).await.unwrap();
            recovered.cleanup();
            assert!(!endpoint.as_path().exists());
        });
    }

    #[test]
    fn daemon_lock_enforces_mutual_exclusion() {
        run_async(async {
            let tmp = tempfile::tempdir().unwrap();
            let lock_dir = tmp.path().join("lockdir");
            ensure_secure_socket_dir(&lock_dir).unwrap();
            let lock_path = lock_dir.join("daemon.lock");

            let lock1 = DaemonLock::try_acquire(&lock_path)
                .unwrap()
                .expect("first lock acquire must succeed");

            let lock2 = DaemonLock::try_acquire(&lock_path).unwrap();
            assert!(
                lock2.is_none(),
                "second non-blocking lock acquire must return Ok(None) while held"
            );

            let timeout_err =
                DaemonLock::acquire_with_timeout(&lock_path, Duration::from_millis(40))
                    .await
                    .err()
                    .expect("acquire_with_timeout must time out while lock is held");
            assert_eq!(timeout_err.kind, ErrorKind::Conflict);

            drop(lock1);

            let lock3 = DaemonLock::acquire_with_timeout(&lock_path, Duration::from_millis(200))
                .await
                .expect("lock acquire must succeed after release");
            drop(lock3);

            #[cfg(unix)]
            {
                use std::os::unix::fs::symlink;
                let target = lock_dir.join("real.txt");
                std::fs::write(&target, b"x").unwrap();
                let sym_lock = lock_dir.join("symlink.lock");
                symlink(&target, &sym_lock).unwrap();
                assert!(
                    DaemonLock::try_acquire(&sym_lock).is_err(),
                    "O_NOFOLLOW must reject symlink lockfile"
                );
            }
        });
    }

    #[test]
    fn pid_file_guard_writes_atomically_and_guards_drop() {
        let tmp = tempfile::tempdir().unwrap();
        let pid_path = tmp.path().join("state").join("daemon.pid");

        let guard = PidFileGuard::write(&pid_path).unwrap();
        assert_eq!(guard.pid(), std::process::id());
        let content = std::fs::read_to_string(&pid_path).unwrap();
        assert_eq!(content.trim().parse::<u32>().unwrap(), std::process::id());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::symlink_metadata(&pid_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        drop(guard);
        assert!(!pid_path.exists());

        // Overwriting PID with another PID before drop prevents deleting replacement PID file.
        let guard2 = PidFileGuard::write(&pid_path).unwrap();
        std::fs::write(&pid_path, "999999\n").unwrap();
        drop(guard2);
        assert!(pid_path.exists());
        assert_eq!(std::fs::read_to_string(&pid_path).unwrap().trim(), "999999");
    }

    #[cfg(unix)]
    #[test]
    fn spawn_detached_daemon_launches_and_reaps_short_lived_child() {
        run_async(async {
            let Some(true_bin) = ["/usr/bin/true", "/bin/true"]
                .into_iter()
                .map(PathBuf::from)
                .find(|p| p.exists())
            else {
                return;
            };

            let tmp = tempfile::Builder::new()
                .prefix("cls-")
                .tempdir_in("/tmp")
                .unwrap();
            let ep = DaemonEndpoint::Unix(tmp.path().join("d.sock"));
            let pid =
                spawn_detached_daemon(&true_bin, std::iter::empty::<&str>(), Some(&ep)).unwrap();
            assert!(pid > 1);

            let deadline = Instant::now() + Duration::from_secs(3);
            while is_pid_alive(pid) && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            assert!(
                !is_pid_alive(pid),
                "short-lived child must exit and be reaped"
            );
        });
    }

    #[test]
    fn windows_pipe_override_validation_rejects_unsafe_names() {
        assert!(validate_windows_pipe_override(r"\\.\pipe\clustivo-daemon-test_1.0").is_ok());
        assert!(validate_windows_pipe_override(r"\\?\pipe\clustivo\sub-pipe").is_ok());

        for bad in [
            r"\\.\pipe\",
            r"\\?\pipe\",
            r"\\.\pipe\trailing\",
            r"\\.\pipe\\leading",
            r"\\.\pipe\a\\b",
            r"\\.\pipe\..\escape",
            r"\\.\pipe\bad name",
            "\\\\.\\pipe\\bad\x07ctrl",
            r"C:\not-a-pipe",
        ] {
            assert!(
                validate_windows_pipe_override(bad).is_err(),
                "expected pipe override to be rejected: {bad:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn pid_file_guard_rejects_symlink_parent_and_clamps_parent_0700() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let tmp = tempfile::tempdir().unwrap();
        let real_parent = tmp.path().join("real-state");
        std::fs::create_dir_all(&real_parent).unwrap();
        let sym_parent = tmp.path().join("sym-state");
        symlink(&real_parent, &sym_parent).unwrap();

        let err = PidFileGuard::write(&sym_parent.join("daemon.pid"))
            .err()
            .expect("symlink parent must be refused");
        assert!(err.message.contains("symlink"));

        let lax_parent = tmp.path().join("lax-state");
        std::fs::create_dir_all(&lax_parent).unwrap();
        std::fs::set_permissions(&lax_parent, std::fs::Permissions::from_mode(0o755)).unwrap();
        let guard = PidFileGuard::write(&lax_parent.join("daemon.pid")).unwrap();
        let mode = std::fs::symlink_metadata(&lax_parent)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
        drop(guard);
    }
}

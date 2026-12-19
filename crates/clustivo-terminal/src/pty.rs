//! Local OS PTY backend via `portable-pty 0.9.0`.
//!
//! Spawns a context-scoped user shell with an isolated RAII [`EphemeralKubeconfigGuard`]
//! (`0600` permissions on Unix, deleted automatically on drop), hydrated macOS/Unix login `PATH`,
//! and caller-supplied custom/keychain env vars (never logged). Handles cross-platform resize
//! and performs clean termination to avoid orphaned ConPTY / `conhost.exe` processes on Windows.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind as IoErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use clustivo_types::{AppError, ErrorKind, TerminalSize};
use portable_pty::{Child, CommandBuilder, MasterPty, PtySize, native_pty_system};
use tokio::sync::mpsc;

use crate::emulator::TerminalSession;
use crate::transport::TerminalTransport;

static EPHEMERAL_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Standard Unix/macOS binary directories appended during login-shell `PATH` hydration
/// when a GUI app launches outside an interactive shell.
#[cfg(not(windows))]
const DEFAULT_UNIX_LOGIN_PATHS: &[&str] = &[
    "/opt/homebrew/bin",
    "/opt/homebrew/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/sbin",
];

/// Specification for generating an isolated single-context kubeconfig YAML file (`F-08.3`).
#[derive(Clone, Default)]
pub struct EphemeralKubeconfigSpec {
    pub context_name: String,
    pub cluster_name: Option<String>,
    pub server: String,
    pub namespace: Option<String>,
    pub ca_data_b64: Option<String>,
    pub insecure_skip_tls_verify: bool,
    pub client_cert_data_b64: Option<String>,
    pub client_key_data_b64: Option<String>,
    pub token: Option<String>,
}

impl std::fmt::Debug for EphemeralKubeconfigSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralKubeconfigSpec")
            .field("context_name", &self.context_name)
            .field("cluster_name", &self.cluster_name)
            .field("server", &self.server)
            .field("namespace", &self.namespace)
            .field("has_ca_data", &self.ca_data_b64.is_some())
            .field("insecure_skip_tls_verify", &self.insecure_skip_tls_verify)
            .field("has_client_cert", &self.client_cert_data_b64.is_some())
            .field("has_client_key", &self.client_key_data_b64.is_some())
            .field("has_token", &self.token.is_some())
            .finish()
    }
}

/// RAII guard owning an isolated temporary kubeconfig file (`0600` permissions on Unix)
/// that is deleted automatically when dropped (`F-08.3`).
pub struct EphemeralKubeconfigGuard {
    path: PathBuf,
}

impl std::fmt::Debug for EphemeralKubeconfigGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralKubeconfigGuard")
            .field("path", &self.path)
            .finish()
    }
}

impl EphemeralKubeconfigGuard {
    /// Writes `yaml` to a newly created private temporary kubeconfig file in the OS temp dir.
    pub fn from_yaml(yaml: &str) -> Result<Self, AppError> {
        Self::new_in_dir(&std::env::temp_dir(), yaml)
    }

    /// Writes a single-context scoped kubeconfig rendered from `spec` to a private temp file.
    pub fn for_context(spec: &EphemeralKubeconfigSpec) -> Result<Self, AppError> {
        let yaml = render_single_context_kubeconfig(spec)?;
        Self::from_yaml(&yaml)
    }

    /// Writes `yaml` to a newly created private temporary kubeconfig file inside `dir`.
    pub fn new_in_dir(dir: &Path, yaml: &str) -> Result<Self, AppError> {
        fs::create_dir_all(dir).map_err(|err| {
            AppError::new(
                ErrorKind::Terminal,
                format!(
                    "failed to ensure temp kubeconfig dir `{}`: {err}",
                    dir.display()
                ),
            )
        })?;

        let pid = std::process::id();
        let seq = EPHEMERAL_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = dir.join(format!("clustivo-kube-{pid}-{seq}-{nanos}.yaml"));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let mut file = opts.open(&path).map_err(|err| {
            AppError::new(
                ErrorKind::Terminal,
                format!("failed to create ephemeral kubeconfig: {err}"),
            )
        })?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(err) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
                remove_file_best_effort(&path);
                return Err(AppError::new(
                    ErrorKind::Terminal,
                    format!("failed to set 0600 permissions on ephemeral kubeconfig: {err}"),
                ));
            }
        }

        if let Err(err) = file.write_all(yaml.as_bytes()).and_then(|()| file.flush()) {
            remove_file_best_effort(&path);
            return Err(AppError::new(
                ErrorKind::Terminal,
                format!("failed to write ephemeral kubeconfig: {err}"),
            ));
        }

        Ok(Self { path })
    }

    /// Returns the filesystem path of the temporary kubeconfig file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for EphemeralKubeconfigGuard {
    fn drop(&mut self) {
        remove_file_best_effort(&self.path);
    }
}

fn remove_file_best_effort(path: &Path) {
    if let Err(err) = fs::remove_file(path)
        && err.kind() != IoErrorKind::NotFound
    {
        tracing::debug!(
            error = %err,
            path = %path.display(),
            "ephemeral kubeconfig cleanup failed"
        );
    }
}

/// Renders a minimal, single-context Kubernetes kubeconfig YAML document without mutating
/// the user's `~/.kube/config`.
pub fn render_single_context_kubeconfig(
    spec: &EphemeralKubeconfigSpec,
) -> Result<String, AppError> {
    if spec.context_name.trim().is_empty() {
        return Err(AppError::validation(
            "ephemeral kubeconfig requires a non-empty context_name",
        ));
    }
    if spec.server.trim().is_empty() {
        return Err(AppError::validation(
            "ephemeral kubeconfig requires a non-empty server URL",
        ));
    }

    let cluster_name = spec
        .cluster_name
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&spec.context_name);
    let user_name = format!("{}-user", spec.context_name);

    let mut out = String::new();
    out.push_str("apiVersion: v1\nkind: Config\n");
    out.push_str(&format!(
        "current-context: {}\n",
        yaml_quote(&spec.context_name)
    ));

    out.push_str("clusters:\n  - name: ");
    out.push_str(&yaml_quote(cluster_name));
    out.push_str("\n    cluster:\n      server: ");
    out.push_str(&yaml_quote(&spec.server));
    out.push('\n');
    if spec.insecure_skip_tls_verify {
        out.push_str("      insecure-skip-tls-verify: true\n");
    } else if let Some(ca) = spec.ca_data_b64.as_deref()
        && !ca.trim().is_empty()
    {
        out.push_str("      certificate-authority-data: ");
        out.push_str(&yaml_quote(ca.trim()));
        out.push('\n');
    }

    out.push_str("contexts:\n  - name: ");
    out.push_str(&yaml_quote(&spec.context_name));
    out.push_str("\n    context:\n      cluster: ");
    out.push_str(&yaml_quote(cluster_name));
    out.push_str("\n      user: ");
    out.push_str(&yaml_quote(&user_name));
    out.push('\n');
    if let Some(ns) = spec.namespace.as_deref()
        && !ns.trim().is_empty()
    {
        out.push_str("      namespace: ");
        out.push_str(&yaml_quote(ns.trim()));
        out.push('\n');
    }

    out.push_str("users:\n  - name: ");
    out.push_str(&yaml_quote(&user_name));
    out.push_str("\n    user:");
    let has_token = spec.token.as_deref().is_some_and(|t| !t.is_empty());
    let has_cert = spec
        .client_cert_data_b64
        .as_deref()
        .is_some_and(|c| !c.trim().is_empty());
    let has_key = spec
        .client_key_data_b64
        .as_deref()
        .is_some_and(|k| !k.trim().is_empty());

    if !has_token && !has_cert && !has_key {
        out.push_str(" {}\n");
    } else {
        out.push('\n');
        if let Some(token) = spec.token.as_deref()
            && !token.is_empty()
        {
            out.push_str("      token: ");
            out.push_str(&yaml_quote(token));
            out.push('\n');
        }
        if let Some(cert) = spec.client_cert_data_b64.as_deref()
            && !cert.trim().is_empty()
        {
            out.push_str("      client-certificate-data: ");
            out.push_str(&yaml_quote(cert.trim()));
            out.push('\n');
        }
        if let Some(key) = spec.client_key_data_b64.as_deref()
            && !key.trim().is_empty()
        {
            out.push_str("      client-key-data: ");
            out.push_str(&yaml_quote(key.trim()));
            out.push('\n');
        }
    }

    Ok(out)
}

fn yaml_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Launch configuration for a local context-scoped PTY shell.
#[derive(Clone, Default)]
pub struct LocalPtyConfig {
    pub shell: Option<String>,
    pub args: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub size: TerminalSize,
    pub kubeconfig_path: Option<PathBuf>,
    /// Isolated RAII temporary kubeconfig kept alive for the session and deleted on drop (`F-08.3`).
    pub ephemeral_kubeconfig: Option<Arc<EphemeralKubeconfigGuard>>,
    /// Hydrated macOS/Unix login-shell `PATH` injected into the PTY (`F-08.3`).
    pub login_path: Option<String>,
    pub context_name: Option<String>,
    pub namespace: Option<String>,
    pub env: BTreeMap<String, String>,
    /// Caller-supplied keychain/secret env vars injected into the PTY and redacted in `Debug`/logs.
    pub secret_env: BTreeMap<String, String>,
}

impl std::fmt::Debug for LocalPtyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redacted_env: BTreeMap<&str, &str> = self
            .env
            .iter()
            .map(|(k, v)| {
                let val = if looks_sensitive_env_key(k) {
                    "<redacted>"
                } else {
                    v.as_str()
                };
                (k.as_str(), val)
            })
            .collect();
        let redacted_secret_keys: Vec<&str> = self.secret_env.keys().map(String::as_str).collect();

        f.debug_struct("LocalPtyConfig")
            .field("shell", &self.shell)
            .field("args_len", &self.args.len())
            .field("cwd", &self.cwd)
            .field("size", &self.size)
            .field("kubeconfig_path", &self.kubeconfig_path)
            .field(
                "ephemeral_kubeconfig",
                &self
                    .ephemeral_kubeconfig
                    .as_ref()
                    .map(|g| g.path().to_path_buf()),
            )
            .field("has_login_path", &self.login_path.is_some())
            .field("context_name", &self.context_name)
            .field("namespace", &self.namespace)
            .field("env", &redacted_env)
            .field("secret_env_keys", &redacted_secret_keys)
            .finish()
    }
}

fn looks_sensitive_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.contains("SECRET")
        || upper.contains("TOKEN")
        || upper.contains("PASSWORD")
        || upper.contains("API_KEY")
        || upper.contains("CREDENTIAL")
}

/// Computes the environment map injected into a local PTY child process without mutating global env.
#[must_use]
pub fn merge_env_for_pty(
    config: &LocalPtyConfig,
    base_path: Option<&str>,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert("TERM".to_owned(), "xterm-256color".to_owned());
    env.insert("COLORTERM".to_owned(), "truecolor".to_owned());

    let path_seed = config.login_path.as_deref().or(base_path);
    if let Some(hydrated) = hydrate_login_path(path_seed) {
        env.insert("PATH".to_owned(), hydrated);
    }

    if let Some(guard) = &config.ephemeral_kubeconfig {
        env.insert("KUBECONFIG".to_owned(), guard.path().display().to_string());
    } else if let Some(kubeconfig) = &config.kubeconfig_path {
        env.insert("KUBECONFIG".to_owned(), kubeconfig.display().to_string());
    }

    if let Some(ctx) = &config.context_name {
        env.insert("CLUSTIVO_CONTEXT".to_owned(), ctx.clone());
    }
    if let Some(ns) = &config.namespace {
        env.insert("CLUSTIVO_NAMESPACE".to_owned(), ns.clone());
    }

    for (k, v) in &config.env {
        env.insert(k.clone(), v.clone());
    }
    for (k, v) in &config.secret_env {
        env.insert(k.clone(), v.clone());
    }

    env
}

/// Merges a caller-supplied or current process `PATH` with standard Unix/macOS login-shell
/// binary directories (deduplicated, preserving order). On Windows, returns the input as-is.
#[must_use]
pub fn hydrate_login_path(existing: Option<&str>) -> Option<String> {
    #[cfg(windows)]
    {
        existing.map(str::to_owned)
    }
    #[cfg(not(windows))]
    {
        let mut parts: Vec<String> = Vec::new();
        if let Some(raw) = existing {
            for seg in raw.split(':') {
                let trimmed = seg.trim();
                if !trimmed.is_empty() && !parts.iter().any(|p| p == trimmed) {
                    parts.push(trimmed.to_owned());
                }
            }
        }
        for dir in DEFAULT_UNIX_LOGIN_PATHS {
            if !parts.iter().any(|p| p == dir) {
                parts.push((*dir).to_owned());
            }
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(":"))
        }
    }
}

/// Resolves the default interactive shell executable for the current host OS.
#[must_use]
pub fn default_shell() -> String {
    #[cfg(windows)]
    {
        std::env::var("COMSPEC").unwrap_or_else(|_| "powershell.exe".to_owned())
    }
    #[cfg(not(windows))]
    {
        std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_owned())
    }
}

/// Local PTY transport backed by `portable-pty`.
pub struct LocalPtyTransport {
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
    master: Arc<Mutex<Box<dyn MasterPty + Send>>>,
    child: Arc<Mutex<Option<Box<dyn Child + Send + Sync>>>>,
    closed: Arc<AtomicBool>,
    /// Optional legacy temp kubeconfig path deleted automatically on close/drop.
    ephemeral_kubeconfig: Option<PathBuf>,
    /// Optional RAII ephemeral kubeconfig guard kept alive for the lifetime of this transport.
    ephemeral_guard: Option<Arc<EphemeralKubeconfigGuard>>,
}

impl std::fmt::Debug for LocalPtyTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalPtyTransport")
            .field("closed", &self.closed.load(Ordering::Relaxed))
            .field(
                "has_ephemeral_kubeconfig",
                &(self.ephemeral_kubeconfig.is_some() || self.ephemeral_guard.is_some()),
            )
            .finish()
    }
}

impl LocalPtyTransport {
    /// Spawns a local PTY process and pipes its output into `session` and an optional `output_tx`
    /// notification channel (carrying raw output chunks as they arrive).
    pub fn spawn(
        config: &LocalPtyConfig,
        session: TerminalSession,
        output_tx: Option<mpsc::Sender<Vec<u8>>>,
    ) -> Result<Self, AppError> {
        let pty_system = native_pty_system();
        let pty_size = to_pty_size(config.size);
        let pair = pty_system.openpty(pty_size).map_err(|err| {
            AppError::new(ErrorKind::Terminal, format!("failed to open PTY: {err}"))
        })?;

        let shell_bin = config.shell.clone().unwrap_or_else(default_shell);
        let mut cmd = CommandBuilder::new(&shell_bin);
        for arg in &config.args {
            cmd.arg(arg);
        }
        if let Some(cwd) = &config.cwd {
            cmd.cwd(cwd);
        }

        let current_path = std::env::var("PATH").ok();
        let env_map = merge_env_for_pty(config, current_path.as_deref());
        for (k, v) in &env_map {
            cmd.env(k, v);
        }

        tracing::debug!(
            shell = %shell_bin,
            context = ?config.context_name,
            namespace = ?config.namespace,
            env_count = env_map.len(),
            secret_env_count = config.secret_env.len(),
            has_ephemeral_kubeconfig = config.ephemeral_kubeconfig.is_some(),
            "spawning local PTY session"
        );

        let child = pair.slave.spawn_command(cmd).map_err(|err| {
            AppError::new(
                ErrorKind::Terminal,
                format!("failed to spawn shell `{shell_bin}` in PTY: {err}"),
            )
        })?;
        // Drop slave end in parent so EOF propagates cleanly on child exit.
        drop(pair.slave);

        let mut reader = pair.master.try_clone_reader().map_err(|err| {
            AppError::new(
                ErrorKind::Terminal,
                format!("failed to clone PTY reader: {err}"),
            )
        })?;
        let writer = pair.master.take_writer().map_err(|err| {
            AppError::new(
                ErrorKind::Terminal,
                format!("failed to acquire PTY writer: {err}"),
            )
        })?;

        let closed = Arc::new(AtomicBool::new(false));
        let closed_reader = Arc::clone(&closed);
        let child_arc = Arc::new(Mutex::new(Some(child)));
        let child_reader = Arc::clone(&child_arc);

        std::thread::Builder::new()
            .name("clustivo-pty-reader".to_owned())
            .spawn(move || {
                let mut buf = [0u8; 8192];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let chunk = &buf[..n];
                            session.process_bytes(chunk);
                            if let Some(tx) = &output_tx
                                && let Err(err) = tx.try_send(chunk.to_vec())
                            {
                                tracing::trace!(error = %err, "PTY output notification dropped");
                            }
                        }
                        Err(err) => {
                            // Windows ConPTY raises ERROR_BROKEN_PIPE / EIO on normal child exit.
                            if err.kind() != IoErrorKind::Interrupted {
                                tracing::debug!(error = %err, "PTY reader ended");
                                break;
                            }
                        }
                    }
                }
                closed_reader.store(true, Ordering::Release);
                if let Ok(mut guard) = child_reader.lock()
                    && let Some(mut c) = guard.take()
                    && let Err(err) = c.wait()
                {
                    tracing::debug!(error = %err, "PTY child wait failed");
                }
            })
            .map_err(|err| {
                AppError::new(
                    ErrorKind::Terminal,
                    format!("failed to spawn PTY reader thread: {err}"),
                )
            })?;

        Ok(Self {
            writer: Arc::new(Mutex::new(writer)),
            master: Arc::new(Mutex::new(pair.master)),
            child: child_arc,
            closed,
            ephemeral_kubeconfig: None,
            ephemeral_guard: config.ephemeral_kubeconfig.clone(),
        })
    }

    /// Registers an isolated temporary kubeconfig file path to be deleted when the session closes.
    pub fn set_ephemeral_kubeconfig(&mut self, path: PathBuf) {
        self.ephemeral_kubeconfig = Some(path);
    }

    /// Attaches an RAII [`EphemeralKubeconfigGuard`] so the temp kubeconfig stays alive for the
    /// exact lifetime of this transport and is removed automatically on drop.
    pub fn attach_kubeconfig_guard(&mut self, guard: Arc<EphemeralKubeconfigGuard>) {
        self.ephemeral_guard = Some(guard);
    }

    /// Attempts to wait cleanly for the child process to exit (returns exit code if exited).
    pub fn try_wait(&self) -> Option<u32> {
        let mut guard = self.child.lock().ok()?;
        let child = guard.as_mut()?;
        match child.try_wait() {
            Ok(Some(status)) => {
                self.closed.store(true, Ordering::Release);
                Some(status.exit_code())
            }
            _ => None,
        }
    }
}

impl TerminalTransport for LocalPtyTransport {
    fn write_bytes(&self, data: &[u8]) -> Result<(), AppError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(AppError::new(ErrorKind::Terminal, "PTY session is closed"));
        }
        let mut writer = self
            .writer
            .lock()
            .map_err(|_| AppError::new(ErrorKind::Terminal, "PTY writer mutex poisoned"))?;
        writer.write_all(data).map_err(|err| {
            AppError::new(ErrorKind::Terminal, format!("PTY write failed: {err}"))
        })?;
        writer.flush().map_err(|err| {
            AppError::new(ErrorKind::Terminal, format!("PTY flush failed: {err}"))
        })?;
        Ok(())
    }

    fn resize(&self, size: TerminalSize) -> Result<(), AppError> {
        if self.closed.load(Ordering::Acquire) {
            return Ok(());
        }
        let master = self
            .master
            .lock()
            .map_err(|_| AppError::new(ErrorKind::Terminal, "PTY master mutex poisoned"))?;
        master.resize(to_pty_size(size)).map_err(|err| {
            AppError::new(ErrorKind::Terminal, format!("PTY resize failed: {err}"))
        })?;
        Ok(())
    }

    fn close(&self) -> Result<(), AppError> {
        let already_closed = self.closed.swap(true, Ordering::AcqRel);
        if !already_closed
            && let Ok(mut guard) = self.child.lock()
            && let Some(mut child) = guard.take()
        {
            if let Err(err) = child.kill() {
                tracing::debug!(error = %err, "PTY child kill failed during close");
            }
            if let Err(err) = child.wait() {
                tracing::debug!(error = %err, "PTY child wait failed during close");
            }
        }
        if let Some(path) = &self.ephemeral_kubeconfig
            && let Err(err) = fs::remove_file(path)
            && err.kind() != IoErrorKind::NotFound
        {
            tracing::debug!(error = %err, path = %path.display(), "ephemeral kubeconfig cleanup failed");
        }
        Ok(())
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

impl Drop for LocalPtyTransport {
    fn drop(&mut self) {
        if let Err(err) = self.close() {
            tracing::debug!(error = %err, "LocalPtyTransport drop close failed");
        }
    }
}

fn to_pty_size(size: TerminalSize) -> PtySize {
    PtySize {
        rows: size.rows.max(1),
        cols: size.cols.max(1),
        pixel_width: 0,
        pixel_height: 0,
    }
}

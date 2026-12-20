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
use std::sync::{Arc, Mutex, mpsc as std_mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clustivo_types::{AppError, ErrorKind, TerminalSize};
use portable_pty::{Child, ChildKiller, CommandBuilder, MasterPty, PtySize, native_pty_system};
use tokio::sync::mpsc;

use crate::emulator::TerminalSession;
use crate::transport::{TerminalOutputSignal, TerminalTransport};

static EPHEMERAL_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Bounded queue depth for non-blocking PTY stdin writes (`CONC-01`).
const PTY_WRITE_CHANNEL_CAPACITY: usize = 256;

/// Bounded wait window before escalating to SIGKILL / detaching during PTY teardown (`CONC-01`).
const PTY_CLOSE_WAIT_TIMEOUT: Duration = Duration::from_millis(500);

#[cfg(unix)]
const SIGHUP: i32 = 1;
#[cfg(unix)]
const SIGKILL: i32 = 9;

#[cfg(unix)]
unsafe extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

#[cfg(unix)]
fn signal_process_group(pgid: Option<i32>, sig: i32) {
    if let Some(pgid) = pgid
        && pgid > 0
        && let Some(neg_pgid) = pgid.checked_neg()
    {
        // SAFETY: `neg_pgid` is strictly negative (`-pgid` for the spawned PTY session leader),
        // so POSIX `kill(-pgid, sig)` only signals the PTY process group.
        unsafe {
            let _ = kill(neg_pgid, sig);
        }
    }
}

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

/// Exec credential plugin stanza for an ephemeral single-context kubeconfig (`F-08.3`, T1-07).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct EphemeralKubeconfigExec {
    /// Kubernetes client authentication API version (e.g. `"client.authentication.k8s.io/v1beta1"`).
    pub api_version: String,
    /// Executable binary name or path (e.g. `"aws"`, `"gke-gcloud-auth-plugin"`, `"kubelogin"`).
    pub command: String,
    /// Explicit argument vector passed to `command`.
    pub args: Vec<String>,
    /// Optional environment variables passed to the exec plugin (values redacted in `Debug`).
    pub env: BTreeMap<String, String>,
    /// Optional Kubernetes `interactiveMode` (`"Never"`, `"IfAvailable"`, `"Always"`).
    pub interactive_mode: Option<String>,
    /// Optional Kubernetes `provideClusterInfo` boolean flag.
    pub provide_cluster_info: Option<bool>,
}

impl EphemeralKubeconfigExec {
    /// Creates a new exec credential plugin stanza with required `api_version` and `command`.
    #[must_use]
    pub fn new(api_version: impl Into<String>, command: impl Into<String>) -> Self {
        Self {
            api_version: api_version.into(),
            command: command.into(),
            args: Vec::new(),
            env: BTreeMap::new(),
            interactive_mode: None,
            provide_cluster_info: None,
        }
    }

    /// Sets the exec plugin argument list.
    #[must_use]
    pub fn with_args(mut self, args: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.args = args.into_iter().map(Into::into).collect();
        self
    }

    /// Inserts an environment variable for the exec plugin.
    #[must_use]
    pub fn with_env(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(name.into(), value.into());
        self
    }

    /// Sets `interactiveMode` on the exec plugin stanza.
    #[must_use]
    pub fn with_interactive_mode(mut self, mode: impl Into<String>) -> Self {
        self.interactive_mode = Some(mode.into());
        self
    }

    /// Sets `provideClusterInfo` on the exec plugin stanza.
    #[must_use]
    pub fn with_provide_cluster_info(mut self, provide: bool) -> Self {
        self.provide_cluster_info = Some(provide);
        self
    }
}

impl std::fmt::Debug for EphemeralKubeconfigExec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let env_keys: Vec<&str> = self.env.keys().map(String::as_str).collect();
        f.debug_struct("EphemeralKubeconfigExec")
            .field("api_version", &self.api_version)
            .field("command", &self.command)
            .field("args_len", &self.args.len())
            .field("env_keys", &env_keys)
            .field("interactive_mode", &self.interactive_mode)
            .field("provide_cluster_info", &self.provide_cluster_info)
            .finish()
    }
}

/// Companion authentication and TLS options extending [`EphemeralKubeconfigSpec`] (`F-08.3`, T1-07).
///
/// Kept as a separate companion struct so existing callers constructing [`EphemeralKubeconfigSpec`]
/// struct literals remain 100% backwards-compatible while callers needing `exec` plugins,
/// file-based client certificates/keys, CA files, or token files can pass full auth metadata.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct EphemeralKubeconfigAuth {
    /// Path to a CA bundle file (`certificate-authority`) used when `ca_data_b64` is absent.
    pub certificate_authority: Option<String>,
    /// Base64-encoded client certificate (`client-certificate-data`), overriding `spec.client_cert_data_b64`.
    pub client_certificate_data: Option<String>,
    /// Base64-encoded client private key (`client-key-data`), overriding `spec.client_key_data_b64`.
    pub client_key_data: Option<String>,
    /// Path to a client certificate file (`client-certificate`) used when inline cert data is absent.
    pub client_certificate: Option<String>,
    /// Path to a client private key file (`client-key`) used when inline key data is absent.
    pub client_key: Option<String>,
    /// Bearer token (`token`), overriding `spec.token`.
    pub token: Option<String>,
    /// Path to a bearer token file (`tokenFile`).
    pub token_file: Option<String>,
    /// Optional basic-auth username.
    pub username: Option<String>,
    /// Optional basic-auth password.
    pub password: Option<String>,
    /// Optional Kubernetes exec credential plugin stanza (`users[].user.exec`).
    pub exec: Option<EphemeralKubeconfigExec>,
}

impl EphemeralKubeconfigAuth {
    /// Attaches an exec credential plugin stanza.
    #[must_use]
    pub fn with_exec(mut self, exec: EphemeralKubeconfigExec) -> Self {
        self.exec = Some(exec);
        self
    }

    /// Sets an inline bearer token.
    #[must_use]
    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        self.token = Some(token.into());
        self
    }

    /// Sets inline base64-encoded client certificate and key data.
    #[must_use]
    pub fn with_client_cert_data(
        mut self,
        cert_data_b64: impl Into<String>,
        key_data_b64: impl Into<String>,
    ) -> Self {
        self.client_certificate_data = Some(cert_data_b64.into());
        self.client_key_data = Some(key_data_b64.into());
        self
    }

    /// Sets file-based client certificate and key paths.
    #[must_use]
    pub fn with_client_cert_files(
        mut self,
        cert_path: impl Into<String>,
        key_path: impl Into<String>,
    ) -> Self {
        self.client_certificate = Some(cert_path.into());
        self.client_key = Some(key_path.into());
        self
    }

    /// Sets a file-based CA bundle path.
    #[must_use]
    pub fn with_certificate_authority(mut self, ca_path: impl Into<String>) -> Self {
        self.certificate_authority = Some(ca_path.into());
        self
    }
}

impl std::fmt::Debug for EphemeralKubeconfigAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralKubeconfigAuth")
            .field(
                "has_certificate_authority",
                &self.certificate_authority.is_some(),
            )
            .field(
                "has_client_certificate_data",
                &self.client_certificate_data.is_some(),
            )
            .field("has_client_key_data", &self.client_key_data.is_some())
            .field("has_client_certificate", &self.client_certificate.is_some())
            .field("has_client_key", &self.client_key.is_some())
            .field("has_token", &self.token.is_some())
            .field("has_token_file", &self.token_file.is_some())
            .field("has_username", &self.username.is_some())
            .field("has_password", &self.password.is_some())
            .field("exec", &self.exec)
            .finish()
    }
}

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

    /// Writes a single-context scoped kubeconfig rendered from `spec` and extended `auth`
    /// credentials (exec plugin, file/inline certs, token, TLS flags) to a private temp file (`F-08.3`, T1-07).
    pub fn for_context_with_auth(
        spec: &EphemeralKubeconfigSpec,
        auth: &EphemeralKubeconfigAuth,
    ) -> Result<Self, AppError> {
        let yaml = render_single_context_kubeconfig_with_auth(spec, auth)?;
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
    render_single_context_kubeconfig_with_auth(spec, &EphemeralKubeconfigAuth::default())
}

/// Renders a single-context Kubernetes kubeconfig YAML document preserving full cluster TLS
/// flags and user authentication credentials (`token`, `tokenFile`, inline/file client cert & key,
/// basic auth, and `exec` credential plugin stanzas) without mutating `~/.kube/config` (`F-08.3`, T1-07).
pub fn render_single_context_kubeconfig_with_auth(
    spec: &EphemeralKubeconfigSpec,
    auth: &EphemeralKubeconfigAuth,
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
    if let Some(exec) = &auth.exec {
        if exec.api_version.trim().is_empty() {
            return Err(AppError::validation(
                "ephemeral kubeconfig exec plugin requires a non-empty api_version",
            ));
        }
        if exec.command.trim().is_empty() {
            return Err(AppError::validation(
                "ephemeral kubeconfig exec plugin requires a non-empty command",
            ));
        }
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
    } else if let Some(ca) = spec
        .ca_data_b64
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        out.push_str("      certificate-authority-data: ");
        out.push_str(&yaml_quote(ca));
        out.push('\n');
    } else if let Some(ca_file) = auth
        .certificate_authority
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        out.push_str("      certificate-authority: ");
        out.push_str(&yaml_quote(ca_file));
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

    let token = auth
        .token
        .as_deref()
        .filter(|t| !t.is_empty())
        .or_else(|| spec.token.as_deref().filter(|t| !t.is_empty()));
    let token_file = auth
        .token_file
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let client_cert_data = auth
        .client_certificate_data
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .or_else(|| {
            spec.client_cert_data_b64
                .as_deref()
                .map(str::trim)
                .filter(|c| !c.is_empty())
        });
    let client_key_data = auth
        .client_key_data
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .or_else(|| {
            spec.client_key_data_b64
                .as_deref()
                .map(str::trim)
                .filter(|k| !k.is_empty())
        });
    let client_cert_file = if client_cert_data.is_none() {
        auth.client_certificate
            .as_deref()
            .map(str::trim)
            .filter(|c| !c.is_empty())
    } else {
        None
    };
    let client_key_file = if client_key_data.is_none() {
        auth.client_key
            .as_deref()
            .map(str::trim)
            .filter(|k| !k.is_empty())
    } else {
        None
    };
    let username = auth.username.as_deref().filter(|u| !u.is_empty());
    let password = auth.password.as_deref().filter(|p| !p.is_empty());

    let has_any_auth = token.is_some()
        || token_file.is_some()
        || client_cert_data.is_some()
        || client_key_data.is_some()
        || client_cert_file.is_some()
        || client_key_file.is_some()
        || username.is_some()
        || password.is_some()
        || auth.exec.is_some();

    out.push_str("users:\n  - name: ");
    out.push_str(&yaml_quote(&user_name));
    out.push_str("\n    user:");

    if !has_any_auth {
        out.push_str(" {}\n");
    } else {
        out.push('\n');
        if let Some(tok) = token {
            out.push_str("      token: ");
            out.push_str(&yaml_quote(tok));
            out.push('\n');
        }
        if let Some(tf) = token_file {
            out.push_str("      tokenFile: ");
            out.push_str(&yaml_quote(tf));
            out.push('\n');
        }
        if let Some(cert) = client_cert_data {
            out.push_str("      client-certificate-data: ");
            out.push_str(&yaml_quote(cert));
            out.push('\n');
        }
        if let Some(key) = client_key_data {
            out.push_str("      client-key-data: ");
            out.push_str(&yaml_quote(key));
            out.push('\n');
        }
        if let Some(cert_path) = client_cert_file {
            out.push_str("      client-certificate: ");
            out.push_str(&yaml_quote(cert_path));
            out.push('\n');
        }
        if let Some(key_path) = client_key_file {
            out.push_str("      client-key: ");
            out.push_str(&yaml_quote(key_path));
            out.push('\n');
        }
        if let Some(user) = username {
            out.push_str("      username: ");
            out.push_str(&yaml_quote(user));
            out.push('\n');
        }
        if let Some(pass) = password {
            out.push_str("      password: ");
            out.push_str(&yaml_quote(pass));
            out.push('\n');
        }
        if let Some(exec) = &auth.exec {
            out.push_str("      exec:\n");
            out.push_str("        apiVersion: ");
            out.push_str(&yaml_quote(exec.api_version.trim()));
            out.push('\n');
            out.push_str("        command: ");
            out.push_str(&yaml_quote(exec.command.trim()));
            out.push('\n');
            if !exec.args.is_empty() {
                out.push_str("        args:\n");
                for arg in &exec.args {
                    out.push_str("          - ");
                    out.push_str(&yaml_quote(arg));
                    out.push('\n');
                }
            }
            if !exec.env.is_empty() {
                out.push_str("        env:\n");
                for (name, value) in &exec.env {
                    out.push_str("          - name: ");
                    out.push_str(&yaml_quote(name));
                    out.push('\n');
                    out.push_str("            value: ");
                    out.push_str(&yaml_quote(value));
                    out.push('\n');
                }
            }
            if let Some(mode) = exec
                .interactive_mode
                .as_deref()
                .map(str::trim)
                .filter(|m| !m.is_empty())
            {
                out.push_str("        interactiveMode: ");
                out.push_str(&yaml_quote(mode));
                out.push('\n');
            }
            if let Some(provide_info) = exec.provide_cluster_info {
                out.push_str("        provideClusterInfo: ");
                out.push_str(if provide_info { "true\n" } else { "false\n" });
            }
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
///
/// Input writes go through a bounded channel + dedicated OS writer thread so `write_bytes`
/// never blocks Tokio async workers or deadlocks `close()` (`CONC-01`).
pub struct LocalPtyTransport {
    writer_tx: Arc<Mutex<Option<std_mpsc::SyncSender<Vec<u8>>>>>,
    master: Mutex<Option<Box<dyn MasterPty + Send>>>,
    child: Arc<Mutex<Option<Box<dyn Child + Send + Sync>>>>,
    killer: Mutex<Box<dyn ChildKiller + Send + Sync>>,
    child_pid: Option<u32>,
    kill_requested: AtomicBool,
    closed: Arc<AtomicBool>,
    output_signal: Option<Arc<TerminalOutputSignal>>,
    /// Optional legacy temp kubeconfig path deleted automatically on close/drop.
    ephemeral_kubeconfig: Option<PathBuf>,
    /// Optional RAII ephemeral kubeconfig guard kept alive for the lifetime of this transport.
    ephemeral_guard: Mutex<Option<Arc<EphemeralKubeconfigGuard>>>,
}

impl std::fmt::Debug for LocalPtyTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let has_guard = self
            .ephemeral_guard
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(false);
        f.debug_struct("LocalPtyTransport")
            .field("closed", &self.closed.load(Ordering::Relaxed))
            .field("child_pid", &self.child_pid)
            .field(
                "has_ephemeral_kubeconfig",
                &(self.ephemeral_kubeconfig.is_some() || has_guard),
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
        Self::spawn_internal(config, session, output_tx, None)
    }

    /// Spawns a local PTY process notifying a coalescing [`TerminalOutputSignal`] (`CONC-19`)
    /// so heavy output bursts never lose the final grid frame.
    pub fn spawn_with_signal(
        config: &LocalPtyConfig,
        session: TerminalSession,
        output_signal: Arc<TerminalOutputSignal>,
    ) -> Result<Self, AppError> {
        Self::spawn_internal(config, session, None, Some(output_signal))
    }

    fn spawn_internal(
        config: &LocalPtyConfig,
        session: TerminalSession,
        output_tx: Option<mpsc::Sender<Vec<u8>>>,
        output_signal: Option<Arc<TerminalOutputSignal>>,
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

        let mut child = pair.slave.spawn_command(cmd).map_err(|err| {
            AppError::new(
                ErrorKind::Terminal,
                format!("failed to spawn shell `{shell_bin}` in PTY: {err}"),
            )
        })?;
        // Drop slave end in parent so EOF propagates cleanly on child exit.
        drop(pair.slave);

        let child_pid = child.process_id();
        let killer = child.clone_killer();

        let mut reader = match pair.master.try_clone_reader() {
            Ok(r) => r,
            Err(err) => {
                drop(child.kill());
                let _ = wait_pty_child_bounded(&mut *child, PTY_CLOSE_WAIT_TIMEOUT);
                return Err(AppError::new(
                    ErrorKind::Terminal,
                    format!("failed to clone PTY reader: {err}"),
                ));
            }
        };
        let mut writer = match pair.master.take_writer() {
            Ok(w) => w,
            Err(err) => {
                drop(child.kill());
                let _ = wait_pty_child_bounded(&mut *child, PTY_CLOSE_WAIT_TIMEOUT);
                return Err(AppError::new(
                    ErrorKind::Terminal,
                    format!("failed to acquire PTY writer: {err}"),
                ));
            }
        };

        let (writer_tx, writer_rx) = std_mpsc::sync_channel::<Vec<u8>>(PTY_WRITE_CHANNEL_CAPACITY);
        let writer_tx_slot = Arc::new(Mutex::new(Some(writer_tx)));
        let closed = Arc::new(AtomicBool::new(false));
        let closed_writer = Arc::clone(&closed);

        if let Err(err) = std::thread::Builder::new()
            .name("clustivo-pty-writer".to_owned())
            .spawn(move || {
                while let Ok(chunk) = writer_rx.recv() {
                    if let Err(err) = writer.write_all(&chunk) {
                        tracing::debug!(error = %err, "PTY writer write_all ended");
                        break;
                    }
                    if let Err(err) = writer.flush() {
                        tracing::debug!(error = %err, "PTY writer flush ended");
                        break;
                    }
                }
                closed_writer.store(true, Ordering::Release);
                drop(writer);
            })
        {
            drop(child.kill());
            let _ = wait_pty_child_bounded(&mut *child, PTY_CLOSE_WAIT_TIMEOUT);
            return Err(AppError::new(
                ErrorKind::Terminal,
                format!("failed to spawn PTY writer thread: {err}"),
            ));
        }

        let closed_reader = Arc::clone(&closed);
        let child_arc = Arc::new(Mutex::new(Some(child)));
        let child_reader = Arc::clone(&child_arc);
        let signal_reader = output_signal.clone();
        let writer_tx_reader = Arc::clone(&writer_tx_slot);

        if let Err(err) = std::thread::Builder::new()
            .name("clustivo-pty-reader".to_owned())
            .spawn(move || {
                let mut buf = [0u8; 8192];
                let mut missed_tx_notify = false;
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let chunk = &buf[..n];
                            session.process_bytes(chunk);
                            forward_pty_writes(&session, &writer_tx_reader);
                            if let Some(sig) = &signal_reader {
                                sig.mark_dirty();
                            }
                            if let Some(tx) = &output_tx {
                                match tx.try_send(chunk.to_vec()) {
                                    Ok(()) => missed_tx_notify = false,
                                    Err(mpsc::error::TrySendError::Full(_)) => {
                                        missed_tx_notify = true;
                                        tracing::trace!(
                                            "PTY output channel full; coalescing notification"
                                        );
                                    }
                                    Err(mpsc::error::TrySendError::Closed(_)) => {
                                        missed_tx_notify = false;
                                    }
                                }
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
                if missed_tx_notify && let Some(tx) = &output_tx {
                    drop(tx.try_send(Vec::new()));
                }
                if let Some(sig) = &signal_reader {
                    sig.mark_closed();
                }
                closed_reader.store(true, Ordering::Release);
                drop(reader);
                let child_opt = child_reader.lock().ok().and_then(|mut guard| guard.take());
                if let Some(mut c) = child_opt
                    && let Err(err) = c.wait()
                {
                    tracing::debug!(error = %err, "PTY child wait failed");
                }
            })
        {
            let child_opt = child_arc.lock().ok().and_then(|mut guard| guard.take());
            if let Some(mut c) = child_opt {
                drop(c.kill());
                let _ = wait_pty_child_bounded(&mut *c, PTY_CLOSE_WAIT_TIMEOUT);
            }
            return Err(AppError::new(
                ErrorKind::Terminal,
                format!("failed to spawn PTY reader thread: {err}"),
            ));
        }

        Ok(Self {
            writer_tx: writer_tx_slot,
            master: Mutex::new(Some(pair.master)),
            child: child_arc,
            killer: Mutex::new(killer),
            child_pid,
            kill_requested: AtomicBool::new(false),
            closed,
            output_signal,
            ephemeral_kubeconfig: None,
            ephemeral_guard: Mutex::new(config.ephemeral_kubeconfig.clone()),
        })
    }

    /// Registers an isolated temporary kubeconfig file path to be deleted when the session closes.
    pub fn set_ephemeral_kubeconfig(&mut self, path: PathBuf) {
        self.ephemeral_kubeconfig = Some(path);
    }

    /// Attaches an RAII [`EphemeralKubeconfigGuard`] so the temp kubeconfig stays alive for the
    /// exact lifetime of this transport and is removed automatically on close/drop.
    pub fn attach_kubeconfig_guard(&mut self, guard: Arc<EphemeralKubeconfigGuard>) {
        if let Ok(mut slot) = self.ephemeral_guard.lock() {
            *slot = Some(guard);
        }
    }

    /// Returns the spawned child OS process ID, if known.
    #[must_use]
    pub fn child_pid(&self) -> Option<u32> {
        self.child_pid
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
        let sender = {
            let guard = self
                .writer_tx
                .lock()
                .map_err(|_| AppError::new(ErrorKind::Terminal, "PTY writer mutex poisoned"))?;
            guard
                .clone()
                .ok_or_else(|| AppError::new(ErrorKind::Terminal, "PTY session is closed"))?
        };
        sender.try_send(data.to_vec()).map_err(|err| match err {
            std_mpsc::TrySendError::Full(_) => AppError::new(
                ErrorKind::Terminal,
                "PTY input queue is full (shell not reading stdin)",
            ),
            std_mpsc::TrySendError::Disconnected(_) => {
                AppError::new(ErrorKind::Terminal, "PTY writer thread disconnected")
            }
        })
    }

    fn resize(&self, size: TerminalSize) -> Result<(), AppError> {
        if self.closed.load(Ordering::Acquire) {
            return Ok(());
        }
        let guard = self
            .master
            .lock()
            .map_err(|_| AppError::new(ErrorKind::Terminal, "PTY master mutex poisoned"))?;
        let Some(master) = guard.as_ref() else {
            return Ok(());
        };
        master.resize(to_pty_size(size)).map_err(|err| {
            AppError::new(ErrorKind::Terminal, format!("PTY resize failed: {err}"))
        })?;
        Ok(())
    }

    fn close(&self) -> Result<(), AppError> {
        self.closed.store(true, Ordering::Release);
        if let Some(sig) = &self.output_signal {
            sig.mark_closed();
        }
        if let Ok(mut tx_guard) = self.writer_tx.lock() {
            drop(tx_guard.take());
        }

        // Guard kill/reap behind `kill_requested` (never mutated by the reader thread) so
        // `close()` ALWAYS kills the child via `clone_killer()` even if the reader thread
        // already exited and set `closed = true` or is currently blocked inside `c.wait()` (`CONC-01`).
        let already_killed = self.kill_requested.swap(true, Ordering::AcqRel);
        if !already_killed {
            #[cfg(unix)]
            {
                let pgid = self
                    .child_pid
                    .and_then(|p| i32::try_from(p).ok())
                    .filter(|&p| p > 0);
                // On Unix, send SIGHUP to the PTY process group and drop the master FD first so
                // any writer/reader blocked on the PTY unblocks immediately.
                signal_process_group(pgid, SIGHUP);
                if let Ok(mut master_guard) = self.master.lock() {
                    drop(master_guard.take());
                }
                if let Ok(mut killer) = self.killer.lock()
                    && let Err(err) = killer.kill()
                {
                    tracing::debug!(error = %err, "PTY child kill failed during close");
                }
                let child_opt = self.child.lock().ok().and_then(|mut guard| guard.take());
                if let Some(mut child) = child_opt {
                    if !wait_pty_child_bounded(&mut *child, PTY_CLOSE_WAIT_TIMEOUT) {
                        signal_process_group(pgid, SIGKILL);
                        if let Ok(mut killer) = self.killer.lock() {
                            drop(killer.kill());
                        }
                        let _ = wait_pty_child_bounded(&mut *child, PTY_CLOSE_WAIT_TIMEOUT);
                    }
                } else {
                    // Reader thread already took `child` and may be waiting in `c.wait()`;
                    // escalate to SIGKILL on the process group so it exits promptly.
                    signal_process_group(pgid, SIGKILL);
                }
            }

            #[cfg(windows)]
            {
                // On Windows ConPTY, terminate the child BEFORE closing the pseudo-console
                // master handle so `ClosePseudoConsole` never deadlocks on undrained pipes.
                if let Ok(mut killer) = self.killer.lock()
                    && let Err(err) = killer.kill()
                {
                    tracing::debug!(error = %err, "PTY child kill failed during close");
                }
                let child_opt = self.child.lock().ok().and_then(|mut guard| guard.take());
                if let Some(mut child) = child_opt {
                    let _ = wait_pty_child_bounded(&mut *child, PTY_CLOSE_WAIT_TIMEOUT);
                }
                if let Ok(mut master_guard) = self.master.lock() {
                    drop(master_guard.take());
                }
            }
        }

        if let Ok(mut guard) = self.ephemeral_guard.lock() {
            drop(guard.take());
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

fn wait_pty_child_bounded(child: &mut (dyn Child + Send + Sync), timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    let mut step = Duration::from_millis(2);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    return false;
                }
                let remaining = deadline.saturating_duration_since(now);
                std::thread::park_timeout(step.min(remaining));
                step = (step * 2).min(Duration::from_millis(20));
            }
            Err(_) => return true,
        }
    }
}

/// Forwards emulator-generated replies (such as CSI DSR `\x1b[6n` -> `\x1b[<row>;<col>R`
/// required by Windows ConPTY with `PSEUDOCONSOLE_INHERIT_CURSOR`) back to PTY stdin using
/// non-blocking `try_send` so a full stdin queue can never deadlock the reader thread.
fn forward_pty_writes(
    session: &TerminalSession,
    writer_tx: &Mutex<Option<std_mpsc::SyncSender<Vec<u8>>>>,
) {
    let replies = session.drain_pty_writes();
    if replies.is_empty() {
        return;
    }
    let sender = writer_tx.lock().ok().and_then(|guard| guard.clone());
    let Some(tx) = sender else {
        return;
    };
    for reply in replies {
        match tx.try_send(reply) {
            Ok(()) => {}
            Err(std_mpsc::TrySendError::Full(_)) => {
                tracing::trace!("PTY input queue full; dropping emulator reply");
                break;
            }
            Err(std_mpsc::TrySendError::Disconnected(_)) => break,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pty_close_kills_child_even_when_reader_exits_before_child_terminates() {
        let session = TerminalSession::new(TerminalSize { cols: 80, rows: 24 });
        #[cfg(not(windows))]
        let config = LocalPtyConfig {
            shell: Some("/bin/sh".to_owned()),
            args: vec!["-c".to_owned(), "sleep 30".to_owned()],
            size: TerminalSize { cols: 80, rows: 24 },
            ..LocalPtyConfig::default()
        };
        #[cfg(windows)]
        let config = LocalPtyConfig {
            shell: Some("cmd.exe".to_owned()),
            args: vec!["/C".to_owned(), "ping -n 30 127.0.0.1 >NUL".to_owned()],
            size: TerminalSize { cols: 80, rows: 24 },
            ..LocalPtyConfig::default()
        };

        let transport = LocalPtyTransport::spawn(&config, session, None).expect("spawn PTY");
        let pid = transport.child_pid();

        // Simulate the CONC-01 race where the reader thread exited on a transient error
        // and marked `closed = true` BEFORE `close()` was invoked while the child is still alive.
        transport.closed.store(true, Ordering::Release);

        let started = Instant::now();
        transport.close().expect("close must succeed");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "PTY close took too long: {:?}",
            started.elapsed()
        );

        // Verify the child process is actually gone (not left running as an orphan).
        #[cfg(unix)]
        if let Some(pid_u32) = pid
            && let Ok(pid_i32) = i32::try_from(pid_u32)
            && pid_i32 > 0
        {
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                // SAFETY: POSIX `kill(pid, 0)` only checks process existence without sending a signal.
                let rc = unsafe { kill(pid_i32, 0) };
                if rc != 0 {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "PTY child pid {pid_i32} remained alive after close() with closed=true"
                );
                std::thread::park_timeout(Duration::from_millis(10));
            }
        }
        let _ = pid;
    }

    #[test]
    fn forward_pty_writes_replies_to_dsr_and_never_deadlocks_when_stdin_is_full() {
        let session = TerminalSession::new(TerminalSize { cols: 80, rows: 24 });
        let (tx, rx) = std_mpsc::sync_channel::<Vec<u8>>(1);
        let slot = Mutex::new(Some(tx));

        // 1. ConPTY startup DSR (`ESC[6n`) produces `ESC[1;1R` immediately on the writer channel.
        session.process_bytes(b"\x1b[6n");
        forward_pty_writes(&session, &slot);
        assert_eq!(rx.try_recv().expect("DSR reply"), b"\x1b[1;1R");

        // 2. When the bounded stdin channel is full, forwarding must drop non-blockingly without
        //    deadlocking the reader thread.
        slot.lock()
            .expect("lock")
            .as_ref()
            .expect("sender")
            .try_send(b"fill-slot".to_vec())
            .expect("fill channel");
        session.process_bytes(b"hi\x1b[6n");
        forward_pty_writes(&session, &slot);
        assert_eq!(rx.try_recv().expect("pre-filled item"), b"fill-slot");
        assert!(
            rx.try_recv().is_err(),
            "reply should be dropped non-blockingly when channel is full"
        );

        // 3. After close clears the writer slot, forwarding is a clean no-op.
        drop(slot.lock().expect("lock").take());
        session.process_bytes(b"\x1b[6n");
        forward_pty_writes(&session, &slot);
    }
}

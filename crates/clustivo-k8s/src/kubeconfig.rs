//! Read-only multi-file `KUBECONFIG` loader, cloud exec-plugin detection, live file watcher,
//! and `kube::Config` builder.
//!
//! Clustivo **never** mutates user kubeconfig files.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clustivo_platform::{command_no_window, split_kubeconfig_env};
use clustivo_types::{
    AppError, ClusterCatalogEntry, ClusterConnectionState, ClusterId, ErrorKind, NetworkProfile,
};
use kube::config::{AuthInfo, KubeConfigOptions, Kubeconfig};
use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::error::{
    DeviceCodeHint, SignInRequired, ensure_rustls_provider, looks_like_sign_in_failure,
    parse_device_code_hint,
};
use crate::network::{
    ResolvedNetworkEndpoint, SshTunnelEndpointHook, TlsOverrideOptions,
    apply_network_profile_to_kube_config, apply_tls_override_to_kube_config,
    validate_client_key_not_encrypted_with_base_dir,
};

/// Maximum wait window for interactive device-code SSO exec plugins (15 minutes).
pub const MAX_INTERACTIVE_EXEC_WAIT: Duration = Duration::from_secs(15 * 60);
/// Hard upper bound on a single kubeconfig file read from disk (`16 MiB`, `DR-35`).
pub const MAX_KUBECONFIG_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_EXEC_PROBE_CAPTURE_BYTES: usize = 64 * 1024;

/// Recognized cloud/OIDC authentication mechanism extracted from a kubeconfig user entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DetectedAuthProvider {
    AwsEks { binary: String },
    GcpGke { binary: String },
    AzureAks { binary: String },
    Oidc { binary: Option<String> },
    Teleport { binary: String },
    GenericExec { binary: String },
    ClientCert,
    BearerToken,
    BasicAuth,
    Anonymous,
}

impl DetectedAuthProvider {
    /// Human-readable catalog badge label (e.g. `"Exec plugin: aws (EKS)"`).
    #[must_use]
    pub fn display_badge(&self) -> Option<String> {
        match self {
            Self::AwsEks { binary } => Some(format!("Exec plugin: {binary} (EKS)")),
            Self::GcpGke { binary } => Some(format!("Exec plugin: {binary} (GKE)")),
            Self::AzureAks { binary } => Some(format!("Exec plugin: {binary} (AKS)")),
            Self::Oidc {
                binary: Some(binary),
            } => Some(format!("Exec plugin: {binary} (OIDC)")),
            Self::Oidc { binary: None } => Some("OIDC".to_owned()),
            Self::Teleport { binary } => Some(format!("Exec plugin: {binary} (Teleport)")),
            Self::GenericExec { binary } => Some(format!("Exec plugin: {binary}")),
            Self::ClientCert => Some("Client Cert".to_owned()),
            Self::BearerToken => Some("Bearer Token".to_owned()),
            Self::BasicAuth => Some("Basic Auth".to_owned()),
            Self::Anonymous => None,
        }
    }

    #[must_use]
    pub fn is_exec_plugin(&self) -> bool {
        matches!(
            self,
            Self::AwsEks { .. }
                | Self::GcpGke { .. }
                | Self::AzureAks { .. }
                | Self::Oidc { binary: Some(_) }
                | Self::Teleport { .. }
                | Self::GenericExec { .. }
        )
    }
}

/// Detailed resolved context binding used internally by `ClusterPool` to construct a `kube::Client`.
#[derive(Clone)]
pub struct ResolvedKubeContext {
    pub entry: ClusterCatalogEntry,
    pub kubeconfig_path: PathBuf,
    pub context_name: String,
    pub cluster_name: String,
    pub user_name: Option<String>,
    pub detected_auth: DetectedAuthProvider,
    pub exec_command: Option<String>,
    pub exec_args: Vec<String>,
    pub exec_env: BTreeMap<String, String>,
    /// Preserved kubeconfig `cluster.tls-server-name` override (`F-21.8`).
    pub tls_server_name: Option<String>,
}

impl std::fmt::Debug for ResolvedKubeContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redacted_env: BTreeMap<&String, &str> =
            self.exec_env.keys().map(|k| (k, "[REDACTED]")).collect();
        f.debug_struct("ResolvedKubeContext")
            .field("entry", &self.entry)
            .field("kubeconfig_path", &self.kubeconfig_path)
            .field("context_name", &self.context_name)
            .field("cluster_name", &self.cluster_name)
            .field("user_name", &self.user_name)
            .field("detected_auth", &self.detected_auth)
            .field("exec_command", &self.exec_command)
            .field("exec_args", &self.exec_args)
            .field("exec_env", &redacted_env)
            .field("tls_server_name", &self.tls_server_name)
            .finish()
    }
}

/// Read-only kubeconfig file catalog and watcher.
#[derive(Clone, Debug, Default)]
pub struct KubeconfigCatalog {
    /// Explicit kubeconfig file or directory paths configured by the user (overrides `$KUBECONFIG`
    /// when non-empty, or merged when `include_env_defaults` is true).
    explicit_paths: Vec<PathBuf>,
    include_env_defaults: bool,
}

/// Returns `true` when a directory entry is a plausible kubeconfig YAML file (skipping hidden
/// files like `.DS_Store`, editor swap/backup files like `*.bak`/`*.swp`/`*~`, and binary files).
fn is_candidate_kubeconfig_file(path: &Path) -> bool {
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if file_name.is_empty()
        || file_name.starts_with('.')
        || file_name.ends_with('~')
        || (file_name.starts_with('#') && file_name.ends_with('#'))
    {
        return false;
    }
    let lower = file_name.to_ascii_lowercase();
    const SKIP_EXACT_NAMES: &[&str] = &[
        "kubectx",
        "kubens",
        "known_hosts",
        "readme",
        "readme.txt",
        "license",
    ];
    if SKIP_EXACT_NAMES.contains(&lower.as_str()) {
        return false;
    }
    const SKIP_SUFFIXES: &[&str] = &[
        ".bak", ".backup", ".orig", ".swp", ".swo", ".swn", ".tmp", ".temp", ".lock", ".lck",
        ".log", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".tar", ".gz",
        ".xz", ".bz2", ".zst", ".exe", ".dll", ".so", ".dylib", ".bin", ".db", ".sqlite",
        ".sqlite3", ".crt", ".cer", ".key", ".pem", ".p12", ".pfx", ".jks", ".pub", ".md",
    ];
    if SKIP_SUFFIXES.iter().any(|suffix| lower.ends_with(suffix)) {
        return false;
    }
    if let Ok(meta) = std::fs::metadata(path)
        && meta.len() > MAX_KUBECONFIG_FILE_BYTES
    {
        return false;
    }
    // Sniff up to 512 bytes to skip binary files (NUL byte) without failing on I/O errors.
    if let Ok(mut f) = std::fs::File::open(path) {
        use std::io::Read as _;
        let mut buf = [0u8; 512];
        if let Ok(n) = f.read(&mut buf)
            && buf[..n].contains(&0u8)
        {
            return false;
        }
    }
    true
}

impl KubeconfigCatalog {
    /// Creates a default catalog combining `$KUBECONFIG` and scanning the `~/.kube` directory.
    #[must_use]
    pub fn new() -> Self {
        Self {
            explicit_paths: Vec::new(),
            include_env_defaults: true,
        }
    }

    /// Creates a hermetic catalog reading ONLY the provided kubeconfig file/directory paths.
    #[must_use]
    pub fn from_paths<I, P>(paths: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: Into<PathBuf>,
    {
        Self {
            explicit_paths: paths.into_iter().map(Into::into).collect(),
            include_env_defaults: false,
        }
    }

    /// Creates a catalog combining `$KUBECONFIG` + `~/.kube` directory scan with additional user paths.
    #[must_use]
    pub fn with_extra_paths<I, P>(extra: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: Into<PathBuf>,
    {
        Self {
            explicit_paths: extra.into_iter().map(Into::into).collect(),
            include_env_defaults: true,
        }
    }

    /// Resolves all candidate kubeconfig files in deterministic order (deduplicated, read-only).
    ///
    /// When default discovery is enabled (`new` / `with_extra_paths`), this combines:
    /// 1. All file/directory entries in `$KUBECONFIG` (OS-aware `:` / `;` split, highest priority),
    /// 2. `~/.kube/config` followed by all candidate kubeconfig files in the `~/.kube` folder, and
    /// 3. Any extra user-configured paths in `explicit_paths`.
    #[must_use]
    pub fn discover_files(&self) -> Vec<PathBuf> {
        let env_val = std::env::var("KUBECONFIG").ok();
        let kube_dir = default_kube_dir();
        self.discover_files_with_inputs(env_val.as_deref(), kube_dir.as_deref())
    }

    /// Testable pure-input implementation of [`Self::discover_files`].
    #[must_use]
    pub fn discover_files_with_inputs(
        &self,
        env_kubeconfig: Option<&str>,
        default_kube_dir: Option<&Path>,
    ) -> Vec<PathBuf> {
        let mut raw_paths = Vec::new();
        if self.include_env_defaults {
            if let Some(env_val) = env_kubeconfig {
                raw_paths.extend(split_kubeconfig_env(env_val));
            }
            if let Some(kube_dir) = default_kube_dir {
                // Prioritize `~/.kube/config` ahead of sibling kubeconfig files inside `~/.kube/`.
                raw_paths.push(kube_dir.join("config"));
                raw_paths.push(kube_dir.to_path_buf());
            }
        }
        raw_paths.extend(self.explicit_paths.iter().cloned());

        let mut files = Vec::new();
        let mut seen = HashSet::new();
        for path in raw_paths {
            if path.is_dir() {
                if let Ok(entries) = std::fs::read_dir(&path) {
                    let mut dir_files: Vec<PathBuf> = entries
                        .flatten()
                        .map(|e| e.path())
                        .filter(|p| p.is_file() && is_candidate_kubeconfig_file(p))
                        .collect();
                    dir_files.sort();
                    for f in dir_files {
                        let dedup_key = std::fs::canonicalize(&f).unwrap_or_else(|_| f.clone());
                        if seen.insert(dedup_key) {
                            files.push(f);
                        }
                    }
                }
            } else if path.is_file() {
                let dedup_key = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
                if seen.insert(dedup_key) {
                    files.push(path);
                }
            }
        }
        files
    }

    /// Loads all contexts across discovered kubeconfig files as [`ClusterCatalogEntry`] rows.
    pub fn load_entries(&self) -> Result<Vec<ClusterCatalogEntry>, AppError> {
        Ok(self
            .load_resolved_contexts()?
            .into_iter()
            .map(|ctx| ctx.entry)
            .collect())
    }

    /// Loads detailed context metadata needed to connect clusters and diagnose auth plugins.
    pub fn load_resolved_contexts(&self) -> Result<Vec<ResolvedKubeContext>, AppError> {
        let files = self.discover_files();
        let mut resolved = Vec::new();
        let mut seen_ids = HashSet::new();

        for path in files {
            match parse_kubeconfig_file(&path) {
                Ok(contexts) => {
                    for ctx in contexts {
                        if seen_ids.insert(ctx.entry.cluster_id.clone()) {
                            resolved.push(ctx);
                        }
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        path = %path.display(),
                        error = %err,
                        "skipping unreadable kubeconfig file"
                    );
                }
            }
        }
        Ok(resolved)
    }

    /// Starts a live `notify` watcher over all discovered kubeconfig files/parent directories.
    /// Sends the changed path on `tx` whenever a kubeconfig file is modified, created, or removed.
    pub fn start_watcher(&self, tx: mpsc::Sender<PathBuf>) -> Result<KubeconfigWatcher, AppError> {
        let watch_targets = self.watch_directories();
        let mut watcher = notify::recommended_watcher(move |res: Result<Event, notify::Error>| {
            if let Ok(event) = res {
                for path in event.paths {
                    drop(tx.try_send(path));
                }
            }
        })
        .map_err(|err| {
            AppError::new(
                ErrorKind::Kubeconfig,
                format!("failed to create kubeconfig watcher: {err}"),
            )
        })?;

        for target in &watch_targets {
            if target.exists()
                && let Err(err) = watcher.watch(target, RecursiveMode::NonRecursive)
            {
                tracing::warn!(
                    path = %target.display(),
                    error = %err,
                    "failed to watch kubeconfig path"
                );
            }
        }

        Ok(KubeconfigWatcher {
            _watcher: watcher,
            watched_paths: watch_targets,
        })
    }

    fn watch_directories(&self) -> Vec<PathBuf> {
        let env_val = std::env::var("KUBECONFIG").ok();
        let kube_dir = default_kube_dir();
        self.watch_directories_with_inputs(env_val.as_deref(), kube_dir.as_deref())
    }

    fn watch_directories_with_inputs(
        &self,
        env_kubeconfig: Option<&str>,
        default_kube_dir: Option<&Path>,
    ) -> Vec<PathBuf> {
        let mut dirs = Vec::new();
        let mut seen = HashSet::new();
        for file in self.discover_files_with_inputs(env_kubeconfig, default_kube_dir) {
            push_file_watch_parents(&mut dirs, &mut seen, &file);
        }
        if self.include_env_defaults {
            if let Some(env_val) = env_kubeconfig {
                for p in split_kubeconfig_env(env_val) {
                    if p.is_dir() {
                        push_watch_dir(&mut dirs, &mut seen, p);
                    } else {
                        push_file_watch_parents(&mut dirs, &mut seen, &p);
                    }
                }
            }
            if let Some(kube_dir) = default_kube_dir {
                push_watch_dir(&mut dirs, &mut seen, kube_dir.to_path_buf());
            }
        }
        for explicit in &self.explicit_paths {
            if explicit.is_dir() {
                push_watch_dir(&mut dirs, &mut seen, explicit.clone());
            } else {
                push_file_watch_parents(&mut dirs, &mut seen, explicit);
            }
        }
        dirs
    }
}

fn push_watch_dir(dirs: &mut Vec<PathBuf>, seen: &mut HashSet<PathBuf>, target: PathBuf) {
    let dedup_key = std::fs::canonicalize(&target).unwrap_or_else(|_| target.clone());
    if seen.insert(dedup_key) {
        dirs.push(target);
    }
}

fn push_file_watch_parents(dirs: &mut Vec<PathBuf>, seen: &mut HashSet<PathBuf>, file: &Path) {
    push_watch_dir(dirs, seen, normalized_watch_parent(file));
    if let Ok(canonical) = std::fs::canonicalize(file)
        && !canonical.is_dir()
    {
        push_watch_dir(dirs, seen, normalized_watch_parent(&canonical));
    }
}

/// Returns the parent directory of `path`, normalizing `None` or an empty `""` parent
/// (produced by single-segment relative paths like `Path::new("config")`) to `"."` (`DR-35`).
fn normalized_watch_parent(path: &Path) -> PathBuf {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// Live handle owning the underlying `notify` kubeconfig file watcher (stops on drop).
pub struct KubeconfigWatcher {
    _watcher: RecommendedWatcher,
    watched_paths: Vec<PathBuf>,
}

impl std::fmt::Debug for KubeconfigWatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KubeconfigWatcher")
            .field("watched_paths", &self.watched_paths)
            .finish()
    }
}

impl KubeconfigWatcher {
    #[must_use]
    pub fn watched_paths(&self) -> &[PathBuf] {
        &self.watched_paths
    }
}

/// Parses a single kubeconfig file read-only into resolved context records, enforcing the
/// [`MAX_KUBECONFIG_FILE_BYTES`] (`16 MiB`) size cap (`DR-35`).
pub fn parse_kubeconfig_file(path: &Path) -> Result<Vec<ResolvedKubeContext>, AppError> {
    use std::io::Read as _;

    let file = std::fs::File::open(path).map_err(|err| {
        AppError::new(
            ErrorKind::Kubeconfig,
            format!("failed to read kubeconfig `{}`: {err}", path.display()),
        )
    })?;
    if let Ok(meta) = file.metadata()
        && meta.len() > MAX_KUBECONFIG_FILE_BYTES
    {
        return Err(AppError::new(
            ErrorKind::Kubeconfig,
            format!(
                "kubeconfig `{}` exceeds maximum size limit of {MAX_KUBECONFIG_FILE_BYTES} bytes",
                path.display()
            ),
        ));
    }
    let mut buf = Vec::new();
    file.take(MAX_KUBECONFIG_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| {
            AppError::new(
                ErrorKind::Kubeconfig,
                format!("failed to read kubeconfig `{}`: {err}", path.display()),
            )
        })?;
    if buf.len() as u64 > MAX_KUBECONFIG_FILE_BYTES {
        return Err(AppError::new(
            ErrorKind::Kubeconfig,
            format!(
                "kubeconfig `{}` exceeds maximum size limit of {MAX_KUBECONFIG_FILE_BYTES} bytes",
                path.display()
            ),
        ));
    }
    let raw = String::from_utf8(buf).map_err(|err| {
        AppError::new(
            ErrorKind::Kubeconfig,
            format!("kubeconfig `{}` is not valid UTF-8: {err}", path.display()),
        )
    })?;
    parse_kubeconfig_str(&raw, path)
}

/// Parses kubeconfig YAML text associated with `source_path` into resolved context records.
pub fn parse_kubeconfig_str(
    yaml: &str,
    source_path: &Path,
) -> Result<Vec<ResolvedKubeContext>, AppError> {
    let kc: Kubeconfig = serde_saphyr::from_str(yaml).map_err(|err| {
        AppError::new(
            ErrorKind::Kubeconfig,
            format!(
                "failed to parse kubeconfig `{}`: {err}",
                source_path.display()
            ),
        )
    })?;

    let cluster_map: BTreeMap<&str, &kube::config::Cluster> = kc
        .clusters
        .iter()
        .filter_map(|nc| nc.cluster.as_ref().map(|c| (nc.name.as_str(), c)))
        .collect();
    let user_map: BTreeMap<&str, &AuthInfo> = kc
        .auth_infos
        .iter()
        .filter_map(|nu| nu.auth_info.as_ref().map(|u| (nu.name.as_str(), u)))
        .collect();

    let path_str = source_path.to_string_lossy().into_owned();
    let mut out = Vec::with_capacity(kc.contexts.len());

    for named_ctx in &kc.contexts {
        let Some(ctx) = &named_ctx.context else {
            continue;
        };
        let cluster = cluster_map.get(ctx.cluster.as_str()).copied();
        let user = ctx.user.as_deref().and_then(|u| user_map.get(u).copied());

        let (detected_auth, exec_command, exec_args, exec_env) = detect_auth_provider(user);
        let server_url = cluster.and_then(|c| c.server.clone()).unwrap_or_default();
        let tls_server_name = cluster
            .and_then(|c| c.tls_server_name.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let insecure_skip_tls_verify = cluster
            .and_then(|c| c.insecure_skip_tls_verify)
            .unwrap_or(false);
        let is_current_context = kc
            .current_context
            .as_deref()
            .is_some_and(|cur| cur == named_ctx.name);
        let cluster_id = stable_cluster_id(&path_str, &named_ctx.name);

        let entry = ClusterCatalogEntry {
            cluster_id,
            context_name: named_ctx.name.clone(),
            cluster_name: ctx.cluster.clone(),
            display_name: named_ctx.name.clone(),
            server_url,
            kubeconfig_path: path_str.clone(),
            default_namespace: ctx.namespace.clone(),
            auth_provider: detected_auth.display_badge(),
            insecure_skip_tls_verify,
            connection_state: ClusterConnectionState::Disconnected,
            server_version: None,
            read_only: false,
            is_current_context,
        };

        out.push(ResolvedKubeContext {
            entry,
            kubeconfig_path: source_path.to_path_buf(),
            context_name: named_ctx.name.clone(),
            cluster_name: ctx.cluster.clone(),
            user_name: ctx.user.clone(),
            detected_auth,
            exec_command,
            exec_args,
            exec_env,
            tls_server_name,
        });
    }
    Ok(out)
}

/// Detects cloud exec-plugin providers (EKS, GKE, AKS, OIDC, Teleport, generic) and static auth
/// methods from a kubeconfig `AuthInfo`.
#[must_use]
pub fn detect_auth_provider(
    auth: Option<&AuthInfo>,
) -> (
    DetectedAuthProvider,
    Option<String>,
    Vec<String>,
    BTreeMap<String, String>,
) {
    let Some(info) = auth else {
        return (
            DetectedAuthProvider::Anonymous,
            None,
            Vec::new(),
            BTreeMap::new(),
        );
    };

    if let Some(exec) = &info.exec {
        let cmd = exec.command.clone().unwrap_or_default();
        let binary = Path::new(&cmd)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&cmd)
            .to_owned();
        let args = exec.args.clone().unwrap_or_default();
        let mut env = BTreeMap::new();
        if let Some(vars) = &exec.env {
            for map in vars {
                if let (Some(k), Some(v)) = (map.get("name"), map.get("value")) {
                    env.insert(k.clone(), v.clone());
                }
            }
        }
        let lower_bin = binary.to_ascii_lowercase();
        let args_joined = args.join(" ").to_ascii_lowercase();
        let provider = if lower_bin == "aws"
            || lower_bin == "aws.exe"
            || lower_bin.contains("aws-iam-authenticator")
            || args_joined.contains("eks")
        {
            DetectedAuthProvider::AwsEks { binary }
        } else if lower_bin.contains("gke-gcloud-auth-plugin")
            || (lower_bin == "gcloud" && args_joined.contains("container"))
        {
            DetectedAuthProvider::GcpGke { binary }
        } else if lower_bin.contains("kubelogin")
            || (lower_bin == "az" && args_joined.contains("aks"))
        {
            DetectedAuthProvider::AzureAks { binary }
        } else if lower_bin.contains("oidc") || args_joined.contains("oidc-login") {
            DetectedAuthProvider::Oidc {
                binary: Some(binary),
            }
        } else if lower_bin == "tsh" || lower_bin == "tsh.exe" {
            DetectedAuthProvider::Teleport { binary }
        } else {
            DetectedAuthProvider::GenericExec { binary }
        };
        return (provider, Some(cmd), args, env);
    }

    if let Some(ap) = &info.auth_provider {
        let lower = ap.name.to_ascii_lowercase();
        if lower == "oidc" {
            return (
                DetectedAuthProvider::Oidc { binary: None },
                None,
                Vec::new(),
                BTreeMap::new(),
            );
        }
        if lower == "gcp" {
            return (
                DetectedAuthProvider::GcpGke {
                    binary: "gcp".to_owned(),
                },
                None,
                Vec::new(),
                BTreeMap::new(),
            );
        }
        if lower == "azure" {
            return (
                DetectedAuthProvider::AzureAks {
                    binary: "azure".to_owned(),
                },
                None,
                Vec::new(),
                BTreeMap::new(),
            );
        }
    }

    if info.client_certificate.is_some() || info.client_certificate_data.is_some() {
        return (
            DetectedAuthProvider::ClientCert,
            None,
            Vec::new(),
            BTreeMap::new(),
        );
    }
    if info.token.is_some() || info.token_file.is_some() {
        return (
            DetectedAuthProvider::BearerToken,
            None,
            Vec::new(),
            BTreeMap::new(),
        );
    }
    if info.username.is_some() || info.password.is_some() {
        return (
            DetectedAuthProvider::BasicAuth,
            None,
            Vec::new(),
            BTreeMap::new(),
        );
    }

    (
        DetectedAuthProvider::Anonymous,
        None,
        Vec::new(),
        BTreeMap::new(),
    )
}

/// Live stdout/stderr progress event emitted while waiting on an interactive exec credential
/// plugin (`aws sso`, `az login`, `kubelogin`, `gcloud`, OIDC) (`F-01.8`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InteractiveExecProgress {
    pub provider: String,
    pub stream_line: String,
    pub is_stderr: bool,
    pub device_code: Option<DeviceCodeHint>,
}

/// Completed output of [`wait_for_interactive_exec_plugin`] (`F-01.8`).
#[derive(Clone, PartialEq, Eq)]
pub struct InteractiveExecOutcome {
    pub token: Option<String>,
    pub device_code: Option<DeviceCodeHint>,
    pub stderr: String,
}

impl std::fmt::Debug for InteractiveExecOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InteractiveExecOutcome")
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("device_code", &self.device_code)
            .field("stderr", &self.stderr)
            .finish()
    }
}

/// Clamps an interactive exec-plugin timeout into the supported `(1ms..=MAX_INTERACTIVE_EXEC_WAIT)`
/// window (up to 15 minutes for interactive user SSO device-code approval).
#[must_use]
pub fn clamp_interactive_exec_timeout(timeout: Duration) -> Duration {
    timeout
        .max(Duration::from_millis(1))
        .min(MAX_INTERACTIVE_EXEC_WAIT)
}

/// Runs an interactive exec credential plugin (`aws sso`, `az login`, `kubelogin`, `gcloud`, OIDC)
/// via `clustivo_platform::command_no_window` with a configurable bounded wait (clamped to
/// [`MAX_INTERACTIVE_EXEC_WAIT`] = 15 min), cooperative [`CancellationToken`], and a live
/// stdout/stderr streaming callback that surfaces parsed [`DeviceCodeHint`] URL + user code as
/// soon as it appears on either stream (`F-01.8`).
pub async fn wait_for_interactive_exec_plugin<F>(
    ctx: &ResolvedKubeContext,
    timeout: Duration,
    cancel: CancellationToken,
    mut on_progress: F,
) -> Result<InteractiveExecOutcome, AppError>
where
    F: FnMut(InteractiveExecProgress) + Send,
{
    let Some(command) = ctx.exec_command.as_deref() else {
        return Ok(InteractiveExecOutcome {
            token: None,
            device_code: None,
            stderr: String::new(),
        });
    };
    if command.trim().is_empty() {
        return Err(AppError::new(
            ErrorKind::Kubeconfig,
            "exec credential plugin has an empty command",
        ));
    }

    let bounded_timeout = clamp_interactive_exec_timeout(timeout);
    let login_path = clustivo_platform::resolve_login_shell_path().await;
    let mut cmd = command_no_window(command);
    if let Some(ref path_val) = login_path {
        cmd.env("PATH", path_val);
    }
    cmd.args(&ctx.exec_args)
        .envs(&ctx.exec_env)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd.spawn().map_err(|err| {
        AppError::new(
            ErrorKind::Auth,
            format!("failed to invoke exec plugin `{command}`: {err}"),
        )
    })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let (line_tx, mut line_rx) = mpsc::channel::<(bool, String)>(128);

    let stdout_tx = line_tx.clone();
    let mut stdout_task =
        tokio::spawn(async move { stream_bounded_lines(stdout_pipe, false, stdout_tx).await });
    let stderr_tx = line_tx.clone();
    let mut stderr_task =
        tokio::spawn(async move { stream_bounded_lines(stderr_pipe, true, stderr_tx).await });
    drop(line_tx);

    let mut streamed_combined = String::new();
    let mut last_hint: Option<DeviceCodeHint> = None;

    let mut handle_line = |is_stderr: bool, line: String| {
        let safe_line = if !is_stderr && looks_like_credential_output(&line) {
            "[REDACTED]".to_owned()
        } else {
            line
        };
        if !streamed_combined.is_empty() {
            streamed_combined.push('\n');
        }
        streamed_combined.push_str(&safe_line);
        // Only scan the recent tail window when a line looks relevant to avoid O(L^2) re-scans.
        let lower_line = safe_line.to_ascii_lowercase();
        if lower_line.contains("http")
            || lower_line.contains("code")
            || lower_line.contains("login")
            || lower_line.contains("auth")
        {
            const HINT_TAIL_BYTES: usize = 4096;
            let tail_start = if streamed_combined.len() > HINT_TAIL_BYTES {
                let mut idx = streamed_combined.len() - HINT_TAIL_BYTES;
                while idx < streamed_combined.len() && !streamed_combined.is_char_boundary(idx) {
                    idx += 1;
                }
                idx
            } else {
                0
            };
            if let Some(hint) = parse_device_code_hint(&streamed_combined[tail_start..]) {
                last_hint = Some(hint);
            }
        }
        on_progress(InteractiveExecProgress {
            provider: command.to_owned(),
            stream_line: safe_line,
            is_stderr,
            device_code: last_hint.clone(),
        });
    };

    let deadline = tokio::time::sleep(bounded_timeout);
    tokio::pin!(deadline);

    enum WaitExit {
        Exited(std::io::Result<std::process::ExitStatus>),
        Cancelled,
        TimedOut,
    }

    let mut pipes_closed = false;
    let mut exited_status: Option<std::io::Result<std::process::ExitStatus>> = None;

    let exit = loop {
        if let Some(status) = exited_status.take() {
            if pipes_closed {
                break WaitExit::Exited(status);
            }
            // Child already exited; keep draining `line_rx` until EOF (both reader tasks drop
            // their `line_tx` clones) so >128 buffered lines can never deadlock reader tasks.
            tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    break WaitExit::Cancelled;
                }
                () = &mut deadline => {
                    break WaitExit::TimedOut;
                }
                maybe_line = line_rx.recv() => {
                    if let Some((is_stderr, line)) = maybe_line {
                        handle_line(is_stderr, line);
                        exited_status = Some(status);
                    } else {
                        break WaitExit::Exited(status);
                    }
                }
            }
        } else if pipes_closed {
            // Both pipes reached EOF; now await process exit or cancel/timeout.
            break tokio::select! {
                biased;
                () = cancel.cancelled() => WaitExit::Cancelled,
                () = &mut deadline => WaitExit::TimedOut,
                status = child.wait() => WaitExit::Exited(status),
            };
        } else {
            tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    break WaitExit::Cancelled;
                }
                maybe_line = line_rx.recv() => {
                    if let Some((is_stderr, line)) = maybe_line {
                        handle_line(is_stderr, line);
                    } else {
                        pipes_closed = true;
                    }
                }
                () = &mut deadline => {
                    break WaitExit::TimedOut;
                }
                status = child.wait() => {
                    exited_status = Some(status);
                }
            }
        }
    };

    match exit {
        WaitExit::Cancelled => {
            drop(child.kill().await);
            drop(child.wait().await);
            while let Ok((is_stderr, line)) = line_rx.try_recv() {
                handle_line(is_stderr, line);
            }
            // Drop receiver before awaiting readers so any blocked `tx.send()` unblocks immediately.
            drop(line_rx);
            let (out_res, err_res) = tokio::join!(
                tokio::time::timeout(Duration::from_millis(200), &mut stdout_task),
                tokio::time::timeout(Duration::from_millis(200), &mut stderr_task),
            );
            if out_res.is_err() {
                stdout_task.abort();
            }
            if err_res.is_err() {
                stderr_task.abort();
            }
            Err(AppError::new(
                ErrorKind::Cancelled,
                format!("interactive sign-in cancelled for `{command}`"),
            ))
        }
        WaitExit::TimedOut => {
            // Timed out waiting (often an interactive device-code prompt waiting on browser auth).
            drop(child.kill().await);
            drop(child.wait().await);
            // Drain remaining lines concurrently within the grace window so reader tasks never
            // stall on a full `line_tx` channel before returning their captured bytes.
            let grace = tokio::time::sleep(Duration::from_millis(250));
            tokio::pin!(grace);
            loop {
                tokio::select! {
                    biased;
                    maybe_line = line_rx.recv() => {
                        if let Some((is_stderr, line)) = maybe_line {
                            handle_line(is_stderr, line);
                        } else {
                            break;
                        }
                    }
                    () = &mut grace => break,
                }
            }
            drop(line_rx);
            let (out_res, err_res) = tokio::join!(
                tokio::time::timeout(Duration::from_millis(50), &mut stdout_task),
                tokio::time::timeout(Duration::from_millis(50), &mut stderr_task),
            );
            let stdout_bytes = match out_res {
                Ok(Ok(bytes)) => bytes,
                Ok(Err(_)) => Vec::new(),
                Err(_) => {
                    stdout_task.abort();
                    Vec::new()
                }
            };
            let stderr_bytes = match err_res {
                Ok(Ok(bytes)) => bytes,
                Ok(Err(_)) => Vec::new(),
                Err(_) => {
                    stderr_task.abort();
                    Vec::new()
                }
            };
            let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_owned();
            let stdout = String::from_utf8_lossy(&stdout_bytes).trim().to_owned();
            let combined = combine_plugin_streams(&stderr, &stdout);
            let fallback = format!(
                "exec plugin `{command}` timed out after {}s waiting for credentials",
                bounded_timeout.as_secs()
            );
            let detail_text = if combined.is_empty() {
                fallback
            } else {
                combined
            };
            let hint = parse_device_code_hint(&detail_text).or(last_hint);
            let sign_in = SignInRequired::new(command, detail_text).with_device_code(hint);
            Err(sign_in.into_app_error())
        }
        WaitExit::Exited(Err(err)) => {
            drop(line_rx);
            stdout_task.abort();
            stderr_task.abort();
            Err(AppError::new(
                ErrorKind::Auth,
                format!("failed waiting on exec plugin `{command}`: {err}"),
            ))
        }
        WaitExit::Exited(Ok(status)) => {
            // `line_rx` has already been drained to `None` before reaching `WaitExit::Exited`,
            // guaranteeing both reader tasks have dropped their senders and exited cleanly.
            drop(line_rx);
            let stdout_bytes = stdout_task.await.unwrap_or_default();
            let stderr_bytes = stderr_task.await.unwrap_or_default();
            let stdout = String::from_utf8_lossy(&stdout_bytes).to_string();
            let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_owned();

            if !status.success() {
                let combined = combine_plugin_streams(&stderr, stdout.trim());
                let lower = combined.to_ascii_lowercase();
                let hint = parse_device_code_hint(&combined).or(last_hint);
                let sign_in = SignInRequired::new(command, combined)
                    .with_exit_code(status.code())
                    .with_device_code(hint);
                if looks_like_sign_in_failure(&lower)
                    || sign_in.device_code.is_some()
                    || ctx.detected_auth.is_exec_plugin()
                {
                    return Err(sign_in.into_app_error());
                }
                return Err(AppError::new(ErrorKind::Auth, sign_in.to_string()));
            }

            let parsed: serde_json::Value = serde_json::from_str(&stdout).map_err(|err| {
                let combined = combine_plugin_streams(&stderr, stdout.trim());
                if let Some(hint) = parse_device_code_hint(&combined).or(last_hint.clone()) {
                    return SignInRequired::new(command, combined)
                        .with_device_code(Some(hint))
                        .into_app_error();
                }
                AppError::new(
                    ErrorKind::Auth,
                    format!("exec plugin `{command}` emitted invalid ExecCredential JSON: {err}"),
                )
            })?;
            let token = parsed
                .pointer("/status/token")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            Ok(InteractiveExecOutcome {
                token,
                device_code: last_hint,
                stderr,
            })
        }
    }
}

/// Runs an exec credential plugin preflight using `clustivo_platform::command_no_window`
/// (ensuring `CREATE_NO_WINDOW` on Windows) with bounded wait and incremental stdout/stderr
/// capture. Any expired-session or interactive device-code prompt (`aws sso`, `az login`,
/// `kubelogin`, `gcloud`) is surfaced as structured [`SignInRequired`] details (including
/// verification URL, user code, and quoted stderr) even if the plugin blocks until `timeout`.
pub async fn probe_exec_plugin(
    ctx: &ResolvedKubeContext,
    timeout: Duration,
) -> Result<Option<String>, AppError> {
    let outcome =
        wait_for_interactive_exec_plugin(ctx, timeout, CancellationToken::new(), |_| {}).await?;
    Ok(outcome.token)
}

async fn stream_bounded_lines<R>(
    pipe: Option<R>,
    is_stderr: bool,
    tx: mpsc::Sender<(bool, String)>,
) -> Vec<u8>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let Some(reader) = pipe else {
        return Vec::new();
    };
    let mut buf_reader = BufReader::new(reader);
    let mut captured = Vec::new();
    let mut line_buf = Vec::new();

    while captured.len() < MAX_EXEC_PROBE_CAPTURE_BYTES {
        line_buf.clear();
        match buf_reader.read_until(b'\n', &mut line_buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let remaining = MAX_EXEC_PROBE_CAPTURE_BYTES - captured.len();
                captured.extend_from_slice(&line_buf[..n.min(remaining)]);
                let line = String::from_utf8_lossy(&line_buf)
                    .trim_end_matches(['\r', '\n'])
                    .to_owned();
                if !line.is_empty() && tx.send((is_stderr, line)).await.is_err() {
                    break;
                }
            }
        }
    }
    captured
}

fn looks_like_credential_output(text: &str) -> bool {
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with("-----BEGIN ") {
        return true;
    }
    let lower = text.to_ascii_lowercase();
    lower.contains("execcredential")
        || lower.contains("\"token\"")
        || lower.contains("\"clientkeydata\"")
        || lower.contains("\"clientcertificatedata\"")
        || lower.contains("\"password\"")
        || lower.contains("\"access_token\"")
        || lower.contains("\"id_token\"")
        || lower.contains("\"refresh_token\"")
        || lower.contains("bearer ")
}

fn scrub_plugin_stdout(stdout: &str) -> String {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    // If stdout begins with JSON (partial or complete ExecCredential), omit it completely
    // so bearer tokens or client private keys can never leak into SignInRequired errors.
    if trimmed.starts_with('{') {
        return String::new();
    }
    let mut safe_lines = Vec::new();
    for line in trimmed.lines() {
        if looks_like_credential_output(line) {
            safe_lines.push("[REDACTED]");
        } else {
            safe_lines.push(line);
        }
    }
    safe_lines.join("\n")
}

fn combine_plugin_streams(stderr: &str, stdout: &str) -> String {
    let scrubbed_stdout = scrub_plugin_stdout(stdout);
    match (stderr.is_empty(), scrubbed_stdout.is_empty()) {
        (true, true) => String::new(),
        (false, true) => stderr.to_owned(),
        (true, false) => scrubbed_stdout,
        (false, false) => format!("{stderr}\n{scrubbed_stdout}"),
    }
}

/// Builds a [`kube::Config`] together with any resolved [`ResolvedNetworkEndpoint`] from a
/// kubeconfig context, optional [`NetworkProfile`], and optional per-cluster [`TlsOverrideOptions`].
/// Always ensures the `rustls` `aws-lc-rs` crypto provider is installed and validates that client
/// private keys are not passphrase-encrypted.
pub async fn build_kube_config_with_options(
    ctx: &ResolvedKubeContext,
    network_profile: Option<&NetworkProfile>,
    proxy_secret: Option<&str>,
    ssh_hook: Option<&Arc<dyn SshTunnelEndpointHook>>,
    tls_override: Option<&TlsOverrideOptions>,
) -> Result<(kube::Config, Option<ResolvedNetworkEndpoint>), AppError> {
    ensure_rustls_provider();
    if let Ok(meta) = std::fs::metadata(&ctx.kubeconfig_path)
        && meta.len() > MAX_KUBECONFIG_FILE_BYTES
    {
        return Err(AppError::new(
            ErrorKind::Kubeconfig,
            format!(
                "kubeconfig `{}` exceeds maximum size limit of {MAX_KUBECONFIG_FILE_BYTES} bytes",
                ctx.kubeconfig_path.display()
            ),
        ));
    }
    let kc = Kubeconfig::read_from(&ctx.kubeconfig_path).map_err(|err| {
        AppError::new(
            ErrorKind::Kubeconfig,
            format!(
                "failed to load kubeconfig `{}`: {err}",
                ctx.kubeconfig_path.display()
            ),
        )
    })?;
    let options = KubeConfigOptions {
        context: Some(ctx.context_name.clone()),
        cluster: None,
        user: None,
    };
    let mut cfg = kube::Config::from_custom_kubeconfig(kc, &options)
        .await
        .map_err(|err| {
            AppError::new(
                ErrorKind::Kubeconfig,
                format!(
                    "failed to build kube::Config for context `{}`: {err}",
                    ctx.context_name
                ),
            )
        })?;

    validate_client_key_not_encrypted_with_base_dir(&cfg.auth_info, ctx.kubeconfig_path.parent())?;
    if cfg.tls_server_name.is_none()
        && let Some(ref sni) = ctx.tls_server_name
        && !sni.trim().is_empty()
    {
        cfg.tls_server_name = Some(sni.trim().to_owned());
    }
    if let Some(tls) = tls_override {
        apply_tls_override_to_kube_config(&mut cfg, tls)?;
    }

    let resolved_net = match network_profile {
        Some(profile) => Some(apply_network_profile_to_kube_config(
            &mut cfg,
            profile,
            proxy_secret,
            ssh_hook,
        )?),
        None => None,
    };

    // Disable kube's automatic 429 retry layer so PDB eviction 429s surface immediately
    // and WatchManager controls its own bounded exponential backoff.
    // Set a bounded connect_timeout without capping read_timeout (watches/logs/exec are long-lived).
    cfg.default_retry = false;
    cfg.connect_timeout = Some(Duration::from_secs(10));
    Ok((cfg, resolved_net))
}

/// Builds a [`kube::Config`] from a resolved kubeconfig context and optional [`NetworkProfile`],
/// always ensuring the `rustls` `aws-lc-rs` crypto provider is installed.
pub async fn build_kube_config_for_context(
    ctx: &ResolvedKubeContext,
    network_profile: Option<&NetworkProfile>,
    proxy_secret: Option<&str>,
    ssh_hook: Option<&Arc<dyn SshTunnelEndpointHook>>,
) -> Result<kube::Config, AppError> {
    let (cfg, _) =
        build_kube_config_with_options(ctx, network_profile, proxy_secret, ssh_hook, None).await?;
    Ok(cfg)
}

/// Computes a deterministic, filesystem-safe [`ClusterId`] from `(kubeconfig_path, context_name)`.
#[must_use]
pub fn stable_cluster_id(kubeconfig_path: &str, context_name: &str) -> ClusterId {
    // 64-bit FNV-1a hash of path + NUL + context for stability across restarts and platforms.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in kubeconfig_path
        .bytes()
        .chain(std::iter::once(0))
        .chain(context_name.bytes())
    {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    let slug: String = context_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .take(32)
        .collect();
    ClusterId::new(format!("{slug}-{hash:08x}"))
}

fn default_kube_dir() -> Option<PathBuf> {
    clustivo_platform::paths::resolve_os_home_dir().map(|home| home.join(".kube"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multi_context_kubeconfig_and_detects_cloud_exec_plugins() {
        let yaml = r#"
apiVersion: v1
kind: Config
current-context: prod-eks
clusters:
  - name: eks-cluster
    cluster:
      server: https://eks.us-east-1.amazonaws.com
  - name: gke-cluster
    cluster:
      server: https://34.120.0.1
      insecure-skip-tls-verify: true
  - name: aks-cluster
    cluster:
      server: https://aks.eastus.azmk8s.io
  - name: oidc-cluster
    cluster:
      server: https://k8s.corp.local:6443
contexts:
  - name: prod-eks
    context:
      cluster: eks-cluster
      user: eks-user
      namespace: payments
  - name: stage-gke
    context:
      cluster: gke-cluster
      user: gke-user
  - name: dev-aks
    context:
      cluster: aks-cluster
      user: aks-user
  - name: corp-oidc
    context:
      cluster: oidc-cluster
      user: oidc-user
users:
  - name: eks-user
    user:
      exec:
        apiVersion: client.authentication.k8s.io/v1beta1
        command: aws
        args: ["eks", "get-token", "--cluster-name", "prod"]
  - name: gke-user
    user:
      exec:
        apiVersion: client.authentication.k8s.io/v1beta1
        command: /usr/bin/gke-gcloud-auth-plugin
  - name: aks-user
    user:
      exec:
        apiVersion: client.authentication.k8s.io/v1beta1
        command: kubelogin
        args: ["get-token", "--login", "azurecli"]
  - name: oidc-user
    user:
      exec:
        apiVersion: client.authentication.k8s.io/v1beta1
        command: kubectl
        args: ["oidc-login", "get-token", "--oidc-issuer-url=https://idp.example"]
"#;

        let contexts = parse_kubeconfig_str(yaml, Path::new("/tmp/test-kubeconfig")).unwrap();
        assert_eq!(contexts.len(), 4);

        assert!(contexts[0].entry.is_current_context);
        assert_eq!(
            contexts[0].entry.default_namespace.as_deref(),
            Some("payments")
        );
        assert_eq!(
            contexts[0].detected_auth,
            DetectedAuthProvider::AwsEks {
                binary: "aws".to_owned()
            }
        );
        assert_eq!(
            contexts[0].entry.auth_provider.as_deref(),
            Some("Exec plugin: aws (EKS)")
        );

        assert!(contexts[1].entry.insecure_skip_tls_verify);
        assert_eq!(
            contexts[1].detected_auth,
            DetectedAuthProvider::GcpGke {
                binary: "gke-gcloud-auth-plugin".to_owned()
            }
        );

        assert_eq!(
            contexts[2].detected_auth,
            DetectedAuthProvider::AzureAks {
                binary: "kubelogin".to_owned()
            }
        );

        assert_eq!(
            contexts[3].detected_auth,
            DetectedAuthProvider::Oidc {
                binary: Some("kubectl".to_owned())
            }
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn probe_exec_plugin_returns_sign_in_required_on_failure() {
        let ctx = ResolvedKubeContext {
            entry: ClusterCatalogEntry::default(),
            kubeconfig_path: PathBuf::from("/tmp/kc"),
            context_name: "prod".to_owned(),
            cluster_name: "prod".to_owned(),
            user_name: Some("u".to_owned()),
            detected_auth: DetectedAuthProvider::AwsEks {
                binary: "sh".to_owned(),
            },
            exec_command: Some("sh".to_owned()),
            exec_args: vec![
                "-c".to_owned(),
                "echo 'Error: SSO token has expired, run aws sso login' >&2; exit 1".to_owned(),
            ],
            exec_env: BTreeMap::new(),
            tls_server_name: None,
        };

        let err = probe_exec_plugin(&ctx, Duration::from_secs(5))
            .await
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::SignInNeeded);
        assert!(err.detail.unwrap_or_default().contains("aws sso login"));
    }

    #[test]
    fn catalog_loads_multiple_files_read_only() {
        let dir = tempfile::tempdir().unwrap();
        let file_a = dir.path().join("a.yaml");
        let file_b = dir.path().join("b.yaml");
        let content_a = "apiVersion: v1\nkind: Config\nclusters:\n- name: ca\n  cluster:\n    server: http://127.0.0.1:16443\ncontexts:\n- name: ctx-a\n  context:\n    cluster: ca\n";
        let content_b = "apiVersion: v1\nkind: Config\nclusters:\n- name: cb\n  cluster:\n    server: http://127.0.0.1:26443\ncontexts:\n- name: ctx-b\n  context:\n    cluster: cb\n";
        std::fs::write(&file_a, content_a).unwrap();
        std::fs::write(&file_b, content_b).unwrap();

        let catalog = KubeconfigCatalog::from_paths([&file_a, &file_b]);
        let entries = catalog.load_entries().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].context_name, "ctx-a");
        assert_eq!(entries[1].context_name, "ctx-b");

        // Verify source files were never mutated.
        assert_eq!(std::fs::read_to_string(&file_a).unwrap(), content_a);
        assert_eq!(std::fs::read_to_string(&file_b).unwrap(), content_b);
    }

    #[test]
    fn clamps_interactive_exec_timeout_to_15_min_ceiling() {
        assert_eq!(
            clamp_interactive_exec_timeout(Duration::from_secs(60 * 60)),
            MAX_INTERACTIVE_EXEC_WAIT
        );
        assert_eq!(
            clamp_interactive_exec_timeout(Duration::from_secs(300)),
            Duration::from_secs(300)
        );
        assert_eq!(
            clamp_interactive_exec_timeout(Duration::ZERO),
            Duration::from_millis(1)
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn wait_for_interactive_exec_plugin_streams_device_code_and_returns_token() {
        let script = r#"
echo "To sign in, open https://device.sso.us-east-1.amazonaws.com/ and enter code WXYZ-1234" >&2
printf '{"apiVersion":"client.authentication.k8s.io/v1beta1","kind":"ExecCredential","status":{"token":"sso-live-token"}}'
"#;
        let ctx = ResolvedKubeContext {
            entry: ClusterCatalogEntry::default(),
            kubeconfig_path: PathBuf::from("/tmp/kc"),
            context_name: "prod-sso".to_owned(),
            cluster_name: "prod".to_owned(),
            user_name: Some("sso-user".to_owned()),
            detected_auth: DetectedAuthProvider::AwsEks {
                binary: "sh".to_owned(),
            },
            exec_command: Some("sh".to_owned()),
            exec_args: vec!["-c".to_owned(), script.to_owned()],
            exec_env: BTreeMap::new(),
            tls_server_name: None,
        };

        let mut progress_events = Vec::new();
        let outcome = wait_for_interactive_exec_plugin(
            &ctx,
            Duration::from_secs(10),
            CancellationToken::new(),
            |ev| progress_events.push(ev),
        )
        .await
        .unwrap();

        assert_eq!(outcome.token.as_deref(), Some("sso-live-token"));
        let hint = outcome.device_code.expect("device code hint expected");
        assert_eq!(
            hint.verification_url,
            "https://device.sso.us-east-1.amazonaws.com/"
        );
        assert_eq!(hint.user_code.as_deref(), Some("WXYZ-1234"));
        assert!(
            progress_events.iter().any(|ev| {
                ev.is_stderr
                    && ev.device_code.as_ref().and_then(|h| h.user_code.as_deref())
                        == Some("WXYZ-1234")
            }),
            "callback should have observed streamed device code"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn wait_for_interactive_exec_plugin_streams_live_before_exit_and_honors_cancel() {
        // Multi-line AWS SSO style prompt followed by a long wait; the callback cancels
        // immediately once the URL + code stream in, proving live streaming and cooperative cancel.
        let script = r#"
echo "Open the following URL:" >&2
echo "https://microsoft.com/devicelogin" >&2
echo "Enter the code: ABCD-9876" >&2
sleep 30
"#;
        let ctx = ResolvedKubeContext {
            entry: ClusterCatalogEntry::default(),
            kubeconfig_path: PathBuf::from("/tmp/kc"),
            context_name: "aks-sso".to_owned(),
            cluster_name: "aks".to_owned(),
            user_name: Some("aks-user".to_owned()),
            detected_auth: DetectedAuthProvider::AzureAks {
                binary: "sh".to_owned(),
            },
            exec_command: Some("sh".to_owned()),
            exec_args: vec!["-c".to_owned(), script.to_owned()],
            exec_env: BTreeMap::new(),
            tls_server_name: None,
        };

        let cancel = CancellationToken::new();
        let cancel_cb = cancel.clone();
        let mut seen_code = None;
        let err = wait_for_interactive_exec_plugin(&ctx, MAX_INTERACTIVE_EXEC_WAIT, cancel, |ev| {
            if let Some(ref hint) = ev.device_code
                && hint.user_code.is_some()
            {
                seen_code = hint.user_code.clone();
                cancel_cb.cancel();
            }
        })
        .await
        .unwrap_err();

        assert_eq!(err.kind, ErrorKind::Cancelled);
        assert_eq!(seen_code.as_deref(), Some("ABCD-9876"));
    }

    #[tokio::test]
    async fn build_kube_config_rejects_encrypted_key_and_applies_ca_bundle_path() {
        const TEST_CA_PEM: &str = concat!(
            "-----BEGIN CERTIFICATE-----\n",
            "MIIBdjCCARygAwIBAgIUA9lca8hM/BVf4JROvpeknZvWj7cwCgYIKoZIzj0EAwIw\n",
            "IDEeMBwGA1U",
            "EAwwVY2x1c3Rpdm8tdW5pdC10ZXN0LWNhMCAXDTI2MTIxO",
            "TIwNDY0\n",
            "MVoYDzIxMjYxMTI1MjA0NjQxWjAgMR4wHAYDVQQDDBVjbHVzdGl2by11bml0LXRl\n",
            "c3QtY2EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQNxX7djcJOCXJ3Gd9JlcH3\n",
            "62BXV8qCjXhJoY9QWsaA/5g6vAKSW8kW1CEZUVCjGqWkXKFGQ3WAUYi1tW6CQUyV\n",
            "ozIwMDAdBgNVHQ4EFgQUpWnVsssF+OHlxGVzIVUlbRvWJ60wDwYDVR0TAQH/BAUw\n",
            "AwEB/zAKBggqhkjOPQQDAgNIADBFAiEAxbnmFJxVUyfx6DdskJWECeIuw78JOYxT\n",
            "yILcCqqcG9MCIA9sBJGlU7XBP8WWkbvWvCDWRSG+N7jo9JF5VTfkoZB0\n",
            "-----END CERTIFICATE-----\n",
        );

        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("custom-ca.pem");
        std::fs::write(&ca_path, TEST_CA_PEM).unwrap();

        let kc_plain = dir.path().join("plain.yaml");
        std::fs::write(
            &kc_plain,
            "apiVersion: v1\nkind: Config\ncurrent-context: dev\nclusters:\n- name: c\n  cluster:\n    server: https://127.0.0.1:6443\ncontexts:\n- name: dev\n  context:\n    cluster: c\n    user: u\nusers:\n- name: u\n  user:\n    token: test-token\n",
        )
        .unwrap();
        let ctx_plain = parse_kubeconfig_file(&kc_plain).unwrap().remove(0);
        let tls = TlsOverrideOptions::from_ca_bundle_path(&ca_path);
        let (cfg, _) = build_kube_config_with_options(&ctx_plain, None, None, None, Some(&tls))
            .await
            .unwrap();
        assert_eq!(cfg.root_cert.as_ref().map(Vec::len), Some(1));

        let enc_b64 = crate::codec::base64_encode(
            b"-----BEGIN ENCRYPTED PRIVATE KEY-----\nMII...\n-----END ENCRYPTED PRIVATE KEY-----\n",
        );
        let kc_enc = dir.path().join("encrypted.yaml");
        std::fs::write(
            &kc_enc,
            format!(
                "apiVersion: v1\nkind: Config\ncurrent-context: enc\nclusters:\n- name: c\n  cluster:\n    server: https://127.0.0.1:6443\ncontexts:\n- name: enc\n  context:\n    cluster: c\n    user: u\nusers:\n- name: u\n  user:\n    client-certificate-data: {}\n    client-key-data: {}\n",
                crate::codec::base64_encode(TEST_CA_PEM.as_bytes()),
                enc_b64
            ),
        )
        .unwrap();
        let ctx_enc = parse_kubeconfig_file(&kc_enc).unwrap().remove(0);
        let err = build_kube_config_with_options(&ctx_enc, None, None, None, None)
            .await
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Auth);
        assert!(err.message.contains("passphrase-encrypted"));
        assert!(err.detail.unwrap_or_default().contains("openssl pkey"));
    }

    #[test]
    fn debug_format_redacts_resolved_kube_context_exec_env_and_interactive_token() {
        let mut env = BTreeMap::new();
        env.insert(
            "AWS_SECRET_ACCESS_KEY".to_owned(),
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned(),
        );
        let ctx = ResolvedKubeContext {
            entry: ClusterCatalogEntry::default(),
            kubeconfig_path: PathBuf::from("/tmp/kc"),
            context_name: "prod".to_owned(),
            cluster_name: "prod".to_owned(),
            user_name: Some("u".to_owned()),
            detected_auth: DetectedAuthProvider::AwsEks {
                binary: "aws".to_owned(),
            },
            exec_command: Some("aws".to_owned()),
            exec_args: vec!["eks".to_owned(), "get-token".to_owned()],
            exec_env: env,
            tls_server_name: None,
        };
        let ctx_dbg = format!("{ctx:?}");
        assert!(!ctx_dbg.contains("wJalrXUtnFEMI"));
        assert!(ctx_dbg.contains("AWS_SECRET_ACCESS_KEY"));
        assert!(ctx_dbg.contains("[REDACTED]"));

        let outcome = InteractiveExecOutcome {
            token: Some("eyJhbGciOiJSUzI1NiJ9.super-secret-jwt".to_owned()),
            device_code: None,
            stderr: "ok".to_owned(),
        };
        let outcome_dbg = format!("{outcome:?}");
        assert!(!outcome_dbg.contains("super-secret-jwt"));
        assert!(outcome_dbg.contains("[REDACTED]"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn combine_plugin_streams_scrubs_partial_exec_credential_tokens() {
        // Direct unit check on combine_plugin_streams.
        let partial_json = r#"{"apiVersion":"client.authentication.k8s.io/v1beta1","kind":"ExecCredential","status":{"token":"secret-leaked-tok-123"#;
        let combined = combine_plugin_streams("auth expired", partial_json);
        assert_eq!(combined, "auth expired");
        assert!(!combined.contains("secret-leaked-tok-123"));

        // Non-JSON banner followed by JSON ExecCredential line.
        let mixed =
            "Open https://example.com/device\n{\"status\":{\"token\":\"secret-tok-456\"}}\n";
        let combined_mixed = combine_plugin_streams("", mixed);
        assert!(combined_mixed.contains("https://example.com/device"));
        assert!(!combined_mixed.contains("secret-tok-456"));

        // End-to-end check via probe_exec_plugin returning SignInRequired.
        let ctx = ResolvedKubeContext {
            entry: ClusterCatalogEntry::default(),
            kubeconfig_path: PathBuf::from("/tmp/kc"),
            context_name: "prod".to_owned(),
            cluster_name: "prod".to_owned(),
            user_name: Some("u".to_owned()),
            detected_auth: DetectedAuthProvider::AwsEks {
                binary: "sh".to_owned(),
            },
            exec_command: Some("sh".to_owned()),
            exec_args: vec![
                "-c".to_owned(),
                r#"printf '{"kind":"ExecCredential","status":{"token":"never-leak-me-999"'; echo 'session expired' >&2; exit 1"#.to_owned(),
            ],
            exec_env: BTreeMap::new(),
            tls_server_name: None,
        };
        let err = probe_exec_plugin(&ctx, Duration::from_secs(5))
            .await
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::SignInNeeded);
        let full_err = format!("{err:?} {}", err.detail.clone().unwrap_or_default());
        assert!(!full_err.contains("never-leak-me-999"));
        assert!(full_err.contains("session expired"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn interactive_exec_plugin_does_not_deadlock_with_more_than_128_output_lines() {
        // Print 300 lines to stderr (exceeding the 128-slot `line_tx` channel capacity) and a
        // valid ExecCredential JSON on stdout, then exit immediately.
        let script = r#"
i=1
while [ "$i" -le 300 ]; do
    echo "verbose-debug-line-$i" >&2
    i=$((i + 1))
done
printf '{"apiVersion":"client.authentication.k8s.io/v1beta1","kind":"ExecCredential","status":{"token":"over-128-lines-token"}}'
"#;
        let ctx = ResolvedKubeContext {
            entry: ClusterCatalogEntry::default(),
            kubeconfig_path: PathBuf::from("/tmp/kc"),
            context_name: "verbose-exec".to_owned(),
            cluster_name: "verbose".to_owned(),
            user_name: Some("u".to_owned()),
            detected_auth: DetectedAuthProvider::AwsEks {
                binary: "sh".to_owned(),
            },
            exec_command: Some("sh".to_owned()),
            exec_args: vec!["-c".to_owned(), script.to_owned()],
            exec_env: BTreeMap::new(),
            tls_server_name: None,
        };

        let mut progress_count = 0usize;
        let outcome = tokio::time::timeout(
            Duration::from_secs(5),
            wait_for_interactive_exec_plugin(
                &ctx,
                Duration::from_secs(10),
                CancellationToken::new(),
                |ev| {
                    if ev.is_stderr {
                        progress_count += 1;
                    }
                },
            ),
        )
        .await
        .expect("exec plugin with >128 lines must not deadlock")
        .unwrap();

        assert_eq!(outcome.token.as_deref(), Some("over-128-lines-token"));
        assert!(
            progress_count >= 300,
            "expected all 300 stderr progress lines, got {progress_count}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn interactive_exec_plugin_aborts_pipe_readers_on_cancel_with_grandchild() {
        // Spawn a background grandchild that inherits stdout/stderr and sleeps briefly, while
        // the parent signals readiness and waits. Cancelling must return promptly even though
        // the grandchild keeps pipe FDs open past the 200ms reader grace window.
        let script = r#"
(sleep 3) &
echo "ready-for-cancel" >&2
sleep 3
"#;
        let ctx = ResolvedKubeContext {
            entry: ClusterCatalogEntry::default(),
            kubeconfig_path: PathBuf::from("/tmp/kc"),
            context_name: "grandchild-exec".to_owned(),
            cluster_name: "grandchild".to_owned(),
            user_name: Some("u".to_owned()),
            detected_auth: DetectedAuthProvider::AwsEks {
                binary: "sh".to_owned(),
            },
            exec_command: Some("sh".to_owned()),
            exec_args: vec!["-c".to_owned(), script.to_owned()],
            exec_env: BTreeMap::new(),
            tls_server_name: None,
        };

        let cancel = CancellationToken::new();
        let cancel_cb = cancel.clone();
        let started = tokio::time::Instant::now();
        let err = tokio::time::timeout(
            Duration::from_secs(2),
            wait_for_interactive_exec_plugin(&ctx, Duration::from_secs(15), cancel, |ev| {
                if ev.stream_line.contains("ready-for-cancel") {
                    cancel_cb.cancel();
                }
            }),
        )
        .await
        .expect("cancel with grandchild holding pipes must return promptly")
        .unwrap_err();

        assert_eq!(err.kind, ErrorKind::Cancelled);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "cancel took too long: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn discover_files_combines_kubeconfig_env_and_home_kube_dir_without_duplicates() {
        let root = tempfile::tempdir().unwrap();
        let kube_dir = root.path().join(".kube");
        let env_dir = root.path().join("env-configs");
        let extra_dir = root.path().join("extra-configs");
        std::fs::create_dir_all(kube_dir.join("cache")).unwrap();
        std::fs::create_dir_all(&env_dir).unwrap();
        std::fs::create_dir_all(&extra_dir).unwrap();

        let kc_sample = |ctx: &str| {
            format!(
                "apiVersion: v1\nkind: Config\nclusters:\n- name: {ctx}\n  cluster:\n    server: http://127.0.0.1:16443\ncontexts:\n- name: {ctx}\n  context:\n    cluster: {ctx}\n"
            )
        };

        let home_default = kube_dir.join("config");
        let home_staging = kube_dir.join("staging.yaml");
        let home_alpha = kube_dir.join("alpha");
        let env_prod = env_dir.join("prod.yaml");
        let extra_dev = extra_dir.join("dev.yml");

        std::fs::write(&home_default, kc_sample("home-default")).unwrap();
        std::fs::write(&home_staging, kc_sample("home-staging")).unwrap();
        std::fs::write(&home_alpha, kc_sample("home-alpha")).unwrap();
        std::fs::write(&env_prod, kc_sample("env-prod")).unwrap();
        std::fs::write(&extra_dev, kc_sample("extra-dev")).unwrap();

        // Noise files inside ~/.kube that must be skipped cleanly.
        std::fs::write(kube_dir.join(".DS_Store"), b"junk").unwrap();
        std::fs::write(kube_dir.join("kubectx"), b"home-default\n").unwrap();
        std::fs::write(kube_dir.join("config.bak"), kc_sample("ignored-bak")).unwrap();
        std::fs::write(kube_dir.join("cache").join("nested.yaml"), b"cache").unwrap();

        let sep = if cfg!(windows) { ";" } else { ":" };
        // Deliberately include `~/.kube/config` in `$KUBECONFIG` as well to verify deduplication!
        let env_val = format!("{}{sep}{}", env_prod.display(), home_default.display());

        let catalog = KubeconfigCatalog::with_extra_paths([&extra_dir]);
        let discovered = catalog.discover_files_with_inputs(Some(&env_val), Some(&kube_dir));

        // Expected order: $KUBECONFIG entries first (prod, config), then remaining ~/.kube/*
        // sorted (alpha, staging.yaml), then extra_dir (dev.yml), with zero duplicates!
        assert_eq!(
            discovered,
            vec![
                env_prod.clone(),
                home_default.clone(),
                home_alpha.clone(),
                home_staging.clone(),
                extra_dev.clone(),
            ]
        );

        // Watch directories include env_dir, ~/.kube, and extra_dir.
        let watched = catalog.watch_directories_with_inputs(Some(&env_val), Some(&kube_dir));
        assert!(watched.iter().any(|d| d == &env_dir));
        assert!(watched.iter().any(|d| d == &kube_dir));
        assert!(watched.iter().any(|d| d == &extra_dir));

        // Hermetic `from_paths` must NOT pull in $KUBECONFIG or ~/.kube.
        let hermetic = KubeconfigCatalog::from_paths([&extra_dev]);
        assert_eq!(
            hermetic.discover_files_with_inputs(Some(&env_val), Some(&kube_dir)),
            vec![extra_dev]
        );
    }

    #[test]
    fn rejects_oversized_kubeconfig_files_above_16_mib_cap() {
        let dir = tempfile::tempdir().unwrap();
        let huge = dir.path().join("huge.yaml");
        let file = std::fs::File::create(&huge).unwrap();
        file.set_len(MAX_KUBECONFIG_FILE_BYTES + 1).unwrap();
        drop(file);

        assert!(
            !is_candidate_kubeconfig_file(&huge),
            "oversized file must be excluded from ~/.kube candidate scan"
        );
        let err = parse_kubeconfig_file(&huge)
            .expect_err("parse_kubeconfig_file must reject files > 16 MiB");
        assert_eq!(err.kind, ErrorKind::Kubeconfig);
        assert!(err.message.contains("exceeds maximum size limit"));
    }

    #[test]
    fn watch_directories_normalizes_relative_parent_and_registers_symlink_target_parent() {
        // Single-segment relative path in $KUBECONFIG and explicit paths must normalize
        // empty `parent()` (`""`) to `"."`.
        let catalog = KubeconfigCatalog::from_paths([PathBuf::from("single-segment.yaml")]);
        let watched_explicit = catalog.watch_directories_with_inputs(None, None);
        assert!(
            watched_explicit.iter().any(|p| p == Path::new(".")),
            "expected normalized `.` watch dir for single-segment explicit path, got {watched_explicit:?}"
        );
        assert!(
            watched_explicit.iter().all(|p| !p.as_os_str().is_empty()),
            "watch dirs must never contain empty path"
        );

        let env_catalog = KubeconfigCatalog::new();
        let watched_env = env_catalog.watch_directories_with_inputs(Some("rel-kubeconfig"), None);
        assert!(
            watched_env.iter().any(|p| p == Path::new(".")),
            "expected normalized `.` watch dir for single-segment $KUBECONFIG, got {watched_env:?}"
        );

        // Symlinked kubeconfig must watch both the link's parent AND the canonical target's parent.
        #[cfg(unix)]
        {
            let root = tempfile::tempdir().unwrap();
            let kube_dir = root.path().join(".kube");
            let real_dir = root.path().join("shared-configs");
            std::fs::create_dir_all(&kube_dir).unwrap();
            std::fs::create_dir_all(&real_dir).unwrap();

            let real_cfg = real_dir.join("prod.yaml");
            std::fs::write(
                &real_cfg,
                "apiVersion: v1\nkind: Config\nclusters:\n- name: c\n  cluster:\n    server: http://127.0.0.1:6443\ncontexts:\n- name: c\n  context:\n    cluster: c\n",
            )
            .unwrap();
            let link_cfg = kube_dir.join("linked-prod.yaml");
            std::os::unix::fs::symlink(&real_cfg, &link_cfg).unwrap();

            let cat = KubeconfigCatalog::from_paths([&link_cfg]);
            let watched = cat.watch_directories_with_inputs(None, None);
            let canonical_kube = std::fs::canonicalize(&kube_dir).unwrap();
            let canonical_real = std::fs::canonicalize(&real_dir).unwrap();
            assert!(
                watched
                    .iter()
                    .any(|p| std::fs::canonicalize(p).ok().as_ref() == Some(&canonical_kube)),
                "expected symlink parent dir in watched list: {watched:?}"
            );
            assert!(
                watched
                    .iter()
                    .any(|p| std::fs::canonicalize(p).ok().as_ref() == Some(&canonical_real)),
                "expected canonical symlink target parent dir in watched list: {watched:?}"
            );
        }
    }

    #[test]
    fn preserves_tls_server_name_from_kubeconfig_cluster() {
        let yaml = r#"
apiVersion: v1
kind: Config
current-context: bastion-prod
clusters:
  - name: prod-cluster
    cluster:
      server: https://127.0.0.1:6443
      tls-server-name: kubernetes.internal.example
contexts:
  - name: bastion-prod
    context:
      cluster: prod-cluster
      user: admin
users:
  - name: admin
    user:
      token: dummy
"#;
        let contexts = parse_kubeconfig_str(yaml, Path::new("/tmp/kc.yaml")).unwrap();
        assert_eq!(contexts.len(), 1);
        assert_eq!(
            contexts[0].tls_server_name.as_deref(),
            Some("kubernetes.internal.example")
        );
    }
}

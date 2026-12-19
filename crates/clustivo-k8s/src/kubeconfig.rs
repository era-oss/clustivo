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
use tokio::sync::mpsc;

use crate::error::{
    SignInRequired, ensure_rustls_provider, looks_like_sign_in_failure, parse_device_code_hint,
};
use crate::network::{
    ResolvedNetworkEndpoint, SshTunnelEndpointHook, TlsOverrideOptions,
    apply_network_profile_to_kube_config, apply_tls_override_to_kube_config,
    validate_client_key_not_encrypted,
};

/// Maximum wait window for interactive device-code SSO exec plugins (15 minutes).
pub const MAX_INTERACTIVE_EXEC_WAIT: Duration = Duration::from_secs(15 * 60);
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
#[derive(Clone, Debug)]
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
}

/// Read-only kubeconfig file catalog and watcher.
#[derive(Clone, Debug, Default)]
pub struct KubeconfigCatalog {
    /// Explicit kubeconfig file or directory paths configured by the user (overrides `$KUBECONFIG`
    /// when non-empty, or merged when `include_env_defaults` is true).
    explicit_paths: Vec<PathBuf>,
    include_env_defaults: bool,
}

impl KubeconfigCatalog {
    /// Creates a default catalog discovering `$KUBECONFIG` or `~/.kube/config`.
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

    /// Creates a catalog combining `$KUBECONFIG` / `~/.kube/config` with additional user paths.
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
    #[must_use]
    pub fn discover_files(&self) -> Vec<PathBuf> {
        let mut raw_paths = Vec::new();
        if self.include_env_defaults {
            if let Ok(env_val) = std::env::var("KUBECONFIG") {
                let split = split_kubeconfig_env(&env_val);
                if !split.is_empty() {
                    raw_paths.extend(split);
                } else if let Some(default_path) = default_kubeconfig_path() {
                    raw_paths.push(default_path);
                }
            } else if let Some(default_path) = default_kubeconfig_path() {
                raw_paths.push(default_path);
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
                        .filter(|p| p.is_file())
                        .collect();
                    dir_files.sort();
                    for f in dir_files {
                        if seen.insert(f.clone()) {
                            files.push(f);
                        }
                    }
                }
            } else if path.is_file() && seen.insert(path.clone()) {
                files.push(path);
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
        let mut dirs = Vec::new();
        let mut seen = HashSet::new();
        for file in self.discover_files() {
            let target = file.parent().map_or(file.clone(), Path::to_path_buf);
            if seen.insert(target.clone()) {
                dirs.push(target);
            }
        }
        for explicit in &self.explicit_paths {
            let target = if explicit.is_dir() {
                explicit.clone()
            } else {
                explicit
                    .parent()
                    .map_or(explicit.clone(), Path::to_path_buf)
            };
            if seen.insert(target.clone()) {
                dirs.push(target);
            }
        }
        dirs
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

/// Parses a single kubeconfig file read-only into resolved context records.
pub fn parse_kubeconfig_file(path: &Path) -> Result<Vec<ResolvedKubeContext>, AppError> {
    let raw = std::fs::read_to_string(path).map_err(|err| {
        AppError::new(
            ErrorKind::Kubeconfig,
            format!("failed to read kubeconfig `{}`: {err}", path.display()),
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

/// Runs an exec credential plugin preflight using `clustivo_platform::command_no_window`
/// (ensuring `CREATE_NO_WINDOW` on Windows) with bounded wait and incremental stdout/stderr
/// capture. Any expired-session or interactive device-code prompt (`aws sso`, `az login`,
/// `kubelogin`, `gcloud`) is surfaced as structured [`SignInRequired`] details (including
/// verification URL, user code, and quoted stderr) even if the plugin blocks until `timeout`.
pub async fn probe_exec_plugin(
    ctx: &ResolvedKubeContext,
    timeout: Duration,
) -> Result<Option<String>, AppError> {
    let Some(command) = ctx.exec_command.as_deref() else {
        return Ok(None);
    };
    if command.trim().is_empty() {
        return Err(AppError::new(
            ErrorKind::Kubeconfig,
            "exec credential plugin has an empty command",
        ));
    }

    let bounded_timeout = timeout.min(MAX_INTERACTIVE_EXEC_WAIT);
    let mut cmd = command_no_window(command);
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
    let stdout_task = tokio::spawn(async move { read_bounded_pipe(stdout_pipe).await });
    let stderr_task = tokio::spawn(async move { read_bounded_pipe(stderr_pipe).await });

    let status_res = tokio::time::timeout(bounded_timeout, child.wait()).await;

    match status_res {
        Err(_) => {
            // Timed out waiting (often an interactive device-code prompt waiting on browser auth).
            drop(child.kill().await);
            drop(child.wait().await);
            let stdout_bytes = tokio::time::timeout(Duration::from_millis(250), stdout_task)
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or_default();
            let stderr_bytes = tokio::time::timeout(Duration::from_millis(250), stderr_task)
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or_default();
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
            let hint = parse_device_code_hint(&detail_text);
            let sign_in = SignInRequired::new(command, detail_text).with_device_code(hint);
            Err(sign_in.into_app_error())
        }
        Ok(Err(err)) => Err(AppError::new(
            ErrorKind::Auth,
            format!("failed waiting on exec plugin `{command}`: {err}"),
        )),
        Ok(Ok(status)) => {
            let stdout_bytes = stdout_task.await.unwrap_or_default();
            let stderr_bytes = stderr_task.await.unwrap_or_default();
            let stdout = String::from_utf8_lossy(&stdout_bytes).to_string();
            let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_owned();

            if !status.success() {
                let combined = combine_plugin_streams(&stderr, stdout.trim());
                let lower = combined.to_ascii_lowercase();
                let hint = parse_device_code_hint(&combined);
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
                if let Some(hint) = parse_device_code_hint(&combined) {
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
            Ok(token)
        }
    }
}

async fn read_bounded_pipe<R>(pipe: Option<R>) -> Vec<u8>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;

    let Some(mut reader) = pipe else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    while out.len() < MAX_EXEC_PROBE_CAPTURE_BYTES {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let remaining = MAX_EXEC_PROBE_CAPTURE_BYTES - out.len();
                out.extend_from_slice(&chunk[..n.min(remaining)]);
            }
        }
    }
    out
}

fn combine_plugin_streams(stderr: &str, stdout: &str) -> String {
    match (stderr.is_empty(), stdout.is_empty()) {
        (true, true) => String::new(),
        (false, true) => stderr.to_owned(),
        (true, false) => stdout.to_owned(),
        (false, false) => format!("{stderr}\n{stdout}"),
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

    validate_client_key_not_encrypted(&cfg.auth_info)?;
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
    cfg.default_retry = false;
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

fn default_kubeconfig_path() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(|home| PathBuf::from(home).join(".kube").join("config"))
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
}

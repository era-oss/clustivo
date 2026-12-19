//! Named HTTP/HTTPS/SOCKS5 proxy and SSH bastion tunnel endpoint support for `kube::Config`.

use std::sync::Arc;

use clustivo_platform::command_no_window;
use clustivo_types::{AppError, ErrorKind, NetworkProfile, NetworkTransport};
use http::Uri;
use url::Url;

/// Endpoint resolution result produced when applying a [`NetworkProfile`] to a target cluster URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedNetworkEndpoint {
    /// Proxy URI to configure on `kube::Config::proxy_url` (`None` for Direct or `NO_PROXY` bypass).
    pub proxy_uri: Option<Uri>,
    /// Optional SSH bastion command arguments if an on-demand local SOCKS tunnel should be spawned.
    pub ssh_tunnel_spec: Option<SshTunnelSpec>,
    /// Whether `NO_PROXY` bypassed the profile's transport for this target cluster host.
    pub bypassed_by_no_proxy: bool,
}

/// Specification for launching a local dynamic SOCKS5 SSH bastion tunnel (`ssh -N -D`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshTunnelSpec {
    pub host_alias: String,
    pub ssh_config_path: Option<String>,
    pub dynamic_socks_port: u16,
}

impl SshTunnelSpec {
    /// Local SOCKS5h endpoint URI routed through the SSH tunnel.
    pub fn socks_uri(&self) -> Result<Uri, AppError> {
        let raw = format!("socks5h://127.0.0.1:{}", self.dynamic_socks_port);
        raw.parse::<Uri>()
            .map_err(|err| AppError::config(format!("invalid SSH SOCKS URI `{raw}`: {err}")))
    }

    /// Builds the `ssh` command arguments (`-N -D 127.0.0.1:<port> -o ExitOnForwardFailure=yes ...`).
    #[must_use]
    pub fn ssh_args(&self) -> Vec<String> {
        let mut args = vec![
            "-N".to_owned(),
            "-D".to_owned(),
            format!("127.0.0.1:{}", self.dynamic_socks_port),
            "-o".to_owned(),
            "ExitOnForwardFailure=yes".to_owned(),
            "-o".to_owned(),
            "ServerAliveInterval=30".to_owned(),
            "-o".to_owned(),
            "ServerAliveCountMax=3".to_owned(),
        ];
        if let Some(cfg) = &self.ssh_config_path
            && !cfg.trim().is_empty()
        {
            args.push("-F".to_owned());
            args.push(cfg.clone());
        }
        args.push(self.host_alias.clone());
        args
    }

    /// Spawns the managed OpenSSH dynamic tunnel child process with `CREATE_NO_WINDOW` on Windows.
    pub fn spawn(&self) -> Result<SshTunnelHandle, AppError> {
        let mut cmd = command_no_window("ssh");
        cmd.args(self.ssh_args())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let child = cmd.spawn().map_err(|err| {
            AppError::new(
                ErrorKind::Network,
                format!("failed to spawn SSH tunnel to `{}`: {err}", self.host_alias),
            )
        })?;
        Ok(SshTunnelHandle {
            spec: self.clone(),
            child: tokio::sync::Mutex::new(Some(child)),
        })
    }
}

/// Optional hook allowing callers (e.g. `clustivo-core` or tests) to supply or override how an
/// SSH bastion tunnel endpoint is prepared before connecting a `kube::Client`.
pub trait SshTunnelEndpointHook: Send + Sync {
    /// Returns the SOCKS5/HTTP proxy URI to use for `spec` (default: `socks5h://127.0.0.1:<port>`).
    fn resolve_endpoint(&self, spec: &SshTunnelSpec) -> Result<Uri, AppError> {
        spec.socks_uri()
    }
}

/// Default SSH tunnel hook returning `socks5h://127.0.0.1:<dynamic_socks_port>`.
#[derive(Clone, Debug, Default)]
pub struct DefaultSshTunnelHook;

impl SshTunnelEndpointHook for DefaultSshTunnelHook {}

/// Running child handle for a managed OpenSSH dynamic tunnel (`kill_on_drop(true)`).
#[derive(Debug)]
pub struct SshTunnelHandle {
    spec: SshTunnelSpec,
    child: tokio::sync::Mutex<Option<tokio::process::Child>>,
}

impl SshTunnelHandle {
    #[must_use]
    pub fn spec(&self) -> &SshTunnelSpec {
        &self.spec
    }

    pub async fn stop(&self) {
        if let Some(mut child) = self.child.lock().await.take() {
            drop(child.kill().await);
            drop(child.wait().await);
        }
    }
}

/// Evaluates `NO_PROXY` rules against a cluster server URL host (case-insensitive exact host,
/// leading-dot / suffix domain match, wildcard `*`, and optional `:port`).
#[must_use]
pub fn matches_no_proxy(cluster_url: &str, no_proxy_entries: &[String]) -> bool {
    let Ok(parsed) = Url::parse(cluster_url) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let host_lower = host.to_ascii_lowercase();
    let port = parsed.port_or_known_default();

    for raw in no_proxy_entries {
        let entry = raw.trim().to_ascii_lowercase();
        if entry.is_empty() {
            continue;
        }
        if entry == "*" {
            return true;
        }
        let (pattern_host, pattern_port) = match entry.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') && p.parse::<u16>().is_ok() => {
                (h, p.parse::<u16>().ok())
            }
            _ => (entry.as_str(), None),
        };
        if let Some(expected_port) = pattern_port
            && port != Some(expected_port)
        {
            continue;
        }
        let clean = pattern_host.trim_start_matches('.');
        if host_lower == clean || host_lower.ends_with(&format!(".{clean}")) {
            return true;
        }
    }
    false
}

/// Resolves a [`NetworkProfile`] into a proxy URI + optional SSH tunnel spec for `cluster_url`,
/// injecting optional keychain credentials only into the in-memory proxy URI (never logged/saved).
pub fn resolve_network_endpoint(
    cluster_url: &str,
    profile: &NetworkProfile,
    secret_password: Option<&str>,
    ssh_hook: Option<&Arc<dyn SshTunnelEndpointHook>>,
) -> Result<ResolvedNetworkEndpoint, AppError> {
    if matches_no_proxy(cluster_url, &profile.no_proxy) {
        return Ok(ResolvedNetworkEndpoint {
            proxy_uri: None,
            ssh_tunnel_spec: None,
            bypassed_by_no_proxy: true,
        });
    }

    match &profile.transport {
        NetworkTransport::Direct => Ok(ResolvedNetworkEndpoint {
            proxy_uri: None,
            ssh_tunnel_spec: None,
            bypassed_by_no_proxy: false,
        }),
        NetworkTransport::HttpProxy { url, username } => {
            let uri = build_proxy_uri(
                url,
                &["http", "https"],
                username.as_deref(),
                secret_password,
            )?;
            Ok(ResolvedNetworkEndpoint {
                proxy_uri: Some(uri),
                ssh_tunnel_spec: None,
                bypassed_by_no_proxy: false,
            })
        }
        NetworkTransport::Socks5 { url, username } => {
            let uri = build_proxy_uri(
                url,
                &["socks5", "socks5h"],
                username.as_deref(),
                secret_password,
            )?;
            Ok(ResolvedNetworkEndpoint {
                proxy_uri: Some(uri),
                ssh_tunnel_spec: None,
                bypassed_by_no_proxy: false,
            })
        }
        NetworkTransport::SshBastion {
            host_alias,
            ssh_config_path,
            dynamic_socks_port,
        } => {
            if host_alias.trim().is_empty() {
                return Err(AppError::config(
                    "SSH bastion profile requires a non-empty host_alias",
                ));
            }
            if *dynamic_socks_port == 0 {
                return Err(AppError::config(
                    "SSH bastion profile requires a non-zero dynamic_socks_port",
                ));
            }
            let spec = SshTunnelSpec {
                host_alias: host_alias.clone(),
                ssh_config_path: ssh_config_path.clone(),
                dynamic_socks_port: *dynamic_socks_port,
            };
            let uri = match ssh_hook {
                Some(hook) => hook.resolve_endpoint(&spec)?,
                None => spec.socks_uri()?,
            };
            Ok(ResolvedNetworkEndpoint {
                proxy_uri: Some(uri),
                ssh_tunnel_spec: Some(spec),
                bypassed_by_no_proxy: false,
            })
        }
    }
}

/// Applies a resolved [`NetworkProfile`] onto a mutable [`kube::Config`].
pub fn apply_network_profile_to_kube_config(
    kube_config: &mut kube::Config,
    profile: &NetworkProfile,
    secret_password: Option<&str>,
    ssh_hook: Option<&Arc<dyn SshTunnelEndpointHook>>,
) -> Result<ResolvedNetworkEndpoint, AppError> {
    let cluster_url = kube_config.cluster_url.to_string();
    let resolved = resolve_network_endpoint(&cluster_url, profile, secret_password, ssh_hook)?;
    if let Some(proxy_uri) = &resolved.proxy_uri {
        kube_config.proxy_url = Some(proxy_uri.clone());
    } else if resolved.bypassed_by_no_proxy || matches!(profile.transport, NetworkTransport::Direct)
    {
        kube_config.proxy_url = None;
    }
    Ok(resolved)
}

fn build_proxy_uri(
    raw_url: &str,
    allowed_schemes: &[&str],
    username: Option<&str>,
    password: Option<&str>,
) -> Result<Uri, AppError> {
    let mut parsed = Url::parse(raw_url.trim())
        .map_err(|err| AppError::config(format!("invalid proxy URL `{raw_url}`: {err}")))?;
    if !allowed_schemes.contains(&parsed.scheme()) {
        return Err(AppError::config(format!(
            "unsupported proxy scheme `{}` (expected one of {})",
            parsed.scheme(),
            allowed_schemes.join(", ")
        )));
    }
    if let Some(user) = username
        && !user.is_empty()
    {
        parsed
            .set_username(user)
            .map_err(|()| AppError::config("failed to encode proxy username into URI"))?;
        if let Some(pass) = password {
            parsed
                .set_password(Some(pass))
                .map_err(|()| AppError::config("failed to encode proxy password into URI"))?;
        }
    }
    parsed
        .as_str()
        .parse::<Uri>()
        .map_err(|err| AppError::config(format!("proxy URL is not a valid HTTP URI: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct CustomHook;
    impl SshTunnelEndpointHook for CustomHook {
        fn resolve_endpoint(&self, spec: &SshTunnelSpec) -> Result<Uri, AppError> {
            format!("socks5://127.0.0.1:{}", spec.dynamic_socks_port + 100)
                .parse()
                .map_err(|e| AppError::config(format!("{e}")))
        }
    }

    #[test]
    fn no_proxy_matching_handles_domains_ports_and_wildcards() {
        let rules = vec![
            "localhost".to_owned(),
            ".internal.corp".to_owned(),
            "10.0.0.5:6443".to_owned(),
        ];
        assert!(matches_no_proxy("https://localhost:6443", &rules));
        assert!(matches_no_proxy("https://api.internal.corp:6443", &rules));
        assert!(matches_no_proxy("https://10.0.0.5:6443", &rules));
        assert!(!matches_no_proxy("https://10.0.0.5:8443", &rules));
        assert!(!matches_no_proxy("https://eks.amazonaws.com", &rules));
        assert!(matches_no_proxy(
            "https://anything.example",
            &["*".to_owned()]
        ));
    }

    #[test]
    fn resolves_http_socks5_and_ssh_bastion_profiles() {
        let http_profile = NetworkProfile {
            id: "corp-http".to_owned(),
            name: "Corp Proxy".to_owned(),
            transport: NetworkTransport::HttpProxy {
                url: "http://proxy.corp.local:8080".to_owned(),
                username: Some("alice".to_owned()),
            },
            no_proxy: vec![".local-dev".to_owned()],
            keychain_secret_ref: None,
        };
        let resolved = resolve_network_endpoint(
            "https://api.prod.example:6443",
            &http_profile,
            Some("pw"),
            None,
        )
        .unwrap();
        assert_eq!(
            resolved.proxy_uri.unwrap().to_string(),
            "http://alice:pw@proxy.corp.local:8080/"
        );

        let bypassed = resolve_network_endpoint(
            "https://k3d.local-dev:6443",
            &http_profile,
            Some("pw"),
            None,
        )
        .unwrap();
        assert!(bypassed.bypassed_by_no_proxy);
        assert!(bypassed.proxy_uri.is_none());

        let socks_profile = NetworkProfile {
            id: "socks".to_owned(),
            name: "SOCKS5".to_owned(),
            transport: NetworkTransport::Socks5 {
                url: "socks5h://127.0.0.1:1080".to_owned(),
                username: None,
            },
            no_proxy: Vec::new(),
            keychain_secret_ref: None,
        };
        let socks_res =
            resolve_network_endpoint("https://api.prod.example:6443", &socks_profile, None, None)
                .unwrap();
        assert_eq!(
            socks_res.proxy_uri.unwrap().to_string(),
            "socks5h://127.0.0.1:1080/"
        );

        let ssh_profile = NetworkProfile {
            id: "bastion".to_owned(),
            name: "Prod Bastion".to_owned(),
            transport: NetworkTransport::SshBastion {
                host_alias: "prod-jump".to_owned(),
                ssh_config_path: Some("/tmp/ssh_config".to_owned()),
                dynamic_socks_port: 10810,
            },
            no_proxy: Vec::new(),
            keychain_secret_ref: None,
        };
        let hook: Arc<dyn SshTunnelEndpointHook> = Arc::new(CustomHook);
        let ssh_res = resolve_network_endpoint(
            "https://api.private.eks:6443",
            &ssh_profile,
            None,
            Some(&hook),
        )
        .unwrap();
        assert_eq!(
            ssh_res.proxy_uri.unwrap().to_string(),
            "socks5://127.0.0.1:10910/"
        );
        let args = ssh_res.ssh_tunnel_spec.unwrap().ssh_args();
        assert!(args.contains(&"-D".to_owned()));
        assert!(args.contains(&"127.0.0.1:10810".to_owned()));
        assert!(args.contains(&"-F".to_owned()));
        assert!(args.contains(&"prod-jump".to_owned()));
    }
}

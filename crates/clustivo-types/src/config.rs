//! User configuration, themes, languages, network proxy/SSH profiles, and platform metadata.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::identity::ClusterId;

/// Supported UI languages (Layer 2.5 `clustivo-i18n` guarantees 100% key parity).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    #[default]
    En,
    Vi,
}

impl Language {
    pub const ALL: [Self; 2] = [Self::En, Self::Vi];

    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Vi => "vi",
        }
    }

    #[must_use]
    pub const fn native_name(self) -> &'static str {
        match self {
            Self::En => "English",
            Self::Vi => "Tiếng Việt",
        }
    }
}

/// Supported Clustivo visual themes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeKind {
    #[default]
    Adaptive,
    StudioLight,
    HighContrast,
    K9sDense,
}

impl ThemeKind {
    pub const ALL: [Self; 4] = [
        Self::Adaptive,
        Self::StudioLight,
        Self::HighContrast,
        Self::K9sDense,
    ];
}

/// Environment badge controlling visual warning strips and delete confirmation guardrails.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClusterEnvironment {
    #[default]
    Development,
    Staging,
    Production,
}

/// Outbound network transport profile routed consistently across K8s API, logs, exec, helm, metrics.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NetworkTransport {
    #[default]
    Direct,
    HttpProxy {
        url: String,
        username: Option<String>,
    },
    Socks5 {
        url: String,
        username: Option<String>,
    },
    SshBastion {
        host_alias: String,
        ssh_config_path: Option<String>,
        dynamic_socks_port: u16,
    },
}

/// Named proxy or SSH bastion profile assignable per cluster.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkProfile {
    pub id: String,
    pub name: String,
    pub transport: NetworkTransport,
    #[serde(default)]
    pub no_proxy: Vec<String>,
    /// Keychain account key holding any password/passphrase (never stored plaintext in TOML).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keychain_secret_ref: Option<String>,
}

/// Optional per-cluster Prometheus / Mimir query override.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrometheusConfig {
    pub service_namespace: Option<String>,
    pub service_name: Option<String>,
    pub service_port: Option<u16>,
    pub external_url: Option<String>,
    /// Multi-tenant Mimir / Cortex `X-Scope-OrgID` header.
    pub tenant_org_id: Option<String>,
}

/// Per-cluster user overrides stored in `config.toml` and SQLite.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterUserSettings {
    pub display_name: Option<String>,
    pub folder: Option<String>,
    pub environment: ClusterEnvironment,
    pub accent_hex: Option<String>,
    pub read_only: bool,
    pub network_profile_id: Option<String>,
    pub prometheus: Option<PrometheusConfig>,
}

/// k9s-style `:alias` mapping to a canonical GVK or built-in view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliasRule {
    pub alias: String,
    pub target: String,
}

/// Customizable keyboard shortcut entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeymapEntry {
    pub action: String,
    pub chord: String,
}

/// Host operating system classification.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsKind {
    #[default]
    Linux,
    MacOs,
    Windows,
    Other,
}

/// Detected host environment metadata exposed by `CoreBackend::profile`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformProfile {
    pub os: OsKind,
    pub arch: String,
    pub hostname: String,
    pub has_helm_cli: bool,
    pub has_kubectl_cli: bool,
}

fn default_font_scale() -> f32 {
    1.0
}

fn default_api_qps() -> f32 {
    50.0
}

fn default_api_burst() -> u32 {
    100
}

/// Top-level user configuration persisted atomically to `config.toml`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub theme: ThemeKind,
    #[serde(default = "default_font_scale")]
    pub ui_font_scale: f32,
    #[serde(default)]
    pub language: Language,
    #[serde(default)]
    pub global_read_only: bool,
    #[serde(default)]
    pub kubeconfig_paths: Vec<String>,
    #[serde(default)]
    pub hotbar_cluster_ids: Vec<ClusterId>,
    #[serde(default)]
    pub network_profiles: Vec<NetworkProfile>,
    #[serde(default)]
    pub cluster_overrides: BTreeMap<ClusterId, ClusterUserSettings>,
    #[serde(default)]
    pub aliases: BTreeMap<String, String>,
    #[serde(default = "default_api_qps")]
    pub api_qps: f32,
    #[serde(default = "default_api_burst")]
    pub api_burst: u32,
    #[serde(default)]
    pub reduced_motion: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        let mut aliases = BTreeMap::new();
        aliases.insert("po".to_owned(), "pods".to_owned());
        aliases.insert("dp".to_owned(), "deployments".to_owned());
        aliases.insert("deploy".to_owned(), "deployments".to_owned());
        aliases.insert("sts".to_owned(), "statefulsets".to_owned());
        aliases.insert("ds".to_owned(), "daemonsets".to_owned());
        aliases.insert("svc".to_owned(), "services".to_owned());
        aliases.insert("ing".to_owned(), "ingresses".to_owned());
        aliases.insert("cm".to_owned(), "configmaps".to_owned());
        aliases.insert("sec".to_owned(), "secrets".to_owned());
        aliases.insert("no".to_owned(), "nodes".to_owned());
        aliases.insert("ns".to_owned(), "namespaces".to_owned());
        aliases.insert("ev".to_owned(), "events".to_owned());
        aliases.insert("pf".to_owned(), "port-forwards".to_owned());
        aliases.insert("topo".to_owned(), "topology".to_owned());
        aliases.insert("cap".to_owned(), "capacity".to_owned());
        aliases.insert("popeye".to_owned(), "sanitizer".to_owned());

        Self {
            theme: ThemeKind::Adaptive,
            ui_font_scale: default_font_scale(),
            language: Language::En,
            global_read_only: false,
            kubeconfig_paths: Vec::new(),
            hotbar_cluster_ids: Vec::new(),
            network_profiles: Vec::new(),
            cluster_overrides: BTreeMap::new(),
            aliases,
            api_qps: default_api_qps(),
            api_burst: default_api_burst(),
            reduced_motion: false,
        }
    }
}

impl AppConfig {
    /// Clamps `ui_font_scale` into the supported `0.9..=1.3` range.
    #[must_use]
    pub fn clamped_font_scale(&self) -> f32 {
        self.ui_font_scale.clamp(0.9, 1.3)
    }

    /// Returns `true` if mutations are blocked globally or for `cluster_id`.
    #[must_use]
    pub fn is_cluster_read_only(&self, cluster_id: &ClusterId) -> bool {
        self.global_read_only
            || self
                .cluster_overrides
                .get(cluster_id)
                .is_some_and(|ov| ov.read_only)
    }

    /// Returns `true` if `cluster_id` is tagged as `Production`.
    #[must_use]
    pub fn is_cluster_production(&self, cluster_id: &ClusterId) -> bool {
        self.cluster_overrides
            .get(cluster_id)
            .is_some_and(|ov| ov.environment == ClusterEnvironment::Production)
    }
}

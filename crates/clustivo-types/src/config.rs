//! User configuration, themes, languages, network proxy/SSH profiles, and platform metadata.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::command::RedactedSecret;
use crate::expansion::{TeamSyncConfig, WebServerConfig};
use crate::identity::{ClusterId, ObjectKey, ResourceCategory, ResourceKindRef, ResourceUid};
use crate::ops::AppProject;
use crate::update::UpdateSettings;
use crate::v020::DesktopNotificationSettings;
use crate::wasm_catalog::{TrustedWasmPublisherKey, WasmCatalogSource};

/// Persisted object-level Favorite / Watchlist pin (`FL-05`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FavoriteResourceRef {
    pub cluster_id: ClusterId,
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub version: String,
    pub kind: String,
    #[serde(default)]
    pub plural: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label_note: Option<String>,
    #[serde(default)]
    pub pinned_at_epoch_ms: i64,
}

impl FavoriteResourceRef {
    /// Constructs a [`FavoriteResourceRef`] from an [`ObjectKey`].
    #[must_use]
    pub fn from_object_key(key: &ObjectKey, pinned_at_epoch_ms: i64) -> Self {
        Self {
            cluster_id: key.cluster_id.clone(),
            group: key.kind.group.clone(),
            version: key.kind.version.clone(),
            kind: key.kind.kind.clone(),
            plural: key.kind.plural.clone(),
            namespace: key.namespace.clone(),
            name: key.name.clone(),
            label_note: None,
            pinned_at_epoch_ms,
        }
    }

    /// Returns `true` if this favorite pin refers to the same cluster/kind/namespace/name object.
    #[must_use]
    pub fn matches_object_key(&self, key: &ObjectKey) -> bool {
        self.cluster_id == key.cluster_id
            && self.kind == key.kind.kind
            && self.namespace == key.namespace
            && self.name == key.name
            && (self.group.is_empty() || key.kind.group.is_empty() || self.group == key.kind.group)
    }

    /// Converts this favorite pin into a navigable [`ObjectKey`].
    #[must_use]
    pub fn to_object_key(&self) -> ObjectKey {
        let plural = if self.plural.is_empty() {
            format!("{}s", self.kind.to_ascii_lowercase())
        } else {
            self.plural.clone()
        };
        let version = if self.version.is_empty() {
            "v1".to_owned()
        } else {
            self.version.clone()
        };
        ObjectKey {
            cluster_id: self.cluster_id.clone(),
            kind: ResourceKindRef {
                group: self.group.clone(),
                version,
                kind: self.kind.clone(),
                plural,
                namespaced: self.namespace.is_some(),
                short_names: Vec::new(),
                category: ResourceCategory::Custom,
            },
            namespace: self.namespace.clone(),
            name: self.name.clone(),
            uid: ResourceUid::default(),
        }
    }
}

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
    /// Optional proxy scheme override (`"http"` or `"https"`) (`F-10.4`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    /// Optional base URL path prefix (e.g. `"/prometheus"`) (`F-10.4`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    pub external_url: Option<String>,
    /// Multi-tenant Mimir / Cortex `X-Scope-OrgID` header.
    pub tenant_org_id: Option<String>,
    /// Explicit opt-in required to send credentials over non-loopback `http://` endpoints.
    #[serde(default)]
    pub allow_insecure_http: bool,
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
    /// Optional custom PEM CA bundle file path override (`F-01.8`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_bundle_path: Option<String>,
    /// Optional per-cluster Kubernetes API QPS rate limit override (`F-01.12`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_qps: Option<u32>,
    /// Optional per-cluster Kubernetes API burst rate limit override (`F-01.12`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_burst: Option<u32>,
    /// Manually registered GVKs when cluster-scoped CRD discovery is forbidden (`F-21.5`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_gvks: Vec<ResourceKindRef>,
    /// Optional TLS SNI `tls-server-name` override preserved across tunnels (`F-21.8`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_server_name_override: Option<String>,
}

/// k9s-style `:alias` mapping to a canonical GVK or built-in view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliasRule {
    pub alias: String,
    pub target: String,
}

/// Customizable keyboard shortcut entry persisted in `keymaps.toml` (`F-02.4`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeymapEntry {
    pub action: String,
    pub chord: String,
}

/// Canonical alias for a customizable keyboard shortcut binding (`F-02.4`).
pub type KeymapBinding = KeymapEntry;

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

/// Sidebar persona preset controlling default navigation focus (`F-02.5`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SidebarPersona {
    #[default]
    Operator,
    Developer,
}

/// External tracing / log platform targeted by deep-link URL templates (`F-07.4`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalLinkKind {
    #[default]
    Grafana,
    Jaeger,
    Loki,
    Kibana,
    Datadog,
    Custom,
}

/// Configurable URL template linking workloads/pods/namespaces into external observability tools (`F-07.4`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalLinkTemplate {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub kind: ExternalLinkKind,
    /// Supports `{cluster}`, `{namespace}`, `{pod}`, `{workload}`, `{from}`, `{to}` placeholders.
    pub url_template: String,
}

/// Configurable local pricing assumptions for rough FinOps savings estimates (`F-14.2`).
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct LocalPricingConfig {
    /// Cost per vCPU-hour in USD.
    pub cpu_per_core_hour_usd: f64,
    /// Cost per GiB-hour in USD.
    pub memory_per_gib_hour_usd: f64,
    /// Cost per GPU-hour in USD.
    pub gpu_per_hour_usd: f64,
    /// Hours per billing month (default 730).
    pub hours_per_month: f64,
}

impl Default for LocalPricingConfig {
    fn default() -> Self {
        Self {
            cpu_per_core_hour_usd: 0.042,
            memory_per_gib_hour_usd: 0.005,
            gpu_per_hour_usd: 1.15,
            hours_per_month: 730.0,
        }
    }
}

/// Authentication method for external Prometheus / Mimir / Thanos endpoints (`F-10.4`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrometheusAuthKind {
    #[default]
    None,
    BearerToken,
    BasicAuth,
    ClientCert,
}

/// Rich external Prometheus / Mimir / Thanos connection configuration (`F-10.4`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalPrometheusConfig {
    pub external_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    /// Multi-tenant Mimir / Cortex `X-Scope-OrgID` header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_org_id: Option<String>,
    /// Optional `cluster` PromQL label injected into queries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_label: Option<String>,
    #[serde(default)]
    pub auth_kind: PrometheusAuthKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Keychain secret reference storing bearer token or password (never plaintext in TOML).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keychain_secret_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert_path: Option<String>,
    #[serde(default)]
    pub insecure_skip_tls_verify: bool,
    /// Explicit opt-in required to send credentials over non-loopback `http://` endpoints.
    #[serde(default)]
    pub allow_insecure_http: bool,
}

/// Provider kind for the opt-in "Ask First" AI Agent Panel (`F-15.2`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiProviderKind {
    #[default]
    AcpCli,
    OpenAiCompatible,
    Anthropic,
    Ollama,
}

const fn default_true() -> bool {
    true
}

/// Opt-in BYOK / ACP / Ollama configuration for the AI troubleshooting panel (`F-15.2`).
///
/// Disabled by default; API keys are referenced strictly via OS Keychain (`keychain_api_key_ref`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub provider: AiProviderKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acp_agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keychain_api_key_ref: Option<String>,
    #[serde(default = "default_true")]
    pub redact_secrets: bool,
    #[serde(default = "default_true")]
    pub require_diff_approval: bool,
    #[serde(default)]
    pub allowed_namespaces: Vec<String>,
    /// Explicit opt-in required to send API keys over non-loopback `http://` endpoints.
    #[serde(default)]
    pub allow_insecure_http: bool,
    /// Route local AI CLI agents through Clustivo's Read-Only Loopback K8s API Proxy (`127.0.0.1:0`)
    /// so zero real credentials are written to temporary kubeconfigs and mutations are blocked.
    #[serde(default = "default_true")]
    pub use_ro_proxy: bool,
    /// Automatically attach an ephemeral `--mcp-config` when Clustivo's local MCP server is running.
    #[serde(default = "default_true")]
    pub auto_mcp_config: bool,
    /// When true, "Ask AI" context actions default to opening an interactive AI Terminal Tab.
    #[serde(default)]
    pub prefer_terminal_tab: bool,
    /// Optional per-cluster/agent session IDs used for `--resume` / `--session` continuity.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub session_resume_ids: BTreeMap<String, String>,
}

impl Default for AiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: AiProviderKind::AcpCli,
            acp_agent_id: None,
            endpoint_url: None,
            model: None,
            keychain_api_key_ref: None,
            redact_secrets: true,
            require_diff_approval: true,
            allowed_namespaces: Vec::new(),
            allow_insecure_http: false,
            use_ro_proxy: true,
            auto_mcp_config: true,
            prefer_terminal_tab: false,
            session_resume_ids: BTreeMap::new(),
        }
    }
}

fn default_mcp_bind_address() -> String {
    "127.0.0.1".to_owned()
}

const fn default_mcp_port() -> u16 {
    3847
}

/// Opt-in localhost-only read-only MCP server settings (`F-15.3`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_mcp_bind_address")]
    pub bind_address: String,
    #[serde(default = "default_mcp_port")]
    pub port: u16,
    #[serde(default = "default_true")]
    pub read_only: bool,
    #[serde(default)]
    pub allowed_clusters: Vec<ClusterId>,
    #[serde(default)]
    pub allowed_namespaces: Vec<String>,
    #[serde(default = "default_true")]
    pub redact_secrets: bool,
    /// When `allowed_namespaces` is non-empty, cluster-scoped resources are hidden unless opted in.
    #[serde(default)]
    pub allow_cluster_scoped: bool,
    /// Optional allowlist of Kubernetes resource kinds exposed over MCP (empty = all non-denied).
    #[serde(default)]
    pub allowed_kinds: Vec<String>,
    /// Optional denylist of Kubernetes resource kinds blocked over MCP (e.g. `Secret`).
    #[serde(default)]
    pub denied_kinds: Vec<String>,
    /// Optional bearer token required on MCP HTTP requests (redacted in `Debug`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_token: Option<RedactedSecret>,
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind_address: default_mcp_bind_address(),
            port: default_mcp_port(),
            read_only: true,
            allowed_clusters: Vec::new(),
            allowed_namespaces: Vec::new(),
            redact_secrets: true,
            allow_cluster_scoped: false,
            allowed_kinds: Vec::new(),
            denied_kinds: Vec::new(),
            auth_token: None,
        }
    }
}

/// Per-cluster managed `kubectl` / `helm` binary path override (`F-08.5`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KubeBinaryOverride {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kubectl_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub helm_path: Option<String>,
}

/// Named multi-cluster workspace grouping clusters and default namespaces (`F-20.8`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterWorkspaceDef {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub cluster_ids: Vec<ClusterId>,
    #[serde(default)]
    pub default_namespaces: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color_hex: Option<String>,
}

/// Allowed time-boxed Break-Glass Prod unlock durations (`F-20.8`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakGlassDuration {
    Minutes5,
    #[default]
    Minutes15,
    Minutes30,
}

impl BreakGlassDuration {
    /// Exhaustive list of all supported Break-Glass unlock durations.
    pub const ALL: [Self; 3] = [Self::Minutes5, Self::Minutes15, Self::Minutes30];

    /// Returns the unlock duration in seconds.
    #[must_use]
    pub const fn as_secs(self) -> u64 {
        match self {
            Self::Minutes5 => 300,
            Self::Minutes15 => 900,
            Self::Minutes30 => 1_800,
        }
    }

    /// Returns the compact human-readable duration label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Minutes5 => "5m",
            Self::Minutes15 => "15m",
            Self::Minutes30 => "30m",
        }
    }
}

/// Active temporary Break-Glass unlock record for a single cluster (`F-20.8`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakGlassUnlockState {
    pub cluster_id: ClusterId,
    pub cluster_name: String,
    pub unlocked_at_epoch_ms: i64,
    pub expires_at_epoch_ms: i64,
    pub duration: BreakGlassDuration,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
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
    #[serde(default)]
    pub persona: SidebarPersona,
    #[serde(default)]
    pub custom_label_columns: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub external_links: Vec<ExternalLinkTemplate>,
    #[serde(default)]
    pub pricing: LocalPricingConfig,
    #[serde(default)]
    pub ai_config: AiConfig,
    #[serde(default)]
    pub mcp_config: McpConfig,
    #[serde(default)]
    pub tray_enabled: bool,
    #[serde(default)]
    pub kube_binary_overrides: BTreeMap<ClusterId, KubeBinaryOverride>,
    #[serde(default)]
    pub app_projects: Vec<AppProject>,
    /// Named multi-cluster workspaces (`F-20.8`).
    #[serde(default)]
    pub cluster_workspaces: Vec<ClusterWorkspaceDef>,
    #[serde(default)]
    pub update_settings: UpdateSettings,
    /// Enables auto-connecting/spawning the local User-Space Daemon (`F-19`).
    #[serde(default = "default_true")]
    pub daemon_enabled: bool,
    /// Keeps the background daemon alive after the GUI window closes so clusters,
    /// port-forwards, SSH tunnels, and local MCP persist across reopens (`F-19`).
    #[serde(default = "default_true")]
    pub daemon_keep_alive_on_close: bool,
    /// Opt-in encrypted team/org sync settings (`F-23.1`).
    #[serde(default)]
    pub team_sync: TeamSyncConfig,
    /// Opt-in self-hosted multi-tenant web console settings (`F-23.2`).
    #[serde(default)]
    pub web_server: WebServerConfig,
    /// Enabled sandboxed WASM extension IDs (`F-23.10`).
    #[serde(default)]
    pub enabled_wasm_extensions: Vec<String>,
    /// Optional custom accent swatch hex (`#RRGGBB`) overriding theme accent (`F-21.8`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_accent_hex: Option<String>,
    /// Optional active community theme ID loaded from `<config_dir>/themes/*.toml` (`F-21.8`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_custom_theme_id: Option<String>,
    /// Opt-in native sidebar vibrancy (`SystemMaterial::Sidebar`) where supported.
    #[serde(default)]
    pub sidebar_vibrancy: bool,
    /// Opt-in background OS desktop notification settings (`F-22.4`).
    #[serde(default)]
    pub desktop_notifications: DesktopNotificationSettings,
    /// Additional critical namespaces checked by admission webhook audits beyond
    /// the defaults (`kube-system`, `kube-node-lease`).
    #[serde(default)]
    pub webhook_critical_namespaces: Vec<String>,
    /// Master Air-Gapped switch: strictly disables all non-cluster outbound network calls
    /// (remote OCI registry pulls, update checks, cloud discovery, Helm repo fetches, external cloud AI).
    #[serde(default)]
    pub air_gapped: bool,
    /// Configured signed WASM extension catalog sources (`P2-1`, empty by default — zero network calls).
    #[serde(default)]
    pub wasm_catalog_sources: Vec<WasmCatalogSource>,
    /// User-pinned trusted WASM publisher Minisign public keys (`P2-1`, public keys only).
    #[serde(default)]
    pub trusted_wasm_publishers: Vec<TrustedWasmPublisherKey>,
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
            persona: SidebarPersona::Operator,
            custom_label_columns: BTreeMap::new(),
            external_links: Vec::new(),
            pricing: LocalPricingConfig::default(),
            ai_config: AiConfig::default(),
            mcp_config: McpConfig::default(),
            tray_enabled: false,
            kube_binary_overrides: BTreeMap::new(),
            app_projects: Vec::new(),
            cluster_workspaces: Vec::new(),
            update_settings: UpdateSettings::default(),
            daemon_enabled: true,
            daemon_keep_alive_on_close: true,
            team_sync: TeamSyncConfig::default(),
            web_server: WebServerConfig::default(),
            enabled_wasm_extensions: Vec::new(),
            custom_accent_hex: None,
            active_custom_theme_id: None,
            sidebar_vibrancy: false,
            desktop_notifications: DesktopNotificationSettings::default(),
            webhook_critical_namespaces: Vec::new(),
            air_gapped: false,
            wasm_catalog_sources: Vec::new(),
            trusted_wasm_publishers: Vec::new(),
        }
    }
}

impl AppConfig {
    /// Returns `true` if a cluster/context name contains a production environment token
    /// (`prod`, `production`, `prd`, or `live`) delimited by `-`, `_`, `.`, `/`, `:`, or whitespace.
    #[must_use]
    pub fn is_production_cluster_name(name: &str) -> bool {
        name.split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|tok| !tok.is_empty())
            .any(|tok| {
                tok.eq_ignore_ascii_case("prod")
                    || tok.eq_ignore_ascii_case("production")
                    || tok.eq_ignore_ascii_case("prd")
                    || tok.eq_ignore_ascii_case("live")
            })
    }

    /// Returns a mutable reference to `cluster_overrides[cluster_id]`, initializing any missing
    /// entry with `environment = Production` and `read_only = true` whenever `cluster_id` matches
    /// [`Self::is_production_cluster_name`].
    pub fn cluster_override_or_inferred_mut(
        &mut self,
        cluster_id: &ClusterId,
    ) -> &mut ClusterUserSettings {
        self.cluster_overrides
            .entry(cluster_id.clone())
            .or_insert_with(|| {
                if Self::is_production_cluster_name(cluster_id.as_str()) {
                    ClusterUserSettings {
                        environment: ClusterEnvironment::Production,
                        read_only: true,
                        ..ClusterUserSettings::default()
                    }
                } else {
                    ClusterUserSettings::default()
                }
            })
    }

    /// Clamps `ui_font_scale` into the supported `0.9..=1.3` range.
    #[must_use]
    pub fn clamped_font_scale(&self) -> f32 {
        self.ui_font_scale.clamp(0.9, 1.3)
    }

    /// Returns `true` if mutations are blocked globally, explicitly locked read-only for
    /// `cluster_id`, or auto-locked read-only because `cluster_id` is an unconfigured
    /// production-like cluster name.
    #[must_use]
    pub fn is_cluster_read_only(&self, cluster_id: &ClusterId) -> bool {
        if self.global_read_only {
            return true;
        }
        if let Some(ov) = self.cluster_overrides.get(cluster_id) {
            ov.read_only
        } else {
            Self::is_production_cluster_name(cluster_id.as_str())
        }
    }

    /// Returns `true` if `cluster_id` is tagged as `Production` or has no explicit override
    /// and its name matches [`Self::is_production_cluster_name`].
    #[must_use]
    pub fn is_cluster_production(&self, cluster_id: &ClusterId) -> bool {
        if let Some(ov) = self.cluster_overrides.get(cluster_id) {
            ov.environment == ClusterEnvironment::Production
        } else {
            Self::is_production_cluster_name(cluster_id.as_str())
        }
    }
}

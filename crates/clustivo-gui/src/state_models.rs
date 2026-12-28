//! Modular Round 1 GUI state models and pure UI helpers re-exported by [`crate::state`].
//!
//! Compiles identically with and without the `rune-ui` feature.

use std::collections::{BTreeMap, BTreeSet};

use clustivo_types::{
    BreakGlassDuration, ClusterId, ContainerFileContent, ContainerFileEntry, DrainOptions,
    DrainReport, ExternalLinkTemplate, GlobalSearchHit, JsonPathQueryResult, Language,
    NamespaceScope, NodeTaintSpec, ObjectKey, PodContainerResizeSpec, PodResizePreview,
    PodResizeStatus, ResourceCategory, ResourceKindRef, ResourceRecord, SidebarPersona,
    SweepAllResult, TrafficInterceptLaunchPreview, TrafficInterceptMode, TrafficInterceptTool,
};

use crate::state::{ActiveView, InspectorTab};

/// RBAC capability checked against [`clustivo_types::RbacEffectiveSummary`] (`F-13.3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RbacPerm {
    ExecPods,
    PortForward,
    ReadSecrets,
    MutateWorkloads,
}

/// Multi-tab workspace entry rendered in the shell `TabStrip` (`F-02.1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceTab {
    pub id: String,
    pub title: String,
    pub view: ActiveView,
    pub kind: ResourceKindRef,
    pub cluster_id: Option<ClusterId>,
}

/// Single editable key row inside the in-place Secret Editor (`F-05.3`, `BUG-P1-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretEditRow {
    pub key: String,
    pub value: String,
    pub base64_mode: bool,
    pub deleted: bool,
    pub original_value: String,
    /// `true` when the key contains non-UTF-8 binary bytes and must remain in Base64 mode.
    pub is_binary: bool,
    /// Raw Base64 payload received from `CoreEvent::SecretRevealed` (never UTF-8 coerced).
    pub raw_base64: String,
    /// Original Base64 payload for diff-only change detection so untouched binary keys stay intact.
    pub original_base64: String,
}

impl SecretEditRow {
    /// Returns `true` when this row was edited relative to the originally revealed Secret data.
    #[must_use]
    pub fn is_modified(&self) -> bool {
        if self.deleted {
            return true;
        }
        if self.is_binary || self.base64_mode {
            if self.original_base64.is_empty() && self.original_value.is_empty() {
                !self.value.is_empty()
            } else {
                self.value != self.original_base64
            }
        } else if self.original_value.is_empty() && self.original_base64.is_empty() {
            !self.value.is_empty()
        } else {
            self.value != self.original_value
        }
    }
}

/// Collapsible sidebar section identifiers (`sidebar-ux-redesign.md` §4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidebarSectionId {
    Pinned,
    K8sWorkloads,
    K8sNetworking,
    K8sGatewayApi,
    K8sCluster,
    K8sConfig,
    K8sStorage,
    K8sRbac,
    K8sDra,
    K8sCrds,
    EcosystemAddons,
    EcoDeviceResources,
    EcoArgoCd,
    EcoFluxCd,
    EcoExternalSecrets,
    EcoCnpg,
    EcoOpenEverest,
    EcoCrossplane,
    DomainObserve,
    DomainDelivery,
    DomainSecurity,
    DomainCapacity,
    DomainPlatform,
}

impl SidebarSectionId {
    /// Returns the default expanded state for a given [`SidebarPersona`].
    #[must_use]
    pub const fn default_expanded(self, persona: SidebarPersona) -> bool {
        matches!(
            (self, persona),
            (
                Self::Pinned
                    | Self::K8sWorkloads
                    | Self::K8sNetworking
                    | Self::K8sCluster
                    | Self::EcosystemAddons,
                _
            ) | (
                Self::K8sConfig | Self::DomainDelivery,
                SidebarPersona::Developer
            )
        )
    }

    /// Stable Rune element key for deterministic tests & accessibility.
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::Pinned => "sidebar-section-pinned",
            Self::K8sWorkloads => "sidebar-section-workloads",
            Self::K8sNetworking => "sidebar-section-networking",
            Self::K8sGatewayApi => "sidebar-section-gateway-api",
            Self::K8sCluster => "sidebar-section-cluster",
            Self::K8sConfig => "sidebar-section-config",
            Self::K8sStorage => "sidebar-section-storage",
            Self::K8sRbac => "sidebar-section-rbac",
            Self::K8sDra => "sidebar-section-dra",
            Self::K8sCrds => "sidebar-crds-header",
            Self::EcosystemAddons => "sidebar-section-addons",
            Self::EcoDeviceResources => "sidebar-section-device-resources",
            Self::EcoArgoCd => "sidebar-section-argocd",
            Self::EcoFluxCd => "sidebar-section-fluxcd",
            Self::EcoExternalSecrets => "sidebar-section-external-secrets",
            Self::EcoCnpg => "sidebar-section-cnpg",
            Self::EcoOpenEverest => "sidebar-section-openeverest",
            Self::EcoCrossplane => "sidebar-section-crossplane",
            Self::DomainObserve => "sidebar-section-observe",
            Self::DomainDelivery => "sidebar-section-delivery",
            Self::DomainSecurity => "sidebar-section-security",
            Self::DomainCapacity => "sidebar-section-capacity",
            Self::DomainPlatform => "sidebar-section-platform",
        }
    }

    /// Stable string slug used by `ToggleSidebarDomain(String)` and persisted workspace overrides.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Pinned => "pinned",
            Self::K8sWorkloads => "k8s_workloads",
            Self::K8sNetworking => "k8s_networking",
            Self::K8sGatewayApi => "k8s_gateway_api",
            Self::K8sCluster => "k8s_cluster",
            Self::K8sConfig => "k8s_config",
            Self::K8sStorage => "k8s_storage",
            Self::K8sRbac => "k8s_rbac",
            Self::K8sDra => "k8s_dra",
            Self::K8sCrds => "k8s_crds",
            Self::EcosystemAddons => "eco_addons",
            Self::EcoDeviceResources => "eco_device_resources",
            Self::EcoArgoCd => "eco_argocd",
            Self::EcoFluxCd => "eco_fluxcd",
            Self::EcoExternalSecrets => "eco_external_secrets",
            Self::EcoCnpg => "eco_cnpg",
            Self::EcoOpenEverest => "eco_openeverest",
            Self::EcoCrossplane => "eco_crossplane",
            Self::DomainObserve => "domain_observe",
            Self::DomainDelivery => "domain_delivery",
            Self::DomainSecurity => "domain_security",
            Self::DomainCapacity => "domain_capacity",
            Self::DomainPlatform => "domain_platform",
        }
    }

    /// Parses a persisted slug back into a [`SidebarSectionId`].
    #[must_use]
    pub fn from_slug(slug: &str) -> Option<Self> {
        Some(match slug {
            "pinned" => Self::Pinned,
            "k8s_workloads" => Self::K8sWorkloads,
            "k8s_networking" => Self::K8sNetworking,
            "k8s_gateway_api" => Self::K8sGatewayApi,
            "k8s_cluster" => Self::K8sCluster,
            "k8s_config" => Self::K8sConfig,
            "k8s_storage" => Self::K8sStorage,
            "k8s_rbac" => Self::K8sRbac,
            "k8s_dra" => Self::K8sDra,
            "k8s_crds" => Self::K8sCrds,
            "eco_addons" => Self::EcosystemAddons,
            "eco_device_resources" => Self::EcoDeviceResources,
            "eco_argocd" => Self::EcoArgoCd,
            "eco_fluxcd" => Self::EcoFluxCd,
            "eco_external_secrets" => Self::EcoExternalSecrets,
            "eco_cnpg" => Self::EcoCnpg,
            "eco_openeverest" => Self::EcoOpenEverest,
            "eco_crossplane" => Self::EcoCrossplane,
            "domain_observe" => Self::DomainObserve,
            "domain_delivery" => Self::DomainDelivery,
            "domain_security" => Self::DomainSecurity,
            "domain_capacity" => Self::DomainCapacity,
            "domain_platform" => Self::DomainPlatform,
            _ => return None,
        })
    }

    /// Maps a core [`ResourceCategory`] to its [`SidebarSectionId`].
    #[must_use]
    pub const fn from_category(cat: ResourceCategory) -> Self {
        match cat {
            ResourceCategory::Workloads => Self::K8sWorkloads,
            ResourceCategory::Networking => Self::K8sNetworking,
            ResourceCategory::Cluster => Self::K8sCluster,
            ResourceCategory::Config => Self::K8sConfig,
            ResourceCategory::Storage => Self::K8sStorage,
            ResourceCategory::Rbac => Self::K8sRbac,
            ResourceCategory::Dra => Self::K8sDra,
            ResourceCategory::Custom => Self::K8sCrds,
        }
    }
}

/// User-pinned sidebar shortcut (view or concrete K8s/CRD resource kind).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidebarPinnedItem {
    View {
        slug: String,
    },
    ResourceKind {
        canonical_key: String,
        label: String,
    },
}

impl SidebarPinnedItem {
    /// Canonical string identifier stored in `PersistedUiWorkspaceState::pinned_sidebar_items`.
    #[must_use]
    pub fn pin_id(&self) -> String {
        match self {
            Self::View { slug } => format!("view:{slug}"),
            Self::ResourceKind { canonical_key, .. } => format!("kind:{canonical_key}"),
        }
    }
}

/// Presentation mode for the Resource Inspector (`inspector-and-logs-ux-redesign.md` §2.4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum InspectorPresentationMode {
    #[default]
    SideDrawer,
    WideModal,
}

/// Consolidated sub-modes inside the `YAML` Inspector tab (`inspector-and-logs-ux-redesign.md` §2.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum InspectorYamlSubMode {
    #[default]
    Manifest,
    Form,
    Diff,
    Blame,
}

/// Presentation mode for the Pod / Workload Log Viewer (`inspector-and-logs-ux-redesign.md` §3.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum LogsPresentationMode {
    #[default]
    Docked,
    Modal,
}

/// Quick height presets for the Bottom Dock (`inspector-and-logs-ux-redesign.md` §3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BottomDockPreset {
    Small,
    Medium,
    Large,
    Maximized,
}

/// Container option extracted from a Pod spec for the Logs toolbar selector (`§3.4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogContainerOption {
    pub name: String,
    pub is_init: bool,
    pub is_sidecar: bool,
}

/// Opt-in container file browser state inside Inspector (`F-05.7`).
#[derive(Clone, Debug, Default)]
pub struct ContainerFileBrowserState {
    pub container: String,
    pub path: String,
    pub entries: Vec<ContainerFileEntry>,
    pub preview: Option<ContainerFileContent>,
    pub loading: bool,
}

/// Exhaustive `:all` cross-kind sweep state (`F-03.6`).
#[derive(Clone, Debug, Default)]
pub struct SweepAllState {
    pub active: bool,
    pub exclude_kinds: Vec<String>,
    pub since_seconds: Option<i64>,
    pub result: Option<SweepAllResult>,
}

/// Ad-hoc RFC 9535 JSONPath query bar state (`F-03.7`).
#[derive(Clone, Debug, Default)]
pub struct JsonPathBarState {
    pub open: bool,
    pub expression: String,
    pub result: Option<JsonPathQueryResult>,
    pub error: Option<String>,
}

/// Node Drain dialog configuration & PDB risk preview state (`F-04.6`, `F-14.3`).
#[derive(Clone, Debug)]
pub struct DrainDialogState {
    pub open: bool,
    pub ignore_daemonsets: bool,
    pub delete_emptydir_data: bool,
    pub grace_period_seconds: Option<i64>,
    pub preview_report: Option<DrainReport>,
}

impl Default for DrainDialogState {
    fn default() -> Self {
        Self {
            open: false,
            ignore_daemonsets: true,
            delete_emptydir_data: false,
            grace_period_seconds: Some(30),
            preview_report: None,
        }
    }
}

impl DrainDialogState {
    #[must_use]
    pub fn to_options(&self, dry_run: bool) -> DrainOptions {
        DrainOptions {
            grace_period_seconds: self.grace_period_seconds,
            ignore_daemonsets: self.ignore_daemonsets,
            delete_emptydir_data: self.delete_emptydir_data,
            cordon_first: true,
            dry_run,
        }
    }
}

/// Parsed SSO / device-code hint extracted from a `SignInNeeded(detail)` stderr banner (`F-01.8`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignInHint {
    pub detail: String,
    pub url: Option<String>,
    pub device_code: Option<String>,
}

/// Extracts any `https://` sign-in URL and device code (e.g. `ABCD-1234` or `WXYZ-9876`)
/// from an exec-plugin `SignInNeeded` stderr string (`F-01.8`).
#[must_use]
pub fn parse_sign_in_hint(detail: &str) -> SignInHint {
    let url = detail.split_whitespace().find_map(|tok| {
        let clean =
            tok.trim_matches(|c: char| matches!(c, '"' | '\'' | '(' | ')' | ',' | '.' | ';'));
        if clean.starts_with("https://") || clean.starts_with("http://") {
            Some(clean.to_owned())
        } else {
            None
        }
    });

    // Look for standard OIDC/AWS SSO device codes like `ABCD-EFGH` or `1234-5678`
    let device_code = detail.split_whitespace().find_map(|tok| {
        let clean = tok.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-');
        if let Some((left, right)) = clean.split_once('-')
            && (3..=5).contains(&left.len())
            && (3..=5).contains(&right.len())
            && left
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
            && right
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
            && (left.chars().any(|c| c.is_ascii_uppercase())
                || right.chars().any(|c| c.is_ascii_uppercase()))
        {
            Some(clean.to_owned())
        } else {
            None
        }
    });

    SignInHint {
        detail: detail.to_owned(),
        url,
        device_code,
    }
}

/// Extracts container options (regular, native sidecar, and init containers) from a Pod's
/// `raw_json` or `summary_json` for the Logs container picker (`inspector-and-logs-ux-redesign.md`).
#[must_use]
pub fn extract_pod_log_containers(
    record: Option<&ResourceRecord>,
    raw_json: Option<&serde_json::Value>,
) -> Vec<LogContainerOption> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();

    for source in [raw_json, record.and_then(|r| r.summary_json.as_deref())]
        .into_iter()
        .flatten()
    {
        if let Some(arr) = source
            .get("spec")
            .and_then(|s| s.get("containers"))
            .and_then(|v| v.as_array())
        {
            for c in arr {
                if let Some(name) = c.get("name").and_then(|n| n.as_str()).map(str::trim)
                    && !name.is_empty()
                    && seen.insert(name.to_owned())
                {
                    out.push(LogContainerOption {
                        name: name.to_owned(),
                        is_init: false,
                        is_sidecar: false,
                    });
                }
            }
        }
        if let Some(arr) = source
            .get("spec")
            .and_then(|s| s.get("initContainers"))
            .and_then(|v| v.as_array())
        {
            for c in arr {
                if let Some(name) = c.get("name").and_then(|n| n.as_str()).map(str::trim)
                    && !name.is_empty()
                    && seen.insert(name.to_owned())
                {
                    let is_sidecar = c
                        .get("restartPolicy")
                        .and_then(|v| v.as_str())
                        .is_some_and(|p| p.eq_ignore_ascii_case("Always"));
                    out.push(LogContainerOption {
                        name: name.to_owned(),
                        is_init: !is_sidecar,
                        is_sidecar,
                    });
                }
            }
        }
    }

    if out.is_empty() {
        for name in extract_pod_containers(record, raw_json) {
            if seen.insert(name.clone()) {
                out.push(LogContainerOption {
                    name,
                    is_init: false,
                    is_sidecar: false,
                });
            }
        }
    }
    out
}

/// Extracts all in-place resizable containers (regular containers + native sidecars with
/// `restartPolicy: Always`) together with their live `requests`/`limits` (`BUG-13`).
#[must_use]
pub fn extract_pod_resizable_containers(
    record: Option<&ResourceRecord>,
    raw_json: Option<&serde_json::Value>,
) -> Vec<PodContainerResizeSpec> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();

    let parse_container = |c: &serde_json::Value| -> Option<PodContainerResizeSpec> {
        let name = c.get("name")?.as_str()?.trim();
        if name.is_empty() {
            return None;
        }
        let get_res = |section: &str, key: &str| -> Option<String> {
            c.get("resources")?
                .get(section)?
                .get(key)?
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
        };
        Some(PodContainerResizeSpec {
            container_name: name.to_owned(),
            cpu_request: get_res("requests", "cpu"),
            cpu_limit: get_res("limits", "cpu"),
            memory_request: get_res("requests", "memory"),
            memory_limit: get_res("limits", "memory"),
            ..Default::default()
        })
    };

    for source in [raw_json, record.and_then(|r| r.summary_json.as_deref())]
        .into_iter()
        .flatten()
    {
        if let Some(arr) = source
            .get("spec")
            .and_then(|s| s.get("containers"))
            .and_then(|v| v.as_array())
        {
            for c in arr {
                if let Some(spec) = parse_container(c)
                    && seen.insert(spec.container_name.clone())
                {
                    out.push(spec);
                }
            }
        }
        if let Some(arr) = source
            .get("spec")
            .and_then(|s| s.get("initContainers"))
            .and_then(|v| v.as_array())
        {
            for c in arr {
                let is_sidecar = c
                    .get("restartPolicy")
                    .and_then(|v| v.as_str())
                    .is_some_and(|p| p.eq_ignore_ascii_case("Always"));
                if is_sidecar
                    && let Some(spec) = parse_container(c)
                    && seen.insert(spec.container_name.clone())
                {
                    out.push(spec);
                }
            }
        }
    }

    if out.is_empty() {
        for name in extract_pod_containers(record, raw_json) {
            if seen.insert(name.clone()) {
                out.push(PodContainerResizeSpec {
                    container_name: name,
                    ..Default::default()
                });
            }
        }
    }

    out
}

/// Extracts container names from a Pod's `raw_json` or `summary_json` (`spec.containers` +
/// `spec.initContainers` + `status.containerStatuses`) so Pod Exec never hardcodes `"app"`.
#[must_use]
pub fn extract_pod_containers(
    record: Option<&ResourceRecord>,
    raw_json: Option<&serde_json::Value>,
) -> Vec<String> {
    let mut names = Vec::new();
    let mut seen = BTreeSet::new();

    let mut push_name = |name: &str| {
        let trimmed = name.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_owned()) {
            names.push(trimmed.to_owned());
        }
    };

    for source in [raw_json, record.and_then(|r| r.summary_json.as_deref())]
        .into_iter()
        .flatten()
    {
        for field in ["containers", "initContainers", "ephemeralContainers"] {
            if let Some(arr) = source
                .get("spec")
                .and_then(|s| s.get(field))
                .and_then(|v| v.as_array())
            {
                for c in arr {
                    if let Some(name) = c.get("name").and_then(|n| n.as_str()) {
                        push_name(name);
                    }
                }
            }
        }
        for field in ["containerStatuses", "initContainerStatuses"] {
            if let Some(arr) = source
                .get("status")
                .and_then(|s| s.get(field))
                .and_then(|v| v.as_array())
            {
                for c in arr {
                    if let Some(name) = c.get("name").and_then(|n| n.as_str()) {
                        push_name(name);
                    }
                }
            }
        }
    }

    if let Some(rec) = record
        && let Some(csv) = rec
            .extra_columns
            .get("containers")
            .or_else(|| rec.extra_columns.get("container"))
    {
        for part in csv.split(',') {
            push_name(part);
        }
    }

    names
}

/// Percent-encodes a single URL query/path component according to RFC 3986 unreserved characters
/// so cluster/namespace/pod/container names containing spaces or delimiters stay valid (`F-07.4`).
fn percent_encode_url_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Trivy scan output mode selectable in Security Center (`T4-03`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TrivyScanMode {
    #[default]
    CveOnly,
    SbomOnly,
    Both,
}

impl TrivyScanMode {
    pub const ALL: [Self; 3] = [Self::CveOnly, Self::SbomOnly, Self::Both];

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::CveOnly => "CVE",
            Self::SbomOnly => "SBOM",
            Self::Both => "CVE + SBOM",
        }
    }
}

/// PromQL query execution mode (`T4-32`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum PromQlWindowMode {
    Instant,
    #[default]
    Range,
}

/// Deferred action blocked by unsaved YAML edits pending user confirmation (`T4-20`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirtyYamlGuardAction {
    CloseInspector,
    SwitchKey {
        key: Box<ObjectKey>,
        tab: InspectorTab,
    },
    ToggleManagedFields,
}

/// Cross-Cluster Global Search modal (`:find`, `Cmd/Ctrl+Shift+F`, `F-20.8`).
#[derive(Clone, Debug, Default)]
pub struct GlobalSearchModalState {
    pub open: bool,
    pub query: String,
    pub results: Vec<GlobalSearchHit>,
    pub loading: bool,
    pub selected_idx: usize,
}

/// Break-Glass temporary Production unlock dialog state (`F-20.8`).
#[derive(Clone, Debug, Default)]
pub struct BreakGlassModalState {
    pub open: bool,
    pub cluster_id: Option<ClusterId>,
    pub cluster_name: String,
    pub confirmation_input: String,
    pub duration: BreakGlassDuration,
    pub reason: String,
    pub error: Option<String>,
}

/// In-Place Pod Vertical Resize dry-run & apply modal state (`F-20.5`, `BUG-13`).
#[derive(Clone, Debug, Default)]
pub struct PodResizeModalState {
    pub open: bool,
    pub key: Option<ObjectKey>,
    /// All resizable containers on the target Pod with their live current requests/limits.
    pub available_containers: Vec<PodContainerResizeSpec>,
    /// Active container index into `available_containers`.
    pub selected_container_idx: usize,
    pub container_resizes: Vec<PodContainerResizeSpec>,
    pub preview: Option<PodResizePreview>,
    pub status: Option<PodResizeStatus>,
    pub confirmation_input: String,
    pub loading: bool,
}

/// Staging Traffic Intercept launcher modal state (`F-23.6`, `BUG-P5-18`, `BUG-P5-19`).
#[derive(Clone, Debug)]
pub struct TrafficInterceptModalState {
    pub open: bool,
    pub target: Option<ObjectKey>,
    pub tool: TrafficInterceptTool,
    pub mode: TrafficInterceptMode,
    pub container: String,
    pub local_port: String,
    pub remote_port: String,
    pub header_filter: String,
    pub path_filter: String,
    pub bpf_filter: String,
    pub local_command: String,
    pub queue_split: String,
    pub exclude_env_vars: String,
    pub pcap_output_filename: String,
    pub confirmation_input: String,
    pub validation_error: Option<String>,
    pub preview: Option<TrafficInterceptLaunchPreview>,
}

impl Default for TrafficInterceptModalState {
    fn default() -> Self {
        Self {
            open: false,
            target: None,
            tool: TrafficInterceptTool::MirrorD,
            mode: TrafficInterceptMode::Mirror,
            container: String::new(),
            local_port: "8080".to_owned(),
            remote_port: "8080".to_owned(),
            header_filter: String::new(),
            path_filter: String::new(),
            bpf_filter: String::new(),
            local_command: String::new(),
            queue_split: String::new(),
            exclude_env_vars: String::new(),
            pcap_output_filename: String::new(),
            confirmation_input: String::new(),
            validation_error: None,
            preview: None,
        }
    }
}

/// Formats an epoch millisecond timestamp as `"HH:MM:SS UTC"` for PromQL / Log cursors (`T4-32`).
#[must_use]
pub fn format_utc_hms(epoch_ms: i64) -> String {
    let total_secs = epoch_ms.max(0) as u64 / 1_000;
    let secs_of_day = (total_secs % 86_400) as u32;
    let h = secs_of_day / 3_600;
    let m = (secs_of_day % 3_600) / 60;
    let s = secs_of_day % 60;
    format!("{h:02}:{m:02}:{s:02} UTC")
}

/// RFC 4180 CSV cell encoder neutralizing spreadsheet formula injection (`T4-45`, `BUG-14`).
#[must_use]
pub fn csv_escape_cell(raw: &str) -> String {
    let neutralized = if raw.starts_with(['=', '+', '-', '@', '\t', '\r'])
        || raw.trim_start().starts_with(['=', '+', '-', '@'])
    {
        format!("'{raw}")
    } else {
        raw.to_owned()
    };
    if neutralized.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", neutralized.replace('"', "\"\""))
    } else {
        neutralized
    }
}

/// Exports a [`JsonPathQueryResult`] to RFC 4180 CSV with formula-injection neutralization (`T4-45`).
#[must_use]
pub fn export_jsonpath_csv_safe(result: &JsonPathQueryResult) -> String {
    let mut out = String::from("cluster,namespace,kind,name,value\n");
    for row in &result.rows {
        let joined = row.values.join(" | ");
        let cells = [
            csv_escape_cell(&row.key.cluster_id.0),
            csv_escape_cell(row.key.namespace.as_deref().unwrap_or("")),
            csv_escape_cell(&row.key.kind.kind),
            csv_escape_cell(&row.key.name),
            csv_escape_cell(&joined),
        ];
        out.push_str(&cells.join(","));
        out.push('\n');
    }
    out
}

/// Derives the logical `{workload}` name for a Kubernetes resource by inspecting
/// `metadata.ownerReferences` (stripping a ReplicaSet template-hash suffix when applicable)
/// and falling back to `key.name` (`T4-26`).
#[must_use]
pub fn derive_workload_name_from_raw_json(
    key: &ObjectKey,
    raw_json: Option<&serde_json::Value>,
) -> String {
    if let Some(owners) = raw_json
        .and_then(|v| v.pointer("/metadata/ownerReferences"))
        .and_then(|v| v.as_array())
        && let Some(owner) = owners.first()
        && let Some(owner_name) = owner.get("name").and_then(|v| v.as_str())
        && !owner_name.is_empty()
    {
        let owner_kind = owner.get("kind").and_then(|v| v.as_str()).unwrap_or("");
        if owner_kind == "ReplicaSet"
            && let Some((prefix, hash)) = owner_name.rsplit_once('-')
            && !prefix.is_empty()
            && (6..=12).contains(&hash.len())
            && hash.chars().all(|c| c.is_ascii_alphanumeric())
        {
            return prefix.to_owned();
        }
        return owner_name.to_owned();
    }
    key.name.clone()
}

/// Expands an [`ExternalLinkTemplate`] with explicit workload, container, and time window (`T4-26`),
/// URL-encoding every substituted placeholder value.
#[must_use]
pub fn expand_external_link_template_full(
    tpl: &ExternalLinkTemplate,
    key: &ObjectKey,
    workload: Option<&str>,
    container: Option<&str>,
    from: Option<&str>,
    to: Option<&str>,
) -> String {
    let ns = key.namespace.as_deref().unwrap_or("default");
    let workload_val = workload.unwrap_or(&key.name);
    let container_val = container.unwrap_or(&key.name);
    let from_val = from.unwrap_or("now-1h");
    let to_val = to.unwrap_or("now");
    tpl.url_template
        .replace(
            "{cluster}",
            &percent_encode_url_component(&key.cluster_id.0),
        )
        .replace("{namespace}", &percent_encode_url_component(ns))
        .replace("{pod}", &percent_encode_url_component(&key.name))
        .replace("{workload}", &percent_encode_url_component(workload_val))
        .replace("{container}", &percent_encode_url_component(container_val))
        .replace("{from}", &percent_encode_url_component(from_val))
        .replace("{to}", &percent_encode_url_component(to_val))
}

/// Expands an [`ExternalLinkTemplate`] with optional container and explicit time window (`F-07.4`),
/// URL-encoding every substituted placeholder value.
#[must_use]
pub fn expand_external_link_template_with_context(
    tpl: &ExternalLinkTemplate,
    key: &ObjectKey,
    container: Option<&str>,
    from: Option<&str>,
    to: Option<&str>,
) -> String {
    expand_external_link_template_full(tpl, key, None, container, from, to)
}

/// Expands an [`ExternalLinkTemplate`] for a specific Kubernetes resource (`F-07.4`).
#[must_use]
pub fn expand_external_link_template(tpl: &ExternalLinkTemplate, key: &ObjectKey) -> String {
    expand_external_link_template_with_context(tpl, key, None, None, None)
}

/// Splits a Property Filter DSL query into removable display tokens (`F-03.2`).
#[must_use]
pub fn tokenize_filter_chips(query: &str) -> Vec<String> {
    let mut chips = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let tokens: Vec<&str> = query.split_whitespace().collect();
    let mut i = 0usize;

    while i < tokens.len() {
        let tok = tokens[i];
        if tok.eq_ignore_ascii_case("AND") || tok.eq_ignore_ascii_case("OR") {
            if !cur.is_empty() {
                chips.push(std::mem::take(&mut cur));
            }
            i += 1;
            continue;
        }
        // Group `col op value` triplets (e.g. `status = Running`) into a single chip
        if cur.is_empty()
            && !in_quotes
            && i + 2 < tokens.len()
            && matches!(
                tokens[i + 1],
                "=" | "!=" | ":" | "!:" | ">" | ">=" | "<" | "<=" | "~"
            )
        {
            chips.push(format!("{} {} {}", tok, tokens[i + 1], tokens[i + 2]));
            i += 3;
            continue;
        }

        if tok.contains('"') {
            in_quotes = !in_quotes;
        }
        if !cur.is_empty() {
            cur.push(' ');
        }
        cur.push_str(tok);
        if !in_quotes {
            chips.push(std::mem::take(&mut cur));
        }
        i += 1;
    }
    if !cur.is_empty() {
        chips.push(cur);
    }
    chips
}

/// Removes the chip at `index` from a Property Filter DSL query string.
#[must_use]
pub fn remove_filter_chip(query: &str, remove_idx: usize) -> String {
    let mut chips = tokenize_filter_chips(query);
    if remove_idx < chips.len() {
        chips.remove(remove_idx);
    }
    chips.join(" ")
}

/// Derives the top-level domain bucket for a CRD `apiGroup` (`F-05.5`), e.g.
/// `apps.cert-manager.io` -> `cert-manager.io`, `argoproj.io` -> `argoproj.io`.
#[must_use]
pub fn crd_domain_for_group(group: &str) -> String {
    let trimmed = group.trim();
    if trimmed.is_empty() {
        return "core".to_owned();
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() >= 2 {
        format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1])
    } else {
        trimmed.to_owned()
    }
}

/// Collects deterministic dynamic CRD `additionalPrinterColumns` keys across visible rows (`F-05.5`).
/// Excludes internal helper keys like `"message"` or `"reason"` on Events.
#[must_use]
pub fn collect_dynamic_extra_columns(records: &[&ResourceRecord], max_cols: usize) -> Vec<String> {
    let mut seen = BTreeSet::new();
    for rec in records {
        for key in rec.extra_columns.keys() {
            if !key.is_empty()
                && !matches!(
                    key.as_str(),
                    "message" | "reason" | "containers" | "container"
                )
                && !seen.contains(key.as_str())
            {
                seen.insert(key.as_str());
            }
        }
    }
    seen.into_iter().take(max_cols).map(str::to_owned).collect()
}

/// Strips distro build suffixes (e.g. `v1.31.4-eks-a1b2c3` -> `v1.31.4`) for clean header badges (`F-02.1`).
#[must_use]
pub fn strip_distro_version(raw: &str) -> String {
    let trimmed = raw.trim();
    let cut = trimmed.find(['-', '+']).unwrap_or(trimmed.len());
    trimmed[..cut].to_owned()
}

/// Grouping dimension for the High-Density Pod/Node Tile Heatmap (`F-11.6`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum HeatmapGroupBy {
    #[default]
    Node,
    Namespace,
    Zone,
    Label,
}

impl HeatmapGroupBy {
    pub const ALL: [Self; 4] = [Self::Node, Self::Namespace, Self::Zone, Self::Label];

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Node => "Node",
            Self::Namespace => "Namespace",
            Self::Zone => "Zone",
            Self::Label => "Label (app)",
        }
    }

    #[must_use]
    pub fn label_for(self, lang: Language) -> &'static str {
        match self {
            Self::Node => clustivo_i18n::tr(lang, "heatmap.group.node"),
            Self::Namespace => clustivo_i18n::tr(lang, "heatmap.group.namespace"),
            Self::Zone => clustivo_i18n::tr(lang, "heatmap.group.zone"),
            Self::Label => clustivo_i18n::tr(lang, "heatmap.group.label"),
        }
    }
}

/// Color-encoding metric for the High-Density Pod/Node Tile Heatmap (`F-11.6`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum HeatmapColorBy {
    #[default]
    Status,
    CpuPct,
    MemoryPct,
    Restarts,
}

impl HeatmapColorBy {
    pub const ALL: [Self; 4] = [Self::Status, Self::CpuPct, Self::MemoryPct, Self::Restarts];

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Status => "Status",
            Self::CpuPct => "CPU %",
            Self::MemoryPct => "Memory %",
            Self::Restarts => "Restarts",
        }
    }

    #[must_use]
    pub fn label_for(self, lang: Language) -> &'static str {
        match self {
            Self::Status => clustivo_i18n::tr(lang, "heatmap.color.status"),
            Self::CpuPct => clustivo_i18n::tr(lang, "heatmap.color.cpu_pct"),
            Self::MemoryPct => clustivo_i18n::tr(lang, "heatmap.color.memory_pct"),
            Self::Restarts => clustivo_i18n::tr(lang, "heatmap.color.restarts"),
        }
    }
}

/// Sub-tab inside the Interactive PromQL Metrics Explorer (`F-10.5`, `F-10.7`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum PromQlSubTab {
    #[default]
    Explorer,
    Alerts,
    KubeletStats,
}

/// Sub-tab inside the Security Center (`F-13.5`, `F-13.6`, `F-13.7`, `P0-5`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum SecuritySubTab {
    #[default]
    Reports,
    CloudIam,
    PolicySarif,
    PodCerts,
}

/// Sub-tab inside the Kueue & JobSet GPU Queue micro-view (`P0-5`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum KueueSubTab {
    #[default]
    Workloads,
    ClusterQueues,
    LocalQueues,
    JobSets,
}

impl KueueSubTab {
    pub const ALL: [Self; 4] = [
        Self::Workloads,
        Self::ClusterQueues,
        Self::LocalQueues,
        Self::JobSets,
    ];
}

/// Sub-tab inside the Capacity & FinOps Workbench (`F-10.3`, `F-14.1`, `F-14.2`, `P2-2`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CapacitySubTab {
    #[default]
    Matrix,
    Rightsizing,
    OpenCost,
    Billing,
}

/// Sub-tab inside the Change Timeline & Config Snapshot Time-Machine (`F-11.8`, `F-11.9`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TimelineSubTab {
    #[default]
    LiveTimeline,
    Snapshots,
}

/// Sub-tab inside the Settings Workbench (`F-01.9`..`F-17.6`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum SettingsSubTab {
    #[default]
    General,
    Safety,
    Network,
    Cloud,
    Keymaps,
    Ecosystem,
    Updates,
}

impl SettingsSubTab {
    pub const ALL: [Self; 7] = [
        Self::General,
        Self::Safety,
        Self::Network,
        Self::Cloud,
        Self::Keymaps,
        Self::Ecosystem,
        Self::Updates,
    ];

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::General => "General",
            Self::Safety => "Safety & Audit",
            Self::Network => "Network & SSH",
            Self::Cloud => "Cloud Wizards",
            Self::Keymaps => "Keymaps & Links",
            Self::Ecosystem => "Plugins & MCP",
            Self::Updates => "Updates",
        }
    }

    #[must_use]
    pub fn label_for(self, lang: Language) -> &'static str {
        match self {
            Self::General => clustivo_i18n::tr(lang, "settings.tab.general"),
            Self::Safety => clustivo_i18n::tr(lang, "settings.tab.safety"),
            Self::Network => clustivo_i18n::tr(lang, "settings.tab.network"),
            Self::Cloud => clustivo_i18n::tr(lang, "settings.tab.cloud"),
            Self::Keymaps => clustivo_i18n::tr(lang, "settings.tab.keymaps"),
            Self::Ecosystem => clustivo_i18n::tr(lang, "settings.tab.ecosystem"),
            Self::Updates => clustivo_i18n::tr(lang, "settings.tab.updates"),
        }
    }
}

/// Renders a crisp pure-Rust SVG document representing the full bounds of a `TopologyGraph` (`F-11.4`).
#[must_use]
pub fn export_topology_svg(graph: &clustivo_types::TopologyGraph) -> String {
    let mut max_x = 960.0_f32;
    let mut max_y = 540.0_f32;
    for n in &graph.nodes {
        max_x = max_x.max(n.x + n.w.max(176.0) + 48.0);
        max_y = max_y.max(n.y + n.h.max(62.0) + 48.0);
    }
    for g in &graph.groups {
        max_x = max_x.max(g.x + g.w + 32.0);
        max_y = max_y.max(g.y + g.h + 32.0);
    }
    let w = max_x.ceil() as u32;
    let h = max_y.ceil() as u32;

    let esc = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    };

    let mut svg = String::with_capacity(2048);
    svg.push_str(&format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}">
<rect width="{w}" height="{h}" fill="#0d1117"/>
"##
    ));

    for g in &graph.groups {
        svg.push_str(&format!(
            r##"<rect x="{:.1}" y="{:.1}" width="{:.1}" height="{:.1}" rx="10" fill="#161b22" fill-opacity="0.7" stroke="#30363d" stroke-width="1"/>
<text x="{:.1}" y="{:.1}" fill="#8b949e" font-family="sans-serif" font-size="11" font-weight="600">{} ({})</text>
"##,
            g.x,
            g.y,
            g.w,
            g.h,
            g.x + 12.0,
            g.y + 18.0,
            esc(&g.title),
            esc(&g.kind)
        ));
    }

    let pos: std::collections::HashMap<&str, (f32, f32, f32, f32)> = graph
        .nodes
        .iter()
        .map(|n| (n.id.as_str(), (n.x, n.y, n.w.max(176.0), n.h.max(62.0))))
        .collect();

    for e in &graph.edges {
        if let (Some(&(fx, fy, fw, fh)), Some(&(tx, ty, tw, _th))) =
            (pos.get(e.from.as_str()), pos.get(e.to.as_str()))
        {
            let stroke = match e.relation {
                clustivo_types::TopologyRelationKind::Owner => "#58a6ff",
                clustivo_types::TopologyRelationKind::Route => "#3fb950",
                clustivo_types::TopologyRelationKind::Selector => "#d29922",
                clustivo_types::TopologyRelationKind::Mount => "#a371f7",
                clustivo_types::TopologyRelationKind::Rbac => "#f85149",
                clustivo_types::TopologyRelationKind::NetPol => "#39c5cf",
                clustivo_types::TopologyRelationKind::Bridged => "#f0f6fc",
            };
            svg.push_str(&format!(
                r##"<line x1="{:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="{stroke}" stroke-width="1.5" stroke-opacity="0.85"/>
"##,
                fx + fw * 0.5,
                fy + fh,
                tx + tw * 0.5,
                ty
            ));
        }
    }

    for n in &graph.nodes {
        let nw = n.w.max(176.0);
        let nh = n.h.max(62.0);
        let border = match n.health {
            clustivo_types::HealthLevel::Healthy => "#3fb950",
            clustivo_types::HealthLevel::Warning | clustivo_types::HealthLevel::Pending => {
                "#d29922"
            }
            clustivo_types::HealthLevel::Error => "#f85149",
            clustivo_types::HealthLevel::Unknown => "#6e7681",
        };
        svg.push_str(&format!(
            r##"<rect x="{:.1}" y="{:.1}" width="{:.1}" height="{:.1}" rx="8" fill="#1c2128" stroke="{border}" stroke-width="1.5"/>
<text x="{:.1}" y="{:.1}" fill="{border}" font-family="sans-serif" font-size="10" font-weight="600">{}</text>
<text x="{:.1}" y="{:.1}" fill="#e6edf3" font-family="monospace" font-size="12">{}</text>
"##,
            n.x,
            n.y,
            nw,
            nh,
            n.x + 10.0,
            n.y + 18.0,
            esc(&n.key.kind.kind),
            n.x + 10.0,
            n.y + 38.0,
            esc(&n.key.name)
        ));
    }

    svg.push_str("</svg>\n");
    svg
}

/// Escapes a string literal for PDF Type1 Helvetica text operators (`( ... ) Tj`).
fn pdf_escape_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            c if c.is_ascii() && !c.is_ascii_control() => out.push(c),
            _ => out.push('?'),
        }
    }
    out
}

/// Renders a self-contained pure-Rust vector PDF 1.4 document (`%PDF-1.4`..`%%EOF`) containing
/// the title banner, group frames, directional edges, and health-colored resource cards of a
/// [`clustivo_types::TopologyGraph`] (`F-11.4`, `XPLAT-12`).
#[must_use]
pub fn export_topology_pdf(graph: &clustivo_types::TopologyGraph) -> Vec<u8> {
    let header_h = 48.0_f32;
    let mut max_x = 960.0_f32;
    let mut max_y = 540.0_f32;
    for n in &graph.nodes {
        max_x = max_x.max(n.x + n.w.max(176.0) + 48.0);
        max_y = max_y.max(n.y + n.h.max(62.0) + 48.0);
    }
    for g in &graph.groups {
        max_x = max_x.max(g.x + g.w + 32.0);
        max_y = max_y.max(g.y + g.h + 32.0);
    }
    let page_w = max_x.ceil().clamp(612.0, 4096.0);
    let page_h = (max_y + header_h).ceil().clamp(400.0, 4096.0);
    let pdf_y = |svg_y: f32| (page_h - header_h - svg_y).max(0.0);

    let mut stream = String::with_capacity(4096);
    // Dark canvas background
    stream.push_str(&format!(
        "0.051 0.067 0.090 rg\n0 0 {page_w:.1} {page_h:.1} re f\n"
    ));

    // Title header
    let title = pdf_escape_text(&format!(
        "Clustivo Resource Topology Map ({} nodes, {} edges)",
        graph.nodes.len(),
        graph.edges.len()
    ));
    stream.push_str(&format!(
        "BT /F1 14 Tf 0.902 0.929 0.953 rg\n24.0 {:.1} Td ({title}) Tj ET\n",
        page_h - 30.0
    ));

    // Group containers
    for g in &graph.groups {
        let rect_y = (page_h - header_h - (g.y + g.h)).max(4.0);
        let label = pdf_escape_text(&format!("{} ({})", g.title, g.kind));
        stream.push_str(&format!(
            "0.086 0.106 0.133 rg 0.188 0.212 0.239 RG 1 w\n\
             {:.1} {rect_y:.1} {:.1} {:.1} re B\n\
             BT /F1 9 Tf 0.545 0.580 0.620 rg\n\
             {:.1} {:.1} Td ({label}) Tj ET\n",
            g.x,
            g.w,
            g.h,
            g.x + 10.0,
            pdf_y(g.y + 15.0)
        ));
    }

    // Node bounding map for edges
    let pos: std::collections::HashMap<&str, (f32, f32, f32, f32)> = graph
        .nodes
        .iter()
        .map(|n| (n.id.as_str(), (n.x, n.y, n.w.max(176.0), n.h.max(62.0))))
        .collect();

    // Directed edges + arrowhead wings
    for e in &graph.edges {
        let (Some(&(fx, fy, fw, fh)), Some(&(tx, ty, tw, _th))) =
            (pos.get(e.from.as_str()), pos.get(e.to.as_str()))
        else {
            continue;
        };
        let (r, g, b) = match e.relation {
            clustivo_types::TopologyRelationKind::Owner => (0.345, 0.651, 1.000),
            clustivo_types::TopologyRelationKind::Route => (0.247, 0.725, 0.314),
            clustivo_types::TopologyRelationKind::Selector => (0.824, 0.600, 0.133),
            clustivo_types::TopologyRelationKind::Mount => (0.639, 0.443, 0.969),
            clustivo_types::TopologyRelationKind::Rbac => (0.973, 0.3176, 0.286),
            clustivo_types::TopologyRelationKind::NetPol => (0.224, 0.773, 0.812),
            clustivo_types::TopologyRelationKind::Bridged => (0.941, 0.965, 0.988),
        };
        let x1 = fx + fw * 0.5;
        let y1 = pdf_y(fy + fh);
        let x2 = tx + tw * 0.5;
        let y2 = pdf_y(ty);
        let dx = x2 - x1;
        let dy = y2 - y1;
        let len = (dx * dx + dy * dy).sqrt().max(0.001);
        let ux = dx / len;
        let uy = dy / len;
        let ax = x2 - ux * 6.0 - uy * 3.0;
        let ay = y2 - uy * 6.0 + ux * 3.0;
        let bx = x2 - ux * 6.0 + uy * 3.0;
        let by = y2 - uy * 6.0 - ux * 3.0;
        stream.push_str(&format!(
            "{r:.3} {g:.3} {b:.3} RG 1.4 w\n\
             {x1:.1} {y1:.1} m {x2:.1} {y2:.1} l S\n\
             {ax:.1} {ay:.1} m {x2:.1} {y2:.1} l {bx:.1} {by:.1} l S\n"
        ));
    }

    // Resource node cards
    for n in &graph.nodes {
        let nw = n.w.max(176.0);
        let nh = n.h.max(62.0);
        let (br, bg, bb) = match n.health {
            clustivo_types::HealthLevel::Healthy => (0.247, 0.725, 0.314),
            clustivo_types::HealthLevel::Warning | clustivo_types::HealthLevel::Pending => {
                (0.824, 0.600, 0.133)
            }
            clustivo_types::HealthLevel::Error => (0.973, 0.3176, 0.286),
            clustivo_types::HealthLevel::Unknown => (0.431, 0.463, 0.506),
        };
        let rect_y = (page_h - header_h - (n.y + nh)).max(4.0);
        let kind_txt = pdf_escape_text(&n.key.kind.kind);
        let name_txt = pdf_escape_text(&n.key.name);
        stream.push_str(&format!(
            "0.110 0.129 0.157 rg {br:.3} {bg:.3} {bb:.3} RG 1.5 w\n\
             {:.1} {rect_y:.1} {nw:.1} {nh:.1} re B\n\
             BT /F1 9 Tf {br:.3} {bg:.3} {bb:.3} rg\n\
             {:.1} {:.1} Td ({kind_txt}) Tj ET\n\
             BT /F2 11 Tf 0.902 0.929 0.953 rg\n\
             {:.1} {:.1} Td ({name_txt}) Tj ET\n",
            n.x,
            n.x + 10.0,
            pdf_y(n.y + 18.0),
            n.x + 10.0,
            pdf_y(n.y + 38.0)
        ));
        if let Some(ns) = &n.key.namespace
            && !ns.is_empty()
        {
            let ns_txt = pdf_escape_text(ns);
            stream.push_str(&format!(
                "BT /F2 8 Tf 0.545 0.580 0.620 rg\n{:.1} {:.1} Td ({ns_txt}) Tj ET\n",
                n.x + 10.0,
                pdf_y(n.y + 52.0)
            ));
        }
    }

    let objects = [
        "<< /Type /Catalog /Pages 2 0 R >>".to_owned(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_owned(),
        format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {page_w:.1} {page_h:.1}] /Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents 6 0 R >>"
        ),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>".to_owned(),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_owned(),
        format!("<< /Length {} >>\nstream\n{stream}endstream", stream.len()),
    ];

    let mut pdf = Vec::with_capacity(stream.len() + 1024);
    pdf.extend_from_slice(b"%PDF-1.4\n");
    let mut offsets = Vec::with_capacity(objects.len());
    for (idx, body) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        let obj_num = idx + 1;
        pdf.extend_from_slice(format!("{obj_num} 0 obj\n{body}\nendobj\n").as_bytes());
    }

    let xref_offset = pdf.len();
    let count = objects.len() + 1;
    pdf.extend_from_slice(format!("xref\n0 {count}\n0000000000 65535 f \n").as_bytes());
    for off in offsets {
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!("trailer\n<< /Size {count} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n")
            .as_bytes(),
    );
    pdf
}

/// Rasterizes a [`clustivo_types::TopologyGraph`] into real RGBA PNG bytes (`\x89PNG\r\n\x1a\n`)
/// with group frames, directional edges + arrowheads, health-bordered node cards, and optional
/// traffic-overlay indicators (`F-11.4`, `F-11.10`).
#[cfg(feature = "rune-ui")]
pub fn export_topology_png(
    graph: &clustivo_types::TopologyGraph,
    traffic_edges: &[clustivo_types::TrafficEdgeMetric],
) -> Result<Vec<u8>, String> {
    let mut max_x = 960.0_f32;
    let mut max_y = 540.0_f32;
    for n in &graph.nodes {
        max_x = max_x.max(n.x + n.w.max(176.0) + 48.0);
        max_y = max_y.max(n.y + n.h.max(62.0) + 48.0);
    }
    for g in &graph.groups {
        max_x = max_x.max(g.x + g.w + 32.0);
        max_y = max_y.max(g.y + g.h + 32.0);
    }
    let natural_w = max_x.ceil().max(640.0);
    let natural_h = max_y.ceil().max(360.0);
    let scale = (2048.0 / natural_w).min(1536.0 / natural_h).min(1.0);
    let img_w = ((natural_w * scale).ceil() as u32).clamp(320, 2048);
    let img_h = ((natural_h * scale).ceil() as u32).clamp(200, 1536);

    let mut img = image::RgbaImage::from_pixel(img_w, img_h, image::Rgba([0x0d, 0x11, 0x17, 0xff]));

    let sx = |x: f32| (x * scale).round() as i32;
    let sy = |y: f32| (y * scale).round() as i32;

    let blend_px = |buf: &mut image::RgbaImage, x: i32, y: i32, col: [u8; 4]| {
        if x < 0 || y < 0 || x >= buf.width() as i32 || y >= buf.height() as i32 {
            return;
        }
        let p = buf.get_pixel_mut(x as u32, y as u32);
        let a = col[3] as f32 / 255.0;
        let inv = 1.0 - a;
        p.0[0] = (col[0] as f32 * a + p.0[0] as f32 * inv).round() as u8;
        p.0[1] = (col[1] as f32 * a + p.0[1] as f32 * inv).round() as u8;
        p.0[2] = (col[2] as f32 * a + p.0[2] as f32 * inv).round() as u8;
        p.0[3] = 0xff;
    };

    let fill_rect = |buf: &mut image::RgbaImage, x0: i32, y0: i32, w: i32, h: i32, col: [u8; 4]| {
        let x_start = x0.max(0);
        let y_start = y0.max(0);
        let x_end = (x0 + w).min(buf.width() as i32);
        let y_end = (y0 + h).min(buf.height() as i32);
        for y in y_start..y_end {
            for x in x_start..x_end {
                blend_px(buf, x, y, col);
            }
        }
    };

    let stroke_rect = |buf: &mut image::RgbaImage,
                       x0: i32,
                       y0: i32,
                       w: i32,
                       h: i32,
                       thickness: i32,
                       col: [u8; 4]| {
        let t = thickness.max(1);
        fill_rect(buf, x0, y0, w, t, col);
        fill_rect(buf, x0, y0 + h - t, w, t, col);
        fill_rect(buf, x0, y0, t, h, col);
        fill_rect(buf, x0 + w - t, y0, t, h, col);
    };

    let draw_line = |buf: &mut image::RgbaImage,
                     x0: f32,
                     y0: f32,
                     x1: f32,
                     y1: f32,
                     col: [u8; 4],
                     radius: i32| {
        let dx = x1 - x0;
        let dy = y1 - y0;
        let steps = dx.abs().max(dy.abs()).ceil().max(1.0) as i32;
        for i in 0..=steps {
            let t = i as f32 / steps as f32;
            let px = (x0 + dx * t).round() as i32;
            let py = (y0 + dy * t).round() as i32;
            for oy in -radius..=radius {
                for ox in -radius..=radius {
                    blend_px(buf, px + ox, py + oy, col);
                }
            }
        }
    };

    // Draw group frames with readable header labels (`T4-35`)
    for g in &graph.groups {
        let x0 = sx(g.x);
        let y0 = sy(g.y);
        let w = (g.w * scale).round().max(12.0) as i32;
        let h = (g.h * scale).round().max(12.0) as i32;
        fill_rect(&mut img, x0, y0, w, h, [0x16, 0x1b, 0x22, 0xb0]);
        stroke_rect(&mut img, x0, y0, w, h, 1, [0x30, 0x36, 0x3d, 0xff]);
        let max_chars = ((w - 14) / 6).max(1) as usize;
        draw_bitmap_text(
            &mut img,
            x0 + 7,
            y0 + 6,
            &truncate_bitmap_label(&g.title, max_chars),
            [0x8b, 0x94, 0x9e, 0xff],
        );
    }

    struct NodeRect<'a> {
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        name: &'a str,
        ns: Option<&'a str>,
    }

    let pos: std::collections::HashMap<&str, NodeRect<'_>> = graph
        .nodes
        .iter()
        .map(|n| {
            (
                n.id.as_str(),
                NodeRect {
                    x: n.x,
                    y: n.y,
                    w: n.w.max(176.0),
                    h: n.h.max(62.0),
                    name: n.key.name.as_str(),
                    ns: n.key.namespace.as_deref(),
                },
            )
        })
        .collect();

    // Draw directional edges with arrowheads (plus traffic badge pill markers when present)
    for e in &graph.edges {
        let (Some(from_r), Some(to_r)) = (pos.get(e.from.as_str()), pos.get(e.to.as_str())) else {
            continue;
        };
        let (fx, fy, fw, fh, fnm, fns) = (
            from_r.x,
            from_r.y,
            from_r.w,
            from_r.h,
            from_r.name,
            from_r.ns,
        );
        let (tx, ty, tw, tnm, tns) = (to_r.x, to_r.y, to_r.w, to_r.name, to_r.ns);
        let metric = match_traffic_edge(traffic_edges, fnm, fns, tnm, tns);
        let col = if let Some(m) = metric {
            if m.error_rate_percent >= 1.0 {
                [0xf8, 0x51, 0x49, 0xe8]
            } else {
                [0x58, 0xa6, 0xff, 0xe8]
            }
        } else {
            match e.relation {
                clustivo_types::TopologyRelationKind::Owner => [0x58, 0xa6, 0xff, 0xd8],
                clustivo_types::TopologyRelationKind::Route => [0x3f, 0xb9, 0x50, 0xd8],
                clustivo_types::TopologyRelationKind::Selector => [0xd2, 0x99, 0x22, 0xd8],
                clustivo_types::TopologyRelationKind::Mount => [0xa3, 0x71, 0xf7, 0xd8],
                clustivo_types::TopologyRelationKind::Rbac => [0xf8, 0x51, 0x49, 0xd8],
                clustivo_types::TopologyRelationKind::NetPol => [0x39, 0xc5, 0xcf, 0xd8],
                clustivo_types::TopologyRelationKind::Bridged => [0xf0, 0xf6, 0xfc, 0xd8],
            }
        };
        let p0x = (fx + fw * 0.5) * scale;
        let p0y = (fy + fh) * scale;
        let p1x = (tx + tw * 0.5) * scale;
        let p1y = ty * scale;
        let my = (p0y + p1y) * 0.5;
        draw_line(&mut img, p0x, p0y, p0x, my, col, 1);
        draw_line(&mut img, p0x, my, p1x, my, col, 1);
        draw_line(&mut img, p1x, my, p1x, p1y, col, 1);

        // Arrowhead at target
        let arrow = 6.0_f32;
        draw_line(&mut img, p1x, p1y, p1x - 4.0, p1y - arrow, col, 0);
        draw_line(&mut img, p1x, p1y, p1x + 4.0, p1y - arrow, col, 0);

        if let Some(m) = metric {
            let label = format!("{:.0}rps", m.requests_per_sec);
            let pill_w = ((label.len() as i32) * 6 + 10).max(42);
            let bx = ((p0x + p1x) * 0.5).round() as i32 - pill_w / 2;
            let by = my.round() as i32 - 8;
            let bg = if m.error_rate_percent >= 1.0 {
                [0x49, 0x16, 0x1a, 0xff]
            } else {
                [0x13, 0x26, 0x3b, 0xff]
            };
            fill_rect(&mut img, bx, by, pill_w, 15, bg);
            stroke_rect(&mut img, bx, by, pill_w, 15, 1, col);
            draw_bitmap_text(&mut img, bx + 5, by + 4, &label, [0xf0, 0xf6, 0xfc, 0xff]);
        }
    }

    // Draw node cards with health accent dot and readable bitmap text labels (`T4-35`)
    for n in &graph.nodes {
        let x0 = sx(n.x);
        let y0 = sy(n.y);
        let w = (n.w.max(176.0) * scale).round().max(24.0) as i32;
        let h = (n.h.max(62.0) * scale).round().max(16.0) as i32;
        let border = if n.in_blast_radius {
            [0xf8, 0x51, 0x49, 0xff]
        } else {
            match n.health {
                clustivo_types::HealthLevel::Healthy => [0x3f, 0xb9, 0x50, 0xff],
                clustivo_types::HealthLevel::Warning | clustivo_types::HealthLevel::Pending => {
                    [0xd2, 0x99, 0x22, 0xff]
                }
                clustivo_types::HealthLevel::Error => [0xf8, 0x51, 0x49, 0xff],
                clustivo_types::HealthLevel::Unknown => [0x6e, 0x76, 0x81, 0xff],
            }
        };
        fill_rect(&mut img, x0, y0, w, h, [0x1c, 0x21, 0x28, 0xff]);
        stroke_rect(
            &mut img,
            x0,
            y0,
            w,
            h,
            if n.in_blast_radius { 2 } else { 1 },
            border,
        );
        fill_rect(&mut img, x0 + 8, y0 + 10, 7, 7, border);
        let max_kind_chars = ((w - 28) / 6).max(1) as usize;
        draw_bitmap_text(
            &mut img,
            x0 + 20,
            y0 + 10,
            &truncate_bitmap_label(&n.key.kind.kind, max_kind_chars),
            border,
        );
        let max_name_chars = ((w - 16) / 6).max(1) as usize;
        draw_bitmap_text(
            &mut img,
            x0 + 8,
            y0 + (h / 2).max(24),
            &truncate_bitmap_label(&n.key.name, max_name_chars),
            [0xe6, 0xed, 0xf3, 0xff],
        );
        if let Some(ns) = n.key.namespace.as_deref()
            && h >= 48
        {
            draw_bitmap_text(
                &mut img,
                x0 + 8,
                y0 + h - 13,
                &truncate_bitmap_label(ns, max_name_chars),
                [0x8b, 0x94, 0x9e, 0xff],
            );
        }
    }

    let mut out = Vec::with_capacity(16 * 1024);
    let encoder = image::codecs::png::PngEncoder::new(&mut out);
    image::ImageEncoder::write_image(
        encoder,
        img.as_raw(),
        img_w,
        img_h,
        image::ExtendedColorType::Rgba8,
    )
    .map_err(|e| format!("failed to encode topology PNG: {e}"))?;
    Ok(out)
}

/// Matches a topology edge `(from_name, from_ns) -> (to_name, to_ns)` against live Hubble/Istio
/// [`clustivo_types::TrafficEdgeMetric`] samples (`F-11.10`).
#[must_use]
pub fn match_traffic_edge<'a>(
    metrics: &'a [clustivo_types::TrafficEdgeMetric],
    from_name: &str,
    from_ns: Option<&str>,
    to_name: &str,
    to_ns: Option<&str>,
) -> Option<&'a clustivo_types::TrafficEdgeMetric> {
    let workload_matches = |node_name: &str, metric_wl: &str| {
        node_name == metric_wl
            || node_name.starts_with(&format!("{metric_wl}-"))
            || metric_wl.starts_with(&format!("{node_name}-"))
            || node_name.contains(metric_wl)
    };
    let ns_matches = |node_ns: Option<&str>, metric_ns: Option<&str>| match (node_ns, metric_ns) {
        (Some(a), Some(b)) => a == b,
        _ => true,
    };
    metrics.iter().find(|m| {
        workload_matches(from_name, &m.source_workload)
            && workload_matches(to_name, &m.target_workload)
            && ns_matches(from_ns, m.source_namespace.as_deref())
            && ns_matches(to_ns, m.target_namespace.as_deref())
    })
}

/// Default Kubernetes PromQL snippets pre-seeded for the Explorer (`F-10.7`).
#[must_use]
pub fn default_promql_snippets() -> Vec<clustivo_types::SavedPromQlSnippet> {
    use clustivo_types::{MetricUnit, SavedPromQlSnippet};
    vec![
        SavedPromQlSnippet {
            id: "cpu-by-ns".to_owned(),
            name: "CPU by Namespace".to_owned(),
            category: "Compute".to_owned(),
            query: "sum(rate(container_cpu_usage_seconds_total[5m])) by (namespace)".to_owned(),
            description: "Total CPU core burn rate per namespace.".to_owned(),
            unit: MetricUnit::Millicores,
        },
        SavedPromQlSnippet {
            id: "mem-wss".to_owned(),
            name: "Memory Working Set".to_owned(),
            category: "Compute".to_owned(),
            query: "sum(container_memory_working_set_bytes) by (namespace)".to_owned(),
            description: "Active working set memory bytes per namespace.".to_owned(),
            unit: MetricUnit::Bytes,
        },
        SavedPromQlSnippet {
            id: "cfs-throttle".to_owned(),
            name: "CPU CFS Throttling %".to_owned(),
            category: "Contention".to_owned(),
            query: "100 * sum(rate(container_cpu_cfs_throttled_periods_total[5m])) by (pod) / sum(rate(container_cpu_cfs_periods_total[5m])) by (pod)".to_owned(),
            description: "Percentage of CPU periods throttled by CFS quotas.".to_owned(),
            unit: MetricUnit::Percent,
        },
        SavedPromQlSnippet {
            id: "oomkills".to_owned(),
            name: "OOMKill Events".to_owned(),
            category: "Stability".to_owned(),
            query: "sum(increase(kube_pod_container_status_terminated_reason{reason=\"OOMKilled\"}[1h])) by (namespace, pod)".to_owned(),
            description: "Containers terminated with exit code 137 in the past hour.".to_owned(),
            unit: MetricUnit::CountPerSec,
        },
        SavedPromQlSnippet {
            id: "restarts-1h".to_owned(),
            name: "Restarts (1h)".to_owned(),
            category: "Stability".to_owned(),
            query: "sum(increase(kube_pod_container_status_restarts_total[1h])) by (namespace, pod)".to_owned(),
            description: "Container restart spikes over the last hour.".to_owned(),
            unit: MetricUnit::CountPerSec,
        },
    ]
}

/// Generates a minimal PR-ready YAML strategic-merge patch for a rightsizing recommendation (`F-14.1`).
///
/// When `rec.patch_yaml` is absent (for example immutable standalone Pods or Jobs), returns a
/// commented advisory note instead of fabricating a broken `Deployment` manifest (`T4-31`).
#[must_use]
pub fn build_rightsizing_patch_yaml(rec: &clustivo_types::RightsizingRecommendation) -> String {
    if let Some(patch) = &rec.patch_yaml
        && !patch.trim().is_empty()
    {
        return patch.clone();
    }
    let mem_mi = (rec.suggested_mem_request_bytes / (1024 * 1024)).max(32);
    format!(
        "# Immutable workload: `{}/{}` cannot be patched directly via Deployment strategic-merge patch.\n\
# Update the owning template or use In-Place Pod Vertical Resize (pods/resize) if supported:\n\
#   suggested_cpu_request: {}m\n\
#   suggested_memory_request: {}Mi\n",
        rec.namespace, rec.pod_name, rec.suggested_cpu_request_m, mem_mi
    )
}

/// Byte threshold above which live YAML validation switches to debounced evaluation (`F-06.3`).
pub const LARGE_YAML_DEBOUNCE_THRESHOLD_BYTES: usize = 50_000;

/// Sub-mode inside the Inspector Diff tab (`F-06.4`, `F-06.5`, `F-06.9`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum DiffSubMode {
    #[default]
    ManifestDiff,
    LocalDrift,
}

/// 3-way conflict merge state triggered on `409 Conflict` `resourceVersion` mismatch (`F-06.4`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConflictMergeState {
    pub base_yaml: String,
    pub user_edited_yaml: String,
    pub latest_live_yaml: String,
    pub error_message: String,
}

/// Clickable cross-resource reference detected inside inspected YAML (`F-06.3`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct YamlCrossRef {
    pub field: String,
    pub target_kind: String,
    pub name: String,
}

/// Extracts clickable cross-resource jump links (`configMapRef`, `secretKeyRef`, `claimName`,
/// `serviceAccountName`, etc.) from a Kubernetes YAML document (`F-06.3`).
#[must_use]
pub fn extract_yaml_cross_refs(yaml: &str) -> Vec<YamlCrossRef> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    let lines: Vec<&str> = yaml.lines().collect();

    let mut push_ref = |field: &str, target_kind: &str, raw_name: &str| {
        let name = raw_name
            .split('#')
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches(|c| c == '"' || c == '\'');
        if !name.is_empty() && name != "null" && name != "~" {
            let item = YamlCrossRef {
                field: field.to_owned(),
                target_kind: target_kind.to_owned(),
                name: name.to_owned(),
            };
            if seen.insert(item.clone()) {
                out.push(item);
            }
        }
    };

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cleaned = trimmed.strip_prefix("- ").unwrap_or(trimmed).trim();

        if let Some(rest) = cleaned
            .strip_prefix("claimName:")
            .or_else(|| cleaned.strip_prefix("persistentVolumeClaimName:"))
        {
            push_ref("claimName", "PersistentVolumeClaim", rest);
        } else if let Some(rest) = cleaned.strip_prefix("serviceAccountName:") {
            push_ref("serviceAccountName", "ServiceAccount", rest);
        } else if let Some(rest) = cleaned.strip_prefix("serviceAccount:") {
            push_ref("serviceAccount", "ServiceAccount", rest);
        } else if let Some(rest) = cleaned.strip_prefix("secretName:") {
            push_ref("secretName", "Secret", rest);
        } else if cleaned.starts_with("configMapRef:")
            || cleaned.starts_with("configMapKeyRef:")
            || cleaned.starts_with("configMap:")
        {
            let field = cleaned.split(':').next().unwrap_or("configMapRef");
            let base_indent = line.len() - line.trim_start().len();
            for next_line in lines.iter().skip(idx + 1).take(6) {
                let nt = next_line.trim();
                if nt.is_empty() || nt.starts_with('#') {
                    continue;
                }
                let next_indent = next_line.len() - next_line.trim_start().len();
                if next_indent <= base_indent {
                    break;
                }
                if let Some(rest) = nt.strip_prefix("name:") {
                    push_ref(field, "ConfigMap", rest);
                    break;
                }
            }
        } else if cleaned.starts_with("secretRef:")
            || cleaned.starts_with("secretKeyRef:")
            || cleaned.starts_with("secret:")
        {
            let field = cleaned.split(':').next().unwrap_or("secretKeyRef");
            let base_indent = line.len() - line.trim_start().len();
            for next_line in lines.iter().skip(idx + 1).take(6) {
                let nt = next_line.trim();
                if nt.is_empty() || nt.starts_with('#') {
                    continue;
                }
                let next_indent = next_line.len() - next_line.trim_start().len();
                if next_indent <= base_indent {
                    break;
                }
                if let Some(rest) = nt.strip_prefix("name:") {
                    push_ref(field, "Secret", rest);
                    break;
                }
            }
        }
    }

    out
}

/// Fast pure-Rust structural YAML validation for live / debounced editor feedback (`F-06.3`).
/// Returns `Some(error_message)` on syntax errors, or `None` when structurally valid.
#[must_use]
pub fn validate_yaml_syntax(yaml: &str) -> Option<String> {
    if yaml.trim().is_empty() {
        return None;
    }
    let mut has_api_version = false;
    let mut has_kind = false;
    for (idx, line) in yaml.lines().enumerate() {
        let line_no = idx + 1;
        let leading = line.len() - line.trim_start().len();
        if line[..leading].contains('\t') {
            return Some(format!(
                "Line {line_no}: tab indentation is not allowed in YAML"
            ));
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed == "---" || trimmed == "..." {
            continue;
        }
        if trimmed.starts_with("apiVersion:") {
            has_api_version = true;
        }
        if trimmed.starts_with("kind:") {
            has_kind = true;
        }
        // Check unbalanced double quotes on single-line scalars
        let no_comment = strip_inline_yaml_comment(trimmed);
        let double_quotes = no_comment.chars().filter(|&c| c == '"').count();
        if double_quotes % 2 != 0 && !no_comment.ends_with('|') && !no_comment.ends_with('>') {
            return Some(format!("Line {line_no}: unbalanced double quote in YAML"));
        }
    }
    if !has_api_version || !has_kind {
        return Some("Manifest is missing required `apiVersion` or `kind` field".to_owned());
    }
    None
}

fn strip_inline_yaml_comment(s: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    for (idx, ch) in s.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return &s[..idx],
            _ => {}
        }
    }
    s
}

/// Extracts Node taints from `raw_json["spec"]["taints"]` for the Node Taint/Label Editor (`F-04.6`).
#[must_use]
pub fn extract_node_taints(raw_json: Option<&serde_json::Value>) -> Vec<NodeTaintSpec> {
    let Some(arr) = raw_json
        .and_then(|v| v.get("spec"))
        .and_then(|s| s.get("taints"))
        .and_then(|t| t.as_array())
    else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|item| {
            let key = item.get("key")?.as_str()?.to_owned();
            let value = item
                .get("value")
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned);
            let effect = item
                .get("effect")
                .and_then(|e| e.as_str())
                .unwrap_or("NoSchedule")
                .to_owned();
            Some(NodeTaintSpec { key, value, effect })
        })
        .collect()
}

/// Bidirectional structured form representation synchronized with YAML for common Kubernetes kinds (`F-06.9`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StructuredResourceForm {
    Deployment {
        replicas: i32,
        container_name: String,
        image: String,
        container_port: String,
        env_pairs: Vec<(String, String)>,
    },
    Service {
        service_type: String,
        port: String,
        target_port: String,
        selector_pairs: Vec<(String, String)>,
    },
    Ingress {
        ingress_class: String,
        host: String,
        path: String,
        service_name: String,
        service_port: String,
    },
    ConfigMap {
        data_entries: Vec<(String, String)>,
    },
    Unsupported {
        kind: String,
    },
}

impl Default for StructuredResourceForm {
    fn default() -> Self {
        Self::Unsupported {
            kind: String::new(),
        }
    }
}

/// Parses a Deployment, Service, Ingress, or ConfigMap from YAML text (and optional `raw_json`)
/// into a structured [`StructuredResourceForm`] (`F-06.9`).
#[must_use]
pub fn parse_yaml_to_form(
    yaml: &str,
    kind: &str,
    raw_json: Option<&serde_json::Value>,
) -> StructuredResourceForm {
    let effective_kind = if kind.is_empty() {
        find_yaml_scalar(yaml, "kind").unwrap_or_default()
    } else {
        kind.to_owned()
    };

    match effective_kind.as_str() {
        "Deployment" => {
            let replicas = find_yaml_scalar(yaml, "replicas")
                .and_then(|s| s.parse::<i32>().ok())
                .or_else(|| {
                    raw_json
                        .and_then(|v| v.pointer("/spec/replicas"))
                        .and_then(|v| v.as_i64())
                        .map(|n| n as i32)
                })
                .unwrap_or(1);
            let image = find_yaml_scalar(yaml, "image")
                .or_else(|| {
                    raw_json
                        .and_then(|v| v.pointer("/spec/template/spec/containers/0/image"))
                        .and_then(|v| v.as_str())
                        .map(ToOwned::to_owned)
                })
                .unwrap_or_default();
            let container_name = raw_json
                .and_then(|v| v.pointer("/spec/template/spec/containers/0/name"))
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| "app".to_owned());
            let container_port = find_yaml_scalar(yaml, "containerPort")
                .or_else(|| {
                    raw_json
                        .and_then(|v| {
                            v.pointer("/spec/template/spec/containers/0/ports/0/containerPort")
                        })
                        .and_then(|v| v.as_i64())
                        .map(|n| n.to_string())
                })
                .unwrap_or_else(|| "8080".to_owned());
            let mut env_pairs = extract_yaml_env_pairs(yaml);
            if env_pairs.is_empty()
                && let Some(arr) = raw_json
                    .and_then(|v| v.pointer("/spec/template/spec/containers/0/env"))
                    .and_then(|v| v.as_array())
            {
                for item in arr {
                    if let Some(name) = item.get("name").and_then(|n| n.as_str()) {
                        let val = item
                            .get("value")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_owned();
                        env_pairs.push((name.to_owned(), val));
                    }
                }
            }
            StructuredResourceForm::Deployment {
                replicas,
                container_name,
                image,
                container_port,
                env_pairs,
            }
        }
        "Service" => {
            let service_type = find_yaml_scalar(yaml, "type")
                .or_else(|| {
                    raw_json
                        .and_then(|v| v.pointer("/spec/type"))
                        .and_then(|v| v.as_str())
                        .map(ToOwned::to_owned)
                })
                .unwrap_or_else(|| "ClusterIP".to_owned());
            let port = find_yaml_scalar(yaml, "port")
                .or_else(|| {
                    raw_json
                        .and_then(|v| v.pointer("/spec/ports/0/port"))
                        .and_then(|v| v.as_i64())
                        .map(|n| n.to_string())
                })
                .unwrap_or_else(|| "80".to_owned());
            let target_port = find_yaml_scalar(yaml, "targetPort")
                .or_else(|| {
                    raw_json
                        .and_then(|v| v.pointer("/spec/ports/0/targetPort"))
                        .map(|v| {
                            v.as_str()
                                .map(ToOwned::to_owned)
                                .unwrap_or_else(|| v.to_string())
                        })
                })
                .unwrap_or_else(|| "8080".to_owned());
            let mut selector_pairs = extract_yaml_map_section(yaml, "selector:");
            if selector_pairs.is_empty()
                && let Some(obj) = raw_json
                    .and_then(|v| v.pointer("/spec/selector"))
                    .and_then(|v| v.as_object())
            {
                for (k, v) in obj {
                    selector_pairs.push((k.clone(), v.as_str().unwrap_or("").to_owned()));
                }
            }
            StructuredResourceForm::Service {
                service_type,
                port,
                target_port,
                selector_pairs,
            }
        }
        "Ingress" => {
            let ingress_class = find_yaml_scalar(yaml, "ingressClassName")
                .or_else(|| {
                    raw_json
                        .and_then(|v| v.pointer("/spec/ingressClassName"))
                        .and_then(|v| v.as_str())
                        .map(ToOwned::to_owned)
                })
                .unwrap_or_else(|| "nginx".to_owned());
            let host = find_yaml_scalar(yaml, "host")
                .or_else(|| {
                    raw_json
                        .and_then(|v| v.pointer("/spec/rules/0/host"))
                        .and_then(|v| v.as_str())
                        .map(ToOwned::to_owned)
                })
                .unwrap_or_default();
            let path = find_yaml_scalar(yaml, "path")
                .or_else(|| {
                    raw_json
                        .and_then(|v| v.pointer("/spec/rules/0/http/paths/0/path"))
                        .and_then(|v| v.as_str())
                        .map(ToOwned::to_owned)
                })
                .unwrap_or_else(|| "/".to_owned());
            let service_name = find_yaml_nested_scalar(yaml, "service:", "name")
                .or_else(|| {
                    raw_json
                        .and_then(|v| v.pointer("/spec/rules/0/http/paths/0/backend/service/name"))
                        .and_then(|v| v.as_str())
                        .map(ToOwned::to_owned)
                })
                .unwrap_or_default();
            let service_port = find_yaml_scalar(yaml, "number")
                .or_else(|| {
                    raw_json
                        .and_then(|v| {
                            v.pointer("/spec/rules/0/http/paths/0/backend/service/port/number")
                        })
                        .and_then(|v| v.as_i64())
                        .map(|n| n.to_string())
                })
                .unwrap_or_else(|| "80".to_owned());
            StructuredResourceForm::Ingress {
                ingress_class,
                host,
                path,
                service_name,
                service_port,
            }
        }
        "ConfigMap" => {
            let mut data_entries = extract_yaml_map_section(yaml, "data:");
            if data_entries.is_empty()
                && let Some(obj) = raw_json
                    .and_then(|v| v.get("data"))
                    .and_then(|v| v.as_object())
            {
                for (k, v) in obj {
                    data_entries.push((k.clone(), v.as_str().unwrap_or("").to_owned()));
                }
            }
            StructuredResourceForm::ConfigMap { data_entries }
        }
        other => StructuredResourceForm::Unsupported {
            kind: other.to_owned(),
        },
    }
}

/// Applies edits from [`StructuredResourceForm`] back into a YAML document while preserving
/// unrelated metadata, comments, and spec fields (`F-06.9`).
///
/// Explicitly rewrites empty env/selector sections (`GUI-19`), persists Ingress `service_name`,
/// and quotes/escapes all YAML scalars safely to prevent YAML injection or corruption.
#[must_use]
pub fn apply_form_to_yaml(base_yaml: &str, form: &StructuredResourceForm) -> String {
    let mut out = if base_yaml.trim().is_empty() {
        default_yaml_scaffold_for_form(form)
    } else {
        base_yaml.to_owned()
    };

    match form {
        StructuredResourceForm::Deployment {
            replicas,
            image,
            container_port,
            env_pairs,
            ..
        } => {
            out = replace_or_insert_yaml_scalar(&out, "replicas", &replicas.to_string(), "spec:");
            if !image.trim().is_empty() {
                out = replace_yaml_nested_scalar(
                    &out,
                    "containers:",
                    "image",
                    &format_yaml_scalar(image.trim()),
                );
            }
            if !container_port.trim().is_empty() {
                let port_val = format_yaml_int_or_scalar(container_port.trim());
                out = replace_yaml_nested_scalar(&out, "containers:", "containerPort", &port_val);
            }
            out = replace_yaml_env_section(&out, env_pairs);
        }
        StructuredResourceForm::Service {
            service_type,
            port,
            target_port,
            selector_pairs,
        } => {
            if !service_type.trim().is_empty() {
                out = replace_or_insert_yaml_scalar(
                    &out,
                    "type",
                    &format_yaml_scalar(service_type.trim()),
                    "spec:",
                );
            }
            if !port.trim().is_empty() {
                out = replace_first_yaml_scalar(
                    &out,
                    "port",
                    &format_yaml_int_or_scalar(port.trim()),
                );
            }
            if !target_port.trim().is_empty() {
                out = replace_first_yaml_scalar(
                    &out,
                    "targetPort",
                    &format_yaml_int_or_scalar(target_port.trim()),
                );
            }
            out = replace_yaml_map_section(&out, "selector:", selector_pairs, 2);
        }
        StructuredResourceForm::Ingress {
            ingress_class,
            host,
            path,
            service_name,
            service_port,
        } => {
            if !ingress_class.trim().is_empty() {
                out = replace_or_insert_yaml_scalar(
                    &out,
                    "ingressClassName",
                    &format_yaml_scalar(ingress_class.trim()),
                    "spec:",
                );
            }
            if !host.trim().is_empty() {
                out = replace_first_yaml_scalar(&out, "host", &format_yaml_scalar(host.trim()));
            }
            if !path.trim().is_empty() {
                out = replace_first_yaml_scalar(&out, "path", &format_yaml_scalar(path.trim()));
            }
            if !service_name.trim().is_empty() {
                out = replace_yaml_nested_scalar(
                    &out,
                    "service:",
                    "name",
                    &format_yaml_scalar(service_name.trim()),
                );
            }
            if !service_port.trim().is_empty() {
                out = replace_first_yaml_scalar(
                    &out,
                    "number",
                    &format_yaml_int_or_scalar(service_port.trim()),
                );
            }
        }
        StructuredResourceForm::ConfigMap { data_entries } => {
            out = replace_yaml_map_section(&out, "data:", data_entries, 0);
        }
        StructuredResourceForm::Unsupported { .. } => {}
    }

    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// Formats an integer-like scalar (such as Kubernetes ports) unquoted when it parses as `i64`,
/// otherwise quoting it safely via [`format_yaml_scalar`].
fn format_yaml_int_or_scalar(val: &str) -> String {
    if val.parse::<i64>().is_ok() {
        val.to_owned()
    } else {
        format_yaml_scalar(val)
    }
}

/// Formats a YAML 1.2 string scalar safely, double-quoting and escaping any value that contains
/// control characters, newlines, quotes, backslashes, comments, flow indicators, leading/trailing
/// whitespace, or YAML boolean/null keywords (`GUI-19`).
fn format_yaml_scalar(val: &str) -> String {
    if is_safe_plain_yaml_scalar(val) {
        val.to_owned()
    } else {
        quote_yaml_double(val)
    }
}

/// Formats a YAML mapping key safely.
fn format_yaml_key(key: &str) -> String {
    if is_safe_plain_yaml_scalar(key) && !key.contains(':') {
        key.to_owned()
    } else {
        quote_yaml_double(key)
    }
}

fn is_safe_plain_yaml_scalar(val: &str) -> bool {
    if val.is_empty() || val.trim() != val {
        return false;
    }
    if matches!(
        val.to_ascii_lowercase().as_str(),
        "~" | "null" | "true" | "false" | "yes" | "no" | "on" | "off" | ".nan" | ".inf" | "-.inf"
    ) {
        return false;
    }
    if let Some(first) = val.chars().next()
        && matches!(
            first,
            '-' | '?'
                | ':'
                | ','
                | '['
                | ']'
                | '{'
                | '}'
                | '#'
                | '&'
                | '*'
                | '!'
                | '|'
                | '>'
                | '\''
                | '"'
                | '%'
                | '@'
                | '`'
        )
    {
        return false;
    }
    for ch in val.chars() {
        if ch.is_control()
            || matches!(
                ch,
                '\\' | '"' | '\'' | '#' | '[' | ']' | '{' | '}' | ',' | '&' | '*' | '!' | '|' | '>'
            )
        {
            return false;
        }
    }
    !(val.contains(": ") || val.ends_with(':'))
}

fn quote_yaml_double(val: &str) -> String {
    let mut out = String::with_capacity(val.len() + 2);
    out.push('"');
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if c.is_control() => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Unquotes a YAML scalar token (handling standard double-quoted escapes or single-quoted strings).
fn unquote_yaml_scalar(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('\\') => out.push('\\'),
                    Some('"') => out.push('"'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('0') => out.push('\0'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(ch);
            }
        }
        out
    } else if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        trimmed[1..trimmed.len() - 1].replace("''", "'")
    } else {
        strip_inline_yaml_comment(trimmed).trim().to_owned()
    }
}

fn default_yaml_scaffold_for_form(form: &StructuredResourceForm) -> String {
    match form {
        StructuredResourceForm::Deployment {
            replicas,
            container_name,
            image,
            container_port,
            ..
        } => format!(
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: app\nspec:\n  replicas: {replicas}\n  template:\n    spec:\n      containers:\n        - name: {}\n          image: {}\n          ports:\n            - containerPort: {}\n",
            format_yaml_scalar(container_name),
            format_yaml_scalar(image),
            format_yaml_int_or_scalar(container_port)
        ),
        StructuredResourceForm::Service {
            service_type,
            port,
            target_port,
            ..
        } => format!(
            "apiVersion: v1\nkind: Service\nmetadata:\n  name: svc\nspec:\n  type: {}\n  ports:\n    - port: {}\n      targetPort: {}\n",
            format_yaml_scalar(service_type),
            format_yaml_int_or_scalar(port),
            format_yaml_int_or_scalar(target_port)
        ),
        StructuredResourceForm::Ingress {
            ingress_class,
            host,
            path,
            service_name,
            service_port,
        } => format!(
            "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: ing\nspec:\n  ingressClassName: {}\n  rules:\n    - host: {}\n      http:\n        paths:\n          - path: {}\n            pathType: Prefix\n            backend:\n              service:\n                name: {}\n                port:\n                  number: {}\n",
            format_yaml_scalar(ingress_class),
            format_yaml_scalar(host),
            format_yaml_scalar(path),
            format_yaml_scalar(service_name),
            format_yaml_int_or_scalar(service_port)
        ),
        StructuredResourceForm::ConfigMap { .. } => {
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: config\ndata: {}\n".to_owned()
        }
        StructuredResourceForm::Unsupported { .. } => String::new(),
    }
}

fn find_yaml_scalar(yaml: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}:");
    for line in yaml.lines() {
        let trimmed = line.trim();
        let cleaned = trimmed.strip_prefix("- ").unwrap_or(trimmed).trim();
        if let Some(rest) = cleaned.strip_prefix(&prefix) {
            let val = unquote_yaml_scalar(rest);
            if !val.is_empty() {
                return Some(val);
            }
        }
    }
    None
}

fn find_yaml_nested_scalar(yaml: &str, parent_header: &str, child_key: &str) -> Option<String> {
    let lines: Vec<&str> = yaml.lines().collect();
    let child_prefix = format!("{child_key}:");
    for (idx, line) in lines.iter().enumerate() {
        if line.trim() == parent_header {
            let base_indent = line.len() - line.trim_start().len();
            for next_line in lines.iter().skip(idx + 1) {
                let nt = next_line.trim();
                if nt.is_empty() || nt.starts_with('#') {
                    continue;
                }
                let next_indent = next_line.len() - next_line.trim_start().len();
                if next_indent <= base_indent {
                    break;
                }
                if let Some(rest) = nt.strip_prefix(&child_prefix) {
                    let val = unquote_yaml_scalar(rest);
                    if !val.is_empty() {
                        return Some(val);
                    }
                }
            }
        }
    }
    None
}

fn replace_yaml_nested_scalar(
    yaml: &str,
    parent_header: &str,
    child_key: &str,
    new_val: &str,
) -> String {
    let lines: Vec<&str> = yaml.lines().collect();
    let child_prefix = format!("{child_key}:");
    let mut out: Vec<String> = Vec::with_capacity(lines.len() + 1);
    let mut i = 0usize;
    let mut replaced = false;

    while i < lines.len() {
        let line = lines[i];
        if !replaced && line.trim() == parent_header {
            let base_indent = line.len() - line.trim_start().len();
            out.push(line.to_owned());
            i += 1;
            let mut inserted_here = false;
            while i < lines.len() {
                let nl = lines[i];
                let nt = nl.trim();
                if nt.is_empty() || nt.starts_with('#') {
                    out.push(nl.to_owned());
                    i += 1;
                    continue;
                }
                let next_indent = nl.len() - nl.trim_start().len();
                if next_indent <= base_indent {
                    break;
                }
                if !inserted_here && nt.starts_with(&child_prefix) {
                    out.push(format!("{}{child_key}: {new_val}", " ".repeat(next_indent)));
                    inserted_here = true;
                    replaced = true;
                } else {
                    out.push(nl.to_owned());
                }
                i += 1;
            }
            if !inserted_here {
                out.push(format!(
                    "{}{child_key}: {new_val}",
                    " ".repeat(base_indent + 2)
                ));
                replaced = true;
            }
            continue;
        }
        out.push(line.to_owned());
        i += 1;
    }

    out.join("\n")
}

fn replace_first_yaml_scalar(yaml: &str, key: &str, new_val: &str) -> String {
    let prefix = format!("{key}:");
    let mut replaced = false;
    let mut lines: Vec<String> = Vec::new();
    for line in yaml.lines() {
        if !replaced {
            let indent_len = line.len() - line.trim_start().len();
            let indent = &line[..indent_len];
            let trimmed = line[indent_len..].trim();
            if let Some(after_dash) = trimmed.strip_prefix("- ") {
                if after_dash.trim_start().starts_with(&prefix) {
                    lines.push(format!("{indent}- {key}: {new_val}"));
                    replaced = true;
                    continue;
                }
            } else if trimmed.starts_with(&prefix) {
                lines.push(format!("{indent}{key}: {new_val}"));
                replaced = true;
                continue;
            }
        }
        lines.push(line.to_owned());
    }
    lines.join("\n")
}

fn replace_or_insert_yaml_scalar(yaml: &str, key: &str, new_val: &str, parent_key: &str) -> String {
    let updated = replace_first_yaml_scalar(yaml, key, new_val);
    if find_yaml_scalar(&updated, key).is_some() {
        return updated;
    }
    let mut lines: Vec<String> = Vec::new();
    let mut inserted = false;
    for line in yaml.lines() {
        lines.push(line.to_owned());
        if !inserted && line.trim() == parent_key {
            let indent = line.len() - line.trim_start().len();
            lines.push(format!("{}{key}: {new_val}", " ".repeat(indent + 2)));
            inserted = true;
        }
    }
    lines.join("\n")
}

fn extract_yaml_map_section(yaml: &str, section_header: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let lines: Vec<&str> = yaml.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        let trimmed_line = line.trim();
        if trimmed_line == section_header
            || trimmed_line == format!("{section_header} {{}}")
            || trimmed_line == format!("{section_header}{{}}")
        {
            if trimmed_line.ends_with("{}") {
                break;
            }
            let base_indent = line.len() - line.trim_start().len();
            for next_line in lines.iter().skip(idx + 1) {
                let nt = next_line.trim();
                if nt.is_empty() || nt.starts_with('#') {
                    continue;
                }
                let next_indent = next_line.len() - next_line.trim_start().len();
                if next_indent <= base_indent {
                    break;
                }
                if let Some((k, v)) = nt.split_once(':') {
                    let clean_k = unquote_yaml_scalar(k);
                    let clean_v = unquote_yaml_scalar(v);
                    if !clean_k.is_empty() {
                        out.push((clean_k, clean_v));
                    }
                }
            }
            break;
        }
    }
    out
}

fn replace_yaml_map_section(
    yaml: &str,
    section_header: &str,
    entries: &[(String, String)],
    default_indent: usize,
) -> String {
    let lines: Vec<&str> = yaml.lines().collect();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0usize;
    let mut found = false;

    while i < lines.len() {
        let line = lines[i];
        let tl = line.trim();
        let matches_header = tl == section_header
            || tl == format!("{section_header} {{}}")
            || tl == format!("{section_header}{{}}");
        if !found && matches_header {
            found = true;
            let base_indent = line.len() - line.trim_start().len();
            if entries.is_empty() {
                out.push(format!("{}{section_header} {{}}", " ".repeat(base_indent)));
            } else {
                out.push(format!("{}{section_header}", " ".repeat(base_indent)));
                for (k, v) in entries {
                    out.push(format!(
                        "{}{}: {}",
                        " ".repeat(base_indent + 2),
                        format_yaml_key(k),
                        format_yaml_scalar(v)
                    ));
                }
            }
            i += 1;
            while i < lines.len() {
                let nt = lines[i].trim();
                if nt.is_empty() || nt.starts_with('#') {
                    i += 1;
                    continue;
                }
                let next_indent = lines[i].len() - lines[i].trim_start().len();
                if next_indent <= base_indent {
                    break;
                }
                i += 1;
            }
            continue;
        }
        out.push(line.to_owned());
        i += 1;
    }

    if !found && !entries.is_empty() {
        out.push(format!("{}{section_header}", " ".repeat(default_indent)));
        for (k, v) in entries {
            out.push(format!(
                "{}{}: {}",
                " ".repeat(default_indent + 2),
                format_yaml_key(k),
                format_yaml_scalar(v)
            ));
        }
    }

    out.join("\n")
}

fn extract_yaml_env_pairs(yaml: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let lines: Vec<&str> = yaml.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        let tl = line.trim();
        if tl == "env:" || tl == "env: []" || tl == "env:[]" {
            if tl.ends_with("[]") {
                break;
            }
            let base_indent = line.len() - line.trim_start().len();
            let mut cur_name: Option<String> = None;
            for next_line in lines.iter().skip(idx + 1) {
                let nt = next_line.trim();
                if nt.is_empty() || nt.starts_with('#') {
                    continue;
                }
                let next_indent = next_line.len() - next_line.trim_start().len();
                if next_indent <= base_indent {
                    break;
                }
                let cleaned = nt.strip_prefix("- ").unwrap_or(nt).trim();
                if let Some(rest) = cleaned.strip_prefix("name:") {
                    if let Some(prev) = cur_name.take() {
                        out.push((prev, String::new()));
                    }
                    cur_name = Some(unquote_yaml_scalar(rest));
                } else if let Some(rest) = cleaned.strip_prefix("value:")
                    && let Some(name) = cur_name.take()
                {
                    let val = unquote_yaml_scalar(rest);
                    out.push((name, val));
                }
            }
            if let Some(prev) = cur_name.take() {
                out.push((prev, String::new()));
            }
            break;
        }
    }
    out
}

fn replace_yaml_env_section(yaml: &str, pairs: &[(String, String)]) -> String {
    let lines: Vec<&str> = yaml.lines().collect();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0usize;
    let mut found = false;

    while i < lines.len() {
        let line = lines[i];
        let tl = line.trim();
        if !found && (tl == "env:" || tl == "env: []" || tl == "env:[]") {
            found = true;
            let base_indent = line.len() - line.trim_start().len();
            if pairs.is_empty() {
                out.push(format!("{}env: []", " ".repeat(base_indent)));
            } else {
                out.push(format!("{}env:", " ".repeat(base_indent)));
                for (k, v) in pairs {
                    out.push(format!(
                        "{}- name: {}",
                        " ".repeat(base_indent + 2),
                        format_yaml_scalar(k)
                    ));
                    out.push(format!(
                        "{}value: {}",
                        " ".repeat(base_indent + 4),
                        quote_yaml_double(v)
                    ));
                }
            }
            i += 1;
            while i < lines.len() {
                let nt = lines[i].trim();
                if nt.is_empty() || nt.starts_with('#') {
                    i += 1;
                    continue;
                }
                let next_indent = lines[i].len() - lines[i].trim_start().len();
                if next_indent <= base_indent {
                    break;
                }
                i += 1;
            }
            continue;
        }
        out.push(line.to_owned());
        i += 1;
    }

    if !found && !pairs.is_empty() {
        // Insert env: right after the first `image:` line
        let mut inserted = Vec::new();
        let mut did_insert = false;
        for line in out {
            let is_image = !did_insert && line.trim().starts_with("image:");
            let indent = line.len() - line.trim_start().len();
            inserted.push(line);
            if is_image {
                did_insert = true;
                inserted.push(format!("{}env:", " ".repeat(indent)));
                for (k, v) in pairs {
                    inserted.push(format!(
                        "{}- name: {}",
                        " ".repeat(indent + 2),
                        format_yaml_scalar(k)
                    ));
                    inserted.push(format!(
                        "{}value: {}",
                        " ".repeat(indent + 4),
                        quote_yaml_double(v)
                    ));
                }
            }
        }
        return inserted.join("\n");
    }

    out.join("\n")
}

/// Parses an RFC 3339 timestamp string (e.g. `2026-12-19T21:05:12.123Z` or
/// `2026-12-19T21:05:12+07:00`) into UTC epoch milliseconds for Time-Cursor Log Sync (`F-10.8`).
/// Applies `+HH:MM`/`-HH:MM` timezone offsets with checked arithmetic (`GUI-24`).
#[must_use]
pub fn parse_log_timestamp_epoch_ms(ts: &str) -> Option<i64> {
    let trimmed = ts.trim();
    let (date_part, time_part) = trimmed
        .split_once('T')
        .or_else(|| trimmed.split_once('t'))
        .or_else(|| trimmed.split_once(' '))?;
    let mut d_parts = date_part.split('-');
    let year = d_parts.next()?.parse::<i64>().ok()?;
    let month = d_parts.next()?.parse::<i64>().ok()?;
    let day = d_parts.next()?.parse::<i64>().ok()?;
    if d_parts.next().is_some()
        || !(-9_999..=9_999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
    {
        return None;
    }

    let (time_no_tz, tz_offset_secs): (&str, i64) =
        if let Some(rest) = time_part.strip_suffix(['Z', 'z']) {
            (rest, 0)
        } else if let Some(sign_pos) = time_part.rfind(['+', '-']) {
            let sign: i64 = if time_part.as_bytes()[sign_pos] == b'+' {
                1
            } else {
                -1
            };
            let tz_str = &time_part[sign_pos + 1..];
            let (tz_h_str, tz_m_str) = if let Some((h, m)) = tz_str.split_once(':') {
                (h, m)
            } else if tz_str.len() == 4 {
                (&tz_str[..2], &tz_str[2..4])
            } else {
                return None;
            };
            if tz_h_str.len() != 2 || tz_m_str.len() != 2 {
                return None;
            }
            let tz_h = tz_h_str.parse::<i64>().ok()?;
            let tz_m = tz_m_str.parse::<i64>().ok()?;
            if !(0..=23).contains(&tz_h) || !(0..=59).contains(&tz_m) {
                return None;
            }
            let offset_secs = tz_h
                .checked_mul(3_600)?
                .checked_add(tz_m.checked_mul(60)?)?
                .checked_mul(sign)?;
            (&time_part[..sign_pos], offset_secs)
        } else {
            (time_part, 0)
        };

    let (hms, frac_opt) = match time_no_tz.split_once('.') {
        Some((a, b)) => (a, Some(b)),
        None => (time_no_tz, None),
    };
    let mut t_parts = hms.split(':');
    let hour = t_parts.next()?.parse::<i64>().ok()?;
    let min = t_parts.next()?.parse::<i64>().ok()?;
    let sec = t_parts.next()?.parse::<i64>().ok()?;
    if t_parts.next().is_some()
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }

    let millis = if let Some(f) = frac_opt {
        if f.is_empty() || !f.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let digits: String = f.chars().take(3).collect();
        let padded = format!("{digits:0<3}");
        padded.parse::<i64>().ok()?
    } else {
        0
    };

    // Howard Hinnant's civil-from-days inverse algorithm (days since 1970-01-01) with checked math
    let y = year.checked_sub(i64::from(month <= 2))?;
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = month + if month > 2 { -3 } else { 9 };
    let doy = (153_i64.checked_mul(m)?.checked_add(2)?) / 5 + day - 1;
    let doe = yoe
        .checked_mul(365)?
        .checked_add(yoe / 4)?
        .checked_sub(yoe / 100)?
        .checked_add(doy)?;
    let days = era
        .checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)?;

    let local_secs = days
        .checked_mul(86_400)?
        .checked_add(hour.checked_mul(3_600)?)?
        .checked_add(min.checked_mul(60)?)?
        .checked_add(sec)?;
    // UTC = local_time - timezone_offset (e.g., 07:00+07:00 == 00:00Z)
    let utc_secs = local_secs.checked_sub(tz_offset_secs)?;
    utc_secs.checked_mul(1_000)?.checked_add(millis)
}

/// Safely merges a single dotted Helm schema field (e.g. `replicaCount` or `image.tag`) into an
/// existing Helm values YAML string without clobbering unrelated sibling keys (`T4-39`).
#[must_use]
pub fn merge_helm_schema_field_into_yaml(
    base_yaml: &str,
    dotted_key: &str,
    raw_val: &str,
) -> String {
    let trimmed_key = dotted_key.trim();
    if trimmed_key.is_empty() {
        return base_yaml.to_owned();
    }
    let formatted_val = if raw_val.trim().eq_ignore_ascii_case("true")
        || raw_val.trim().eq_ignore_ascii_case("false")
        || raw_val.trim().parse::<i64>().is_ok()
        || raw_val.trim().parse::<f64>().is_ok()
    {
        raw_val.trim().to_owned()
    } else {
        format_yaml_scalar(raw_val)
    };

    let segments: Vec<&str> = trimmed_key
        .split('.')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if segments.is_empty() {
        return base_yaml.to_owned();
    }

    if segments.len() == 1 {
        let key_esc = format_yaml_key(segments[0]);
        let mut lines: Vec<String> = base_yaml.lines().map(ToOwned::to_owned).collect();
        let prefix = format!("{key_esc}:");
        for line in &mut lines {
            if !line.starts_with(' ') && line.starts_with(&prefix) {
                *line = format!("{key_esc}: {formatted_val}");
                let mut joined = lines.join("\n");
                if !joined.ends_with('\n') {
                    joined.push('\n');
                }
                return joined;
            }
        }
        lines.push(format!("{key_esc}: {formatted_val}"));
        let mut joined = lines.join("\n");
        if !joined.ends_with('\n') {
            joined.push('\n');
        }
        return joined;
    }

    // Two-or-more segment nested key merge: locate matching parent section or append cleanly.
    let parent_key = format_yaml_key(segments[0]);
    let child_key = format_yaml_key(segments[segments.len() - 1]);
    let parent_header = format!("{parent_key}:");
    let mut lines: Vec<String> = base_yaml.lines().map(ToOwned::to_owned).collect();
    let mut parent_idx: Option<usize> = None;
    for (idx, line) in lines.iter().enumerate() {
        if !line.starts_with(' ') && line.trim_end() == parent_header {
            parent_idx = Some(idx);
            break;
        }
    }

    if let Some(p_idx) = parent_idx {
        let mut insert_at = p_idx + 1;
        let child_prefix = format!("{child_key}:");
        for (idx, line) in lines.iter().enumerate().skip(p_idx + 1) {
            let trimmed = line.trim_start();
            let indent = line.len().saturating_sub(trimmed.len());
            if !trimmed.is_empty() && indent == 0 {
                break;
            }
            if indent == 2 && trimmed.starts_with(&child_prefix) {
                lines[idx] = format!("  {child_key}: {formatted_val}");
                let mut joined = lines.join("\n");
                if !joined.ends_with('\n') {
                    joined.push('\n');
                }
                return joined;
            }
            insert_at = idx + 1;
        }
        lines.insert(insert_at, format!("  {child_key}: {formatted_val}"));
    } else {
        let mut indent = 0usize;
        for seg in &segments[..segments.len() - 1] {
            lines.push(format!("{}{}:", " ".repeat(indent), format_yaml_key(seg)));
            indent += 2;
        }
        lines.push(format!(
            "{}{}: {}",
            " ".repeat(indent),
            child_key,
            formatted_val
        ));
    }

    let mut joined = lines.join("\n");
    if !joined.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

/// Applies [`StructuredResourceForm`] edits onto a cloned `serde_json::Value` at exact JSON
/// pointers (`/spec/replicas`, `/spec/template/spec/containers/0/image`, etc.) (`T4-23`).
#[must_use]
pub fn apply_form_to_json_value(
    raw_json: &serde_json::Value,
    form: &StructuredResourceForm,
) -> serde_json::Value {
    let mut doc = raw_json.clone();
    match form {
        StructuredResourceForm::Deployment {
            replicas,
            image,
            container_port,
            env_pairs,
            ..
        } => {
            if let Some(spec) = doc.pointer_mut("/spec").and_then(|v| v.as_object_mut()) {
                spec.insert("replicas".to_owned(), serde_json::json!(replicas));
            }
            if let Some(c0) = doc
                .pointer_mut("/spec/template/spec/containers/0")
                .and_then(|v| v.as_object_mut())
            {
                if !image.trim().is_empty() {
                    c0.insert("image".to_owned(), serde_json::json!(image.trim()));
                }
                if let Ok(port_num) = container_port.trim().parse::<i64>() {
                    if let Some(p0) = c0
                        .get_mut("ports")
                        .and_then(|v| v.as_array_mut())
                        .and_then(|a| a.first_mut())
                        .and_then(|v| v.as_object_mut())
                    {
                        p0.insert("containerPort".to_owned(), serde_json::json!(port_num));
                    } else {
                        c0.insert(
                            "ports".to_owned(),
                            serde_json::json!([{ "containerPort": port_num }]),
                        );
                    }
                }
                let env_arr: Vec<serde_json::Value> = env_pairs
                    .iter()
                    .filter(|(k, _)| !k.trim().is_empty())
                    .map(|(k, v)| serde_json::json!({ "name": k.trim(), "value": v }))
                    .collect();
                c0.insert("env".to_owned(), serde_json::Value::Array(env_arr));
            }
        }
        StructuredResourceForm::Service {
            service_type,
            port,
            target_port,
            selector_pairs,
        } => {
            if let Some(spec) = doc.pointer_mut("/spec").and_then(|v| v.as_object_mut()) {
                if !service_type.trim().is_empty() {
                    spec.insert("type".to_owned(), serde_json::json!(service_type.trim()));
                }
                if let Some(p0) = spec
                    .get_mut("ports")
                    .and_then(|v| v.as_array_mut())
                    .and_then(|a| a.first_mut())
                    .and_then(|v| v.as_object_mut())
                {
                    if let Ok(n) = port.trim().parse::<i64>() {
                        p0.insert("port".to_owned(), serde_json::json!(n));
                    }
                    if let Ok(n) = target_port.trim().parse::<i64>() {
                        p0.insert("targetPort".to_owned(), serde_json::json!(n));
                    } else if !target_port.trim().is_empty() {
                        p0.insert(
                            "targetPort".to_owned(),
                            serde_json::json!(target_port.trim()),
                        );
                    }
                }
                let mut sel = serde_json::Map::new();
                for (k, v) in selector_pairs {
                    if !k.trim().is_empty() {
                        sel.insert(k.trim().to_owned(), serde_json::json!(v));
                    }
                }
                spec.insert("selector".to_owned(), serde_json::Value::Object(sel));
            }
        }
        StructuredResourceForm::Ingress {
            ingress_class,
            host,
            path,
            service_name,
            service_port,
        } => {
            if let Some(spec) = doc.pointer_mut("/spec").and_then(|v| v.as_object_mut()) {
                if !ingress_class.trim().is_empty() {
                    spec.insert(
                        "ingressClassName".to_owned(),
                        serde_json::json!(ingress_class.trim()),
                    );
                }
                if let Some(r0_val) = spec
                    .get_mut("rules")
                    .and_then(|v| v.as_array_mut())
                    .and_then(|a| a.first_mut())
                {
                    if !host.trim().is_empty()
                        && let Some(r0_obj) = r0_val.as_object_mut()
                    {
                        r0_obj.insert("host".to_owned(), serde_json::json!(host.trim()));
                    }
                    if let Some(p0_val) = r0_val.pointer_mut("/http/paths/0") {
                        if !path.trim().is_empty()
                            && let Some(p0_obj) = p0_val.as_object_mut()
                        {
                            p0_obj.insert("path".to_owned(), serde_json::json!(path.trim()));
                        }
                        if let Some(svc) = p0_val
                            .pointer_mut("/backend/service")
                            .and_then(|v| v.as_object_mut())
                        {
                            if !service_name.trim().is_empty() {
                                svc.insert(
                                    "name".to_owned(),
                                    serde_json::json!(service_name.trim()),
                                );
                            }
                            if let Ok(n) = service_port.trim().parse::<i64>() {
                                svc.insert("port".to_owned(), serde_json::json!({ "number": n }));
                            }
                        }
                    }
                }
            }
        }
        StructuredResourceForm::ConfigMap { data_entries } => {
            let mut map = serde_json::Map::new();
            for (k, v) in data_entries {
                if !k.trim().is_empty() {
                    map.insert(k.trim().to_owned(), serde_json::json!(v));
                }
            }
            if let Some(obj) = doc.as_object_mut() {
                obj.insert("data".to_owned(), serde_json::Value::Object(map));
            }
        }
        StructuredResourceForm::Unsupported { .. } => {}
    }
    doc
}

/// Serializable per-cluster UI workspace state persisted to SQLite (`F-02.6`, `F-03.5`, `T4-49`, v3).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PersistedUiWorkspaceState {
    pub tabs: Vec<WorkspaceTab>,
    pub active_tab_id: String,
    pub filter_query: String,
    pub column_widths: BTreeMap<String, f32>,
    pub collapsed_inspector_cards: Vec<String>,
    pub namespace_scope: Option<NamespaceScope>,
    pub split_pane_open: bool,
    pub split_secondary_view: Option<ActiveView>,
    pub bottom_dock_open: bool,
    pub bottom_dock_height: Option<f32>,
    pub bottom_dock_maximized: bool,
    pub inspector_width: Option<f32>,
    pub pinned_sidebar_items: Vec<String>,
    pub sidebar_domain_overrides: BTreeMap<String, bool>,
    pub sidebar_more_kinds_expanded: Vec<String>,
    pub sidebar_icon_rail: bool,
}

impl PersistedUiWorkspaceState {
    /// Serializes workspace tabs, filter query, column widths, collapsed cards, namespace scope,
    /// split pane, bottom dock, inspector width, and sidebar pins/overrides to JSON (`schema_version: 3`).
    #[must_use]
    pub fn to_json_string(&self) -> String {
        let tabs_json: Vec<serde_json::Value> = self
            .tabs
            .iter()
            .map(|t| {
                serde_json::json!({
                    "id": t.id,
                    "title": t.title,
                    "view": active_view_to_slug(t.view),
                    "kind": t.kind,
                    "cluster_id": t.cluster_id.as_ref().map(|c| c.0.as_str()),
                })
            })
            .collect();
        let widths_obj: serde_json::Map<String, serde_json::Value> = self
            .column_widths
            .iter()
            .map(|(k, v)| (k.clone(), serde_json::json!(v)))
            .collect();
        let domain_obj: serde_json::Map<String, serde_json::Value> = self
            .sidebar_domain_overrides
            .iter()
            .map(|(k, v)| (k.clone(), serde_json::json!(v)))
            .collect();
        serde_json::json!({
            "schema_version": 3,
            "tabs": tabs_json,
            "active_tab_id": self.active_tab_id,
            "filter_query": self.filter_query,
            "column_widths": widths_obj,
            "collapsed_inspector_cards": self.collapsed_inspector_cards,
            "namespace_scope": self.namespace_scope,
            "split_pane_open": self.split_pane_open,
            "split_secondary_view": self.split_secondary_view.map(active_view_to_slug),
            "bottom_dock_open": self.bottom_dock_open,
            "bottom_dock_height": self.bottom_dock_height,
            "bottom_dock_maximized": self.bottom_dock_maximized,
            "inspector_width": self.inspector_width,
            "pinned_sidebar_items": self.pinned_sidebar_items,
            "sidebar_domain_overrides": domain_obj,
            "sidebar_more_kinds_expanded": self.sidebar_more_kinds_expanded,
            "sidebar_icon_rail": self.sidebar_icon_rail,
        })
        .to_string()
    }

    /// Parses a persisted SQLite workspace JSON payload (v2 or v3) back into structured state.
    #[must_use]
    pub fn from_json_str(raw: &str) -> Option<Self> {
        let val: serde_json::Value = serde_json::from_str(raw).ok()?;
        let mut tabs = Vec::new();
        if let Some(arr) = val.get("tabs").and_then(|v| v.as_array()) {
            for item in arr {
                let id = item.get("id").and_then(|v| v.as_str())?.to_owned();
                let title = item
                    .get("title")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Tab")
                    .to_owned();
                let view = item
                    .get("view")
                    .and_then(|v| v.as_str())
                    .and_then(active_view_from_slug)
                    .unwrap_or(ActiveView::Workloads);
                let kind: ResourceKindRef = item
                    .get("kind")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_else(ResourceKindRef::pod);
                let cluster_id = item
                    .get("cluster_id")
                    .and_then(|v| v.as_str())
                    .map(ClusterId::from);
                tabs.push(WorkspaceTab {
                    id,
                    title,
                    view,
                    kind,
                    cluster_id,
                });
            }
        }
        let active_tab_id = val
            .get("active_tab_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();
        let filter_query = val
            .get("filter_query")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();
        let mut column_widths = BTreeMap::new();
        if let Some(obj) = val.get("column_widths").and_then(|v| v.as_object()) {
            for (k, v) in obj {
                if let Some(w) = v.as_f64()
                    && w.is_finite()
                    && (40.0..=1200.0).contains(&w)
                {
                    column_widths.insert(k.clone(), w as f32);
                }
            }
        }
        let collapsed_inspector_cards = val
            .get("collapsed_inspector_cards")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let namespace_scope = val
            .get("namespace_scope")
            .and_then(|v| serde_json::from_value::<NamespaceScope>(v.clone()).ok());
        let split_pane_open = val
            .get("split_pane_open")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let split_secondary_view = val
            .get("split_secondary_view")
            .and_then(|v| v.as_str())
            .and_then(active_view_from_slug);
        let bottom_dock_open = val
            .get("bottom_dock_open")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let bottom_dock_height = val
            .get("bottom_dock_height")
            .and_then(|v| v.as_f64())
            .filter(|h| h.is_finite() && (120.0..=1400.0).contains(h))
            .map(|h| h as f32);
        let bottom_dock_maximized = val
            .get("bottom_dock_maximized")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let inspector_width = val
            .get("inspector_width")
            .and_then(|v| v.as_f64())
            .filter(|w| w.is_finite() && (320.0..=800.0).contains(w))
            .map(|w| w as f32);
        let pinned_sidebar_items = val
            .get("pinned_sidebar_items")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                    .take(12)
                    .collect()
            })
            .unwrap_or_default();
        let mut sidebar_domain_overrides = BTreeMap::new();
        if let Some(obj) = val
            .get("sidebar_domain_overrides")
            .and_then(|v| v.as_object())
        {
            for (k, v) in obj {
                if let Some(b) = v.as_bool() {
                    sidebar_domain_overrides.insert(k.clone(), b);
                }
            }
        }
        let sidebar_more_kinds_expanded = val
            .get("sidebar_more_kinds_expanded")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let sidebar_icon_rail = val
            .get("sidebar_icon_rail")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        Some(Self {
            tabs,
            active_tab_id,
            filter_query,
            column_widths,
            collapsed_inspector_cards,
            namespace_scope,
            split_pane_open,
            split_secondary_view,
            bottom_dock_open,
            bottom_dock_height,
            bottom_dock_maximized,
            inspector_width,
            pinned_sidebar_items,
            sidebar_domain_overrides,
            sidebar_more_kinds_expanded,
            sidebar_icon_rail,
        })
    }
}

#[must_use]
pub fn active_view_to_slug(view: ActiveView) -> &'static str {
    match view {
        ActiveView::Catalog => "catalog",
        ActiveView::Fleet => "fleet",
        ActiveView::Pulse => "pulse",
        ActiveView::Workloads => "workloads",
        ActiveView::Topology => "topology",
        ActiveView::NodeTopology => "node_topology",
        ActiveView::Heatmap => "heatmap",
        ActiveView::XRay => "xray",
        ActiveView::Helm => "helm",
        ActiveView::PromQl => "promql",
        ActiveView::Sanitizer => "sanitizer",
        ActiveView::Upgrade => "upgrade",
        ActiveView::Security => "security",
        ActiveView::Images => "images",
        ActiveView::Compliance => "compliance",
        ActiveView::Capacity => "capacity",
        ActiveView::Rbac => "rbac",
        ActiveView::Reachability => "reachability",
        ActiveView::Timeline => "timeline",
        ActiveView::Orphans => "orphans",
        ActiveView::PolicyReports => "policy_reports",
        ActiveView::AttackPaths => "attack_paths",
        ActiveView::PvcDisk => "dfpv",
        ActiveView::Pipelines => "pipelines",
        ActiveView::RuntimeSecurity => "runtime_sec",
        ActiveView::Federation => "federation",
        ActiveView::GitOpsPr => "gitops_pr",
        ActiveView::TemplatesPreview => "templates_preview",
        ActiveView::TeamSync => "sync",
        ActiveView::LocalClusters => "local_clusters",
        ActiveView::AiPanel => "ai_panel",
        ActiveView::ErrorLogs => "error_logs",
        ActiveView::Updates => "updates",
        ActiveView::Settings => "settings",
        ActiveView::AutoScaling => "autoscaling",
        ActiveView::DeviceResources => "device_resources",
        ActiveView::ArgoCd => "argocd",
        ActiveView::FluxCd => "fluxcd",
        ActiveView::ExternalSecrets => "external_secrets",
        ActiveView::Cnpg => "cnpg",
        ActiveView::OpenEverest => "openeverest",
        ActiveView::Crossplane => "crossplane",
        ActiveView::WhatIf => "what_if",
        ActiveView::Traces => "traces",
        ActiveView::DnsProbe => "dns_probe",
        ActiveView::AuthHealth => "auth_health",
        ActiveView::Compare => "compare",
        ActiveView::Rca => "rca",
        ActiveView::Kueue => "kueue",
    }
}

#[must_use]
pub fn active_view_from_slug(slug: &str) -> Option<ActiveView> {
    Some(match slug {
        "catalog" => ActiveView::Catalog,
        "fleet" => ActiveView::Fleet,
        "pulse" => ActiveView::Pulse,
        "workloads" => ActiveView::Workloads,
        "topology" => ActiveView::Topology,
        "node_topology" => ActiveView::NodeTopology,
        "heatmap" => ActiveView::Heatmap,
        "xray" => ActiveView::XRay,
        "helm" => ActiveView::Helm,
        "promql" => ActiveView::PromQl,
        "sanitizer" => ActiveView::Sanitizer,
        "upgrade" => ActiveView::Upgrade,
        "security" => ActiveView::Security,
        "images" | "img" => ActiveView::Images,
        "compliance" | "scorecard" | "cis" => ActiveView::Compliance,
        "capacity" => ActiveView::Capacity,
        "rbac" => ActiveView::Rbac,
        "reachability" => ActiveView::Reachability,
        "timeline" => ActiveView::Timeline,
        "orphans" | "kor" => ActiveView::Orphans,
        "policy_reports" | "policies" => ActiveView::PolicyReports,
        "attack_paths" | "attackpaths" => ActiveView::AttackPaths,
        "dfpv" | "pvc_disk" | "volume_usage" => ActiveView::PvcDisk,
        "pipelines" | "tekton" | "workflows" => ActiveView::Pipelines,
        "runtime_sec" | "runtime_security" | "falco" | "tetragon" => ActiveView::RuntimeSecurity,
        "federation" | "karmada" | "ocm" | "rancher_fleet" => ActiveView::Federation,
        "gitops_pr" | "optimize" => ActiveView::GitOpsPr,
        "templates_preview" | "kustomize" | "helm_preview" => ActiveView::TemplatesPreview,
        "sync" | "team_sync" | "spaces" => ActiveView::TeamSync,
        "local_clusters" | "capi" => ActiveView::LocalClusters,
        "ai_panel" => ActiveView::AiPanel,
        "error_logs" => ActiveView::ErrorLogs,
        "updates" | "update" | "about" => ActiveView::Updates,
        "settings" => ActiveView::Settings,
        "autoscaling" | "hpa" | "keda" | "karpenter" => ActiveView::AutoScaling,
        "device_resources" | "dra" | "gpu" | "accelerators" => ActiveView::DeviceResources,
        "argocd" | "argo" | "rollouts" => ActiveView::ArgoCd,
        "fluxcd" | "flux" => ActiveView::FluxCd,
        "external_secrets" | "eso" => ActiveView::ExternalSecrets,
        "cnpg" | "cloudnativepg" | "postgres" => ActiveView::Cnpg,
        "openeverest" | "everest" => ActiveView::OpenEverest,
        "crossplane" | "xplane" | "xp" => ActiveView::Crossplane,
        "what_if" | "what-if" | "whatif" | "preflight" => ActiveView::WhatIf,
        "traces" | "otlp" | "trace" => ActiveView::Traces,
        "dns_probe" | "dns-probe" | "dnsprobe" | "dns" => ActiveView::DnsProbe,
        "auth_health" | "auth-health" | "authhealth" | "kubeconfig-health" => {
            ActiveView::AuthHealth
        }
        "compare" | "env-compare" | "env-diff" | "env_compare" => ActiveView::Compare,
        "rca" | "playbook" | "playbooks" | "diagnose" => ActiveView::Rca,
        "kueue" | "jobset" | "jobsets" => ActiveView::Kueue,
        _ => return None,
    })
}

/// Filter pill for the Auto Scaling `Needs Attention` queue.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum AutoScalingAttentionFilter {
    #[default]
    All,
    Errors,
    AtLimit,
    Pending,
    Drifted,
}

/// Interactive UI state for `:traces` (OTLP Receiver & Span Waterfall).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TracesViewState {
    pub selected_trace_id: Option<String>,
    pub selected_span_id: Option<String>,
    pub service_filter: Option<String>,
    pub errors_only: bool,
    pub min_duration_ms: Option<f64>,
}

/// Sub-tabs inside `:dns-probe`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum DnsProbeSubTab {
    #[default]
    Matrix,
    Ndots,
    Findings,
}

/// Interactive UI state for `:dns-probe`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DnsProbeViewState {
    pub sub_tab: DnsProbeSubTab,
    pub severity_filter: Option<clustivo_types::DnsProbeSeverity>,
    pub selected_service_key: Option<String>,
    /// Explicit user opt-in confirmation toggle before spawning an ephemeral debug pod.
    pub active_confirmed: bool,
}

/// Category filter pills inside `:auth-health`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum AuthHealthFilter {
    #[default]
    All,
    Critical,
    Warning,
    CertExpiry,
    MissingExec,
    InsecureTls,
}

/// Interactive UI state for `:auth-health`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthHealthViewState {
    pub filter: AuthHealthFilter,
    pub selected_context_key: Option<String>,
}

/// Active sub-tab inside `ActiveView::DeviceResources`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum DeviceResourcesSubTab {
    #[default]
    Overview,
    Claims,
    Templates,
    Classes,
    Slices,
}

/// Active sub-tab inside `ActiveView::ArgoCd`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ArgoCdSubTab {
    #[default]
    Dashboard,
    Favorites,
    Applications,
    AppSets,
    Projects,
    Rollouts,
    Settings,
}

/// Active sub-tab inside `ActiveView::FluxCd`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum FluxCdSubTab {
    #[default]
    Dashboard,
    Favorites,
    HelmReleases,
    Kustomizations,
    ResourceSets,
    ImageAuto,
    Notifications,
    Sources,
    Graph,
}

/// Status filter chips shared by Flux CD & Argo CD search bars (`FL-08`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum FluxStatusFilter {
    #[default]
    All,
    Failing,
    Reconciling,
    Suspended,
    Ready,
    Favorites,
}

/// Lineage presentation toggle on the Flux CD Dashboard (`FL-04`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum FluxLineageDisplayMode {
    #[default]
    Graph,
    Tree,
}

/// Active sub-tab inside `ActiveView::ExternalSecrets`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ExternalSecretsSubTab {
    #[default]
    Dashboard,
    ExternalSecrets,
    SecretStores,
    ClusterExternalSecrets,
    PushSecrets,
    Generators,
}

/// Active sub-tab inside `ActiveView::Cnpg`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CnpgSubTab {
    #[default]
    Dashboard,
    Clusters,
    Backups,
    Poolers,
    Databases,
}

/// Active sub-tab inside `ActiveView::OpenEverest`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum OpenEverestSubTab {
    #[default]
    Dashboard,
    Instances,
    Providers,
    Backups,
    Extensions,
}

/// Active sub-tab inside `ActiveView::Crossplane`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CrossplaneSubTab {
    #[default]
    Dag,
    PipelinesAndPackages,
    XrdsAndCompositions,
}

/// Readiness filter pill inside `ActiveView::Crossplane`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CrossplaneReadinessFilter {
    #[default]
    All,
    Ready,
    Degraded,
    Orphaned,
}

/// Action mode selector inside `ActiveView::WhatIf`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum WhatIfActionMode {
    #[default]
    Apply,
    Scale,
    Delete,
}

/// Per-instance UI state for `:what-if` (zero static globals!).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WhatIfUiState {
    pub action_mode: WhatIfActionMode,
    pub selected_target: Option<ObjectKey>,
    pub scale_replicas: i32,
}

impl Default for WhatIfUiState {
    fn default() -> Self {
        Self {
            action_mode: WhatIfActionMode::Apply,
            selected_target: None,
            scale_replicas: 2,
        }
    }
}

/// Active sub-tab inside the redesigned `ActiveView::Catalog`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CatalogSubTab {
    #[default]
    Clusters,
    Projects,
    Workspaces,
}

/// Layout view mode inside `ActiveView::Catalog`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CatalogViewMode {
    #[default]
    Grid,
    Table,
}

/// Status filter pill inside `ActiveView::Catalog`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CatalogStatusFilter {
    #[default]
    All,
    Connected,
    Attention,
    Production,
    Local,
    Pinned,
}

/// Sort key inside `ActiveView::Catalog`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CatalogSortBy {
    #[default]
    Name,
    Environment,
    Status,
    Version,
}

/// Crisp embedded 5×7 ASCII bitmap font rasterizer for headless PNG exports (`T4-35`).
#[cfg(feature = "rune-ui")]
fn truncate_bitmap_label(text: &str, max_chars: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= max_chars {
        text.to_owned()
    } else if max_chars <= 1 {
        chars.into_iter().take(max_chars).collect()
    } else {
        let mut s: String = chars.into_iter().take(max_chars - 1).collect();
        s.push('.');
        s
    }
}

#[cfg(feature = "rune-ui")]
fn draw_bitmap_text(buf: &mut image::RgbaImage, x: i32, y: i32, text: &str, color: [u8; 4]) {
    let (w, h) = (buf.width() as i32, buf.height() as i32);
    let mut cursor_x = x;
    for ch in text.chars() {
        let glyph = bitmap_glyph_5x7(ch);
        for (row_idx, bits) in glyph.iter().enumerate() {
            let py = y + row_idx as i32;
            if py < 0 || py >= h {
                continue;
            }
            for col_idx in 0..5 {
                if (bits & (1 << (4 - col_idx))) != 0 {
                    let px = cursor_x + col_idx;
                    if px >= 0 && px < w {
                        buf.put_pixel(px as u32, py as u32, image::Rgba(color));
                    }
                }
            }
        }
        cursor_x += 6;
    }
}

#[cfg(feature = "rune-ui")]
const fn bitmap_glyph_5x7(ch: char) -> [u8; 7] {
    match ch.to_ascii_uppercase() {
        'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'J' => [0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0C],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        '0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        '2' => [0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F],
        '3' => [0x1E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0x1E],
        '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        '5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        '6' => [0x0E, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x0E],
        '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
        '-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        '_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
        ':' => [0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00],
        '/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
        '(' => [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02],
        ')' => [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08],
        '%' => [0x19, 0x1A, 0x02, 0x04, 0x08, 0x0B, 0x13],
        ' ' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        _ => [0x0E, 0x11, 0x02, 0x04, 0x04, 0x00, 0x04],
    }
}

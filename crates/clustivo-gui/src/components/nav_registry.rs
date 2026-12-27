//! Single-source-of-truth navigation registry and 7 standardized Extension Slots
//! (`clustivo_ui_redesign.md` §4.3–4.4, §7.2).
//!
//! Pure data module — compiles cleanly under `--no-default-features` so headless tests,
//! command palette lookup, and shell/icon-rail parity share one canonical list of all
//! 49 [`ActiveView`] destinations.

use clustivo_types::{DetectedEcosystemModules, SidebarPersona};

use crate::state::{ActiveView, SidebarSectionId, ViewScope};

/// Canonical sidebar/rail grouping for a view (each [`ActiveView`] belongs to exactly one).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NavGroup {
    Core,
    Observe,
    Delivery,
    Security,
    Capacity,
    Platform,
    Addons,
    System,
}

impl NavGroup {
    pub const ALL: [Self; 8] = [
        Self::Core,
        Self::Observe,
        Self::Delivery,
        Self::Security,
        Self::Capacity,
        Self::Platform,
        Self::Addons,
        Self::System,
    ];

    /// Corresponding [`SidebarSectionId`] when mapped to a collapsible domain section.
    #[must_use]
    pub const fn sidebar_section(self) -> Option<SidebarSectionId> {
        match self {
            Self::Core => Some(SidebarSectionId::K8sWorkloads),
            Self::Observe => Some(SidebarSectionId::DomainObserve),
            Self::Delivery => Some(SidebarSectionId::DomainDelivery),
            Self::Security => Some(SidebarSectionId::DomainSecurity),
            Self::Capacity => Some(SidebarSectionId::DomainCapacity),
            Self::Platform => Some(SidebarSectionId::DomainPlatform),
            Self::Addons => Some(SidebarSectionId::EcosystemAddons),
            Self::System => None,
        }
    }

    /// URL-safe slug used for icon-rail flyout keys and analytics-free local UI state.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Observe => "observe",
            Self::Delivery => "delivery",
            Self::Security => "security",
            Self::Capacity => "capacity",
            Self::Platform => "platform",
            Self::Addons => "addons",
            Self::System => "system",
        }
    }
}

/// Global Mode section placement for `ViewScope::Global` views.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GlobalNavSection {
    Fleet,
    Tools,
    Utility,
}

/// Predicate controlling conditional visibility of auto-detected ecosystem Add-on views.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AddonPredicate {
    ArgoCd,
    FluxCd,
    ExternalSecrets,
    Cnpg,
    OpenEverest,
    Crossplane,
    DraOrGpu,
    KueueOrJobSet,
}

impl AddonPredicate {
    #[must_use]
    pub const fn is_detected(self, modules: DetectedEcosystemModules) -> bool {
        match self {
            Self::ArgoCd => modules.show_argo_cd_section(),
            Self::FluxCd => modules.flux_cd,
            Self::ExternalSecrets => modules.external_secrets,
            Self::Cnpg => modules.cnpg,
            Self::OpenEverest => modules.open_everest,
            Self::Crossplane => modules.crossplane,
            Self::DraOrGpu => modules.dra_or_gpu,
            Self::KueueOrJobSet => modules.show_kueue_section(),
        }
    }
}

/// Descriptor for a single navigation destination in [`NavRegistry`] (`NavContribution`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NavContribution {
    pub view: ActiveView,
    pub scope: ViewScope,
    pub group: NavGroup,
    pub global_section: Option<GlobalNavSection>,
    pub title_key: &'static str,
    pub icon_id: &'static str,
    pub developer_visible: bool,
    pub addon_predicate: Option<AddonPredicate>,
    pub k9s_aliases: &'static [&'static str],
}

/// Canonical single-source-of-truth list covering all 49 [`ActiveView`] destinations with
/// zero duplicates across groups.
pub const NAV_ITEMS: &[NavContribution] = &[
    // ── Core (3) ─────────────────────────────────────────────────────────────
    NavContribution {
        view: ActiveView::Pulse,
        scope: ViewScope::Cluster,
        group: NavGroup::Core,
        global_section: None,
        title_key: "nav.cluster_overview",
        icon_id: "pulse",
        developer_visible: true,
        addon_predicate: None,
        k9s_aliases: &["pulse", "pulses", "overview"],
    },
    NavContribution {
        view: ActiveView::Workloads,
        scope: ViewScope::Cluster,
        group: NavGroup::Core,
        global_section: None,
        title_key: "nav.workloads",
        icon_id: "pod",
        developer_visible: true,
        addon_predicate: None,
        k9s_aliases: &["po", "pod", "pods", "deploy", "workloads"],
    },
    NavContribution {
        view: ActiveView::AutoScaling,
        scope: ViewScope::Cluster,
        group: NavGroup::Core,
        global_section: None,
        title_key: "nav.autoscaling",
        icon_id: "daemon",
        developer_visible: true,
        addon_predicate: None,
        k9s_aliases: &["autoscaling", "hpa", "keda", "scale"],
    },
    // ── Observe (8) ──────────────────────────────────────────────────────────
    NavContribution {
        view: ActiveView::Topology,
        scope: ViewScope::Cluster,
        group: NavGroup::Observe,
        global_section: None,
        title_key: "nav.topology",
        icon_id: "observe",
        developer_visible: true,
        addon_predicate: None,
        k9s_aliases: &["topo", "topology"],
    },
    NavContribution {
        view: ActiveView::NodeTopology,
        scope: ViewScope::Cluster,
        group: NavGroup::Observe,
        global_section: None,
        title_key: "nav.node_topology",
        icon_id: "node",
        developer_visible: false,
        addon_predicate: None,
        k9s_aliases: &["nodetopo", "node-topology"],
    },
    NavContribution {
        view: ActiveView::Heatmap,
        scope: ViewScope::Cluster,
        group: NavGroup::Observe,
        global_section: None,
        title_key: "nav.heatmap",
        icon_id: "observe",
        developer_visible: true,
        addon_predicate: None,
        k9s_aliases: &["heatmap", "hm"],
    },
    NavContribution {
        view: ActiveView::XRay,
        scope: ViewScope::Cluster,
        group: NavGroup::Observe,
        global_section: None,
        title_key: "nav.xray",
        icon_id: "observe",
        developer_visible: true,
        addon_predicate: None,
        k9s_aliases: &["xray", "xr"],
    },
    NavContribution {
        view: ActiveView::PromQl,
        scope: ViewScope::Cluster,
        group: NavGroup::Observe,
        global_section: None,
        title_key: "nav.promql",
        icon_id: "pulse",
        developer_visible: true,
        addon_predicate: None,
        k9s_aliases: &["prom", "promql", "metrics"],
    },
    NavContribution {
        view: ActiveView::Timeline,
        scope: ViewScope::Cluster,
        group: NavGroup::Observe,
        global_section: None,
        title_key: "nav.timeline",
        icon_id: "events",
        developer_visible: true,
        addon_predicate: None,
        k9s_aliases: &["timeline", "tl"],
    },
    NavContribution {
        view: ActiveView::Traces,
        scope: ViewScope::Global,
        group: NavGroup::Observe,
        global_section: Some(GlobalNavSection::Tools),
        title_key: "nav.traces",
        icon_id: "observe",
        developer_visible: true,
        addon_predicate: None,
        k9s_aliases: &["traces", "otlp", "trace"],
    },
    NavContribution {
        view: ActiveView::DnsProbe,
        scope: ViewScope::Cluster,
        group: NavGroup::Observe,
        global_section: None,
        title_key: "nav.dns_probe",
        icon_id: "service",
        developer_visible: true,
        addon_predicate: None,
        k9s_aliases: &["dns", "dns-probe", "probe"],
    },
    NavContribution {
        view: ActiveView::Rca,
        scope: ViewScope::Cluster,
        group: NavGroup::Observe,
        global_section: None,
        title_key: "nav.rca",
        icon_id: "pulse",
        developer_visible: true,
        addon_predicate: None,
        k9s_aliases: &["rca", "playbook", "diagnose"],
    },
    // ── Delivery (5) ─────────────────────────────────────────────────────────
    NavContribution {
        view: ActiveView::Helm,
        scope: ViewScope::Cluster,
        group: NavGroup::Delivery,
        global_section: None,
        title_key: "nav.helm",
        icon_id: "helm",
        developer_visible: true,
        addon_predicate: None,
        k9s_aliases: &["helm", "hm-rel", "charts"],
    },
    NavContribution {
        view: ActiveView::Pipelines,
        scope: ViewScope::Cluster,
        group: NavGroup::Delivery,
        global_section: None,
        title_key: "nav.pipelines",
        icon_id: "job",
        developer_visible: true,
        addon_predicate: None,
        k9s_aliases: &["pipelines", "ci"],
    },
    NavContribution {
        view: ActiveView::TemplatesPreview,
        scope: ViewScope::Global,
        group: NavGroup::Delivery,
        global_section: Some(GlobalNavSection::Tools),
        title_key: "nav.templates_preview",
        icon_id: "config",
        developer_visible: true,
        addon_predicate: None,
        k9s_aliases: &["templates", "preview"],
    },
    NavContribution {
        view: ActiveView::GitOpsPr,
        scope: ViewScope::Cluster,
        group: NavGroup::Delivery,
        global_section: None,
        title_key: "nav.gitops_pr",
        icon_id: "ingress",
        developer_visible: true,
        addon_predicate: None,
        k9s_aliases: &["gitops", "pr"],
    },
    NavContribution {
        view: ActiveView::WhatIf,
        scope: ViewScope::Cluster,
        group: NavGroup::Delivery,
        global_section: None,
        title_key: "nav.what_if",
        icon_id: "config",
        developer_visible: true,
        addon_predicate: None,
        k9s_aliases: &["whatif", "what-if", "simulate"],
    },
    // ── Security (9) ─────────────────────────────────────────────────────────
    NavContribution {
        view: ActiveView::Sanitizer,
        scope: ViewScope::Cluster,
        group: NavGroup::Security,
        global_section: None,
        title_key: "nav.sanitizer",
        icon_id: "security",
        developer_visible: true,
        addon_predicate: None,
        k9s_aliases: &["san", "sanitizer", "popeye"],
    },
    NavContribution {
        view: ActiveView::Security,
        scope: ViewScope::Cluster,
        group: NavGroup::Security,
        global_section: None,
        title_key: "nav.security",
        icon_id: "security",
        developer_visible: false,
        addon_predicate: None,
        k9s_aliases: &["sec", "security", "vuln"],
    },
    NavContribution {
        view: ActiveView::Compliance,
        scope: ViewScope::Cluster,
        group: NavGroup::Security,
        global_section: None,
        title_key: "nav.compliance",
        icon_id: "security",
        developer_visible: false,
        addon_predicate: None,
        k9s_aliases: &["compliance", "cis", "nsa"],
    },
    NavContribution {
        view: ActiveView::PolicyReports,
        scope: ViewScope::Cluster,
        group: NavGroup::Security,
        global_section: None,
        title_key: "nav.policy_reports",
        icon_id: "security",
        developer_visible: false,
        addon_predicate: None,
        k9s_aliases: &["policy", "polr"],
    },
    NavContribution {
        view: ActiveView::AttackPaths,
        scope: ViewScope::Cluster,
        group: NavGroup::Security,
        global_section: None,
        title_key: "nav.attack_paths",
        icon_id: "security",
        developer_visible: false,
        addon_predicate: None,
        k9s_aliases: &["attack", "paths"],
    },
    NavContribution {
        view: ActiveView::RuntimeSecurity,
        scope: ViewScope::Cluster,
        group: NavGroup::Security,
        global_section: None,
        title_key: "nav.runtime_sec",
        icon_id: "security",
        developer_visible: false,
        addon_predicate: None,
        k9s_aliases: &["falco", "runtime"],
    },
    NavContribution {
        view: ActiveView::Rbac,
        scope: ViewScope::Cluster,
        group: NavGroup::Security,
        global_section: None,
        title_key: "nav.rbac",
        icon_id: "rbac",
        developer_visible: true,
        addon_predicate: None,
        k9s_aliases: &["rbac", "whocan"],
    },
    NavContribution {
        view: ActiveView::Reachability,
        scope: ViewScope::Cluster,
        group: NavGroup::Security,
        global_section: None,
        title_key: "nav.reachability",
        icon_id: "service",
        developer_visible: true,
        addon_predicate: None,
        k9s_aliases: &["reach", "netpol-matrix"],
    },
    NavContribution {
        view: ActiveView::Upgrade,
        scope: ViewScope::Cluster,
        group: NavGroup::Security,
        global_section: None,
        title_key: "nav.upgrade",
        icon_id: "updates",
        developer_visible: false,
        addon_predicate: None,
        k9s_aliases: &["upgrade", "deprecations"],
    },
    // ── Capacity (4) ─────────────────────────────────────────────────────────
    NavContribution {
        view: ActiveView::Capacity,
        scope: ViewScope::Cluster,
        group: NavGroup::Capacity,
        global_section: None,
        title_key: "nav.capacity",
        icon_id: "capacity",
        developer_visible: false,
        addon_predicate: None,
        k9s_aliases: &["cap", "capacity", "cost"],
    },
    NavContribution {
        view: ActiveView::Images,
        scope: ViewScope::Cluster,
        group: NavGroup::Capacity,
        global_section: None,
        title_key: "nav.images",
        icon_id: "pod",
        developer_visible: true,
        addon_predicate: None,
        k9s_aliases: &["images", "img"],
    },
    NavContribution {
        view: ActiveView::Orphans,
        scope: ViewScope::Cluster,
        group: NavGroup::Capacity,
        global_section: None,
        title_key: "nav.orphans",
        icon_id: "capacity",
        developer_visible: false,
        addon_predicate: None,
        k9s_aliases: &["orphans", "unused"],
    },
    NavContribution {
        view: ActiveView::PvcDisk,
        scope: ViewScope::Cluster,
        group: NavGroup::Capacity,
        global_section: None,
        title_key: "nav.volume_usage",
        icon_id: "storage",
        developer_visible: false,
        addon_predicate: None,
        k9s_aliases: &["disk", "pvcdisk"],
    },
    // ── Platform / Global Fleet (7) ──────────────────────────────────────────
    NavContribution {
        view: ActiveView::Catalog,
        scope: ViewScope::Global,
        group: NavGroup::Platform,
        global_section: Some(GlobalNavSection::Fleet),
        title_key: "nav.catalog",
        icon_id: "catalog",
        developer_visible: true,
        addon_predicate: None,
        k9s_aliases: &["catalog", "clusters", "ctx"],
    },
    NavContribution {
        view: ActiveView::Fleet,
        scope: ViewScope::Global,
        group: NavGroup::Platform,
        global_section: Some(GlobalNavSection::Fleet),
        title_key: "nav.fleet",
        icon_id: "fleet",
        developer_visible: false,
        addon_predicate: None,
        k9s_aliases: &["fleet"],
    },
    NavContribution {
        view: ActiveView::AuthHealth,
        scope: ViewScope::Global,
        group: NavGroup::Platform,
        global_section: Some(GlobalNavSection::Fleet),
        title_key: "nav.auth_health",
        icon_id: "rbac",
        developer_visible: true,
        addon_predicate: None,
        k9s_aliases: &["auth", "auth-health", "certs"],
    },
    NavContribution {
        view: ActiveView::Federation,
        scope: ViewScope::Global,
        group: NavGroup::Platform,
        global_section: Some(GlobalNavSection::Fleet),
        title_key: "nav.federation",
        icon_id: "globe",
        developer_visible: false,
        addon_predicate: None,
        k9s_aliases: &["fed", "federation"],
    },
    NavContribution {
        view: ActiveView::LocalClusters,
        scope: ViewScope::Global,
        group: NavGroup::Platform,
        global_section: Some(GlobalNavSection::Fleet),
        title_key: "nav.local_clusters",
        icon_id: "node",
        developer_visible: true,
        addon_predicate: None,
        k9s_aliases: &["local", "kind", "k3d"],
    },
    NavContribution {
        view: ActiveView::TeamSync,
        scope: ViewScope::Global,
        group: NavGroup::Platform,
        global_section: Some(GlobalNavSection::Fleet),
        title_key: "nav.team_sync",
        icon_id: "fleet",
        developer_visible: false,
        addon_predicate: None,
        k9s_aliases: &["sync", "team-sync"],
    },
    NavContribution {
        view: ActiveView::Compare,
        scope: ViewScope::Global,
        group: NavGroup::Platform,
        global_section: Some(GlobalNavSection::Fleet),
        title_key: "nav.compare",
        icon_id: "fleet",
        developer_visible: true,
        addon_predicate: None,
        k9s_aliases: &["compare", "env-diff"],
    },
    NavContribution {
        view: ActiveView::AiPanel,
        scope: ViewScope::Global,
        group: NavGroup::Platform,
        global_section: Some(GlobalNavSection::Tools),
        title_key: "nav.ai_agent",
        icon_id: "ai",
        developer_visible: true,
        addon_predicate: None,
        k9s_aliases: &["ai", "ask"],
    },
    // ── Auto-detected Ecosystem Add-ons (8) ──────────────────────────────────
    NavContribution {
        view: ActiveView::ArgoCd,
        scope: ViewScope::Cluster,
        group: NavGroup::Addons,
        global_section: None,
        title_key: "nav.argocd",
        icon_id: "argocd",
        developer_visible: true,
        addon_predicate: Some(AddonPredicate::ArgoCd),
        k9s_aliases: &["argo", "argocd", "rollouts"],
    },
    NavContribution {
        view: ActiveView::FluxCd,
        scope: ViewScope::Cluster,
        group: NavGroup::Addons,
        global_section: None,
        title_key: "nav.fluxcd",
        icon_id: "fluxcd",
        developer_visible: true,
        addon_predicate: Some(AddonPredicate::FluxCd),
        k9s_aliases: &["flux", "fluxcd"],
    },
    NavContribution {
        view: ActiveView::ExternalSecrets,
        scope: ViewScope::Cluster,
        group: NavGroup::Addons,
        global_section: None,
        title_key: "nav.external_secrets",
        icon_id: "external-secrets",
        developer_visible: true,
        addon_predicate: Some(AddonPredicate::ExternalSecrets),
        k9s_aliases: &["eso", "external-secrets"],
    },
    NavContribution {
        view: ActiveView::Cnpg,
        scope: ViewScope::Cluster,
        group: NavGroup::Addons,
        global_section: None,
        title_key: "nav.cnpg",
        icon_id: "cnpg",
        developer_visible: true,
        addon_predicate: Some(AddonPredicate::Cnpg),
        k9s_aliases: &["cnpg", "pg", "postgres"],
    },
    NavContribution {
        view: ActiveView::OpenEverest,
        scope: ViewScope::Cluster,
        group: NavGroup::Addons,
        global_section: None,
        title_key: "nav.openeverest",
        icon_id: "openeverest",
        developer_visible: true,
        addon_predicate: Some(AddonPredicate::OpenEverest),
        k9s_aliases: &["everest", "openeverest"],
    },
    NavContribution {
        view: ActiveView::Crossplane,
        scope: ViewScope::Cluster,
        group: NavGroup::Addons,
        global_section: None,
        title_key: "nav.crossplane",
        icon_id: "crd",
        developer_visible: false,
        addon_predicate: Some(AddonPredicate::Crossplane),
        k9s_aliases: &["crossplane", "xp"],
    },
    NavContribution {
        view: ActiveView::DeviceResources,
        scope: ViewScope::Cluster,
        group: NavGroup::Addons,
        global_section: None,
        title_key: "nav.device_resources",
        icon_id: "dra",
        developer_visible: true,
        addon_predicate: Some(AddonPredicate::DraOrGpu),
        k9s_aliases: &["dra", "gpu", "devices"],
    },
    NavContribution {
        view: ActiveView::Kueue,
        scope: ViewScope::Cluster,
        group: NavGroup::Addons,
        global_section: None,
        title_key: "nav.kueue",
        icon_id: "dra",
        developer_visible: true,
        addon_predicate: Some(AddonPredicate::KueueOrJobSet),
        k9s_aliases: &["kueue", "jobset"],
    },
    // ── System Utilities (3) ─────────────────────────────────────────────────
    NavContribution {
        view: ActiveView::ErrorLogs,
        scope: ViewScope::Global,
        group: NavGroup::System,
        global_section: Some(GlobalNavSection::Utility),
        title_key: "nav.error_logs",
        icon_id: "errors",
        developer_visible: true,
        addon_predicate: None,
        k9s_aliases: &["errors", "activity", "logs-app"],
    },
    NavContribution {
        view: ActiveView::Updates,
        scope: ViewScope::Global,
        group: NavGroup::System,
        global_section: Some(GlobalNavSection::Tools),
        title_key: "nav.updates",
        icon_id: "updates",
        developer_visible: true,
        addon_predicate: None,
        k9s_aliases: &["updates", "about"],
    },
    NavContribution {
        view: ActiveView::Settings,
        scope: ViewScope::Global,
        group: NavGroup::System,
        global_section: Some(GlobalNavSection::Tools),
        title_key: "nav.settings",
        icon_id: "settings",
        developer_visible: true,
        addon_predicate: None,
        k9s_aliases: &["settings", "prefs", "config"],
    },
];

/// Thin read-only query facade over [`NAV_ITEMS`] shared by both Sidebar and Icon Rail.
#[derive(Clone, Copy, Debug, Default)]
pub struct NavRegistry;

impl NavRegistry {
    #[must_use]
    pub const fn all() -> &'static [NavContribution] {
        NAV_ITEMS
    }

    #[must_use]
    pub fn find(view: ActiveView) -> Option<&'static NavContribution> {
        NAV_ITEMS.iter().find(|item| item.view == view)
    }

    #[must_use]
    pub fn views_in_group(
        group: NavGroup,
        persona: SidebarPersona,
        modules: DetectedEcosystemModules,
    ) -> Vec<&'static NavContribution> {
        NAV_ITEMS
            .iter()
            .filter(|item| item.group == group)
            .filter(|item| persona == SidebarPersona::Operator || item.developer_visible)
            .filter(|item| {
                item.addon_predicate
                    .is_none_or(|pred| pred.is_detected(modules))
            })
            .collect()
    }

    #[must_use]
    pub fn global_views(
        section: GlobalNavSection,
        persona: SidebarPersona,
    ) -> Vec<&'static NavContribution> {
        NAV_ITEMS
            .iter()
            .filter(|item| item.scope == ViewScope::Global && item.global_section == Some(section))
            .filter(|item| persona == SidebarPersona::Operator || item.developer_visible)
            .collect()
    }

    #[must_use]
    pub fn detected_addons(
        persona: SidebarPersona,
        modules: DetectedEcosystemModules,
    ) -> Vec<&'static NavContribution> {
        Self::views_in_group(NavGroup::Addons, persona, modules)
    }
}

// ── 7 Standardized Shell Extension Slots ─────────────────────────────────────

/// Identifiers for the 7 standardized Clustivo Shell Extension Slots (`§4.3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExtensionSlotKind {
    NavRegistry,
    PulseWidgetSlot,
    TableToolSlot,
    InspectorTabSlot,
    BottomDockSlot,
    PaletteProvider,
    SystemContextBannerSlot,
}

/// Pure-data descriptor documenting each Extension Slot contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtensionSlotSpec {
    pub kind: ExtensionSlotKind,
    pub id: &'static str,
    pub host_surface: &'static str,
    pub description: &'static str,
}

/// All 7 standardized shell extension slots ready for Phase 2–4 adoption.
pub const EXTENSION_SLOTS: [ExtensionSlotSpec; 7] = [
    ExtensionSlotSpec {
        kind: ExtensionSlotKind::NavRegistry,
        id: "shell.nav_registry",
        host_surface: "Sidebar + Icon Rail + Global Hub",
        description: "Single-source-of-truth navigation items with scope, persona, and auto-detect predicates.",
    },
    ExtensionSlotSpec {
        kind: ExtensionSlotKind::PulseWidgetSlot,
        id: "pulse.widget_slot",
        host_surface: "Cluster Overview (Tier 3 diagnostic cards)",
        description: "Pluggable overview triage/diagnostic cards below Resource Allocation.",
    },
    ExtensionSlotSpec {
        kind: ExtensionSlotKind::TableToolSlot,
        id: "table.tool_slot",
        host_surface: "Resource Table Tools menu & collapsible alert strip",
        description: "Overflow tools and compact alert strips without expanding the primary filter row.",
    },
    ExtensionSlotSpec {
        kind: ExtensionSlotKind::InspectorTabSlot,
        id: "inspector.tab_slot",
        host_surface: "Inspector Drawer & Wide Modal tab bar",
        description: "Kind-scoped inspector tabs (max 5 visible directly, overflow in More Tabs).",
    },
    ExtensionSlotSpec {
        kind: ExtensionSlotKind::BottomDockSlot,
        id: "dock.tab_slot",
        host_surface: "Bottom Dock tab strip",
        description: "Streaming or interactive dock panes (logs, terminal, port-forwards, audit, extensions).",
    },
    ExtensionSlotSpec {
        kind: ExtensionSlotKind::PaletteProvider,
        id: "palette.provider",
        host_surface: "Command Palette (Cmd/Ctrl+K, :, >, @, #, !)",
        description: "Structured command/alias/query contributions across clusters and namespaces.",
    },
    ExtensionSlotSpec {
        kind: ExtensionSlotKind::SystemContextBannerSlot,
        id: "shell.system_context_banner",
        host_surface: "Global strip below 3px Production perimeter",
        description: "Persistent context banners (RBAC impersonation, Air-Gapped mode, Sign-In Needed, Updates).",
    },
];

/// Slot 2: Overview diagnostic card metadata for `pulse.rs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PulseWidgetSlot {
    pub id: &'static str,
    pub title_key: &'static str,
    pub priority: u8,
    pub requires_metrics_server: bool,
}

/// Slot 3: Overflow tool & alert-strip metadata for `table.rs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TableToolSlot {
    pub id: &'static str,
    pub label_key: &'static str,
    pub icon_id: &'static str,
    pub supports_alert_strip: bool,
    pub mutating: bool,
}

/// Slot 4: Kind-scoped tab contribution metadata for `inspector.rs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InspectorTabSlot {
    pub id: &'static str,
    pub label_key: &'static str,
    pub primary_slot: bool,
    pub target_kinds: &'static [&'static str],
}

/// Slot 5: Streaming/interactive pane contribution metadata for Bottom Dock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BottomDockSlot {
    pub id: &'static str,
    pub label_key: &'static str,
    pub icon_id: &'static str,
    pub supports_popout: bool,
}

/// Slot 6: Command Palette prefix/alias provider metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaletteProvider {
    pub id: &'static str,
    pub prefix: Option<char>,
    pub description_key: &'static str,
}

/// Slot 7: Persistent global context banner metadata (impersonation, air-gapped, auth, update).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemContextBannerSlot {
    pub id: &'static str,
    pub priority: u8,
    pub dismissible: bool,
    pub enforces_read_only: bool,
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn nav_registry_covers_all_49_views_with_zero_duplicates_and_exact_scopes() {
        assert_eq!(ActiveView::ALL.len(), 49);
        assert_eq!(NAV_ITEMS.len(), ActiveView::ALL.len());

        let mut seen = HashSet::new();
        for item in NAV_ITEMS {
            assert!(
                seen.insert(item.view),
                "duplicate view in NAV_ITEMS: {:?}",
                item.view
            );
            assert_eq!(
                item.scope,
                item.view.scope(),
                "scope mismatch for {:?}",
                item.view
            );
            if item.scope == ViewScope::Global {
                assert!(
                    item.global_section.is_some(),
                    "global view {:?} missing global_section",
                    item.view
                );
            }
            assert!(
                !item.k9s_aliases.is_empty(),
                "view {:?} should expose at least one k9s alias",
                item.view
            );
        }

        for view in ActiveView::ALL {
            assert!(
                seen.contains(&view),
                "ActiveView::{view:?} missing from NAV_ITEMS"
            );
        }
    }

    #[test]
    fn nav_registry_respects_developer_persona_global_scope_and_addons() {
        let none = DetectedEcosystemModules::default();
        assert!(NavRegistry::detected_addons(SidebarPersona::Operator, none).is_empty());

        let all_modules = DetectedEcosystemModules {
            argo_cd: true,
            argo_rollouts: true,
            flux_cd: true,
            external_secrets: true,
            cnpg: true,
            open_everest: true,
            crossplane: true,
            dra_or_gpu: true,
            kueue: true,
            jobset: true,
            ..Default::default()
        };
        let op_addons = NavRegistry::detected_addons(SidebarPersona::Operator, all_modules);
        assert_eq!(op_addons.len(), 8);

        let dev_addons = NavRegistry::detected_addons(SidebarPersona::Developer, all_modules);
        assert!(dev_addons.iter().any(|i| i.view == ActiveView::ArgoCd));
        assert!(!dev_addons.iter().any(|i| i.view == ActiveView::Crossplane));

        let dev_security =
            NavRegistry::views_in_group(NavGroup::Security, SidebarPersona::Developer, all_modules);
        assert!(dev_security.iter().any(|i| i.view == ActiveView::Sanitizer));
        assert!(
            !dev_security
                .iter()
                .any(|i| i.view == ActiveView::Compliance)
        );

        let global_fleet =
            NavRegistry::global_views(GlobalNavSection::Fleet, SidebarPersona::Developer);
        assert!(global_fleet.iter().any(|i| i.view == ActiveView::Catalog));
        assert!(!global_fleet.iter().any(|i| i.view == ActiveView::Fleet));

        let global_utility =
            NavRegistry::global_views(GlobalNavSection::Utility, SidebarPersona::Developer);
        assert!(
            global_utility
                .iter()
                .any(|i| i.view == ActiveView::ErrorLogs)
        );
    }

    #[test]
    fn defines_all_seven_extension_slots() {
        assert_eq!(EXTENSION_SLOTS.len(), 7);
        let kinds: HashSet<ExtensionSlotKind> = EXTENSION_SLOTS.iter().map(|s| s.kind).collect();
        assert_eq!(kinds.len(), 7);
        for expected in [
            ExtensionSlotKind::NavRegistry,
            ExtensionSlotKind::PulseWidgetSlot,
            ExtensionSlotKind::TableToolSlot,
            ExtensionSlotKind::InspectorTabSlot,
            ExtensionSlotKind::BottomDockSlot,
            ExtensionSlotKind::PaletteProvider,
            ExtensionSlotKind::SystemContextBannerSlot,
        ] {
            assert!(kinds.contains(&expected), "missing slot {expected:?}");
        }
    }
}

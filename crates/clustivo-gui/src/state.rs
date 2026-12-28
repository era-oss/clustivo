//! UI-framework-agnostic application state machine for Clustivo.
//!
//! Compiles cleanly both with the default `rune-ui` feature and with `--no-default-features`
//! for fast headless state/logic unit testing.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
#[cfg(feature = "rune-ui")]
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clustivo_core::{ClustivoDiagnosticEnv, ConfirmationLevel, MutationAction, SafetyGuard};
use clustivo_platform::{
    DiagnosticRingBuffer, LATEST_SCHEMA_VERSION, StandardPaths, current_build_target,
    current_git_sha, current_session_id, global_breadcrumbs, global_diagnostic_ring,
    merge_burst_detail,
};
use clustivo_types::{
    AiActionProposal, AiAgentInfo, AiEvent, AiProviderKind, AiWorkloadsReport, AppConfig, AppError,
    AppErrorLogEntry, AppErrorLogFilter, AppErrorLogOrigin, AppErrorSessionFilter,
    AppErrorSeverity, AppErrorSource, AppProject, ArgoCdDashboardReport, ArgoRolloutAction,
    ArgoSyncOptions, AttackPathReport, AutoFixPatchProposal, AutoScalingReport,
    BillingCsvImportRequest, BillingImportSummary, BillingProviderKind,
    BillingReconciliationReport, BreakGlassDuration, BreakGlassUnlockState, CapacityRow,
    CapacityRowLevel, CapiInventoryReport, CaseRedactedLogExcerpt, ChangeTimelineEntry,
    ChangeTimelineKind, CloudIamReport, CloudProviderKind, ClusterCatalogEntry,
    ClusterConnectionState, ClusterEnvironment, ClusterId, ClusterWorkspaceDef,
    CnpgDashboardReport, ColumnFilterExpr, CompareEnvironmentTarget, ComplianceFramework,
    ComplianceScorecard, ConfigSnapshotDiff, ConfigSnapshotMeta, ContainerTailChunk,
    ControlPlaneHealth, CoreCommand, CoreEvent, CorrelatedIncident, CrossplaneMutationAction,
    CrossplaneReport, CustomGvkViewConfig, CustomThemeSpec, DaemonStatusInfo,
    DetectedEcosystemModules, DeviceResourcesReport, DiagnosticExportFormat,
    DiscoveredCloudCluster, DnsProbeReport, DnsProbeSeverity, DrainOptions,
    EnvironmentCompareMatrix, EphemeralContainerSpec, ErrorKind, EsoDashboardReport,
    FalcoWebhookReceiverState, FavoriteResourceRef, FederationReport, FluxDashboardReport,
    GitOpsFleetMatrix, GitOpsPrRequest, GitOpsPrResult, GitOpsProvenanceChain, GitOpsTool,
    GlobalSearchQuery, HealthLevel, HelmChartReadme, HelmChartSearchHit, HelmDiffLine,
    HelmDiffLineKind, HelmInstallSpec, HelmLiveDriftReport, HelmReleaseDetail, HelmReleaseSummary,
    HelmRepoEntry, HelmRevisionDiff, HelmTemplateDryRunResult, HelmUpgradeSpec,
    HttpBenchmarkResult, HttpDiagnosticBenchResult, HubbleFlowBatch, HubbleStreamFilter,
    ImageInspectSource, ImageInventoryReport, ImageLayerInspectionReport, ImpersonationSpec,
    KeymapBinding, KubeconfigAuthHealthReport, KubeconfigPermissionFinding, KubectlCommandSpec,
    KubeletNodeStats, KueueDashboardReport, Language, LocalClusterActionResult,
    LocalClusterActionSpec, LocalClusterProviderStatus, LocalDevClusterInfo, LocalDriftEntry,
    LogChunk, LogLine, LogSeverity, LogStreamId, LogStreamSpec, LogTarget, McpServerState,
    MetricsSeries, MultiClusterCompareSpec, NamespaceScope, NodeTaintLabelPatch, NodeTopology,
    ObjectKey, OpenApiSchemaDoc, OpenCostAllocation, OpenEverestDashboardReport,
    OpenedCaseReplaySummary, OperatorKind, OperatorMicroViewSummary, OptimizationPlan,
    OrphanDeleteResult, OrphanSweepReport, OtlpReceiverConfig, PipelineHubReport, PlatformProfile,
    PluginActionDef, PluginExecutionResult, PodCertificateRequestInfo, PodStartupWaterfall,
    PodTriageCard, PolicyEvaluationReport, PolicyReportSummary, PortForwardId, PortForwardSpec,
    PortForwardState, PortForwardStatus, PortForwardTarget, ProgressiveDeliveryAction,
    PromQlQueryKind, PromQlQueryResult, PromQlQuerySpec, PrometheusAlert, PvcDiskUsageRow,
    REPLAY_CLUSTER_ID_PREFIX, RbacEffectiveSummary, RbacSubjectTree, RcaDossier, RcaExportFormat,
    RcaPlaybookKind, RcaPlaybookRequest, ReachabilityMatrix, RedactedSecret, ResourceCategory,
    ResourceKindRef, ResourceRecord, ResourceUid, RightsizingRecommendation, RoProxyAuditSummary,
    RuntimeSecurityReport, SanitizerReport, SanitizerSeverity, SavedPromQlSnippet,
    SecretPatchEntry, SecurityReportSummary, SessionImpersonationState, SidebarPersona,
    SlicedExportResult, SshConfigHost, StrandedCapacityReport, SyncConflictResolution,
    TeamSyncConfig, TeamSyncSpaceSummary, TeamSyncStatusReport, TemplatePreviewReport,
    TemplatePreviewRequest, TerminalSessionId, TerminalSize, TerminalTarget, ThemeKind,
    TlsCertInfo, TopologyGraph, TopologyLayoutKind, TopologyOverlayMode, TraceAnalyticsReport,
    TrafficEdgeMetric, TrafficInterceptMode, TrafficInterceptTool, TrafficInterceptToolStatus,
    TrustedWasmPublisherKey, UpdateChannel, UpdateStatusSnapshot, UpgradeReadinessReport,
    VClusterLineageReport, VtGridSnapshot, WasmCatalogInstallRequest, WasmCatalogSnapshot,
    WasmCatalogSource, WasmExtensionInstallSpec, WasmExtensionSummary, WasmHostDispatchRequest,
    WasmHostDispatchResult, WebServerConfig, WebServerState, WebhookAuditReport, WhatIfAction,
    WhatIfImpactReport, WhatIfSimulationRequest, XRayTreeNode, YamlBlameReport,
    YamlTemplateCategory, YamlTemplateEntry,
};

pub use crate::state_models::{
    ArgoCdSubTab, AuthHealthFilter, AuthHealthViewState, AutoScalingAttentionFilter,
    BottomDockPreset, BreakGlassModalState, CapacitySubTab, CatalogSortBy, CatalogStatusFilter,
    CatalogSubTab, CatalogViewMode, CnpgSubTab, ConflictMergeState, ContainerFileBrowserState,
    CrossplaneReadinessFilter, CrossplaneSubTab, DeviceResourcesSubTab, DiffSubMode,
    DirtyYamlGuardAction, DnsProbeSubTab, DnsProbeViewState, DrainDialogState,
    ExternalSecretsSubTab, FluxCdSubTab, FluxLineageDisplayMode, FluxStatusFilter,
    GlobalSearchModalState, HeatmapColorBy, HeatmapGroupBy, InspectorPresentationMode,
    InspectorYamlSubMode, JsonPathBarState, KueueSubTab, LARGE_YAML_DEBOUNCE_THRESHOLD_BYTES,
    LogContainerOption, LogsPresentationMode, OpenEverestSubTab, PersistedUiWorkspaceState,
    PodResizeModalState, PromQlSubTab, PromQlWindowMode, RbacPerm, SecretEditRow, SecuritySubTab,
    SettingsSubTab, SidebarPinnedItem, SidebarSectionId, SignInHint, StructuredResourceForm,
    SweepAllState, TimelineSubTab, TracesViewState, TrafficInterceptModalState, TrivyScanMode,
    WhatIfActionMode, WhatIfUiState, WorkspaceTab, YamlCrossRef, active_view_from_slug,
    active_view_to_slug, apply_form_to_json_value, apply_form_to_yaml,
    build_rightsizing_patch_yaml, collect_dynamic_extra_columns, crd_domain_for_group,
    csv_escape_cell, default_promql_snippets, derive_workload_name_from_raw_json,
    expand_external_link_template, expand_external_link_template_full,
    expand_external_link_template_with_context, export_jsonpath_csv_safe, export_topology_pdf,
    export_topology_svg, extract_node_taints, extract_pod_containers, extract_pod_log_containers,
    extract_pod_resizable_containers, extract_yaml_cross_refs, format_utc_hms, match_traffic_edge,
    merge_helm_schema_field_into_yaml, parse_log_timestamp_epoch_ms, parse_sign_in_hint,
    parse_yaml_to_form, remove_filter_chip, strip_distro_version, tokenize_filter_chips,
    validate_yaml_syntax,
};

#[cfg(feature = "rune-ui")]
pub use crate::state_models::export_topology_png;

pub const FONT_SCALE_DEFAULT: f32 = 1.0;
pub const MAX_LOG_RING_LINES: usize = 5_000;
pub const MAX_LOG_RING_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_TIMELINE_ENTRIES: usize = 2_000;
pub const MAX_AI_MESSAGES: usize = 200;
const MAX_AI_MESSAGE_BYTES: usize = 512 * 1024;
const MAX_AI_TOTAL_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_AI_TOOL_NOTICES: usize = 100;
pub const MAX_AI_PENDING_PROPOSALS: usize = 50;
pub const MAX_MINIMIZED_DRAWERS: usize = 12;
pub const MAX_WORKSPACE_TABS: usize = 20;
pub const MAX_STOPPED_PORT_FORWARDS: usize = 50;
pub const MAX_COLLAPSED_UI_IDS: usize = 1_000;
const TIMELINE_EVICT_HYSTERESIS: usize = 256;
pub const DEFAULT_TOAST_TTL_MS: u64 = 4_500;
pub const ERROR_LOGS_PAGE_SIZE: usize = 50;
pub const MAX_GUI_APP_ERROR_LOGS: usize = 500;
const APP_ERROR_BURST_COLLAPSE_WINDOW_MS: i64 = 60_000;
const APP_ERROR_ECHO_WINDOW_MS: i64 = 2_000;
const SYNTHETIC_ERROR_ID_BIT: u64 = 1_u64 << 63;

fn zeroize_string(buf: &mut String) {
    #[cfg(feature = "rune-ui")]
    {
        use zeroize::Zeroize;
        buf.zeroize();
    }
    #[cfg(not(feature = "rune-ui"))]
    {
        buf.clear();
    }
}

/// Zero-allocation case-insensitive ASCII substring check.
#[inline]
fn contains_ascii_ci(haystack: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    let nb = needle_lower.as_bytes();
    let hb = haystack.as_bytes();
    if nb.len() > hb.len() {
        return false;
    }
    hb.windows(nb.len()).any(|w| w.eq_ignore_ascii_case(nb))
}

/// Zero-allocation case-insensitive fuzzy subsequence scorer for Command Palette ranking (`F-02.3`).
/// Rewards exact prefix matches, contiguous character runs, word-boundary starts, and concise targets.
fn fuzzy_match_score(haystack: &str, needle_lower: &str) -> Option<i32> {
    if needle_lower.is_empty() {
        return Some(0);
    }
    if haystack.is_ascii() && needle_lower.is_ascii() {
        let hb = haystack.as_bytes();
        let nb = needle_lower.as_bytes();
        if nb.len() > hb.len() {
            return None;
        }
        let mut score = 0_i32;
        let mut hi = 0_usize;
        let mut prev_match: Option<usize> = None;
        for &nc in nb {
            let mut found = None;
            while hi < hb.len() {
                if hb[hi].to_ascii_lowercase() == nc {
                    found = Some(hi);
                    hi += 1;
                    break;
                }
                hi += 1;
            }
            let pos = found?;
            score += 10;
            if pos == 0 {
                score += 24;
            } else if matches!(hb[pos - 1], b' ' | b'-' | b'_' | b'/' | b':' | b'.') {
                score += 14;
            }
            if let Some(prev) = prev_match {
                if pos == prev + 1 {
                    score += 12;
                } else {
                    score -= (pos - prev - 1).min(8) as i32;
                }
            }
            prev_match = Some(pos);
        }
        if contains_ascii_ci(haystack, needle_lower) {
            score += 30;
        }
        score -= (hb.len().saturating_sub(nb.len())).min(30) as i32;
        return Some(score);
    }

    // Streaming Unicode fallback without allocating `Vec<char>` or lowercased `String`.
    let mut score = 0_i32;
    let mut hay_iter = haystack.chars().flat_map(char::to_lowercase);
    let mut hay_pos = 0_usize;
    let mut prev_char: Option<char> = None;
    let mut prev_match: Option<usize> = None;
    let mut needle_len = 0_usize;

    for nc in needle_lower.chars() {
        needle_len += 1;
        let mut found_pos = None;
        let mut matched_prev = None;
        for hc in hay_iter.by_ref() {
            let cur_pos = hay_pos;
            hay_pos += 1;
            if hc == nc {
                found_pos = Some(cur_pos);
                matched_prev = prev_char;
                prev_char = Some(hc);
                break;
            }
            prev_char = Some(hc);
        }
        let pos = found_pos?;
        score += 10;
        if pos == 0 {
            score += 24;
        } else if matched_prev.is_some_and(|p| matches!(p, ' ' | '-' | '_' | '/' | ':' | '.')) {
            score += 14;
        }
        if let Some(prev) = prev_match {
            if pos == prev + 1 {
                score += 12;
            } else {
                score -= (pos - prev - 1).min(8) as i32;
            }
        }
        prev_match = Some(pos);
    }
    let hay_len = hay_pos + hay_iter.count();
    score -= (hay_len.saturating_sub(needle_len)).min(30) as i32;
    Some(score)
}

fn log_line_byte_size(line: &LogLine) -> usize {
    line.raw_text.as_deref().map_or(0, str::len)
        + line.plain_text.len()
        + line.pod_name.len()
        + line.container_name.len()
        + line.timestamp_rfc3339.as_ref().map_or(0, String::len)
        + line.spans.len() * std::mem::size_of::<clustivo_types::LogSpan>()
}

/// Clamps UI font scale to the supported `0.9..=1.3` range.
#[must_use]
pub fn clamp_font_scale(scale: f32) -> f32 {
    if scale.is_finite() {
        scale.clamp(0.9, 1.3)
    } else {
        FONT_SCALE_DEFAULT
    }
}

/// Sanitizes an export filename to a single safe basename component, stripping `/`, `\`, `..`,
/// drive prefixes (`:`), and control characters (`SEC-14`).
#[must_use]
pub fn sanitize_export_filename(filename: &str) -> String {
    let tail = filename.rsplit(['/', '\\']).next().unwrap_or("").trim();
    if tail.is_empty() || tail == "." || tail == ".." {
        return "export.txt".to_owned();
    }
    let cleaned: String = tail
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '/' | '\\' | ':'))
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let collapsed = cleaned.replace("..", "_");
    let trimmed = collapsed.trim_matches('.');
    if trimmed.is_empty() || !trimmed.chars().any(|c| c.is_ascii_alphanumeric()) {
        "export.txt".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Computes an atomic export destination strictly inside the Clustivo `exports/` directory
/// using [`sanitize_export_filename`] (`SEC-14`).
#[must_use]
pub fn default_export_path(filename: &str) -> std::path::PathBuf {
    let base = StandardPaths::resolve()
        .map(|p| p.data_dir.join("exports"))
        .unwrap_or_else(|_| std::env::temp_dir().join("clustivo-exports"));
    base.join(sanitize_export_filename(filename))
}

/// Current epoch timestamp in milliseconds.
#[must_use]
pub fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(1_735_000_000_000)
}

/// Navigation scope separating Global All-Clusters views from Per-Cluster workspace views.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ViewScope {
    /// Cross-cluster or offline view rendered under the Global Hub ("All Clusters").
    Global,
    /// Single-cluster (or merged multi-cluster) view requiring an active cluster context.
    Cluster,
}

/// Top-level workspace view routed in the main content area.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ActiveView {
    Catalog,
    Fleet,
    Pulse,
    #[default]
    Workloads,
    Topology,
    NodeTopology,
    Heatmap,
    XRay,
    Helm,
    PromQl,
    Sanitizer,
    Upgrade,
    Security,
    Images,
    Compliance,
    Capacity,
    Rbac,
    Reachability,
    Timeline,
    Orphans,
    PolicyReports,
    AttackPaths,
    PvcDisk,
    Pipelines,
    RuntimeSecurity,
    Federation,
    GitOpsPr,
    TemplatesPreview,
    TeamSync,
    LocalClusters,
    AiPanel,
    ErrorLogs,
    Updates,
    Settings,
    AutoScaling,
    DeviceResources,
    ArgoCd,
    FluxCd,
    ExternalSecrets,
    Cnpg,
    OpenEverest,
    Crossplane,
    WhatIf,
    Traces,
    DnsProbe,
    AuthHealth,
    Compare,
    Rca,
    Kueue,
}

impl ActiveView {
    pub const ALL: [Self; 49] = [
        Self::Catalog,
        Self::Fleet,
        Self::Pulse,
        Self::Workloads,
        Self::Topology,
        Self::NodeTopology,
        Self::Heatmap,
        Self::XRay,
        Self::Helm,
        Self::PromQl,
        Self::Sanitizer,
        Self::Upgrade,
        Self::Security,
        Self::Images,
        Self::Compliance,
        Self::Capacity,
        Self::Rbac,
        Self::Reachability,
        Self::Timeline,
        Self::Orphans,
        Self::PolicyReports,
        Self::AttackPaths,
        Self::PvcDisk,
        Self::Pipelines,
        Self::RuntimeSecurity,
        Self::Federation,
        Self::GitOpsPr,
        Self::TemplatesPreview,
        Self::TeamSync,
        Self::LocalClusters,
        Self::AiPanel,
        Self::ErrorLogs,
        Self::Updates,
        Self::Settings,
        Self::AutoScaling,
        Self::DeviceResources,
        Self::ArgoCd,
        Self::FluxCd,
        Self::ExternalSecrets,
        Self::Cnpg,
        Self::OpenEverest,
        Self::Crossplane,
        Self::WhatIf,
        Self::Traces,
        Self::DnsProbe,
        Self::AuthHealth,
        Self::Compare,
        Self::Rca,
        Self::Kueue,
    ];

    #[must_use]
    pub const fn scope(self) -> ViewScope {
        match self {
            Self::Catalog
            | Self::Fleet
            | Self::Federation
            | Self::LocalClusters
            | Self::TeamSync
            | Self::TemplatesPreview
            | Self::AiPanel
            | Self::ErrorLogs
            | Self::Updates
            | Self::Settings
            | Self::Traces
            | Self::AuthHealth
            | Self::Compare => ViewScope::Global,
            Self::Pulse
            | Self::Workloads
            | Self::Topology
            | Self::NodeTopology
            | Self::Heatmap
            | Self::XRay
            | Self::Helm
            | Self::PromQl
            | Self::Sanitizer
            | Self::Upgrade
            | Self::Security
            | Self::Images
            | Self::Compliance
            | Self::Capacity
            | Self::Rbac
            | Self::Reachability
            | Self::Timeline
            | Self::Orphans
            | Self::PolicyReports
            | Self::AttackPaths
            | Self::PvcDisk
            | Self::Pipelines
            | Self::RuntimeSecurity
            | Self::GitOpsPr
            | Self::AutoScaling
            | Self::DeviceResources
            | Self::ArgoCd
            | Self::FluxCd
            | Self::ExternalSecrets
            | Self::Cnpg
            | Self::OpenEverest
            | Self::Crossplane
            | Self::WhatIf
            | Self::DnsProbe
            | Self::Rca
            | Self::Kueue => ViewScope::Cluster,
        }
    }

    #[must_use]
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Catalog => "nav.catalog",
            Self::Fleet => "nav.fleet",
            Self::Pulse => "nav.cluster_overview",
            Self::Workloads => "nav.workloads",
            Self::Topology => "nav.topology",
            Self::NodeTopology => "nav.node_topology",
            Self::Heatmap => "nav.heatmap",
            Self::XRay => "nav.xray",
            Self::Helm => "nav.helm",
            Self::PromQl => "nav.promql",
            Self::Sanitizer => "nav.sanitizer",
            Self::Upgrade => "nav.upgrade",
            Self::Security => "nav.security",
            Self::Images => "nav.images",
            Self::Compliance => "nav.compliance",
            Self::Capacity => "nav.capacity",
            Self::Rbac => "nav.rbac",
            Self::Reachability => "nav.reachability",
            Self::Timeline => "nav.timeline",
            Self::Orphans => "nav.orphans",
            Self::PolicyReports => "nav.policy_reports",
            Self::AttackPaths => "nav.attack_paths",
            Self::PvcDisk => "nav.volume_usage",
            Self::Pipelines => "nav.pipelines",
            Self::RuntimeSecurity => "nav.runtime_sec",
            Self::Federation => "nav.federation",
            Self::GitOpsPr => "nav.gitops_pr",
            Self::TemplatesPreview => "nav.templates_preview",
            Self::TeamSync => "nav.team_sync",
            Self::LocalClusters => "nav.local_clusters",
            Self::AiPanel => "nav.ai_agent",
            Self::ErrorLogs => "nav.error_logs",
            Self::Updates => "nav.updates",
            Self::Settings => "nav.settings",
            Self::AutoScaling => "nav.autoscaling",
            Self::DeviceResources => "nav.device_resources",
            Self::ArgoCd => "nav.argocd",
            Self::FluxCd => "nav.fluxcd",
            Self::ExternalSecrets => "nav.external_secrets",
            Self::Cnpg => "nav.cnpg",
            Self::OpenEverest => "nav.openeverest",
            Self::Crossplane => "nav.crossplane",
            Self::WhatIf => "nav.what_if",
            Self::Traces => "nav.traces",
            Self::DnsProbe => "nav.dns_probe",
            Self::AuthHealth => "nav.auth_health",
            Self::Compare => "nav.compare",
            Self::Rca => "nav.rca",
            Self::Kueue => "nav.kueue",
        }
    }

    #[must_use]
    pub fn localized_label(self, lang: Language) -> &'static str {
        clustivo_i18n::tr(lang, self.i18n_key())
    }

    #[must_use]
    pub fn as_slug(self) -> &'static str {
        active_view_to_slug(self)
    }

    #[must_use]
    pub fn from_slug(slug: &str) -> Option<Self> {
        active_view_from_slug(slug)
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Catalog => "Cluster Catalog",
            Self::Fleet => "Fleet Overview",
            Self::Pulse => "Cluster Overview",
            Self::Workloads => "Resources",
            Self::Topology => "Topology Map",
            Self::NodeTopology => "Node Topology",
            Self::Heatmap => "Pod Heatmap",
            Self::XRay => "XRay Tree",
            Self::Helm => "Helm & GitOps",
            Self::PromQl => "PromQL Explorer",
            Self::Sanitizer => "Cluster Sanitizer",
            Self::Upgrade => "Upgrade Readiness",
            Self::Security => "Security Center",
            Self::Images => "Images & Charts",
            Self::Compliance => "Compliance Scorecard",
            Self::Capacity => "Capacity Matrix",
            Self::Rbac => "RBAC Explorer",
            Self::Reachability => "Reachability Matrix",
            Self::Timeline => "Change Timeline",
            Self::Orphans => "Orphan Sweeper",
            Self::PolicyReports => "Policy Reports",
            Self::AttackPaths => "Attack Paths",
            Self::PvcDisk => "Volume Usage (df-pv)",
            Self::Pipelines => "CI/CD Pipelines",
            Self::RuntimeSecurity => "Runtime Security",
            Self::Federation => "Multi-Cluster Federation",
            Self::GitOpsPr => "GitOps PR Optimizer",
            Self::TemplatesPreview => "Template Preview",
            Self::TeamSync => "Encrypted Team Sync",
            Self::LocalClusters => "Local Clusters & CAPI",
            Self::AiPanel => "AI Agent",
            Self::ErrorLogs => "Activity & Log",
            Self::Updates => "Updates & About",
            Self::Settings => "Settings",
            Self::AutoScaling => "Auto Scaling",
            Self::DeviceResources => "Device Resources",
            Self::ArgoCd => "Argo CD",
            Self::FluxCd => "Flux CD",
            Self::ExternalSecrets => "External Secrets",
            Self::Cnpg => "CloudNativePG",
            Self::OpenEverest => "OpenEverest",
            Self::Crossplane => "Crossplane DAG",
            Self::WhatIf => "What-If Impact",
            Self::Traces => "OTLP Traces",
            Self::DnsProbe => "DNS & Net Probe",
            Self::AuthHealth => "Auth Health",
            Self::Compare => "Compare",
            Self::Rca => "RCA Playbooks",
            Self::Kueue => "Kueue & JobSet",
        }
    }
}

/// Active tab inside the Right Inspector Drawer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum InspectorTab {
    #[default]
    Overview,
    Form,
    Yaml,
    Diff,
    Events,
    EgoMap,
    Files,
    Layers,
    Secrets,
    Actions,
}

impl InspectorTab {
    pub const ALL: [Self; 10] = [
        Self::Overview,
        Self::Form,
        Self::Yaml,
        Self::Diff,
        Self::Events,
        Self::EgoMap,
        Self::Files,
        Self::Layers,
        Self::Secrets,
        Self::Actions,
    ];

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Form => "Form",
            Self::Yaml => "YAML",
            Self::Diff => "Diff",
            Self::Events => "Events",
            Self::EgoMap => "Object Map",
            Self::Files => "Files",
            Self::Layers => "Layers",
            Self::Secrets => "Secrets",
            Self::Actions => "Actions",
        }
    }
}

/// Active tab inside the Bottom Resizable Dock.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum BottomDockTab {
    #[default]
    Logs,
    Terminal,
    PortForwards,
    MinimizedDrawer(String),
    Audit,
}

/// An Inspector Drawer that the user minimized into a Bottom Dock tab.
#[derive(Clone, Debug)]
pub struct MinimizedDrawerTab {
    pub id: String,
    pub key: ObjectKey,
    pub title: String,
    pub tab: InspectorTab,
    pub yaml: String,
    pub triage: Option<PodTriageCard>,
    pub used_by: Vec<ObjectKey>,
    pub decoded_secrets: BTreeMap<String, String>,
}

/// Local UI audit log entry displayed inside the Bottom Dock Audit tab.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub timestamp_epoch_ms: i64,
    pub cluster_id: ClusterId,
    pub action: String,
    pub target: String,
    pub summary: String,
    pub ok: bool,
}

/// Mode for the Command Palette overlay.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PaletteMode {
    CommandPalette,
    K9sCommand,
}

/// Single searchable item inside the Command Palette.
#[derive(Clone, Debug)]
pub struct CommandPaletteItem {
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub badge: String,
    pub shortcut: Option<String>,
    pub action: GuiAction,
}

/// Mutation request guarded by [`ConfirmModalState`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfirmActionKind {
    DeleteResource {
        key: ObjectKey,
        force: bool,
    },
    ForceFinalize {
        key: ObjectKey,
    },
    ApplyYaml {
        cluster_id: ClusterId,
        yaml: String,
        force_conflicts: bool,
    },
    ScaleWorkload {
        key: ObjectKey,
        replicas: i32,
    },
    RolloutRestart {
        key: ObjectKey,
    },
    RolloutPause {
        key: ObjectKey,
    },
    RolloutResume {
        key: ObjectKey,
    },
    RolloutRollback {
        key: ObjectKey,
        to_revision: Option<u32>,
    },
    TriggerCronJob {
        key: ObjectKey,
    },
    SuspendJobOrCronJob {
        key: ObjectKey,
        suspend: bool,
    },
    EvictPod {
        key: ObjectKey,
    },
    ResizePvc {
        key: ObjectKey,
        new_size: String,
    },
    SetDefaultIngressClass {
        key: ObjectKey,
    },
    PatchSecretData {
        key: ObjectKey,
        entries: Vec<SecretPatchEntry>,
    },
    CordonNode {
        cluster_id: ClusterId,
        node_name: String,
        cordon: bool,
    },
    DrainNode {
        cluster_id: ClusterId,
        node_name: String,
        options: DrainOptions,
    },
    PatchNodeTaintsLabels {
        cluster_id: ClusterId,
        node_name: String,
        patch: NodeTaintLabelPatch,
    },
    HelmInstall(HelmInstallSpec),
    HelmUpgrade(HelmUpgradeSpec),
    HelmRollback {
        cluster_id: ClusterId,
        namespace: String,
        release_name: String,
        revision: u32,
    },
    HelmUninstall {
        cluster_id: ClusterId,
        namespace: String,
        release_name: String,
        keep_history: bool,
    },
    GitOpsSync {
        key: ObjectKey,
        options: ArgoSyncOptions,
    },
    GitOpsReconcile {
        key: ObjectKey,
        tool: GitOpsTool,
    },
    GitOpsSuspend {
        key: ObjectKey,
        tool: GitOpsTool,
        suspend: bool,
    },
    OpenNodeDebugShell {
        cluster_id: ClusterId,
        node_name: String,
        image: String,
    },
    AttachEphemeralContainer {
        key: ObjectKey,
        spec: EphemeralContainerSpec,
    },
    RunPluginAction {
        plugin_id: String,
        cluster_id: ClusterId,
        target: Option<ObjectKey>,
        container: Option<String>,
        requires_confirm: bool,
    },
    PauseKedaScaledObject {
        key: ObjectKey,
        paused: bool,
    },
    ArgoRolloutMutate {
        key: ObjectKey,
        action: ArgoRolloutAction,
    },
    ArgoCdHardRefresh {
        key: ObjectKey,
    },
    ArgoCdTerminateOperation {
        key: ObjectKey,
    },
    FluxForceSync {
        key: ObjectKey,
    },
    FluxPullSource {
        key: ObjectKey,
    },
    ExternalSecretForceRefresh {
        key: ObjectKey,
    },
}

impl ConfirmActionKind {
    #[must_use]
    pub fn to_core_command(&self, confirmation_name: Option<String>) -> CoreCommand {
        match self {
            Self::DeleteResource { key, force } => CoreCommand::DeleteResource {
                key: key.clone(),
                force: *force,
                confirmation_name,
            },
            Self::ForceFinalize { key } => CoreCommand::ForceFinalize {
                key: key.clone(),
                confirmation_name,
            },
            Self::ApplyYaml {
                cluster_id,
                yaml,
                force_conflicts,
            } => CoreCommand::ApplyYaml {
                cluster_id: cluster_id.clone(),
                yaml: yaml.clone(),
                force_conflicts: *force_conflicts,
                confirmation_name,
            },
            Self::ScaleWorkload { key, replicas } => CoreCommand::ScaleWorkload {
                key: key.clone(),
                replicas: *replicas,
            },
            Self::RolloutRestart { key } => CoreCommand::RolloutRestart { key: key.clone() },
            Self::RolloutPause { key } => CoreCommand::RolloutPause { key: key.clone() },
            Self::RolloutResume { key } => CoreCommand::RolloutResume { key: key.clone() },
            Self::RolloutRollback { key, to_revision } => CoreCommand::RolloutRollback {
                key: key.clone(),
                to_revision: *to_revision,
            },
            Self::TriggerCronJob { key } => CoreCommand::TriggerCronJob { key: key.clone() },
            Self::SuspendJobOrCronJob { key, suspend } => CoreCommand::SuspendJobOrCronJob {
                key: key.clone(),
                suspend: *suspend,
            },
            Self::EvictPod { key } => CoreCommand::EvictPod {
                key: key.clone(),
                grace_period_seconds: None,
            },
            Self::ResizePvc { key, new_size } => CoreCommand::ResizePvc {
                key: key.clone(),
                new_size: new_size.clone(),
            },
            Self::SetDefaultIngressClass { key } => {
                CoreCommand::SetDefaultIngressClass { key: key.clone() }
            }
            Self::PatchSecretData { key, entries } => CoreCommand::PatchSecretData {
                key: key.clone(),
                entries: entries.clone(),
            },
            Self::CordonNode {
                cluster_id,
                node_name,
                cordon,
            } => {
                if *cordon {
                    CoreCommand::CordonNode {
                        cluster_id: cluster_id.clone(),
                        node_name: node_name.clone(),
                    }
                } else {
                    CoreCommand::UncordonNode {
                        cluster_id: cluster_id.clone(),
                        node_name: node_name.clone(),
                    }
                }
            }
            Self::DrainNode {
                cluster_id,
                node_name,
                options,
            } => CoreCommand::DrainNode {
                cluster_id: cluster_id.clone(),
                node_name: node_name.clone(),
                options: options.clone(),
                confirmation_name,
            },
            Self::PatchNodeTaintsLabels {
                cluster_id,
                node_name,
                patch,
            } => CoreCommand::PatchNodeTaintsLabels {
                cluster_id: cluster_id.clone(),
                node_name: node_name.clone(),
                patch: patch.clone(),
            },
            Self::HelmInstall(spec) => CoreCommand::HelmInstall(spec.clone()),
            Self::HelmUpgrade(spec) => CoreCommand::HelmUpgrade(spec.clone()),
            Self::HelmRollback {
                cluster_id,
                namespace,
                release_name,
                revision,
            } => CoreCommand::HelmRollback {
                cluster_id: cluster_id.clone(),
                namespace: namespace.clone(),
                release_name: release_name.clone(),
                revision: *revision,
            },
            Self::HelmUninstall {
                cluster_id,
                namespace,
                release_name,
                keep_history,
            } => CoreCommand::HelmUninstall {
                cluster_id: cluster_id.clone(),
                namespace: namespace.clone(),
                release_name: release_name.clone(),
                keep_history: *keep_history,
                confirmation_name,
            },
            Self::GitOpsSync { key, options } => CoreCommand::GitOpsSync {
                key: key.clone(),
                options: options.clone(),
            },
            Self::GitOpsReconcile { key, tool } => CoreCommand::GitOpsReconcile {
                key: key.clone(),
                tool: *tool,
            },
            Self::GitOpsSuspend { key, tool, suspend } => CoreCommand::GitOpsSuspend {
                key: key.clone(),
                tool: *tool,
                suspend: *suspend,
            },
            Self::OpenNodeDebugShell {
                cluster_id,
                node_name,
                image,
            } => CoreCommand::OpenTerminal {
                session_id: TerminalSessionId::new(format!("debug:{cluster_id}:{node_name}")),
                target: TerminalTarget::NodeDebugShell {
                    cluster_id: cluster_id.clone(),
                    node_name: node_name.clone(),
                    image: image.clone(),
                    confirmation_name,
                },
                size: TerminalSize::default(),
            },
            Self::AttachEphemeralContainer { key, spec } => CoreCommand::AttachEphemeralContainer {
                key: key.clone(),
                spec: spec.clone(),
            },
            Self::RunPluginAction {
                plugin_id,
                cluster_id,
                target,
                container,
                ..
            } => CoreCommand::RunPluginAction {
                plugin_id: plugin_id.clone(),
                cluster_id: Some(cluster_id.clone()),
                target: target.clone(),
                container: container.clone(),
                confirmation_name,
            },
            Self::PauseKedaScaledObject { key, paused } => CoreCommand::PauseKedaScaledObject {
                key: key.clone(),
                paused: *paused,
            },
            Self::ArgoRolloutMutate { key, action } => CoreCommand::ArgoRolloutMutate {
                key: key.clone(),
                action: *action,
            },
            Self::ArgoCdHardRefresh { key } => CoreCommand::ArgoCdHardRefresh { key: key.clone() },
            Self::ArgoCdTerminateOperation { key } => {
                CoreCommand::ArgoCdTerminateOperation { key: key.clone() }
            }
            Self::FluxForceSync { key } => CoreCommand::FluxForceSync { key: key.clone() },
            Self::FluxPullSource { key } => CoreCommand::FluxPullSource { key: key.clone() },
            Self::ExternalSecretForceRefresh { key } => {
                CoreCommand::ExternalSecretForceRefresh { key: key.clone() }
            }
        }
    }

    #[must_use]
    pub fn target_name(&self) -> String {
        match self {
            Self::DeleteResource { key, .. }
            | Self::ForceFinalize { key }
            | Self::ScaleWorkload { key, .. }
            | Self::RolloutRestart { key }
            | Self::RolloutPause { key }
            | Self::RolloutResume { key }
            | Self::RolloutRollback { key, .. }
            | Self::TriggerCronJob { key }
            | Self::SuspendJobOrCronJob { key, .. }
            | Self::EvictPod { key }
            | Self::ResizePvc { key, .. }
            | Self::SetDefaultIngressClass { key }
            | Self::PatchSecretData { key, .. }
            | Self::GitOpsSync { key, .. }
            | Self::GitOpsReconcile { key, .. }
            | Self::GitOpsSuspend { key, .. }
            | Self::PauseKedaScaledObject { key, .. }
            | Self::ArgoRolloutMutate { key, .. }
            | Self::ArgoCdHardRefresh { key }
            | Self::ArgoCdTerminateOperation { key }
            | Self::FluxForceSync { key }
            | Self::FluxPullSource { key }
            | Self::ExternalSecretForceRefresh { key }
            | Self::AttachEphemeralContainer { key, .. } => key.name.clone(),
            Self::ApplyYaml { cluster_id, .. } => cluster_id.0.clone(),
            Self::CordonNode { node_name, .. }
            | Self::DrainNode { node_name, .. }
            | Self::PatchNodeTaintsLabels { node_name, .. }
            | Self::OpenNodeDebugShell { node_name, .. } => node_name.clone(),
            Self::HelmInstall(spec) => spec.release_name.clone(),
            Self::HelmUpgrade(spec) => spec.release_name.clone(),
            Self::HelmRollback { release_name, .. } | Self::HelmUninstall { release_name, .. } => {
                release_name.clone()
            }
            Self::RunPluginAction {
                plugin_id, target, ..
            } => target
                .as_ref()
                .map(|k| k.name.clone())
                .unwrap_or_else(|| plugin_id.clone()),
        }
    }

    #[must_use]
    pub fn target_cluster_id(&self) -> &ClusterId {
        match self {
            Self::DeleteResource { key, .. }
            | Self::ForceFinalize { key }
            | Self::ScaleWorkload { key, .. }
            | Self::RolloutRestart { key }
            | Self::RolloutPause { key }
            | Self::RolloutResume { key }
            | Self::RolloutRollback { key, .. }
            | Self::TriggerCronJob { key }
            | Self::SuspendJobOrCronJob { key, .. }
            | Self::EvictPod { key }
            | Self::ResizePvc { key, .. }
            | Self::SetDefaultIngressClass { key }
            | Self::PatchSecretData { key, .. }
            | Self::GitOpsSync { key, .. }
            | Self::GitOpsReconcile { key, .. }
            | Self::GitOpsSuspend { key, .. }
            | Self::PauseKedaScaledObject { key, .. }
            | Self::ArgoRolloutMutate { key, .. }
            | Self::ArgoCdHardRefresh { key }
            | Self::ArgoCdTerminateOperation { key }
            | Self::FluxForceSync { key }
            | Self::FluxPullSource { key }
            | Self::ExternalSecretForceRefresh { key }
            | Self::AttachEphemeralContainer { key, .. } => &key.cluster_id,
            Self::HelmInstall(spec) => &spec.cluster_id,
            Self::HelmUpgrade(spec) => &spec.cluster_id,
            Self::ApplyYaml { cluster_id, .. }
            | Self::CordonNode { cluster_id, .. }
            | Self::DrainNode { cluster_id, .. }
            | Self::PatchNodeTaintsLabels { cluster_id, .. }
            | Self::OpenNodeDebugShell { cluster_id, .. }
            | Self::HelmRollback { cluster_id, .. }
            | Self::HelmUninstall { cluster_id, .. }
            | Self::RunPluginAction { cluster_id, .. } => cluster_id,
        }
    }
}

/// Active confirmation dialog enforcing `SafetyGuard` typed-name prod gates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfirmModalState {
    pub title: String,
    pub message: String,
    pub action: ConfirmActionKind,
    pub requires_typed_name: Option<String>,
    pub typed_input: String,
    pub is_production: bool,
}

impl ConfirmModalState {
    #[must_use]
    pub fn can_confirm(&self) -> bool {
        match &self.requires_typed_name {
            Some(expected) => self.typed_input.trim() == expected.as_str(),
            None => true,
        }
    }
}

/// Bulk operation kind for multi-selected resource table rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BulkTableActionKind {
    Delete,
    Restart,
}

impl BulkTableActionKind {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Delete => "Delete",
            Self::Restart => "Restart",
        }
    }
}

/// Explicit confirmation modal enforcing `SafetyGuard` gates for bulk table mutations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BulkTableModalState {
    pub action: BulkTableActionKind,
    pub keys: Vec<ObjectKey>,
    pub kind_label: String,
    pub is_production: bool,
    pub requires_typed_confirmation: Option<String>,
    /// Deduplicated display names of every Production cluster targeted by this bulk action.
    pub required_prod_confirmations: Vec<String>,
    pub typed_input: String,
}

impl BulkTableModalState {
    #[must_use]
    pub fn can_confirm(&self) -> bool {
        if !self.required_prod_confirmations.is_empty() {
            let entered: std::collections::BTreeSet<&str> = self
                .typed_input
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            return self
                .required_prod_confirmations
                .iter()
                .all(|expected| entered.contains(expected.as_str()));
        }
        match &self.requires_typed_confirmation {
            Some(expected) => self.typed_input.trim() == expected.as_str(),
            None => true,
        }
    }
}

/// Tracks per-resource completion & partial failure reporting for an in-flight bulk operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BulkMutationProgress {
    pub action: BulkTableActionKind,
    pub total: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub errors: Vec<String>,
}

/// Severity level for transient toast notifications.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GuiToastLevel {
    Info,
    Success,
    Warn,
    Error,
}

/// Single toast notification item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuiToast {
    pub id: u64,
    pub level: GuiToastLevel,
    pub source: String,
    pub message: String,
    pub created_at_ms: i64,
    pub created_at: Instant,
    pub ttl_ms: u64,
}

/// Async task coordinator slot keys.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TaskSlot {
    CatalogWatch,
    CatalogLiveWatch,
    ClusterConnect(ClusterId),
    FleetRefresh(ClusterId),
    ResourceWatch(ClusterId, String),
    ActiveTableWatch(String),
    ResourceInspect,
    LogStream(LogStreamId),
    Terminal(TerminalSessionId),
    PortForward(PortForwardId),
    HelmInspect,
    HelmCatalog,
    GitOpsFleet,
    SanitizerScan,
    TopologyBuild,
    EgoMapBuild,
    NodeTopologyBuild,
    TimelineBuild,
    Snapshots,
    XRayBuild,
    CapacityBuild,
    OpenCost,
    ReachabilityBuild,
    RbacBuild,
    MetricsPoll,
    KubeletStats,
    AuditLoad,
    SweepAll,
    JsonPathQuery,
    TlsInspect,
    OpenApiFetch,
    TemplatesLoad,
    ContainerFiles,
    Benchmark,
    Updater,
    CatalogMeta,
    PromQl,
    UpgradeScan,
    SecurityScan,
    PolicyEval,
    CloudDiscovery,
    SshHosts,
    Plugins,
    Presets,
    AiSession,
    McpServer,
    WebhooksInspect,
    OperatorsInspect,
    LocalDrift,
    WorkspaceState,
    Keymaps,
    TrafficOverlay,
    WasmExtensions,
    ErrorLogs,
    ErrorLogsExport,
    // F-19 Daemon Control
    DaemonControl,
    // F-20 Global P0 Slots
    YamlBlame,
    OrphanSweep,
    OrphanDelete,
    PolicyReports,
    AttackPaths,
    PodResizePreview,
    PodResizeApply,
    PodStartupWaterfall,
    IncidentsBuild,
    PvcDiskUsage,
    GlobalSearch,
    BreakGlassControl,
    // F-23 Expansion Slots
    TeamSync,
    WebServer,
    HubbleFlows,
    OptimizationPlan,
    GitOpsPr,
    LocalClusters,
    ClusterApi,
    TrafficIntercept,
    PipelinesInspect,
    RuntimeSecurityInspect,
    RuntimeSecurityStream,
    FalcoWebhook,
    FederationInspect,
    TemplatesPreview,
    WasmDispatch,
    AutoScalingInspect,
    DeviceResourcesInspect,
    ArgoCdInspect,
    FluxCdInspect,
    ExternalSecretsInspect,
    CnpgInspect,
    OpenEverestInspect,
    CrossplaneInspect,
    WhatIfSimulate,
    // v0.2.0 Expansion Slots
    ImageInventory,
    ComplianceScorecard,
    StrandedCapacity,
    CustomViews,
    ContainerTail,
    SlicedExport,
    CustomThemes,
    AiWorkloads,
    AutoFixPatch,
    VClusterLineage,
    // v0.3.0 Observability & Networking Slots
    OtlpTraces,
    DnsProbe,
    AuthHealth,
    // P0 Feature Slots (P0-1..P0-5)
    ImpersonationControl,
    ImageLayersInspect,
    EnvironmentCompare,
    RcaPlaybook,
    PodCertRequestsInspect,
    KueueInspect,
    // UPG-1..3, P1-1..P1-4, SEC-KC Slots
    HelmLiveDrift,
    AiRoProxyAudit,
    HttpDiagnosticBench,
    KubeconfigPermissions,
    // P2-1..P2-3 Slots
    WasmCatalog,
    BillingCsv,
    IncidentCase,
    Mutation,
}

/// Table sort direction (mirrors `rune_kit::SortDir` without requiring `rune-ui`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TableSortDir {
    #[default]
    Ascending,
    Descending,
}

/// Evaluated row produced by [`GuiState::filtered_resources`].
#[derive(Clone, Debug)]
pub struct FilteredResourceRow {
    pub record: ResourceRecord,
    /// Hidden-column `(column, value)` chips matched by the Property Filter DSL.
    pub hidden_matches: Vec<(String, String)>,
}

/// Runtime cached data for one cluster.
#[derive(Clone, Debug, Default)]
pub struct ClusterRuntimeState {
    pub entry: ClusterCatalogEntry,
    pub namespaces: Vec<String>,
    pub discovered_kinds: Vec<ResourceKindRef>,
    pub resources_by_kind: BTreeMap<String, Vec<ResourceRecord>>,
    pub resource_uid_index: BTreeMap<String, HashMap<ResourceUid, usize>>,
    pub timeline_uid_index: HashMap<String, usize>,
    pub control_plane: Option<ControlPlaneHealth>,
    pub rbac_summary: Option<RbacEffectiveSummary>,
    pub helm_releases: Vec<HelmReleaseSummary>,
    pub helm_detail: Option<HelmReleaseDetail>,
    pub helm_diff: Option<HelmRevisionDiff>,
    pub sanitizer_report: Option<SanitizerReport>,
    pub topology: Option<TopologyGraph>,
    pub node_topology: Option<NodeTopology>,
    pub xray_roots: Vec<XRayTreeNode>,
    pub reachability: Option<ReachabilityMatrix>,
    pub rbac_tree: Option<RbacSubjectTree>,
    pub metrics: Vec<MetricsSeries>,
    pub timeline_entries: Vec<ChangeTimelineEntry>,
    pub tls_certs: Vec<TlsCertInfo>,
    pub promql_result: Option<PromQlQueryResult>,
    pub prometheus_alerts: Vec<PrometheusAlert>,
    pub upgrade_report: Option<UpgradeReadinessReport>,
    pub security_reports: Vec<SecurityReportSummary>,
    pub cloud_iam: Option<CloudIamReport>,
    pub rightsizing: Vec<RightsizingRecommendation>,
    pub last_sarif_json: Option<String>,
    pub last_sa_kubeconfig: Option<(String, String)>,
    pub kubelet_stats: Vec<KubeletNodeStats>,
    pub policy_report: Option<PolicyEvaluationReport>,
    pub opencost_allocations: Vec<OpenCostAllocation>,
    pub config_snapshots: Vec<ConfigSnapshotMeta>,
    pub config_snapshot_diff: Option<ConfigSnapshotDiff>,
    pub webhook_report: Option<WebhookAuditReport>,
    pub operator_summaries: Vec<OperatorMicroViewSummary>,
    pub local_drift_entries: Vec<LocalDriftEntry>,
    pub traffic_edges: Vec<TrafficEdgeMetric>,
    // F-20 Cluster-Scoped Analysis Caches
    pub orphan_report: Option<OrphanSweepReport>,
    pub last_orphan_delete: Option<OrphanDeleteResult>,
    pub policy_reports: Option<PolicyReportSummary>,
    pub attack_paths: Option<AttackPathReport>,
    pub incidents: Vec<CorrelatedIncident>,
    pub pvc_disk_usage: Vec<PvcDiskUsageRow>,
    // F-23 Cluster-Scoped Expansion Caches
    pub hubble_flows: Option<HubbleFlowBatch>,
    pub optimization_plan: Option<OptimizationPlan>,
    pub last_gitops_pr: Option<GitOpsPrResult>,
    pub capi_inventory: Option<CapiInventoryReport>,
    pub pipelines: Option<PipelineHubReport>,
    pub runtime_security: Option<RuntimeSecurityReport>,
    pub federation: Option<FederationReport>,
    pub template_preview: Option<TemplatePreviewReport>,
    // Lens 2026 Sprints 2-3 Caches
    pub ecosystem_modules: Option<DetectedEcosystemModules>,
    pub autoscaling: Option<AutoScalingReport>,
    pub device_resources: Option<DeviceResourcesReport>,
    pub argocd: Option<ArgoCdDashboardReport>,
    pub fluxcd: Option<FluxDashboardReport>,
    pub external_secrets: Option<EsoDashboardReport>,
    pub cnpg: Option<CnpgDashboardReport>,
    pub open_everest: Option<OpenEverestDashboardReport>,
    pub crossplane: Option<CrossplaneReport>,
    pub what_if_report: Option<WhatIfImpactReport>,
    // v0.2.0 Cluster-Scoped Caches
    pub image_inventory: Option<ImageInventoryReport>,
    pub compliance_scorecard: Option<ComplianceScorecard>,
    pub compliance_framework: ComplianceFramework,
    pub stranded_capacity: Option<StrandedCapacityReport>,
    pub ai_workloads: Option<AiWorkloadsReport>,
    pub vcluster_lineage: Option<VClusterLineageReport>,
    pub autofix_proposal: Option<AutoFixPatchProposal>,
    pub tail_chunks: Vec<ContainerTailChunk>,
    pub last_slice_export: Option<SlicedExportResult>,
    // v0.3.0 :dns-probe Cache
    pub dns_probe: Option<DnsProbeReport>,
    /// Monotonic counter bumped on every `CoreEvent::ResourceBatch` and `clear_heavy_caches()`.
    pub resources_revision: u64,
    /// Monotonic counter bumped on non-Event `ResourceBatch` updates and `clear_heavy_caches()`.
    pub non_event_resources_revision: u64,
}

impl ClusterRuntimeState {
    /// Clears heavy cached tables and derived analysis graphs when a cluster disconnects (`GUI-08`, `GUI-09`).
    pub fn clear_heavy_caches(&mut self) {
        self.namespaces.clear();
        self.namespaces.shrink_to_fit();
        self.discovered_kinds.clear();
        self.discovered_kinds.shrink_to_fit();
        self.resources_by_kind.clear();
        self.resources_revision = self.resources_revision.wrapping_add(1).max(1);
        self.non_event_resources_revision =
            self.non_event_resources_revision.wrapping_add(1).max(1);
        self.resource_uid_index.clear();
        self.timeline_entries.clear();
        self.timeline_entries.shrink_to_fit();
        self.timeline_uid_index.clear();
        self.timeline_uid_index.shrink_to_fit();
        self.config_snapshots.clear();
        self.config_snapshots.shrink_to_fit();
        self.dns_probe = None;
        self.control_plane = None;
        self.rbac_summary = None;
        self.helm_releases.clear();
        self.helm_releases.shrink_to_fit();
        self.helm_detail = None;
        self.helm_diff = None;
        self.sanitizer_report = None;
        self.topology = None;
        self.node_topology = None;
        self.xray_roots.clear();
        self.xray_roots.shrink_to_fit();
        self.reachability = None;
        self.rbac_tree = None;
        self.metrics.clear();
        self.metrics.shrink_to_fit();
        self.tls_certs.clear();
        self.tls_certs.shrink_to_fit();
        self.promql_result = None;
        self.prometheus_alerts.clear();
        self.prometheus_alerts.shrink_to_fit();
        self.upgrade_report = None;
        self.security_reports.clear();
        self.security_reports.shrink_to_fit();
        self.cloud_iam = None;
        self.rightsizing.clear();
        self.rightsizing.shrink_to_fit();
        self.last_sarif_json = None;
        if let Some((_, ref mut kc)) = self.last_sa_kubeconfig {
            zeroize_string(kc);
        }
        self.last_sa_kubeconfig = None;
        self.kubelet_stats.clear();
        self.kubelet_stats.shrink_to_fit();
        self.policy_report = None;
        self.opencost_allocations.clear();
        self.opencost_allocations.shrink_to_fit();
        self.config_snapshot_diff = None;
        self.webhook_report = None;
        self.operator_summaries.clear();
        self.operator_summaries.shrink_to_fit();
        self.local_drift_entries.clear();
        self.local_drift_entries.shrink_to_fit();
        self.traffic_edges.clear();
        self.traffic_edges.shrink_to_fit();
        self.orphan_report = None;
        self.last_orphan_delete = None;
        self.policy_reports = None;
        self.attack_paths = None;
        self.incidents.clear();
        self.incidents.shrink_to_fit();
        self.pvc_disk_usage.clear();
        self.pvc_disk_usage.shrink_to_fit();
        self.hubble_flows = None;
        self.optimization_plan = None;
        self.last_gitops_pr = None;
        self.capi_inventory = None;
        self.pipelines = None;
        self.runtime_security = None;
        self.federation = None;
        self.template_preview = None;
        self.ecosystem_modules = None;
        self.autoscaling = None;
        self.device_resources = None;
        self.argocd = None;
        self.fluxcd = None;
        self.external_secrets = None;
        self.cnpg = None;
        self.open_everest = None;
        self.crossplane = None;
        self.what_if_report = None;
        self.image_inventory = None;
        self.compliance_scorecard = None;
        self.stranded_capacity = None;
        self.ai_workloads = None;
        self.vcluster_lineage = None;
        self.autofix_proposal = None;
        self.tail_chunks.clear();
        self.tail_chunks.shrink_to_fit();
        self.last_slice_export = None;
    }

    /// Rebuilds `timeline_uid_index` from `timeline_entries` after replacement or eviction (`GUI-09`).
    pub fn rebuild_timeline_index(&mut self) {
        self.timeline_uid_index.clear();
        self.timeline_uid_index.reserve(self.timeline_entries.len());
        for (pos, entry) in self.timeline_entries.iter().enumerate() {
            self.timeline_uid_index.insert(entry.id.clone(), pos);
        }
    }

    /// Enforces `MAX_TIMELINE_ENTRIES` keeping the most recent entries and rebuilding the UID index (`GUI-09`).
    pub fn trim_timeline_entries(&mut self) {
        if self.timeline_entries.len() > MAX_TIMELINE_ENTRIES {
            let overflow = self.timeline_entries.len() - MAX_TIMELINE_ENTRIES;
            self.timeline_entries.drain(..overflow);
            self.rebuild_timeline_index();
        }
    }
}

/// Right Inspector Drawer state.
#[derive(Clone, Debug)]
pub struct InspectorState {
    pub open: bool,
    pub key: Option<ObjectKey>,
    pub tab: InspectorTab,
    pub yaml: String,
    pub yaml_draft: String,
    pub yaml_editing: bool,
    pub strip_managed_fields: bool,
    pub yaml_find_open: bool,
    pub yaml_find_query: String,
    pub openapi_open: bool,
    pub openapi_doc: Option<OpenApiSchemaDoc>,
    pub openapi_search: String,
    pub templates_open: bool,
    pub templates_category: Option<YamlTemplateCategory>,
    pub ego_hops: u8,
    pub ego_graph: Option<TopologyGraph>,
    pub triage: Option<PodTriageCard>,
    pub used_by: Vec<ObjectKey>,
    pub raw_json: Option<serde_json::Value>,
    pub decoded_secrets: BTreeMap<String, String>,
    pub raw_secret_base64: BTreeMap<String, String>,
    pub binary_secret_keys: BTreeSet<String>,
    pub secrets_revealed: bool,
    pub secret_edit_mode: bool,
    pub secret_base64_mode: bool,
    pub secret_rows: Vec<SecretEditRow>,
    pub file_browser: ContainerFileBrowserState,
    pub drain_dialog: DrainDialogState,
    pub pvc_resize_draft: String,
    pub diff_compare_target: Option<ObjectKey>,
    pub sa_kubeconfig_yaml: Option<String>,
    pub diff_title: String,
    pub diff_left_label: String,
    pub diff_right_label: String,
    pub diff_left: String,
    pub diff_right: String,
    pub dry_run_ok: Option<bool>,
    pub dry_run_warnings: Vec<String>,
    pub dry_run_error: Option<String>,
    pub scale_replicas_draft: i32,
    pub back_stack: Vec<ObjectKey>,
    // Round 2 Inspector: Neat Export, Validation, 3-Way Conflict, Form <-> YAML, Local Drift, Node Taints
    pub export_neat_yaml: bool,
    pub yaml_validation_error: Option<String>,
    pub yaml_validation_deferred: bool,
    pub yaml_last_edit_ms: i64,
    pub yaml_last_edit_instant: Option<Instant>,
    pub conflict_merge: Option<ConflictMergeState>,
    pub diff_sub_mode: DiffSubMode,
    pub local_drift_path: String,
    pub local_drift_selected_idx: Option<usize>,
    pub resource_form: StructuredResourceForm,
    pub node_taint_effect: String,
    // T4-20 Dirty YAML confirmation guard
    pub dirty_yaml_guard: Option<DirtyYamlGuardAction>,
    // F-20.1 YAML Blame & F-20.6 Startup Waterfall
    pub blame_enabled: bool,
    pub blame_report: Option<YamlBlameReport>,
    pub blame_manager_filter: Option<String>,
    pub startup_waterfall: Option<PodStartupWaterfall>,
    // Wave 1B Inspector Redesign Prep (`inspector-and-logs-ux-redesign.md` §4)
    pub presentation: InspectorPresentationMode,
    pub yaml_sub_mode: InspectorYamlSubMode,
    pub expanded_containers: BTreeSet<String>,
    pub overflow_menu_open: bool,
    /// Reverse GitOps provenance breadcrumb (`FL-03`: Flux / Argo / Helm).
    pub gitops_provenance: Option<GitOpsProvenanceChain>,
}

impl Default for InspectorState {
    fn default() -> Self {
        Self {
            open: false,
            key: None,
            tab: InspectorTab::Overview,
            yaml: String::new(),
            yaml_draft: String::new(),
            yaml_editing: false,
            strip_managed_fields: true,
            yaml_find_open: false,
            yaml_find_query: String::new(),
            openapi_open: false,
            openapi_doc: None,
            openapi_search: String::new(),
            templates_open: false,
            templates_category: None,
            ego_hops: 1,
            ego_graph: None,
            triage: None,
            used_by: Vec::new(),
            raw_json: None,
            decoded_secrets: BTreeMap::new(),
            raw_secret_base64: BTreeMap::new(),
            binary_secret_keys: BTreeSet::new(),
            secrets_revealed: false,
            secret_edit_mode: false,
            secret_base64_mode: false,
            secret_rows: Vec::new(),
            file_browser: ContainerFileBrowserState {
                path: "/".to_owned(),
                ..Default::default()
            },
            drain_dialog: DrainDialogState::default(),
            pvc_resize_draft: "20Gi".to_owned(),
            diff_compare_target: None,
            sa_kubeconfig_yaml: None,
            diff_title: String::new(),
            diff_left_label: "Live".to_owned(),
            diff_right_label: "Edited".to_owned(),
            diff_left: String::new(),
            diff_right: String::new(),
            dry_run_ok: None,
            dry_run_warnings: Vec::new(),
            dry_run_error: None,
            scale_replicas_draft: 1,
            back_stack: Vec::new(),
            export_neat_yaml: true,
            yaml_validation_error: None,
            yaml_validation_deferred: false,
            yaml_last_edit_ms: 0,
            yaml_last_edit_instant: None,
            conflict_merge: None,
            diff_sub_mode: DiffSubMode::ManifestDiff,
            local_drift_path: "./k8s".to_owned(),
            local_drift_selected_idx: None,
            resource_form: StructuredResourceForm::default(),
            node_taint_effect: "NoSchedule".to_owned(),
            dirty_yaml_guard: None,
            blame_enabled: false,
            blame_report: None,
            blame_manager_filter: None,
            startup_waterfall: None,
            presentation: InspectorPresentationMode::SideDrawer,
            yaml_sub_mode: InspectorYamlSubMode::Manifest,
            expanded_containers: BTreeSet::new(),
            overflow_menu_open: false,
            gitops_provenance: None,
        }
    }
}

impl InspectorState {
    /// Clears and zeroizes all in-memory plaintext Secret values and ServiceAccount kubeconfigs (`GUI-06`, `SEC-16`).
    pub fn zeroize_sensitive(&mut self) {
        let mut drained = std::mem::take(&mut self.decoded_secrets);
        for val in drained.values_mut() {
            zeroize_string(val);
        }
        drained.clear();
        let mut drained_b64 = std::mem::take(&mut self.raw_secret_base64);
        for val in drained_b64.values_mut() {
            zeroize_string(val);
        }
        drained_b64.clear();
        self.binary_secret_keys.clear();
        for row in &mut self.secret_rows {
            zeroize_string(&mut row.value);
            zeroize_string(&mut row.original_value);
            zeroize_string(&mut row.raw_base64);
            zeroize_string(&mut row.original_base64);
        }
        self.secret_rows.clear();
        if let Some(ref mut kc) = self.sa_kubeconfig_yaml {
            zeroize_string(kc);
        }
        self.sa_kubeconfig_yaml = None;
        self.secrets_revealed = false;
        self.secret_edit_mode = false;
    }

    /// Resets all object-scoped payload, triage, diff, form, file-browser, ego-graph, and secret
    /// state before loading a new target resource (`GUI-06`).
    pub fn reset_for_key(&mut self, key: ObjectKey, tab: InspectorTab, scale_default: i32) {
        self.zeroize_sensitive();
        self.open = true;
        self.key = Some(key);
        self.tab = tab;
        self.yaml.clear();
        self.yaml_draft.clear();
        self.yaml_editing = false;
        self.ego_graph = None;
        self.triage = None;
        self.gitops_provenance = None;
        self.used_by.clear();
        self.raw_json = None;
        self.file_browser.container.clear();
        self.file_browser.entries.clear();
        self.file_browser.preview = None;
        self.file_browser.loading = false;
        self.file_browser.path = "/".to_owned();
        self.drain_dialog.open = false;
        self.drain_dialog.preview_report = None;
        self.diff_compare_target = None;
        self.diff_title.clear();
        self.diff_left.clear();
        self.diff_right.clear();
        self.dry_run_ok = None;
        self.dry_run_warnings.clear();
        self.dry_run_error = None;
        self.scale_replicas_draft = scale_default;
        self.yaml_validation_error = None;
        self.yaml_validation_deferred = false;
        self.yaml_last_edit_instant = None;
        self.conflict_merge = None;
        self.diff_sub_mode = DiffSubMode::ManifestDiff;
        self.local_drift_selected_idx = None;
        self.resource_form = StructuredResourceForm::default();
        self.dirty_yaml_guard = None;
        self.blame_report = None;
        self.blame_manager_filter = None;
        self.startup_waterfall = None;
        self.yaml_sub_mode = InspectorYamlSubMode::Manifest;
        self.expanded_containers.clear();
        self.overflow_menu_open = false;
    }

    /// Returns `true` when unsaved YAML draft edits differ from the loaded live YAML (`T4-20`).
    #[must_use]
    pub fn is_yaml_dirty(&self) -> bool {
        self.yaml_editing && !self.yaml_draft.is_empty() && self.yaml_draft != self.yaml
    }
}

/// Search matching mode inside the Stern Multi-Pod Logs dock.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum LogSearchMode {
    #[default]
    Substring,
    Regex,
    Fuzzy,
}

impl LogSearchMode {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Substring => "Sub",
            Self::Regex => "Regex",
            Self::Fuzzy => "Fuzzy",
        }
    }

    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Substring => Self::Regex,
            Self::Regex => Self::Fuzzy,
            Self::Fuzzy => Self::Substring,
        }
    }
}

/// Sub-tab inside the Helm & GitOps workbench.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum HelmSubTab {
    #[default]
    Releases,
    GitOps,
    Catalog,
    FleetMatrix,
}

/// Sub-tab inside the right detail pane of the Helm & GitOps workbench.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum HelmDetailTab {
    #[default]
    Diff,
    Values,
    Manifest,
    Notes,
    LiveDrift,
}

/// Which Helm diff payload is mounted in the right `DiffView`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum HelmDiffTarget {
    #[default]
    Manifest,
    Values,
}

/// Metadata for an open terminal session tab.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TerminalTabMeta {
    pub session_id: TerminalSessionId,
    pub title: String,
    pub kind_badge: String,
    pub context_label: String,
    pub cluster_id: Option<ClusterId>,
    pub namespace: Option<String>,
    pub closed_reason: Option<String>,
}

/// Reconstructs `(left, right)` texts from structured [`HelmDiffLine`]s so `DiffView` can render them.
#[must_use]
pub fn helm_diff_lines_to_texts(lines: &[HelmDiffLine]) -> (String, String) {
    let mut left = Vec::with_capacity(lines.len());
    let mut right = Vec::with_capacity(lines.len());
    for line in lines {
        match line.kind {
            HelmDiffLineKind::Context => {
                left.push(line.text.as_str());
                right.push(line.text.as_str());
            }
            HelmDiffLineKind::Removed => left.push(line.text.as_str()),
            HelmDiffLineKind::Added => right.push(line.text.as_str()),
        }
    }
    (left.join("\n"), right.join("\n"))
}

/// Log streaming UI state in Bottom Dock.
#[derive(Clone, Debug)]
pub struct LogDockState {
    pub active_stream_id: Option<LogStreamId>,
    pub target_label: String,
    pub last_stream_key: Option<ObjectKey>,
    pub lines: VecDeque<LogLine>,
    pub total_bytes: usize,
    pub active_pod_count: usize,
    pub total_matching_pods: usize,
    pub notices: Vec<String>,
    pub follow: bool,
    pub previous: bool,
    pub timestamps: bool,
    pub wrap: bool,
    pub watch_rollout: bool,
    pub since_seconds: Option<i64>,
    pub search_query: String,
    pub exclude_query: String,
    pub search_mode: LogSearchMode,
    pub severity_filter: Option<LogSeverity>,
    pub selected_json_line: Option<String>,
    pub json_drawer_open: bool,
    pub exported_hint: Option<String>,
    pub time_cursor_filter_active: bool,
    // Wave 1B Multi-Mode Logs & Toolbar State (`inspector-and-logs-ux-redesign.md` §4, `BUG-P2-06`/`12`)
    pub presentation: LogsPresentationMode,
    pub tail_limit: usize,
    pub selected_container: Option<String>,
    pub available_containers: Vec<LogContainerOption>,
    pub include_init_containers: bool,
    pub exclude_bar_open: bool,
    pub container_filter: Option<String>,
    pub additional_namespaces: Vec<String>,
    /// Monotonic counter bumped whenever the log buffer is cleared or switched to a new stream.
    pub buffer_generation: u64,
}

impl Default for LogDockState {
    fn default() -> Self {
        Self {
            active_stream_id: None,
            target_label: String::new(),
            last_stream_key: None,
            lines: VecDeque::new(),
            total_bytes: 0,
            active_pod_count: 0,
            total_matching_pods: 0,
            notices: Vec::new(),
            follow: true,
            previous: false,
            timestamps: true,
            wrap: false,
            watch_rollout: true,
            since_seconds: None,
            search_query: String::new(),
            exclude_query: String::new(),
            search_mode: LogSearchMode::Substring,
            severity_filter: None,
            selected_json_line: None,
            json_drawer_open: false,
            exported_hint: None,
            time_cursor_filter_active: false,
            presentation: LogsPresentationMode::Docked,
            tail_limit: 200,
            selected_container: None,
            available_containers: Vec::new(),
            include_init_containers: false,
            exclude_bar_open: false,
            container_filter: None,
            additional_namespaces: Vec::new(),
            buffer_generation: 0,
        }
    }
}

impl LogDockState {
    /// Clears buffered lines and bumps `buffer_generation` so derived caches invalidate immediately.
    pub fn reset_buffer(&mut self) {
        self.lines.clear();
        self.lines.shrink_to_fit();
        self.total_bytes = 0;
        self.buffer_generation = self.buffer_generation.wrapping_add(1).max(1);
    }
}

/// Embedded terminal UI state in Bottom Dock.
#[derive(Clone, Debug)]
pub struct TerminalDockState {
    pub active_session_id: Option<TerminalSessionId>,
    pub sessions: Vec<TerminalTabMeta>,
    pub snapshots_by_session: BTreeMap<TerminalSessionId, Arc<VtGridSnapshot>>,
    pub target_label: String,
    pub snapshot: Option<Arc<VtGridSnapshot>>,
    pub closed_reason: Option<String>,
    pub input_draft: String,
    pub raw_tty_mode: bool,
    pub selected_container: Option<String>,
    pub selected_shell: String,
    pub pod_containers: Vec<String>,
    pub active_pod_key: Option<ObjectKey>,
    pub cols: u16,
    pub rows: u16,
}

impl TerminalDockState {
    /// Registers or updates metadata for a terminal session tab with its own cluster/namespace.
    pub fn register_tab(
        &mut self,
        session_id: TerminalSessionId,
        title: String,
        kind_badge: String,
        cluster_id: Option<ClusterId>,
        namespace: Option<String>,
    ) {
        let context_label = cluster_id.as_ref().map(|c| c.0.clone()).unwrap_or_default();
        if let Some(existing) = self
            .sessions
            .iter_mut()
            .find(|s| s.session_id == session_id)
        {
            existing.title = title;
            existing.kind_badge = kind_badge;
            existing.context_label = context_label;
            existing.cluster_id = cluster_id;
            existing.namespace = namespace;
            existing.closed_reason = None;
        } else {
            self.sessions.push(TerminalTabMeta {
                session_id,
                title,
                kind_badge,
                context_label,
                cluster_id,
                namespace,
                closed_reason: None,
            });
        }
        self.closed_reason = None;
    }

    /// Returns `true` when `session_id` has been recorded as closed/inactive.
    #[must_use]
    pub fn is_session_closed(&self, session_id: &TerminalSessionId) -> bool {
        if let Some(meta) = self.sessions.iter().find(|s| s.session_id == *session_id) {
            return meta.closed_reason.is_some();
        }
        self.active_session_id.as_ref() == Some(session_id) && self.closed_reason.is_some()
    }

    /// Marks `session_id` as closed (updating both per-tab metadata and active banner if active).
    pub fn mark_session_closed(&mut self, session_id: &TerminalSessionId, reason: String) {
        self.snapshots_by_session.remove(session_id);
        if let Some(meta) = self
            .sessions
            .iter_mut()
            .find(|s| s.session_id == *session_id)
        {
            meta.closed_reason = Some(reason.clone());
        }
        if self.active_session_id.as_ref() == Some(session_id) {
            self.closed_reason = Some(reason);
        }
    }
}

/// Computes a stable selection key for a [`clustivo_types::WebhookAuditEntry`].
#[must_use]
pub fn webhook_entry_key(entry: &clustivo_types::WebhookAuditEntry) -> String {
    let kind_tag = match entry.kind {
        clustivo_types::WebhookKind::ValidatingWebhookConfiguration => "validating",
        clustivo_types::WebhookKind::MutatingWebhookConfiguration => "mutating",
        clustivo_types::WebhookKind::ValidatingAdmissionPolicy => "vap",
        clustivo_types::WebhookKind::MutatingAdmissionPolicy => "map",
        clustivo_types::WebhookKind::MutatingAdmissionPolicyBinding => "mapb",
    };
    format!("{kind_tag}:{}:{}", entry.config_name, entry.webhook_name)
}

/// Formats selected admission webhook audit entries into secret-redacted Markdown suitable for
/// clipboard export or **Send to AI** (`#208`).
#[must_use]
pub fn format_webhook_entries_markdown(
    cluster_name: &str,
    entries: &[&clustivo_types::WebhookAuditEntry],
) -> String {
    let mut critical_count = 0usize;
    let mut warning_count = 0usize;
    let mut info_count = 0usize;
    let mut healthy_count = 0usize;
    let mut webhook_fail_count = 0usize;
    let mut policy_fail_count = 0usize;
    let mut ignore_policy_count = 0usize;
    for entry in entries {
        match entry.risk {
            clustivo_types::WebhookRiskLevel::Critical => critical_count += 1,
            clustivo_types::WebhookRiskLevel::Warning => warning_count += 1,
            clustivo_types::WebhookRiskLevel::Info => info_count += 1,
            clustivo_types::WebhookRiskLevel::Healthy => healthy_count += 1,
        }
        if entry.failure_policy.eq_ignore_ascii_case("Fail") {
            if entry.kind.is_in_process_policy() {
                policy_fail_count += 1;
            } else {
                webhook_fail_count += 1;
            }
        } else if entry.failure_policy.eq_ignore_ascii_case("Ignore") {
            ignore_policy_count += 1;
        }
    }
    let summary_line = WebhookAuditReport {
        cluster_id: ClusterId::from(cluster_name),
        critical_count,
        warning_count,
        info_count,
        healthy_count,
        fail_policy_count: webhook_fail_count + policy_fail_count,
        webhook_fail_count,
        policy_fail_count,
        ignore_policy_count,
        ..Default::default()
    }
    .summary_line();
    let mut raw = format!(
        "### Admission Webhook Audit — `{cluster_name}` ({} entr{})\n\n- **Summary:** {summary_line}\n",
        entries.len(),
        if entries.len() == 1 { "y" } else { "ies" }
    );
    for entry in entries {
        let kind_label = match entry.kind {
            clustivo_types::WebhookKind::ValidatingWebhookConfiguration => {
                "ValidatingWebhookConfiguration"
            }
            clustivo_types::WebhookKind::MutatingWebhookConfiguration => {
                "MutatingWebhookConfiguration"
            }
            clustivo_types::WebhookKind::ValidatingAdmissionPolicy => "ValidatingAdmissionPolicy",
            clustivo_types::WebhookKind::MutatingAdmissionPolicy => "MutatingAdmissionPolicy",
            clustivo_types::WebhookKind::MutatingAdmissionPolicyBinding => {
                "MutatingAdmissionPolicyBinding"
            }
        };
        let risk_label = match entry.risk {
            clustivo_types::WebhookRiskLevel::Critical => "CRITICAL",
            clustivo_types::WebhookRiskLevel::Warning => "WARNING",
            clustivo_types::WebhookRiskLevel::Info => "INFO",
            clustivo_types::WebhookRiskLevel::Healthy => "HEALTHY",
        };
        if entry.kind.is_in_process_policy() {
            raw.push_str(&format!(
                "\n#### [{risk_label}] {kind_label} `{}` / `{}`\n\
                 - **Failure Policy:** `{}`\n\
                 - **Execution:** In-process (CEL)\n",
                entry.config_name, entry.webhook_name, entry.failure_policy
            ));
        } else {
            let svc = match (&entry.service_namespace, &entry.service_name) {
                (Some(ns), Some(name)) => format!("{ns}/{name}"),
                (None, Some(name)) => name.clone(),
                _ => "—".to_owned(),
            };
            raw.push_str(&format!(
                "\n#### [{risk_label}] {kind_label} `{}` / `{}`\n\
                 - **Failure Policy:** `{}`\n\
                 - **Service:** `{svc}` (exists: {}, ready endpoints: {})\n",
                entry.config_name,
                entry.webhook_name,
                entry.failure_policy,
                entry.service_exists,
                entry.ready_endpoints
            ));
        }
        if let Some(t) = entry.timeout_seconds {
            raw.push_str(&format!("- **Timeout:** `{t}s`\n"));
        }
        if !entry.scope_summary.trim().is_empty() {
            raw.push_str(&format!(
                "- **Scope / Matched APIs:** {}\n",
                entry.scope_summary.trim()
            ));
        }
        if let Some(ns_sel) = entry
            .namespace_selector_summary
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            raw.push_str(&format!("- **Namespace Selector:** `{ns_sel}`\n"));
        }
        if let Some(obj_sel) = entry
            .object_selector_summary
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            raw.push_str(&format!("- **Object Selector:** `{obj_sel}`\n"));
        }
        if let Some(b_sel) = entry
            .binding_selector_summary
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            raw.push_str(&format!("- **Binding Selector:** `{b_sel}`\n"));
        }
        if let Some(mc) = entry
            .match_conditions_summary
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            raw.push_str(&format!("- **Match Conditions:** `{mc}`\n"));
        }
        if let Some(va) = entry
            .validation_actions_summary
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            raw.push_str(&format!("- **Validation Actions:** `{va}`\n"));
        }
        if let Some(probe) = &entry.existing_objects_in_kube_system {
            raw.push_str(&format!(
                "- **Existing objects in kube-system:** {}\n",
                probe.display_summary()
            ));
        }
        if let Some(note) = entry
            .cluster_scoped_note
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            raw.push_str(&format!("- **Cluster-scoped note:** {note}\n"));
        }
        if let Some(managed) = entry
            .managed_by_hint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            raw.push_str(&format!("- **Managed By:** {managed}\n"));
        }
        if !entry.finding.trim().is_empty() {
            raw.push_str(&format!("- **Finding:** {}\n", entry.finding.trim()));
        }
        if !entry.remediation.trim().is_empty() {
            raw.push_str(&format!(
                "- **Remediation:** {}\n",
                entry.remediation.trim()
            ));
        }
    }
    SafetyGuard::redact_text_secrets(&raw)
}

/// Formats a Kubernetes `Event` [`ResourceRecord`] into structured, secret-redacted Markdown
/// shared by **Copy Event** and **Ask AI** (`#109`).
#[must_use]
pub fn format_event_context_markdown(rec: &ResourceRecord) -> String {
    let get_col = |keys: &[&str]| -> Option<&str> {
        keys.iter()
            .find_map(|k| rec.extra_columns.get(*k).map(String::as_str))
            .map(str::trim)
            .filter(|v| !v.is_empty())
    };
    let ev_type = get_col(&["Type", "type"]).unwrap_or(rec.status_phase.as_str());
    let reason = get_col(&["Reason", "reason"]).unwrap_or("—");
    let object = get_col(&[
        "Object",
        "InvolvedObject",
        "object",
        "involvedObject",
        "regarding",
    ])
    .unwrap_or("—");
    let ns = rec.key.namespace.as_deref().unwrap_or("cluster-scoped");
    let count = get_col(&["Count", "count"]).unwrap_or("1");
    let source = get_col(&["Source", "source", "reportingComponent"]).unwrap_or("—");
    let first_seen = get_col(&["FirstSeen", "firstSeen", "firstTimestamp"]).unwrap_or("—");
    let last_seen = get_col(&["LastSeen", "lastSeen", "lastTimestamp"]).unwrap_or("—");
    let msg = get_col(&["Message", "message", "note"]).unwrap_or("");

    let raw = format!(
        "### Kubernetes Event: {reason} ({ev_type})\n\
         - **Name:** `{}`\n\
         - **Namespace:** `{ns}`\n\
         - **Involved Object:** `{object}`\n\
         - **Count:** `{count}`\n\
         - **Source:** `{source}`\n\
         - **First Seen:** `{first_seen}`\n\
         - **Last Seen:** `{last_seen}`\n\
         - **Message:** {msg}",
        rec.key.name
    );
    let (redacted, _) = clustivo_core::redact_diagnostic_text(&raw, true);
    redacted
}

impl Default for TerminalDockState {
    fn default() -> Self {
        Self {
            active_session_id: None,
            sessions: Vec::new(),
            snapshots_by_session: BTreeMap::new(),
            target_label: String::new(),
            snapshot: None,
            closed_reason: None,
            input_draft: String::new(),
            raw_tty_mode: true,
            selected_container: None,
            selected_shell: "auto".to_owned(),
            pod_containers: Vec::new(),
            active_pod_key: None,
            cols: 120,
            rows: 32,
        }
    }
}

/// Unified UI action enum dispatched by views, shortcuts, and overlays.
#[derive(Clone, Debug)]
pub enum GuiAction {
    // Navigation & Cluster/Namespace selection
    SelectCluster(ClusterId),
    ToggleMultiCluster(ClusterId),
    ConnectCluster(ClusterId),
    DisconnectCluster(ClusterId),
    ReauthCluster(ClusterId),
    SelectNamespace(NamespaceScope),
    TogglePreviousNamespace,
    SetActiveView(ActiveView),
    SelectResourceKind(ResourceKindRef),
    RefreshActiveView,

    // Table filtering, sorting & selection
    SetFilterQuery(String),
    ClearFilter,
    ToggleErrorZoom,
    SetSort {
        column: String,
        dir: TableSortDir,
    },
    MoveSelection(isize),

    // Inspector Drawer
    OpenInspector {
        key: ObjectKey,
        tab: InspectorTab,
    },
    CloseInspector,
    SetInspectorTab(InspectorTab),
    InspectorNavigateBack,
    MinimizeInspectorToDock,
    RestoreMinimizedDrawer(String),
    CloseMinimizedDrawer(String),
    ToggleManagedFields,
    ToggleYamlEditing(bool),
    TriggerDryRunYaml,
    RequestApplyYaml {
        force_conflicts: bool,
    },
    ToggleSecretReveal,
    AdjustScaleDraft(i32),

    // Safe Mutations & Confirmation Modal
    RequestMutation(ConfirmActionKind),
    SetConfirmInput(String),
    SubmitConfirmModal,
    DismissConfirmModal,

    // Generic Table Multi-Select, Bulk Operations & Sticky-Top Scroll
    ToggleTableRowSelection {
        key: ObjectKey,
        shift: bool,
        multi: bool,
    },
    ToggleTableSelectAllVisible,
    ClearTableSelection,
    RequestBulkTableAction(BulkTableActionKind),
    SetBulkTableConfirmInput(String),
    SubmitBulkTableModal,
    DismissBulkTableModal,
    UpdateTableScrollOffset(f32),
    JumpTableToTop,
    AckTablePendingScrollTop,

    // Bottom Dock (Logs, Terminal, PortForwards, Audit)
    ToggleBottomDock,
    SetBottomDockTab(BottomDockTab),
    ResizeBottomDock(f32),
    StartLogsForKey {
        key: ObjectKey,
        previous: bool,
    },
    ToggleLogFollow,
    ToggleLogPrevious,
    ToggleLogTimestamps,
    ToggleLogWrap,
    SetLogSearch(String),
    CycleLogSearchMode,
    SetLogSeverityFilter(Option<LogSeverity>),
    ExportLogs,
    OpenTerminalForPod {
        key: ObjectKey,
    },
    OpenLocalShell,
    OpenNodeDebugShell {
        node_name: String,
    },
    SelectTerminalTab(TerminalSessionId),
    SendTerminalCommand(String),
    SendTerminalControl(u8),
    ClearTerminalView,
    StartPortForwardForKey(ObjectKey),
    StartQuickPortForward,
    TogglePfTargetKind,
    StopPortForward(PortForwardId),
    CopyPortForwardUrl(String),

    // Track F View Triggers
    SetTopologyLayout(TopologyLayoutKind),
    ToggleTopologyKindBridging,
    SetTopologyEgoHops(u8),
    SelectTopologyEgoCenter(Option<ObjectKey>),
    ToggleTopologyBlastRadius,
    ToggleXRayNode(String),
    SetXRayAllExpanded(bool),
    SetHelmSubTab(HelmSubTab),
    SetHelmDetailTab(HelmDetailTab),
    SetHelmDiffTarget(HelmDiffTarget),
    SelectHelmRelease {
        namespace: String,
        name: String,
        revision: u32,
    },
    RunSanitizer,
    SetSanitizerSeverityFilter(Option<SanitizerSeverity>),
    SetCapacityLevelFilter(Option<CapacityRowLevel>),
    SetRbacWhoCanQuery(String),
    ToggleRbacWildcardsOnly,
    SelectRbacSubject(Option<String>),
    SelectReachabilityCell(Option<(usize, usize)>),
    SetTimelineKindFilter(Option<ChangeTimelineKind>),
    DiffHelmRevisions {
        namespace: String,
        name: String,
        from_rev: u32,
        to_rev: u32,
    },
    RefreshCapacity,
    RefreshReachability,
    RefreshRbac,
    RefreshXRay,

    // Command Palette, k9s mode, Shortcuts Help & Toasts
    OpenPalette(PaletteMode),
    ClosePalette,
    SetPaletteQuery(String),
    MovePaletteSelection(isize),
    ExecutePaletteSelected,
    ExecuteK9sCommand(String),
    ToggleShortcutsHelp,
    DismissToast(u64),

    // Shell & Settings
    ToggleSidebar,
    ToggleSidebarIconRail,
    SetSidebarFlyout(Option<String>),
    ToggleCrdsSection,
    ToggleCrdDomain(String),
    SetCrdSearchQuery(String),
    SetSidebarPersona(SidebarPersona),
    ToggleNamespacePicker,
    SetNamespacePickerFilter(String),
    ToggleQuickPrefs,
    CloseQuickPrefs,
    NewWorkspaceTab,
    SelectWorkspaceTab(String),
    CloseWorkspaceTab(String),
    ToggleSplitPane,
    SetSplitSecondaryView(ActiveView),
    ToggleHotbarMenu(Option<ClusterId>),
    TogglePinHotbar(ClusterId),
    ToggleTrayEnabled,
    SetTheme(ThemeKind),
    SetLanguage(Language),
    SetFontScale(f32),
    ToggleGlobalReadOnly,
    ToggleClusterReadOnly(ClusterId),
    ToggleReducedMotion,
    SaveSettings,

    // Real OS Clipboard, Browser & Atomic File Export
    CopyText {
        label: String,
        text: String,
        sensitive: bool,
    },
    OpenExternalUrl(String),
    SaveYamlToFile,
    CopyRawLogs,
    ExportCapacity {
        json: bool,
    },
    ExportSanitizer {
        sarif: bool,
    },
    ExportJsonPath {
        csv: bool,
    },

    // Table Enhancements (Filter Chips, Autocomplete, Custom Label Cols, :all, JSONPath)
    ToggleFilterSuggest,
    AppendFilterToken(String),
    RemoveFilterChip(usize),
    SetHoverWorkloadUid(Option<String>),
    SetHoverNodeUid(Option<String>),
    AddCustomLabelColumn(String),
    RemoveCustomLabelColumn(String),
    ToggleSweepAllMode,
    SetSweepAllSince(Option<i64>),
    ToggleSweepExcludeKind(String),
    ToggleJsonPathBar,
    RunJsonPathQuery(String),

    // Inspector Enhancements (Ego Map, Secret Edit, TLS, File Browser, OpenAPI, Templates, Diff, Lifecycle)
    SetInspectorEgoHops(u8),
    ToggleYamlFindBar,
    SetYamlFindQuery(String),
    ToggleOpenApiDocs,
    SetOpenApiSearch(String),
    ToggleYamlTemplates,
    SetYamlTemplatesCategory(Option<YamlTemplateCategory>),
    InsertYamlTemplate(String),
    ToggleSecretEditMode,
    ToggleSecretBase64Mode,
    AddSecretDraftKey,
    ToggleSecretRowDeleted(usize),
    SaveSecretEdits,
    InspectTlsCerts,
    ListContainerFiles {
        path: String,
    },
    ReadContainerFile {
        path: String,
    },
    DownloadContainerFile,
    CompareResources {
        left: ObjectKey,
        right: ObjectKey,
    },
    ToggleDrainDialog,
    ToggleDrainIgnoreDaemonSets,
    ToggleDrainDeleteEmptyDir,
    PreviewNodeDrain,
    ExecuteNodeDrain,
    SubmitPvcResize,
    ExportSaKubeconfig,

    // Logs, Terminal & Port-Forward Enhancements
    SetLogExclude(String),
    SetLogSinceSeconds(Option<i64>),
    ToggleLogWatchRollout,
    SelectLogJsonLine(Option<String>),
    ToggleTerminalRawTty,
    SelectTerminalContainer(String),
    SelectTerminalShell(String),
    AttachPodTerminal {
        key: ObjectKey,
    },
    AttachDebugContainer {
        key: ObjectKey,
    },
    ResizeTerminal {
        cols: u16,
        rows: u16,
    },
    SendTerminalRawBytes(Vec<u8>),
    OpenPortForwardBrowser(String),
    SavePortForwardPreset(PortForwardSpec),
    LaunchSavedPortForward(PortForwardSpec),
    RunPortForwardBenchmark(PortForwardId),
    LoadAuditHistory,

    // Catalog, Projects, Fleet & M2/M3 View Hooks
    SetCatalogSearch(String),
    SetCatalogFolderFilter(Option<String>),
    CreateAppProject,
    DeleteAppProject(String),
    RefreshFleet,
    RunPromQlQuery(String),
    RunUpgradeScan(String),
    RunSecurityScan,
    SendAiPrompt(String),
    /// Lens-style "Ask AI in Terminal Tab" backed by Read-Only K8s Loopback Proxy (`TerminalTarget::AiAgentShell`).
    OpenAiTerminal {
        agent_id: Option<String>,
        initial_prompt: Option<String>,
    },
    /// Opens AI Panel (or Terminal Tab when `prefer_terminal_tab` is set) seeded with a redacted
    /// diagnostic prompt for the target Kubernetes resource.
    AskAiAboutTarget {
        key: ObjectKey,
        prompt_prefix: String,
    },
    /// Sends recent filtered/redacted Pod logs from the Logs Dock to the AI Panel.
    AskAiAboutLogs,
    /// Sends a redacted application `AppErrorLogEntry` from Error Logs to the AI Panel.
    AskAiAboutErrorLog(u64),

    // Track R1-E2 Specialized View Actions (Helm/GitOps, Pulse, PromQL, Heatmap, Topology, Upgrade, Security, Capacity, Snapshots, Settings, AI/MCP)
    HelmListRepos,
    HelmAddRepo {
        name: String,
        url: String,
    },
    HelmUpdateRepos,
    HelmSearchCharts(String),
    HelmFetchChartReadme(String),
    HelmTemplateDryRun {
        release_name: String,
        chart_ref: String,
        values_yaml: String,
    },
    SetHelmSchemaField {
        key: String,
        value: String,
    },
    OpenArgoSyncDialog,
    OpenArgoSyncDialogFor(ObjectKey),
    CloseArgoSyncDialog,
    ToggleArgoSyncOption(&'static str),
    SubmitArgoSync(ObjectKey),
    BuildGitOpsFleetMatrix,
    TogglePulseEventsWarningsOnly,
    ToggleEventsStreamPaused,
    TogglePulseChartTableView,
    SetPromQlSubTab(PromQlSubTab),
    TogglePromQlChartTableView,
    ApplyPromQlSnippet(String),
    RefreshPrometheusAlerts,
    FetchKubeletNodeStats(String),
    SetSyncedTimeCursor(Option<i64>),
    SetHeatmapGroupBy(HeatmapGroupBy),
    SetHeatmapColorBy(HeatmapColorBy),
    ToggleTopologyTrafficOverlay,
    ExportTopologyPdf,
    ExportTopologySvg,
    ExportTopologyPng,
    LaunchKubeshark,
    SetUpgradeTargetVersion(String),
    SetSecuritySubTab(SecuritySubTab),
    AnalyzeCloudIam,
    RunCustomPolicyPack(String),
    ExportSarifPack,
    SetCapacitySubTab(CapacitySubTab),
    ToggleCapacityCollapsed(String),
    ComputeRightsizing,
    SelectRightsizingPatch(Option<String>),
    FetchOpenCostAllocation,
    SetTimelineSubTab(TimelineSubTab),
    SaveConfigSnapshot(String),
    ListConfigSnapshots,
    SetSnapshotCompareLeft(String),
    SetSnapshotCompareRight(String),
    DiffConfigSnapshots,
    SetSettingsSubTab(SettingsSubTab),
    ListSshConfigHosts,
    SaveExternalPrometheus {
        url: String,
        org_id: String,
    },
    AddNetworkProxyProfile {
        name: String,
        url: String,
    },
    SetCloudProvider(CloudProviderKind),
    DiscoverCloudClusters(CloudProviderKind),
    ImportCloudCluster(DiscoveredCloudCluster),
    AddKeymapEntry {
        action: String,
        chord: String,
    },
    AddExternalLinkTemplate {
        name: String,
        url_template: String,
    },
    SaveKubeBinaryOverride {
        kubectl_path: String,
        helm_path: String,
    },
    SavePricingSheet {
        cpu: String,
        memory: String,
        gpu: String,
    },
    RunPluginAction(String),
    ReloadPlugins,
    ExportWorkspacePreset(String),
    ImportWorkspacePreset(String),
    ListAiAgents,
    SelectAiAgent(String),
    ApproveAiAction(String),
    DenyAiAction(String),
    StartMcpServer,
    StopMcpServer,

    // F-17 Auto-Updater UI
    CheckForUpdates {
        force: bool,
    },
    OpenUpdateModal,
    CloseUpdateModal,
    DismissUpdateBanner,
    DismissRollbackNotice,
    DownloadAndStageUpdate,
    ApplyStagedUpdate,
    CancelUpdate,
    CancelUpdateRestartConfirm,
    SkipUpdateVersion(String),
    SetUpdateCheckIntervalHours(u32),
    SetUpdateChannel(UpdateChannel),
    ToggleAutoCheckUpdates,

    // Round 2 Closure Actions (Terminal close, Logs stop/time-cursor, Inspector R2, Webhooks/Operators, Column widths, Keymaps)
    CloseTerminalTab(TerminalSessionId),
    StopLogStream,
    ToggleLogTimeCursorFilter,
    ToggleInspectorPin,
    ToggleInspectorCard(String),
    ToggleNeatYamlExport,
    ValidateYamlNow,
    AskAiAboutResource,
    SyncFormFromYaml,
    SyncFormToYaml,
    AddFormKeyValue,
    RemoveFormKeyValue(usize),
    SetDiffSubMode(DiffSubMode),
    RunLocalDriftDiff(String),
    SelectLocalDriftEntry(usize),
    ResolveConflictUseMine,
    ResolveConflictUseLive,
    DismissConflictMerge,
    SetNodeTaintEffect(String),
    SubmitNodeLabelAdd,
    SubmitNodeLabelRemove(String),
    SubmitNodeTaintAdd,
    SubmitNodeTaintRemove(String),
    InspectWebhooks,
    ToggleWebhooksPanel,
    ToggleWebhooksVerbose,
    ToggleOperatorsPanel,
    InspectOperators,
    SelectOperatorMicroView(Option<OperatorKind>),
    ToggleWebhookSelection(String),
    SelectAllWebhookIssues,
    SelectAllWebhooks,
    ClearWebhookSelection,
    CopyWebhookIssues(Vec<String>),
    SendWebhookIssuesToAi(Vec<String>),
    RunOperatorQuickAction {
        key: ObjectKey,
        action: String,
    },
    AutoFitTableColumns,
    ResetTableColumnWidths,
    RemoveKeymapEntry(String),

    // Round 2 Part 2 Closure Actions (Topology Hover/NewTab, Helm Install/Upgrade, Trivy CLI, WASM, Network Profile, AI Model)
    HoverTopologyNode(Option<String>),
    SelectTopologyNode(Option<String>),
    OpenTopologyNodeInNewTab(ObjectKey),
    HelmInstallChart {
        release_name: String,
        chart_ref: String,
        values_yaml: String,
        version: Option<String>,
    },
    HelmUpgradeRelease {
        release_name: String,
        chart_ref: String,
        values_yaml: String,
        version: Option<String>,
    },
    RunLocalTrivyScan {
        target_image: Option<String>,
    },
    ListWasmExtensions,
    AssignClusterNetworkProfile {
        cluster_id: ClusterId,
        profile_id: Option<String>,
    },
    SetClusterCaBundlePath {
        cluster_id: ClusterId,
        path: Option<String>,
    },
    SelectAiAgentModel {
        agent_id: String,
        model: String,
    },

    // Application Error Logs & Diagnostics (F-18)
    SetErrorLogSeverityFilter(Option<AppErrorSeverity>),
    SetErrorLogSourceFilter(Option<AppErrorSource>),
    SetErrorLogSessionFilter(AppErrorSessionFilter),
    SetErrorLogSearch(String),
    SetErrorLogPage(usize),
    SelectErrorLog(u64),
    CloseErrorLogDetailModal,
    ToggleErrorLogRawDetail(u64),
    CopyErrorBugReport,
    CopyErrorRawDetail(u64),
    CopyAllErrorBugReports,
    ExportDiagnosticReport(DiagnosticExportFormat),
    OpenAppLogFile,
    OpenPrefilledGithubIssue,
    ReloadAppErrorLogs,
    ClearAppErrorLogs,

    // F-19 User-Space Daemon Control
    RefreshDaemonStatus,
    StopDaemon,
    RestartDaemon,
    QuitAllAndStopDaemon,
    ToggleDaemonEnabled,
    ToggleDaemonKeepAlive,

    // F-20 Global P0 Actions (F-20.1 through F-20.8)
    ToggleYamlBlame,
    SetBlameManagerFilter(Option<String>),
    ScanOrphanedResources,
    ToggleOrphanSelection(ObjectKey),
    SetOrphanKindFilter(Option<String>),
    DeleteSelectedOrphans {
        confirmation_name: Option<String>,
    },
    InspectPolicyReports,
    SetPolicySourceFilter(Option<String>),
    AnalyzeAttackPaths,
    SetTopologyOverlayMode(TopologyOverlayMode),
    OpenPodResizeModal(ObjectKey),
    ClosePodResizeModal,
    PreviewPodResize,
    ApplyPodResize,
    UpdatePvcVolumeAttributesClass {
        key: ObjectKey,
        class_name: String,
        confirmation_name: Option<String>,
    },
    ComputePodStartupWaterfall(ObjectKey),
    BuildIncidents,
    ComputePvcDiskUsage,
    SaveClusterWorkspace(ClusterWorkspaceDef),
    DeleteClusterWorkspace(String),
    SelectClusterWorkspace(Option<String>),
    OpenGlobalSearch,
    CloseGlobalSearch,
    RunGlobalSearch(String),
    OpenBreakGlassModal(ClusterId),
    CloseBreakGlassModal,
    SetBreakGlassDuration(BreakGlassDuration),
    SubmitBreakGlassUnlock,
    RelockCluster(ClusterId),

    // F-23 Pillar 3.21 Expansion Actions (F-23.1 through F-23.10)
    ConfigureTeamSync {
        config: TeamSyncConfig,
        passphrase: Option<RedactedSecret>,
        backend_secret: Option<RedactedSecret>,
    },
    ListTeamSyncSpaces,
    PreviewTeamSyncDiff(String),
    PullTeamSyncSpace {
        space_id: String,
        allow_import_plugins: bool,
    },
    PushTeamSyncSpace {
        space_id: String,
        force: bool,
    },
    ResolveTeamSyncConflict {
        space_id: String,
        resolution: SyncConflictResolution,
    },
    StartWebServer(WebServerConfig),
    StopWebServer,
    GetWebServerStatus,
    FetchHubbleL7Flows(HubbleStreamFilter),
    StartHubbleFlowStream(HubbleStreamFilter),
    StopHubbleFlowStream,
    ToggleTopologyHubbleTab(bool),
    BuildOptimizationPlan,
    CreateGitOpsPr(GitOpsPrRequest),
    ProbeLocalClusterProviders,
    RunLocalClusterAction(LocalClusterActionSpec),
    InspectClusterApi,
    OpenTrafficInterceptModal(ObjectKey),
    CloseTrafficInterceptModal,
    SetTrafficInterceptTool(TrafficInterceptTool),
    SetTrafficInterceptMode(TrafficInterceptMode),
    ProbeTrafficInterceptTools,
    PreviewTrafficIntercept,
    LaunchTrafficIntercept,
    InspectPipelines,
    InspectRuntimeSecurity,
    StartRuntimeSecurityStream,
    StopRuntimeSecurityStream,
    StartFalcoWebhookReceiver {
        port: u16,
        auth_token: Option<RedactedSecret>,
    },
    StopFalcoWebhookReceiver,
    // v0.3.0 :traces, :dns-probe, :auth-health Actions
    StartOtlpReceiver {
        config: OtlpReceiverConfig,
    },
    StopOtlpReceiver,
    ClearOtlpTraces,
    RefreshOtlpTraces,
    ExportOtlpTracesJson,
    SelectTrace(Option<String>),
    SelectTraceSpan(Option<String>),
    SetTracesServiceFilter(Option<String>),
    ToggleTracesErrorsOnly,
    SetTracesMinDuration(Option<f64>),
    JumpToTraceResource {
        kind: String,
        namespace: Option<String>,
        name: String,
    },
    RunDnsProbeStatic,
    SetDnsProbeSubTab(DnsProbeSubTab),
    SetDnsProbeSeverityFilter(Option<DnsProbeSeverity>),
    SelectDnsProbeService(Option<String>),
    ToggleDnsProbeActiveConfirm,
    RunDnsProbeActive,
    InspectAuthHealth,
    SetAuthHealthFilter(AuthHealthFilter),
    SelectAuthHealthContext(Option<String>),
    InspectFederation,
    RenderTemplatePreview(TemplatePreviewRequest),

    // Lens 2026 Sprints 2-3 View Actions
    InspectAutoScaling,
    SetAutoScalingAttentionFilter(AutoScalingAttentionFilter),
    ToggleAutoScalingWarningsOnly,
    InspectDeviceResources,
    SetDeviceResourcesSubTab(DeviceResourcesSubTab),
    InspectArgoCd,
    SetArgoCdSubTab(ArgoCdSubTab),
    InspectFluxCd,
    SetFluxCdSubTab(FluxCdSubTab),
    ToggleFavoriteResource(ObjectKey),
    SetFluxSearchQuery(String),
    SetFluxStatusFilter(FluxStatusFilter),
    SetFluxSourceKindFilter(Option<String>),
    SetFluxEventFilter(String),
    ToggleFluxEventsWarningsOnly,
    SetFluxEventKindFilter(Option<String>),
    ToggleFluxReconcilerExpanded(String),
    SetFluxDagSelectedNode(Option<String>),
    SetFluxDagHoveredNode(Option<String>),
    SetFluxLineageMode(FluxLineageDisplayMode),
    ResetFluxDagZoom,
    SetArgoSearchQuery(String),
    SetArgoStatusFilter(FluxStatusFilter),
    InspectExternalSecrets,
    SetExternalSecretsSubTab(ExternalSecretsSubTab),
    InspectCnpg,
    SetCnpgSubTab(CnpgSubTab),
    InspectOpenEverest,
    SetOpenEverestSubTab(OpenEverestSubTab),
    // v0.3.0 Crossplane DAG & Pre-Flight What-If Actions
    InspectCrossplane,
    SetCrossplaneSubTab(CrossplaneSubTab),
    SetCrossplaneReadinessFilter(CrossplaneReadinessFilter),
    SetCrossplaneScopeFilter(Option<String>),
    SelectCrossplaneNode(Option<String>),
    CrossplaneMutateAnnotation {
        key: ObjectKey,
        action: CrossplaneMutationAction,
    },
    SetWhatIfActionMode(WhatIfActionMode),
    SelectWhatIfTarget(Option<ObjectKey>),
    SetWhatIfScaleReplicas(i32),
    RunWhatIfSimulation,
    OpenTargetSecret {
        cluster_id: ClusterId,
        namespace: String,
        name: String,
    },
    OpenDecodedHelmRelease {
        cluster_id: ClusterId,
        namespace: String,
        name: String,
    },
    InstallWasmExtension(WasmExtensionInstallSpec),
    SetWasmExtensionEnabled {
        extension_id: String,
        enabled: bool,
    },
    RemoveWasmExtension(String),
    DispatchWasmExtensionReadOnly(WasmHostDispatchRequest),

    // Track 4 Deep-Audit Interactive Actions
    SetTrivyScanMode(TrivyScanMode),
    SaveSarifToFile,
    OpenClusterInSplitPane(ClusterId),
    ConfirmDiscardDirtyYaml,
    CancelDirtyYamlGuard,
    SetPromQlWindowMode(PromQlWindowMode),
    SetPromQlRangeSecs(u64),
    SetPromQlStepSecs(u64),
    SavePromQlSnippet {
        name: String,
        query: String,
    },
    DeletePromQlSnippet(String),
    SaveAiSettings {
        enabled: bool,
        provider: AiProviderKind,
        endpoint: String,
        model: String,
        api_key: Option<RedactedSecret>,
    },
    CopyExternalUpgradeCommand,
    ToggleNamespaceInMultiScope(String),
    ToggleAuditEntryExpanded(String),
    OpenNewManifestLauncher,
    CloseNewManifestLauncher,
    StartBlankManifest,
    ToggleTrayOverlay,
    /// Reload kubeconfig discovery paths (`DR-20`).
    ReloadKubeconfigs,

    // Wave 1B: Global-vs-Cluster Scope & Sidebar Redesign
    EnterGlobalScope(ActiveView),
    SetSidebarFilterQuery(String),
    ClearSidebarFilter,
    TogglePinSidebarItem(String),
    ToggleSidebarDomain(String),
    ToggleSidebarMoreKinds(String),

    // Wave 1B: Resizable Bottom Dock & Multi-Mode Pop-Out Logs
    ResizeBottomDockViewport {
        height: f32,
        viewport_height: f32,
    },
    ResetBottomDockHeight,
    SetBottomDockPreset {
        preset: BottomDockPreset,
        viewport_height: f32,
    },
    ToggleBottomDockMaximize,
    SetLogsPresentation(LogsPresentationMode),
    ToggleLogsModal,
    SetLogContainer(Option<String>),
    ToggleLogInitContainers,
    SetLogTailLimit(usize),
    ToggleLogExcludeBar,
    ClearLogBuffer,
    StartContainerLogs {
        key: ObjectKey,
        container: Option<String>,
        previous: bool,
    },

    // Wave 1B: Smart Inspector Presentation & Sub-Modes
    SetInspectorPresentation(InspectorPresentationMode),
    ToggleInspectorWideModal,
    SetInspectorYamlSubMode(InspectorYamlSubMode),
    ToggleInspectorContainerRow(String),

    // Wave 1B: Port-Forward Lifecycle & Persisted Preset Deletion (`BUG-P2-14`)
    DismissPortForward(PortForwardId),
    ClearStoppedPortForwards,
    DeletePortForwardPreset(PortForwardId),

    // Wave 1B: Aliases, Ephemeral Tokens, AI Prod Confirm & Pod Resize Container Picker
    LoadAliases,
    SaveAliases {
        global: BTreeMap<String, String>,
        clusters: BTreeMap<String, BTreeMap<String, String>>,
    },
    FetchEphemeralAuthToken(String),
    CopyEphemeralAuthToken {
        service: String,
        as_mcp_json: bool,
    },
    ApproveAiActionWithConfirm {
        proposal_id: String,
        confirmation_name: Option<String>,
    },
    SelectPodResizeContainer(usize),

    // Wave 4a: Cluster Catalog Redesign Actions
    SetCatalogSubTab(CatalogSubTab),
    SetCatalogViewMode(CatalogViewMode),
    SetCatalogStatusFilter(CatalogStatusFilter),
    SetCatalogSortBy(CatalogSortBy),
    ToggleCatalogFolderCollapsed(String),
    OpenCatalogQuickEdit(ClusterId),
    CloseCatalogQuickEdit,
    SaveCatalogQuickEdit {
        cluster_id: ClusterId,
        display_name: String,
        folder: Option<String>,
        environment: ClusterEnvironment,
    },
    ConnectCatalogFolder(String),
    OpenClusterView {
        cluster_id: ClusterId,
        view: ActiveView,
    },

    // Wave 4a: v0.2.0 Expansion Actions (F-21.1–F-21.8, F-22.1–F-22.4)
    BuildImageInventory,
    CheckOutdatedImagesAndCharts,
    RunComplianceScorecard(ComplianceFramework),
    AnalyzeStrandedCapacity,
    VeleroTriggerBackup {
        namespace: String,
        backup_name: String,
        included_namespaces: Vec<String>,
    },
    FlaggerCanaryAction {
        key: ObjectKey,
        action: ProgressiveDeliveryAction,
    },
    LoadCustomViews,
    SaveCustomViews(Vec<CustomGvkViewConfig>),
    ToggleTableWideMode,
    TailContainerFile {
        key: ObjectKey,
        container: String,
        path: String,
    },
    DownloadContainerTarArchive {
        key: ObjectKey,
        container: String,
        paths: Vec<String>,
        output_path: String,
    },
    UploadContainerFile {
        key: ObjectKey,
        container: String,
        remote_path: String,
        content_base64: String,
    },
    ExportSlicedGitOpsDirectory {
        namespace: Option<String>,
        output_dir: String,
    },
    ListCustomThemes,
    SaveCustomTheme(CustomThemeSpec),
    InspectAiWorkloads,
    GenerateAutoFixPatch {
        target: ObjectKey,
        rule_id: String,
    },
    InspectVClusterLineage,
    TestDesktopNotification {
        title: String,
        body: String,
    },

    // Wave 4a: Logs Phase 2 & Secondary Window Tear-Out (F-02.6)
    SetLogContainerFilter(Option<String>),
    ToggleLogAdditionalNamespace(String),
    TearOutCurrentTabToWindow,

    // Wave 4a: Settings Helpers (F-21.5, F-21.8, F-22.4)
    SetCustomAccentHex(Option<String>),
    SetActiveCustomThemeId(Option<String>),
    ToggleSidebarVibrancy,
    ToggleDesktopNotificationsEnabled,
    ToggleDesktopNotifyCrashLoop,
    ToggleDesktopNotifyNodeNotReady,
    ToggleDesktopNotifyFiringAlerts,
    SetClusterTlsSniOverride {
        cluster_id: ClusterId,
        sni: Option<String>,
    },
    AddClusterPinnedGvk {
        cluster_id: ClusterId,
        gvk: ResourceKindRef,
    },
    RemoveClusterPinnedGvk {
        cluster_id: ClusterId,
        gvk_key: String,
    },

    // P0-1..P0-5 Actions
    OpenImpersonationModal {
        prefill_user: Option<String>,
        prefill_groups: Option<String>,
    },
    CloseImpersonationModal,
    ToggleImpersonationAllowMutations,
    SubmitImpersonation {
        spec: ImpersonationSpec,
    },
    ExitImpersonation,
    ToggleAirGappedMode(bool),
    InspectImageLayers {
        source: ImageInspectSource,
    },
    SelectImageLayerIndex(Option<usize>),
    SetImageLayerLocalTarPath(String),
    SetImageLayerSelectedImage(Option<String>),
    OpenImageLayersForRef {
        image_ref: String,
        key: Option<ObjectKey>,
    },
    RunEnvironmentCompare(MultiClusterCompareSpec),
    ToggleCompareOnlyDrifted,
    SetCompareNameFilter(Option<String>),
    CompareOpenYamlDiff {
        left: ObjectKey,
        right: ObjectKey,
    },
    ExportCompareMatrix {
        format: RcaExportFormat,
        as_csv: bool,
    },
    SetRcaPlaybook(RcaPlaybookKind),
    SetRcaTarget {
        target: Option<ObjectKey>,
        alert_name: Option<String>,
    },
    RunRcaPlaybook(RcaPlaybookRequest),
    ExportRcaDossier {
        format: RcaExportFormat,
    },
    HandoffRcaToAi,
    InspectPodCertificateRequests,
    InspectKueueAndJobSet,
    SetKueueSubTab(KueueSubTab),

    // UPG-1..3, P1-1..P1-4, SEC-KC Actions
    CheckHelmLiveDrift {
        namespace: String,
        release_name: String,
        revision: u32,
    },
    GetAiRoProxyAudit,
    ToggleRoProxyAuditExpanded,
    RunHttpDiagnosticBench {
        port_forward_id: PortForwardId,
        path: String,
        method: String,
        total_requests: u32,
        concurrency: u16,
    },
    ToggleHttpDiagTls,
    ToggleHttpDiagInsecure,
    SetHttpDiagSni(String),
    CheckKubeconfigPermissions,
    DismissKubeconfigPermsBanner,
    CopyAsKubectl(KubectlCommandSpec),
    JumpToTraceId(String),
    OpenDevPodSshPty {
        name: String,
    },

    // P2-1: Signed WASM Catalog & Trusted Publishers
    RefreshWasmCatalog {
        source_id: Option<String>,
    },
    InstallWasmFromCatalog(WasmCatalogInstallRequest),
    ListTrustedWasmPublisherKeys,
    AddTrustedWasmPublisherKey {
        label: String,
        minisign_pubkey: String,
    },
    RemoveTrustedWasmPublisherKey {
        key_id_hex: String,
    },
    AddWasmCatalogSource(WasmCatalogSource),
    RemoveWasmCatalogSource {
        source_id: String,
    },

    // P2-2: Local Cloud Billing CSV Importer
    SetBillingProviderHint(BillingProviderKind),
    SetBillingCsvPath(String),
    ImportCloudBillingCsv(BillingCsvImportRequest),
    ListBillingImports,
    ReconcileBillingImport {
        import_id: String,
        cluster_id: Option<ClusterId>,
    },
    DeleteBillingImport {
        import_id: String,
    },
    ExportBillingReconciliationCsv {
        output_path: String,
    },
    ApplyCalibratedBillingPricing,

    // P2-3: Encrypted Offline `.clustivo-case` Replay
    OpenCaseExportModal,
    CloseCaseExportModal,
    OpenCaseOpenModal,
    CloseCaseOpenModal,
    ToggleCaseExportIncludeRca,
    ToggleCaseExportIncludeWebhooks,
    ToggleCaseExportIncludeHelmDrift,
    ToggleCaseExportIncludeLogs,
    SubmitExportIncidentCase {
        title: String,
        notes: String,
        output_path: String,
        passphrase: String,
        passphrase_confirm: String,
    },
    SubmitOpenIncidentCase {
        file_path: String,
        passphrase: String,
    },
    CloseIncidentCase {
        replay_cluster_id: ClusterId,
    },
}

/// Precomputed table metadata derived from [`FilteredResourceRow`]s to avoid per-frame scans.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilteredTableMeta {
    pub dynamic_extra_cols: Vec<String>,
    pub has_ephemeral: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FilteredResourcesCacheKey {
    cluster_revisions: Vec<(ClusterId, u64)>,
    sweep_revision: u64,
    active_kind_key: String,
    namespace_scope: NamespaceScope,
    filter_query: String,
    error_zoom: bool,
    sort_column: String,
    sort_dir: TableSortDir,
    sweep_active: bool,
    sweep_exclude_kinds: Vec<String>,
    custom_label_cols: Vec<String>,
    now_bucket: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PaletteItemsCacheKey {
    state_revision: u64,
    palette_query: String,
    plugin_count: usize,
    saved_pf_count: usize,
    promql_snippet_count: usize,
    history_len: usize,
    recent_len: usize,
    mru_revision: u64,
    favorites_len: usize,
    tabs_len: usize,
}

#[cfg(feature = "rune-ui")]
#[derive(Clone, Debug, PartialEq, Eq)]
struct SidebarKindsCacheKey {
    cluster_id: Option<ClusterId>,
    kinds_len: usize,
    kinds_hash: u64,
    query: String,
    is_dev_persona: bool,
    lang: Language,
}

/// Pre-filtered and sorted sidebar resource kinds shared across frames via `Arc`.
#[cfg(feature = "rune-ui")]
pub(crate) struct SidebarKindsSnapshot {
    pub by_category: BTreeMap<ResourceCategory, Vec<ResourceKindRef>>,
    pub total_filter_matches: usize,
}

#[derive(Default)]
struct GuiQueryCache {
    filtered_resources: Option<(
        FilteredResourcesCacheKey,
        Arc<Vec<FilteredResourceRow>>,
        Arc<FilteredTableMeta>,
    )>,
    palette_items: Option<(PaletteItemsCacheKey, Arc<Vec<CommandPaletteItem>>)>,
    #[cfg(feature = "rune-ui")]
    sidebar_kinds: Option<(SidebarKindsCacheKey, std::sync::Arc<SidebarKindsSnapshot>)>,
    #[cfg(feature = "rune-ui")]
    yaml_diff_hash: Option<u64>,
    #[cfg(feature = "rune-ui")]
    helm_diff_hash: Option<u64>,
}

#[cfg(feature = "rune-ui")]
fn diff_content_hash(label: &str, left: &str, right: &str) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    label.hash(&mut h);
    left.hash(&mut h);
    right.hash(&mut h);
    h.finish()
}

/// Complete Clustivo UI state machine.
pub struct GuiState {
    pub profile: PlatformProfile,
    pub config: AppConfig,
    pub settings_dirty: bool,
    pub demo_mode: bool,

    // Multi-cluster & Navigation
    pub cluster_order: Vec<ClusterId>,
    pub clusters: BTreeMap<ClusterId, ClusterRuntimeState>,
    pub active_cluster: Option<ClusterId>,
    pub previous_cluster: Option<ClusterId>,
    pub selected_clusters: Vec<ClusterId>,
    pub namespace_scope: NamespaceScope,
    pub previous_namespace_scope: NamespaceScope,
    pub active_view: ActiveView,
    pub active_kind: ResourceKindRef,
    pub sidebar_collapsed: bool,
    /// Last active global view remembered when returning to the Global Hub (`lens-2026` §1.4).
    pub last_global_view: ActiveView,
    /// Last active per-cluster view remembered per cluster (`lens-2026` §1.4; defaults to `Pulse`).
    pub last_cluster_view: BTreeMap<ClusterId, ActiveView>,
    /// Unified sidebar filter query (filters Pinned, Views, Core Kinds, and CRDs).
    pub sidebar_filter_query: String,
    /// User-pinned sidebar shortcuts (`"view:<slug>"` or `"kind:<canonical>"`, max 12).
    pub pinned_sidebar_items: Vec<String>,
    /// Explicit per-section/domain collapse overrides keyed by slug (`SidebarSectionId::slug`).
    pub sidebar_domain_overrides: BTreeMap<String, bool>,
    /// Category slugs whose `More (N)` secondary-kind sub-fold is currently expanded.
    pub sidebar_more_kinds_expanded: BTreeSet<String>,

    // Table Filter DSL, Error Zoom & Sorting
    pub filter_query: String,
    pub parsed_filter: ColumnFilterExpr,
    pub filter_error: Option<String>,
    pub error_zoom: bool,
    pub sort_column: String,
    pub sort_dir: TableSortDir,
    pub selected_key: Option<ObjectKey>,

    // Inspector Drawer & Minimized Dock Tabs
    pub inspector: InspectorState,
    pub minimized_drawers: Vec<MinimizedDrawerTab>,

    // Bottom Dock
    pub bottom_dock_open: bool,
    pub bottom_dock_height: f32,
    pub bottom_dock_maximized: bool,
    pub bottom_dock_restore_height: f32,
    pub bottom_dock_tab: BottomDockTab,
    pub logs: LogDockState,
    pub terminal: TerminalDockState,
    pub port_forwards: BTreeMap<PortForwardId, PortForwardStatus>,
    pub audit_log: VecDeque<AuditEntry>,

    // Cross-cluster Capacity Matrix & Track F interactive view states
    pub capacity_rows: Vec<CapacityRow>,
    pub capacity_level_filter: Option<CapacityRowLevel>,
    pub topology_layout: TopologyLayoutKind,
    pub topology_kind_bridging: bool,
    pub topology_ego_hops: u8,
    pub topology_ego_center: Option<ObjectKey>,
    pub topology_blast_radius: bool,
    pub xray_collapsed: BTreeSet<String>,
    pub helm_sub_tab: HelmSubTab,
    pub helm_detail_tab: HelmDetailTab,
    pub helm_diff_target: HelmDiffTarget,
    pub helm_selected_release: Option<(String, String)>,
    pub helm_from_rev: u32,
    pub helm_to_rev: u32,
    pub helm_diff_left: String,
    pub helm_diff_right: String,
    pub sanitizer_severity_filter: Option<SanitizerSeverity>,
    pub rbac_who_can_query: String,
    pub rbac_wildcards_only: bool,
    pub rbac_selected_subject: Option<String>,
    pub reachability_selected_cell: Option<(usize, usize)>,
    pub timeline_kind_filter: Option<ChangeTimelineKind>,
    pub pf_draft_is_service: bool,
    pub pulse_chart_hover: Option<usize>,

    // Overlays
    pub palette_mode: Option<PaletteMode>,
    pub palette_query: String,
    pub palette_selected_idx: usize,
    pub confirm_modal: Option<ConfirmModalState>,
    pub table_selected_keys: Vec<ObjectKey>,
    pub table_selection_anchor_uid: Option<String>,
    pub table_pinned_top: bool,
    pub table_scroll_y: f32,
    pub table_pending_scroll_top: bool,
    pub bulk_table_modal: Option<BulkTableModalState>,
    pub bulk_mutation_progress: Option<BulkMutationProgress>,
    pub shortcuts_help_open: bool,
    pub toasts: Vec<GuiToast>,
    pub next_toast_id: u64,
    pub status_message: String,
    pub active_task_count: usize,
    pub state_revision: u64,
    /// Optional fixed clock timestamp used by deterministic preview scenes & tests.
    pub reference_now_ms: Option<i64>,

    // Auto-Updater (F-17)
    pub update_state: clustivo_types::UpdateState,
    pub update_status: UpdateStatusSnapshot,
    pub update_progress: Option<clustivo_types::UpdateProgress>,
    pub pending_update_relaunch: Option<(String, Option<String>)>,
    pub update_modal_open: bool,
    pub update_modal_pending: bool,
    pub update_restart_confirm_armed: bool,
    pub update_banner_dismissed_version: Option<String>,
    pub update_rollback_notice: Option<(String, String)>,
    pub quitting_for_update: bool,
    pub last_periodic_update_check_ms: i64,
    pub last_periodic_update_check_instant: Option<Instant>,
    pub last_notified_update_version: Option<String>,
    pub pending_desktop_notification: Option<(String, String)>,
    pub last_trampoline_log_tail: Option<String>,
    pub db_storage_stats: Option<clustivo_platform::store::LocalStoreStorageStats>,
    pub error_log_summary_24h: Option<clustivo_platform::store::AppErrorLogSummary>,
    pub pending_trampoline_log_refresh: bool,
    pub pending_db_storage_stats_refresh: bool,
    pub pending_error_log_summary_refresh: bool,

    // Round 2 Closure States (Keymaps, WASM, Watches, Inspector Cards, Column Widths, Webhooks/Operators)
    pub keymaps: Vec<KeymapBinding>,
    pub wasm_extensions: Vec<WasmExtensionSummary>,
    pub watched_kinds: Vec<(ClusterId, ResourceKindRef)>,
    pub collapsed_inspector_cards: BTreeSet<String>,
    pub inspector_click_outside_close: bool,
    pub persisted_column_widths: BTreeMap<String, f32>,
    pub webhooks_panel_expanded: bool,
    pub webhooks_verbose: bool,
    pub operators_panel_expanded: bool,
    pub selected_operator_kind: Option<OperatorKind>,
    pub selected_webhook_entries: BTreeSet<String>,

    // Round 1 Shell, Tabs, Split Pane, Table, Catalog/Fleet & M2/M3 States
    pub sidebar_icon_rail: bool,
    pub sidebar_flyout_group: Option<String>,
    /// Whether the sidebar Custom Resources (CRDs) section is expanded (default: `false`).
    pub crds_section_expanded: bool,
    /// Explicitly expanded CRD domains in the sidebar (default: empty — all domains collapsed).
    pub expanded_crd_domains: BTreeSet<String>,
    /// Live search filter query for sidebar CRDs; non-empty queries auto-expand matching domains.
    pub crd_search_query: String,
    pub ns_picker_open: bool,
    pub ns_picker_filter: String,
    pub quick_prefs_open: bool,
    pub workspace_tabs: Vec<WorkspaceTab>,
    pub active_tab_id: String,
    pub split_pane_open: bool,
    pub split_secondary_view: ActiveView,
    pub hotbar_menu_cluster: Option<ClusterId>,
    pub filter_suggest_open: bool,
    pub hover_workload_uid: Option<String>,
    pub hover_node_uid: Option<String>,
    pub sweep_all: SweepAllState,
    pub jsonpath_bar: JsonPathBarState,
    pub saved_port_forwards: Vec<PortForwardSpec>,
    pub last_benchmark: Option<HttpBenchmarkResult>,
    pub local_dev_clusters: Vec<LocalDevClusterInfo>,
    pub app_projects: Vec<AppProject>,
    pub catalog_search: String,
    pub catalog_folder_filter: Option<String>,
    pub yaml_templates: Vec<YamlTemplateEntry>,
    pub ai_agents: Vec<AiAgentInfo>,
    pub ai_messages: Vec<(String, String)>,
    pub mcp_status: Option<McpServerState>,
    pub last_clipboard_text: Option<String>,
    pub last_opened_url: Option<String>,
    pub last_export_path: Option<String>,

    // Track R1-E2 Specialized View States
    pub helm_repos: Vec<HelmRepoEntry>,
    pub helm_chart_hits: Vec<HelmChartSearchHit>,
    pub helm_selected_readme: Option<HelmChartReadme>,
    pub helm_template_preview: Option<HelmTemplateDryRunResult>,
    pub helm_schema_values: BTreeMap<String, String>,
    pub gitops_fleet_matrix: Option<GitOpsFleetMatrix>,
    pub argo_sync_dialog_open: bool,
    pub argo_sync_target: Option<ObjectKey>,
    pub argo_sync_options: ArgoSyncOptions,
    pub pending_promql_cluster: Option<ClusterId>,
    pub pending_capacity_clusters: Option<Vec<ClusterId>>,
    pub pending_sweep_all_clusters: Option<Vec<ClusterId>>,
    pub pending_jsonpath_cluster: Option<ClusterId>,
    pub pending_orphan_delete_cluster: Option<ClusterId>,
    pub pending_incidents_cluster: Option<ClusterId>,
    pub pending_pvc_disk_cluster: Option<ClusterId>,
    pub pending_gitops_pr_clusters: VecDeque<ClusterId>,
    pub pending_sliced_export_cluster: Option<ClusterId>,
    pub pending_ego_map_key: Option<ObjectKey>,
    pub pending_apply_yaml_key: Option<ObjectKey>,
    pub pending_conflict_refetch: Option<ObjectKey>,
    pub pending_mutation_audit: VecDeque<(ClusterId, String)>,
    pub next_tab_id: u64,
    pub next_proxy_profile_id: u64,
    pub next_external_link_id: u64,
    pub pulse_events_warnings_only: bool,
    pub events_stream_paused: bool,
    pub pulse_chart_table_view: bool,
    pub promql_sub_tab: PromQlSubTab,
    pub promql_chart_table_view: bool,
    pub promql_snippets: Vec<SavedPromQlSnippet>,
    pub synced_time_cursor_ms: Option<i64>,
    pub heatmap_group_by: HeatmapGroupBy,
    pub heatmap_color_by: HeatmapColorBy,
    pub topology_traffic_overlay: bool,
    pub topology_hovered_node_id: Option<String>,
    pub topology_selected_node_id: Option<String>,
    pub upgrade_target_version: String,
    pub security_sub_tab: SecuritySubTab,
    pub capacity_sub_tab: CapacitySubTab,
    pub capacity_collapsed_ids: BTreeSet<String>,
    pub selected_rightsizing_patch: Option<String>,
    pub timeline_sub_tab: TimelineSubTab,
    pub snapshot_left_id: Option<String>,
    pub snapshot_right_id: Option<String>,
    pub settings_sub_tab: SettingsSubTab,
    pub ssh_config_hosts: Vec<SshConfigHost>,
    pub discovered_cloud_clusters: Vec<DiscoveredCloudCluster>,
    pub selected_cloud_provider: CloudProviderKind,
    pub plugin_defs: Vec<PluginActionDef>,
    pub last_plugin_result: Option<PluginExecutionResult>,
    pub last_exported_preset_toml: Option<String>,
    pub ai_selected_agent_id: Option<String>,
    pub ai_agent_models: BTreeMap<String, String>,
    pub ai_pending_proposals: Vec<AiActionProposal>,
    pub ai_tool_notices: Vec<(String, String)>,

    // Application Error Logs & Diagnostics (F-18; compiles identically under `--no-default-features`)
    pub app_error_logs: Vec<AppErrorLogEntry>,
    pub app_error_total_stored: usize,
    pub app_error_log_file_path: String,
    pub app_error_severity_filter: Option<AppErrorSeverity>,
    pub app_error_source_filter: Option<AppErrorSource>,
    pub app_error_session_filter: AppErrorSessionFilter,
    pub app_error_search: String,
    pub selected_app_error_id: Option<u64>,
    pub app_error_detail_modal_open: bool,
    pub app_error_raw_detail_expanded: BTreeSet<u64>,
    pub unread_error_count: usize,
    pub app_errors_cleared_after_ms: Option<i64>,
    pub next_synthetic_error_id: u64,
    pub app_error_page: usize,
    pub last_drained_diagnostic_id: u64,

    // F-19 User-Space Daemon Status
    pub daemon_status: DaemonStatusInfo,

    // F-20 Global P0 State & Modals
    pub topology_overlay_mode: TopologyOverlayMode,
    pub topology_hubble_tab: bool,
    pub break_glass_states: Vec<BreakGlassUnlockState>,
    pub active_workspace_id: Option<String>,
    pub global_search: GlobalSearchModalState,
    pub break_glass_modal: BreakGlassModalState,
    pub pod_resize_modal: PodResizeModalState,
    pub orphan_selected_keys: Vec<ObjectKey>,
    pub orphan_kind_filter: Option<String>,
    pub policy_source_filter: Option<String>,

    // F-23 Expansion Global State & Modals
    pub team_sync_spaces: Vec<TeamSyncSpaceSummary>,
    pub team_sync_status: Option<TeamSyncStatusReport>,
    pub web_server_state: WebServerState,
    pub local_cluster_providers: Vec<LocalClusterProviderStatus>,
    pub last_local_cluster_result: Option<LocalClusterActionResult>,
    pub traffic_intercept_tools: Vec<TrafficInterceptToolStatus>,
    pub traffic_intercept_modal: TrafficInterceptModalState,
    pub falco_webhook_state: FalcoWebhookReceiverState,
    pub runtime_security_streaming: bool,
    pub last_wasm_dispatch: Option<WasmHostDispatchResult>,

    // Track 4 Deep-Audit UI State
    pub trivy_scan_mode: TrivyScanMode,
    pub next_local_shell_seq: u64,
    pub promql_window_mode: PromQlWindowMode,
    pub promql_range_secs: u64,
    pub promql_step_secs: u64,
    pub expanded_audit_entries: BTreeSet<String>,
    pub new_manifest_open: bool,
    pub tray_overlay_visible: bool,
    /// Selected snapshot diff entry index loaded into the interactive `DiffView` (`DR-49`).
    pub snapshot_active_diff_idx: Option<usize>,

    // Wave 1B: Aliases (`aliases.toml`), Ephemeral Auth Tokens (memory-only), Offline Template Preview & Warm Daemon Queue
    pub global_aliases: BTreeMap<String, String>,
    pub cluster_aliases: BTreeMap<String, BTreeMap<String, String>>,
    /// Live ephemeral bearer tokens (`"mcp"`, `"web"`, `"falco"`) held strictly in memory (never persisted).
    pub ephemeral_auth_tokens: BTreeMap<String, RedactedSecret>,
    /// Pending auto-copy request `(service, as_mcp_json)` fulfilled when `EphemeralAuthTokenReady` arrives.
    pub pending_ephemeral_token_copy: Option<(String, bool)>,
    /// Preserved offline `TemplatePreviewReport` even when `active_cluster` is `None` (`BUG-P5-27`).
    pub last_template_preview: Option<TemplatePreviewReport>,
    /// Clusters reported `Connected` by a warm daemon whose local `resources_by_kind` is empty.
    pub warm_daemon_hydrate_queue: Vec<ClusterId>,

    // Lens 2026 Sprints 2-3 UI State
    pub autoscaling_attention_filter: AutoScalingAttentionFilter,
    pub autoscaling_warnings_only: bool,
    pub device_resources_sub_tab: DeviceResourcesSubTab,
    pub argocd_sub_tab: ArgoCdSubTab,
    pub fluxcd_sub_tab: FluxCdSubTab,
    pub external_secrets_sub_tab: ExternalSecretsSubTab,
    pub cnpg_sub_tab: CnpgSubTab,
    pub openeverest_sub_tab: OpenEverestSubTab,
    // v0.3.0 Crossplane DAG & Pre-Flight What-If UI State
    pub crossplane_sub_tab: CrossplaneSubTab,
    pub crossplane_readiness_filter: CrossplaneReadinessFilter,
    pub crossplane_scope_filter: Option<String>,
    pub crossplane_selected_node_id: Option<String>,
    pub what_if_ui: WhatIfUiState,

    // Flux Operator Web UI & Object Favorites (`FL-01`–`FL-08`)
    pub favorites: Vec<FavoriteResourceRef>,
    pub flux_search_query: String,
    pub flux_status_filter: FluxStatusFilter,
    pub flux_source_kind_filter: Option<String>,
    pub flux_event_filter: String,
    pub flux_events_warnings_only: bool,
    pub flux_event_kind_filter: Option<String>,
    pub flux_expanded_reconcilers: BTreeSet<String>,
    pub flux_dag_selected_node_id: Option<String>,
    pub flux_dag_hovered_node_id: Option<String>,
    pub flux_lineage_mode: FluxLineageDisplayMode,
    pub argo_search_query: String,
    pub argo_status_filter: FluxStatusFilter,

    // Wave 4a: Catalog Redesign & v0.2.0 Global State
    pub catalog_sub_tab: CatalogSubTab,
    pub catalog_view_mode: CatalogViewMode,
    pub catalog_status_filter: CatalogStatusFilter,
    pub catalog_sort_by: CatalogSortBy,
    pub catalog_collapsed_folders: BTreeSet<String>,
    pub catalog_editing_cluster: Option<ClusterId>,
    pub custom_views: Vec<CustomGvkViewConfig>,
    pub table_wide_mode: bool,
    pub custom_themes: Vec<CustomThemeSpec>,
    pub log_container_filter: Option<String>,
    pub log_additional_namespaces: Vec<String>,
    pub tear_out_window_seq: u64,

    // U-12: Typed per-instance view state (eliminates all view-local static globals)
    pub view_states: crate::view_state::LocalViewStates,
    // U-10: Command history, MRU palette ranking, and recently inspected resources
    pub palette_history: crate::command_parser::PaletteHistoryState,

    // v0.3.0 :traces, :dns-probe, :auth-health State
    pub otlp_traces: TraceAnalyticsReport,
    pub auth_health: Option<KubeconfigAuthHealthReport>,
    pub traces_ui: TracesViewState,
    pub dns_probe_ui: DnsProbeViewState,
    pub auth_health_ui: AuthHealthViewState,

    // P0-1..P0-5 State
    pub impersonation_by_cluster: BTreeMap<ClusterId, SessionImpersonationState>,
    pub impersonation_modal_open: bool,
    pub impersonation_draft_user: String,
    pub impersonation_draft_groups: String,
    pub impersonation_draft_uid: String,
    pub impersonation_draft_extra: String,
    pub impersonation_draft_allow_mutations: bool,
    pub impersonation_error: Option<String>,
    pub image_layer_report: Option<ImageLayerInspectionReport>,
    pub image_layer_loading: bool,
    pub image_layer_error: Option<String>,
    pub image_layer_selected_idx: Option<usize>,
    pub image_layer_local_tar_path: String,
    pub image_layer_selected_image: Option<String>,
    pub compare_spec: MultiClusterCompareSpec,
    pub compare_matrix: Option<EnvironmentCompareMatrix>,
    pub compare_loading: bool,
    pub compare_error: Option<String>,
    pub rca_dossier: Option<RcaDossier>,
    pub rca_selected_playbook: RcaPlaybookKind,
    pub rca_target: Option<ObjectKey>,
    pub rca_alert_name: Option<String>,
    pub rca_loading: bool,
    pub rca_error: Option<String>,
    pub pod_cert_requests_by_cluster: BTreeMap<ClusterId, Vec<PodCertificateRequestInfo>>,
    pub pcr_loading: bool,
    pub pcr_error: Option<String>,
    pub kueue_report_by_cluster: BTreeMap<ClusterId, KueueDashboardReport>,
    pub kueue_sub_tab: KueueSubTab,
    pub kueue_loading: bool,
    pub kueue_error: Option<String>,

    // UPG-1..3, P1-1..P1-4, SEC-KC State
    pub helm_live_drift_report: Option<HelmLiveDriftReport>,
    pub helm_live_drift_target: Option<(ClusterId, String, String)>,
    pub helm_live_drift_loading: bool,
    pub helm_live_drift_error: Option<String>,
    pub ro_proxy_audit: Option<RoProxyAuditSummary>,
    pub ro_proxy_audit_expanded: bool,
    pub http_diag_result: Option<HttpDiagnosticBenchResult>,
    pub http_diag_loading: bool,
    pub http_diag_error: Option<String>,
    pub http_diag_use_tls: bool,
    pub http_diag_sni: String,
    pub http_diag_insecure_skip_verify: bool,
    pub kubeconfig_permission_findings: Vec<KubeconfigPermissionFinding>,
    pub kubeconfig_perms_banner_dismissed: bool,
    pub selected_trace_id_filter: Option<String>,

    // P2-1: Signed WASM Catalog & Trusted Publishers
    pub wasm_catalogs: Vec<WasmCatalogSnapshot>,
    pub wasm_trusted_publishers: Vec<TrustedWasmPublisherKey>,
    pub wasm_catalog_loading: bool,
    pub wasm_catalog_error: Option<String>,

    // P2-2: Local Cloud Billing CSV Importer
    pub billing_imports: Vec<BillingImportSummary>,
    pub billing_report: Option<BillingReconciliationReport>,
    pub billing_csv_path: String,
    pub billing_provider_hint: BillingProviderKind,
    pub billing_loading: bool,
    pub billing_error: Option<String>,

    // P2-3: Encrypted Offline `.clustivo-case` Replay (passphrases zeroized on close/submit/error/drop)
    pub open_case_replays: BTreeMap<ClusterId, OpenedCaseReplaySummary>,
    pub active_replay_summary: Option<OpenedCaseReplaySummary>,
    pub case_replay_logs: BTreeMap<ClusterId, Vec<CaseRedactedLogExcerpt>>,
    pub case_export_modal_open: bool,
    pub case_open_modal_open: bool,
    pub case_export_title: String,
    pub case_export_notes: String,
    pub case_export_path: String,
    pub case_export_passphrase: String,
    pub case_export_include_rca: bool,
    pub case_export_include_webhooks: bool,
    pub case_export_include_helm_drift: bool,
    pub case_export_include_logs: bool,
    pub case_open_path: String,
    pub case_open_passphrase: String,
    pub case_modal_error: Option<String>,
    pub case_loading: bool,

    // P0 Rune TextEdit state (kept on GuiState to avoid modifying widgets.rs)
    #[cfg(feature = "rune-ui")]
    pub impersonation_user_edit: rune::TextEdit,
    #[cfg(feature = "rune-ui")]
    pub impersonation_groups_edit: rune::TextEdit,
    #[cfg(feature = "rune-ui")]
    pub impersonation_uid_edit: rune::TextEdit,
    #[cfg(feature = "rune-ui")]
    pub impersonation_extra_edit: rune::TextEdit,
    #[cfg(feature = "rune-ui")]
    pub image_layer_local_path_edit: rune::TextEdit,
    #[cfg(feature = "rune-ui")]
    pub compare_filter_edit: rune::TextEdit,
    #[cfg(feature = "rune-ui")]
    pub http_diag_sni_edit: rune::TextEdit,

    // Persistent Rune widget states (gated behind `rune-ui`)
    #[cfg(feature = "rune-ui")]
    pub widgets: crate::widgets::GuiWidgets,
    /// Revision-keyed query & diff memoization cache (isolated per `GuiState`, `Send + Sync`).
    query_cache: Mutex<GuiQueryCache>,
    /// Monotonic counter bumped whenever `sweep_all.result` changes.
    sweep_revision: u64,
}

impl GuiState {
    #[must_use]
    pub fn new(profile: PlatformProfile, config: AppConfig) -> Self {
        let initial_tab = WorkspaceTab {
            id: "tab-1".to_owned(),
            title: "Pods".to_owned(),
            view: ActiveView::Workloads,
            kind: ResourceKindRef::pod(),
            cluster_id: None,
        };
        let app_projects = config.app_projects.clone();
        let next_proxy_profile_id = config
            .network_profiles
            .iter()
            .filter_map(|p| p.id.strip_prefix("proxy-")?.parse::<u64>().ok())
            .max()
            .unwrap_or(0)
            .saturating_add(1)
            .max(1);
        let next_external_link_id = config
            .external_links
            .iter()
            .filter_map(|l| l.id.strip_prefix("link-")?.parse::<u64>().ok())
            .max()
            .unwrap_or(0)
            .saturating_add(1)
            .max(1);
        Self {
            profile,
            config,
            settings_dirty: false,
            demo_mode: false,
            cluster_order: Vec::new(),
            clusters: BTreeMap::new(),
            active_cluster: None,
            previous_cluster: None,
            selected_clusters: Vec::new(),
            namespace_scope: NamespaceScope::All,
            previous_namespace_scope: NamespaceScope::All,
            active_view: ActiveView::Workloads,
            active_kind: ResourceKindRef::pod(),
            sidebar_collapsed: false,
            last_global_view: ActiveView::Catalog,
            last_cluster_view: BTreeMap::new(),
            sidebar_filter_query: String::new(),
            pinned_sidebar_items: Vec::new(),
            sidebar_domain_overrides: BTreeMap::new(),
            sidebar_more_kinds_expanded: BTreeSet::new(),
            filter_query: String::new(),
            parsed_filter: ColumnFilterExpr::MatchAll,
            filter_error: None,
            error_zoom: false,
            sort_column: "name".to_owned(),
            sort_dir: TableSortDir::Ascending,
            selected_key: None,
            inspector: InspectorState::default(),
            minimized_drawers: Vec::new(),
            bottom_dock_open: false,
            bottom_dock_height: 300.0,
            bottom_dock_maximized: false,
            bottom_dock_restore_height: 300.0,
            bottom_dock_tab: BottomDockTab::Logs,
            logs: LogDockState::default(),
            terminal: TerminalDockState::default(),
            port_forwards: BTreeMap::new(),
            audit_log: VecDeque::new(),
            capacity_rows: Vec::new(),
            capacity_level_filter: None,
            topology_layout: TopologyLayoutKind::Architecture,
            topology_kind_bridging: true,
            topology_ego_hops: 0,
            topology_ego_center: None,
            topology_blast_radius: false,
            xray_collapsed: BTreeSet::new(),
            helm_sub_tab: HelmSubTab::Releases,
            helm_detail_tab: HelmDetailTab::Diff,
            helm_diff_target: HelmDiffTarget::Manifest,
            helm_selected_release: None,
            helm_from_rev: 1,
            helm_to_rev: 2,
            helm_diff_left: String::new(),
            helm_diff_right: String::new(),
            sanitizer_severity_filter: None,
            rbac_who_can_query: String::new(),
            rbac_wildcards_only: false,
            rbac_selected_subject: None,
            reachability_selected_cell: None,
            timeline_kind_filter: None,
            pf_draft_is_service: true,
            pulse_chart_hover: None,
            palette_mode: None,
            palette_query: String::new(),
            palette_selected_idx: 0,
            confirm_modal: None,
            table_selected_keys: Vec::new(),
            table_selection_anchor_uid: None,
            table_pinned_top: true,
            table_scroll_y: 0.0,
            table_pending_scroll_top: false,
            bulk_table_modal: None,
            bulk_mutation_progress: None,
            shortcuts_help_open: false,
            toasts: Vec::new(),
            next_toast_id: 1,
            status_message: "Ready".to_owned(),
            active_task_count: 0,
            state_revision: 1,
            reference_now_ms: None,
            update_state: clustivo_types::UpdateState::Idle,
            update_status: UpdateStatusSnapshot::default(),
            update_progress: None,
            pending_update_relaunch: None,
            update_modal_open: false,
            update_modal_pending: false,
            update_restart_confirm_armed: false,
            update_banner_dismissed_version: None,
            update_rollback_notice: None,
            quitting_for_update: false,
            last_periodic_update_check_ms: 0,
            last_periodic_update_check_instant: None,
            last_notified_update_version: None,
            pending_desktop_notification: None,
            last_trampoline_log_tail: None,
            db_storage_stats: None,
            error_log_summary_24h: None,
            pending_trampoline_log_refresh: false,
            pending_db_storage_stats_refresh: false,
            pending_error_log_summary_refresh: false,
            keymaps: Vec::new(),
            wasm_extensions: Vec::new(),
            watched_kinds: Vec::new(),
            collapsed_inspector_cards: BTreeSet::new(),
            inspector_click_outside_close: true,
            persisted_column_widths: BTreeMap::new(),
            webhooks_panel_expanded: false,
            webhooks_verbose: false,
            operators_panel_expanded: false,
            selected_operator_kind: None,
            selected_webhook_entries: BTreeSet::new(),
            sidebar_icon_rail: false,
            sidebar_flyout_group: None,
            crds_section_expanded: false,
            expanded_crd_domains: BTreeSet::new(),
            crd_search_query: String::new(),
            ns_picker_open: false,
            ns_picker_filter: String::new(),
            quick_prefs_open: false,
            workspace_tabs: vec![initial_tab],
            active_tab_id: "tab-1".to_owned(),
            split_pane_open: false,
            split_secondary_view: ActiveView::Pulse,
            hotbar_menu_cluster: None,
            filter_suggest_open: false,
            hover_workload_uid: None,
            hover_node_uid: None,
            sweep_all: SweepAllState::default(),
            jsonpath_bar: JsonPathBarState {
                expression: "$.metadata.name".to_owned(),
                ..Default::default()
            },
            saved_port_forwards: Vec::new(),
            last_benchmark: None,
            local_dev_clusters: Vec::new(),
            app_projects,
            catalog_search: String::new(),
            catalog_folder_filter: None,
            yaml_templates: Vec::new(),
            ai_agents: Vec::new(),
            ai_messages: Vec::new(),
            mcp_status: None,
            last_clipboard_text: None,
            last_opened_url: None,
            last_export_path: None,
            helm_repos: Vec::new(),
            helm_chart_hits: Vec::new(),
            helm_selected_readme: None,
            helm_template_preview: None,
            helm_schema_values: BTreeMap::new(),
            gitops_fleet_matrix: None,
            argo_sync_dialog_open: false,
            argo_sync_target: None,
            argo_sync_options: ArgoSyncOptions::default(),
            pending_promql_cluster: None,
            pending_capacity_clusters: None,
            pending_sweep_all_clusters: None,
            pending_jsonpath_cluster: None,
            pending_orphan_delete_cluster: None,
            pending_incidents_cluster: None,
            pending_pvc_disk_cluster: None,
            pending_gitops_pr_clusters: VecDeque::new(),
            pending_sliced_export_cluster: None,
            pending_ego_map_key: None,
            pending_apply_yaml_key: None,
            pending_conflict_refetch: None,
            pending_mutation_audit: VecDeque::new(),
            next_tab_id: 2,
            next_proxy_profile_id,
            next_external_link_id,
            pulse_events_warnings_only: false,
            events_stream_paused: false,
            pulse_chart_table_view: false,
            promql_sub_tab: PromQlSubTab::Explorer,
            promql_chart_table_view: false,
            promql_snippets: default_promql_snippets(),
            synced_time_cursor_ms: None,
            heatmap_group_by: HeatmapGroupBy::Node,
            heatmap_color_by: HeatmapColorBy::Status,
            topology_traffic_overlay: false,
            topology_hovered_node_id: None,
            topology_selected_node_id: None,
            upgrade_target_version: "1.34".to_owned(),
            security_sub_tab: SecuritySubTab::Reports,
            capacity_sub_tab: CapacitySubTab::Matrix,
            capacity_collapsed_ids: BTreeSet::new(),
            selected_rightsizing_patch: None,
            timeline_sub_tab: TimelineSubTab::LiveTimeline,
            snapshot_left_id: None,
            snapshot_right_id: None,
            settings_sub_tab: SettingsSubTab::General,
            ssh_config_hosts: Vec::new(),
            discovered_cloud_clusters: Vec::new(),
            selected_cloud_provider: CloudProviderKind::AwsEks,
            plugin_defs: vec![
                PluginActionDef {
                    id: "kubectl-neat".to_owned(),
                    name: "Clean YAML (kubectl-neat)".to_owned(),
                    description: "Strip runtime metadata fields from the selected object"
                        .to_owned(),
                    command: "kubectl".to_owned(),
                    ..Default::default()
                },
                PluginActionDef {
                    id: "kubeshark-tap".to_owned(),
                    name: "Kubeshark L7 Tap".to_owned(),
                    description: "Launch local Kubeshark traffic capture companion".to_owned(),
                    command: "kubeshark".to_owned(),
                    ..Default::default()
                },
            ],
            last_plugin_result: None,
            last_exported_preset_toml: None,
            ai_selected_agent_id: None,
            ai_agent_models: BTreeMap::new(),
            ai_pending_proposals: Vec::new(),
            ai_tool_notices: Vec::new(),
            app_error_logs: Vec::new(),
            app_error_total_stored: 0,
            app_error_log_file_path: StandardPaths::resolve()
                .map(|p| p.clustivo_log_file().display().to_string())
                .unwrap_or_else(|_| "clustivo.log".to_owned()),
            app_error_severity_filter: None,
            app_error_source_filter: None,
            app_error_session_filter: AppErrorSessionFilter::All,
            app_error_search: String::new(),
            selected_app_error_id: None,
            app_error_detail_modal_open: false,
            app_error_raw_detail_expanded: BTreeSet::new(),
            unread_error_count: 0,
            app_errors_cleared_after_ms: None,
            next_synthetic_error_id: SYNTHETIC_ERROR_ID_BIT | 1,
            app_error_page: 0,
            last_drained_diagnostic_id: 0,
            daemon_status: DaemonStatusInfo::default(),
            topology_overlay_mode: TopologyOverlayMode::Standard,
            topology_hubble_tab: false,
            break_glass_states: Vec::new(),
            active_workspace_id: None,
            global_search: GlobalSearchModalState::default(),
            break_glass_modal: BreakGlassModalState::default(),
            pod_resize_modal: PodResizeModalState::default(),
            orphan_selected_keys: Vec::new(),
            orphan_kind_filter: None,
            policy_source_filter: None,
            team_sync_spaces: Vec::new(),
            team_sync_status: None,
            web_server_state: WebServerState::default(),
            local_cluster_providers: Vec::new(),
            last_local_cluster_result: None,
            traffic_intercept_tools: Vec::new(),
            traffic_intercept_modal: TrafficInterceptModalState::default(),
            falco_webhook_state: FalcoWebhookReceiverState::default(),
            runtime_security_streaming: false,
            last_wasm_dispatch: None,
            trivy_scan_mode: TrivyScanMode::CveOnly,
            next_local_shell_seq: 1,
            promql_window_mode: PromQlWindowMode::Range,
            promql_range_secs: 3600,
            promql_step_secs: 60,
            expanded_audit_entries: BTreeSet::new(),
            new_manifest_open: false,
            tray_overlay_visible: false,
            snapshot_active_diff_idx: None,
            global_aliases: BTreeMap::new(),
            cluster_aliases: BTreeMap::new(),
            ephemeral_auth_tokens: BTreeMap::new(),
            pending_ephemeral_token_copy: None,
            last_template_preview: None,
            warm_daemon_hydrate_queue: Vec::new(),
            autoscaling_attention_filter: AutoScalingAttentionFilter::All,
            autoscaling_warnings_only: true,
            device_resources_sub_tab: DeviceResourcesSubTab::Overview,
            argocd_sub_tab: ArgoCdSubTab::Dashboard,
            fluxcd_sub_tab: FluxCdSubTab::Dashboard,
            external_secrets_sub_tab: ExternalSecretsSubTab::Dashboard,
            cnpg_sub_tab: CnpgSubTab::Dashboard,
            openeverest_sub_tab: OpenEverestSubTab::Dashboard,
            favorites: Vec::new(),
            flux_search_query: String::new(),
            flux_status_filter: FluxStatusFilter::All,
            flux_source_kind_filter: None,
            flux_event_filter: String::new(),
            flux_events_warnings_only: false,
            flux_event_kind_filter: None,
            flux_expanded_reconcilers: BTreeSet::new(),
            flux_dag_selected_node_id: None,
            flux_dag_hovered_node_id: None,
            flux_lineage_mode: FluxLineageDisplayMode::Graph,
            argo_search_query: String::new(),
            argo_status_filter: FluxStatusFilter::All,
            crossplane_sub_tab: CrossplaneSubTab::Dag,
            crossplane_readiness_filter: CrossplaneReadinessFilter::All,
            crossplane_scope_filter: None,
            crossplane_selected_node_id: None,
            what_if_ui: WhatIfUiState::default(),
            catalog_sub_tab: CatalogSubTab::Clusters,
            catalog_view_mode: CatalogViewMode::Grid,
            catalog_status_filter: CatalogStatusFilter::All,
            catalog_sort_by: CatalogSortBy::Name,
            catalog_collapsed_folders: BTreeSet::new(),
            catalog_editing_cluster: None,
            custom_views: Vec::new(),
            table_wide_mode: false,
            custom_themes: Vec::new(),
            log_container_filter: None,
            log_additional_namespaces: Vec::new(),
            tear_out_window_seq: 0,
            view_states: crate::view_state::LocalViewStates::default(),
            palette_history: crate::command_parser::PaletteHistoryState::default(),
            otlp_traces: TraceAnalyticsReport::default(),
            auth_health: None,
            traces_ui: TracesViewState::default(),
            dns_probe_ui: DnsProbeViewState::default(),
            auth_health_ui: AuthHealthViewState::default(),
            impersonation_by_cluster: BTreeMap::new(),
            impersonation_modal_open: false,
            impersonation_draft_user: String::new(),
            impersonation_draft_groups: String::new(),
            impersonation_draft_uid: String::new(),
            impersonation_draft_extra: String::new(),
            impersonation_draft_allow_mutations: false,
            impersonation_error: None,
            image_layer_report: None,
            image_layer_loading: false,
            image_layer_error: None,
            image_layer_selected_idx: None,
            image_layer_local_tar_path: String::new(),
            image_layer_selected_image: None,
            compare_spec: MultiClusterCompareSpec::default(),
            compare_matrix: None,
            compare_loading: false,
            compare_error: None,
            rca_dossier: None,
            rca_selected_playbook: RcaPlaybookKind::AutoDetect,
            rca_target: None,
            rca_alert_name: None,
            rca_loading: false,
            rca_error: None,
            pod_cert_requests_by_cluster: BTreeMap::new(),
            pcr_loading: false,
            pcr_error: None,
            kueue_report_by_cluster: BTreeMap::new(),
            kueue_sub_tab: KueueSubTab::Workloads,
            kueue_loading: false,
            kueue_error: None,
            helm_live_drift_report: None,
            helm_live_drift_target: None,
            helm_live_drift_loading: false,
            helm_live_drift_error: None,
            ro_proxy_audit: None,
            ro_proxy_audit_expanded: false,
            http_diag_result: None,
            http_diag_loading: false,
            http_diag_error: None,
            http_diag_use_tls: false,
            http_diag_sni: String::new(),
            http_diag_insecure_skip_verify: false,
            kubeconfig_permission_findings: Vec::new(),
            kubeconfig_perms_banner_dismissed: false,
            selected_trace_id_filter: None,
            wasm_catalogs: Vec::new(),
            wasm_trusted_publishers: Vec::new(),
            wasm_catalog_loading: false,
            wasm_catalog_error: None,
            billing_imports: Vec::new(),
            billing_report: None,
            billing_csv_path: String::new(),
            billing_provider_hint: BillingProviderKind::AutoDetect,
            billing_loading: false,
            billing_error: None,
            open_case_replays: BTreeMap::new(),
            active_replay_summary: None,
            case_replay_logs: BTreeMap::new(),
            case_export_modal_open: false,
            case_open_modal_open: false,
            case_export_title: String::new(),
            case_export_notes: String::new(),
            case_export_path: String::new(),
            case_export_passphrase: String::new(),
            case_export_include_rca: true,
            case_export_include_webhooks: true,
            case_export_include_helm_drift: true,
            case_export_include_logs: true,
            case_open_path: String::new(),
            case_open_passphrase: String::new(),
            case_modal_error: None,
            case_loading: false,
            #[cfg(feature = "rune-ui")]
            impersonation_user_edit: rune::TextEdit::new(""),
            #[cfg(feature = "rune-ui")]
            impersonation_groups_edit: rune::TextEdit::new(""),
            #[cfg(feature = "rune-ui")]
            impersonation_uid_edit: rune::TextEdit::new(""),
            #[cfg(feature = "rune-ui")]
            impersonation_extra_edit: rune::TextEdit::new(""),
            #[cfg(feature = "rune-ui")]
            image_layer_local_path_edit: rune::TextEdit::new(""),
            #[cfg(feature = "rune-ui")]
            compare_filter_edit: rune::TextEdit::new(""),
            #[cfg(feature = "rune-ui")]
            http_diag_sni_edit: rune::TextEdit::new(""),
            #[cfg(feature = "rune-ui")]
            widgets: crate::widgets::GuiWidgets::default(),
            query_cache: Mutex::new(GuiQueryCache::default()),
            sweep_revision: 0,
        }
    }

    /// Returns `true` when the active cluster is locked read-only (global or per-cluster).
    #[must_use]
    pub fn is_active_cluster_read_only(&self) -> bool {
        self.is_read_only(self.active_cluster.as_ref())
    }

    /// Returns `true` when the active cluster is tagged as Production.
    #[must_use]
    pub fn is_active_cluster_production(&self) -> bool {
        self.is_production(self.active_cluster.as_ref())
    }

    /// Returns auto-detected ecosystem module visibility flags for the active cluster.
    /// Falls back to inspecting `discovered_kinds` and node `Accelerators` if the backend
    /// has not emitted `EcosystemModulesDetected` yet.
    #[must_use]
    pub fn detected_modules(&self) -> DetectedEcosystemModules {
        let Some(cs) = self.active_cluster_state() else {
            return DetectedEcosystemModules::default();
        };
        if let Some(m) = cs.ecosystem_modules {
            return m;
        }
        let mut m = DetectedEcosystemModules::default();
        for rk in &cs.discovered_kinds {
            let g = rk.group.to_ascii_lowercase();
            let k = rk.kind.as_str();
            if g == "argoproj.io" {
                if matches!(k, "Application" | "ApplicationSet" | "AppProject") {
                    m.argo_cd = true;
                } else if matches!(
                    k,
                    "Rollout"
                        | "AnalysisTemplate"
                        | "ClusterAnalysisTemplate"
                        | "AnalysisRun"
                        | "Experiment"
                ) {
                    m.argo_rollouts = true;
                }
            } else if g.ends_with(".toolkit.fluxcd.io") {
                m.flux_cd = true;
            } else if g == "external-secrets.io" || g == "generators.external-secrets.io" {
                m.external_secrets = true;
            } else if g == "postgresql.cnpg.io" {
                m.cnpg = true;
            } else if g == "core.openeverest.io"
                || g == "backup.openeverest.io"
                || g == "monitoring.openeverest.io"
                || g == "extensions.openeverest.io"
                || g == "everest.percona.com"
            {
                m.open_everest = true;
            } else if g == "resource.k8s.io" {
                m.dra_or_gpu = true;
            } else if g == "keda.sh" {
                m.keda = true;
            } else if g == "karpenter.sh" {
                m.karpenter = true;
            } else if g == "autoscaling.k8s.io" && k == "VerticalPodAutoscaler" {
                m.vpa = true;
            } else if g == "apiextensions.crossplane.io"
                || g == "pkg.crossplane.io"
                || g.ends_with(".crossplane.io")
            {
                m.crossplane = true;
            }
        }
        if !m.dra_or_gpu
            && let Some(nodes) = cs.resources_by_kind.get("core/v1/Node")
            && nodes.iter().any(|n| {
                n.extra_columns
                    .get("Accelerators")
                    .is_some_and(|v| !v.trim().is_empty())
            })
        {
            m.dra_or_gpu = true;
        }
        m
    }

    /// Returns `true` when RBAC permits `perm` for `cluster_id` (defaults to `true` before
    /// `RbacEffectiveSummary` arrives so initial load doesn't flash false denials).
    #[must_use]
    pub fn rbac_allows(&self, cluster_id: Option<&ClusterId>, perm: RbacPerm) -> bool {
        let Some(cid) = cluster_id.or(self.active_cluster.as_ref()) else {
            return true;
        };
        let Some(summary) = self
            .clusters
            .get(cid)
            .and_then(|cs| cs.rbac_summary.as_ref())
        else {
            return true;
        };
        if summary.is_cluster_admin {
            return true;
        }
        match perm {
            RbacPerm::ExecPods => summary.can_exec_pods,
            RbacPerm::PortForward => summary.can_port_forward,
            RbacPerm::ReadSecrets => summary.can_read_secrets,
            RbacPerm::MutateWorkloads => summary.can_mutate_workloads,
        }
    }

    /// Returns a human-readable tooltip reason when an action is disabled by Read-Only or RBAC.
    #[must_use]
    pub fn action_gate_reason(
        &self,
        cluster_id: Option<&ClusterId>,
        perm: RbacPerm,
        requires_write: bool,
    ) -> Option<&'static str> {
        if requires_write && self.is_read_only(cluster_id) {
            return Some("Blocked: Read-Only lock is enabled");
        }
        if !self.rbac_allows(cluster_id, perm) {
            return Some(match perm {
                RbacPerm::ExecPods => "RBAC denied: missing pods/exec permission",
                RbacPerm::PortForward => "RBAC denied: missing pods/portforward permission",
                RbacPerm::ReadSecrets => "RBAC denied: missing secrets read permission",
                RbacPerm::MutateWorkloads => "RBAC denied: missing workload write permission",
            });
        }
        None
    }

    /// Summarizes any active Kubernetes sessions (terminals, port-forwards, unsaved YAML) that
    /// will be interrupted on an F-17 auto-update restart.
    #[must_use]
    pub fn active_k8s_sessions_warning(&self) -> Option<String> {
        let mut parts = Vec::new();
        let active_pfs = self.port_forwards.len();
        if active_pfs > 0 {
            parts.push(format!(
                "{active_pfs} active port-forward{}",
                if active_pfs == 1 { "" } else { "s" }
            ));
        }
        let active_terms = self.terminal.sessions.len();
        if active_terms > 0 {
            parts.push(format!(
                "{active_terms} open terminal session{}",
                if active_terms == 1 { "" } else { "s" }
            ));
        }
        if self.inspector.yaml_editing && self.inspector.yaml_draft != self.inspector.yaml {
            parts.push("unsaved YAML edits".to_owned());
        }
        if parts.is_empty() {
            None
        } else {
            Some(format!("{} will disconnect on restart.", parts.join(", ")))
        }
    }

    /// Returns `true` when another blocking overlay/modal is open (used for F-17 `update_modal_pending` deferral).
    #[must_use]
    pub fn has_other_modal_open(&self) -> bool {
        self.confirm_modal.is_some()
            || self.bulk_table_modal.is_some()
            || self.palette_mode.is_some()
            || self.shortcuts_help_open
            || self.argo_sync_dialog_open
            || self.app_error_detail_modal_open
            || self.global_search.open
            || self.impersonation_modal_open
            || self.break_glass_modal.open
            || self.case_export_modal_open
            || self.case_open_modal_open
            || self.pod_resize_modal.open
            || self.traffic_intercept_modal.open
            || self.new_manifest_open
            || self.inspector.dirty_yaml_guard.is_some()
            || self.logs.presentation == LogsPresentationMode::Modal
            || self.inspector.presentation == InspectorPresentationMode::WideModal
    }

    /// Returns `true` when ANY modal or blocking picker overlay is open (`GUI-04`).
    #[must_use]
    pub fn has_any_modal_open(&self) -> bool {
        self.has_other_modal_open()
            || self.update_modal_open
            || self.ns_picker_open
            || self.quick_prefs_open
    }

    /// Allocates a collision-free monotonic workspace tab ID (`GUI-17`).
    pub fn alloc_tab_id(&mut self) -> String {
        let id = format!("tab-{}", self.next_tab_id);
        self.next_tab_id = self.next_tab_id.saturating_add(1);
        id
    }

    /// Allocates a collision-free monotonic network proxy profile ID (`GUI-17`).
    pub fn alloc_proxy_profile_id(&mut self) -> String {
        let id = format!("proxy-{}", self.next_proxy_profile_id);
        self.next_proxy_profile_id = self.next_proxy_profile_id.saturating_add(1);
        id
    }

    /// Allocates a collision-free monotonic external link ID (`GUI-17`).
    pub fn alloc_external_link_id(&mut self) -> String {
        let id = format!("link-{}", self.next_external_link_id);
        self.next_external_link_id = self.next_external_link_id.saturating_add(1);
        id
    }

    /// Opens a deferred F-17 Update modal once all other modals have closed (`F-17.6`).
    pub fn maybe_flush_pending_update_modal(&mut self) {
        if self.update_modal_pending && !self.has_other_modal_open() {
            self.update_modal_pending = false;
            self.update_modal_open = true;
            self.update_restart_confirm_armed = false;
            self.bump_revision();
        }
    }

    /// Serializes per-cluster workspace tabs, filter query, column widths, and collapsed cards to JSON (`F-02.6`, `F-03.5`).
    #[must_use]
    pub fn export_workspace_state_json(&self) -> String {
        #[cfg_attr(not(feature = "rune-ui"), allow(unused_mut))]
        let mut widths = self.persisted_column_widths.clone();
        #[cfg(feature = "rune-ui")]
        {
            for col in [
                "name",
                "kind",
                "cluster",
                "namespace",
                "status",
                "ready",
                "restarts",
                "cpu",
                "memory",
                "node",
                "age",
            ] {
                if let Some(w) = self.widgets.resources_table.column_width(col) {
                    widths.insert(col.to_owned(), w);
                }
            }
        }
        #[cfg(feature = "rune-ui")]
        let inspector_width = Some(self.widgets.inspector_pane.width());
        #[cfg(not(feature = "rune-ui"))]
        let inspector_width = None;
        PersistedUiWorkspaceState {
            tabs: self.workspace_tabs.clone(),
            active_tab_id: self.active_tab_id.clone(),
            filter_query: self.filter_query.clone(),
            column_widths: widths,
            collapsed_inspector_cards: self.collapsed_inspector_cards.iter().cloned().collect(),
            namespace_scope: Some(self.namespace_scope.clone()),
            split_pane_open: self.split_pane_open,
            split_secondary_view: Some(self.split_secondary_view),
            bottom_dock_open: self.bottom_dock_open,
            bottom_dock_height: Some(self.bottom_dock_height),
            bottom_dock_maximized: self.bottom_dock_maximized,
            inspector_width,
            pinned_sidebar_items: self.pinned_sidebar_items.clone(),
            sidebar_domain_overrides: self.sidebar_domain_overrides.clone(),
            sidebar_more_kinds_expanded: self.sidebar_more_kinds_expanded.iter().cloned().collect(),
            sidebar_icon_rail: self.sidebar_icon_rail,
        }
        .to_json_string()
    }

    /// Restores per-cluster workspace tabs, filter query, column widths, collapsed cards,
    /// namespace scope, split pane, and bottom dock layout from SQLite JSON (`F-02.6`, `T4-49`).
    pub fn restore_workspace_state_json(&mut self, raw: &str) -> bool {
        let Some(parsed) = PersistedUiWorkspaceState::from_json_str(raw) else {
            return false;
        };
        if !parsed.tabs.is_empty() {
            let max_restored = parsed
                .tabs
                .iter()
                .filter_map(|t| {
                    t.id.strip_prefix("tab-")?
                        .split('-')
                        .next()?
                        .parse::<u64>()
                        .ok()
                })
                .max()
                .unwrap_or(1);
            self.next_tab_id = self.next_tab_id.max(max_restored.saturating_add(1));
            self.workspace_tabs = parsed.tabs;
            if self
                .workspace_tabs
                .iter()
                .any(|t| t.id == parsed.active_tab_id)
            {
                self.active_tab_id = parsed.active_tab_id;
            } else if let Some(first) = self.workspace_tabs.first() {
                self.active_tab_id = first.id.clone();
            }
        }
        if parsed.filter_query != self.filter_query {
            self.set_filter_query(parsed.filter_query.clone());
            #[cfg(feature = "rune-ui")]
            {
                self.widgets.filter_edit = rune::TextEdit::new(parsed.filter_query);
            }
        }
        self.persisted_column_widths = parsed.column_widths;
        #[cfg(feature = "rune-ui")]
        {
            for (col, w) in &self.persisted_column_widths {
                self.widgets
                    .resources_table
                    .set_column_width(col.clone(), *w);
            }
        }
        self.collapsed_inspector_cards = parsed.collapsed_inspector_cards.into_iter().collect();
        if let Some(ns) = parsed.namespace_scope {
            self.namespace_scope = ns;
        }
        self.split_pane_open = parsed.split_pane_open;
        if let Some(sec) = parsed.split_secondary_view {
            self.split_secondary_view = sec;
        }
        self.bottom_dock_open = parsed.bottom_dock_open;
        if let Some(h) = parsed.bottom_dock_height {
            let clamped = h.clamp(160.0, 1200.0);
            self.bottom_dock_height = clamped;
            self.bottom_dock_restore_height = clamped;
        }
        self.bottom_dock_maximized = parsed.bottom_dock_maximized;
        #[cfg(feature = "rune-ui")]
        if let Some(w) = parsed.inspector_width {
            self.widgets.inspector_pane.set_width(w.clamp(360.0, 720.0));
        }
        if !parsed.pinned_sidebar_items.is_empty() {
            self.pinned_sidebar_items = parsed.pinned_sidebar_items;
        }
        if !parsed.sidebar_domain_overrides.is_empty() {
            self.sidebar_domain_overrides = parsed.sidebar_domain_overrides;
        }
        if !parsed.sidebar_more_kinds_expanded.is_empty() {
            self.sidebar_more_kinds_expanded =
                parsed.sidebar_more_kinds_expanded.into_iter().collect();
        }
        self.sidebar_icon_rail = parsed.sidebar_icon_rail;
        self.bump_revision();
        true
    }

    /// Parses the currently inspected YAML into `inspector.resource_form` and populates form inputs (`F-06.9`).
    pub fn sync_form_from_inspector_yaml(&mut self) {
        let kind = self
            .inspector
            .key
            .as_ref()
            .map(|k| k.kind.kind.as_str())
            .unwrap_or("");
        let src = if self.inspector.yaml_editing && !self.inspector.yaml_draft.is_empty() {
            self.inspector.yaml_draft.as_str()
        } else {
            self.inspector.yaml.as_str()
        };
        let form = parse_yaml_to_form(src, kind, self.inspector.raw_json.as_ref());
        #[cfg(feature = "rune-ui")]
        match &form {
            StructuredResourceForm::Deployment {
                replicas,
                image,
                container_port,
                ..
            } => {
                self.widgets.form_replicas_edit = rune::TextEdit::new(replicas.to_string());
                self.widgets.form_image_edit = rune::TextEdit::new(image.clone());
                self.widgets.form_port_edit = rune::TextEdit::new(container_port.clone());
            }
            StructuredResourceForm::Service {
                service_type,
                port,
                target_port,
                ..
            } => {
                self.widgets.form_service_type_edit = rune::TextEdit::new(service_type.clone());
                self.widgets.form_port_edit = rune::TextEdit::new(port.clone());
                self.widgets.form_target_port_edit = rune::TextEdit::new(target_port.clone());
            }
            StructuredResourceForm::Ingress {
                ingress_class,
                host,
                path,
                service_name,
                service_port,
            } => {
                self.widgets.form_service_type_edit = rune::TextEdit::new(ingress_class.clone());
                self.widgets.form_host_edit = rune::TextEdit::new(host.clone());
                self.widgets.form_path_edit = rune::TextEdit::new(path.clone());
                self.widgets.form_service_name_edit = rune::TextEdit::new(service_name.clone());
                self.widgets.form_port_edit = rune::TextEdit::new(service_port.clone());
            }
            StructuredResourceForm::ConfigMap { .. }
            | StructuredResourceForm::Unsupported { .. } => {}
        }
        self.inspector.resource_form = form;
    }

    /// Formats the active inspected YAML respecting `export_neat_yaml` (`ExportFormat::NeatYaml`, `F-06.10`).
    #[must_use]
    pub fn format_inspector_yaml_for_export(&self, yaml_source: &str) -> String {
        let fmt = if self.inspector.export_neat_yaml {
            clustivo_types::ExportFormat::NeatYaml
        } else if self.inspector.strip_managed_fields {
            clustivo_types::ExportFormat::CleanYaml
        } else {
            clustivo_types::ExportFormat::RawYaml
        };
        let raw_opt = if self.inspector.yaml_editing {
            None
        } else {
            self.inspector.raw_json.as_ref()
        };
        clustivo_core::format_resource_export(yaml_source, raw_opt, fmt)
            .unwrap_or_else(|_| yaml_source.to_owned())
    }

    /// Evaluates YAML syntax validation with >50k-char debounced deferral (`F-06.3`, `CONC-20`).
    pub fn run_yaml_validation(&mut self, yaml: &str, force: bool, now_ms: i64) {
        if !force && yaml.len() > LARGE_YAML_DEBOUNCE_THRESHOLD_BYTES {
            self.inspector.yaml_validation_deferred = true;
            self.inspector.yaml_last_edit_ms = now_ms;
            self.inspector.yaml_last_edit_instant = Some(Instant::now());
            return;
        }
        self.inspector.yaml_validation_deferred = false;
        self.inspector.yaml_last_edit_instant = None;
        self.inspector.yaml_validation_error = validate_yaml_syntax(yaml);
    }

    /// Synchronizes the active workspace tab metadata with `active_view` / `active_kind`.
    pub fn sync_active_tab(&mut self) {
        let title = if self.active_view == ActiveView::Workloads {
            if self.sweep_all.active {
                ":all Resources".to_owned()
            } else {
                self.active_kind.kind.clone()
            }
        } else {
            self.active_view.label().to_owned()
        };
        if let Some(tab) = self
            .workspace_tabs
            .iter_mut()
            .find(|t| t.id == self.active_tab_id)
        {
            tab.title = title;
            tab.view = self.active_view;
            tab.kind = self.active_kind.clone();
            tab.cluster_id = self.active_cluster.clone();
        }
    }

    /// Opens a new workspace tab duplicating the current view/kind and focuses it.
    pub fn open_new_workspace_tab(&mut self) {
        let id = self.alloc_tab_id();
        let tab = WorkspaceTab {
            id: id.clone(),
            title: if self.active_view == ActiveView::Workloads {
                self.active_kind.kind.clone()
            } else {
                self.active_view.label().to_owned()
            },
            view: self.active_view,
            kind: self.active_kind.clone(),
            cluster_id: self.active_cluster.clone(),
        };
        self.workspace_tabs.push(tab);
        self.active_tab_id = id;
        self.enforce_workspace_tab_cap();
        self.bump_revision();
    }

    /// Enforces [`MAX_WORKSPACE_TABS`] by evicting oldest non-active tabs (`GUI-09`).
    pub fn enforce_workspace_tab_cap(&mut self) {
        while self.workspace_tabs.len() > MAX_WORKSPACE_TABS {
            if let Some(pos) = self
                .workspace_tabs
                .iter()
                .position(|t| t.id != self.active_tab_id)
            {
                self.workspace_tabs.remove(pos);
            } else {
                break;
            }
        }
    }

    /// Selects an existing workspace tab by ID, keeping `selected_clusters` synchronized (`GUI-08`).
    pub fn select_workspace_tab(&mut self, id: &str) {
        if let Some(tab) = self.workspace_tabs.iter().find(|t| t.id == id).cloned() {
            self.active_tab_id = tab.id;
            self.active_view = tab.view;
            self.active_kind = tab.kind;
            if let Some(cid) = tab.cluster_id {
                self.select_cluster_local(cid);
            } else {
                self.bump_revision();
            }
        }
    }

    /// Closes a workspace tab (keeping at least 1 tab open) and syncs active/selected cluster (`GUI-08`).
    pub fn close_workspace_tab(&mut self, id: &str) {
        if self.workspace_tabs.len() <= 1 {
            return;
        }
        self.workspace_tabs.retain(|t| t.id != id);
        if self.active_tab_id == id
            && let Some(first) = self.workspace_tabs.first().cloned()
        {
            self.active_tab_id = first.id;
            self.active_view = first.view;
            self.active_kind = first.kind;
            if let Some(cid) = first.cluster_id {
                self.select_cluster_local(cid);
                return;
            }
        }
        self.bump_revision();
    }

    /// Returns custom promoted label column keys for the currently viewed resource GVK (`F-03.5`).
    #[must_use]
    pub fn custom_label_columns_for_active_kind(&self) -> Vec<String> {
        self.config
            .custom_label_columns
            .get(&self.active_kind.canonical_key())
            .cloned()
            .unwrap_or_default()
    }

    /// Returns the local dev cluster badge for `cid`, if detected (`F-01.14`).
    #[must_use]
    pub fn local_dev_badge(&self, cid: &ClusterId) -> Option<&LocalDevClusterInfo> {
        self.local_dev_clusters
            .iter()
            .find(|d| &d.cluster_id == cid)
    }

    /// Returns `true` when the F-17 top update banner should be visible.
    #[must_use]
    pub fn should_show_update_banner(&self) -> bool {
        if self.update_rollback_notice.is_some() {
            return true;
        }
        match &self.update_state {
            clustivo_types::UpdateState::Available(info) => {
                !self
                    .config
                    .update_settings
                    .is_version_skipped(&info.latest_version)
                    && self.update_banner_dismissed_version.as_deref()
                        != Some(info.latest_version.as_str())
            }
            clustivo_types::UpdateState::Downloading(_)
            | clustivo_types::UpdateState::Verifying { .. }
            | clustivo_types::UpdateState::StagedReady { .. } => true,
            clustivo_types::UpdateState::ExternallyManaged {
                release: Some(info),
                ..
            } => {
                info.update_available
                    && !self
                        .config
                        .update_settings
                        .is_version_skipped(&info.latest_version)
                    && self.update_banner_dismissed_version.as_deref()
                        != Some(info.latest_version.as_str())
            }
            _ => false,
        }
    }

    pub fn bump_revision(&mut self) {
        self.state_revision = self.state_revision.wrapping_add(1);
    }

    /// Returns the currently active cluster's runtime state, if any.
    #[must_use]
    pub fn active_cluster_state(&self) -> Option<&ClusterRuntimeState> {
        self.active_cluster
            .as_ref()
            .and_then(|id| self.clusters.get(id))
    }

    /// Returns active (non-expired) Break-Glass unlock state for `cluster_id`, if any (`F-20.8`).
    #[must_use]
    pub fn active_break_glass_for(&self, cluster_id: &ClusterId) -> Option<&BreakGlassUnlockState> {
        let now = self.reference_now_ms.unwrap_or_else(now_epoch_ms);
        self.break_glass_states
            .iter()
            .find(|s| &s.cluster_id == cluster_id && now < s.expires_at_epoch_ms)
    }

    /// Returns all currently active (non-expired) Break-Glass unlock states (`F-20.8`).
    #[must_use]
    pub fn active_break_glass_states(&self) -> Vec<&BreakGlassUnlockState> {
        let now = self.reference_now_ms.unwrap_or_else(now_epoch_ms);
        self.break_glass_states
            .iter()
            .filter(|s| now < s.expires_at_epoch_ms)
            .collect()
    }

    /// Returns the active Break-Glass unlock state for the active cluster if unlocked,
    /// otherwise the first active Break-Glass state across all clusters (`BUG-18`).
    #[must_use]
    pub fn active_break_glass_preferred(&self) -> Option<&BreakGlassUnlockState> {
        if let Some(cid) = self.active_cluster.as_ref()
            && let Some(active) = self.active_break_glass_for(cid)
        {
            return Some(active);
        }
        self.active_break_glass_states().first().copied()
    }

    /// Returns all accepted display/context/ID aliases for `cluster_id` used by `SafetyGuard`
    /// Production confirmation checks (`BUG-P1-02`, `BUG-12`).
    #[must_use]
    pub fn accepted_cluster_name_aliases(&self, cid: &ClusterId) -> Vec<String> {
        let mut out = Vec::new();
        let mut push_unique = |s: &str| {
            let trimmed = s.trim();
            if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
                out.push(trimmed.to_owned());
            }
        };
        push_unique(&self.cluster_display_name(cid));
        if let Some(cs) = self.clusters.get(cid) {
            push_unique(&cs.entry.display_name);
            push_unique(&cs.entry.context_name);
        }
        push_unique(cid.as_str());
        out
    }

    /// Returns whether a collapsible sidebar section is currently expanded for the active persona.
    #[must_use]
    pub fn sidebar_section_expanded(&self, section: SidebarSectionId) -> bool {
        if let Some(&override_val) = self.sidebar_domain_overrides.get(section.slug()) {
            return override_val;
        }
        section.default_expanded(self.config.persona)
    }

    /// Returns `true` when `pin_id` (`"view:<slug>"` or `"kind:<canonical>"`) is pinned in the sidebar.
    #[must_use]
    pub fn is_sidebar_item_pinned(&self, pin_id: &str) -> bool {
        self.pinned_sidebar_items.iter().any(|p| p == pin_id)
    }

    /// Returns `true` when the `More (N)` secondary-kind sub-fold for `category_slug` is expanded.
    #[must_use]
    pub fn sidebar_more_kinds_is_expanded(&self, category_slug: &str) -> bool {
        self.sidebar_more_kinds_expanded.contains(category_slug)
    }

    /// Hydrates cached `Pod` and `Node` `ResourceRecord`s inside `cs.resources_by_kind` from
    /// `cs.metrics` (`pod:<ns>/<name>:cpu|memory` and `node:<name>:cpu|memory`), clearing values
    /// for pods/nodes absent from the latest poll so scaled-to-0 workloads never display ghosts.
    pub fn apply_metrics_to_cluster_resources(cs: &mut ClusterRuntimeState) {
        if cs.resources_by_kind.is_empty() {
            return;
        }
        let has_pod_or_node = cs.resources_by_kind.keys().any(|k| {
            k == "/v1/Pod" || k.ends_with("/Pod") || k == "/v1/Node" || k.ends_with("/Node")
        });
        if !has_pod_or_node {
            return;
        }
        let metrics = &cs.metrics;
        let resources_by_kind = &mut cs.resources_by_kind;
        let est = metrics.len() / 2;
        let mut pod_cpu: HashMap<(&str, &str), u64> = HashMap::with_capacity(est);
        let mut pod_mem: HashMap<(&str, &str), u64> = HashMap::with_capacity(est);
        let mut node_cpu: HashMap<&str, u64> = HashMap::new();
        let mut node_mem: HashMap<&str, u64> = HashMap::new();

        for series in metrics {
            let Some(latest) = series
                .points
                .iter()
                .rev()
                .map(|p| p.value)
                .find(|v| v.is_finite() && *v >= 0.0)
            else {
                continue;
            };
            let rounded = latest.round() as u64;
            if let Some(rest) = series.id.strip_prefix("pod:") {
                if let Some(target) = rest.strip_suffix(":cpu")
                    && let Some((ns, name)) = target.split_once('/')
                {
                    pod_cpu.insert((ns, name), rounded);
                } else if let Some(target) = rest.strip_suffix(":memory")
                    && let Some((ns, name)) = target.split_once('/')
                {
                    pod_mem.insert((ns, name), rounded);
                }
            } else if let Some(rest) = series.id.strip_prefix("node:") {
                if let Some(name) = rest.strip_suffix(":cpu") {
                    node_cpu.insert(name, rounded);
                } else if let Some(name) = rest.strip_suffix(":memory") {
                    node_mem.insert(name, rounded);
                }
            }
        }

        let mut changed = false;
        let resources_revision = &mut cs.resources_revision;
        for (canonical, records) in resources_by_kind {
            if canonical == "/v1/Pod" || canonical.ends_with("/Pod") {
                for rec in records.iter_mut() {
                    if rec.key.kind.kind != "Pod" {
                        continue;
                    }
                    let ns = rec.key.namespace.as_deref().unwrap_or("default");
                    let lookup = (ns, rec.key.name.as_str());
                    let next_cpu = pod_cpu.get(&lookup).copied();
                    let next_mem = pod_mem.get(&lookup).copied();
                    if rec.cpu_usage_m != next_cpu {
                        rec.cpu_usage_m = next_cpu;
                        changed = true;
                    }
                    if rec.mem_usage_bytes != next_mem {
                        rec.mem_usage_bytes = next_mem;
                        changed = true;
                    }
                }
            } else if canonical == "/v1/Node" || canonical.ends_with("/Node") {
                for rec in records.iter_mut() {
                    if rec.key.kind.kind != "Node" {
                        continue;
                    }
                    let next_cpu = node_cpu.get(rec.key.name.as_str()).copied();
                    let next_mem = node_mem.get(rec.key.name.as_str()).copied();
                    if rec.cpu_usage_m != next_cpu {
                        rec.cpu_usage_m = next_cpu;
                        changed = true;
                    }
                    if rec.mem_usage_bytes != next_mem {
                        rec.mem_usage_bytes = next_mem;
                        changed = true;
                    }
                }
            }
        }
        if changed {
            *resources_revision = resources_revision.wrapping_add(1).max(1);
        }
    }

    /// Prunes expired Break-Glass unlock entries locally; returns `true` if any expired (`F-20.8`).
    pub fn prune_expired_break_glass(&mut self, now_ms: i64) -> bool {
        let before = self.break_glass_states.len();
        self.break_glass_states
            .retain(|s| now_ms < s.expires_at_epoch_ms);
        self.break_glass_states.len() != before
    }

    /// Returns `true` when `cluster_id` identifies an offline `.clustivo-case` replay cluster (`P2-3`).
    #[must_use]
    pub fn is_replay_cluster_id(cluster_id: &ClusterId) -> bool {
        cluster_id.as_str().starts_with(REPLAY_CLUSTER_ID_PREFIX)
    }

    /// Returns `true` when the active cluster is a read-only offline `.clustivo-case` replay (`P2-3`).
    #[must_use]
    pub fn is_active_cluster_replay(&self) -> bool {
        self.active_cluster
            .as_ref()
            .is_some_and(Self::is_replay_cluster_id)
    }

    /// Returns the mounted replay summary for the active cluster, if viewing a `replay:*` case (`P2-3`).
    #[must_use]
    pub fn active_case_replay(&self) -> Option<&OpenedCaseReplaySummary> {
        let cid = self.active_cluster.as_ref()?;
        if let Some(summary) = self.open_case_replays.get(cid) {
            return Some(summary);
        }
        self.active_replay_summary
            .as_ref()
            .filter(|s| &s.replay_cluster_id == cid)
    }

    /// Keeps [`Self::active_replay_summary`] synchronized with [`Self::active_cluster`].
    pub fn sync_active_replay_summary(&mut self) {
        self.active_replay_summary = self
            .active_cluster
            .as_ref()
            .and_then(|cid| self.open_case_replays.get(cid).cloned());
    }

    /// Zeroizes and clears all `.clustivo-case` passphrase buffers (headless + Rune widgets) (`P2-3`).
    pub fn zeroize_case_passphrases(&mut self) {
        zeroize_string(&mut self.case_export_passphrase);
        zeroize_string(&mut self.case_open_passphrase);
        #[cfg(feature = "rune-ui")]
        self.widgets.zeroize_case_passphrases();
    }

    /// Returns active ephemeral RBAC impersonation state for the current cluster, if any (`P0-1`).
    /// Always returns `None` on offline `.clustivo-case` replay clusters (`P2-3`).
    #[must_use]
    pub fn active_impersonation(&self) -> Option<&SessionImpersonationState> {
        let cid = self.active_cluster.as_ref()?;
        if Self::is_replay_cluster_id(cid) {
            return None;
        }
        self.impersonation_by_cluster
            .get(cid)
            .filter(|st| st.spec.is_some())
    }

    /// Builds default 2..=4 connected cluster compare targets when none are configured (`P0-3`).
    #[must_use]
    pub fn default_compare_targets(&self) -> Vec<CompareEnvironmentTarget> {
        self.cluster_order
            .iter()
            .filter_map(|cid| {
                let cs = self.clusters.get(cid)?;
                if !matches!(cs.entry.connection_state, ClusterConnectionState::Connected) {
                    return None;
                }
                Some(CompareEnvironmentTarget {
                    cluster_id: cid.clone(),
                    label: self.cluster_display_name(cid),
                    namespace: self.selected_single_namespace(),
                })
            })
            .take(4)
            .collect()
    }

    /// Parses the impersonation modal draft fields into an [`ImpersonationSpec`] (`P0-1`).
    pub fn parse_impersonation_draft(&self) -> Result<ImpersonationSpec, String> {
        #[cfg(feature = "rune-ui")]
        let (raw_user, raw_groups, raw_uid, raw_extra) = (
            self.impersonation_user_edit.text.as_str(),
            self.impersonation_groups_edit.text.as_str(),
            self.impersonation_uid_edit.text.as_str(),
            self.impersonation_extra_edit.text.as_str(),
        );
        #[cfg(not(feature = "rune-ui"))]
        let (raw_user, raw_groups, raw_uid, raw_extra) = (
            self.impersonation_draft_user.as_str(),
            self.impersonation_draft_groups.as_str(),
            self.impersonation_draft_uid.as_str(),
            self.impersonation_draft_extra.as_str(),
        );

        let lang = self.config.language;
        let user = raw_user.trim().to_owned();
        if user.is_empty() {
            return Err(clustivo_i18n::tr_key(
                lang,
                clustivo_i18n::MsgKey::ImpersonationErrEmptyUser,
            )
            .to_owned());
        }
        if raw_user.chars().any(char::is_control)
            || raw_groups.chars().any(char::is_control)
            || raw_uid.chars().any(char::is_control)
            || raw_extra
                .chars()
                .any(|c| c.is_control() && c != '\n' && c != '\r')
        {
            return Err(clustivo_i18n::tr_key(
                lang,
                clustivo_i18n::MsgKey::ImpersonationErrControlChars,
            )
            .to_owned());
        }
        let groups: Vec<String> = raw_groups
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        let uid = {
            let trimmed = raw_uid.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        };
        let mut extra: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for entry in raw_extra.split([';', '\n']) {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            let Some((k, vals)) = entry.split_once('=') else {
                return Err(clustivo_i18n::tr_key(
                    lang,
                    clustivo_i18n::MsgKey::ImpersonationErrInvalidExtra,
                )
                .to_owned());
            };
            let key = k.trim();
            if key.is_empty() {
                return Err(clustivo_i18n::tr_key(
                    lang,
                    clustivo_i18n::MsgKey::ImpersonationErrInvalidExtra,
                )
                .to_owned());
            }
            let list: Vec<String> = vals
                .split(',')
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(ToOwned::to_owned)
                .collect();
            if !list.is_empty() {
                extra.entry(key.to_owned()).or_default().extend(list);
            }
        }
        Ok(ImpersonationSpec {
            user,
            groups,
            uid,
            extra,
            allow_mutations: self.impersonation_draft_allow_mutations,
        })
    }

    /// Returns `true` if `cluster_id` is currently read-only (offline replay, global, explicit
    /// per-cluster override, active impersonation forcing read-only, or auto-inferred Production
    /// read-only lock aligned with `SafetyGuard`, `SEC-02`, `P0-1`, `P2-3`).
    ///
    /// Offline `.clustivo-case` replay clusters (`replay:*`) are ALWAYS read-only regardless of
    /// `global_read_only` or Break-Glass state.
    /// Break-Glass temporary unlocks (`F-20.8`) NEVER bypass `global_read_only` or forced
    /// read-only impersonation.
    #[must_use]
    pub fn is_read_only(&self, cluster_id: Option<&ClusterId>) -> bool {
        let target_cid = cluster_id.or(self.active_cluster.as_ref());
        if let Some(cid) = target_cid
            && Self::is_replay_cluster_id(cid)
        {
            return true;
        }
        if self.config.global_read_only {
            return true;
        }
        let Some(cid) = target_cid else {
            return false;
        };
        if self
            .impersonation_by_cluster
            .get(cid)
            .is_some_and(|st| st.forced_read_only)
        {
            return true;
        }
        if self.active_break_glass_for(cid).is_some() {
            return false;
        }
        if self.config.cluster_overrides.contains_key(cid) {
            SafetyGuard::is_effective_read_only(cid, &self.config)
        } else {
            SafetyGuard::is_effective_read_only(cid, &self.config)
                || self.clusters.get(cid).is_some_and(|c| c.entry.read_only)
        }
    }

    /// Returns `true` when the active cluster is read-only specifically because of a per-cluster
    /// lock (while `global_read_only` is off) (`T4-46`).
    #[must_use]
    pub fn is_cluster_only_read_only(&self, cluster_id: Option<&ClusterId>) -> bool {
        !self.config.global_read_only && self.is_read_only(cluster_id)
    }

    /// Toggles `namespace` inside `NamespaceScope::Multiple` (converting from `All`/`Named`) (`T4-48`).
    pub fn toggle_namespace_in_multi_scope(&mut self, namespace: &str) {
        let trimmed = namespace.trim();
        if trimmed.is_empty() {
            return;
        }
        let mut list = match &self.namespace_scope {
            NamespaceScope::All => Vec::new(),
            NamespaceScope::Named(n) => vec![n.clone()],
            NamespaceScope::Multiple(v) => v.clone(),
        };
        if let Some(pos) = list.iter().position(|n| n == trimmed) {
            list.remove(pos);
        } else {
            list.push(trimmed.to_owned());
            list.sort();
            list.dedup();
        }
        let next = match list.len() {
            0 => NamespaceScope::All,
            1 => NamespaceScope::Named(list.remove(0)),
            _ => NamespaceScope::Multiple(list),
        };
        self.set_namespace_scope(next);
    }

    /// Returns the union of namespaces across `selected_clusters` (or `active_cluster`) (`T4-48`).
    ///
    /// Includes both `cs.namespaces` (from `NamespacesUpdated`) and any distinct namespaces
    /// observed in already-loaded `cs.resources_by_kind` records (including `Namespace` objects),
    /// so the picker always displays available namespaces even under restricted RBAC or while the
    /// initial namespace list is still loading.
    #[must_use]
    pub fn union_selected_namespaces(&self) -> Vec<String> {
        let mut set = BTreeSet::new();
        for cid in self.active_table_clusters() {
            if let Some(cs) = self.clusters.get(&cid) {
                for ns in &cs.namespaces {
                    let trimmed = ns.trim();
                    if !trimmed.is_empty() {
                        set.insert(trimmed.to_owned());
                    }
                }
                for recs in cs.resources_by_kind.values() {
                    for rec in recs {
                        if let Some(ns) = rec.key.namespace.as_deref() {
                            let trimmed = ns.trim();
                            if !trimmed.is_empty() {
                                set.insert(trimmed.to_owned());
                            }
                        } else if rec.key.kind.kind.eq_ignore_ascii_case("Namespace") {
                            let trimmed = rec.key.name.trim();
                            if !trimmed.is_empty() {
                                set.insert(trimmed.to_owned());
                            }
                        }
                    }
                }
            }
        }
        set.into_iter().collect()
    }

    /// Filters across ALL buffered log lines (up to 5,000) honoring search, exclude, severity,
    /// and time-cursor ±60s filters (`T4-25`).
    #[must_use]
    pub fn filtered_log_lines(&self) -> Vec<&LogLine> {
        let inc_q = self.logs.search_query.trim().to_ascii_lowercase();
        let exc_q = self.logs.exclude_query.trim().to_ascii_lowercase();
        let cursor_ms = self.synced_time_cursor_ms;
        self.logs
            .lines
            .iter()
            .filter(|line| {
                if self.logs.time_cursor_filter_active
                    && let Some(c) = cursor_ms
                {
                    let near = line
                        .timestamp_rfc3339
                        .as_deref()
                        .and_then(parse_log_timestamp_epoch_ms)
                        .is_some_and(|t| (t - c).abs() <= 60_000);
                    if !near {
                        return false;
                    }
                }
                if let Some(sev_filter) = self.logs.severity_filter {
                    let matches_sev = match sev_filter {
                        LogSeverity::Error => {
                            matches!(line.severity, LogSeverity::Error | LogSeverity::Fatal)
                        }
                        LogSeverity::Warn => line.severity == LogSeverity::Warn,
                        LogSeverity::Info => matches!(
                            line.severity,
                            LogSeverity::Info | LogSeverity::Debug | LogSeverity::Trace
                        ),
                        other => line.severity == other,
                    };
                    if !matches_sev {
                        return false;
                    }
                }
                let hay = &line.plain_text;
                if !inc_q.is_empty() {
                    let matched = match self.logs.search_mode {
                        LogSearchMode::Substring | LogSearchMode::Regex => {
                            if inc_q.is_ascii() {
                                contains_ascii_ci(hay, &inc_q)
                            } else {
                                hay.to_ascii_lowercase().contains(&inc_q)
                            }
                        }
                        LogSearchMode::Fuzzy => fuzzy_match_score(hay, &inc_q).is_some(),
                    };
                    if !matched {
                        return false;
                    }
                }
                if exc_q.is_empty() {
                    true
                } else if exc_q.is_ascii() {
                    !contains_ascii_ci(hay, &exc_q)
                } else {
                    !hay.to_ascii_lowercase().contains(&exc_q)
                }
            })
            .collect()
    }

    /// Computes directed downstream blast-radius node IDs from `center_node_id` over the active
    /// cluster's topology graph (matching `clustivo-analysis::topology::compute_blast_radius_indices`,
    /// `BUG-02`): transitive outgoing edges + direct 1-hop incoming `Route`/`Selector` edges only,
    /// avoiding undirected traversal through shared ServiceAccounts/ConfigMaps.
    pub fn recompute_topology_blast_radius(&mut self) {
        let active_on = self.topology_blast_radius;
        let selected_id = self.topology_selected_node_id.clone();
        let Some(cid) = self.active_cluster.clone() else {
            return;
        };
        let Some(cs) = self.clusters.get_mut(&cid) else {
            return;
        };
        let Some(graph) = cs.topology.as_mut() else {
            return;
        };

        if !active_on {
            for n in &mut graph.nodes {
                n.in_blast_radius = false;
            }
            return;
        }

        let Some(center) = selected_id.or_else(|| graph.nodes.first().map(|n| n.id.clone())) else {
            return;
        };

        let impacted = reachable_downstream_nodes(graph, &center);
        for n in &mut graph.nodes {
            n.in_blast_radius = impacted.contains(&n.id);
        }
    }

    /// Returns `true` if `cluster_id` is effectively Production (explicit or auto-inferred,
    /// aligned with `SafetyGuard::is_effective_production`, `SEC-02`).
    #[must_use]
    pub fn is_production(&self, cluster_id: Option<&ClusterId>) -> bool {
        let Some(cid) = cluster_id.or(self.active_cluster.as_ref()) else {
            return false;
        };
        SafetyGuard::is_effective_production(cid, &self.config)
    }

    /// Returns the display environment for a cluster.
    #[must_use]
    pub fn cluster_environment(&self, cid: &ClusterId) -> ClusterEnvironment {
        if let Some(ov) = self.config.cluster_overrides.get(cid) {
            ov.environment
        } else if SafetyGuard::is_effective_production(cid, &self.config) {
            ClusterEnvironment::Production
        } else {
            ClusterEnvironment::Development
        }
    }

    /// Returns the human-friendly display name for a cluster.
    #[must_use]
    pub fn cluster_display_name(&self, cid: &ClusterId) -> String {
        if let Some(ov) = self.config.cluster_overrides.get(cid)
            && let Some(name) = &ov.display_name
            && !name.trim().is_empty()
        {
            return name.clone();
        }
        self.clusters
            .get(cid)
            .map(|c| {
                if !c.entry.display_name.is_empty() {
                    c.entry.display_name.clone()
                } else {
                    c.entry.context_name.clone()
                }
            })
            .unwrap_or_else(|| cid.0.clone())
    }

    /// Returns a 2-character hotbar monogram for `cid`.
    #[must_use]
    pub fn cluster_initials(&self, cid: &ClusterId) -> String {
        let name = self.cluster_display_name(cid);
        let tokens = tokenize_cluster_name_for_badge(&name);
        derive_short_cluster_badge(&tokens, &name)
    }

    /// Computes unique, disambiguated 2–3 character Hotbar badges across all clusters in `ids`.
    ///
    /// Strips any longest common leading token prefix shared by all clusters (e.g.
    /// `passiontech-k0s-cicd` / `passiontech-k0s-nonprod` / `passiontech-k0s-prod` -> `CI` /
    /// `NPR` / `PRD` instead of identical `PK` badges) and deduplicates any remaining collisions.
    #[must_use]
    pub fn hotbar_cluster_badges(&self, ids: &[ClusterId]) -> HashMap<ClusterId, String> {
        let tokenized: Vec<(ClusterId, String, Vec<String>)> = ids
            .iter()
            .map(|cid| {
                let name = self.cluster_display_name(cid);
                let tokens = tokenize_cluster_name_for_badge(&name);
                (cid.clone(), name, tokens)
            })
            .collect();

        // Find longest common leading token prefix when >= 2 clusters are on the Hotbar.
        let mut common_prefix_len = 0usize;
        if tokenized.len() >= 2 {
            let min_len = tokenized.iter().map(|(_, _, t)| t.len()).min().unwrap_or(0);
            for i in 0..min_len {
                let first = &tokenized[0].2[i];
                if tokenized.iter().all(|(_, _, t)| t[i] == *first) {
                    common_prefix_len = i + 1;
                } else {
                    break;
                }
            }
            // Only strip common prefix if every cluster still retains at least one token after it.
            if tokenized
                .iter()
                .any(|(_, _, t)| t.len() <= common_prefix_len)
            {
                common_prefix_len = common_prefix_len.saturating_sub(1);
            }
        }

        let mut base_badges: Vec<(ClusterId, String)> = tokenized
            .iter()
            .map(|(cid, name, tokens)| {
                let slice = if common_prefix_len < tokens.len() {
                    &tokens[common_prefix_len..]
                } else {
                    tokens.as_slice()
                };
                let badge = derive_short_cluster_badge(slice, name);
                (cid.clone(), badge)
            })
            .collect();

        // Guarantee uniqueness across the entire Hotbar so no two tiles ever look identical.
        let mut counts: HashMap<String, usize> = HashMap::new();
        for (_, b) in &base_badges {
            *counts.entry(b.clone()).or_insert(0) += 1;
        }
        let mut seen: HashMap<String, usize> = HashMap::new();
        let mut out = HashMap::with_capacity(base_badges.len());
        for (cid, b) in base_badges.drain(..) {
            if counts.get(&b).copied().unwrap_or(0) > 1 {
                let n = seen.entry(b.clone()).or_insert(0);
                *n += 1;
                let prefix: String = b.chars().take(2).collect();
                out.insert(cid, format!("{prefix}{n}"));
            } else {
                out.insert(cid, b);
            }
        }
        out
    }

    /// Returns a distinct RGB accent color for `cid`, honoring `ClusterUserSettings.accent_hex`
    /// and otherwise picking deterministically from a high-contrast 8-hue palette.
    #[must_use]
    pub fn cluster_accent_rgb(&self, cid: &ClusterId) -> (u8, u8, u8) {
        if let Some(hex) = self
            .config
            .cluster_overrides
            .get(cid)
            .and_then(|o| o.accent_hex.as_deref())
            .and_then(parse_hex_rgb)
        {
            return hex;
        }
        const PALETTE: [(u8, u8, u8); 8] = [
            (56, 189, 248),  // Sky
            (167, 139, 250), // Violet
            (52, 211, 153),  // Emerald
            (251, 191, 36),  // Amber
            (244, 114, 182), // Rose
            (251, 146, 60),  // Orange
            (45, 212, 191),  // Teal
            (129, 140, 248), // Indigo
        ];
        // Prefer hotbar index when present so adjacent clusters always receive distinct hues.
        let hotbar = self.hotbar_clusters();
        if let Some(pos) = hotbar.iter().position(|id| id == cid) {
            return PALETTE[pos % PALETTE.len()];
        }
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for b in cid.0.as_bytes() {
            hash ^= u64::from(*b);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        PALETTE[(hash as usize) % PALETTE.len()]
    }

    /// Returns hotbar cluster IDs (configured hotbar or discovered catalog order).
    #[must_use]
    pub fn hotbar_clusters(&self) -> Vec<ClusterId> {
        if !self.config.hotbar_cluster_ids.is_empty() {
            let mut list: Vec<ClusterId> = self
                .config
                .hotbar_cluster_ids
                .iter()
                .filter(|id| self.clusters.contains_key(*id))
                .cloned()
                .collect();
            for id in &self.cluster_order {
                if !list.contains(id) {
                    list.push(id.clone());
                }
            }
            return list;
        }
        self.cluster_order.clone()
    }

    /// Returns `true` if `cid` is currently in [`ClusterConnectionState::Connected`].
    #[must_use]
    pub fn is_cluster_connected(&self, cid: &ClusterId) -> bool {
        self.clusters
            .get(cid)
            .is_some_and(|c| matches!(c.entry.connection_state, ClusterConnectionState::Connected))
    }

    /// Returns the subset of [`Self::active_table_clusters`] that are currently `Connected`.
    #[must_use]
    pub fn connected_table_clusters(&self) -> Vec<ClusterId> {
        self.active_table_clusters()
            .into_iter()
            .filter(|cid| self.is_cluster_connected(cid))
            .collect()
    }

    /// Returns the active list of cluster IDs included in resource tables (multi-cluster aware).
    #[must_use]
    pub fn active_table_clusters(&self) -> Vec<ClusterId> {
        if !self.selected_clusters.is_empty() {
            return self.selected_clusters.clone();
        }
        self.active_cluster.iter().cloned().collect()
    }

    /// Returns a zero-allocation slice of discovered kinds for the active cluster, falling back
    /// to core kinds.
    #[must_use]
    pub fn available_kinds_slice(&self) -> &[ResourceKindRef] {
        static DEFAULT_KINDS: OnceLock<[ResourceKindRef; 4]> = OnceLock::new();
        if let Some(cs) = self.active_cluster_state()
            && !cs.discovered_kinds.is_empty()
        {
            return cs.discovered_kinds.as_slice();
        }
        DEFAULT_KINDS
            .get_or_init(|| {
                [
                    ResourceKindRef::pod(),
                    ResourceKindRef::deployment(),
                    ResourceKindRef::service(),
                    ResourceKindRef::node(),
                ]
            })
            .as_slice()
    }

    /// Returns discovered kinds for the active cluster, falling back to core kinds.
    #[must_use]
    pub fn available_kinds(&self) -> Vec<ResourceKindRef> {
        self.available_kinds_slice().to_vec()
    }

    /// Returns resource count for a given kind across active table clusters & namespace filter.
    /// Cluster-scoped kinds (`!kind.namespaced`) are never zeroed by a namespace filter (`GUI-15`).
    #[must_use]
    pub fn count_for_kind(&self, kind: &ResourceKindRef) -> usize {
        let canonical = kind.canonical_key();
        let count_all = !kind.namespaced || matches!(self.namespace_scope, NamespaceScope::All);
        let mut count = 0usize;
        for cid in self.active_table_clusters() {
            if let Some(cs) = self.clusters.get(&cid)
                && let Some(rows) = cs.resources_by_kind.get(&canonical)
            {
                if count_all {
                    count += rows.len();
                } else {
                    count += rows
                        .iter()
                        .filter(|r| self.namespace_scope.matches(r.key.namespace.as_deref()))
                        .count();
                }
            }
        }
        count
    }

    /// Parses and applies a Property Filter DSL query string.
    pub fn set_filter_query(&mut self, query: String) {
        self.filter_query = query;
        match ColumnFilterExpr::parse(&self.filter_query) {
            Ok(expr) => {
                self.parsed_filter = expr;
                self.filter_error = None;
            }
            Err(err) => {
                self.filter_error = Some(err.to_string());
            }
        }
        self.bump_revision();
    }

    /// Visible column IDs for the current resource table (used to detect hidden-column matches).
    #[must_use]
    pub fn visible_table_columns(&self) -> Vec<&'static str> {
        let mut cols = vec!["name"];
        if self.active_table_clusters().len() > 1 {
            cols.push("cluster");
        }
        if self.active_kind.namespaced {
            cols.push("namespace");
        }
        cols.push("status");
        match self.active_kind.kind.as_str() {
            "Pod" => {
                cols.extend(["ready", "restarts", "cpu", "memory", "node", "age"]);
            }
            "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet" | "Job" => {
                cols.extend(["ready", "restarts", "age"]);
            }
            "Node" => {
                cols.extend(["cpu", "memory", "age"]);
            }
            _ => {
                cols.push("age");
            }
        }
        cols
    }

    /// Evaluates active cluster(s), namespace scope, Error Zoom, Property Filter DSL, and sorting.
    /// When `:all` sweep mode is active, filters across `sweep_all.result` records instead.
    /// Results are memoized per active cluster `resources_revision` and filter/sort parameters.
    #[must_use]
    pub fn filtered_resources(&self, now_ms: i64) -> Arc<Vec<FilteredResourceRow>> {
        self.filtered_resources_with_meta(now_ms).0
    }

    /// Evaluates and memoizes both filtered rows and derived table metadata (`dynamic_extra_cols`,
    /// `has_ephemeral`) under the same cache key.
    #[must_use]
    pub fn filtered_resources_with_meta(
        &self,
        now_ms: i64,
    ) -> (Arc<Vec<FilteredResourceRow>>, Arc<FilteredTableMeta>) {
        let active_clusters = if self.sweep_all.active {
            Vec::new()
        } else {
            self.active_table_clusters()
        };
        let cluster_revisions: Vec<(ClusterId, u64)> = active_clusters
            .iter()
            .map(|cid| {
                let rev = self.clusters.get(cid).map_or(0, |cs| cs.resources_revision);
                (cid.clone(), rev)
            })
            .collect();
        let sweep_exclude_kinds = if self.sweep_all.active {
            self.sweep_all.exclude_kinds.clone()
        } else {
            Vec::new()
        };
        let now_bucket = if self.filter_query.is_empty() {
            0
        } else {
            now_ms / 1_000
        };
        let cache_key = FilteredResourcesCacheKey {
            cluster_revisions,
            sweep_revision: if self.sweep_all.active {
                self.sweep_revision
            } else {
                0
            },
            active_kind_key: self.active_kind.canonical_key(),
            namespace_scope: self.namespace_scope.clone(),
            filter_query: self.filter_query.clone(),
            error_zoom: self.error_zoom,
            sort_column: self.sort_column.clone(),
            sort_dir: self.sort_dir,
            sweep_active: self.sweep_all.active,
            sweep_exclude_kinds,
            custom_label_cols: self.custom_label_columns_for_active_kind(),
            now_bucket,
        };
        if let Ok(guard) = self.query_cache.lock()
            && let Some((ref k, ref rows, ref meta)) = guard.filtered_resources
            && *k == cache_key
        {
            return (Arc::clone(rows), Arc::clone(meta));
        }

        let visible_cols = self.visible_table_columns();
        let mut out = Vec::new();

        if self.sweep_all.active {
            if let Some(res) = &self.sweep_all.result {
                for record in &res.records {
                    if self
                        .sweep_all
                        .exclude_kinds
                        .iter()
                        .any(|ex| ex.eq_ignore_ascii_case(&record.key.kind.kind))
                    {
                        continue;
                    }
                    if record.key.kind.namespaced
                        && !self
                            .namespace_scope
                            .matches(record.key.namespace.as_deref())
                    {
                        continue;
                    }
                    if self.error_zoom && is_healthy_record(record) {
                        continue;
                    }
                    if let Some(hidden_matches) =
                        self.parsed_filter.evaluate(record, &visible_cols, now_ms)
                    {
                        out.push(FilteredResourceRow {
                            record: record.clone(),
                            hidden_matches,
                        });
                    }
                }
            }
        } else {
            let canonical = self.active_kind.canonical_key();
            for cid in &active_clusters {
                let Some(cs) = self.clusters.get(cid) else {
                    continue;
                };
                let Some(records) = cs.resources_by_kind.get(&canonical) else {
                    continue;
                };
                for record in records {
                    if self.active_kind.namespaced
                        && !self
                            .namespace_scope
                            .matches(record.key.namespace.as_deref())
                    {
                        continue;
                    }
                    if self.error_zoom && is_healthy_record(record) {
                        continue;
                    }
                    if let Some(hidden_matches) =
                        self.parsed_filter.evaluate(record, &visible_cols, now_ms)
                    {
                        out.push(FilteredResourceRow {
                            record: record.clone(),
                            hidden_matches,
                        });
                    }
                }
            }
        }

        let col = self.sort_column.as_str();
        let desc = self.sort_dir == TableSortDir::Descending;

        if col == "status" {
            // Precompute status labels once (O(N)) instead of allocating inside comparator (O(N log N)).
            let mut keyed: Vec<(String, FilteredResourceRow)> = out
                .into_iter()
                .map(|r| (effective_status_label(&r.record), r))
                .collect();
            keyed.sort_by(|a, b| {
                let ord =
                    a.0.cmp(&b.0)
                        .then_with(|| a.1.record.key.name.cmp(&b.1.record.key.name));
                if desc { ord.reverse() } else { ord }
            });
            out = keyed.into_iter().map(|(_, r)| r).collect();
        } else if col == "node_disk_bar" {
            // Pre-index kubelet_stats by (cluster_id, node_name) and compute disk sort keys once.
            let mut stats_idx: HashMap<(&ClusterId, &str), &KubeletNodeStats> = HashMap::new();
            for cid in &active_clusters {
                if let Some(cs) = self.clusters.get(cid) {
                    for s in &cs.kubelet_stats {
                        stats_idx.insert((cid, s.node_name.as_str()), s);
                    }
                }
            }
            let mut keyed: Vec<((u8, u64, u64, u64), FilteredResourceRow)> = out
                .into_iter()
                .map(|r| {
                    let stats = stats_idx
                        .get(&(&r.record.key.cluster_id, r.record.key.name.as_str()))
                        .copied();
                    let k = match clustivo_types::resolve_node_disk_summary(
                        r.record.summary_json.as_deref(),
                        stats,
                    ) {
                        Some(d) => match (d.used_percent, d.used_bytes, d.total_bytes) {
                            (Some(pct), Some(used), Some(total)) => {
                                (2, (pct * 100.0).round() as u64, used, total)
                            }
                            (_, _, Some(total)) => (1, 0, 0, total),
                            _ => (0, 0, 0, 0),
                        },
                        None => (0, 0, 0, 0),
                    };
                    (k, r)
                })
                .collect();
            keyed.sort_by(|a, b| {
                let ord =
                    a.0.cmp(&b.0)
                        .then_with(|| a.1.record.key.name.cmp(&b.1.record.key.name));
                if desc { ord.reverse() } else { ord }
            });
            out = keyed.into_iter().map(|(_, r)| r).collect();
        } else {
            out.sort_by(|a, b| {
                let ord = match col {
                    "kind" => a.record.key.kind.kind.cmp(&b.record.key.kind.kind),
                    "namespace" => a.record.key.namespace.cmp(&b.record.key.namespace),
                    "cluster" => a.record.key.cluster_id.cmp(&b.record.key.cluster_id),
                    "restarts" => a
                        .record
                        .restarts
                        .unwrap_or(0)
                        .cmp(&b.record.restarts.unwrap_or(0)),
                    "node" => a.record.node_name.cmp(&b.record.node_name),
                    "cpu" => a
                        .record
                        .cpu_usage_m
                        .unwrap_or(0)
                        .cmp(&b.record.cpu_usage_m.unwrap_or(0)),
                    "node_cpu_bar" => {
                        let a_used = u128::from(a.record.cpu_usage_m.unwrap_or(0));
                        let a_alloc = u128::from(
                            a.record
                                .cpu_limit_m
                                .or(a.record.cpu_request_m)
                                .unwrap_or(4000)
                                .max(1),
                        );
                        let b_used = u128::from(b.record.cpu_usage_m.unwrap_or(0));
                        let b_alloc = u128::from(
                            b.record
                                .cpu_limit_m
                                .or(b.record.cpu_request_m)
                                .unwrap_or(4000)
                                .max(1),
                        );
                        (a_used * b_alloc)
                            .cmp(&(b_used * a_alloc))
                            .then_with(|| a_used.cmp(&b_used))
                    }
                    "memory" => a
                        .record
                        .mem_usage_bytes
                        .unwrap_or(0)
                        .cmp(&b.record.mem_usage_bytes.unwrap_or(0)),
                    "node_mem_bar" => {
                        let a_used = u128::from(a.record.mem_usage_bytes.unwrap_or(0));
                        let a_alloc = u128::from(
                            a.record
                                .mem_limit_bytes
                                .or(a.record.mem_request_bytes)
                                .unwrap_or(8 * 1024 * 1024 * 1024)
                                .max(1),
                        );
                        let b_used = u128::from(b.record.mem_usage_bytes.unwrap_or(0));
                        let b_alloc = u128::from(
                            b.record
                                .mem_limit_bytes
                                .or(b.record.mem_request_bytes)
                                .unwrap_or(8 * 1024 * 1024 * 1024)
                                .max(1),
                        );
                        (a_used * b_alloc)
                            .cmp(&(b_used * a_alloc))
                            .then_with(|| a_used.cmp(&b_used))
                    }
                    "age" => a
                        .record
                        .created_at_epoch_ms
                        .cmp(&b.record.created_at_epoch_ms),
                    col_name => {
                        if let Some(lbl_key) = col_name.strip_prefix("label:") {
                            a.record
                                .labels
                                .get(lbl_key)
                                .cmp(&b.record.labels.get(lbl_key))
                        } else if let Some(extra_key) = col_name.strip_prefix("extra:") {
                            a.record
                                .extra_columns
                                .get(extra_key)
                                .cmp(&b.record.extra_columns.get(extra_key))
                        } else {
                            a.record.key.name.cmp(&b.record.key.name)
                        }
                    }
                }
                .then_with(|| a.record.key.name.cmp(&b.record.key.name));
                if desc { ord.reverse() } else { ord }
            });
        }

        let kind_name = self.active_kind.kind.as_str();
        let meta = if !self.sweep_all.active {
            let rec_refs: Vec<&ResourceRecord> = out.iter().map(|r| &r.record).collect();
            let dynamic_extra_cols = if !matches!(kind_name, "Pod" | "Node" | "Event") {
                let mut cols = collect_dynamic_extra_columns(&rec_refs, 4);
                if kind_name == "Service" {
                    cols.retain(|c| {
                        !c.eq_ignore_ascii_case("endpoints")
                            && !c.eq_ignore_ascii_case("clusterip")
                            && !c.eq_ignore_ascii_case("ip")
                    });
                }
                cols
            } else {
                Vec::new()
            };
            let has_ephemeral = kind_name == "Pod"
                && rec_refs.iter().any(|r| {
                    r.extra_columns
                        .get("Ephemeral")
                        .is_some_and(|v| !v.is_empty() && v != "0")
                });
            FilteredTableMeta {
                dynamic_extra_cols,
                has_ephemeral,
            }
        } else {
            FilteredTableMeta::default()
        };

        let out_arc = Arc::new(out);
        let meta_arc = Arc::new(meta);
        if let Ok(mut guard) = self.query_cache.lock() {
            guard.filtered_resources =
                Some((cache_key, Arc::clone(&out_arc), Arc::clone(&meta_arc)));
        }
        (out_arc, meta_arc)
    }

    /// Finds a cached `ResourceRecord` by `ObjectKey`, using `resource_uid_index` for O(1) lookup.
    #[must_use]
    pub fn find_record(&self, key: &ObjectKey) -> Option<&ResourceRecord> {
        let cs = self.clusters.get(&key.cluster_id)?;
        let canonical = key.kind.canonical_key();
        let list = cs.resources_by_kind.get(&canonical)?;
        if let Some(idx_map) = cs.resource_uid_index.get(&canonical)
            && let Some(&pos) = idx_map.get(&key.uid)
            && let Some(rec) = list.get(pos)
            && rec.key.uid == key.uid
        {
            return Some(rec);
        }
        list.iter().find(|r| {
            r.key.uid == key.uid || (r.key.name == key.name && r.key.namespace == key.namespace)
        })
    }

    /// Opens the Inspector Drawer for `key`, saving previous key into `back_stack` and resetting
    /// all stale object-scoped state + zeroizing secrets (`GUI-06`).
    #[must_use]
    pub fn is_favorite(&self, key: &ObjectKey) -> bool {
        self.favorites.iter().any(|f| f.matches_object_key(key))
    }

    /// Returns persisted `★ Favorites` scoped to `cluster_id` (or all clusters when `None`) (`FL-05`).
    #[must_use]
    pub fn favorites_for_cluster(&self, cid: Option<&ClusterId>) -> Vec<&FavoriteResourceRef> {
        self.favorites
            .iter()
            .filter(|f| cid.is_none_or(|c| &f.cluster_id == c))
            .collect()
    }

    pub fn open_inspector_local(&mut self, key: ObjectKey, tab: InspectorTab) {
        if let Some(prev) = self.inspector.key.clone()
            && prev != key
        {
            self.inspector.back_stack.push(prev);
            if self.inspector.back_stack.len() > 24 {
                self.inspector.back_stack.remove(0);
            }
        }
        let scale_default = self
            .find_record(&key)
            .and_then(|r| r.ready_ratio.map(|(_, desired)| desired as i32))
            .unwrap_or(1);

        self.selected_key = Some(key.clone());
        self.palette_history.record_inspected(key.clone());
        self.pending_apply_yaml_key = None;
        self.pending_ego_map_key = None;
        self.inspector.reset_for_key(key, tab, scale_default);
        #[cfg(feature = "rune-ui")]
        {
            use zeroize::Zeroize;
            self.widgets.yaml_editor_edit = rune::TextEdit::new("");
            self.widgets.secret_edit_scratch.zeroize();
            self.widgets.secret_new_val_edit.text.zeroize();
            self.widgets.secret_new_val_edit = rune::TextEdit::new("");
            self.widgets
                .inspector_pane
                .set_open(self.inspector.presentation == InspectorPresentationMode::SideDrawer);
        }
        self.sync_form_from_inspector_yaml();
        self.bump_revision();
    }

    /// Minimizes the currently open Right Inspector Drawer into a Bottom Dock tab.
    pub fn minimize_inspector_to_dock(&mut self) -> bool {
        let Some(key) = self.inspector.key.clone() else {
            return false;
        };
        let id = format!(
            "drawer:{}:{}:{}",
            key.cluster_id,
            key.kind.kind,
            key.display_qualified()
        );
        let title = format!("{}: {}", key.kind.kind, key.name);
        // Never retain plaintext decoded Kubernetes Secret values in memory when minimizing
        // an inspector tab (`SEC-16`, `GUI-06`).
        self.inspector.zeroize_sensitive();
        let entry = MinimizedDrawerTab {
            id: id.clone(),
            key,
            title,
            tab: self.inspector.tab,
            yaml: self.inspector.yaml.clone(),
            triage: self.inspector.triage.clone(),
            used_by: self.inspector.used_by.clone(),
            decoded_secrets: BTreeMap::new(),
        };
        if let Some(existing) = self.minimized_drawers.iter_mut().find(|d| d.id == id) {
            *existing = entry;
        } else {
            self.minimized_drawers.push(entry);
            while self.minimized_drawers.len() > MAX_MINIMIZED_DRAWERS {
                self.minimized_drawers.remove(0);
            }
        }
        self.inspector.open = false;
        #[cfg(feature = "rune-ui")]
        self.widgets.inspector_pane.set_open(false);

        self.bottom_dock_open = true;
        self.bottom_dock_tab = BottomDockTab::MinimizedDrawer(id);
        self.bump_revision();
        true
    }

    /// Restores a minimized bottom-dock drawer tab back into the Right Inspector Drawer,
    /// clearing all stale state via [`InspectorState::reset_for_key`] first (`GUI-06`).
    pub fn restore_minimized_drawer(&mut self, id: &str) -> bool {
        let Some(pos) = self.minimized_drawers.iter().position(|d| d.id == id) else {
            return false;
        };
        let tab = self.minimized_drawers.remove(pos);
        let scale_default = self
            .find_record(&tab.key)
            .and_then(|r| r.ready_ratio.map(|(_, desired)| desired as i32))
            .unwrap_or(1);
        self.pending_apply_yaml_key = None;
        self.pending_ego_map_key = None;
        self.inspector
            .reset_for_key(tab.key.clone(), tab.tab, scale_default);
        self.inspector.yaml = tab.yaml.clone();
        self.inspector.yaml_draft = tab.yaml;
        self.inspector.triage = tab.triage;
        self.inspector.used_by = tab.used_by;
        self.selected_key = Some(tab.key);
        self.sync_form_from_inspector_yaml();

        #[cfg(feature = "rune-ui")]
        {
            self.widgets
                .inspector_pane
                .set_open(self.inspector.presentation == InspectorPresentationMode::SideDrawer);
            self.widgets.yaml_editor_edit = rune::TextEdit::new(self.inspector.yaml_draft.clone());
        }

        if matches!(&self.bottom_dock_tab, BottomDockTab::MinimizedDrawer(cur) if cur == id) {
            self.bottom_dock_tab = self
                .minimized_drawers
                .first()
                .map(|d| BottomDockTab::MinimizedDrawer(d.id.clone()))
                .unwrap_or(BottomDockTab::Logs);
        }
        self.bump_revision();
        true
    }

    /// Closes a minimized drawer tab without restoring it.
    pub fn close_minimized_drawer(&mut self, id: &str) {
        self.minimized_drawers.retain(|d| d.id != id);
        if matches!(&self.bottom_dock_tab, BottomDockTab::MinimizedDrawer(cur) if cur == id) {
            self.bottom_dock_tab = BottomDockTab::Logs;
        }
        self.bump_revision();
    }

    /// Evaluates a requested mutation against `SafetyGuard` and read-only locks.
    ///
    /// - If blocked by global or per-cluster Read-Only mode, pushes a warning toast and returns `Err`.
    /// - If confirmation is needed (always for deletes/finalize/prod/high-risk), opens `confirm_modal`
    ///   and returns `Ok(None)`.
    /// - Otherwise returns `Ok(Some(CoreCommand))` ready to execute immediately.
    pub fn request_mutation(
        &mut self,
        action: ConfirmActionKind,
    ) -> Result<Option<CoreCommand>, String> {
        let cid = action.target_cluster_id().clone();
        if self.is_read_only(Some(&cid)) {
            let msg = format!(
                "Blocked: cluster `{}` or global Read-Only mode is active",
                self.cluster_display_name(&cid)
            );
            self.push_toast(GuiToastLevel::Warn, "SafetyGuard", msg.clone());
            self.record_audit(&cid, "blocked", &action.target_name(), &msg, false);
            return Err(msg);
        }

        let probe_cmd = action.to_core_command(None);
        let level = SafetyGuard::classify_command(&probe_cmd, &self.config);
        let is_prod = self.is_production(Some(&cid));
        let target_name = action.target_name();

        let (requires_typed_name, needs_modal) = if let ConfirmActionKind::RunPluginAction {
            requires_confirm,
            ..
        } = &action
        {
            if is_prod {
                (Some(target_name.clone()), true)
            } else {
                (None, *requires_confirm)
            }
        } else {
            let typed = match level {
                ConfirmationLevel::HighRiskConfirmationRequired => Some(target_name.clone()),
                ConfirmationLevel::StandardMutation => None,
                ConfirmationLevel::SafeRead => {
                    self.record_pending_mutation_context(&action);
                    return Ok(Some(probe_cmd));
                }
            };
            let modal = typed.is_some()
                || matches!(
                    action,
                    ConfirmActionKind::DeleteResource { .. }
                        | ConfirmActionKind::ForceFinalize { .. }
                        | ConfirmActionKind::ApplyYaml { .. }
                        | ConfirmActionKind::HelmInstall(_)
                        | ConfirmActionKind::HelmUpgrade(_)
                        | ConfirmActionKind::HelmRollback { .. }
                        | ConfirmActionKind::HelmUninstall { .. }
                        | ConfirmActionKind::GitOpsSync { .. }
                        | ConfirmActionKind::OpenNodeDebugShell { .. }
                        | ConfirmActionKind::AttachEphemeralContainer { .. }
                );
            (typed, modal)
        };

        if needs_modal {
            let action_label = match &action {
                ConfirmActionKind::RunPluginAction { plugin_id, .. } => plugin_id.as_str(),
                _ => MutationAction::from_command(&probe_cmd)
                    .map_or("mutate", MutationAction::as_str),
            };
            let title = if is_prod {
                format!("Production Confirmation: {action_label}")
            } else {
                format!("Confirm {action_label}")
            };
            let message = if let Some(expected) = &requires_typed_name {
                format!(
                    "Type `{expected}` to confirm executing `{action_label}` on cluster `{}`.",
                    self.cluster_display_name(&cid)
                )
            } else {
                format!(
                    "Execute `{action_label}` on `{target_name}` in cluster `{}`?",
                    self.cluster_display_name(&cid)
                )
            };
            self.confirm_modal = Some(ConfirmModalState {
                title,
                message,
                action,
                requires_typed_name,
                typed_input: String::new(),
                is_production: is_prod,
            });
            #[cfg(feature = "rune-ui")]
            {
                self.widgets.confirm_input_edit = rune::TextEdit::new("");
            }
            self.bump_revision();
            return Ok(None);
        }

        self.record_pending_mutation_context(&action);
        Ok(Some(probe_cmd))
    }

    fn record_pending_mutation_context(&mut self, action: &ConfirmActionKind) {
        let cid = action.target_cluster_id().clone();
        let target = action.target_name();
        self.pending_mutation_audit.push_back((cid, target));
        while self.pending_mutation_audit.len() > 32 {
            self.pending_mutation_audit.pop_front();
        }
        if matches!(action, ConfirmActionKind::ApplyYaml { .. }) {
            self.pending_apply_yaml_key = self.inspector.key.clone();
        }
    }

    /// Validates and submits the currently open confirmation modal, returning the `CoreCommand`.
    pub fn submit_confirm_modal(&mut self) -> Result<Option<CoreCommand>, String> {
        let Some(modal) = self.confirm_modal.clone() else {
            return Ok(None);
        };
        if !modal.can_confirm() {
            return Err("Confirmation name does not match target resource".to_owned());
        }
        let cid = modal.action.target_cluster_id().clone();
        if self.is_read_only(Some(&cid)) {
            self.confirm_modal = None;
            let msg = "Blocked: Read-Only mode is active".to_owned();
            self.push_toast(GuiToastLevel::Warn, "SafetyGuard", msg.clone());
            return Err(msg);
        }

        let confirmation = modal
            .requires_typed_name
            .as_ref()
            .map(|_| modal.typed_input.trim().to_owned());
        let cmd = modal.action.to_core_command(confirmation);

        let is_break_glass_unlocked = self.active_break_glass_for(&cid).is_some();
        let aliases = self.accepted_cluster_name_aliases(&cid);
        let alias_refs: Vec<&str> = aliases.iter().map(String::as_str).collect();
        if let Err(err) = SafetyGuard::check_command_with_unlock_flag_and_aliases(
            &cmd,
            &self.config,
            is_break_glass_unlocked,
            &alias_refs,
        ) {
            let msg = err.to_string();
            self.push_toast(GuiToastLevel::Error, "SafetyGuard", msg.clone());
            return Err(msg);
        }

        self.record_pending_mutation_context(&modal.action);
        self.confirm_modal = None;
        self.bump_revision();
        Ok(Some(cmd))
    }

    /// Executes a k9s-style `:command` string (with or without leading `:`) and returns any
    /// follow-up `CoreCommand`s to dispatch.
    ///
    /// Supports parameterized k9s commands (`U-10`):
    /// - `:po [ns|-A|-] [/regex] [-l k=v]` (and `:deploy`, `:sts`, `:ds`, `:svc`, `:ing`, `:cm`, `:sec`, `:no`, `:ev`)
    /// - `:logs [ns/]<pod-or-deploy> [container] [-p|--previous]`
    /// - `:exec [ns/]<pod> [container]` (gated by `SafetyGuard` & RBAC)
    /// - `:pf [[ns/]<svc-or-pod> <remote>[:<local>]]` (gated by RBAC, loopback-only)
    /// - `:scale [ns/]<deploy-or-sts> <replicas>` (always routed through `SafetyGuard`)
    /// - `:diff [ns1/]<name1> [ns2/]<name2>`
    /// - `:prom <expr>` · `:find <query>` · `:ns <ns|-A|->` · `:ctx <cluster|->`
    pub fn execute_k9s_command(&mut self, raw: &str) -> Result<Vec<CoreCommand>, String> {
        use crate::command_parser::{
            NamespaceArg, ParsedK9sCommand, parse_k9s_command, split_ns_name,
        };

        let trimmed = raw.trim().trim_start_matches(':').trim();
        let active_cid_str = self.active_cluster.as_ref().map(|c| c.0.clone());
        let parsed = parse_k9s_command(raw, |cmd| {
            active_cid_str
                .as_deref()
                .and_then(|cid_s| self.cluster_aliases.get(cid_s))
                .and_then(|map| map.get(cmd))
                .or_else(|| self.global_aliases.get(cmd))
                .or_else(|| self.config.aliases.get(cmd))
                .cloned()
        })?;
        let Some(parsed_cmd) = parsed else {
            return Ok(Vec::new());
        };

        let mut cmds = Vec::new();
        let active_cid = self.active_cluster.clone();

        match parsed_cmd {
            ParsedK9sCommand::ResourceView {
                canonical_cmd,
                args,
            } => {
                let filter_q_opt = args.joined_filter_query();
                if let Some(ns_arg) = args.namespace {
                    match ns_arg {
                        NamespaceArg::All => self.set_namespace_scope(NamespaceScope::All),
                        NamespaceArg::Previous => self.toggle_previous_namespace(),
                        NamespaceArg::Named(ns) => {
                            self.set_namespace_scope(NamespaceScope::Named(ns));
                        }
                    }
                }
                match canonical_cmd.as_str() {
                    "po" => {
                        self.switch_to_kind_by_plural("pods", ResourceKindRef::pod(), &mut cmds);
                    }
                    "deploy" => {
                        self.switch_to_kind_by_plural(
                            "deployments",
                            ResourceKindRef::deployment(),
                            &mut cmds,
                        );
                    }
                    "sts" => {
                        self.switch_to_kind_by_plural(
                            "statefulsets",
                            ResourceKindRef {
                                group: "apps".to_owned(),
                                version: "v1".to_owned(),
                                kind: "StatefulSet".to_owned(),
                                plural: "statefulsets".to_owned(),
                                namespaced: true,
                                short_names: vec!["sts".to_owned()],
                                category: ResourceCategory::Workloads,
                            },
                            &mut cmds,
                        );
                    }
                    "ds" => {
                        self.switch_to_kind_by_plural(
                            "daemonsets",
                            ResourceKindRef {
                                group: "apps".to_owned(),
                                version: "v1".to_owned(),
                                kind: "DaemonSet".to_owned(),
                                plural: "daemonsets".to_owned(),
                                namespaced: true,
                                short_names: vec!["ds".to_owned()],
                                category: ResourceCategory::Workloads,
                            },
                            &mut cmds,
                        );
                    }
                    "svc" => {
                        self.switch_to_kind_by_plural(
                            "services",
                            ResourceKindRef::service(),
                            &mut cmds,
                        );
                    }
                    "ing" => {
                        self.switch_to_kind_by_plural(
                            "ingresses",
                            ResourceKindRef {
                                group: "networking.k8s.io".to_owned(),
                                version: "v1".to_owned(),
                                kind: "Ingress".to_owned(),
                                plural: "ingresses".to_owned(),
                                namespaced: true,
                                short_names: vec!["ing".to_owned()],
                                category: ResourceCategory::Networking,
                            },
                            &mut cmds,
                        );
                    }
                    "cm" => {
                        self.switch_to_kind_by_plural(
                            "configmaps",
                            ResourceKindRef {
                                group: String::new(),
                                version: "v1".to_owned(),
                                kind: "ConfigMap".to_owned(),
                                plural: "configmaps".to_owned(),
                                namespaced: true,
                                short_names: vec!["cm".to_owned()],
                                category: ResourceCategory::Config,
                            },
                            &mut cmds,
                        );
                    }
                    "sec" => {
                        self.switch_to_kind_by_plural(
                            "secrets",
                            ResourceKindRef {
                                group: String::new(),
                                version: "v1".to_owned(),
                                kind: "Secret".to_owned(),
                                plural: "secrets".to_owned(),
                                namespaced: true,
                                short_names: vec!["sec".to_owned()],
                                category: ResourceCategory::Config,
                            },
                            &mut cmds,
                        );
                    }
                    "no" => {
                        self.switch_to_kind_by_plural("nodes", ResourceKindRef::node(), &mut cmds);
                    }
                    "ev" => {
                        self.switch_to_kind_by_plural(
                            "events",
                            ResourceKindRef {
                                group: String::new(),
                                version: "v1".to_owned(),
                                kind: "Event".to_owned(),
                                plural: "events".to_owned(),
                                namespaced: true,
                                short_names: vec!["ev".to_owned()],
                                category: ResourceCategory::Cluster,
                            },
                            &mut cmds,
                        );
                    }
                    _ => {}
                }
                if let Some(filter_q) = filter_q_opt {
                    self.set_filter_query(filter_q.clone());
                    #[cfg(feature = "rune-ui")]
                    {
                        self.widgets.filter_edit = rune::TextEdit::new(filter_q);
                    }
                }
            }
            ParsedK9sCommand::Namespace { arg } => {
                if let Some(ns_arg) = arg {
                    match ns_arg {
                        NamespaceArg::Previous => self.toggle_previous_namespace(),
                        NamespaceArg::All => self.set_namespace_scope(NamespaceScope::All),
                        NamespaceArg::Named(ns) => {
                            self.set_namespace_scope(NamespaceScope::Named(ns));
                        }
                    }
                } else {
                    self.switch_to_kind_by_plural(
                        "namespaces",
                        ResourceKindRef {
                            group: String::new(),
                            version: "v1".to_owned(),
                            kind: "Namespace".to_owned(),
                            plural: "namespaces".to_owned(),
                            namespaced: false,
                            short_names: vec!["ns".to_owned()],
                            category: ResourceCategory::Cluster,
                        },
                        &mut cmds,
                    );
                }
            }
            ParsedK9sCommand::Logs {
                target,
                namespace,
                container,
                previous,
            } => {
                let cid = active_cid
                    .clone()
                    .ok_or_else(|| "No active cluster selected for `:logs`".to_owned())?;
                let ns = namespace
                    .or_else(|| self.selected_single_namespace())
                    .unwrap_or_else(|| "default".to_owned());
                let matched_workload = self.clusters.get(&cid).and_then(|cs| {
                    cs.resources_by_kind.values().find_map(|recs| {
                        recs.iter().find_map(|r| {
                            let kind = r.key.kind.kind.as_str();
                            let is_wl = matches!(
                                kind,
                                "Deployment" | "StatefulSet" | "DaemonSet" | "Job" | "ReplicaSet"
                            );
                            (is_wl
                                && r.key.name == target
                                && r.key.namespace.as_deref() == Some(ns.as_str()))
                            .then(|| (kind.to_owned(), r.key.name.clone()))
                        })
                    })
                });
                let log_target = if let Some((kind, name)) = matched_workload {
                    LogTarget::Workload { kind, name }
                } else {
                    LogTarget::Pod {
                        name: target.clone(),
                        container: container.clone(),
                    }
                };
                let stream_id = LogStreamId::new(format!("logs:{}:{ns}:{target}", cid.0));
                self.logs.active_stream_id = Some(stream_id.clone());
                self.logs.target_label = match &container {
                    Some(c) => format!("{ns}/{target} ({c})"),
                    None => format!("{ns}/{target}"),
                };
                self.logs.previous = previous;
                self.logs.reset_buffer();
                self.bottom_dock_open = true;
                self.bottom_dock_tab = BottomDockTab::Logs;
                cmds.push(CoreCommand::StartLogStream(Box::new(LogStreamSpec {
                    stream_id,
                    cluster_id: cid,
                    namespace: ns,
                    target: log_target,
                    follow: self.logs.follow,
                    previous,
                    timestamps: self.logs.timestamps,
                    tail_lines: Some(self.logs.tail_limit.clamp(50, 5_000) as i64),
                    since_seconds: self.logs.since_seconds,
                    max_concurrent_streams: 20,
                    include_init_containers: self.logs.include_init_containers,
                    watch_rollout: self.logs.watch_rollout,
                    additional_cluster_ids: Vec::new(),
                    additional_namespaces: Vec::new(),
                })));
            }
            ParsedK9sCommand::Exec {
                target,
                namespace,
                container,
            } => {
                let cid = active_cid
                    .clone()
                    .ok_or_else(|| "No active cluster selected for `:exec`".to_owned())?;
                if let Some(reason) = self.action_gate_reason(Some(&cid), RbacPerm::ExecPods, true)
                {
                    return Err(reason.to_owned());
                }
                let ns = namespace
                    .or_else(|| self.selected_single_namespace())
                    .unwrap_or_else(|| "default".to_owned());
                let resolved_pod =
                    crate::correlation::resolve_pod_key(self, &cid, Some(&ns), &target);
                let ctr = container
                    .or_else(|| {
                        self.find_record(&resolved_pod)
                            .and_then(|r| r.summary_json.as_deref())
                            .and_then(|raw| raw.get("spec"))
                            .and_then(|s| s.get("containers"))
                            .and_then(serde_json::Value::as_array)
                            .and_then(|arr| arr.first())
                            .and_then(|c| c.get("name"))
                            .and_then(serde_json::Value::as_str)
                            .map(ToOwned::to_owned)
                    })
                    .unwrap_or_else(|| "main".to_owned());
                let session_id =
                    TerminalSessionId::new(format!("exec:{}:{}:{ctr}", cid.0, resolved_pod.name));
                self.terminal.active_pod_key = Some(resolved_pod.clone());
                self.terminal.selected_container = Some(ctr.clone());
                self.terminal.active_session_id = Some(session_id.clone());
                self.terminal.target_label = format!("exec {ns}/{}/{ctr}", resolved_pod.name);
                self.bottom_dock_open = true;
                self.bottom_dock_tab = BottomDockTab::Terminal;
                let shell_cmd = match self.terminal.selected_shell.as_str() {
                    "" | "auto" => Vec::new(),
                    "bash" => vec!["/bin/bash".to_owned()],
                    "ash" => vec!["/bin/ash".to_owned()],
                    "sh" => vec!["/bin/sh".to_owned()],
                    other => vec![other.to_owned()],
                };
                cmds.push(CoreCommand::OpenTerminal {
                    session_id,
                    target: TerminalTarget::PodExec {
                        cluster_id: cid,
                        namespace: ns,
                        pod: resolved_pod.name,
                        container: ctr,
                        command: shell_cmd,
                    },
                    size: TerminalSize {
                        cols: self.terminal.cols,
                        rows: self.terminal.rows,
                    },
                });
            }
            ParsedK9sCommand::PortForward {
                target,
                namespace,
                remote_port,
                local_port,
            } => {
                self.bottom_dock_open = true;
                self.bottom_dock_tab = BottomDockTab::PortForwards;
                if let (Some(raw_target), Some(rport)) = (target, remote_port) {
                    let cid = active_cid
                        .clone()
                        .ok_or_else(|| "No active cluster selected for `:pf`".to_owned())?;
                    if let Some(reason) =
                        self.action_gate_reason(Some(&cid), RbacPerm::PortForward, false)
                    {
                        return Err(reason.to_owned());
                    }
                    let ns = namespace
                        .or_else(|| self.selected_single_namespace())
                        .unwrap_or_else(|| "default".to_owned());
                    let is_service = self.clusters.get(&cid).is_some_and(|cs| {
                        cs.resources_by_kind
                            .get(&ResourceKindRef::service().canonical_key())
                            .is_some_and(|svcs| {
                                svcs.iter().any(|s| {
                                    s.key.name == raw_target
                                        && s.key.namespace.as_deref() == Some(ns.as_str())
                                })
                            })
                    });
                    let pf_target = if is_service {
                        PortForwardTarget::Service {
                            name: raw_target.clone(),
                            service_port: rport,
                        }
                    } else {
                        PortForwardTarget::Pod {
                            name: raw_target.clone(),
                            remote_port: rport,
                        }
                    };
                    let local_host = if self.view_states.port_forward.ipv6_bind {
                        "::1".to_owned()
                    } else {
                        "127.0.0.1".to_owned()
                    };
                    let pf_id = PortForwardId::new(format!(
                        "pf:{}:{ns}:{raw_target}:{rport}:{local_port}",
                        cid.0
                    ));
                    cmds.push(CoreCommand::StartPortForward(PortForwardSpec {
                        id: pf_id,
                        cluster_id: cid,
                        namespace: ns,
                        target: pf_target,
                        local_host,
                        local_port,
                        friendly_alias: None,
                        auto_reconnect: true,
                        allow_non_loopback: false,
                    }));
                }
            }
            ParsedK9sCommand::Scale {
                target,
                namespace,
                replicas,
            } => {
                let cid = active_cid
                    .clone()
                    .ok_or_else(|| "No active cluster selected for `:scale`".to_owned())?;
                let ns = namespace
                    .or_else(|| self.selected_single_namespace())
                    .unwrap_or_else(|| "default".to_owned());
                // Prefer exact cached Deployment/StatefulSet/ReplicaSet; fall back to Deployment key.
                let key = self
                    .clusters
                    .get(&cid)
                    .and_then(|cs| {
                        cs.resources_by_kind.values().find_map(|recs| {
                            recs.iter().find_map(|r| {
                                let scalable = matches!(
                                    r.key.kind.kind.as_str(),
                                    "Deployment" | "StatefulSet" | "ReplicaSet"
                                );
                                (scalable
                                    && r.key.name == target
                                    && r.key.namespace.as_deref() == Some(ns.as_str()))
                                .then(|| r.key.clone())
                            })
                        })
                    })
                    .unwrap_or_else(|| {
                        crate::correlation::resolve_cached_object_key(
                            self,
                            &cid,
                            &ResourceKindRef::deployment(),
                            Some(&ns),
                            &target,
                        )
                    });
                // ALWAYS route `:scale` through SafetyGuard (read-only lock + explicit confirmation
                // modal; typed resource name required on Production clusters — never fires blindly).
                if self.is_read_only(Some(&cid)) {
                    let _ =
                        self.request_mutation(ConfirmActionKind::ScaleWorkload { key, replicas })?;
                } else {
                    let is_prod = self.is_production(Some(&cid));
                    let target_name = key.name.clone();
                    let requires_typed_name = is_prod.then(|| target_name.clone());
                    let title = if is_prod {
                        "Production Confirmation: scale_workload".to_owned()
                    } else {
                        "Confirm scale_workload".to_owned()
                    };
                    let message = if let Some(expected) = &requires_typed_name {
                        format!(
                            "Type `{expected}` to confirm scaling `{}` to {replicas} replicas in cluster `{}`.",
                            key.display_qualified(),
                            self.cluster_display_name(&cid)
                        )
                    } else {
                        format!(
                            "Scale `{}` to {replicas} replicas in cluster `{}`?",
                            key.display_qualified(),
                            self.cluster_display_name(&cid)
                        )
                    };
                    self.confirm_modal = Some(ConfirmModalState {
                        title,
                        message,
                        action: ConfirmActionKind::ScaleWorkload { key, replicas },
                        requires_typed_name,
                        typed_input: String::new(),
                        is_production: is_prod,
                    });
                    #[cfg(feature = "rune-ui")]
                    {
                        self.widgets.confirm_input_edit = rune::TextEdit::new("");
                    }
                }
            }
            ParsedK9sCommand::Diff { left, right } => {
                let cid = active_cid
                    .clone()
                    .ok_or_else(|| "No active cluster selected for `:diff`".to_owned())?;
                let default_ns = self.selected_single_namespace();
                let resolve_any = |spec: &str| -> Result<ObjectKey, String> {
                    let (ns_opt, name) = split_ns_name(spec);
                    let wanted_ns = ns_opt.as_deref().or(default_ns.as_deref());
                    self.clusters
                        .get(&cid)
                        .and_then(|cs| {
                            cs.resources_by_kind.values().find_map(|recs| {
                                recs.iter()
                                    .find(|r| {
                                        r.key.name == name
                                            && (wanted_ns.is_none()
                                                || r.key.namespace.as_deref() == wanted_ns)
                                    })
                                    .map(|r| r.key.clone())
                            })
                        })
                        .ok_or_else(|| format!("Resource `{spec}` not found in active cache"))
                };
                let left_key = resolve_any(&left)?;
                let right_key = resolve_any(&right)?;
                self.open_inspector_local(left_key.clone(), InspectorTab::Diff);
                cmds.push(CoreCommand::DiffResources {
                    left: Box::new(left_key),
                    right: Box::new(right_key),
                    strip_volatile: true,
                });
            }
            ParsedK9sCommand::PromQl { expr } => {
                self.active_view = ActiveView::PromQl;
                self.promql_sub_tab = PromQlSubTab::Explorer;
                #[cfg(feature = "rune-ui")]
                {
                    self.widgets.promql_query_edit = rune::TextEdit::new(expr.clone());
                }
                if let Some(cid) = active_cid {
                    let now_ms = self.reference_now_ms.unwrap_or_else(now_epoch_ms);
                    let (kind, start_epoch_ms, end_epoch_ms) = match self.promql_window_mode {
                        PromQlWindowMode::Instant => (PromQlQueryKind::Instant, None, None),
                        PromQlWindowMode::Range => (
                            PromQlQueryKind::Range,
                            Some(now_ms.saturating_sub((self.promql_range_secs as i64) * 1_000)),
                            Some(now_ms),
                        ),
                    };
                    cmds.push(CoreCommand::RunPromQlQuery(PromQlQuerySpec {
                        cluster_id: cid,
                        query: expr,
                        kind,
                        start_epoch_ms,
                        end_epoch_ms,
                        step_secs: Some(self.promql_step_secs.max(15)),
                    }));
                }
            }
            ParsedK9sCommand::Find { query } => {
                self.global_search.open = true;
                if let Some(q) = query {
                    self.global_search.query = q.clone();
                    #[cfg(feature = "rune-ui")]
                    {
                        self.widgets.global_search_edit = rune::TextEdit::new(q.clone());
                    }
                    cmds.push(CoreCommand::GlobalSearchAcrossClusters(GlobalSearchQuery {
                        expr: q,
                        cluster_ids: Vec::new(),
                        limit: 200,
                    }));
                }
            }
            ParsedK9sCommand::Context { arg } => {
                if let Some(target) = arg {
                    let resolved_cid = if target.trim() == "-" {
                        self.previous_cluster.clone().ok_or_else(|| {
                            "No previous cluster context available to toggle".to_owned()
                        })?
                    } else {
                        let needle = target.to_ascii_lowercase();
                        self.cluster_order
                            .iter()
                            .find(|id| {
                                id.0.to_ascii_lowercase().contains(&needle)
                                    || self
                                        .cluster_display_name(id)
                                        .to_ascii_lowercase()
                                        .contains(&needle)
                            })
                            .cloned()
                            .ok_or_else(|| format!("No cluster matching `{target}`"))?
                    };
                    let cid = resolved_cid;
                    let prev_kind = self.active_kind.clone();
                    for prev_cid in self.active_table_clusters() {
                        if prev_cid != cid {
                            cmds.push(CoreCommand::UnwatchResourceKind {
                                cluster_id: prev_cid,
                                kind: prev_kind.clone(),
                            });
                        }
                    }
                    let already_connected = self.clusters.get(&cid).is_some_and(|c| {
                        matches!(c.entry.connection_state, ClusterConnectionState::Connected)
                    });
                    let needs_hydration = self
                        .clusters
                        .get(&cid)
                        .is_none_or(|c| c.rbac_summary.is_none() || c.control_plane.is_none());
                    let ns = self.selected_single_namespace();
                    if self.active_view.scope() == ViewScope::Global {
                        self.last_global_view = self.active_view;
                        self.active_view = self
                            .last_cluster_view
                            .get(&cid)
                            .copied()
                            .unwrap_or(ActiveView::Pulse);
                    }
                    self.select_cluster_local(cid.clone());
                    if !already_connected {
                        cmds.push(CoreCommand::ConnectCluster {
                            cluster_id: cid.clone(),
                        });
                    }
                    if !already_connected || needs_hydration {
                        cmds.push(CoreCommand::ProbeControlPlane {
                            cluster_id: cid.clone(),
                        });
                        cmds.push(CoreCommand::EvaluateRbac {
                            cluster_id: cid.clone(),
                            namespace: ns.clone(),
                        });
                        cmds.push(CoreCommand::InspectTlsCerts {
                            cluster_id: cid.clone(),
                            namespace: ns.clone(),
                        });
                        cmds.push(CoreCommand::PollMetrics {
                            cluster_id: cid.clone(),
                            namespace: ns.clone(),
                        });
                    }
                    if already_connected {
                        let (ns, namespaces) = self.selected_watch_namespaces();
                        cmds.push(CoreCommand::WatchResourceKind {
                            cluster_ids: vec![cid],
                            kind: self.active_kind.clone(),
                            namespace: ns,
                            namespaces,
                        });
                    }
                }
            }
            ParsedK9sCommand::Simple { cmd, rest } => match cmd.as_str() {
                "helm" | "argo" | "gitops" => {
                    self.active_view = ActiveView::Helm;
                    if let Some(cid) = active_cid {
                        cmds.push(CoreCommand::ListHelmReleases {
                            cluster_id: cid,
                            namespace: self.selected_single_namespace(),
                        });
                    }
                }
                "xray" => {
                    self.active_view = ActiveView::XRay;
                    if let Some(cid) = active_cid {
                        cmds.push(CoreCommand::BuildXRayTree {
                            cluster_id: cid,
                            namespace: self.selected_single_namespace(),
                            root: None,
                        });
                    }
                }
                "map" | "topo" | "topology" => {
                    self.active_view = ActiveView::Topology;
                    if let Some(cid) = active_cid {
                        let hidden_kinds = if self.topology_kind_bridging {
                            vec!["ReplicaSet".to_owned()]
                        } else {
                            Vec::new()
                        };
                        cmds.push(CoreCommand::BuildTopology {
                            cluster_id: cid,
                            namespace: self.selected_single_namespace(),
                            layout: self.topology_layout,
                            hidden_kinds,
                            ego_center: self.topology_ego_center.clone(),
                            ego_hops: self.topology_ego_hops,
                        });
                    }
                }
                "pulse" | "overview" => {
                    self.active_view = ActiveView::Pulse;
                    if let Some(cid) = active_cid {
                        cmds.push(CoreCommand::ProbeControlPlane {
                            cluster_id: cid.clone(),
                        });
                        cmds.push(CoreCommand::PollMetrics {
                            cluster_id: cid,
                            namespace: self.selected_single_namespace(),
                        });
                    }
                }
                "san" | "sanitizer" | "popeye" => {
                    self.active_view = ActiveView::Sanitizer;
                    if let Some(cid) = active_cid {
                        cmds.push(CoreCommand::RunSanitizer { cluster_id: cid });
                    }
                }
                "cap" | "capacity" => {
                    self.active_view = ActiveView::Capacity;
                    let ids = self.active_table_clusters();
                    if !ids.is_empty() {
                        self.pending_capacity_clusters = Some(ids.clone());
                        cmds.push(CoreCommand::ComputeCapacityMatrix { cluster_ids: ids });
                    }
                }
                "rbac" => {
                    self.active_view = ActiveView::Rbac;
                    if let Some(cid) = active_cid {
                        cmds.push(CoreCommand::BuildRbacSubjectTree { cluster_id: cid });
                    }
                }
                "net" | "reach" | "reachability" => {
                    self.active_view = ActiveView::Reachability;
                    if let Some(cid) = active_cid {
                        let ns = self
                            .selected_single_namespace()
                            .unwrap_or_else(|| "default".to_owned());
                        cmds.push(CoreCommand::ComputeReachability {
                            cluster_id: cid,
                            namespace: ns,
                        });
                    }
                }
                "ro" | "readonly" => {
                    self.config.global_read_only = !self.config.global_read_only;
                    let status = if self.config.global_read_only {
                        "Global Read-Only mode enabled"
                    } else {
                        "Global Read-Only mode disabled"
                    };
                    self.push_toast(GuiToastLevel::Info, "SafetyGuard", status);
                    cmds.push(CoreCommand::SaveConfig(Box::new(self.config.clone())));
                }
                "timeline" => {
                    self.active_view = ActiveView::Timeline;
                    if let Some(cid) = active_cid {
                        cmds.push(CoreCommand::BuildChangeTimeline {
                            cluster_id: cid,
                            namespace: self.selected_single_namespace(),
                            since_epoch_ms: None,
                        });
                    }
                }
                "catalog" | "clusters" => {
                    self.active_view = ActiveView::Catalog;
                    cmds.push(CoreCommand::ListLocalDevClusters);
                    cmds.push(CoreCommand::ListAppProjects);
                }
                "fleet" => {
                    self.active_view = ActiveView::Fleet;
                    cmds.push(CoreCommand::ListLocalDevClusters);
                }
                "promql" | "metrics" => {
                    self.active_view = ActiveView::PromQl;
                    if let Some(cid) = active_cid {
                        cmds.push(CoreCommand::ListPrometheusAlerts { cluster_id: cid });
                    }
                }
                "heatmap" => {
                    self.active_view = ActiveView::Heatmap;
                }
                "upgrade" => {
                    self.active_view = ActiveView::Upgrade;
                    if let Some(cid) = active_cid {
                        cmds.push(CoreCommand::RunUpgradeReadinessScan {
                            cluster_id: cid,
                            target_version: self.upgrade_target_version.clone(),
                        });
                    }
                }
                "security" | "trivy" => {
                    self.active_view = ActiveView::Security;
                    if let Some(cid) = active_cid {
                        cmds.push(CoreCommand::ListSecurityReports {
                            cluster_id: cid,
                            namespace: self.selected_single_namespace(),
                        });
                    }
                }
                "ai" | "agent" => {
                    self.active_view = ActiveView::AiPanel;
                    cmds.push(CoreCommand::ListAiAgents);
                }
                "all" | "ketall" => {
                    self.active_view = ActiveView::Workloads;
                    self.sweep_all.active = true;
                    let ids = self.active_table_clusters();
                    self.pending_sweep_all_clusters = Some(ids.clone());
                    cmds.push(CoreCommand::SweepAllResources {
                        filter: clustivo_types::SweepAllFilter {
                            cluster_ids: ids,
                            namespace: self.selected_single_namespace(),
                            exclude_kinds: self.sweep_all.exclude_kinds.clone(),
                            label_selector: None,
                            since_seconds: self.sweep_all.since_seconds,
                        },
                    });
                }
                "webhooks" | "wh" | "admission" => {
                    self.active_view = ActiveView::Workloads;
                    self.webhooks_panel_expanded = true;
                    if let Some(cid) = active_cid {
                        cmds.push(CoreCommand::InspectWebhooks { cluster_id: cid });
                    }
                }
                "operators" | "ops" => {
                    self.active_view = ActiveView::Workloads;
                    self.operators_panel_expanded = true;
                    if let Some(cid) = active_cid {
                        cmds.push(CoreCommand::InspectOperators { cluster_id: cid });
                    }
                }
                "updates" | "update" => {
                    if self.has_other_modal_open() {
                        self.update_modal_pending = true;
                    } else {
                        self.update_modal_open = true;
                    }
                    cmds.push(CoreCommand::CheckForUpdates { force: true });
                }
                "errors" | "errlog" | "errlogs" | "diagnostics" => {
                    self.active_view = ActiveView::ErrorLogs;
                    self.mark_app_errors_read();
                    cmds.push(CoreCommand::ListAppErrorLogs {
                        filter: self.current_error_log_filter(),
                    });
                }
                "blame" => {
                    let target = self
                        .inspector
                        .key
                        .clone()
                        .or_else(|| self.selected_key.clone());
                    if let Some(key) = target {
                        self.open_inspector_local(key.clone(), InspectorTab::Yaml);
                        self.inspector.blame_enabled = true;
                        cmds.push(CoreCommand::FetchResourceFull {
                            key: key.clone(),
                            strip_managed_fields: self.inspector.strip_managed_fields,
                        });
                        cmds.push(CoreCommand::ComputeYamlBlame { key });
                    } else {
                        self.push_toast(
                            GuiToastLevel::Info,
                            "YAML Blame",
                            "Select a resource first to inspect managedFields blame.",
                        );
                    }
                }
                "kor" | "orphans" => {
                    self.active_view = ActiveView::Orphans;
                    if let Some(cid) = active_cid {
                        cmds.push(CoreCommand::ScanOrphanedResources {
                            cluster_id: cid,
                            namespace: self.selected_single_namespace(),
                            include_kinds: Vec::new(),
                        });
                    }
                }
                "policies" | "policyreports" => {
                    self.active_view = ActiveView::PolicyReports;
                    if let Some(cid) = active_cid {
                        cmds.push(CoreCommand::InspectPolicyReports {
                            cluster_id: cid,
                            namespace: self.selected_single_namespace(),
                        });
                    }
                }
                "attackpaths" => {
                    self.active_view = ActiveView::AttackPaths;
                    if let Some(cid) = active_cid {
                        cmds.push(CoreCommand::AnalyzeAttackPaths {
                            cluster_id: cid,
                            namespace: self.selected_single_namespace(),
                        });
                    }
                }
                "dfpv" => {
                    self.active_view = ActiveView::PvcDisk;
                    if let Some(cid) = active_cid {
                        self.pending_pvc_disk_cluster = Some(cid.clone());
                        cmds.push(CoreCommand::ComputePvcDiskUsage {
                            cluster_id: cid,
                            namespace: self.selected_single_namespace(),
                        });
                    }
                }
                "pipelines" | "tekton" | "workflows" => {
                    self.active_view = ActiveView::Pipelines;
                    if let Some(cid) = active_cid {
                        cmds.push(CoreCommand::InspectPipelines {
                            cluster_id: cid,
                            namespace: self.selected_single_namespace(),
                        });
                    }
                }
                "runtime-sec" | "falco" | "tetragon" => {
                    self.active_view = ActiveView::RuntimeSecurity;
                    if let Some(cid) = active_cid {
                        cmds.push(CoreCommand::InspectRuntimeSecurity {
                            cluster_id: cid,
                            namespace: self.selected_single_namespace(),
                        });
                    }
                }
                "traces" | "otlp" | "trace" => {
                    self.active_view = ActiveView::Traces;
                    cmds.push(CoreCommand::GetOtlpTracesReport);
                }
                "dns-probe" | "dns_probe" | "dnsprobe" | "dns" => {
                    self.active_view = ActiveView::DnsProbe;
                    if let Some(cid) = active_cid {
                        cmds.push(CoreCommand::RunDnsProbeStatic {
                            cluster_id: cid,
                            namespace: self.selected_single_namespace(),
                        });
                    }
                }
                "auth-health" | "auth_health" | "authhealth" => {
                    self.active_view = ActiveView::AuthHealth;
                    cmds.push(CoreCommand::InspectAuthHealth {
                        kubeconfig_paths: self.config.kubeconfig_paths.clone(),
                    });
                }
                "compare" | "env-compare" | "env-diff" | "env_compare" => {
                    self.active_view = ActiveView::Compare;
                    if self.compare_spec.targets.len() < 2 {
                        let defaults = self.default_compare_targets();
                        if defaults.len() >= 2 {
                            self.compare_spec.targets = defaults;
                        }
                    }
                    if self.compare_spec.targets.len() >= 2 {
                        self.compare_loading = true;
                        self.compare_error = None;
                        cmds.push(CoreCommand::CompareEnvironments(self.compare_spec.clone()));
                    }
                }
                "rca" | "playbook" | "playbooks" | "diagnose" => {
                    self.active_view = ActiveView::Rca;
                    if let Some(cid) = active_cid {
                        self.rca_loading = true;
                        self.rca_error = None;
                        cmds.push(CoreCommand::RunRcaPlaybook(RcaPlaybookRequest {
                            cluster_id: cid,
                            playbook: self.rca_selected_playbook,
                            target: self.rca_target.clone(),
                            namespace: self.selected_single_namespace(),
                            alert_name: self.rca_alert_name.clone(),
                            incident_id: None,
                            max_log_lines: 50,
                        }));
                    }
                }
                "kueue" | "jobset" | "jobsets" => {
                    self.active_view = ActiveView::Kueue;
                    if let Some(cid) = active_cid {
                        self.kueue_loading = true;
                        self.kueue_error = None;
                        cmds.push(CoreCommand::InspectKueueAndJobSet {
                            cluster_id: cid,
                            namespace: self.selected_single_namespace(),
                        });
                    }
                }
                "layers" | "oci-layers" => {
                    if self.inspector.key.is_some() {
                        self.inspector.open = true;
                        self.inspector.tab = InspectorTab::Layers;
                    } else {
                        self.active_view = ActiveView::Images;
                    }
                }
                "as" | "impersonate" | "view-as" => {
                    let arg = rest.trim();
                    if arg.eq_ignore_ascii_case("clear") || arg.eq_ignore_ascii_case("exit") {
                        if let Some(cid) = active_cid {
                            cmds.push(CoreCommand::ClearSessionImpersonation { cluster_id: cid });
                        }
                    } else if arg.is_empty() {
                        self.impersonation_modal_open = true;
                        self.impersonation_error = None;
                    } else {
                        let spec = if let Some(sa) = arg.strip_prefix("system:serviceaccount:") {
                            let mut parts = sa.splitn(2, ':');
                            if let (Some(ns), Some(name)) = (parts.next(), parts.next()) {
                                ImpersonationSpec::service_account(ns, name)
                            } else {
                                ImpersonationSpec {
                                    user: arg.to_owned(),
                                    ..Default::default()
                                }
                            }
                        } else {
                            ImpersonationSpec {
                                user: arg.to_owned(),
                                ..Default::default()
                            }
                        };
                        if let Some(cid) = active_cid {
                            cmds.push(CoreCommand::SetSessionImpersonation {
                                cluster_id: cid,
                                spec,
                            });
                        }
                    }
                }
                "federation" | "karmada" | "ocm" | "rancher-fleet" => {
                    self.active_view = ActiveView::Federation;
                    if let Some(cid) = active_cid {
                        cmds.push(CoreCommand::InspectFederation {
                            cluster_id: cid,
                            namespace: self.selected_single_namespace(),
                        });
                    }
                }
                "gitops-pr" | "optimize" => {
                    self.active_view = ActiveView::GitOpsPr;
                    if let Some(cid) = active_cid {
                        cmds.push(CoreCommand::BuildOptimizationPlan {
                            cluster_id: cid,
                            namespace: self.selected_single_namespace(),
                        });
                    }
                }
                "templates-preview" | "kustomize" | "helm-preview" => {
                    self.active_view = ActiveView::TemplatesPreview;
                }
                "sync" | "spaces" => {
                    self.active_view = ActiveView::TeamSync;
                    cmds.push(CoreCommand::ListTeamSyncSpaces);
                }
                "local-clusters" | "capi" => {
                    self.active_view = ActiveView::LocalClusters;
                    cmds.push(CoreCommand::ProbeLocalClusterProviders);
                    if let Some(cid) = active_cid {
                        cmds.push(CoreCommand::InspectClusterApi {
                            cluster_id: cid,
                            namespace: self.selected_single_namespace(),
                        });
                    }
                }
                "autoscaling" | "hpa" | "keda" | "karpenter" => {
                    self.active_view = ActiveView::AutoScaling;
                    if let Some(cid) = active_cid {
                        cmds.push(CoreCommand::InspectAutoScaling {
                            cluster_id: cid,
                            namespace: self.selected_single_namespace(),
                        });
                    }
                }
                "dra" | "gpu" | "devices" | "device-resources" => {
                    self.active_view = ActiveView::DeviceResources;
                    if let Some(cid) = active_cid {
                        cmds.push(CoreCommand::InspectDeviceResources {
                            cluster_id: cid,
                            namespace: self.selected_single_namespace(),
                        });
                    }
                }
                "argocd" | "rollouts" => {
                    self.active_view = ActiveView::ArgoCd;
                    if let Some(cid) = active_cid {
                        cmds.push(CoreCommand::InspectArgoCd {
                            cluster_id: cid,
                            namespace: self.selected_single_namespace(),
                        });
                    }
                }
                "flux" | "fluxcd" => {
                    self.active_view = ActiveView::FluxCd;
                    if let Some(cid) = active_cid {
                        cmds.push(CoreCommand::InspectFluxCd {
                            cluster_id: cid,
                            namespace: self.selected_single_namespace(),
                        });
                    }
                }
                "eso" | "external-secrets" | "externalsecrets" => {
                    self.active_view = ActiveView::ExternalSecrets;
                    if let Some(cid) = active_cid {
                        cmds.push(CoreCommand::InspectExternalSecrets {
                            cluster_id: cid,
                            namespace: self.selected_single_namespace(),
                        });
                    }
                }
                "cnpg" | "cloudnativepg" | "postgres" => {
                    self.active_view = ActiveView::Cnpg;
                    if let Some(cid) = active_cid {
                        cmds.push(CoreCommand::InspectCnpg {
                            cluster_id: cid,
                            namespace: self.selected_single_namespace(),
                        });
                    }
                }
                "openeverest" | "everest" => {
                    self.active_view = ActiveView::OpenEverest;
                    if let Some(cid) = active_cid {
                        cmds.push(CoreCommand::InspectOpenEverest {
                            cluster_id: cid,
                            namespace: self.selected_single_namespace(),
                        });
                    }
                }
                "crossplane" | "xplane" | "xp" => {
                    self.active_view = ActiveView::Crossplane;
                    if let Some(cid) = active_cid {
                        cmds.push(CoreCommand::InspectCrossplane {
                            cluster_id: cid,
                            namespace: self.selected_single_namespace(),
                        });
                    }
                }
                "what-if" | "whatif" | "preflight" => {
                    self.active_view = ActiveView::WhatIf;
                    if let Some(cid) = active_cid {
                        let yaml = {
                            #[cfg(feature = "rune-ui")]
                            {
                                Some(self.widgets.what_if_yaml_edit.text.clone())
                            }
                            #[cfg(not(feature = "rune-ui"))]
                            {
                                Some(clustivo_core::DEFAULT_WHAT_IF_RISKY_YAML.to_owned())
                            }
                        };
                        let action = match self.what_if_ui.action_mode {
                            WhatIfActionMode::Apply => WhatIfAction::Apply,
                            WhatIfActionMode::Scale => WhatIfAction::Scale {
                                replicas: self.what_if_ui.scale_replicas,
                            },
                            WhatIfActionMode::Delete => WhatIfAction::Delete,
                        };
                        cmds.push(CoreCommand::RunWhatIfSimulation(Box::new(
                            WhatIfSimulationRequest {
                                cluster_id: cid,
                                action,
                                yaml,
                                target_key: self.what_if_ui.selected_target.clone(),
                                namespace: self.selected_single_namespace(),
                            },
                        )));
                    }
                }
                "images" | "img" => {
                    self.active_view = ActiveView::Images;
                    if let Some(cid) = active_cid {
                        cmds.push(CoreCommand::BuildImageInventory {
                            cluster_id: cid,
                            namespace: self.selected_single_namespace(),
                        });
                    }
                }
                "compliance" | "scorecard" | "cis" => {
                    self.active_view = ActiveView::Compliance;
                    if let Some(cid) = active_cid {
                        let framework = self
                            .clusters
                            .get(&cid)
                            .map(|c| c.compliance_framework)
                            .unwrap_or_default();
                        cmds.push(CoreCommand::RunComplianceScorecard {
                            cluster_id: cid,
                            framework,
                            namespace: self.selected_single_namespace(),
                        });
                    }
                }
                "hubble" | "flows" => {
                    self.active_view = ActiveView::Topology;
                    self.topology_hubble_tab = true;
                    if let Some(cid) = active_cid {
                        cmds.push(CoreCommand::FetchHubbleL7Flows(HubbleStreamFilter {
                            cluster_id: cid,
                            namespace: self.selected_single_namespace(),
                            ..Default::default()
                        }));
                    }
                }
                "intercept" => {
                    let target = self
                        .inspector
                        .key
                        .clone()
                        .or_else(|| self.selected_key.clone());
                    self.traffic_intercept_modal.open = true;
                    self.traffic_intercept_modal.target = target;
                    cmds.push(CoreCommand::ProbeTrafficInterceptTools);
                }
                "wasm" | "extensions" => {
                    self.active_view = ActiveView::Settings;
                    self.settings_sub_tab = SettingsSubTab::Ecosystem;
                    cmds.push(CoreCommand::ListWasmExtensions);
                }
                "settings" => {
                    self.active_view = ActiveView::Settings;
                }
                other => {
                    // Attempt match against discovered CRDs/kinds by kind, plural, or short_name.
                    let found = self.available_kinds().into_iter().find(|k| {
                        k.plural.eq_ignore_ascii_case(other)
                            || k.kind.eq_ignore_ascii_case(other)
                            || k.short_names
                                .iter()
                                .any(|sn| sn.eq_ignore_ascii_case(other))
                    });
                    if let Some(kind) = found {
                        let prev_kind = self.active_kind.clone();
                        let cluster_ids = self.active_table_clusters();
                        if prev_kind.canonical_key() != kind.canonical_key() {
                            for cid in &cluster_ids {
                                cmds.push(CoreCommand::UnwatchResourceKind {
                                    cluster_id: cid.clone(),
                                    kind: prev_kind.clone(),
                                });
                            }
                        }
                        self.active_view = ActiveView::Workloads;
                        self.active_kind = kind.clone();
                        if !cluster_ids.is_empty() {
                            self.watched_kinds = cluster_ids
                                .iter()
                                .map(|c| (c.clone(), kind.clone()))
                                .collect();
                            let (namespace, namespaces) = self.selected_watch_namespaces();
                            cmds.push(CoreCommand::WatchResourceKind {
                                cluster_ids,
                                kind,
                                namespace,
                                namespaces,
                            });
                        }
                    } else {
                        return Err(format!("Unknown k9s command `:{trimmed}`"));
                    }
                }
            },
        }

        self.palette_history.record_command(raw);
        self.palette_mode = None;
        self.palette_query.clear();
        self.bump_revision();
        Ok(cmds)
    }

    fn switch_to_kind_by_plural(
        &mut self,
        plural: &str,
        fallback: ResourceKindRef,
        cmds: &mut Vec<CoreCommand>,
    ) {
        let kind = self
            .available_kinds()
            .into_iter()
            .find(|k| k.plural.eq_ignore_ascii_case(plural))
            .unwrap_or(fallback);
        let prev_kind = self.active_kind.clone();
        let cluster_ids = self.active_table_clusters();
        if prev_kind.canonical_key() != kind.canonical_key() {
            for cid in &cluster_ids {
                cmds.push(CoreCommand::UnwatchResourceKind {
                    cluster_id: cid.clone(),
                    kind: prev_kind.clone(),
                });
            }
        }
        self.active_view = ActiveView::Workloads;
        self.active_kind = kind.clone();
        if !cluster_ids.is_empty() {
            self.watched_kinds = cluster_ids
                .iter()
                .map(|c| (c.clone(), kind.clone()))
                .collect();
            let (namespace, namespaces) = self.selected_watch_namespaces();
            cmds.push(CoreCommand::WatchResourceKind {
                cluster_ids,
                kind,
                namespace,
                namespaces,
            });
        }
    }

    /// Clears cluster-scoped P0/P1/P2 transient report, loading, and error fields (`rev-3` #6).
    pub fn clear_cluster_scoped_diagnostics(&mut self) {
        self.rca_dossier = None;
        self.rca_loading = false;
        self.rca_error = None;
        self.http_diag_result = None;
        self.http_diag_loading = false;
        self.http_diag_error = None;
        self.helm_live_drift_report = None;
        self.helm_live_drift_target = None;
        self.helm_live_drift_loading = false;
        self.helm_live_drift_error = None;
        self.pcr_loading = false;
        self.pcr_error = None;
        self.kueue_loading = false;
        self.kueue_error = None;
        self.image_layer_report = None;
        self.image_layer_loading = false;
        self.image_layer_error = None;
        self.image_layer_selected_idx = None;
        self.image_layer_selected_image = None;
    }

    /// Selects a single active cluster, resets single-cluster selection list, and clears stale
    /// cluster-scoped transient overlays/selections (`GUI-03`, `GUI-08`).
    pub fn select_cluster_local(&mut self, cluster_id: ClusterId) {
        let changed = self.active_cluster.as_ref() != Some(&cluster_id);
        if changed && let Some(prev) = self.active_cluster.clone() {
            self.previous_cluster = Some(prev);
        }
        self.active_cluster = Some(cluster_id.clone());
        self.selected_clusters = vec![cluster_id.clone()];
        if Self::is_replay_cluster_id(&cluster_id) {
            self.impersonation_by_cluster.remove(&cluster_id);
        }
        self.sync_active_replay_summary();
        if changed {
            self.confirm_modal = None;
            self.selected_key = None;
            self.clear_table_selection();
            self.table_pinned_top = true;
            self.table_pending_scroll_top = true;
            self.table_scroll_y = 0.0;
            self.orphan_selected_keys.clear();
            self.selected_webhook_entries.clear();
            self.selected_operator_kind = None;
            self.snapshot_left_id = None;
            self.snapshot_right_id = None;
            self.snapshot_active_diff_idx = None;
            self.argo_sync_dialog_open = false;
            self.argo_sync_target = None;
            self.hover_workload_uid = None;
            self.hover_node_uid = None;
            self.clear_cluster_scoped_diagnostics();
            self.view_states.on_cluster_switched();
        }
        self.bump_revision();
    }

    /// Clears generic multi-selected rows, anchor, and any open bulk confirmation modal.
    pub fn clear_table_selection(&mut self) {
        self.table_selected_keys.clear();
        self.table_selection_anchor_uid = None;
        self.bulk_table_modal = None;
    }

    /// Returns `true` if `key` is currently checked in multi-select mode.
    #[must_use]
    pub fn is_table_key_selected(&self, key: &ObjectKey) -> bool {
        self.table_selected_keys
            .iter()
            .any(|k| k.cluster_id == key.cluster_id && k.uid == key.uid)
    }

    /// Toggles selection for `key` with optional `Shift+Click` contiguous range selection
    /// across `visible_keys` and `Cmd/Ctrl+Click` additive multi-toggle.
    pub fn toggle_table_row_selection(
        &mut self,
        key: ObjectKey,
        shift: bool,
        _multi: bool,
        visible_keys: &[ObjectKey],
    ) {
        if shift
            && let Some(anchor_uid) = self.table_selection_anchor_uid.as_deref()
            && let Some(anchor_idx) = visible_keys.iter().position(|k| k.uid.0 == anchor_uid)
            && let Some(target_idx) = visible_keys
                .iter()
                .position(|k| k.cluster_id == key.cluster_id && k.uid == key.uid)
        {
            let (lo, hi) = if anchor_idx <= target_idx {
                (anchor_idx, target_idx)
            } else {
                (target_idx, anchor_idx)
            };
            for k in &visible_keys[lo..=hi] {
                if !self.is_table_key_selected(k) {
                    self.table_selected_keys.push(k.clone());
                }
            }
            self.table_selection_anchor_uid = Some(key.uid.0);
            self.bump_revision();
            return;
        }

        if let Some(pos) = self
            .table_selected_keys
            .iter()
            .position(|k| k.cluster_id == key.cluster_id && k.uid == key.uid)
        {
            self.table_selected_keys.remove(pos);
        } else {
            self.table_selected_keys.push(key.clone());
        }
        self.table_selection_anchor_uid = Some(key.uid.0);
        self.bump_revision();
    }

    /// Toggles select-all across currently filtered `visible_keys` (clears visible keys if all
    /// visible rows are already selected; otherwise adds every missing visible key).
    pub fn toggle_select_all_visible(&mut self, visible_keys: &[ObjectKey]) {
        if visible_keys.is_empty() {
            return;
        }
        let all_selected = visible_keys.iter().all(|k| self.is_table_key_selected(k));
        if all_selected {
            self.table_selected_keys.retain(|sel| {
                !visible_keys
                    .iter()
                    .any(|v| v.cluster_id == sel.cluster_id && v.uid == sel.uid)
            });
            self.table_selection_anchor_uid = None;
        } else {
            for k in visible_keys {
                if !self.is_table_key_selected(k) {
                    self.table_selected_keys.push(k.clone());
                }
            }
        }
        self.bump_revision();
    }

    /// Updates sticky-top tracking from an observed vertical scroll offset (`y <= 4.0` re-pins).
    pub fn update_table_scroll_offset(&mut self, scroll_y: f32) {
        const TOP_EPSILON: f32 = 4.0;
        let clamped = scroll_y.max(0.0);
        let prev_pinned = self.table_pinned_top;
        self.table_scroll_y = clamped;
        self.table_pinned_top = clamped <= TOP_EPSILON;
        if prev_pinned != self.table_pinned_top {
            self.bump_revision();
        }
    }

    /// Checks whether all currently selected items belong to restartable workload kinds.
    #[must_use]
    pub fn bulk_selection_all_restartable(&self) -> bool {
        !self.table_selected_keys.is_empty()
            && self.table_selected_keys.iter().all(|k| {
                matches!(
                    k.kind.kind.as_str(),
                    "Deployment" | "StatefulSet" | "DaemonSet"
                )
            })
    }

    /// Maps a bulk table action + resource kind to the appropriate [`RbacPerm`].
    #[must_use]
    fn rbac_perm_for_bulk_key(action: BulkTableActionKind, kind: &ResourceKindRef) -> RbacPerm {
        match action {
            BulkTableActionKind::Restart => RbacPerm::MutateWorkloads,
            BulkTableActionKind::Delete => {
                if kind.kind == "Secret" {
                    RbacPerm::ReadSecrets
                } else {
                    RbacPerm::MutateWorkloads
                }
            }
        }
    }

    /// Checks whether a cluster's `RbacEffectiveSummary::denied_resources` explicitly denies
    /// bulk-mutating `kind` (handles `"secrets"`, `"secrets:delete"`, `"apps/deployments:patch"`,
    /// etc., case-insensitively).
    #[must_use]
    fn rbac_denied_resource_reason(
        &self,
        cluster_id: &ClusterId,
        action: BulkTableActionKind,
        kind: &ResourceKindRef,
    ) -> Option<&'static str> {
        let summary = self
            .clusters
            .get(cluster_id)
            .and_then(|cs| cs.rbac_summary.as_ref())?;
        if summary.is_cluster_admin {
            return None;
        }
        let plural = kind.plural.to_ascii_lowercase();
        let kind_lower = kind.kind.to_ascii_lowercase();
        let group_plural = if kind.group.is_empty() {
            plural.clone()
        } else {
            format!("{}/{plural}", kind.group.to_ascii_lowercase())
        };
        let denied = summary.denied_resources.iter().any(|entry| {
            let e = entry.trim().to_ascii_lowercase();
            let (resource_part, verb_part) = match e.split_once(':') {
                Some((r, v)) => (r, Some(v)),
                None => (e.as_str(), None),
            };
            let resource_matches = resource_part == plural
                || resource_part == kind_lower
                || resource_part == group_plural;
            if !resource_matches {
                return false;
            }
            match verb_part {
                None | Some("*") => true,
                Some("delete") => action == BulkTableActionKind::Delete,
                Some("patch" | "update") => action == BulkTableActionKind::Restart,
                Some("get") => kind.kind == "Secret",
                _ => false,
            }
        });
        if denied {
            return Some(match action {
                BulkTableActionKind::Delete => {
                    "RBAC denied: missing delete permission for resource"
                }
                BulkTableActionKind::Restart => "RBAC denied: missing workload write permission",
            });
        }
        None
    }

    /// Checks Read-Only & RBAC gating for a bulk table action across all selected clusters.
    #[must_use]
    pub fn bulk_action_gate_reason(&self, action: BulkTableActionKind) -> Option<&'static str> {
        if self.table_selected_keys.is_empty() {
            return Some("No rows selected");
        }
        for key in &self.table_selected_keys {
            if self.is_read_only(Some(&key.cluster_id)) {
                return Some("Blocked: Read-Only lock is enabled");
            }
            if let Some(reason) =
                self.rbac_denied_resource_reason(&key.cluster_id, action, &key.kind)
            {
                return Some(reason);
            }
            let perm = Self::rbac_perm_for_bulk_key(action, &key.kind);
            if let Some(reason) = self.action_gate_reason(Some(&key.cluster_id), perm, true) {
                return Some(reason);
            }
        }
        None
    }

    /// Opens the explicit `SafetyGuard` confirmation modal for a bulk Delete/Restart action.
    pub fn request_bulk_table_action(&mut self, action: BulkTableActionKind) -> Result<(), String> {
        if self.table_selected_keys.is_empty() {
            return Err("No resources selected".to_owned());
        }
        if action == BulkTableActionKind::Restart && !self.bulk_selection_all_restartable() {
            let msg =
                "Bulk restart is available only for Deployments, StatefulSets, and DaemonSets"
                    .to_owned();
            self.push_toast(GuiToastLevel::Warn, "Bulk Action", msg.clone());
            return Err(msg);
        }
        if let Some(reason) = self.bulk_action_gate_reason(action) {
            let msg = format!("Blocked: {reason}");
            self.push_toast(GuiToastLevel::Warn, "SafetyGuard", msg.clone());
            return Err(msg);
        }
        let keys = self.table_selected_keys.clone();
        let mut seen_prod: std::collections::BTreeSet<ClusterId> =
            std::collections::BTreeSet::new();
        let mut required_prod_confirmations: Vec<String> = Vec::new();
        for key in &keys {
            if self.is_production(Some(&key.cluster_id)) && seen_prod.insert(key.cluster_id.clone())
            {
                let display = self.cluster_display_name(&key.cluster_id);
                let name = if display.trim().is_empty() {
                    key.cluster_id.0.clone()
                } else {
                    display
                };
                if !required_prod_confirmations.contains(&name) {
                    required_prod_confirmations.push(name);
                }
            }
        }
        let is_production = !required_prod_confirmations.is_empty();
        let requires_typed_confirmation =
            is_production.then(|| required_prod_confirmations.join(", "));
        let kind_label = if keys.iter().all(|k| k.kind.kind == keys[0].kind.kind) {
            keys[0].kind.plural.clone()
        } else {
            "resources".to_owned()
        };
        self.bulk_table_modal = Some(BulkTableModalState {
            action,
            keys,
            kind_label,
            is_production,
            requires_typed_confirmation,
            required_prod_confirmations,
            typed_input: String::new(),
        });
        #[cfg(feature = "rune-ui")]
        {
            self.widgets.bulk_confirm_input_edit = rune::TextEdit::new("");
        }
        self.bump_revision();
        Ok(())
    }

    /// Validates and submits the open bulk confirmation modal, returning one `CoreCommand` per
    /// target resource only after every item passes `SafetyGuard`.
    pub fn submit_bulk_table_modal(&mut self) -> Result<Vec<CoreCommand>, String> {
        let Some(modal) = self.bulk_table_modal.clone() else {
            return Ok(Vec::new());
        };
        if !modal.can_confirm() {
            return Err("Confirmation text does not match the production cluster name".to_owned());
        }
        let mut out_cmds = Vec::with_capacity(modal.keys.len());
        for key in &modal.keys {
            if self.is_read_only(Some(&key.cluster_id)) {
                self.bulk_table_modal = None;
                let msg = format!(
                    "Blocked: Read-Only mode is active on `{}`",
                    self.cluster_display_name(&key.cluster_id)
                );
                self.push_toast(GuiToastLevel::Warn, "SafetyGuard", msg.clone());
                return Err(msg);
            }
            let is_prod = self.is_production(Some(&key.cluster_id));
            let cmd = match modal.action {
                BulkTableActionKind::Delete => CoreCommand::DeleteResource {
                    key: key.clone(),
                    force: false,
                    confirmation_name: is_prod.then(|| key.name.clone()),
                },
                BulkTableActionKind::Restart => CoreCommand::RolloutRestart { key: key.clone() },
            };
            let is_break_glass_unlocked = self.active_break_glass_for(&key.cluster_id).is_some();
            let aliases = self.accepted_cluster_name_aliases(&key.cluster_id);
            let alias_refs: Vec<&str> = aliases.iter().map(String::as_str).collect();
            if let Err(err) = SafetyGuard::check_command_with_unlock_flag_and_aliases(
                &cmd,
                &self.config,
                is_break_glass_unlocked,
                &alias_refs,
            ) {
                let msg = err.to_string();
                self.push_toast(GuiToastLevel::Error, "SafetyGuard", msg.clone());
                return Err(msg);
            }
            out_cmds.push(cmd);
        }

        for key in &modal.keys {
            self.pending_mutation_audit
                .push_back((key.cluster_id.clone(), key.name.clone()));
            while self.pending_mutation_audit.len() > 64 {
                self.pending_mutation_audit.pop_front();
            }
        }
        self.bulk_mutation_progress = Some(BulkMutationProgress {
            action: modal.action,
            total: out_cmds.len(),
            succeeded: 0,
            failed: 0,
            errors: Vec::new(),
        });
        self.clear_table_selection();
        self.bump_revision();
        Ok(out_cmds)
    }

    /// Records one completed/failed bulk mutation and emits a clear summary toast once all finish.
    fn record_bulk_mutation_outcome(&mut self, success: bool, err_msg: Option<&str>) {
        let Some(progress) = self.bulk_mutation_progress.as_mut() else {
            return;
        };
        if success {
            progress.succeeded = progress.succeeded.saturating_add(1);
        } else {
            progress.failed = progress.failed.saturating_add(1);
            if let Some(msg) = err_msg
                && progress.errors.len() < 3
            {
                progress.errors.push(msg.to_owned());
            }
        }
        if progress.succeeded + progress.failed >= progress.total {
            let Some(done) = self.bulk_mutation_progress.take() else {
                return;
            };
            let action_lbl = done.action.label();
            if done.failed == 0 {
                self.push_toast(
                    GuiToastLevel::Success,
                    format!("Bulk {action_lbl}"),
                    format!(
                        "{action_lbl} succeeded for {}/{} resources",
                        done.succeeded, done.total
                    ),
                );
            } else {
                let detail = if done.errors.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", done.errors.join("; "))
                };
                self.push_toast(
                    GuiToastLevel::Warn,
                    format!("Bulk {action_lbl} (partial)"),
                    format!(
                        "{} succeeded, {} failed out of {}{detail}",
                        done.succeeded, done.failed, done.total
                    ),
                );
            }
        }
    }

    /// Toggles multi-cluster merged table membership for `cluster_id`.
    pub fn toggle_multi_cluster_local(&mut self, cluster_id: ClusterId) {
        if let Some(pos) = self
            .selected_clusters
            .iter()
            .position(|id| id == &cluster_id)
        {
            if self.selected_clusters.len() > 1 {
                self.selected_clusters.remove(pos);
                if self.active_cluster.as_ref() == Some(&cluster_id) {
                    self.active_cluster = self.selected_clusters.first().cloned();
                }
            }
        } else {
            self.selected_clusters.push(cluster_id.clone());
            self.active_cluster = Some(cluster_id);
        }
        self.bump_revision();
    }

    pub fn set_namespace_scope(&mut self, scope: NamespaceScope) {
        if self.namespace_scope != scope {
            self.previous_namespace_scope = self.namespace_scope.clone();
            self.namespace_scope = scope;
            self.clear_table_selection();
            self.table_pinned_top = true;
            self.table_pending_scroll_top = true;
            self.table_scroll_y = 0.0;
            self.bump_revision();
        }
    }

    pub fn toggle_previous_namespace(&mut self) {
        std::mem::swap(
            &mut self.namespace_scope,
            &mut self.previous_namespace_scope,
        );
        self.bump_revision();
    }

    #[must_use]
    pub fn selected_single_namespace(&self) -> Option<String> {
        match &self.namespace_scope {
            NamespaceScope::Named(ns) => Some(ns.clone()),
            NamespaceScope::All | NamespaceScope::Multiple(_) => None,
        }
    }

    /// Returns `(namespace, namespaces)` formatted for `CoreCommand::WatchResourceKind` so both
    /// single-namespace (`Named`) and multi-namespace (`Multiple`) scopes watch ONLY the selected
    /// namespaces from the Kubernetes API instead of falling back to `Api::all`.
    #[must_use]
    pub fn selected_watch_namespaces(&self) -> (Option<String>, Vec<String>) {
        match &self.namespace_scope {
            NamespaceScope::All => (None, Vec::new()),
            NamespaceScope::Named(ns) => {
                let trimmed = ns.trim();
                if trimmed.is_empty() {
                    (None, Vec::new())
                } else {
                    (Some(trimmed.to_owned()), Vec::new())
                }
            }
            NamespaceScope::Multiple(list) => {
                let mut clean: Vec<String> = list
                    .iter()
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect();
                clean.sort();
                clean.dedup();
                match clean.len() {
                    0 => (None, Vec::new()),
                    1 => (Some(clean.remove(0)), Vec::new()),
                    _ => (None, clean),
                }
            }
        }
    }

    /// Returns searchable items for the active Command Palette or k9s `:` mode (`U-10`).
    ///
    /// Supports prefix filtering (`>` actions, `@` clusters & workspaces, `#` namespaces,
    /// `!` plugins), indexes plugins/workspaces/presets/snippets/recent resources & command
    /// history, and ranks matches using fuzzy match score + MRU boost.
    #[must_use]
    pub fn palette_items(&self) -> Arc<Vec<CommandPaletteItem>> {
        use crate::command_parser::{PaletteFilterScope, parse_palette_prefix};

        let cache_key = PaletteItemsCacheKey {
            state_revision: self.state_revision,
            palette_query: self.palette_query.clone(),
            plugin_count: self.plugin_defs.len(),
            saved_pf_count: self.saved_port_forwards.len(),
            promql_snippet_count: self.promql_snippets.len(),
            history_len: self.palette_history.k9s_history.len(),
            recent_len: self.palette_history.recent_inspected_keys.len(),
            mru_revision: self.palette_history.mru_revision,
            favorites_len: self.favorites.len(),
            tabs_len: self.workspace_tabs.len(),
        };
        if let Ok(guard) = self.query_cache.lock()
            && let Some((ref k, ref cached)) = guard.palette_items
            && *k == cache_key
        {
            return Arc::clone(cached);
        }

        let (scope, query) = parse_palette_prefix(&self.palette_query);
        let include_actions =
            matches!(scope, PaletteFilterScope::All | PaletteFilterScope::Actions);
        let include_clusters = matches!(
            scope,
            PaletteFilterScope::All | PaletteFilterScope::ClustersAndWorkspaces
        );
        let include_namespaces = matches!(
            scope,
            PaletteFilterScope::All | PaletteFilterScope::Namespaces
        );
        let include_plugins =
            matches!(scope, PaletteFilterScope::All | PaletteFilterScope::Plugins);
        let include_all_extras = scope == PaletteFilterScope::All;

        let mut items = Vec::new();

        // Recent `:command` history (surfaced first in `:mode` or when matching in All/Actions)
        if include_actions {
            for hist_cmd in self.palette_history.k9s_history.iter().take(8) {
                items.push(CommandPaletteItem {
                    id: format!("hist:{hist_cmd}"),
                    title: hist_cmd.clone(),
                    subtitle: "Recent k9s command (↑/↓ to cycle history)".to_owned(),
                    badge: "history".to_owned(),
                    shortcut: None,
                    action: GuiAction::ExecuteK9sCommand(hist_cmd.clone()),
                });
            }
        }

        // Standard k9s resource & view commands
        if include_actions {
            let builtins: &[(&str, &str, &str, &str, GuiAction)] = &[
                (
                    ":po",
                    "Pods",
                    "Core v1 Workloads · supports `:po [ns|-A|/regex|-l k=v]`",
                    "k9s",
                    GuiAction::ExecuteK9sCommand(":po".into()),
                ),
                (
                    ":deploy",
                    "Deployments",
                    "apps/v1 Workloads · supports `:deploy [ns|-A|/regex|-l k=v]`",
                    "k9s",
                    GuiAction::ExecuteK9sCommand(":deploy".into()),
                ),
                (
                    ":sts",
                    "StatefulSets",
                    "apps/v1 Workloads · supports `:sts [ns|-A|/regex]`",
                    "k9s",
                    GuiAction::ExecuteK9sCommand(":sts".into()),
                ),
                (
                    ":ds",
                    "DaemonSets",
                    "apps/v1 Workloads · supports `:ds [ns|-A|/regex]`",
                    "k9s",
                    GuiAction::ExecuteK9sCommand(":ds".into()),
                ),
                (
                    ":svc",
                    "Services",
                    "Networking & Endpoints · supports `:svc [ns|-A|/regex]`",
                    "k9s",
                    GuiAction::ExecuteK9sCommand(":svc".into()),
                ),
                (
                    ":ing",
                    "Ingresses",
                    "Ingress & Routing",
                    "k9s",
                    GuiAction::ExecuteK9sCommand(":ing".into()),
                ),
                (
                    ":cm",
                    "ConfigMaps",
                    "Configuration",
                    "k9s",
                    GuiAction::ExecuteK9sCommand(":cm".into()),
                ),
                (
                    ":sec",
                    "Secrets",
                    "Secrets (masked by default)",
                    "k9s",
                    GuiAction::ExecuteK9sCommand(":sec".into()),
                ),
                (
                    ":no",
                    "Nodes",
                    "Cluster Nodes · supports `:nodes [/regex|-l k=v]`",
                    "k9s",
                    GuiAction::ExecuteK9sCommand(":no".into()),
                ),
                (
                    ":ns",
                    "Namespaces",
                    "Namespace Scope · supports `:ns [name|-A|-]`",
                    "k9s",
                    GuiAction::ExecuteK9sCommand(":ns".into()),
                ),
                (
                    ":ev",
                    "Events",
                    "Cluster Events",
                    "k9s",
                    GuiAction::ExecuteK9sCommand(":ev".into()),
                ),
                (
                    ":pulse",
                    "Cluster Pulse",
                    "Control Plane & Triage Overview",
                    "view",
                    GuiAction::ExecuteK9sCommand(":pulse".into()),
                ),
                (
                    ":map",
                    "Topology Map",
                    "4-Layout Resource Relationship Graph",
                    "view",
                    GuiAction::ExecuteK9sCommand(":map".into()),
                ),
                (
                    ":xray",
                    "XRay Tree",
                    "OwnerReferences & Resource Hierarchy",
                    "view",
                    GuiAction::ExecuteK9sCommand(":xray".into()),
                ),
                (
                    ":helm",
                    "Helm & GitOps",
                    "Native Helm v3 Releases & Diffs",
                    "view",
                    GuiAction::ExecuteK9sCommand(":helm".into()),
                ),
                (
                    ":argo",
                    "Argo CD / GitOps",
                    "GitOps Sync & Health Overview",
                    "view",
                    GuiAction::ExecuteK9sCommand(":argo".into()),
                ),
                (
                    ":san",
                    "Cluster Sanitizer (Popeye)",
                    "Agentless Health Score & CLV Findings",
                    "view",
                    GuiAction::ExecuteK9sCommand(":san".into()),
                ),
                (
                    ":cap",
                    "Capacity Matrix",
                    "Unified Cluster -> Node -> Pod Capacity",
                    "view",
                    GuiAction::ExecuteK9sCommand(":cap".into()),
                ),
                (
                    ":rbac",
                    "RBAC Explorer",
                    "Subject Tree & Effective Permissions",
                    "view",
                    GuiAction::ExecuteK9sCommand(":rbac".into()),
                ),
                (
                    ":net",
                    "Reachability Matrix",
                    "Static NetworkPolicy Evaluator",
                    "view",
                    GuiAction::ExecuteK9sCommand(":net".into()),
                ),
                (
                    ":pf",
                    "Port Forwards",
                    "Port-Forward Manager · `:pf [ns/target remote[:local]]`",
                    "dock",
                    GuiAction::ExecuteK9sCommand(":pf".into()),
                ),
                (
                    ":errors",
                    "Error Logs (:errors)",
                    "Captured runtime errors, panics & sanitized bug reports",
                    "view",
                    GuiAction::ExecuteK9sCommand(":errors".into()),
                ),
                (
                    ":compare",
                    "Environment Compare Matrix",
                    "Dev/Staging/Prod Drift Matrix (Secret keys only)",
                    "view",
                    GuiAction::ExecuteK9sCommand(":compare".into()),
                ),
                (
                    ":rca",
                    "RCA Playbooks",
                    "100% Offline Deterministic Incident Diagnosis",
                    "view",
                    GuiAction::ExecuteK9sCommand(":rca".into()),
                ),
                (
                    ":kueue",
                    "Kueue & JobSet",
                    "AI/ML GPU Queues, Preemption & JobSets",
                    "view",
                    GuiAction::ExecuteK9sCommand(":kueue".into()),
                ),
                (
                    ":as",
                    "Impersonate Identity (View As)",
                    "Session-only RBAC Impersonation (Read-Only by default)",
                    "safety",
                    GuiAction::OpenImpersonationModal {
                        prefill_user: None,
                        prefill_groups: None,
                    },
                ),
                (
                    ":ro",
                    "Toggle Global Read-Only",
                    "SafetyGuard Mutation Lock",
                    "safety",
                    GuiAction::ToggleGlobalReadOnly,
                ),
            ];

            for (alias, title, sub, badge, action) in builtins {
                items.push(CommandPaletteItem {
                    id: format!("cmd:{alias}"),
                    title: format!("{alias}  {title}"),
                    subtitle: (*sub).to_owned(),
                    badge: (*badge).to_owned(),
                    shortcut: None,
                    action: action.clone(),
                });
            }
        }

        // Declarative User Plugins (`plugins.toml`, prefix `!`)
        if include_plugins {
            for plugin in &self.plugin_defs {
                let desc = if plugin.description.trim().is_empty() {
                    format!("Run plugin `{}` ({})", plugin.command, plugin.id)
                } else {
                    plugin.description.clone()
                };
                items.push(CommandPaletteItem {
                    id: format!("plugin:{}", plugin.id),
                    title: format!("Plugin: {}", plugin.name),
                    subtitle: desc,
                    badge: "plugin".to_owned(),
                    shortcut: plugin.shortcut.clone(),
                    action: GuiAction::RunPluginAction(plugin.id.clone()),
                });
            }
        }

        // Cluster switches & Saved Multi-Cluster Workspaces (prefix `@`)
        if include_clusters {
            for ws in &self.config.cluster_workspaces {
                items.push(CommandPaletteItem {
                    id: format!("workspace:{}", ws.id),
                    title: format!("Workspace: {}", ws.name),
                    subtitle: format!(
                        "{} clusters • {} default ns",
                        ws.cluster_ids.len(),
                        ws.default_namespaces.len()
                    ),
                    badge: "workspace".to_owned(),
                    shortcut: None,
                    action: GuiAction::SelectClusterWorkspace(Some(ws.id.clone())),
                });
            }

            for cid in &self.cluster_order {
                let name = self.cluster_display_name(cid);
                let conn_dot = self
                    .clusters
                    .get(cid)
                    .map(|c| match &c.entry.connection_state {
                        ClusterConnectionState::Connected => "● Connected",
                        ClusterConnectionState::Connecting => "◐ Connecting",
                        ClusterConnectionState::SignInNeeded(_) => "⚠ Sign-In Needed",
                        ClusterConnectionState::Error(_) => "✖ Error",
                        ClusterConnectionState::Disconnected => "○ Disconnected",
                    })
                    .unwrap_or("○ Disconnected");
                items.push(CommandPaletteItem {
                    id: format!("cluster:{}", cid.0),
                    title: format!("Switch Cluster: {name}"),
                    subtitle: format!("{conn_dot} • Context {}", cid.0),
                    badge: if self.is_production(Some(cid)) {
                        "PROD".to_owned()
                    } else {
                        "cluster".to_owned()
                    },
                    shortcut: None,
                    action: GuiAction::SelectCluster(cid.clone()),
                });
            }
        }

        // Active cluster namespaces (`F-02.3`, prefix `#`)
        if include_namespaces && let Some(cs) = self.active_cluster_state() {
            for ns in cs.namespaces.iter().take(64) {
                items.push(CommandPaletteItem {
                    id: format!("ns:{ns}"),
                    title: format!("Namespace: {ns}"),
                    subtitle: format!("Scope active table to namespace {ns}"),
                    badge: "namespace".to_owned(),
                    shortcut: None,
                    action: GuiAction::SelectNamespace(NamespaceScope::Named(ns.clone())),
                });
            }
        }

        // Saved Port-Forward Presets, PromQL Snippets, Recent Inspected Resources & Cached Objects
        if include_all_extras {
            for spec in &self.saved_port_forwards {
                let (target_label, remote_port) = match &spec.target {
                    PortForwardTarget::Pod { name, remote_port } => {
                        (format!("pod/{name}"), *remote_port)
                    }
                    PortForwardTarget::Service { name, service_port } => {
                        (format!("svc/{name}"), *service_port)
                    }
                };
                items.push(CommandPaletteItem {
                    id: format!(
                        "pf-preset:{}:{}:{}:{remote_port}",
                        spec.cluster_id.0, spec.namespace, target_label
                    ),
                    title: format!("Port-Forward Preset: {}/{target_label}", spec.namespace),
                    subtitle: format!(
                        "{}:{} → :{remote_port} ({})",
                        spec.local_host, spec.local_port, spec.cluster_id.0
                    ),
                    badge: "pf-preset".to_owned(),
                    shortcut: None,
                    action: GuiAction::LaunchSavedPortForward(spec.clone()),
                });
            }

            for snip in &self.promql_snippets {
                items.push(CommandPaletteItem {
                    id: format!("promql:{}", snip.id),
                    title: format!("PromQL: {}", snip.name),
                    subtitle: snip.query.clone(),
                    badge: "promql".to_owned(),
                    shortcut: None,
                    action: GuiAction::ApplyPromQlSnippet(snip.query.clone()),
                });
            }

            for recent_key in &self.palette_history.recent_inspected_keys {
                let ns_label = recent_key.namespace.as_deref().unwrap_or("cluster");
                items.push(CommandPaletteItem {
                    id: format!("recent:{}:{}", recent_key.cluster_id.0, recent_key.uid.0),
                    title: format!("Recent: {}/{}", recent_key.kind.kind, recent_key.name),
                    subtitle: format!("{} • ns: {ns_label}", recent_key.cluster_id.0),
                    badge: "recent".to_owned(),
                    shortcut: None,
                    action: GuiAction::OpenInspector {
                        key: recent_key.clone(),
                        tab: InspectorTab::Overview,
                    },
                });
            }

            // Live cached resources across ALL connected clusters (`T4-59`)
            for (cid, cs) in &self.clusters {
                let is_active = self.active_cluster.as_ref() == Some(cid);
                let is_connected =
                    matches!(cs.entry.connection_state, ClusterConnectionState::Connected);
                if !is_active && !is_connected {
                    continue;
                }
                let cname = self.cluster_display_name(cid);
                for records in cs.resources_by_kind.values() {
                    for rec in records.iter().take(128) {
                        let ns_label = rec.key.namespace.as_deref().unwrap_or("cluster");
                        items.push(CommandPaletteItem {
                            id: format!("res:{}:{}", cid.0, rec.key.uid.0),
                            title: format!("{}/{}", rec.key.kind.kind, rec.key.name),
                            subtitle: format!(
                                "{cname} • ns: {ns_label} • {}",
                                effective_status_label(rec)
                            ),
                            badge: rec.key.kind.kind.clone(),
                            shortcut: None,
                            action: GuiAction::OpenInspector {
                                key: rec.key.clone(),
                                tab: InspectorTab::Overview,
                            },
                        });
                    }
                }
            }

            // ★ Favorites watchlist entries in Command Palette (`FL-05`)
            for fav in &self.favorites {
                let fav_key = fav.to_object_key();
                let ns_label = fav.namespace.as_deref().unwrap_or("cluster");
                let cname = self.cluster_display_name(&fav.cluster_id);
                items.push(CommandPaletteItem {
                    id: format!(
                        "fav:{}:{}:{}:{}",
                        fav.cluster_id.0, fav.kind, ns_label, fav.name
                    ),
                    title: format!("★ {}/{}", fav.kind, fav.name),
                    subtitle: format!("Favorite • {cname} • ns: {ns_label}"),
                    badge: "★".to_owned(),
                    shortcut: None,
                    action: GuiAction::OpenInspector {
                        key: fav_key,
                        tab: InspectorTab::Overview,
                    },
                });
            }

            // Open workspace tabs
            for tab in &self.workspace_tabs {
                items.push(CommandPaletteItem {
                    id: format!("tab:{}", tab.id),
                    title: format!("Tab: {}", tab.title),
                    subtitle: format!("Switch to open workspace tab ({:?})", tab.view),
                    badge: "tab".to_owned(),
                    shortcut: None,
                    action: GuiAction::SelectWorkspaceTab(tab.id.clone()),
                });
            }
        }

        // Quick UI actions
        if include_actions {
            items.push(CommandPaletteItem {
                id: "act:error_logs".to_owned(),
                title: "Error Logs (:errors)".to_owned(),
                subtitle: "Inspect runtime errors, warnings, panics & sanitized reports".to_owned(),
                badge: "diag".to_owned(),
                shortcut: None,
                action: GuiAction::SetActiveView(ActiveView::ErrorLogs),
            });
            items.push(CommandPaletteItem {
                id: "act:export_diagnostics".to_owned(),
                title: "Export Sanitized Diagnostic Bundle".to_owned(),
                subtitle: "Save redacted Markdown diagnostic report to state reports/".to_owned(),
                badge: "diag".to_owned(),
                shortcut: None,
                action: GuiAction::ExportDiagnosticReport(DiagnosticExportFormat::Markdown),
            });
            items.push(CommandPaletteItem {
                id: "act:open_clustivo_log".to_owned(),
                title: "Open clustivo.log".to_owned(),
                subtitle: "Open rotating application diagnostic log in default system viewer"
                    .to_owned(),
                badge: "diag".to_owned(),
                shortcut: None,
                action: GuiAction::OpenAppLogFile,
            });
            items.push(CommandPaletteItem {
                id: "act:catalog".to_owned(),
                title: ":catalog  Cluster Catalog & App Projects".to_owned(),
                subtitle: "Folders, Exec/TLS/Local-Dev badges, Application Projects".to_owned(),
                badge: "view".to_owned(),
                shortcut: None,
                action: GuiAction::SetActiveView(ActiveView::Catalog),
            });
            items.push(CommandPaletteItem {
                id: "act:fleet".to_owned(),
                title: ":fleet  Multi-Cluster Fleet Overview".to_owned(),
                subtitle: "Health cards across all configured clusters".to_owned(),
                badge: "view".to_owned(),
                shortcut: None,
                action: GuiAction::SetActiveView(ActiveView::Fleet),
            });
            items.push(CommandPaletteItem {
                id: "act:all".to_owned(),
                title: ":all  Sweep All Resources (ketall)".to_owned(),
                subtitle: "Exhaustive cross-kind discovery sweep with time filter".to_owned(),
                badge: "k9s".to_owned(),
                shortcut: None,
                action: GuiAction::ExecuteK9sCommand(":all".into()),
            });
            items.push(CommandPaletteItem {
                id: "act:updates".to_owned(),
                title: "Check for Software Updates".to_owned(),
                subtitle: "F-17 Fail-Closed Auto-Updater (Minisign + SHA-256)".to_owned(),
                badge: "update".to_owned(),
                shortcut: None,
                action: GuiAction::OpenUpdateModal,
            });
            items.push(CommandPaletteItem {
                id: "act:global-search".to_owned(),
                title: "Cross-Cluster Global Search (:find)".to_owned(),
                subtitle: "Search pods, images, labels across all connected clusters".to_owned(),
                badge: "search".to_owned(),
                shortcut: Some("Ctrl+Shift+F".to_owned()),
                action: GuiAction::OpenGlobalSearch,
            });
            items.push(CommandPaletteItem {
                id: "act:new-manifest".to_owned(),
                title: "+ New Manifest (Blank YAML & Templates)".to_owned(),
                subtitle: "Start a fresh YAML manifest or pick from 36 built-in templates"
                    .to_owned(),
                badge: "yaml".to_owned(),
                shortcut: None,
                action: GuiAction::OpenNewManifestLauncher,
            });
            items.push(CommandPaletteItem {
                id: "act:error-zoom".to_owned(),
                title: "Toggle Error Zoom".to_owned(),
                subtitle: "Hide Healthy resources and focus degraded items".to_owned(),
                badge: "filter".to_owned(),
                shortcut: Some("Ctrl+Shift+Z / Alt+Z".to_owned()),
                action: GuiAction::ToggleErrorZoom,
            });
            items.push(CommandPaletteItem {
                id: "act:updates".to_owned(),
                title: "Open Updates & About".to_owned(),
                subtitle: "Check for new versions, release notes, schedule, and system info"
                    .to_owned(),
                badge: "view".to_owned(),
                shortcut: None,
                action: GuiAction::EnterGlobalScope(ActiveView::Updates),
            });
            items.push(CommandPaletteItem {
                id: "act:check-updates".to_owned(),
                title: "Check for Updates".to_owned(),
                subtitle: "Query releases now for a newer version of Clustivo".to_owned(),
                badge: "update".to_owned(),
                shortcut: None,
                action: GuiAction::CheckForUpdates { force: true },
            });
            items.push(CommandPaletteItem {
                id: "act:settings".to_owned(),
                title: "Open Settings".to_owned(),
                subtitle: "Themes, EN/VI Language, Font Scale, SafetyGuard".to_owned(),
                badge: "view".to_owned(),
                shortcut: None,
                action: GuiAction::SetActiveView(ActiveView::Settings),
            });
            items.push(CommandPaletteItem {
                id: "act:quit-all-stop-daemon".to_owned(),
                title: clustivo_i18n::tr(self.config.language, "daemon.btn.quit_all_stop")
                    .to_owned(),
                subtitle: "Stop background user-space daemon and exit Clustivo".to_owned(),
                badge: "daemon".to_owned(),
                shortcut: None,
                action: GuiAction::QuitAllAndStopDaemon,
            });
            items.push(CommandPaletteItem {
                id: "act:shortcuts".to_owned(),
                title: "Keyboard Shortcuts Cheat Sheet".to_owned(),
                subtitle: "View all k9s and IDE keybindings".to_owned(),
                badge: "help".to_owned(),
                shortcut: Some("?".to_owned()),
                action: GuiAction::ToggleShortcutsHelp,
            });
        }

        let result = if query.is_empty() {
            if !self.palette_history.mru_palette_ids.is_empty() {
                let mut ranked: Vec<(i32, usize, CommandPaletteItem)> = items
                    .into_iter()
                    .enumerate()
                    .map(|(idx, item)| (self.palette_history.mru_boost(&item.id), idx, item))
                    .collect();
                ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
                ranked.into_iter().map(|(_, _, item)| item).collect()
            } else {
                items
            }
        } else {
            let mut scored: Vec<(i32, usize, CommandPaletteItem)> = items
                .into_iter()
                .enumerate()
                .filter_map(|(idx, item)| {
                    let best = fuzzy_match_score(&item.title, &query)
                        .map(|s| s + 20)
                        .into_iter()
                        .chain(fuzzy_match_score(&item.subtitle, &query))
                        .chain(fuzzy_match_score(&item.badge, &query))
                        .max()?;
                    let boosted = best + self.palette_history.mru_boost(&item.id);
                    Some((boosted, idx, item))
                })
                .collect();
            scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            scored.into_iter().map(|(_, _, item)| item).collect()
        };
        let result_arc = Arc::new(result);
        if let Ok(mut guard) = self.query_cache.lock() {
            guard.palette_items = Some((cache_key, Arc::clone(&result_arc)));
        }
        result_arc
    }

    fn prune_toast_heights(&mut self) {
        #[cfg(feature = "rune-ui")]
        {
            self.widgets
                .toast_heights
                .retain(|id, _| self.toasts.iter().any(|t| t.id == *id));
        }
    }

    pub fn push_toast(
        &mut self,
        level: GuiToastLevel,
        source: impl Into<String>,
        message: impl Into<String>,
    ) {
        let id = self.next_toast_id;
        self.next_toast_id = self.next_toast_id.wrapping_add(1);
        let msg = message.into();
        let src = source.into();
        self.toasts.push(GuiToast {
            id,
            level,
            source: src,
            message: msg,
            created_at_ms: now_epoch_ms(),
            created_at: Instant::now(),
            ttl_ms: DEFAULT_TOAST_TTL_MS,
        });
        if self.toasts.len() > 6 {
            let overflow = self.toasts.len() - 6;
            self.toasts.drain(..overflow);
            self.prune_toast_heights();
        }
        self.bump_revision();
    }

    pub fn dismiss_toast(&mut self, id: u64) {
        let before = self.toasts.len();
        self.toasts.retain(|t| t.id != id);
        if self.toasts.len() != before {
            self.prune_toast_heights();
            self.bump_revision();
        }
    }

    pub fn prune_expired_toasts(&mut self, now_ms: i64) -> bool {
        let before = self.toasts.len();
        self.toasts
            .retain(|t| now_ms.saturating_sub(t.created_at_ms) < t.ttl_ms as i64);
        let changed = self.toasts.len() != before;
        if changed {
            self.prune_toast_heights();
            self.bump_revision();
        }
        changed
    }

    /// Prunes expired toasts using monotonic [`Instant`] clocks so NTP wall-clock jumps never
    /// stall toast dismissal (`CONC-20`).
    pub fn prune_expired_toasts_monotonic(&mut self, now: Instant) -> bool {
        let before = self.toasts.len();
        self.toasts.retain(|t| {
            now.saturating_duration_since(t.created_at) < Duration::from_millis(t.ttl_ms)
        });
        let changed = self.toasts.len() != before;
        if changed {
            self.prune_toast_heights();
            self.bump_revision();
        }
        changed
    }

    pub fn record_audit(
        &mut self,
        cluster_id: &ClusterId,
        action: &str,
        target: &str,
        summary: &str,
        ok: bool,
    ) {
        self.audit_log.push_front(AuditEntry {
            timestamp_epoch_ms: now_epoch_ms(),
            cluster_id: cluster_id.clone(),
            action: action.to_owned(),
            target: target.to_owned(),
            summary: summary.to_owned(),
            ok,
        });
        if self.audit_log.len() > 200 {
            self.audit_log.pop_back();
        }
        self.bump_revision();
    }

    /// Applies an Inspector EgoMap topology result without clobbering the main cluster topology (`GUI-07`).
    pub fn apply_ego_map_ready(&mut self, graph: TopologyGraph) -> bool {
        let matches_inspector = self.inspector.open
            && self
                .inspector
                .key
                .as_ref()
                .is_some_and(|k| k.cluster_id == graph.cluster_id);
        self.pending_ego_map_key = None;
        if matches_inspector {
            self.inspector.ego_graph = Some(graph);
            self.bump_revision();
            true
        } else {
            false
        }
    }

    /// Appends a message to `ai_messages` while enforcing [`MAX_AI_MESSAGES`],
    /// [`MAX_AI_MESSAGE_BYTES`], and [`MAX_AI_TOTAL_BYTES`] (`GUI-09`).
    pub fn push_ai_message(&mut self, role: impl Into<String>, text: impl Into<String>) {
        let mut body = text.into();
        if body.len() > MAX_AI_MESSAGE_BYTES {
            let mut cut = MAX_AI_MESSAGE_BYTES;
            while cut > 0 && !body.is_char_boundary(cut) {
                cut -= 1;
            }
            body.truncate(cut);
            body.push_str("\n…[truncated at 512 KiB]");
        }
        self.ai_messages.push((role.into(), body));
        self.prune_ai_messages_budget();
    }

    fn prune_ai_messages_budget(&mut self) {
        if self.ai_messages.len() > MAX_AI_MESSAGES {
            let overflow = self.ai_messages.len() - MAX_AI_MESSAGES;
            self.ai_messages.drain(..overflow);
        }
        let mut total_bytes: usize = self
            .ai_messages
            .iter()
            .map(|(r, b)| r.len() + b.len())
            .sum();
        let mut drop_count = 0usize;
        while total_bytes > MAX_AI_TOTAL_BYTES && drop_count + 1 < self.ai_messages.len() {
            total_bytes = total_bytes.saturating_sub(
                self.ai_messages[drop_count].0.len() + self.ai_messages[drop_count].1.len(),
            );
            drop_count += 1;
        }
        if drop_count > 0 {
            self.ai_messages.drain(..drop_count);
        }
    }

    /// Enforces [`MAX_STOPPED_PORT_FORWARDS`] by evicting oldest Stopped/Error tunnels (`GUI-09`).
    fn prune_stopped_port_forwards(&mut self) {
        let mut stopped: Vec<(i64, PortForwardId)> = self
            .port_forwards
            .iter()
            .filter(|(_, st)| {
                matches!(
                    st.state,
                    PortForwardState::Stopped | PortForwardState::Error(_)
                )
            })
            .map(|(id, st)| (st.started_at_epoch_ms, id.clone()))
            .collect();
        if stopped.len() > MAX_STOPPED_PORT_FORWARDS {
            stopped.sort_by_key(|(ts, _)| *ts);
            let remove_count = stopped.len() - MAX_STOPPED_PORT_FORWARDS;
            for (_, id) in stopped.into_iter().take(remove_count) {
                self.port_forwards.remove(&id);
            }
        }
    }

    /// Returns cached grouped/sorted sidebar resource kinds, avoiding per-frame allocations & sorts.
    #[cfg(feature = "rune-ui")]
    pub(crate) fn cached_sidebar_kinds(
        &self,
        cluster_id: Option<&ClusterId>,
        kinds: &[ResourceKindRef],
        query: &str,
        is_dev_persona: bool,
        lang: Language,
        build: impl FnOnce() -> SidebarKindsSnapshot,
    ) -> std::sync::Arc<SidebarKindsSnapshot> {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        for rk in kinds {
            rk.group.hash(&mut h);
            rk.version.hash(&mut h);
            rk.kind.hash(&mut h);
            rk.category.hash(&mut h);
        }
        let key = SidebarKindsCacheKey {
            cluster_id: cluster_id.cloned(),
            kinds_len: kinds.len(),
            kinds_hash: h.finish(),
            query: query.to_owned(),
            is_dev_persona,
            lang,
        };
        if let Ok(guard) = self.query_cache.lock()
            && let Some((ref cached_key, ref snap)) = guard.sidebar_kinds
            && *cached_key == key
        {
            return std::sync::Arc::clone(snap);
        }
        let snap = std::sync::Arc::new(build());
        if let Ok(mut guard) = self.query_cache.lock() {
            guard.sidebar_kinds = Some((key, std::sync::Arc::clone(&snap)));
        }
        snap
    }

    /// Invalidates the cached `widgets.yaml_diff` hash after any direct write to `yaml_diff`.
    #[cfg(feature = "rune-ui")]
    pub fn invalidate_yaml_diff_cache(&self) {
        if let Ok(mut guard) = self.query_cache.lock() {
            guard.yaml_diff_hash = None;
        }
    }

    /// Updates `widgets.yaml_diff` only when `(label, left, right)` content hash changed.
    #[cfg(feature = "rune-ui")]
    pub(crate) fn set_yaml_diff_cached(
        &mut self,
        label: impl Into<String>,
        left: &str,
        right: &str,
    ) {
        let label = label.into();
        let hash = diff_content_hash(&label, left, right);
        if let Ok(guard) = self.query_cache.lock()
            && guard.yaml_diff_hash == Some(hash)
        {
            return;
        }
        let file_diff = rune_kit::diff::FileDiff::from_texts(label, left, right);
        self.widgets.yaml_diff.set_files(vec![file_diff]);
        if let Ok(mut guard) = self.query_cache.lock() {
            guard.yaml_diff_hash = Some(hash);
        }
    }

    /// Updates `widgets.helm_diff_state` only when `(label, left, right)` content hash changed.
    #[cfg(feature = "rune-ui")]
    pub(crate) fn set_helm_diff_cached(
        &mut self,
        label: impl Into<String>,
        left: &str,
        right: &str,
    ) {
        let label = label.into();
        let hash = diff_content_hash(&label, left, right);
        if let Ok(guard) = self.query_cache.lock()
            && guard.helm_diff_hash == Some(hash)
        {
            return;
        }
        let file_diff = rune_kit::diff::FileDiff::from_texts(label, left, right);
        self.widgets.helm_diff_state.set_files(vec![file_diff]);
        if let Ok(mut guard) = self.query_cache.lock() {
            guard.helm_diff_hash = Some(hash);
        }
    }

    /// Applies a single [`CoreEvent`] streamed from `CoreBackend` into UI state.
    /// Returns `true` if visible state changed.
    pub fn apply_core_event(&mut self, event: CoreEvent) -> bool {
        self.apply_core_event_inner(event, None)
    }

    /// Applies a single [`CoreEvent`] while optionally deferring `apply_metrics_to_cluster_resources`
    /// so a batch flush executes it at most once per dirty cluster.
    #[cfg(feature = "rune-ui")]
    pub(crate) fn apply_core_event_deferred_metrics(
        &mut self,
        event: CoreEvent,
        metrics_dirty_clusters: &mut HashSet<ClusterId>,
    ) -> bool {
        self.apply_core_event_inner(event, Some(metrics_dirty_clusters))
    }

    fn apply_core_event_inner(
        &mut self,
        event: CoreEvent,
        metrics_dirty_clusters: Option<&mut HashSet<ClusterId>>,
    ) -> bool {
        match event {
            CoreEvent::CatalogUpdated(entries) => {
                let current_ctx = entries
                    .iter()
                    .find(|e| e.is_current_context)
                    .map(|e| e.cluster_id.clone());
                let valid_ids: HashSet<ClusterId> =
                    entries.iter().map(|e| e.cluster_id.clone()).collect();
                self.cluster_order = entries.iter().map(|e| e.cluster_id.clone()).collect();
                self.clusters.retain(|cid, _| valid_ids.contains(cid));
                self.selected_clusters.retain(|cid| valid_ids.contains(cid));
                if self
                    .active_cluster
                    .as_ref()
                    .is_some_and(|cid| !valid_ids.contains(cid))
                {
                    self.active_cluster = None;
                }
                for entry in entries {
                    let cid = entry.cluster_id.clone();
                    let is_connected =
                        matches!(entry.connection_state, ClusterConnectionState::Connected);
                    let cs = self.clusters.entry(cid.clone()).or_default();
                    cs.entry = entry;
                    if is_connected
                        && self.daemon_status.running
                        && cs.resources_by_kind.is_empty()
                        && !self.warm_daemon_hydrate_queue.contains(&cid)
                    {
                        self.warm_daemon_hydrate_queue.push(cid);
                    }
                }
                if self.active_cluster.is_none() {
                    let preferred = current_ctx
                        .or_else(|| {
                            self.config
                                .hotbar_cluster_ids
                                .iter()
                                .find(|id| self.clusters.contains_key(*id))
                                .cloned()
                        })
                        .or_else(|| self.cluster_order.first().cloned());
                    if let Some(first) = preferred {
                        self.active_cluster = Some(first.clone());
                        self.selected_clusters = vec![first];
                    }
                } else if self.selected_clusters.is_empty()
                    && let Some(active) = self.active_cluster.clone()
                {
                    self.selected_clusters.push(active);
                }
                self.impersonation_by_cluster
                    .retain(|cid, _| !Self::is_replay_cluster_id(cid));
                self.sync_active_replay_summary();
            }
            CoreEvent::ClusterStateChanged {
                cluster_id,
                state,
                version,
            } => {
                let is_connected = matches!(state, ClusterConnectionState::Connected);
                let cs = self.clusters.entry(cluster_id.clone()).or_default();
                cs.entry.cluster_id = cluster_id.clone();
                cs.entry.connection_state = state.clone();
                if let Some(v) = version {
                    cs.entry.server_version = Some(v);
                }
                if matches!(state, ClusterConnectionState::Disconnected) {
                    cs.clear_heavy_caches();
                    self.impersonation_by_cluster.remove(&cluster_id);
                    self.pod_cert_requests_by_cluster.remove(&cluster_id);
                    self.kueue_report_by_cluster.remove(&cluster_id);
                    if let Ok(mut guard) = self.query_cache.lock() {
                        if let Some((ref k, _, _)) = guard.filtered_resources
                            && k.cluster_revisions
                                .iter()
                                .any(|(cid, _)| cid == &cluster_id)
                        {
                            guard.filtered_resources = None;
                        }
                        #[cfg(feature = "rune-ui")]
                        if let Some((ref k, _)) = guard.sidebar_kinds
                            && k.cluster_id.as_ref() == Some(&cluster_id)
                        {
                            guard.sidebar_kinds = None;
                        }
                        guard.palette_items = None;
                    }
                    if self
                        .inspector
                        .key
                        .as_ref()
                        .is_some_and(|k| k.cluster_id == cluster_id)
                    {
                        self.inspector.zeroize_sensitive();
                        self.inspector.open = false;
                        self.inspector.key = None;
                        self.inspector.yaml.clear();
                        self.inspector.yaml.shrink_to_fit();
                        self.inspector.yaml_draft.clear();
                        self.inspector.yaml_draft.shrink_to_fit();
                        self.inspector.raw_json = None;
                        self.inspector.ego_graph = None;
                        self.inspector.triage = None;
                        self.inspector.used_by.clear();
                        self.inspector.used_by.shrink_to_fit();
                        #[cfg(feature = "rune-ui")]
                        self.widgets.inspector_pane.set_open(false);
                    }
                    if self.active_cluster.as_ref() == Some(&cluster_id) {
                        self.clear_cluster_scoped_diagnostics();
                    }
                } else if is_connected
                    && self.daemon_status.running
                    && cs.resources_by_kind.is_empty()
                    && !self.warm_daemon_hydrate_queue.contains(&cluster_id)
                {
                    self.warm_daemon_hydrate_queue.push(cluster_id.clone());
                }
                if let ClusterConnectionState::SignInNeeded(reason) = state {
                    self.push_toast(
                        GuiToastLevel::Warn,
                        self.cluster_display_name(&cluster_id),
                        format!("Sign-in needed: {reason}"),
                    );
                }
            }
            CoreEvent::NamespacesUpdated {
                cluster_id,
                namespaces,
            } => {
                let cs = self.clusters.entry(cluster_id).or_default();
                cs.namespaces = namespaces;
            }
            CoreEvent::DiscoveredKindsUpdated { cluster_id, kinds } => {
                let cs = self.clusters.entry(cluster_id).or_default();
                cs.discovered_kinds = kinds;
            }
            CoreEvent::ControlPlaneUpdated { cluster_id, health } => {
                let cs = self.clusters.entry(cluster_id).or_default();
                cs.control_plane = Some(health);
            }
            CoreEvent::RbacPermissionsUpdated {
                cluster_id,
                summary,
            } => {
                let cs = self.clusters.entry(cluster_id).or_default();
                cs.rbac_summary = Some(summary);
            }
            CoreEvent::ResourceBatch {
                cluster_id,
                kind,
                is_reset,
                upserts,
                deletes,
            } => {
                let canonical = kind.canonical_key();
                let is_event_kind = kind.kind == "Event";
                let pause_event_table = is_event_kind && self.events_stream_paused && !is_reset;
                let cs = self.clusters.entry(cluster_id.clone()).or_default();
                if !pause_event_table {
                    cs.resources_revision = cs.resources_revision.wrapping_add(1).max(1);
                    if !is_event_kind {
                        cs.non_event_resources_revision =
                            cs.non_event_resources_revision.wrapping_add(1).max(1);
                    }
                }
                let bucket = cs.resources_by_kind.entry(canonical.clone()).or_default();
                let idx_map = cs.resource_uid_index.entry(canonical).or_default();

                // Resync UID index defensively if records were seeded directly without batches.
                if !pause_event_table && idx_map.len() != bucket.len() {
                    idx_map.clear();
                    idx_map.reserve(bucket.len());
                    for (pos, rec) in bucket.iter().enumerate() {
                        idx_map.insert(rec.key.uid.clone(), pos);
                    }
                }

                let make_timeline_entry = |r: &ResourceRecord| ChangeTimelineEntry {
                    id: r.key.uid.0.clone(),
                    cluster_id: cluster_id.clone(),
                    namespace: r.key.namespace.clone(),
                    target_uid: Some(r.key.uid.clone()),
                    target_name: r.key.name.clone(),
                    kind: ChangeTimelineKind::KubernetesEvent,
                    timestamp_epoch_ms: r.created_at_epoch_ms,
                    summary: r
                        .extra_columns
                        .get("message")
                        .cloned()
                        .unwrap_or_else(|| r.status_phase.clone()),
                    detail: r.extra_columns.get("reason").cloned(),
                    health: r.health,
                };

                if is_reset {
                    bucket.clear();
                    idx_map.clear();
                    bucket.reserve(upserts.len());
                    idx_map.reserve(upserts.len());
                    for rec in upserts {
                        if let Some(&pos) = idx_map.get(&rec.key.uid) {
                            bucket[pos] = rec;
                        } else {
                            let pos = bucket.len();
                            idx_map.insert(rec.key.uid.clone(), pos);
                            bucket.push(rec);
                        }
                    }
                    if is_event_kind {
                        cs.timeline_entries.clear();
                        cs.timeline_uid_index.clear();
                        let skip = bucket.len().saturating_sub(MAX_TIMELINE_ENTRIES);
                        cs.timeline_entries
                            .reserve(bucket.len().saturating_sub(skip));
                        cs.timeline_uid_index
                            .reserve(bucket.len().saturating_sub(skip));
                        for r in bucket.iter().skip(skip) {
                            let pos = cs.timeline_entries.len();
                            cs.timeline_uid_index.insert(r.key.uid.0.clone(), pos);
                            cs.timeline_entries.push(make_timeline_entry(r));
                        }
                    }
                } else {
                    if is_event_kind && cs.timeline_uid_index.len() != cs.timeline_entries.len() {
                        cs.timeline_uid_index.clear();
                        cs.timeline_uid_index.reserve(cs.timeline_entries.len());
                        for (pos, entry) in cs.timeline_entries.iter().enumerate() {
                            cs.timeline_uid_index.insert(entry.id.clone(), pos);
                        }
                    }
                    for del_uid in &deletes {
                        if !pause_event_table && let Some(pos) = idx_map.remove(del_uid) {
                            bucket.swap_remove(pos);
                            if pos < bucket.len() {
                                idx_map.insert(bucket[pos].key.uid.clone(), pos);
                            }
                        }
                        if is_event_kind && let Some(pos) = cs.timeline_uid_index.remove(&del_uid.0)
                        {
                            cs.timeline_entries.swap_remove(pos);
                            if pos < cs.timeline_entries.len() {
                                cs.timeline_uid_index
                                    .insert(cs.timeline_entries[pos].id.clone(), pos);
                            }
                        }
                    }
                    for rec in upserts {
                        if is_event_kind {
                            let entry = make_timeline_entry(&rec);
                            if let Some(&pos) = cs.timeline_uid_index.get(&entry.id) {
                                cs.timeline_entries[pos] = entry;
                            } else {
                                let pos = cs.timeline_entries.len();
                                cs.timeline_uid_index.insert(entry.id.clone(), pos);
                                cs.timeline_entries.push(entry);
                            }
                        }
                        if !pause_event_table {
                            if let Some(&pos) = idx_map.get(&rec.key.uid) {
                                bucket[pos] = rec;
                            } else {
                                let pos = bucket.len();
                                idx_map.insert(rec.key.uid.clone(), pos);
                                bucket.push(rec);
                            }
                        }
                    }
                    if is_event_kind
                        && cs.timeline_entries.len()
                            > MAX_TIMELINE_ENTRIES + TIMELINE_EVICT_HYSTERESIS
                    {
                        cs.trim_timeline_entries();
                    }
                }
                if pause_event_table {
                    return self.active_view == ActiveView::Timeline;
                }
                if kind.kind == "Pod" || kind.kind == "Node" {
                    if let Some(dirty) = metrics_dirty_clusters {
                        dirty.insert(cluster_id.clone());
                    } else {
                        Self::apply_metrics_to_cluster_resources(cs);
                    }
                }
                if self.active_view == ActiveView::Workloads
                    && kind.canonical_key() == self.active_kind.canonical_key()
                {
                    if self.table_pinned_top {
                        self.table_pending_scroll_top = true;
                    }
                    if is_reset && !self.table_selected_keys.is_empty() {
                        let kind_key = kind.canonical_key();
                        if let Some(valid_uids) = cs.resource_uid_index.get(&kind_key) {
                            self.table_selected_keys.retain(|sel| {
                                sel.cluster_id != cluster_id
                                    || sel.kind.canonical_key() != kind_key
                                    || valid_uids.contains_key(&sel.uid)
                            });
                        }
                    }
                    if !deletes.is_empty() && !self.table_selected_keys.is_empty() {
                        if deletes.len() > 8 && self.table_selected_keys.len() > 8 {
                            let del_set: HashSet<&ResourceUid> = deletes.iter().collect();
                            self.table_selected_keys.retain(|sel| {
                                sel.cluster_id != cluster_id || !del_set.contains(&sel.uid)
                            });
                        } else {
                            self.table_selected_keys.retain(|sel| {
                                sel.cluster_id != cluster_id || !deletes.contains(&sel.uid)
                            });
                        }
                    }
                }
            }
            CoreEvent::ResourceFullLoaded {
                key,
                yaml,
                triage,
                used_by,
                raw_json,
            } => {
                let key = *key;
                let triage = triage.map(|t| *t);
                let is_current = self.inspector.key.as_ref() == Some(&key);
                if self.inspector.open && is_current {
                    self.inspector.key = Some(key);
                    self.inspector.yaml = yaml.clone();
                    if let Some(cm) = &mut self.inspector.conflict_merge {
                        cm.latest_live_yaml = yaml.clone();
                        let left_live = cm.latest_live_yaml.clone();
                        let right_mine = cm.user_edited_yaml.clone();
                        self.inspector.diff_title = "3-Way Conflict Merge (409)".to_owned();
                        self.inspector.diff_left_label = "Latest Live".to_owned();
                        self.inspector.diff_right_label = "Your Edited Draft".to_owned();
                        self.inspector.diff_left = left_live.clone();
                        self.inspector.diff_right = right_mine.clone();
                        #[cfg(feature = "rune-ui")]
                        self.set_yaml_diff_cached(
                            "409-conflict-merge.yaml",
                            &left_live,
                            &right_mine,
                        );
                    } else if !self.inspector.yaml_editing {
                        self.inspector.yaml_draft = yaml;
                        #[cfg(feature = "rune-ui")]
                        {
                            self.widgets.yaml_editor_edit =
                                rune::TextEdit::new(self.inspector.yaml_draft.clone());
                        }
                    }
                    self.inspector.triage = triage;
                    self.inspector.used_by = used_by;
                    self.inspector.raw_json = Some(raw_json);
                    self.sync_form_from_inspector_yaml();
                }
            }
            CoreEvent::SecretRevealed {
                key,
                decoded_keys,
                raw_base64,
                binary_keys,
            } => {
                let key = *key;
                if self.inspector.key.as_ref() == Some(&key) {
                    let binary_set: BTreeSet<String> = binary_keys.into_iter().collect();
                    let mut all_keys: BTreeSet<String> = decoded_keys.keys().cloned().collect();
                    all_keys.extend(raw_base64.keys().cloned());
                    self.inspector.secret_rows = all_keys
                        .into_iter()
                        .map(|k| {
                            let is_binary = binary_set.contains(&k);
                            let raw_b64 = raw_base64.get(&k).cloned().unwrap_or_default();
                            let decoded = decoded_keys.get(&k).cloned().unwrap_or_default();
                            let (value, original_value, base64_mode) = if is_binary {
                                (raw_b64.clone(), raw_b64.clone(), true)
                            } else {
                                (decoded.clone(), decoded, false)
                            };
                            SecretEditRow {
                                key: k,
                                value,
                                base64_mode,
                                deleted: false,
                                original_value,
                                is_binary,
                                raw_base64: raw_b64.clone(),
                                original_base64: raw_b64,
                            }
                        })
                        .collect();
                    self.inspector.decoded_secrets = decoded_keys;
                    self.inspector.raw_secret_base64 = raw_base64;
                    self.inspector.binary_secret_keys = binary_set;
                    self.inspector.secrets_revealed = true;
                }
            }
            CoreEvent::YamlDiffReady {
                title,
                left_label,
                right_label,
                left_yaml,
                right_yaml,
            } => {
                self.inspector.diff_title = title.clone();
                self.inspector.diff_left_label = left_label;
                self.inspector.diff_right_label = right_label;
                self.inspector.diff_left = left_yaml.clone();
                self.inspector.diff_right = right_yaml.clone();
                self.inspector.tab = InspectorTab::Diff;
                self.inspector.open = true;
                #[cfg(feature = "rune-ui")]
                {
                    self.set_yaml_diff_cached(title, &left_yaml, &right_yaml);
                    self.widgets.inspector_pane.set_open(
                        self.inspector.presentation == InspectorPresentationMode::SideDrawer,
                    );
                }
            }
            CoreEvent::DryRunResult {
                cluster_id: _,
                ok,
                diff_left,
                diff_right,
                warnings,
                error,
            } => {
                self.inspector.dry_run_ok = Some(ok);
                self.inspector.dry_run_warnings = warnings;
                self.inspector.dry_run_error = error.clone();
                self.inspector.diff_title = "Dry-Run SSA Diff".to_owned();
                self.inspector.diff_left_label = "Live".to_owned();
                self.inspector.diff_right_label = "Dry-Run".to_owned();
                // T4-21: Fall back to current live inspector YAML when backend emits empty `diff_left`.
                let effective_left = if diff_left.trim().is_empty() {
                    self.inspector.yaml.clone()
                } else {
                    diff_left
                };
                self.inspector.diff_left = effective_left.clone();
                self.inspector.diff_right = diff_right.clone();
                #[cfg(feature = "rune-ui")]
                self.set_yaml_diff_cached("manifest.yaml", &effective_left, &diff_right);
                if ok {
                    self.inspector.tab = InspectorTab::Diff;
                    self.push_toast(
                        GuiToastLevel::Success,
                        "Dry-Run",
                        "Server-Side Apply dry-run passed",
                    );
                } else if let Some(err) = error {
                    self.push_toast(GuiToastLevel::Error, "Dry-Run", err);
                }
            }
            CoreEvent::MutationCompleted { action, summary } => {
                let (cid, target) = self.pending_mutation_audit.pop_front().unwrap_or_else(|| {
                    (
                        self.active_cluster
                            .clone()
                            .unwrap_or_else(|| ClusterId::from("cluster")),
                        summary.clone(),
                    )
                });
                if action.to_ascii_lowercase().contains("apply") {
                    self.pending_apply_yaml_key = None;
                }
                self.record_audit(&cid, &action, &target, &summary, true);
                if self.bulk_mutation_progress.is_some() {
                    self.record_bulk_mutation_outcome(true, None);
                } else {
                    self.push_toast(GuiToastLevel::Success, action, summary);
                }
            }
            CoreEvent::LogChunkReceived(chunk) => {
                self.apply_log_chunk(chunk);
            }
            CoreEvent::TerminalFrameUpdated {
                session_id,
                snapshot,
            } => {
                if !self
                    .terminal
                    .sessions
                    .iter()
                    .any(|s| s.session_id == session_id)
                {
                    let kind_badge = if session_id.0.starts_with("local:") {
                        "local".to_owned()
                    } else if session_id.0.starts_with("debug:") {
                        "node".to_owned()
                    } else {
                        "exec".to_owned()
                    };
                    let title = if snapshot.title.is_empty() {
                        session_id.0.clone()
                    } else {
                        snapshot.title.clone()
                    };
                    let inferred_cluster = {
                        let mut parts = session_id.0.split(':');
                        let candidate = match parts.next() {
                            Some("exec" | "debug" | "local") => parts.next(),
                            Some("ai") => {
                                let _agent = parts.next();
                                parts.next()
                            }
                            _ => None,
                        };
                        candidate
                            .map(ClusterId::from)
                            .filter(|cid| self.clusters.contains_key(cid))
                    };
                    self.terminal.sessions.push(TerminalTabMeta {
                        session_id: session_id.clone(),
                        title,
                        kind_badge,
                        context_label: inferred_cluster
                            .as_ref()
                            .map(|c| c.0.clone())
                            .unwrap_or_default(),
                        cluster_id: inferred_cluster,
                        namespace: None,
                        closed_reason: None,
                    });
                }
                if self.terminal.active_session_id.is_none() {
                    self.terminal.active_session_id = Some(session_id.clone());
                }
                let snapshot = Arc::new(snapshot);
                if self.terminal.active_session_id.as_ref() == Some(&session_id) {
                    self.terminal
                        .snapshots_by_session
                        .insert(session_id.clone(), Arc::clone(&snapshot));
                    self.terminal.snapshot = Some(snapshot);
                    self.terminal.closed_reason = None;
                    if let Some(meta) = self
                        .terminal
                        .sessions
                        .iter_mut()
                        .find(|s| s.session_id == session_id)
                    {
                        meta.closed_reason = None;
                    }
                } else {
                    if let Some(meta) = self
                        .terminal
                        .sessions
                        .iter_mut()
                        .find(|s| s.session_id == session_id)
                    {
                        meta.closed_reason = None;
                    }
                    self.terminal
                        .snapshots_by_session
                        .insert(session_id, snapshot);
                }
            }
            CoreEvent::TerminalClosed {
                session_id,
                exit_reason,
            } => {
                self.terminal.mark_session_closed(&session_id, exit_reason);
            }
            CoreEvent::PortForwardUpdated(status) => {
                let status = *status;
                self.port_forwards.insert(status.spec.id.clone(), status);
                self.prune_stopped_port_forwards();
            }
            CoreEvent::HelmReleasesUpdated {
                cluster_id,
                releases,
            } => {
                let cs = self.clusters.entry(cluster_id).or_default();
                cs.helm_releases = releases;
            }
            CoreEvent::HelmReleaseDetailLoaded(detail) => {
                let cid = detail.summary.cluster_id.clone();
                if self
                    .helm_selected_release
                    .as_ref()
                    .is_some_and(|(ns, name)| {
                        ns == &detail.summary.namespace && name == &detail.summary.name
                    })
                    && !detail.available_revisions.is_empty()
                    && !detail.available_revisions.contains(&self.helm_from_rev)
                {
                    let target_to = self.helm_to_rev;
                    self.helm_from_rev = detail
                        .available_revisions
                        .iter()
                        .copied()
                        .filter(|rev| *rev < target_to)
                        .max()
                        .unwrap_or(target_to);
                }
                let cs = self.clusters.entry(cid).or_default();
                cs.helm_detail = Some(*detail);
            }
            CoreEvent::HelmRevisionDiffReady(diff) => {
                let diff = *diff;
                let cid = diff.cluster_id.clone();
                let effective_target = if self.helm_diff_target == HelmDiffTarget::Manifest
                    && diff.manifest_added == 0
                    && diff.manifest_removed == 0
                    && (diff.values_added > 0 || diff.values_removed > 0)
                {
                    HelmDiffTarget::Values
                } else {
                    self.helm_diff_target
                };
                self.helm_diff_target = effective_target;
                let (left, right) = match effective_target {
                    HelmDiffTarget::Manifest => helm_diff_lines_to_texts(&diff.manifest_diff),
                    HelmDiffTarget::Values => helm_diff_lines_to_texts(&diff.values_diff),
                };
                self.helm_from_rev = diff.from_revision;
                self.helm_to_rev = diff.to_revision;
                self.helm_selected_release =
                    Some((diff.namespace.clone(), diff.release_name.clone()));
                self.helm_diff_left = left.clone();
                self.helm_diff_right = right.clone();
                #[cfg(feature = "rune-ui")]
                {
                    let label = format!(
                        "{} ({}: rev {} -> {})",
                        diff.release_name,
                        match effective_target {
                            HelmDiffTarget::Manifest => "manifest",
                            HelmDiffTarget::Values => "values",
                        },
                        diff.from_revision,
                        diff.to_revision
                    );
                    self.set_helm_diff_cached(label, &left, &right);
                }
                let cs = self.clusters.entry(cid).or_default();
                cs.helm_diff = Some(diff);
            }
            CoreEvent::SanitizerCompleted(report) => {
                let cid = report.cluster_id.clone();
                let cs = self.clusters.entry(cid).or_default();
                cs.sanitizer_report = Some(report);
            }
            CoreEvent::TopologyReady(graph) => {
                if let Some(pending_key) = self.pending_ego_map_key.as_ref()
                    && pending_key.cluster_id == graph.cluster_id
                    && self.inspector.open
                    && self.inspector.tab == InspectorTab::EgoMap
                    && self.inspector.key.as_ref() == Some(pending_key)
                {
                    // Route EgoMap subgraph exclusively to the Inspector without clobbering
                    // the full cluster topology (`GUI-07`).
                    self.pending_ego_map_key = None;
                    self.inspector.ego_graph = Some(graph);
                } else {
                    let cid = graph.cluster_id.clone();
                    let cs = self.clusters.entry(cid).or_default();
                    cs.topology = Some(graph);
                }
            }
            CoreEvent::XRayTreeReady { cluster_id, roots } => {
                fn collect_xray_ids(nodes: &[XRayTreeNode], out: &mut HashSet<String>) {
                    for n in nodes {
                        out.insert(n.id.clone());
                        collect_xray_ids(&n.children, out);
                    }
                }
                let mut valid = HashSet::new();
                collect_xray_ids(&roots, &mut valid);
                if self.active_cluster.as_ref() == Some(&cluster_id) {
                    self.xray_collapsed.retain(|id| valid.contains(id));
                }
                while self.xray_collapsed.len() > MAX_COLLAPSED_UI_IDS {
                    let _ = self.xray_collapsed.pop_first();
                }
                let cs = self.clusters.entry(cluster_id).or_default();
                cs.xray_roots = roots;
            }
            CoreEvent::CapacityMatrixReady { rows } => {
                if let Some(origin) = self.pending_capacity_clusters.take()
                    && origin != self.active_table_clusters()
                {
                    return true;
                }
                let valid: HashSet<&str> = rows.iter().map(|r| r.id.as_str()).collect();
                self.capacity_collapsed_ids
                    .retain(|id| valid.contains(id.as_str()));
                while self.capacity_collapsed_ids.len() > MAX_COLLAPSED_UI_IDS {
                    let _ = self.capacity_collapsed_ids.pop_first();
                }
                self.capacity_rows = rows;
            }
            CoreEvent::ReachabilityReady(matrix) => {
                let cid = matrix.cluster_id.clone();
                let cs = self.clusters.entry(cid).or_default();
                cs.reachability = Some(matrix);
            }
            CoreEvent::RbacSubjectTreeReady(tree) => {
                let cid = tree.cluster_id.clone();
                let cs = self.clusters.entry(cid).or_default();
                cs.rbac_tree = Some(tree);
            }
            CoreEvent::MetricsUpdated { cluster_id, series } => {
                let cs = self.clusters.entry(cluster_id.clone()).or_default();
                cs.metrics = series;
                if let Some(dirty) = metrics_dirty_clusters {
                    dirty.insert(cluster_id);
                } else {
                    Self::apply_metrics_to_cluster_resources(cs);
                }
            }
            CoreEvent::SweepAllResourcesReady(result) => {
                if let Some(origin) = self.pending_sweep_all_clusters.take()
                    && origin != self.active_table_clusters()
                {
                    return true;
                }
                self.sweep_all.result = Some(result);
                self.sweep_revision = self.sweep_revision.wrapping_add(1).max(1);
            }
            CoreEvent::JsonPathQueryReady(result) => {
                if let Some(origin) = self.pending_jsonpath_cluster.take()
                    && self.active_cluster.as_ref() != Some(&origin)
                {
                    return true;
                }
                self.jsonpath_bar.result = Some(result);
                self.jsonpath_bar.error = None;
            }
            CoreEvent::TimelineReady {
                cluster_id,
                mut entries,
            } => {
                if entries.len() > MAX_TIMELINE_ENTRIES {
                    let overflow = entries.len() - MAX_TIMELINE_ENTRIES;
                    entries.drain(..overflow);
                }
                let cs = self.clusters.entry(cluster_id).or_default();
                cs.timeline_entries = entries;
                cs.rebuild_timeline_index();
            }
            CoreEvent::NodeTopologyReady(topo) => {
                let cid = topo.cluster_id.clone();
                let cs = self.clusters.entry(cid).or_default();
                cs.node_topology = Some(topo);
            }
            CoreEvent::AuditHistoryReady { entries } => {
                // BUG-P2-10: Preserve local SafetyGuard-blocked (`ok: false`) entries while
                // replacing `ok: true` rows from authoritative SQLite audit records so refresh
                // never creates millisecond-mismatch duplicates.
                let blocked_entries: Vec<AuditEntry> =
                    self.audit_log.iter().filter(|e| !e.ok).cloned().collect();
                let mut merged: Vec<AuditEntry> = entries
                    .into_iter()
                    .map(|item| AuditEntry {
                        timestamp_epoch_ms: item.created_at_epoch_ms,
                        cluster_id: item.cluster_id,
                        action: item.action,
                        target: item.object_ref,
                        summary: item.diff_summary,
                        ok: true,
                    })
                    .collect();
                merged.extend(blocked_entries);
                merged.sort_by_key(|a| std::cmp::Reverse(a.timestamp_epoch_ms));
                merged.truncate(250);
                self.audit_log = merged.into();
            }
            CoreEvent::SavedPortForwardsLoaded(specs) => {
                self.saved_port_forwards = specs;
            }
            CoreEvent::HttpBenchmarkCompleted(result) => {
                self.push_toast(
                    GuiToastLevel::Success,
                    "HTTP Benchmark",
                    format!(
                        "{:.1} req/s | p50 {:.1}ms | p95 {:.1}ms | p99 {:.1}ms",
                        result.requests_per_sec, result.p50_ms, result.p95_ms, result.p99_ms
                    ),
                );
                self.last_benchmark = Some(result);
            }
            CoreEvent::DrainCompleted(report) => {
                let dry = report.dry_run;
                let node = report.node_name.clone();
                let evicted = report.evicted_pods.len();
                let risks = report.risks.len();
                self.inspector.drain_dialog.preview_report = Some(report);
                self.push_toast(
                    if risks > 0 {
                        GuiToastLevel::Warn
                    } else {
                        GuiToastLevel::Success
                    },
                    if dry { "Drain Preview" } else { "Node Drain" },
                    if dry {
                        format!("Node `{node}` preview: {evicted} evictable pods, {risks} PDB/replica risk(s)")
                    } else {
                        format!("Drained `{node}`: evicted {evicted} pod(s)")
                    },
                );
            }
            CoreEvent::ContainerFilesListed {
                key,
                container,
                path,
                entries,
            } => {
                let key = *key;
                if self.inspector.key.as_ref() == Some(&key) {
                    self.inspector.file_browser.container = container;
                    self.inspector.file_browser.path = path;
                    self.inspector.file_browser.entries = entries;
                    self.inspector.file_browser.loading = false;
                }
            }
            CoreEvent::ContainerFileLoaded {
                key,
                container,
                content,
            } => {
                let key = *key;
                if self.inspector.key.as_ref() == Some(&key) {
                    self.inspector.file_browser.container = container;
                    self.inspector.file_browser.preview = Some(content);
                    self.inspector.file_browser.loading = false;
                }
            }
            CoreEvent::TlsCertsReady { cluster_id, certs } => {
                let cs = self.clusters.entry(cluster_id).or_default();
                cs.tls_certs = certs;
            }
            CoreEvent::OpenApiSchemaReady(doc) => {
                self.inspector.openapi_doc = Some(doc);
            }
            CoreEvent::YamlTemplatesListed(templates) => {
                self.yaml_templates = templates;
            }
            CoreEvent::LocalDevClustersListed(list) => {
                self.local_dev_clusters = list;
            }
            CoreEvent::AppProjectsUpdated(projects) => {
                self.app_projects = projects.clone();
                self.config.app_projects = projects;
            }
            CoreEvent::ServiceAccountKubeconfigExported {
                cluster_id,
                service_account,
                kubeconfig_yaml,
                ..
            } => {
                self.inspector.sa_kubeconfig_yaml = Some(kubeconfig_yaml.clone());
                let cs = self.clusters.entry(cluster_id).or_default();
                cs.last_sa_kubeconfig = Some((service_account.clone(), kubeconfig_yaml));
                self.push_toast(
                    GuiToastLevel::Success,
                    "SA Kubeconfig",
                    format!("Generated kubeconfig for ServiceAccount `{service_account}`"),
                );
            }
            CoreEvent::SarifExportReady {
                cluster_id,
                sarif_json,
            } => {
                let cs = self.clusters.entry(cluster_id).or_default();
                cs.last_sarif_json = Some(sarif_json);
            }
            CoreEvent::PromQlQueryReady(res) => {
                let target_cid = if !res.cluster_id.0.is_empty() {
                    if self.pending_promql_cluster.as_ref() == Some(&res.cluster_id) {
                        self.pending_promql_cluster = None;
                    }
                    Some(res.cluster_id.clone())
                } else {
                    self.pending_promql_cluster
                        .take()
                        .or_else(|| self.active_cluster.clone())
                };
                if let Some(cid) = target_cid {
                    let cs = self.clusters.entry(cid).or_default();
                    cs.promql_result = Some(res);
                }
            }
            CoreEvent::PromQlSnippetsLoaded(snippets) => {
                if !snippets.is_empty() {
                    self.promql_snippets = snippets;
                }
            }
            CoreEvent::PrometheusAlertsReady { cluster_id, alerts } => {
                let cs = self.clusters.entry(cluster_id).or_default();
                cs.prometheus_alerts = alerts;
            }
            CoreEvent::UpgradeReadinessReady(report) => {
                let cid = report.cluster_id.clone();
                let cs = self.clusters.entry(cid).or_default();
                cs.upgrade_report = Some(report);
            }
            CoreEvent::SecurityReportsReady {
                cluster_id,
                reports,
            } => {
                let cs = self.clusters.entry(cluster_id).or_default();
                cs.security_reports = reports;
            }
            CoreEvent::CloudIamReady(report) => {
                let cid = report.cluster_id.clone();
                let cs = self.clusters.entry(cid).or_default();
                cs.cloud_iam = Some(report);
            }
            CoreEvent::RightsizingReady {
                cluster_id,
                recommendations,
            } => {
                let cs = self.clusters.entry(cluster_id).or_default();
                cs.rightsizing = recommendations;
            }
            CoreEvent::AiAgentsListed(agents) => {
                if self.ai_selected_agent_id.is_none() {
                    self.ai_selected_agent_id =
                        agents.iter().find(|a| a.available).map(|a| a.id.clone());
                }
                self.ai_agents = agents;
            }
            CoreEvent::AiEvent(ev) => match *ev {
                AiEvent::TextDelta { text, .. } => {
                    if let Some((role, body)) = self.ai_messages.last_mut()
                        && role == "assistant"
                    {
                        if body.len() < MAX_AI_MESSAGE_BYTES {
                            let remaining = MAX_AI_MESSAGE_BYTES - body.len();
                            if text.len() <= remaining {
                                body.push_str(&text);
                            } else {
                                let mut cut = remaining;
                                while cut > 0 && !text.is_char_boundary(cut) {
                                    cut -= 1;
                                }
                                body.push_str(&text[..cut]);
                                body.push_str("\n…[truncated at 512 KiB]");
                            }
                        }
                        self.prune_ai_messages_budget();
                    } else {
                        self.push_ai_message("assistant", text);
                    }
                }
                AiEvent::ToolCallNotice {
                    tool_name, summary, ..
                } => {
                    self.ai_tool_notices.push((tool_name, summary));
                    if self.ai_tool_notices.len() > MAX_AI_TOOL_NOTICES {
                        let overflow = self.ai_tool_notices.len() - MAX_AI_TOOL_NOTICES;
                        self.ai_tool_notices.drain(..overflow);
                    }
                }
                AiEvent::ApprovalRequired(prop) => {
                    let msg = format!("[Ask First] {}: {}", prop.title, prop.description);
                    self.ai_pending_proposals
                        .retain(|p| p.proposal_id != prop.proposal_id);
                    self.ai_pending_proposals.push(prop);
                    if self.ai_pending_proposals.len() > MAX_AI_PENDING_PROPOSALS {
                        let overflow = self.ai_pending_proposals.len() - MAX_AI_PENDING_PROPOSALS;
                        self.ai_pending_proposals.drain(..overflow);
                    }
                    self.push_ai_message("proposal", msg);
                }
                AiEvent::ActionApproved {
                    proposal_id,
                    result_summary,
                } => {
                    self.ai_pending_proposals
                        .retain(|p| p.proposal_id != proposal_id);
                    self.push_ai_message("approved", result_summary);
                }
                AiEvent::ActionDenied { proposal_id } => {
                    self.ai_pending_proposals
                        .retain(|p| p.proposal_id != proposal_id);
                    self.push_ai_message("denied", format!("Denied proposal {proposal_id}"));
                }
                AiEvent::Error { message, .. } => {
                    self.push_ai_message("error", message);
                }
                AiEvent::Completed { .. } => {}
            },
            CoreEvent::HelmReposListed(repos) => {
                self.helm_repos = repos;
            }
            CoreEvent::HelmChartsSearched { hits, .. } => {
                self.helm_chart_hits = hits;
            }
            CoreEvent::HelmChartReadmeLoaded(readme) => {
                self.helm_selected_readme = Some(readme);
            }
            CoreEvent::HelmTemplateDryRunReady(res) => {
                self.helm_template_preview = Some(res);
            }
            CoreEvent::GitOpsFleetMatrixReady(matrix) => {
                self.gitops_fleet_matrix = Some(matrix);
            }
            CoreEvent::KubeletNodeStatsReady(stats) => {
                let stats = *stats;
                let cs = self.clusters.entry(stats.cluster_id.clone()).or_default();
                cs.kubelet_stats.retain(|s| s.node_name != stats.node_name);
                cs.kubelet_stats.push(stats);
                cs.resources_revision = cs.resources_revision.wrapping_add(1).max(1);
            }
            CoreEvent::PolicyEvaluationReady(report) => {
                let cs = self.clusters.entry(report.cluster_id.clone()).or_default();
                cs.policy_report = Some(report);
            }
            CoreEvent::OpenCostReady {
                cluster_id,
                allocations,
            } => {
                let cs = self.clusters.entry(cluster_id).or_default();
                cs.opencost_allocations = allocations;
            }
            CoreEvent::ConfigSnapshotSaved(meta) => {
                let cs = self.clusters.entry(meta.cluster_id.clone()).or_default();
                cs.config_snapshots.retain(|s| s.id != meta.id);
                cs.config_snapshots.insert(0, meta.clone());
                self.push_toast(
                    GuiToastLevel::Success,
                    "Snapshot",
                    format!(
                        "Saved snapshot `{}` ({} resources)",
                        meta.label, meta.resource_count
                    ),
                );
            }
            CoreEvent::ConfigSnapshotsListed {
                cluster_id,
                snapshots,
            } => {
                let is_active = self.active_cluster.as_ref() == Some(&cluster_id);
                let cs = self.clusters.entry(cluster_id).or_default();
                if is_active {
                    if self.snapshot_left_id.is_none() && snapshots.len() >= 2 {
                        self.snapshot_left_id = Some(snapshots[1].id.clone());
                        self.snapshot_right_id = Some(snapshots[0].id.clone());
                    } else if self.snapshot_right_id.is_none()
                        && let Some(first) = snapshots.first()
                    {
                        self.snapshot_right_id = Some(first.id.clone());
                    }
                }
                cs.config_snapshots = snapshots;
            }
            CoreEvent::ConfigSnapshotDiffReady(diff) => {
                let diff = *diff;
                let cid = diff.left.cluster_id.clone();
                let is_active = self.active_cluster.as_ref() == Some(&cid);
                let cs = self.clusters.entry(cid).or_default();
                cs.config_snapshot_diff = Some(diff);
                if is_active {
                    self.snapshot_active_diff_idx = None;
                }
            }
            CoreEvent::CloudClustersDiscovered { clusters, .. } => {
                self.discovered_cloud_clusters = clusters;
            }
            CoreEvent::SshConfigHostsListed(hosts) => {
                self.ssh_config_hosts = hosts;
            }
            CoreEvent::PluginActionCompleted(res) => {
                let ok = res.exit_code == 0;
                self.push_toast(
                    if ok {
                        GuiToastLevel::Success
                    } else {
                        GuiToastLevel::Warn
                    },
                    format!("Plugin {}", res.plugin_id),
                    format!("Exit {} in {}ms", res.exit_code, res.duration_ms),
                );
                self.last_plugin_result = Some(res);
            }
            CoreEvent::WorkspacePresetExported { name, toml_content } => {
                self.last_exported_preset_toml = Some(toml_content);
                self.push_toast(
                    GuiToastLevel::Success,
                    "Workspace Preset",
                    format!("Exported sanitized preset `{name}`"),
                );
            }
            CoreEvent::WorkspacePresetImported { name, summary } => {
                self.push_toast(GuiToastLevel::Success, format!("Preset {name}"), summary);
            }
            CoreEvent::McpServerStatus(st) => {
                self.mcp_status = Some(st);
            }
            CoreEvent::EphemeralAuthTokenReady { service, token } => {
                let svc_key = service.trim().to_ascii_lowercase();
                if let Some(secret) = token {
                    self.ephemeral_auth_tokens.insert(svc_key, secret);
                } else {
                    self.ephemeral_auth_tokens.remove(&svc_key);
                }
            }
            CoreEvent::ConfigLoaded(cfg) => {
                self.config = *cfg;
                self.app_projects = self.config.app_projects.clone();
                self.settings_dirty = false;
            }
            CoreEvent::UpdateStateChanged(state) => {
                let next = *state;
                if matches!(
                    next,
                    clustivo_types::UpdateState::Error { .. }
                        | clustivo_types::UpdateState::Unavailable { .. }
                        | clustivo_types::UpdateState::Idle
                ) {
                    self.quitting_for_update = false;
                    self.update_restart_confirm_armed = false;
                }
                if matches!(next, clustivo_types::UpdateState::Error { .. }) {
                    self.pending_trampoline_log_refresh = true;
                }
                if !matches!(next, clustivo_types::UpdateState::Downloading(_))
                    && !matches!(next, clustivo_types::UpdateState::Verifying { .. })
                {
                    self.update_progress = None;
                }
                self.update_state = next.clone();
                self.update_status.state = next.clone();
                self.maybe_notify_update_available(&next);
            }
            CoreEvent::UpdateStatusSnapshot(snap) => {
                let snap = *snap;
                if matches!(
                    snap.state,
                    clustivo_types::UpdateState::Error { .. }
                        | clustivo_types::UpdateState::Unavailable { .. }
                        | clustivo_types::UpdateState::Idle
                ) {
                    self.quitting_for_update = false;
                    self.update_restart_confirm_armed = false;
                }
                if matches!(snap.state, clustivo_types::UpdateState::Error { .. }) {
                    self.pending_trampoline_log_refresh = true;
                }
                if !matches!(snap.state, clustivo_types::UpdateState::Downloading(_))
                    && !matches!(snap.state, clustivo_types::UpdateState::Verifying { .. })
                {
                    self.update_progress = None;
                }
                let next = snap.state.clone();
                self.update_state = next.clone();
                self.update_status = snap;
                self.maybe_notify_update_available(&next);
            }
            CoreEvent::UpdateDownloadProgress(progress) => {
                // The backend streams progress frames without a separate `UpdateStateChanged`
                // event for each stage; derive the visible transfer state so the banner, modal,
                // and Settings tab show the live progress bar instead of staying on "Available".
                let next = match progress.stage {
                    clustivo_types::UpdateStage::Checking
                    | clustivo_types::UpdateStage::Downloading => {
                        clustivo_types::UpdateState::Downloading(progress.clone())
                    }
                    clustivo_types::UpdateStage::Verifying
                    | clustivo_types::UpdateStage::Installing
                    | clustivo_types::UpdateStage::Finalizing => {
                        clustivo_types::UpdateState::Verifying {
                            detail: progress.detail.clone(),
                        }
                    }
                    // Hold the transferring state until the terminal `UpdateStateChanged`
                    // (`StagedReady`) arrives so the bar can render 100% first.
                    clustivo_types::UpdateStage::Completed => match &self.update_state {
                        clustivo_types::UpdateState::StagedReady { .. } => {
                            self.update_state.clone()
                        }
                        _ => clustivo_types::UpdateState::Downloading(progress.clone()),
                    },
                };
                self.update_state = next.clone();
                self.update_status.state = next;
                self.update_progress = Some(progress);
            }
            CoreEvent::UpdateReadyToRelaunch {
                handoff_path,
                active_sessions_warning,
            } => {
                self.pending_update_relaunch = Some((handoff_path, active_sessions_warning));
            }
            CoreEvent::WasmExtensionsListed { extensions } => {
                let installed: std::collections::HashMap<&str, &str> = extensions
                    .iter()
                    .map(|ext| (ext.id.as_str(), ext.version.as_str()))
                    .collect();
                for catalog in &mut self.wasm_catalogs {
                    for entry in &mut catalog.entries {
                        entry.installed_version = installed
                            .get(entry.id.as_str())
                            .map(|ver| (*ver).to_owned());
                    }
                }
                self.wasm_extensions = extensions;
                self.wasm_catalog_loading = false;
                self.wasm_catalog_error = None;
            }
            CoreEvent::KeymapsLoaded { bindings } => {
                self.keymaps = bindings;
            }
            CoreEvent::AliasesLoaded { global, clusters } => {
                self.global_aliases = global;
                self.cluster_aliases = clusters;
            }
            CoreEvent::TrafficOverlayReady { cluster_id, edges } => {
                let cs = self.clusters.entry(cluster_id).or_default();
                cs.traffic_edges = edges;
            }
            CoreEvent::LocalDriftDiffReady {
                cluster_id,
                entries,
            } => {
                let first_pair = entries.first().map(|e| {
                    (
                        e.live_yaml.clone().unwrap_or_default(),
                        e.local_yaml.clone(),
                        e.name.clone(),
                    )
                });
                let count = entries.len();
                let is_active = self.active_cluster.as_ref() == Some(&cluster_id);
                let cs = self.clusters.entry(cluster_id).or_default();
                cs.local_drift_entries = entries;
                if is_active {
                    self.inspector.local_drift_selected_idx =
                        if count > 0 { Some(0) } else { None };
                    if let Some((live, local, name)) = first_pair {
                        self.inspector.diff_title = format!("Local Drift: {name}");
                        self.inspector.diff_left_label = "Live Cluster".to_owned();
                        self.inspector.diff_right_label = "Local Manifest".to_owned();
                        self.inspector.diff_left = live.clone();
                        self.inspector.diff_right = local.clone();
                        #[cfg(feature = "rune-ui")]
                        self.set_yaml_diff_cached(format!("drift-{name}.yaml"), &live, &local);
                    }
                }
            }
            CoreEvent::WebhooksReady { cluster_id, report } => {
                if self.active_cluster.as_ref() == Some(&cluster_id) {
                    let valid_keys: HashSet<String> =
                        report.entries.iter().map(webhook_entry_key).collect();
                    self.selected_webhook_entries
                        .retain(|k| valid_keys.contains(k));
                }
                let cs = self.clusters.entry(cluster_id).or_default();
                cs.webhook_report = Some(report);
            }
            CoreEvent::OperatorsReady {
                cluster_id,
                summaries,
            } => {
                if self.active_cluster.as_ref() == Some(&cluster_id)
                    && self.operators_panel_expanded
                    && self.selected_operator_kind.is_none()
                    && let Some(first) = summaries.first()
                {
                    self.selected_operator_kind = Some(first.operator);
                }
                let cs = self.clusters.entry(cluster_id).or_default();
                cs.operator_summaries = summaries;
            }
            CoreEvent::UiWorkspaceStateLoaded {
                cluster_id,
                state_json,
            } => {
                if self.active_cluster.as_ref() == Some(&cluster_id)
                    && let Some(json) = state_json
                {
                    let _ = self.restore_workspace_state_json(&json);
                }
            }
            CoreEvent::AppErrorLogsLoaded {
                entries,
                total_stored,
                log_file_path,
            } => {
                self.merge_app_error_logs(entries, total_stored, log_file_path);
            }
            CoreEvent::AppErrorLogRecorded(entry) => {
                self.push_app_error_log(*entry);
            }
            CoreEvent::AppErrorLogsCleared {
                deleted_rows,
                cleared_at_epoch_ms,
            } => {
                self.apply_app_error_logs_cleared(deleted_rows, cleared_at_epoch_ms);
            }
            CoreEvent::DiagnosticReportExported(summary) => {
                let lang = self.config.language;
                self.last_export_path = Some(summary.saved_path.clone());
                let msg = clustivo_i18n::tr_fmt(
                    lang,
                    "error_logs.toast_exported",
                    &[("path", &summary.saved_path)],
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    clustivo_i18n::tr(lang, "nav.error_logs"),
                    msg,
                );
            }
            CoreEvent::DaemonStatusUpdated(status) => {
                self.update_daemon_status(status);
            }
            CoreEvent::YamlBlameReady(report) => {
                let report = *report;
                if self.inspector.open && self.inspector.key.as_ref() == Some(&report.key) {
                    self.inspector.blame_report = Some(report);
                    self.inspector.blame_enabled = true;
                }
            }
            CoreEvent::OrphanedResourcesReady(report) => {
                let cid = report.cluster_id.clone();
                let count = report.entries.len();
                let is_active = self.active_cluster.as_ref() == Some(&cid);
                let cs = self.clusters.entry(cid).or_default();
                cs.orphan_report = Some(report);
                if is_active {
                    self.orphan_selected_keys.clear();
                    self.status_message = format!("Orphan sweep found {count} unused resources");
                }
            }
            CoreEvent::OrphanedResourcesDeleted(res) => {
                let deleted = res.deleted_keys.len();
                let failed = res.failed.len();
                let pending_cid = self.pending_orphan_delete_cluster.take();
                let target_cid = res
                    .deleted_keys
                    .first()
                    .map(|k| k.cluster_id.clone())
                    .or(pending_cid);
                if let Some(cid) = target_cid {
                    let is_active = self.active_cluster.as_ref() == Some(&cid);
                    let cs = self.clusters.entry(cid).or_default();
                    if let Some(rep) = &mut cs.orphan_report {
                        rep.entries.retain(|e| !res.deleted_keys.contains(&e.key));
                    }
                    cs.last_orphan_delete = Some(res.clone());
                    if is_active {
                        self.orphan_selected_keys
                            .retain(|k| !res.deleted_keys.contains(k));
                    }
                }
                let level = if failed > 0 {
                    GuiToastLevel::Warn
                } else {
                    GuiToastLevel::Success
                };
                self.push_toast(
                    level,
                    "Orphan Sweeper",
                    format!(
                        "Deleted {deleted} orphans ({failed} failed). Backup: {}",
                        res.backup_bundle_path
                    ),
                );
            }
            CoreEvent::PolicyReportsReady(summary) => {
                let cid = summary.cluster_id.clone();
                let cs = self.clusters.entry(cid).or_default();
                cs.policy_reports = Some(summary);
            }
            CoreEvent::AttackPathsReady(report) => {
                let cid = report.cluster_id.clone();
                let cs = self.clusters.entry(cid).or_default();
                cs.attack_paths = Some(report);
            }
            CoreEvent::PodResizePreviewReady(preview) => {
                let preview = *preview;
                if self.pod_resize_modal.open
                    && self.pod_resize_modal.key.as_ref() == Some(&preview.key)
                {
                    self.pod_resize_modal.loading = false;
                    self.pod_resize_modal.preview = Some(preview);
                }
            }
            CoreEvent::PodResizeApplied(status) => {
                let status = *status;
                self.pod_resize_modal.loading = false;
                let phase = status
                    .status_resize
                    .clone()
                    .unwrap_or_else(|| "Applied".to_owned());
                self.pod_resize_modal.status = Some(status);
                self.push_toast(
                    GuiToastLevel::Success,
                    "Pod Resize",
                    format!("In-place resize applied ({phase})"),
                );
            }
            CoreEvent::PodStartupWaterfallReady(waterfall) => {
                let waterfall = *waterfall;
                if self.inspector.open && self.inspector.key.as_ref() == Some(&waterfall.key) {
                    self.inspector.startup_waterfall = Some(waterfall);
                }
            }
            CoreEvent::IncidentsReady(incidents) => {
                let target_cid = self
                    .pending_incidents_cluster
                    .take()
                    .or_else(|| self.active_cluster.clone());
                if let Some(cid) = target_cid {
                    let cs = self.clusters.entry(cid).or_default();
                    cs.incidents = incidents;
                }
            }
            CoreEvent::PvcDiskUsageReady(rows) => {
                let pending_cid = self.pending_pvc_disk_cluster.take();
                let cid = rows
                    .first()
                    .map(|r| r.pvc_key.cluster_id.clone())
                    .or(pending_cid);
                if let Some(cid) = cid {
                    let cs = self.clusters.entry(cid).or_default();
                    cs.pvc_disk_usage = rows;
                }
            }
            CoreEvent::ClusterWorkspacesUpdated(workspaces) => {
                self.config.cluster_workspaces = workspaces;
            }
            CoreEvent::GlobalSearchResults(hits) => {
                self.global_search.loading = false;
                self.global_search.results = hits;
                self.global_search.selected_idx = 0;
            }
            CoreEvent::BreakGlassStateUpdated(states) => {
                self.break_glass_states = states;
                self.break_glass_modal.open = false;
                self.break_glass_modal.confirmation_input.clear();
                self.break_glass_modal.error = None;
            }
            CoreEvent::TeamSyncStatusUpdated(report) => {
                let msg = report.message.clone().unwrap_or_else(|| {
                    format!("Team Sync {} (rev {})", report.action, report.revision)
                });
                let lvl = if report.conflict_detected {
                    GuiToastLevel::Warn
                } else {
                    GuiToastLevel::Success
                };
                self.team_sync_status = Some(report);
                self.push_toast(lvl, "Team Sync", msg);
            }
            CoreEvent::TeamSyncSpacesListed(spaces) => {
                self.team_sync_spaces = spaces;
            }
            CoreEvent::WebServerStatusUpdated(ws) => {
                self.web_server_state = ws;
            }
            CoreEvent::HubbleFlowBatchReady(batch) => {
                let cid = batch.cluster_id.clone();
                let cs = self.clusters.entry(cid).or_default();
                if !batch.topology_edges.is_empty() {
                    cs.traffic_edges = batch.topology_edges.clone();
                }
                cs.hubble_flows = Some(batch);
            }
            CoreEvent::OptimizationPlanReady(plan) => {
                let cid = plan.cluster_id.clone();
                let cs = self.clusters.entry(cid).or_default();
                cs.optimization_plan = Some(plan);
            }
            CoreEvent::GitOpsPrCompleted(res) => {
                let summary = res.summary.clone();
                let target_cid = self
                    .pending_gitops_pr_clusters
                    .pop_front()
                    .or_else(|| self.active_cluster.clone());
                if let Some(cid) = target_cid {
                    let cs = self.clusters.entry(cid).or_default();
                    cs.last_gitops_pr = Some(res);
                }
                self.push_toast(GuiToastLevel::Success, "GitOps PR", summary);
            }
            CoreEvent::LocalClusterProvidersReady(providers) => {
                self.local_cluster_providers = providers;
            }
            CoreEvent::LocalClusterActionCompleted(res) => {
                let summary = res.summary.clone();
                let ok = res.exit_code == 0;
                self.last_local_cluster_result = Some(res);
                self.push_toast(
                    if ok {
                        GuiToastLevel::Success
                    } else {
                        GuiToastLevel::Error
                    },
                    "Local Clusters",
                    summary,
                );
            }
            CoreEvent::ClusterApiReady(report) => {
                let cid = report.cluster_id.clone();
                let cs = self.clusters.entry(cid).or_default();
                cs.capi_inventory = Some(report);
            }
            CoreEvent::TrafficInterceptToolsReady(tools) => {
                self.traffic_intercept_tools = tools;
            }
            CoreEvent::TrafficInterceptPreviewReady(preview) => {
                self.traffic_intercept_modal.preview = Some(preview);
            }
            CoreEvent::PipelinesReady(report) => {
                let cid = report.cluster_id.clone();
                let cs = self.clusters.entry(cid).or_default();
                cs.pipelines = Some(report);
            }
            CoreEvent::RuntimeSecurityReady(report) => {
                let report = *report;
                let cid = report.cluster_id.clone();
                if self.active_cluster.as_ref() == Some(&cid) {
                    self.falco_webhook_state = report.webhook_state.clone();
                }
                let cs = self.clusters.entry(cid).or_default();
                cs.runtime_security = Some(report);
            }
            CoreEvent::RuntimeSecurityAlertsBatch { cluster_id, alerts } => {
                let cs = self.clusters.entry(cluster_id.clone()).or_default();
                let rep = cs
                    .runtime_security
                    .get_or_insert_with(|| RuntimeSecurityReport {
                        cluster_id,
                        ..Default::default()
                    });
                let new_alerts: Vec<_> = {
                    let existing_ids: HashSet<&str> =
                        rep.alerts.iter().map(|a| a.id.as_str()).collect();
                    let mut seen_incoming: HashSet<&str> = HashSet::new();
                    let keep_flags: Vec<bool> = alerts
                        .iter()
                        .map(|a| {
                            !existing_ids.contains(a.id.as_str())
                                && seen_incoming.insert(a.id.as_str())
                        })
                        .collect();
                    drop(seen_incoming);
                    drop(existing_ids);
                    alerts
                        .into_iter()
                        .zip(keep_flags)
                        .filter_map(|(a, keep)| keep.then_some(a))
                        .collect()
                };
                let added = new_alerts.len() as u64;
                if added > 0 {
                    rep.alerts.extend(new_alerts);
                    self.falco_webhook_state.received_events = self
                        .falco_webhook_state
                        .received_events
                        .saturating_add(added);
                    rep.alerts
                        .sort_by_key(|a| std::cmp::Reverse(a.timestamp_epoch_ms));
                }
                if rep.alerts.len() > 2_000 {
                    rep.alerts.truncate(2_000);
                }
            }
            CoreEvent::RuntimeSecurityStreamStopped {
                cluster_id: _,
                reason,
            } => {
                self.runtime_security_streaming = false;
                if !reason.trim().is_empty() {
                    self.push_toast(GuiToastLevel::Warn, "Runtime Security", reason);
                }
            }
            CoreEvent::FalcoWebhookStatusUpdated(state) => {
                self.falco_webhook_state = state;
            }
            CoreEvent::OtlpTracesUpdated(report) => {
                self.otlp_traces = *report;
            }
            CoreEvent::OtlpTracesExported {
                output_path,
                trace_count,
                span_count,
            } => {
                self.push_toast(
                    GuiToastLevel::Success,
                    "OTLP Traces Exported",
                    format!("Saved {trace_count} traces ({span_count} spans) to {output_path}"),
                );
            }
            CoreEvent::DnsProbeReportReady(report) => {
                let report = *report;
                let cid = report.cluster_id.clone();
                let cs = self.clusters.entry(cid).or_default();
                cs.dns_probe = Some(report);
            }
            CoreEvent::AuthHealthReportReady(report) => {
                if self.kubeconfig_permission_findings != report.permission_findings
                    && !report.permission_findings.is_empty()
                {
                    self.kubeconfig_perms_banner_dismissed = false;
                }
                self.kubeconfig_permission_findings = report.permission_findings.clone();
                self.auth_health = Some(report);
            }
            CoreEvent::SessionImpersonationUpdated(state) => {
                let cid = state.cluster_id.clone();
                let lang = self.config.language;
                if let Some(spec) = &state.spec {
                    let summary = spec.display_summary();
                    self.impersonation_by_cluster.insert(cid, state);
                    self.impersonation_modal_open = false;
                    self.impersonation_error = None;
                    self.push_toast(
                        GuiToastLevel::Warn,
                        clustivo_i18n::tr(lang, "impersonation.modal_title"),
                        clustivo_i18n::tr_fmt(
                            lang,
                            "impersonation.banner_prefix",
                            &[("identity", &summary)],
                        ),
                    );
                } else {
                    self.impersonation_by_cluster.remove(&cid);
                    self.impersonation_error = None;
                    self.push_toast(
                        GuiToastLevel::Info,
                        clustivo_i18n::tr(lang, "impersonation.modal_title"),
                        clustivo_i18n::tr(lang, "impersonation.exit"),
                    );
                }
            }
            CoreEvent::ImageLayersInspected(report) => {
                self.image_layer_loading = false;
                self.image_layer_error = None;
                self.image_layer_selected_idx = (!report.layers.is_empty()).then_some(0);
                self.image_layer_report = Some(*report);
            }
            CoreEvent::EnvironmentCompareReady(matrix) => {
                self.compare_loading = false;
                self.compare_error = None;
                self.compare_matrix = Some(*matrix);
            }
            CoreEvent::RcaDossierReady(dossier) => {
                if self.active_cluster.as_ref() == Some(&dossier.cluster_id) {
                    self.rca_loading = false;
                    self.rca_error = None;
                    self.rca_dossier = Some(*dossier);
                }
            }
            CoreEvent::RcaDossierExported {
                path,
                format: _,
                bytes_written: _,
            } => {
                let lang = self.config.language;
                self.last_export_path = Some(path.clone());
                let lower = path.to_ascii_lowercase();
                let is_compare = lower.contains("env-compare")
                    || lower.contains("clustivo-compare")
                    || lower.ends_with(".csv");
                let title = if is_compare {
                    clustivo_i18n::tr_key(lang, clustivo_i18n::MsgKey::CompareExportedToast)
                } else {
                    clustivo_i18n::tr(lang, "rca.title")
                };
                self.push_toast(
                    GuiToastLevel::Success,
                    title,
                    clustivo_i18n::tr_fmt(lang, "rca.exported_toast", &[("path", &path)]),
                );
            }
            CoreEvent::PodCertificateRequestsReady { cluster_id, items } => {
                self.pcr_loading = false;
                self.pcr_error = None;
                self.pod_cert_requests_by_cluster.insert(cluster_id, items);
            }
            CoreEvent::KueueDashboardReady(report) => {
                self.kueue_loading = false;
                self.kueue_error = None;
                let cid = report.cluster_id.clone();
                self.kueue_report_by_cluster.insert(cid, *report);
            }
            CoreEvent::HelmLiveDriftReady(report) => {
                let target_matches =
                    self.helm_live_drift_target
                        .as_ref()
                        .is_none_or(|(c, ns, r)| {
                            c == &report.cluster_id
                                && ns == &report.namespace
                                && r == &report.release_name
                        });
                if self.active_cluster.as_ref() == Some(&report.cluster_id) && target_matches {
                    self.helm_live_drift_loading = false;
                    self.helm_live_drift_error = None;
                    self.helm_live_drift_report = Some(*report);
                }
            }
            CoreEvent::AiRoProxyAuditUpdated(summary) => {
                self.ro_proxy_audit = Some(summary);
            }
            CoreEvent::HttpDiagnosticBenchCompleted(result) => {
                self.http_diag_loading = false;
                self.http_diag_error = None;
                self.push_toast(
                    GuiToastLevel::Success,
                    "HTTP/TLS Diagnostic",
                    format!(
                        "{:.1} req/s | p50 {:.1}ms | p95 {:.1}ms | p99 {:.1}ms",
                        result.base.requests_per_sec,
                        result.base.p50_ms,
                        result.base.p95_ms,
                        result.base.p99_ms
                    ),
                );
                self.http_diag_result = Some(*result);
            }
            CoreEvent::KubeconfigPermissionsChecked(findings) => {
                if self.kubeconfig_permission_findings != findings {
                    self.kubeconfig_perms_banner_dismissed = false;
                }
                self.kubeconfig_permission_findings = findings;
            }
            CoreEvent::FederationReady(report) => {
                let cid = report.hub_cluster_id.clone();
                let cs = self.clusters.entry(cid).or_default();
                cs.federation = Some(report);
            }
            CoreEvent::EcosystemModulesDetected {
                cluster_id,
                modules,
            } => {
                let cs = self.clusters.entry(cluster_id).or_default();
                cs.ecosystem_modules = Some(modules);
            }
            CoreEvent::AutoScalingReportReady(report) => {
                let report = *report;
                let cid = report.cluster_id.clone();
                let cs = self.clusters.entry(cid).or_default();
                cs.autoscaling = Some(report);
            }
            CoreEvent::DeviceResourcesReportReady(report) => {
                let report = *report;
                let cid = report.cluster_id.clone();
                let cs = self.clusters.entry(cid).or_default();
                cs.device_resources = Some(report);
            }
            CoreEvent::ArgoCdDashboardReady(report) => {
                let report = *report;
                let cid = report.cluster_id.clone();
                let cs = self.clusters.entry(cid).or_default();
                cs.argocd = Some(report);
            }
            CoreEvent::FluxCdDashboardReady(report) => {
                let report = *report;
                let cid = report.cluster_id.clone();
                let cs = self.clusters.entry(cid).or_default();
                cs.fluxcd = Some(report);
            }
            CoreEvent::FavoritesUpdated(favs) => {
                self.favorites = favs;
            }
            CoreEvent::GitOpsProvenanceReady { key, chain } => {
                if self.inspector.key.as_ref() == Some(&*key) {
                    self.inspector.gitops_provenance = Some(*chain);
                }
            }
            CoreEvent::ExternalSecretsDashboardReady(report) => {
                let report = *report;
                let cid = report.cluster_id.clone();
                let cs = self.clusters.entry(cid).or_default();
                cs.external_secrets = Some(report);
            }
            CoreEvent::CnpgDashboardReady(report) => {
                let report = *report;
                let cid = report.cluster_id.clone();
                let cs = self.clusters.entry(cid).or_default();
                cs.cnpg = Some(report);
            }
            CoreEvent::OpenEverestDashboardReady(report) => {
                let report = *report;
                let cid = report.cluster_id.clone();
                let cs = self.clusters.entry(cid).or_default();
                cs.open_everest = Some(report);
            }
            CoreEvent::CrossplaneReportReady(report) => {
                let report = *report;
                let cid = report.cluster_id.clone();
                let cs = self.clusters.entry(cid).or_default();
                cs.crossplane = Some(report);
            }
            CoreEvent::WhatIfReportReady(report) => {
                let report = *report;
                let cid = report.cluster_id.clone();
                let cs = self.clusters.entry(cid).or_default();
                cs.what_if_report = Some(report);
            }
            CoreEvent::ImageInventoryReady(report) => {
                let report = *report;
                let cid = report.cluster_id.clone();
                let cs = self.clusters.entry(cid).or_default();
                cs.image_inventory = Some(report);
            }
            CoreEvent::ComplianceScorecardReady(report) => {
                let cid = report.cluster_id.clone();
                let cs = self.clusters.entry(cid).or_default();
                cs.compliance_framework = report.framework;
                cs.compliance_scorecard = Some(report);
            }
            CoreEvent::StrandedCapacityReady(report) => {
                let cid = report.cluster_id.clone();
                let cs = self.clusters.entry(cid).or_default();
                cs.stranded_capacity = Some(report);
            }
            CoreEvent::CustomViewsLoaded { views } => {
                self.custom_views = views;
            }
            CoreEvent::ContainerTailChunkReceived(chunk) => {
                let chunk = *chunk;
                let cid = chunk.key.cluster_id.clone();
                let cs = self.clusters.entry(cid).or_default();
                cs.tail_chunks.push(chunk);
                if cs.tail_chunks.len() > 200 {
                    let drop_n = cs.tail_chunks.len() - 200;
                    cs.tail_chunks.drain(..drop_n);
                }
            }
            CoreEvent::ContainerTarExported {
                output_path,
                bytes_written,
                ..
            } => {
                self.push_toast(
                    GuiToastLevel::Success,
                    "Container Export",
                    format!("Saved archive to {output_path} ({bytes_written} bytes)"),
                );
            }
            CoreEvent::SlicedGitOpsExported(result) => {
                let msg = format!(
                    "Sliced {} file(s) to {} ({} skipped)",
                    result.files_written, result.output_dir, result.documents_skipped
                );
                let target_cid = self
                    .pending_sliced_export_cluster
                    .take()
                    .or_else(|| self.active_cluster.clone());
                if let Some(cid) = target_cid {
                    let cs = self.clusters.entry(cid).or_default();
                    cs.last_slice_export = Some(result);
                }
                self.push_toast(GuiToastLevel::Success, "GitOps Slice Export", msg);
            }
            CoreEvent::CustomThemesLoaded { themes } => {
                self.custom_themes = themes;
            }
            CoreEvent::AiWorkloadsReportReady(report) => {
                let cid = report.cluster_id.clone();
                let cs = self.clusters.entry(cid).or_default();
                cs.ai_workloads = Some(report);
            }
            CoreEvent::AutoFixPatchReady(proposal) => {
                let proposal = *proposal;
                let cid = proposal.target.cluster_id.clone();
                let cs = self.clusters.entry(cid).or_default();
                cs.autofix_proposal = Some(proposal);
            }
            CoreEvent::VClusterLineageReady(report) => {
                let cid = report.host_cluster_id.clone();
                let cs = self.clusters.entry(cid).or_default();
                cs.vcluster_lineage = Some(report);
            }
            CoreEvent::DesktopAlertTriggered(alert) => {
                let alert = *alert;
                let level = match alert.severity {
                    HealthLevel::Error => GuiToastLevel::Error,
                    HealthLevel::Warning | HealthLevel::Pending => GuiToastLevel::Warn,
                    _ => GuiToastLevel::Info,
                };
                self.push_toast(level, alert.title, alert.body);
            }
            CoreEvent::TemplatePreviewReady(report) => {
                // BUG-P5-27: Preserve offline TemplatePreviewReport even when no cluster is active.
                self.last_template_preview = Some(report.clone());
                if let Some(cid) = self.active_cluster.clone() {
                    let cs = self.clusters.entry(cid).or_default();
                    cs.template_preview = Some(report);
                }
            }
            CoreEvent::WasmHostDispatchReady(result) => {
                let ok = result.ok;
                let msg = result.error.clone().unwrap_or_else(|| {
                    format!("WASM {} OK ({}ms)", result.extension_id, result.duration_ms)
                });
                self.last_wasm_dispatch = Some(result);
                self.push_toast(
                    if ok {
                        GuiToastLevel::Success
                    } else {
                        GuiToastLevel::Error
                    },
                    "WASM Extension",
                    msg,
                );
            }
            // P2-1: Signed WASM Catalog & Trusted Publishers
            CoreEvent::WasmCatalogRefreshed { catalogs } => {
                self.wasm_catalogs = catalogs;
                self.wasm_catalog_loading = false;
                self.wasm_catalog_error = None;
            }
            CoreEvent::TrustedWasmPublisherKeysUpdated { keys } => {
                self.wasm_trusted_publishers = keys;
                self.wasm_catalog_loading = false;
                self.wasm_catalog_error = None;
            }
            // P2-2: Local Cloud Billing CSV Importer
            CoreEvent::BillingReconciliationReady(report) => {
                self.billing_loading = false;
                self.billing_error = None;
                self.billing_report = Some(*report);
            }
            CoreEvent::BillingImportsListed { imports } => {
                self.billing_loading = false;
                self.billing_imports = imports;
            }
            CoreEvent::BillingReconciliationExported {
                output_path,
                bytes_written: _,
            } => {
                self.billing_loading = false;
                self.billing_error = None;
                self.last_export_path = Some(output_path.clone());
                self.push_toast(
                    GuiToastLevel::Success,
                    clustivo_i18n::tr(self.config.language, "billing.tab_title"),
                    output_path,
                );
            }
            // P2-3: Encrypted Offline `.clustivo-case` Replay
            CoreEvent::IncidentCaseExported {
                output_path,
                bytes_written: _,
                redaction_report,
            } => {
                let lang = self.config.language;
                self.case_loading = false;
                self.case_modal_error = None;
                self.case_export_modal_open = false;
                self.zeroize_case_passphrases();
                self.last_export_path = Some(output_path.clone());
                let stripped = clustivo_i18n::tr_fmt(
                    lang,
                    "case_replay.stripped_secrets_fmt",
                    &[(
                        "count",
                        &redaction_report.stripped_secret_objects.to_string(),
                    )],
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    clustivo_i18n::tr(lang, "case_replay.export_modal_title"),
                    format!("{output_path} · {stripped}"),
                );
            }
            CoreEvent::IncidentCaseOpened(summary) => {
                let lang = self.config.language;
                let summary = *summary;
                let replay_cid = summary.replay_cluster_id.clone();
                let title = summary.title.clone();
                self.case_loading = false;
                self.case_modal_error = None;
                self.case_open_modal_open = false;
                self.zeroize_case_passphrases();
                self.impersonation_by_cluster.remove(&replay_cid);
                let cs = self.clusters.entry(replay_cid.clone()).or_default();
                cs.entry.cluster_id = replay_cid.clone();
                if cs.entry.context_name.is_empty() {
                    cs.entry.context_name = title.clone();
                }
                cs.entry.read_only = true;
                cs.entry.connection_state = ClusterConnectionState::Connected;
                if !self.cluster_order.contains(&replay_cid) {
                    self.cluster_order.push(replay_cid.clone());
                }
                self.open_case_replays.insert(replay_cid.clone(), summary);
                self.select_cluster_local(replay_cid);
                self.inspector.zeroize_sensitive();
                self.inspector.open = false;
                #[cfg(feature = "rune-ui")]
                self.widgets.inspector_pane.set_open(false);
                self.push_toast(
                    GuiToastLevel::Info,
                    clustivo_i18n::tr(lang, "case_replay.banner_badge"),
                    title,
                );
            }
            CoreEvent::IncidentCaseClosed { replay_cluster_id } => {
                self.case_loading = false;
                self.open_case_replays.remove(&replay_cluster_id);
                self.case_replay_logs.remove(&replay_cluster_id);
                self.impersonation_by_cluster.remove(&replay_cluster_id);
                self.clusters.remove(&replay_cluster_id);
                self.cluster_order.retain(|cid| cid != &replay_cluster_id);
                self.selected_clusters
                    .retain(|cid| cid != &replay_cluster_id);
                if self.active_cluster.as_ref() == Some(&replay_cluster_id) {
                    let next = self
                        .cluster_order
                        .iter()
                        .find(|cid| !Self::is_replay_cluster_id(cid))
                        .or_else(|| self.cluster_order.first())
                        .cloned();
                    if let Some(next_cid) = next {
                        self.select_cluster_local(next_cid);
                    } else {
                        self.active_cluster = None;
                        self.selected_clusters.clear();
                        self.clear_cluster_scoped_diagnostics();
                        self.sync_active_replay_summary();
                    }
                    self.inspector.zeroize_sensitive();
                    self.inspector.open = false;
                    #[cfg(feature = "rune-ui")]
                    self.widgets.inspector_pane.set_open(false);
                } else {
                    self.sync_active_replay_summary();
                }
            }
            CoreEvent::IncidentCaseLogsLoaded {
                replay_cluster_id,
                excerpts,
            } => {
                self.case_replay_logs.insert(replay_cluster_id, excerpts);
            }
            CoreEvent::WarningToast(msg) => {
                self.push_toast(GuiToastLevel::Warn, "Clustivo", msg);
            }
            CoreEvent::Error(err) => {
                // DR-38: Clear transient modal loading flags and surface Break-Glass error inline.
                self.global_search.loading = false;
                self.pod_resize_modal.loading = false;
                if self.image_layer_loading {
                    self.image_layer_loading = false;
                    self.image_layer_error = Some(err.message.clone());
                }
                if self.compare_loading {
                    self.compare_loading = false;
                    self.compare_error = Some(err.message.clone());
                }
                if self.rca_loading {
                    self.rca_loading = false;
                    self.rca_error = Some(err.message.clone());
                }
                if self.pcr_loading {
                    self.pcr_loading = false;
                    self.pcr_error = Some(err.message.clone());
                }
                if self.kueue_loading {
                    self.kueue_loading = false;
                    self.kueue_error = Some(err.message.clone());
                }
                if self.helm_live_drift_loading {
                    self.helm_live_drift_loading = false;
                    self.helm_live_drift_error = Some(err.message.clone());
                }
                if self.http_diag_loading {
                    self.http_diag_loading = false;
                    self.http_diag_error = Some(err.message.clone());
                }
                if self.impersonation_modal_open {
                    self.impersonation_error = Some(err.message.clone());
                }
                if self.break_glass_modal.open {
                    self.break_glass_modal.error = Some(err.message.clone());
                }
                if self.wasm_catalog_loading {
                    self.wasm_catalog_loading = false;
                    self.wasm_catalog_error = Some(err.message.clone());
                }
                if self.billing_loading {
                    self.billing_loading = false;
                    self.billing_error = Some(err.message.clone());
                }
                if self.case_loading || self.case_export_modal_open || self.case_open_modal_open {
                    self.case_loading = false;
                    self.case_modal_error = Some(err.message.clone());
                    self.zeroize_case_passphrases();
                }
                // F-17.4: Always clear quitting_for_update on backend error so tray-close behavior stays intact.
                if self.quitting_for_update {
                    self.quitting_for_update = false;
                    self.update_restart_confirm_armed = false;
                }
                // F-17: A failed update check/download surfaces as `CoreEvent::Error` from the
                // command slot. Without resetting the transient state, the UI stays stuck on
                // "Checking…" / "Downloading…" forever with no version shown.
                if matches!(
                    self.update_state,
                    clustivo_types::UpdateState::Checking
                        | clustivo_types::UpdateState::Downloading(_)
                        | clustivo_types::UpdateState::Verifying { .. }
                ) {
                    let failed = clustivo_types::UpdateState::Error {
                        message: err.message.clone(),
                    };
                    self.update_state = failed.clone();
                    self.update_status.state = failed;
                    self.update_progress = None;
                }
                // F-06.4 / GUI-07: Scope 409 conflict-merge trigger strictly to a pending `ApplyYaml`
                // on the currently open Inspector matching the same key, and schedule `FetchResourceFull`
                // to populate true `latest_live_yaml`.
                let is_conflict = err.kind == ErrorKind::Conflict
                    || err.message.contains("409")
                    || err.message.contains("resourceVersion")
                    || err.message.to_ascii_lowercase().contains("conflict");
                if is_conflict
                    && self.inspector.open
                    && let Some(pending_key) = self.pending_apply_yaml_key.take()
                    && self.inspector.key.as_ref() == Some(&pending_key)
                    && !self.inspector.yaml_draft.is_empty()
                {
                    let base = self.inspector.yaml.clone();
                    let mine = self.inspector.yaml_draft.clone();
                    let live = base.clone();
                    self.inspector.conflict_merge = Some(ConflictMergeState {
                        base_yaml: base,
                        user_edited_yaml: mine.clone(),
                        latest_live_yaml: live.clone(),
                        error_message: err.message.clone(),
                    });
                    self.pending_conflict_refetch = Some(pending_key);
                    self.inspector.tab = InspectorTab::Diff;
                    self.inspector.diff_sub_mode = DiffSubMode::ManifestDiff;
                    self.inspector.diff_title = "3-Way Conflict Merge (409)".to_owned();
                    self.inspector.diff_left_label = "Latest Live".to_owned();
                    self.inspector.diff_right_label = "Your Edited Draft".to_owned();
                    self.inspector.diff_left = live.clone();
                    self.inspector.diff_right = mine.clone();
                    #[cfg(feature = "rune-ui")]
                    self.set_yaml_diff_cached("409-conflict-merge.yaml", &live, &mine);
                }
                let msg_lower = err.message.to_ascii_lowercase();
                let is_preconnect_race = err.kind == ErrorKind::Network
                    && err.message.contains("cluster ")
                    && err.message.contains(" is not connected")
                    && {
                        let named_cid = err.message.find("is not connected").and_then(|idx| {
                            let prefix = err.message[..idx].trim_end();
                            let raw = prefix
                                .rsplit_once("cluster")
                                .map(|(_, tail)| tail.trim())
                                .unwrap_or("");
                            let cleaned = raw
                                .trim_matches(|c: char| matches!(c, '\'' | '"' | '`' | ':' | ','))
                                .trim();
                            (!cleaned.is_empty()).then(|| ClusterId::from(cleaned))
                        });
                        match named_cid {
                            Some(cid) => self.clusters.get(&cid).is_some_and(|cs| {
                                matches!(
                                    cs.entry.connection_state,
                                    ClusterConnectionState::Connecting
                                )
                            }),
                            None => false,
                        }
                    };
                let suppress_synthetic = matches!(
                    err.kind,
                    ErrorKind::Cancelled | ErrorKind::UpdateCheckUnavailable
                ) || (err.kind == ErrorKind::NotFound
                    && (msg_lower.contains("container not found")
                        || msg_lower.contains("is not valid for pod")
                        || (msg_lower.contains("terminal session ")
                            && msg_lower.contains(" not active"))))
                    || is_preconnect_race;
                if !suppress_synthetic {
                    let ts = self.reference_now_ms.unwrap_or_else(now_epoch_ms);
                    let synthetic = AppErrorLogEntry {
                        id: 0,
                        timestamp_epoch_ms: ts,
                        severity: AppErrorSeverity::Error,
                        source: AppErrorSource::Core,
                        target: "clustivo_core::error".to_owned(),
                        error_kind: Some(err.kind),
                        error_code: None,
                        os_errno: None,
                        cluster_id: self.active_cluster.clone(),
                        message: SafetyGuard::redact_text_secrets(&err.message),
                        detail: err.detail.as_deref().map(SafetyGuard::redact_text_secrets),
                        callsite: None,
                        thread_name: None,
                        span_trace: Vec::new(),
                        session_id: current_session_id().map(str::to_owned),
                        app_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
                        schema_version: Some(LATEST_SCHEMA_VERSION),
                        origin: AppErrorLogOrigin::Live,
                        occurrence_count: 1,
                        first_seen_epoch_ms: Some(ts),
                        last_seen_epoch_ms: Some(ts),
                    };
                    self.push_app_error_log(synthetic);
                }
                self.status_message = err.to_string();
                if self.bulk_mutation_progress.is_some() {
                    self.record_bulk_mutation_outcome(false, Some(&err.message));
                } else {
                    self.push_toast(GuiToastLevel::Error, format!("{:?}", err.kind), err.message);
                }
            }
        }
        self.bump_revision();
        true
    }

    // -------------------------------------------------------------------------
    // Application Error Logs & Diagnostics state helpers (F-18)
    // -------------------------------------------------------------------------

    /// Resets the unread error badge count (called whenever navigating to `ActiveView::ErrorLogs`).
    pub fn mark_app_errors_read(&mut self) {
        self.unread_error_count = 0;
    }

    /// Builds an [`AppErrorLogFilter`] reflecting the current Error Logs view toolbar filters.
    #[must_use]
    pub fn current_error_log_filter(&self) -> AppErrorLogFilter {
        let search_query = {
            let trimmed = self.app_error_search.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        };
        AppErrorLogFilter {
            min_severity: None,
            exact_severity: self.app_error_severity_filter,
            source: self.app_error_source_filter,
            session: self.app_error_session_filter,
            cluster_id: None,
            search_query,
            limit: MAX_GUI_APP_ERROR_LOGS,
        }
    }

    /// Allocates a collision-free synthetic ID with the high bit (`1u64 << 63`) set so
    /// live/synthesized UI entries never collide with SQLite row IDs.
    pub fn alloc_synthetic_error_id(&mut self) -> u64 {
        let id = self.next_synthetic_error_id | SYNTHETIC_ERROR_ID_BIT;
        let next_low = (id & !SYNTHETIC_ERROR_ID_BIT).wrapping_add(1).max(1);
        self.next_synthetic_error_id = SYNTHETIC_ERROR_ID_BIT | next_low;
        id
    }

    /// Pushes or burst-collapses a single [`AppErrorLogEntry`] into `app_error_logs`.
    ///
    /// - Drops entries older than or equal to `app_errors_cleared_after_ms`.
    /// - Suppresses duplicate echoes within ±2s across origins (e.g. `CoreEvent::Error`
    ///   following `CoreEvent::AppErrorLogRecorded`) without double-counting occurrences.
    /// - Collapses repeated identical bursts within 60s (`×N`), preserving `first_seen_epoch_ms`.
    /// - Increments `unread_error_count` iff `entry.severity.is_error_like()` and
    ///   `self.active_view != ActiveView::ErrorLogs`.
    pub fn push_app_error_log(&mut self, mut entry: AppErrorLogEntry) -> bool {
        if let Some(cutoff) = self.app_errors_cleared_after_ms
            && entry.timestamp_epoch_ms <= cutoff
        {
            return false;
        }

        entry.occurrence_count = entry.occurrence_count.max(1);
        if entry.first_seen_epoch_ms.is_none() {
            entry.first_seen_epoch_ms = Some(entry.timestamp_epoch_ms);
        }
        if entry.last_seen_epoch_ms.is_none() {
            entry.last_seen_epoch_ms = Some(entry.timestamp_epoch_ms);
        }

        let scan_limit = self.app_error_logs.len().min(32);

        // 1. Exact non-zero ID match (e.g., live ring updated an existing entry in-place).
        if entry.id != 0
            && let Some(existing) = self
                .app_error_logs
                .iter_mut()
                .take(scan_limit)
                .find(|e| e.id == entry.id && e.origin == entry.origin)
        {
            let prev_count = existing.occurrence_count;
            let new_count = prev_count.max(entry.occurrence_count);
            let grew = new_count > prev_count;
            existing.occurrence_count = new_count;
            existing.timestamp_epoch_ms = existing.timestamp_epoch_ms.max(entry.timestamp_epoch_ms);
            if let (Some(a), Some(b)) = (existing.first_seen_epoch_ms, entry.first_seen_epoch_ms) {
                existing.first_seen_epoch_ms = Some(a.min(b));
            }
            if let (Some(a), Some(b)) = (existing.last_seen_epoch_ms, entry.last_seen_epoch_ms) {
                existing.last_seen_epoch_ms = Some(a.max(b));
            }
            existing.detail =
                merge_burst_detail(existing.detail.as_deref(), entry.detail.as_deref());
            if existing.error_code.is_none() {
                existing.error_code = entry.error_code;
            }
            if existing.callsite.is_none() {
                existing.callsite = entry.callsite;
            }
            if existing.span_trace.is_empty() && !entry.span_trace.is_empty() {
                existing.span_trace = entry.span_trace;
            }
            if grew
                && existing.severity.is_error_like()
                && self.active_view != ActiveView::ErrorLogs
            {
                self.unread_error_count = self.unread_error_count.saturating_add(1);
            }
            self.sort_and_cap_app_error_logs();
            return true;
        }

        // 2. Echo suppression within ±2s across origins (e.g. CoreEvent::Error after AppErrorLogRecorded,
        // or SQLite persisted echo of a live entry).
        if let Some(existing) = self
            .app_error_logs
            .iter_mut()
            .take(scan_limit)
            .find(|prev| {
                prev.severity == entry.severity
                    && prev.message == entry.message
                    && (prev.timestamp_epoch_ms - entry.timestamp_epoch_ms).abs()
                        <= APP_ERROR_ECHO_WINDOW_MS
                    && (prev.origin != entry.origin
                        || (entry.id == 0 && prev.target != entry.target))
            })
        {
            existing.occurrence_count = existing.occurrence_count.max(entry.occurrence_count);
            existing.timestamp_epoch_ms = existing.timestamp_epoch_ms.max(entry.timestamp_epoch_ms);
            if existing.error_kind.is_none() {
                existing.error_kind = entry.error_kind;
            }
            if existing.error_code.is_none() {
                existing.error_code = entry.error_code;
            }
            if existing.detail.is_none() {
                existing.detail = entry.detail;
            }
            if existing.callsite.is_none() {
                existing.callsite = entry.callsite;
            }
            if existing.span_trace.is_empty() && !entry.span_trace.is_empty() {
                existing.span_trace = entry.span_trace;
            }
            return true;
        }

        // 3. Burst collapse within 60s for identical `(severity, source, target, message, callsite, cluster_id)`.
        if let Some(existing) = self
            .app_error_logs
            .iter_mut()
            .take(scan_limit)
            .find(|prev| {
                prev.severity == entry.severity
                    && prev.source == entry.source
                    && prev.target == entry.target
                    && prev.message == entry.message
                    && prev.callsite == entry.callsite
                    && prev.cluster_id == entry.cluster_id
                    && (entry.timestamp_epoch_ms - prev.timestamp_epoch_ms).abs()
                        <= APP_ERROR_BURST_COLLAPSE_WINDOW_MS
            })
        {
            let add_count = if entry.occurrence_count > existing.occurrence_count
                && entry.origin == AppErrorLogOrigin::Live
                && entry.id != 0
            {
                // Live ring already collapsed and emitted updated total count with a fresh monotonic ID.
                entry.occurrence_count - existing.occurrence_count
            } else {
                entry.occurrence_count
            };
            existing.occurrence_count = existing.occurrence_count.saturating_add(add_count);
            let prev_first = existing
                .first_seen_epoch_ms
                .unwrap_or(existing.timestamp_epoch_ms);
            let inc_first = entry
                .first_seen_epoch_ms
                .unwrap_or(entry.timestamp_epoch_ms);
            let prev_last = existing
                .last_seen_epoch_ms
                .unwrap_or(existing.timestamp_epoch_ms);
            let inc_last = entry.last_seen_epoch_ms.unwrap_or(entry.timestamp_epoch_ms);
            existing.first_seen_epoch_ms = Some(prev_first.min(inc_first));
            existing.last_seen_epoch_ms = Some(prev_last.max(inc_last));
            existing.timestamp_epoch_ms = existing.timestamp_epoch_ms.max(entry.timestamp_epoch_ms);
            existing.detail =
                merge_burst_detail(existing.detail.as_deref(), entry.detail.as_deref());
            if existing.error_code.is_none() {
                existing.error_code = entry.error_code;
            }
            if existing.os_errno.is_none() {
                existing.os_errno = entry.os_errno;
            }
            if existing.span_trace.is_empty() && !entry.span_trace.is_empty() {
                existing.span_trace = entry.span_trace;
            }
            if add_count > 0
                && existing.severity.is_error_like()
                && self.active_view != ActiveView::ErrorLogs
            {
                self.unread_error_count = self.unread_error_count.saturating_add(1);
            }
            self.sort_and_cap_app_error_logs();
            return true;
        }

        // 4. Fresh entry: assign unique synthetic ID if `id == 0` or colliding with an existing record.
        let id_collides = entry.id == 0 || self.app_error_logs.iter().any(|e| e.id == entry.id);
        if id_collides {
            entry.id = self.alloc_synthetic_error_id();
        }
        let is_err_like = entry.severity.is_error_like();
        self.app_error_logs.insert(0, entry);
        self.sort_and_cap_app_error_logs();
        self.app_error_total_stored = self.app_error_total_stored.max(self.app_error_logs.len());
        if is_err_like && self.active_view != ActiveView::ErrorLogs {
            self.unread_error_count = self.unread_error_count.saturating_add(1);
        }
        true
    }

    /// Merges backend-loaded error logs (`AppErrorLogsLoaded`) with any live entries,
    /// preserving `selected_app_error_id` and respecting `app_errors_cleared_after_ms`.
    pub fn merge_app_error_logs(
        &mut self,
        entries: Vec<AppErrorLogEntry>,
        total_stored: usize,
        log_file_path: String,
    ) {
        self.app_error_total_stored = total_stored;
        if !log_file_path.trim().is_empty() {
            self.app_error_log_file_path = log_file_path;
        }

        let cutoff = self.app_errors_cleared_after_ms;
        let prev_live: Vec<AppErrorLogEntry> = self
            .app_error_logs
            .iter()
            .filter(|e| {
                e.origin == AppErrorLogOrigin::Live
                    && cutoff.is_none_or(|c| e.timestamp_epoch_ms > c)
            })
            .cloned()
            .collect();

        let mut merged: Vec<AppErrorLogEntry> = Vec::with_capacity(entries.len() + prev_live.len());
        for mut item in entries {
            if cutoff.is_some_and(|c| item.timestamp_epoch_ms <= c) {
                continue;
            }
            if item.id == 0 || merged.iter().any(|e| e.id == item.id) {
                item.id = self.alloc_synthetic_error_id();
            }
            merged.push(item);
        }

        for mut live in prev_live {
            let echoed = merged.iter_mut().find(|existing| {
                existing.severity == live.severity
                    && existing.message == live.message
                    && (existing.timestamp_epoch_ms - live.timestamp_epoch_ms).abs()
                        <= APP_ERROR_ECHO_WINDOW_MS
            });
            if let Some(existing) = echoed {
                existing.occurrence_count = existing.occurrence_count.max(live.occurrence_count);
                if existing.detail.is_none() {
                    existing.detail = live.detail;
                }
                if existing.span_trace.is_empty() && !live.span_trace.is_empty() {
                    existing.span_trace = live.span_trace;
                }
                if self.selected_app_error_id == Some(live.id) {
                    self.selected_app_error_id = Some(existing.id);
                }
            } else {
                if live.id == 0 || merged.iter().any(|e| e.id == live.id) {
                    live.id = self.alloc_synthetic_error_id();
                }
                merged.push(live);
            }
        }

        self.app_error_logs = merged;
        self.sort_and_cap_app_error_logs();

        if let Some(sel) = self.selected_app_error_id
            && !self.app_error_logs.iter().any(|e| e.id == sel)
        {
            self.selected_app_error_id = None;
            self.app_error_detail_modal_open = false;
        }
    }

    /// Applies `CoreEvent::AppErrorLogsCleared` (or optimistic local clear).
    pub fn apply_app_error_logs_cleared(&mut self, deleted_rows: usize, cleared_at_epoch_ms: i64) {
        self.app_error_logs.clear();
        self.app_error_total_stored = 0;
        self.app_errors_cleared_after_ms = Some(
            self.app_errors_cleared_after_ms
                .map_or(cleared_at_epoch_ms, |prev| prev.max(cleared_at_epoch_ms)),
        );
        self.unread_error_count = 0;
        self.selected_app_error_id = None;
        self.app_error_detail_modal_open = false;
        self.app_error_raw_detail_expanded.clear();
        self.app_error_page = 0;

        let lang = self.config.language;
        let count_str = deleted_rows.to_string();
        let msg = clustivo_i18n::tr_fmt(lang, "error_logs.toast_cleared", &[("count", &count_str)]);
        self.push_toast(
            GuiToastLevel::Success,
            clustivo_i18n::tr(lang, "nav.error_logs"),
            msg,
        );
    }

    /// Drains newly recorded entries from `ring` since `self.last_drained_diagnostic_id`,
    /// respecting `app_errors_cleared_after_ms`.
    pub fn drain_live_diagnostics_from(&mut self, ring: &DiagnosticRingBuffer) -> bool {
        let fresh = ring.entries_since(self.last_drained_diagnostic_id);
        if fresh.is_empty() {
            return false;
        }
        let mut changed = false;
        for entry in fresh {
            self.last_drained_diagnostic_id = self.last_drained_diagnostic_id.max(entry.id);
            if self.push_app_error_log(entry) {
                changed = true;
            }
        }
        if changed {
            self.bump_revision();
        }
        changed
    }

    /// Drains newly recorded entries from the process-wide [`global_diagnostic_ring`].
    pub fn drain_global_live_diagnostics(&mut self) -> bool {
        self.drain_live_diagnostics_from(global_diagnostic_ring())
    }

    fn sort_and_cap_app_error_logs(&mut self) {
        self.app_error_logs.sort_by(|a, b| {
            b.timestamp_epoch_ms
                .cmp(&a.timestamp_epoch_ms)
                .then_with(|| b.id.cmp(&a.id))
        });
        if self.app_error_logs.len() > MAX_GUI_APP_ERROR_LOGS {
            self.app_error_logs.truncate(MAX_GUI_APP_ERROR_LOGS);
        }
    }

    /// Returns whether `entry` belongs to the current process session.
    #[must_use]
    pub fn is_current_session_error(entry: &AppErrorLogEntry) -> bool {
        if entry.origin == AppErrorLogOrigin::Live {
            return true;
        }
        current_session_id().is_some_and(|sid| entry.session_id.as_deref() == Some(sid))
    }

    /// Returns all currently loaded error logs matching the active UI severity, source,
    /// session, and text search filters.
    #[must_use]
    pub fn filtered_app_error_logs(&self) -> Vec<&AppErrorLogEntry> {
        let needle = self.app_error_search.trim().to_ascii_lowercase();
        self.app_error_logs
            .iter()
            .filter(|entry| {
                if let Some(sev) = self.app_error_severity_filter {
                    let matches_sev = match sev {
                        AppErrorSeverity::Error => entry.severity.is_error_like(),
                        other => entry.severity == other,
                    };
                    if !matches_sev {
                        return false;
                    }
                }
                if let Some(src) = self.app_error_source_filter
                    && entry.source != src
                {
                    return false;
                }
                match self.app_error_session_filter {
                    AppErrorSessionFilter::All => {}
                    AppErrorSessionFilter::CurrentSession => {
                        if !Self::is_current_session_error(entry) {
                            return false;
                        }
                    }
                    AppErrorSessionFilter::History => {
                        if Self::is_current_session_error(entry) {
                            return false;
                        }
                    }
                }
                if !needle.is_empty() {
                    let hit = entry.message.to_ascii_lowercase().contains(&needle)
                        || entry.target.to_ascii_lowercase().contains(&needle)
                        || entry
                            .error_code
                            .as_deref()
                            .is_some_and(|c| c.to_ascii_lowercase().contains(&needle))
                        || entry
                            .cluster_id
                            .as_ref()
                            .is_some_and(|c| c.0.to_ascii_lowercase().contains(&needle))
                        || entry
                            .detail
                            .as_deref()
                            .is_some_and(|d| d.to_ascii_lowercase().contains(&needle))
                        || entry
                            .callsite
                            .as_deref()
                            .is_some_and(|c| c.to_ascii_lowercase().contains(&needle));
                    if !hit {
                        return false;
                    }
                }
                true
            })
            .collect()
    }

    /// Returns `(all, errors_and_panics, warnings, info)` counts across all loaded entries.
    #[must_use]
    pub fn app_error_severity_counts(&self) -> (usize, usize, usize, usize) {
        let mut errs = 0;
        let mut warns = 0;
        let mut infos = 0;
        for e in &self.app_error_logs {
            match e.severity {
                AppErrorSeverity::Error | AppErrorSeverity::Panic => errs += 1,
                AppErrorSeverity::Warn => warns += 1,
                AppErrorSeverity::Info => infos += 1,
            }
        }
        (self.app_error_logs.len(), errs, warns, infos)
    }

    /// Returns `(current_session, history)` counts across all loaded entries.
    #[must_use]
    pub fn app_error_session_counts(&self) -> (usize, usize) {
        let live = self
            .app_error_logs
            .iter()
            .filter(|e| Self::is_current_session_error(e))
            .count();
        (live, self.app_error_logs.len().saturating_sub(live))
    }

    /// Returns the currently selected [`AppErrorLogEntry`], if any.
    #[must_use]
    pub fn selected_app_error_entry(&self) -> Option<&AppErrorLogEntry> {
        let id = self.selected_app_error_id?;
        self.app_error_logs.iter().find(|e| e.id == id)
    }

    /// Moves keyboard selection up/down within the filtered Error Logs list.
    pub fn move_error_log_selection(&mut self, delta: isize) {
        let filtered: Vec<u64> = self
            .filtered_app_error_logs()
            .iter()
            .map(|e| e.id)
            .collect();
        if filtered.is_empty() {
            self.selected_app_error_id = None;
            return;
        }
        let current_idx = self
            .selected_app_error_id
            .and_then(|id| filtered.iter().position(|&eid| eid == id));
        let next_idx = match current_idx {
            Some(idx) => {
                if delta >= 0 {
                    (idx + delta as usize).min(filtered.len() - 1)
                } else {
                    idx.saturating_sub(delta.unsigned_abs())
                }
            }
            None => 0,
        };
        self.selected_app_error_id = Some(filtered[next_idx]);
        self.app_error_page = next_idx / ERROR_LOGS_PAGE_SIZE;
        self.bump_revision();
    }

    /// Constructs a zero-syscall [`ClustivoDiagnosticEnv`] snapshot for bug reports and bundles.
    #[must_use]
    pub fn build_diagnostic_env(&self) -> ClustivoDiagnosticEnv {
        let connected_clusters = self
            .clusters
            .values()
            .filter(|cs| matches!(cs.entry.connection_state, ClusterConnectionState::Connected))
            .count();
        let theme = match self.config.theme {
            ThemeKind::Adaptive => "adaptive",
            ThemeKind::StudioLight => "studio_light",
            ThemeKind::HighContrast => "high_contrast",
            ThemeKind::K9sDense => "k9s_dense",
        };
        ClustivoDiagnosticEnv {
            app_version: env!("CARGO_PKG_VERSION").to_owned(),
            build_target: current_build_target(),
            git_sha: current_git_sha(),
            session_id: current_session_id().map(str::to_owned),
            sqlite_schema_version: LATEST_SCHEMA_VERSION,
            os_arch: format!("{:?}/{}", self.profile.os, self.profile.arch),
            connected_clusters,
            global_read_only: self.config.global_read_only,
            theme: theme.to_owned(),
            locale: self.config.language.code().to_owned(),
            active_view: Some(format!("{:?}", self.active_view)),
            breadcrumbs: global_breadcrumbs().snapshot(),
        }
    }

    fn apply_log_chunk(&mut self, chunk: LogChunk) {
        let stream_changed = self.logs.active_stream_id.as_ref() != Some(&chunk.stream_id);
        self.logs.active_stream_id = Some(chunk.stream_id);
        if stream_changed {
            self.logs.buffer_generation = self.logs.buffer_generation.wrapping_add(1).max(1);
        }
        self.logs.active_pod_count = chunk.active_pod_count;
        self.logs.total_matching_pods = chunk.total_matching_pods;
        if !chunk.notices.is_empty() {
            self.logs.notices = chunk.notices;
        }
        for line in chunk.lines {
            self.logs.total_bytes = self
                .logs
                .total_bytes
                .saturating_add(log_line_byte_size(&line));
            self.logs.lines.push_back(line);
        }
        while self.logs.lines.len() > MAX_LOG_RING_LINES
            || (self.logs.total_bytes > MAX_LOG_RING_BYTES && self.logs.lines.len() > 1)
        {
            if let Some(evicted) = self.logs.lines.pop_front() {
                self.logs.total_bytes = self
                    .logs
                    .total_bytes
                    .saturating_sub(log_line_byte_size(&evicted));
            } else {
                break;
            }
        }
    }

    /// Returns `true` when an update is available or staged and not skipped by the user.
    #[must_use]
    pub fn has_actionable_update(&self) -> bool {
        match &self.update_state {
            clustivo_types::UpdateState::Available(info)
            | clustivo_types::UpdateState::ExternallyManaged {
                release: Some(info),
                ..
            } => !self
                .config
                .update_settings
                .is_version_skipped(&info.latest_version),
            clustivo_types::UpdateState::StagedReady { .. } => true,
            _ => false,
        }
    }

    /// Emits a one-shot in-app toast + queued OS desktop notification per newly discovered
    /// non-skipped update version.
    pub fn maybe_notify_update_available(&mut self, state: &clustivo_types::UpdateState) {
        let info = match state {
            clustivo_types::UpdateState::Available(info)
            | clustivo_types::UpdateState::ExternallyManaged {
                release: Some(info),
                ..
            } => info,
            _ => return,
        };
        if self
            .config
            .update_settings
            .is_version_skipped(&info.latest_version)
        {
            return;
        }
        if self.last_notified_update_version.as_deref() == Some(info.latest_version.as_str()) {
            return;
        }
        self.last_notified_update_version = Some(info.latest_version.clone());
        let lang = self.config.language;
        let title = clustivo_i18n::tr(lang, "updates.title").to_owned();
        let body = clustivo_i18n::tr_fmt(
            lang,
            "updates.notify_available",
            &[("version", info.latest_version.as_str())],
        );
        self.push_toast(GuiToastLevel::Info, title.clone(), body.clone());
        if self.config.desktop_notifications.enabled {
            self.pending_desktop_notification = Some((title, body));
        }
    }

    /// Requests off-thread refresh of `update-trampoline.log` tail and SQLite DB/WAL stats.
    pub fn request_updates_diagnostics_refresh(&mut self) {
        self.pending_trampoline_log_refresh = true;
        self.pending_db_storage_stats_refresh = true;
    }

    /// Requests off-thread refresh of the 24-hour `app_error_logs` severity & top-cluster summary.
    pub fn request_error_log_summary_refresh(&mut self) {
        self.pending_error_log_summary_refresh = true;
    }

    /// Updates cached daemon status and emits transition toasts once status changes (`DR-38`).
    fn update_daemon_status(&mut self, status: DaemonStatusInfo) {
        let was_running = self.daemon_status.running;
        let prev_pid = self.daemon_status.pid;
        let now_running = status.running;
        let new_pid = status.pid;
        self.daemon_status = status;
        let lang = self.config.language;
        if was_running && !now_running {
            self.push_toast(
                GuiToastLevel::Info,
                clustivo_i18n::tr(lang, "daemon.card_title"),
                clustivo_i18n::tr(lang, "daemon.toast.stopped"),
            );
        } else if !was_running && now_running {
            self.push_toast(
                GuiToastLevel::Info,
                clustivo_i18n::tr(lang, "daemon.card_title"),
                clustivo_i18n::tr(lang, "daemon.toast.started"),
            );
        } else if was_running
            && now_running
            && prev_pid.is_some()
            && new_pid.is_some()
            && prev_pid != new_pid
        {
            self.push_toast(
                GuiToastLevel::Info,
                clustivo_i18n::tr(lang, "daemon.card_title"),
                clustivo_i18n::tr(lang, "daemon.toast.restarted"),
            );
        }
    }

    /// Applies a real-time [`clustivo_core::daemon::DaemonPushPayload`] pushed over the `F-19`
    /// daemon Pub/Sub stream (`DaemonTopicSet::all()`).
    pub fn apply_daemon_push_payload(
        &mut self,
        payload: clustivo_core::daemon::DaemonPushPayload,
    ) -> bool {
        use clustivo_core::daemon::DaemonPushPayload;
        match payload {
            DaemonPushPayload::DaemonStatus(status) => {
                self.update_daemon_status(status);
                self.bump_revision();
                true
            }
            DaemonPushPayload::ClusterState {
                cluster_id,
                state,
                version,
            } => self.apply_core_event(CoreEvent::ClusterStateChanged {
                cluster_id,
                state,
                version,
            }),
            DaemonPushPayload::CatalogUpdated(entries) => {
                self.apply_core_event(CoreEvent::CatalogUpdated(entries))
            }
            DaemonPushPayload::PortForwardSnapshot(statuses) => {
                self.port_forwards.clear();
                for status in statuses {
                    self.port_forwards.insert(status.spec.id.clone(), status);
                }
                self.prune_stopped_port_forwards();
                self.bump_revision();
                true
            }
            DaemonPushPayload::PortForwardUpdated(status) => {
                self.apply_core_event(CoreEvent::PortForwardUpdated(Box::new(status)))
            }
            DaemonPushPayload::McpStatus(mcp) => {
                self.apply_core_event(CoreEvent::McpServerStatus(mcp))
            }
            DaemonPushPayload::ErrorLog(entry) => {
                self.apply_core_event(CoreEvent::AppErrorLogRecorded(Box::new(entry)))
            }
            DaemonPushPayload::BreakGlassState(states) => {
                self.apply_core_event(CoreEvent::BreakGlassStateUpdated(states))
            }
            DaemonPushPayload::WebServerStatus(ws) => {
                self.apply_core_event(CoreEvent::WebServerStatusUpdated(ws))
            }
            DaemonPushPayload::RuntimeSecurityAlerts { cluster_id, alerts } => {
                self.apply_core_event(CoreEvent::RuntimeSecurityAlertsBatch { cluster_id, alerts })
            }
        }
    }

    /// Reports a friendly error toast from an [`AppError`].
    pub fn report_error(&mut self, err: &AppError) {
        self.status_message = err.to_string();
        self.push_toast(
            GuiToastLevel::Error,
            format!("{:?}", err.kind),
            err.message.clone(),
        );
    }
}

/// Computes directed downstream blast-radius node IDs from `anchor` over `graph` (`BUG-02`):
/// follows outgoing edges transitively plus direct 1-hop incoming `Route` / `Selector` edges,
/// matching `clustivo_analysis::topology::compute_blast_radius_indices`.
#[must_use]
pub fn reachable_downstream_nodes(graph: &TopologyGraph, anchor: &str) -> BTreeSet<String> {
    let mut impacted = BTreeSet::new();
    let mut queue = VecDeque::new();
    impacted.insert(anchor.to_owned());
    queue.push_back(anchor.to_owned());

    while let Some(curr) = queue.pop_front() {
        for edge in &graph.edges {
            if edge.from == curr && impacted.insert(edge.to.clone()) {
                queue.push_back(edge.to.clone());
            }
        }
    }
    for edge in &graph.edges {
        if edge.to == anchor
            && matches!(
                edge.relation,
                clustivo_types::TopologyRelationKind::Route
                    | clustivo_types::TopologyRelationKind::Selector
            )
        {
            impacted.insert(edge.from.clone());
        }
    }
    impacted
}

/// Returns the effective status string for a resource (preferring Derived Worst-Pod Status on workloads).
#[must_use]
pub fn effective_status_label(record: &ResourceRecord) -> String {
    if let Some(derived) = &record.derived_pod_health
        && !derived.worst_state.is_empty()
    {
        return derived.compact_label();
    }
    record.status_phase.clone()
}

/// Returns `true` when `record` is healthy enough to be hidden by Error Zoom.
#[must_use]
pub fn is_healthy_record(record: &ResourceRecord) -> bool {
    record.health == HealthLevel::Healthy && record.restarts.unwrap_or(0) < 3
}

fn parse_hex_rgb(raw: &str) -> Option<(u8, u8, u8)> {
    let hex = raw.trim().trim_start_matches('#');
    if hex.len() != 6 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
    let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
    let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
    Some((r, g, b))
}

fn is_hex_hash_token(tok: &str) -> bool {
    tok.len() >= 8 && tok.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_noise_cluster_token(tok: &str) -> bool {
    matches!(
        tok,
        "admin"
            | "cluster"
            | "clusters"
            | "context"
            | "default"
            | "arn"
            | "aws"
            | "eks"
            | "gke"
            | "aks"
            | "kubernetes"
            | "k8s"
            | "kube"
            | "user"
    ) || is_hex_hash_token(tok)
}

fn tokenize_cluster_name_for_badge(name: &str) -> Vec<String> {
    let raw: Vec<String> = name
        .split(|c: char| !c.is_alphanumeric())
        .filter(|part| !part.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    let filtered: Vec<String> = raw
        .iter()
        .filter(|tok| !is_noise_cluster_token(tok))
        .cloned()
        .collect();
    if filtered.is_empty() { raw } else { filtered }
}

fn derive_short_cluster_badge(tokens: &[String], fallback_name: &str) -> String {
    if let Some(first) = tokens.first() {
        let env_short = match first.as_str() {
            "prod" | "production" | "prd" => Some("PRD"),
            "nonprod" | "nprd" | "nonproduction" => Some("NPR"),
            "staging" | "stage" | "stg" => Some("STG"),
            "cicd" | "ci" => Some("CI"),
            "cd" => Some("CD"),
            "dev" | "development" => Some("DEV"),
            "uat" => Some("UAT"),
            "qa" => Some("QA"),
            "test" | "testing" | "tst" => Some("TST"),
            "sandbox" | "sbx" => Some("SBX"),
            "infra" | "infrastructure" => Some("INF"),
            "ops" => Some("OPS"),
            "mgmt" | "management" => Some("MGT"),
            "shared" => Some("SHR"),
            "local" => Some("LOC"),
            _ => None,
        };
        if let Some(code) = env_short {
            return code.to_owned();
        }
        if tokens.len() == 1 {
            let take_n = if first.len() >= 3 { 3 } else { first.len() };
            let s: String = first.chars().take(take_n).collect();
            return s.to_ascii_uppercase();
        }
        // Multiple distinguishing tokens: take first char of first 2–3 tokens (preserving trailing digit).
        let mut code = String::with_capacity(3);
        for tok in tokens.iter().take(3) {
            if let Some(ch) = tok.chars().next() {
                code.push(ch.to_ascii_uppercase());
            }
        }
        if !code.is_empty() {
            return code;
        }
    }
    let clean: String = fallback_name
        .chars()
        .filter(|c| c.is_alphanumeric())
        .take(2)
        .collect();
    if clean.is_empty() {
        "K8".to_owned()
    } else {
        clean.to_ascii_uppercase()
    }
}

impl Drop for GuiState {
    fn drop(&mut self) {
        zeroize_string(&mut self.case_export_passphrase);
        zeroize_string(&mut self.case_open_passphrase);
    }
}

#[cfg(test)]
mod tests {
    use clustivo_core::mock_seed::default_mock_config;
    use clustivo_core::{CoreBackend, MockCoreBackend, PROD_CLUSTER_ID, STAGING_CLUSTER_ID};
    use clustivo_types::{
        ClusterId, CoreCommand, DerivedPodHealth, HealthLevel, ObjectKey, ResourceKindRef,
        ResourceRecord, ResourceUid,
    };
    use tokio::sync::mpsc;
    use tokio_util::sync::CancellationToken;

    use super::*;

    fn sample_pod(
        cluster: &str,
        ns: &str,
        name: &str,
        status: &str,
        health: HealthLevel,
        restarts: u32,
    ) -> ResourceRecord {
        let mut labels = BTreeMap::new();
        labels.insert("app".to_owned(), name.to_owned());
        labels.insert("tier".to_owned(), "backend".to_owned());
        ResourceRecord {
            key: ObjectKey {
                cluster_id: ClusterId::from(cluster),
                kind: ResourceKindRef::pod(),
                namespace: Some(ns.to_owned()),
                name: name.to_owned(),
                uid: ResourceUid::from(format!("uid-{ns}-{name}")),
            },
            created_at_epoch_ms: 1_735_000_000_000,
            labels,
            status_phase: status.to_owned(),
            health,
            restarts: Some(restarts),
            node_name: Some("worker-us-1a".to_owned()),
            pod_ip: Some("10.244.1.15".to_owned()),
            ready_ratio: Some((1, 1)),
            ..Default::default()
        }
    }

    #[test]
    fn k9s_command_aliases_route_to_expected_views_and_kinds() {
        let mut state = GuiState::new(PlatformProfile::default(), default_mock_config());
        state.select_cluster_local(ClusterId::from(STAGING_CLUSTER_ID));

        let cmds = state.execute_k9s_command(":deploy").expect(":deploy");
        assert_eq!(state.active_view, ActiveView::Workloads);
        assert_eq!(state.active_kind.plural, "deployments");
        assert!(!cmds.is_empty());

        let _ = state.execute_k9s_command(":po").expect(":po");
        assert_eq!(state.active_kind.plural, "pods");

        let _ = state.execute_k9s_command(":svc").expect(":svc");
        assert_eq!(state.active_kind.plural, "services");

        let _ = state.execute_k9s_command(":ing").expect(":ing");
        assert_eq!(state.active_kind.plural, "ingresses");

        let _ = state.execute_k9s_command(":cm").expect(":cm");
        assert_eq!(state.active_kind.plural, "configmaps");

        let _ = state.execute_k9s_command(":sec").expect(":sec");
        assert_eq!(state.active_kind.plural, "secrets");

        let _ = state.execute_k9s_command(":no").expect(":no");
        assert_eq!(state.active_kind.plural, "nodes");

        let _ = state.execute_k9s_command(":ev").expect(":ev");
        assert_eq!(state.active_kind.plural, "events");

        let _ = state.execute_k9s_command(":helm").expect(":helm");
        assert_eq!(state.active_view, ActiveView::Helm);

        let _ = state.execute_k9s_command(":argo").expect(":argo");
        assert_eq!(state.active_view, ActiveView::Helm);

        let _ = state.execute_k9s_command(":xray").expect(":xray");
        assert_eq!(state.active_view, ActiveView::XRay);

        let _ = state.execute_k9s_command(":map").expect(":map");
        assert_eq!(state.active_view, ActiveView::Topology);

        let _ = state.execute_k9s_command(":pulse").expect(":pulse");
        assert_eq!(state.active_view, ActiveView::Pulse);

        let _ = state.execute_k9s_command(":san").expect(":san");
        assert_eq!(state.active_view, ActiveView::Sanitizer);

        let _ = state.execute_k9s_command(":cap").expect(":cap");
        assert_eq!(state.active_view, ActiveView::Capacity);

        let _ = state.execute_k9s_command(":rbac").expect(":rbac");
        assert_eq!(state.active_view, ActiveView::Rbac);

        let _ = state.execute_k9s_command(":net").expect(":net");
        assert_eq!(state.active_view, ActiveView::Reachability);

        let _ = state.execute_k9s_command(":pf").expect(":pf");
        assert!(state.bottom_dock_open);
        assert_eq!(state.bottom_dock_tab, BottomDockTab::PortForwards);

        assert!(!state.config.global_read_only);
        let _ = state.execute_k9s_command(":ro").expect(":ro");
        assert!(state.config.global_read_only);
    }

    #[test]
    fn filter_dsl_and_hidden_column_chips_and_error_zoom_work() {
        let mut state = GuiState::new(PlatformProfile::default(), AppConfig::default());
        let cid = ClusterId::from("dev-1");
        state.select_cluster_local(cid.clone());
        state.apply_core_event(CoreEvent::ResourceBatch {
            cluster_id: cid,
            kind: ResourceKindRef::pod(),
            is_reset: true,
            upserts: vec![
                sample_pod(
                    "dev-1",
                    "payments",
                    "api-ok",
                    "Running",
                    HealthLevel::Healthy,
                    0,
                ),
                sample_pod(
                    "dev-1",
                    "payments",
                    "checkout-crash",
                    "CrashLoopBackOff",
                    HealthLevel::Error,
                    7,
                ),
            ],
            deletes: Vec::new(),
        });

        let now = 1_735_000_060_000;
        assert_eq!(state.filtered_resources(now).len(), 2);

        // Error Zoom hides Healthy pods
        state.error_zoom = true;
        let zoomed = state.filtered_resources(now);
        assert_eq!(zoomed.len(), 1);
        assert_eq!(zoomed[0].record.key.name, "checkout-crash");

        // Property Filter DSL matching a hidden column (`ip`) emits hidden match chips
        state.error_zoom = false;
        state.set_filter_query("ip : 10.244 restarts > 0".to_owned());
        assert!(state.filter_error.is_none());
        let filtered = state.filtered_resources(now);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].record.key.name, "checkout-crash");
        assert!(
            filtered[0]
                .hidden_matches
                .iter()
                .any(|(col, _)| col == "ip"),
            "expected hidden-column chip for `ip`, got {:?}",
            filtered[0].hidden_matches
        );

        // Invalid filter surfaces parse error cleanly without panicking
        state.set_filter_query("status = \"unterminated".to_owned());
        assert!(state.filter_error.is_some());
    }

    #[test]
    fn inspector_minimize_to_dock_and_restore_round_trips() {
        let mut state = GuiState::new(PlatformProfile::default(), AppConfig::default());
        let key = ObjectKey {
            cluster_id: ClusterId::from("staging-eu"),
            kind: ResourceKindRef::deployment(),
            namespace: Some("payments".to_owned()),
            name: "checkout-api".to_owned(),
            uid: ResourceUid::from("uid-deploy-checkout"),
        };
        state.open_inspector_local(key.clone(), InspectorTab::Yaml);
        state.inspector.yaml = "apiVersion: apps/v1\nkind: Deployment".to_owned();
        assert!(state.inspector.open);

        assert!(state.minimize_inspector_to_dock());
        assert!(!state.inspector.open);
        assert!(state.bottom_dock_open);
        assert_eq!(state.minimized_drawers.len(), 1);
        let tab_id = state.minimized_drawers[0].id.clone();
        assert_eq!(
            state.bottom_dock_tab,
            BottomDockTab::MinimizedDrawer(tab_id.clone())
        );

        assert!(state.restore_minimized_drawer(&tab_id));
        assert!(state.inspector.open);
        assert_eq!(state.inspector.key, Some(key));
        assert_eq!(state.inspector.tab, InspectorTab::Yaml);
        assert!(state.minimized_drawers.is_empty());
    }

    #[test]
    fn safety_guard_read_only_and_prod_typed_confirmation_modal() {
        let mut cfg = default_mock_config();
        let prod_id = ClusterId::from(PROD_CLUSTER_ID);
        let key = ObjectKey {
            cluster_id: prod_id.clone(),
            kind: ResourceKindRef::deployment(),
            namespace: Some("payments".to_owned()),
            name: "payments-api".to_owned(),
            uid: ResourceUid::from("uid-prod-payments"),
        };

        // Default mock config sets prod-us-east to read_only = true
        let mut state = GuiState::new(PlatformProfile::default(), cfg.clone());
        let blocked = state.request_mutation(ConfirmActionKind::DeleteResource {
            key: key.clone(),
            force: false,
        });
        assert!(blocked.is_err());
        assert!(state.confirm_modal.is_none());

        // Unlock per-cluster read-only on Prod: Delete now requires typed resource name!
        cfg.cluster_overrides.get_mut(&prod_id).unwrap().read_only = false;
        let mut state = GuiState::new(PlatformProfile::default(), cfg);
        let pending = state
            .request_mutation(ConfirmActionKind::DeleteResource {
                key: key.clone(),
                force: false,
            })
            .expect("should open modal");
        assert!(pending.is_none());
        let modal = state.confirm_modal.as_ref().expect("confirm modal open");
        assert!(modal.is_production);
        assert_eq!(modal.requires_typed_name.as_deref(), Some("payments-api"));
        assert!(!modal.can_confirm());
        assert!(state.submit_confirm_modal().is_err());

        // Typing exact resource name unlocks confirmation
        state.confirm_modal.as_mut().unwrap().typed_input = "payments-api".to_owned();
        assert!(state.confirm_modal.as_ref().unwrap().can_confirm());
        let cmd = state
            .submit_confirm_modal()
            .expect("should submit")
            .expect("core command");
        assert!(matches!(
            cmd,
            CoreCommand::DeleteResource {
                confirmation_name: Some(ref n),
                ..
            } if n == "payments-api"
        ));
        assert!(state.confirm_modal.is_none());
    }

    #[test]
    fn derived_worst_pod_status_is_preferred_over_raw_phase() {
        let rec = ResourceRecord {
            status_phase: "Progressing".to_owned(),
            derived_pod_health: Some(DerivedPodHealth {
                worst_state: "CrashLoopBackOff".to_owned(),
                worst_count: 2,
                other_problem_count: 1,
                ready_pods: 1,
                total_pods: 4,
                total_restarts: 14,
                breakdown: Vec::new(),
            }),
            ..Default::default()
        };
        assert_eq!(effective_status_label(&rec), "CrashLoopBackOff (2) +1");
    }

    #[tokio::test]
    async fn mock_core_backend_events_reduce_cleanly_into_gui_state() {
        let backend = MockCoreBackend::new();
        let mut state = GuiState::new(backend.profile(), backend.config());
        let (tx, mut rx) = mpsc::channel(256);
        let cancel = CancellationToken::new();

        backend
            .execute(CoreCommand::ReloadKubeconfigs, tx.clone(), cancel.clone())
            .await
            .expect("reload");
        backend
            .execute(
                CoreCommand::ConnectCluster {
                    cluster_id: ClusterId::from(PROD_CLUSTER_ID),
                },
                tx.clone(),
                cancel.clone(),
            )
            .await
            .expect("connect");
        backend
            .execute(
                CoreCommand::WatchResourceKind {
                    cluster_ids: vec![ClusterId::from(PROD_CLUSTER_ID)],
                    kind: ResourceKindRef::pod(),
                    namespace: None,
                    namespaces: Vec::new(),
                },
                tx.clone(),
                cancel,
            )
            .await
            .expect("watch pods");
        drop(tx);

        while let Some(ev) = rx.recv().await {
            state.apply_core_event(ev);
        }

        assert_eq!(state.cluster_order.len(), 3);
        state.select_cluster_local(ClusterId::from(PROD_CLUSTER_ID));
        assert!(!state.filtered_resources(now_epoch_ms()).is_empty());
    }

    #[test]
    fn rbac_effective_summary_gates_exec_pf_secrets_and_mutations() {
        let mut state = GuiState::new(PlatformProfile::default(), AppConfig::default());
        let cid = ClusterId::from("restricted-cluster");
        state.select_cluster_local(cid.clone());
        state.apply_core_event(CoreEvent::RbacPermissionsUpdated {
            cluster_id: cid.clone(),
            summary: RbacEffectiveSummary {
                is_cluster_admin: false,
                can_list_namespaces: true,
                can_read_secrets: false,
                can_exec_pods: false,
                can_port_forward: false,
                can_mutate_workloads: false,
                checked_namespace: Some("payments".to_owned()),
                denied_resources: vec!["secrets".to_owned(), "pods/exec".to_owned()],
            },
        });

        assert!(!state.rbac_allows(Some(&cid), RbacPerm::ExecPods));
        assert!(!state.rbac_allows(Some(&cid), RbacPerm::PortForward));
        assert!(!state.rbac_allows(Some(&cid), RbacPerm::ReadSecrets));
        assert!(!state.rbac_allows(Some(&cid), RbacPerm::MutateWorkloads));
        assert!(
            state
                .action_gate_reason(Some(&cid), RbacPerm::ExecPods, false)
                .is_some_and(|r| r.contains("RBAC denied"))
        );

        // Cluster-admin overrides individual denials
        state.apply_core_event(CoreEvent::RbacPermissionsUpdated {
            cluster_id: cid.clone(),
            summary: RbacEffectiveSummary {
                is_cluster_admin: true,
                ..Default::default()
            },
        });
        assert!(state.rbac_allows(Some(&cid), RbacPerm::ExecPods));
        assert!(state.rbac_allows(Some(&cid), RbacPerm::ReadSecrets));
        assert!(
            state
                .action_gate_reason(Some(&cid), RbacPerm::MutateWorkloads, true)
                .is_none()
        );
    }

    #[test]
    fn bulk_delete_requires_all_production_clusters_and_kind_aware_rbac() {
        let mut state = GuiState::new(PlatformProfile::default(), AppConfig::default());
        let prod_a = ClusterId::from("prod-us");
        let prod_b = ClusterId::from("prod-eu");
        let dev = ClusterId::from("dev-local");
        for (cid, env) in [
            (&prod_a, ClusterEnvironment::Production),
            (&prod_b, ClusterEnvironment::Production),
            (&dev, ClusterEnvironment::Development),
        ] {
            state.config.cluster_overrides.insert(
                cid.clone(),
                clustivo_types::ClusterUserSettings {
                    environment: env,
                    ..Default::default()
                },
            );
        }

        let mk_key = |cid: &ClusterId, kind: ResourceKindRef, name: &str| ObjectKey {
            cluster_id: cid.clone(),
            kind,
            namespace: Some("default".to_owned()),
            name: name.to_owned(),
            uid: ResourceUid::from(format!("{}-{name}", cid.0)),
        };

        // Multi-cluster production bulk delete must require BOTH production cluster names.
        state.table_selected_keys = vec![
            mk_key(&prod_a, ResourceKindRef::pod(), "api-1"),
            mk_key(&prod_b, ResourceKindRef::pod(), "api-2"),
            mk_key(&dev, ResourceKindRef::pod(), "api-3"),
        ];
        state
            .request_bulk_table_action(BulkTableActionKind::Delete)
            .expect("multi-cluster prod delete opens modal");
        let modal = state.bulk_table_modal.as_ref().expect("modal open");
        assert!(modal.is_production);
        assert_eq!(modal.required_prod_confirmations.len(), 2);
        assert!(modal.requires_typed_confirmation.as_deref() == Some("prod-us, prod-eu"));
        assert!(!modal.can_confirm());

        // Entering only one production cluster name must still be rejected.
        state.bulk_table_modal.as_mut().unwrap().typed_input = "prod-us".to_owned();
        assert!(state.submit_bulk_table_modal().is_err());
        state.bulk_table_modal.as_mut().unwrap().typed_input = "prod-eu".to_owned();
        assert!(state.submit_bulk_table_modal().is_err());

        // Entering both production cluster names (even reversed) succeeds.
        state.bulk_table_modal.as_mut().unwrap().typed_input = "prod-eu, prod-us".to_owned();
        let cmds = state
            .submit_bulk_table_modal()
            .expect("both prod clusters confirmed");
        assert_eq!(cmds.len(), 3);

        // Kind-aware RBAC: Secret bulk delete checks ReadSecrets instead of MutateWorkloads.
        let secret_kind = ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "Secret".to_owned(),
            plural: "secrets".to_owned(),
            namespaced: true,
            short_names: vec!["sec".to_owned()],
            category: ResourceCategory::Config,
        };
        state.apply_core_event(CoreEvent::RbacPermissionsUpdated {
            cluster_id: dev.clone(),
            summary: RbacEffectiveSummary {
                is_cluster_admin: false,
                can_list_namespaces: true,
                can_read_secrets: false,
                can_exec_pods: false,
                can_port_forward: false,
                can_mutate_workloads: true,
                checked_namespace: Some("default".to_owned()),
                denied_resources: Vec::new(),
            },
        });
        state.table_selected_keys = vec![mk_key(&dev, secret_kind.clone(), "db-creds")];
        assert!(
            state
                .bulk_action_gate_reason(BulkTableActionKind::Delete)
                .is_some_and(|r| r.contains("secrets")),
            "Secret delete must check RbacPerm::ReadSecrets"
        );

        // denied_resources blocks deleting a specific resource kind even when can_mutate_workloads is true.
        let cm_kind = ResourceKindRef::config_map();
        state.apply_core_event(CoreEvent::RbacPermissionsUpdated {
            cluster_id: dev.clone(),
            summary: RbacEffectiveSummary {
                is_cluster_admin: false,
                can_list_namespaces: true,
                can_read_secrets: true,
                can_exec_pods: false,
                can_port_forward: false,
                can_mutate_workloads: true,
                checked_namespace: Some("default".to_owned()),
                denied_resources: vec!["configmaps:delete".to_owned()],
            },
        });
        state.table_selected_keys = vec![mk_key(&dev, cm_kind, "app-cfg")];
        assert!(
            state
                .bulk_action_gate_reason(BulkTableActionKind::Delete)
                .is_some_and(|r| r.contains("delete permission")),
            "denied_resources entry must block bulk delete"
        );
        // Secret delete now passes when can_read_secrets is true and secrets is not denied.
        state.table_selected_keys = vec![mk_key(&dev, secret_kind, "db-creds")];
        assert!(
            state
                .bulk_action_gate_reason(BulkTableActionKind::Delete)
                .is_none()
        );
    }

    #[test]
    fn crd_printer_columns_and_domain_tree_helpers_work() {
        assert_eq!(
            crd_domain_for_group("apps.cert-manager.io"),
            "cert-manager.io"
        );
        assert_eq!(crd_domain_for_group("argoproj.io"), "argoproj.io");
        assert_eq!(crd_domain_for_group(""), "core");

        let mut rec = ResourceRecord::default();
        rec.extra_columns
            .insert("SYNC STATUS".to_owned(), "Synced".to_owned());
        rec.extra_columns
            .insert("HEALTH".to_owned(), "Healthy".to_owned());
        rec.extra_columns
            .insert("message".to_owned(), "ignored".to_owned());

        let cols = collect_dynamic_extra_columns(&[&rec], 4);
        assert_eq!(cols, vec!["HEALTH".to_owned(), "SYNC STATUS".to_owned()]);
    }

    #[test]
    fn secret_in_place_edit_and_patch_command_generation() {
        let mut state = GuiState::new(PlatformProfile::default(), AppConfig::default());
        let cid = ClusterId::from("dev-1");
        let key = ObjectKey {
            cluster_id: cid.clone(),
            kind: ResourceKindRef {
                group: String::new(),
                version: "v1".to_owned(),
                kind: "Secret".to_owned(),
                plural: "secrets".to_owned(),
                namespaced: true,
                short_names: vec!["sec".to_owned()],
                category: ResourceCategory::Config,
            },
            namespace: Some("payments".to_owned()),
            name: "stripe-keys".to_owned(),
            uid: ResourceUid::from("uid-sec-1"),
        };
        state.open_inspector_local(key.clone(), InspectorTab::Secrets);
        let mut decoded = BTreeMap::new();
        decoded.insert("API_KEY".to_owned(), "sk_test_123".to_owned());
        decoded.insert("LEGACY".to_owned(), "old".to_owned());
        state.apply_core_event(CoreEvent::SecretRevealed {
            key: Box::new(key.clone()),
            decoded_keys: decoded,
            raw_base64: BTreeMap::new(),
            binary_keys: Vec::new(),
        });

        assert!(state.inspector.secrets_revealed);
        assert_eq!(state.inspector.secret_rows.len(), 2);
        // Mark LEGACY for deletion & verify undo toggle
        state.inspector.secret_rows[1].deleted = true;
        assert!(state.inspector.secret_rows[1].deleted);
        state.inspector.secret_rows[1].deleted = false;
        assert!(!state.inspector.secret_rows[1].deleted);

        let cmd = ConfirmActionKind::PatchSecretData {
            key,
            entries: vec![SecretPatchEntry {
                key: "API_KEY".to_owned(),
                value_utf8: Some("sk_live_456".to_owned()),
                value_base64: None,
                delete: false,
            }],
        }
        .to_core_command(None);
        assert!(matches!(cmd, CoreCommand::PatchSecretData { .. }));
    }

    #[test]
    fn sweep_all_and_jsonpath_and_new_k9s_routes_work() {
        let mut state = GuiState::new(PlatformProfile::default(), default_mock_config());
        let cid = ClusterId::from(STAGING_CLUSTER_ID);
        state.select_cluster_local(cid.clone());

        let all_cmds = state.execute_k9s_command(":all").expect(":all");
        assert!(state.sweep_all.active);
        assert!(matches!(
            all_cmds.first(),
            Some(CoreCommand::SweepAllResources { .. })
        ));

        let pod = sample_pod(
            STAGING_CLUSTER_ID,
            "payments",
            "web-1",
            "Running",
            HealthLevel::Healthy,
            0,
        );
        state.apply_core_event(CoreEvent::SweepAllResourcesReady(
            clustivo_types::SweepAllResult {
                records: vec![pod],
                scanned_kinds: 14,
                truncated: false,
            },
        ));
        assert_eq!(state.filtered_resources(1_735_000_060_000).len(), 1);
        state.sweep_all.exclude_kinds.push("Pod".to_owned());
        assert_eq!(state.filtered_resources(1_735_000_060_000).len(), 0);

        state.apply_core_event(CoreEvent::JsonPathQueryReady(
            clustivo_types::JsonPathQueryResult {
                expression: "$.metadata.name".to_owned(),
                rows: Vec::new(),
                matched_count: 3,
            },
        ));
        assert_eq!(
            state.jsonpath_bar.result.as_ref().map(|r| r.matched_count),
            Some(3)
        );

        let _ = state.execute_k9s_command(":catalog").expect(":catalog");
        assert_eq!(state.active_view, ActiveView::Catalog);
        let _ = state.execute_k9s_command(":fleet").expect(":fleet");
        assert_eq!(state.active_view, ActiveView::Fleet);
        let _ = state.execute_k9s_command(":promql").expect(":promql");
        assert_eq!(state.active_view, ActiveView::PromQl);
        let _ = state.execute_k9s_command(":heatmap").expect(":heatmap");
        assert_eq!(state.active_view, ActiveView::Heatmap);
        let _ = state.execute_k9s_command(":upgrade").expect(":upgrade");
        assert_eq!(state.active_view, ActiveView::Upgrade);
        let _ = state.execute_k9s_command(":security").expect(":security");
        assert_eq!(state.active_view, ActiveView::Security);
        let _ = state.execute_k9s_command(":ai").expect(":ai");
        assert_eq!(state.active_view, ActiveView::AiPanel);
    }

    #[test]
    fn download_progress_frames_drive_visible_transfer_state() {
        let mut state = GuiState::new(PlatformProfile::default(), AppConfig::default());
        state.apply_core_event(CoreEvent::UpdateStateChanged(Box::new(
            clustivo_types::UpdateState::Available(Box::new(clustivo_types::UpdateReleaseInfo {
                current_version: "0.1.0".to_owned(),
                latest_version: "0.2.0".to_owned(),
                update_available: true,
                ..Default::default()
            })),
        )));
        state.apply_core_event(CoreEvent::UpdateDownloadProgress(
            clustivo_types::UpdateProgress {
                stage: clustivo_types::UpdateStage::Downloading,
                downloaded_bytes: 5_000_000,
                total_bytes: Some(20_000_000),
                detail: "clustivo-gui-x86_64-unknown-linux-gnu.tar.xz".to_owned(),
            },
        ));
        let clustivo_types::UpdateState::Downloading(prog) = &state.update_state else {
            panic!(
                "progress frame must switch UI to Downloading, got {:?}",
                state.update_state
            );
        };
        assert_eq!(prog.downloaded_bytes, 5_000_000);
        assert!(state.should_show_update_banner());
        assert!(
            prog.download_fraction()
                .is_some_and(|f| (f - 0.25).abs() < 0.01)
        );

        state.apply_core_event(CoreEvent::UpdateDownloadProgress(
            clustivo_types::UpdateProgress::stage(
                clustivo_types::UpdateStage::Verifying,
                "SHA-256 abc",
            ),
        ));
        assert!(matches!(
            state.update_state,
            clustivo_types::UpdateState::Verifying { .. }
        ));

        // Terminal StagedReady clears the transient progress readout.
        state.apply_core_event(CoreEvent::UpdateStateChanged(Box::new(
            clustivo_types::UpdateState::StagedReady {
                target_version: "0.2.0".to_owned(),
                handoff_path: "/tmp/handoff.json".to_owned(),
                sha256_verified: "a".repeat(64),
                restart_required: true,
            },
        )));
        assert!(state.update_progress.is_none());
    }

    #[test]
    fn failed_update_command_error_clears_stuck_checking_and_downloading_state() {
        let mut state = GuiState::new(PlatformProfile::default(), AppConfig::default());
        // Simulate a check that started but whose command slot errored (offline / HTTP failure).
        state.apply_core_event(CoreEvent::UpdateStateChanged(Box::new(
            clustivo_types::UpdateState::Checking,
        )));
        state.apply_core_event(CoreEvent::Error(AppError::internal(
            "GitHub release check returned HTTP 500",
        )));
        match &state.update_state {
            clustivo_types::UpdateState::Error { message } => {
                assert!(message.contains("HTTP 500"), "surfaced message: {message}");
            }
            other => panic!("expected Error state after failed check, got {other:?}"),
        }

        // Same for a download that fails mid-flight: progress is cleared and the state becomes
        // an actionable Error instead of hanging forever on "Downloading…".
        state.apply_core_event(CoreEvent::UpdateStateChanged(Box::new(
            clustivo_types::UpdateState::Downloading(clustivo_types::UpdateProgress::stage(
                clustivo_types::UpdateStage::Downloading,
                "asset.tar.xz",
            )),
        )));
        state.update_progress = Some(clustivo_types::UpdateProgress::stage(
            clustivo_types::UpdateStage::Downloading,
            "asset.tar.xz",
        ));
        state.apply_core_event(CoreEvent::Error(AppError::internal(
            "size mismatch for `asset.tar.xz`: expected 1 bytes, got 2",
        )));
        assert!(matches!(
            state.update_state,
            clustivo_types::UpdateState::Error { .. }
        ));
        assert!(
            state.update_progress.is_none(),
            "stale progress must be cleared"
        );
    }

    #[test]
    fn auto_update_banner_skip_and_active_k8s_sessions_warning_work() {
        let mut state = GuiState::new(PlatformProfile::default(), AppConfig::default());
        assert!(!state.should_show_update_banner());

        state.apply_core_event(CoreEvent::UpdateStateChanged(Box::new(
            clustivo_types::UpdateState::Available(Box::new(clustivo_types::UpdateReleaseInfo {
                current_version: "0.1.0".to_owned(),
                latest_version: "0.2.0".to_owned(),
                update_available: true,
                ..Default::default()
            })),
        )));
        assert!(state.should_show_update_banner());

        // Skipping v0.2.0 hides banner
        state.config.update_settings.skipped_version = Some("v0.2.0".to_owned());
        assert!(!state.should_show_update_banner());

        // Active K8s session warning detects open terminal sessions & port-forwards
        assert!(state.active_k8s_sessions_warning().is_none());
        state.terminal.sessions.push(TerminalTabMeta {
            session_id: TerminalSessionId::new("exec:1"),
            title: "pod-shell".to_owned(),
            kind_badge: "exec".to_owned(),
            context_label: "prod".to_owned(),
            cluster_id: Some(ClusterId::from("prod")),
            namespace: None,
            closed_reason: None,
        });
        let warn = state
            .active_k8s_sessions_warning()
            .expect("should warn about open terminal");
        assert!(warn.contains("1 open terminal session"));
    }

    #[test]
    fn sign_in_hint_and_pod_container_extractor_and_filter_chips_work() {
        let hint = parse_sign_in_hint(
            "SSO expired: visit https://device.sso.us-east-1.amazonaws.com/ and enter code ABCD-1234",
        );
        assert_eq!(
            hint.url.as_deref(),
            Some("https://device.sso.us-east-1.amazonaws.com/")
        );
        assert_eq!(hint.device_code.as_deref(), Some("ABCD-1234"));

        let raw = serde_json::json!({
            "spec": {
                "initContainers": [{"name": "init-migrations"}],
                "containers": [{"name": "api-server"}, {"name": "envoy-sidecar"}]
            }
        });
        let containers = extract_pod_containers(None, Some(&raw));
        assert_eq!(
            containers,
            vec!["api-server", "envoy-sidecar", "init-migrations"]
        );

        let chips = tokenize_filter_chips("status = Running restarts > 0 ip : 10.244");
        assert_eq!(
            chips,
            vec!["status = Running", "restarts > 0", "ip : 10.244"]
        );
        assert_eq!(
            remove_filter_chip("status = Running restarts > 0 ip : 10.244", 1),
            "status = Running ip : 10.244"
        );
    }

    #[test]
    fn r2_d1_k9s_unwatch_webhooks_operators_and_updater_error_reset() {
        let mut state = GuiState::new(PlatformProfile::default(), default_mock_config());
        let cid = ClusterId::from(STAGING_CLUSTER_ID);
        state.select_cluster_local(cid.clone());

        // Switching kind via :deploy emits UnwatchResourceKind(Pod) before WatchResourceKind(Deployment)
        let cmds = state.execute_k9s_command(":deploy").expect(":deploy");
        assert!(
            cmds.iter().any(|c| matches!(
                c,
                CoreCommand::UnwatchResourceKind { cluster_id, kind }
                    if cluster_id == &cid && kind.kind == "Pod"
            )),
            "expected UnwatchResourceKind for previous Pod watch"
        );
        assert!(cmds.iter().any(|c| matches!(
            c,
            CoreCommand::WatchResourceKind { kind, .. } if kind.kind == "Deployment"
        )));

        // :webhooks and :operators dispatch InspectWebhooks / InspectOperators
        let wh_cmds = state.execute_k9s_command(":webhooks").expect(":webhooks");
        assert!(wh_cmds.iter().any(|c| matches!(
            c,
            CoreCommand::InspectWebhooks { cluster_id } if cluster_id == &cid
        )));
        let op_cmds = state.execute_k9s_command(":operators").expect(":operators");
        assert!(op_cmds.iter().any(|c| matches!(
            c,
            CoreCommand::InspectOperators { cluster_id } if cluster_id == &cid
        )));

        // F-17.4: quitting_for_update resets to false on UpdateState::Error AND CoreEvent::Error
        state.quitting_for_update = true;
        state.apply_core_event(CoreEvent::UpdateStateChanged(Box::new(
            clustivo_types::UpdateState::Error {
                message: "handoff failed".to_owned(),
            },
        )));
        assert!(!state.quitting_for_update);

        state.quitting_for_update = true;
        state.apply_core_event(CoreEvent::Error(AppError::internal("network dropped")));
        assert!(!state.quitting_for_update);

        // UpdateStatusSnapshot hydrates install_origin, timestamps, and signing_warning
        let snap = UpdateStatusSnapshot {
            state: clustivo_types::UpdateState::UpToDate {
                current_version: "0.1.0".to_owned(),
                checked_at_epoch_ms: Some(1_735_000_000_000),
                from_cache: true,
            },
            install_origin: clustivo_types::InstallOrigin::MacAppBundle {
                bundle_path: "/Applications/Clustivo.app".to_owned(),
                exe_name: "clustivo".to_owned(),
            },
            last_checked_epoch_ms: Some(1_735_000_000_000),
            next_check_epoch_ms: Some(1_735_043_200_000),
            signing_warning: Some("Ad-hoc signature detected".to_owned()),
        };
        state.apply_core_event(CoreEvent::UpdateStatusSnapshot(Box::new(snap)));
        assert_eq!(
            state.update_status.signing_warning.as_deref(),
            Some("Ad-hoc signature detected")
        );
        assert_eq!(
            state.update_status.next_check_epoch_ms,
            Some(1_735_043_200_000)
        );
    }

    #[test]
    fn r2_d1_bidirectional_form_yaml_neat_export_cross_refs_and_409_conflict() {
        let deploy_yaml = r#"apiVersion: apps/v1
kind: Deployment
metadata:
  name: payments-api
  namespace: payments
  uid: abc-123
  resourceVersion: "42"
  generation: 3
  creationTimestamp: "2026-01-01T00:00:00Z"
spec:
  replicas: 2
  template:
    spec:
      serviceAccountName: payments-sa
      containers:
        - name: api
          image: ghcr.io/org/payments:v1
          ports:
            - containerPort: 8080
          envFrom:
            - configMapRef:
                name: payments-config
          env:
            - name: LOG_LEVEL
              value: "info"
            - name: DB_PASS
              valueFrom:
                secretKeyRef:
                  name: payments-secret
                  key: password
      volumes:
        - name: data
          persistentVolumeClaim:
            claimName: payments-pvc
status:
  availableReplicas: 2
"#;

        // 1. Clickable YAML cross-resource jump links
        let refs = extract_yaml_cross_refs(deploy_yaml);
        assert!(
            refs.iter()
                .any(|r| r.target_kind == "ServiceAccount" && r.name == "payments-sa")
        );
        assert!(
            refs.iter()
                .any(|r| r.target_kind == "ConfigMap" && r.name == "payments-config")
        );
        assert!(
            refs.iter()
                .any(|r| r.target_kind == "Secret" && r.name == "payments-secret")
        );
        assert!(
            refs.iter()
                .any(|r| r.target_kind == "PersistentVolumeClaim" && r.name == "payments-pvc")
        );

        // 2. Bidirectional Form <-> YAML sync
        let mut form = parse_yaml_to_form(deploy_yaml, "Deployment", None);
        if let StructuredResourceForm::Deployment {
            replicas,
            image,
            container_port,
            env_pairs,
            ..
        } = &mut form
        {
            assert_eq!(*replicas, 2);
            assert_eq!(image, "ghcr.io/org/payments:v1");
            assert_eq!(container_port, "8080");
            *replicas = 5;
            *image = "ghcr.io/org/payments:v2".to_owned();
            env_pairs.push(("REGION".to_owned(), "us-east-1".to_owned()));
        } else {
            panic!("expected Deployment form");
        }
        let synced = apply_form_to_yaml(deploy_yaml, &form);
        assert!(synced.contains("replicas: 5"));
        assert!(synced.contains("image: ghcr.io/org/payments:v2"));
        assert!(synced.contains("name: REGION"));
        assert!(validate_yaml_syntax(&synced).is_none());

        // 3. >50k-char debounced YAML validation
        let mut state = GuiState::new(PlatformProfile::default(), AppConfig::default());
        let huge_yaml = format!("{deploy_yaml}# {}\n", "x".repeat(52_000));
        state.run_yaml_validation(&huge_yaml, false, 1_000);
        assert!(state.inspector.yaml_validation_deferred);
        state.run_yaml_validation(&huge_yaml, true, 1_600);
        assert!(!state.inspector.yaml_validation_deferred);
        assert!(state.inspector.yaml_validation_error.is_none());

        // 4. Clean GitOps Neat YAML export strips status/uid/resourceVersion/generation/creationTimestamp
        state.inspector.export_neat_yaml = true;
        let neat = state.format_inspector_yaml_for_export(deploy_yaml);
        assert!(!neat.contains("resourceVersion:"));
        assert!(!neat.contains("creationTimestamp:"));
        assert!(!neat.contains("availableReplicas:"));
        assert!(neat.contains("payments-api"));

        // 5. 409 Conflict triggers 3-way conflict merge state & ResourceFullLoaded updates latest_live
        let key = ObjectKey {
            cluster_id: ClusterId::from("dev"),
            kind: ResourceKindRef::deployment(),
            namespace: Some("payments".to_owned()),
            name: "payments-api".to_owned(),
            uid: ResourceUid::from("uid-1"),
        };
        state.inspector.open = true;
        state.inspector.key = Some(key.clone());
        state.inspector.yaml = deploy_yaml.to_owned();
        state.inspector.yaml_draft = synced.clone();
        state.pending_apply_yaml_key = Some(key.clone());
        state.apply_core_event(CoreEvent::Error(AppError::new(
            ErrorKind::Conflict,
            "409 Conflict: resourceVersion mismatch",
        )));
        assert!(state.inspector.conflict_merge.is_some());
        assert_eq!(state.pending_conflict_refetch.as_ref(), Some(&key));
        assert_eq!(state.inspector.tab, InspectorTab::Diff);

        state.apply_core_event(CoreEvent::ResourceFullLoaded {
            key: Box::new(key),
            yaml: "apiVersion: apps/v1\nkind: Deployment\nspec:\n  replicas: 4\n".to_owned(),
            triage: None,
            used_by: Vec::new(),
            raw_json: serde_json::json!({}),
        });
        assert!(
            state
                .inspector
                .conflict_merge
                .as_ref()
                .expect("conflict merge")
                .latest_live_yaml
                .contains("replicas: 4")
        );
    }

    #[test]
    fn r2_d1_webhooks_operators_workspace_state_and_log_timestamp_sync() {
        let mut state = GuiState::new(PlatformProfile::default(), AppConfig::default());
        let cid = ClusterId::from("staging");
        state.select_cluster_local(cid.clone());

        // Hydrate Admission Webhooks report
        state.apply_core_event(CoreEvent::WebhooksReady {
            cluster_id: cid.clone(),
            report: WebhookAuditReport {
                cluster_id: cid.clone(),
                entries: vec![clustivo_types::WebhookAuditEntry {
                    config_name: "kyverno-resource-validating-webhook".to_owned(),
                    webhook_name: "validate.kyverno.svc".to_owned(),
                    kind: clustivo_types::WebhookKind::ValidatingWebhookConfiguration,
                    failure_policy: "Fail".to_owned(),
                    service_name: Some("kyverno-svc".to_owned()),
                    service_exists: true,
                    ready_endpoints: 0,
                    risk: clustivo_types::WebhookRiskLevel::Critical,
                    finding: "failurePolicy: Fail with 0 ready endpoints".to_owned(),
                    ..Default::default()
                }],
                critical_count: 1,
                warning_count: 0,
                scanned_at_epoch_ms: 1_735_000_000_000,
                ..Default::default()
            },
        });
        assert_eq!(
            state.clusters[&cid]
                .webhook_report
                .as_ref()
                .map(|r| r.critical_count),
            Some(1)
        );

        // Hydrate Ecosystem Operator micro-views
        state.apply_core_event(CoreEvent::OperatorsReady {
            cluster_id: cid.clone(),
            summaries: vec![OperatorMicroViewSummary {
                operator: OperatorKind::KubeVirt,
                display_name: "KubeVirt".to_owned(),
                detected_crds: vec!["virtualmachines.kubevirt.io".to_owned()],
                total_resources: 2,
                healthy_count: 2,
                unhealthy_count: 0,
                health: HealthLevel::Healthy,
                summary: "2 VMs running".to_owned(),
                rows: Vec::new(),
            }],
        });
        assert_eq!(state.clusters[&cid].operator_summaries.len(), 1);
        assert_eq!(
            state.clusters[&cid].operator_summaries[0].operator,
            OperatorKind::KubeVirt
        );

        // SQLite UI workspace state round-trip (tabs, filter, column widths, collapsed cards)
        state.open_new_workspace_tab();
        state.set_filter_query("status != Running".to_owned());
        state
            .persisted_column_widths
            .insert("name".to_owned(), 280.0);
        state
            .collapsed_inspector_cards
            .insert("external_links".to_owned());
        let json = state.export_workspace_state_json();

        let mut restored = GuiState::new(PlatformProfile::default(), AppConfig::default());
        restored.select_cluster_local(cid.clone());
        restored.apply_core_event(CoreEvent::UiWorkspaceStateLoaded {
            cluster_id: cid,
            state_json: Some(json),
        });
        assert_eq!(restored.workspace_tabs.len(), 2);
        assert_eq!(restored.filter_query, "status != Running");
        assert_eq!(restored.persisted_column_widths.get("name"), Some(&280.0));
        assert!(
            restored
                .collapsed_inspector_cards
                .contains("external_links")
        );

        // RFC3339 log timestamp parser for Time-Cursor Log Sync (F-10.8)
        let ts_ms = parse_log_timestamp_epoch_ms("2026-12-19T21:05:12.250Z").expect("valid ts");
        let ts_ms_2 = parse_log_timestamp_epoch_ms("2026-12-19T21:05:42.250Z").expect("valid ts");
        assert_eq!(ts_ms_2 - ts_ms, 30_000);
    }

    #[cfg(feature = "rune-ui")]
    #[test]
    fn r2_d1_gui_action_command_dispatches_and_update_deferral_gate() {
        let mut gui = GuiState::new(PlatformProfile::default(), default_mock_config());
        let cid_a = ClusterId::from(STAGING_CLUSTER_ID);
        let cid_b = ClusterId::from(PROD_CLUSTER_ID);
        gui.select_cluster_local(cid_a.clone());

        let mut tx = rune::Tx::default();

        // 1. CloseTerminalTab dispatches CoreCommand::CloseTerminal & removes tab
        let sid = TerminalSessionId::new("debug:staging:node-1");
        gui.terminal.sessions.push(TerminalTabMeta {
            session_id: sid.clone(),
            title: "node-debug (node-1)".to_owned(),
            kind_badge: "node".to_owned(),
            context_label: STAGING_CLUSTER_ID.to_owned(),
            cluster_id: Some(ClusterId::from(STAGING_CLUSTER_ID)),
            namespace: None,
            closed_reason: None,
        });
        gui.terminal.active_session_id = Some(sid.clone());
        let cmds = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::CloseTerminalTab(sid.clone()),
        );
        assert!(cmds.iter().any(|(_, _, c)| matches!(
            c,
            CoreCommand::CloseTerminal { session_id } if session_id == &sid
        )));
        assert!(gui.terminal.sessions.is_empty());

        // 2. SelectCluster dispatches UnwatchResourceKind + LoadUiWorkspaceState
        let cmds = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::SelectCluster(cid_b.clone()),
        );
        assert!(cmds.iter().any(|(_, _, c)| matches!(
            c,
            CoreCommand::UnwatchResourceKind { cluster_id, .. } if cluster_id == &cid_a
        )));
        assert!(cmds.iter().any(|(_, _, c)| matches!(
            c,
            CoreCommand::LoadUiWorkspaceState { cluster_id } if cluster_id == &cid_b
        )));

        // 3. ToggleLogFollow (T4-25) pauses auto-scroll without killing live stream;
        //    explicit StopLogStream dispatches CoreCommand::StopLogStream.
        let log_sid = clustivo_types::LogStreamId::new("logs:prod:api");
        gui.logs.follow = true;
        gui.logs.active_stream_id = Some(log_sid.clone());
        let follow_cmds =
            crate::host::apply_action_local(&mut gui, &mut tx, GuiAction::ToggleLogFollow);
        assert!(!gui.logs.follow);
        assert!(follow_cmds.is_empty());
        let stop_cmds =
            crate::host::apply_action_local(&mut gui, &mut tx, GuiAction::StopLogStream);
        assert!(stop_cmds.iter().any(|(_, _, c)| matches!(
            c,
            CoreCommand::StopLogStream { stream_id } if stream_id == &log_sid
        )));

        // 4. AddKeymapEntry updates gui.keymaps and dispatches CoreCommand::SaveKeymaps
        let cmds = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::AddKeymapEntry {
                action: "toggle_dock".to_owned(),
                chord: "ctrl+shift+j".to_owned(),
            },
        );
        assert_eq!(gui.keymaps.len(), 1);
        assert!(cmds.iter().any(|(_, _, c)| matches!(
            c,
            CoreCommand::SaveKeymaps { bindings } if bindings.len() == 1
        )));

        // 5. CancelUpdate dispatches CoreCommand::CancelUpdate
        let cmds = crate::host::apply_action_local(&mut gui, &mut tx, GuiAction::CancelUpdate);
        assert!(
            cmds.iter()
                .any(|(_, _, c)| matches!(c, CoreCommand::CancelUpdate))
        );

        // 6. Queued update_modal_pending deferral when another modal is open
        gui.shortcuts_help_open = true;
        let _ = crate::host::apply_action_local(&mut gui, &mut tx, GuiAction::OpenUpdateModal);
        assert!(!gui.update_modal_open);
        assert!(gui.update_modal_pending);
        let _ = crate::host::apply_action_local(&mut gui, &mut tx, GuiAction::ToggleShortcutsHelp);
        assert!(!gui.shortcuts_help_open);
        assert!(gui.update_modal_open);
        assert!(!gui.update_modal_pending);

        // 7. Active-session restart confirmation gate requires 2 clicks when terminal is open
        gui.terminal.sessions.push(TerminalTabMeta {
            session_id: TerminalSessionId::new("local:1"),
            title: "shell".to_owned(),
            kind_badge: "local".to_owned(),
            context_label: "prod".to_owned(),
            cluster_id: Some(ClusterId::from("prod")),
            namespace: None,
            closed_reason: None,
        });
        let first_cmds =
            crate::host::apply_action_local(&mut gui, &mut tx, GuiAction::ApplyStagedUpdate);
        assert!(
            first_cmds.is_empty(),
            "first click should arm confirmation gate"
        );
        assert!(gui.update_restart_confirm_armed);
        assert!(!gui.quitting_for_update);
        let second_cmds =
            crate::host::apply_action_local(&mut gui, &mut tx, GuiAction::ApplyStagedUpdate);
        assert!(
            second_cmds
                .iter()
                .any(|(_, _, c)| matches!(c, CoreCommand::ApplyStagedUpdate))
        );
        assert!(gui.quitting_for_update);

        // 8. Opening a Secret in Inspector auto-dispatches InspectTlsCerts
        let secret_key = ObjectKey {
            cluster_id: cid_a.clone(),
            kind: ResourceKindRef {
                group: String::new(),
                version: "v1".to_owned(),
                kind: "Secret".to_owned(),
                plural: "secrets".to_owned(),
                namespaced: true,
                short_names: vec!["sec".to_owned()],
                category: ResourceCategory::Config,
            },
            namespace: Some("default".to_owned()),
            name: "tls-cert".to_owned(),
            uid: ResourceUid::from("sec-1"),
        };
        let sec_cmds = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::OpenInspector {
                key: secret_key,
                tab: InspectorTab::Overview,
            },
        );
        assert!(
            sec_cmds
                .iter()
                .any(|(_, _, c)| matches!(c, CoreCommand::InspectTlsCerts { .. }))
        );

        // 9. PatchNodeTaintsLabels dispatched cleanly for non-prod cluster
        gui.select_cluster_local(cid_a.clone());
        gui.inspector.key = Some(ObjectKey {
            cluster_id: cid_a.clone(),
            kind: ResourceKindRef::node(),
            namespace: None,
            name: "worker-1".to_owned(),
            uid: ResourceUid::from("node-1"),
        });
        gui.widgets.node_label_key_edit = rune::TextEdit::new("pool");
        gui.widgets.node_label_val_edit = rune::TextEdit::new("gpu");
        let patch_cmds =
            crate::host::apply_action_local(&mut gui, &mut tx, GuiAction::SubmitNodeLabelAdd);
        assert!(patch_cmds.iter().any(|(_, _, c)| matches!(
            c,
            CoreCommand::PatchNodeTaintsLabels { node_name, patch, .. }
                if node_name == "worker-1" && patch.add_labels.get("pool").map(String::as_str) == Some("gpu")
        )));
    }

    #[cfg(feature = "rune-ui")]
    #[test]
    fn round2_d2_specialized_views_png_helm_trivy_wasm_traffic_and_settings() {
        let mut gui = GuiState::new(PlatformProfile::default(), AppConfig::default());
        let cid = ClusterId::new("dev-cluster");
        gui.clusters.insert(
            cid.clone(),
            ClusterRuntimeState {
                entry: ClusterCatalogEntry {
                    cluster_id: cid.clone(),
                    context_name: "dev-cluster".to_owned(),
                    display_name: "Dev".to_owned(),
                    ..ClusterCatalogEntry::default()
                },
                ..ClusterRuntimeState::default()
            },
        );
        gui.cluster_order.push(cid.clone());
        gui.active_cluster = Some(cid.clone());

        let mut tx = rune::Tx::default();

        // 1. Real PNG export starts with valid PNG magic header `\x89PNG\r\n\x1a\n`
        let node_a = ObjectKey {
            cluster_id: cid.clone(),
            kind: ResourceKindRef::deployment(),
            namespace: Some("payments".to_owned()),
            name: "api-gateway".to_owned(),
            uid: ResourceUid::new("dep-gw"),
        };
        let node_b = ObjectKey {
            cluster_id: cid.clone(),
            kind: ResourceKindRef::deployment(),
            namespace: Some("payments".to_owned()),
            name: "checkout-api".to_owned(),
            uid: ResourceUid::new("dep-co"),
        };
        let graph = TopologyGraph {
            nodes: vec![
                clustivo_types::TopologyNode {
                    id: "n1".to_owned(),
                    key: node_a.clone(),
                    x: 40.0,
                    y: 40.0,
                    w: 180.0,
                    h: 64.0,
                    group_id: Some("g1".to_owned()),
                    health: HealthLevel::Healthy,
                    badges: Vec::new(),
                    in_blast_radius: false,
                },
                clustivo_types::TopologyNode {
                    id: "n2".to_owned(),
                    key: node_b.clone(),
                    x: 40.0,
                    y: 180.0,
                    w: 180.0,
                    h: 64.0,
                    group_id: Some("g1".to_owned()),
                    health: HealthLevel::Warning,
                    badges: Vec::new(),
                    in_blast_radius: false,
                },
            ],
            edges: vec![clustivo_types::TopologyEdge {
                from: "n1".to_owned(),
                to: "n2".to_owned(),
                relation: clustivo_types::TopologyRelationKind::Route,
                label: None,
            }],
            groups: vec![clustivo_types::TopologyGroupBox {
                id: "g1".to_owned(),
                title: "payments".to_owned(),
                kind: "Namespace".to_owned(),
                x: 20.0,
                y: 20.0,
                w: 240.0,
                h: 260.0,
            }],
            ..TopologyGraph::default()
        };
        let traffic = vec![TrafficEdgeMetric {
            source_workload: "api-gateway".to_owned(),
            target_workload: "checkout-api".to_owned(),
            source_namespace: Some("payments".to_owned()),
            target_namespace: Some("payments".to_owned()),
            requests_per_sec: 142.5,
            error_rate_percent: 2.3,
            p95_latency_ms: Some(19.0),
            protocol: "http".to_owned(),
            source: clustivo_types::TrafficOverlaySource::Istio,
        }];
        let png_bytes = export_topology_png(&graph, &traffic).expect("encode topology png");
        assert!(
            png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
            "exported topology PNG missing valid PNG signature"
        );
        assert!(png_bytes.len() > 512, "PNG output unexpectedly tiny");

        // 2. ToggleTopologyTrafficOverlay dispatches FetchTrafficOverlay when toggled ON
        let cmds = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::ToggleTopologyTrafficOverlay,
        );
        assert!(gui.topology_traffic_overlay);
        assert!(
            cmds.iter()
                .any(|(_, _, c)| matches!(c, CoreCommand::FetchTrafficOverlay { .. }))
        );

        // 3. OpenTopologyNodeInNewTab adds a workspace tab and fetches YAML
        let tab_count_before = gui.workspace_tabs.len();
        let tab_cmds = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::OpenTopologyNodeInNewTab(node_a),
        );
        assert_eq!(gui.workspace_tabs.len(), tab_count_before + 1);
        assert!(
            tab_cmds
                .iter()
                .any(|(_, _, c)| matches!(c, CoreCommand::FetchResourceFull { .. }))
        );

        // 4. HelmInstall & HelmUpgrade go through SafetyGuard confirmation modal & convert cleanly
        let _ = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::HelmInstallChart {
                release_name: "my-nginx".to_owned(),
                chart_ref: "bitnami/nginx".to_owned(),
                values_yaml: "replicaCount: 2\n".to_owned(),
                version: Some("18.1.0".to_owned()),
            },
        );
        let modal = gui.confirm_modal.take().expect("helm install modal");
        assert!(matches!(
            modal.action.to_core_command(None),
            CoreCommand::HelmInstall(ref spec) if spec.release_name == "my-nginx" && spec.chart_ref == "bitnami/nginx"
        ));

        let _ = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::HelmUpgradeRelease {
                release_name: "my-nginx".to_owned(),
                chart_ref: "bitnami/nginx".to_owned(),
                values_yaml: "replicaCount: 3\n".to_owned(),
                version: Some("18.2.0".to_owned()),
            },
        );
        let up_modal = gui.confirm_modal.take().expect("helm upgrade modal");
        assert!(matches!(
            up_modal.action.to_core_command(None),
            CoreCommand::HelmUpgrade(ref spec) if spec.release_name == "my-nginx" && spec.atomic
        ));

        // 5. RunLocalTrivyScan defaults to CVE-only (`include_sbom: false`, T4-03),
        //    and switching TrivyScanMode to Both sends `include_sbom: true`.
        let trivy_cmds = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::RunLocalTrivyScan {
                target_image: Some("nginx:1.27".to_owned()),
            },
        );
        assert!(trivy_cmds.iter().any(|(_, _, c)| matches!(
            c,
            CoreCommand::RunTrivyScan { target_image: Some(img), include_sbom: false, .. } if img == "nginx:1.27"
        )));
        let _ = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::SetTrivyScanMode(TrivyScanMode::Both),
        );
        let trivy_sbom_cmds = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::RunLocalTrivyScan {
                target_image: Some("nginx:1.27".to_owned()),
            },
        );
        assert!(trivy_sbom_cmds.iter().any(|(_, _, c)| matches!(
            c,
            CoreCommand::RunTrivyScan { target_image: Some(img), include_sbom: true, .. } if img == "nginx:1.27"
        )));

        // 6. SetSettingsSubTab(Ecosystem) auto-dispatches ListWasmExtensions & hydrates state
        let eco_cmds = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::SetSettingsSubTab(SettingsSubTab::Ecosystem),
        );
        assert!(
            eco_cmds
                .iter()
                .any(|(_, _, c)| matches!(c, CoreCommand::ListWasmExtensions))
        );
        gui.apply_core_event(CoreEvent::WasmExtensionsListed {
            extensions: vec![WasmExtensionSummary {
                id: "cost-guard".to_owned(),
                name: "Cost Guard".to_owned(),
                version: "0.1.0".to_owned(),
                abi_version: 1,
                capabilities: vec!["sanitizer_rule".to_owned()],
                entrypoint_wasm: "cost_guard.wasm".to_owned(),
                wasm_bytes: 1024,
                valid: true,
                ..WasmExtensionSummary::default()
            }],
        });
        assert_eq!(gui.wasm_extensions.len(), 1);
        assert_eq!(gui.wasm_extensions[0].name, "Cost Guard");

        // 7. ImportWorkspacePreset dispatches CoreCommand::ImportWorkspacePreset
        let preset_cmds = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::ImportWorkspacePreset("name = \"team\"\n".to_owned()),
        );
        assert!(preset_cmds.iter().any(|(_, _, c)| matches!(
            c,
            CoreCommand::ImportWorkspacePreset { toml_content } if toml_content.contains("team")
        )));

        // 8. Network profile assignment, proxy keychain secret ref & zeroized password input
        gui.widgets.settings_proxy_password_edit = rune::TextEdit::new("super-secret");
        let proxy_cmds = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::AddNetworkProxyProfile {
                name: "Corp Proxy".to_owned(),
                url: "http://proxy.corp:8080".to_owned(),
            },
        );
        assert!(gui.widgets.settings_proxy_password_edit.text.is_empty());
        let prof_id = gui.config.network_profiles[0].id.clone();
        let expected_ref = gui.config.network_profiles[0]
            .keychain_secret_ref
            .clone()
            .expect("keychain_secret_ref must be set");
        let store_cmd = proxy_cmds
            .iter()
            .find(|(_, _, c)| {
                matches!(
                    c,
                    CoreCommand::StoreNetworkProfileSecret { secret_ref, .. }
                        if secret_ref == &expected_ref
                )
            })
            .expect("AddNetworkProxyProfile must dispatch StoreNetworkProfileSecret");
        let dbg = format!("{:?}", store_cmd.2);
        assert!(
            !dbg.contains("super-secret"),
            "Debug output must never expose proxy secret: {dbg}"
        );
        assert!(dbg.contains("[REDACTED]"));
        assert!(proxy_cmds.iter().any(|(_, _, c)| matches!(
            c,
            CoreCommand::SaveConfig(cfg)
                if cfg.network_profiles.iter().any(|p| p.id == prof_id && p.keychain_secret_ref.as_deref() == Some(expected_ref.as_str()))
        )));
        assert!(!gui.settings_dirty);
        let _ = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::AssignClusterNetworkProfile {
                cluster_id: cid.clone(),
                profile_id: Some(prof_id.clone()),
            },
        );
        assert_eq!(
            gui.config
                .cluster_overrides
                .get(&cid)
                .and_then(|o| o.network_profile_id.as_deref()),
            Some(prof_id.as_str())
        );

        let ca_cmds = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::SetClusterCaBundlePath {
                cluster_id: cid.clone(),
                path: Some("  /etc/ssl/corp-ca.pem  ".to_owned()),
            },
        );
        assert!(ca_cmds.iter().any(|(_, _, c)| matches!(
            c,
            CoreCommand::SaveConfig(cfg)
                if cfg.cluster_overrides.get(&cid).and_then(|o| o.ca_bundle_path.as_deref()) == Some("/etc/ssl/corp-ca.pem")
        )));

        // 9. SetCloudProvider & per-agent remembered AI model
        let _ = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::SetCloudProvider(CloudProviderKind::GcpGke),
        );
        assert_eq!(gui.selected_cloud_provider, CloudProviderKind::GcpGke);

        let _ = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::SelectAiAgentModel {
                agent_id: "claude-code".to_owned(),
                model: "claude-sonnet-4".to_owned(),
            },
        );
        assert_eq!(
            gui.ai_agent_models.get("claude-code").map(String::as_str),
            Some("claude-sonnet-4")
        );
    }

    #[cfg(feature = "rune-ui")]
    #[test]
    fn read_only_toggles_immediately_dispatch_save_config() {
        let mut gui = GuiState::new(PlatformProfile::default(), AppConfig::default());
        let mut tx = rune::Tx::default();
        let cid = ClusterId::from("prod-us-east-eks");
        gui.config
            .cluster_overrides
            .entry(cid.clone())
            .or_default()
            .read_only = false;

        let global_cmds =
            crate::host::apply_action_local(&mut gui, &mut tx, GuiAction::ToggleGlobalReadOnly);
        assert!(gui.config.global_read_only);
        assert!(!gui.settings_dirty);
        assert!(global_cmds.iter().any(|(_, _, c)| matches!(
            c,
            CoreCommand::SaveConfig(cfg) if cfg.global_read_only
        )));

        let cluster_cmds = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::ToggleClusterReadOnly(cid.clone()),
        );
        assert!(
            gui.config
                .cluster_overrides
                .get(&cid)
                .is_some_and(|ov| ov.read_only)
        );
        assert!(!gui.settings_dirty);
        assert!(cluster_cmds.iter().any(|(_, _, c)| matches!(
            c,
            CoreCommand::SaveConfig(cfg)
                if cfg.cluster_overrides.get(&cid).is_some_and(|ov| ov.read_only)
        )));
    }

    // =======================================================================
    // Code Review Round 1 GUI Security Regression Tests (`SEC-01`, `SEC-02`, `SEC-07`, `SEC-14`, `SEC-16`)
    // =======================================================================

    #[cfg(feature = "rune-ui")]
    #[test]
    fn gui_open_node_debug_shell_blocked_in_read_only_and_prompts_confirm_in_prod() {
        let mut gui = GuiState::new(PlatformProfile::default(), AppConfig::default());
        let mut tx = rune::Tx::default();
        let prod_cid = ClusterId::from("prod-us-east-1");
        gui.active_cluster = Some(prod_cid.clone());

        // 1. Auto-prod cluster is read-only -> OpenNodeDebugShell blocked without dispatching OpenTerminal.
        let blocked_cmds = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::OpenNodeDebugShell {
                node_name: "node-01".to_owned(),
            },
        );
        assert!(blocked_cmds.is_empty());
        assert!(gui.confirm_modal.is_none());

        // 2. Unlocking read-only on prod -> OpenNodeDebugShell opens ConfirmModalState requiring typed node name.
        gui.config
            .cluster_override_or_inferred_mut(&prod_cid)
            .read_only = false;
        let prompt_cmds = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::OpenNodeDebugShell {
                node_name: "node-01".to_owned(),
            },
        );
        assert!(prompt_cmds.is_empty());
        let modal = gui
            .confirm_modal
            .as_ref()
            .expect("OpenNodeDebugShell must open ConfirmModalState");
        assert!(modal.is_production);
        assert_eq!(modal.requires_typed_name.as_deref(), Some("node-01"));

        // 3. Submitting with typed node name emits OpenTerminal with confirmation_name set.
        crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::SetConfirmInput("node-01".to_owned()),
        );
        let confirmed_cmds =
            crate::host::apply_action_local(&mut gui, &mut tx, GuiAction::SubmitConfirmModal);
        assert!(confirmed_cmds.iter().any(|(_, _, cmd)| matches!(
            cmd,
            CoreCommand::OpenTerminal {
                target: TerminalTarget::NodeDebugShell {
                    node_name,
                    confirmation_name: Some(conf),
                    ..
                },
                ..
            } if node_name == "node-01" && conf == "node-01"
        )));
    }

    #[cfg(feature = "rune-ui")]
    #[test]
    fn assigning_network_profile_or_ca_bundle_preserves_prod_read_only_lock() {
        let mut gui = GuiState::new(PlatformProfile::default(), AppConfig::default());
        let mut tx = rune::Tx::default();
        let prod_cid = ClusterId::from("prod-eu-west-1");
        assert!(gui.is_read_only(Some(&prod_cid)));
        assert!(gui.is_production(Some(&prod_cid)));

        crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::AssignClusterNetworkProfile {
                cluster_id: prod_cid.clone(),
                profile_id: Some("corp-proxy".to_owned()),
            },
        );
        assert!(
            gui.is_read_only(Some(&prod_cid)),
            "AssignClusterNetworkProfile must preserve auto-prod read_only"
        );
        assert!(
            gui.is_production(Some(&prod_cid)),
            "AssignClusterNetworkProfile must preserve auto-prod Production environment"
        );

        let prod_cid_ca = ClusterId::from("prod-ap-south-1");
        crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::SetClusterCaBundlePath {
                cluster_id: prod_cid_ca.clone(),
                path: Some("/etc/ssl/corp-ca.pem".to_owned()),
            },
        );
        assert!(
            gui.is_read_only(Some(&prod_cid_ca)),
            "SetClusterCaBundlePath must preserve auto-prod read_only"
        );
        assert!(
            gui.is_production(Some(&prod_cid_ca)),
            "SetClusterCaBundlePath must preserve auto-prod Production environment"
        );
    }

    #[cfg(feature = "rune-ui")]
    #[test]
    fn toggle_cluster_read_only_on_auto_prod_preserves_production_environment() {
        let mut gui = GuiState::new(PlatformProfile::default(), AppConfig::default());
        let mut tx = rune::Tx::default();
        let prod_cid = ClusterId::from("prod-billing");
        assert!(gui.is_read_only(Some(&prod_cid)));
        assert!(gui.is_production(Some(&prod_cid)));

        // First click unlocks an auto-prod cluster (true -> false) while keeping Production env.
        crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::ToggleClusterReadOnly(prod_cid.clone()),
        );
        assert!(!gui.is_read_only(Some(&prod_cid)));
        assert!(
            gui.is_production(Some(&prod_cid)),
            "ToggleClusterReadOnly must preserve Production environment"
        );
        assert_eq!(
            gui.cluster_environment(&prod_cid),
            ClusterEnvironment::Production
        );
    }

    #[test]
    fn k9s_ro_command_emits_save_config_command() {
        let mut gui = GuiState::new(PlatformProfile::default(), AppConfig::default());
        assert!(!gui.config.global_read_only);

        let cmds = gui.execute_k9s_command(":ro").unwrap();
        assert!(gui.config.global_read_only);
        assert!(cmds.iter().any(|c| matches!(
            c,
            CoreCommand::SaveConfig(cfg) if cfg.global_read_only
        )));

        let cmds2 = gui.execute_k9s_command(":readonly").unwrap();
        assert!(!gui.config.global_read_only);
        assert!(cmds2.iter().any(|c| matches!(
            c,
            CoreCommand::SaveConfig(cfg) if !cfg.global_read_only
        )));
    }

    #[cfg(feature = "rune-ui")]
    #[test]
    fn gui_pod_exec_attach_blocked_in_read_only_and_debug_container_prompts_confirm() {
        let mut gui = GuiState::new(PlatformProfile::default(), AppConfig::default());
        let mut tx = rune::Tx::default();
        let prod_cid = ClusterId::from("prod-payments");
        let pod_key = ObjectKey {
            cluster_id: prod_cid.clone(),
            kind: ResourceKindRef::pod(),
            namespace: Some("payments".to_owned()),
            name: "api-0".to_owned(),
            uid: clustivo_types::ResourceUid::from("pod-1"),
        };

        // Pod exec & attach blocked in read-only prod.
        let exec_cmds = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::OpenTerminalForPod {
                key: pod_key.clone(),
            },
        );
        assert!(exec_cmds.is_empty());

        let attach_cmds = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::AttachPodTerminal {
                key: pod_key.clone(),
            },
        );
        assert!(attach_cmds.is_empty());

        // Unlock prod -> AttachDebugContainer routes through ConfirmModalState.
        gui.config
            .cluster_override_or_inferred_mut(&prod_cid)
            .read_only = false;
        let debug_cmds = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::AttachDebugContainer { key: pod_key },
        );
        assert!(debug_cmds.is_empty());
        assert!(matches!(
            gui.confirm_modal.as_ref().map(|m| &m.action),
            Some(ConfirmActionKind::AttachEphemeralContainer { .. })
        ));
    }

    #[test]
    fn container_path_and_default_export_path_reject_backslash_and_traversal() {
        let evil =
            r"..\..\..\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\evil.bat";
        let sanitized = sanitize_export_filename(evil);
        assert!(!sanitized.contains('\\'));
        assert!(!sanitized.contains('/'));
        assert!(!sanitized.contains(".."));
        assert_eq!(sanitized, "evil.bat");

        let export_path = default_export_path(evil);
        let file_name = export_path.file_name().unwrap().to_string_lossy();
        assert_eq!(file_name, "evil.bat");
        assert!(
            export_path
                .parent()
                .is_some_and(|p| p.ends_with("exports") || p.ends_with("clustivo-exports")),
            "export path escaped exports directory: {}",
            export_path.display()
        );

        assert_eq!(sanitize_export_filename("../../.."), "export.txt");
        assert_eq!(sanitize_export_filename("C:secret.yaml"), "Csecret.yaml");
    }

    #[cfg(feature = "rune-ui")]
    #[test]
    fn sensitive_clipboard_copy_does_not_persist_in_state_and_minimizing_inspector_clears_decoded_secrets()
     {
        let mut gui = GuiState::new(PlatformProfile::default(), AppConfig::default());
        let mut tx = rune::Tx::default();
        gui.last_clipboard_text = Some("previous-non-sensitive".to_owned());

        // Sensitive copy must NOT cache secret in `gui.last_clipboard_text`.
        crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::CopyText {
                label: "Secret value".to_owned(),
                text: "TOP_SECRET_PASSWORD_123".to_owned(),
                sensitive: true,
            },
        );
        assert!(gui.last_clipboard_text.is_none());

        // Minimizing inspector tab clears `decoded_secrets` both in inspector and minimized tab.
        gui.inspector.open = true;
        gui.inspector.key = Some(ObjectKey {
            cluster_id: ClusterId::from("dev-1"),
            kind: ResourceKindRef {
                group: String::new(),
                version: "v1".to_owned(),
                kind: "Secret".to_owned(),
                plural: "secrets".to_owned(),
                namespaced: true,
                short_names: vec!["sec".to_owned()],
                category: ResourceCategory::Config,
            },
            namespace: Some("default".to_owned()),
            name: "db-secret".to_owned(),
            uid: clustivo_types::ResourceUid::from("sec-1"),
        });
        gui.inspector
            .decoded_secrets
            .insert("password".to_owned(), "SUPER_SECRET_DB_PW".to_owned());

        assert!(gui.minimize_inspector_to_dock());
        assert!(gui.inspector.decoded_secrets.is_empty());
        assert!(gui.minimized_drawers[0].decoded_secrets.is_empty());
    }

    /// CONC-19: Background terminal output updates its per-session snapshot without stealing
    /// `active_session_id` or overwriting the active terminal viewport.
    #[test]
    fn background_terminal_frame_update_does_not_steal_active_terminal_tab() {
        let mut gui = GuiState::new(PlatformProfile::default(), AppConfig::default());
        let sid_a = TerminalSessionId::new("exec:pod-a");
        let sid_b = TerminalSessionId::new("exec:pod-b");

        let make_snap = |title: &str| VtGridSnapshot {
            title: title.to_owned(),
            ..VtGridSnapshot::default()
        };

        // First frame opens tab A and focuses it since no tab was active yet.
        assert!(gui.apply_core_event(CoreEvent::TerminalFrameUpdated {
            session_id: sid_a.clone(),
            snapshot: make_snap("shell-A"),
        }));
        assert_eq!(gui.terminal.active_session_id.as_ref(), Some(&sid_a));
        assert_eq!(
            gui.terminal.snapshot.as_ref().map(|s| s.title.as_str()),
            Some("shell-A")
        );

        // Background output from tab B MUST NOT hijack active_session_id or overwrite tab A's viewport.
        assert!(gui.apply_core_event(CoreEvent::TerminalFrameUpdated {
            session_id: sid_b.clone(),
            snapshot: make_snap("shell-B-burst"),
        }));
        assert_eq!(
            gui.terminal.active_session_id.as_ref(),
            Some(&sid_a),
            "background terminal output must not hijack active_session_id"
        );
        assert_eq!(
            gui.terminal.snapshot.as_ref().map(|s| s.title.as_str()),
            Some("shell-A"),
            "background terminal output must not overwrite visible active snapshot"
        );
        assert_eq!(
            gui.terminal
                .snapshots_by_session
                .get(&sid_b)
                .map(|s| s.title.as_str()),
            Some("shell-B-burst"),
            "background terminal snapshot must still be stored per session"
        );
    }

    /// CONC-25: `GuiState::apply_core_event(ResourceBatch)` handles 10k chunked upserts,
    /// overlapping updates, deletes, and Event timeline increments in `O(N)` without duplicates.
    #[test]
    fn apply_resource_batch_handles_10k_chunked_upserts_and_deletes_without_duplicates() {
        let mut gui = GuiState::new(PlatformProfile::default(), AppConfig::default());
        let cid = ClusterId::from("scale-gui");
        let pod_kind = ResourceKindRef::pod();

        let make_pod = |idx: usize, phase: &str| ResourceRecord {
            key: ObjectKey {
                cluster_id: cid.clone(),
                kind: pod_kind.clone(),
                namespace: Some(format!("ns-{}", idx % 8)),
                name: format!("pod-{idx:05}"),
                uid: ResourceUid::new(format!("uid-{idx:05}")),
            },
            status_phase: phase.to_owned(),
            ..ResourceRecord::default()
        };

        let started = Instant::now();
        for chunk_idx in 0..5 {
            let start = chunk_idx * 2_000;
            let upserts: Vec<ResourceRecord> = (start..start + 2_000)
                .map(|i| make_pod(i, "Running"))
                .collect();
            assert!(gui.apply_core_event(CoreEvent::ResourceBatch {
                cluster_id: cid.clone(),
                kind: pod_kind.clone(),
                is_reset: chunk_idx == 0,
                upserts,
                deletes: Vec::new(),
            }));
        }

        // Overlapping updates + 1,000 deletes.
        assert!(
            gui.apply_core_event(CoreEvent::ResourceBatch {
                cluster_id: cid.clone(),
                kind: pod_kind.clone(),
                is_reset: false,
                upserts: (0..1_000).map(|i| make_pod(i, "Succeeded")).collect(),
                deletes: (9_000..10_000)
                    .map(|i| ResourceUid::new(format!("uid-{i:05}")))
                    .collect(),
            })
        );
        let elapsed = started.elapsed();

        let cs = &gui.clusters[&cid];
        let pods = &cs.resources_by_kind[&pod_kind.canonical_key()];
        assert_eq!(pods.len(), 9_000);
        let unique: std::collections::HashSet<&str> =
            pods.iter().map(|p| p.key.uid.as_str()).collect();
        assert_eq!(unique.len(), 9_000, "zero duplicate UIDs allowed");
        assert!(
            elapsed < Duration::from_secs(5),
            "10k chunked GUI resource batch took too long: {elapsed:?}"
        );

        // Verify incremental Event timeline maintenance (upsert + delete).
        let ev_kind = ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "Event".to_owned(),
            plural: "events".to_owned(),
            namespaced: true,
            short_names: vec!["ev".to_owned()],
            category: ResourceCategory::Cluster,
        };
        let ev1 = ResourceRecord {
            key: ObjectKey {
                cluster_id: cid.clone(),
                kind: ev_kind.clone(),
                namespace: Some("default".to_owned()),
                name: "ev-1".to_owned(),
                uid: ResourceUid::new("ev-uid-1"),
            },
            status_phase: "Normal".to_owned(),
            ..ResourceRecord::default()
        };
        let ev2 = ResourceRecord {
            key: ObjectKey {
                cluster_id: cid.clone(),
                kind: ev_kind.clone(),
                namespace: Some("default".to_owned()),
                name: "ev-2".to_owned(),
                uid: ResourceUid::new("ev-uid-2"),
            },
            status_phase: "Warning".to_owned(),
            ..ResourceRecord::default()
        };
        gui.apply_core_event(CoreEvent::ResourceBatch {
            cluster_id: cid.clone(),
            kind: ev_kind.clone(),
            is_reset: true,
            upserts: vec![ev1],
            deletes: Vec::new(),
        });
        assert_eq!(gui.clusters[&cid].timeline_entries.len(), 1);
        gui.apply_core_event(CoreEvent::ResourceBatch {
            cluster_id: cid.clone(),
            kind: ev_kind,
            is_reset: false,
            upserts: vec![ev2],
            deletes: vec![ResourceUid::new("ev-uid-1")],
        });
        assert_eq!(gui.clusters[&cid].timeline_entries.len(), 1);
        assert_eq!(gui.clusters[&cid].timeline_entries[0].id, "ev-uid-2");
    }

    #[cfg(feature = "rune-ui")]
    #[test]
    fn delta_review_gui_regressions_dr01_dr10_dr18_dr19_dr20_dr38_dr49() {
        let mut gui = GuiState::new(PlatformProfile::default(), AppConfig::default());
        let prod_cid = ClusterId::new("prod-cluster");
        let dev_cid = ClusterId::new("dev-cluster");
        gui.clusters.insert(
            prod_cid.clone(),
            ClusterRuntimeState {
                entry: ClusterCatalogEntry {
                    cluster_id: prod_cid.clone(),
                    context_name: "prod-cluster".to_owned(),
                    display_name: "Prod".to_owned(),
                    read_only: true,
                    ..ClusterCatalogEntry::default()
                },
                ..ClusterRuntimeState::default()
            },
        );
        gui.clusters.insert(
            dev_cid.clone(),
            ClusterRuntimeState {
                entry: ClusterCatalogEntry {
                    cluster_id: dev_cid.clone(),
                    context_name: "dev-cluster".to_owned(),
                    display_name: "Dev".to_owned(),
                    ..ClusterCatalogEntry::default()
                },
                ..ClusterRuntimeState::default()
            },
        );
        gui.cluster_order = vec![prod_cid.clone(), dev_cid.clone()];
        let mut tx = rune::Tx::default();

        // DR-01 & DR-49: Switching clusters clears orphan_selected_keys & snapshot_active_diff_idx,
        // and DeleteSelectedOrphans filters keys strictly to active cluster.
        gui.select_cluster_local(prod_cid.clone());
        let prod_orphan = ObjectKey {
            cluster_id: prod_cid.clone(),
            kind: ResourceKindRef {
                group: String::new(),
                version: "v1".to_owned(),
                kind: "ConfigMap".to_owned(),
                plural: "configmaps".to_owned(),
                namespaced: true,
                short_names: vec!["cm".to_owned()],
                category: ResourceCategory::Config,
            },
            namespace: Some("default".to_owned()),
            name: "prod-cm".to_owned(),
            uid: ResourceUid::new("prod-cm-uid"),
        };
        gui.orphan_selected_keys.push(prod_orphan.clone());
        gui.snapshot_active_diff_idx = Some(2);
        gui.select_cluster_local(dev_cid.clone());
        assert!(gui.orphan_selected_keys.is_empty());
        assert_eq!(gui.snapshot_active_diff_idx, None);

        // Even if a foreign-cluster key were injected, DeleteSelectedOrphans must ignore it.
        gui.orphan_selected_keys.push(prod_orphan);
        let del_cmds = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::DeleteSelectedOrphans {
                confirmation_name: None,
            },
        );
        assert!(del_cmds.is_empty());

        // DR-10: StartWebServer strips auth_token from persisted config; ConfigureTeamSync clears secret edits.
        let web_cfg = clustivo_types::WebServerConfig {
            auth_token: Some(RedactedSecret::new(
                "super-secret-bearer-token-123456".to_owned(),
            )),
            ..clustivo_types::WebServerConfig::default()
        };
        let web_cmds =
            crate::host::apply_action_local(&mut gui, &mut tx, GuiAction::StartWebServer(web_cfg));
        assert!(gui.config.web_server.auth_token.is_none());
        assert!(web_cmds.iter().any(|(_, _, c)| matches!(
            c,
            CoreCommand::StartWebServer(cfg) if cfg.auth_token.is_some()
        )));

        gui.widgets.team_sync_passphrase_edit = rune::TextEdit::new("my-e2e-passphrase");
        gui.widgets.team_sync_backend_secret_edit = rune::TextEdit::new("webdav-pw");
        let _ = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::ConfigureTeamSync {
                config: TeamSyncConfig::default(),
                passphrase: Some(RedactedSecret::new("my-e2e-passphrase".to_owned())),
                backend_secret: Some(RedactedSecret::new("webdav-pw".to_owned())),
            },
        );
        assert!(gui.widgets.team_sync_passphrase_edit.text.is_empty());
        assert!(gui.widgets.team_sync_backend_secret_edit.text.is_empty());

        // DR-18: StartBlankManifest resets stale inspector fields; InsertYamlTemplate opens inspector & bumps rev.
        gui.inspector.key = Some(ObjectKey {
            cluster_id: dev_cid.clone(),
            kind: ResourceKindRef::pod(),
            namespace: Some("default".to_owned()),
            name: "stale-pod".to_owned(),
            uid: ResourceUid::new("stale-uid"),
        });
        let _ = crate::host::apply_action_local(&mut gui, &mut tx, GuiAction::StartBlankManifest);
        assert!(gui.inspector.open);
        assert!(gui.inspector.key.is_none());
        assert!(gui.inspector.yaml_editing);
        assert!(gui.inspector.yaml_draft.contains("kind: ConfigMap"));

        gui.inspector.open = false;
        let rev_before = gui.state_revision;
        let _ = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::InsertYamlTemplate("apiVersion: v1\nkind: Service\n".to_owned()),
        );
        assert!(gui.inspector.open);
        assert!(gui.state_revision > rev_before);

        // DR-19 + BUG-13: ApplyPodResize enforces preview-first gate, parses current TextEdit
        // values once preview.supported == true without needing Preview re-click, and blocks when
        // preview.supported == false.
        let pod_key = ObjectKey {
            cluster_id: dev_cid.clone(),
            kind: ResourceKindRef::pod(),
            namespace: Some("default".to_owned()),
            name: "api-0".to_owned(),
            uid: ResourceUid::new("api-0-uid"),
        };
        let _ = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::OpenPodResizeModal(pod_key),
        );
        gui.widgets.pod_resize_cpu_req_edit = rune::TextEdit::new("350m");
        gui.widgets.pod_resize_mem_lim_edit = rune::TextEdit::new("768Mi");
        let unpreviewed_cmds =
            crate::host::apply_action_local(&mut gui, &mut tx, GuiAction::ApplyPodResize);
        assert!(
            unpreviewed_cmds.is_empty(),
            "BUG-13: ApplyPodResize must require supported preview first"
        );
        gui.pod_resize_modal.preview = Some(clustivo_types::PodResizePreview {
            supported: true,
            ..Default::default()
        });
        let apply_cmds =
            crate::host::apply_action_local(&mut gui, &mut tx, GuiAction::ApplyPodResize);
        assert!(apply_cmds.iter().any(|(_, _, c)| matches!(
            c,
            CoreCommand::ResizePodInPlace { container_resizes, .. }
                if container_resizes.first().and_then(|s| s.cpu_request.as_deref()) == Some("350m")
                    && container_resizes.first().and_then(|s| s.memory_limit.as_deref()) == Some("768Mi")
        )));

        gui.pod_resize_modal.preview = Some(clustivo_types::PodResizePreview {
            supported: false,
            unsupported_reason: Some("K8s < 1.33".to_owned()),
            ..Default::default()
        });
        let blocked_cmds =
            crate::host::apply_action_local(&mut gui, &mut tx, GuiAction::ApplyPodResize);
        assert!(blocked_cmds.is_empty());

        // DR-20: SelectClusterWorkspace triggers hydration + workspace save.
        gui.config.cluster_workspaces.push(ClusterWorkspaceDef {
            id: "dev-ws".to_owned(),
            name: "Dev WS".to_owned(),
            cluster_ids: vec![dev_cid.clone()],
            default_namespaces: vec!["payments".to_owned()],
            color_hex: None,
        });
        let ws_cmds = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::SelectClusterWorkspace(Some("dev-ws".to_owned())),
        );
        assert!(
            ws_cmds
                .iter()
                .any(|(_, _, c)| matches!(c, CoreCommand::ConnectCluster { .. }))
        );
        assert!(
            ws_cmds
                .iter()
                .any(|(_, _, c)| matches!(c, CoreCommand::SaveUiWorkspaceState { .. }))
        );

        // DR-38: Cluster-independent views hydrate when active_cluster is None; Error clears modal loading;
        // dirty_yaml_guard is included in has_other_modal_open().
        gui.active_cluster = None;
        let sync_cmds = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::SetActiveView(ActiveView::TeamSync),
        );
        assert!(
            sync_cmds
                .iter()
                .any(|(_, _, c)| matches!(c, CoreCommand::ListTeamSyncSpaces))
        );

        gui.global_search.loading = true;
        gui.pod_resize_modal.loading = true;
        gui.break_glass_modal.open = true;
        gui.apply_core_event(CoreEvent::Error(AppError::validation("bad cluster name")));
        assert!(!gui.global_search.loading);
        assert!(!gui.pod_resize_modal.loading);
        assert_eq!(
            gui.break_glass_modal.error.as_deref(),
            Some("bad cluster name")
        );

        gui.break_glass_modal.open = false;
        gui.pod_resize_modal.open = false;
        gui.inspector.dirty_yaml_guard = Some(DirtyYamlGuardAction::CloseInspector);
        assert!(gui.has_other_modal_open());
    }

    #[test]
    fn hotbar_cluster_badges_disambiguate_shared_prefix_clusters() {
        let mut gui = GuiState::new(PlatformProfile::default(), AppConfig::default());
        let ids = [
            ClusterId::from("passiontech-k0s-cicd-admin-passi-9ecdbf42743eab06"),
            ClusterId::from("passiontech-k0s-nonprod-admin-pa-e326a94579bec167"),
            ClusterId::from("passiontech-k0s-prod-admin-passi-1122334455667788"),
            ClusterId::from("passiontech-k0s-dev-admin-passio-aabbccddeeff0011"),
        ];
        for cid in &ids {
            gui.cluster_order.push(cid.clone());
            let cs = gui.clusters.entry(cid.clone()).or_default();
            cs.entry.cluster_id = cid.clone();
            cs.entry.display_name = cid.0.clone();
        }

        let badges = gui.hotbar_cluster_badges(&ids);
        assert_eq!(badges.get(&ids[0]).map(String::as_str), Some("CI"));
        assert_eq!(badges.get(&ids[1]).map(String::as_str), Some("NPR"));
        assert_eq!(badges.get(&ids[2]).map(String::as_str), Some("PRD"));
        assert_eq!(badges.get(&ids[3]).map(String::as_str), Some("DEV"));

        let unique: std::collections::HashSet<&String> = badges.values().collect();
        assert_eq!(
            unique.len(),
            ids.len(),
            "every hotbar cluster badge must be unique"
        );

        // Adjacent hotbar clusters receive distinct default accent colors.
        let colors: std::collections::HashSet<(u8, u8, u8)> =
            ids.iter().map(|id| gui.cluster_accent_rgb(id)).collect();
        assert_eq!(colors.len(), ids.len());
    }

    #[test]
    fn wave1b_metrics_hydration_persists_across_pod_and_node_watch_batches() {
        let mut gui = GuiState::new(PlatformProfile::default(), default_mock_config());
        let cid = ClusterId::from(STAGING_CLUSTER_ID);
        gui.select_cluster_local(cid.clone());

        let pod = sample_pod(
            STAGING_CLUSTER_ID,
            "payments",
            "checkout-0",
            "Running",
            HealthLevel::Healthy,
            0,
        );
        let node = ResourceRecord {
            key: ObjectKey {
                cluster_id: cid.clone(),
                kind: ResourceKindRef::node(),
                namespace: None,
                name: "worker-a".to_owned(),
                uid: ResourceUid::new("node:worker-a"),
            },
            status_phase: "Ready".to_owned(),
            health: HealthLevel::Healthy,
            ..Default::default()
        };
        gui.apply_core_event(CoreEvent::ResourceBatch {
            cluster_id: cid.clone(),
            kind: ResourceKindRef::pod(),
            is_reset: true,
            upserts: vec![pod.clone()],
            deletes: Vec::new(),
        });
        gui.apply_core_event(CoreEvent::ResourceBatch {
            cluster_id: cid.clone(),
            kind: ResourceKindRef::node(),
            is_reset: true,
            upserts: vec![node.clone()],
            deletes: Vec::new(),
        });

        gui.apply_core_event(CoreEvent::MetricsUpdated {
            cluster_id: cid.clone(),
            series: vec![
                clustivo_types::MetricsSeries {
                    id: "pod:payments/checkout-0:cpu".to_owned(),
                    label: "CPU".to_owned(),
                    unit: clustivo_types::MetricUnit::Millicores,
                    source: clustivo_types::MetricsSourceKind::MetricsServer,
                    points: vec![clustivo_types::MetricPoint {
                        timestamp_epoch_ms: 1_000,
                        value: 145.6,
                    }],
                },
                clustivo_types::MetricsSeries {
                    id: "pod:payments/checkout-0:memory".to_owned(),
                    label: "Mem".to_owned(),
                    unit: clustivo_types::MetricUnit::Bytes,
                    source: clustivo_types::MetricsSourceKind::MetricsServer,
                    points: vec![clustivo_types::MetricPoint {
                        timestamp_epoch_ms: 1_000,
                        value: 268_435_456.0,
                    }],
                },
                clustivo_types::MetricsSeries {
                    id: "node:worker-a:cpu".to_owned(),
                    label: "CPU".to_owned(),
                    unit: clustivo_types::MetricUnit::Millicores,
                    source: clustivo_types::MetricsSourceKind::MetricsServer,
                    points: vec![clustivo_types::MetricPoint {
                        timestamp_epoch_ms: 1_000,
                        value: 1250.0,
                    }],
                },
                clustivo_types::MetricsSeries {
                    id: "node:worker-a:memory".to_owned(),
                    label: "Mem".to_owned(),
                    unit: clustivo_types::MetricUnit::Bytes,
                    source: clustivo_types::MetricsSourceKind::MetricsServer,
                    points: vec![clustivo_types::MetricPoint {
                        timestamp_epoch_ms: 1_000,
                        value: 4_294_967_296.0,
                    }],
                },
            ],
        });

        let cs = gui.clusters.get(&cid).expect("cluster state");
        let hydrated_pod = &cs.resources_by_kind["/v1/Pod"][0];
        assert_eq!(hydrated_pod.cpu_usage_m, Some(146));
        assert_eq!(hydrated_pod.mem_usage_bytes, Some(268_435_456));
        let hydrated_node = &cs.resources_by_kind["/v1/Node"][0];
        assert_eq!(hydrated_node.cpu_usage_m, Some(1250));
        assert_eq!(hydrated_node.mem_usage_bytes, Some(4_294_967_296));

        // Subsequent live Watch ResourceBatch (with cpu/mem None) MUST NOT wipe metrics!
        let mut fresh_pod = pod;
        fresh_pod.cpu_usage_m = None;
        fresh_pod.mem_usage_bytes = None;
        gui.apply_core_event(CoreEvent::ResourceBatch {
            cluster_id: cid.clone(),
            kind: ResourceKindRef::pod(),
            is_reset: true,
            upserts: vec![fresh_pod],
            deletes: Vec::new(),
        });
        let cs_after = gui.clusters.get(&cid).expect("cluster state");
        let pod_after = &cs_after.resources_by_kind["/v1/Pod"][0];
        assert_eq!(pod_after.cpu_usage_m, Some(146));
        assert_eq!(pod_after.mem_usage_bytes, Some(268_435_456));
    }

    #[test]
    fn wave1b_directed_blast_radius_does_not_leak_via_shared_service_account() {
        let mk_node = |id: &str| clustivo_types::TopologyNode {
            id: id.to_owned(),
            key: ObjectKey {
                cluster_id: ClusterId::from("c1"),
                kind: ResourceKindRef::pod(),
                namespace: Some("default".to_owned()),
                name: id.to_owned(),
                uid: ResourceUid::new(id),
            },
            x: 0.0,
            y: 0.0,
            w: 120.0,
            h: 40.0,
            group_id: None,
            health: HealthLevel::Healthy,
            badges: Vec::new(),
            in_blast_radius: false,
        };
        let graph = TopologyGraph {
            nodes: vec![mk_node("pod-a"), mk_node("sa-default"), mk_node("pod-b")],
            edges: vec![
                clustivo_types::TopologyEdge {
                    from: "pod-a".to_owned(),
                    to: "sa-default".to_owned(),
                    label: Some("uses".to_owned()),
                    relation: clustivo_types::TopologyRelationKind::Route,
                },
                clustivo_types::TopologyEdge {
                    from: "pod-b".to_owned(),
                    to: "sa-default".to_owned(),
                    label: Some("uses".to_owned()),
                    relation: clustivo_types::TopologyRelationKind::Route,
                },
            ],
            ..Default::default()
        };

        let affected = reachable_downstream_nodes(&graph, "pod-a");
        assert!(affected.contains("pod-a"));
        assert!(affected.contains("sa-default"));
        assert!(
            !affected.contains("pod-b"),
            "BUG-02: directed blast radius must not walk backwards from shared ServiceAccount into unrelated sibling pod-b"
        );
    }

    #[test]
    fn wave1b_break_glass_unlock_relaxes_cluster_read_only_in_submit_confirm_modal() {
        let mut cfg = AppConfig::default();
        let prod_cid = ClusterId::from("prod-eu");
        cfg.cluster_overrides.insert(
            prod_cid.clone(),
            clustivo_types::ClusterUserSettings {
                display_name: Some("Prod EU".to_owned()),
                read_only: true,
                environment: clustivo_types::ClusterEnvironment::Production,
                ..Default::default()
            },
        );
        let mut gui = GuiState::new(PlatformProfile::default(), cfg);
        let cs = gui.clusters.entry(prod_cid.clone()).or_default();
        cs.entry.cluster_id = prod_cid.clone();
        cs.entry.display_name = "Prod EU".to_owned();
        cs.entry.read_only = true;
        gui.select_cluster_local(prod_cid.clone());

        let pod_key = ObjectKey {
            cluster_id: prod_cid.clone(),
            kind: ResourceKindRef::pod(),
            namespace: Some("payments".to_owned()),
            name: "ledger-0".to_owned(),
            uid: ResourceUid::new("pod:ledger-0"),
        };

        // Locked by per-cluster read-only initially
        assert!(gui.is_read_only(Some(&prod_cid)));
        assert!(
            gui.request_mutation(ConfirmActionKind::DeleteResource {
                key: pod_key.clone(),
                force: false,
            })
            .is_err()
        );

        // Activate Break-Glass Prod Unlock -> per-cluster read-only relaxed, Prod typed confirm still required!
        gui.break_glass_states
            .push(clustivo_types::BreakGlassUnlockState {
                cluster_id: prod_cid.clone(),
                cluster_name: "Prod EU".to_owned(),
                reason: Some("Incident INC-42".to_owned()),
                unlocked_at_epoch_ms: 1_000,
                expires_at_epoch_ms: i64::MAX / 2,
                duration: clustivo_types::BreakGlassDuration::Minutes15,
            });
        assert!(!gui.is_read_only(Some(&prod_cid)));
        assert!(
            gui.request_mutation(ConfirmActionKind::DeleteResource {
                key: pod_key.clone(),
                force: false,
            })
            .expect("should open confirm modal under break-glass")
            .is_none()
        );
        let modal = gui.confirm_modal.as_mut().expect("confirm modal opened");
        assert_eq!(modal.requires_typed_name.as_deref(), Some("ledger-0"));
        modal.typed_input = "ledger-0".to_owned();
        let cmd = gui
            .submit_confirm_modal()
            .expect("BUG-P1-02: submit_confirm_modal must honor active Break-Glass unlock")
            .expect("CoreCommand returned");
        assert!(matches!(cmd, CoreCommand::DeleteResource { .. }));
    }

    #[test]
    fn wave1b_workspace_state_v3_roundtrip_and_v2_compat_and_core_events() {
        let mut gui = GuiState::new(PlatformProfile::default(), default_mock_config());
        gui.pinned_sidebar_items = vec!["view:topology".to_owned(), "kind:/v1/Pod".to_owned()];
        gui.bottom_dock_height = 420.0;
        gui.bottom_dock_maximized = true;
        gui.sidebar_domain_overrides
            .insert("domain_security".to_owned(), true);
        gui.sidebar_more_kinds_expanded
            .insert("workloads".to_owned());

        let json = gui.export_workspace_state_json();
        assert!(json.contains("\"schema_version\":3"));
        let parsed = PersistedUiWorkspaceState::from_json_str(&json).expect("parse v3");
        assert_eq!(parsed.pinned_sidebar_items.len(), 2);
        assert!(parsed.bottom_dock_maximized);
        assert_eq!(parsed.bottom_dock_height, Some(420.0));

        // v2 JSON without new fields still deserializes cleanly
        let v2_json = r#"{"schema_version":2,"bottom_dock_height":280.0,"split_pane_open":false}"#;
        let v2 = PersistedUiWorkspaceState::from_json_str(v2_json).expect("v2 compat");
        assert_eq!(v2.bottom_dock_height, Some(280.0));
        assert!(!v2.bottom_dock_maximized);
        assert!(v2.pinned_sidebar_items.is_empty());

        // Wave 1B CoreEvents: AliasesLoaded, EphemeralAuthTokenReady (memory-only), TemplatePreviewReady offline
        let mut global_aliases = BTreeMap::new();
        global_aliases.insert("dp".to_owned(), "deploy".to_owned());
        gui.apply_core_event(CoreEvent::AliasesLoaded {
            global: global_aliases,
            clusters: BTreeMap::new(),
        });
        assert_eq!(
            gui.global_aliases.get("dp").map(String::as_str),
            Some("deploy")
        );

        gui.apply_core_event(CoreEvent::EphemeralAuthTokenReady {
            service: "mcp".to_owned(),
            token: Some(clustivo_types::RedactedSecret::new("ephem-tok-123")),
        });
        assert_eq!(
            gui.ephemeral_auth_tokens
                .get("mcp")
                .map(clustivo_types::RedactedSecret::expose_secret),
            Some("ephem-tok-123")
        );

        // BUG-P5-27: offline TemplatePreviewReady preserved when active_cluster is None
        gui.active_cluster = None;
        gui.apply_core_event(CoreEvent::TemplatePreviewReady(
            clustivo_types::TemplatePreviewReport {
                source_path: "/tmp/chart".to_owned(),
                ..Default::default()
            },
        ));
        assert_eq!(
            gui.last_template_preview
                .as_ref()
                .map(|r| r.source_path.as_str()),
            Some("/tmp/chart")
        );
    }

    #[cfg(feature = "rune-ui")]
    #[test]
    fn wave1b_port_forward_resolution_binary_secrets_and_global_scope_transitions() {
        let mut gui = GuiState::new(PlatformProfile::default(), default_mock_config());
        let cid = ClusterId::from(STAGING_CLUSTER_ID);
        let mut tx = rune::Tx::default();

        // 1. Hotbar cluster click from Global scope transitions immediately to Pulse (or last_cluster_view)
        gui.active_view = ActiveView::Catalog;
        assert_eq!(gui.active_view.scope(), ViewScope::Global);
        let _ = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::SelectCluster(cid.clone()),
        );
        assert_eq!(gui.active_view, ActiveView::Pulse);
        assert_eq!(gui.active_view.scope(), ViewScope::Cluster);

        // EnterGlobalScope remembers last_cluster_view & returns cleanly on SelectCluster
        gui.active_view = ActiveView::Workloads;
        let _ = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::EnterGlobalScope(ActiveView::Fleet),
        );
        assert_eq!(gui.active_view, ActiveView::Fleet);
        let _ = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::SelectCluster(cid.clone()),
        );
        assert_eq!(gui.active_view, ActiveView::Workloads);

        // 2. Port-forward target resolution (Service port extraction + Workload->Service + friendly_alias None)
        let svc_key = ObjectKey {
            cluster_id: cid.clone(),
            kind: ResourceKindRef::service(),
            namespace: Some("payments".to_owned()),
            name: "checkout".to_owned(),
            uid: ResourceUid::new("svc:checkout"),
        };
        let mut svc_rec = ResourceRecord {
            key: svc_key.clone(),
            status_phase: "Active".to_owned(),
            health: HealthLevel::Healthy,
            ..Default::default()
        };
        svc_rec.summary_json = Some(std::sync::Arc::new(serde_json::json!({
            "spec": { "ports": [{ "protocol": "TCP", "port": 9090 }] }
        })));
        gui.apply_core_event(CoreEvent::ResourceBatch {
            cluster_id: cid.clone(),
            kind: ResourceKindRef::service(),
            is_reset: true,
            upserts: vec![svc_rec],
            deletes: Vec::new(),
        });

        let deploy_key = ObjectKey {
            cluster_id: cid.clone(),
            kind: ResourceKindRef::deployment(),
            namespace: Some("payments".to_owned()),
            name: "checkout".to_owned(),
            uid: ResourceUid::new("deploy:checkout"),
        };
        let pf_cmds = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::StartPortForwardForKey(deploy_key),
        );
        assert!(pf_cmds.iter().any(|(_, _, c)| matches!(
            c,
            CoreCommand::StartPortForward(spec)
                if spec.friendly_alias.is_none()
                    && matches!(&spec.target, clustivo_types::PortForwardTarget::Service { name, service_port } if name == "checkout" && *service_port == 9090)
        )));

        // Uncached workload does NOT dispatch a bogus Pod(8080) forward
        let missing_deploy = ObjectKey {
            cluster_id: cid.clone(),
            kind: ResourceKindRef::deployment(),
            namespace: Some("payments".to_owned()),
            name: "unknown-worker".to_owned(),
            uid: ResourceUid::new("deploy:unknown-worker"),
        };
        let bad_cmds = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::StartPortForwardForKey(missing_deploy),
        );
        assert!(bad_cmds.is_empty());

        // DeletePortForwardPreset dispatches CoreCommand::DeletePortForwardPreset
        let del_cmds = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::DeletePortForwardPreset(clustivo_types::PortForwardId::new("preset-1")),
        );
        assert!(del_cmds.iter().any(|(_, _, c)| matches!(
            c,
            CoreCommand::DeletePortForwardPreset { id } if id.0 == "preset-1"
        )));

        // 3. BUG-P1-01: Binary-safe SecretRevealed + diff-only SaveSecretEdits
        let sec_key = ObjectKey {
            cluster_id: cid.clone(),
            kind: ResourceKindRef {
                group: String::new(),
                version: "v1".to_owned(),
                kind: "Secret".to_owned(),
                plural: "secrets".to_owned(),
                namespaced: true,
                short_names: vec!["sec".to_owned()],
                category: ResourceCategory::Config,
            },
            namespace: Some("payments".to_owned()),
            name: "tls-bundle".to_owned(),
            uid: ResourceUid::new("sec:tls-bundle"),
        };
        gui.open_inspector_local(sec_key.clone(), InspectorTab::Secrets);
        let mut decoded = BTreeMap::new();
        decoded.insert("MODE".to_owned(), "prod".to_owned());
        let mut raw_b64 = BTreeMap::new();
        raw_b64.insert("MODE".to_owned(), "cHJvZA==".to_owned());
        raw_b64.insert("CERT_DER".to_owned(), "//8AAQ==".to_owned());
        gui.apply_core_event(CoreEvent::SecretRevealed {
            key: Box::new(sec_key),
            decoded_keys: decoded,
            raw_base64: raw_b64,
            binary_keys: vec!["CERT_DER".to_owned()],
        });
        let cert_row = gui
            .inspector
            .secret_rows
            .iter()
            .find(|r| r.key == "CERT_DER")
            .expect("binary row present");
        assert!(cert_row.is_binary);
        assert!(cert_row.base64_mode);
        assert_eq!(cert_row.value, "//8AAQ==");

        // Edit only MODE -> diff-only patch must exclude untouched binary CERT_DER
        if let Some(mode_row) = gui
            .inspector
            .secret_rows
            .iter_mut()
            .find(|r| r.key == "MODE")
        {
            mode_row.value = "staging".to_owned();
        }
        let _ = crate::host::apply_action_local(&mut gui, &mut tx, GuiAction::SaveSecretEdits);
        if let Some(modal) = &gui.confirm_modal {
            if let ConfirmActionKind::PatchSecretData { entries, .. } = &modal.action {
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].key, "MODE");
                assert_eq!(entries[0].value_utf8.as_deref(), Some("staging"));
            } else {
                panic!("expected PatchSecretData confirm modal");
            }
        }
    }

    #[cfg(feature = "rune-ui")]
    #[test]
    fn port_forward_skips_non_running_pods_and_preserves_pod_draft_kind() {
        let mut gui = GuiState::new(PlatformProfile::default(), default_mock_config());
        let cid = ClusterId::from(STAGING_CLUSTER_ID);
        let mut tx = rune::Tx::default();

        let pending_key = ObjectKey {
            cluster_id: cid.clone(),
            kind: ResourceKindRef::pod(),
            namespace: Some("passiontech-dev".to_owned()),
            name: "scheduler-pending".to_owned(),
            uid: ResourceUid::new("pod:scheduler-pending"),
        };
        let running_key = ObjectKey {
            cluster_id: cid.clone(),
            kind: ResourceKindRef::pod(),
            namespace: Some("passiontech-dev".to_owned()),
            name: "scheduler-running".to_owned(),
            uid: ResourceUid::new("pod:scheduler-running"),
        };
        let pending_rec = ResourceRecord {
            key: pending_key.clone(),
            status_phase: "Pending".to_owned(),
            health: HealthLevel::Warning,
            summary_json: Some(std::sync::Arc::new(serde_json::json!({
                "spec": { "containers": [{ "name": "app", "ports": [{ "containerPort": 8080, "protocol": "TCP" }] }] }
            }))),
            ..Default::default()
        };
        let running_rec = ResourceRecord {
            key: running_key.clone(),
            status_phase: "Running".to_owned(),
            health: HealthLevel::Healthy,
            summary_json: Some(std::sync::Arc::new(serde_json::json!({
                "spec": { "containers": [{ "name": "app", "ports": [{ "containerPort": 8080, "protocol": "TCP" }] }] }
            }))),
            ..Default::default()
        };
        gui.apply_core_event(CoreEvent::ResourceBatch {
            cluster_id: cid.clone(),
            kind: ResourceKindRef::pod(),
            is_reset: true,
            upserts: vec![pending_rec, running_rec],
            deletes: Vec::new(),
        });

        // 1. Clicking Port-Forward on a Pending pod must NOT dispatch StartPortForward,
        //    must keep pf_draft_is_service == false, and must surface a Warn toast.
        gui.pf_draft_is_service = true;
        let pending_cmds = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::StartPortForwardForKey(pending_key),
        );
        assert!(pending_cmds.is_empty());
        assert!(!gui.pf_draft_is_service);
        assert!(
            gui.toasts
                .last()
                .is_some_and(|t| t.message.contains("Pending") && t.message.contains("Running"))
        );

        // 2. Workload whose only owned pod is Pending must NOT dispatch StartPortForward.
        let only_pending_pod_key = ObjectKey {
            cluster_id: cid.clone(),
            kind: ResourceKindRef::pod(),
            namespace: Some("passiontech-dev".to_owned()),
            name: "only-pending-pod-1".to_owned(),
            uid: ResourceUid::new("pod:only-pending-pod-1"),
        };
        gui.apply_core_event(CoreEvent::ResourceBatch {
            cluster_id: cid.clone(),
            kind: ResourceKindRef::pod(),
            is_reset: false,
            upserts: vec![ResourceRecord {
                key: only_pending_pod_key,
                status_phase: "Pending".to_owned(),
                health: HealthLevel::Warning,
                summary_json: Some(std::sync::Arc::new(serde_json::json!({
                    "spec": { "containers": [{ "name": "app", "ports": [{ "containerPort": 8080, "protocol": "TCP" }] }] }
                }))),
                ..Default::default()
            }],
            deletes: Vec::new(),
        });
        let deploy_key = ObjectKey {
            cluster_id: cid,
            kind: ResourceKindRef::deployment(),
            namespace: Some("passiontech-dev".to_owned()),
            name: "only-pending-pod".to_owned(),
            uid: ResourceUid::new("deploy:only-pending-pod"),
        };
        let deploy_cmds = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::StartPortForwardForKey(deploy_key),
        );
        assert!(deploy_cmds.is_empty());

        // 3. Running pod still dispatches StartPortForward cleanly.
        let ok_cmds = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::StartPortForwardForKey(running_key),
        );
        assert!(ok_cmds.iter().any(|(_, _, c)| matches!(
            c,
            CoreCommand::StartPortForward(spec)
                if matches!(&spec.target, clustivo_types::PortForwardTarget::Pod { name, remote_port } if name == "scheduler-running" && *remote_port == 8080)
        )));
    }

    #[cfg(feature = "rune-ui")]
    #[test]
    fn multi_namespace_selection_emits_scoped_watch_resource_kind() {
        let mut gui = GuiState::new(PlatformProfile::default(), default_mock_config());
        let cid = ClusterId::from(STAGING_CLUSTER_ID);
        let mut tx = rune::Tx::default();
        gui.clusters.insert(
            cid.clone(),
            ClusterRuntimeState {
                entry: ClusterCatalogEntry {
                    cluster_id: cid.clone(),
                    connection_state: ClusterConnectionState::Connected,
                    ..ClusterCatalogEntry::default()
                },
                namespaces: vec!["alpha".to_owned(), "beta".to_owned(), "gamma".to_owned()],
                ..ClusterRuntimeState::default()
            },
        );
        gui.active_cluster = Some(cid.clone());
        gui.selected_clusters = vec![cid];
        gui.active_view = ActiveView::Workloads;
        gui.active_kind = ResourceKindRef::pod();

        // Check first namespace -> single Named scope (`namespace: Some("alpha"), namespaces: []`)
        let cmds1 = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::ToggleNamespaceInMultiScope("alpha".to_owned()),
        );
        assert_eq!(
            gui.namespace_scope,
            NamespaceScope::Named("alpha".to_owned())
        );
        assert!(cmds1.iter().any(|(_, _, c)| matches!(
            c,
            CoreCommand::WatchResourceKind {
                namespace: Some(ns),
                namespaces,
                ..
            } if ns == "alpha" && namespaces.is_empty()
        )));

        // Check second namespace -> Multiple scope (`namespace: None, namespaces: ["alpha", "beta"]`)
        let cmds2 = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::ToggleNamespaceInMultiScope("beta".to_owned()),
        );
        assert_eq!(
            gui.namespace_scope,
            NamespaceScope::Multiple(vec!["alpha".to_owned(), "beta".to_owned()])
        );
        assert!(cmds2.iter().any(|(_, _, c)| matches!(
            c,
            CoreCommand::WatchResourceKind {
                namespace: None,
                namespaces,
                ..
            } if *namespaces == vec!["alpha".to_owned(), "beta".to_owned()]
        )));

        // Uncheck first -> back to single Named("beta")
        let cmds3 = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::ToggleNamespaceInMultiScope("alpha".to_owned()),
        );
        assert_eq!(
            gui.namespace_scope,
            NamespaceScope::Named("beta".to_owned())
        );
        assert!(cmds3.iter().any(|(_, _, c)| matches!(
            c,
            CoreCommand::WatchResourceKind {
                namespace: Some(ns),
                namespaces,
                ..
            } if ns == "beta" && namespaces.is_empty()
        )));

        // Uncheck last -> back to All (`namespace: None, namespaces: []`)
        let cmds4 = crate::host::apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::ToggleNamespaceInMultiScope("beta".to_owned()),
        );
        assert_eq!(gui.namespace_scope, NamespaceScope::All);
        assert!(cmds4.iter().any(|(_, _, c)| matches!(
            c,
            CoreCommand::WatchResourceKind {
                namespace: None,
                namespaces,
                ..
            } if namespaces.is_empty()
        )));
    }

    #[test]
    fn auth_health_clears_stale_permission_findings() {
        let mut gui = GuiState::new(PlatformProfile::default(), default_mock_config());
        let finding = KubeconfigPermissionFinding {
            path: "/home/u/.kube/config".to_owned(),
            display_path: "~/.kube/config".to_owned(),
            status: clustivo_types::KubeconfigPermissionStatus::OverlyPermissive,
            mode_octal: Some("0644".to_owned()),
            reasons: vec!["group/world readable".to_owned()],
            remediation_command: Some("chmod 600 ~/.kube/config".to_owned()),
        };
        gui.kubeconfig_perms_banner_dismissed = true;
        gui.apply_core_event(CoreEvent::AuthHealthReportReady(
            KubeconfigAuthHealthReport {
                permission_findings: vec![finding],
                ..Default::default()
            },
        ));
        assert_eq!(gui.kubeconfig_permission_findings.len(), 1);
        assert!(
            !gui.kubeconfig_perms_banner_dismissed,
            "new non-empty findings must resurface banner"
        );

        gui.kubeconfig_perms_banner_dismissed = true;
        gui.apply_core_event(CoreEvent::AuthHealthReportReady(
            KubeconfigAuthHealthReport::default(),
        ));
        assert!(
            gui.kubeconfig_permission_findings.is_empty(),
            "empty report after chmod 600 must clear stale permission findings"
        );
        assert!(
            gui.kubeconfig_perms_banner_dismissed,
            "clearing findings must not flip dismissed flag unnecessarily"
        );
    }

    #[test]
    fn resource_batch_reset_prunes_stale_table_selections() {
        let mut gui = GuiState::new(PlatformProfile::default(), default_mock_config());
        let cid = ClusterId::from(STAGING_CLUSTER_ID);
        gui.select_cluster_local(cid.clone());
        gui.active_view = ActiveView::Workloads;
        gui.active_kind = ResourceKindRef::pod();

        let p1 = sample_pod(
            STAGING_CLUSTER_ID,
            "default",
            "pod-keep",
            "Running",
            HealthLevel::Healthy,
            0,
        );
        let p2 = sample_pod(
            STAGING_CLUSTER_ID,
            "default",
            "pod-gone",
            "Running",
            HealthLevel::Healthy,
            0,
        );
        gui.table_selected_keys = vec![p1.key.clone(), p2.key.clone()];
        gui.apply_core_event(CoreEvent::ResourceBatch {
            cluster_id: cid,
            kind: ResourceKindRef::pod(),
            is_reset: true,
            upserts: vec![p1.clone()],
            deletes: Vec::new(),
        });
        assert_eq!(gui.table_selected_keys, vec![p1.key]);
    }

    #[test]
    fn late_inspector_responses_do_not_repopulate_closed_inspector() {
        let mut gui = GuiState::new(PlatformProfile::default(), default_mock_config());
        let key = ObjectKey {
            cluster_id: ClusterId::from(STAGING_CLUSTER_ID),
            kind: ResourceKindRef::pod(),
            namespace: Some("default".to_owned()),
            name: "late-pod".to_owned(),
            uid: ResourceUid::from("uid-late"),
        };
        gui.inspector.open = false;
        gui.inspector.key = None;

        gui.apply_core_event(CoreEvent::ResourceFullLoaded {
            key: Box::new(key.clone()),
            yaml: "kind: Pod\n".to_owned(),
            triage: None,
            used_by: Vec::new(),
            raw_json: serde_json::json!({}),
        });
        assert!(gui.inspector.key.is_none());
        assert!(gui.inspector.yaml.is_empty());

        gui.apply_core_event(CoreEvent::YamlBlameReady(Box::new(
            clustivo_types::YamlBlameReport {
                key: key.clone(),
                ..Default::default()
            },
        )));
        assert!(gui.inspector.blame_report.is_none());

        gui.apply_core_event(CoreEvent::PodStartupWaterfallReady(Box::new(
            clustivo_types::PodStartupWaterfall {
                key,
                ..Default::default()
            },
        )));
        assert!(gui.inspector.startup_waterfall.is_none());
    }

    #[test]
    fn select_cluster_local_and_stale_async_cluster_guards() {
        let mut gui = GuiState::new(PlatformProfile::default(), default_mock_config());
        let c1 = ClusterId::from("cluster-a");
        let c2 = ClusterId::from("cluster-b");
        gui.select_cluster_local(c1.clone());
        gui.selected_webhook_entries.insert("wh-1".to_owned());
        gui.selected_operator_kind = Some(clustivo_types::OperatorKind::CertManager);
        gui.snapshot_left_id = Some("s1".to_owned());
        gui.snapshot_right_id = Some("s2".to_owned());

        gui.select_cluster_local(c2);
        assert!(gui.selected_webhook_entries.is_empty());
        assert!(gui.selected_operator_kind.is_none());
        assert!(gui.snapshot_left_id.is_none());
        assert!(gui.snapshot_right_id.is_none());

        gui.helm_live_drift_loading = true;
        gui.apply_core_event(CoreEvent::HelmLiveDriftReady(Box::new(
            HelmLiveDriftReport {
                cluster_id: c1.clone(),
                namespace: "default".to_owned(),
                release_name: "app".to_owned(),
                ..Default::default()
            },
        )));
        assert!(gui.helm_live_drift_loading);
        assert!(gui.helm_live_drift_report.is_none());

        gui.rca_loading = true;
        gui.apply_core_event(CoreEvent::RcaDossierReady(Box::new(RcaDossier {
            cluster_id: c1,
            ..Default::default()
        })));
        assert!(gui.rca_loading);
        assert!(gui.rca_dossier.is_none());
    }

    #[test]
    fn parse_hex_rgb_rejects_non_ascii_without_panicking() {
        assert_eq!(parse_hex_rgb("#ééé"), None);
        assert_eq!(parse_hex_rgb("あいう"), None);
        assert_eq!(parse_hex_rgb("#zzzzzz"), None);
        assert_eq!(parse_hex_rgb("#1a2b3c"), Some((0x1a, 0x2b, 0x3c)));
    }
}

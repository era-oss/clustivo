//! Modular Round 1 GUI state models and pure UI helpers re-exported by [`crate::state`].
//!
//! Compiles identically with and without the `rune-ui` feature.

use std::collections::BTreeSet;

use clustivo_types::{
    ClusterId, ContainerFileContent, ContainerFileEntry, DrainOptions, DrainReport,
    ExternalLinkTemplate, JsonPathQueryResult, ObjectKey, ResourceKindRef, ResourceRecord,
    SweepAllResult,
};

use crate::state::ActiveView;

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

/// Single editable key row inside the in-place Secret Editor (`F-05.3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretEditRow {
    pub key: String,
    pub value: String,
    pub base64_mode: bool,
    pub deleted: bool,
    pub original_value: String,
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

    for source in [raw_json, record.and_then(|r| r.summary_json.as_ref())]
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

/// Expands an [`ExternalLinkTemplate`] for a specific Kubernetes resource (`F-07.4`).
#[must_use]
pub fn expand_external_link_template(tpl: &ExternalLinkTemplate, key: &ObjectKey) -> String {
    let ns = key.namespace.as_deref().unwrap_or("default");
    tpl.url_template
        .replace("{cluster}", &key.cluster_id.0)
        .replace("{namespace}", ns)
        .replace("{pod}", &key.name)
        .replace("{workload}", &key.name)
        .replace("{from}", "now-1h")
        .replace("{to}", "now")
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
            {
                seen.insert(key.clone());
            }
        }
    }
    seen.into_iter().take(max_cols).collect()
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
}

/// Sub-tab inside the Interactive PromQL Metrics Explorer (`F-10.5`, `F-10.7`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum PromQlSubTab {
    #[default]
    Explorer,
    Alerts,
    KubeletStats,
}

/// Sub-tab inside the Security Center (`F-13.5`, `F-13.6`, `F-13.7`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum SecuritySubTab {
    #[default]
    Reports,
    CloudIam,
    PolicySarif,
}

/// Sub-tab inside the Capacity & FinOps Workbench (`F-10.3`, `F-14.1`, `F-14.2`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CapacitySubTab {
    #[default]
    Matrix,
    Rightsizing,
    OpenCost,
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
#[must_use]
pub fn build_rightsizing_patch_yaml(rec: &clustivo_types::RightsizingRecommendation) -> String {
    if let Some(patch) = &rec.patch_yaml
        && !patch.trim().is_empty()
    {
        return patch.clone();
    }
    let mem_mi = (rec.suggested_mem_request_bytes / (1024 * 1024)).max(32);
    format!(
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {}\n  namespace: {}\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          resources:\n            requests:\n              cpu: {}m\n              memory: {}Mi\n",
        rec.pod_name, rec.namespace, rec.suggested_cpu_request_m, mem_mi
    )
}

//! Per-instance typed UI view states (`U-12`).
//!
//! Replaces all view-local `static` globals (`OnceLock<Mutex<...>>` / `Atomic*`) so that:
//! - Switching clusters or opening multiple GUI instances / tear-out windows never leaks state.
//! - Parallel headless GUI tests (`cargo nextest`) are 100% isolated and deterministic.
//! - Every view's transient state lives cleanly inside [`crate::state::GuiState`].

use std::collections::{BTreeMap, BTreeSet};

use clustivo_types::GitForgeCliKind;

use crate::state_models::PromQlWindowMode;

/// Default per-group visible tile page size in Heatmap view before showing `+N more`.
pub const DEFAULT_HEATMAP_TILE_PAGE_SIZE: usize = 120;

/// Per-instance form options for the GitOps PR Generator view (`:gitops-pr`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitOpsPrViewState {
    pub forge_cli: GitForgeCliKind,
    pub draft: bool,
    pub excluded_proposal_ids: BTreeSet<String>,
}

impl Default for GitOpsPrViewState {
    fn default() -> Self {
        Self {
            forge_cli: GitForgeCliKind::GitHubGh,
            draft: true,
            excluded_proposal_ids: BTreeSet::new(),
        }
    }
}

impl GitOpsPrViewState {
    /// Toggles inclusion of a proposal ID in the active GitOps PR request.
    pub fn toggle_proposal_excluded(&mut self, proposal_id: &str) {
        if !self.excluded_proposal_ids.remove(proposal_id) {
            self.excluded_proposal_ids.insert(proposal_id.to_owned());
        }
    }
}

/// Per-instance category & namespace filter state for the Cluster Sanitizer view (`:san`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SanitizerViewState {
    pub category_filter: Option<String>,
    pub namespace_filter: Option<String>,
}

impl SanitizerViewState {
    pub fn reset(&mut self) {
        self.category_filter = None;
        self.namespace_filter = None;
    }
}

/// Per-instance quick-create state for the Port-Forward Manager dock (`:pf`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PortForwardViewState {
    /// When `true`, quick-create binds `[::1]` instead of `127.0.0.1`.
    pub ipv6_bind: bool,
}

/// Values inspection sub-mode inside the Helm release Values tab.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HelmValuesViewMode {
    #[default]
    Computed,
    User,
    Default,
}

/// Per-instance sub-view state for the Helm Workbench (`:helm`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HelmViewState {
    pub hooks_tab_active: bool,
    pub values_mode: HelmValuesViewMode,
}

/// Per-instance display state for the Pod/Node Tile Heatmap (`:heatmap`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeatmapViewState {
    /// `false` = Pods heatmap, `true` = Nodes heatmap.
    pub nodes_mode: bool,
    /// Per-group visible tile limit (expanded via `+N more`).
    pub tile_limit: usize,
}

impl Default for HeatmapViewState {
    fn default() -> Self {
        Self {
            nodes_mode: false,
            tile_limit: DEFAULT_HEATMAP_TILE_PAGE_SIZE,
        }
    }
}

impl HeatmapViewState {
    #[must_use]
    pub fn effective_tile_limit(&self) -> usize {
        self.tile_limit.max(DEFAULT_HEATMAP_TILE_PAGE_SIZE)
    }

    pub fn expand_tile_limit(&mut self) {
        self.tile_limit = self
            .effective_tile_limit()
            .saturating_add(DEFAULT_HEATMAP_TILE_PAGE_SIZE);
    }

    pub fn reset_tile_limit(&mut self) {
        self.tile_limit = DEFAULT_HEATMAP_TILE_PAGE_SIZE;
    }
}

/// Per-instance PromQL saved-snippet mode overrides (`:promql`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PromQlViewState {
    pub snippet_modes: BTreeMap<String, PromQlWindowMode>,
}

impl PromQlViewState {
    /// Deterministic custom snippet ID matching `GuiState`'s saved snippet slugging.
    #[must_use]
    pub fn snippet_id_for_name(name: &str) -> String {
        format!(
            "custom-{}",
            name.trim()
                .to_ascii_lowercase()
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
                .collect::<String>()
        )
    }

    pub fn record_snippet_mode(&mut self, id: &str, mode: PromQlWindowMode) {
        self.snippet_modes.insert(id.to_owned(), mode);
    }

    pub fn remove_snippet_mode(&mut self, id: &str) {
        self.snippet_modes.remove(id);
    }

    /// Resolves the window mode for a saved snippet, checking in-memory per-instance overrides
    /// first and falling back to `[instant]`/`[range]` description tags from `promql.toml`.
    #[must_use]
    pub fn resolve_snippet_mode(&self, id: &str, description: &str) -> Option<PromQlWindowMode> {
        if let Some(&mode) = self.snippet_modes.get(id) {
            return Some(mode);
        }
        let lower = description.to_ascii_lowercase();
        if lower.contains("[instant]") {
            Some(PromQlWindowMode::Instant)
        } else if lower.contains("[range]") {
            Some(PromQlWindowMode::Range)
        } else {
            None
        }
    }
}

/// Per-instance alias editor scope state inside Settings (`:settings`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettingsViewState {
    /// `false` = edit `[global]` aliases, `true` = edit active cluster's aliases.
    pub alias_scope_per_cluster: bool,
}

/// Per-instance expansion state for Compliance Scorecard affected-resource chip lists (`U-01`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ComplianceViewState {
    pub expanded_controls: BTreeSet<String>,
}

impl ComplianceViewState {
    #[must_use]
    pub fn is_expanded(&self, control_id: &str) -> bool {
        self.expanded_controls.contains(control_id)
    }

    pub fn toggle_expanded(&mut self, control_id: &str) {
        if !self.expanded_controls.remove(control_id) {
            self.expanded_controls.insert(control_id.to_owned());
        }
    }
}

/// Consolidated per-instance UI view state container owned by [`crate::state::GuiState`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalViewStates {
    pub gitops_pr: GitOpsPrViewState,
    pub sanitizer: SanitizerViewState,
    pub port_forward: PortForwardViewState,
    pub helm: HelmViewState,
    pub heatmap: HeatmapViewState,
    pub promql: PromQlViewState,
    pub settings: SettingsViewState,
    pub compliance: ComplianceViewState,
}

impl LocalViewStates {
    /// Clears cluster-scoped transient view state when switching active clusters.
    pub fn on_cluster_switched(&mut self) {
        self.sanitizer.namespace_filter = None;
        self.gitops_pr.excluded_proposal_ids.clear();
        self.compliance.expanded_controls.clear();
        self.heatmap.reset_tile_limit();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::GuiState;
    use clustivo_types::{AppConfig, ClusterId, PlatformProfile};

    #[test]
    fn view_states_are_strictly_isolated_across_gui_instances() {
        let mut a = GuiState::new(PlatformProfile::default(), AppConfig::default());
        let b = GuiState::new(PlatformProfile::default(), AppConfig::default());

        // Mutate every single replaced static-state slot in instance `a`.
        a.view_states.gitops_pr.forge_cli = GitForgeCliKind::GitLabGlab;
        a.view_states.gitops_pr.draft = false;
        a.view_states.gitops_pr.toggle_proposal_excluded("prop-1");
        a.view_states.sanitizer.category_filter = Some("Security".to_owned());
        a.view_states.sanitizer.namespace_filter = Some("prod".to_owned());
        a.view_states.port_forward.ipv6_bind = true;
        a.view_states.helm.hooks_tab_active = true;
        a.view_states.helm.values_mode = HelmValuesViewMode::User;
        a.view_states.heatmap.nodes_mode = true;
        a.view_states.heatmap.expand_tile_limit();
        a.view_states
            .promql
            .record_snippet_mode("custom-cpu", PromQlWindowMode::Instant);
        a.view_states.settings.alias_scope_per_cluster = true;
        a.view_states.compliance.toggle_expanded("NSA-1.1");

        // Instance `b` must remain completely untouched at clean defaults.
        assert_eq!(b.view_states.gitops_pr.forge_cli, GitForgeCliKind::GitHubGh);
        assert!(b.view_states.gitops_pr.draft);
        assert!(b.view_states.gitops_pr.excluded_proposal_ids.is_empty());
        assert_eq!(b.view_states.sanitizer.category_filter, None);
        assert_eq!(b.view_states.sanitizer.namespace_filter, None);
        assert!(!b.view_states.port_forward.ipv6_bind);
        assert!(!b.view_states.helm.hooks_tab_active);
        assert_eq!(b.view_states.helm.values_mode, HelmValuesViewMode::Computed);
        assert!(!b.view_states.heatmap.nodes_mode);
        assert_eq!(
            b.view_states.heatmap.effective_tile_limit(),
            DEFAULT_HEATMAP_TILE_PAGE_SIZE
        );
        assert_eq!(
            b.view_states.promql.resolve_snippet_mode("custom-cpu", ""),
            None
        );
        assert!(!b.view_states.settings.alias_scope_per_cluster);
        assert!(!b.view_states.compliance.is_expanded("NSA-1.1"));

        // Verify cluster switch resets cluster-scoped transient filters without wiping global prefs.
        a.select_cluster_local(ClusterId::from("cluster-2"));
        assert_eq!(a.view_states.sanitizer.namespace_filter, None);
        assert!(a.view_states.gitops_pr.excluded_proposal_ids.is_empty());
        assert!(!a.view_states.compliance.is_expanded("NSA-1.1"));
        assert_eq!(
            a.view_states.heatmap.effective_tile_limit(),
            DEFAULT_HEATMAP_TILE_PAGE_SIZE
        );
        // User preferences survive cluster switches.
        assert_eq!(
            a.view_states.gitops_pr.forge_cli,
            GitForgeCliKind::GitLabGlab
        );
        assert!(a.view_states.port_forward.ipv6_bind);
        assert!(a.view_states.settings.alias_scope_per_cluster);
    }

    #[test]
    fn promql_snippet_mode_falls_back_to_description_tag() {
        let mut st = PromQlViewState::default();
        assert_eq!(
            st.resolve_snippet_mode("s1", "Saved query [instant]"),
            Some(PromQlWindowMode::Instant)
        );
        assert_eq!(
            st.resolve_snippet_mode("s2", "Saved query [range]"),
            Some(PromQlWindowMode::Range)
        );
        st.record_snippet_mode("s2", PromQlWindowMode::Instant);
        assert_eq!(
            st.resolve_snippet_mode("s2", "Saved query [range]"),
            Some(PromQlWindowMode::Instant)
        );
        st.remove_snippet_mode("s2");
        assert_eq!(
            st.resolve_snippet_mode("s2", "Saved query [range]"),
            Some(PromQlWindowMode::Range)
        );
    }
}

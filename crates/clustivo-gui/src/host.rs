//! Shared [`GuiHost`] abstraction unifying headless `rune::Runtime<GuiState>` tests
//! and live desktop `RuneAppState` execution, plus global keyboard shortcuts and `App` boot.

#[cfg(feature = "rune-ui")]
use std::sync::Arc;
#[cfg(feature = "rune-ui")]
use std::time::Duration;

#[cfg(feature = "rune-ui")]
use clustivo_core::CoreBackend;
#[cfg(feature = "rune-ui")]
use clustivo_types::{
    CoreCommand, LogStreamId, LogStreamSpec, LogTarget, PortForwardId, PortForwardSpec,
    PortForwardTarget, ResourceKindRef, TerminalSessionId, TerminalSize, TerminalTarget,
};
#[cfg(feature = "rune-ui")]
use rune::{
    App, AppHandle, AppSpec, Chord, CloseResponse, Cx, El, FieldMenuRequest, KeyEvent,
    PopupMenuRequest, Titlebar, Tx, WakeKey,
};

#[cfg(feature = "rune-ui")]
use crate::shell::render_shell;
#[cfg(feature = "rune-ui")]
use crate::state::{
    ActiveView, BottomDockTab, ConfirmActionKind, GuiAction, GuiState, GuiToastLevel, InspectorTab,
    PaletteMode, TableSortDir, TaskSlot, now_epoch_ms,
};
#[cfg(feature = "rune-ui")]
use crate::task_manager::{GuiTaskManager, SpawnPolicy};
#[cfg(feature = "rune-ui")]
use crate::theme::theme_color_scheme;

#[cfg(feature = "rune-ui")]
const WAKE_AGE_TICK: WakeKey = WakeKey::new(1);
#[cfg(feature = "rune-ui")]
const WAKE_TOAST_PRUNE: WakeKey = WakeKey::new(2);

/// Shared host contract implemented by both [`GuiState`] (headless tests) and [`RuneAppState`]
/// (live desktop app) so all views are 100% generic and testable without a GPU.
#[cfg(feature = "rune-ui")]
pub trait GuiHost: Sized + 'static {
    fn gui(&self) -> &GuiState;
    fn gui_mut(&mut self) -> &mut GuiState;
    fn dispatch_action(&mut self, tx: &mut Tx, action: GuiAction);
}

#[cfg(feature = "rune-ui")]
impl GuiHost for GuiState {
    fn gui(&self) -> &GuiState {
        self
    }

    fn gui_mut(&mut self) -> &mut GuiState {
        self
    }

    fn dispatch_action(&mut self, tx: &mut Tx, action: GuiAction) {
        dispatch_headless(self, tx, action);
    }
}

/// Live desktop application state combining [`GuiState`], [`GuiTaskManager`], and menu popups.
#[cfg(feature = "rune-ui")]
pub struct RuneAppState {
    pub gui: GuiState,
    pub tasks: GuiTaskManager,
    pub popup_menu: Option<PopupMenuRequest>,
    pub field_menu: Option<FieldMenuRequest>,
    pub visible: bool,
}

#[cfg(feature = "rune-ui")]
impl RuneAppState {
    #[must_use]
    pub fn new(
        gui: GuiState,
        backend: Arc<dyn CoreBackend>,
        rt_handle: tokio::runtime::Handle,
        app_handle: AppHandle<Self>,
    ) -> Self {
        let tasks = GuiTaskManager::new(rt_handle, backend, app_handle);
        Self {
            gui,
            tasks,
            popup_menu: None,
            field_menu: None,
            visible: true,
        }
    }

    pub fn spawn_initial_hydration(&mut self) {
        self.tasks.spawn_commands(
            TaskSlot::CatalogWatch,
            SpawnPolicy::ReplacePrevious,
            vec![CoreCommand::ReloadKubeconfigs],
        );
        if let Some(cid) = self.gui.active_cluster.clone() {
            self.hydrate_cluster(cid);
        } else if let Some(first) = self.gui.config.hotbar_cluster_ids.first().cloned() {
            self.gui.select_cluster_local(first.clone());
            self.hydrate_cluster(first);
        }
        self.gui.active_task_count = self.tasks.active_count();
    }

    pub fn hydrate_cluster(&mut self, cid: clustivo_types::ClusterId) {
        let ns = self.gui.selected_single_namespace();
        let active_kind = self.gui.active_kind.clone();
        self.tasks.spawn_commands(
            TaskSlot::ClusterConnect(cid.clone()),
            SpawnPolicy::ReplacePrevious,
            vec![
                CoreCommand::ConnectCluster {
                    cluster_id: cid.clone(),
                },
                CoreCommand::ProbeControlPlane {
                    cluster_id: cid.clone(),
                },
                CoreCommand::EvaluateRbac {
                    cluster_id: cid.clone(),
                    namespace: ns.clone(),
                },
                CoreCommand::WatchResourceKind {
                    cluster_ids: vec![cid.clone()],
                    kind: active_kind,
                    namespace: ns.clone(),
                },
                CoreCommand::WatchResourceKind {
                    cluster_ids: vec![cid.clone()],
                    kind: ResourceKindRef::deployment(),
                    namespace: ns.clone(),
                },
                CoreCommand::WatchResourceKind {
                    cluster_ids: vec![cid.clone()],
                    kind: ResourceKindRef::service(),
                    namespace: ns.clone(),
                },
                CoreCommand::WatchResourceKind {
                    cluster_ids: vec![cid.clone()],
                    kind: ResourceKindRef::node(),
                    namespace: None,
                },
                CoreCommand::PollMetrics {
                    cluster_id: cid,
                    namespace: ns,
                },
            ],
        );
    }
}

#[cfg(feature = "rune-ui")]
impl GuiHost for RuneAppState {
    fn gui(&self) -> &GuiState {
        &self.gui
    }

    fn gui_mut(&mut self) -> &mut GuiState {
        &mut self.gui
    }

    fn dispatch_action(&mut self, tx: &mut Tx, action: GuiAction) {
        dispatch_live(self, tx, action);
    }
}

/// Applies local UI state transitions and returns follow-up [`CoreCommand`]s to dispatch.
#[cfg(feature = "rune-ui")]
pub fn apply_action_local(
    gui: &mut GuiState,
    tx: &mut Tx,
    action: GuiAction,
) -> Vec<(TaskSlot, SpawnPolicy, CoreCommand)> {
    let mut cmds = Vec::new();
    match action {
        GuiAction::SelectCluster(cid) => {
            gui.select_cluster_local(cid.clone());
            let ns = gui.selected_single_namespace();
            cmds.push((
                TaskSlot::ClusterConnect(cid.clone()),
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ConnectCluster {
                    cluster_id: cid.clone(),
                },
            ));
            cmds.push((
                TaskSlot::ResourceWatch(cid.clone(), gui.active_kind.canonical_key()),
                SpawnPolicy::ReplacePrevious,
                CoreCommand::WatchResourceKind {
                    cluster_ids: vec![cid],
                    kind: gui.active_kind.clone(),
                    namespace: ns,
                },
            ));
        }
        GuiAction::ToggleMultiCluster(cid) => {
            gui.toggle_multi_cluster_local(cid.clone());
            let cluster_ids = gui.active_table_clusters();
            cmds.push((
                TaskSlot::ResourceWatch(cid, gui.active_kind.canonical_key()),
                SpawnPolicy::ReplacePrevious,
                CoreCommand::WatchResourceKind {
                    cluster_ids,
                    kind: gui.active_kind.clone(),
                    namespace: gui.selected_single_namespace(),
                },
            ));
        }
        GuiAction::ConnectCluster(cid) => {
            cmds.push((
                TaskSlot::ClusterConnect(cid.clone()),
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ConnectCluster { cluster_id: cid },
            ));
        }
        GuiAction::DisconnectCluster(cid) => {
            cmds.push((
                TaskSlot::ClusterConnect(cid.clone()),
                SpawnPolicy::ReplacePrevious,
                CoreCommand::DisconnectCluster { cluster_id: cid },
            ));
        }
        GuiAction::ReauthCluster(cid) => {
            cmds.push((
                TaskSlot::ClusterConnect(cid.clone()),
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ReauthCluster { cluster_id: cid },
            ));
        }
        GuiAction::SelectNamespace(scope) => {
            gui.set_namespace_scope(scope);
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::ResourceWatch(cid, gui.active_kind.canonical_key()),
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::WatchResourceKind {
                        cluster_ids: gui.active_table_clusters(),
                        kind: gui.active_kind.clone(),
                        namespace: gui.selected_single_namespace(),
                    },
                ));
            }
        }
        GuiAction::TogglePreviousNamespace => {
            gui.toggle_previous_namespace();
        }
        GuiAction::SetActiveView(view) => {
            gui.active_view = view;
            gui.bump_revision();
            enqueue_view_refresh(gui, &mut cmds);
        }
        GuiAction::SelectResourceKind(kind) => {
            gui.active_view = ActiveView::Workloads;
            gui.active_kind = kind.clone();
            gui.selected_key = None;
            gui.bump_revision();
            let cluster_ids = gui.active_table_clusters();
            if let Some(first) = cluster_ids.first().cloned() {
                cmds.push((
                    TaskSlot::ResourceWatch(first, kind.canonical_key()),
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::WatchResourceKind {
                        cluster_ids,
                        kind,
                        namespace: gui.selected_single_namespace(),
                    },
                ));
            }
        }
        GuiAction::RefreshActiveView => {
            enqueue_view_refresh(gui, &mut cmds);
        }
        GuiAction::SetFilterQuery(q) => {
            gui.set_filter_query(q);
        }
        GuiAction::ClearFilter => {
            gui.set_filter_query(String::new());
            gui.widgets.filter_edit = rune::TextEdit::new("");
        }
        GuiAction::ToggleErrorZoom => {
            gui.error_zoom = !gui.error_zoom;
            gui.bump_revision();
        }
        GuiAction::SetSort { column, dir } => {
            gui.sort_column = column;
            gui.sort_dir = dir;
            gui.bump_revision();
        }
        GuiAction::SelectResourceRow(key) => {
            gui.selected_key = Some(key);
            gui.bump_revision();
        }
        GuiAction::MoveSelection(delta) => {
            let rows = gui.filtered_resources(now_epoch_ms());
            if !rows.is_empty() {
                let current_idx = gui
                    .selected_key
                    .as_ref()
                    .and_then(|sel| rows.iter().position(|r| &r.record.key == sel))
                    .unwrap_or(0);
                let next_idx = if delta < 0 {
                    current_idx.saturating_sub(delta.unsigned_abs())
                } else {
                    (current_idx + delta as usize).min(rows.len().saturating_sub(1))
                };
                let next_key = rows[next_idx].record.key.clone();
                gui.selected_key = Some(next_key.clone());
                gui.widgets.resources_table.select(next_key.uid.0);
                gui.bump_revision();
            }
        }
        GuiAction::OpenInspector { key, tab } => {
            let strip = gui.inspector.strip_managed_fields;
            gui.open_inspector_local(key.clone(), tab);
            cmds.push((
                TaskSlot::ResourceInspect,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::FetchResourceFull {
                    key,
                    strip_managed_fields: strip,
                },
            ));
        }
        GuiAction::CloseInspector => {
            gui.inspector.open = false;
            gui.widgets.inspector_pane.set_open(false);
            gui.bump_revision();
        }
        GuiAction::SetInspectorTab(tab) => {
            gui.inspector.tab = tab;
            gui.bump_revision();
        }
        GuiAction::InspectorNavigateBack => {
            if let Some(prev) = gui.inspector.back_stack.pop() {
                let strip = gui.inspector.strip_managed_fields;
                gui.inspector.key = Some(prev.clone());
                gui.selected_key = Some(prev.clone());
                gui.bump_revision();
                cmds.push((
                    TaskSlot::ResourceInspect,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::FetchResourceFull {
                        key: prev,
                        strip_managed_fields: strip,
                    },
                ));
            }
        }
        GuiAction::MinimizeInspectorToDock => {
            gui.minimize_inspector_to_dock();
        }
        GuiAction::RestoreMinimizedDrawer(id) => {
            gui.restore_minimized_drawer(&id);
        }
        GuiAction::CloseMinimizedDrawer(id) => {
            gui.close_minimized_drawer(&id);
        }
        GuiAction::ToggleManagedFields => {
            gui.inspector.strip_managed_fields = !gui.inspector.strip_managed_fields;
            gui.bump_revision();
            if let Some(key) = gui.inspector.key.clone() {
                cmds.push((
                    TaskSlot::ResourceInspect,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::FetchResourceFull {
                        key,
                        strip_managed_fields: gui.inspector.strip_managed_fields,
                    },
                ));
            }
        }
        GuiAction::ToggleYamlEditing(editing) => {
            if editing && gui.is_read_only(gui.inspector.key.as_ref().map(|k| &k.cluster_id)) {
                gui.push_toast(
                    GuiToastLevel::Warn,
                    "SafetyGuard",
                    "YAML editing disabled in Read-Only mode",
                );
            } else {
                gui.inspector.yaml_editing = editing;
                if editing && gui.inspector.yaml_draft.is_empty() {
                    gui.inspector.yaml_draft = gui.inspector.yaml.clone();
                }
                gui.widgets.yaml_editor_edit =
                    rune::TextEdit::new(gui.inspector.yaml_draft.clone());
                gui.bump_revision();
            }
        }
        GuiAction::SetYamlDraft(yaml) => {
            gui.inspector.yaml_draft = yaml;
            gui.bump_revision();
        }
        GuiAction::TriggerDryRunYaml => {
            if let Some(cid) = gui
                .inspector
                .key
                .as_ref()
                .map(|k| k.cluster_id.clone())
                .or_else(|| gui.active_cluster.clone())
            {
                let yaml = gui.widgets.yaml_editor_edit.text.clone();
                gui.inspector.yaml_draft = yaml.clone();
                cmds.push((
                    TaskSlot::ResourceInspect,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::DryRunApplyYaml {
                        cluster_id: cid,
                        yaml,
                    },
                ));
            }
        }
        GuiAction::RequestApplyYaml { force_conflicts } => {
            if let Some(cid) = gui
                .inspector
                .key
                .as_ref()
                .map(|k| k.cluster_id.clone())
                .or_else(|| gui.active_cluster.clone())
            {
                let yaml = gui.widgets.yaml_editor_edit.text.clone();
                gui.inspector.yaml_draft = yaml.clone();
                if let Ok(Some(cmd)) = gui.request_mutation(ConfirmActionKind::ApplyYaml {
                    cluster_id: cid,
                    yaml,
                    force_conflicts,
                }) {
                    cmds.push((TaskSlot::Mutation, SpawnPolicy::AlwaysRun, cmd));
                }
            }
        }
        GuiAction::ToggleSecretReveal => {
            if gui.inspector.secrets_revealed {
                gui.inspector.secrets_revealed = false;
                gui.inspector.decoded_secrets.clear();
                gui.bump_revision();
            } else if let Some(key) = gui.inspector.key.clone() {
                cmds.push((
                    TaskSlot::ResourceInspect,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::RevealSecret { key },
                ));
            }
        }
        GuiAction::AdjustScaleDraft(delta) => {
            gui.inspector.scale_replicas_draft =
                (gui.inspector.scale_replicas_draft + delta).clamp(0, 500);
            gui.bump_revision();
        }
        GuiAction::RequestMutation(kind) => {
            if let Ok(Some(cmd)) = gui.request_mutation(kind) {
                cmds.push((TaskSlot::Mutation, SpawnPolicy::AlwaysRun, cmd));
            }
        }
        GuiAction::SetConfirmInput(val) => {
            if let Some(modal) = &mut gui.confirm_modal {
                modal.typed_input = val;
                gui.bump_revision();
            }
        }
        GuiAction::SubmitConfirmModal => {
            if let Ok(Some(cmd)) = gui.submit_confirm_modal() {
                cmds.push((TaskSlot::Mutation, SpawnPolicy::AlwaysRun, cmd));
            }
        }
        GuiAction::DismissConfirmModal => {
            gui.confirm_modal = None;
            gui.bump_revision();
        }
        GuiAction::ToggleBottomDock => {
            gui.bottom_dock_open = !gui.bottom_dock_open;
            gui.bump_revision();
        }
        GuiAction::SetBottomDockTab(tab) => {
            gui.bottom_dock_open = true;
            gui.bottom_dock_tab = tab;
            gui.bump_revision();
        }
        GuiAction::ResizeBottomDock(height) => {
            gui.bottom_dock_height = height.clamp(140.0, 520.0);
            gui.bump_revision();
        }
        GuiAction::StartLogsForKey { key, previous } => {
            let ns = key
                .namespace
                .clone()
                .unwrap_or_else(|| "default".to_owned());
            let stream_id = LogStreamId::new(format!("logs:{}:{}", key.cluster_id, key.name));
            let target = if key.kind.kind == "Pod" {
                LogTarget::Pod {
                    name: key.name.clone(),
                    container: None,
                }
            } else {
                LogTarget::Workload {
                    kind: key.kind.kind.clone(),
                    name: key.name.clone(),
                }
            };
            gui.logs.active_stream_id = Some(stream_id.clone());
            gui.logs.target_label = format!("{}/{}", ns, key.name);
            gui.logs.previous = previous;
            gui.logs.lines.clear();
            gui.bottom_dock_open = true;
            gui.bottom_dock_tab = BottomDockTab::Logs;
            gui.bump_revision();
            cmds.push((
                TaskSlot::LogStream(stream_id.clone()),
                SpawnPolicy::ReplacePrevious,
                CoreCommand::StartLogStream(LogStreamSpec {
                    stream_id,
                    cluster_id: key.cluster_id,
                    namespace: ns,
                    target,
                    follow: gui.logs.follow,
                    previous,
                    timestamps: gui.logs.timestamps,
                    tail_lines: Some(200),
                    since_seconds: None,
                    max_concurrent_streams: 20,
                }),
            ));
        }
        GuiAction::ToggleLogFollow => {
            gui.logs.follow = !gui.logs.follow;
            gui.bump_revision();
        }
        GuiAction::ToggleLogTimestamps => {
            gui.logs.timestamps = !gui.logs.timestamps;
            gui.bump_revision();
        }
        GuiAction::ToggleLogWrap => {
            gui.logs.wrap = !gui.logs.wrap;
            gui.bump_revision();
        }
        GuiAction::SetLogSearch(q) => {
            gui.logs.search_query = q;
            gui.bump_revision();
        }
        GuiAction::OpenTerminalForPod { key } => {
            let ns = key
                .namespace
                .clone()
                .unwrap_or_else(|| "default".to_owned());
            let session_id =
                TerminalSessionId::new(format!("exec:{}:{}", key.cluster_id, key.name));
            gui.terminal.active_session_id = Some(session_id.clone());
            gui.terminal.target_label = format!("exec {ns}/{}", key.name);
            gui.bottom_dock_open = true;
            gui.bottom_dock_tab = BottomDockTab::Terminal;
            gui.bump_revision();
            cmds.push((
                TaskSlot::Terminal(session_id.clone()),
                SpawnPolicy::ReplacePrevious,
                CoreCommand::OpenTerminal {
                    session_id,
                    target: TerminalTarget::PodExec {
                        cluster_id: key.cluster_id,
                        namespace: ns,
                        pod: key.name,
                        container: "app".to_owned(),
                        command: vec!["/bin/sh".to_owned()],
                    },
                    size: TerminalSize::default(),
                },
            ));
        }
        GuiAction::OpenLocalShell => {
            if let Some(cid) = gui.active_cluster.clone() {
                let session_id = TerminalSessionId::new(format!("local:{cid}"));
                gui.terminal.active_session_id = Some(session_id.clone());
                gui.terminal.target_label = format!("shell ({cid})");
                gui.bottom_dock_open = true;
                gui.bottom_dock_tab = BottomDockTab::Terminal;
                gui.bump_revision();
                cmds.push((
                    TaskSlot::Terminal(session_id.clone()),
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::OpenTerminal {
                        session_id,
                        target: TerminalTarget::LocalContextShell {
                            cluster_id: cid,
                            namespace: gui.selected_single_namespace(),
                            shell: None,
                        },
                        size: TerminalSize::default(),
                    },
                ));
            }
        }
        GuiAction::SendTerminalCommand(line) => {
            if let Some(session_id) = gui.terminal.active_session_id.clone() {
                let mut bytes = line.into_bytes();
                bytes.push(b'\n');
                gui.terminal.input_draft.clear();
                gui.widgets.terminal_input_edit = rune::TextEdit::new("");
                cmds.push((
                    TaskSlot::Mutation,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::TerminalInput {
                        session_id,
                        data: bytes,
                    },
                ));
            }
        }
        GuiAction::StartPortForwardForKey(key) => {
            let ns = key
                .namespace
                .clone()
                .unwrap_or_else(|| "default".to_owned());
            let id = PortForwardId::new(format!("pf:{}:{ns}:{}", key.cluster_id, key.name));
            let target = if key.kind.kind == "Service" {
                PortForwardTarget::Service {
                    name: key.name.clone(),
                    service_port: 8080,
                }
            } else {
                PortForwardTarget::Pod {
                    name: key.name.clone(),
                    remote_port: 8080,
                }
            };
            gui.bottom_dock_open = true;
            gui.bottom_dock_tab = BottomDockTab::PortForwards;
            gui.bump_revision();
            cmds.push((
                TaskSlot::PortForward(id.clone()),
                SpawnPolicy::ReplacePrevious,
                CoreCommand::StartPortForward(PortForwardSpec {
                    id,
                    cluster_id: key.cluster_id,
                    namespace: ns,
                    target,
                    local_host: "127.0.0.1".to_owned(),
                    local_port: 0,
                    friendly_alias: Some(key.name),
                    auto_reconnect: true,
                }),
            ));
        }
        GuiAction::StopPortForward(id) => {
            cmds.push((
                TaskSlot::PortForward(id.clone()),
                SpawnPolicy::ReplacePrevious,
                CoreCommand::StopPortForward { id },
            ));
        }
        GuiAction::SetTopologyLayout(layout) => {
            gui.topology_layout = layout;
            gui.bump_revision();
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::TopologyBuild,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::BuildTopology {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                        layout,
                        hidden_kinds: Vec::new(),
                        ego_center: None,
                        ego_hops: 1,
                    },
                ));
            }
        }
        GuiAction::RunSanitizer => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::SanitizerScan,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::RunSanitizer { cluster_id: cid },
                ));
            }
        }
        GuiAction::InspectHelmRelease {
            namespace,
            name,
            revision,
        } => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::HelmInspect,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::InspectHelmRelease {
                        cluster_id: cid,
                        namespace,
                        name,
                        revision,
                    },
                ));
            }
        }
        GuiAction::DiffHelmRevisions {
            namespace,
            name,
            from_rev,
            to_rev,
        } => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::HelmInspect,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::DiffHelmRevisions {
                        cluster_id: cid,
                        namespace,
                        name,
                        from_rev,
                        to_rev,
                    },
                ));
            }
        }
        GuiAction::RefreshCapacity => {
            let ids = gui.active_table_clusters();
            if !ids.is_empty() {
                cmds.push((
                    TaskSlot::CapacityBuild,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::ComputeCapacityMatrix { cluster_ids: ids },
                ));
            }
        }
        GuiAction::RefreshReachability => {
            if let Some(cid) = gui.active_cluster.clone() {
                let ns = gui
                    .selected_single_namespace()
                    .unwrap_or_else(|| "default".to_owned());
                cmds.push((
                    TaskSlot::ReachabilityBuild,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::ComputeReachability {
                        cluster_id: cid,
                        namespace: ns,
                    },
                ));
            }
        }
        GuiAction::RefreshRbac => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::RbacBuild,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::BuildRbacSubjectTree { cluster_id: cid },
                ));
            }
        }
        GuiAction::RefreshXRay => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::XRayBuild,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::BuildXRayTree {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                        root: None,
                    },
                ));
            }
        }
        GuiAction::OpenPalette(mode) => {
            gui.palette_mode = Some(mode);
            gui.palette_query = match mode {
                PaletteMode::K9sCommand => ":".to_owned(),
                PaletteMode::CommandPalette => String::new(),
            };
            gui.palette_selected_idx = 0;
            gui.widgets.palette_edit = rune::TextEdit::new(gui.palette_query.clone());
            tx.focus("command-palette-input", true);
            gui.bump_revision();
        }
        GuiAction::ClosePalette => {
            gui.palette_mode = None;
            gui.palette_query.clear();
            gui.bump_revision();
        }
        GuiAction::SetPaletteQuery(q) => {
            gui.palette_query = q;
            gui.palette_selected_idx = 0;
            gui.bump_revision();
        }
        GuiAction::MovePaletteSelection(delta) => {
            let items = gui.palette_items();
            if !items.is_empty() {
                let len = items.len();
                gui.palette_selected_idx = if delta < 0 {
                    gui.palette_selected_idx
                        .saturating_sub(delta.unsigned_abs())
                } else {
                    (gui.palette_selected_idx + delta as usize).min(len - 1)
                };
                gui.bump_revision();
            }
        }
        GuiAction::ExecutePaletteSelected => {
            let query = gui.palette_query.trim().to_owned();
            if gui.palette_mode == Some(PaletteMode::K9sCommand) || query.starts_with(':') {
                match gui.execute_k9s_command(&query) {
                    Ok(follow_ups) => {
                        for c in follow_ups {
                            cmds.push((TaskSlot::CatalogWatch, SpawnPolicy::AlwaysRun, c));
                        }
                    }
                    Err(err) => {
                        gui.push_toast(GuiToastLevel::Warn, "Command Mode", err);
                    }
                }
            } else {
                let items = gui.palette_items();
                if let Some(item) = items.get(gui.palette_selected_idx).cloned() {
                    gui.palette_mode = None;
                    gui.palette_query.clear();
                    let nested = apply_action_local(gui, tx, item.action);
                    cmds.extend(nested);
                }
            }
        }
        GuiAction::ExecuteK9sCommand(raw) => match gui.execute_k9s_command(&raw) {
            Ok(follow_ups) => {
                for c in follow_ups {
                    cmds.push((TaskSlot::CatalogWatch, SpawnPolicy::AlwaysRun, c));
                }
            }
            Err(err) => {
                gui.push_toast(GuiToastLevel::Warn, "Command Mode", err);
            }
        },
        GuiAction::ToggleShortcutsHelp => {
            gui.shortcuts_help_open = !gui.shortcuts_help_open;
            gui.bump_revision();
        }
        GuiAction::DismissToast(id) => {
            gui.dismiss_toast(id);
        }
        GuiAction::ToggleSidebar => {
            gui.sidebar_collapsed = !gui.sidebar_collapsed;
            gui.widgets.sidebar_pane.toggle();
            gui.bump_revision();
        }
        GuiAction::SetTheme(theme) => {
            gui.config.theme = theme;
            gui.settings_dirty = true;
            gui.bump_revision();
        }
        GuiAction::SetLanguage(lang) => {
            gui.config.language = lang;
            gui.settings_dirty = true;
            gui.bump_revision();
        }
        GuiAction::SetFontScale(scale) => {
            gui.config.ui_font_scale = crate::state::clamp_font_scale(scale);
            gui.settings_dirty = true;
            gui.bump_revision();
        }
        GuiAction::ToggleGlobalReadOnly => {
            gui.config.global_read_only = !gui.config.global_read_only;
            gui.settings_dirty = true;
            let msg = if gui.config.global_read_only {
                "Global Read-Only lock enabled"
            } else {
                "Global Read-Only lock disabled"
            };
            gui.push_toast(GuiToastLevel::Info, "SafetyGuard", msg);
        }
        GuiAction::ToggleClusterReadOnly(cid) => {
            let entry = gui.config.cluster_overrides.entry(cid.clone()).or_default();
            entry.read_only = !entry.read_only;
            let locked = entry.read_only;
            if let Some(cs) = gui.clusters.get_mut(&cid) {
                cs.entry.read_only = locked;
            }
            gui.settings_dirty = true;
            gui.push_toast(
                GuiToastLevel::Info,
                "SafetyGuard",
                if locked {
                    format!(
                        "Read-Only lock enabled for {}",
                        gui.cluster_display_name(&cid)
                    )
                } else {
                    format!(
                        "Read-Only lock disabled for {}",
                        gui.cluster_display_name(&cid)
                    )
                },
            );
        }
        GuiAction::ToggleReducedMotion => {
            gui.config.reduced_motion = !gui.config.reduced_motion;
            gui.settings_dirty = true;
            gui.bump_revision();
        }
        GuiAction::SaveSettings => {
            gui.settings_dirty = false;
            gui.push_toast(GuiToastLevel::Success, "Settings", "Configuration saved");
            cmds.push((
                TaskSlot::Mutation,
                SpawnPolicy::AlwaysRun,
                CoreCommand::SaveConfig(gui.config.clone()),
            ));
        }
    }
    cmds
}

#[cfg(feature = "rune-ui")]
fn enqueue_view_refresh(gui: &GuiState, cmds: &mut Vec<(TaskSlot, SpawnPolicy, CoreCommand)>) {
    let Some(cid) = gui.active_cluster.clone() else {
        return;
    };
    let ns = gui.selected_single_namespace();
    match gui.active_view {
        ActiveView::Pulse => {
            cmds.push((
                TaskSlot::MetricsPoll,
                SpawnPolicy::IgnoreIfRunning,
                CoreCommand::ProbeControlPlane {
                    cluster_id: cid.clone(),
                },
            ));
            cmds.push((
                TaskSlot::MetricsPoll,
                SpawnPolicy::IgnoreIfRunning,
                CoreCommand::PollMetrics {
                    cluster_id: cid,
                    namespace: ns,
                },
            ));
        }
        ActiveView::Workloads => {
            cmds.push((
                TaskSlot::ResourceWatch(cid, gui.active_kind.canonical_key()),
                SpawnPolicy::ReplacePrevious,
                CoreCommand::WatchResourceKind {
                    cluster_ids: gui.active_table_clusters(),
                    kind: gui.active_kind.clone(),
                    namespace: ns,
                },
            ));
        }
        ActiveView::Topology => {
            cmds.push((
                TaskSlot::TopologyBuild,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::BuildTopology {
                    cluster_id: cid,
                    namespace: ns,
                    layout: gui.topology_layout,
                    hidden_kinds: Vec::new(),
                    ego_center: None,
                    ego_hops: 1,
                },
            ));
        }
        ActiveView::NodeTopology => {
            cmds.push((
                TaskSlot::ResourceWatch(cid, ResourceKindRef::node().canonical_key()),
                SpawnPolicy::ReplacePrevious,
                CoreCommand::WatchResourceKind {
                    cluster_ids: gui.active_table_clusters(),
                    kind: ResourceKindRef::node(),
                    namespace: None,
                },
            ));
        }
        ActiveView::XRay => {
            cmds.push((
                TaskSlot::XRayBuild,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::BuildXRayTree {
                    cluster_id: cid,
                    namespace: ns,
                    root: None,
                },
            ));
        }
        ActiveView::Helm => {
            cmds.push((
                TaskSlot::HelmInspect,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ListHelmReleases {
                    cluster_id: cid,
                    namespace: ns,
                },
            ));
        }
        ActiveView::Sanitizer => {
            cmds.push((
                TaskSlot::SanitizerScan,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::RunSanitizer { cluster_id: cid },
            ));
        }
        ActiveView::Capacity => {
            cmds.push((
                TaskSlot::CapacityBuild,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ComputeCapacityMatrix {
                    cluster_ids: gui.active_table_clusters(),
                },
            ));
        }
        ActiveView::Rbac => {
            cmds.push((
                TaskSlot::RbacBuild,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::BuildRbacSubjectTree { cluster_id: cid },
            ));
        }
        ActiveView::Reachability => {
            cmds.push((
                TaskSlot::ReachabilityBuild,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ComputeReachability {
                    cluster_id: cid,
                    namespace: ns.unwrap_or_else(|| "default".to_owned()),
                },
            ));
        }
        ActiveView::Timeline => {
            cmds.push((
                TaskSlot::ResourceWatch(cid, "/v1/Event".to_owned()),
                SpawnPolicy::ReplacePrevious,
                CoreCommand::WatchResourceKind {
                    cluster_ids: gui.active_table_clusters(),
                    kind: ResourceKindRef {
                        group: String::new(),
                        version: "v1".to_owned(),
                        kind: "Event".to_owned(),
                        plural: "events".to_owned(),
                        namespaced: true,
                        short_names: vec!["ev".to_owned()],
                        category: clustivo_types::ResourceCategory::Cluster,
                    },
                    namespace: ns,
                },
            ));
        }
        ActiveView::Settings => {}
    }
}

/// Headless action dispatcher (runs local transitions without background Tokio tasks).
#[cfg(feature = "rune-ui")]
pub fn dispatch_headless(gui: &mut GuiState, tx: &mut Tx, action: GuiAction) {
    let _ = apply_action_local(gui, tx, action);
}

/// Live desktop action dispatcher (runs local transitions AND spawns CoreCommands).
#[cfg(feature = "rune-ui")]
pub fn dispatch_live(state: &mut RuneAppState, tx: &mut Tx, action: GuiAction) {
    let cmds = apply_action_local(&mut state.gui, tx, action);
    for (slot, policy, cmd) in cmds {
        state.tasks.spawn_commands(slot, policy, vec![cmd]);
    }
    state.gui.active_task_count = state.tasks.active_count();
}

/// Global keyboard shortcut handler wired to `App::on_key_capture`.
/// Strictly suppresses bare single-key bindings when `tx.text_focused()` is true.
#[cfg(feature = "rune-ui")]
pub fn handle_key_capture<S: GuiHost>(host: &mut S, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if Chord::parse("escape").is_ok_and(|c| c.matches_tx(ev, tx)) {
        if host.gui().confirm_modal.is_some() {
            host.dispatch_action(tx, GuiAction::DismissConfirmModal);
            return true;
        }
        if host.gui().palette_mode.is_some() {
            host.dispatch_action(tx, GuiAction::ClosePalette);
            return true;
        }
        if host.gui().shortcuts_help_open {
            host.dispatch_action(tx, GuiAction::ToggleShortcutsHelp);
            return true;
        }
        if host.gui().inspector.open {
            host.dispatch_action(tx, GuiAction::CloseInspector);
            return true;
        }
        if !host.gui().filter_query.is_empty() {
            host.dispatch_action(tx, GuiAction::ClearFilter);
            return true;
        }
        return false;
    }

    if Chord::parse("mod+k").is_ok_and(|c| c.matches_tx(ev, tx))
        || Chord::parse("mod+p").is_ok_and(|c| c.matches_tx(ev, tx))
    {
        if host.gui().palette_mode.is_some() {
            host.dispatch_action(tx, GuiAction::ClosePalette);
        } else {
            host.dispatch_action(tx, GuiAction::OpenPalette(PaletteMode::CommandPalette));
        }
        return true;
    }

    if Chord::parse("mod+b").is_ok_and(|c| c.matches_tx(ev, tx))
        || rune_kit::shell::is_sidebar_toggle(ev)
    {
        host.dispatch_action(tx, GuiAction::ToggleSidebar);
        return true;
    }

    if Chord::parse("mod+j").is_ok_and(|c| c.matches_tx(ev, tx)) {
        host.dispatch_action(tx, GuiAction::ToggleBottomDock);
        return true;
    }

    if Chord::parse("mod+f").is_ok_and(|c| c.matches_tx(ev, tx)) {
        tx.focus("property-filter-input", true);
        return true;
    }

    if Chord::parse("ctrl+z").is_ok_and(|c| c.matches_tx(ev, tx)) {
        host.dispatch_action(tx, GuiAction::ToggleErrorZoom);
        return true;
    }

    // Hotbar cluster quick-switch: mod+1 .. mod+9
    for idx in 1..=9usize {
        let chord_str = format!("mod+{idx}");
        if Chord::parse(&chord_str).is_ok_and(|c| c.matches_tx(ev, tx)) {
            let hotbar = host.gui().hotbar_clusters();
            if let Some(cid) = hotbar.get(idx - 1).cloned() {
                host.dispatch_action(tx, GuiAction::SelectCluster(cid));
                return true;
            }
        }
    }

    // Palette keyboard navigation while open
    if host.gui().palette_mode.is_some() {
        if Chord::parse("down").is_ok_and(|c| c.matches_tx(ev, tx)) {
            host.dispatch_action(tx, GuiAction::MovePaletteSelection(1));
            return true;
        }
        if Chord::parse("up").is_ok_and(|c| c.matches_tx(ev, tx)) {
            host.dispatch_action(tx, GuiAction::MovePaletteSelection(-1));
            return true;
        }
        if Chord::parse("enter").is_ok_and(|c| c.matches_tx(ev, tx)) {
            host.dispatch_action(tx, GuiAction::ExecutePaletteSelected);
            return true;
        }
    }

    // Never hijack bare single-key mnemonics while a text input has focus.
    if tx.text_focused() {
        return false;
    }

    let text_char = match &ev.key {
        rune::Key::Text(s) => Some(s.as_str()),
        _ => None,
    };
    match text_char {
        Some(":") => {
            host.dispatch_action(tx, GuiAction::OpenPalette(PaletteMode::K9sCommand));
            return true;
        }
        Some("/") => {
            tx.focus("property-filter-input", true);
            return true;
        }
        Some("?") => {
            host.dispatch_action(tx, GuiAction::ToggleShortcutsHelp);
            return true;
        }
        Some("j") => {
            host.dispatch_action(tx, GuiAction::MoveSelection(1));
            return true;
        }
        Some("k") => {
            host.dispatch_action(tx, GuiAction::MoveSelection(-1));
            return true;
        }
        Some("d") => {
            if let Some(key) = host.gui().selected_key.clone() {
                host.dispatch_action(
                    tx,
                    GuiAction::OpenInspector {
                        key,
                        tab: InspectorTab::Overview,
                    },
                );
                return true;
            }
        }
        Some("y") => {
            if let Some(key) = host.gui().selected_key.clone() {
                host.dispatch_action(
                    tx,
                    GuiAction::OpenInspector {
                        key,
                        tab: InspectorTab::Yaml,
                    },
                );
                return true;
            }
        }
        Some("l") => {
            if let Some(key) = host.gui().selected_key.clone() {
                host.dispatch_action(
                    tx,
                    GuiAction::StartLogsForKey {
                        key,
                        previous: false,
                    },
                );
                return true;
            }
        }
        Some("p") => {
            if let Some(key) = host.gui().selected_key.clone() {
                host.dispatch_action(
                    tx,
                    GuiAction::StartLogsForKey {
                        key,
                        previous: true,
                    },
                );
                return true;
            }
        }
        Some("s") => {
            if let Some(key) = host.gui().selected_key.clone() {
                host.dispatch_action(tx, GuiAction::OpenTerminalForPod { key });
                return true;
            }
        }
        Some("f") => {
            if let Some(key) = host.gui().selected_key.clone() {
                host.dispatch_action(tx, GuiAction::StartPortForwardForKey(key));
                return true;
            }
        }
        Some("x") if host.gui().inspector.open => {
            host.dispatch_action(tx, GuiAction::ToggleSecretReveal);
            return true;
        }
        _ => {}
    }

    if Chord::parse("enter").is_ok_and(|c| c.matches_tx(ev, tx))
        && let Some(key) = host.gui().selected_key.clone()
    {
        host.dispatch_action(
            tx,
            GuiAction::OpenInspector {
                key,
                tab: InspectorTab::Overview,
            },
        );
        return true;
    }

    if Chord::parse("ctrl+d").is_ok_and(|c| c.matches_tx(ev, tx))
        && let Some(key) = host.gui().selected_key.clone()
    {
        host.dispatch_action(
            tx,
            GuiAction::RequestMutation(ConfirmActionKind::DeleteResource { key, force: false }),
        );
        return true;
    }

    if Chord::parse("ctrl+k").is_ok_and(|c| c.matches_tx(ev, tx))
        && let Some(key) = host.gui().selected_key.clone()
    {
        host.dispatch_action(
            tx,
            GuiAction::RequestMutation(ConfirmActionKind::DeleteResource { key, force: true }),
        );
        return true;
    }

    let _ = TableSortDir::Ascending;
    false
}

#[cfg(feature = "rune-ui")]
fn poll_app_state(state: &mut RuneAppState, _elapsed_secs: f64, tx: &mut Tx) -> bool {
    if !state.visible {
        return false;
    }
    let changed = state.gui.prune_expired_toasts(now_epoch_ms());
    if !state.gui.toasts.is_empty() {
        tx.wake_after_key(WAKE_TOAST_PRUNE, Duration::from_millis(500));
    }
    tx.wake_after_key(WAKE_AGE_TICK, Duration::from_secs(5));
    changed
}

#[cfg(feature = "rune-ui")]
fn view_app_state(state: &RuneAppState, cx: &mut Cx<RuneAppState>) -> El {
    render_shell(
        state,
        cx,
        state.popup_menu.as_ref(),
        state.field_menu.as_ref(),
        |s, id, tx| {
            s.popup_menu = None;
            tx.resolve_popup_menu(id);
        },
        |s, id, tx| {
            s.field_menu = None;
            tx.resolve_field_menu(id);
        },
        dispatch_live,
    )
}

/// Shared view entrypoint for headless `rune::Runtime<GuiState>` tests and `CpuPainter`.
#[cfg(feature = "rune-ui")]
pub fn view_gui(state: &GuiState, cx: &mut Cx<GuiState>) -> El {
    render_shell(
        state,
        cx,
        None,
        None,
        |_, _, _| {},
        |_, _, _| {},
        dispatch_headless,
    )
}

/// Launches the live native Rune desktop application wired to `backend` and `rt_handle`.
#[cfg(feature = "rune-ui")]
pub fn run_gui_with_handle(
    backend: Arc<dyn CoreBackend>,
    rt_handle: tokio::runtime::Handle,
    mut initial_gui: GuiState,
) -> ! {
    let initial_scheme = theme_color_scheme(initial_gui.config.theme);
    let mut spec = AppSpec::new(
        "Clustivo",
        (1280.0, 820.0),
        || unreachable!("overridden by App::init"),
        view_app_state,
    );
    spec.min_size = Some((960.0, 620.0));
    spec.poll = Some(poll_app_state);
    spec.scenes = &[
        ("default", |s| {
            crate::preview::apply_scene_preset(&mut s.gui, "workloads-inspector")
        }),
        ("workloads-inspector", |s| {
            crate::preview::apply_scene_preset(&mut s.gui, "workloads-inspector")
        }),
        ("command-palette", |s| {
            crate::preview::apply_scene_preset(&mut s.gui, "command-palette")
        }),
        ("pulse-dark", |s| {
            crate::preview::apply_scene_preset(&mut s.gui, "pulse-dark")
        }),
        ("workloads-light", |s| {
            crate::preview::apply_scene_preset(&mut s.gui, "workloads-light")
        }),
        ("k9s-dense", |s| {
            crate::preview::apply_scene_preset(&mut s.gui, "k9s-dense")
        }),
    ];

    let app = App::new(spec)
        .app_id("dev.clustivo.app")
        .titlebar(Titlebar::new(38.0))
        .tab_visits_controls(true)
        .color_scheme(initial_scheme)
        .ambient_fps(30.0)
        .unfocused_fps(10.0)
        .on_key_capture(handle_key_capture)
        .on_popup_menu(|s: &mut RuneAppState, req: PopupMenuRequest, _tx| {
            s.popup_menu = Some(req);
        })
        .on_field_menu(|s: &mut RuneAppState, req: FieldMenuRequest, _tx| {
            s.field_menu = Some(req);
        })
        .on_visibility(|s, visible, tx| {
            s.visible = visible;
            if !visible {
                tx.cancel_wake(WAKE_AGE_TICK);
                tx.cancel_wake(WAKE_TOAST_PRUNE);
            } else {
                tx.wake_after_key(WAKE_AGE_TICK, Duration::from_secs(1));
            }
        })
        .on_close_request(|s, _tx| {
            s.tasks.cancel_all();
            CloseResponse::Close
        })
        .on_quit(|s, _tx| {
            s.tasks.cancel_all();
        });

    let app_handle = app.handle();
    let ready_handle = app_handle.clone();
    initial_gui.bump_revision();

    let app = app
        .init(move || RuneAppState::new(initial_gui, backend, rt_handle, app_handle.clone()))
        .on_ready(move |_| {
            ready_handle.update(|state, tx| {
                state.spawn_initial_hydration();
                tx.instant();
            });
        });

    app.run();
    std::process::exit(0);
}

/// Launches deterministic headless preview mode (`--list-scenes`, `--scene`, `--snap`, `--tree`).
#[cfg(feature = "rune-ui")]
pub fn run_gui_headless_preview() -> ! {
    let mut spec = AppSpec::new(
        "Clustivo",
        (1280.0, 800.0),
        || crate::preview::build_mock_preview_state("workloads-inspector"),
        view_gui,
    );
    spec.min_size = Some((960.0, 620.0));
    spec.scenes = &[
        ("default", |s| {
            crate::preview::apply_scene_preset(s, "workloads-inspector")
        }),
        ("workloads-inspector", |s| {
            crate::preview::apply_scene_preset(s, "workloads-inspector")
        }),
        ("command-palette", |s| {
            crate::preview::apply_scene_preset(s, "command-palette")
        }),
        ("pulse-dark", |s| {
            crate::preview::apply_scene_preset(s, "pulse-dark")
        }),
        ("workloads-light", |s| {
            crate::preview::apply_scene_preset(s, "workloads-light")
        }),
        ("high-contrast", |s| {
            crate::preview::apply_scene_preset(s, "high-contrast")
        }),
        ("k9s-dense", |s| {
            crate::preview::apply_scene_preset(s, "k9s-dense")
        }),
        ("narrow-960", |s| {
            crate::preview::apply_scene_preset(s, "narrow-960")
        }),
    ];

    App::new(spec)
        .app_id("dev.clustivo.app")
        .titlebar(Titlebar::new(38.0))
        .tab_visits_controls(true)
        .run();
    std::process::exit(0);
}

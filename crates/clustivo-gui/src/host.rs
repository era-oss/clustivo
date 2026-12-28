//! Shared [`GuiHost`] abstraction unifying headless `rune::Runtime<GuiState>` tests
//! and live desktop `RuneAppState` execution, plus global keyboard shortcuts and `App` boot.

#[cfg(feature = "rune-ui")]
use std::collections::{HashMap, HashSet};
#[cfg(feature = "rune-ui")]
use std::path::PathBuf;
#[cfg(feature = "rune-ui")]
use std::sync::Arc;
#[cfg(feature = "rune-ui")]
use std::time::{Duration, Instant};

#[cfg(feature = "rune-ui")]
use clustivo_core::{
    BackendMode, CoreBackend, build_prefilled_github_issue_url, describe_filter_summary,
    format_bundle_markdown, format_single_error_markdown, redact_diagnostic_text,
};
#[cfg(feature = "rune-ui")]
use clustivo_i18n::{MsgKey, tr, tr_fmt, tr_key, tr_key_fmt};
#[cfg(feature = "rune-ui")]
use clustivo_platform::{global_breadcrumbs, record_breadcrumb, validate_external_url};
#[cfg(feature = "rune-ui")]
use clustivo_types::{
    AiSessionId, AppProject, AppProjectSelector, ClusterConnectionState, ClusterId, CoreCommand,
    DiagnosticBreadcrumbKind, EphemeralContainerSpec, ExportIncidentCaseRequest, GlobalSearchQuery,
    HttpBenchmarkSpec, HubbleStreamFilter, KeymapBinding, KubectlCommandKind,
    LocalClusterActionKind, LocalClusterActionSpec, LocalClusterProvider, LogStreamId,
    LogStreamSpec, LogTarget, NodeTaintLabelPatch, NodeTaintSpec, PodContainerResizeSpec,
    PortForwardId, PortForwardSpec, PortForwardTarget, PromQlQuerySpec, RedactedSecret,
    ResourceKindRef, SecretPatchEntry, SweepAllFilter, TerminalSessionId, TerminalSize,
    TerminalTarget, TrafficInterceptSpec,
};
#[cfg(feature = "rune-ui")]
use rune::{
    App, AppHandle, AppSpec, Chord, CloseResponse, Cx, El, FieldMenuRequest, Key, KeyEvent,
    OverlayHandle, OverlaySpec, PopupMenuRequest, Titlebar, Tx, WakeKey, col, text,
};

#[cfg(feature = "rune-ui")]
use crate::shell::render_shell;
#[cfg(feature = "rune-ui")]
use crate::state::{
    ActiveView, BottomDockPreset, BottomDockTab, ConfirmActionKind, DiffSubMode,
    DirtyYamlGuardAction, GuiAction, GuiState, GuiToastLevel, InspectorPresentationMode,
    InspectorTab, InspectorYamlSubMode, LogsPresentationMode, PaletteMode, PromQlWindowMode,
    RbacPerm, SecretEditRow, SidebarSectionId, StructuredResourceForm, TableSortDir, TaskSlot,
    TrivyScanMode, ViewScope, apply_form_to_yaml, csv_escape_cell,
    derive_workload_name_from_raw_json, export_jsonpath_csv_safe, extract_pod_containers,
    extract_pod_log_containers, extract_pod_resizable_containers,
    merge_helm_schema_field_into_yaml, now_epoch_ms, remove_filter_chip,
};
#[cfg(feature = "rune-ui")]
use crate::task_manager::{GuiTaskManager, SpawnPolicy};
#[cfg(feature = "rune-ui")]
use crate::theme::theme_color_scheme;

#[cfg(feature = "rune-ui")]
const WAKE_AGE_TICK: WakeKey = WakeKey::new(1);
#[cfg(feature = "rune-ui")]
const WAKE_TOAST_PRUNE: WakeKey = WakeKey::new(2);
#[cfg(feature = "rune-ui")]
pub(crate) const WAKE_UPDATE_CHECK: WakeKey = WakeKey::new(3);
#[cfg(feature = "rune-ui")]
pub(crate) const WAKE_YAML_VALIDATE: WakeKey = WakeKey::new(4);
#[cfg(feature = "rune-ui")]
pub(crate) const WAKE_METRICS_POLL: WakeKey = WakeKey::new(5);
#[cfg(feature = "rune-ui")]
const WAKE_TERMINAL_RESIZE: WakeKey = WakeKey::new(6);
#[cfg(all(test, feature = "rune-ui"))]
pub(crate) const UPDATE_CHECK_INTERVAL_SECS: u64 = 12 * 60 * 60;
#[cfg(all(test, feature = "rune-ui"))]
const UPDATE_CHECK_INTERVAL: Duration = Duration::from_secs(UPDATE_CHECK_INTERVAL_SECS);
#[cfg(feature = "rune-ui")]
const METRICS_POLL_INTERVAL: Duration = Duration::from_secs(20);
#[cfg(feature = "rune-ui")]
const YAML_VALIDATE_DEBOUNCE: Duration = Duration::from_millis(500);
#[cfg(feature = "rune-ui")]
const TERMINAL_RESIZE_DEBOUNCE: Duration = Duration::from_millis(40);

/// Computes the remaining delay before the next periodic update check using monotonic [`Instant`]
/// clocks so 5 s `WAKE_AGE_TICK` polls never push `WAKE_UPDATE_CHECK` forward by a full interval
/// (`CONC-20`). Returns `None` when an update check is due immediately.
#[cfg(feature = "rune-ui")]
#[must_use]
pub(crate) fn compute_next_update_check_delay_for_interval(
    last_check: Option<Instant>,
    now: Instant,
    interval: Duration,
) -> Option<Duration> {
    let Some(last) = last_check else {
        return Some(interval);
    };
    let elapsed = now.saturating_duration_since(last);
    if elapsed >= interval {
        None
    } else {
        let remaining = interval.saturating_sub(elapsed);
        Some(remaining.max(Duration::from_secs(1)))
    }
}

#[cfg(all(test, feature = "rune-ui"))]
#[must_use]
pub(crate) fn compute_next_update_check_delay(
    last_check: Option<Instant>,
    now: Instant,
) -> Option<Duration> {
    compute_next_update_check_delay_for_interval(last_check, now, UPDATE_CHECK_INTERVAL)
}

#[cfg(feature = "rune-ui")]
fn update_check_env_disabled() -> bool {
    std::env::var("CLUSTIVO_NO_UPDATE_CHECK")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

/// Blocking OS side-effect queued from the Rune UI thread for execution on Tokio
/// `spawn_blocking` workers (`CONC-07`).
#[cfg(feature = "rune-ui")]
pub(crate) enum PendingOsIo {
    ClipboardCopy {
        label: String,
        content: String,
        sensitive: bool,
    },
    OpenUrl {
        url: String,
    },
    ExportFile {
        source: String,
        path: PathBuf,
        bytes: Vec<u8>,
    },
    ImportPresetFile {
        path: PathBuf,
    },
    DesktopNotify {
        title: String,
        body: String,
    },
    LoadTrampolineLogTail,
    LoadDbStorageStats,
    LoadErrorLogSummary24h,
    ReloadPlugins,
}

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

#[cfg(feature = "rune-ui")]
#[derive(Default)]
struct TrayQuickSwitcherBridge {
    clusters: Vec<(ClusterId, String, bool)>,
    port_forward_urls: Vec<(String, String)>,
    app_handle: Option<AppHandle<RuneAppState>>,
}

#[cfg(feature = "rune-ui")]
fn tray_quick_switcher_bridge() -> &'static std::sync::Mutex<TrayQuickSwitcherBridge> {
    static BRIDGE: std::sync::OnceLock<std::sync::Mutex<TrayQuickSwitcherBridge>> =
        std::sync::OnceLock::new();
    BRIDGE.get_or_init(|| std::sync::Mutex::new(TrayQuickSwitcherBridge::default()))
}

/// Lightweight state rendered inside the pre-warmed [`OverlayHandle`] system tray quick-switcher (`F-02.7`, `T4-10`).
#[cfg(feature = "rune-ui")]
#[derive(Clone, Debug, Default)]
pub struct TrayQuickSwitcherState {
    pub active_cluster: String,
    pub connected_count: usize,
    pub active_port_forwards: usize,
    pub status_summary: String,
}

#[cfg(feature = "rune-ui")]
pub fn view_tray_quick_switcher(
    state: &TrayQuickSwitcherState,
    cx: &mut Cx<TrayQuickSwitcherState>,
) -> El {
    let theme = crate::theme::resolve_cached_theme(
        clustivo_types::ThemeKind::Adaptive,
        cx.system_dark(),
        1.0,
    );
    let k = &theme.kit;
    let (clusters, port_forward_urls, app_handle) = tray_quick_switcher_bridge()
        .lock()
        .map(|b| {
            (
                b.clusters.clone(),
                b.port_forward_urls.clone(),
                b.app_handle.clone(),
            )
        })
        .unwrap_or_default();
    let mut card = col()
        .key("tray-quick-switcher")
        .w_full()
        .h_full()
        .padding(12.0)
        .gap(6.0)
        .radius(10.0)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_strong)
        .child(
            text("Clustivo Quick-Switcher")
                .font(theme.ty_section)
                .color(k.c.text_base)
                .truncate()
                .w_full()
                .min_w(0.0),
        )
        .child(
            text(format!(
                "Active: {} • {} connected • {} PFs",
                state.active_cluster, state.connected_count, state.active_port_forwards
            ))
            .font(k.ty.small)
            .color(k.c.text_muted)
            .truncate()
            .w_full()
            .min_w(0.0),
        );

    for (cid, name, is_connected) in clusters.iter().take(4) {
        let handle = app_handle.clone();
        let target_cid = cid.clone();
        let dot = if *is_connected { "●" } else { "○" };
        card = card.child(
            rune_kit::Button::new(format!("{dot} {name}"))
                .variant(rune_kit::ButtonVariant::Ghost)
                .control_size(rune_kit::ControlSize::Small)
                .on_press(move |_s: &mut TrayQuickSwitcherState, _tx: &mut Tx| {
                    if let Some(h) = &handle {
                        let cid_inner = target_cid.clone();
                        h.update(move |app_state, app_tx| {
                            dispatch_live(app_state, app_tx, GuiAction::SelectCluster(cid_inner));
                            if let Some(ov) = &app_state.tray_overlay {
                                ov.hide();
                            }
                            app_state.gui.tray_overlay_visible = false;
                        });
                    }
                })
                .build(k),
        );
    }

    for (label, url) in port_forward_urls.iter().take(2) {
        let handle = app_handle.clone();
        let target_url = url.clone();
        card = card.child(
            rune_kit::Button::new(format!("⇄ {label}"))
                .variant(rune_kit::ButtonVariant::Outline)
                .control_size(rune_kit::ControlSize::Small)
                .on_press(move |_s: &mut TrayQuickSwitcherState, _tx: &mut Tx| {
                    if let Some(h) = &handle {
                        let u = target_url.clone();
                        h.update(move |app_state, app_tx| {
                            dispatch_live(app_state, app_tx, GuiAction::OpenPortForwardBrowser(u));
                        });
                    }
                })
                .build(k),
        );
    }

    card.child(
        text(state.status_summary.clone())
            .font(k.ty.small)
            .color(k.c.text_faint)
            .truncate()
            .w_full()
            .min_w(0.0),
    )
}

/// Live desktop application state combining [`GuiState`], [`GuiTaskManager`], and menu popups.
#[cfg(feature = "rune-ui")]
pub struct RuneAppState {
    pub gui: GuiState,
    pub tasks: GuiTaskManager,
    pub popup_menu: Option<PopupMenuRequest>,
    pub field_menu: Option<FieldMenuRequest>,
    pub tray_overlay: Option<OverlayHandle<TrayQuickSwitcherState>>,
    pub visible: bool,
    pub(crate) pending_hydration_watches: HashSet<ClusterId>,
    pub(crate) pending_table_watches: HashSet<ClusterId>,
    pub(crate) last_metrics_poll_instant: Option<Instant>,
    pub(crate) last_tray_fingerprint: std::sync::atomic::AtomicU64,
    pub(crate) pending_terminal_resizes: HashMap<TerminalSessionId, (u16, u16, Instant)>,
    pub(crate) last_sent_terminal_dims: HashMap<TerminalSessionId, (u16, u16)>,
    pub(crate) shutdown_done: bool,
}

#[cfg(feature = "rune-ui")]
impl RuneAppState {
    #[must_use]
    pub fn new(
        gui: GuiState,
        backend: Arc<dyn CoreBackend>,
        rt_handle: tokio::runtime::Handle,
        app_handle: AppHandle<Self>,
        tray_overlay: Option<OverlayHandle<TrayQuickSwitcherState>>,
    ) -> Self {
        let tasks = GuiTaskManager::new(rt_handle, backend, app_handle);
        Self {
            gui,
            tasks,
            popup_menu: None,
            field_menu: None,
            tray_overlay,
            visible: true,
            pending_hydration_watches: HashSet::new(),
            pending_table_watches: HashSet::new(),
            last_metrics_poll_instant: None,
            last_tray_fingerprint: std::sync::atomic::AtomicU64::new(0),
            pending_terminal_resizes: HashMap::new(),
            last_sent_terminal_dims: HashMap::new(),
            shutdown_done: false,
        }
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn new_with_tasks(gui: GuiState, tasks: GuiTaskManager) -> Self {
        Self {
            gui,
            tasks,
            popup_menu: None,
            field_menu: None,
            tray_overlay: None,
            visible: true,
            pending_hydration_watches: HashSet::new(),
            pending_table_watches: HashSet::new(),
            last_metrics_poll_instant: None,
            last_tray_fingerprint: std::sync::atomic::AtomicU64::new(0),
            pending_terminal_resizes: HashMap::new(),
            last_sent_terminal_dims: HashMap::new(),
            shutdown_done: false,
        }
    }

    /// Triggers instant warm-daemon snapshot replay (`hydrate_cluster`) for any cluster reported
    /// `Connected` by a warm daemon whose local `resources_by_kind` is still empty.
    pub fn drain_warm_daemon_hydrations(&mut self) -> bool {
        if !matches!(
            self.tasks.backend().backend_mode(),
            BackendMode::Daemon { .. }
        ) {
            self.gui.warm_daemon_hydrate_queue.clear();
            return false;
        }
        let queued = std::mem::take(&mut self.gui.warm_daemon_hydrate_queue);
        let mut hydrated_any = false;
        for cid in queued {
            let needs_replay = self.gui.clusters.get(&cid).is_some_and(|cs| {
                matches!(cs.entry.connection_state, ClusterConnectionState::Connected)
                    && cs.resources_by_kind.is_empty()
            });
            if needs_replay
                && !self
                    .tasks
                    .is_slot_active(&TaskSlot::ClusterConnect(cid.clone()))
            {
                self.hydrate_cluster(cid);
                hydrated_any = true;
            }
        }
        hydrated_any
    }

    /// Completes any pending sensitive clipboard copy once `EphemeralAuthTokenReady` populates
    /// the in-memory ephemeral token (`BUG-21`, `BUG-P5-05`, `BUG-P5-24`).
    pub fn fulfill_pending_ephemeral_copy(&mut self) -> bool {
        let Some((service, as_mcp_json)) = self.gui.pending_ephemeral_token_copy.clone() else {
            return false;
        };
        let Some(secret) = self.gui.ephemeral_auth_tokens.get(&service).cloned() else {
            return false;
        };
        self.gui.pending_ephemeral_token_copy = None;
        let payload = format_ephemeral_token_clipboard(
            &self.gui,
            &service,
            secret.expose_secret(),
            as_mcp_json,
        );
        let label = if as_mcp_json {
            "MCP JSON Config".to_owned()
        } else {
            format!("{} Bearer Token", service.to_ascii_uppercase())
        };
        self.tasks.spawn_os_io(PendingOsIo::ClipboardCopy {
            label,
            content: payload,
            sensitive: true,
        });
        true
    }

    #[must_use]
    pub fn has_pending_post_connect(&self, cid: &ClusterId) -> bool {
        self.pending_hydration_watches.contains(cid) || self.pending_table_watches.contains(cid)
    }

    /// Fans out dedicated long-lived resource watches AFTER `ConnectCluster` succeeds so
    /// streaming `WatchResourceKind` loops never starve finite metadata hydration (`CONC-04`)
    /// and `SelectCluster` never races watches ahead of cluster connect (`CONC-09`).
    pub fn on_cluster_connected(&mut self, cid: &ClusterId) {
        if !self.gui.is_cluster_connected(cid) {
            return;
        }
        let (ns, nss) = self.gui.selected_watch_namespaces();
        let active_kind = self.gui.active_kind.clone();
        if self.pending_hydration_watches.remove(cid) {
            self.pending_table_watches.remove(cid);
            let active_key = active_kind.canonical_key();
            let table_clusters = if self.gui.active_cluster.as_ref() == Some(cid) {
                let connected = self.gui.connected_table_clusters();
                if connected.is_empty() {
                    vec![cid.clone()]
                } else {
                    connected
                }
            } else {
                vec![cid.clone()]
            };
            self.tasks.spawn_commands(
                TaskSlot::ActiveTableWatch(active_key.clone()),
                SpawnPolicy::ReplacePrevious,
                vec![CoreCommand::WatchResourceKind {
                    cluster_ids: table_clusters,
                    kind: active_kind,
                    namespace: ns.clone(),
                    namespaces: nss.clone(),
                }],
            );
            for (kind, kind_ns, kind_nss) in [
                (ResourceKindRef::deployment(), ns.clone(), nss.clone()),
                (ResourceKindRef::service(), ns.clone(), nss.clone()),
                (ResourceKindRef::node(), None, Vec::new()),
            ] {
                let canonical = kind.canonical_key();
                if canonical == active_key {
                    continue;
                }
                self.tasks.spawn_commands(
                    TaskSlot::ResourceWatch(cid.clone(), canonical),
                    SpawnPolicy::ReplacePrevious,
                    vec![CoreCommand::WatchResourceKind {
                        cluster_ids: vec![cid.clone()],
                        kind,
                        namespace: kind_ns,
                        namespaces: kind_nss,
                    }],
                );
            }
            if self.gui.active_cluster.as_ref() == Some(cid)
                && self.gui.active_view != ActiveView::Workloads
            {
                let mut refresh_cmds = Vec::new();
                enqueue_view_refresh(&mut self.gui, &mut refresh_cmds);
                for (slot, policy, group) in batch_commands_by_slot(refresh_cmds) {
                    self.tasks.spawn_commands(slot, policy, group);
                }
            }
        } else if self.pending_table_watches.remove(cid) {
            let table_clusters = self.gui.connected_table_clusters();
            self.tasks.spawn_commands(
                TaskSlot::ActiveTableWatch(active_kind.canonical_key()),
                SpawnPolicy::ReplacePrevious,
                vec![CoreCommand::WatchResourceKind {
                    cluster_ids: if table_clusters.is_empty() {
                        vec![cid.clone()]
                    } else {
                        table_clusters
                    },
                    kind: active_kind,
                    namespace: ns,
                    namespaces: nss,
                }],
            );
        }
        self.gui.active_task_count = self.tasks.active_count();
    }

    /// Cancels all GUI tasks, honors Always Keep-Alive quit policy (`F-19`), and awaits bounded
    /// `CoreBackend::shutdown()` (3 s timeout) so privileged debug pods, SSH tunnels, local PTYs,
    /// ephemeral kubeconfigs, MCP listeners, and SQLite WAL checkpoints complete cleanly (`CONC-06`).
    pub fn shutdown_blocking(&mut self) {
        self.shutdown_blocking_inner(false);
    }

    fn shutdown_blocking_inner(&mut self, force_stop_daemon: bool) {
        if self.shutdown_done {
            return;
        }
        self.shutdown_done = true;
        self.tasks.cancel_all();
        self.pending_hydration_watches.clear();
        self.pending_table_watches.clear();
        let backend = Arc::clone(self.tasks.backend());
        let rt = self.tasks.rt_handle().clone();
        let cfg = self.gui.config.clone();
        let quitting_for_update = self.gui.quitting_for_update;
        let paths = backend.paths();
        let endpoint = backend
            .daemon_control()
            .map(|c| c.daemon_endpoint())
            .or_else(|| clustivo_core::daemon::resolve_daemon_endpoint(&paths).ok());
        rt.block_on(async move {
            if force_stop_daemon {
                // DR-06: Shut down client backend first (marking explicit shutdown so no
                // background task can auto-respawn the daemon), then run one bounded teardown.
                drop(tokio::time::timeout(Duration::from_secs(3), backend.shutdown()).await);
                if let Some(ep) = endpoint {
                    drop(
                        tokio::time::timeout(
                            Duration::from_secs(3),
                            clustivo_core::daemon::prepare_daemon_for_self_update_endpoint(
                                &ep, true,
                            ),
                        )
                        .await,
                    );
                }
            } else {
                if !quitting_for_update && let Some(ctrl) = backend.daemon_control() {
                    let _ = clustivo_core::daemon::shutdown_daemon_if_idle_on_gui_quit(
                        ctrl,
                        &cfg,
                        Duration::from_millis(1_500),
                    )
                    .await;
                }
                drop(tokio::time::timeout(Duration::from_secs(3), backend.shutdown()).await);
            }
        });
    }

    pub fn sync_tray_overlay(&self) {
        use std::hash::{Hash as _, Hasher as _};
        use std::sync::atomic::Ordering;

        let Some(ov) = &self.tray_overlay else {
            return;
        };
        if !self.gui.config.tray_enabled && !self.gui.tray_overlay_visible {
            self.last_tray_fingerprint.store(0, Ordering::Relaxed);
            return;
        }
        let connected_count = self
            .gui
            .clusters
            .values()
            .filter(|c| {
                matches!(
                    c.entry.connection_state,
                    clustivo_types::ClusterConnectionState::Connected
                )
            })
            .count();
        let active_port_forwards = self
            .gui
            .port_forwards
            .values()
            .filter(|pf| matches!(pf.state, clustivo_types::PortForwardState::Active))
            .count();

        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        self.gui.active_cluster.hash(&mut hasher);
        if let Some(ref cid) = self.gui.active_cluster {
            self.gui.cluster_display_name(cid).hash(&mut hasher);
        }
        connected_count.hash(&mut hasher);
        active_port_forwards.hash(&mut hasher);
        self.gui.status_message.hash(&mut hasher);
        for cid in self.gui.cluster_order.iter().take(4) {
            cid.hash(&mut hasher);
            self.gui.cluster_display_name(cid).hash(&mut hasher);
            let connected = self.gui.clusters.get(cid).is_some_and(|c| {
                matches!(
                    c.entry.connection_state,
                    clustivo_types::ClusterConnectionState::Connected
                )
            });
            connected.hash(&mut hasher);
        }
        let mut active_pfs: Vec<_> = self
            .gui
            .port_forwards
            .values()
            .filter(|pf| matches!(pf.state, clustivo_types::PortForwardState::Active))
            .collect();
        active_pfs.sort_by(|a, b| a.spec.id.0.cmp(&b.spec.id.0));
        for pf in active_pfs.into_iter().take(2) {
            pf.spec.id.hash(&mut hasher);
            pf.spec.namespace.hash(&mut hasher);
            pf.bound_local_port.hash(&mut hasher);
            pf.spec.local_host.hash(&mut hasher);
            pf.spec.friendly_alias.hash(&mut hasher);
        }
        let fingerprint = hasher.finish().max(1);
        if self.last_tray_fingerprint.load(Ordering::Relaxed) == fingerprint {
            return;
        }
        self.last_tray_fingerprint
            .store(fingerprint, Ordering::Relaxed);

        let active_cluster = self
            .gui
            .active_cluster
            .as_ref()
            .map(|c| self.gui.cluster_display_name(c))
            .unwrap_or_else(|| "None".to_owned());
        let status_summary = self.gui.status_message.clone();
        let clusters: Vec<(ClusterId, String, bool)> = self
            .gui
            .cluster_order
            .iter()
            .take(4)
            .map(|cid| {
                let connected = self.gui.clusters.get(cid).is_some_and(|c| {
                    matches!(
                        c.entry.connection_state,
                        clustivo_types::ClusterConnectionState::Connected
                    )
                });
                (cid.clone(), self.gui.cluster_display_name(cid), connected)
            })
            .collect();
        let port_forward_urls: Vec<(String, String)> = self
            .gui
            .port_forwards
            .values()
            .filter(|pf| matches!(pf.state, clustivo_types::PortForwardState::Active))
            .take(2)
            .map(|pf| {
                let url = pf.spec.friendly_alias.clone().unwrap_or_else(|| {
                    format!("http://{}:{}", pf.spec.local_host, pf.bound_local_port)
                });
                (
                    format!("{}:{}", pf.spec.namespace, pf.bound_local_port),
                    url,
                )
            })
            .collect();
        if let Ok(mut b) = tray_quick_switcher_bridge().lock() {
            b.clusters = clusters;
            b.port_forward_urls = port_forward_urls;
        }
        ov.update(move |st, _tx| {
            st.active_cluster = active_cluster;
            st.connected_count = connected_count;
            st.active_port_forwards = active_port_forwards;
            st.status_summary = status_summary;
        });
    }

    pub fn spawn_initial_hydration(&mut self) {
        // F-19: Populate daemon mode, subscribe to `DaemonTopicSet::all()`, or register standalone
        // background event observer so live Falco webhook alerts push directly into the UI (`BUG-P5-23`).
        if let BackendMode::Daemon { pid, endpoint } = self.tasks.backend().backend_mode() {
            self.gui.daemon_status.running = true;
            self.gui.daemon_status.pid = Some(pid);
            self.gui.daemon_status.endpoint = endpoint;
            self.gui.daemon_status.keep_alive_on_gui_close =
                self.gui.config.daemon_keep_alive_on_close;
            self.tasks.spawn_daemon_pubsub_listener();
        } else {
            self.tasks.register_standalone_background_observer();
        }
        self.tasks.spawn_commands(
            TaskSlot::CatalogMeta,
            SpawnPolicy::AlwaysRun,
            vec![
                CoreCommand::GetDaemonStatus,
                CoreCommand::GetWebServerStatus,
            ],
        );
        self.tasks.spawn_commands(
            TaskSlot::CatalogWatch,
            SpawnPolicy::ReplacePrevious,
            vec![
                CoreCommand::ReloadKubeconfigs,
                CoreCommand::CheckKubeconfigPermissions,
                CoreCommand::ListLocalDevClusters,
                CoreCommand::ListAppProjects,
            ],
        );
        self.tasks.spawn_catalog_watcher();
        let will_hydrate_cluster =
            self.gui.active_cluster.is_some() || !self.gui.config.hotbar_cluster_ids.is_empty();
        let mut audit_cmds = vec![CoreCommand::LoadAuditHistory {
            cluster_id: None,
            limit: 200,
        }];
        if !will_hydrate_cluster {
            audit_cmds.push(CoreCommand::LoadSavedPortForwards);
        }
        self.tasks.spawn_commands(
            TaskSlot::AuditLoad,
            SpawnPolicy::ReplacePrevious,
            audit_cmds,
        );
        if !will_hydrate_cluster {
            self.tasks.spawn_commands(
                TaskSlot::TemplatesLoad,
                SpawnPolicy::ReplacePrevious,
                vec![CoreCommand::ListYamlTemplates {
                    cluster_id: self.gui.active_cluster.clone(),
                }],
            );
        }
        self.tasks.spawn_commands(
            TaskSlot::Keymaps,
            SpawnPolicy::ReplacePrevious,
            vec![
                CoreCommand::LoadKeymaps,
                CoreCommand::LoadAliases,
                CoreCommand::LoadPromQlSnippets,
            ],
        );
        self.tasks.spawn_commands(
            TaskSlot::ErrorLogs,
            SpawnPolicy::ReplacePrevious,
            vec![CoreCommand::ListAppErrorLogs {
                filter: self.gui.current_error_log_filter(),
            }],
        );
        if self.gui.config.update_settings.auto_check && !update_check_env_disabled() {
            self.gui.last_periodic_update_check_ms = now_epoch_ms();
            self.gui.last_periodic_update_check_instant = Some(Instant::now());
            self.tasks.spawn_commands(
                TaskSlot::Updater,
                SpawnPolicy::IgnoreIfRunning,
                vec![CoreCommand::CheckForUpdates { force: false }],
            );
        }
        if let Some(cid) = self.gui.active_cluster.clone() {
            self.hydrate_cluster(cid);
        } else if let Some(first) = self.gui.config.hotbar_cluster_ids.first().cloned() {
            self.gui.select_cluster_local(first.clone());
            self.hydrate_cluster(first);
        }
        // Warm daemon reconnect: immediately replay snapshots for any already-connected cluster
        // whose local `resources_by_kind` cache is still empty.
        if matches!(
            self.tasks.backend().backend_mode(),
            BackendMode::Daemon { .. }
        ) {
            let warm_cids: Vec<ClusterId> = self
                .gui
                .clusters
                .iter()
                .filter(|(cid, cs)| {
                    matches!(cs.entry.connection_state, ClusterConnectionState::Connected)
                        && cs.resources_by_kind.is_empty()
                        && !self
                            .tasks
                            .is_slot_active(&TaskSlot::ClusterConnect((*cid).clone()))
                })
                .map(|(cid, _)| cid.clone())
                .collect();
            for cid in warm_cids {
                self.hydrate_cluster(cid);
            }
        }
        self.last_metrics_poll_instant = Some(Instant::now());
        self.gui.active_task_count = self.tasks.active_count();
        self.sync_tray_overlay();
    }

    /// Hydrates a cluster with ONLY finite sequential handshake commands in
    /// `TaskSlot::ClusterConnect(cid)`; long-lived streaming `WatchResourceKind` loops are
    /// spawned in dedicated per-kind slots once `ConnectCluster` completes (`CONC-04`).
    pub fn hydrate_cluster(&mut self, cid: clustivo_types::ClusterId) {
        let ns = self.gui.selected_single_namespace();
        self.pending_hydration_watches.insert(cid.clone());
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
                CoreCommand::InspectTlsCerts {
                    cluster_id: cid.clone(),
                    namespace: ns.clone(),
                },
                CoreCommand::LoadSavedPortForwards,
                CoreCommand::LoadAuditHistory {
                    cluster_id: Some(cid.clone()),
                    limit: 200,
                },
                CoreCommand::ListYamlTemplates {
                    cluster_id: Some(cid.clone()),
                },
                CoreCommand::InspectWebhooks {
                    cluster_id: cid.clone(),
                },
                CoreCommand::InspectOperators {
                    cluster_id: cid.clone(),
                },
                CoreCommand::LoadUiWorkspaceState {
                    cluster_id: cid.clone(),
                },
                CoreCommand::PollMetrics {
                    cluster_id: cid,
                    namespace: self.gui.selected_single_namespace(),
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
    apply_action_local_with_io(gui, tx, action, false)
}

#[cfg(feature = "rune-ui")]
fn default_export_path(filename: &str) -> std::path::PathBuf {
    crate::state::default_export_path(filename)
}

#[cfg(feature = "rune-ui")]
fn perform_clipboard_copy(
    gui: &mut GuiState,
    label: &str,
    content: &str,
    sensitive: bool,
    os_io: Option<&mut Vec<PendingOsIo>>,
) {
    // Never retain sensitive secret values in long-lived GUI state (`SEC-16`).
    if sensitive {
        gui.last_clipboard_text = None;
    } else {
        gui.last_clipboard_text = Some(content.to_owned());
    }
    if let Some(queue) = os_io {
        // Offload clipboard subprocess + generation-safe auto-clear off the Rune UI thread (`CONC-07`).
        queue.push(PendingOsIo::ClipboardCopy {
            label: label.to_owned(),
            content: content.to_owned(),
            sensitive,
        });
    } else {
        let msg = if sensitive {
            format!("Copied {label} (auto-clear 30s)")
        } else {
            format!("Copied {label}")
        };
        gui.push_toast(GuiToastLevel::Success, "Clipboard", msg);
    }
}

#[cfg(feature = "rune-ui")]
fn perform_open_url(gui: &mut GuiState, url: &str, os_io: Option<&mut Vec<PendingOsIo>>) {
    match validate_external_url(url) {
        Ok(safe) => {
            gui.last_opened_url = Some(safe.clone());
            if let Some(queue) = os_io {
                queue.push(PendingOsIo::OpenUrl { url: safe });
            } else {
                gui.push_toast(GuiToastLevel::Info, "Browser", format!("Opened {safe}"));
            }
        }
        Err(err) => {
            gui.push_toast(GuiToastLevel::Error, "Invalid URL", err.to_string());
        }
    }
}

#[cfg(feature = "rune-ui")]
fn perform_atomic_export(
    gui: &mut GuiState,
    source: &str,
    filename: &str,
    bytes: &[u8],
    os_io: Option<&mut Vec<PendingOsIo>>,
) {
    let path = default_export_path(filename);
    gui.last_export_path = Some(path.display().to_string());
    if let Some(queue) = os_io {
        queue.push(PendingOsIo::ExportFile {
            source: source.to_owned(),
            path,
            bytes: bytes.to_vec(),
        });
    } else {
        gui.push_toast(
            GuiToastLevel::Success,
            source,
            format!(
                "Prepared export ({} bytes) -> {}",
                bytes.len(),
                path.display()
            ),
        );
    }
}

#[cfg(feature = "rune-ui")]
pub fn apply_action_local_with_io(
    gui: &mut GuiState,
    tx: &mut Tx,
    action: GuiAction,
    live_os_io: bool,
) -> Vec<(TaskSlot, SpawnPolicy, CoreCommand)> {
    let mut dummy_io = Vec::new();
    let io_opt = if live_os_io {
        Some(&mut dummy_io)
    } else {
        None
    };
    apply_action_local_inner(gui, tx, action, io_opt)
}

#[cfg(feature = "rune-ui")]
fn slot_and_policy_for_k9s_command(cmd: &CoreCommand) -> (TaskSlot, SpawnPolicy) {
    match cmd {
        CoreCommand::WatchResourceKind { kind, .. } => (
            TaskSlot::ActiveTableWatch(kind.canonical_key()),
            SpawnPolicy::ReplacePrevious,
        ),
        CoreCommand::UnwatchResourceKind { .. } | CoreCommand::SaveConfig(_) => {
            (TaskSlot::Mutation, SpawnPolicy::AlwaysRun)
        }
        CoreCommand::ConnectCluster { cluster_id } => (
            TaskSlot::ClusterConnect(cluster_id.clone()),
            SpawnPolicy::ReplacePrevious,
        ),
        CoreCommand::ProbeControlPlane { .. } | CoreCommand::PollMetrics { .. } => {
            (TaskSlot::MetricsPoll, SpawnPolicy::IgnoreIfRunning)
        }
        CoreCommand::EvaluateRbac { .. } => (TaskSlot::RbacBuild, SpawnPolicy::ReplacePrevious),
        CoreCommand::InspectTlsCerts { .. } => (TaskSlot::TlsInspect, SpawnPolicy::ReplacePrevious),
        CoreCommand::ListHelmReleases { .. } => {
            (TaskSlot::HelmInspect, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::BuildXRayTree { .. } => (TaskSlot::XRayBuild, SpawnPolicy::ReplacePrevious),
        CoreCommand::BuildTopology { .. } => {
            (TaskSlot::TopologyBuild, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::RunSanitizer { .. } => (TaskSlot::SanitizerScan, SpawnPolicy::ReplacePrevious),
        CoreCommand::ComputeCapacityMatrix { .. } => {
            (TaskSlot::CapacityBuild, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::BuildRbacSubjectTree { .. } => {
            (TaskSlot::RbacBuild, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::ComputeReachability { .. } => {
            (TaskSlot::ReachabilityBuild, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::BuildChangeTimeline { .. } => {
            (TaskSlot::TimelineBuild, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::ListLocalDevClusters | CoreCommand::ListAppProjects => {
            (TaskSlot::CatalogMeta, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::ListPrometheusAlerts { .. } | CoreCommand::RunPromQlQuery(_) => {
            (TaskSlot::PromQl, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::StartLogStream(spec) => (
            TaskSlot::LogStream(spec.stream_id.clone()),
            SpawnPolicy::ReplacePrevious,
        ),
        CoreCommand::OpenTerminal { session_id, .. } => (
            TaskSlot::Terminal(session_id.clone()),
            SpawnPolicy::ReplacePrevious,
        ),
        CoreCommand::StartPortForward(spec) => (
            TaskSlot::PortForward(spec.id.clone()),
            SpawnPolicy::AlwaysRun,
        ),
        CoreCommand::DiffResources { .. } => {
            (TaskSlot::ResourceInspect, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::ScaleWorkload { .. } => (TaskSlot::Mutation, SpawnPolicy::AlwaysRun),
        CoreCommand::RunUpgradeReadinessScan { .. } => {
            (TaskSlot::UpgradeScan, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::ListSecurityReports { .. } => {
            (TaskSlot::SecurityScan, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::ListAiAgents => (TaskSlot::AiSession, SpawnPolicy::IgnoreIfRunning),
        CoreCommand::SweepAllResources { .. } => (TaskSlot::SweepAll, SpawnPolicy::ReplacePrevious),
        CoreCommand::InspectWebhooks { .. } => {
            (TaskSlot::WebhooksInspect, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::InspectOperators { .. } => {
            (TaskSlot::OperatorsInspect, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::CheckForUpdates { .. } => (TaskSlot::Updater, SpawnPolicy::ReplacePrevious),
        CoreCommand::ListAppErrorLogs { .. }
        | CoreCommand::ClearAppErrorLogs { .. }
        | CoreCommand::OpenAppLogFile => (TaskSlot::ErrorLogs, SpawnPolicy::ReplacePrevious),
        CoreCommand::ExportDiagnosticReport { .. } => {
            (TaskSlot::ErrorLogsExport, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::GetDaemonStatus | CoreCommand::StopDaemon | CoreCommand::RestartDaemon => {
            (TaskSlot::DaemonControl, SpawnPolicy::AlwaysRun)
        }
        CoreCommand::ComputeYamlBlame { .. } => (TaskSlot::YamlBlame, SpawnPolicy::ReplacePrevious),
        CoreCommand::ScanOrphanedResources { .. } => {
            (TaskSlot::OrphanSweep, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::DeleteOrphanedResources { .. } => {
            (TaskSlot::OrphanDelete, SpawnPolicy::AlwaysRun)
        }
        CoreCommand::InspectPolicyReports { .. } => {
            (TaskSlot::PolicyReports, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::AnalyzeAttackPaths { .. } => {
            (TaskSlot::AttackPaths, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::PreviewResizePodInPlace { .. } => {
            (TaskSlot::PodResizePreview, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::ResizePodInPlace { .. } => (TaskSlot::PodResizeApply, SpawnPolicy::AlwaysRun),
        CoreCommand::ComputePodStartupWaterfall { .. } => {
            (TaskSlot::PodStartupWaterfall, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::BuildIncidents { .. } => {
            (TaskSlot::IncidentsBuild, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::ComputePvcDiskUsage { .. } => {
            (TaskSlot::PvcDiskUsage, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::GlobalSearchAcrossClusters(_) => {
            (TaskSlot::GlobalSearch, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::UnlockClusterTemporarily { .. } | CoreCommand::RelockCluster { .. } => {
            (TaskSlot::BreakGlassControl, SpawnPolicy::AlwaysRun)
        }
        CoreCommand::ConfigureTeamSync { .. }
        | CoreCommand::ListTeamSyncSpaces
        | CoreCommand::PreviewTeamSyncDiff { .. }
        | CoreCommand::PullTeamSyncSpace { .. }
        | CoreCommand::PushTeamSyncSpace { .. }
        | CoreCommand::ResolveTeamSyncConflict { .. } => {
            (TaskSlot::TeamSync, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::StartWebServer(_)
        | CoreCommand::StopWebServer
        | CoreCommand::GetWebServerStatus => (TaskSlot::WebServer, SpawnPolicy::ReplacePrevious),
        CoreCommand::FetchHubbleL7Flows(_)
        | CoreCommand::StartHubbleFlowStream(_)
        | CoreCommand::StopHubbleFlowStream { .. } => {
            (TaskSlot::HubbleFlows, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::BuildOptimizationPlan { .. } => {
            (TaskSlot::OptimizationPlan, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::CreateGitOpsPr(_) => (TaskSlot::GitOpsPr, SpawnPolicy::AlwaysRun),
        CoreCommand::ProbeLocalClusterProviders | CoreCommand::RunLocalClusterAction(_) => {
            (TaskSlot::LocalClusters, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::InspectClusterApi { .. } => {
            (TaskSlot::ClusterApi, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::ProbeTrafficInterceptTools
        | CoreCommand::PreviewTrafficIntercept(_)
        | CoreCommand::LaunchTrafficIntercept { .. } => {
            (TaskSlot::TrafficIntercept, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::InspectPipelines { .. } => {
            (TaskSlot::PipelinesInspect, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::InspectRuntimeSecurity { .. } => (
            TaskSlot::RuntimeSecurityInspect,
            SpawnPolicy::ReplacePrevious,
        ),
        CoreCommand::StartRuntimeSecurityStream { .. }
        | CoreCommand::StopRuntimeSecurityStream { .. } => (
            TaskSlot::RuntimeSecurityStream,
            SpawnPolicy::ReplacePrevious,
        ),
        CoreCommand::StartFalcoWebhookReceiver { .. } | CoreCommand::StopFalcoWebhookReceiver => {
            (TaskSlot::FalcoWebhook, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::StartOtlpReceiver { .. }
        | CoreCommand::StopOtlpReceiver
        | CoreCommand::ClearOtlpTraces
        | CoreCommand::GetOtlpTracesReport
        | CoreCommand::ExportOtlpTracesJson { .. } => {
            (TaskSlot::OtlpTraces, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::RunDnsProbeStatic { .. } => (TaskSlot::DnsProbe, SpawnPolicy::ReplacePrevious),
        CoreCommand::RunDnsProbeActive(_) => (TaskSlot::Mutation, SpawnPolicy::AlwaysRun),
        CoreCommand::InspectAuthHealth { .. } => {
            (TaskSlot::AuthHealth, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::SetSessionImpersonation { .. }
        | CoreCommand::ClearSessionImpersonation { .. } => {
            (TaskSlot::ImpersonationControl, SpawnPolicy::AlwaysRun)
        }
        CoreCommand::InspectImageLayers { .. } => {
            (TaskSlot::ImageLayersInspect, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::CompareEnvironments(_) => {
            (TaskSlot::EnvironmentCompare, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::ExportCompareMatrix { .. } => {
            (TaskSlot::EnvironmentCompare, SpawnPolicy::AlwaysRun)
        }
        CoreCommand::RunRcaPlaybook(_) => (TaskSlot::RcaPlaybook, SpawnPolicy::ReplacePrevious),
        CoreCommand::ExportRcaDossier { .. } => (TaskSlot::RcaPlaybook, SpawnPolicy::AlwaysRun),
        CoreCommand::InspectPodCertificateRequests { .. } => (
            TaskSlot::PodCertRequestsInspect,
            SpawnPolicy::ReplacePrevious,
        ),
        CoreCommand::InspectKueueAndJobSet { .. } => {
            (TaskSlot::KueueInspect, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::CheckHelmLiveDrift { .. } => {
            (TaskSlot::HelmLiveDrift, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::GetAiRoProxyAudit => (TaskSlot::AiRoProxyAudit, SpawnPolicy::ReplacePrevious),
        CoreCommand::RunHttpDiagnosticBench(_) => {
            (TaskSlot::HttpDiagnosticBench, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::CheckKubeconfigPermissions => (
            TaskSlot::KubeconfigPermissions,
            SpawnPolicy::ReplacePrevious,
        ),
        CoreCommand::InspectFederation { .. } => {
            (TaskSlot::FederationInspect, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::InspectAutoScaling { .. } => {
            (TaskSlot::AutoScalingInspect, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::InspectDeviceResources { .. } => (
            TaskSlot::DeviceResourcesInspect,
            SpawnPolicy::ReplacePrevious,
        ),
        CoreCommand::InspectArgoCd { .. } => {
            (TaskSlot::ArgoCdInspect, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::InspectFluxCd { .. } => {
            (TaskSlot::FluxCdInspect, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::InspectExternalSecrets { .. } => (
            TaskSlot::ExternalSecretsInspect,
            SpawnPolicy::ReplacePrevious,
        ),
        CoreCommand::InspectCnpg { .. } => (TaskSlot::CnpgInspect, SpawnPolicy::ReplacePrevious),
        CoreCommand::InspectOpenEverest { .. } => {
            (TaskSlot::OpenEverestInspect, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::InspectCrossplane { .. } => {
            (TaskSlot::CrossplaneInspect, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::CrossplaneMutateAnnotation { .. } => {
            (TaskSlot::Mutation, SpawnPolicy::AlwaysRun)
        }
        CoreCommand::RunWhatIfSimulation(_) => {
            (TaskSlot::WhatIfSimulate, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::BuildImageInventory { .. }
        | CoreCommand::CheckOutdatedImagesAndCharts { .. } => {
            (TaskSlot::ImageInventory, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::RunComplianceScorecard { .. } => {
            (TaskSlot::ComplianceScorecard, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::AnalyzeStrandedCapacity { .. } => {
            (TaskSlot::StrandedCapacity, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::VeleroTriggerBackup { .. }
        | CoreCommand::FlaggerCanaryAction { .. }
        | CoreCommand::UploadContainerFile { .. }
        | CoreCommand::DownloadContainerTarArchive { .. }
        | CoreCommand::TestDesktopNotification { .. } => {
            (TaskSlot::Mutation, SpawnPolicy::AlwaysRun)
        }
        CoreCommand::LoadCustomViews | CoreCommand::SaveCustomViews { .. } => {
            (TaskSlot::CustomViews, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::TailContainerFile { .. } => {
            (TaskSlot::ContainerTail, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::ExportSlicedGitOpsDirectory { .. } => {
            (TaskSlot::SlicedExport, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::ListCustomThemes | CoreCommand::SaveCustomTheme(_) => {
            (TaskSlot::CustomThemes, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::InspectAiWorkloads { .. } => {
            (TaskSlot::AiWorkloads, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::GenerateAutoFixPatch { .. } => {
            (TaskSlot::AutoFixPatch, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::InspectVClusterLineage { .. } => {
            (TaskSlot::VClusterLineage, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::RenderTemplatePreview(_) => {
            (TaskSlot::TemplatesPreview, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::InstallWasmExtension(_)
        | CoreCommand::SetWasmExtensionEnabled { .. }
        | CoreCommand::RemoveWasmExtension { .. }
        | CoreCommand::ListWasmExtensions => {
            (TaskSlot::WasmExtensions, SpawnPolicy::ReplacePrevious)
        }
        CoreCommand::DispatchWasmExtensionReadOnly(_) => {
            (TaskSlot::WasmDispatch, SpawnPolicy::ReplacePrevious)
        }
        // P2-1: Signed WASM Catalog & Trusted Publishers
        CoreCommand::RefreshWasmCatalog { .. }
        | CoreCommand::InstallWasmFromCatalog(_)
        | CoreCommand::AddTrustedWasmPublisherKey { .. }
        | CoreCommand::RemoveTrustedWasmPublisherKey { .. }
        | CoreCommand::ListTrustedWasmPublisherKeys => {
            (TaskSlot::WasmCatalog, SpawnPolicy::ReplacePrevious)
        }
        // P2-2: Local Cloud Billing CSV Importer
        CoreCommand::ImportCloudBillingCsv(_)
        | CoreCommand::ListBillingImports
        | CoreCommand::ReconcileBillingImport { .. }
        | CoreCommand::DeleteBillingImport { .. }
        | CoreCommand::ExportBillingReconciliationCsv { .. } => {
            (TaskSlot::BillingCsv, SpawnPolicy::ReplacePrevious)
        }
        // P2-3: Encrypted Offline `.clustivo-case` Replay
        CoreCommand::ExportIncidentCase(_)
        | CoreCommand::OpenIncidentCase { .. }
        | CoreCommand::CloseIncidentCase { .. } => {
            (TaskSlot::IncidentCase, SpawnPolicy::ReplacePrevious)
        }
        _ => (TaskSlot::Mutation, SpawnPolicy::AlwaysRun),
    }
}

#[cfg(feature = "rune-ui")]
fn enqueue_cluster_hydration_cmds(
    cid: &ClusterId,
    ns: &Option<String>,
    include_connect: bool,
    cmds: &mut Vec<(TaskSlot, SpawnPolicy, CoreCommand)>,
) {
    let slot = TaskSlot::ClusterConnect(cid.clone());
    if include_connect {
        cmds.push((
            slot.clone(),
            SpawnPolicy::ReplacePrevious,
            CoreCommand::ConnectCluster {
                cluster_id: cid.clone(),
            },
        ));
    }
    cmds.push((
        slot.clone(),
        SpawnPolicy::ReplacePrevious,
        CoreCommand::ProbeControlPlane {
            cluster_id: cid.clone(),
        },
    ));
    cmds.push((
        slot.clone(),
        SpawnPolicy::ReplacePrevious,
        CoreCommand::EvaluateRbac {
            cluster_id: cid.clone(),
            namespace: ns.clone(),
        },
    ));
    cmds.push((
        slot.clone(),
        SpawnPolicy::ReplacePrevious,
        CoreCommand::InspectTlsCerts {
            cluster_id: cid.clone(),
            namespace: ns.clone(),
        },
    ));
    cmds.push((
        slot.clone(),
        SpawnPolicy::ReplacePrevious,
        CoreCommand::LoadSavedPortForwards,
    ));
    cmds.push((
        slot.clone(),
        SpawnPolicy::ReplacePrevious,
        CoreCommand::LoadAuditHistory {
            cluster_id: Some(cid.clone()),
            limit: 200,
        },
    ));
    cmds.push((
        slot.clone(),
        SpawnPolicy::ReplacePrevious,
        CoreCommand::ListYamlTemplates {
            cluster_id: Some(cid.clone()),
        },
    ));
    cmds.push((
        slot.clone(),
        SpawnPolicy::ReplacePrevious,
        CoreCommand::InspectWebhooks {
            cluster_id: cid.clone(),
        },
    ));
    cmds.push((
        slot.clone(),
        SpawnPolicy::ReplacePrevious,
        CoreCommand::InspectOperators {
            cluster_id: cid.clone(),
        },
    ));
    cmds.push((
        slot.clone(),
        SpawnPolicy::ReplacePrevious,
        CoreCommand::LoadUiWorkspaceState {
            cluster_id: cid.clone(),
        },
    ));
    cmds.push((
        slot,
        SpawnPolicy::ReplacePrevious,
        CoreCommand::PollMetrics {
            cluster_id: cid.clone(),
            namespace: ns.clone(),
        },
    ));
    // Keep non-ClusterConnect commands outside the contiguous `TaskSlot::ClusterConnect(cid)`
    // sequence so `ReplacePrevious` batching never splits and cancels `ConnectCluster`.
    cmds.push((
        TaskSlot::WorkspaceState,
        SpawnPolicy::IgnoreIfRunning,
        CoreCommand::LoadFavorites,
    ));
}

#[cfg(feature = "rune-ui")]
fn apply_action_local_inner(
    gui: &mut GuiState,
    tx: &mut Tx,
    action: GuiAction,
    mut os_io: Option<&mut Vec<PendingOsIo>>,
) -> Vec<(TaskSlot, SpawnPolicy, CoreCommand)> {
    let had_confirm_modal = gui.confirm_modal.is_some();
    let mut cmds = Vec::new();
    match action {
        GuiAction::SelectCluster(cid) => {
            if gui.active_cluster.as_ref() != Some(&cid)
                || gui.active_view.scope() == ViewScope::Global
            {
                record_breadcrumb(DiagnosticBreadcrumbKind::Nav, &format!("cluster:{}", cid.0));
            }
            let prev_kind = gui.active_kind.clone();
            let prev_clusters = gui.active_table_clusters();
            for prev_cid in prev_clusters {
                let prev_may_have_watch = gui.clusters.get(&prev_cid).is_none_or(|c| {
                    matches!(c.entry.connection_state, ClusterConnectionState::Connected)
                });
                if prev_cid != cid && prev_may_have_watch {
                    cmds.push((
                        TaskSlot::Mutation,
                        SpawnPolicy::AlwaysRun,
                        CoreCommand::UnwatchResourceKind {
                            cluster_id: prev_cid,
                            kind: prev_kind.clone(),
                        },
                    ));
                }
            }
            // Global-vs-Per-Cluster Separation (`lens-2026` §1.4): clicking ANY cluster tile
            // while on a Global view IMMEDIATELY enters Cluster Scope at `ActiveView::Pulse`
            // (Cluster Overview) or that cluster's remembered view — never staying stuck on Catalog!
            if gui.active_view.scope() == ViewScope::Global {
                gui.last_global_view = gui.active_view;
                gui.active_view = gui
                    .last_cluster_view
                    .get(&cid)
                    .copied()
                    .unwrap_or(ActiveView::Pulse);
            } else if let Some(prev_cid) = gui.active_cluster.clone()
                && prev_cid != cid
            {
                gui.last_cluster_view.insert(prev_cid, gui.active_view);
            }
            let already_connected = gui.clusters.get(&cid).is_some_and(|c| {
                matches!(c.entry.connection_state, ClusterConnectionState::Connected)
            });
            let needs_hydration = gui.clusters.get(&cid).is_none_or(|c| {
                c.rbac_summary.is_none()
                    || c.control_plane.is_none()
                    || c.resources_by_kind.is_empty()
            });
            gui.select_cluster_local(cid.clone());
            gui.sync_active_tab();
            gui.watched_kinds = vec![(cid.clone(), gui.active_kind.clone())];
            let (ns, nss) = gui.selected_watch_namespaces();
            if already_connected {
                cmds.push((
                    TaskSlot::ActiveTableWatch(gui.active_kind.canonical_key()),
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::WatchResourceKind {
                        cluster_ids: vec![cid.clone()],
                        kind: gui.active_kind.clone(),
                        namespace: ns.clone(),
                        namespaces: nss,
                    },
                ));
                if needs_hydration {
                    enqueue_cluster_hydration_cmds(&cid, &ns, true, &mut cmds);
                } else {
                    cmds.push((
                        TaskSlot::WorkspaceState,
                        SpawnPolicy::ReplacePrevious,
                        CoreCommand::LoadUiWorkspaceState {
                            cluster_id: cid.clone(),
                        },
                    ));
                    cmds.push((
                        TaskSlot::WebhooksInspect,
                        SpawnPolicy::IgnoreIfRunning,
                        CoreCommand::InspectWebhooks {
                            cluster_id: cid.clone(),
                        },
                    ));
                    cmds.push((
                        TaskSlot::OperatorsInspect,
                        SpawnPolicy::IgnoreIfRunning,
                        CoreCommand::InspectOperators {
                            cluster_id: cid.clone(),
                        },
                    ));
                    cmds.push((
                        TaskSlot::MetricsPoll,
                        SpawnPolicy::IgnoreIfRunning,
                        CoreCommand::PollMetrics {
                            cluster_id: cid,
                            namespace: ns.clone(),
                        },
                    ));
                }
                if gui.active_view != ActiveView::Workloads {
                    enqueue_view_refresh(gui, &mut cmds);
                }
            } else {
                // Full cluster hydration in `TaskSlot::ClusterConnect(cid)` (`GUI-08`),
                // chaining watches after ConnectCluster succeeds (`CONC-09`).
                enqueue_cluster_hydration_cmds(&cid, &ns, true, &mut cmds);
            }
        }
        GuiAction::ToggleMultiCluster(cid) => {
            let was_selected = gui.selected_clusters.contains(&cid);
            gui.toggle_multi_cluster_local(cid.clone());
            let still_selected = gui.selected_clusters.contains(&cid);
            let may_have_watch = gui.clusters.get(&cid).is_none_or(|c| {
                matches!(c.entry.connection_state, ClusterConnectionState::Connected)
            });
            if was_selected && !still_selected && may_have_watch {
                cmds.push((
                    TaskSlot::Mutation,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::UnwatchResourceKind {
                        cluster_id: cid.clone(),
                        kind: gui.active_kind.clone(),
                    },
                ));
            }
            let cluster_ids = gui.connected_table_clusters();
            gui.watched_kinds = cluster_ids
                .iter()
                .map(|c| (c.clone(), gui.active_kind.clone()))
                .collect();
            if !cluster_ids.is_empty() {
                let (namespace, namespaces) = gui.selected_watch_namespaces();
                cmds.push((
                    TaskSlot::ActiveTableWatch(gui.active_kind.canonical_key()),
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::WatchResourceKind {
                        cluster_ids,
                        kind: gui.active_kind.clone(),
                        namespace,
                        namespaces,
                    },
                ));
            }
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
            gui.ns_picker_open = false;
            enqueue_namespace_scope_refresh(gui, &mut cmds);
            enqueue_save_workspace_state(gui, &mut cmds);
        }
        GuiAction::TogglePreviousNamespace => {
            gui.toggle_previous_namespace();
            enqueue_namespace_scope_refresh(gui, &mut cmds);
            enqueue_save_workspace_state(gui, &mut cmds);
        }
        GuiAction::SetActiveView(view) => {
            if gui.active_view != view {
                record_breadcrumb(DiagnosticBreadcrumbKind::Nav, &format!("view:{view:?}"));
            }
            if view.scope() == ViewScope::Global {
                if gui.active_view.scope() == ViewScope::Cluster
                    && let Some(cid) = gui.active_cluster.clone()
                {
                    gui.last_cluster_view.insert(cid, gui.active_view);
                }
                gui.last_global_view = view;
            } else if let Some(cid) = gui.active_cluster.clone() {
                gui.last_cluster_view.insert(cid, view);
            }
            gui.active_view = view;
            if view == ActiveView::ErrorLogs {
                gui.mark_app_errors_read();
                let _ = gui.drain_global_live_diagnostics();
                gui.request_error_log_summary_refresh();
            } else if view == ActiveView::Updates {
                gui.request_updates_diagnostics_refresh();
            }
            gui.sync_active_tab();
            gui.bump_revision();
            enqueue_view_refresh(gui, &mut cmds);
        }
        GuiAction::SelectResourceKind(kind) => {
            let prev_kind = gui.active_kind.clone();
            let cluster_ids = gui.active_table_clusters();
            if prev_kind.canonical_key() != kind.canonical_key() {
                for cid in &cluster_ids {
                    let may_have_watch = gui.clusters.get(cid).is_none_or(|c| {
                        matches!(c.entry.connection_state, ClusterConnectionState::Connected)
                    });
                    if !may_have_watch {
                        continue;
                    }
                    cmds.push((
                        TaskSlot::Mutation,
                        SpawnPolicy::AlwaysRun,
                        CoreCommand::UnwatchResourceKind {
                            cluster_id: cid.clone(),
                            kind: prev_kind.clone(),
                        },
                    ));
                }
            }
            gui.active_view = ActiveView::Workloads;
            gui.sweep_all.active = false;
            gui.active_kind = kind.clone();
            if kind.category == clustivo_types::ResourceCategory::Custom {
                gui.crds_section_expanded = true;
                gui.expanded_crd_domains
                    .insert(crate::state_models::crd_domain_for_group(&kind.group));
            }
            gui.selected_key = None;
            gui.clear_table_selection();
            gui.table_pinned_top = true;
            gui.table_pending_scroll_top = true;
            gui.table_scroll_y = 0.0;
            gui.sync_active_tab();
            gui.bump_revision();
            let connected_ids = gui.connected_table_clusters();
            if let Some(first) = connected_ids.first().cloned() {
                gui.watched_kinds = connected_ids
                    .iter()
                    .map(|c| (c.clone(), kind.clone()))
                    .collect();
                let is_webhook_kind = matches!(
                    kind.kind.as_str(),
                    "MutatingWebhookConfiguration"
                        | "ValidatingWebhookConfiguration"
                        | "ValidatingAdmissionPolicy"
                );
                let is_custom = kind.category == clustivo_types::ResourceCategory::Custom;
                let (namespace, namespaces) = gui.selected_watch_namespaces();
                cmds.push((
                    TaskSlot::ActiveTableWatch(kind.canonical_key()),
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::WatchResourceKind {
                        cluster_ids: connected_ids,
                        kind,
                        namespace,
                        namespaces,
                    },
                ));
                if is_webhook_kind {
                    gui.webhooks_panel_expanded = true;
                    cmds.push((
                        TaskSlot::WebhooksInspect,
                        SpawnPolicy::IgnoreIfRunning,
                        CoreCommand::InspectWebhooks { cluster_id: first },
                    ));
                } else if is_custom {
                    cmds.push((
                        TaskSlot::OperatorsInspect,
                        SpawnPolicy::IgnoreIfRunning,
                        CoreCommand::InspectOperators { cluster_id: first },
                    ));
                }
            }
        }
        GuiAction::RefreshActiveView => {
            enqueue_view_refresh(gui, &mut cmds);
        }
        GuiAction::SetFilterQuery(q) => {
            gui.set_filter_query(q);
            gui.table_pinned_top = true;
            gui.table_pending_scroll_top = true;
            gui.table_scroll_y = 0.0;
            enqueue_save_workspace_state(gui, &mut cmds);
        }
        GuiAction::ClearFilter => {
            gui.set_filter_query(String::new());
            gui.table_pinned_top = true;
            gui.table_pending_scroll_top = true;
            gui.table_scroll_y = 0.0;
            gui.widgets.filter_edit = rune::TextEdit::new("");
            enqueue_save_workspace_state(gui, &mut cmds);
        }
        GuiAction::ToggleErrorZoom => {
            gui.error_zoom = !gui.error_zoom;
            gui.bump_revision();
        }
        GuiAction::SetSort { column, dir } => {
            gui.sort_column = column;
            gui.sort_dir = dir;
            gui.table_pinned_top = true;
            gui.table_pending_scroll_top = true;
            gui.table_scroll_y = 0.0;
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
            // T4-20: Guard switching away from an unsaved dirty YAML draft with an inline confirm bar.
            if gui.inspector.open
                && gui.inspector.is_yaml_dirty()
                && gui.inspector.key.as_ref() != Some(&key)
            {
                gui.inspector.dirty_yaml_guard = Some(DirtyYamlGuardAction::SwitchKey {
                    key: Box::new(key),
                    tab,
                });
                gui.bump_revision();
            } else {
                let strip = gui.inspector.strip_managed_fields;
                let is_secret = key.kind.kind == "Secret" || tab == InspectorTab::Secrets;
                let is_pod = key.kind.kind == "Pod";
                let is_node = key.kind.kind == "Node";
                let tls_cid = key.cluster_id.clone();
                let tls_ns = key.namespace.clone();
                let node_stats_cid = key.cluster_id.clone();
                let node_stats_name = key.name.clone();
                gui.open_inspector_local(key.clone(), tab);
                cmds.push((
                    TaskSlot::ResourceInspect,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::FetchResourceFull {
                        key: key.clone(),
                        strip_managed_fields: strip,
                    },
                ));
                if gui.inspector.blame_enabled && tab == InspectorTab::Yaml {
                    cmds.push((
                        TaskSlot::YamlBlame,
                        SpawnPolicy::ReplacePrevious,
                        CoreCommand::ComputeYamlBlame { key: key.clone() },
                    ));
                }
                if is_pod {
                    cmds.push((
                        TaskSlot::PodStartupWaterfall,
                        SpawnPolicy::ReplacePrevious,
                        CoreCommand::ComputePodStartupWaterfall { key },
                    ));
                }
                if is_node {
                    cmds.push((
                        TaskSlot::KubeletStats,
                        SpawnPolicy::ReplacePrevious,
                        CoreCommand::FetchKubeletNodeStats {
                            cluster_id: node_stats_cid,
                            node_name: node_stats_name,
                        },
                    ));
                }
                if is_secret {
                    cmds.push((
                        TaskSlot::TlsInspect,
                        SpawnPolicy::IgnoreIfRunning,
                        CoreCommand::InspectTlsCerts {
                            cluster_id: tls_cid,
                            namespace: tls_ns,
                        },
                    ));
                }
            }
        }
        GuiAction::CloseInspector => {
            // T4-20: Prompt inline confirm bar instead of silently discarding unsaved YAML edits.
            if gui.inspector.is_yaml_dirty() {
                gui.inspector.dirty_yaml_guard = Some(DirtyYamlGuardAction::CloseInspector);
                gui.bump_revision();
            } else {
                reset_inspector_transient_fields(gui);
                gui.inspector.open = false;
                gui.inspector.presentation = InspectorPresentationMode::SideDrawer;
                gui.widgets.inspector_pane.set_open(false);
                gui.bump_revision();
            }
        }
        GuiAction::SetInspectorTab(tab) => {
            gui.inspector.tab = tab;
            gui.bump_revision();
            if let Some(key) = gui.inspector.key.clone() {
                match tab {
                    InspectorTab::EgoMap => {
                        gui.pending_ego_map_key = Some(key.clone());
                        cmds.push((
                            TaskSlot::EgoMapBuild,
                            SpawnPolicy::ReplacePrevious,
                            CoreCommand::BuildTopology {
                                cluster_id: key.cluster_id.clone(),
                                namespace: key.namespace.clone(),
                                layout: clustivo_types::TopologyLayoutKind::Architecture,
                                hidden_kinds: Vec::new(),
                                ego_center: Some(key),
                                ego_hops: gui.inspector.ego_hops.clamp(1, 2),
                            },
                        ));
                    }
                    InspectorTab::Files => {
                        let container = resolve_pod_file_browser_container(gui, &key);
                        let path = if gui.inspector.file_browser.path.is_empty() {
                            "/".to_owned()
                        } else {
                            gui.inspector.file_browser.path.clone()
                        };
                        gui.inspector.file_browser.container = container.clone();
                        gui.inspector.file_browser.loading = true;
                        cmds.push((
                            TaskSlot::ContainerFiles,
                            SpawnPolicy::ReplacePrevious,
                            CoreCommand::ListContainerFiles {
                                key,
                                container,
                                path,
                            },
                        ));
                    }
                    InspectorTab::Form => {
                        gui.sync_form_from_inspector_yaml();
                    }
                    InspectorTab::Secrets => {
                        cmds.push((
                            TaskSlot::TlsInspect,
                            SpawnPolicy::IgnoreIfRunning,
                            CoreCommand::InspectTlsCerts {
                                cluster_id: key.cluster_id,
                                namespace: key.namespace,
                            },
                        ));
                    }
                    _ => {}
                }
            }
        }
        GuiAction::InspectorNavigateBack => {
            if let Some(prev) = gui.inspector.back_stack.pop() {
                let strip = gui.inspector.strip_managed_fields;
                let tab = gui.inspector.tab;
                let scale_default = gui
                    .find_record(&prev)
                    .and_then(|r| r.ready_ratio.map(|(_, desired)| desired as i32))
                    .unwrap_or(1);
                gui.selected_key = Some(prev.clone());
                gui.pending_apply_yaml_key = None;
                gui.pending_ego_map_key = None;
                gui.inspector
                    .reset_for_key(prev.clone(), tab, scale_default);
                {
                    use zeroize::Zeroize;
                    gui.widgets.yaml_editor_edit = rune::TextEdit::new("");
                    gui.widgets.secret_edit_scratch.zeroize();
                    gui.widgets.secret_new_val_edit.text.zeroize();
                    gui.widgets.secret_new_val_edit = rune::TextEdit::new("");
                }
                gui.sync_form_from_inspector_yaml();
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
            // T4-20: Guard toggling managedFields while unsaved YAML edits exist.
            if gui.inspector.is_yaml_dirty() {
                gui.inspector.dirty_yaml_guard = Some(DirtyYamlGuardAction::ToggleManagedFields);
                gui.bump_revision();
            } else {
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
                gui.run_yaml_validation(&yaml, true, now_epoch_ms());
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
                gui.inspector.zeroize_sensitive();
                {
                    use zeroize::Zeroize;
                    gui.widgets.secret_edit_scratch.zeroize();
                    gui.widgets.secret_new_val_edit.text.zeroize();
                    gui.widgets.secret_new_val_edit = rune::TextEdit::new("");
                }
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
                record_breadcrumb(
                    DiagnosticBreadcrumbKind::Command,
                    &format!("confirm_mutation:{:?}", std::mem::discriminant(&cmd)),
                );
                tx.blur();
                if let CoreCommand::OpenTerminal {
                    ref session_id,
                    target:
                        TerminalTarget::NodeDebugShell {
                            ref cluster_id,
                            ref node_name,
                            ..
                        },
                    ..
                } = cmd
                {
                    gui.terminal.register_tab(
                        session_id.clone(),
                        format!("node-debug ({node_name})"),
                        "node".to_owned(),
                        Some(cluster_id.clone()),
                        None,
                    );
                    gui.terminal.active_session_id = Some(session_id.clone());
                    gui.terminal.target_label = format!("node-debug ({node_name})");
                    gui.bottom_dock_open = true;
                    gui.bottom_dock_tab = BottomDockTab::Terminal;
                    gui.bump_revision();
                    cmds.push((
                        TaskSlot::Terminal(session_id.clone()),
                        SpawnPolicy::ReplacePrevious,
                        cmd,
                    ));
                } else {
                    cmds.push((TaskSlot::Mutation, SpawnPolicy::AlwaysRun, cmd));
                }
            }
            gui.maybe_flush_pending_update_modal();
        }
        GuiAction::DismissConfirmModal => {
            gui.confirm_modal = None;
            tx.blur();
            gui.bump_revision();
            gui.maybe_flush_pending_update_modal();
        }
        GuiAction::ToggleTableRowSelection { key, shift, multi } => {
            let visible_keys: Vec<_> = gui
                .filtered_resources(now_epoch_ms())
                .iter()
                .map(|r| r.record.key.clone())
                .collect();
            gui.toggle_table_row_selection(key, shift, multi, &visible_keys);
        }
        GuiAction::ToggleTableSelectAllVisible => {
            let visible_keys: Vec<_> = gui
                .filtered_resources(now_epoch_ms())
                .iter()
                .map(|r| r.record.key.clone())
                .collect();
            gui.toggle_select_all_visible(&visible_keys);
        }
        GuiAction::ClearTableSelection => {
            gui.clear_table_selection();
            gui.bump_revision();
        }
        GuiAction::RequestBulkTableAction(action) => {
            if let Err(msg) = gui.request_bulk_table_action(action) {
                gui.status_message = msg;
            }
        }
        GuiAction::SetBulkTableConfirmInput(val) => {
            if let Some(modal) = &mut gui.bulk_table_modal {
                modal.typed_input = val;
                gui.bump_revision();
            }
        }
        GuiAction::SubmitBulkTableModal => {
            if let Ok(bulk_cmds) = gui.submit_bulk_table_modal() {
                tx.blur();
                for cmd in bulk_cmds {
                    cmds.push((TaskSlot::Mutation, SpawnPolicy::AlwaysRun, cmd));
                }
            }
            gui.maybe_flush_pending_update_modal();
        }
        GuiAction::DismissBulkTableModal => {
            gui.bulk_table_modal = None;
            tx.blur();
            gui.bump_revision();
            gui.maybe_flush_pending_update_modal();
        }
        GuiAction::UpdateTableScrollOffset(y) => {
            gui.update_table_scroll_offset(y);
        }
        GuiAction::JumpTableToTop => {
            gui.table_pinned_top = true;
            gui.table_pending_scroll_top = true;
            gui.table_scroll_y = 0.0;
            gui.bump_revision();
        }
        GuiAction::AckTablePendingScrollTop => {
            gui.table_pending_scroll_top = false;
            gui.table_scroll_y = 0.0;
        }
        GuiAction::ToggleBottomDock => {
            gui.bottom_dock_open = !gui.bottom_dock_open;
            if !gui.bottom_dock_open
                && let Some(sid) = gui.logs.active_stream_id.take()
            {
                gui.logs.follow = false;
                cmds.push((
                    TaskSlot::Mutation,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::StopLogStream { stream_id: sid },
                ));
            }
            gui.bump_revision();
        }
        GuiAction::SetBottomDockTab(tab) => {
            gui.bottom_dock_open = true;
            gui.bottom_dock_tab = tab;
            gui.bump_revision();
        }
        GuiAction::ResizeBottomDock(height) => {
            let clamped = height.clamp(160.0, 1200.0);
            gui.bottom_dock_height = clamped;
            gui.bottom_dock_restore_height = clamped;
            gui.bottom_dock_maximized = false;
            gui.bump_revision();
        }
        GuiAction::StartLogsForKey { key, previous } => {
            start_log_stream_for_key(gui, key, None, previous, &mut cmds);
        }
        GuiAction::ToggleLogFollow => {
            // T4-25: Decouple autoscroll lock (`follow`) from `StopLogStream` so un-following
            // merely pauses auto-scroll without killing the live stream!
            gui.logs.follow = !gui.logs.follow;
            gui.bump_revision();
        }
        GuiAction::ToggleLogPrevious => {
            gui.logs.previous = !gui.logs.previous;
            if let Some(key) = gui.logs.last_stream_key.clone() {
                let selected_container = gui.logs.selected_container.clone();
                let prev = gui.logs.previous;
                start_log_stream_for_key(gui, key, selected_container, prev, &mut cmds);
            } else {
                gui.bump_revision();
            }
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
        GuiAction::CycleLogSearchMode => {
            gui.logs.search_mode = gui.logs.search_mode.next();
            gui.bump_revision();
        }
        GuiAction::SetLogSeverityFilter(sev) => {
            gui.logs.severity_filter = sev;
            gui.bump_revision();
        }
        GuiAction::ExportLogs => {
            // T4-25: Apply active search/exclude/severity/time-cursor filter across all 5,000 lines.
            let filtered = gui.filtered_log_lines();
            let line_count = filtered.len();
            let mut body = String::new();
            for line in filtered {
                if gui.logs.timestamps
                    && let Some(ts) = &line.timestamp_rfc3339
                {
                    body.push_str(ts);
                    body.push(' ');
                }
                body.push_str(&format!(
                    "[{}/{}] {}\n",
                    line.pod_name, line.container_name, line.plain_text
                ));
            }
            let safe_target = gui.logs.target_label.replace(['/', ':', ' '], "_");
            let fname = format!(
                "logs-{}-{}.log",
                if safe_target.is_empty() {
                    "stream"
                } else {
                    safe_target.as_str()
                },
                now_epoch_ms()
            );
            gui.logs.exported_hint = Some(format!("Exported {line_count} filtered lines"));
            perform_atomic_export(
                gui,
                "Logs Export",
                &fname,
                body.as_bytes(),
                os_io.as_deref_mut(),
            );
        }
        GuiAction::OpenTerminalForPod { key } => {
            if let Some(reason) =
                gui.action_gate_reason(Some(&key.cluster_id), RbacPerm::ExecPods, true)
            {
                gui.push_toast(GuiToastLevel::Warn, "SafetyGuard / RBAC", reason);
            } else {
                let ns = key
                    .namespace
                    .clone()
                    .unwrap_or_else(|| "default".to_owned());
                let rec = gui.find_record(&key);
                let inspector_json = (gui.inspector.key.as_ref() == Some(&key))
                    .then_some(gui.inspector.raw_json.as_ref())
                    .flatten();
                let containers = extract_pod_containers(rec, inspector_json);
                let container = gui
                    .terminal
                    .selected_container
                    .clone()
                    .filter(|c| containers.is_empty() || containers.contains(c))
                    .or_else(|| containers.first().cloned())
                    .unwrap_or_else(|| "main".to_owned());
                gui.terminal.pod_containers = containers;
                gui.terminal.selected_container = Some(container.clone());
                gui.terminal.active_pod_key = Some(key.clone());

                // T4-28: Honor "auto" default shell mode (empty vec lets exec auto-probe bash -> sh -> ash).
                let shell_cmd = match gui.terminal.selected_shell.as_str() {
                    "" | "auto" => Vec::new(),
                    "bash" => vec!["/bin/bash".to_owned()],
                    "ash" => vec!["/bin/ash".to_owned()],
                    "sh" => vec!["/bin/sh".to_owned()],
                    other => vec![other.to_owned()],
                };
                let session_id = TerminalSessionId::new(format!(
                    "exec:{}:{}:{}",
                    key.cluster_id, key.name, container
                ));
                gui.terminal.register_tab(
                    session_id.clone(),
                    format!("exec {ns}/{}/{container}", key.name),
                    "exec".to_owned(),
                    Some(key.cluster_id.clone()),
                    Some(ns.clone()),
                );
                gui.terminal.active_session_id = Some(session_id.clone());
                gui.terminal.target_label = format!("exec {ns}/{}/{container}", key.name);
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
                            container,
                            command: shell_cmd,
                        },
                        size: TerminalSize {
                            cols: gui.terminal.cols,
                            rows: gui.terminal.rows,
                        },
                    },
                ));
            }
        }
        GuiAction::OpenLocalShell => {
            // T4-28: Multi-tab local shells using monotonic `local:{cid}:{seq}` session IDs.
            if let Some(cid) = gui.active_cluster.clone() {
                let seq = gui.next_local_shell_seq;
                gui.next_local_shell_seq = gui.next_local_shell_seq.saturating_add(1).max(1);
                let session_id = TerminalSessionId::new(format!("local:{cid}:{seq}"));
                let ns = gui.selected_single_namespace();
                gui.terminal.register_tab(
                    session_id.clone(),
                    format!("shell #{seq} ({cid})"),
                    "local".to_owned(),
                    Some(cid.clone()),
                    ns.clone(),
                );
                gui.terminal.active_session_id = Some(session_id.clone());
                gui.terminal.target_label = format!("shell #{seq} ({cid})");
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
                            namespace: ns,
                            shell: None,
                        },
                        size: TerminalSize {
                            cols: gui.terminal.cols,
                            rows: gui.terminal.rows,
                        },
                    },
                ));
            }
        }
        GuiAction::OpenNodeDebugShell { node_name } => {
            if let Some(cid) = gui.active_cluster.clone() {
                let gate_reason = gui
                    .action_gate_reason(Some(&cid), RbacPerm::MutateWorkloads, true)
                    .or_else(|| gui.action_gate_reason(Some(&cid), RbacPerm::ExecPods, true));
                // T4-28: Honor `debug_image_edit` with safe fallback to `nicolaka/netshoot:latest`.
                let custom_img = gui.widgets.debug_image_edit.text.trim();
                let image = if custom_img.is_empty() {
                    "nicolaka/netshoot:latest".to_owned()
                } else {
                    custom_img.to_owned()
                };
                if let Some(reason) = gate_reason {
                    gui.push_toast(GuiToastLevel::Warn, "SafetyGuard / RBAC", reason);
                } else if let Ok(Some(cmd)) =
                    gui.request_mutation(ConfirmActionKind::OpenNodeDebugShell {
                        cluster_id: cid.clone(),
                        node_name: node_name.clone(),
                        image,
                    })
                    && let CoreCommand::OpenTerminal { ref session_id, .. } = cmd
                {
                    gui.terminal.register_tab(
                        session_id.clone(),
                        format!("node-debug ({node_name})"),
                        "node".to_owned(),
                        Some(cid),
                        None,
                    );
                    gui.terminal.active_session_id = Some(session_id.clone());
                    gui.terminal.target_label = format!("node-debug ({node_name})");
                    gui.bottom_dock_open = true;
                    gui.bottom_dock_tab = BottomDockTab::Terminal;
                    gui.bump_revision();
                    cmds.push((
                        TaskSlot::Terminal(session_id.clone()),
                        SpawnPolicy::ReplacePrevious,
                        cmd,
                    ));
                }
            }
        }
        GuiAction::SelectTerminalTab(session_id) => {
            gui.terminal.active_session_id = Some(session_id.clone());
            gui.terminal.snapshot = gui.terminal.snapshots_by_session.get(&session_id).cloned();
            if let Some(meta) = gui
                .terminal
                .sessions
                .iter()
                .find(|s| s.session_id == session_id)
            {
                gui.terminal.target_label = meta.title.clone();
                gui.terminal.closed_reason = meta.closed_reason.clone();
            } else {
                gui.terminal.closed_reason = None;
            }
            gui.bump_revision();
        }
        GuiAction::SendTerminalCommand(line) => {
            if let Some(session_id) = gui.terminal.active_session_id.clone()
                && !gui.terminal.is_session_closed(&session_id)
            {
                let mut bytes = line.into_bytes();
                bytes.push(b'\r');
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
        GuiAction::SendTerminalControl(byte) => {
            if let Some(session_id) = gui.terminal.active_session_id.clone()
                && !gui.terminal.is_session_closed(&session_id)
            {
                cmds.push((
                    TaskSlot::Mutation,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::TerminalInput {
                        session_id,
                        data: vec![byte],
                    },
                ));
            }
        }
        GuiAction::ClearTerminalView => {
            if let Some(snap) = &mut gui.terminal.snapshot {
                let snap = std::sync::Arc::make_mut(snap);
                for cell in &mut snap.cells {
                    cell.ch = ' ';
                }
                snap.cursor.row = 0;
                snap.cursor.col = 0;
            }
            if let Some(session_id) = gui.terminal.active_session_id.clone() {
                if let Some(snap) = gui.terminal.snapshot.as_ref() {
                    gui.terminal
                        .snapshots_by_session
                        .insert(session_id.clone(), std::sync::Arc::clone(snap));
                } else if let Some(snap) = gui.terminal.snapshots_by_session.get_mut(&session_id) {
                    let snap = std::sync::Arc::make_mut(snap);
                    for cell in &mut snap.cells {
                        cell.ch = ' ';
                    }
                    snap.cursor.row = 0;
                    snap.cursor.col = 0;
                }
                if !gui.terminal.is_session_closed(&session_id) {
                    cmds.push((
                        TaskSlot::Mutation,
                        SpawnPolicy::AlwaysRun,
                        CoreCommand::TerminalInput {
                            session_id,
                            data: vec![0x0c],
                        },
                    ));
                }
            }
            gui.bump_revision();
        }
        GuiAction::StartPortForwardForKey(key) => {
            if let Some(reason) =
                gui.action_gate_reason(Some(&key.cluster_id), RbacPerm::PortForward, false)
            {
                gui.push_toast(GuiToastLevel::Warn, "RBAC", reason);
            } else {
                let ns = key
                    .namespace
                    .clone()
                    .unwrap_or_else(|| "default".to_owned());
                gui.bottom_dock_open = true;
                gui.bottom_dock_tab = BottomDockTab::PortForwards;
                match resolve_port_forward_target(gui, &key) {
                    Ok((target, port_hint)) => {
                        let id = PortForwardId::new(format!(
                            "pf:{}:{ns}:{}:{port_hint}",
                            key.cluster_id, key.name
                        ));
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
                                friendly_alias: None,
                                auto_reconnect: true,
                                allow_non_loopback: false,
                            }),
                        ));
                    }
                    Err(hint) => {
                        gui.pf_draft_is_service = key.kind.kind != "Pod";
                        gui.widgets.pf_target_edit =
                            rune::TextEdit::new(format!("{ns}/{}", key.name));
                        gui.widgets.pf_remote_port_edit = rune::TextEdit::new("0");
                        gui.push_toast(GuiToastLevel::Warn, "Port-Forward", hint);
                        gui.bump_revision();
                    }
                }
            }
        }
        GuiAction::StartQuickPortForward => {
            if let Some(cid) = gui.active_cluster.clone() {
                if let Some(reason) =
                    gui.action_gate_reason(Some(&cid), RbacPerm::PortForward, false)
                {
                    gui.push_toast(GuiToastLevel::Warn, "RBAC", reason);
                } else {
                    let raw_target = gui.widgets.pf_target_edit.text.trim().to_owned();
                    if raw_target.is_empty() {
                        gui.push_toast(
                            GuiToastLevel::Warn,
                            "Port-Forward",
                            "Enter a Pod or Service name (e.g. default/api-gateway)",
                        );
                    } else {
                        let (ns, name) = if let Some((n, rest)) = raw_target.split_once('/') {
                            (n.to_owned(), rest.to_owned())
                        } else {
                            (
                                gui.selected_single_namespace()
                                    .unwrap_or_else(|| "default".to_owned()),
                                raw_target,
                            )
                        };
                        let remote_port = gui
                            .widgets
                            .pf_remote_port_edit
                            .text
                            .trim()
                            .parse::<u16>()
                            .unwrap_or(0);
                        let local_port = gui
                            .widgets
                            .pf_local_port_edit
                            .text
                            .trim()
                            .parse::<u16>()
                            .unwrap_or(0);
                        let id = PortForwardId::new(format!("pf:{cid}:{ns}:{name}:{remote_port}"));
                        let target = if gui.pf_draft_is_service {
                            PortForwardTarget::Service {
                                name,
                                service_port: remote_port,
                            }
                        } else {
                            PortForwardTarget::Pod { name, remote_port }
                        };
                        gui.widgets.pf_target_edit = rune::TextEdit::new("");
                        cmds.push((
                            TaskSlot::PortForward(id.clone()),
                            SpawnPolicy::ReplacePrevious,
                            CoreCommand::StartPortForward(PortForwardSpec {
                                id,
                                cluster_id: cid,
                                namespace: ns,
                                target,
                                local_host: "127.0.0.1".to_owned(),
                                local_port,
                                friendly_alias: None,
                                auto_reconnect: true,
                                allow_non_loopback: false,
                            }),
                        ));
                    }
                }
            }
        }
        GuiAction::TogglePfTargetKind => {
            gui.pf_draft_is_service = !gui.pf_draft_is_service;
            gui.bump_revision();
        }
        GuiAction::StopPortForward(id) => {
            cmds.push((
                TaskSlot::PortForward(id.clone()),
                SpawnPolicy::ReplacePrevious,
                CoreCommand::StopPortForward { id },
            ));
        }
        GuiAction::CopyPortForwardUrl(url) => {
            perform_clipboard_copy(gui, "Port-Forward URL", &url, false, os_io.as_deref_mut());
        }
        GuiAction::SetTopologyLayout(layout) => {
            gui.topology_layout = layout;
            gui.bump_revision();
            if let Some(cid) = gui.active_cluster.clone() {
                let hidden_kinds = if gui.topology_kind_bridging {
                    vec!["ReplicaSet".to_owned()]
                } else {
                    Vec::new()
                };
                cmds.push((
                    TaskSlot::TopologyBuild,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::BuildTopology {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                        layout,
                        hidden_kinds,
                        ego_center: gui.topology_ego_center.clone(),
                        ego_hops: gui.topology_ego_hops,
                    },
                ));
            }
        }
        GuiAction::ToggleTopologyKindBridging => {
            gui.topology_kind_bridging = !gui.topology_kind_bridging;
            gui.bump_revision();
            if let Some(cid) = gui.active_cluster.clone() {
                let hidden_kinds = if gui.topology_kind_bridging {
                    vec!["ReplicaSet".to_owned()]
                } else {
                    Vec::new()
                };
                cmds.push((
                    TaskSlot::TopologyBuild,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::BuildTopology {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                        layout: gui.topology_layout,
                        hidden_kinds,
                        ego_center: gui.topology_ego_center.clone(),
                        ego_hops: gui.topology_ego_hops,
                    },
                ));
            }
        }
        GuiAction::SetTopologyEgoHops(hops) => {
            gui.topology_ego_hops = hops.min(2);
            if hops == 0 {
                gui.topology_ego_center = None;
            } else if gui.topology_ego_center.is_none() {
                gui.topology_ego_center = gui
                    .active_cluster_state()
                    .and_then(|c| c.topology.as_ref())
                    .and_then(|g| g.nodes.first().map(|n| n.key.clone()));
            }
            gui.bump_revision();
            if let Some(cid) = gui.active_cluster.clone() {
                let hidden_kinds = if gui.topology_kind_bridging {
                    vec!["ReplicaSet".to_owned()]
                } else {
                    Vec::new()
                };
                cmds.push((
                    TaskSlot::TopologyBuild,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::BuildTopology {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                        layout: gui.topology_layout,
                        hidden_kinds,
                        ego_center: gui.topology_ego_center.clone(),
                        ego_hops: gui.topology_ego_hops,
                    },
                ));
            }
        }
        GuiAction::SelectTopologyEgoCenter(key) => {
            gui.topology_ego_center = key;
            if gui.topology_ego_center.is_some() && gui.topology_ego_hops == 0 {
                gui.topology_ego_hops = 1;
            }
            gui.bump_revision();
            if let Some(cid) = gui.active_cluster.clone() {
                let hidden_kinds = if gui.topology_kind_bridging {
                    vec!["ReplicaSet".to_owned()]
                } else {
                    Vec::new()
                };
                cmds.push((
                    TaskSlot::TopologyBuild,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::BuildTopology {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                        layout: gui.topology_layout,
                        hidden_kinds,
                        ego_center: gui.topology_ego_center.clone(),
                        ego_hops: gui.topology_ego_hops,
                    },
                ));
            }
        }
        GuiAction::ToggleTopologyBlastRadius => {
            // T4-33: Compute upstream+downstream blast radius & anchor ego_center when enabled.
            gui.topology_blast_radius = !gui.topology_blast_radius;
            if gui.topology_blast_radius
                && gui.topology_selected_node_id.is_none()
                && let Some(first_id) = gui
                    .active_cluster_state()
                    .and_then(|cs| cs.topology.as_ref())
                    .and_then(|g| g.nodes.first())
                    .map(|n| n.id.clone())
            {
                gui.topology_selected_node_id = Some(first_id);
            }
            if gui.topology_blast_radius
                && let Some(sel_id) = gui.topology_selected_node_id.as_deref()
                && let Some(node_key) = gui
                    .active_cluster_state()
                    .and_then(|cs| cs.topology.as_ref())
                    .and_then(|g| g.nodes.iter().find(|n| n.id == sel_id))
                    .map(|n| n.key.clone())
            {
                gui.topology_ego_center = Some(node_key);
            }
            gui.recompute_topology_blast_radius();
            gui.bump_revision();
        }
        GuiAction::ToggleXRayNode(id) => {
            if !gui.xray_collapsed.remove(&id) {
                gui.xray_collapsed.insert(id);
                while gui.xray_collapsed.len() > crate::state::MAX_COLLAPSED_UI_IDS {
                    let _ = gui.xray_collapsed.pop_first();
                }
            }
            gui.bump_revision();
        }
        GuiAction::SetXRayAllExpanded(expanded) => {
            if expanded {
                gui.xray_collapsed.clear();
            } else if let Some(cs) = gui.active_cluster_state() {
                fn collect_ids(
                    nodes: &[clustivo_types::XRayTreeNode],
                    out: &mut std::collections::BTreeSet<String>,
                ) {
                    for n in nodes {
                        if !n.children.is_empty() {
                            out.insert(n.id.clone());
                            collect_ids(&n.children, out);
                        }
                    }
                }
                let mut ids = std::collections::BTreeSet::new();
                collect_ids(&cs.xray_roots, &mut ids);
                gui.xray_collapsed = ids;
            }
            gui.bump_revision();
        }
        GuiAction::SetHelmSubTab(tab) => {
            gui.helm_sub_tab = tab;
            if tab == crate::state::HelmSubTab::Catalog && gui.helm_repos.is_empty() {
                cmds.push((
                    TaskSlot::HelmCatalog,
                    SpawnPolicy::IgnoreIfRunning,
                    CoreCommand::HelmListRepos,
                ));
            } else if tab == crate::state::HelmSubTab::FleetMatrix
                && gui.gitops_fleet_matrix.is_none()
            {
                let cids = gui.cluster_order.clone();
                if !cids.is_empty() {
                    cmds.push((
                        TaskSlot::GitOpsFleet,
                        SpawnPolicy::ReplacePrevious,
                        CoreCommand::BuildGitOpsFleetMatrix { cluster_ids: cids },
                    ));
                }
            }
            gui.bump_revision();
        }
        GuiAction::SetHelmDetailTab(tab) => {
            gui.helm_detail_tab = tab;
            gui.bump_revision();
        }
        GuiAction::SetHelmDiffTarget(target) => {
            gui.helm_diff_target = target;
            if let Some(diff) = gui.active_cluster_state().and_then(|c| c.helm_diff.clone()) {
                let (left, right) = match target {
                    crate::state::HelmDiffTarget::Manifest => {
                        crate::state::helm_diff_lines_to_texts(&diff.manifest_diff)
                    }
                    crate::state::HelmDiffTarget::Values => {
                        crate::state::helm_diff_lines_to_texts(&diff.values_diff)
                    }
                };
                gui.helm_diff_left = left.clone();
                gui.helm_diff_right = right.clone();
                let label = format!(
                    "{} ({}: rev {} -> {})",
                    diff.release_name,
                    match target {
                        crate::state::HelmDiffTarget::Manifest => "manifest",
                        crate::state::HelmDiffTarget::Values => "values",
                    },
                    diff.from_revision,
                    diff.to_revision
                );
                gui.set_helm_diff_cached(label, &left, &right);
            }
            gui.bump_revision();
        }
        GuiAction::SelectHelmRelease {
            namespace,
            name,
            revision,
        } => {
            gui.helm_selected_release = Some((namespace.clone(), name.clone()));
            gui.helm_to_rev = revision;
            gui.helm_from_rev = revision.saturating_sub(1).max(1);
            gui.bump_revision();
            if let Some(cid) = gui.active_cluster.clone()
                && gui.is_cluster_connected(&cid)
            {
                cmds.push((
                    TaskSlot::HelmInspect,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::InspectHelmRelease {
                        cluster_id: cid.clone(),
                        namespace: namespace.clone(),
                        name: name.clone(),
                        revision,
                    },
                ));
                if revision > 1 {
                    cmds.push((
                        TaskSlot::HelmInspect,
                        SpawnPolicy::AlwaysRun,
                        CoreCommand::DiffHelmRevisions {
                            cluster_id: cid,
                            namespace,
                            name,
                            from_rev: revision - 1,
                            to_rev: revision,
                        },
                    ));
                }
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
        GuiAction::SetSanitizerSeverityFilter(sev) => {
            gui.sanitizer_severity_filter = sev;
            gui.bump_revision();
        }
        GuiAction::SetCapacityLevelFilter(level) => {
            gui.capacity_level_filter = level;
            gui.bump_revision();
        }
        GuiAction::SetRbacWhoCanQuery(q) => {
            gui.rbac_who_can_query = q;
            gui.bump_revision();
        }
        GuiAction::ToggleRbacWildcardsOnly => {
            gui.rbac_wildcards_only = !gui.rbac_wildcards_only;
            gui.bump_revision();
        }
        GuiAction::SelectRbacSubject(subj) => {
            gui.rbac_selected_subject = subj;
            gui.bump_revision();
        }
        GuiAction::SelectReachabilityCell(cell) => {
            gui.reachability_selected_cell = cell;
            gui.bump_revision();
        }
        GuiAction::SetTimelineKindFilter(kind) => {
            gui.timeline_kind_filter = kind;
            gui.bump_revision();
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
                gui.pending_capacity_clusters = Some(ids.clone());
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
            gui.palette_history.reset_cursor();
            gui.widgets.palette_edit = rune::TextEdit::new(gui.palette_query.clone());
            tx.focus("command-palette-input", true);
            gui.bump_revision();
        }
        GuiAction::ClosePalette => {
            gui.palette_mode = None;
            gui.palette_query.clear();
            gui.palette_history.reset_cursor();
            tx.blur();
            gui.bump_revision();
            gui.maybe_flush_pending_update_modal();
        }
        GuiAction::SetPaletteQuery(q) => {
            gui.palette_query = q;
            gui.palette_selected_idx = 0;
            gui.palette_history.reset_cursor();
            gui.bump_revision();
        }
        GuiAction::MovePaletteSelection(delta) => {
            // U-10: In k9s `:` mode, Up/Down cycles `:command` history when at empty `:` prompt
            // or already stepping through history.
            let trimmed_q = gui.palette_query.trim();
            let at_empty_k9s = gui.palette_mode == Some(PaletteMode::K9sCommand)
                && (trimmed_q.is_empty() || trimmed_q == ":");
            let browsing_history = gui.palette_mode == Some(PaletteMode::K9sCommand)
                && gui.palette_history.history_cursor.is_some();
            if (at_empty_k9s && delta < 0 && !gui.palette_history.k9s_history.is_empty())
                || browsing_history
            {
                let next_text = if delta < 0 {
                    gui.palette_history
                        .step_history_up()
                        .map(ToOwned::to_owned)
                        .unwrap_or_else(|| ":".to_owned())
                } else {
                    gui.palette_history
                        .step_history_down()
                        .map(ToOwned::to_owned)
                        .unwrap_or_else(|| ":".to_owned())
                };
                gui.palette_query = next_text.clone();
                gui.widgets.palette_edit = rune::TextEdit::new(next_text);
                gui.palette_selected_idx = 0;
                gui.bump_revision();
            } else {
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
        }
        GuiAction::ExecutePaletteSelected => {
            let query = gui.palette_query.trim().to_owned();
            if gui.palette_mode == Some(PaletteMode::K9sCommand) || query.starts_with(':') {
                match gui.execute_k9s_command(&query) {
                    Ok(follow_ups) => {
                        for c in follow_ups {
                            let (slot, policy) = slot_and_policy_for_k9s_command(&c);
                            cmds.push((slot, policy, c));
                        }
                    }
                    Err(err) => {
                        gui.push_toast(GuiToastLevel::Warn, "Command Mode", err);
                    }
                }
            } else {
                let items = gui.palette_items();
                if let Some(item) = items.get(gui.palette_selected_idx).cloned() {
                    gui.palette_history.record_palette_id(&item.id);
                    gui.palette_mode = None;
                    gui.palette_query.clear();
                    gui.palette_history.reset_cursor();
                    let nested =
                        apply_action_local_inner(gui, tx, item.action, os_io.as_deref_mut());
                    cmds.extend(nested);
                }
            }
            gui.maybe_flush_pending_update_modal();
        }
        GuiAction::ExecuteK9sCommand(raw) => match gui.execute_k9s_command(&raw) {
            Ok(follow_ups) => {
                for c in follow_ups {
                    let (slot, policy) = slot_and_policy_for_k9s_command(&c);
                    cmds.push((slot, policy, c));
                }
            }
            Err(err) => {
                gui.push_toast(GuiToastLevel::Warn, "Command Mode", err);
            }
        },
        GuiAction::ToggleShortcutsHelp => {
            gui.shortcuts_help_open = !gui.shortcuts_help_open;
            gui.bump_revision();
            if !gui.shortcuts_help_open {
                gui.maybe_flush_pending_update_modal();
            }
        }
        GuiAction::DismissToast(id) => {
            gui.dismiss_toast(id);
        }
        GuiAction::ToggleSidebar => {
            if gui.sidebar_icon_rail {
                gui.sidebar_icon_rail = false;
                gui.sidebar_flyout_group = None;
                gui.sidebar_collapsed = false;
                gui.widgets.sidebar_pane.set_open(true);
            } else {
                gui.sidebar_collapsed = !gui.sidebar_collapsed;
                gui.widgets.sidebar_pane.toggle();
            }
            gui.bump_revision();
            enqueue_save_workspace_state(gui, &mut cmds);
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
            gui.settings_dirty = false;
            let msg = if gui.config.global_read_only {
                "Global Read-Only lock enabled"
            } else {
                "Global Read-Only lock disabled"
            };
            gui.push_toast(GuiToastLevel::Info, "SafetyGuard", msg);
            cmds.push((
                TaskSlot::Mutation,
                SpawnPolicy::AlwaysRun,
                CoreCommand::SaveConfig(Box::new(gui.config.clone())),
            ));
        }
        GuiAction::ToggleClusterReadOnly(cid) => {
            let entry = gui.config.cluster_override_or_inferred_mut(&cid);
            entry.read_only = !entry.read_only;
            let locked = entry.read_only;
            if let Some(cs) = gui.clusters.get_mut(&cid) {
                cs.entry.read_only = locked;
            }
            gui.settings_dirty = false;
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
            cmds.push((
                TaskSlot::Mutation,
                SpawnPolicy::AlwaysRun,
                CoreCommand::SaveConfig(Box::new(gui.config.clone())),
            ));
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
                CoreCommand::SaveConfig(Box::new(gui.config.clone())),
            ));
        }

        // Shell Upgrades: Icon Rail, CRD Domain Tree, Persona, NS Picker, Tabs, Split Pane, Hotbar
        GuiAction::ToggleSidebarIconRail => {
            gui.sidebar_icon_rail = !gui.sidebar_icon_rail;
            if gui.sidebar_icon_rail {
                gui.sidebar_collapsed = false;
            } else {
                gui.widgets.sidebar_pane.set_open(true);
            }
            gui.sidebar_flyout_group = None;
            gui.bump_revision();
            enqueue_save_workspace_state(gui, &mut cmds);
        }
        GuiAction::SetSidebarFlyout(group) => {
            if gui.sidebar_flyout_group == group {
                gui.sidebar_flyout_group = None;
            } else {
                gui.sidebar_flyout_group = group;
            }
            gui.bump_revision();
        }
        GuiAction::ToggleCrdsSection => {
            gui.crds_section_expanded = !gui.crds_section_expanded;
            gui.bump_revision();
        }
        GuiAction::ToggleCrdDomain(domain) => {
            if !gui.expanded_crd_domains.remove(&domain) {
                gui.crds_section_expanded = true;
                gui.expanded_crd_domains.insert(domain);
            }
            gui.bump_revision();
        }
        GuiAction::SetCrdSearchQuery(query) => {
            gui.crd_search_query = query.clone();
            gui.sidebar_filter_query = query.clone();
            if gui.widgets.crd_search_edit.text != query {
                gui.widgets.crd_search_edit = rune::TextEdit::new(query.clone());
            }
            if gui.widgets.sidebar_filter_edit.text != query {
                gui.widgets.sidebar_filter_edit = rune::TextEdit::new(query);
            }
            gui.bump_revision();
        }
        GuiAction::SetSidebarPersona(persona) => {
            gui.config.persona = persona;
            gui.sidebar_domain_overrides.clear();
            gui.settings_dirty = true;
            gui.bump_revision();
            cmds.push((
                TaskSlot::Mutation,
                SpawnPolicy::AlwaysRun,
                CoreCommand::SaveConfig(Box::new(gui.config.clone())),
            ));
        }
        GuiAction::ToggleNamespacePicker => {
            gui.ns_picker_open = !gui.ns_picker_open;
            if gui.ns_picker_open {
                gui.quick_prefs_open = false;
                gui.ns_picker_filter.clear();
                gui.widgets.ns_picker_edit = rune::TextEdit::new("");
                tx.focus("ns-picker-search-input", true);
            }
            gui.bump_revision();
        }
        GuiAction::ToggleQuickPrefs => {
            gui.quick_prefs_open = !gui.quick_prefs_open;
            if gui.quick_prefs_open {
                gui.ns_picker_open = false;
                gui.hotbar_menu_cluster = None;
            }
            gui.bump_revision();
        }
        GuiAction::CloseQuickPrefs => {
            if gui.quick_prefs_open {
                gui.quick_prefs_open = false;
                gui.bump_revision();
            }
        }
        GuiAction::SetNamespacePickerFilter(q) => {
            gui.ns_picker_filter = q;
            gui.bump_revision();
        }
        GuiAction::NewWorkspaceTab => {
            gui.open_new_workspace_tab();
            enqueue_save_workspace_state(gui, &mut cmds);
        }
        GuiAction::SelectWorkspaceTab(id) => {
            gui.select_workspace_tab(&id);
            enqueue_view_refresh(gui, &mut cmds);
            enqueue_save_workspace_state(gui, &mut cmds);
        }
        GuiAction::CloseWorkspaceTab(id) => {
            gui.close_workspace_tab(&id);
            enqueue_save_workspace_state(gui, &mut cmds);
        }
        GuiAction::ToggleSplitPane => {
            gui.split_pane_open = !gui.split_pane_open;
            gui.bump_revision();
        }
        GuiAction::SetSplitSecondaryView(view) => {
            gui.split_secondary_view = view;
            gui.split_pane_open = true;
            gui.bump_revision();
        }
        GuiAction::ToggleHotbarMenu(cid) => {
            if gui.hotbar_menu_cluster == cid {
                gui.hotbar_menu_cluster = None;
            } else {
                gui.hotbar_menu_cluster = cid;
            }
            gui.bump_revision();
        }
        GuiAction::TogglePinHotbar(cid) => {
            if let Some(pos) = gui
                .config
                .hotbar_cluster_ids
                .iter()
                .position(|id| id == &cid)
            {
                gui.config.hotbar_cluster_ids.remove(pos);
            } else {
                gui.config.hotbar_cluster_ids.push(cid);
            }
            gui.hotbar_menu_cluster = None;
            gui.settings_dirty = true;
            gui.bump_revision();
            cmds.push((
                TaskSlot::Mutation,
                SpawnPolicy::AlwaysRun,
                CoreCommand::SaveConfig(Box::new(gui.config.clone())),
            ));
        }
        GuiAction::ToggleTrayEnabled => {
            gui.config.tray_enabled = !gui.config.tray_enabled;
            gui.settings_dirty = false;
            gui.bump_revision();
            cmds.push((
                TaskSlot::Mutation,
                SpawnPolicy::AlwaysRun,
                CoreCommand::SaveConfig(Box::new(gui.config.clone())),
            ));
        }

        // Real OS Clipboard, Browser & Atomic File Export
        GuiAction::CopyText {
            label,
            text,
            sensitive,
        } => {
            perform_clipboard_copy(gui, &label, &text, sensitive, os_io.as_deref_mut());
        }
        GuiAction::OpenExternalUrl(url) | GuiAction::OpenPortForwardBrowser(url) => {
            perform_open_url(gui, &url, os_io.as_deref_mut());
        }
        GuiAction::SaveYamlToFile => {
            let content = if gui.inspector.yaml_editing {
                gui.widgets.yaml_editor_edit.text.clone()
            } else {
                gui.inspector.yaml.clone()
            };
            if content.trim().is_empty() {
                gui.push_toast(GuiToastLevel::Warn, "Save YAML", "No YAML manifest loaded");
            } else {
                let formatted = gui.format_inspector_yaml_for_export(&content);
                let suffix = if gui.inspector.export_neat_yaml {
                    ".neat.yaml"
                } else {
                    ".yaml"
                };
                let name = gui
                    .inspector
                    .key
                    .as_ref()
                    .map(|k| format!("{}-{}{suffix}", k.kind.kind.to_ascii_lowercase(), k.name))
                    .unwrap_or_else(|| format!("manifest{suffix}"));
                let source = if gui.inspector.export_neat_yaml {
                    "Export Neat YAML"
                } else {
                    "Save YAML"
                };
                perform_atomic_export(
                    gui,
                    source,
                    &name,
                    formatted.as_bytes(),
                    os_io.as_deref_mut(),
                );
            }
        }
        GuiAction::CopyRawLogs => {
            // T4-25: Copy only lines matching active search/exclude/severity/time-cursor filter.
            let raw: String = gui
                .filtered_log_lines()
                .into_iter()
                .map(|l| l.plain_text.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            perform_clipboard_copy(gui, "Filtered Log Lines", &raw, false, os_io.as_deref_mut());
        }
        GuiAction::ExportCapacity { json } => {
            if json {
                let bytes = serde_json::to_vec_pretty(&gui.capacity_rows).unwrap_or_default();
                perform_atomic_export(
                    gui,
                    "Capacity Export",
                    &format!("capacity-{}.json", now_epoch_ms()),
                    &bytes,
                    os_io.as_deref_mut(),
                );
            } else {
                // T4-45: RFC 4180 CSV with formula neutralization & empty cells for `None` metrics.
                let mut csv = String::from(
                    "label,level,cpu_req_m,cpu_lim_m,cpu_use_m,cpu_alloc_m,mem_req_b,mem_lim_b,mem_use_b,mem_alloc_b\n",
                );
                let opt_u64 = |v: Option<u64>| v.map(|n| n.to_string()).unwrap_or_default();
                for row in &gui.capacity_rows {
                    csv.push_str(&format!(
                        "{},{:?},{},{},{},{},{},{},{},{}\n",
                        csv_escape_cell(&row.name),
                        row.level,
                        row.cpu_request_m,
                        row.cpu_limit_m,
                        opt_u64(row.cpu_usage_m),
                        opt_u64(row.cpu_allocatable_m),
                        row.mem_request_bytes,
                        row.mem_limit_bytes,
                        opt_u64(row.mem_usage_bytes),
                        opt_u64(row.mem_allocatable_bytes)
                    ));
                }
                perform_atomic_export(
                    gui,
                    "Capacity Export",
                    &format!("capacity-{}.csv", now_epoch_ms()),
                    csv.as_bytes(),
                    os_io.as_deref_mut(),
                );
            }
        }
        GuiAction::ExportSanitizer { sarif } => {
            if let Some(cid) = gui.active_cluster.clone() {
                if sarif {
                    if let Some(sarif_json) = gui
                        .clusters
                        .get(&cid)
                        .and_then(|c| c.last_sarif_json.clone())
                    {
                        perform_atomic_export(
                            gui,
                            "SARIF Export",
                            &format!("sanitizer-{}.sarif", cid.0),
                            sarif_json.as_bytes(),
                            os_io.as_deref_mut(),
                        );
                    } else {
                        cmds.push((
                            TaskSlot::SanitizerScan,
                            SpawnPolicy::ReplacePrevious,
                            CoreCommand::ExportSarif {
                                cluster_id: cid,
                                pack_id: None,
                            },
                        ));
                    }
                } else if let Some(report) = gui
                    .clusters
                    .get(&cid)
                    .and_then(|c| c.sanitizer_report.as_ref())
                {
                    let bytes = serde_json::to_vec_pretty(report).unwrap_or_default();
                    perform_atomic_export(
                        gui,
                        "Sanitizer Export",
                        &format!("sanitizer-{}.json", cid.0),
                        &bytes,
                        os_io.as_deref_mut(),
                    );
                }
            }
        }
        GuiAction::ExportJsonPath { csv } => {
            if let Some(res) = gui.jsonpath_bar.result.clone() {
                if csv {
                    // T4-45: RFC 4180 CSV encoder with formula-injection neutralization.
                    let out = export_jsonpath_csv_safe(&res);
                    perform_atomic_export(
                        gui,
                        "JSONPath Export",
                        &format!("jsonpath-{}.csv", now_epoch_ms()),
                        out.as_bytes(),
                        os_io.as_deref_mut(),
                    );
                } else {
                    let bytes = serde_json::to_vec_pretty(&res).unwrap_or_default();
                    perform_atomic_export(
                        gui,
                        "JSONPath Export",
                        &format!("jsonpath-{}.json", now_epoch_ms()),
                        &bytes,
                        os_io.as_deref_mut(),
                    );
                }
            }
        }

        // Table Enhancements (Filter Autocomplete/Chips, Hover Cards, Custom Labels, :all, JSONPath)
        GuiAction::ToggleFilterSuggest => {
            gui.filter_suggest_open = !gui.filter_suggest_open;
            gui.bump_revision();
        }
        GuiAction::AppendFilterToken(token) => {
            let mut next = gui.filter_query.trim().to_owned();
            if !next.is_empty() {
                next.push(' ');
            }
            next.push_str(token.trim());
            gui.widgets.filter_edit = rune::TextEdit::new(next.clone());
            gui.set_filter_query(next);
            gui.filter_suggest_open = false;
            enqueue_save_workspace_state(gui, &mut cmds);
        }
        GuiAction::RemoveFilterChip(idx) => {
            let next = remove_filter_chip(&gui.filter_query, idx);
            gui.widgets.filter_edit = rune::TextEdit::new(next.clone());
            gui.set_filter_query(next);
            enqueue_save_workspace_state(gui, &mut cmds);
        }
        GuiAction::SetHoverWorkloadUid(uid) => {
            gui.hover_workload_uid = uid;
            gui.bump_revision();
        }
        GuiAction::SetHoverNodeUid(uid) => {
            gui.hover_node_uid = uid;
            gui.bump_revision();
        }
        GuiAction::AddCustomLabelColumn(label_key) => {
            let trimmed = label_key.trim().to_owned();
            if !trimmed.is_empty() {
                let gvk = gui.active_kind.canonical_key();
                let list = gui.config.custom_label_columns.entry(gvk).or_default();
                if !list.contains(&trimmed) {
                    list.push(trimmed);
                    gui.settings_dirty = true;
                }
                gui.widgets.custom_label_col_edit = rune::TextEdit::new("");
                gui.bump_revision();
                cmds.push((
                    TaskSlot::Mutation,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::SaveConfig(Box::new(gui.config.clone())),
                ));
            }
        }
        GuiAction::RemoveCustomLabelColumn(label_key) => {
            let gvk = gui.active_kind.canonical_key();
            if let Some(list) = gui.config.custom_label_columns.get_mut(&gvk) {
                list.retain(|k| k != &label_key);
                gui.settings_dirty = false;
                gui.bump_revision();
                cmds.push((
                    TaskSlot::Mutation,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::SaveConfig(Box::new(gui.config.clone())),
                ));
            }
        }
        GuiAction::ToggleSweepAllMode => {
            gui.sweep_all.active = !gui.sweep_all.active;
            gui.clear_table_selection();
            gui.table_pinned_top = true;
            gui.table_pending_scroll_top = true;
            gui.table_scroll_y = 0.0;
            gui.sync_active_tab();
            gui.bump_revision();
            if gui.sweep_all.active {
                let ids = gui.active_table_clusters();
                gui.pending_sweep_all_clusters = Some(ids.clone());
                cmds.push((
                    TaskSlot::SweepAll,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::SweepAllResources {
                        filter: SweepAllFilter {
                            cluster_ids: ids,
                            namespace: gui.selected_single_namespace(),
                            exclude_kinds: gui.sweep_all.exclude_kinds.clone(),
                            label_selector: None,
                            since_seconds: gui.sweep_all.since_seconds,
                        },
                    },
                ));
            }
        }
        GuiAction::SetSweepAllSince(secs) => {
            gui.sweep_all.since_seconds = secs;
            gui.bump_revision();
            if gui.sweep_all.active {
                let ids = gui.active_table_clusters();
                gui.pending_sweep_all_clusters = Some(ids.clone());
                cmds.push((
                    TaskSlot::SweepAll,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::SweepAllResources {
                        filter: SweepAllFilter {
                            cluster_ids: ids,
                            namespace: gui.selected_single_namespace(),
                            exclude_kinds: gui.sweep_all.exclude_kinds.clone(),
                            label_selector: None,
                            since_seconds: secs,
                        },
                    },
                ));
            }
        }
        GuiAction::ToggleSweepExcludeKind(kind_name) => {
            if let Some(pos) = gui
                .sweep_all
                .exclude_kinds
                .iter()
                .position(|k| k.eq_ignore_ascii_case(&kind_name))
            {
                gui.sweep_all.exclude_kinds.remove(pos);
            } else {
                gui.sweep_all.exclude_kinds.push(kind_name);
            }
            gui.bump_revision();
        }
        GuiAction::ToggleJsonPathBar => {
            gui.jsonpath_bar.open = !gui.jsonpath_bar.open;
            gui.bump_revision();
        }
        GuiAction::RunJsonPathQuery(expr) => {
            let trimmed = expr.trim().to_owned();
            gui.jsonpath_bar.expression = trimmed.clone();
            gui.jsonpath_bar.open = true;
            if let Some(cid) = gui.active_cluster.clone()
                && !trimmed.is_empty()
            {
                gui.pending_jsonpath_cluster = Some(cid.clone());
                cmds.push((
                    TaskSlot::JsonPathQuery,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::RunJsonPathQuery {
                        cluster_id: cid,
                        kind: gui.active_kind.clone(),
                        namespace: gui.selected_single_namespace(),
                        expression: trimmed,
                    },
                ));
            }
            gui.bump_revision();
        }

        // Inspector Enhancements (Ego Map, YAML Find, OpenAPI v3, 36 Templates, Secret Edit, TLS, Files, Diff, Drain, PVC, SA)
        GuiAction::SetInspectorEgoHops(hops) => {
            gui.inspector.ego_hops = hops.clamp(1, 2);
            gui.bump_revision();
            if let Some(key) = gui.inspector.key.clone() {
                gui.pending_ego_map_key = Some(key.clone());
                cmds.push((
                    TaskSlot::EgoMapBuild,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::BuildTopology {
                        cluster_id: key.cluster_id.clone(),
                        namespace: key.namespace.clone(),
                        layout: clustivo_types::TopologyLayoutKind::Architecture,
                        hidden_kinds: Vec::new(),
                        ego_center: Some(key),
                        ego_hops: gui.inspector.ego_hops,
                    },
                ));
            }
        }
        GuiAction::ToggleYamlFindBar => {
            gui.inspector.yaml_find_open = !gui.inspector.yaml_find_open;
            gui.bump_revision();
        }
        GuiAction::SetYamlFindQuery(q) => {
            gui.inspector.yaml_find_query = q;
            gui.bump_revision();
        }
        GuiAction::ToggleOpenApiDocs => {
            gui.inspector.openapi_open = !gui.inspector.openapi_open;
            gui.bump_revision();
            if gui.inspector.openapi_open {
                if let Some(key) = gui.inspector.key.clone() {
                    cmds.push((
                        TaskSlot::OpenApiFetch,
                        SpawnPolicy::ReplacePrevious,
                        CoreCommand::FetchOpenApiSchema {
                            cluster_id: key.cluster_id,
                            api_version: key.kind.api_version(),
                            kind: key.kind.kind,
                        },
                    ));
                } else if let Some(cid) = gui.active_cluster.clone() {
                    // BUG-P2-08: In Draft-Manifest mode (`key == None`), infer `apiVersion` and
                    // `kind` directly from `yaml_draft` / `yaml_editor_edit` instead of stalling.
                    let draft_src = if !gui.widgets.yaml_editor_edit.text.trim().is_empty() {
                        gui.widgets.yaml_editor_edit.text.as_str()
                    } else {
                        gui.inspector.yaml_draft.as_str()
                    };
                    let (api_version, kind) = parse_draft_yaml_gvk(draft_src);
                    cmds.push((
                        TaskSlot::OpenApiFetch,
                        SpawnPolicy::ReplacePrevious,
                        CoreCommand::FetchOpenApiSchema {
                            cluster_id: cid,
                            api_version,
                            kind,
                        },
                    ));
                }
            }
        }
        GuiAction::SetOpenApiSearch(q) => {
            gui.inspector.openapi_search = q;
            gui.bump_revision();
        }
        GuiAction::ToggleYamlTemplates => {
            gui.inspector.templates_open = !gui.inspector.templates_open;
            gui.bump_revision();
            // T4-22: Always dispatch `ListYamlTemplates` on open so cluster-aware dimming stays fresh.
            if gui.inspector.templates_open {
                cmds.push((
                    TaskSlot::TemplatesLoad,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::ListYamlTemplates {
                        cluster_id: gui.active_cluster.clone(),
                    },
                ));
            }
        }
        GuiAction::SetYamlTemplatesCategory(cat) => {
            gui.inspector.templates_category = cat;
            gui.bump_revision();
        }
        GuiAction::InsertYamlTemplate(yaml) => {
            let cid = gui
                .inspector
                .key
                .as_ref()
                .map(|k| &k.cluster_id)
                .or(gui.active_cluster.as_ref());
            if gui.is_read_only(cid) {
                gui.push_toast(
                    GuiToastLevel::Warn,
                    "SafetyGuard",
                    "YAML template insertion is disabled in Read-Only mode",
                );
            } else {
                if !gui.inspector.open {
                    reset_inspector_transient_fields(gui);
                }
                gui.inspector.open = true;
                gui.inspector.yaml_editing = true;
                gui.inspector.yaml_draft = yaml.clone();
                gui.widgets.yaml_editor_edit = rune::TextEdit::new(yaml);
                gui.inspector.templates_open = false;
                gui.inspector.tab = InspectorTab::Yaml;
                gui.widgets.inspector_pane.set_open(true);
                gui.push_toast(
                    GuiToastLevel::Info,
                    "YAML Template",
                    "Inserted template into YAML editor (click Dry-Run Diff before Apply)",
                );
            }
            gui.bump_revision();
        }
        GuiAction::ToggleSecretEditMode => {
            let cid = gui.inspector.key.as_ref().map(|k| &k.cluster_id);
            let gate_reason = gui
                .action_gate_reason(cid, RbacPerm::ReadSecrets, true)
                .or_else(|| gui.action_gate_reason(cid, RbacPerm::MutateWorkloads, true));
            if let Some(reason) = gate_reason {
                gui.push_toast(GuiToastLevel::Warn, "SafetyGuard / RBAC", reason);
            } else {
                gui.inspector.secret_edit_mode = !gui.inspector.secret_edit_mode;
                if gui.inspector.secret_edit_mode && gui.inspector.secret_rows.is_empty() {
                    let mut all_keys: std::collections::BTreeSet<String> =
                        gui.inspector.decoded_secrets.keys().cloned().collect();
                    all_keys.extend(gui.inspector.raw_secret_base64.keys().cloned());
                    gui.inspector.secret_rows = all_keys
                        .into_iter()
                        .map(|k| {
                            let is_binary = gui.inspector.binary_secret_keys.contains(&k);
                            let raw_b64 = gui
                                .inspector
                                .raw_secret_base64
                                .get(&k)
                                .cloned()
                                .unwrap_or_default();
                            let decoded = gui
                                .inspector
                                .decoded_secrets
                                .get(&k)
                                .cloned()
                                .unwrap_or_default();
                            let use_b64 = is_binary || gui.inspector.secret_base64_mode;
                            let val = if use_b64 && !raw_b64.is_empty() {
                                raw_b64.clone()
                            } else {
                                decoded.clone()
                            };
                            SecretEditRow {
                                key: k,
                                value: val,
                                base64_mode: use_b64,
                                deleted: false,
                                original_value: if is_binary { raw_b64.clone() } else { decoded },
                                is_binary,
                                raw_base64: raw_b64.clone(),
                                original_base64: raw_b64,
                            }
                        })
                        .collect();
                }
                gui.bump_revision();
            }
        }
        GuiAction::ToggleSecretBase64Mode => {
            use base64::Engine as _;
            gui.inspector.secret_base64_mode = !gui.inspector.secret_base64_mode;
            let want_b64 = gui.inspector.secret_base64_mode;
            for r in &mut gui.inspector.secret_rows {
                // BUG-P1-01: Binary keys ALWAYS stay in Base64 mode so raw bytes are never corrupted.
                if r.is_binary {
                    r.base64_mode = true;
                    continue;
                }
                if want_b64 && !r.base64_mode {
                    r.value = base64::engine::general_purpose::STANDARD.encode(r.value.as_bytes());
                    r.base64_mode = true;
                } else if !want_b64
                    && r.base64_mode
                    && let Ok(bytes) =
                        base64::engine::general_purpose::STANDARD.decode(r.value.trim())
                    && let Ok(utf8) = String::from_utf8(bytes)
                {
                    r.value = utf8;
                    r.base64_mode = false;
                }
            }
            gui.bump_revision();
        }
        GuiAction::AddSecretDraftKey => {
            let k = gui.widgets.secret_new_key_edit.text.trim().to_owned();
            let v = gui.widgets.secret_new_val_edit.text.clone();
            if k.is_empty() {
                gui.push_toast(
                    GuiToastLevel::Warn,
                    "Secret Editor",
                    "Secret key cannot be empty",
                );
            } else {
                if let Some(existing) = gui.inspector.secret_rows.iter_mut().find(|r| r.key == k) {
                    existing.value = v;
                    existing.deleted = false;
                    existing.base64_mode = existing.is_binary || gui.inspector.secret_base64_mode;
                } else {
                    let b64_mode = gui.inspector.secret_base64_mode;
                    gui.inspector.secret_rows.push(SecretEditRow {
                        key: k,
                        value: v,
                        base64_mode: b64_mode,
                        deleted: false,
                        original_value: String::new(),
                        is_binary: false,
                        raw_base64: String::new(),
                        original_base64: String::new(),
                    });
                }
                gui.widgets.secret_new_key_edit = rune::TextEdit::new("");
                gui.widgets.secret_new_val_edit = rune::TextEdit::new("");
                gui.bump_revision();
            }
        }
        GuiAction::ToggleSecretRowDeleted(idx) => {
            if let Some(row) = gui.inspector.secret_rows.get_mut(idx) {
                row.deleted = !row.deleted;
                gui.bump_revision();
            }
        }
        GuiAction::SaveSecretEdits => {
            if let Some(key) = gui.inspector.key.clone() {
                // BUG-P1-01: Send diff-only entries so untouched binary keys are never overwritten.
                let entries: Vec<SecretPatchEntry> = gui
                    .inspector
                    .secret_rows
                    .iter()
                    .filter(|r| r.is_modified())
                    .map(|r| {
                        if r.deleted {
                            SecretPatchEntry {
                                key: r.key.clone(),
                                value_utf8: None,
                                value_base64: None,
                                delete: true,
                            }
                        } else if r.is_binary || r.base64_mode {
                            SecretPatchEntry {
                                key: r.key.clone(),
                                value_utf8: None,
                                value_base64: Some(r.value.clone()),
                                delete: false,
                            }
                        } else {
                            SecretPatchEntry {
                                key: r.key.clone(),
                                value_utf8: Some(r.value.clone()),
                                value_base64: None,
                                delete: false,
                            }
                        }
                    })
                    .collect();
                if entries.is_empty() {
                    gui.inspector.secret_edit_mode = false;
                    gui.push_toast(
                        GuiToastLevel::Info,
                        "Secret Editor",
                        "No modified Secret keys to save",
                    );
                    gui.bump_revision();
                } else if let Ok(Some(cmd)) =
                    gui.request_mutation(ConfirmActionKind::PatchSecretData { key, entries })
                {
                    gui.inspector.secret_edit_mode = false;
                    cmds.push((TaskSlot::Mutation, SpawnPolicy::AlwaysRun, cmd));
                }
            }
        }
        GuiAction::InspectTlsCerts => {
            if let Some(cid) = gui.active_cluster.clone()
                && gui.clusters.get(&cid).is_none_or(|c| {
                    matches!(c.entry.connection_state, ClusterConnectionState::Connected)
                })
            {
                cmds.push((
                    TaskSlot::TlsInspect,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::InspectTlsCerts {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                    },
                ));
            }
        }
        GuiAction::ListContainerFiles { path } => {
            if let Some(key) = gui.inspector.key.clone() {
                if let Some(reason) =
                    gui.action_gate_reason(Some(&key.cluster_id), RbacPerm::ExecPods, false)
                {
                    gui.push_toast(GuiToastLevel::Warn, "RBAC", reason);
                } else {
                    // BUG-P1-05: Persist resolved running container so subsequent ReadContainerFile
                    // previews target the same container instead of falling back to `"main"`.
                    let container = resolve_pod_file_browser_container(gui, &key);
                    gui.inspector.file_browser.container = container.clone();
                    gui.inspector.file_browser.path = path.clone();
                    gui.inspector.file_browser.loading = true;
                    gui.widgets.file_browser_path_edit = rune::TextEdit::new(path.clone());
                    gui.bump_revision();
                    cmds.push((
                        TaskSlot::ContainerFiles,
                        SpawnPolicy::ReplacePrevious,
                        CoreCommand::ListContainerFiles {
                            key,
                            container,
                            path,
                        },
                    ));
                }
            }
        }
        GuiAction::ReadContainerFile { path } => {
            if let Some(key) = gui.inspector.key.clone() {
                if let Some(reason) =
                    gui.action_gate_reason(Some(&key.cluster_id), RbacPerm::ExecPods, false)
                {
                    gui.push_toast(GuiToastLevel::Warn, "RBAC", reason);
                } else {
                    let container = resolve_pod_file_browser_container(gui, &key);
                    gui.inspector.file_browser.container = container.clone();
                    gui.inspector.file_browser.loading = true;
                    gui.bump_revision();
                    cmds.push((
                        TaskSlot::ContainerFiles,
                        SpawnPolicy::ReplacePrevious,
                        CoreCommand::ReadContainerFile {
                            key,
                            container,
                            path,
                            max_bytes: 262_144,
                        },
                    ));
                }
            }
        }
        GuiAction::DownloadContainerFile => {
            if let Some(preview) = gui.inspector.file_browser.preview.clone() {
                let fname = preview
                    .path
                    .rsplit('/')
                    .next()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("container-file.txt");
                let decoded_bytes: Result<Vec<u8>, String> = if !preview.bytes_base64.is_empty() {
                    use base64::Engine as _;
                    let clean_b64: String = preview
                        .bytes_base64
                        .chars()
                        .filter(|c| !c.is_whitespace())
                        .collect();
                    base64::engine::general_purpose::STANDARD
                        .decode(clean_b64.as_bytes())
                        .map_err(|e| format!("failed to decode base64 file payload: {e}"))
                } else {
                    Ok(preview
                        .utf8_preview
                        .as_deref()
                        .unwrap_or_default()
                        .as_bytes()
                        .to_vec())
                };
                match decoded_bytes {
                    Ok(bytes) => {
                        perform_atomic_export(
                            gui,
                            "File Download",
                            fname,
                            &bytes,
                            os_io.as_deref_mut(),
                        );
                    }
                    Err(err) => {
                        gui.push_toast(GuiToastLevel::Error, "File Download", err);
                    }
                }
            }
        }
        GuiAction::CompareResources { left, right } => {
            gui.inspector.diff_compare_target = Some(right.clone());
            gui.bump_revision();
            cmds.push((
                TaskSlot::ResourceInspect,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::DiffResources {
                    left: Box::new(left),
                    right: Box::new(right),
                    strip_volatile: true,
                },
            ));
        }
        GuiAction::ToggleDrainDialog => {
            gui.inspector.drain_dialog.open = !gui.inspector.drain_dialog.open;
            gui.bump_revision();
        }
        GuiAction::ToggleDrainIgnoreDaemonSets => {
            gui.inspector.drain_dialog.ignore_daemonsets =
                !gui.inspector.drain_dialog.ignore_daemonsets;
            gui.bump_revision();
        }
        GuiAction::ToggleDrainDeleteEmptyDir => {
            gui.inspector.drain_dialog.delete_emptydir_data =
                !gui.inspector.drain_dialog.delete_emptydir_data;
            gui.bump_revision();
        }
        GuiAction::PreviewNodeDrain => {
            if let Some(key) = gui.inspector.key.clone() {
                let grace = gui.widgets.drain_grace_edit.text.trim().parse::<i64>().ok();
                gui.inspector.drain_dialog.grace_period_seconds = grace;
                let options = gui.inspector.drain_dialog.to_options(true);
                cmds.push((
                    TaskSlot::Mutation,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::DrainNode {
                        cluster_id: key.cluster_id,
                        node_name: key.name,
                        options,
                        confirmation_name: None,
                    },
                ));
            }
        }
        GuiAction::ExecuteNodeDrain => {
            if let Some(key) = gui.inspector.key.clone() {
                let grace = gui.widgets.drain_grace_edit.text.trim().parse::<i64>().ok();
                gui.inspector.drain_dialog.grace_period_seconds = grace;
                let options = gui.inspector.drain_dialog.to_options(false);
                if let Ok(Some(cmd)) = gui.request_mutation(ConfirmActionKind::DrainNode {
                    cluster_id: key.cluster_id,
                    node_name: key.name,
                    options,
                }) {
                    cmds.push((TaskSlot::Mutation, SpawnPolicy::AlwaysRun, cmd));
                }
            }
        }
        GuiAction::SubmitPvcResize => {
            if let Some(key) = gui.inspector.key.clone() {
                let new_size = gui.widgets.pvc_resize_edit.text.trim().to_owned();
                gui.inspector.pvc_resize_draft = new_size.clone();
                if new_size.is_empty() {
                    gui.push_toast(
                        GuiToastLevel::Warn,
                        "PVC Resize",
                        "Enter a target size (e.g. 50Gi)",
                    );
                } else if let Ok(Some(cmd)) =
                    gui.request_mutation(ConfirmActionKind::ResizePvc { key, new_size })
                {
                    cmds.push((TaskSlot::Mutation, SpawnPolicy::AlwaysRun, cmd));
                }
            }
        }
        GuiAction::ExportSaKubeconfig => {
            if let Some(key) = gui.inspector.key.clone() {
                if let Some(reason) =
                    gui.action_gate_reason(Some(&key.cluster_id), RbacPerm::MutateWorkloads, true)
                {
                    gui.push_toast(GuiToastLevel::Warn, "SafetyGuard / RBAC", reason);
                } else {
                    let ns = key.namespace.unwrap_or_else(|| "default".to_owned());
                    cmds.push((
                        TaskSlot::ResourceInspect,
                        SpawnPolicy::ReplacePrevious,
                        CoreCommand::ExportServiceAccountKubeconfig {
                            cluster_id: key.cluster_id,
                            namespace: ns,
                            service_account: key.name,
                            expiration_seconds: 3600,
                        },
                    ));
                }
            }
        }

        // Logs, Terminal & Port-Forward Enhancements
        GuiAction::SetLogExclude(q) => {
            gui.logs.exclude_query = q;
            gui.bump_revision();
        }
        GuiAction::SetLogSinceSeconds(secs) => {
            gui.logs.since_seconds = secs;
            // T4-25: Clear stale buffered log lines when changing `since_seconds` window.
            gui.logs.reset_buffer();
            gui.bump_revision();
            if let Some(key) = gui.logs.last_stream_key.clone() {
                let container = gui.logs.selected_container.clone();
                let prev = gui.logs.previous;
                start_log_stream_for_key(gui, key, container, prev, &mut cmds);
            }
        }
        GuiAction::ToggleLogWatchRollout => {
            // T4-24: Wire `watch_rollout` into active `StartLogStream` cleanly when toggled.
            gui.logs.watch_rollout = !gui.logs.watch_rollout;
            gui.bump_revision();
            if let Some(key) = gui.logs.last_stream_key.clone()
                && gui.logs.active_stream_id.is_some()
            {
                let container = gui.logs.selected_container.clone();
                let prev = gui.logs.previous;
                start_log_stream_for_key(gui, key, container, prev, &mut cmds);
            }
        }
        GuiAction::SelectLogJsonLine(json_opt) => {
            gui.logs.json_drawer_open = json_opt.is_some();
            gui.logs.selected_json_line = json_opt;
            gui.bump_revision();
        }
        GuiAction::ToggleTerminalRawTty => {
            gui.terminal.raw_tty_mode = !gui.terminal.raw_tty_mode;
            gui.bump_revision();
        }
        GuiAction::SelectTerminalContainer(container) => {
            gui.terminal.selected_container = Some(container);
            gui.bump_revision();
        }
        GuiAction::SelectTerminalShell(shell) => {
            gui.terminal.selected_shell = shell;
            gui.bump_revision();
        }
        GuiAction::AttachPodTerminal { key } => {
            if let Some(reason) =
                gui.action_gate_reason(Some(&key.cluster_id), RbacPerm::ExecPods, true)
            {
                gui.push_toast(GuiToastLevel::Warn, "SafetyGuard / RBAC", reason);
            } else {
                let ns = key
                    .namespace
                    .clone()
                    .unwrap_or_else(|| "default".to_owned());
                let rec = gui.find_record(&key);
                let inspector_json = (gui.inspector.key.as_ref() == Some(&key))
                    .then_some(gui.inspector.raw_json.as_ref())
                    .flatten();
                let containers = extract_pod_containers(rec, inspector_json);
                let container = gui
                    .terminal
                    .selected_container
                    .clone()
                    .or_else(|| containers.first().cloned())
                    .unwrap_or_else(|| "main".to_owned());
                let session_id = TerminalSessionId::new(format!(
                    "attach:{}:{}:{}",
                    key.cluster_id, key.name, container
                ));
                gui.terminal.active_session_id = Some(session_id.clone());
                gui.terminal.target_label = format!("attach {ns}/{}/{container}", key.name);
                gui.bottom_dock_open = true;
                gui.bottom_dock_tab = BottomDockTab::Terminal;
                gui.bump_revision();
                cmds.push((
                    TaskSlot::Terminal(session_id.clone()),
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::AttachPod {
                        session_id,
                        cluster_id: key.cluster_id,
                        namespace: ns,
                        pod: key.name,
                        container,
                        size: TerminalSize {
                            cols: gui.terminal.cols,
                            rows: gui.terminal.rows,
                        },
                    },
                ));
            }
        }
        GuiAction::AttachDebugContainer { key } => {
            let gate_reason = gui
                .action_gate_reason(Some(&key.cluster_id), RbacPerm::ExecPods, true)
                .or_else(|| {
                    gui.action_gate_reason(Some(&key.cluster_id), RbacPerm::MutateWorkloads, true)
                });
            if let Some(reason) = gate_reason {
                gui.push_toast(GuiToastLevel::Warn, "SafetyGuard / RBAC", reason);
            } else {
                let image = {
                    let t = gui.widgets.debug_image_edit.text.trim();
                    if t.is_empty() {
                        "nicolaka/netshoot:latest".to_owned()
                    } else {
                        t.to_owned()
                    }
                };
                let target_container = gui.terminal.selected_container.clone();
                let spec = EphemeralContainerSpec {
                    name: format!("debug-{}", now_epoch_ms() % 10_000),
                    image,
                    target_container,
                    command: vec!["/bin/sh".to_owned()],
                };
                if let Ok(Some(cmd)) =
                    gui.request_mutation(ConfirmActionKind::AttachEphemeralContainer { key, spec })
                {
                    cmds.push((TaskSlot::Mutation, SpawnPolicy::AlwaysRun, cmd));
                }
            }
        }
        GuiAction::ResizeTerminal { cols, rows } => {
            let next_cols = cols.clamp(40, 320);
            let next_rows = rows.clamp(10, 120);
            if gui.terminal.cols == next_cols && gui.terminal.rows == next_rows {
                return cmds;
            }
            gui.terminal.cols = next_cols;
            gui.terminal.rows = next_rows;
            gui.bump_revision();
            if let Some(session_id) = gui.terminal.active_session_id.clone()
                && !gui.terminal.is_session_closed(&session_id)
            {
                cmds.push((
                    TaskSlot::Mutation,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::TerminalResize {
                        session_id,
                        size: TerminalSize {
                            cols: gui.terminal.cols,
                            rows: gui.terminal.rows,
                        },
                    },
                ));
            }
        }
        GuiAction::SendTerminalRawBytes(data) => {
            if let Some(session_id) = gui.terminal.active_session_id.clone()
                && !data.is_empty()
                && !gui.terminal.is_session_closed(&session_id)
            {
                cmds.push((
                    TaskSlot::Mutation,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::TerminalInput { session_id, data },
                ));
            }
        }
        GuiAction::SavePortForwardPreset(spec) => {
            if !gui.saved_port_forwards.iter().any(|p| p.id == spec.id) {
                gui.saved_port_forwards.push(spec.clone());
            }
            gui.push_toast(
                GuiToastLevel::Success,
                "Port-Forward",
                "Saved port-forward preset to SQLite",
            );
            cmds.push((
                TaskSlot::Mutation,
                SpawnPolicy::AlwaysRun,
                CoreCommand::SavePortForwardPreset(spec),
            ));
        }
        GuiAction::LaunchSavedPortForward(spec) => {
            if let Some(reason) =
                gui.action_gate_reason(Some(&spec.cluster_id), RbacPerm::PortForward, false)
            {
                gui.push_toast(GuiToastLevel::Warn, "RBAC", reason);
            } else {
                gui.bottom_dock_open = true;
                gui.bottom_dock_tab = BottomDockTab::PortForwards;
                gui.bump_revision();
                cmds.push((
                    TaskSlot::PortForward(spec.id.clone()),
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::StartPortForward(spec),
                ));
            }
        }
        GuiAction::RunPortForwardBenchmark(pf_id) => {
            let path = {
                let raw = gui.widgets.bench_path_edit.text.trim();
                if raw.is_empty() {
                    "/".to_owned()
                } else if raw.starts_with('/') {
                    raw.to_owned()
                } else {
                    format!("/{raw}")
                }
            };
            let total_requests = gui
                .widgets
                .bench_requests_edit
                .text
                .trim()
                .parse::<u32>()
                .unwrap_or(100)
                .clamp(1, 5000);
            let concurrency = gui
                .widgets
                .bench_concurrency_edit
                .text
                .trim()
                .parse::<u32>()
                .unwrap_or(10)
                .clamp(1, 200);
            cmds.push((
                TaskSlot::Benchmark,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::RunHttpBenchmark(HttpBenchmarkSpec {
                    port_forward_id: pf_id,
                    path,
                    method: "GET".to_owned(),
                    total_requests,
                    concurrency,
                    timeout_ms: 5000,
                    headers: std::collections::BTreeMap::new(),
                    use_tls: false,
                    tls_server_name: None,
                    insecure_skip_tls_verify: false,
                }),
            ));
        }
        GuiAction::LoadAuditHistory => {
            cmds.push((
                TaskSlot::AuditLoad,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::LoadAuditHistory {
                    cluster_id: None,
                    limit: 200,
                },
            ));
        }

        // Catalog, Projects, Fleet & M2/M3 View Hooks
        GuiAction::SetCatalogSearch(q) => {
            gui.catalog_search = q;
            gui.bump_revision();
        }
        GuiAction::SetCatalogFolderFilter(folder) => {
            gui.catalog_folder_filter = folder;
            gui.bump_revision();
        }
        GuiAction::CreateAppProject => {
            let name = gui.widgets.project_name_edit.text.trim().to_owned();
            let description = gui.widgets.project_desc_edit.text.trim().to_owned();
            if name.is_empty() {
                gui.push_toast(
                    GuiToastLevel::Warn,
                    "App Projects",
                    "Enter a project name first",
                );
            } else {
                let now = now_epoch_ms();
                let cid = gui
                    .active_cluster
                    .clone()
                    .or_else(|| gui.cluster_order.first().cloned())
                    .unwrap_or_else(|| clustivo_types::ClusterId::from("default"));
                let namespaces = gui
                    .selected_single_namespace()
                    .into_iter()
                    .collect::<Vec<_>>();
                let project = AppProject {
                    id: format!("proj-{now}"),
                    name: name.clone(),
                    description,
                    color_hex: Some("#38bdf8".to_owned()),
                    selectors: vec![AppProjectSelector {
                        cluster_id: cid,
                        namespaces,
                        label_selector: None,
                    }],
                    created_at_epoch_ms: now,
                    updated_at_epoch_ms: now,
                };
                gui.app_projects.push(project.clone());
                gui.widgets.project_name_edit = rune::TextEdit::new("");
                gui.widgets.project_desc_edit = rune::TextEdit::new("");
                gui.push_toast(
                    GuiToastLevel::Success,
                    "App Projects",
                    format!("Created project `{name}`"),
                );
                cmds.push((
                    TaskSlot::CatalogMeta,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::SaveAppProject(project),
                ));
            }
        }
        GuiAction::DeleteAppProject(project_id) => {
            gui.app_projects.retain(|p| p.id != project_id);
            gui.bump_revision();
            cmds.push((
                TaskSlot::CatalogMeta,
                SpawnPolicy::AlwaysRun,
                CoreCommand::DeleteAppProject { project_id },
            ));
        }
        GuiAction::RefreshFleet => {
            cmds.push((
                TaskSlot::CatalogMeta,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ListLocalDevClusters,
            ));
            // T4-08: Scope RefreshFleet strictly to connected clusters and dispatch both
            // `ProbeControlPlane` and `RunSanitizer` on `TaskSlot::FleetRefresh(cid)`.
            for cid in gui.cluster_order.clone() {
                let connected = gui.clusters.get(&cid).is_some_and(|cs| {
                    matches!(cs.entry.connection_state, ClusterConnectionState::Connected)
                });
                if !connected {
                    continue;
                }
                let slot = TaskSlot::FleetRefresh(cid.clone());
                cmds.push((
                    slot.clone(),
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::ProbeControlPlane {
                        cluster_id: cid.clone(),
                    },
                ));
                cmds.push((
                    slot,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::RunSanitizer { cluster_id: cid },
                ));
            }
        }
        GuiAction::RunPromQlQuery(query) => {
            if let Some(cid) = gui.active_cluster.clone()
                && !query.trim().is_empty()
            {
                gui.pending_promql_cluster = Some(cid.clone());
                cmds.push((
                    TaskSlot::PromQl,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::RunPromQlQuery(build_promql_query_spec(gui, cid, query)),
                ));
            }
        }
        GuiAction::RunUpgradeScan(target_version) => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::UpgradeScan,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::RunUpgradeReadinessScan {
                        cluster_id: cid,
                        target_version,
                    },
                ));
            }
        }
        GuiAction::RunSecurityScan => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::SecurityScan,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::ListSecurityReports {
                        cluster_id: cid.clone(),
                        namespace: gui.selected_single_namespace(),
                    },
                ));
                cmds.push((
                    TaskSlot::SecurityScan,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::AnalyzeCloudIam { cluster_id: cid },
                ));
            }
        }
        GuiAction::RunLocalTrivyScan { target_image } => {
            if let Some(cid) = gui.active_cluster.clone() {
                let cleaned_image = target_image
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned);
                let manifest_yaml = if cleaned_image.is_none() {
                    let y = gui.inspector.yaml.trim();
                    (!y.is_empty()).then(|| y.to_owned())
                } else {
                    None
                };
                // T4-03 / BUG-13: Honor `CveOnly`, `SbomOnly` (`skip_cve = true`), and `Both`.
                let include_sbom = matches!(
                    gui.trivy_scan_mode,
                    TrivyScanMode::SbomOnly | TrivyScanMode::Both
                );
                let skip_cve = matches!(gui.trivy_scan_mode, TrivyScanMode::SbomOnly);
                cmds.push((
                    TaskSlot::SecurityScan,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::RunTrivyScan {
                        cluster_id: cid,
                        target_image: cleaned_image,
                        manifest_yaml,
                        include_sbom,
                        skip_cve,
                    },
                ));
                gui.push_toast(
                    GuiToastLevel::Info,
                    "Trivy CLI",
                    format!(
                        "Started local Trivy CLI scan ({}).",
                        gui.trivy_scan_mode.label()
                    ),
                );
            }
        }
        GuiAction::SendAiPrompt(prompt) => {
            if !prompt.trim().is_empty() {
                if !gui.config.ai_config.enabled {
                    gui.push_toast(
                        GuiToastLevel::Info,
                        "AI Agent",
                        "AI Agent Panel is disabled by default. Enable it in the AI Panel or Settings -> Ecosystem to opt in.",
                    );
                    gui.bump_revision();
                } else {
                    gui.push_ai_message("user", prompt.clone());
                    gui.widgets.ai_prompt_edit = rune::TextEdit::new("");
                    let agent_id = gui
                        .ai_selected_agent_id
                        .clone()
                        .or_else(|| gui.ai_agents.first().map(|a| a.id.clone()))
                        .unwrap_or_else(|| "default".to_owned());
                    cmds.push((
                        TaskSlot::AiSession,
                        SpawnPolicy::ReplacePrevious,
                        CoreCommand::SendAiPrompt {
                            session_id: AiSessionId::new("default"),
                            agent_id,
                            cluster_id: gui.active_cluster.clone(),
                            context_key: gui.inspector.key.clone(),
                            prompt,
                        },
                    ));
                    gui.bump_revision();
                }
            }
        }
        GuiAction::OpenAiTerminal {
            agent_id,
            initial_prompt,
        } => {
            if let Some(cid) = gui.active_cluster.clone() {
                let seq = gui.next_local_shell_seq;
                gui.next_local_shell_seq = gui.next_local_shell_seq.saturating_add(1).max(1);
                let chosen_agent = agent_id
                    .or_else(|| gui.ai_selected_agent_id.clone())
                    .or_else(|| gui.config.ai_config.acp_agent_id.clone())
                    .or_else(|| {
                        gui.ai_agents
                            .iter()
                            .find(|a| a.available)
                            .map(|a| a.id.clone())
                    })
                    .unwrap_or_else(|| "claude".to_owned());
                let session_id = TerminalSessionId::new(format!("ai:{chosen_agent}:{cid}:{seq}"));
                let resume_key = format!("{}:{chosen_agent}", cid.0);
                let session_resume_id = gui
                    .config
                    .ai_config
                    .session_resume_ids
                    .get(&resume_key)
                    .cloned();
                let ns = gui.selected_single_namespace();
                gui.terminal.register_tab(
                    session_id.clone(),
                    format!("AI {chosen_agent} [RO] ({cid})"),
                    "ai".to_owned(),
                    Some(cid.clone()),
                    ns.clone(),
                );
                gui.terminal.active_session_id = Some(session_id.clone());
                gui.terminal.target_label = format!("AI {chosen_agent} [RO] ({cid})");
                gui.bottom_dock_open = true;
                gui.bottom_dock_tab = BottomDockTab::Terminal;
                gui.bump_revision();
                cmds.push((
                    TaskSlot::Terminal(session_id.clone()),
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::OpenTerminal {
                        session_id,
                        target: TerminalTarget::AiAgentShell {
                            cluster_id: cid,
                            namespace: ns,
                            agent_id: chosen_agent,
                            model: gui.config.ai_config.model.clone(),
                            initial_prompt,
                            session_resume_id,
                        },
                        size: TerminalSize {
                            cols: gui.terminal.cols,
                            rows: gui.terminal.rows,
                        },
                    },
                ));
            }
        }
        GuiAction::AskAiAboutTarget { key, prompt_prefix } => {
            let embedded_event = (key.kind.kind == "Event")
                .then(|| gui.find_record(&key))
                .flatten()
                .map(crate::state::format_event_context_markdown);
            let prompt = if let Some(ev_md) = embedded_event {
                format!(
                    "{prompt_prefix}\n\n{ev_md}\n\nExplain the root cause and propose next diagnostic or remediation steps."
                )
            } else {
                format!(
                    "{} {} `{}` (namespace: {}). Explain the root cause and propose a minimal Ask-First YAML diff only if a change is required.",
                    prompt_prefix,
                    key.kind.kind,
                    key.name,
                    key.namespace.as_deref().unwrap_or("cluster-scoped")
                )
            };
            gui.inspector.key = Some(key);
            if gui.config.ai_config.prefer_terminal_tab && gui.active_cluster.is_some() {
                let seq = gui.next_local_shell_seq;
                gui.next_local_shell_seq = gui.next_local_shell_seq.saturating_add(1).max(1);
                let cid = gui.active_cluster.clone().unwrap_or_default();
                let chosen_agent = gui
                    .ai_selected_agent_id
                    .clone()
                    .or_else(|| gui.config.ai_config.acp_agent_id.clone())
                    .or_else(|| {
                        gui.ai_agents
                            .iter()
                            .find(|a| a.available)
                            .map(|a| a.id.clone())
                    })
                    .or_else(|| gui.ai_agents.first().map(|a| a.id.clone()))
                    .unwrap_or_else(|| "claude".to_owned());
                let session_id = TerminalSessionId::new(format!("ai:{chosen_agent}:{cid}:{seq}"));
                let ns = gui.selected_single_namespace();
                gui.terminal.register_tab(
                    session_id.clone(),
                    format!("AI {chosen_agent} [RO] ({cid})"),
                    "ai".to_owned(),
                    Some(cid.clone()),
                    ns.clone(),
                );
                gui.terminal.active_session_id = Some(session_id.clone());
                gui.terminal.target_label = format!("AI {chosen_agent} [RO] ({cid})");
                gui.bottom_dock_open = true;
                gui.bottom_dock_tab = BottomDockTab::Terminal;
                cmds.push((
                    TaskSlot::Terminal(session_id.clone()),
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::OpenTerminal {
                        session_id,
                        target: TerminalTarget::AiAgentShell {
                            cluster_id: cid,
                            namespace: ns,
                            agent_id: chosen_agent,
                            model: gui.config.ai_config.model.clone(),
                            initial_prompt: Some(prompt),
                            session_resume_id: None,
                        },
                        size: TerminalSize {
                            cols: gui.terminal.cols,
                            rows: gui.terminal.rows,
                        },
                    },
                ));
            } else {
                gui.widgets.ai_prompt_edit = rune::TextEdit::new(prompt);
                gui.active_view = ActiveView::AiPanel;
                gui.sync_active_tab();
                if gui.config.ai_config.enabled && gui.ai_agents.is_empty() {
                    cmds.push((
                        TaskSlot::AiSession,
                        SpawnPolicy::IgnoreIfRunning,
                        CoreCommand::ListAiAgents,
                    ));
                }
            }
            gui.bump_revision();
        }
        GuiAction::AskAiAboutLogs => {
            let tail_lines: Vec<String> = gui
                .logs
                .lines
                .iter()
                .rev()
                .take(40)
                .rev()
                .map(|l| clustivo_core::SafetyGuard::redact_text_secrets(&l.plain_text))
                .collect();
            let target_lbl = if gui.logs.target_label.is_empty() {
                "active pod logs".to_owned()
            } else {
                gui.logs.target_label.clone()
            };
            let snippet = tail_lines.join("\n");
            let prompt = format!(
                "Analyze these redacted logs from `{target_lbl}` and identify the root cause:\n```text\n{snippet}\n```"
            );
            if let Some(ref key) = gui.logs.last_stream_key {
                gui.inspector.key = Some(key.clone());
            }
            gui.widgets.ai_prompt_edit = rune::TextEdit::new(prompt);
            gui.active_view = ActiveView::AiPanel;
            gui.sync_active_tab();
            if gui.config.ai_config.enabled && gui.ai_agents.is_empty() {
                cmds.push((
                    TaskSlot::AiSession,
                    SpawnPolicy::IgnoreIfRunning,
                    CoreCommand::ListAiAgents,
                ));
            }
            gui.bump_revision();
        }
        GuiAction::AskAiAboutErrorLog(entry_id) => {
            if let Some(entry) = gui
                .app_error_logs
                .iter()
                .find(|e| e.id == entry_id)
                .cloned()
            {
                let redacted_msg = clustivo_core::SafetyGuard::redact_text_secrets(&entry.message);
                let redacted_detail = entry
                    .detail
                    .as_deref()
                    .map(|d| {
                        let s: String = d.chars().take(1_200).collect();
                        clustivo_core::SafetyGuard::redact_text_secrets(&s)
                    })
                    .unwrap_or_default();
                let prompt = if redacted_detail.is_empty() {
                    format!(
                        "Explain this Clustivo {:?} error (`{}`) and suggest fixes:\n{}",
                        entry.source, entry.target, redacted_msg
                    )
                } else {
                    format!(
                        "Explain this Clustivo {:?} error (`{}`) and suggest fixes:\n{}\n```text\n{}\n```",
                        entry.source, entry.target, redacted_msg, redacted_detail
                    )
                };
                gui.app_error_detail_modal_open = false;
                gui.widgets.ai_prompt_edit = rune::TextEdit::new(prompt);
                gui.active_view = ActiveView::AiPanel;
                gui.sync_active_tab();
                if gui.config.ai_config.enabled && gui.ai_agents.is_empty() {
                    cmds.push((
                        TaskSlot::AiSession,
                        SpawnPolicy::IgnoreIfRunning,
                        CoreCommand::ListAiAgents,
                    ));
                }
                gui.bump_revision();
            }
        }

        // Track R1-E2 Specialized View Actions
        GuiAction::HelmListRepos => {
            cmds.push((
                TaskSlot::HelmCatalog,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::HelmListRepos,
            ));
        }
        GuiAction::HelmAddRepo { name, url } => {
            if !name.trim().is_empty() && !url.trim().is_empty() {
                cmds.push((
                    TaskSlot::HelmCatalog,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::HelmAddRepo { name, url },
                ));
                gui.widgets.helm_repo_name_edit = rune::TextEdit::new("");
            }
        }
        GuiAction::HelmUpdateRepos => {
            cmds.push((
                TaskSlot::HelmCatalog,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::HelmUpdateRepos,
            ));
        }
        GuiAction::HelmSearchCharts(query) => {
            cmds.push((
                TaskSlot::HelmCatalog,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::HelmSearchCharts { query, repo: None },
            ));
        }
        GuiAction::HelmFetchChartReadme(chart_ref) => {
            gui.helm_schema_values.clear();
            cmds.push((
                TaskSlot::HelmCatalog,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::HelmFetchChartReadme {
                    chart_ref,
                    version: None,
                },
            ));
        }
        GuiAction::HelmTemplateDryRun {
            release_name,
            chart_ref,
            values_yaml,
        } => {
            let ns = gui
                .selected_single_namespace()
                .unwrap_or_else(|| "default".to_owned());
            cmds.push((
                TaskSlot::HelmCatalog,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::HelmTemplateDryRun {
                    release_name,
                    namespace: ns,
                    chart_ref,
                    values_yaml,
                },
            ));
        }
        GuiAction::SetHelmSchemaField { key, value } => {
            // T4-39: Merge edited schema field into existing YAML without clobbering sibling keys.
            gui.helm_schema_values.insert(key.clone(), value.clone());
            let merged = merge_helm_schema_field_into_yaml(
                &gui.widgets.helm_dry_run_values_edit.text,
                &key,
                &value,
            );
            gui.widgets.helm_dry_run_values_edit = rune::TextEdit::new(merged);
            gui.bump_revision();
        }
        GuiAction::HelmInstallChart {
            release_name,
            chart_ref,
            values_yaml,
            version,
        } => {
            if let Some(cid) = gui.active_cluster.clone() {
                let ns = gui
                    .selected_single_namespace()
                    .unwrap_or_else(|| "default".to_owned());
                let rel = if release_name.trim().is_empty() {
                    chart_ref
                        .split('/')
                        .next_back()
                        .unwrap_or("release")
                        .to_owned()
                } else {
                    release_name.trim().to_owned()
                };
                let spec = clustivo_types::HelmInstallSpec {
                    cluster_id: cid,
                    namespace: ns,
                    release_name: rel,
                    chart_ref: chart_ref.trim().to_owned(),
                    version: version.filter(|v| !v.trim().is_empty()),
                    values_yaml,
                    create_namespace: true,
                    dry_run: false,
                };
                if let Ok(Some(cmd)) = gui.request_mutation(ConfirmActionKind::HelmInstall(spec)) {
                    cmds.push((TaskSlot::Mutation, SpawnPolicy::AlwaysRun, cmd));
                }
                gui.bump_revision();
            }
        }
        GuiAction::HelmUpgradeRelease {
            release_name,
            chart_ref,
            values_yaml,
            version,
        } => {
            if let Some(cid) = gui.active_cluster.clone() {
                let ns = gui
                    .helm_selected_release
                    .as_ref()
                    .filter(|(_, n)| n == release_name.trim())
                    .map(|(ns, _)| ns.clone())
                    .or_else(|| gui.selected_single_namespace())
                    .unwrap_or_else(|| "default".to_owned());
                let spec = clustivo_types::HelmUpgradeSpec {
                    cluster_id: cid,
                    namespace: ns,
                    release_name: release_name.trim().to_owned(),
                    chart_ref: chart_ref.trim().to_owned(),
                    version: version.filter(|v| !v.trim().is_empty()),
                    values_yaml,
                    atomic: true,
                    dry_run: false,
                };
                if let Ok(Some(cmd)) = gui.request_mutation(ConfirmActionKind::HelmUpgrade(spec)) {
                    cmds.push((TaskSlot::Mutation, SpawnPolicy::AlwaysRun, cmd));
                }
                gui.bump_revision();
            }
        }
        GuiAction::OpenArgoSyncDialog => {
            gui.argo_sync_dialog_open = true;
            gui.bump_revision();
        }
        GuiAction::OpenArgoSyncDialogFor(key) => {
            gui.argo_sync_target = Some(key);
            gui.argo_sync_dialog_open = true;
            gui.bump_revision();
        }
        GuiAction::CloseArgoSyncDialog => {
            gui.argo_sync_dialog_open = false;
            gui.argo_sync_target = None;
            gui.bump_revision();
            gui.maybe_flush_pending_update_modal();
        }
        GuiAction::ToggleArgoSyncOption(field) => {
            match field {
                "prune" => gui.argo_sync_options.prune = !gui.argo_sync_options.prune,
                "dry_run" => gui.argo_sync_options.dry_run = !gui.argo_sync_options.dry_run,
                "apply_only" => {
                    gui.argo_sync_options.apply_only = !gui.argo_sync_options.apply_only
                }
                "force" => gui.argo_sync_options.force = !gui.argo_sync_options.force,
                _ => {}
            }
            gui.bump_revision();
        }
        GuiAction::SubmitArgoSync(key) => {
            let mut opts = gui.argo_sync_options.clone();
            let rev = gui.widgets.argo_sync_rev_edit.text.trim().to_owned();
            opts.revision = (!rev.is_empty()).then_some(rev);
            gui.argo_sync_dialog_open = false;
            gui.argo_sync_target = None;
            if let Ok(Some(cmd)) =
                gui.request_mutation(ConfirmActionKind::GitOpsSync { key, options: opts })
            {
                cmds.push((TaskSlot::Mutation, SpawnPolicy::AlwaysRun, cmd));
            }
            gui.bump_revision();
        }
        GuiAction::BuildGitOpsFleetMatrix => {
            let cids = gui.cluster_order.clone();
            if !cids.is_empty() {
                cmds.push((
                    TaskSlot::GitOpsFleet,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::BuildGitOpsFleetMatrix { cluster_ids: cids },
                ));
            }
        }
        GuiAction::TogglePulseEventsWarningsOnly => {
            gui.pulse_events_warnings_only = !gui.pulse_events_warnings_only;
            gui.bump_revision();
        }
        GuiAction::ToggleEventsStreamPaused => {
            gui.events_stream_paused = !gui.events_stream_paused;
            gui.bump_revision();
            if !gui.events_stream_paused {
                let connected = gui.connected_table_clusters();
                if !connected.is_empty() {
                    let event_kind = ResourceKindRef::event();
                    let (namespace, namespaces) = gui.selected_watch_namespaces();
                    cmds.push((
                        TaskSlot::ActiveTableWatch(event_kind.canonical_key()),
                        SpawnPolicy::ReplacePrevious,
                        CoreCommand::WatchResourceKind {
                            cluster_ids: connected,
                            kind: event_kind,
                            namespace,
                            namespaces,
                        },
                    ));
                }
            }
        }
        GuiAction::TogglePulseChartTableView => {
            gui.pulse_chart_table_view = !gui.pulse_chart_table_view;
            gui.bump_revision();
        }
        GuiAction::SetPromQlSubTab(tab) => {
            gui.promql_sub_tab = tab;
            if let Some(cid) = gui.active_cluster.clone() {
                match tab {
                    crate::state::PromQlSubTab::Alerts => {
                        cmds.push((
                            TaskSlot::PromQl,
                            SpawnPolicy::ReplacePrevious,
                            CoreCommand::ListPrometheusAlerts { cluster_id: cid },
                        ));
                    }
                    crate::state::PromQlSubTab::KubeletStats => {
                        if let Some(node_name) = gui
                            .clusters
                            .get(&cid)
                            .and_then(|c| c.resources_by_kind.get("/v1/Node"))
                            .and_then(|nodes| nodes.first())
                            .map(|n| n.key.name.clone())
                        {
                            cmds.push((
                                TaskSlot::KubeletStats,
                                SpawnPolicy::ReplacePrevious,
                                CoreCommand::FetchKubeletNodeStats {
                                    cluster_id: cid,
                                    node_name,
                                },
                            ));
                        }
                    }
                    crate::state::PromQlSubTab::Explorer => {}
                }
            }
            gui.bump_revision();
        }
        GuiAction::TogglePromQlChartTableView => {
            gui.promql_chart_table_view = !gui.promql_chart_table_view;
            gui.bump_revision();
        }
        GuiAction::ApplyPromQlSnippet(query) => {
            gui.widgets.promql_query_edit = rune::TextEdit::new(query.clone());
            gui.promql_sub_tab = crate::state::PromQlSubTab::Explorer;
            if let Some(cid) = gui.active_cluster.clone() {
                gui.pending_promql_cluster = Some(cid.clone());
                cmds.push((
                    TaskSlot::PromQl,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::RunPromQlQuery(build_promql_query_spec(gui, cid, query)),
                ));
            }
            gui.bump_revision();
        }
        GuiAction::RefreshPrometheusAlerts => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::PromQl,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::ListPrometheusAlerts { cluster_id: cid },
                ));
            }
        }
        GuiAction::FetchKubeletNodeStats(node_name) => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::KubeletStats,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::FetchKubeletNodeStats {
                        cluster_id: cid,
                        node_name,
                    },
                ));
            }
        }
        GuiAction::SetSyncedTimeCursor(ts) => {
            gui.synced_time_cursor_ms = ts;
            gui.bump_revision();
        }
        GuiAction::SetHeatmapGroupBy(g) => {
            gui.heatmap_group_by = g;
            gui.bump_revision();
        }
        GuiAction::SetHeatmapColorBy(c) => {
            gui.heatmap_color_by = c;
            gui.bump_revision();
        }
        GuiAction::ToggleTopologyTrafficOverlay => {
            gui.topology_traffic_overlay = !gui.topology_traffic_overlay;
            if gui.topology_traffic_overlay
                && let Some(cid) = gui.active_cluster.clone()
            {
                cmds.push((
                    TaskSlot::TrafficOverlay,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::FetchTrafficOverlay {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                    },
                ));
            }
            gui.push_toast(
                GuiToastLevel::Info,
                "Traffic Overlay",
                if gui.topology_traffic_overlay {
                    "Fetching Hubble/Istio RPS & error-rate edge metrics (read-only)."
                } else {
                    "Traffic overlay hidden."
                },
            );
            gui.bump_revision();
        }
        GuiAction::HoverTopologyNode(node_id) => {
            if gui.topology_hovered_node_id != node_id {
                gui.topology_hovered_node_id = node_id;
                gui.bump_revision();
            }
        }
        GuiAction::SelectTopologyNode(node_id) => {
            gui.topology_selected_node_id = node_id;
            if gui.topology_blast_radius {
                if let Some(sel_id) = gui.topology_selected_node_id.as_deref()
                    && let Some(node_key) = gui
                        .active_cluster_state()
                        .and_then(|cs| cs.topology.as_ref())
                        .and_then(|g| g.nodes.iter().find(|n| n.id == sel_id))
                        .map(|n| n.key.clone())
                {
                    gui.topology_ego_center = Some(node_key);
                }
                gui.recompute_topology_blast_radius();
            }
            gui.bump_revision();
        }
        GuiAction::OpenTopologyNodeInNewTab(key) => {
            let next_id = gui.alloc_tab_id();
            let title = format!("{}/{}", key.kind.kind, key.name);
            gui.workspace_tabs.push(crate::state::WorkspaceTab {
                id: next_id.clone(),
                title,
                view: ActiveView::Workloads,
                kind: key.kind.clone(),
                cluster_id: Some(key.cluster_id.clone()),
            });
            gui.active_tab_id = next_id;
            gui.enforce_workspace_tab_cap();
            gui.active_view = ActiveView::Workloads;
            gui.active_kind = key.kind.clone();
            gui.open_inspector_local(key.clone(), InspectorTab::Overview);
            let strip = gui.inspector.strip_managed_fields;
            cmds.push((
                TaskSlot::ResourceInspect,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::FetchResourceFull {
                    key,
                    strip_managed_fields: strip,
                },
            ));
        }
        GuiAction::ExportTopologyPdf => {
            if let Some(graph) = gui.active_cluster_state().and_then(|c| c.topology.as_ref()) {
                let pdf_bytes = crate::state::export_topology_pdf(graph);
                perform_atomic_export(
                    gui,
                    "Topology PDF",
                    "clustivo-topology.pdf",
                    &pdf_bytes,
                    os_io.as_deref_mut(),
                );
            } else {
                gui.push_toast(
                    GuiToastLevel::Warn,
                    "Topology Export",
                    "Build a topology map first before exporting PDF.",
                );
            }
        }
        GuiAction::ExportTopologySvg => {
            if let Some(graph) = gui.active_cluster_state().and_then(|c| c.topology.as_ref()) {
                let svg = crate::state::export_topology_svg(graph);
                perform_atomic_export(
                    gui,
                    "Topology SVG",
                    "clustivo-topology.svg",
                    svg.as_bytes(),
                    os_io.as_deref_mut(),
                );
            } else {
                gui.push_toast(
                    GuiToastLevel::Warn,
                    "Topology Export",
                    "Build a topology map first before exporting SVG.",
                );
            }
        }
        GuiAction::ExportTopologyPng => {
            if let Some(cs) = gui.active_cluster_state()
                && let Some(graph) = cs.topology.as_ref()
            {
                let traffic = if gui.topology_traffic_overlay {
                    cs.traffic_edges.as_slice()
                } else {
                    &[]
                };
                match crate::state::export_topology_png(graph, traffic) {
                    Ok(png_bytes) => {
                        perform_atomic_export(
                            gui,
                            "Topology PNG",
                            "clustivo-topology-snapshot.png",
                            &png_bytes,
                            os_io.as_deref_mut(),
                        );
                    }
                    Err(err) => {
                        gui.push_toast(
                            GuiToastLevel::Error,
                            "Topology PNG",
                            format!("PNG export failed: {err}"),
                        );
                    }
                }
            } else {
                gui.push_toast(
                    GuiToastLevel::Warn,
                    "Topology Export",
                    "Build a topology map first before exporting PNG.",
                );
            }
        }
        GuiAction::LaunchKubeshark => {
            let cid = gui
                .inspector
                .key
                .as_ref()
                .map(|k| k.cluster_id.clone())
                .or_else(|| gui.active_cluster.clone())
                .unwrap_or_else(|| ClusterId::from("cluster"));
            let plugin_def = gui.plugin_defs.iter().find(|p| p.id == "kubeshark-tap");
            let requires_confirm = plugin_def.is_none_or(|p| p.confirm || !p.read_only_safe);
            if let Ok(Some(cmd)) = gui.request_mutation(ConfirmActionKind::RunPluginAction {
                plugin_id: "kubeshark-tap".to_owned(),
                cluster_id: cid,
                target: gui.inspector.key.clone(),
                container: None,
                requires_confirm,
            }) {
                cmds.push((TaskSlot::Plugins, SpawnPolicy::AlwaysRun, cmd));
                gui.push_toast(
                    GuiToastLevel::Info,
                    "Kubeshark Companion",
                    "Requested local `kubeshark tap` launcher via declarative plugin hook.",
                );
            }
        }
        GuiAction::SetUpgradeTargetVersion(ver) => {
            gui.upgrade_target_version = ver.clone();
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::UpgradeScan,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::RunUpgradeReadinessScan {
                        cluster_id: cid,
                        target_version: ver,
                    },
                ));
            }
            gui.bump_revision();
        }
        GuiAction::SetSecuritySubTab(tab) => {
            gui.security_sub_tab = tab;
            if let Some(cid) = gui.active_cluster.clone() {
                match tab {
                    crate::state::SecuritySubTab::CloudIam => {
                        cmds.push((
                            TaskSlot::SecurityScan,
                            SpawnPolicy::ReplacePrevious,
                            CoreCommand::AnalyzeCloudIam { cluster_id: cid },
                        ));
                    }
                    crate::state::SecuritySubTab::PolicySarif => {
                        cmds.push((
                            TaskSlot::PolicyEval,
                            SpawnPolicy::ReplacePrevious,
                            CoreCommand::RunCustomPolicyPack {
                                cluster_id: cid,
                                pack_id: "builtin-pss-restricted".to_owned(),
                            },
                        ));
                    }
                    crate::state::SecuritySubTab::PodCerts => {
                        gui.pcr_loading = true;
                        gui.pcr_error = None;
                        cmds.push((
                            TaskSlot::PodCertRequestsInspect,
                            SpawnPolicy::ReplacePrevious,
                            CoreCommand::InspectPodCertificateRequests {
                                cluster_id: cid,
                                namespace: gui.selected_single_namespace(),
                            },
                        ));
                    }
                    crate::state::SecuritySubTab::Reports => {}
                }
            }
            gui.bump_revision();
        }
        GuiAction::AnalyzeCloudIam => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::SecurityScan,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::AnalyzeCloudIam { cluster_id: cid },
                ));
            }
        }
        GuiAction::RunCustomPolicyPack(pack_id) => {
            if let Some(cid) = gui.active_cluster.clone() {
                let normalized = if pack_id == "default-guardrails" {
                    "builtin-pss-restricted".to_owned()
                } else {
                    pack_id
                };
                cmds.push((
                    TaskSlot::PolicyEval,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::RunCustomPolicyPack {
                        cluster_id: cid,
                        pack_id: normalized,
                    },
                ));
            }
        }
        GuiAction::ExportSarifPack => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::PolicyEval,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::ExportSarif {
                        cluster_id: cid,
                        pack_id: Some("builtin-pss-restricted".to_owned()),
                    },
                ));
            }
        }
        GuiAction::SetCapacitySubTab(tab) => {
            gui.capacity_sub_tab = tab;
            if let Some(cid) = gui.active_cluster.clone() {
                match tab {
                    crate::state::CapacitySubTab::Rightsizing => {
                        cmds.push((
                            TaskSlot::CapacityBuild,
                            SpawnPolicy::ReplacePrevious,
                            CoreCommand::ComputeRightsizing {
                                cluster_id: cid,
                                namespace: gui.selected_single_namespace(),
                            },
                        ));
                    }
                    crate::state::CapacitySubTab::OpenCost => {
                        cmds.push((
                            TaskSlot::OpenCost,
                            SpawnPolicy::ReplacePrevious,
                            CoreCommand::FetchOpenCostAllocation {
                                cluster_id: cid,
                                window: "7d".to_owned(),
                            },
                        ));
                    }
                    crate::state::CapacitySubTab::Billing => {
                        gui.billing_loading = true;
                        cmds.push((
                            TaskSlot::BillingCsv,
                            SpawnPolicy::IgnoreIfRunning,
                            CoreCommand::ListBillingImports,
                        ));
                    }
                    crate::state::CapacitySubTab::Matrix => {}
                }
            } else if tab == crate::state::CapacitySubTab::Billing {
                gui.billing_loading = true;
                cmds.push((
                    TaskSlot::BillingCsv,
                    SpawnPolicy::IgnoreIfRunning,
                    CoreCommand::ListBillingImports,
                ));
            }
            gui.bump_revision();
        }
        GuiAction::ToggleCapacityCollapsed(id) => {
            if !gui.capacity_collapsed_ids.remove(&id) {
                gui.capacity_collapsed_ids.insert(id);
                while gui.capacity_collapsed_ids.len() > crate::state::MAX_COLLAPSED_UI_IDS {
                    let _ = gui.capacity_collapsed_ids.pop_first();
                }
            }
            gui.bump_revision();
        }
        GuiAction::ComputeRightsizing => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::CapacityBuild,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::ComputeRightsizing {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                    },
                ));
            }
        }
        GuiAction::SelectRightsizingPatch(patch) => {
            gui.selected_rightsizing_patch = patch;
            gui.bump_revision();
        }
        GuiAction::FetchOpenCostAllocation => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::OpenCost,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::FetchOpenCostAllocation {
                        cluster_id: cid,
                        window: "7d".to_owned(),
                    },
                ));
            }
        }
        GuiAction::SetTimelineSubTab(tab) => {
            gui.timeline_sub_tab = tab;
            if tab == crate::state::TimelineSubTab::Snapshots
                && let Some(cid) = gui.active_cluster.clone()
            {
                cmds.push((
                    TaskSlot::Snapshots,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::ListConfigSnapshots { cluster_id: cid },
                ));
            }
            gui.bump_revision();
        }
        GuiAction::SaveConfigSnapshot(label) => {
            if let Some(cid) = gui.active_cluster.clone() {
                let lbl = if label.trim().is_empty() {
                    "manual-snapshot".to_owned()
                } else {
                    label
                };
                cmds.push((
                    TaskSlot::Snapshots,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::SaveConfigSnapshot {
                        cluster_id: cid,
                        label: lbl,
                    },
                ));
            }
        }
        GuiAction::ListConfigSnapshots => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::Snapshots,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::ListConfigSnapshots { cluster_id: cid },
                ));
            }
        }
        GuiAction::SetSnapshotCompareLeft(id) => {
            gui.snapshot_left_id = Some(id);
            gui.bump_revision();
        }
        GuiAction::SetSnapshotCompareRight(id) => {
            gui.snapshot_right_id = Some(id);
            gui.bump_revision();
        }
        GuiAction::DiffConfigSnapshots => {
            if let (Some(left_id), Some(right_id)) =
                (gui.snapshot_left_id.clone(), gui.snapshot_right_id.clone())
            {
                gui.snapshot_active_diff_idx = None;
                cmds.push((
                    TaskSlot::Snapshots,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::DiffConfigSnapshots { left_id, right_id },
                ));
                gui.bump_revision();
            }
        }
        GuiAction::SetSettingsSubTab(tab) => {
            gui.settings_sub_tab = tab;
            match tab {
                crate::state::SettingsSubTab::Network if gui.ssh_config_hosts.is_empty() => {
                    cmds.push((
                        TaskSlot::SshHosts,
                        SpawnPolicy::IgnoreIfRunning,
                        CoreCommand::ListSshConfigHosts,
                    ));
                }
                crate::state::SettingsSubTab::Safety => {
                    cmds.push((
                        TaskSlot::AuditLoad,
                        SpawnPolicy::IgnoreIfRunning,
                        CoreCommand::LoadAuditHistory {
                            cluster_id: gui.active_cluster.clone(),
                            limit: 50,
                        },
                    ));
                }
                crate::state::SettingsSubTab::Ecosystem => {
                    if gui.mcp_status.is_none() {
                        cmds.push((
                            TaskSlot::McpServer,
                            SpawnPolicy::IgnoreIfRunning,
                            CoreCommand::McpServerStatus,
                        ));
                    }
                    cmds.push((
                        TaskSlot::WasmExtensions,
                        SpawnPolicy::IgnoreIfRunning,
                        CoreCommand::ListWasmExtensions,
                    ));
                    cmds.push((
                        TaskSlot::WasmCatalog,
                        SpawnPolicy::ReplacePrevious,
                        CoreCommand::ListTrustedWasmPublisherKeys,
                    ));
                    if !gui.config.wasm_catalog_sources.is_empty() {
                        gui.wasm_catalog_loading = true;
                        cmds.push((
                            TaskSlot::WasmCatalog,
                            SpawnPolicy::ReplacePrevious,
                            CoreCommand::RefreshWasmCatalog { source_id: None },
                        ));
                    }
                }
                _ => {}
            }
            gui.bump_revision();
        }
        GuiAction::ListSshConfigHosts => {
            cmds.push((
                TaskSlot::SshHosts,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ListSshConfigHosts,
            ));
        }
        GuiAction::SaveExternalPrometheus { url, org_id } => {
            if let Some(cid) = gui.active_cluster.clone()
                && !url.trim().is_empty()
            {
                let cfg = clustivo_types::ExternalPrometheusConfig {
                    external_url: url.trim().to_owned(),
                    tenant_org_id: (!org_id.trim().is_empty()).then(|| org_id.trim().to_owned()),
                    ..Default::default()
                };
                cmds.push((
                    TaskSlot::MetricsPoll,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::ConfigureExternalPrometheus {
                        cluster_id: cid,
                        config: Box::new(cfg),
                        secret_token: None,
                    },
                ));
                gui.push_toast(
                    GuiToastLevel::Success,
                    "Prometheus",
                    "External Prometheus/Mimir endpoint configured.",
                );
            }
        }
        GuiAction::AddNetworkProxyProfile { name, url } => {
            if !url.trim().is_empty() {
                let id = gui.alloc_proxy_profile_id();
                // T4-07: Match both `socks5://` and `socks5h://` as Socks5 transport.
                let trimmed_url = url.trim();
                let transport = if trimmed_url.starts_with("socks5://")
                    || trimmed_url.starts_with("socks5h://")
                {
                    clustivo_types::NetworkTransport::Socks5 {
                        url: trimmed_url.to_owned(),
                        username: None,
                    }
                } else {
                    clustivo_types::NetworkTransport::HttpProxy {
                        url: trimmed_url.to_owned(),
                        username: None,
                    }
                };
                let has_password = !gui.widgets.settings_proxy_password_edit.text.is_empty();
                let keychain_secret_ref = has_password.then(|| format!("clustivo:proxy:{id}"));
                if let Some(ref secret_ref) = keychain_secret_ref {
                    use zeroize::Zeroize;
                    let captured =
                        std::mem::take(&mut gui.widgets.settings_proxy_password_edit.text);
                    cmds.push((
                        TaskSlot::Mutation,
                        SpawnPolicy::AlwaysRun,
                        CoreCommand::StoreNetworkProfileSecret {
                            secret_ref: secret_ref.clone(),
                            secret: clustivo_types::RedactedSecret::new(captured),
                        },
                    ));
                    gui.widgets.settings_proxy_password_edit.text.zeroize();
                    gui.widgets.settings_proxy_password_edit = rune::TextEdit::new("");
                }
                gui.config
                    .network_profiles
                    .push(clustivo_types::NetworkProfile {
                        id,
                        name: if name.trim().is_empty() {
                            url.trim().to_owned()
                        } else {
                            name.trim().to_owned()
                        },
                        transport,
                        no_proxy: vec!["localhost".to_owned(), "127.0.0.1".to_owned()],
                        keychain_secret_ref,
                    });
                gui.settings_dirty = false;
                cmds.push((
                    TaskSlot::Mutation,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::SaveConfig(Box::new(gui.config.clone())),
                ));
                gui.push_toast(
                    GuiToastLevel::Success,
                    "Network Profile",
                    if has_password {
                        "Added proxy profile and stored password in OS keychain (never stored plaintext in TOML)."
                    } else {
                        "Added proxy profile and saved configuration."
                    },
                );
                gui.bump_revision();
            }
        }
        GuiAction::AssignClusterNetworkProfile {
            cluster_id,
            profile_id,
        } => {
            let entry = gui.config.cluster_override_or_inferred_mut(&cluster_id);
            entry.network_profile_id = profile_id;
            gui.settings_dirty = true;
            gui.push_toast(
                GuiToastLevel::Success,
                "Network Profile",
                "Updated cluster network profile assignment (click Save to persist).",
            );
            gui.bump_revision();
        }
        GuiAction::SetClusterCaBundlePath { cluster_id, path } => {
            let cleaned = path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let display_name = gui.cluster_display_name(&cluster_id);
            let entry = gui.config.cluster_override_or_inferred_mut(&cluster_id);
            entry.ca_bundle_path = cleaned.clone();
            gui.settings_dirty = false;
            cmds.push((
                TaskSlot::Mutation,
                SpawnPolicy::AlwaysRun,
                CoreCommand::SaveConfig(Box::new(gui.config.clone())),
            ));
            gui.push_toast(
                GuiToastLevel::Success,
                "Custom CA Bundle",
                if cleaned.is_some() {
                    format!("Updated CA bundle override for {display_name}.")
                } else {
                    format!("Cleared CA bundle override for {display_name}.")
                },
            );
            gui.bump_revision();
        }
        GuiAction::ListWasmExtensions => {
            cmds.push((
                TaskSlot::WasmExtensions,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ListWasmExtensions,
            ));
        }
        GuiAction::SetCloudProvider(p) => {
            gui.selected_cloud_provider = p;
            gui.bump_revision();
        }
        GuiAction::DiscoverCloudClusters(provider) => {
            gui.selected_cloud_provider = provider;
            cmds.push((
                TaskSlot::CloudDiscovery,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::DiscoverCloudClusters {
                    provider,
                    region: None,
                },
            ));
        }
        GuiAction::ImportCloudCluster(cluster) => {
            cmds.push((
                TaskSlot::CloudDiscovery,
                SpawnPolicy::AlwaysRun,
                CoreCommand::ImportCloudCluster { cluster },
            ));
        }
        GuiAction::AddKeymapEntry { action, chord } => {
            let act = action.trim().to_owned();
            let ch = chord.trim().to_owned();
            if !act.is_empty() && !ch.is_empty() {
                if let Some(existing) = gui.keymaps.iter_mut().find(|b| b.action == act) {
                    existing.chord = ch.clone();
                } else {
                    gui.keymaps.push(KeymapBinding {
                        action: act.clone(),
                        chord: ch.clone(),
                    });
                }
                gui.settings_dirty = true;
                gui.bump_revision();
                gui.push_toast(
                    GuiToastLevel::Success,
                    "Keymaps",
                    format!("Saved `{ch}` -> `{act}` to keymaps.toml."),
                );
                cmds.push((
                    TaskSlot::Keymaps,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::SaveKeymaps {
                        bindings: gui.keymaps.clone(),
                    },
                ));
            }
        }
        GuiAction::RemoveKeymapEntry(action) => {
            gui.keymaps.retain(|b| b.action != action);
            gui.settings_dirty = true;
            gui.bump_revision();
            cmds.push((
                TaskSlot::Keymaps,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::SaveKeymaps {
                    bindings: gui.keymaps.clone(),
                },
            ));
        }
        GuiAction::AddExternalLinkTemplate { name, url_template } => {
            if !name.trim().is_empty() && !url_template.trim().is_empty() {
                let id = gui.alloc_external_link_id();
                gui.config
                    .external_links
                    .push(clustivo_types::ExternalLinkTemplate {
                        id,
                        name: name.trim().to_owned(),
                        kind: clustivo_types::ExternalLinkKind::Custom,
                        url_template: url_template.trim().to_owned(),
                    });
                gui.settings_dirty = true;
                gui.bump_revision();
            }
        }
        GuiAction::SaveKubeBinaryOverride {
            kubectl_path,
            helm_path,
        } => {
            if let Some(cid) = gui.active_cluster.clone() {
                gui.config.kube_binary_overrides.insert(
                    cid,
                    clustivo_types::KubeBinaryOverride {
                        kubectl_path: (!kubectl_path.trim().is_empty())
                            .then(|| kubectl_path.trim().to_owned()),
                        helm_path: (!helm_path.trim().is_empty())
                            .then(|| helm_path.trim().to_owned()),
                    },
                );
                gui.settings_dirty = false;
                cmds.push((
                    TaskSlot::Mutation,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::SaveConfig(Box::new(gui.config.clone())),
                ));
                gui.push_toast(
                    GuiToastLevel::Success,
                    "CLI Overrides",
                    "Saved per-cluster kubectl/helm binary overrides.",
                );
                gui.bump_revision();
            }
        }
        GuiAction::SavePricingSheet { cpu, memory, gpu } => {
            let lang = gui.config.language;
            let parse_price = |raw: &str| -> Result<f64, String> {
                let trimmed = raw.trim();
                let v = trimmed.parse::<f64>().map_err(|_| {
                    tr_key_fmt(
                        lang,
                        MsgKey::SettingsPricingInvalidErr,
                        &[("value", trimmed)],
                    )
                })?;
                if !v.is_finite() || v < 0.0 {
                    return Err(tr_key_fmt(
                        lang,
                        MsgKey::SettingsPricingNonNegativeErr,
                        &[("value", trimmed)],
                    ));
                }
                Ok(v)
            };
            match (parse_price(&cpu), parse_price(&memory), parse_price(&gpu)) {
                (Ok(cpu_v), Ok(mem_v), Ok(gpu_v)) => {
                    gui.config.pricing.cpu_per_core_hour_usd = cpu_v;
                    gui.config.pricing.memory_per_gib_hour_usd = mem_v;
                    gui.config.pricing.gpu_per_hour_usd = gpu_v;
                    gui.settings_dirty = true;
                    gui.push_toast(
                        GuiToastLevel::Success,
                        "FinOps Pricing",
                        tr_key(lang, MsgKey::SettingsPricingUpdatedToast),
                    );
                }
                (Err(err), _, _) | (_, Err(err), _) | (_, _, Err(err)) => {
                    gui.push_toast(GuiToastLevel::Error, "FinOps Pricing", err);
                }
            }
            gui.bump_revision();
        }
        GuiAction::ReloadPlugins => {
            if let Some(queue) = os_io.as_deref_mut() {
                queue.push(PendingOsIo::ReloadPlugins);
            } else {
                gui.push_toast(
                    GuiToastLevel::Info,
                    "Plugins",
                    format!("Loaded {} action plugins.", gui.plugin_defs.len()),
                );
            }
            gui.bump_revision();
        }
        GuiAction::RunPluginAction(plugin_id) => {
            let plugin_def = gui.plugin_defs.iter().find(|p| p.id == plugin_id);
            let is_read_only_safe = plugin_def.is_some_and(|p| p.read_only_safe);
            let requires_confirm = plugin_def.is_some_and(|p| p.confirm);
            if is_read_only_safe && !requires_confirm {
                cmds.push((
                    TaskSlot::Plugins,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::RunPluginAction {
                        plugin_id,
                        cluster_id: gui.active_cluster.clone(),
                        target: gui.inspector.key.clone(),
                        container: None,
                        confirmation_name: None,
                    },
                ));
            } else {
                let cid = gui
                    .inspector
                    .key
                    .as_ref()
                    .map(|k| k.cluster_id.clone())
                    .or_else(|| gui.active_cluster.clone())
                    .unwrap_or_else(|| ClusterId::from("cluster"));
                if let Ok(Some(cmd)) = gui.request_mutation(ConfirmActionKind::RunPluginAction {
                    plugin_id,
                    cluster_id: cid,
                    target: gui.inspector.key.clone(),
                    container: None,
                    requires_confirm,
                }) {
                    cmds.push((TaskSlot::Plugins, SpawnPolicy::AlwaysRun, cmd));
                }
            }
        }
        GuiAction::ExportWorkspacePreset(name) => {
            let clean = if name.trim().is_empty() {
                "team-default".to_owned()
            } else {
                name
            };
            cmds.push((
                TaskSlot::Presets,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ExportWorkspacePreset { name: clean },
            ));
        }
        GuiAction::ImportWorkspacePreset(input) => {
            let trimmed = input.trim();
            if !trimmed.is_empty() {
                let looks_like_toml_path =
                    !trimmed.contains('\n') && trimmed.ends_with(".toml") && !trimmed.contains('=');
                if looks_like_toml_path {
                    if let Some(queue) = os_io {
                        // Offload file read + 1 MiB size check off the Rune UI thread (`GUI-18`).
                        queue.push(PendingOsIo::ImportPresetFile {
                            path: PathBuf::from(trimmed),
                        });
                    } else {
                        cmds.push((
                            TaskSlot::Presets,
                            SpawnPolicy::ReplacePrevious,
                            CoreCommand::ImportWorkspacePreset {
                                toml_content: input,
                            },
                        ));
                    }
                } else {
                    cmds.push((
                        TaskSlot::Presets,
                        SpawnPolicy::ReplacePrevious,
                        CoreCommand::ImportWorkspacePreset {
                            toml_content: input,
                        },
                    ));
                }
            }
        }
        GuiAction::ListAiAgents => {
            cmds.push((
                TaskSlot::AiSession,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ListAiAgents,
            ));
        }
        GuiAction::SelectAiAgent(agent_id) => {
            let remembered = gui.ai_agent_models.get(&agent_id).cloned();
            gui.ai_selected_agent_id = Some(agent_id);
            if let Some(m) = remembered {
                gui.config.ai_config.model = Some(m.clone());
                gui.widgets.ai_model_edit = rune::TextEdit::new(m);
            }
            gui.bump_revision();
        }
        GuiAction::SelectAiAgentModel { agent_id, model } => {
            // T4-41: Persist AI agent model selection via `SaveConfig`.
            let trimmed = model.trim().to_owned();
            if !trimmed.is_empty() {
                gui.ai_agent_models
                    .insert(agent_id.clone(), trimmed.clone());
                gui.config.ai_config.model = Some(trimmed.clone());
                gui.widgets.ai_model_edit = rune::TextEdit::new(trimmed);
                gui.settings_dirty = false;
                gui.bump_revision();
                cmds.push((
                    TaskSlot::Mutation,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::SaveConfig(Box::new(gui.config.clone())),
                ));
            }
        }
        GuiAction::ApproveAiAction(proposal_id) => {
            let confirm = {
                let t = gui.widgets.confirm_input_edit.text.trim();
                (!t.is_empty()).then(|| t.to_owned())
            };
            cmds.push((
                TaskSlot::AiSession,
                SpawnPolicy::AlwaysRun,
                CoreCommand::ApproveAiAction {
                    proposal_id,
                    confirmation_name: confirm,
                },
            ));
        }
        GuiAction::DenyAiAction(proposal_id) => {
            cmds.push((
                TaskSlot::AiSession,
                SpawnPolicy::AlwaysRun,
                CoreCommand::DenyAiAction { proposal_id },
            ));
        }
        GuiAction::StartMcpServer => {
            cmds.push((
                TaskSlot::McpServer,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::StartMcpServer,
            ));
            cmds.push((
                TaskSlot::McpServer,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::GetEphemeralAuthToken {
                    service: "mcp".to_owned(),
                },
            ));
        }
        GuiAction::StopMcpServer => {
            gui.ephemeral_auth_tokens.remove("mcp");
            cmds.push((
                TaskSlot::McpServer,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::StopMcpServer,
            ));
        }

        // F-17 Auto-Updater UI
        GuiAction::CheckForUpdates { force } => {
            gui.update_state = clustivo_types::UpdateState::Checking;
            gui.update_status.state = clustivo_types::UpdateState::Checking;
            gui.update_progress = None;
            gui.last_periodic_update_check_ms = now_epoch_ms();
            gui.last_periodic_update_check_instant = Some(Instant::now());
            gui.bump_revision();
            cmds.push((
                TaskSlot::Updater,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::CheckForUpdates { force },
            ));
        }
        GuiAction::OpenUpdateModal => {
            if gui.has_other_modal_open() {
                gui.update_modal_pending = true;
                gui.push_toast(
                    GuiToastLevel::Info,
                    "Software Update",
                    "Update details queued and will open when the active dialog closes.",
                );
            } else {
                gui.update_modal_open = true;
                gui.update_modal_pending = false;
                gui.update_restart_confirm_armed = false;
            }
            gui.bump_revision();
            if matches!(gui.update_state, clustivo_types::UpdateState::Idle) {
                cmds.push((
                    TaskSlot::Updater,
                    SpawnPolicy::IgnoreIfRunning,
                    CoreCommand::CheckForUpdates { force: false },
                ));
            }
        }
        GuiAction::CloseUpdateModal => {
            gui.update_modal_open = false;
            gui.update_restart_confirm_armed = false;
            gui.bump_revision();
        }
        GuiAction::DismissUpdateBanner => {
            let ver = match &gui.update_state {
                clustivo_types::UpdateState::Available(info)
                | clustivo_types::UpdateState::ExternallyManaged {
                    release: Some(info),
                    ..
                } => Some(info.latest_version.clone()),
                _ => None,
            };
            gui.update_banner_dismissed_version = ver;
            gui.bump_revision();
        }
        GuiAction::DismissRollbackNotice => {
            gui.update_rollback_notice = None;
            gui.bump_revision();
        }
        GuiAction::DownloadAndStageUpdate => {
            gui.update_restart_confirm_armed = false;
            cmds.push((
                TaskSlot::Updater,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::DownloadAndStageUpdate,
            ));
        }
        GuiAction::ApplyStagedUpdate => {
            if gui.active_k8s_sessions_warning().is_some() && !gui.update_restart_confirm_armed {
                gui.update_restart_confirm_armed = true;
                gui.update_modal_open = true;
                gui.bump_revision();
            } else {
                gui.quitting_for_update = true;
                gui.update_modal_open = false;
                gui.update_restart_confirm_armed = false;
                gui.bump_revision();
                cmds.push((
                    TaskSlot::Updater,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::ApplyStagedUpdate,
                ));
            }
        }
        GuiAction::CancelUpdate => {
            gui.update_progress = None;
            gui.quitting_for_update = false;
            gui.update_restart_confirm_armed = false;
            gui.bump_revision();
            cmds.push((
                TaskSlot::Updater,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::CancelUpdate,
            ));
        }
        GuiAction::CancelUpdateRestartConfirm => {
            gui.update_restart_confirm_armed = false;
            gui.bump_revision();
        }
        GuiAction::SkipUpdateVersion(version) => {
            gui.config.update_settings.skipped_version = if version.trim().is_empty() {
                None
            } else {
                Some(version.clone())
            };
            gui.update_modal_open = false;
            gui.update_restart_confirm_armed = false;
            gui.bump_revision();
            cmds.push((
                TaskSlot::Updater,
                SpawnPolicy::AlwaysRun,
                CoreCommand::SkipUpdateVersion { version },
            ));
        }
        GuiAction::SetUpdateChannel(channel) => {
            let changed = gui.config.update_settings.channel != channel;
            gui.config.update_settings.channel = channel;
            gui.bump_revision();
            cmds.push((
                TaskSlot::Updater,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::SetUpdateSettings {
                    settings: gui.config.update_settings.clone(),
                },
            ));
            if changed && gui.config.update_settings.auto_check && !update_check_env_disabled() {
                cmds.push((
                    TaskSlot::Updater,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::CheckForUpdates { force: false },
                ));
            }
        }
        GuiAction::ToggleAutoCheckUpdates => {
            gui.config.update_settings.auto_check = !gui.config.update_settings.auto_check;
            if gui.config.update_settings.auto_check && !update_check_env_disabled() {
                let interval =
                    Duration::from_secs(gui.config.update_settings.check_interval_secs());
                let delay = compute_next_update_check_delay_for_interval(
                    gui.last_periodic_update_check_instant,
                    Instant::now(),
                    interval,
                )
                .unwrap_or_else(|| Duration::from_secs(1));
                tx.wake_after_key(WAKE_UPDATE_CHECK, delay);
            } else {
                tx.cancel_wake(WAKE_UPDATE_CHECK);
            }
            gui.bump_revision();
            cmds.push((
                TaskSlot::Updater,
                SpawnPolicy::AlwaysRun,
                CoreCommand::SetUpdateSettings {
                    settings: gui.config.update_settings.clone(),
                },
            ));
        }
        GuiAction::SetUpdateCheckIntervalHours(hours) => {
            let clamped = hours.clamp(1, 168);
            gui.config.update_settings.check_interval_hours = clamped;
            if gui.config.update_settings.auto_check && !update_check_env_disabled() {
                let interval =
                    Duration::from_secs(gui.config.update_settings.check_interval_secs());
                let delay = compute_next_update_check_delay_for_interval(
                    gui.last_periodic_update_check_instant,
                    Instant::now(),
                    interval,
                )
                .unwrap_or_else(|| Duration::from_secs(1));
                tx.wake_after_key(WAKE_UPDATE_CHECK, delay);
            } else {
                tx.cancel_wake(WAKE_UPDATE_CHECK);
            }
            gui.bump_revision();
            cmds.push((
                TaskSlot::Updater,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::SetUpdateSettings {
                    settings: gui.config.update_settings.clone(),
                },
            ));
        }

        // Round 2 Closure Actions
        GuiAction::CloseTerminalTab(session_id) => {
            gui.terminal.sessions.retain(|s| s.session_id != session_id);
            gui.terminal.snapshots_by_session.remove(&session_id);
            if gui.terminal.active_session_id.as_ref() == Some(&session_id) {
                if let Some(next) = gui.terminal.sessions.first().cloned() {
                    gui.terminal.snapshot = gui
                        .terminal
                        .snapshots_by_session
                        .get(&next.session_id)
                        .cloned();
                    gui.terminal.active_session_id = Some(next.session_id);
                    gui.terminal.target_label = next.title;
                    gui.terminal.closed_reason = next.closed_reason;
                } else {
                    gui.terminal.active_session_id = None;
                    gui.terminal.target_label.clear();
                    gui.terminal.snapshot = None;
                    gui.terminal.closed_reason = None;
                }
            }
            gui.bump_revision();
            cmds.push((
                TaskSlot::Mutation,
                SpawnPolicy::AlwaysRun,
                CoreCommand::CloseTerminal { session_id },
            ));
        }
        GuiAction::StopLogStream => {
            gui.logs.follow = false;
            if let Some(stream_id) = gui.logs.active_stream_id.take() {
                cmds.push((
                    TaskSlot::Mutation,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::StopLogStream { stream_id },
                ));
            }
            gui.bump_revision();
        }
        GuiAction::ToggleLogTimeCursorFilter => {
            gui.logs.time_cursor_filter_active = !gui.logs.time_cursor_filter_active;
            gui.bump_revision();
        }
        GuiAction::ToggleInspectorPin => {
            gui.inspector_click_outside_close = !gui.inspector_click_outside_close;
            gui.bump_revision();
        }
        GuiAction::ToggleInspectorCard(card_id) => {
            if !gui.collapsed_inspector_cards.remove(&card_id) {
                gui.collapsed_inspector_cards.insert(card_id);
            }
            gui.bump_revision();
            enqueue_save_workspace_state(gui, &mut cmds);
        }
        GuiAction::ToggleNeatYamlExport => {
            gui.inspector.export_neat_yaml = !gui.inspector.export_neat_yaml;
            gui.bump_revision();
        }
        GuiAction::ValidateYamlNow => {
            let yaml = if gui.inspector.yaml_editing {
                gui.widgets.yaml_editor_edit.text.clone()
            } else {
                gui.inspector.yaml.clone()
            };
            gui.run_yaml_validation(&yaml, true, now_epoch_ms());
            gui.bump_revision();
        }
        GuiAction::AskAiAboutResource => {
            if let Some(key) = gui.inspector.key.clone() {
                if key.kind.kind == "Event"
                    && let Some(rec) = gui.find_record(&key)
                {
                    let ev_md = crate::state::format_event_context_markdown(rec);
                    let prompt = format!(
                        "Explain this Kubernetes Event:\n\n{ev_md}\n\nExplain the root cause and propose next diagnostic or remediation steps."
                    );
                    if gui.config.ai_config.prefer_terminal_tab && gui.active_cluster.is_some() {
                        let seq = gui.next_local_shell_seq;
                        gui.next_local_shell_seq =
                            gui.next_local_shell_seq.saturating_add(1).max(1);
                        let cid = gui.active_cluster.clone().unwrap_or_default();
                        let chosen_agent = gui
                            .ai_selected_agent_id
                            .clone()
                            .or_else(|| gui.config.ai_config.acp_agent_id.clone())
                            .or_else(|| {
                                gui.ai_agents
                                    .iter()
                                    .find(|a| a.available)
                                    .map(|a| a.id.clone())
                            })
                            .or_else(|| gui.ai_agents.first().map(|a| a.id.clone()))
                            .unwrap_or_else(|| "claude".to_owned());
                        let session_id =
                            TerminalSessionId::new(format!("ai:{chosen_agent}:{cid}:{seq}"));
                        let ns = gui.selected_single_namespace();
                        gui.terminal.register_tab(
                            session_id.clone(),
                            format!("AI {chosen_agent} [RO] ({cid})"),
                            "ai".to_owned(),
                            Some(cid.clone()),
                            ns.clone(),
                        );
                        gui.terminal.active_session_id = Some(session_id.clone());
                        gui.terminal.target_label = format!("AI {chosen_agent} [RO] ({cid})");
                        gui.bottom_dock_open = true;
                        gui.bottom_dock_tab = BottomDockTab::Terminal;
                        cmds.push((
                            TaskSlot::Terminal(session_id.clone()),
                            SpawnPolicy::ReplacePrevious,
                            CoreCommand::OpenTerminal {
                                session_id,
                                target: TerminalTarget::AiAgentShell {
                                    cluster_id: cid,
                                    namespace: ns,
                                    agent_id: chosen_agent,
                                    model: gui.config.ai_config.model.clone(),
                                    initial_prompt: Some(prompt),
                                    session_resume_id: None,
                                },
                                size: TerminalSize {
                                    cols: gui.terminal.cols,
                                    rows: gui.terminal.rows,
                                },
                            },
                        ));
                    } else {
                        gui.widgets.ai_prompt_edit = rune::TextEdit::new(prompt);
                        gui.active_view = ActiveView::AiPanel;
                        gui.sync_active_tab();
                        if gui.config.ai_config.enabled && gui.ai_agents.is_empty() {
                            cmds.push((
                                TaskSlot::AiSession,
                                SpawnPolicy::IgnoreIfRunning,
                                CoreCommand::ListAiAgents,
                            ));
                        }
                    }
                    gui.bump_revision();
                    return cmds;
                }
                let raw_yaml = if gui.inspector.yaml_editing {
                    gui.widgets.yaml_editor_edit.text.clone()
                } else {
                    gui.inspector.yaml.clone()
                };
                let raw_json_opt = if gui.inspector.yaml_editing {
                    None
                } else {
                    gui.inspector.raw_json.as_ref()
                };
                let redacted_yaml = clustivo_core::format_resource_export(
                    &raw_yaml,
                    raw_json_opt,
                    clustivo_types::ExportFormat::CleanYaml,
                )
                .unwrap_or_else(|_| clustivo_core::SafetyGuard::redact_yaml_secrets(&raw_yaml));
                let snippet: String = redacted_yaml.chars().take(1_600).collect();
                let prompt = format!(
                    "Review this {} `{}` (namespace: {}) and suggest a safe YAML diff fix:\n```yaml\n{}\n```",
                    key.kind.kind,
                    key.name,
                    key.namespace.as_deref().unwrap_or("cluster-scoped"),
                    snippet
                );
                gui.widgets.ai_prompt_edit = rune::TextEdit::new(prompt);
                gui.active_view = ActiveView::AiPanel;
                gui.sync_active_tab();
                gui.bump_revision();
                if gui.config.ai_config.enabled && gui.ai_agents.is_empty() {
                    cmds.push((
                        TaskSlot::AiSession,
                        SpawnPolicy::IgnoreIfRunning,
                        CoreCommand::ListAiAgents,
                    ));
                }
            }
        }
        GuiAction::SyncFormFromYaml => {
            if gui.inspector.yaml_editing {
                gui.inspector.yaml_draft = gui.widgets.yaml_editor_edit.text.clone();
            }
            gui.sync_form_from_inspector_yaml();
            gui.bump_revision();
        }
        GuiAction::SyncFormToYaml => {
            match &mut gui.inspector.resource_form {
                StructuredResourceForm::Deployment {
                    replicas,
                    image,
                    container_port,
                    ..
                } => {
                    if let Ok(r) = gui.widgets.form_replicas_edit.text.trim().parse::<i32>() {
                        *replicas = r.clamp(0, 500);
                    }
                    *image = gui.widgets.form_image_edit.text.trim().to_owned();
                    *container_port = gui.widgets.form_port_edit.text.trim().to_owned();
                }
                StructuredResourceForm::Service {
                    service_type,
                    port,
                    target_port,
                    ..
                } => {
                    *service_type = gui.widgets.form_service_type_edit.text.trim().to_owned();
                    *port = gui.widgets.form_port_edit.text.trim().to_owned();
                    *target_port = gui.widgets.form_target_port_edit.text.trim().to_owned();
                }
                StructuredResourceForm::Ingress {
                    ingress_class,
                    host,
                    path,
                    service_name,
                    service_port,
                } => {
                    *ingress_class = gui.widgets.form_service_type_edit.text.trim().to_owned();
                    *host = gui.widgets.form_host_edit.text.trim().to_owned();
                    *path = gui.widgets.form_path_edit.text.trim().to_owned();
                    let svc_name_input = gui.widgets.form_service_name_edit.text.trim();
                    if !svc_name_input.is_empty() {
                        *service_name = svc_name_input.to_owned();
                    }
                    *service_port = gui.widgets.form_port_edit.text.trim().to_owned();
                }
                StructuredResourceForm::ConfigMap { .. }
                | StructuredResourceForm::Unsupported { .. } => {}
            }
            let base = if gui.inspector.yaml_editing && !gui.inspector.yaml_draft.is_empty() {
                gui.inspector.yaml_draft.clone()
            } else {
                gui.inspector.yaml.clone()
            };
            let synced = apply_form_to_yaml(&base, &gui.inspector.resource_form);
            gui.inspector.yaml_draft = synced.clone();
            gui.inspector.yaml_editing = true;
            gui.widgets.yaml_editor_edit = rune::TextEdit::new(synced.clone());
            gui.run_yaml_validation(&synced, false, now_epoch_ms());
            if gui.inspector.yaml_validation_deferred {
                tx.wake_after_key(WAKE_YAML_VALIDATE, YAML_VALIDATE_DEBOUNCE);
            }
            gui.push_toast(
                GuiToastLevel::Success,
                "Form Sync",
                "Synchronized structured form changes into YAML draft.",
            );
            gui.bump_revision();
        }
        GuiAction::AddFormKeyValue => {
            let k = gui.widgets.form_kv_key_edit.text.trim().to_owned();
            let v = gui.widgets.form_kv_val_edit.text.clone();
            if !k.is_empty() {
                let pairs = match &mut gui.inspector.resource_form {
                    StructuredResourceForm::Deployment { env_pairs, .. } => Some(env_pairs),
                    StructuredResourceForm::Service { selector_pairs, .. } => Some(selector_pairs),
                    StructuredResourceForm::ConfigMap { data_entries } => Some(data_entries),
                    _ => None,
                };
                if let Some(list) = pairs {
                    if let Some(existing) = list.iter_mut().find(|(ek, _)| ek == &k) {
                        existing.1 = v;
                    } else {
                        list.push((k, v));
                    }
                    gui.widgets.form_kv_key_edit = rune::TextEdit::new("");
                    gui.widgets.form_kv_val_edit = rune::TextEdit::new("");
                    let base = if gui.inspector.yaml_editing && !gui.inspector.yaml_draft.is_empty()
                    {
                        gui.inspector.yaml_draft.clone()
                    } else {
                        gui.inspector.yaml.clone()
                    };
                    let synced = apply_form_to_yaml(&base, &gui.inspector.resource_form);
                    gui.inspector.yaml_draft = synced.clone();
                    gui.inspector.yaml_editing = true;
                    gui.widgets.yaml_editor_edit = rune::TextEdit::new(synced);
                }
                gui.bump_revision();
            }
        }
        GuiAction::RemoveFormKeyValue(idx) => {
            let pairs = match &mut gui.inspector.resource_form {
                StructuredResourceForm::Deployment { env_pairs, .. } => Some(env_pairs),
                StructuredResourceForm::Service { selector_pairs, .. } => Some(selector_pairs),
                StructuredResourceForm::ConfigMap { data_entries } => Some(data_entries),
                _ => None,
            };
            if let Some(list) = pairs
                && idx < list.len()
            {
                list.remove(idx);
                let base = if gui.inspector.yaml_editing && !gui.inspector.yaml_draft.is_empty() {
                    gui.inspector.yaml_draft.clone()
                } else {
                    gui.inspector.yaml.clone()
                };
                let synced = apply_form_to_yaml(&base, &gui.inspector.resource_form);
                gui.inspector.yaml_draft = synced.clone();
                gui.inspector.yaml_editing = true;
                gui.widgets.yaml_editor_edit = rune::TextEdit::new(synced);
            }
            gui.bump_revision();
        }
        GuiAction::SetDiffSubMode(mode) => {
            gui.inspector.diff_sub_mode = mode;
            gui.bump_revision();
        }
        GuiAction::RunLocalDriftDiff(path) => {
            let trimmed = path.trim().to_owned();
            if !trimmed.is_empty() {
                gui.inspector.local_drift_path = trimmed.clone();
                gui.inspector.diff_sub_mode = DiffSubMode::LocalDrift;
                gui.inspector.tab = InspectorTab::Diff;
                if let Some(cid) = gui.active_cluster.clone() {
                    cmds.push((
                        TaskSlot::LocalDrift,
                        SpawnPolicy::ReplacePrevious,
                        CoreCommand::DiffLocalManifests {
                            cluster_id: cid,
                            local_path: trimmed,
                            namespace: gui.selected_single_namespace(),
                        },
                    ));
                }
                gui.bump_revision();
            }
        }
        GuiAction::SelectLocalDriftEntry(idx) => {
            gui.inspector.local_drift_selected_idx = Some(idx);
            if let Some(entry) = gui
                .active_cluster_state()
                .and_then(|c| c.local_drift_entries.get(idx))
                .cloned()
            {
                let live = entry.live_yaml.unwrap_or_default();
                let local = entry.local_yaml;
                gui.inspector.diff_title = format!("Local Drift: {}/{}", entry.kind, entry.name);
                gui.inspector.diff_left_label = "Live Cluster".to_owned();
                gui.inspector.diff_right_label = "Local Manifest".to_owned();
                gui.inspector.diff_left = live.clone();
                gui.inspector.diff_right = local.clone();
                gui.set_yaml_diff_cached(format!("drift-{}.yaml", entry.name), &live, &local);
            }
            gui.bump_revision();
        }
        GuiAction::ResolveConflictUseMine => {
            if let Some(cm) = gui.inspector.conflict_merge.take()
                && let Some(cid) = gui
                    .inspector
                    .key
                    .as_ref()
                    .map(|k| k.cluster_id.clone())
                    .or_else(|| gui.active_cluster.clone())
            {
                gui.inspector.yaml_draft = cm.user_edited_yaml.clone();
                gui.widgets.yaml_editor_edit = rune::TextEdit::new(cm.user_edited_yaml.clone());
                if let Ok(Some(cmd)) = gui.request_mutation(ConfirmActionKind::ApplyYaml {
                    cluster_id: cid,
                    yaml: cm.user_edited_yaml,
                    force_conflicts: true,
                }) {
                    cmds.push((TaskSlot::Mutation, SpawnPolicy::AlwaysRun, cmd));
                }
            }
            gui.bump_revision();
        }
        GuiAction::ResolveConflictUseLive => {
            if let Some(cm) = gui.inspector.conflict_merge.take() {
                gui.inspector.yaml = cm.latest_live_yaml.clone();
                gui.inspector.yaml_draft = cm.latest_live_yaml.clone();
                gui.widgets.yaml_editor_edit = rune::TextEdit::new(cm.latest_live_yaml);
                gui.inspector.tab = InspectorTab::Yaml;
            }
            gui.bump_revision();
        }
        GuiAction::DismissConflictMerge => {
            gui.inspector.conflict_merge = None;
            gui.bump_revision();
        }
        GuiAction::SetNodeTaintEffect(effect) => {
            gui.inspector.node_taint_effect = effect;
            gui.bump_revision();
        }
        GuiAction::SubmitNodeLabelAdd => {
            if let Some(key) = gui.inspector.key.clone() {
                let lk = gui.widgets.node_label_key_edit.text.trim().to_owned();
                let lv = gui.widgets.node_label_val_edit.text.trim().to_owned();
                if lk.is_empty() {
                    gui.push_toast(
                        GuiToastLevel::Warn,
                        "Node Labels",
                        "Label key cannot be empty.",
                    );
                } else {
                    let mut patch = NodeTaintLabelPatch::default();
                    patch.add_labels.insert(lk, lv);
                    gui.widgets.node_label_key_edit = rune::TextEdit::new("");
                    gui.widgets.node_label_val_edit = rune::TextEdit::new("");
                    if let Ok(Some(cmd)) =
                        gui.request_mutation(ConfirmActionKind::PatchNodeTaintsLabels {
                            cluster_id: key.cluster_id,
                            node_name: key.name,
                            patch,
                        })
                    {
                        cmds.push((TaskSlot::Mutation, SpawnPolicy::AlwaysRun, cmd));
                    }
                }
            }
        }
        GuiAction::SubmitNodeLabelRemove(label_key) => {
            if let Some(key) = gui.inspector.key.clone() {
                let patch = NodeTaintLabelPatch {
                    remove_labels: vec![label_key],
                    ..Default::default()
                };
                if let Ok(Some(cmd)) =
                    gui.request_mutation(ConfirmActionKind::PatchNodeTaintsLabels {
                        cluster_id: key.cluster_id,
                        node_name: key.name,
                        patch,
                    })
                {
                    cmds.push((TaskSlot::Mutation, SpawnPolicy::AlwaysRun, cmd));
                }
            }
        }
        GuiAction::SubmitNodeTaintAdd => {
            if let Some(key) = gui.inspector.key.clone() {
                let tk = gui.widgets.node_taint_key_edit.text.trim().to_owned();
                let tv = gui.widgets.node_taint_val_edit.text.trim().to_owned();
                if tk.is_empty() {
                    gui.push_toast(
                        GuiToastLevel::Warn,
                        "Node Taints",
                        "Taint key cannot be empty.",
                    );
                } else {
                    let patch = NodeTaintLabelPatch {
                        add_taints: vec![NodeTaintSpec {
                            key: tk,
                            value: (!tv.is_empty()).then_some(tv),
                            effect: gui.inspector.node_taint_effect.clone(),
                        }],
                        ..Default::default()
                    };
                    gui.widgets.node_taint_key_edit = rune::TextEdit::new("");
                    gui.widgets.node_taint_val_edit = rune::TextEdit::new("");
                    if let Ok(Some(cmd)) =
                        gui.request_mutation(ConfirmActionKind::PatchNodeTaintsLabels {
                            cluster_id: key.cluster_id,
                            node_name: key.name,
                            patch,
                        })
                    {
                        cmds.push((TaskSlot::Mutation, SpawnPolicy::AlwaysRun, cmd));
                    }
                }
            }
        }
        GuiAction::SubmitNodeTaintRemove(taint_key) => {
            if let Some(key) = gui.inspector.key.clone() {
                let patch = NodeTaintLabelPatch {
                    remove_taint_keys: vec![taint_key],
                    ..Default::default()
                };
                if let Ok(Some(cmd)) =
                    gui.request_mutation(ConfirmActionKind::PatchNodeTaintsLabels {
                        cluster_id: key.cluster_id,
                        node_name: key.name,
                        patch,
                    })
                {
                    cmds.push((TaskSlot::Mutation, SpawnPolicy::AlwaysRun, cmd));
                }
            }
        }
        GuiAction::InspectWebhooks => {
            gui.webhooks_panel_expanded = true;
            if let Some(cid) = gui.active_cluster.clone()
                && gui.clusters.get(&cid).is_none_or(|c| {
                    matches!(c.entry.connection_state, ClusterConnectionState::Connected)
                })
            {
                cmds.push((
                    TaskSlot::WebhooksInspect,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::InspectWebhooks { cluster_id: cid },
                ));
            }
            gui.bump_revision();
        }
        GuiAction::ToggleWebhooksPanel => {
            gui.webhooks_panel_expanded = !gui.webhooks_panel_expanded;
            if gui.webhooks_panel_expanded
                && gui
                    .active_cluster_state()
                    .is_some_and(|c| c.webhook_report.is_none())
                && let Some(cid) = gui.active_cluster.clone()
                && gui.clusters.get(&cid).is_none_or(|c| {
                    matches!(c.entry.connection_state, ClusterConnectionState::Connected)
                })
            {
                cmds.push((
                    TaskSlot::WebhooksInspect,
                    SpawnPolicy::IgnoreIfRunning,
                    CoreCommand::InspectWebhooks { cluster_id: cid },
                ));
            }
            gui.bump_revision();
        }
        GuiAction::ToggleWebhooksVerbose => {
            gui.webhooks_verbose = !gui.webhooks_verbose;
            gui.bump_revision();
        }
        GuiAction::ToggleOperatorsPanel => {
            gui.operators_panel_expanded = !gui.operators_panel_expanded;
            if gui.operators_panel_expanded {
                if gui.selected_operator_kind.is_none()
                    && let Some(first) = gui
                        .active_cluster_state()
                        .and_then(|c| c.operator_summaries.first())
                {
                    gui.selected_operator_kind = Some(first.operator);
                }
                if let Some(cid) = gui.active_cluster.clone()
                    && gui.clusters.get(&cid).is_none_or(|c| {
                        matches!(c.entry.connection_state, ClusterConnectionState::Connected)
                    })
                {
                    cmds.push((
                        TaskSlot::OperatorsInspect,
                        SpawnPolicy::ReplacePrevious,
                        CoreCommand::InspectOperators { cluster_id: cid },
                    ));
                }
            }
            gui.bump_revision();
        }
        GuiAction::InspectOperators => {
            gui.operators_panel_expanded = true;
            if let Some(cid) = gui.active_cluster.clone()
                && gui.clusters.get(&cid).is_none_or(|c| {
                    matches!(c.entry.connection_state, ClusterConnectionState::Connected)
                })
            {
                cmds.push((
                    TaskSlot::OperatorsInspect,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::InspectOperators { cluster_id: cid },
                ));
            }
            gui.bump_revision();
        }
        GuiAction::ToggleWebhookSelection(key) => {
            if !gui.selected_webhook_entries.remove(&key) {
                gui.selected_webhook_entries.insert(key);
            }
            gui.bump_revision();
        }
        GuiAction::SelectAllWebhookIssues => {
            if let Some(report) = gui
                .active_cluster_state()
                .and_then(|c| c.webhook_report.as_ref())
            {
                gui.selected_webhook_entries = report
                    .entries
                    .iter()
                    .filter(|e| e.risk.is_actionable_issue())
                    .map(crate::state::webhook_entry_key)
                    .collect();
            }
            gui.bump_revision();
        }
        GuiAction::SelectAllWebhooks => {
            if let Some(report) = gui
                .active_cluster_state()
                .and_then(|c| c.webhook_report.as_ref())
            {
                gui.selected_webhook_entries = report
                    .entries
                    .iter()
                    .map(crate::state::webhook_entry_key)
                    .collect();
            }
            gui.bump_revision();
        }
        GuiAction::ClearWebhookSelection => {
            gui.selected_webhook_entries.clear();
            gui.bump_revision();
        }
        GuiAction::CopyWebhookIssues(keys) => {
            if let Some(report) = gui
                .active_cluster_state()
                .and_then(|c| c.webhook_report.as_ref())
            {
                let picked: Vec<&clustivo_types::WebhookAuditEntry> = if !keys.is_empty() {
                    let wanted: HashSet<&str> = keys.iter().map(String::as_str).collect();
                    report
                        .entries
                        .iter()
                        .filter(|e| wanted.contains(crate::state::webhook_entry_key(e).as_str()))
                        .collect()
                } else if !gui.selected_webhook_entries.is_empty() {
                    report
                        .entries
                        .iter()
                        .filter(|e| {
                            gui.selected_webhook_entries
                                .contains(&crate::state::webhook_entry_key(e))
                        })
                        .collect()
                } else {
                    report
                        .entries
                        .iter()
                        .filter(|e| e.risk.is_actionable_issue())
                        .collect()
                };
                if !picked.is_empty() {
                    let cluster_name = gui
                        .active_cluster
                        .as_ref()
                        .map(|cid| gui.cluster_display_name(cid))
                        .unwrap_or_else(|| "cluster".to_owned());
                    let md = crate::state::format_webhook_entries_markdown(&cluster_name, &picked);
                    perform_clipboard_copy(gui, "Webhook Audit", &md, false, os_io);
                }
            }
        }
        GuiAction::SendWebhookIssuesToAi(keys) => {
            if let Some(report) = gui
                .active_cluster_state()
                .and_then(|c| c.webhook_report.as_ref())
            {
                let picked: Vec<&clustivo_types::WebhookAuditEntry> = if !keys.is_empty() {
                    let wanted: HashSet<&str> = keys.iter().map(String::as_str).collect();
                    report
                        .entries
                        .iter()
                        .filter(|e| wanted.contains(crate::state::webhook_entry_key(e).as_str()))
                        .collect()
                } else if !gui.selected_webhook_entries.is_empty() {
                    report
                        .entries
                        .iter()
                        .filter(|e| {
                            gui.selected_webhook_entries
                                .contains(&crate::state::webhook_entry_key(e))
                        })
                        .collect()
                } else {
                    report
                        .entries
                        .iter()
                        .filter(|e| e.risk.is_actionable_issue())
                        .collect()
                };
                if !picked.is_empty() {
                    let cluster_name = gui
                        .active_cluster
                        .as_ref()
                        .map(|cid| gui.cluster_display_name(cid))
                        .unwrap_or_else(|| "cluster".to_owned());
                    let md = crate::state::format_webhook_entries_markdown(&cluster_name, &picked);
                    let prompt = format!(
                        "Review these Kubernetes admission webhook audit findings and propose minimal, safe remediation steps:\n\n{md}"
                    );
                    gui.widgets.ai_prompt_edit = rune::TextEdit::new(prompt);
                    if gui.active_view.scope() == ViewScope::Cluster
                        && let Some(cid) = gui.active_cluster.clone()
                    {
                        gui.last_cluster_view.insert(cid, gui.active_view);
                    }
                    gui.last_global_view = ActiveView::AiPanel;
                    gui.active_view = ActiveView::AiPanel;
                    gui.sync_active_tab();
                    if gui.config.ai_config.enabled && gui.ai_agents.is_empty() {
                        cmds.push((
                            TaskSlot::AiSession,
                            SpawnPolicy::IgnoreIfRunning,
                            CoreCommand::ListAiAgents,
                        ));
                    }
                    gui.bump_revision();
                }
            }
        }
        GuiAction::SelectOperatorMicroView(kind) => {
            if gui.selected_operator_kind == kind {
                gui.selected_operator_kind = None;
            } else {
                gui.selected_operator_kind = kind;
            }
            gui.bump_revision();
        }
        GuiAction::RunOperatorQuickAction { key, action } => {
            // BUG-P1-04: Handle inspect/yaml locally and dispatch operator-group-specific mutations
            // cleanly (KubeVirt vs KEDA vs CNPG vs OLM vs Flux/Argo vs cert-manager vs ESO).
            let act_lower = action.to_ascii_lowercase();
            let group_lower = key.kind.group.to_ascii_lowercase();
            let ns = key
                .namespace
                .clone()
                .unwrap_or_else(|| "default".to_owned());
            let ts = now_epoch_ms();
            match act_lower.as_str() {
                "inspect" | "yaml" => {
                    let target_tab = if act_lower == "yaml" {
                        InspectorTab::Yaml
                    } else {
                        InspectorTab::Overview
                    };
                    let strip = gui.inspector.strip_managed_fields;
                    gui.open_inspector_local(key.clone(), target_tab);
                    cmds.push((
                        TaskSlot::ResourceInspect,
                        SpawnPolicy::ReplacePrevious,
                        CoreCommand::FetchResourceFull {
                            key,
                            strip_managed_fields: strip,
                        },
                    ));
                    gui.bump_revision();
                    return cmds;
                }
                _ => {}
            }
            let confirm_kind: Option<ConfirmActionKind> = match act_lower.as_str() {
                "start" | "stop" => {
                    let running = act_lower == "start";
                    let yaml = format!(
                        "apiVersion: {}\nkind: {}\nmetadata:\n  name: {}\n  namespace: {}\nspec:\n  running: {}\n",
                        key.kind.api_version(),
                        key.kind.kind,
                        key.name,
                        ns,
                        running
                    );
                    Some(ConfirmActionKind::ApplyYaml {
                        cluster_id: key.cluster_id.clone(),
                        yaml,
                        force_conflicts: false,
                    })
                }
                "restart" if group_lower.contains("kubevirt") => {
                    let yaml = format!(
                        "apiVersion: {}\nkind: {}\nmetadata:\n  name: {}\n  namespace: {}\n  annotations:\n    kubevirt.io/restart-requested-at: \"{ts}\"\n",
                        key.kind.api_version(),
                        key.kind.kind,
                        key.name,
                        ns
                    );
                    Some(ConfirmActionKind::ApplyYaml {
                        cluster_id: key.cluster_id.clone(),
                        yaml,
                        force_conflicts: false,
                    })
                }
                "renew" | "reissue" => {
                    let yaml = format!(
                        "apiVersion: {}\nkind: {}\nmetadata:\n  name: {}\n  namespace: {}\n  annotations:\n    cert-manager.io/renew-requested-at: \"{ts}\"\n",
                        key.kind.api_version(),
                        key.kind.kind,
                        key.name,
                        ns
                    );
                    Some(ConfirmActionKind::ApplyYaml {
                        cluster_id: key.cluster_id.clone(),
                        yaml,
                        force_conflicts: false,
                    })
                }
                "pause" | "resume" | "unpause" | "suspend" => {
                    let suspend = matches!(act_lower.as_str(), "pause" | "suspend");
                    if group_lower.contains("keda") {
                        let paused_val = if suspend { "true" } else { "false" };
                        let yaml = format!(
                            "apiVersion: {}\nkind: {}\nmetadata:\n  name: {}\n  namespace: {}\n  annotations:\n    autoscaling.keda.sh/paused: \"{paused_val}\"\n",
                            key.kind.api_version(),
                            key.kind.kind,
                            key.name,
                            ns
                        );
                        Some(ConfirmActionKind::ApplyYaml {
                            cluster_id: key.cluster_id.clone(),
                            yaml,
                            force_conflicts: false,
                        })
                    } else if group_lower.contains("kubevirt") {
                        let strategy = if suspend { "Halted" } else { "Always" };
                        let yaml = format!(
                            "apiVersion: {}\nkind: {}\nmetadata:\n  name: {}\n  namespace: {}\nspec:\n  runStrategy: {strategy}\n",
                            key.kind.api_version(),
                            key.kind.kind,
                            key.name,
                            ns
                        );
                        Some(ConfirmActionKind::ApplyYaml {
                            cluster_id: key.cluster_id.clone(),
                            yaml,
                            force_conflicts: false,
                        })
                    } else if group_lower.contains("fluxcd.io") {
                        let tool = if key.kind.kind == "HelmRelease" {
                            clustivo_types::GitOpsTool::FluxHelmRelease
                        } else {
                            clustivo_types::GitOpsTool::FluxKustomization
                        };
                        Some(ConfirmActionKind::GitOpsSuspend {
                            key: key.clone(),
                            tool,
                            suspend,
                        })
                    } else if group_lower.contains("argoproj.io") {
                        Some(ConfirmActionKind::GitOpsSuspend {
                            key: key.clone(),
                            tool: clustivo_types::GitOpsTool::ArgoCd,
                            suspend,
                        })
                    } else {
                        let yaml = format!(
                            "apiVersion: {}\nkind: {}\nmetadata:\n  name: {}\n  namespace: {}\nspec:\n  suspend: {suspend}\n",
                            key.kind.api_version(),
                            key.kind.kind,
                            key.name,
                            ns
                        );
                        Some(ConfirmActionKind::ApplyYaml {
                            cluster_id: key.cluster_id.clone(),
                            yaml,
                            force_conflicts: false,
                        })
                    }
                }
                "approve"
                    if group_lower.contains("coreos.com") || key.kind.kind == "InstallPlan" =>
                {
                    let yaml = format!(
                        "apiVersion: {}\nkind: {}\nmetadata:\n  name: {}\n  namespace: {}\nspec:\n  approved: true\n",
                        key.kind.api_version(),
                        key.kind.kind,
                        key.name,
                        ns
                    );
                    Some(ConfirmActionKind::ApplyYaml {
                        cluster_id: key.cluster_id.clone(),
                        yaml,
                        force_conflicts: false,
                    })
                }
                "backup" if group_lower.contains("cnpg.io") => {
                    let backup_name = format!("{}-manual-{ts}", key.name);
                    let yaml = format!(
                        "apiVersion: postgresql.cnpg.io/v1\nkind: Backup\nmetadata:\n  name: {backup_name}\n  namespace: {ns}\nspec:\n  cluster:\n    name: {}\n",
                        key.name
                    );
                    Some(ConfirmActionKind::ApplyYaml {
                        cluster_id: key.cluster_id.clone(),
                        yaml,
                        force_conflicts: false,
                    })
                }
                "switchover" if group_lower.contains("cnpg.io") => {
                    let yaml = format!(
                        "apiVersion: {}\nkind: {}\nmetadata:\n  name: {}\n  namespace: {}\n  annotations:\n    cnpg.io/reloadedAt: \"{ts}\"\n",
                        key.kind.api_version(),
                        key.kind.kind,
                        key.name,
                        ns
                    );
                    Some(ConfirmActionKind::ApplyYaml {
                        cluster_id: key.cluster_id.clone(),
                        yaml,
                        force_conflicts: false,
                    })
                }
                "sync" | "force-sync" | "refresh" | "reconcile" => {
                    if group_lower.contains("fluxcd.io") {
                        let tool = if key.kind.kind == "HelmRelease" {
                            clustivo_types::GitOpsTool::FluxHelmRelease
                        } else {
                            clustivo_types::GitOpsTool::FluxKustomization
                        };
                        Some(ConfirmActionKind::GitOpsReconcile {
                            key: key.clone(),
                            tool,
                        })
                    } else if group_lower.contains("argoproj.io") {
                        Some(ConfirmActionKind::GitOpsReconcile {
                            key: key.clone(),
                            tool: clustivo_types::GitOpsTool::ArgoCd,
                        })
                    } else if group_lower.contains("external-secrets.io") {
                        Some(ConfirmActionKind::ExternalSecretForceRefresh { key: key.clone() })
                    } else {
                        let yaml = format!(
                            "apiVersion: {}\nkind: {}\nmetadata:\n  name: {}\n  namespace: {}\n  annotations:\n    force-sync: \"{ts}\"\n",
                            key.kind.api_version(),
                            key.kind.kind,
                            key.name,
                            ns
                        );
                        Some(ConfirmActionKind::ApplyYaml {
                            cluster_id: key.cluster_id.clone(),
                            yaml,
                            force_conflicts: false,
                        })
                    }
                }
                _ => {
                    gui.push_toast(
                        GuiToastLevel::Warn,
                        "Operator Quick Action",
                        format!(
                            "Unsupported quick action `{action}` for {}/{}",
                            key.kind.kind, key.name
                        ),
                    );
                    None
                }
            };
            if let Some(kind) = confirm_kind
                && let Ok(Some(cmd)) = gui.request_mutation(kind)
            {
                cmds.push((TaskSlot::Mutation, SpawnPolicy::AlwaysRun, cmd));
            }
        }
        GuiAction::AutoFitTableColumns => {
            // T4-60: Auto-fit across ALL visible table columns including custom label/annotation columns.
            let rows = gui.filtered_resources(now_epoch_ms());
            let max_name = rows
                .iter()
                .map(|r| r.record.key.name.len())
                .max()
                .unwrap_or(16);
            let max_kind = rows
                .iter()
                .map(|r| r.record.key.kind.kind.len())
                .max()
                .unwrap_or(8);
            let max_cluster = rows
                .iter()
                .map(|r| gui.cluster_display_name(&r.record.key.cluster_id).len())
                .max()
                .unwrap_or(10);
            let max_ns = rows
                .iter()
                .filter_map(|r| r.record.key.namespace.as_ref().map(String::len))
                .max()
                .unwrap_or(10);
            let max_status = rows
                .iter()
                .map(|r| crate::state::effective_status_label(&r.record).len())
                .max()
                .unwrap_or(12);
            let max_node = rows
                .iter()
                .filter_map(|r| r.record.node_name.as_ref().map(String::len))
                .max()
                .unwrap_or(12);
            let mut computed: Vec<(String, f32)> = vec![
                (
                    "name".to_owned(),
                    ((max_name as f32) * 8.2 + 36.0).clamp(180.0, 420.0),
                ),
                (
                    "kind".to_owned(),
                    ((max_kind as f32) * 8.0 + 28.0).clamp(90.0, 180.0),
                ),
                (
                    "cluster".to_owned(),
                    ((max_cluster as f32) * 8.0 + 28.0).clamp(110.0, 220.0),
                ),
                (
                    "namespace".to_owned(),
                    ((max_ns as f32) * 7.8 + 28.0).clamp(96.0, 220.0),
                ),
                (
                    "status".to_owned(),
                    ((max_status as f32) * 7.8 + 44.0).clamp(132.0, 260.0),
                ),
                ("ready".to_owned(), 76.0),
                ("restarts".to_owned(), 78.0),
                ("cpu".to_owned(), 86.0),
                ("memory".to_owned(), 94.0),
                (
                    "node".to_owned(),
                    ((max_node as f32) * 7.8 + 28.0).clamp(110.0, 240.0),
                ),
                ("age".to_owned(), 72.0),
            ];
            if let Some(kind_cols) = gui
                .config
                .custom_label_columns
                .get(&gui.active_kind.canonical_key())
            {
                for col_key in kind_cols {
                    let is_ann = col_key.starts_with("ann:") || col_key.starts_with("annotation:");
                    let stripped = col_key
                        .strip_prefix("ann:")
                        .or_else(|| col_key.strip_prefix("annotation:"))
                        .unwrap_or(col_key.as_str());
                    let max_val = rows
                        .iter()
                        .filter_map(|r| {
                            if is_ann {
                                r.record.annotations.get(stripped)
                            } else {
                                r.record.labels.get(stripped)
                            }
                        })
                        .map(String::len)
                        .max()
                        .unwrap_or(stripped.len());
                    computed.push((
                        col_key.clone(),
                        ((max_val.max(stripped.len()) as f32) * 7.8 + 28.0).clamp(96.0, 240.0),
                    ));
                }
            }
            for (col, w) in computed {
                gui.persisted_column_widths.insert(col.clone(), w);
                gui.widgets.resources_table.set_column_width(col, w);
            }
            gui.bump_revision();
            enqueue_save_workspace_state(gui, &mut cmds);
        }
        GuiAction::ResetTableColumnWidths => {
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
                gui.widgets.resources_table.reset_column_width(col);
            }
            gui.persisted_column_widths.clear();
            gui.bump_revision();
            enqueue_save_workspace_state(gui, &mut cmds);
        }
        GuiAction::SetErrorLogSeverityFilter(sev) => {
            gui.app_error_severity_filter = sev;
            gui.app_error_page = 0;
            gui.bump_revision();
        }
        GuiAction::SetErrorLogSourceFilter(src) => {
            gui.app_error_source_filter = src;
            gui.app_error_page = 0;
            gui.bump_revision();
        }
        GuiAction::SetErrorLogSessionFilter(sess) => {
            gui.app_error_session_filter = sess;
            gui.app_error_page = 0;
            gui.bump_revision();
        }
        GuiAction::SetErrorLogSearch(query) => {
            gui.app_error_search = query;
            gui.app_error_page = 0;
            gui.bump_revision();
        }
        GuiAction::SetErrorLogPage(page) => {
            gui.app_error_page = page;
            gui.bump_revision();
        }
        GuiAction::SelectErrorLog(id) => {
            gui.selected_app_error_id = Some(id);
            gui.app_error_detail_modal_open = true;
            gui.bump_revision();
        }
        GuiAction::CloseErrorLogDetailModal => {
            gui.app_error_detail_modal_open = false;
            gui.maybe_flush_pending_update_modal();
            gui.bump_revision();
        }
        GuiAction::ToggleErrorLogRawDetail(id) => {
            if !gui.app_error_raw_detail_expanded.remove(&id) {
                if gui.app_error_raw_detail_expanded.len() >= 256
                    && let Some(oldest) = gui.app_error_raw_detail_expanded.first().copied()
                {
                    gui.app_error_raw_detail_expanded.remove(&oldest);
                }
                gui.app_error_raw_detail_expanded.insert(id);
            }
            gui.bump_revision();
        }
        GuiAction::CopyErrorBugReport => {
            if let Some(entry) = gui.selected_app_error_entry().cloned() {
                let env = gui.build_diagnostic_env();
                let (report_md, _) = format_single_error_markdown(&entry, &gui.profile, &env);
                let lang = gui.config.language;
                gui.last_clipboard_text = Some(report_md.clone());
                if let Some(queue) = os_io {
                    queue.push(PendingOsIo::ClipboardCopy {
                        label: tr(lang, "error_logs.btn_copy_report").to_owned(),
                        content: report_md,
                        sensitive: false,
                    });
                } else {
                    gui.push_toast(
                        GuiToastLevel::Success,
                        tr(lang, "nav.error_logs"),
                        tr(lang, "error_logs.toast_copied"),
                    );
                }
                gui.bump_revision();
            }
        }
        GuiAction::CopyErrorRawDetail(id) => {
            if let Some(raw_detail) = gui
                .app_error_logs
                .iter()
                .find(|e| e.id == id)
                .and_then(|e| e.detail.clone())
            {
                let (redacted, _) = redact_diagnostic_text(&raw_detail, true);
                let lang = gui.config.language;
                gui.last_clipboard_text = Some(redacted.clone());
                if let Some(queue) = os_io {
                    queue.push(PendingOsIo::ClipboardCopy {
                        label: tr(lang, "error_logs.field_detail").to_owned(),
                        content: redacted,
                        sensitive: false,
                    });
                } else {
                    gui.push_toast(
                        GuiToastLevel::Success,
                        tr(lang, "nav.error_logs"),
                        tr(lang, "error_logs.toast_copied_raw"),
                    );
                }
                gui.bump_revision();
            }
        }
        GuiAction::CopyAllErrorBugReports => {
            let entries: Vec<clustivo_types::AppErrorLogEntry> =
                gui.filtered_app_error_logs().into_iter().cloned().collect();
            let count = entries.len();
            let filter_summary = describe_filter_summary(&gui.current_error_log_filter());
            let env = gui.build_diagnostic_env();
            let (bundle_md, _) =
                format_bundle_markdown(&entries, &gui.profile, &env, &filter_summary);
            let lang = gui.config.language;
            gui.last_clipboard_text = Some(bundle_md.clone());
            if let Some(queue) = os_io {
                queue.push(PendingOsIo::ClipboardCopy {
                    label: tr_fmt(
                        lang,
                        "error_logs.btn_copy_all",
                        &[("count", &count.to_string())],
                    ),
                    content: bundle_md,
                    sensitive: false,
                });
            } else {
                let msg = tr_fmt(
                    lang,
                    "error_logs.toast_copied_all",
                    &[("count", &count.to_string())],
                );
                gui.push_toast(GuiToastLevel::Success, tr(lang, "nav.error_logs"), msg);
            }
            gui.bump_revision();
        }
        GuiAction::ExportDiagnosticReport(format) => {
            record_breadcrumb(
                DiagnosticBreadcrumbKind::Action,
                &format!("export_diagnostic_report:{}", format.file_extension()),
            );
            // T4-43: Dedicated `TaskSlot::ErrorLogsExport` so reloads never cancel in-flight exports.
            cmds.push((
                TaskSlot::ErrorLogsExport,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ExportDiagnosticReport {
                    filter: gui.current_error_log_filter(),
                    format,
                    output_path: None,
                    active_view: Some(format!("{:?}", gui.active_view)),
                    breadcrumbs: global_breadcrumbs().snapshot(),
                },
            ));
        }
        GuiAction::OpenAppLogFile => {
            record_breadcrumb(DiagnosticBreadcrumbKind::Action, "open_app_log_file");
            let lang = gui.config.language;
            gui.push_toast(
                GuiToastLevel::Info,
                tr(lang, "nav.error_logs"),
                tr(lang, "error_logs.toast_opened_file"),
            );
            cmds.push((
                TaskSlot::ErrorLogs,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::OpenAppLogFile,
            ));
            gui.bump_revision();
        }
        GuiAction::OpenPrefilledGithubIssue => {
            if let Some(entry) = gui.selected_app_error_entry().cloned() {
                let env = gui.build_diagnostic_env();
                let (report_md, _) = format_single_error_markdown(&entry, &gui.profile, &env);
                let lang = gui.config.language;
                match build_prefilled_github_issue_url(&entry, &report_md) {
                    Ok(url) => {
                        gui.last_opened_url = Some(url.clone());
                        if let Some(queue) = os_io {
                            queue.push(PendingOsIo::OpenUrl { url });
                        }
                        gui.push_toast(
                            GuiToastLevel::Info,
                            tr(lang, "nav.error_logs"),
                            tr(lang, "error_logs.toast_opening_issue"),
                        );
                    }
                    Err(err) => {
                        gui.push_toast(
                            GuiToastLevel::Error,
                            tr(lang, "nav.error_logs"),
                            err.to_string(),
                        );
                    }
                }
                gui.bump_revision();
            }
        }
        GuiAction::ReloadAppErrorLogs => {
            let _ = gui.drain_global_live_diagnostics();
            gui.request_error_log_summary_refresh();
            cmds.push((
                TaskSlot::ErrorLogs,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ListAppErrorLogs {
                    filter: gui.current_error_log_filter(),
                },
            ));
            gui.bump_revision();
        }
        GuiAction::ClearAppErrorLogs => {
            record_breadcrumb(DiagnosticBreadcrumbKind::Action, "clear_app_error_logs");
            let now = gui.reference_now_ms.unwrap_or_else(now_epoch_ms);
            let cleared_count = gui.app_error_logs.len();
            gui.apply_app_error_logs_cleared(cleared_count, now);
            gui.error_log_summary_24h =
                Some(clustivo_platform::store::AppErrorLogSummary::default());
            gui.request_error_log_summary_refresh();
            cmds.push((
                TaskSlot::ErrorLogs,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ClearAppErrorLogs {
                    cleared_before_epoch_ms: None,
                },
            ));
            gui.bump_revision();
        }

        // F-19 User-Space Daemon Control
        GuiAction::RefreshDaemonStatus => {
            cmds.push((
                TaskSlot::DaemonControl,
                SpawnPolicy::AlwaysRun,
                CoreCommand::GetDaemonStatus,
            ));
        }
        GuiAction::StopDaemon => {
            cmds.push((
                TaskSlot::DaemonControl,
                SpawnPolicy::AlwaysRun,
                CoreCommand::StopDaemon,
            ));
            gui.bump_revision();
        }
        GuiAction::RestartDaemon => {
            cmds.push((
                TaskSlot::DaemonControl,
                SpawnPolicy::AlwaysRun,
                CoreCommand::RestartDaemon,
            ));
            gui.bump_revision();
        }
        GuiAction::QuitAllAndStopDaemon => {
            // DR-06: Do not race an async StopDaemon against shutdown_blocking_inner(true).
            gui.quitting_for_update = true;
            gui.bump_revision();
        }
        GuiAction::ToggleDaemonEnabled => {
            gui.config.daemon_enabled = !gui.config.daemon_enabled;
            gui.bump_revision();
            cmds.push((
                TaskSlot::Mutation,
                SpawnPolicy::AlwaysRun,
                CoreCommand::SaveConfig(Box::new(gui.config.clone())),
            ));
        }
        GuiAction::ToggleDaemonKeepAlive => {
            gui.config.daemon_keep_alive_on_close = !gui.config.daemon_keep_alive_on_close;
            gui.daemon_status.keep_alive_on_gui_close = gui.config.daemon_keep_alive_on_close;
            gui.bump_revision();
            cmds.push((
                TaskSlot::Mutation,
                SpawnPolicy::AlwaysRun,
                CoreCommand::SaveConfig(Box::new(gui.config.clone())),
            ));
        }

        // F-20 Global P0 Actions
        GuiAction::ToggleYamlBlame => {
            gui.inspector.blame_enabled = !gui.inspector.blame_enabled;
            if gui.inspector.blame_enabled
                && let Some(key) = gui.inspector.key.clone()
            {
                cmds.push((
                    TaskSlot::YamlBlame,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::ComputeYamlBlame { key },
                ));
            }
            gui.bump_revision();
        }
        GuiAction::SetBlameManagerFilter(manager) => {
            gui.inspector.blame_manager_filter = manager;
            gui.bump_revision();
        }
        GuiAction::ScanOrphanedResources => {
            if let Some(cid) = gui.active_cluster.clone() {
                let include_kinds = gui.orphan_kind_filter.clone().into_iter().collect();
                cmds.push((
                    TaskSlot::OrphanSweep,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::ScanOrphanedResources {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                        include_kinds,
                    },
                ));
            }
        }
        GuiAction::ToggleOrphanSelection(key) => {
            if let Some(pos) = gui.orphan_selected_keys.iter().position(|k| k == &key) {
                gui.orphan_selected_keys.remove(pos);
            } else {
                gui.orphan_selected_keys.push(key);
            }
            gui.bump_revision();
        }
        GuiAction::SetOrphanKindFilter(kind) => {
            gui.orphan_kind_filter = kind;
            gui.bump_revision();
        }
        GuiAction::DeleteSelectedOrphans { confirmation_name } => {
            if let Some(cid) = gui.active_cluster.clone() {
                if gui.is_read_only(Some(&cid)) {
                    gui.push_toast(
                        GuiToastLevel::Warn,
                        "SafetyGuard",
                        tr(gui.config.language, "safety.read_only_blocked"),
                    );
                } else {
                    // DR-01: Strictly filter selected orphan keys to the active cluster.
                    let keys: Vec<_> = gui
                        .orphan_selected_keys
                        .iter()
                        .filter(|k| k.cluster_id == cid)
                        .cloned()
                        .collect();
                    if !keys.is_empty() {
                        gui.pending_orphan_delete_cluster = Some(cid.clone());
                        cmds.push((
                            TaskSlot::OrphanDelete,
                            SpawnPolicy::AlwaysRun,
                            CoreCommand::DeleteOrphanedResources {
                                cluster_id: cid,
                                keys,
                                confirmation_name,
                            },
                        ));
                    }
                }
            }
        }
        GuiAction::InspectPolicyReports => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::PolicyReports,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::InspectPolicyReports {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                    },
                ));
            }
        }
        GuiAction::SetPolicySourceFilter(source) => {
            gui.policy_source_filter = source;
            gui.bump_revision();
        }
        GuiAction::AnalyzeAttackPaths => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::AttackPaths,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::AnalyzeAttackPaths {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                    },
                ));
            }
        }
        GuiAction::SetTopologyOverlayMode(mode) => {
            gui.topology_overlay_mode = mode;
            if mode == clustivo_types::TopologyOverlayMode::DevSecAttackSurface
                && let Some(cid) = gui.active_cluster.clone()
            {
                cmds.push((
                    TaskSlot::AttackPaths,
                    SpawnPolicy::IgnoreIfRunning,
                    CoreCommand::AnalyzeAttackPaths {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                    },
                ));
            }
            gui.bump_revision();
        }
        GuiAction::OpenPodResizeModal(key) => {
            // BUG-13: Populate all resizable containers (regular + native sidecars) with their
            // live current requests/limits instead of hardcoded dummy `"100m"/"500m"` values.
            let rec = gui.find_record(&key);
            let raw_opt = (gui.inspector.key.as_ref() == Some(&key))
                .then_some(gui.inspector.raw_json.as_ref())
                .flatten();
            let mut available = extract_pod_resizable_containers(rec, raw_opt);
            if available.is_empty() {
                available.push(PodContainerResizeSpec {
                    container_name: "main".to_owned(),
                    ..Default::default()
                });
            }
            let first = available[0].clone();
            gui.pod_resize_modal = crate::state::PodResizeModalState {
                open: true,
                key: Some(key),
                available_containers: available.clone(),
                selected_container_idx: 0,
                container_resizes: available,
                preview: None,
                status: None,
                confirmation_input: String::new(),
                loading: false,
            };
            gui.widgets.pod_resize_cpu_req_edit =
                rune::TextEdit::new(first.cpu_request.unwrap_or_default());
            gui.widgets.pod_resize_cpu_lim_edit =
                rune::TextEdit::new(first.cpu_limit.unwrap_or_default());
            gui.widgets.pod_resize_mem_req_edit =
                rune::TextEdit::new(first.memory_request.unwrap_or_default());
            gui.widgets.pod_resize_mem_lim_edit =
                rune::TextEdit::new(first.memory_limit.unwrap_or_default());
            gui.widgets.pod_resize_confirm_edit = rune::TextEdit::new("");
            gui.bump_revision();
        }
        GuiAction::ClosePodResizeModal => {
            gui.pod_resize_modal.open = false;
            gui.bump_revision();
        }
        GuiAction::PreviewPodResize => {
            if let Some(key) = gui.pod_resize_modal.key.clone() {
                sync_active_pod_resize_edits(gui);
                let specs = parse_pod_resize_specs(gui);
                gui.pod_resize_modal.container_resizes = specs.clone();
                gui.pod_resize_modal.loading = true;
                cmds.push((
                    TaskSlot::PodResizePreview,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::PreviewResizePodInPlace {
                        key,
                        container_resizes: specs,
                    },
                ));
                gui.bump_revision();
            }
        }
        GuiAction::ApplyPodResize => {
            if let Some(key) = gui.pod_resize_modal.key.clone() {
                if gui.is_read_only(Some(&key.cluster_id)) {
                    gui.push_toast(
                        GuiToastLevel::Warn,
                        "SafetyGuard",
                        tr(gui.config.language, "safety.read_only_blocked"),
                    );
                } else if !gui
                    .pod_resize_modal
                    .preview
                    .as_ref()
                    .is_some_and(|p| p.supported)
                {
                    let msg = gui
                        .pod_resize_modal
                        .preview
                        .as_ref()
                        .and_then(|p| p.unsupported_reason.clone())
                        .unwrap_or_else(|| {
                            "Run Dry-Run Preview first to verify restart impact before applying."
                                .to_owned()
                        });
                    gui.push_toast(
                        GuiToastLevel::Warn,
                        tr(gui.config.language, "resize.dialog_title"),
                        msg,
                    );
                } else {
                    sync_active_pod_resize_edits(gui);
                    let specs = parse_pod_resize_specs(gui);
                    gui.pod_resize_modal.container_resizes = specs.clone();
                    let confirm = {
                        let t = gui.widgets.pod_resize_confirm_edit.text.trim();
                        (!t.is_empty()).then(|| t.to_owned())
                    };
                    gui.pod_resize_modal.loading = true;
                    cmds.push((
                        TaskSlot::PodResizeApply,
                        SpawnPolicy::AlwaysRun,
                        CoreCommand::ResizePodInPlace {
                            key,
                            container_resizes: specs,
                            confirmation_name: confirm,
                        },
                    ));
                    gui.bump_revision();
                }
            }
        }
        GuiAction::UpdatePvcVolumeAttributesClass {
            key,
            class_name,
            confirmation_name,
        } => {
            if gui.is_read_only(Some(&key.cluster_id)) {
                gui.push_toast(
                    GuiToastLevel::Warn,
                    "SafetyGuard",
                    tr(gui.config.language, "safety.read_only_blocked"),
                );
            } else {
                cmds.push((
                    TaskSlot::Mutation,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::UpdatePvcVolumeAttributesClass {
                        key,
                        class_name,
                        confirmation_name,
                    },
                ));
            }
        }
        GuiAction::ComputePodStartupWaterfall(key) => {
            cmds.push((
                TaskSlot::PodStartupWaterfall,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ComputePodStartupWaterfall { key },
            ));
        }
        GuiAction::BuildIncidents => {
            if let Some(cid) = gui.active_cluster.clone() {
                gui.pending_incidents_cluster = Some(cid.clone());
                cmds.push((
                    TaskSlot::IncidentsBuild,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::BuildIncidents {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                    },
                ));
            }
        }
        GuiAction::ComputePvcDiskUsage => {
            if let Some(cid) = gui.active_cluster.clone() {
                gui.pending_pvc_disk_cluster = Some(cid.clone());
                cmds.push((
                    TaskSlot::PvcDiskUsage,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::ComputePvcDiskUsage {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                    },
                ));
            }
        }
        GuiAction::SaveClusterWorkspace(ws) => {
            cmds.push((
                TaskSlot::Mutation,
                SpawnPolicy::AlwaysRun,
                CoreCommand::SaveClusterWorkspace(ws),
            ));
        }
        GuiAction::DeleteClusterWorkspace(workspace_id) => {
            if gui.active_workspace_id.as_deref() == Some(workspace_id.as_str()) {
                gui.active_workspace_id = None;
            }
            cmds.push((
                TaskSlot::Mutation,
                SpawnPolicy::AlwaysRun,
                CoreCommand::DeleteClusterWorkspace { workspace_id },
            ));
            gui.bump_revision();
        }
        GuiAction::SelectClusterWorkspace(ws_id) => {
            gui.active_workspace_id = ws_id.clone();
            let mut hydrated_clusters: Vec<ClusterId> = Vec::new();
            if let Some(id) = ws_id
                && let Some(ws) = gui
                    .config
                    .cluster_workspaces
                    .iter()
                    .find(|w| w.id == id)
                    .cloned()
            {
                if let Some(first) = ws.cluster_ids.first().cloned() {
                    gui.select_cluster_local(first);
                    gui.selected_clusters = ws.cluster_ids.clone();
                    hydrated_clusters = ws.cluster_ids;
                }
                if ws.default_namespaces.len() == 1 {
                    gui.set_namespace_scope(clustivo_types::NamespaceScope::Named(
                        ws.default_namespaces[0].clone(),
                    ));
                } else if ws.default_namespaces.len() > 1 {
                    gui.set_namespace_scope(clustivo_types::NamespaceScope::Multiple(
                        ws.default_namespaces,
                    ));
                }
            }
            // DR-20: Hydrate newly selected workspace clusters, refresh active view, and persist state.
            let ns = gui.selected_single_namespace();
            for cid in hydrated_clusters {
                let already_connected = gui.clusters.get(&cid).is_some_and(|c| {
                    matches!(c.entry.connection_state, ClusterConnectionState::Connected)
                });
                enqueue_cluster_hydration_cmds(&cid, &ns, !already_connected, &mut cmds);
            }
            enqueue_view_refresh(gui, &mut cmds);
            enqueue_save_workspace_state(gui, &mut cmds);
            gui.bump_revision();
        }
        GuiAction::OpenGlobalSearch => {
            gui.global_search.open = true;
            gui.widgets.global_search_edit = rune::TextEdit::new(gui.global_search.query.clone());
            tx.focus("global-search-input", true);
            gui.bump_revision();
        }
        GuiAction::CloseGlobalSearch => {
            gui.global_search.open = false;
            gui.bump_revision();
        }
        GuiAction::RunGlobalSearch(expr) => {
            gui.global_search.query = expr.clone();
            gui.global_search.loading = !expr.trim().is_empty();
            if !expr.trim().is_empty() {
                cmds.push((
                    TaskSlot::GlobalSearch,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::GlobalSearchAcrossClusters(GlobalSearchQuery {
                        expr,
                        cluster_ids: Vec::new(),
                        limit: 200,
                    }),
                ));
            } else {
                gui.global_search.results.clear();
            }
            gui.bump_revision();
        }
        GuiAction::OpenBreakGlassModal(cid) => {
            if GuiState::is_replay_cluster_id(&cid) {
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(gui.config.language, "case_replay.banner_badge"),
                    tr(gui.config.language, "case_replay.banner_ro_enforced"),
                );
            } else if gui.config.global_read_only {
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(gui.config.language, "break_glass.unlock_btn"),
                    tr(gui.config.language, "break_glass.global_ro_blocked"),
                );
            } else {
                let cname = gui.cluster_display_name(&cid);
                gui.break_glass_modal = crate::state::BreakGlassModalState {
                    open: true,
                    cluster_id: Some(cid),
                    cluster_name: cname,
                    confirmation_input: String::new(),
                    duration: clustivo_types::BreakGlassDuration::Minutes15,
                    reason: String::new(),
                    error: None,
                };
                gui.widgets.break_glass_confirm_edit = rune::TextEdit::new("");
                gui.widgets.break_glass_reason_edit = rune::TextEdit::new("");
                tx.focus("break-glass-confirm-input", true);
                gui.bump_revision();
            }
        }
        GuiAction::CloseBreakGlassModal => {
            gui.break_glass_modal.open = false;
            gui.bump_revision();
        }
        GuiAction::SetBreakGlassDuration(dur) => {
            gui.break_glass_modal.duration = dur;
            gui.bump_revision();
        }
        GuiAction::SubmitBreakGlassUnlock => {
            if gui
                .break_glass_modal
                .cluster_id
                .as_ref()
                .is_some_and(GuiState::is_replay_cluster_id)
            {
                gui.break_glass_modal.error =
                    Some(tr(gui.config.language, "case_replay.banner_ro_enforced").to_owned());
            } else if gui.config.global_read_only {
                gui.break_glass_modal.error =
                    Some(tr(gui.config.language, "break_glass.global_ro_blocked").to_owned());
            } else if let Some(cid) = gui.break_glass_modal.cluster_id.clone() {
                let typed = gui.widgets.break_glass_confirm_edit.text.trim().to_owned();
                let reason = {
                    let r = gui.widgets.break_glass_reason_edit.text.trim();
                    (!r.is_empty()).then(|| r.to_owned())
                };
                cmds.push((
                    TaskSlot::BreakGlassControl,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::UnlockClusterTemporarily {
                        cluster_id: cid,
                        confirmation_name: typed,
                        duration: gui.break_glass_modal.duration,
                        reason,
                    },
                ));
            }
            gui.bump_revision();
        }
        GuiAction::RelockCluster(cluster_id) => {
            cmds.push((
                TaskSlot::BreakGlassControl,
                SpawnPolicy::AlwaysRun,
                CoreCommand::RelockCluster { cluster_id },
            ));
        }

        // F-23 Pillar 3.21 Expansion Actions
        GuiAction::ConfigureTeamSync {
            config,
            passphrase,
            backend_secret,
        } => {
            gui.config.team_sync = config.clone();
            // DR-10: Immediately zeroize & clear plaintext passphrase/credential widgets.
            {
                use zeroize::Zeroize;
                gui.widgets.team_sync_passphrase_edit.text.zeroize();
                gui.widgets.team_sync_passphrase_edit = rune::TextEdit::new("");
                gui.widgets.team_sync_backend_secret_edit.text.zeroize();
                gui.widgets.team_sync_backend_secret_edit = rune::TextEdit::new("");
            }
            cmds.push((
                TaskSlot::TeamSync,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ConfigureTeamSync {
                    config: Box::new(config),
                    passphrase,
                    backend_secret,
                },
            ));
            gui.bump_revision();
        }
        GuiAction::ListTeamSyncSpaces => {
            cmds.push((
                TaskSlot::TeamSync,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ListTeamSyncSpaces,
            ));
        }
        GuiAction::PreviewTeamSyncDiff(space_id) => {
            cmds.push((
                TaskSlot::TeamSync,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::PreviewTeamSyncDiff { space_id },
            ));
        }
        GuiAction::PullTeamSyncSpace {
            space_id,
            allow_import_plugins,
        } => {
            cmds.push((
                TaskSlot::TeamSync,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::PullTeamSyncSpace {
                    space_id,
                    allow_import_plugins,
                },
            ));
        }
        GuiAction::PushTeamSyncSpace { space_id, force } => {
            cmds.push((
                TaskSlot::TeamSync,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::PushTeamSyncSpace { space_id, force },
            ));
        }
        GuiAction::ResolveTeamSyncConflict {
            space_id,
            resolution,
        } => {
            cmds.push((
                TaskSlot::TeamSync,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ResolveTeamSyncConflict {
                    space_id,
                    resolution,
                },
            ));
        }
        GuiAction::StartWebServer(cfg) => {
            // DR-10: Never retain plaintext `auth_token` inside `gui.config.web_server`
            // so subsequent `SaveConfig` calls cannot write bearer tokens to `config.toml`.
            let mut persisted_cfg = cfg.clone();
            persisted_cfg.auth_token = None;
            gui.config.web_server = persisted_cfg;
            cmds.push((
                TaskSlot::WebServer,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::StartWebServer(Box::new(cfg)),
            ));
            cmds.push((
                TaskSlot::WebServer,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::GetEphemeralAuthToken {
                    service: "web".to_owned(),
                },
            ));
            gui.bump_revision();
        }
        GuiAction::StopWebServer => {
            gui.ephemeral_auth_tokens.remove("web");
            cmds.push((
                TaskSlot::WebServer,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::StopWebServer,
            ));
        }
        GuiAction::GetWebServerStatus => {
            cmds.push((
                TaskSlot::WebServer,
                SpawnPolicy::IgnoreIfRunning,
                CoreCommand::GetWebServerStatus,
            ));
        }
        GuiAction::FetchHubbleL7Flows(filter) => {
            cmds.push((
                TaskSlot::HubbleFlows,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::FetchHubbleL7Flows(filter),
            ));
        }
        GuiAction::StartHubbleFlowStream(filter) => {
            cmds.push((
                TaskSlot::HubbleFlows,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::StartHubbleFlowStream(filter),
            ));
        }
        GuiAction::StopHubbleFlowStream => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::HubbleFlows,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::StopHubbleFlowStream { cluster_id: cid },
                ));
            }
        }
        GuiAction::ToggleTopologyHubbleTab(enabled) => {
            gui.topology_hubble_tab = enabled;
            if enabled && let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::HubbleFlows,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::FetchHubbleL7Flows(HubbleStreamFilter {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                        ..Default::default()
                    }),
                ));
            }
            gui.bump_revision();
        }
        GuiAction::BuildOptimizationPlan => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::OptimizationPlan,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::BuildOptimizationPlan {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                    },
                ));
            }
        }
        GuiAction::CreateGitOpsPr(req) => {
            if let Some(cid) = gui.active_cluster.clone() {
                gui.pending_gitops_pr_clusters.push_back(cid);
                while gui.pending_gitops_pr_clusters.len() > 32 {
                    let _ = gui.pending_gitops_pr_clusters.pop_front();
                }
            }
            cmds.push((
                TaskSlot::GitOpsPr,
                SpawnPolicy::AlwaysRun,
                CoreCommand::CreateGitOpsPr(Box::new(req)),
            ));
        }
        GuiAction::ProbeLocalClusterProviders => {
            cmds.push((
                TaskSlot::LocalClusters,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ProbeLocalClusterProviders,
            ));
        }
        GuiAction::RunLocalClusterAction(spec) => {
            cmds.push((
                TaskSlot::LocalClusters,
                SpawnPolicy::AlwaysRun,
                CoreCommand::RunLocalClusterAction(spec),
            ));
        }
        GuiAction::InspectClusterApi => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::ClusterApi,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::InspectClusterApi {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                    },
                ));
            }
        }
        GuiAction::OpenTrafficInterceptModal(target) => {
            gui.traffic_intercept_modal.open = true;
            gui.traffic_intercept_modal.target = Some(target);
            gui.traffic_intercept_modal.preview = None;
            gui.traffic_intercept_modal.validation_error = None;
            gui.widgets.intercept_confirm_edit = rune::TextEdit::new("");
            cmds.push((
                TaskSlot::TrafficIntercept,
                SpawnPolicy::IgnoreIfRunning,
                CoreCommand::ProbeTrafficInterceptTools,
            ));
            gui.bump_revision();
        }
        GuiAction::CloseTrafficInterceptModal => {
            gui.traffic_intercept_modal.open = false;
            gui.traffic_intercept_modal.validation_error = None;
            gui.bump_revision();
        }
        GuiAction::SetTrafficInterceptTool(tool) => {
            gui.traffic_intercept_modal.tool = tool;
            gui.traffic_intercept_modal.validation_error = None;
            gui.bump_revision();
        }
        GuiAction::SetTrafficInterceptMode(mode) => {
            gui.traffic_intercept_modal.mode = mode;
            gui.traffic_intercept_modal.validation_error = None;
            gui.bump_revision();
        }
        GuiAction::ProbeTrafficInterceptTools => {
            cmds.push((
                TaskSlot::TrafficIntercept,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ProbeTrafficInterceptTools,
            ));
        }
        GuiAction::PreviewTrafficIntercept => {
            if let Some(target) = gui.traffic_intercept_modal.target.clone() {
                let spec = build_traffic_intercept_spec(gui, target);
                gui.traffic_intercept_modal.validation_error = None;
                cmds.push((
                    TaskSlot::TrafficIntercept,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::PreviewTrafficIntercept(Box::new(spec)),
                ));
            } else {
                gui.push_toast(
                    GuiToastLevel::Warn,
                    "Traffic Intercept",
                    "Select a Pod, Deployment, or Service before previewing traffic intercept.",
                );
            }
        }
        GuiAction::LaunchTrafficIntercept => {
            if let Some(target) = gui.traffic_intercept_modal.target.clone() {
                if gui.is_read_only(Some(&target.cluster_id)) {
                    gui.push_toast(
                        GuiToastLevel::Warn,
                        "SafetyGuard",
                        tr(gui.config.language, "safety.read_only_blocked"),
                    );
                } else {
                    let spec = build_traffic_intercept_spec(gui, target.clone());
                    // BUG-P5-18: MirrorD `exec` requires a local command (`-- <binary> [args...]`).
                    if spec.tool == clustivo_types::TrafficInterceptTool::MirrorD
                        && spec.local_command.is_empty()
                    {
                        let msg = "MirrorD requires a local command (e.g. `cargo run` or `node server.js`).".to_owned();
                        gui.traffic_intercept_modal.validation_error = Some(msg.clone());
                        gui.push_toast(GuiToastLevel::Warn, "MirrorD", msg);
                        gui.bump_revision();
                        return cmds;
                    }
                    // BUG-P5-19: Validate Steal / Production confirmation BEFORE closing modal & opening terminal.
                    let needs_confirm = spec.mode == clustivo_types::TrafficInterceptMode::Steal
                        || gui.is_production(Some(&target.cluster_id));
                    if needs_confirm
                        && spec.confirmation_name.as_deref() != Some(target.name.as_str())
                    {
                        let msg = format!(
                            "Type `{}` in confirmation field before launching {} intercept.",
                            target.name,
                            if spec.mode == clustivo_types::TrafficInterceptMode::Steal {
                                "Steal"
                            } else {
                                "Production"
                            }
                        );
                        gui.traffic_intercept_modal.validation_error = Some(msg.clone());
                        gui.push_toast(GuiToastLevel::Warn, "SafetyGuard", msg);
                        gui.bump_revision();
                        return cmds;
                    }
                    gui.traffic_intercept_modal.validation_error = None;
                    let seq = gui.next_local_shell_seq;
                    gui.next_local_shell_seq = gui.next_local_shell_seq.saturating_add(1).max(1);
                    let session_id = TerminalSessionId::new(format!(
                        "intercept:{}:{}:{seq}",
                        target.cluster_id, target.name
                    ));
                    gui.terminal.active_session_id = Some(session_id.clone());
                    gui.terminal.target_label = format!("intercept {}", target.name);
                    gui.bottom_dock_open = true;
                    gui.bottom_dock_tab = BottomDockTab::Terminal;
                    gui.traffic_intercept_modal.open = false;
                    cmds.push((
                        TaskSlot::Terminal(session_id.clone()),
                        SpawnPolicy::ReplacePrevious,
                        CoreCommand::LaunchTrafficIntercept {
                            session_id,
                            spec: Box::new(spec),
                            size: TerminalSize {
                                cols: gui.terminal.cols,
                                rows: gui.terminal.rows,
                            },
                        },
                    ));
                    gui.bump_revision();
                }
            } else {
                gui.push_toast(
                    GuiToastLevel::Warn,
                    "Traffic Intercept",
                    "Select a Pod, Deployment, or Service before launching traffic intercept.",
                );
            }
        }
        GuiAction::InspectPipelines => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::PipelinesInspect,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::InspectPipelines {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                    },
                ));
            }
        }
        GuiAction::InspectRuntimeSecurity => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::RuntimeSecurityInspect,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::InspectRuntimeSecurity {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                    },
                ));
            }
        }
        GuiAction::StartRuntimeSecurityStream => {
            if let Some(cid) = gui.active_cluster.clone() {
                gui.runtime_security_streaming = true;
                cmds.push((
                    TaskSlot::RuntimeSecurityStream,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::StartRuntimeSecurityStream {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                    },
                ));
                gui.bump_revision();
            }
        }
        GuiAction::StopRuntimeSecurityStream => {
            gui.runtime_security_streaming = false;
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::RuntimeSecurityStream,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::StopRuntimeSecurityStream { cluster_id: cid },
                ));
            }
            gui.bump_revision();
        }
        GuiAction::StartFalcoWebhookReceiver { port, auth_token } => {
            {
                use zeroize::Zeroize;
                gui.widgets.falco_webhook_token_edit.text.zeroize();
                gui.widgets.falco_webhook_token_edit = rune::TextEdit::new("");
            }
            cmds.push((
                TaskSlot::FalcoWebhook,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::StartFalcoWebhookReceiver {
                    port,
                    auth_token,
                    cluster_id: gui.active_cluster.clone(),
                },
            ));
            cmds.push((
                TaskSlot::FalcoWebhook,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::GetEphemeralAuthToken {
                    service: "falco".to_owned(),
                },
            ));
        }
        GuiAction::StopFalcoWebhookReceiver => {
            gui.ephemeral_auth_tokens.remove("falco");
            cmds.push((
                TaskSlot::FalcoWebhook,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::StopFalcoWebhookReceiver,
            ));
        }
        GuiAction::StartOtlpReceiver { config } => {
            cmds.push((
                TaskSlot::OtlpTraces,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::StartOtlpReceiver { config },
            ));
        }
        GuiAction::StopOtlpReceiver => {
            cmds.push((
                TaskSlot::OtlpTraces,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::StopOtlpReceiver,
            ));
        }
        GuiAction::ClearOtlpTraces => {
            gui.traces_ui.selected_trace_id = None;
            gui.traces_ui.selected_span_id = None;
            cmds.push((
                TaskSlot::OtlpTraces,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ClearOtlpTraces,
            ));
            gui.bump_revision();
        }
        GuiAction::RefreshOtlpTraces => {
            cmds.push((
                TaskSlot::OtlpTraces,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::GetOtlpTracesReport,
            ));
        }
        GuiAction::ExportOtlpTracesJson => {
            let export_path = clustivo_platform::StandardPaths::resolve()
                .map(|p| p.state_dir.join("otlp-traces-export.json"))
                .unwrap_or_else(|_| std::env::temp_dir().join("clustivo-otlp-traces.json"));
            cmds.push((
                TaskSlot::OtlpTraces,
                SpawnPolicy::AlwaysRun,
                CoreCommand::ExportOtlpTracesJson {
                    output_path: export_path.display().to_string(),
                },
            ));
        }
        GuiAction::SelectTrace(tid) => {
            gui.traces_ui.selected_trace_id = tid;
            gui.traces_ui.selected_span_id = None;
            gui.bump_revision();
        }
        GuiAction::SelectTraceSpan(sid) => {
            gui.traces_ui.selected_span_id = sid;
            gui.bump_revision();
        }
        GuiAction::SetTracesServiceFilter(svc) => {
            gui.traces_ui.service_filter = svc;
            gui.bump_revision();
        }
        GuiAction::ToggleTracesErrorsOnly => {
            gui.traces_ui.errors_only = !gui.traces_ui.errors_only;
            gui.bump_revision();
        }
        GuiAction::SetTracesMinDuration(ms) => {
            gui.traces_ui.min_duration_ms = ms;
            gui.bump_revision();
        }
        GuiAction::JumpToTraceResource {
            kind,
            namespace,
            name,
        } => {
            if let Some(cid) = gui.active_cluster.clone() {
                let target_kind = if kind.eq_ignore_ascii_case("Service") {
                    clustivo_types::ResourceKindRef::service()
                } else {
                    clustivo_types::ResourceKindRef::pod()
                };
                if let Some(ns) = namespace {
                    gui.namespace_scope = clustivo_types::NamespaceScope::Named(ns);
                }
                gui.active_view = ActiveView::Workloads;
                gui.active_kind = target_kind.clone();
                gui.filter_query = name.clone();
                #[cfg(feature = "rune-ui")]
                {
                    gui.widgets.filter_edit = rune::TextEdit::new(&name);
                }
                gui.sync_active_tab();
                let (namespace, namespaces) = gui.selected_watch_namespaces();
                cmds.push((
                    TaskSlot::ResourceWatch(cid.clone(), target_kind.canonical_key()),
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::WatchResourceKind {
                        cluster_ids: vec![cid],
                        kind: target_kind,
                        namespace,
                        namespaces,
                    },
                ));
                gui.bump_revision();
            } else {
                gui.push_toast(
                    crate::state::GuiToastLevel::Warn,
                    "No Active Cluster",
                    format!("Connect a cluster to inspect {kind} `{name}`."),
                );
                gui.bump_revision();
            }
        }
        GuiAction::RunDnsProbeStatic => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::DnsProbe,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::RunDnsProbeStatic {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                    },
                ));
            }
        }
        GuiAction::SetDnsProbeSubTab(tab) => {
            gui.dns_probe_ui.sub_tab = tab;
            gui.bump_revision();
        }
        GuiAction::SetDnsProbeSeverityFilter(sev) => {
            gui.dns_probe_ui.severity_filter = sev;
            gui.bump_revision();
        }
        GuiAction::SelectDnsProbeService(key) => {
            gui.dns_probe_ui.selected_service_key = key;
            gui.bump_revision();
        }
        GuiAction::ToggleDnsProbeActiveConfirm => {
            gui.dns_probe_ui.active_confirmed = !gui.dns_probe_ui.active_confirmed;
            gui.bump_revision();
        }
        GuiAction::RunDnsProbeActive => {
            if let Some(cid) = gui.active_cluster.clone() {
                #[cfg(feature = "rune-ui")]
                let (host, port_opt, image, confirm_text) = (
                    gui.widgets.dns_probe_host_edit.text.trim().to_owned(),
                    gui.widgets
                        .dns_probe_port_edit
                        .text
                        .trim()
                        .parse::<u16>()
                        .ok(),
                    gui.widgets.dns_probe_image_edit.text.trim().to_owned(),
                    {
                        let t = gui.widgets.dns_probe_confirm_edit.text.trim().to_owned();
                        (!t.is_empty()).then_some(t)
                    },
                );
                #[cfg(not(feature = "rune-ui"))]
                let (host, port_opt, image, confirm_text) = (
                    "kubernetes.default.svc.cluster.local".to_owned(),
                    Some(443_u16),
                    "busybox:1.36".to_owned(),
                    None,
                );
                let spec = clustivo_types::ActiveDnsProbeSpec {
                    cluster_id: cid,
                    namespace: gui
                        .selected_single_namespace()
                        .unwrap_or_else(|| "default".to_owned()),
                    target_host: host,
                    target_port: port_opt,
                    debug_image: image,
                    timeout_secs: 10,
                    confirmed: gui.dns_probe_ui.active_confirmed,
                    confirmation_name: confirm_text,
                };
                cmds.push((
                    TaskSlot::Mutation,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::RunDnsProbeActive(spec),
                ));
            }
        }
        GuiAction::InspectAuthHealth => {
            cmds.push((
                TaskSlot::AuthHealth,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::InspectAuthHealth {
                    kubeconfig_paths: gui.config.kubeconfig_paths.clone(),
                },
            ));
        }
        GuiAction::SetAuthHealthFilter(f) => {
            gui.auth_health_ui.filter = f;
            gui.bump_revision();
        }
        GuiAction::SelectAuthHealthContext(ctx_key) => {
            gui.auth_health_ui.selected_context_key = ctx_key;
            gui.bump_revision();
        }
        GuiAction::InspectFederation => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::FederationInspect,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::InspectFederation {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                    },
                ));
            }
        }
        GuiAction::InspectAutoScaling => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::AutoScalingInspect,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::InspectAutoScaling {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                    },
                ));
            }
        }
        GuiAction::SetAutoScalingAttentionFilter(filter) => {
            gui.autoscaling_attention_filter = filter;
            gui.bump_revision();
        }
        GuiAction::ToggleAutoScalingWarningsOnly => {
            gui.autoscaling_warnings_only = !gui.autoscaling_warnings_only;
            gui.bump_revision();
        }
        GuiAction::InspectDeviceResources => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::DeviceResourcesInspect,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::InspectDeviceResources {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                    },
                ));
            }
        }
        GuiAction::SetDeviceResourcesSubTab(tab) => {
            gui.device_resources_sub_tab = tab;
            gui.bump_revision();
        }
        GuiAction::InspectArgoCd => {
            if let Some(cid) = gui.active_cluster.clone()
                && gui.clusters.get(&cid).is_none_or(|c| {
                    matches!(c.entry.connection_state, ClusterConnectionState::Connected)
                })
            {
                cmds.push((
                    TaskSlot::ArgoCdInspect,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::InspectArgoCd {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                    },
                ));
            }
        }
        GuiAction::SetArgoCdSubTab(tab) => {
            gui.argocd_sub_tab = tab;
            gui.bump_revision();
        }
        GuiAction::InspectFluxCd => {
            if let Some(cid) = gui.active_cluster.clone()
                && gui.clusters.get(&cid).is_none_or(|c| {
                    matches!(c.entry.connection_state, ClusterConnectionState::Connected)
                })
            {
                cmds.push((
                    TaskSlot::FluxCdInspect,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::InspectFluxCd {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                    },
                ));
            }
        }
        GuiAction::SetFluxCdSubTab(tab) => {
            gui.fluxcd_sub_tab = tab;
            gui.bump_revision();
        }
        GuiAction::ToggleFavoriteResource(key) => {
            let fav = clustivo_types::FavoriteResourceRef::from_object_key(
                &key,
                crate::state::now_epoch_ms(),
            );
            // Optimistic local toggle for immediate UI feedback & headless unit tests
            if let Some(pos) = gui
                .favorites
                .iter()
                .position(|f| f.matches_object_key(&key))
            {
                gui.favorites.remove(pos);
            } else {
                gui.favorites.insert(0, fav.clone());
            }
            cmds.push((
                TaskSlot::WorkspaceState,
                SpawnPolicy::AlwaysRun,
                CoreCommand::ToggleFavorite(Box::new(fav)),
            ));
            gui.bump_revision();
        }
        GuiAction::SetFluxSearchQuery(q) => {
            gui.flux_search_query = q;
            gui.bump_revision();
        }
        GuiAction::SetFluxStatusFilter(f) => {
            gui.flux_status_filter = f;
            gui.bump_revision();
        }
        GuiAction::SetFluxSourceKindFilter(k) => {
            gui.flux_source_kind_filter = k;
            gui.bump_revision();
        }
        GuiAction::SetFluxEventFilter(q) => {
            gui.flux_event_filter = q;
            gui.bump_revision();
        }
        GuiAction::ToggleFluxEventsWarningsOnly => {
            gui.flux_events_warnings_only = !gui.flux_events_warnings_only;
            gui.bump_revision();
        }
        GuiAction::SetFluxEventKindFilter(k) => {
            gui.flux_event_kind_filter = k;
            gui.bump_revision();
        }
        GuiAction::ToggleFluxReconcilerExpanded(id) => {
            if !gui.flux_expanded_reconcilers.remove(&id) {
                gui.flux_expanded_reconcilers.insert(id);
            }
            gui.bump_revision();
        }
        GuiAction::SetFluxDagSelectedNode(id) => {
            gui.flux_dag_selected_node_id = id;
            gui.bump_revision();
        }
        GuiAction::SetFluxDagHoveredNode(id) => {
            if gui.flux_dag_hovered_node_id != id {
                gui.flux_dag_hovered_node_id = id;
                gui.bump_revision();
            }
        }
        GuiAction::SetFluxLineageMode(mode) => {
            gui.flux_lineage_mode = mode;
            gui.bump_revision();
        }
        GuiAction::ResetFluxDagZoom => {
            #[cfg(feature = "rune-ui")]
            {
                gui.widgets.flux_dag_zoom = rune_kit::zoom_pan::ZoomPan::new();
            }
            gui.flux_dag_selected_node_id = None;
            gui.bump_revision();
        }
        GuiAction::SetArgoSearchQuery(q) => {
            gui.argo_search_query = q;
            gui.bump_revision();
        }
        GuiAction::SetArgoStatusFilter(f) => {
            gui.argo_status_filter = f;
            gui.bump_revision();
        }
        GuiAction::InspectExternalSecrets => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::ExternalSecretsInspect,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::InspectExternalSecrets {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                    },
                ));
            }
        }
        GuiAction::SetExternalSecretsSubTab(tab) => {
            gui.external_secrets_sub_tab = tab;
            gui.bump_revision();
        }
        GuiAction::InspectCnpg => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::CnpgInspect,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::InspectCnpg {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                    },
                ));
            }
        }
        GuiAction::SetCnpgSubTab(tab) => {
            gui.cnpg_sub_tab = tab;
            gui.bump_revision();
        }
        GuiAction::InspectOpenEverest => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::OpenEverestInspect,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::InspectOpenEverest {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                    },
                ));
            }
        }
        GuiAction::SetOpenEverestSubTab(tab) => {
            gui.openeverest_sub_tab = tab;
            gui.bump_revision();
        }
        GuiAction::InspectCrossplane => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::CrossplaneInspect,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::InspectCrossplane {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                    },
                ));
            }
        }
        GuiAction::SetCrossplaneSubTab(tab) => {
            gui.crossplane_sub_tab = tab;
            gui.bump_revision();
        }
        GuiAction::SetCrossplaneReadinessFilter(rf) => {
            gui.crossplane_readiness_filter = rf;
            gui.bump_revision();
        }
        GuiAction::SetCrossplaneScopeFilter(sc) => {
            gui.crossplane_scope_filter = sc;
            gui.bump_revision();
        }
        GuiAction::SelectCrossplaneNode(node_id) => {
            gui.crossplane_selected_node_id = node_id;
            gui.bump_revision();
        }
        GuiAction::CrossplaneMutateAnnotation { key, action } => {
            cmds.push((
                TaskSlot::Mutation,
                SpawnPolicy::AlwaysRun,
                CoreCommand::CrossplaneMutateAnnotation {
                    key,
                    action,
                    confirmation_name: None,
                },
            ));
        }
        GuiAction::SetWhatIfActionMode(mode) => {
            gui.what_if_ui.action_mode = mode;
            gui.bump_revision();
        }
        GuiAction::SelectWhatIfTarget(target) => {
            gui.what_if_ui.selected_target = target;
            gui.bump_revision();
        }
        GuiAction::SetWhatIfScaleReplicas(replicas) => {
            gui.what_if_ui.scale_replicas = replicas.clamp(0, 50);
            gui.bump_revision();
        }
        GuiAction::RunWhatIfSimulation => {
            if let Some(cid) = gui.active_cluster.clone() {
                let action = crate::views::what_if::action_from_ui_mode(
                    gui.what_if_ui.action_mode,
                    gui.what_if_ui.scale_replicas,
                );
                let yaml = (gui.what_if_ui.action_mode == crate::state::WhatIfActionMode::Apply)
                    .then(|| gui.widgets.what_if_yaml_edit.text.clone());
                cmds.push((
                    TaskSlot::WhatIfSimulate,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::RunWhatIfSimulation(Box::new(
                        clustivo_types::WhatIfSimulationRequest {
                            cluster_id: cid,
                            action,
                            yaml,
                            target_key: gui.what_if_ui.selected_target.clone(),
                            namespace: gui.selected_single_namespace(),
                        },
                    )),
                ));
            }
        }
        // Wave 4a: Cluster Catalog Redesign
        GuiAction::SetCatalogSubTab(sub) => {
            gui.catalog_sub_tab = sub;
            gui.bump_revision();
        }
        GuiAction::SetCatalogViewMode(mode) => {
            gui.catalog_view_mode = mode;
            gui.bump_revision();
        }
        GuiAction::SetCatalogStatusFilter(filter) => {
            gui.catalog_status_filter = filter;
            gui.bump_revision();
        }
        GuiAction::SetCatalogSortBy(sort_by) => {
            gui.catalog_sort_by = sort_by;
            gui.bump_revision();
        }
        GuiAction::ToggleCatalogFolderCollapsed(folder) => {
            if !gui.catalog_collapsed_folders.remove(&folder) {
                gui.catalog_collapsed_folders.insert(folder);
            }
            gui.bump_revision();
        }
        GuiAction::OpenCatalogQuickEdit(cid) => {
            let override_opt = gui.config.cluster_overrides.get(&cid);
            let name = override_opt
                .and_then(|o| o.display_name.clone())
                .or_else(|| gui.clusters.get(&cid).map(|c| c.entry.display_name.clone()))
                .unwrap_or_default();
            let folder = override_opt
                .and_then(|o| o.folder.clone())
                .unwrap_or_default();
            gui.catalog_editing_cluster = Some(cid);
            #[cfg(feature = "rune-ui")]
            {
                gui.widgets.catalog_edit_name.text = name;
                gui.widgets.catalog_edit_folder.text = folder;
            }
            #[cfg(not(feature = "rune-ui"))]
            let _ = (name, folder);
            gui.bump_revision();
        }
        GuiAction::CloseCatalogQuickEdit => {
            gui.catalog_editing_cluster = None;
            gui.bump_revision();
        }
        GuiAction::SaveCatalogQuickEdit {
            cluster_id,
            display_name,
            folder,
            environment,
        } => {
            let clean_name = display_name.trim().to_owned();
            let clean_folder = folder
                .map(|f| f.trim().to_owned())
                .filter(|f| !f.is_empty());
            if let Some(cs) = gui.clusters.get_mut(&cluster_id)
                && !clean_name.is_empty()
            {
                cs.entry.display_name = clean_name.clone();
            }
            let pref = gui
                .config
                .cluster_overrides
                .entry(cluster_id.clone())
                .or_default();
            if !clean_name.is_empty() {
                pref.display_name = Some(clean_name);
            }
            pref.folder = clean_folder;
            pref.environment = environment;
            gui.catalog_editing_cluster = None;
            gui.settings_dirty = true;
            cmds.push((
                TaskSlot::Mutation,
                SpawnPolicy::AlwaysRun,
                CoreCommand::SaveConfig(Box::new(gui.config.clone())),
            ));
            gui.bump_revision();
        }
        GuiAction::ConnectCatalogFolder(folder) => {
            let target_ids: Vec<ClusterId> = gui
                .clusters
                .values()
                .filter(|c| {
                    gui.config
                        .cluster_overrides
                        .get(&c.entry.cluster_id)
                        .and_then(|o| o.folder.as_deref())
                        == Some(folder.as_str())
                })
                .filter(|c| c.entry.connection_state != ClusterConnectionState::Connected)
                .map(|c| c.entry.cluster_id.clone())
                .collect();
            for cid in target_ids {
                cmds.push((
                    TaskSlot::ClusterConnect(cid.clone()),
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::ConnectCluster { cluster_id: cid },
                ));
            }
            gui.bump_revision();
        }
        GuiAction::OpenClusterView { cluster_id, view } => {
            gui.select_cluster_local(cluster_id.clone());
            gui.active_view = view;
            gui.sync_active_tab();
            let ns = gui.selected_single_namespace();
            if !gui.is_cluster_connected(&cluster_id) {
                enqueue_cluster_hydration_cmds(&cluster_id, &ns, true, &mut cmds);
            }
            enqueue_view_refresh(gui, &mut cmds);
            gui.bump_revision();
        }
        // Wave 4a: v0.2.0 Expansion Actions
        GuiAction::BuildImageInventory => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::ImageInventory,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::BuildImageInventory {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                    },
                ));
            }
        }
        GuiAction::CheckOutdatedImagesAndCharts => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::ImageInventory,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::CheckOutdatedImagesAndCharts {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                    },
                ));
            }
        }
        GuiAction::RunComplianceScorecard(framework) => {
            if let Some(cid) = gui.active_cluster.clone() {
                if let Some(cs) = gui.clusters.get_mut(&cid) {
                    cs.compliance_framework = framework;
                }
                cmds.push((
                    TaskSlot::ComplianceScorecard,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::RunComplianceScorecard {
                        cluster_id: cid,
                        framework,
                        namespace: gui.selected_single_namespace(),
                    },
                ));
                gui.bump_revision();
            }
        }
        GuiAction::AnalyzeStrandedCapacity => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::StrandedCapacity,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::AnalyzeStrandedCapacity {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                    },
                ));
            }
        }
        GuiAction::VeleroTriggerBackup {
            namespace,
            backup_name,
            included_namespaces,
        } => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::Mutation,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::VeleroTriggerBackup {
                        cluster_id: cid,
                        namespace,
                        backup_name,
                        included_namespaces,
                    },
                ));
            }
        }
        GuiAction::FlaggerCanaryAction { key, action } => {
            cmds.push((
                TaskSlot::Mutation,
                SpawnPolicy::AlwaysRun,
                CoreCommand::FlaggerCanaryAction { key, action },
            ));
        }
        GuiAction::LoadCustomViews => {
            cmds.push((
                TaskSlot::CustomViews,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::LoadCustomViews,
            ));
        }
        GuiAction::SaveCustomViews(views) => {
            gui.custom_views = views.clone();
            cmds.push((
                TaskSlot::CustomViews,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::SaveCustomViews { views },
            ));
            gui.bump_revision();
        }
        GuiAction::ToggleTableWideMode => {
            gui.table_wide_mode = !gui.table_wide_mode;
            gui.bump_revision();
        }
        GuiAction::TailContainerFile {
            key,
            container,
            path,
        } => {
            cmds.push((
                TaskSlot::ContainerTail,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::TailContainerFile {
                    key,
                    container,
                    path,
                },
            ));
        }
        GuiAction::DownloadContainerTarArchive {
            key,
            container,
            paths,
            output_path,
        } => {
            cmds.push((
                TaskSlot::Mutation,
                SpawnPolicy::AlwaysRun,
                CoreCommand::DownloadContainerTarArchive {
                    key,
                    container,
                    paths,
                    output_path,
                },
            ));
        }
        GuiAction::UploadContainerFile {
            key,
            container,
            remote_path,
            content_base64,
        } => {
            cmds.push((
                TaskSlot::Mutation,
                SpawnPolicy::AlwaysRun,
                CoreCommand::UploadContainerFile {
                    key,
                    container,
                    remote_path,
                    content_base64,
                },
            ));
        }
        GuiAction::ExportSlicedGitOpsDirectory {
            namespace,
            output_dir,
        } => {
            if let Some(cid) = gui.active_cluster.clone() {
                gui.pending_sliced_export_cluster = Some(cid.clone());
                cmds.push((
                    TaskSlot::SlicedExport,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::ExportSlicedGitOpsDirectory {
                        cluster_id: cid,
                        namespace,
                        output_dir,
                    },
                ));
            }
        }
        GuiAction::ListCustomThemes => {
            cmds.push((
                TaskSlot::CustomThemes,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ListCustomThemes,
            ));
        }
        GuiAction::SaveCustomTheme(spec) => {
            cmds.push((
                TaskSlot::CustomThemes,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::SaveCustomTheme(Box::new(spec)),
            ));
        }
        GuiAction::InspectAiWorkloads => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::AiWorkloads,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::InspectAiWorkloads {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                    },
                ));
            }
        }
        GuiAction::GenerateAutoFixPatch { target, rule_id } => {
            cmds.push((
                TaskSlot::AutoFixPatch,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::GenerateAutoFixPatch { target, rule_id },
            ));
        }
        GuiAction::InspectVClusterLineage => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::VClusterLineage,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::InspectVClusterLineage {
                        host_cluster_id: cid,
                    },
                ));
            }
        }
        GuiAction::TestDesktopNotification { title, body } => {
            cmds.push((
                TaskSlot::Mutation,
                SpawnPolicy::AlwaysRun,
                CoreCommand::TestDesktopNotification { title, body },
            ));
        }
        GuiAction::SetLogContainerFilter(container) => {
            gui.log_container_filter = container.clone();
            gui.logs.container_filter = container;
            gui.bump_revision();
        }
        GuiAction::ToggleLogAdditionalNamespace(ns) => {
            let trimmed = ns.trim().to_owned();
            if !trimmed.is_empty() {
                if let Some(pos) = gui
                    .log_additional_namespaces
                    .iter()
                    .position(|n| n == &trimmed)
                {
                    gui.log_additional_namespaces.remove(pos);
                } else {
                    gui.log_additional_namespaces.push(trimmed);
                }
                gui.logs.additional_namespaces = gui.log_additional_namespaces.clone();
                gui.bump_revision();
            }
        }
        GuiAction::TearOutCurrentTabToWindow => {
            gui.tear_out_window_seq = gui.tear_out_window_seq.saturating_add(1);
            let seq = gui.tear_out_window_seq;
            let view_title = gui.active_view.label().to_owned();
            let cluster_label = gui
                .active_cluster
                .as_ref()
                .map(|c| c.0.clone())
                .unwrap_or_else(|| "No cluster".to_owned());
            let ns_label = gui
                .selected_single_namespace()
                .unwrap_or_else(|| "all namespaces".to_owned());
            let resource_title = gui
                .inspector
                .key
                .as_ref()
                .map(|k| format!("{}/{}", k.kind.kind, k.name))
                .unwrap_or_else(|| view_title.clone());
            let snapshot_yaml = if !gui.inspector.yaml.is_empty() {
                gui.inspector.yaml.clone()
            } else {
                format!("view: {view_title}\ncluster: {cluster_label}\nnamespace: {ns_label}\n")
            };
            #[cfg(feature = "rune-ui")]
            {
                use std::collections::VecDeque;
                use std::sync::{Mutex, OnceLock};

                #[derive(Clone)]
                struct TearOutSnapshot {
                    title: String,
                    cluster: String,
                    ns: String,
                    body: String,
                    is_dark: bool,
                }

                static QUEUE: OnceLock<Mutex<VecDeque<TearOutSnapshot>>> = OnceLock::new();
                const MAX_TEAR_OUT_QUEUE: usize = 4;
                let queue = QUEUE.get_or_init(|| Mutex::new(VecDeque::new()));
                let dark = gui.config.theme != clustivo_types::ThemeKind::StudioLight;
                if let Ok(mut guard) = queue.lock() {
                    while guard.len() >= MAX_TEAR_OUT_QUEUE {
                        guard.pop_front();
                    }
                    guard.push_back(TearOutSnapshot {
                        title: resource_title.clone(),
                        cluster: cluster_label.clone(),
                        ns: ns_label.clone(),
                        body: snapshot_yaml.clone(),
                        is_dark: dark,
                    });
                }

                fn take_next_snapshot() -> TearOutSnapshot {
                    QUEUE
                        .get()
                        .and_then(|q| q.lock().ok())
                        .and_then(|mut g| g.pop_front())
                        .unwrap_or(TearOutSnapshot {
                            title: "Detached View".to_owned(),
                            cluster: "—".to_owned(),
                            ns: "—".to_owned(),
                            body: String::new(),
                            is_dark: true,
                        })
                }

                let win_key = format!("clustivo-tearout-{seq}");
                let spec = rune::WindowSpec::new(
                    win_key,
                    rune::AppSpec::new(
                        "Clustivo Detached View",
                        (760.0, 560.0),
                        take_next_snapshot,
                        |snap, _cx| {
                            let theme = crate::theme::ClustivoTheme::resolve(
                                if snap.is_dark {
                                    clustivo_types::ThemeKind::Adaptive
                                } else {
                                    clustivo_types::ThemeKind::StudioLight
                                },
                                snap.is_dark,
                            );
                            let k = &theme.kit;
                            rune::col()
                                .w_full()
                                .h_full()
                                .min_w(0.0)
                                .min_h(0.0)
                                .padding(14.0)
                                .gap(8.0)
                                .fill(k.c.bg_base)
                                .child(
                                    rune::text(snap.title.clone())
                                        .font(theme.ty_page_title)
                                        .color(k.c.text_base)
                                        .truncate()
                                        .shrink()
                                        .min_w(0.0),
                                )
                                .child(
                                    rune::text(format!(
                                        "Cluster: {}  •  Namespace: {}",
                                        snap.cluster, snap.ns
                                    ))
                                    .font(k.ty.small)
                                    .color(k.c.text_muted)
                                    .truncate()
                                    .shrink()
                                    .min_w(0.0),
                                )
                                .child(
                                    rune::el()
                                        .w_full()
                                        .grow(1.0)
                                        .min_w(0.0)
                                        .min_h(0.0)
                                        .padding(10.0)
                                        .radius(6.0)
                                        .fill(k.c.layer_01)
                                        .border(1.0, k.c.border_weak)
                                        .child(
                                            rune::text(snap.body.clone())
                                                .font(theme.ty_mono_code)
                                                .color(k.c.text_base)
                                                .selectable(true)
                                                .wrap()
                                                .w_full()
                                                .min_w(0.0),
                                        ),
                                )
                        },
                    ),
                );
                let _handle = rune::open_window(spec);
            }
            #[cfg(not(feature = "rune-ui"))]
            let _ = (
                seq,
                view_title,
                cluster_label,
                ns_label,
                resource_title,
                snapshot_yaml,
            );
            gui.push_toast(
                GuiToastLevel::Info,
                "Tear Out",
                format!("Opened detached window #{seq}"),
            );
            gui.bump_revision();
        }
        // Wave 4a: Settings Helpers
        GuiAction::SetCustomAccentHex(hex) => {
            let clean = hex.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
            gui.config.custom_accent_hex = clean;
            gui.settings_dirty = true;
            gui.bump_revision();
        }
        GuiAction::SetActiveCustomThemeId(id) => {
            let clean = id.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
            gui.config.active_custom_theme_id = clean;
            gui.settings_dirty = true;
            gui.bump_revision();
        }
        GuiAction::ToggleSidebarVibrancy => {
            gui.config.sidebar_vibrancy = !gui.config.sidebar_vibrancy;
            gui.settings_dirty = true;
            gui.bump_revision();
        }
        GuiAction::ToggleDesktopNotificationsEnabled => {
            gui.config.desktop_notifications.enabled = !gui.config.desktop_notifications.enabled;
            gui.settings_dirty = true;
            gui.bump_revision();
        }
        GuiAction::ToggleDesktopNotifyCrashLoop => {
            gui.config.desktop_notifications.notify_crashloop =
                !gui.config.desktop_notifications.notify_crashloop;
            gui.settings_dirty = true;
            gui.bump_revision();
        }
        GuiAction::ToggleDesktopNotifyNodeNotReady => {
            gui.config.desktop_notifications.notify_node_not_ready =
                !gui.config.desktop_notifications.notify_node_not_ready;
            gui.settings_dirty = true;
            gui.bump_revision();
        }
        GuiAction::ToggleDesktopNotifyFiringAlerts => {
            gui.config.desktop_notifications.notify_firing_alerts =
                !gui.config.desktop_notifications.notify_firing_alerts;
            gui.settings_dirty = true;
            gui.bump_revision();
        }
        GuiAction::SetClusterTlsSniOverride { cluster_id, sni } => {
            let clean = sni.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
            gui.config
                .cluster_overrides
                .entry(cluster_id)
                .or_default()
                .tls_server_name_override = clean;
            gui.settings_dirty = true;
            gui.bump_revision();
        }
        GuiAction::AddClusterPinnedGvk { cluster_id, gvk } => {
            let key = gvk.canonical_key();
            let pref = gui.config.cluster_overrides.entry(cluster_id).or_default();
            if !pref
                .pinned_gvks
                .iter()
                .any(|existing| existing.canonical_key() == key)
            {
                pref.pinned_gvks.push(gvk);
                gui.settings_dirty = true;
                gui.bump_revision();
            }
        }
        GuiAction::RemoveClusterPinnedGvk {
            cluster_id,
            gvk_key,
        } => {
            if let Some(pref) = gui.config.cluster_overrides.get_mut(&cluster_id) {
                pref.pinned_gvks.retain(|g| g.canonical_key() != gvk_key);
                gui.settings_dirty = true;
                gui.bump_revision();
            }
        }
        GuiAction::OpenImpersonationModal {
            prefill_user,
            prefill_groups,
        } => {
            if gui.is_active_cluster_replay() {
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(gui.config.language, "case_replay.banner_badge"),
                    tr(gui.config.language, "case_replay.banner_ro_enforced"),
                );
                return cmds;
            }
            let user = prefill_user.unwrap_or_default();
            let groups = prefill_groups.unwrap_or_default();
            gui.impersonation_modal_open = true;
            gui.impersonation_error = None;
            gui.impersonation_draft_user = user.clone();
            gui.impersonation_draft_groups = groups.clone();
            gui.impersonation_draft_uid.clear();
            gui.impersonation_draft_extra.clear();
            gui.impersonation_draft_allow_mutations = false;
            #[cfg(feature = "rune-ui")]
            {
                gui.impersonation_user_edit = rune::TextEdit::new(user);
                gui.impersonation_groups_edit = rune::TextEdit::new(groups);
                gui.impersonation_uid_edit = rune::TextEdit::new("");
                gui.impersonation_extra_edit = rune::TextEdit::new("");
            }
            gui.bump_revision();
        }
        GuiAction::CloseImpersonationModal => {
            gui.impersonation_modal_open = false;
            gui.impersonation_error = None;
            gui.maybe_flush_pending_update_modal();
            gui.bump_revision();
        }
        GuiAction::ToggleImpersonationAllowMutations => {
            gui.impersonation_draft_allow_mutations = !gui.impersonation_draft_allow_mutations;
            gui.bump_revision();
        }
        GuiAction::SubmitImpersonation { spec } => {
            if let Some(cid) = gui.active_cluster.clone() {
                if GuiState::is_replay_cluster_id(&cid) {
                    gui.impersonation_error =
                        Some(tr(gui.config.language, "case_replay.banner_ro_enforced").to_owned());
                    gui.bump_revision();
                    return cmds;
                }
                gui.impersonation_error = None;
                cmds.push((
                    TaskSlot::ImpersonationControl,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::SetSessionImpersonation {
                        cluster_id: cid,
                        spec,
                    },
                ));
            } else {
                gui.impersonation_error =
                    Some(tr_key(gui.config.language, MsgKey::CommonNoActiveCluster).to_owned());
            }
            gui.bump_revision();
        }
        GuiAction::ExitImpersonation => {
            if let Some(cid) = gui.active_cluster.clone() {
                cmds.push((
                    TaskSlot::ImpersonationControl,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::ClearSessionImpersonation { cluster_id: cid },
                ));
            }
            gui.bump_revision();
        }
        GuiAction::ToggleAirGappedMode(enabled) => {
            let lang = gui.config.language;
            gui.config.air_gapped = enabled;
            gui.settings_dirty = false;
            gui.push_toast(
                if enabled {
                    GuiToastLevel::Warn
                } else {
                    GuiToastLevel::Info
                },
                tr(lang, "air_gapped.banner_title"),
                if enabled {
                    tr(lang, "air_gapped.banner_detail")
                } else {
                    tr_key(lang, MsgKey::AirGappedReenabledDetail)
                },
            );
            cmds.push((
                TaskSlot::Mutation,
                SpawnPolicy::AlwaysRun,
                CoreCommand::SaveConfig(Box::new(gui.config.clone())),
            ));
            gui.bump_revision();
        }
        GuiAction::InspectImageLayers { source } => {
            let lang = gui.config.language;
            if gui.config.air_gapped
                && matches!(source, clustivo_types::ImageInspectSource::Registry { .. })
            {
                gui.image_layer_loading = false;
                gui.image_layer_error = Some(tr(lang, "air_gapped.blocked_notice").to_owned());
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "air_gapped.banner_title"),
                    tr(lang, "layers.airgap_blocked"),
                );
            } else {
                gui.image_layer_loading = true;
                gui.image_layer_error = None;
                cmds.push((
                    TaskSlot::ImageLayersInspect,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::InspectImageLayers { source },
                ));
            }
            gui.bump_revision();
        }
        GuiAction::SelectImageLayerIndex(idx) => {
            gui.image_layer_selected_idx = idx;
            gui.bump_revision();
        }
        GuiAction::SetImageLayerLocalTarPath(path) => {
            gui.image_layer_local_tar_path = path.clone();
            #[cfg(feature = "rune-ui")]
            {
                gui.image_layer_local_path_edit = rune::TextEdit::new(path);
            }
            gui.bump_revision();
        }
        GuiAction::SetImageLayerSelectedImage(image_ref) => {
            gui.image_layer_selected_image = image_ref;
            gui.bump_revision();
        }
        GuiAction::OpenImageLayersForRef { image_ref, key } => {
            let lang = gui.config.language;
            gui.image_layer_selected_image = Some(image_ref.clone());
            if let Some(target_key) = key {
                gui.inspector.open = true;
                gui.inspector.key = Some(target_key.clone());
                gui.inspector.tab = InspectorTab::Layers;
                gui.widgets
                    .inspector_pane
                    .set_open(gui.inspector.presentation == InspectorPresentationMode::SideDrawer);
                cmds.push((
                    TaskSlot::ResourceInspect,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::FetchResourceFull {
                        key: target_key,
                        strip_managed_fields: gui.inspector.strip_managed_fields,
                    },
                ));
            } else if gui.inspector.key.is_some() {
                gui.inspector.open = true;
                gui.inspector.tab = InspectorTab::Layers;
                gui.widgets
                    .inspector_pane
                    .set_open(gui.inspector.presentation == InspectorPresentationMode::SideDrawer);
            }
            if gui.config.air_gapped {
                gui.image_layer_loading = false;
                gui.image_layer_error = Some(tr(lang, "air_gapped.blocked_notice").to_owned());
            } else {
                gui.image_layer_loading = true;
                gui.image_layer_error = None;
                cmds.push((
                    TaskSlot::ImageLayersInspect,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::InspectImageLayers {
                        source: clustivo_types::ImageInspectSource::Registry {
                            image_ref,
                            cluster_id: gui.active_cluster.clone(),
                            preferred_arch: None,
                        },
                    },
                ));
            }
            gui.bump_revision();
        }
        GuiAction::RunEnvironmentCompare(spec) => {
            gui.compare_spec = spec.clone();
            gui.compare_loading = true;
            gui.compare_error = None;
            cmds.push((
                TaskSlot::EnvironmentCompare,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::CompareEnvironments(spec),
            ));
            gui.bump_revision();
        }
        GuiAction::ToggleCompareOnlyDrifted => {
            gui.compare_spec.only_drifted = !gui.compare_spec.only_drifted;
            if gui.compare_spec.targets.len() >= 2 {
                gui.compare_loading = true;
                gui.compare_error = None;
                cmds.push((
                    TaskSlot::EnvironmentCompare,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::CompareEnvironments(gui.compare_spec.clone()),
                ));
            }
            gui.bump_revision();
        }
        GuiAction::SetCompareNameFilter(filter) => {
            gui.compare_spec.name_filter = filter;
            gui.bump_revision();
        }
        GuiAction::CompareOpenYamlDiff { left, right } => {
            gui.inspector.open = true;
            gui.inspector.key = Some(left.clone());
            gui.inspector.tab = InspectorTab::Diff;
            gui.inspector.diff_compare_target = Some(right.clone());
            gui.widgets
                .inspector_pane
                .set_open(gui.inspector.presentation == InspectorPresentationMode::SideDrawer);
            cmds.push((
                TaskSlot::ResourceInspect,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::DiffResources {
                    left: Box::new(left),
                    right: Box::new(right),
                    strip_volatile: true,
                },
            ));
            gui.bump_revision();
        }
        GuiAction::ExportCompareMatrix { format, as_csv } => {
            if let Some(matrix) = gui.compare_matrix.clone() {
                let output_path = as_csv.then(|| {
                    let ts = crate::state::now_epoch_ms();
                    clustivo_platform::StandardPaths::resolve()
                        .map(|p| {
                            p.data_dir
                                .join("exports")
                                .join(format!("env-compare-{ts}.csv"))
                        })
                        .unwrap_or_else(|_| {
                            std::env::temp_dir().join(format!("env-compare-{ts}.csv"))
                        })
                        .to_string_lossy()
                        .into_owned()
                });
                cmds.push((
                    TaskSlot::EnvironmentCompare,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::ExportCompareMatrix {
                        matrix: Box::new(matrix),
                        format,
                        output_path,
                    },
                ));
            }
            gui.bump_revision();
        }
        GuiAction::SetRcaPlaybook(pb) => {
            gui.rca_selected_playbook = pb;
            gui.bump_revision();
        }
        GuiAction::SetRcaTarget { target, alert_name } => {
            gui.rca_target = target;
            gui.rca_alert_name = alert_name;
            gui.bump_revision();
        }
        GuiAction::RunRcaPlaybook(req) => {
            gui.rca_selected_playbook = req.playbook;
            gui.rca_target = req.target.clone();
            gui.rca_alert_name = req.alert_name.clone();
            gui.active_view = ActiveView::Rca;
            gui.rca_loading = true;
            gui.rca_error = None;
            cmds.push((
                TaskSlot::RcaPlaybook,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::RunRcaPlaybook(req),
            ));
            gui.sync_active_tab();
            gui.bump_revision();
        }
        GuiAction::ExportRcaDossier { format } => {
            if let Some(dossier) = gui.rca_dossier.clone() {
                cmds.push((
                    TaskSlot::RcaPlaybook,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::ExportRcaDossier {
                        dossier: Box::new(dossier),
                        format,
                        output_path: None,
                    },
                ));
            }
            gui.bump_revision();
        }
        GuiAction::HandoffRcaToAi => {
            if !gui.config.ai_config.enabled {
                gui.push_toast(
                    GuiToastLevel::Info,
                    "AI Agent",
                    "Enable AI Agent Panel in Settings -> Ecosystem to hand off RCA dossiers.",
                );
            } else if let Some(dossier) = gui.rca_dossier.clone() {
                let prompt = format!(
                    "Summarize and propose safe remediation steps for this redacted RCA dossier:\n\n{}",
                    dossier.markdown_summary
                );
                gui.active_view = ActiveView::AiPanel;
                gui.push_ai_message("user", prompt.clone());
                let agent_id = gui
                    .ai_selected_agent_id
                    .clone()
                    .or_else(|| gui.ai_agents.first().map(|a| a.id.clone()))
                    .unwrap_or_else(|| "default".to_owned());
                cmds.push((
                    TaskSlot::AiSession,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::SendAiPrompt {
                        session_id: AiSessionId::new("default"),
                        agent_id,
                        cluster_id: Some(dossier.cluster_id),
                        context_key: dossier.target,
                        prompt,
                    },
                ));
                gui.sync_active_tab();
            }
            gui.bump_revision();
        }
        GuiAction::InspectPodCertificateRequests => {
            if let Some(cid) = gui.active_cluster.clone() {
                gui.pcr_loading = true;
                gui.pcr_error = None;
                cmds.push((
                    TaskSlot::PodCertRequestsInspect,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::InspectPodCertificateRequests {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                    },
                ));
            }
            gui.bump_revision();
        }
        GuiAction::InspectKueueAndJobSet => {
            if let Some(cid) = gui.active_cluster.clone() {
                gui.kueue_loading = true;
                gui.kueue_error = None;
                cmds.push((
                    TaskSlot::KueueInspect,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::InspectKueueAndJobSet {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                    },
                ));
            }
            gui.bump_revision();
        }
        GuiAction::SetKueueSubTab(tab) => {
            gui.kueue_sub_tab = tab;
            gui.bump_revision();
        }
        GuiAction::OpenTargetSecret {
            cluster_id,
            namespace,
            name,
        } => {
            let secret_kind = clustivo_types::ResourceKindRef {
                group: String::new(),
                version: "v1".to_owned(),
                kind: "Secret".to_owned(),
                plural: "secrets".to_owned(),
                namespaced: true,
                short_names: Vec::new(),
                category: clustivo_types::ResourceCategory::Config,
            };
            let key = clustivo_types::ObjectKey {
                cluster_id: cluster_id.clone(),
                kind: secret_kind,
                namespace: Some(namespace),
                name,
                uid: clustivo_types::ResourceUid::from(""),
            };
            let strip = gui.inspector.strip_managed_fields;
            gui.open_inspector_local(key.clone(), InspectorTab::Secrets);
            cmds.push((
                TaskSlot::ResourceInspect,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::FetchResourceFull {
                    key,
                    strip_managed_fields: strip,
                },
            ));
            gui.bump_revision();
        }
        GuiAction::OpenDecodedHelmRelease {
            cluster_id,
            namespace,
            name,
        } => {
            gui.active_view = ActiveView::Helm;
            gui.helm_sub_tab = crate::state::HelmSubTab::Releases;
            let known_rev = gui.clusters.get(&cluster_id).and_then(|cs| {
                cs.helm_releases
                    .iter()
                    .find(|r| r.namespace == namespace && r.name == name)
                    .map(|r| r.revision)
            });
            cmds.push((
                TaskSlot::HelmInspect,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ListHelmReleases {
                    cluster_id: cluster_id.clone(),
                    namespace: Some(namespace.clone()),
                },
            ));
            if let Some(revision) = known_rev {
                cmds.push((
                    TaskSlot::HelmInspect,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::InspectHelmRelease {
                        cluster_id,
                        namespace,
                        name,
                        revision,
                    },
                ));
            }
            gui.bump_revision();
        }
        GuiAction::RenderTemplatePreview(req) => {
            cmds.push((
                TaskSlot::TemplatesPreview,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::RenderTemplatePreview(req),
            ));
        }
        GuiAction::InstallWasmExtension(spec) => {
            cmds.push((
                TaskSlot::WasmExtensions,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::InstallWasmExtension(spec),
            ));
        }
        GuiAction::SetWasmExtensionEnabled {
            extension_id,
            enabled,
        } => {
            cmds.push((
                TaskSlot::WasmExtensions,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::SetWasmExtensionEnabled {
                    extension_id,
                    enabled,
                },
            ));
        }
        GuiAction::RemoveWasmExtension(extension_id) => {
            cmds.push((
                TaskSlot::WasmExtensions,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::RemoveWasmExtension { extension_id },
            ));
        }
        GuiAction::DispatchWasmExtensionReadOnly(req) => {
            cmds.push((
                TaskSlot::WasmDispatch,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::DispatchWasmExtensionReadOnly(req),
            ));
        }

        // Track 4 Deep-Audit Interactive Actions
        GuiAction::SetTrivyScanMode(mode) => {
            gui.trivy_scan_mode = mode;
            gui.bump_revision();
        }
        GuiAction::SaveSarifToFile => {
            if let Some(cid) = gui.active_cluster.clone() {
                if let Some(sarif_json) = gui
                    .clusters
                    .get(&cid)
                    .and_then(|c| c.last_sarif_json.clone())
                {
                    perform_atomic_export(
                        gui,
                        "SARIF Export",
                        &format!("policy-{}-{}.sarif.json", cid.0, now_epoch_ms()),
                        sarif_json.as_bytes(),
                        os_io.as_deref_mut(),
                    );
                } else {
                    cmds.push((
                        TaskSlot::PolicyEval,
                        SpawnPolicy::ReplacePrevious,
                        CoreCommand::ExportSarif {
                            cluster_id: cid,
                            pack_id: Some("builtin-pss-restricted".to_owned()),
                        },
                    ));
                }
            }
        }
        GuiAction::OpenClusterInSplitPane(cid) => {
            // T4-06: Shift+Click on Hotbar cluster opens split pane showing that cluster's Pulse/Workloads.
            gui.split_pane_open = true;
            if !gui.selected_clusters.contains(&cid) {
                gui.selected_clusters.push(cid.clone());
            }
            gui.bump_revision();
            let already_connected = gui.clusters.get(&cid).is_some_and(|c| {
                matches!(c.entry.connection_state, ClusterConnectionState::Connected)
            });
            if !already_connected {
                let ns = gui.selected_single_namespace();
                enqueue_cluster_hydration_cmds(&cid, &ns, true, &mut cmds);
            }
            enqueue_save_workspace_state(gui, &mut cmds);
        }
        GuiAction::ConfirmDiscardDirtyYaml => {
            if let Some(pending) = gui.inspector.dirty_yaml_guard.take() {
                gui.inspector.yaml_editing = false;
                gui.inspector.yaml_draft = gui.inspector.yaml.clone();
                match pending {
                    DirtyYamlGuardAction::CloseInspector => {
                        reset_inspector_transient_fields(gui);
                        gui.inspector.open = false;
                        gui.inspector.presentation = InspectorPresentationMode::SideDrawer;
                        gui.widgets.inspector_pane.set_open(false);
                    }
                    DirtyYamlGuardAction::SwitchKey { key, tab } => {
                        let key = *key;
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
                    DirtyYamlGuardAction::ToggleManagedFields => {
                        gui.inspector.strip_managed_fields = !gui.inspector.strip_managed_fields;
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
                }
                gui.bump_revision();
            }
        }
        GuiAction::CancelDirtyYamlGuard => {
            gui.inspector.dirty_yaml_guard = None;
            gui.bump_revision();
        }
        GuiAction::SetPromQlWindowMode(mode) => {
            gui.promql_window_mode = mode;
            gui.bump_revision();
        }
        GuiAction::SetPromQlRangeSecs(secs) => {
            gui.promql_range_secs = secs.max(60);
            gui.bump_revision();
        }
        GuiAction::SetPromQlStepSecs(secs) => {
            gui.promql_step_secs = secs.max(15);
            gui.bump_revision();
        }
        GuiAction::SavePromQlSnippet { name, query } => {
            let trimmed_name = name.trim();
            let trimmed_query = query.trim();
            if !trimmed_name.is_empty() && !trimmed_query.is_empty() {
                let id = format!(
                    "custom-{}",
                    trimmed_name
                        .to_ascii_lowercase()
                        .chars()
                        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
                        .collect::<String>()
                );
                gui.promql_snippets.retain(|s| s.id != id);
                gui.promql_snippets
                    .push(clustivo_types::SavedPromQlSnippet {
                        id,
                        name: trimmed_name.to_owned(),
                        category: "Saved".to_owned(),
                        query: trimmed_query.to_owned(),
                        description: "User-saved PromQL query".to_owned(),
                        unit: clustivo_types::MetricUnit::Raw,
                    });
                gui.widgets.promql_snippet_name_edit = rune::TextEdit::new("");
                gui.push_toast(
                    GuiToastLevel::Success,
                    "PromQL",
                    format!("Saved snippet `{trimmed_name}`"),
                );
                gui.bump_revision();
                cmds.push((
                    TaskSlot::PromQl,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::SavePromQlSnippets {
                        snippets: gui.promql_snippets.clone(),
                    },
                ));
            }
        }
        GuiAction::DeletePromQlSnippet(id) => {
            gui.promql_snippets.retain(|s| s.id != id);
            gui.bump_revision();
            cmds.push((
                TaskSlot::PromQl,
                SpawnPolicy::AlwaysRun,
                CoreCommand::SavePromQlSnippets {
                    snippets: gui.promql_snippets.clone(),
                },
            ));
        }
        GuiAction::SaveAiSettings {
            enabled,
            provider,
            endpoint,
            model,
            api_key,
        } => {
            let was_enabled = gui.config.ai_config.enabled;
            gui.config.ai_config.enabled = enabled;
            gui.config.ai_config.provider = provider;
            let ep = endpoint.trim();
            gui.config.ai_config.endpoint_url = (!ep.is_empty()).then(|| ep.to_owned());
            let md = model.trim();
            gui.config.ai_config.model = (!md.is_empty()).then(|| md.to_owned());
            if let Some(secret) = api_key {
                let secret_ref = format!("clustivo:ai:{provider:?}");
                gui.config.ai_config.keychain_api_key_ref = Some(secret_ref.clone());
                cmds.push((
                    TaskSlot::Mutation,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::StoreNetworkProfileSecret { secret_ref, secret },
                ));
            }
            gui.settings_dirty = false;
            cmds.push((
                TaskSlot::Mutation,
                SpawnPolicy::AlwaysRun,
                CoreCommand::SaveConfig(Box::new(gui.config.clone())),
            ));
            if enabled && !was_enabled && gui.ai_agents.is_empty() {
                cmds.push((
                    TaskSlot::AiSession,
                    SpawnPolicy::IgnoreIfRunning,
                    CoreCommand::ListAiAgents,
                ));
            }
            gui.push_toast(
                GuiToastLevel::Success,
                "AI Settings",
                "Saved AI provider configuration.",
            );
            gui.bump_revision();
        }
        GuiAction::CopyExternalUpgradeCommand => {
            // T4-42: Copy ExternallyManaged upgrade command directly with localized toast.
            let lang = gui.config.language;
            let cmd_text = match &gui.update_state {
                clustivo_types::UpdateState::ExternallyManaged { origin, .. } => {
                    origin.guided_upgrade_command()
                }
                _ => gui.update_status.install_origin.guided_upgrade_command(),
            };
            if let Some(cmd_text) = cmd_text {
                perform_clipboard_copy(
                    gui,
                    tr(lang, "update.copy_command_btn"),
                    &cmd_text,
                    false,
                    os_io,
                );
                gui.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "update.updater_title"),
                    tr(lang, "update.copy_command_toast"),
                );
            } else {
                gui.push_toast(
                    GuiToastLevel::Info,
                    tr(lang, "update.updater_title"),
                    tr(lang, "update.external_hint"),
                );
            }
            gui.bump_revision();
        }
        GuiAction::ToggleNamespaceInMultiScope(ns) => {
            gui.toggle_namespace_in_multi_scope(&ns);
            enqueue_namespace_scope_refresh(gui, &mut cmds);
            enqueue_save_workspace_state(gui, &mut cmds);
        }
        GuiAction::ToggleAuditEntryExpanded(entry_key) => {
            if !gui.expanded_audit_entries.remove(&entry_key) {
                if gui.expanded_audit_entries.len() >= 256
                    && let Some(oldest) = gui.expanded_audit_entries.first().cloned()
                {
                    gui.expanded_audit_entries.remove(&oldest);
                }
                gui.expanded_audit_entries.insert(entry_key);
            }
            gui.bump_revision();
        }
        GuiAction::OpenNewManifestLauncher => {
            gui.new_manifest_open = true;
            gui.bump_revision();
            cmds.push((
                TaskSlot::TemplatesLoad,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ListYamlTemplates {
                    cluster_id: gui.active_cluster.clone(),
                },
            ));
        }
        GuiAction::CloseNewManifestLauncher => {
            gui.new_manifest_open = false;
            gui.bump_revision();
        }
        GuiAction::StartBlankManifest => {
            gui.new_manifest_open = false;
            reset_inspector_transient_fields(gui);
            let ns = gui
                .selected_single_namespace()
                .unwrap_or_else(|| "default".to_owned());
            let blank = format!(
                "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: new-resource\n  namespace: {ns}\ndata:\n  key: value\n"
            );
            gui.inspector.open = true;
            gui.inspector.tab = InspectorTab::Yaml;
            gui.inspector.yaml = String::new();
            gui.inspector.yaml_draft = blank.clone();
            gui.inspector.yaml_editing = !gui.is_read_only(gui.active_cluster.as_ref());
            gui.widgets.yaml_editor_edit = rune::TextEdit::new(blank);
            gui.widgets.inspector_pane.set_open(true);
            gui.bump_revision();
        }
        GuiAction::ToggleTrayOverlay => {
            gui.tray_overlay_visible = !gui.tray_overlay_visible;
            gui.bump_revision();
        }
        GuiAction::ReloadKubeconfigs => {
            cmds.push((
                TaskSlot::CatalogWatch,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ReloadKubeconfigs,
            ));
            cmds.push((
                TaskSlot::KubeconfigPermissions,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::CheckKubeconfigPermissions,
            ));
            gui.bump_revision();
        }

        // Wave 1B: Global-vs-Cluster Scope & Sidebar Redesign
        GuiAction::EnterGlobalScope(view) => {
            let target = if view.scope() == ViewScope::Global {
                view
            } else {
                gui.last_global_view
            };
            if gui.active_view != target {
                record_breadcrumb(DiagnosticBreadcrumbKind::Nav, &format!("global:{target:?}"));
            }
            if gui.active_view.scope() == ViewScope::Cluster
                && let Some(cid) = gui.active_cluster.clone()
            {
                gui.last_cluster_view.insert(cid, gui.active_view);
            }
            gui.last_global_view = target;
            gui.active_view = target;
            if target == ActiveView::ErrorLogs {
                gui.mark_app_errors_read();
                let _ = gui.drain_global_live_diagnostics();
                gui.request_error_log_summary_refresh();
            } else if target == ActiveView::Updates {
                gui.request_updates_diagnostics_refresh();
            }
            gui.sync_active_tab();
            gui.bump_revision();
            enqueue_view_refresh(gui, &mut cmds);
        }
        GuiAction::SetSidebarFilterQuery(query) => {
            gui.sidebar_filter_query = query.clone();
            gui.crd_search_query = query.clone();
            if gui.widgets.sidebar_filter_edit.text != query {
                gui.widgets.sidebar_filter_edit = rune::TextEdit::new(query.clone());
            }
            if gui.widgets.crd_search_edit.text != query {
                gui.widgets.crd_search_edit = rune::TextEdit::new(query);
            }
            gui.bump_revision();
        }
        GuiAction::ClearSidebarFilter => {
            gui.sidebar_filter_query.clear();
            gui.crd_search_query.clear();
            gui.widgets.sidebar_filter_edit = rune::TextEdit::new("");
            gui.widgets.crd_search_edit = rune::TextEdit::new("");
            gui.bump_revision();
        }
        GuiAction::TogglePinSidebarItem(pin_id) => {
            if let Some(pos) = gui.pinned_sidebar_items.iter().position(|p| p == &pin_id) {
                gui.pinned_sidebar_items.remove(pos);
            } else if gui.pinned_sidebar_items.len() < 12 {
                gui.pinned_sidebar_items.push(pin_id);
            } else {
                gui.push_toast(
                    GuiToastLevel::Warn,
                    "Pinned Items",
                    "Maximum of 12 pinned sidebar items reached.",
                );
            }
            gui.bump_revision();
            enqueue_save_workspace_state(gui, &mut cmds);
        }
        GuiAction::ToggleSidebarDomain(slug) => {
            if slug == SidebarSectionId::K8sCrds.slug() {
                gui.crds_section_expanded = !gui.crds_section_expanded;
            } else {
                let currently_open = SidebarSectionId::from_slug(&slug)
                    .map(|sec| gui.sidebar_section_expanded(sec))
                    .unwrap_or_else(|| {
                        gui.sidebar_domain_overrides
                            .get(&slug)
                            .copied()
                            .unwrap_or(false)
                    });
                gui.sidebar_domain_overrides.insert(slug, !currently_open);
            }
            gui.bump_revision();
            enqueue_save_workspace_state(gui, &mut cmds);
        }
        GuiAction::ToggleSidebarMoreKinds(cat_slug) => {
            if !gui.sidebar_more_kinds_expanded.remove(&cat_slug) {
                gui.sidebar_more_kinds_expanded.insert(cat_slug);
            }
            gui.bump_revision();
            enqueue_save_workspace_state(gui, &mut cmds);
        }

        // Wave 1B: Resizable Bottom Dock & Multi-Mode Pop-Out Logs
        GuiAction::ResizeBottomDockViewport {
            height,
            viewport_height,
        } => {
            let max_h = (viewport_height * 0.82).max(260.0);
            let clamped = height.clamp(160.0, max_h);
            gui.bottom_dock_height = clamped;
            gui.bottom_dock_restore_height = clamped;
            gui.bottom_dock_maximized = false;
            gui.bump_revision();
            enqueue_save_workspace_state(gui, &mut cmds);
        }
        GuiAction::ResetBottomDockHeight => {
            gui.bottom_dock_height = 300.0;
            gui.bottom_dock_restore_height = 300.0;
            gui.bottom_dock_maximized = false;
            gui.bump_revision();
            enqueue_save_workspace_state(gui, &mut cmds);
        }
        GuiAction::SetBottomDockPreset {
            preset,
            viewport_height,
        } => {
            let max_h = (viewport_height * 0.82).max(260.0);
            match preset {
                BottomDockPreset::Small => {
                    gui.bottom_dock_maximized = false;
                    gui.bottom_dock_height = 200.0_f32.clamp(160.0, max_h);
                    gui.bottom_dock_restore_height = gui.bottom_dock_height;
                }
                BottomDockPreset::Medium => {
                    gui.bottom_dock_maximized = false;
                    gui.bottom_dock_height = 320.0_f32.clamp(160.0, max_h);
                    gui.bottom_dock_restore_height = gui.bottom_dock_height;
                }
                BottomDockPreset::Large => {
                    gui.bottom_dock_maximized = false;
                    gui.bottom_dock_height = (viewport_height * 0.55).clamp(240.0, max_h);
                    gui.bottom_dock_restore_height = gui.bottom_dock_height;
                }
                BottomDockPreset::Maximized => {
                    if !gui.bottom_dock_maximized {
                        gui.bottom_dock_restore_height = gui.bottom_dock_height;
                        gui.bottom_dock_maximized = true;
                    } else {
                        gui.bottom_dock_maximized = false;
                        gui.bottom_dock_height = gui.bottom_dock_restore_height.clamp(160.0, max_h);
                    }
                }
            }
            gui.bottom_dock_open = true;
            gui.bump_revision();
            enqueue_save_workspace_state(gui, &mut cmds);
        }
        GuiAction::ToggleBottomDockMaximize => {
            if gui.bottom_dock_maximized {
                gui.bottom_dock_maximized = false;
                gui.bottom_dock_height = gui.bottom_dock_restore_height.clamp(160.0, 1200.0);
            } else {
                gui.bottom_dock_restore_height = gui.bottom_dock_height;
                gui.bottom_dock_maximized = true;
                gui.bottom_dock_open = true;
            }
            gui.bump_revision();
            enqueue_save_workspace_state(gui, &mut cmds);
        }
        GuiAction::SetLogsPresentation(mode) => {
            gui.logs.presentation = mode;
            if mode == LogsPresentationMode::Docked {
                gui.bottom_dock_open = true;
                gui.bottom_dock_tab = BottomDockTab::Logs;
            }
            gui.bump_revision();
        }
        GuiAction::ToggleLogsModal => {
            if gui.logs.presentation == LogsPresentationMode::Modal {
                gui.logs.presentation = LogsPresentationMode::Docked;
                gui.bottom_dock_open = true;
                gui.bottom_dock_tab = BottomDockTab::Logs;
            } else {
                gui.logs.presentation = LogsPresentationMode::Modal;
            }
            gui.bump_revision();
        }
        GuiAction::SetLogContainer(container) => {
            gui.logs.selected_container = container.clone();
            if let Some(key) = gui.logs.last_stream_key.clone() {
                let prev = gui.logs.previous;
                start_log_stream_for_key(gui, key, container, prev, &mut cmds);
            } else {
                gui.bump_revision();
            }
        }
        GuiAction::ToggleLogInitContainers => {
            gui.logs.include_init_containers = !gui.logs.include_init_containers;
            if let Some(key) = gui.logs.last_stream_key.clone() {
                let container = gui.logs.selected_container.clone();
                let prev = gui.logs.previous;
                start_log_stream_for_key(gui, key, container, prev, &mut cmds);
            } else {
                gui.bump_revision();
            }
        }
        GuiAction::SetLogTailLimit(limit) => {
            let clamped = limit.clamp(50, 5_000);
            let grew = clamped > gui.logs.tail_limit;
            gui.logs.tail_limit = clamped;
            if grew && let Some(key) = gui.logs.last_stream_key.clone() {
                let container = gui.logs.selected_container.clone();
                let prev = gui.logs.previous;
                start_log_stream_for_key(gui, key, container, prev, &mut cmds);
            } else {
                gui.bump_revision();
            }
        }
        GuiAction::ToggleLogExcludeBar => {
            gui.logs.exclude_bar_open = !gui.logs.exclude_bar_open;
            gui.bump_revision();
        }
        GuiAction::ClearLogBuffer => {
            gui.logs.reset_buffer();
            gui.logs.selected_json_line = None;
            gui.logs.json_drawer_open = false;
            gui.bump_revision();
        }
        GuiAction::StartContainerLogs {
            key,
            container,
            previous,
        } => {
            start_log_stream_for_key(gui, key, container, previous, &mut cmds);
        }

        // Wave 1B: Smart Inspector Presentation & Sub-Modes
        GuiAction::SetInspectorPresentation(mode) => {
            gui.inspector.presentation = mode;
            if gui.inspector.open {
                gui.widgets
                    .inspector_pane
                    .set_open(mode == InspectorPresentationMode::SideDrawer);
            }
            gui.bump_revision();
        }
        GuiAction::ToggleInspectorWideModal => {
            if gui.inspector.open {
                let next = match gui.inspector.presentation {
                    InspectorPresentationMode::SideDrawer => InspectorPresentationMode::WideModal,
                    InspectorPresentationMode::WideModal => InspectorPresentationMode::SideDrawer,
                };
                gui.inspector.presentation = next;
                gui.widgets
                    .inspector_pane
                    .set_open(next == InspectorPresentationMode::SideDrawer);
                gui.bump_revision();
            }
        }
        GuiAction::SetInspectorYamlSubMode(sub) => {
            gui.inspector.yaml_sub_mode = sub;
            match sub {
                InspectorYamlSubMode::Form => {
                    gui.inspector.tab = InspectorTab::Form;
                    gui.sync_form_from_inspector_yaml();
                }
                InspectorYamlSubMode::Diff => {
                    gui.inspector.tab = InspectorTab::Diff;
                }
                InspectorYamlSubMode::Blame => {
                    gui.inspector.tab = InspectorTab::Yaml;
                    gui.inspector.blame_enabled = true;
                    if let Some(key) = gui.inspector.key.clone() {
                        cmds.push((
                            TaskSlot::YamlBlame,
                            SpawnPolicy::ReplacePrevious,
                            CoreCommand::ComputeYamlBlame { key },
                        ));
                    }
                }
                InspectorYamlSubMode::Manifest => {
                    gui.inspector.tab = InspectorTab::Yaml;
                    gui.inspector.blame_enabled = false;
                }
            }
            gui.bump_revision();
        }
        GuiAction::ToggleInspectorContainerRow(name) => {
            if !gui.inspector.expanded_containers.remove(&name) {
                gui.inspector.expanded_containers.insert(name);
            }
            gui.bump_revision();
        }

        // Wave 1B: Port-Forward Lifecycle & Persisted Preset Deletion (`BUG-P2-14`)
        GuiAction::DismissPortForward(id) => {
            let needs_stop = gui.port_forwards.get(&id).is_some_and(|st| {
                !matches!(
                    st.state,
                    clustivo_types::PortForwardState::Stopped
                        | clustivo_types::PortForwardState::Error(_)
                )
            });
            gui.port_forwards.remove(&id);
            if needs_stop {
                cmds.push((
                    TaskSlot::PortForward(id.clone()),
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::StopPortForward { id },
                ));
            }
            gui.bump_revision();
        }
        GuiAction::ClearStoppedPortForwards => {
            gui.port_forwards.retain(|_, st| {
                !matches!(
                    st.state,
                    clustivo_types::PortForwardState::Stopped
                        | clustivo_types::PortForwardState::Error(_)
                )
            });
            gui.bump_revision();
        }
        GuiAction::DeletePortForwardPreset(id) => {
            gui.saved_port_forwards.retain(|p| p.id != id);
            gui.bump_revision();
            cmds.push((
                TaskSlot::AuditLoad,
                SpawnPolicy::AlwaysRun,
                CoreCommand::DeletePortForwardPreset { id },
            ));
        }

        // Wave 1B: Aliases, Ephemeral Tokens, AI Prod Confirm & Pod Resize Container Picker
        GuiAction::LoadAliases => {
            cmds.push((
                TaskSlot::Keymaps,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::LoadAliases,
            ));
        }
        GuiAction::SaveAliases { global, clusters } => {
            gui.global_aliases = global.clone();
            gui.cluster_aliases = clusters.clone();
            gui.push_toast(GuiToastLevel::Success, "Aliases", "Saved aliases.toml");
            gui.bump_revision();
            cmds.push((
                TaskSlot::Keymaps,
                SpawnPolicy::AlwaysRun,
                CoreCommand::SaveAliases {
                    aliases: global,
                    cluster_aliases: clusters,
                },
            ));
        }
        GuiAction::FetchEphemeralAuthToken(service) => {
            cmds.push((
                TaskSlot::Mutation,
                SpawnPolicy::AlwaysRun,
                CoreCommand::GetEphemeralAuthToken { service },
            ));
        }
        GuiAction::CopyEphemeralAuthToken {
            service,
            as_mcp_json,
        } => {
            let svc_key = service.trim().to_ascii_lowercase();
            if let Some(secret) = gui.ephemeral_auth_tokens.get(&svc_key).cloned() {
                let payload = format_ephemeral_token_clipboard(
                    gui,
                    &svc_key,
                    secret.expose_secret(),
                    as_mcp_json,
                );
                let label = if as_mcp_json {
                    "MCP JSON Config".to_owned()
                } else {
                    format!("{} Bearer Token", svc_key.to_ascii_uppercase())
                };
                perform_clipboard_copy(gui, &label, &payload, true, os_io);
            } else {
                gui.pending_ephemeral_token_copy = Some((svc_key.clone(), as_mcp_json));
                cmds.push((
                    TaskSlot::Mutation,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::GetEphemeralAuthToken { service: svc_key },
                ));
            }
        }
        GuiAction::ApproveAiActionWithConfirm {
            proposal_id,
            confirmation_name,
        } => {
            cmds.push((
                TaskSlot::AiSession,
                SpawnPolicy::AlwaysRun,
                CoreCommand::ApproveAiAction {
                    proposal_id,
                    confirmation_name,
                },
            ));
        }
        GuiAction::SelectPodResizeContainer(idx) => {
            if idx < gui.pod_resize_modal.available_containers.len() {
                sync_active_pod_resize_edits(gui);
                gui.pod_resize_modal.selected_container_idx = idx;
                let chosen = gui.pod_resize_modal.available_containers[idx].clone();
                gui.widgets.pod_resize_cpu_req_edit =
                    rune::TextEdit::new(chosen.cpu_request.unwrap_or_default());
                gui.widgets.pod_resize_cpu_lim_edit =
                    rune::TextEdit::new(chosen.cpu_limit.unwrap_or_default());
                gui.widgets.pod_resize_mem_req_edit =
                    rune::TextEdit::new(chosen.memory_request.unwrap_or_default());
                gui.widgets.pod_resize_mem_lim_edit =
                    rune::TextEdit::new(chosen.memory_limit.unwrap_or_default());
                gui.pod_resize_modal.preview = None;
                gui.bump_revision();
            }
        }

        // UPG-1..3, P1-1..P1-4, SEC-KC Actions
        GuiAction::CheckHelmLiveDrift {
            namespace,
            release_name,
            revision,
        } => {
            if let Some(cid) = gui.active_cluster.clone() {
                gui.helm_live_drift_loading = true;
                gui.helm_live_drift_error = None;
                gui.helm_live_drift_target =
                    Some((cid.clone(), namespace.clone(), release_name.clone()));
                gui.helm_detail_tab = crate::state::HelmDetailTab::LiveDrift;
                cmds.push((
                    TaskSlot::HelmLiveDrift,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::CheckHelmLiveDrift {
                        cluster_id: cid,
                        namespace,
                        release_name,
                        revision,
                    },
                ));
            }
            gui.bump_revision();
        }
        GuiAction::GetAiRoProxyAudit => {
            cmds.push((
                TaskSlot::AiRoProxyAudit,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::GetAiRoProxyAudit,
            ));
        }
        GuiAction::ToggleRoProxyAuditExpanded => {
            gui.ro_proxy_audit_expanded = !gui.ro_proxy_audit_expanded;
            if gui.ro_proxy_audit_expanded && gui.ro_proxy_audit.is_none() {
                cmds.push((
                    TaskSlot::AiRoProxyAudit,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::GetAiRoProxyAudit,
                ));
            }
            gui.bump_revision();
        }
        GuiAction::RunHttpDiagnosticBench {
            port_forward_id,
            path,
            method,
            total_requests,
            concurrency,
        } => {
            let sni_raw = if !gui.http_diag_sni_edit.text.trim().is_empty() {
                gui.http_diag_sni_edit.text.trim().to_owned()
            } else {
                gui.http_diag_sni.trim().to_owned()
            };
            gui.http_diag_sni = sni_raw.clone();
            gui.http_diag_loading = true;
            gui.http_diag_error = None;
            cmds.push((
                TaskSlot::HttpDiagnosticBench,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::RunHttpDiagnosticBench(HttpBenchmarkSpec {
                    port_forward_id,
                    path,
                    method,
                    total_requests: total_requests.clamp(1, 5_000),
                    concurrency: u32::from(concurrency.clamp(1, 64)),
                    timeout_ms: 15_000,
                    headers: std::collections::BTreeMap::new(),
                    use_tls: gui.http_diag_use_tls,
                    tls_server_name: (!sni_raw.is_empty()).then_some(sni_raw),
                    insecure_skip_tls_verify: gui.http_diag_insecure_skip_verify,
                }),
            ));
            gui.bump_revision();
        }
        GuiAction::ToggleHttpDiagTls => {
            gui.http_diag_use_tls = !gui.http_diag_use_tls;
            gui.bump_revision();
        }
        GuiAction::ToggleHttpDiagInsecure => {
            gui.http_diag_insecure_skip_verify = !gui.http_diag_insecure_skip_verify;
            gui.bump_revision();
        }
        GuiAction::SetHttpDiagSni(sni) => {
            gui.http_diag_sni = sni.clone();
            gui.http_diag_sni_edit = rune::TextEdit::new(sni);
            gui.bump_revision();
        }
        GuiAction::CheckKubeconfigPermissions => {
            cmds.push((
                TaskSlot::KubeconfigPermissions,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::CheckKubeconfigPermissions,
            ));
        }
        GuiAction::DismissKubeconfigPermsBanner => {
            gui.kubeconfig_perms_banner_dismissed = true;
            gui.bump_revision();
        }
        GuiAction::CopyAsKubectl(mut spec) => {
            if spec.impersonation.is_none() {
                spec.impersonation = gui.active_impersonation().and_then(|st| st.spec.clone());
            }
            if spec.context_name.is_none() {
                spec.context_name = gui
                    .active_cluster
                    .as_ref()
                    .and_then(|cid| gui.clusters.get(cid))
                    .map(|cs| cs.entry.context_name.clone());
            }
            let is_secret = spec.resource_kind.as_deref().is_some_and(|k| {
                k.eq_ignore_ascii_case("secret") || k.eq_ignore_ascii_case("secrets")
            });
            if is_secret && spec.kind == KubectlCommandKind::Diff {
                spec.diff_file = Some("<REDACTED_SECRET>".to_owned());
            }
            let cmd_str = clustivo_types::format_kubectl_command(&spec);
            let lang = gui.config.language;
            perform_clipboard_copy(gui, "kubectl", &cmd_str, false, os_io);
            gui.push_toast(
                GuiToastLevel::Success,
                tr(lang, "kubectl.copy_as_kubectl"),
                tr(lang, "kubectl.copied_toast"),
            );
            gui.bump_revision();
        }
        GuiAction::JumpToTraceId(trace_id) => {
            let trimmed = trace_id.trim().to_owned();
            if trimmed.is_empty() {
                gui.selected_trace_id_filter = None;
                gui.traces_ui.selected_trace_id = None;
            } else {
                gui.selected_trace_id_filter = Some(trimmed.clone());
                gui.traces_ui.selected_trace_id = Some(trimmed.clone());
                gui.traces_ui.errors_only = false;
                gui.traces_ui.service_filter = None;
                gui.traces_ui.min_duration_ms = None;
                #[cfg(feature = "rune-ui")]
                {
                    gui.widgets.traces_search_edit = rune::TextEdit::new(trimmed);
                }
            }
            gui.traces_ui.selected_span_id = None;
            gui.active_view = ActiveView::Traces;
            gui.last_global_view = ActiveView::Traces;
            gui.bump_revision();
        }
        GuiAction::OpenDevPodSshPty { name } => {
            let trimmed = name.trim().to_owned();
            let valid = !trimmed.is_empty()
                && trimmed.len() <= 63
                && !trimmed.starts_with('-')
                && !trimmed.ends_with('-')
                && trimmed
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
            if !valid {
                gui.push_toast(
                    GuiToastLevel::Error,
                    "DevPod SSH",
                    tr_key(gui.config.language, MsgKey::DevpodInvalidWorkspaceName),
                );
            } else {
                cmds.push((
                    TaskSlot::LocalClusters,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::RunLocalClusterAction(LocalClusterActionSpec {
                        provider: LocalClusterProvider::DevPod,
                        action: LocalClusterActionKind::DevPodSsh,
                        cluster_name: trimmed,
                        workers: 0,
                        k8s_image_or_version: None,
                        host_cluster_id: None,
                        host_namespace: None,
                        confirmation_name: None,
                    }),
                ));
            }
            gui.bump_revision();
        }

        // P2-1: Signed WASM Catalog & Trusted Publishers
        GuiAction::RefreshWasmCatalog { source_id } => {
            gui.wasm_catalog_loading = true;
            gui.wasm_catalog_error = None;
            cmds.push((
                TaskSlot::WasmCatalog,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::RefreshWasmCatalog { source_id },
            ));
            gui.bump_revision();
        }
        GuiAction::InstallWasmFromCatalog(req) => {
            gui.wasm_catalog_loading = true;
            gui.wasm_catalog_error = None;
            cmds.push((
                TaskSlot::WasmCatalog,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::InstallWasmFromCatalog(req),
            ));
            gui.bump_revision();
        }
        GuiAction::ListTrustedWasmPublisherKeys => {
            gui.wasm_catalog_loading = true;
            gui.wasm_catalog_error = None;
            cmds.push((
                TaskSlot::WasmCatalog,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ListTrustedWasmPublisherKeys,
            ));
            gui.bump_revision();
        }
        GuiAction::AddTrustedWasmPublisherKey {
            label,
            minisign_pubkey,
        } => {
            let trimmed_label = label.trim().to_owned();
            let trimmed_key = minisign_pubkey.trim().to_owned();
            if trimmed_label.is_empty() || trimmed_key.is_empty() {
                gui.wasm_catalog_error = Some(
                    tr_key(gui.config.language, MsgKey::WasmCatalogPublisherRequiredErr).to_owned(),
                );
            } else {
                gui.wasm_catalog_loading = true;
                gui.wasm_catalog_error = None;
                gui.widgets.wasm_publisher_label_edit = rune::TextEdit::new("");
                gui.widgets.wasm_publisher_pubkey_edit = rune::TextEdit::new("");
                cmds.push((
                    TaskSlot::WasmCatalog,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::AddTrustedWasmPublisherKey {
                        label: trimmed_label,
                        minisign_pubkey: trimmed_key,
                    },
                ));
            }
            gui.bump_revision();
        }
        GuiAction::RemoveTrustedWasmPublisherKey { key_id_hex } => {
            gui.wasm_catalog_loading = true;
            gui.wasm_catalog_error = None;
            cmds.push((
                TaskSlot::WasmCatalog,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::RemoveTrustedWasmPublisherKey { key_id_hex },
            ));
            gui.bump_revision();
        }
        GuiAction::AddWasmCatalogSource(source) => {
            let source_id = source.id.trim().to_owned();
            if source_id.is_empty() {
                gui.wasm_catalog_error = Some(
                    tr_key(gui.config.language, MsgKey::WasmCatalogSourceIdRequiredErr).to_owned(),
                );
            } else {
                gui.config
                    .wasm_catalog_sources
                    .retain(|s| s.id != source_id);
                gui.config.wasm_catalog_sources.push(source);
                gui.settings_dirty = true;
                gui.wasm_catalog_error = None;
                gui.widgets.wasm_catalog_source_name_edit = rune::TextEdit::new("");
                gui.widgets.wasm_catalog_source_loc_edit = rune::TextEdit::new("");
                cmds.push((
                    TaskSlot::Mutation,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::SaveConfig(Box::new(gui.config.clone())),
                ));
                gui.wasm_catalog_loading = true;
                cmds.push((
                    TaskSlot::WasmCatalog,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::RefreshWasmCatalog {
                        source_id: Some(source_id),
                    },
                ));
            }
            gui.bump_revision();
        }
        GuiAction::RemoveWasmCatalogSource { source_id } => {
            gui.config
                .wasm_catalog_sources
                .retain(|s| s.id != source_id);
            gui.wasm_catalogs.retain(|c| c.source_id != source_id);
            gui.settings_dirty = true;
            cmds.push((
                TaskSlot::Mutation,
                SpawnPolicy::AlwaysRun,
                CoreCommand::SaveConfig(Box::new(gui.config.clone())),
            ));
            gui.bump_revision();
        }

        // P2-2: Local Cloud Billing CSV Importer
        GuiAction::SetBillingProviderHint(hint) => {
            gui.billing_provider_hint = hint;
            gui.bump_revision();
        }
        GuiAction::SetBillingCsvPath(path) => {
            gui.billing_csv_path = path.clone();
            gui.widgets.billing_csv_path_edit = rune::TextEdit::new(path);
            gui.bump_revision();
        }
        GuiAction::ImportCloudBillingCsv(req) => {
            gui.billing_csv_path = req.file_path.clone();
            gui.billing_loading = true;
            gui.billing_error = None;
            cmds.push((
                TaskSlot::BillingCsv,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ImportCloudBillingCsv(req),
            ));
            gui.bump_revision();
        }
        GuiAction::ListBillingImports => {
            gui.billing_loading = true;
            gui.billing_error = None;
            cmds.push((
                TaskSlot::BillingCsv,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ListBillingImports,
            ));
            gui.bump_revision();
        }
        GuiAction::ReconcileBillingImport {
            import_id,
            cluster_id,
        } => {
            gui.billing_loading = true;
            gui.billing_error = None;
            cmds.push((
                TaskSlot::BillingCsv,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ReconcileBillingImport {
                    import_id,
                    cluster_id,
                },
            ));
            gui.bump_revision();
        }
        GuiAction::DeleteBillingImport { import_id } => {
            gui.billing_loading = true;
            gui.billing_error = None;
            if gui
                .billing_report
                .as_ref()
                .is_some_and(|r| r.summary.import_id == import_id)
            {
                gui.billing_report = None;
            }
            cmds.push((
                TaskSlot::BillingCsv,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::DeleteBillingImport { import_id },
            ));
            gui.bump_revision();
        }
        GuiAction::ExportBillingReconciliationCsv { output_path } => {
            if let Some(report) = gui.billing_report.clone() {
                gui.billing_loading = true;
                gui.billing_error = None;
                cmds.push((
                    TaskSlot::BillingCsv,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::ExportBillingReconciliationCsv {
                        report: Box::new(report),
                        output_path,
                    },
                ));
            } else {
                gui.billing_error =
                    Some(tr_key(gui.config.language, MsgKey::BillingNoReportLoadedErr).to_owned());
            }
            gui.bump_revision();
        }
        GuiAction::ApplyCalibratedBillingPricing => {
            if let Some(calibrated) = gui
                .billing_report
                .as_ref()
                .and_then(|r| r.calibrated_pricing)
            {
                gui.config.pricing = calibrated;
                gui.settings_dirty = true;
                gui.push_toast(
                    GuiToastLevel::Success,
                    tr(gui.config.language, "billing.tab_title"),
                    tr(gui.config.language, "billing.apply_calibrated_btn"),
                );
                cmds.push((
                    TaskSlot::Mutation,
                    SpawnPolicy::AlwaysRun,
                    CoreCommand::SaveConfig(Box::new(gui.config.clone())),
                ));
            }
            gui.bump_revision();
        }

        // P2-3: Encrypted Offline `.clustivo-case` Replay
        GuiAction::OpenCaseExportModal => {
            if gui.is_active_cluster_replay() {
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(gui.config.language, "case_replay.banner_badge"),
                    tr(gui.config.language, "case_replay.banner_ro_enforced"),
                );
            } else {
                gui.zeroize_case_passphrases();
                let default_title = gui
                    .active_cluster
                    .as_ref()
                    .map(|cid| format!("{} incident", gui.cluster_display_name(cid)))
                    .unwrap_or_else(|| "incident-case".to_owned());
                gui.case_export_title = default_title.clone();
                gui.case_export_notes.clear();
                if gui.case_export_path.trim().is_empty() {
                    gui.case_export_path = "incident.clustivo-case".to_owned();
                }
                gui.case_modal_error = None;
                gui.case_loading = false;
                gui.case_export_modal_open = true;
                gui.widgets.case_export_title_edit = rune::TextEdit::new(default_title);
                gui.widgets.case_export_notes_edit = rune::TextEdit::new("");
                gui.widgets.case_export_path_edit =
                    rune::TextEdit::new(gui.case_export_path.clone());
                tx.focus("case-export-passphrase-input", true);
            }
            gui.bump_revision();
        }
        GuiAction::CloseCaseExportModal => {
            gui.case_export_modal_open = false;
            gui.case_modal_error = None;
            gui.case_loading = false;
            gui.zeroize_case_passphrases();
            gui.maybe_flush_pending_update_modal();
            gui.bump_revision();
        }
        GuiAction::OpenCaseOpenModal => {
            gui.zeroize_case_passphrases();
            gui.case_modal_error = None;
            gui.case_loading = false;
            gui.case_open_modal_open = true;
            gui.widgets.case_open_path_edit = rune::TextEdit::new(gui.case_open_path.clone());
            tx.focus("case-open-path-input", true);
            gui.bump_revision();
        }
        GuiAction::CloseCaseOpenModal => {
            gui.case_open_modal_open = false;
            gui.case_modal_error = None;
            gui.case_loading = false;
            gui.zeroize_case_passphrases();
            gui.maybe_flush_pending_update_modal();
            gui.bump_revision();
        }
        GuiAction::ToggleCaseExportIncludeRca => {
            gui.case_export_include_rca = !gui.case_export_include_rca;
            gui.bump_revision();
        }
        GuiAction::ToggleCaseExportIncludeWebhooks => {
            gui.case_export_include_webhooks = !gui.case_export_include_webhooks;
            gui.bump_revision();
        }
        GuiAction::ToggleCaseExportIncludeHelmDrift => {
            gui.case_export_include_helm_drift = !gui.case_export_include_helm_drift;
            gui.bump_revision();
        }
        GuiAction::ToggleCaseExportIncludeLogs => {
            gui.case_export_include_logs = !gui.case_export_include_logs;
            gui.bump_revision();
        }
        GuiAction::SubmitExportIncidentCase {
            title,
            notes,
            output_path,
            mut passphrase,
            mut passphrase_confirm,
        } => {
            use zeroize::Zeroize;
            let lang = gui.config.language;
            gui.zeroize_case_passphrases();
            let Some(cid) = gui.active_cluster.clone() else {
                passphrase.zeroize();
                passphrase_confirm.zeroize();
                gui.case_modal_error = Some(tr_key(lang, MsgKey::CommonNoActiveCluster).to_owned());
                gui.bump_revision();
                return cmds;
            };
            if GuiState::is_replay_cluster_id(&cid) {
                passphrase.zeroize();
                passphrase_confirm.zeroize();
                gui.case_modal_error = Some(tr(lang, "case_replay.banner_ro_enforced").to_owned());
                gui.bump_revision();
                return cmds;
            }
            if passphrase.len() < 8 {
                passphrase.zeroize();
                passphrase_confirm.zeroize();
                gui.case_modal_error =
                    Some(tr(lang, "case_replay.passphrase_too_short").to_owned());
                gui.bump_revision();
                return cmds;
            }
            if passphrase != passphrase_confirm {
                passphrase.zeroize();
                passphrase_confirm.zeroize();
                gui.case_modal_error = Some(tr(lang, "case_replay.passphrase_mismatch").to_owned());
                gui.bump_revision();
                return cmds;
            }
            let trimmed_path = output_path.trim().to_owned();
            if trimmed_path.is_empty() {
                passphrase.zeroize();
                passphrase_confirm.zeroize();
                gui.case_modal_error =
                    Some(tr_key(lang, MsgKey::CaseReplayOutputPathRequiredErr).to_owned());
                gui.bump_revision();
                return cmds;
            }
            let trimmed_title = {
                let t = title.trim();
                if t.is_empty() {
                    "incident-case".to_owned()
                } else {
                    t.to_owned()
                }
            };
            gui.case_export_title = trimmed_title.clone();
            gui.case_export_notes = notes.trim().to_owned();
            gui.case_export_path = trimmed_path.clone();
            let secret = RedactedSecret::new(std::mem::take(&mut passphrase));
            passphrase.zeroize();
            passphrase_confirm.zeroize();
            gui.case_loading = true;
            gui.case_modal_error = None;
            cmds.push((
                TaskSlot::IncidentCase,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ExportIncidentCase(Box::new(ExportIncidentCaseRequest {
                    cluster_id: cid,
                    title: trimmed_title,
                    notes: notes.trim().to_owned(),
                    namespace: gui.selected_single_namespace(),
                    output_path: trimmed_path,
                    passphrase: secret,
                    include_rca: gui.case_export_include_rca,
                    include_webhooks: gui.case_export_include_webhooks,
                    include_helm_drift: gui.case_export_include_helm_drift,
                    include_logs: gui.case_export_include_logs,
                })),
            ));
            gui.bump_revision();
        }
        GuiAction::SubmitOpenIncidentCase {
            file_path,
            mut passphrase,
        } => {
            use zeroize::Zeroize;
            let lang = gui.config.language;
            gui.zeroize_case_passphrases();
            let trimmed_path = file_path.trim().to_owned();
            if trimmed_path.is_empty() {
                passphrase.zeroize();
                gui.case_modal_error =
                    Some(tr_key(lang, MsgKey::CaseReplayFilePathRequiredErr).to_owned());
                gui.bump_revision();
                return cmds;
            }
            if passphrase.is_empty() {
                passphrase.zeroize();
                gui.case_modal_error =
                    Some(tr(lang, "case_replay.passphrase_too_short").to_owned());
                gui.bump_revision();
                return cmds;
            }
            gui.case_open_path = trimmed_path.clone();
            let secret = RedactedSecret::new(std::mem::take(&mut passphrase));
            passphrase.zeroize();
            gui.case_loading = true;
            gui.case_modal_error = None;
            cmds.push((
                TaskSlot::IncidentCase,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::OpenIncidentCase {
                    file_path: trimmed_path,
                    passphrase: secret,
                },
            ));
            gui.bump_revision();
        }
        GuiAction::CloseIncidentCase { replay_cluster_id } => {
            gui.case_loading = true;
            cmds.push((
                TaskSlot::IncidentCase,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::CloseIncidentCase { replay_cluster_id },
            ));
            gui.bump_revision();
        }
    }
    if !had_confirm_modal && gui.confirm_modal.is_some() {
        tx.focus("confirm-typed-name-input", true);
    }
    cmds
}

#[cfg(feature = "rune-ui")]
fn enqueue_save_workspace_state(
    gui: &GuiState,
    cmds: &mut Vec<(TaskSlot, SpawnPolicy, CoreCommand)>,
) {
    if let Some(cid) = gui.active_cluster.clone() {
        cmds.push((
            TaskSlot::WorkspaceState,
            SpawnPolicy::ReplacePrevious,
            CoreCommand::SaveUiWorkspaceState {
                cluster_id: cid,
                state_json: gui.export_workspace_state_json(),
            },
        ));
    }
}

#[cfg(feature = "rune-ui")]
fn reset_inspector_transient_fields(gui: &mut GuiState) {
    gui.inspector.zeroize_sensitive();
    {
        use zeroize::Zeroize;
        gui.widgets.secret_edit_scratch.zeroize();
        gui.widgets.secret_new_val_edit.text.zeroize();
        gui.widgets.secret_new_val_edit = rune::TextEdit::new("");
    }
    gui.inspector.key = None;
    gui.inspector.yaml.clear();
    gui.inspector.yaml_draft.clear();
    gui.inspector.yaml_editing = false;
    gui.inspector.yaml_validation_error = None;
    gui.inspector.raw_json = None;
    gui.inspector.triage = None;
    gui.inspector.used_by.clear();
    gui.inspector.dry_run_ok = None;
    gui.inspector.dry_run_warnings.clear();
    gui.inspector.dry_run_error = None;
    gui.inspector.blame_report = None;
    gui.inspector.blame_enabled = false;
    gui.inspector.blame_manager_filter = None;
    gui.inspector.conflict_merge = None;
    gui.inspector.dirty_yaml_guard = None;
    gui.inspector.startup_waterfall = None;
    gui.inspector.ego_graph = None;
    gui.inspector.diff_left.clear();
    gui.inspector.diff_right.clear();
    gui.inspector.sa_kubeconfig_yaml = None;
    gui.inspector.secret_edit_mode = false;
    gui.inspector.secret_rows.clear();
    gui.image_layer_report = None;
    gui.image_layer_loading = false;
    gui.image_layer_error = None;
    gui.image_layer_selected_idx = None;
    gui.image_layer_selected_image = None;
    gui.pending_apply_yaml_key = None;
    gui.pending_ego_map_key = None;
}

#[cfg(feature = "rune-ui")]
fn sync_active_pod_resize_edits(gui: &mut GuiState) {
    let opt = |s: &str| {
        let t = s.trim();
        (!t.is_empty()).then(|| t.to_owned())
    };
    let idx = gui.pod_resize_modal.selected_container_idx;
    if let Some(slot) = gui.pod_resize_modal.available_containers.get_mut(idx) {
        slot.cpu_request = opt(&gui.widgets.pod_resize_cpu_req_edit.text);
        slot.cpu_limit = opt(&gui.widgets.pod_resize_cpu_lim_edit.text);
        slot.memory_request = opt(&gui.widgets.pod_resize_mem_req_edit.text);
        slot.memory_limit = opt(&gui.widgets.pod_resize_mem_lim_edit.text);
    }
}

#[cfg(feature = "rune-ui")]
fn parse_pod_resize_specs(gui: &GuiState) -> Vec<PodContainerResizeSpec> {
    let opt = |s: &str| {
        let t = s.trim();
        (!t.is_empty()).then(|| t.to_owned())
    };
    let idx = gui.pod_resize_modal.selected_container_idx;
    let container_name = gui
        .pod_resize_modal
        .available_containers
        .get(idx)
        .or_else(|| gui.pod_resize_modal.container_resizes.first())
        .map(|c| c.container_name.clone())
        .unwrap_or_else(|| "main".to_owned());
    vec![PodContainerResizeSpec {
        container_name,
        cpu_request: opt(&gui.widgets.pod_resize_cpu_req_edit.text),
        cpu_limit: opt(&gui.widgets.pod_resize_cpu_lim_edit.text),
        memory_request: opt(&gui.widgets.pod_resize_mem_req_edit.text),
        memory_limit: opt(&gui.widgets.pod_resize_mem_lim_edit.text),
        ..Default::default()
    }]
}

#[cfg(feature = "rune-ui")]
fn build_promql_query_spec(
    gui: &GuiState,
    cluster_id: ClusterId,
    query: String,
) -> PromQlQuerySpec {
    let now_ms = gui.reference_now_ms.unwrap_or_else(now_epoch_ms);
    let (kind, start_epoch_ms, end_epoch_ms) = match gui.promql_window_mode {
        PromQlWindowMode::Instant => (clustivo_types::PromQlQueryKind::Instant, None, None),
        PromQlWindowMode::Range => (
            clustivo_types::PromQlQueryKind::Range,
            Some(now_ms.saturating_sub((gui.promql_range_secs as i64) * 1_000)),
            Some(now_ms),
        ),
    };
    PromQlQuerySpec {
        cluster_id,
        query,
        kind,
        start_epoch_ms,
        end_epoch_ms,
        step_secs: Some(gui.promql_step_secs.max(15)),
    }
}

#[cfg(feature = "rune-ui")]
fn format_ephemeral_token_clipboard(
    gui: &GuiState,
    service: &str,
    token: &str,
    as_mcp_json: bool,
) -> String {
    if as_mcp_json && service == "mcp" {
        let port = gui
            .mcp_status
            .as_ref()
            .map(|st| st.port)
            .unwrap_or(gui.config.mcp_config.port);
        serde_json::json!({
            "mcpServers": {
                "clustivo": {
                    "url": format!("http://127.0.0.1:{port}"),
                    "headers": {
                        "Authorization": format!("Bearer {token}")
                    }
                }
            }
        })
        .to_string()
    } else {
        token.to_owned()
    }
}

#[cfg(feature = "rune-ui")]
fn parse_draft_yaml_gvk(yaml: &str) -> (String, String) {
    let mut api_version = String::new();
    let mut kind = String::new();
    for line in yaml.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.is_empty() {
            continue;
        }
        if api_version.is_empty()
            && let Some(rest) = trimmed.strip_prefix("apiVersion:")
        {
            api_version = rest.trim().trim_matches(['"', '\'']).to_owned();
        } else if kind.is_empty()
            && let Some(rest) = trimmed.strip_prefix("kind:")
        {
            kind = rest.trim().trim_matches(['"', '\'']).to_owned();
        }
        if !api_version.is_empty() && !kind.is_empty() {
            break;
        }
    }
    if api_version.is_empty() {
        api_version = "v1".to_owned();
    }
    if kind.is_empty() {
        kind = "ConfigMap".to_owned();
    }
    (api_version, kind)
}

#[cfg(feature = "rune-ui")]
fn resolve_pod_file_browser_container(gui: &GuiState, key: &clustivo_types::ObjectKey) -> String {
    if !gui.inspector.file_browser.container.trim().is_empty() {
        return gui.inspector.file_browser.container.clone();
    }
    let rec = gui.find_record(key);
    let raw_opt = (gui.inspector.key.as_ref() == Some(key))
        .then_some(gui.inspector.raw_json.as_ref())
        .flatten();
    // BUG-P1-05: Prefer first container currently in `state.running`.
    for source in [raw_opt, rec.and_then(|r| r.summary_json.as_deref())]
        .into_iter()
        .flatten()
    {
        if let Some(statuses) = source
            .pointer("/status/containerStatuses")
            .and_then(|v| v.as_array())
        {
            for st in statuses {
                if st.pointer("/state/running").is_some()
                    && let Some(name) = st.get("name").and_then(|v| v.as_str()).map(str::trim)
                    && !name.is_empty()
                {
                    return name.to_owned();
                }
            }
        }
    }
    extract_pod_containers(rec, raw_opt)
        .into_iter()
        .next()
        .unwrap_or_else(|| "main".to_owned())
}

#[cfg(feature = "rune-ui")]
fn start_log_stream_for_key(
    gui: &mut GuiState,
    key: clustivo_types::ObjectKey,
    container: Option<String>,
    previous: bool,
    cmds: &mut Vec<(TaskSlot, SpawnPolicy, CoreCommand)>,
) {
    let ns = key
        .namespace
        .clone()
        .unwrap_or_else(|| "default".to_owned());
    let stream_id = match container.as_deref().filter(|c| !c.is_empty()) {
        Some(c) => LogStreamId::new(format!("logs:{}:{ns}:{}:{c}", key.cluster_id, key.name)),
        None => LogStreamId::new(format!("logs:{}:{ns}:{}", key.cluster_id, key.name)),
    };
    if let Some(prev_sid) = gui.logs.active_stream_id.take()
        && prev_sid != stream_id
    {
        cmds.push((
            TaskSlot::Mutation,
            SpawnPolicy::AlwaysRun,
            CoreCommand::StopLogStream {
                stream_id: prev_sid,
            },
        ));
    }
    let is_pod = key.kind.kind == "Pod";
    if is_pod {
        let rec = gui.find_record(&key);
        let raw_opt = (gui.inspector.key.as_ref() == Some(&key))
            .then_some(gui.inspector.raw_json.as_ref())
            .flatten();
        gui.logs.available_containers = extract_pod_log_containers(rec, raw_opt);
    } else {
        gui.logs.available_containers.clear();
    }
    gui.logs.selected_container = if is_pod { container.clone() } else { None };
    let target = if is_pod {
        LogTarget::Pod {
            name: key.name.clone(),
            container: container.clone(),
        }
    } else {
        LogTarget::Workload {
            kind: key.kind.kind.clone(),
            name: key.name.clone(),
        }
    };
    gui.logs.active_stream_id = Some(stream_id.clone());
    gui.logs.target_label = if let Some(ref c) = container {
        format!("{ns}/{}/{c}", key.name)
    } else {
        format!("{ns}/{}", key.name)
    };
    gui.logs.last_stream_key = Some(key.clone());
    gui.logs.follow = true;
    gui.logs.previous = previous;
    gui.logs.reset_buffer();
    if gui.logs.presentation == LogsPresentationMode::Docked {
        gui.bottom_dock_open = true;
        gui.bottom_dock_tab = BottomDockTab::Logs;
    }
    gui.bump_revision();
    cmds.push((
        TaskSlot::LogStream(stream_id.clone()),
        SpawnPolicy::ReplacePrevious,
        CoreCommand::StartLogStream(Box::new(LogStreamSpec {
            stream_id,
            cluster_id: key.cluster_id,
            namespace: ns,
            target,
            follow: gui.logs.follow,
            previous,
            timestamps: gui.logs.timestamps,
            tail_lines: Some(gui.logs.tail_limit.clamp(50, 5_000) as i64),
            since_seconds: gui.logs.since_seconds,
            max_concurrent_streams: 20,
            include_init_containers: gui.logs.include_init_containers,
            watch_rollout: gui.logs.watch_rollout,
            additional_namespaces: gui.log_additional_namespaces.clone(),
            additional_cluster_ids: Vec::new(),
        })),
    ));
}

#[cfg(feature = "rune-ui")]
fn preferred_tcp_port_from_service(json: &serde_json::Value) -> u16 {
    let Some(ports) = json.pointer("/spec/ports").and_then(|v| v.as_array()) else {
        return 0;
    };
    let mut first_tcp: Option<u16> = None;
    for p in ports {
        let proto = p.get("protocol").and_then(|v| v.as_str()).unwrap_or("TCP");
        if !proto.eq_ignore_ascii_case("TCP") {
            continue;
        }
        let Some(port_u64) = p.get("port").and_then(|v| v.as_u64()) else {
            continue;
        };
        let Ok(port) = u16::try_from(port_u64) else {
            continue;
        };
        if port == 0 {
            continue;
        }
        if first_tcp.is_none() {
            first_tcp = Some(port);
        }
        let name = p
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "http" | "http-web" | "web" | "app" | "api" | "https" | "ui"
        ) || matches!(port, 80 | 443 | 3000 | 8000 | 8080 | 8443)
        {
            return port;
        }
    }
    first_tcp.unwrap_or(0)
}

#[cfg(feature = "rune-ui")]
fn preferred_tcp_port_from_pod(json: &serde_json::Value) -> u16 {
    let Some(containers) = json.pointer("/spec/containers").and_then(|v| v.as_array()) else {
        return 0;
    };
    let mut first_tcp: Option<u16> = None;
    for c in containers {
        let Some(ports) = c.get("ports").and_then(|v| v.as_array()) else {
            continue;
        };
        for p in ports {
            let proto = p.get("protocol").and_then(|v| v.as_str()).unwrap_or("TCP");
            if !proto.eq_ignore_ascii_case("TCP") {
                continue;
            }
            let Some(port_u64) = p.get("containerPort").and_then(|v| v.as_u64()) else {
                continue;
            };
            let Ok(port) = u16::try_from(port_u64) else {
                continue;
            };
            if port == 0 {
                continue;
            }
            if first_tcp.is_none() {
                first_tcp = Some(port);
            }
            let name = p
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if matches!(
                name.as_str(),
                "http" | "http-web" | "web" | "app" | "api" | "https" | "ui"
            ) || matches!(port, 80 | 443 | 3000 | 8000 | 8080 | 8443)
            {
                return port;
            }
        }
    }
    first_tcp.unwrap_or(0)
}

#[cfg(feature = "rune-ui")]
fn resolve_port_forward_target(
    gui: &GuiState,
    key: &clustivo_types::ObjectKey,
) -> Result<(PortForwardTarget, u16), String> {
    let raw_for_key = (gui.inspector.key.as_ref() == Some(key))
        .then_some(gui.inspector.raw_json.as_ref())
        .flatten();
    let rec_json = gui.find_record(key).and_then(|r| r.summary_json.as_deref());

    match key.kind.kind.as_str() {
        "Service" => {
            let port = raw_for_key
                .map(preferred_tcp_port_from_service)
                .filter(|&p| p > 0)
                .or_else(|| {
                    rec_json
                        .map(preferred_tcp_port_from_service)
                        .filter(|&p| p > 0)
                })
                .unwrap_or(0);
            Ok((
                PortForwardTarget::Service {
                    name: key.name.clone(),
                    service_port: port,
                },
                port,
            ))
        }
        "Pod" => {
            if let Some(rec) = gui.find_record(key) {
                let phase = rec.status_phase.trim();
                if !phase.is_empty() && !phase.eq_ignore_ascii_case("Running") {
                    let ns = key.namespace.as_deref().unwrap_or("default");
                    return Err(format!(
                        "Pod `{ns}/{}` is in phase `{phase}` (must be Running to port-forward).",
                        key.name
                    ));
                }
            }
            let port = raw_for_key
                .map(preferred_tcp_port_from_pod)
                .filter(|&p| p > 0)
                .or_else(|| rec_json.map(preferred_tcp_port_from_pod).filter(|&p| p > 0))
                .unwrap_or(0);
            Ok((
                PortForwardTarget::Pod {
                    name: key.name.clone(),
                    remote_port: port,
                },
                port,
            ))
        }
        "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet" => {
            let ns = key.namespace.as_deref().unwrap_or("default");
            if let Some(cs) = gui.clusters.get(&key.cluster_id) {
                // 1. Prefer a matching Service (same name & namespace)
                if let Some(services) = cs.resources_by_kind.get("/v1/Service")
                    && let Some(svc) = services.iter().find(|s| {
                        s.key.name == key.name
                            && s.key.namespace.as_deref().unwrap_or("default") == ns
                    })
                {
                    let port = svc
                        .summary_json
                        .as_deref()
                        .map(preferred_tcp_port_from_service)
                        .unwrap_or(0);
                    return Ok((
                        PortForwardTarget::Service {
                            name: svc.key.name.clone(),
                            service_port: port,
                        },
                        port,
                    ));
                }
                // 2. Otherwise pick a Running+Ready owned Pod
                if let Some(pods) = cs.resources_by_kind.get("/v1/Pod") {
                    let prefix = format!("{}-", key.name);
                    let mut owned_pods: Vec<&clustivo_types::ResourceRecord> = pods
                        .iter()
                        .filter(|p| {
                            if p.key.namespace.as_deref().unwrap_or("default") != ns {
                                return false;
                            }
                            let owner = derive_workload_name_from_raw_json(
                                &p.key,
                                p.summary_json.as_deref(),
                            );
                            owner == key.name || p.key.name.starts_with(&prefix)
                        })
                        .collect();
                    owned_pods.sort_by_key(|p| {
                        let running = p.status_phase.eq_ignore_ascii_case("Running");
                        let ready = p.ready_ratio.is_some_and(|(r, d)| d > 0 && r >= d);
                        match (running, ready) {
                            (true, true) => 0u8,
                            (true, false) => 1u8,
                            _ => 2u8,
                        }
                    });
                    if let Some(pod) = owned_pods
                        .first()
                        .filter(|p| p.status_phase.eq_ignore_ascii_case("Running"))
                    {
                        let port = pod
                            .summary_json
                            .as_deref()
                            .map(preferred_tcp_port_from_pod)
                            .unwrap_or(0);
                        return Ok((
                            PortForwardTarget::Pod {
                                name: pod.key.name.clone(),
                                remote_port: port,
                            },
                            port,
                        ));
                    }
                }
            }
            Err(format!(
                "No cached Service or Running Pod found for {}/{}; enter a Pod/Service and port in Quick Create.",
                key.kind.kind, key.name
            ))
        }
        other => Err(format!(
            "Port-forward target `{other}/{}` is not a Pod or Service; pick a Pod or Service in Quick Create.",
            key.name
        )),
    }
}

#[cfg(feature = "rune-ui")]
fn enqueue_namespace_scope_refresh(
    gui: &mut GuiState,
    cmds: &mut Vec<(TaskSlot, SpawnPolicy, CoreCommand)>,
) {
    if let Some(cid) = gui.active_cluster.clone() {
        enqueue_view_refresh(gui, cmds);
        let connected = gui.connected_table_clusters();
        if gui.is_cluster_connected(&cid) {
            cmds.push((
                TaskSlot::MetricsPoll,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::PollMetrics {
                    cluster_id: cid,
                    namespace: gui.selected_single_namespace(),
                },
            ));
        }
        if gui.active_view != ActiveView::Workloads && !connected.is_empty() {
            let (namespace, namespaces) = gui.selected_watch_namespaces();
            cmds.push((
                TaskSlot::ActiveTableWatch(gui.active_kind.canonical_key()),
                SpawnPolicy::ReplacePrevious,
                CoreCommand::WatchResourceKind {
                    cluster_ids: connected,
                    kind: gui.active_kind.clone(),
                    namespace,
                    namespaces,
                },
            ));
        }
    }
}

#[cfg(feature = "rune-ui")]
fn enqueue_view_refresh(gui: &mut GuiState, cmds: &mut Vec<(TaskSlot, SpawnPolicy, CoreCommand)>) {
    // DR-38: Cluster-independent views hydrate cleanly even when no cluster is active yet.
    match gui.active_view {
        ActiveView::ErrorLogs => {
            cmds.push((
                TaskSlot::ErrorLogs,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ListAppErrorLogs {
                    filter: gui.current_error_log_filter(),
                },
            ));
            return;
        }
        ActiveView::Catalog => {
            // Same `(TaskSlot::CatalogMeta, ReplacePrevious)` so `dispatch_live` runs both in a
            // single sequential batch without clobbering (`CONC-03`).
            cmds.push((
                TaskSlot::CatalogMeta,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ListLocalDevClusters,
            ));
            cmds.push((
                TaskSlot::CatalogMeta,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ListAppProjects,
            ));
            return;
        }
        ActiveView::TeamSync => {
            cmds.push((
                TaskSlot::TeamSync,
                SpawnPolicy::IgnoreIfRunning,
                CoreCommand::ListTeamSyncSpaces,
            ));
            return;
        }
        ActiveView::AiPanel => {
            if gui.config.ai_config.enabled {
                cmds.push((
                    TaskSlot::AiSession,
                    SpawnPolicy::IgnoreIfRunning,
                    CoreCommand::ListAiAgents,
                ));
            }
            return;
        }
        ActiveView::Compare => {
            let targets = if gui.compare_spec.targets.len() >= 2 {
                gui.compare_spec.targets.clone()
            } else {
                gui.default_compare_targets()
            };
            if targets.len() >= 2 {
                let mut spec = gui.compare_spec.clone();
                spec.targets = targets;
                cmds.push((
                    TaskSlot::EnvironmentCompare,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::CompareEnvironments(spec),
                ));
            }
            return;
        }
        ActiveView::LocalClusters => {
            cmds.push((
                TaskSlot::LocalClusters,
                SpawnPolicy::IgnoreIfRunning,
                CoreCommand::ProbeLocalClusterProviders,
            ));
            if let Some(cid) = gui.active_cluster.clone()
                && gui.is_cluster_connected(&cid)
            {
                cmds.push((
                    TaskSlot::ClusterApi,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::InspectClusterApi {
                        cluster_id: cid,
                        namespace: gui.selected_single_namespace(),
                    },
                ));
            }
            return;
        }
        _ => {}
    }
    let Some(cid) = gui.active_cluster.clone() else {
        return;
    };
    // Never fire cluster-scoped refresh probes while a cluster is still Connecting or Disconnected;
    // `on_cluster_connected` re-triggers `enqueue_view_refresh` once `ConnectCluster` succeeds.
    if !gui.is_cluster_connected(&cid) {
        return;
    }
    let ns = gui.selected_single_namespace();
    let (watch_ns, watch_nss) = gui.selected_watch_namespaces();
    let connected_table_ids = {
        let ids = gui.connected_table_clusters();
        if ids.is_empty() {
            vec![cid.clone()]
        } else {
            ids
        }
    };
    match gui.active_view {
        ActiveView::Catalog
        | ActiveView::TeamSync
        | ActiveView::LocalClusters
        | ActiveView::AiPanel
        | ActiveView::ErrorLogs
        | ActiveView::Updates
        | ActiveView::Settings
        | ActiveView::TemplatesPreview => {}
        ActiveView::Fleet => {
            cmds.push((
                TaskSlot::CatalogMeta,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ListLocalDevClusters,
            ));
            cmds.push((
                TaskSlot::MetricsPoll,
                SpawnPolicy::IgnoreIfRunning,
                CoreCommand::ProbeControlPlane { cluster_id: cid },
            ));
        }
        ActiveView::Pulse => {
            // Same `(TaskSlot::MetricsPoll, IgnoreIfRunning)` so `dispatch_live` runs both in a
            // single sequential batch rather than dropping `PollMetrics` (`CONC-04`).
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
                    namespace: gui.selected_single_namespace(),
                },
            ));
        }
        ActiveView::Workloads => {
            cmds.push((
                TaskSlot::ActiveTableWatch(gui.active_kind.canonical_key()),
                SpawnPolicy::ReplacePrevious,
                CoreCommand::WatchResourceKind {
                    cluster_ids: connected_table_ids,
                    kind: gui.active_kind.clone(),
                    namespace: watch_ns,
                    namespaces: watch_nss,
                },
            ));
        }
        ActiveView::Topology => {
            let hidden_kinds = if gui.topology_kind_bridging {
                vec!["ReplicaSet".to_owned()]
            } else {
                Vec::new()
            };
            cmds.push((
                TaskSlot::TopologyBuild,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::BuildTopology {
                    cluster_id: cid,
                    namespace: ns,
                    layout: gui.topology_layout,
                    hidden_kinds,
                    ego_center: gui.topology_ego_center.clone(),
                    ego_hops: gui.topology_ego_hops,
                },
            ));
        }
        ActiveView::NodeTopology => {
            cmds.push((
                TaskSlot::NodeTopologyBuild,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::BuildNodeTopology {
                    cluster_id: cid.clone(),
                },
            ));
            cmds.push((
                TaskSlot::ResourceWatch(cid, ResourceKindRef::node().canonical_key()),
                SpawnPolicy::ReplacePrevious,
                CoreCommand::WatchResourceKind {
                    cluster_ids: connected_table_ids,
                    kind: ResourceKindRef::node(),
                    namespace: None,
                    namespaces: Vec::new(),
                },
            ));
        }
        ActiveView::Heatmap => {
            cmds.push((
                TaskSlot::ResourceWatch(cid, ResourceKindRef::pod().canonical_key()),
                SpawnPolicy::ReplacePrevious,
                CoreCommand::WatchResourceKind {
                    cluster_ids: connected_table_ids,
                    kind: ResourceKindRef::pod(),
                    namespace: watch_ns,
                    namespaces: watch_nss,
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
        ActiveView::PromQl => {
            cmds.push((
                TaskSlot::PromQl,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ListPrometheusAlerts { cluster_id: cid },
            ));
        }
        ActiveView::Sanitizer => {
            cmds.push((
                TaskSlot::SanitizerScan,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::RunSanitizer { cluster_id: cid },
            ));
        }
        ActiveView::Upgrade => {
            cmds.push((
                TaskSlot::UpgradeScan,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::RunUpgradeReadinessScan {
                    cluster_id: cid,
                    target_version: gui.upgrade_target_version.clone(),
                },
            ));
        }
        ActiveView::Security => {
            cmds.push((
                TaskSlot::SecurityScan,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ListSecurityReports {
                    cluster_id: cid.clone(),
                    namespace: ns.clone(),
                },
            ));
            cmds.push((
                TaskSlot::TlsInspect,
                SpawnPolicy::IgnoreIfRunning,
                CoreCommand::InspectTlsCerts {
                    cluster_id: cid,
                    namespace: ns,
                },
            ));
        }
        ActiveView::Capacity => {
            gui.pending_capacity_clusters = Some(connected_table_ids.clone());
            cmds.push((
                TaskSlot::CapacityBuild,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ComputeCapacityMatrix {
                    cluster_ids: connected_table_ids,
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
                TaskSlot::TimelineBuild,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::BuildChangeTimeline {
                    cluster_id: cid.clone(),
                    namespace: ns.clone(),
                    since_epoch_ms: None,
                },
            ));
            cmds.push((
                TaskSlot::ResourceWatch(cid, "/v1/Event".to_owned()),
                SpawnPolicy::ReplacePrevious,
                CoreCommand::WatchResourceKind {
                    cluster_ids: connected_table_ids,
                    kind: ResourceKindRef {
                        group: String::new(),
                        version: "v1".to_owned(),
                        kind: "Event".to_owned(),
                        plural: "events".to_owned(),
                        namespaced: true,
                        short_names: vec!["ev".to_owned()],
                        category: clustivo_types::ResourceCategory::Cluster,
                    },
                    namespace: watch_ns,
                    namespaces: watch_nss,
                },
            ));
        }
        ActiveView::Orphans => {
            cmds.push((
                TaskSlot::OrphanSweep,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ScanOrphanedResources {
                    cluster_id: cid,
                    namespace: ns,
                    include_kinds: Vec::new(),
                },
            ));
        }
        ActiveView::PolicyReports => {
            cmds.push((
                TaskSlot::PolicyReports,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::InspectPolicyReports {
                    cluster_id: cid,
                    namespace: ns,
                },
            ));
        }
        ActiveView::AttackPaths => {
            cmds.push((
                TaskSlot::AttackPaths,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::AnalyzeAttackPaths {
                    cluster_id: cid,
                    namespace: ns,
                },
            ));
        }
        ActiveView::PvcDisk => {
            gui.pending_pvc_disk_cluster = Some(cid.clone());
            cmds.push((
                TaskSlot::PvcDiskUsage,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ComputePvcDiskUsage {
                    cluster_id: cid,
                    namespace: ns,
                },
            ));
        }
        ActiveView::Pipelines => {
            cmds.push((
                TaskSlot::PipelinesInspect,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::InspectPipelines {
                    cluster_id: cid,
                    namespace: ns,
                },
            ));
        }
        ActiveView::RuntimeSecurity => {
            cmds.push((
                TaskSlot::RuntimeSecurityInspect,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::InspectRuntimeSecurity {
                    cluster_id: cid,
                    namespace: ns,
                },
            ));
        }
        ActiveView::Traces => {
            cmds.push((
                TaskSlot::OtlpTraces,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::GetOtlpTracesReport,
            ));
        }
        ActiveView::DnsProbe => {
            cmds.push((
                TaskSlot::DnsProbe,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::RunDnsProbeStatic {
                    cluster_id: cid,
                    namespace: ns,
                },
            ));
        }
        ActiveView::AuthHealth => {
            cmds.push((
                TaskSlot::AuthHealth,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::InspectAuthHealth {
                    kubeconfig_paths: gui.config.kubeconfig_paths.clone(),
                },
            ));
        }
        ActiveView::Compare => {}
        ActiveView::Rca => {
            let needs_run = gui.rca_dossier.as_ref().is_none_or(|d| d.cluster_id != cid);
            if needs_run {
                cmds.push((
                    TaskSlot::RcaPlaybook,
                    SpawnPolicy::ReplacePrevious,
                    CoreCommand::RunRcaPlaybook(clustivo_types::RcaPlaybookRequest {
                        cluster_id: cid,
                        playbook: gui.rca_selected_playbook,
                        target: gui.rca_target.clone(),
                        namespace: ns,
                        alert_name: gui.rca_alert_name.clone(),
                        incident_id: None,
                        max_log_lines: 50,
                    }),
                ));
            }
        }
        ActiveView::Kueue => {
            cmds.push((
                TaskSlot::KueueInspect,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::InspectKueueAndJobSet {
                    cluster_id: cid,
                    namespace: ns,
                },
            ));
        }
        ActiveView::Federation => {
            cmds.push((
                TaskSlot::FederationInspect,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::InspectFederation {
                    cluster_id: cid,
                    namespace: ns,
                },
            ));
        }
        ActiveView::AutoScaling => {
            cmds.push((
                TaskSlot::AutoScalingInspect,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::InspectAutoScaling {
                    cluster_id: cid,
                    namespace: ns,
                },
            ));
        }
        ActiveView::DeviceResources => {
            cmds.push((
                TaskSlot::DeviceResourcesInspect,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::InspectDeviceResources {
                    cluster_id: cid,
                    namespace: ns,
                },
            ));
        }
        ActiveView::ArgoCd => {
            cmds.push((
                TaskSlot::ArgoCdInspect,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::InspectArgoCd {
                    cluster_id: cid,
                    namespace: ns,
                },
            ));
        }
        ActiveView::FluxCd => {
            cmds.push((
                TaskSlot::FluxCdInspect,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::InspectFluxCd {
                    cluster_id: cid,
                    namespace: ns,
                },
            ));
        }
        ActiveView::ExternalSecrets => {
            cmds.push((
                TaskSlot::ExternalSecretsInspect,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::InspectExternalSecrets {
                    cluster_id: cid,
                    namespace: ns,
                },
            ));
        }
        ActiveView::Cnpg => {
            cmds.push((
                TaskSlot::CnpgInspect,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::InspectCnpg {
                    cluster_id: cid,
                    namespace: ns,
                },
            ));
        }
        ActiveView::OpenEverest => {
            cmds.push((
                TaskSlot::OpenEverestInspect,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::InspectOpenEverest {
                    cluster_id: cid,
                    namespace: ns,
                },
            ));
        }
        ActiveView::Crossplane => {
            cmds.push((
                TaskSlot::CrossplaneInspect,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::InspectCrossplane {
                    cluster_id: cid,
                    namespace: ns,
                },
            ));
        }
        ActiveView::WhatIf => {
            let action = crate::views::what_if::action_from_ui_mode(
                gui.what_if_ui.action_mode,
                gui.what_if_ui.scale_replicas,
            );
            let yaml = (gui.what_if_ui.action_mode == crate::state::WhatIfActionMode::Apply)
                .then(|| gui.widgets.what_if_yaml_edit.text.clone());
            cmds.push((
                TaskSlot::WhatIfSimulate,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::RunWhatIfSimulation(Box::new(
                    clustivo_types::WhatIfSimulationRequest {
                        cluster_id: cid,
                        action,
                        yaml,
                        target_key: gui.what_if_ui.selected_target.clone(),
                        namespace: ns,
                    },
                )),
            ));
        }
        ActiveView::Images => {
            cmds.push((
                TaskSlot::ImageInventory,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::BuildImageInventory {
                    cluster_id: cid,
                    namespace: ns,
                },
            ));
        }
        ActiveView::Compliance => {
            let framework = gui
                .clusters
                .get(&cid)
                .map(|c| c.compliance_framework)
                .unwrap_or_default();
            cmds.push((
                TaskSlot::ComplianceScorecard,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::RunComplianceScorecard {
                    cluster_id: cid,
                    framework,
                    namespace: ns,
                },
            ));
        }
        ActiveView::GitOpsPr => {
            cmds.push((
                TaskSlot::OptimizationPlan,
                SpawnPolicy::ReplacePrevious,
                CoreCommand::BuildOptimizationPlan {
                    cluster_id: cid,
                    namespace: ns,
                },
            ));
        }
    }
}

/// Builds a [`TrafficInterceptSpec`] from the current modal widgets and target (`F-23.6`, `BUG-P5-18`).
#[cfg(feature = "rune-ui")]
fn build_traffic_intercept_spec(
    gui: &GuiState,
    target: clustivo_types::ObjectKey,
) -> TrafficInterceptSpec {
    let opt = |s: &str| {
        let t = s.trim();
        (!t.is_empty()).then(|| t.to_owned())
    };
    let local_command: Vec<String> = gui
        .widgets
        .intercept_local_command_edit
        .text
        .split_whitespace()
        .map(ToOwned::to_owned)
        .collect();
    let container = opt(&gui.widgets.intercept_container_edit.text)
        .or_else(|| opt(&gui.traffic_intercept_modal.container));
    let mut queue_split_filters = std::collections::BTreeMap::new();
    for part in gui.widgets.intercept_queue_split_edit.text.split(',') {
        if let Some((q, f)) = part.trim().split_once('=') {
            let qk = q.trim();
            let fv = f.trim();
            if !qk.is_empty() && !fv.is_empty() {
                queue_split_filters.insert(qk.to_owned(), fv.to_owned());
            }
        }
    }
    let exclude_env_vars: Vec<String> = gui
        .widgets
        .intercept_exclude_env_edit
        .text
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    TrafficInterceptSpec {
        tool: gui.traffic_intercept_modal.tool,
        mode: gui.traffic_intercept_modal.mode,
        target,
        container,
        local_port: gui
            .widgets
            .intercept_local_port_edit
            .text
            .trim()
            .parse()
            .ok(),
        remote_port: gui
            .widgets
            .intercept_remote_port_edit
            .text
            .trim()
            .parse()
            .ok(),
        http_header_filter: opt(&gui.widgets.intercept_header_edit.text),
        http_path_filter: opt(&gui.widgets.intercept_path_edit.text),
        queue_split_filters,
        exclude_env_vars,
        local_command,
        bpf_filter: opt(&gui.widgets.intercept_bpf_edit.text),
        pcap_output_filename: opt(&gui.widgets.intercept_pcap_edit.text),
        confirmation_name: opt(&gui.widgets.intercept_confirm_edit.text),
    }
}

/// Headless action dispatcher (runs local transitions without background Tokio tasks).
#[cfg(feature = "rune-ui")]
pub fn dispatch_headless(gui: &mut GuiState, tx: &mut Tx, action: GuiAction) {
    let _ = apply_action_local(gui, tx, action);
}

/// Groups commands sharing `(slot, policy)` when `policy != SpawnPolicy::AlwaysRun` into a
/// single sequential `spawn_commands` batch, even when interleaved with another slot, so a later
/// command on the same `ReplacePrevious` slot in the same action never cancels an earlier one
/// (e.g. `ConnectCluster`).
#[cfg(feature = "rune-ui")]
fn batch_commands_by_slot(
    cmds: Vec<(TaskSlot, SpawnPolicy, CoreCommand)>,
) -> Vec<(TaskSlot, SpawnPolicy, Vec<CoreCommand>)> {
    let mut batched: Vec<(TaskSlot, SpawnPolicy, Vec<CoreCommand>)> = Vec::new();
    for (slot, policy, cmd) in cmds {
        if policy != SpawnPolicy::AlwaysRun
            && let Some((_, _, existing)) = batched
                .iter_mut()
                .find(|(s, p, _)| *s == slot && *p == policy)
        {
            existing.push(cmd);
        } else {
            batched.push((slot, policy, vec![cmd]));
        }
    }
    batched
}

/// Live desktop action dispatcher (runs local transitions AND spawns CoreCommands).
#[cfg(feature = "rune-ui")]
pub fn dispatch_live(state: &mut RuneAppState, tx: &mut Tx, action: GuiAction) {
    let is_quit_all_stop_daemon = matches!(action, GuiAction::QuitAllAndStopDaemon);
    let is_toggle_tray = matches!(action, GuiAction::ToggleTrayOverlay);

    // Deduplicate and debounce live terminal resize (~40 ms) per session so window drags don't
    // flood `TIOCSWINSZ`/`SIGWINCH`, and tab switches never drop or skip resizes for another tab.
    if let GuiAction::ResizeTerminal { cols, rows } = action {
        let next_cols = cols.clamp(40, 320);
        let next_rows = rows.clamp(10, 120);
        let dims_changed =
            state.gui.terminal.cols != next_cols || state.gui.terminal.rows != next_rows;
        state.gui.terminal.cols = next_cols;
        state.gui.terminal.rows = next_rows;
        if let Some(session_id) = state.gui.terminal.active_session_id.clone()
            && !state.gui.terminal.is_session_closed(&session_id)
        {
            let already_sent =
                state.last_sent_terminal_dims.get(&session_id) == Some(&(next_cols, next_rows));
            let already_pending = state
                .pending_terminal_resizes
                .get(&session_id)
                .is_some_and(|&(c, r, _)| c == next_cols && r == next_rows);
            if !already_sent && !already_pending {
                state
                    .pending_terminal_resizes
                    .insert(session_id, (next_cols, next_rows, Instant::now()));
                tx.wake_after_key(WAKE_TERMINAL_RESIZE, TERMINAL_RESIZE_DEBOUNCE);
            }
        }
        if dims_changed {
            state.gui.bump_revision();
        }
        return;
    }

    // Track unconnected SelectCluster targets so full hydration + watches chain cleanly after
    // ConnectCluster completes (`CONC-09`, `GUI-08`).
    if let GuiAction::SelectCluster(ref cid) = action {
        let already_connected =
            state.gui.clusters.get(cid).is_some_and(|c| {
                matches!(c.entry.connection_state, ClusterConnectionState::Connected)
            });
        if !already_connected {
            state.pending_hydration_watches.insert(cid.clone());
        }
    }

    let mut pending_os_io: Vec<PendingOsIo> = Vec::new();
    let cmds = apply_action_local_inner(&mut state.gui, tx, action, Some(&mut pending_os_io));

    // F-19 / DR-06: Explicit "Quit All & Stop Daemon" cancels active tasks, shuts down the client
    // backend (marking explicit shutdown), and runs a single bounded daemon teardown before exit.
    if is_quit_all_stop_daemon {
        state.shutdown_blocking_inner(true);
        tx.quit();
        return;
    }

    if is_toggle_tray && let Some(ov) = &state.tray_overlay {
        if state.gui.tray_overlay_visible {
            ov.show();
        } else {
            ov.hide();
        }
    }

    // Offload OS clipboard, browser, preset import, desktop notifications, and atomic file export off the Rune UI thread (`CONC-07`, `GUI-18`).
    for io_item in pending_os_io {
        state.tasks.spawn_os_io(io_item);
    }
    state.tasks.drain_pending_gui_os_io(&mut state.gui);

    // Group consecutive commands sharing `(slot, policy)` when `policy != AlwaysRun` into a
    // single sequential `spawn_commands` batch (`CONC-03`, `CONC-04`), route terminal keystrokes
    // via strict per-session FIFO queues (`CONC-03`), and cancel closing stream/tab/cluster slots
    // immediately (`CONC-22`, `GUI-08`).
    let mut pending_batch: Vec<(TaskSlot, SpawnPolicy, CoreCommand)> = Vec::new();
    for (slot, policy, cmd) in cmds {
        match &cmd {
            CoreCommand::ApplyStagedUpdate => {
                // DR-06: Cancel all active GUI tasks first so no background watch/stream can
                // auto-respawn the daemon while backend `ApplyStagedUpdate` performs async
                // daemon teardown and launches the update trampoline.
                state.tasks.cancel_all();
                state.pending_hydration_watches.clear();
                state.pending_table_watches.clear();
            }
            CoreCommand::StopRuntimeSecurityStream { .. } => {
                state.tasks.cancel_slot(&TaskSlot::RuntimeSecurityStream);
            }
            CoreCommand::StopHubbleFlowStream { .. } => {
                state.tasks.cancel_slot(&TaskSlot::HubbleFlows);
            }
            CoreCommand::TerminalInput { session_id, data } => {
                state
                    .tasks
                    .send_terminal_input(session_id.clone(), data.clone());
                continue;
            }
            CoreCommand::ConnectCluster { cluster_id } => {
                // Ensure `:ctx` and `ConnectCluster` also chain post-connect watches (`GUI-08`).
                state.pending_hydration_watches.insert(cluster_id.clone());
            }
            CoreCommand::DisconnectCluster { cluster_id } => {
                state.pending_hydration_watches.remove(cluster_id);
                state.pending_table_watches.remove(cluster_id);
                let cancel_active_tables = state.gui.active_table_clusters().contains(cluster_id);
                let cancel_metrics = state.gui.active_cluster.as_ref() == Some(cluster_id);
                state
                    .tasks
                    .cancel_cluster_slots(cluster_id, cancel_active_tables, cancel_metrics);
            }
            CoreCommand::OpenTerminal { session_id, .. } => {
                state.pending_terminal_resizes.remove(session_id);
                state.last_sent_terminal_dims.remove(session_id);
            }
            CoreCommand::CloseTerminal { session_id } => {
                state.pending_terminal_resizes.remove(session_id);
                state.last_sent_terminal_dims.remove(session_id);
                state
                    .tasks
                    .cancel_slot(&TaskSlot::Terminal(session_id.clone()));
            }
            CoreCommand::StopLogStream { stream_id } => {
                state
                    .tasks
                    .cancel_slot(&TaskSlot::LogStream(stream_id.clone()));
            }
            CoreCommand::UnwatchResourceKind { cluster_id, kind } => {
                let kind_key = kind.canonical_key();
                state.tasks.cancel_slot(&TaskSlot::ResourceWatch(
                    cluster_id.clone(),
                    kind_key.clone(),
                ));
                if state.gui.active_kind.canonical_key() != kind_key {
                    state
                        .tasks
                        .cancel_slot(&TaskSlot::ActiveTableWatch(kind_key));
                }
            }
            _ => {}
        }

        pending_batch.push((slot, policy, cmd));
    }

    for (slot, policy, group) in batch_commands_by_slot(pending_batch) {
        state.tasks.spawn_commands(slot, policy, group);
    }
    state.gui.active_task_count = state.tasks.active_count();
    state.sync_tray_overlay();
}

/// Encodes pasted text with DEC bracketed-paste markers when `bracketed_paste` is active,
/// stripping embedded `ESC[200~` / `ESC[201~` markers **iteratively** so nested payloads like
/// `\x1b[20\x1b[201~1~` cannot break out of bracketed paste mode.
#[cfg(feature = "rune-ui")]
#[must_use]
pub fn encode_bracketed_paste_tty(text: &str, bracketed_paste: bool) -> Vec<u8> {
    if !bracketed_paste {
        return text.as_bytes().to_vec();
    }
    let mut sanitized = text.to_owned();
    while sanitized.contains("\x1b[201~") || sanitized.contains("\x1b[200~") {
        sanitized = sanitized.replace("\x1b[201~", "").replace("\x1b[200~", "");
    }
    let mut out = Vec::with_capacity(sanitized.len() + 12);
    out.extend_from_slice(b"\x1b[200~");
    out.extend_from_slice(sanitized.as_bytes());
    out.extend_from_slice(b"\x1b[201~");
    out
}

#[cfg(feature = "rune-ui")]
fn xterm_mod_param(mods: rune::Mods) -> u8 {
    let mut p = 1u8;
    if mods.shift {
        p += 1;
    }
    if mods.alt {
        p += 2;
    }
    if mods.ctrl {
        p += 4;
    }
    p
}

#[cfg(feature = "rune-ui")]
fn encode_cursor_tty(final_ch: char, mod_param: u8, app_cursor: bool) -> Vec<u8> {
    if mod_param > 1 {
        format!("\x1b[1;{mod_param}{final_ch}").into_bytes()
    } else if app_cursor {
        format!("\x1bO{final_ch}").into_bytes()
    } else {
        format!("\x1b[{final_ch}").into_bytes()
    }
}

#[cfg(feature = "rune-ui")]
fn encode_tilde_tty(code: u8, mod_param: u8) -> Vec<u8> {
    if mod_param > 1 {
        format!("\x1b[{code};{mod_param}~").into_bytes()
    } else {
        format!("\x1b[{code}~").into_bytes()
    }
}

/// Encodes a [`KeyEvent`] into VT100/xterm raw TTY bytes honoring `VtGridSnapshot.{bracketed_paste, app_cursor}`
/// (`DECCKM`, `Shift+Tab`, `Alt+char`, `Alt+Enter`, `Alt/Ctrl+Backspace`, modified arrows,
/// `Insert`, `F1..F12`, and raw IME commits without spurious bracketed-paste wrapping).
#[cfg(feature = "rune-ui")]
#[must_use]
pub fn encode_key_event_to_tty_with_modes(
    ev: &KeyEvent,
    _bracketed_paste: bool,
    app_cursor: bool,
) -> Option<Vec<u8>> {
    let mod_param = xterm_mod_param(ev.mods);
    match &ev.key {
        Key::Enter if ev.mods.alt => Some(b"\x1b\r".to_vec()),
        Key::Enter => Some(vec![b'\r']),
        Key::Backspace if ev.mods.alt => Some(b"\x1b\x7f".to_vec()),
        Key::Backspace if ev.mods.ctrl => Some(vec![0x08]),
        Key::Backspace => Some(vec![0x7f]),
        Key::Tab if ev.mods.shift => Some(b"\x1b[Z".to_vec()),
        Key::Tab => Some(vec![b'\t']),
        Key::Escape => Some(vec![0x1b]),
        Key::Up => Some(encode_cursor_tty('A', mod_param, app_cursor)),
        Key::Down => Some(encode_cursor_tty('B', mod_param, app_cursor)),
        Key::Right => Some(encode_cursor_tty('C', mod_param, app_cursor)),
        Key::Left => Some(encode_cursor_tty('D', mod_param, app_cursor)),
        Key::Home => Some(encode_cursor_tty('H', mod_param, app_cursor)),
        Key::End => Some(encode_cursor_tty('F', mod_param, app_cursor)),
        Key::Insert => Some(encode_tilde_tty(2, mod_param)),
        Key::Delete => Some(encode_tilde_tty(3, mod_param)),
        Key::PageUp => Some(encode_tilde_tty(5, mod_param)),
        Key::PageDown => Some(encode_tilde_tty(6, mod_param)),
        Key::Function(n) => {
            let bytes = match *n {
                1..=4 => {
                    let final_ch = match *n {
                        1 => 'P',
                        2 => 'Q',
                        3 => 'R',
                        _ => 'S',
                    };
                    encode_cursor_tty(final_ch, mod_param, true)
                }
                5 => encode_tilde_tty(15, mod_param),
                6 => encode_tilde_tty(17, mod_param),
                7 => encode_tilde_tty(18, mod_param),
                8 => encode_tilde_tty(19, mod_param),
                9 => encode_tilde_tty(20, mod_param),
                10 => encode_tilde_tty(21, mod_param),
                11 => encode_tilde_tty(23, mod_param),
                12 => encode_tilde_tty(24, mod_param),
                _ => return None,
            };
            Some(bytes)
        }
        Key::Command(ch) if ev.mods.ctrl && ch.is_ascii_alphabetic() => {
            let ctrl_byte = (ch.to_ascii_lowercase() as u8) - b'a' + 1;
            Some(vec![ctrl_byte])
        }
        Key::Command(ch) if ev.mods.alt && !ev.mods.ctrl && !ev.mods.cmd => {
            let mut out = vec![0x1b];
            let mut buf = [0u8; 4];
            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            Some(out)
        }
        Key::Text(s) if ev.mods.ctrl && s.len() == 1 => {
            let b = s.as_bytes()[0].to_ascii_lowercase();
            if b.is_ascii_lowercase() {
                Some(vec![b - b'a' + 1])
            } else {
                Some(s.as_bytes().to_vec())
            }
        }
        Key::Text(s) if ev.mods.alt && !ev.mods.ctrl && !ev.mods.cmd && s.chars().count() == 1 => {
            let mut out = Vec::with_capacity(s.len() + 1);
            out.push(0x1b);
            out.extend_from_slice(s.as_bytes());
            Some(out)
        }
        // Multi-char `Key::Text` arrives from IME commits (Vietnamese/CJK/dead keys); send UTF-8
        // directly without wrapping in bracketed-paste markers (`ESC[200~`/`ESC[201~`).
        Key::Text(s) if !s.is_empty() && !ev.mods.cmd => Some(s.as_bytes().to_vec()),
        _ => None,
    }
}

/// Encodes a [`KeyEvent`] into VT100/xterm raw TTY bytes using default bracketed-paste mode (`F-08.1`).
#[cfg(feature = "rune-ui")]
#[must_use]
pub fn encode_key_event_to_tty(ev: &KeyEvent) -> Option<Vec<u8>> {
    encode_key_event_to_tty_with_modes(ev, true, false)
}

/// Typed allowlist of 25 custom keymap actions supported by `keymaps.toml` (`F-02.4`, `T4-09`).
#[cfg(feature = "rune-ui")]
pub fn dispatch_custom_keymap_action<S: GuiHost>(
    host: &mut S,
    tx: &mut Tx,
    action_name: &str,
) -> bool {
    match action_name.trim().to_ascii_lowercase().as_str() {
        "open_palette" => {
            host.dispatch_action(tx, GuiAction::OpenPalette(PaletteMode::CommandPalette))
        }
        "open_k9s_command" => {
            host.dispatch_action(tx, GuiAction::OpenPalette(PaletteMode::K9sCommand))
        }
        "open_local_shell" => host.dispatch_action(tx, GuiAction::OpenLocalShell),
        "open_global_search" => host.dispatch_action(tx, GuiAction::OpenGlobalSearch),
        "toggle_sidebar" => host.dispatch_action(tx, GuiAction::ToggleSidebar),
        "toggle_icon_rail" => host.dispatch_action(tx, GuiAction::ToggleSidebarIconRail),
        "toggle_dock" => host.dispatch_action(tx, GuiAction::ToggleBottomDock),
        "toggle_error_zoom" => host.dispatch_action(tx, GuiAction::ToggleErrorZoom),
        "toggle_read_only" => host.dispatch_action(tx, GuiAction::ToggleGlobalReadOnly),
        "toggle_split_pane" => host.dispatch_action(tx, GuiAction::ToggleSplitPane),
        "focus_filter" => tx.focus("property-filter-input", true),
        "clear_filter" => host.dispatch_action(tx, GuiAction::ClearFilter),
        "prev_namespace" => host.dispatch_action(tx, GuiAction::TogglePreviousNamespace),
        "prev_cluster" => {
            host.dispatch_action(tx, GuiAction::ExecuteK9sCommand(":ctx -".to_owned()))
        }
        "check_updates" => host.dispatch_action(tx, GuiAction::OpenUpdateModal),
        "open_updates" => {
            host.dispatch_action(tx, GuiAction::EnterGlobalScope(ActiveView::Updates))
        }
        "open_settings" => host.dispatch_action(tx, GuiAction::SetActiveView(ActiveView::Settings)),
        "open_error_logs" => {
            host.dispatch_action(tx, GuiAction::SetActiveView(ActiveView::ErrorLogs))
        }
        "open_pulse" => host.dispatch_action(tx, GuiAction::SetActiveView(ActiveView::Pulse)),
        "open_topology" => host.dispatch_action(tx, GuiAction::SetActiveView(ActiveView::Topology)),
        "open_sanitizer" => {
            host.dispatch_action(tx, GuiAction::SetActiveView(ActiveView::Sanitizer))
        }
        "open_helm" => host.dispatch_action(tx, GuiAction::SetActiveView(ActiveView::Helm)),
        "open_security" => host.dispatch_action(tx, GuiAction::SetActiveView(ActiveView::Security)),
        "new_manifest" => host.dispatch_action(tx, GuiAction::OpenNewManifestLauncher),
        "toggle_tray_overlay" => host.dispatch_action(tx, GuiAction::ToggleTrayOverlay),
        "edit_yaml" => {
            if let Some(key) = host.gui().selected_key.clone() {
                host.dispatch_action(
                    tx,
                    GuiAction::OpenInspector {
                        key,
                        tab: InspectorTab::Yaml,
                    },
                );
                host.dispatch_action(tx, GuiAction::ToggleYamlEditing(true));
            }
        }
        "view_yaml" => {
            if let Some(key) = host.gui().selected_key.clone() {
                host.dispatch_action(
                    tx,
                    GuiAction::OpenInspector {
                        key,
                        tab: InspectorTab::Yaml,
                    },
                );
            }
        }
        "view_logs" => {
            if let Some(key) = host.gui().selected_key.clone() {
                host.dispatch_action(
                    tx,
                    GuiAction::StartLogsForKey {
                        key,
                        previous: false,
                    },
                );
            }
        }
        "exec_shell" => {
            if let Some(key) = host.gui().selected_key.clone() {
                host.dispatch_action(tx, GuiAction::OpenTerminalForPod { key });
            }
        }
        "port_forward" => {
            if let Some(key) = host.gui().selected_key.clone() {
                host.dispatch_action(tx, GuiAction::StartPortForwardForKey(key));
            }
        }
        _ => return false,
    }
    true
}

/// Global keyboard shortcut handler wired to `App::on_key_capture`.
/// Strictly suppresses bare single-key bindings when `tx.text_focused()` or any modal is open,
/// preserves text Undo (`Ctrl+Z`) inside focused text editors, and supports raw VT100 TTY
/// forwarding (including `Esc` when no modal/popover is open) (`GUI-04`).
#[cfg(feature = "rune-ui")]
pub fn handle_key_capture<S: GuiHost>(host: &mut S, ev: &KeyEvent, tx: &mut Tx) -> bool {
    let terminal_tty_active = !tx.text_focused()
        && host.gui().bottom_dock_open
        && host.gui().bottom_dock_tab == BottomDockTab::Terminal
        && host.gui().terminal.raw_tty_mode
        && host.gui().terminal.active_session_id.is_some();

    if Chord::parse("escape").is_ok_and(|c| c.matches_tx(ev, tx)) {
        if host.gui().confirm_modal.is_some() {
            host.dispatch_action(tx, GuiAction::DismissConfirmModal);
            return true;
        }
        if host.gui().global_search.open {
            host.dispatch_action(tx, GuiAction::CloseGlobalSearch);
            return true;
        }
        if host.gui().impersonation_modal_open {
            host.dispatch_action(tx, GuiAction::CloseImpersonationModal);
            return true;
        }
        if host.gui().case_export_modal_open {
            host.dispatch_action(tx, GuiAction::CloseCaseExportModal);
            return true;
        }
        if host.gui().case_open_modal_open {
            host.dispatch_action(tx, GuiAction::CloseCaseOpenModal);
            return true;
        }
        if host.gui().break_glass_modal.open {
            host.dispatch_action(tx, GuiAction::CloseBreakGlassModal);
            return true;
        }
        if host.gui().pod_resize_modal.open {
            host.dispatch_action(tx, GuiAction::ClosePodResizeModal);
            return true;
        }
        if host.gui().traffic_intercept_modal.open {
            host.dispatch_action(tx, GuiAction::CloseTrafficInterceptModal);
            return true;
        }
        if host.gui().new_manifest_open {
            host.dispatch_action(tx, GuiAction::CloseNewManifestLauncher);
            return true;
        }
        if host.gui().inspector.dirty_yaml_guard.is_some() {
            host.dispatch_action(tx, GuiAction::CancelDirtyYamlGuard);
            return true;
        }
        if host.gui().logs.presentation == LogsPresentationMode::Modal {
            host.dispatch_action(
                tx,
                GuiAction::SetLogsPresentation(LogsPresentationMode::Docked),
            );
            return true;
        }
        if host.gui().inspector.open
            && host.gui().inspector.presentation == InspectorPresentationMode::WideModal
        {
            host.dispatch_action(
                tx,
                GuiAction::SetInspectorPresentation(InspectorPresentationMode::SideDrawer),
            );
            return true;
        }
        if host.gui().update_modal_open {
            host.dispatch_action(tx, GuiAction::CloseUpdateModal);
            return true;
        }
        if host.gui().app_error_detail_modal_open {
            host.dispatch_action(tx, GuiAction::CloseErrorLogDetailModal);
            return true;
        }
        if host.gui().palette_mode.is_some() {
            host.dispatch_action(tx, GuiAction::ClosePalette);
            return true;
        }
        if host.gui().argo_sync_dialog_open {
            host.dispatch_action(tx, GuiAction::CloseArgoSyncDialog);
            return true;
        }
        if host.gui().ns_picker_open {
            host.dispatch_action(tx, GuiAction::ToggleNamespacePicker);
            return true;
        }
        if host.gui().quick_prefs_open {
            host.dispatch_action(tx, GuiAction::CloseQuickPrefs);
            return true;
        }
        if host.gui().hotbar_menu_cluster.is_some() {
            host.dispatch_action(tx, GuiAction::ToggleHotbarMenu(None));
            return true;
        }
        if host.gui().sidebar_flyout_group.is_some() {
            host.dispatch_action(tx, GuiAction::SetSidebarFlyout(None));
            return true;
        }
        if host.gui().filter_suggest_open {
            host.dispatch_action(tx, GuiAction::ToggleFilterSuggest);
            return true;
        }
        if host.gui().shortcuts_help_open {
            host.dispatch_action(tx, GuiAction::ToggleShortcutsHelp);
            return true;
        }
        // Forward Esc directly to interactive TTY (vim/less/htop) when terminal is active
        // and no modal or popover is open (`GUI-04`).
        if terminal_tty_active {
            host.dispatch_action(tx, GuiAction::SendTerminalRawBytes(vec![0x1b]));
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

    // Raw TTY forwarding when embedded Terminal dock is active, no text input has focus,
    // and no modal/popover overlay is open (`F-08.1`, `GUI-04`, `T4-27`).
    if terminal_tty_active
        && !host.gui().has_any_modal_open()
        && host.gui().hotbar_menu_cluster.is_none()
        && host.gui().sidebar_flyout_group.is_none()
        && !Chord::parse("mod+k").is_ok_and(|c| c.matches_tx(ev, tx))
        && !Chord::parse("mod+p").is_ok_and(|c| c.matches_tx(ev, tx))
        && !Chord::parse("mod+j").is_ok_and(|c| c.matches_tx(ev, tx))
        && !Chord::parse("mod+b").is_ok_and(|c| c.matches_tx(ev, tx))
        && !Chord::parse("mod+shift+t").is_ok_and(|c| c.matches_tx(ev, tx))
        && !Chord::parse("mod+shift+f").is_ok_and(|c| c.matches_tx(ev, tx))
    {
        let (bp_mode, app_cursor) = host
            .gui()
            .terminal
            .snapshot
            .as_ref()
            .map(|s| (s.bracketed_paste, s.app_cursor))
            .unwrap_or((false, false));
        if let Some(bytes) = encode_key_event_to_tty_with_modes(ev, bp_mode, app_cursor) {
            host.dispatch_action(tx, GuiAction::SendTerminalRawBytes(bytes));
            return true;
        }
    }

    // Ctrl/Cmd+S: Quick-save inspected YAML to disk atomically (`F-06.10`)
    if Chord::parse("mod+s").is_ok_and(|c| c.matches_tx(ev, tx)) && host.gui().inspector.open {
        host.dispatch_action(tx, GuiAction::SaveYamlToFile);
        return true;
    }

    // Custom user keymaps persisted in keymaps.toml (`F-02.4`, `T4-09`: 24 typed shell/table actions)
    if !tx.text_focused() && !host.gui().has_any_modal_open() {
        let custom_action = host.gui().keymaps.iter().find_map(|binding| {
            Chord::parse(&binding.chord)
                .ok()
                .filter(|c| c.matches_tx(ev, tx))
                .map(|_| binding.action.clone())
        });
        if let Some(act) = custom_action
            && dispatch_custom_keymap_action(host, tx, &act)
        {
            return true;
        }
    }

    // Cmd/Ctrl+Shift+T: Open built-in cluster terminal (alacritty_terminal + active KUBECONFIG)
    if Chord::parse("mod+shift+t").is_ok_and(|c| c.matches_tx(ev, tx))
        && !tx.text_focused()
        && !host.gui().has_any_modal_open()
    {
        host.dispatch_action(tx, GuiAction::OpenLocalShell);
        return true;
    }

    // Cmd/Ctrl+Shift+F: Cross-Cluster Global Search (`:find`, `F-20.8`)
    if Chord::parse("mod+shift+f").is_ok_and(|c| c.matches_tx(ev, tx)) {
        if host.gui().global_search.open {
            host.dispatch_action(tx, GuiAction::CloseGlobalSearch);
        } else {
            host.dispatch_action(tx, GuiAction::OpenGlobalSearch);
        }
        return true;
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

    if Chord::parse("mod+j").is_ok_and(|c| c.matches_tx(ev, tx)) {
        host.dispatch_action(tx, GuiAction::ToggleBottomDock);
        return true;
    }

    if !tx.text_focused() {
        if Chord::parse("mod+shift+l").is_ok_and(|c| c.matches_tx(ev, tx)) {
            host.dispatch_action(tx, GuiAction::ToggleLogsModal);
            return true;
        }
        if Chord::parse("mod+shift+m").is_ok_and(|c| c.matches_tx(ev, tx)) {
            host.dispatch_action(tx, GuiAction::ToggleBottomDockMaximize);
            return true;
        }
        if Chord::parse("mod+shift+e").is_ok_and(|c| c.matches_tx(ev, tx))
            && host.gui().inspector.open
        {
            host.dispatch_action(tx, GuiAction::ToggleInspectorWideModal);
            return true;
        }
    }

    if Chord::parse("mod+f").is_ok_and(|c| c.matches_tx(ev, tx)) {
        if host.gui().active_view == ActiveView::ErrorLogs {
            tx.focus("error-logs-search-input", true);
        } else {
            tx.focus("property-filter-input", true);
        }
        return true;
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

    // Never hijack text-editing shortcuts (including Ctrl+Z Undo and Ctrl+B) or bare single-key
    // mnemonics while a text input has focus (`GUI-04`).
    if tx.text_focused() {
        return false;
    }

    // Guard Port-Forward benchmark (Ctrl+Shift+B, never colliding with Ctrl+B/Mod+B sidebar toggle)
    // and Error Zoom behind `!tx.text_focused()` (`GUI-04`, `BUG-UI-04`).
    if Chord::parse(PORT_FORWARD_BENCHMARK_CHORD).is_ok_and(|c| c.matches_tx(ev, tx))
        && !host.gui().has_any_modal_open()
        && host.gui().bottom_dock_open
        && host.gui().bottom_dock_tab == BottomDockTab::PortForwards
        && let Some(pf_id) = host.gui().port_forwards.keys().next().cloned()
    {
        host.dispatch_action(tx, GuiAction::RunPortForwardBenchmark(pf_id));
        return true;
    }

    if Chord::parse("mod+b").is_ok_and(|c| c.matches_tx(ev, tx))
        || rune_kit::shell::is_sidebar_toggle(ev)
    {
        host.dispatch_action(tx, GuiAction::ToggleSidebar);
        return true;
    }

    if !host.gui().has_any_modal_open()
        && (Chord::parse("ctrl+shift+z").is_ok_and(|c| c.matches_tx(ev, tx))
            || Chord::parse("alt+z").is_ok_and(|c| c.matches_tx(ev, tx))
            || Chord::parse("ctrl+z").is_ok_and(|c| c.matches_tx(ev, tx)))
    {
        host.dispatch_action(tx, GuiAction::ToggleErrorZoom);
        return true;
    }

    // Block all table/vim/global shortcuts whenever any modal or picker overlay is open (`GUI-04`).
    if host.gui().has_any_modal_open() {
        return false;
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
            if host.gui().active_view == ActiveView::ErrorLogs {
                tx.focus("error-logs-search-input", true);
            } else {
                tx.focus("property-filter-input", true);
            }
            return true;
        }
        Some("?") => {
            host.dispatch_action(tx, GuiAction::ToggleShortcutsHelp);
            return true;
        }
        Some("j") => {
            if host.gui().active_view == ActiveView::ErrorLogs {
                host.gui_mut().move_error_log_selection(1);
            } else {
                host.dispatch_action(tx, GuiAction::MoveSelection(1));
            }
            return true;
        }
        Some("k") => {
            if host.gui().active_view == ActiveView::ErrorLogs {
                host.gui_mut().move_error_log_selection(-1);
            } else {
                host.dispatch_action(tx, GuiAction::MoveSelection(-1));
            }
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
        Some("e") => {
            // T4-09: Bare `e` opens Inspector YAML directly in edit mode.
            if let Some(key) = host.gui().selected_key.clone() {
                host.dispatch_action(
                    tx,
                    GuiAction::OpenInspector {
                        key,
                        tab: InspectorTab::Yaml,
                    },
                );
                host.dispatch_action(tx, GuiAction::ToggleYamlEditing(true));
                return true;
            }
        }
        Some("-") => {
            // T4-46: Bare `-` toggles previous namespace.
            host.dispatch_action(tx, GuiAction::TogglePreviousNamespace);
            return true;
        }
        Some("_") => {
            // T4-46: `_` (`Shift+-`) toggles previous cluster context.
            host.dispatch_action(tx, GuiAction::ExecuteK9sCommand(":ctx -".to_owned()));
            return true;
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

    if Chord::parse("enter").is_ok_and(|c| c.matches_tx(ev, tx)) {
        if host.gui().active_view == ActiveView::ErrorLogs {
            let target_id = host.gui().selected_app_error_id.or_else(|| {
                host.gui()
                    .filtered_app_error_logs()
                    .first()
                    .map(|entry| entry.id)
            });
            if let Some(id) = target_id {
                host.dispatch_action(tx, GuiAction::SelectErrorLog(id));
                return true;
            }
        } else if let Some(key) = host.gui().selected_key.clone() {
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

    // Force Delete rebound to Ctrl+Shift+D so it never collides with Command Palette Ctrl+K (`GUI-04`).
    if Chord::parse("ctrl+shift+d").is_ok_and(|c| c.matches_tx(ev, tx))
        && let Some(key) = host.gui().selected_key.clone()
    {
        host.dispatch_action(
            tx,
            GuiAction::RequestMutation(ConfirmActionKind::DeleteResource { key, force: true }),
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

    let _ = TableSortDir::Ascending;
    false
}

/// Evaluates the F-02.7 / F-17 close-request policy: minimizes to system tray when
/// `tray_enabled` is active unless `quitting_for_update` is armed for a trampoline handoff.
#[cfg(feature = "rune-ui")]
#[must_use]
pub fn evaluate_close_request(gui: &GuiState) -> CloseResponse {
    if gui.config.tray_enabled && !gui.quitting_for_update {
        CloseResponse::Defer
    } else {
        CloseResponse::Close
    }
}

/// Applies window visibility changes to background wake timers (`F-01.12`, `F-17.2`, `XPLAT-11`):
/// pauses all periodic wakes (including `WAKE_UPDATE_CHECK`) when hidden and re-arms them
/// using monotonic remaining delays when shown again.
#[cfg(feature = "rune-ui")]
pub fn apply_visibility_transition(
    visible_slot: &mut bool,
    gui: &GuiState,
    visible: bool,
    tx: &mut Tx,
) {
    *visible_slot = visible;
    if !visible {
        tx.cancel_wake(WAKE_AGE_TICK);
        tx.cancel_wake(WAKE_TOAST_PRUNE);
        tx.cancel_wake(WAKE_YAML_VALIDATE);
        tx.cancel_wake(WAKE_UPDATE_CHECK);
        tx.cancel_wake(WAKE_METRICS_POLL);
        tx.cancel_wake(WAKE_TERMINAL_RESIZE);
    } else {
        tx.wake_after_key(WAKE_AGE_TICK, Duration::from_secs(1));
        tx.wake_after_key(WAKE_METRICS_POLL, Duration::from_secs(2));
        if gui.inspector.yaml_validation_deferred {
            tx.wake_after_key(WAKE_YAML_VALIDATE, Duration::from_millis(100));
        }
        if gui.config.update_settings.auto_check && !update_check_env_disabled() {
            let interval = Duration::from_secs(gui.config.update_settings.check_interval_secs());
            let delay = compute_next_update_check_delay_for_interval(
                gui.last_periodic_update_check_instant,
                Instant::now(),
                interval,
            )
            .unwrap_or_else(|| Duration::from_secs(1));
            tx.wake_after_key(WAKE_UPDATE_CHECK, delay);
        }
    }
}

#[cfg(feature = "rune-ui")]
pub(crate) fn poll_app_state(state: &mut RuneAppState, _elapsed_secs: f64, tx: &mut Tx) -> bool {
    // Deterministic F-17 quit choreography when trampoline handoff is ready (`quitting_for_update`)
    if state.gui.quitting_for_update && state.gui.pending_update_relaunch.is_some() {
        state.gui.pending_update_relaunch = None;
        state.shutdown_blocking();
        tx.quit();
        // 1.5s failsafe exit watchdog so GPU/event-loop teardown never stalls the trampoline.
        drop(
            std::thread::Builder::new()
                .name("clustivo-update-exit-watchdog".to_owned())
                .spawn(|| {
                    let (_tx, rx) = std::sync::mpsc::channel::<()>();
                    let _timed_out = rx.recv_timeout(Duration::from_millis(1_500)).is_err();
                    std::process::exit(0);
                }),
        );
        return true;
    }

    // Drop pending stale terminal resize wakes while hidden so a later restore never fires old dims.
    if !state.visible {
        state.pending_terminal_resizes.clear();
        return false;
    }

    let now_ms = now_epoch_ms();
    let now_instant = Instant::now();
    let mut changed = false;

    // Periodic F-17 background update check timer (default 12h; honors check_interval_hours &
    // CLUSTIVO_NO_UPDATE_CHECK) using monotonic `Instant` (`CONC-20`).
    if state.gui.config.update_settings.auto_check && !update_check_env_disabled() {
        let interval = Duration::from_secs(state.gui.config.update_settings.check_interval_secs());
        if state.gui.last_periodic_update_check_instant.is_none() {
            state.gui.last_periodic_update_check_instant = Some(now_instant);
            if state.gui.last_periodic_update_check_ms == 0 {
                state.gui.last_periodic_update_check_ms = now_ms;
            }
        }
        match compute_next_update_check_delay_for_interval(
            state.gui.last_periodic_update_check_instant,
            now_instant,
            interval,
        ) {
            None => {
                state.gui.last_periodic_update_check_ms = now_ms;
                state.gui.last_periodic_update_check_instant = Some(now_instant);
                state.tasks.spawn_commands(
                    TaskSlot::Updater,
                    SpawnPolicy::IgnoreIfRunning,
                    vec![CoreCommand::CheckForUpdates { force: false }],
                );
                state.gui.active_task_count = state.tasks.active_count();
                changed = true;
                tx.wake_after_key(WAKE_UPDATE_CHECK, interval);
            }
            Some(remaining) => {
                tx.wake_after_key(WAKE_UPDATE_CHECK, remaining);
            }
        }
    }

    // Debounced validation for large (>50k-char) YAML drafts using monotonic `Instant` (`CONC-20`).
    if state.gui.inspector.yaml_validation_deferred {
        let elapsed = state
            .gui
            .inspector
            .yaml_last_edit_instant
            .map(|inst| now_instant.saturating_duration_since(inst))
            .unwrap_or_else(|| {
                Duration::from_millis(
                    now_ms
                        .saturating_sub(state.gui.inspector.yaml_last_edit_ms)
                        .max(0) as u64,
                )
            });
        if elapsed >= YAML_VALIDATE_DEBOUNCE {
            let yaml = state.gui.widgets.yaml_editor_edit.text.clone();
            state.gui.run_yaml_validation(&yaml, true, now_ms);
            state.gui.bump_revision();
            changed = true;
        } else {
            let remaining = YAML_VALIDATE_DEBOUNCE
                .saturating_sub(elapsed)
                .max(Duration::from_millis(50));
            tx.wake_after_key(WAKE_YAML_VALIDATE, remaining);
        }
    }

    if state.gui.prune_expired_break_glass(now_ms) {
        changed = true;
    }
    if !state.pending_terminal_resizes.is_empty() {
        let mut ready: Vec<(TerminalSessionId, u16, u16)> = Vec::new();
        let mut min_remaining: Option<Duration> = None;
        state
            .pending_terminal_resizes
            .retain(|sid, &mut (cols, rows, scheduled_at)| {
                let elapsed = now_instant.saturating_duration_since(scheduled_at);
                if elapsed >= TERMINAL_RESIZE_DEBOUNCE {
                    ready.push((sid.clone(), cols, rows));
                    false
                } else {
                    let rem = TERMINAL_RESIZE_DEBOUNCE
                        .saturating_sub(elapsed)
                        .max(Duration::from_millis(10));
                    min_remaining = Some(min_remaining.map_or(rem, |cur| cur.min(rem)));
                    true
                }
            });
        for (sid, cols, rows) in ready {
            if state.gui.terminal.is_session_closed(&sid) {
                continue;
            }
            state
                .last_sent_terminal_dims
                .insert(sid.clone(), (cols, rows));
            state.tasks.spawn_commands(
                TaskSlot::Mutation,
                SpawnPolicy::AlwaysRun,
                vec![CoreCommand::TerminalResize {
                    session_id: sid,
                    size: TerminalSize { cols, rows },
                }],
            );
            state.gui.active_task_count = state.tasks.active_count();
            changed = true;
        }
        if let Some(rem) = min_remaining {
            tx.wake_after_key(WAKE_TERMINAL_RESIZE, rem);
        }
    }
    if state.gui.drain_global_live_diagnostics() {
        changed = true;
    }
    if state.gui.prune_expired_toasts_monotonic(now_instant) {
        changed = true;
    }
    if !state.gui.toasts.is_empty() {
        tx.wake_after_key(WAKE_TOAST_PRUNE, Duration::from_millis(500));
    }
    // Periodic 20s Pod/Node CPU & Memory metrics poll for active & selected connected non-replay clusters.
    let mut poll_targets: Vec<(ClusterId, Option<String>)> = Vec::new();
    let mut seen_clusters: HashSet<ClusterId> = HashSet::new();
    if let Some(cid) = state.gui.active_cluster.clone()
        && state.gui.is_cluster_connected(&cid)
        && !GuiState::is_replay_cluster_id(&cid)
    {
        seen_clusters.insert(cid.clone());
        poll_targets.push((cid, state.gui.selected_single_namespace()));
    }
    for cid in &state.gui.selected_clusters {
        if seen_clusters.insert(cid.clone())
            && state.gui.is_cluster_connected(cid)
            && !GuiState::is_replay_cluster_id(cid)
        {
            poll_targets.push((cid.clone(), None));
        }
    }
    if !poll_targets.is_empty() {
        let due = state.last_metrics_poll_instant.is_none_or(|last| {
            now_instant.saturating_duration_since(last) >= METRICS_POLL_INTERVAL
        });
        if due {
            state.last_metrics_poll_instant = Some(now_instant);
            let cmds = poll_targets
                .into_iter()
                .map(|(cluster_id, namespace)| CoreCommand::PollMetrics {
                    cluster_id,
                    namespace,
                })
                .collect();
            state
                .tasks
                .spawn_commands(TaskSlot::MetricsPoll, SpawnPolicy::IgnoreIfRunning, cmds);
            state.gui.active_task_count = state.tasks.active_count();
            changed = true;
            tx.wake_after_key(WAKE_METRICS_POLL, METRICS_POLL_INTERVAL);
        } else if let Some(last) = state.last_metrics_poll_instant {
            let remaining = METRICS_POLL_INTERVAL
                .saturating_sub(now_instant.saturating_duration_since(last))
                .max(Duration::from_secs(1));
            tx.wake_after_key(WAKE_METRICS_POLL, remaining);
        }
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
///
/// Returns cleanly after `app.run()` finishes so all Rust destructors and `rt.shutdown_timeout()`
/// execute properly (`CONC-06`).
#[cfg(feature = "rune-ui")]
pub fn run_gui_with_handle(
    backend: Arc<dyn CoreBackend>,
    rt_handle: tokio::runtime::Handle,
    mut initial_gui: GuiState,
) {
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

    let mut app = App::new(spec)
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
            apply_visibility_transition(&mut s.visible, &s.gui, visible, tx);
        })
        .on_reopen(|s, _has_visible_windows, tx| {
            apply_visibility_transition(&mut s.visible, &s.gui, true, tx);
            true
        })
        .on_close_request(|s, tx| {
            let resp = evaluate_close_request(&s.gui);
            if resp == CloseResponse::Defer {
                tx.minimize();
                return resp;
            }
            s.tasks.cancel_all();
            resp
        })
        .on_quit(|s, _tx| {
            s.shutdown_blocking();
        });

    let tray_overlay = app.overlay(
        OverlaySpec::new(
            "clustivo-tray-quick-switcher",
            (300.0, 132.0),
            view_tray_quick_switcher,
        ),
        TrayQuickSwitcherState::default(),
    );

    let app_handle = app.handle();
    let ready_handle = app_handle.clone();
    let tray_app_handle = app_handle.clone();
    initial_gui.bump_revision();

    let app = app
        .init(move || {
            RuneAppState::new(
                initial_gui,
                backend,
                rt_handle,
                app_handle.clone(),
                Some(tray_overlay.clone()),
            )
        })
        .on_ready(move |_| {
            if let Ok(mut b) = tray_quick_switcher_bridge().lock() {
                b.app_handle = Some(tray_app_handle.clone());
            }
            ready_handle.update(|state, tx| {
                state.spawn_initial_hydration();
                if state.gui.config.update_settings.auto_check && !update_check_env_disabled() {
                    tx.wake_after_key(
                        WAKE_UPDATE_CHECK,
                        Duration::from_secs(state.gui.config.update_settings.check_interval_secs()),
                    );
                }
                tx.wake_after_key(WAKE_METRICS_POLL, METRICS_POLL_INTERVAL);
                tx.instant();
            });
        });

    app.run();
}

/// Launches deterministic headless preview mode (`--list-scenes`, `--scene`, `--snap`, `--tree`).
#[cfg(feature = "rune-ui")]
pub fn run_gui_headless_preview() {
    let mut spec = AppSpec::new(
        "Clustivo",
        (1280.0, 800.0),
        || crate::preview::build_mock_preview_state("workloads-inspector"),
        view_gui,
    );
    spec.min_size = Some((960.0, 620.0));
    spec.scenes = &[
        ("default", |s| {
            crate::preview::apply_scene_preset(s, "workloads")
        }),
        ("pulse", |s| crate::preview::apply_scene_preset(s, "pulse")),
        ("pulse-dark", |s| {
            crate::preview::apply_scene_preset(s, "pulse")
        }),
        ("workloads", |s| {
            crate::preview::apply_scene_preset(s, "workloads")
        }),
        ("workloads-inspector", |s| {
            crate::preview::apply_scene_preset(s, "workloads")
        }),
        ("inspector_diff", |s| {
            crate::preview::apply_scene_preset(s, "inspector_diff")
        }),
        ("palette", |s| {
            crate::preview::apply_scene_preset(s, "palette")
        }),
        ("command-palette", |s| {
            crate::preview::apply_scene_preset(s, "palette")
        }),
        ("topology", |s| {
            crate::preview::apply_scene_preset(s, "topology")
        }),
        ("node_topology", |s| {
            crate::preview::apply_scene_preset(s, "node_topology")
        }),
        ("xray", |s| crate::preview::apply_scene_preset(s, "xray")),
        ("helm_diff", |s| {
            crate::preview::apply_scene_preset(s, "helm_diff")
        }),
        ("sanitizer", |s| {
            crate::preview::apply_scene_preset(s, "sanitizer")
        }),
        ("capacity", |s| {
            crate::preview::apply_scene_preset(s, "capacity")
        }),
        ("reachability_rbac_timeline", |s| {
            crate::preview::apply_scene_preset(s, "reachability_rbac_timeline")
        }),
        ("rbac", |s| crate::preview::apply_scene_preset(s, "rbac")),
        ("timeline", |s| {
            crate::preview::apply_scene_preset(s, "timeline")
        }),
        ("logs_dock", |s| {
            crate::preview::apply_scene_preset(s, "logs_dock")
        }),
        ("terminal_dock", |s| {
            crate::preview::apply_scene_preset(s, "terminal_dock")
        }),
        ("port_forward_dock", |s| {
            crate::preview::apply_scene_preset(s, "port_forward_dock")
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
        ("error_logs", |s| {
            crate::preview::apply_scene_preset(s, "error_logs")
        }),
    ];

    App::new(spec)
        .app_id("dev.clustivo.app")
        .titlebar(Titlebar::new(38.0))
        .tab_visits_controls(true)
        .run();
}

/// Dedicated shortcut chord for `RunPortForwardBenchmark` (kept distinct from `mod+b` sidebar
/// toggle on Linux/Windows where `mod == ctrl`).
#[cfg(feature = "rune-ui")]
const PORT_FORWARD_BENCHMARK_CHORD: &str = "ctrl+shift+b";

#[cfg(all(test, feature = "rune-ui"))]
mod shortcut_collision_tests {
    #[test]
    fn port_forward_benchmark_chord_does_not_collide_with_sidebar_toggle() {
        let bench =
            rune::Chord::parse(super::PORT_FORWARD_BENCHMARK_CHORD).expect("valid benchmark chord");
        let sidebar_mod = rune::Chord::parse("mod+b").expect("valid mod+b chord");
        let ctrl_b = rune::Chord::parse("ctrl+b").expect("valid ctrl+b chord");
        assert_ne!(bench, sidebar_mod);
        assert_ne!(bench, ctrl_b);
        assert_eq!(super::PORT_FORWARD_BENCHMARK_CHORD, "ctrl+shift+b");
    }
}

#[cfg(all(test, feature = "rune-ui"))]
mod diag_bugfix_regression_tests {
    use super::*;
    use clustivo_types::{
        AiProviderKind, AppConfig, ClusterCatalogEntry, CoreEvent, PlatformProfile,
    };

    /// Serializes tests in this module that observe the process-global `global_breadcrumbs()` ring
    /// when executed concurrently inside a single `cargo test` binary.
    static BREADCRUMB_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn gui_with_clusters(entries: &[(&str, ClusterConnectionState)]) -> GuiState {
        let mut gui = GuiState::new(PlatformProfile::default(), AppConfig::default());
        let catalog: Vec<ClusterCatalogEntry> = entries
            .iter()
            .enumerate()
            .map(|(idx, (id, state))| ClusterCatalogEntry {
                cluster_id: ClusterId::from(*id),
                display_name: (*id).to_owned(),
                context_name: (*id).to_owned(),
                is_current_context: idx == 0,
                connection_state: state.clone(),
                ..ClusterCatalogEntry::default()
            })
            .collect();
        gui.apply_core_event(CoreEvent::CatalogUpdated(catalog));
        gui
    }

    #[test]
    fn ai_panel_disabled_skips_rpc_and_blocks_send_without_error_until_enabled() {
        let _guard = BREADCRUMB_TEST_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let mut gui = GuiState::new(PlatformProfile::default(), AppConfig::default());
        assert!(!gui.config.ai_config.enabled);
        let mut tx = rune::Tx::default();

        // 1. Navigating to AiPanel while disabled must fire zero backend RPCs.
        let nav_cmds = apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::EnterGlobalScope(ActiveView::AiPanel),
        );
        assert!(
            nav_cmds.is_empty(),
            "navigating to AiPanel while disabled must not fire ListAiAgents RPC: {nav_cmds:?}"
        );

        // 2. Submitting a prompt while disabled must NOT dispatch SendAiPrompt (no ERROR log).
        let send_cmds = apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::SendAiPrompt("why is my pod crashing?".to_owned()),
        );
        assert!(
            send_cmds.is_empty(),
            "SendAiPrompt while disabled must not dispatch CoreCommand::SendAiPrompt: {send_cmds:?}"
        );
        assert!(
            gui.ai_messages.is_empty(),
            "disabled AI panel must not append fake user messages"
        );
        assert!(
            gui.toasts
                .iter()
                .any(|t| t.source == "AI Agent" && t.message.contains("disabled")),
            "expected opt-in guidance toast"
        );

        // 3. Enabling AI via SaveAiSettings updates live config, persists SaveConfig, and triggers ListAiAgents.
        let enable_cmds = apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::SaveAiSettings {
                enabled: true,
                provider: AiProviderKind::AcpCli,
                endpoint: String::new(),
                model: String::new(),
                api_key: None,
            },
        );
        assert!(gui.config.ai_config.enabled);
        assert!(
            enable_cmds.iter().any(
                |(_, _, c)| matches!(c, CoreCommand::SaveConfig(cfg) if cfg.ai_config.enabled)
            ),
            "expected SaveConfig with ai_config.enabled=true"
        );
        assert!(
            enable_cmds
                .iter()
                .any(|(_, _, c)| matches!(c, CoreCommand::ListAiAgents)),
            "enabling AI should immediately discover agents"
        );

        // 4. Once enabled, SendAiPrompt dispatches normally.
        let live_send = apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::SendAiPrompt("check pods".to_owned()),
        );
        assert!(
            live_send
                .iter()
                .any(|(_, _, c)| matches!(c, CoreCommand::SendAiPrompt { .. })),
            "enabled AI panel must dispatch CoreCommand::SendAiPrompt"
        );
    }

    #[test]
    fn switching_between_unconnected_clusters_never_emits_unwatch() {
        let _guard = BREADCRUMB_TEST_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let mut gui = gui_with_clusters(&[
            ("fspa-uat-v2", ClusterConnectionState::Disconnected),
            (
                "getx-dev",
                ClusterConnectionState::Error("connect failed".to_owned()),
            ),
            ("arn-aws-eks", ClusterConnectionState::Connecting),
            ("cvx-dev-fke", ClusterConnectionState::Connected),
        ]);
        let mut tx = rune::Tx::default();

        // Active cluster is fspa-uat-v2 (Disconnected); switching to getx-dev must NOT emit UnwatchResourceKind.
        let cmds1 = apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::SelectCluster(ClusterId::from("getx-dev")),
        );
        assert!(
            !cmds1
                .iter()
                .any(|(_, _, c)| matches!(c, CoreCommand::UnwatchResourceKind { .. })),
            "must not emit UnwatchResourceKind for Disconnected cluster: {cmds1:?}"
        );

        // Switching away from getx-dev (Error) to arn-aws-eks must NOT emit UnwatchResourceKind.
        let cmds2 = apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::SelectCluster(ClusterId::from("arn-aws-eks")),
        );
        assert!(
            !cmds2
                .iter()
                .any(|(_, _, c)| matches!(c, CoreCommand::UnwatchResourceKind { .. })),
            "must not emit UnwatchResourceKind for Error cluster: {cmds2:?}"
        );

        // Switching away from arn-aws-eks (Connecting) to cvx-dev-fke (Connected) must NOT emit UnwatchResourceKind.
        let cmds3 = apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::SelectCluster(ClusterId::from("cvx-dev-fke")),
        );
        assert!(
            !cmds3
                .iter()
                .any(|(_, _, c)| matches!(c, CoreCommand::UnwatchResourceKind { .. })),
            "must not emit UnwatchResourceKind for Connecting cluster: {cmds3:?}"
        );

        // Switching away from cvx-dev-fke (Connected) SHOULD emit UnwatchResourceKind for cvx-dev-fke.
        let cmds4 = apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::SelectCluster(ClusterId::from("fspa-uat-v2")),
        );
        assert!(
            cmds4.iter().any(|(_, _, c)| matches!(
                c,
                CoreCommand::UnwatchResourceKind { cluster_id, .. } if cluster_id.0 == "cvx-dev-fke"
            )),
            "must still emit UnwatchResourceKind when leaving a Connected cluster"
        );
    }

    #[test]
    fn repeated_same_view_navigation_does_not_spam_duplicate_nav_breadcrumbs() {
        let _guard = BREADCRUMB_TEST_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        global_breadcrumbs().clear();
        let mut gui = GuiState::new(PlatformProfile::default(), AppConfig::default());
        let mut tx = rune::Tx::default();

        // Start from Catalog so navigating to Settings records one transition.
        let _ = apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::EnterGlobalScope(ActiveView::Catalog),
        );
        let _ = apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::EnterGlobalScope(ActiveView::Settings),
        );
        let _ = apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::EnterGlobalScope(ActiveView::Settings),
        );
        let _ = apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::SetActiveView(ActiveView::Settings),
        );
        let _ = apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::EnterGlobalScope(ActiveView::ErrorLogs),
        );
        let _ = apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::EnterGlobalScope(ActiveView::ErrorLogs),
        );

        let snap = global_breadcrumbs().snapshot();
        let nav_entries: Vec<&str> = snap
            .iter()
            .filter(|b| b.kind == DiagnosticBreadcrumbKind::Nav)
            .map(|b| b.summary.as_str())
            .filter(|s| matches!(*s, "global:Settings" | "view:Settings" | "global:ErrorLogs"))
            .collect();
        assert_eq!(
            nav_entries,
            vec!["global:Settings", "global:ErrorLogs"],
            "duplicate nav actions must not push extra breadcrumbs"
        );
    }

    #[test]
    fn ask_ai_terminal_and_context_hooks_route_safely_with_redaction() {
        let mut gui = GuiState::new(PlatformProfile::default(), AppConfig::default());
        let cid = ClusterId::from("dev-cluster");
        gui.active_cluster = Some(cid.clone());
        let mut tx = rune::Tx::default();

        // 1. OpenAiTerminal emits CoreCommand::OpenTerminal with TerminalTarget::AiAgentShell
        let term_cmds = apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::OpenAiTerminal {
                agent_id: Some("pi".to_owned()),
                initial_prompt: Some("Why is api-0 crashing?".to_owned()),
            },
        );
        assert!(gui.bottom_dock_open);
        assert_eq!(gui.bottom_dock_tab, BottomDockTab::Terminal);
        assert!(term_cmds.iter().any(|(_, _, c)| matches!(
            c,
            CoreCommand::OpenTerminal {
                target: TerminalTarget::AiAgentShell { agent_id, .. },
                ..
            } if agent_id == "pi"
        )));

        // 2. AskAiAboutTarget opens AiPanel with target key
        let pod_key = clustivo_types::ObjectKey {
            cluster_id: cid,
            kind: ResourceKindRef::pod(),
            namespace: Some("default".to_owned()),
            name: "api-0".to_owned(),
            uid: clustivo_types::ResourceUid::from("pod-1"),
        };
        let _ = apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::AskAiAboutTarget {
                key: pod_key.clone(),
                prompt_prefix: "Diagnose".to_owned(),
            },
        );
        assert_eq!(gui.active_view, ActiveView::AiPanel);
        assert_eq!(gui.inspector.key, Some(pod_key));
        assert!(gui.widgets.ai_prompt_edit.text.contains("api-0"));

        // 3. AskAiAboutErrorLog redacts secrets in error message before populating AI prompt
        gui.app_error_logs.push(clustivo_types::AppErrorLogEntry {
            id: 77,
            timestamp_epoch_ms: 1_700_000_000_000,
            severity: clustivo_types::AppErrorSeverity::Error,
            source: clustivo_types::AppErrorSource::K8s,
            target: "clustivo_k8s::pool".to_owned(),
            error_kind: None,
            error_code: None,
            os_errno: None,
            cluster_id: None,
            message: "connect failed with Bearer sk-ant-secret-999999".to_owned(),
            detail: None,
            callsite: None,
            thread_name: None,
            span_trace: Vec::new(),
            session_id: None,
            app_version: None,
            schema_version: None,
            origin: clustivo_types::AppErrorLogOrigin::Live,
            occurrence_count: 1,
            first_seen_epoch_ms: None,
            last_seen_epoch_ms: None,
        });
        let _ = apply_action_local(&mut gui, &mut tx, GuiAction::AskAiAboutErrorLog(77));
        assert_eq!(gui.active_view, ActiveView::AiPanel);
        assert!(
            !gui.widgets
                .ai_prompt_edit
                .text
                .contains("sk-ant-secret-999999")
        );
        assert!(gui.widgets.ai_prompt_edit.text.contains("[REDACTED]"));
    }

    #[test]
    fn batch_commands_by_slot_merges_interleaved_replace_previous_and_keeps_hydration_contiguous() {
        let cid = ClusterId::from("k0s-ops");
        let ns = None;
        let mut hydration_cmds = Vec::new();
        enqueue_cluster_hydration_cmds(&cid, &ns, true, &mut hydration_cmds);

        // `ConnectCluster` must be first, and all `TaskSlot::ClusterConnect(cid)` entries must
        // remain contiguous (never split by `TaskSlot::WorkspaceState` / `LoadFavorites`).
        let connect_slot = TaskSlot::ClusterConnect(cid.clone());
        assert!(matches!(
            hydration_cmds.first(),
            Some((slot, SpawnPolicy::ReplacePrevious, CoreCommand::ConnectCluster { cluster_id }))
                if *slot == connect_slot && *cluster_id == cid
        ));
        let mut left_connect_slot = false;
        for (slot, _, _) in &hydration_cmds {
            if *slot == connect_slot {
                assert!(
                    !left_connect_slot,
                    "TaskSlot::ClusterConnect must remain contiguous in enqueue_cluster_hydration_cmds"
                );
            } else {
                left_connect_slot = true;
            }
        }

        // Defense-in-depth: even if another slot is manually interleaved between two
        // `(ClusterConnect(cid), ReplacePrevious)` commands, `batch_commands_by_slot` must merge
        // them into one sequential batch so the second never cancels `ConnectCluster`.
        let interleaved = vec![
            (
                connect_slot.clone(),
                SpawnPolicy::ReplacePrevious,
                CoreCommand::ConnectCluster {
                    cluster_id: cid.clone(),
                },
            ),
            (
                TaskSlot::WorkspaceState,
                SpawnPolicy::IgnoreIfRunning,
                CoreCommand::LoadFavorites,
            ),
            (
                connect_slot.clone(),
                SpawnPolicy::ReplacePrevious,
                CoreCommand::InspectWebhooks {
                    cluster_id: cid.clone(),
                },
            ),
            (
                TaskSlot::Mutation,
                SpawnPolicy::AlwaysRun,
                CoreCommand::DeleteAppProject {
                    project_id: "a".to_owned(),
                },
            ),
            (
                TaskSlot::Mutation,
                SpawnPolicy::AlwaysRun,
                CoreCommand::DeleteAppProject {
                    project_id: "b".to_owned(),
                },
            ),
        ];
        let grouped = batch_commands_by_slot(interleaved);
        assert_eq!(grouped.len(), 4, "AlwaysRun stays separate; Connect merges");
        assert_eq!(grouped[0].0, connect_slot);
        assert_eq!(grouped[0].2.len(), 2);
        assert!(matches!(
            grouped[0].2[0],
            CoreCommand::ConnectCluster { .. }
        ));
        assert!(matches!(
            grouped[0].2[1],
            CoreCommand::InspectWebhooks { .. }
        ));
        assert_eq!(grouped[1].0, TaskSlot::WorkspaceState);
    }

    #[test]
    fn bracketed_paste_strips_nested_markers_and_ime_commits_stay_unwrapped() {
        // Nested bypass attempt: outer \x1b[20...\x1b[201~1~ reassembles into \x1b[201~ after 1 pass!
        let nested = "safe\x1b[20\x1b[201~1~injected";
        let encoded = encode_bracketed_paste_tty(nested, true);
        let encoded_str = String::from_utf8(encoded).expect("utf8");
        assert!(encoded_str.starts_with("\x1b[200~"));
        assert!(encoded_str.ends_with("\x1b[201~"));
        let inner = &encoded_str[6..encoded_str.len() - 6];
        assert!(
            !inner.contains("\x1b[201~") && !inner.contains("\x1b[200~"),
            "nested bracketed-paste markers must be stripped iteratively, got: {inner:?}"
        );
        assert_eq!(inner, "safeinjected");

        // Multi-char Vietnamese/IME commit via Key::Text must NOT be wrapped in bracketed paste.
        let ime_ev = KeyEvent::from(Key::Text("tiếng Việt".to_owned()));
        assert_eq!(
            encode_key_event_to_tty_with_modes(&ime_ev, true, false),
            Some("tiếng Việt".as_bytes().to_vec())
        );

        // Extended keys: F1..F12, Insert, Alt+Enter, Alt/Ctrl+Backspace, modified arrows.
        assert_eq!(
            encode_key_event_to_tty_with_modes(&KeyEvent::from(Key::Function(1)), false, false),
            Some(b"\x1bOP".to_vec())
        );
        assert_eq!(
            encode_key_event_to_tty_with_modes(&KeyEvent::from(Key::Function(5)), false, false),
            Some(b"\x1b[15~".to_vec())
        );
        assert_eq!(
            encode_key_event_to_tty_with_modes(&KeyEvent::from(Key::Function(12)), false, false),
            Some(b"\x1b[24~".to_vec())
        );
        assert_eq!(
            encode_key_event_to_tty_with_modes(&KeyEvent::from(Key::Insert), false, false),
            Some(b"\x1b[2~".to_vec())
        );
        let mut alt_enter = KeyEvent::from(Key::Enter);
        alt_enter.mods.alt = true;
        assert_eq!(
            encode_key_event_to_tty_with_modes(&alt_enter, false, false),
            Some(b"\x1b\r".to_vec())
        );
        let mut alt_bs = KeyEvent::from(Key::Backspace);
        alt_bs.mods.alt = true;
        assert_eq!(
            encode_key_event_to_tty_with_modes(&alt_bs, false, false),
            Some(b"\x1b\x7f".to_vec())
        );
        let mut ctrl_bs = KeyEvent::from(Key::Backspace);
        ctrl_bs.mods.ctrl = true;
        assert_eq!(
            encode_key_event_to_tty_with_modes(&ctrl_bs, false, false),
            Some(vec![0x08])
        );
        let mut ctrl_left = KeyEvent::from(Key::Left);
        ctrl_left.mods.ctrl = true;
        assert_eq!(
            encode_key_event_to_tty_with_modes(&ctrl_left, false, false),
            Some(b"\x1b[1;5D".to_vec())
        );
    }

    #[test]
    fn terminal_tabs_preserve_cluster_ns_and_closed_reason_and_send_cr_and_ff() {
        let mut gui = gui_with_clusters(&[
            ("cluster-a", ClusterConnectionState::Connected),
            ("cluster-b", ClusterConnectionState::Connected),
        ]);
        let mut tx = rune::Tx::default();
        gui.set_namespace_scope(clustivo_types::NamespaceScope::Named("payments".to_owned()));
        let _ = apply_action_local(&mut gui, &mut tx, GuiAction::OpenLocalShell);
        let sid_a = gui.terminal.active_session_id.clone().expect("session a");

        // SendTerminalCommand uses `\r`, ClearTerminalView sends `\x0c`.
        let send_cmds = apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::SendTerminalCommand("ls".to_owned()),
        );
        assert!(send_cmds.iter().any(|(_, _, c)| matches!(
            c,
            CoreCommand::TerminalInput { data, .. } if data == b"ls\r"
        )));
        let clear_cmds = apply_action_local(&mut gui, &mut tx, GuiAction::ClearTerminalView);
        assert!(clear_cmds.iter().any(|(_, _, c)| matches!(
            c,
            CoreCommand::TerminalInput { data, .. } if data == &[0x0c]
        )));

        // Open second shell in cluster-b/default and close background tab A.
        gui.select_cluster_local(ClusterId::from("cluster-b"));
        gui.set_namespace_scope(clustivo_types::NamespaceScope::Named("default".to_owned()));
        let _ = apply_action_local(&mut gui, &mut tx, GuiAction::OpenLocalShell);
        let sid_b = gui.terminal.active_session_id.clone().expect("session b");
        gui.apply_core_event(CoreEvent::TerminalClosed {
            session_id: sid_a.clone(),
            exit_reason: "exited (0)".to_owned(),
        });
        assert_eq!(gui.terminal.closed_reason, None);
        let _ = apply_action_local(&mut gui, &mut tx, GuiAction::SelectTerminalTab(sid_a));
        assert_eq!(gui.terminal.closed_reason.as_deref(), Some("exited (0)"));
        let meta_b = gui
            .terminal
            .sessions
            .iter()
            .find(|s| s.session_id == sid_b)
            .expect("tab b");
        assert_eq!(
            meta_b.cluster_id.as_ref().map(|c| c.0.as_str()),
            Some("cluster-b")
        );
        assert_eq!(meta_b.namespace.as_deref(), Some("default"));
    }

    #[test]
    fn raw_tty_does_not_swallow_mod_shift_t_and_yaml_diff_cache_invalidates() {
        struct RecordingHost {
            gui: GuiState,
            actions: Vec<GuiAction>,
        }
        impl GuiHost for RecordingHost {
            fn gui(&self) -> &GuiState {
                &self.gui
            }
            fn gui_mut(&mut self) -> &mut GuiState {
                &mut self.gui
            }
            fn dispatch_action(&mut self, _tx: &mut Tx, action: GuiAction) {
                self.actions.push(action);
            }
        }
        let mut gui = gui_with_clusters(&[("dev", ClusterConnectionState::Connected)]);
        gui.bottom_dock_open = true;
        gui.bottom_dock_tab = BottomDockTab::Terminal;
        gui.terminal.raw_tty_mode = true;
        gui.terminal.active_session_id = Some(TerminalSessionId::new("local:dev:1"));

        // Verify invalidate_yaml_diff_cache clears cached hash so set_yaml_diff_cached re-writes.
        gui.set_yaml_diff_cached("a.yaml", "x: 1", "x: 2");
        gui.widgets
            .yaml_diff
            .set_files(vec![rune_kit::diff::FileDiff::from_texts(
                "b.yaml", "y: 1", "y: 2",
            )]);
        gui.invalidate_yaml_diff_cache();
        gui.set_yaml_diff_cached("a.yaml", "x: 1", "x: 2");
        assert_eq!(gui.widgets.yaml_diff.files().len(), 1);
        assert_eq!(gui.widgets.yaml_diff.files()[0].path(), "a.yaml");

        let mut host = RecordingHost {
            gui,
            actions: Vec::new(),
        };
        let mut tx = rune::Tx::default();
        let mut ev = KeyEvent::from(Key::Command('t'));
        ev.mods.shift = true;
        ev.mods.cmd = cfg!(target_os = "macos");
        ev.mods.ctrl = !cfg!(target_os = "macos");
        assert!(handle_key_capture(&mut host, &ev, &mut tx));
        assert!(
            host.actions
                .iter()
                .any(|a| matches!(a, GuiAction::OpenLocalShell)),
            "mod+shift+t must open a new shell instead of being swallowed by raw TTY: {:?}",
            host.actions
        );
    }

    #[test]
    fn closed_terminal_stops_resize_and_input_and_event_ask_ai_embeds_full_details() {
        let mut gui = gui_with_clusters(&[("dev", ClusterConnectionState::Connected)]);
        let cid = ClusterId::from("dev");
        let mut tx = rune::Tx::default();

        // 1. Once a terminal tab is marked closed, ResizeTerminal / SendTerminalCommand /
        //    SendTerminalRawBytes / SendTerminalControl / ClearTerminalView emit no PTY commands.
        let sid = TerminalSessionId::new("ai:omp:dev:1");
        gui.terminal.register_tab(
            sid.clone(),
            "AI omp [RO] (dev)".to_owned(),
            "ai".to_owned(),
            Some(cid.clone()),
            None,
        );
        gui.terminal.active_session_id = Some(sid.clone());
        gui.apply_core_event(CoreEvent::TerminalClosed {
            session_id: sid.clone(),
            exit_reason: "exited (0)".to_owned(),
        });
        assert!(gui.terminal.is_session_closed(&sid));
        assert!(
            apply_action_local(
                &mut gui,
                &mut tx,
                GuiAction::ResizeTerminal {
                    cols: 140,
                    rows: 45
                },
            )
            .is_empty()
        );
        assert!(
            apply_action_local(
                &mut gui,
                &mut tx,
                GuiAction::SendTerminalCommand("hi".to_owned()),
            )
            .is_empty()
        );
        assert!(
            apply_action_local(
                &mut gui,
                &mut tx,
                GuiAction::SendTerminalRawBytes(b"abc".to_vec()),
            )
            .is_empty()
        );
        assert!(
            apply_action_local(&mut gui, &mut tx, GuiAction::SendTerminalControl(0x03)).is_empty()
        );
        assert!(apply_action_local(&mut gui, &mut tx, GuiAction::ClearTerminalView).is_empty());

        // 2. AskAiAboutTarget for a Kubernetes Event embeds full formatted Event details
        //    (and redacts Bearer tokens) directly into the AI prompt / CLI initial_prompt.
        let ev_key = clustivo_types::ObjectKey {
            cluster_id: cid.clone(),
            kind: ResourceKindRef::event(),
            namespace: Some("payments".to_owned()),
            name: "api-0.oom".to_owned(),
            uid: clustivo_types::ResourceUid::from("ev-1"),
        };
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("Type".to_owned(), "Warning".to_owned());
        extra.insert("Reason".to_owned(), "BackOff".to_owned());
        extra.insert("Object".to_owned(), "Pod/api-0".to_owned());
        extra.insert("Count".to_owned(), "7".to_owned());
        extra.insert("Source".to_owned(), "kubelet".to_owned());
        extra.insert(
            "Message".to_owned(),
            "Back-off restarting container Bearer sk-secret-123456".to_owned(),
        );
        let ev_rec = clustivo_types::ResourceRecord {
            key: ev_key.clone(),
            status_phase: "Warning".to_owned(),
            extra_columns: extra,
            ..Default::default()
        };
        gui.clusters
            .entry(cid)
            .or_default()
            .resources_by_kind
            .entry(ev_key.kind.canonical_key())
            .or_default()
            .push(ev_rec);

        gui.config.ai_config.prefer_terminal_tab = false;
        let _ = apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::AskAiAboutTarget {
                key: ev_key.clone(),
                prompt_prefix: "Explain this Event".to_owned(),
            },
        );
        assert!(gui.widgets.ai_prompt_edit.text.contains("BackOff"));
        assert!(gui.widgets.ai_prompt_edit.text.contains("Pod/api-0"));
        assert!(
            gui.widgets
                .ai_prompt_edit
                .text
                .contains("Back-off restarting container")
        );
        assert!(!gui.widgets.ai_prompt_edit.text.contains("sk-secret-123456"));

        gui.config.ai_config.prefer_terminal_tab = true;
        let cli_cmds = apply_action_local(&mut gui, &mut tx, GuiAction::AskAiAboutResource);
        assert!(cli_cmds.iter().any(|(_, _, c)| matches!(
            c,
            CoreCommand::OpenTerminal {
                target: TerminalTarget::AiAgentShell {
                    initial_prompt: Some(p),
                    ..
                },
                ..
            } if p.contains("BackOff") && p.contains("Pod/api-0") && !p.contains("sk-secret-123456")
        )));

        // 3. ToggleEventsStreamPaused freezes incoming Event batches and re-syncs on resume.
        let _ = apply_action_local(&mut gui, &mut tx, GuiAction::ToggleEventsStreamPaused);
        assert!(gui.events_stream_paused);
        let ev2_key = clustivo_types::ObjectKey {
            cluster_id: ClusterId::from("dev"),
            kind: ResourceKindRef::event(),
            namespace: Some("payments".to_owned()),
            name: "api-0.paused".to_owned(),
            uid: clustivo_types::ResourceUid::from("ev-2"),
        };
        let paused_changed = gui.apply_core_event(CoreEvent::ResourceBatch {
            cluster_id: ClusterId::from("dev"),
            kind: ResourceKindRef::event(),
            is_reset: false,
            upserts: vec![clustivo_types::ResourceRecord {
                key: ev2_key.clone(),
                ..Default::default()
            }],
            deletes: Vec::new(),
        });
        assert!(!paused_changed);
        assert!(gui.find_record(&ev2_key).is_none());
        let resume_cmds =
            apply_action_local(&mut gui, &mut tx, GuiAction::ToggleEventsStreamPaused);
        assert!(!gui.events_stream_paused);
        assert!(resume_cmds.iter().any(|(_, _, c)| matches!(
            c,
            CoreCommand::WatchResourceKind { kind, .. } if kind.kind == "Event"
        )));
    }

    #[test]
    fn updates_tab_placement_interval_clamp_and_one_shot_notification_work() {
        let updates_idx = ActiveView::ALL
            .iter()
            .position(|v| *v == ActiveView::Updates)
            .expect("Updates in ActiveView::ALL");
        let settings_idx = ActiveView::ALL
            .iter()
            .position(|v| *v == ActiveView::Settings)
            .expect("Settings in ActiveView::ALL");
        assert_eq!(
            updates_idx + 1,
            settings_idx,
            "ActiveView::Updates must sit immediately above ActiveView::Settings"
        );
        assert_eq!(ActiveView::Updates.scope(), ViewScope::Global);
        assert_eq!(ActiveView::Updates.as_slug(), "updates");
        assert_eq!(ActiveView::from_slug("about"), Some(ActiveView::Updates));
        assert_eq!(ActiveView::from_slug("update"), Some(ActiveView::Updates));

        let mut gui = GuiState::new(PlatformProfile::default(), AppConfig::default());
        assert_eq!(gui.config.update_settings.check_interval_hours, 12);
        let mut tx = rune::Tx::default();

        // Clamps interval into 1..=168 and persists SetUpdateSettings.
        let low = apply_action_local(&mut gui, &mut tx, GuiAction::SetUpdateCheckIntervalHours(0));
        assert_eq!(gui.config.update_settings.check_interval_hours, 1);
        assert!(low.iter().any(|(_, _, c)| matches!(
            c,
            CoreCommand::SetUpdateSettings { settings } if settings.check_interval_hours == 1
        )));
        let _ = apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::SetUpdateCheckIntervalHours(500),
        );
        assert_eq!(gui.config.update_settings.check_interval_hours, 168);

        // One-shot notify per non-skipped available version (toast + OS desktop notification).
        let release = clustivo_types::UpdateReleaseInfo {
            current_version: "0.3.2".to_owned(),
            latest_version: "0.4.0".to_owned(),
            update_available: true,
            channel: clustivo_types::UpdateChannel::Stable,
            release_url: "https://example.invalid/releases/v0.4.0".to_owned(),
            asset_name: None,
            asset_url: None,
            sha256_url: None,
            minisig_url: None,
            asset_size: None,
            notes_excerpt: None,
            checked_at_epoch_ms: None,
            next_check_at_epoch_ms: None,
            etag: None,
            from_cache: false,
            assets: Vec::new(),
        };
        gui.toasts.clear();
        gui.config.desktop_notifications.enabled = false;
        gui.apply_core_event(CoreEvent::UpdateStateChanged(Box::new(
            clustivo_types::UpdateState::Available(Box::new(release.clone())),
        )));
        assert!(gui.has_actionable_update());
        assert_eq!(gui.toasts.len(), 1);
        assert!(
            gui.pending_desktop_notification.is_none(),
            "OS desktop notification must respect desktop_notifications.enabled = false"
        );

        // When desktop_notifications.enabled = true, a new version emits both toast & OS notify.
        gui.config.desktop_notifications.enabled = true;
        let mut release_next = release.clone();
        release_next.latest_version = "0.4.1".to_owned();
        gui.apply_core_event(CoreEvent::UpdateStateChanged(Box::new(
            clustivo_types::UpdateState::Available(Box::new(release_next.clone())),
        )));
        assert_eq!(gui.toasts.len(), 2);
        assert!(
            gui.pending_desktop_notification
                .take()
                .is_some_and(|(_, b)| b.contains("0.4.1"))
        );

        // Duplicate Available event for the same version must NOT notify again.
        gui.apply_core_event(CoreEvent::UpdateStateChanged(Box::new(
            clustivo_types::UpdateState::Available(Box::new(release_next)),
        )));
        assert_eq!(gui.toasts.len(), 2);
        assert!(gui.pending_desktop_notification.is_none());

        // Skipped version must NOT notify or count as actionable.
        gui.config.update_settings.skipped_version = Some("0.5.0".to_owned());
        let mut skipped = release;
        skipped.latest_version = "0.5.0".to_owned();
        gui.apply_core_event(CoreEvent::UpdateStateChanged(Box::new(
            clustivo_types::UpdateState::Available(Box::new(skipped)),
        )));
        assert!(!gui.has_actionable_update());
        assert_eq!(gui.toasts.len(), 2);
        assert!(gui.pending_desktop_notification.is_none());

        // Custom interval delay helper respects configured duration.
        let now = Instant::now();
        let six_h = Duration::from_secs(6 * 3600);
        let delay = compute_next_update_check_delay_for_interval(Some(now), now, six_h);
        assert_eq!(delay, Some(six_h));
    }

    #[test]
    fn phase2_diagnostics_refresh_flags_set_on_navigation_and_update_error() {
        let mut gui = GuiState::new(PlatformProfile::default(), AppConfig::default());
        let mut tx = rune::Tx::default();
        assert!(!gui.pending_trampoline_log_refresh);
        assert!(!gui.pending_db_storage_stats_refresh);
        assert!(!gui.pending_error_log_summary_refresh);

        let _ = apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::EnterGlobalScope(ActiveView::Updates),
        );
        assert!(gui.pending_trampoline_log_refresh);
        assert!(gui.pending_db_storage_stats_refresh);
        assert!(!gui.pending_error_log_summary_refresh);

        gui.pending_trampoline_log_refresh = false;
        gui.pending_db_storage_stats_refresh = false;
        let _ = apply_action_local(
            &mut gui,
            &mut tx,
            GuiAction::SetActiveView(ActiveView::ErrorLogs),
        );
        assert!(gui.pending_error_log_summary_refresh);

        gui.pending_error_log_summary_refresh = false;
        let _ = apply_action_local(&mut gui, &mut tx, GuiAction::ReloadAppErrorLogs);
        assert!(gui.pending_error_log_summary_refresh);

        gui.pending_trampoline_log_refresh = false;
        gui.apply_core_event(CoreEvent::UpdateStateChanged(Box::new(
            clustivo_types::UpdateState::Error {
                message: "swap failed".to_owned(),
            },
        )));
        assert!(gui.pending_trampoline_log_refresh);
    }

    #[test]
    fn event_markdown_reads_involved_object_and_redacts_all_fields() {
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("Type".to_owned(), "Warning".to_owned());
        extra.insert(
            "Reason".to_owned(),
            "FailedBearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc123token".to_owned(),
        );
        extra.insert(
            "InvolvedObject".to_owned(),
            "Secret/token=super-secret-value".to_owned(),
        );
        extra.insert(
            "Source".to_owned(),
            "kubelet Bearer sk-live-1234567890abcdef".to_owned(),
        );
        extra.insert(
            "Message".to_owned(),
            "password=hunter2 failed connecting".to_owned(),
        );
        let rec = clustivo_types::ResourceRecord {
            key: clustivo_types::ObjectKey {
                cluster_id: ClusterId::from("prod"),
                kind: ResourceKindRef::event(),
                namespace: Some("payments".to_owned()),
                name: "ev-1".to_owned(),
                uid: clustivo_types::ResourceUid::from("uid-ev-1"),
            },
            status_phase: "Warning".to_owned(),
            health: clustivo_types::HealthLevel::Warning,
            extra_columns: extra,
            created_at_epoch_ms: 1_700_000_000_000,
            resource_version: "1".to_owned(),
            ..Default::default()
        };
        let md = crate::state::format_event_context_markdown(&rec);
        assert!(md.contains("Involved Object:"));
        assert!(md.contains("Secret/"));
        assert!(!md.contains("super-secret-value"));
        assert!(!md.contains("sk-live-1234567890abcdef"));
        assert!(!md.contains("hunter2"));
    }

    #[test]
    fn paused_events_stream_still_accepts_reset_and_timeline_updates() {
        let mut gui = GuiState::new(PlatformProfile::default(), AppConfig::default());
        let cid = ClusterId::from("dev");
        let ev_kind = ResourceKindRef::event();
        gui.events_stream_paused = true;

        let make_ev = |name: &str, uid: &str| clustivo_types::ResourceRecord {
            key: clustivo_types::ObjectKey {
                cluster_id: cid.clone(),
                kind: ev_kind.clone(),
                namespace: Some("default".to_owned()),
                name: name.to_owned(),
                uid: clustivo_types::ResourceUid::from(uid),
            },
            status_phase: "Warning".to_owned(),
            health: clustivo_types::HealthLevel::Warning,
            created_at_epoch_ms: 1_700_000_000_000,
            resource_version: "1".to_owned(),
            ..Default::default()
        };

        // Reset snapshot must still hydrate Events table across cluster switches.
        let _ = gui.apply_core_event(CoreEvent::ResourceBatch {
            cluster_id: cid.clone(),
            kind: ev_kind.clone(),
            is_reset: true,
            upserts: vec![make_ev("ev-reset", "u-1")],
            deletes: Vec::new(),
        });
        let cs = gui.clusters.get(&cid).expect("cluster state");
        let bucket = cs
            .resources_by_kind
            .get(&ev_kind.canonical_key())
            .expect("events bucket");
        assert_eq!(bucket.len(), 1);
        assert_eq!(cs.timeline_entries.len(), 1);

        // Incremental upsert while paused freezes Events table but still updates Timeline.
        let _ = gui.apply_core_event(CoreEvent::ResourceBatch {
            cluster_id: cid.clone(),
            kind: ev_kind.clone(),
            is_reset: false,
            upserts: vec![make_ev("ev-live", "u-2")],
            deletes: Vec::new(),
        });
        let cs = gui.clusters.get(&cid).expect("cluster state");
        let bucket = cs
            .resources_by_kind
            .get(&ev_kind.canonical_key())
            .expect("events bucket");
        assert_eq!(
            bucket.len(),
            1,
            "Events table must stay paused on live delta"
        );
        assert_eq!(cs.timeline_entries.len(), 2, "Timeline must keep updating");
    }
}

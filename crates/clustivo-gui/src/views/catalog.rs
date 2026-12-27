//! Global Cluster Catalog hub (`F-01.2`, `F-01.13`, `F-01.14`, redesign blueprint):
//! - 5 clickable KPI summary cards (`Total`, `Connected`, `Attention`, `Prod / Locked`, `Local Dev`)
//! - `SegmentedControl` sub-tabs: `Clusters | Projects | Workspaces`
//! - Structured filter/sort bar + `Grid | Table` toggle + folder chips with `(connected/total)` counts
//! - Responsive Grid cards (collapsible folder groups w/ `Connect All`, 3px left status/env rail,
//!   32×32 Hotbar-matching monogram avatar, live cached telemetry, clickable title, double-click open,
//!   and inline quick-edit row)
//! - Dense Table mode (double-click open)
//! - Dedicated `Projects` and `Workspaces` sub-tabs
//! - 100% EN/VI `tr(lang, ...)` parity and narrow-pane (`960×620`) wrapping/truncation.

use std::collections::{BTreeMap, BTreeSet};

use clustivo_i18n::tr;
use clustivo_types::{
    ClusterConnectionState, ClusterEnvironment, ClusterId, HealthLevel, PortForwardState,
    ResourceKindRef,
};
use rune::{Color, El, Icon, ScrollSpec, Tx, col, el, icon, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, SegmentedControl, TextInput};

use crate::components::skeleton::skeleton_card;
use crate::components::status::{
    SafetyPillKind, StatusGlyph, classify_status_glyph, safety_pill, status_pill,
};
use crate::components::workbench::{empty_state_with_action, workbench_header};
use crate::host::GuiHost;
use crate::sidebar_icons::ICON_CATALOG_GRID;
use crate::state::{
    ActiveView, CatalogSortBy, CatalogStatusFilter, CatalogSubTab, CatalogViewMode, GuiAction,
    GuiState, strip_distro_version,
};
use crate::theme::{ClustivoTheme, radius, spacing};
use crate::views::{ViewRenderCtx, card_shell, chip_pill, h_divider};

static ICON_CHEVRON_DOWN: Icon = Icon {
    name: "clustivo-catalog-chevron-down",
    view: 16.0,
    body: r#"<path d="M4.2 6.2L8 10L11.8 6.2" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

static ICON_CHEVRON_RIGHT: Icon = Icon {
    name: "clustivo-catalog-chevron-right",
    view: 16.0,
    body: r#"<path d="M6.2 4.2L10 8L6.2 11.8" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

fn srgb_rgb(r: u8, g: u8, b: u8) -> Color {
    Color {
        r: rune::theme::srgb_decode(r as f32 / 255.0),
        g: rune::theme::srgb_decode(g as f32 / 255.0),
        b: rune::theme::srgb_decode(b as f32 / 255.0),
        a: 1.0,
    }
}

struct ClusterTelemetry<'a> {
    cid: &'a ClusterId,
    display_name: String,
    context_name: String,
    server_url: String,
    server_version: Option<String>,
    auth_provider: Option<String>,
    insecure_skip_tls_verify: bool,
    folder: String,
    env: ClusterEnvironment,
    conn_state: &'a ClusterConnectionState,
    is_connected: bool,
    is_attention: bool,
    is_active: bool,
    is_pinned: bool,
    is_ro: bool,
    is_local: bool,
    local_badge: Option<String>,
    nodes_ready: usize,
    nodes_total: usize,
    pods_total: usize,
    incidents_count: usize,
    alerts_count: usize,
    sanitizer_grade: Option<String>,
    active_pfs: usize,
    break_glass_secs: Option<u64>,
}

fn collect_telemetry<'a>(gui: &'a GuiState, now_ms: i64) -> Vec<ClusterTelemetry<'a>> {
    let mut items = Vec::with_capacity(gui.cluster_order.len());
    for cid in &gui.cluster_order {
        let Some(cs) = gui.clusters.get(cid) else {
            continue;
        };
        let entry = &cs.entry;
        let folder = gui
            .config
            .cluster_overrides
            .get(cid)
            .and_then(|o| o.folder.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("")
            .to_owned();
        let env = gui.cluster_environment(cid);
        let is_connected = matches!(entry.connection_state, ClusterConnectionState::Connected);
        let is_attention = matches!(
            entry.connection_state,
            ClusterConnectionState::SignInNeeded(_) | ClusterConnectionState::Error(_)
        ) || !cs.incidents.is_empty();
        let is_active = gui.active_cluster.as_ref() == Some(cid);
        let is_pinned = gui.config.hotbar_cluster_ids.contains(cid);
        let is_ro = gui.is_read_only(Some(cid));
        let local_dev = gui.local_dev_badge(cid);
        let is_local = local_dev.is_some();
        let local_badge = local_dev.map(|d| d.badge_label.clone());

        let nodes = cs
            .resources_by_kind
            .get("/v1/Node")
            .map_or(&[][..], Vec::as_slice);
        let nodes_ready = nodes
            .iter()
            .filter(|n| n.health == HealthLevel::Healthy)
            .count();
        let pods_total = cs.resources_by_kind.get("/v1/Pod").map_or(0, Vec::len);
        let active_pfs = gui
            .port_forwards
            .values()
            .filter(|pf| {
                pf.spec.cluster_id == *cid
                    && matches!(
                        pf.state,
                        PortForwardState::Active | PortForwardState::Starting
                    )
            })
            .count();
        let break_glass_secs = gui
            .active_break_glass_states()
            .into_iter()
            .find(|bg| bg.cluster_id == *cid)
            .map(|bg| ((bg.expires_at_epoch_ms - now_ms).max(0) / 1_000) as u64);

        items.push(ClusterTelemetry {
            cid,
            display_name: gui.cluster_display_name(cid),
            context_name: entry.context_name.clone(),
            server_url: entry.server_url.clone(),
            server_version: entry.server_version.clone(),
            auth_provider: entry.auth_provider.clone(),
            insecure_skip_tls_verify: entry.insecure_skip_tls_verify,
            folder,
            env,
            conn_state: &entry.connection_state,
            is_connected,
            is_attention,
            is_active,
            is_pinned,
            is_ro,
            is_local,
            local_badge,
            nodes_ready,
            nodes_total: nodes.len(),
            pods_total,
            incidents_count: cs.incidents.len(),
            alerts_count: cs.prometheus_alerts.len(),
            sanitizer_grade: cs.sanitizer_report.as_ref().map(|r| r.grade.to_string()),
            active_pfs,
            break_glass_secs,
        });
    }
    items
}

fn folder_display_name(raw: &str, lang: clustivo_types::Language) -> String {
    if raw.is_empty() {
        tr(lang, "catalog.ungrouped").to_owned()
    } else {
        raw.to_owned()
    }
}

fn env_rank(env: ClusterEnvironment) -> u8 {
    match env {
        ClusterEnvironment::Production => 0,
        ClusterEnvironment::Staging => 1,
        ClusterEnvironment::Development => 2,
    }
}

fn conn_rank(state: &ClusterConnectionState) -> u8 {
    match state {
        ClusterConnectionState::SignInNeeded(_) | ClusterConnectionState::Error(_) => 0,
        ClusterConnectionState::Connected => 1,
        ClusterConnectionState::Connecting => 2,
        ClusterConnectionState::Disconnected => 3,
    }
}

fn folder_sort_key(name: &str) -> (u8, String) {
    let lower = name.to_ascii_lowercase();
    let rank = match lower.as_str() {
        "production" | "prod" => 0,
        "staging" | "stage" => 1,
        "development" | "dev" => 2,
        "" => 4,
        _ => 3,
    };
    (rank, lower)
}

fn rail_color(item: &ClusterTelemetry<'_>, theme: &ClustivoTheme) -> Color {
    if item.env == ClusterEnvironment::Production {
        theme.k8s.prod_lock.fg
    } else {
        match item.conn_state {
            ClusterConnectionState::Connected => theme.k8s.running.fg,
            ClusterConnectionState::Connecting
            | ClusterConnectionState::SignInNeeded(_)
            | ClusterConnectionState::Error(_) => theme.k8s.pending.fg,
            ClusterConnectionState::Disconnected => theme.kit.c.border_weak,
        }
    }
}

fn conn_badge(
    state: &ClusterConnectionState,
    lang: clustivo_types::Language,
    theme: &ClustivoTheme,
) -> (&'static str, StatusGlyph, rune_kit::StateColors) {
    match state {
        ClusterConnectionState::Connected => (
            tr(lang, "cluster.connected"),
            StatusGlyph::CircleFilled,
            theme.k8s.running,
        ),
        ClusterConnectionState::Connecting => (
            tr(lang, "cluster.connecting"),
            StatusGlyph::CirclePartial,
            theme.k8s.pending,
        ),
        ClusterConnectionState::SignInNeeded(_) => (
            tr(lang, "cluster.sign_in_needed"),
            StatusGlyph::Diamond,
            theme.k8s.failed,
        ),
        ClusterConnectionState::Error(_) => (
            tr(lang, "catalog.kpi_attention"),
            StatusGlyph::Diamond,
            theme.k8s.failed,
        ),
        ClusterConnectionState::Disconnected => (
            tr(lang, "cluster.disconnected"),
            StatusGlyph::CircleDashed,
            theme.k8s.neutral,
        ),
    }
}

fn env_badge(
    env: ClusterEnvironment,
    lang: clustivo_types::Language,
    theme: &ClustivoTheme,
) -> (&'static str, Option<rune_kit::StateColors>) {
    match env {
        ClusterEnvironment::Production => (tr(lang, "shell.prod_badge"), Some(theme.k8s.prod_lock)),
        ClusterEnvironment::Staging => ("STAGING", Some(theme.k8s.pending)),
        ClusterEnvironment::Development => ("DEV", None),
    }
}

fn monogram_tile(
    gui: &GuiState,
    item: &ClusterTelemetry<'_>,
    size: f32,
    theme: &ClustivoTheme,
) -> El {
    let initials = gui.cluster_initials(item.cid);
    let (ar, ag, ab) = gui.cluster_accent_rgb(item.cid);
    let bg = if item.is_connected {
        srgb_rgb(ar, ag, ab)
    } else {
        srgb_rgb(ar, ag, ab).alpha(0.38)
    };
    let fg = if item.is_connected {
        crate::theme::contrasting_ink(bg)
    } else {
        theme.kit.c.text_base
    };
    el().size(size, size)
        .radius(8.0)
        .shrink_by(0.0)
        .center()
        .fill(bg)
        .border(
            1.0,
            if item.is_active {
                theme.kit.c.text_accent
            } else {
                bg.alpha(0.6)
            },
        )
        .child(
            text(initials)
                .font(theme.kit.ty.small_medium)
                .color(fg)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let all_items = collect_telemetry(gui, ctx.now_ms);
    let total_count = all_items.len();
    let connected_count = all_items.iter().filter(|i| i.is_connected).count();
    let attention_count = all_items.iter().filter(|i| i.is_attention).count();
    let prod_locked_count = all_items
        .iter()
        .filter(|i| i.env == ClusterEnvironment::Production || i.is_ro)
        .count();
    let local_count = all_items.iter().filter(|i| i.is_local).count();

    let trailing = row()
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .center_y()
        .child(
            Button::new(tr(lang, "catalog.add_kubeconfig"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Settings));
                })
                .build(k)
                .key("catalog-add-kubeconfig-btn"),
        )
        .child(
            Button::new(tr(lang, "nav.local_clusters"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::LocalClusters));
                })
                .build(k)
                .key("catalog-open-local-btn"),
        )
        .child(
            Button::new(tr(lang, "nav.fleet"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Fleet));
                })
                .build(k)
                .key("catalog-open-fleet-btn"),
        )
        .child(
            Button::new(tr(lang, "shell.refresh"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshActiveView);
                })
                .build(k)
                .key("catalog-refresh-btn"),
        );

    let header = workbench_header(
        tr(lang, "nav.catalog"),
        &format!(
            "{}  •  {connected_count}/{total_count}  •  {} {}  •  {} {}",
            tr(lang, "shell.all_clusters"),
            gui.app_projects.len(),
            tr(lang, "catalog.tab_projects"),
            gui.config.cluster_workspaces.len(),
            tr(lang, "catalog.tab_workspaces")
        ),
        Some(&ICON_CATALOG_GRID),
        Some(trailing),
        theme,
    );

    // 5 Clickable KPI Summary Cards
    let kpi_defs: [(
        &str,
        String,
        usize,
        CatalogStatusFilter,
        rune_kit::StateColors,
    ); 5] = [
        (
            "catalog-kpi-total",
            tr(lang, "catalog.kpi_total").to_owned(),
            total_count,
            CatalogStatusFilter::All,
            k.c.info,
        ),
        (
            "catalog-kpi-connected",
            tr(lang, "catalog.kpi_connected").to_owned(),
            connected_count,
            CatalogStatusFilter::Connected,
            theme.k8s.running,
        ),
        (
            "catalog-kpi-attention",
            tr(lang, "catalog.kpi_attention").to_owned(),
            attention_count,
            CatalogStatusFilter::Attention,
            if attention_count > 0 {
                theme.k8s.failed
            } else {
                theme.k8s.neutral
            },
        ),
        (
            "catalog-kpi-prod",
            tr(lang, "catalog.kpi_prod").to_owned(),
            prod_locked_count,
            CatalogStatusFilter::Production,
            theme.k8s.prod_lock,
        ),
        (
            "catalog-kpi-local",
            tr(lang, "catalog.kpi_local").to_owned(),
            local_count,
            CatalogStatusFilter::Local,
            theme.k8s.running,
        ),
    ];

    let mut kpi_strip = row()
        .key("catalog-kpi-strip")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .shrink();
    for (key_id, label, value, filter, colors) in kpi_defs {
        let active = gui.catalog_status_filter == filter;
        kpi_strip = kpi_strip.child(
            col()
                .key(key_id)
                .role("button")
                .label(format!("{label}: {value}"))
                .grow(1.0)
                .min_w(128.0)
                .px(10.0)
                .py(spacing::MD)
                .gap(spacing::XS)
                .radius(radius::LG)
                .fill(if active { colors.bg } else { k.c.layer_01 })
                .border(
                    if active || theme.high_contrast {
                        1.5
                    } else {
                        1.0
                    },
                    if active {
                        colors.border
                    } else {
                        k.c.border_weak
                    },
                )
                .focus_ring(2.0, 1.0, k.c.border_focus)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    let next = if s.gui().catalog_status_filter == filter
                        && filter != CatalogStatusFilter::All
                    {
                        CatalogStatusFilter::All
                    } else {
                        filter
                    };
                    dispatch(s, tx, GuiAction::SetCatalogStatusFilter(next));
                    if s.gui().catalog_sub_tab != CatalogSubTab::Clusters {
                        dispatch(s, tx, GuiAction::SetCatalogSubTab(CatalogSubTab::Clusters));
                    }
                })
                .child(
                    text(label)
                        .font(k.ty.small)
                        .color(if active { colors.fg } else { k.c.text_muted })
                        .truncate()
                        .w_full()
                        .min_w(0.0),
                )
                .child(
                    text(value.to_string())
                        .font(theme.ty_kpi)
                        .color(if active { colors.fg } else { k.c.text_base })
                        .truncate()
                        .w_full()
                        .min_w(0.0),
                ),
        );
    }

    // SegmentedControl sub-tabs: Clusters | Projects | Workspaces
    let tab_labels = [
        format!("{} ({total_count})", tr(lang, "catalog.tab_clusters")),
        format!(
            "{} ({})",
            tr(lang, "catalog.tab_projects"),
            gui.app_projects.len()
        ),
        format!(
            "{} ({})",
            tr(lang, "catalog.tab_workspaces"),
            gui.config.cluster_workspaces.len()
        ),
    ];
    let selected_tab_idx = match gui.catalog_sub_tab {
        CatalogSubTab::Clusters => 0,
        CatalogSubTab::Projects => 1,
        CatalogSubTab::Workspaces => 2,
    };
    let sub_tabs = SegmentedControl::new(&tab_labels, Some(selected_tab_idx))
        .label(tr(lang, "nav.catalog"))
        .fit()
        .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
            let tab = match idx {
                1 => CatalogSubTab::Projects,
                2 => CatalogSubTab::Workspaces,
                _ => CatalogSubTab::Clusters,
            };
            dispatch(s, tx, GuiAction::SetCatalogSubTab(tab));
        })
        .build(k)
        .key("catalog-sub-tabs")
        .shrink_by(0.0);

    let tab_content = match gui.catalog_sub_tab {
        CatalogSubTab::Clusters => render_clusters_tab(ctx, &all_items),
        CatalogSubTab::Projects => render_projects_tab(ctx),
        CatalogSubTab::Workspaces => render_workspaces_tab(ctx),
    };

    let body = col()
        .w_full()
        .min_w(0.0)
        .padding(14.0)
        .gap(12.0)
        .child(header)
        .child(h_divider(k.c.border_weak))
        .child(kpi_strip)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(sub_tabs),
        )
        .child(tab_content);

    col()
        .key("catalog-view")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(body)
        .scroll_bar(k)
}

fn render_clusters_tab<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    all_items: &[ClusterTelemetry<'_>],
) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    // Folder counts `(connected, total)`
    let mut folder_counts: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for item in all_items {
        let entry = folder_counts.entry(item.folder.clone()).or_insert((0, 0));
        entry.1 += 1;
        if item.is_connected {
            entry.0 += 1;
        }
    }

    // Search + Status Pills + Sort + View Toggle
    let search_input = TextInput::new(&gui.widgets.catalog_search_edit)
        .placeholder(tr(lang, "catalog.search_placeholder"))
        .label(tr(lang, "catalog.search_placeholder"))
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.catalog_search_edit)
        .on_change(move |s: &mut S, tx: &mut Tx| {
            let val = s.gui().widgets.catalog_search_edit.text.clone();
            dispatch(s, tx, GuiAction::SetCatalogSearch(val));
        })
        .build(k)
        .key("catalog-search-input")
        .grow(1.0)
        .min_w(180.0)
        .max_w(320.0);

    let mut status_pills = row().gap(4.0).flex_wrap().shrink().min_w(0.0).center_y();
    let status_defs: [(CatalogStatusFilter, &str); 6] = [
        (CatalogStatusFilter::All, "catalog.filter_all"),
        (CatalogStatusFilter::Connected, "catalog.kpi_connected"),
        (CatalogStatusFilter::Attention, "catalog.kpi_attention"),
        (CatalogStatusFilter::Production, "shell.prod_badge"),
        (CatalogStatusFilter::Local, "catalog.kpi_local"),
        (CatalogStatusFilter::Pinned, "catalog.filter_pinned"),
    ];
    for (filt, label_key) in status_defs {
        let active = gui.catalog_status_filter == filt;
        status_pills = status_pills.child(
            Button::new(tr(lang, label_key))
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetCatalogStatusFilter(filt));
                })
                .build(k),
        );
    }

    let mut sort_bar = row().gap(4.0).flex_wrap().shrink().min_w(0.0).center_y();
    let sort_defs: [(CatalogSortBy, &str); 4] = [
        (CatalogSortBy::Name, "catalog.sort_name"),
        (CatalogSortBy::Environment, "catalog.sort_env"),
        (CatalogSortBy::Status, "catalog.sort_status"),
        (CatalogSortBy::Version, "catalog.sort_version"),
    ];
    for (sb, label_key) in sort_defs {
        let active = gui.catalog_sort_by == sb;
        sort_bar = sort_bar.child(
            Button::new(tr(lang, label_key))
                .variant(if active {
                    ButtonVariant::Outline
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetCatalogSortBy(sb));
                })
                .build(k),
        );
    }

    let view_toggle = row()
        .gap(4.0)
        .shrink_by(0.0)
        .center_y()
        .child(
            Button::new(tr(lang, "catalog.view_grid"))
                .variant(if gui.catalog_view_mode == CatalogViewMode::Grid {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetCatalogViewMode(CatalogViewMode::Grid));
                })
                .build(k)
                .key("catalog-view-grid-btn"),
        )
        .child(
            Button::new(tr(lang, "catalog.view_table"))
                .variant(if gui.catalog_view_mode == CatalogViewMode::Table {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetCatalogViewMode(CatalogViewMode::Table));
                })
                .build(k)
                .key("catalog-view-table-btn"),
        );

    let toolbar = col()
        .key("catalog-filter-toolbar")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(search_input)
                .child(status_pills)
                .child(spacer())
                .child(sort_bar)
                .child(view_toggle),
        );

    // Folder filter chips with `(connected/total)` counts
    let total_conn = all_items.iter().filter(|i| i.is_connected).count();
    let mut folder_bar = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            Button::new(format!(
                "{} ({total_conn}/{})",
                tr(lang, "catalog.folders"),
                all_items.len()
            ))
            .variant(if gui.catalog_folder_filter.is_none() {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetCatalogFolderFilter(None));
            })
            .build(k),
        );
    let mut sorted_folders: Vec<String> = folder_counts.keys().cloned().collect();
    sorted_folders.sort_by_key(|f| folder_sort_key(f));
    for f in &sorted_folders {
        let (fc, ft) = folder_counts.get(f).copied().unwrap_or((0, 0));
        let label_name = folder_display_name(f, lang);
        let active = gui.catalog_folder_filter.as_deref() == Some(label_name.as_str())
            || gui.catalog_folder_filter.as_deref() == Some(f.as_str());
        let f_val = if f.is_empty() {
            tr(lang, "catalog.ungrouped").to_owned()
        } else {
            f.clone()
        };
        folder_bar = folder_bar.child(
            Button::new(format!("{label_name} ({fc}/{ft})"))
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetCatalogFolderFilter(Some(f_val.clone())),
                    );
                })
                .build(k),
        );
    }

    // Filter + Sort
    let query = gui.catalog_search.trim().to_ascii_lowercase();
    let mut filtered: Vec<&ClusterTelemetry<'_>> = all_items
        .iter()
        .filter(|item| {
            let folder_label = folder_display_name(&item.folder, lang);
            if let Some(ref ff) = gui.catalog_folder_filter
                && ff != &item.folder
                && ff != &folder_label
            {
                return false;
            }
            match gui.catalog_status_filter {
                CatalogStatusFilter::All => {}
                CatalogStatusFilter::Connected if !item.is_connected => return false,
                CatalogStatusFilter::Attention if !item.is_attention => return false,
                CatalogStatusFilter::Production
                    if item.env != ClusterEnvironment::Production && !item.is_ro =>
                {
                    return false;
                }
                CatalogStatusFilter::Local if !item.is_local => return false,
                CatalogStatusFilter::Pinned if !item.is_pinned => return false,
                _ => {}
            }
            if !query.is_empty() {
                let auth = item.auth_provider.as_deref().unwrap_or("");
                let hay = format!(
                    "{} {} {} {} {}",
                    item.display_name, item.context_name, item.server_url, item.folder, auth
                )
                .to_ascii_lowercase();
                if !hay.contains(&query) {
                    return false;
                }
            }
            true
        })
        .collect();

    filtered.sort_by(|a, b| match gui.catalog_sort_by {
        CatalogSortBy::Name => a
            .display_name
            .to_ascii_lowercase()
            .cmp(&b.display_name.to_ascii_lowercase()),
        CatalogSortBy::Environment => env_rank(a.env)
            .cmp(&env_rank(b.env))
            .then_with(|| a.display_name.cmp(&b.display_name)),
        CatalogSortBy::Status => conn_rank(a.conn_state)
            .cmp(&conn_rank(b.conn_state))
            .then_with(|| a.display_name.cmp(&b.display_name)),
        CatalogSortBy::Version => b
            .server_version
            .as_deref()
            .unwrap_or("")
            .cmp(a.server_version.as_deref().unwrap_or(""))
            .then_with(|| a.display_name.cmp(&b.display_name)),
    });

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(toolbar)
        .child(folder_bar);

    if filtered.is_empty() {
        let has_filters = gui.catalog_status_filter != CatalogStatusFilter::All
            || gui.catalog_folder_filter.is_some()
            || !gui.catalog_search.trim().is_empty();
        return content.child(empty_state_with_action(
            Some(&ICON_CATALOG_GRID),
            tr(lang, "catalog.empty_title"),
            tr(lang, "catalog.empty_body"),
            Some(if has_filters {
                tr(lang, "catalog.filter_all")
            } else {
                tr(lang, "shell.refresh")
            }),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                if has_filters {
                    s.gui_mut().widgets.catalog_search_edit = rune::TextEdit::new("");
                    dispatch(s, tx, GuiAction::SetCatalogSearch(String::new()));
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetCatalogStatusFilter(CatalogStatusFilter::All),
                    );
                    dispatch(s, tx, GuiAction::SetCatalogFolderFilter(None));
                } else {
                    dispatch(s, tx, GuiAction::RefreshActiveView);
                }
            }),
        ));
    }

    match gui.catalog_view_mode {
        CatalogViewMode::Grid => {
            let mut grouped: BTreeMap<(u8, String, String), Vec<&ClusterTelemetry<'_>>> =
                BTreeMap::new();
            for item in filtered {
                let (rank, lower) = folder_sort_key(&item.folder);
                grouped
                    .entry((rank, lower, item.folder.clone()))
                    .or_default()
                    .push(item);
            }
            for ((_, _, raw_folder), items) in grouped {
                let group_label = folder_display_name(&raw_folder, lang);
                let g_conn = items.iter().filter(|i| i.is_connected).count();
                let g_total = items.len();
                let is_collapsed = gui.catalog_collapsed_folders.contains(&group_label)
                    || gui.catalog_collapsed_folders.contains(&raw_folder);
                let toggle_key = if raw_folder.is_empty() {
                    group_label.clone()
                } else {
                    raw_folder.clone()
                };
                let conn_all_key = toggle_key.clone();

                let group_hdr = row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(
                        row()
                            .role("button")
                            .label(format!("{} ({g_conn}/{g_total})", group_label))
                            .shrink()
                            .min_w(0.0)
                            .gap(6.0)
                            .px(6.0)
                            .py(4.0)
                            .radius(radius::MD)
                            .center_y()
                            .focus_ring(2.0, 1.0, k.c.border_focus)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::ToggleCatalogFolderCollapsed(toggle_key.clone()),
                                );
                            })
                            .child(
                                icon(
                                    if is_collapsed {
                                        &ICON_CHEVRON_RIGHT
                                    } else {
                                        &ICON_CHEVRON_DOWN
                                    },
                                    13.0,
                                )
                                .color(k.c.text_muted)
                                .a11y_hidden(),
                            )
                            .child(
                                text(format!(
                                    "{} ({g_conn}/{g_total})",
                                    group_label.to_ascii_uppercase()
                                ))
                                .font(theme.ty_overline)
                                .color(k.c.text_muted)
                                .truncate()
                                .shrink()
                                .min_w(0.0),
                            ),
                    )
                    .child(spacer())
                    .child(if g_conn < g_total {
                        Button::new(tr(lang, "catalog.connect_all"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::ConnectCatalogFolder(conn_all_key.clone()),
                                );
                            })
                            .build(k)
                    } else {
                        el().size(0.0, 0.0).a11y_hidden()
                    });
                content = content.child(group_hdr);

                if !is_collapsed {
                    let mut grid = row().w_full().min_w(0.0).gap(10.0).flex_wrap().shrink();
                    for item in items {
                        grid = grid.child(render_cluster_card(ctx, item));
                    }
                    content = content.child(grid);
                }
            }
        }
        CatalogViewMode::Table => {
            content = content.child(render_cluster_table(ctx, &filtered));
        }
    }

    content
}

fn render_cluster_card<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, item: &ClusterTelemetry<'_>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let (conn_label, conn_glyph, conn_colors) = conn_badge(item.conn_state, lang, theme);
    let (env_label, env_colors) = env_badge(item.env, lang, theme);
    let rail = rail_color(item, theme);

    let cid_title = item.cid.clone();
    let cid_dbl = item.cid.clone();
    let cid_open = item.cid.clone();
    let cid_pods = item.cid.clone();
    let cid_conn = item.cid.clone();
    let cid_pin = item.cid.clone();
    let cid_ro = item.cid.clone();
    let cid_edit = item.cid.clone();

    let mut security_row = row()
        .w_full()
        .min_w(0.0)
        .gap(5.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(status_pill(conn_label, conn_glyph, conn_colors, theme));

    if item.env == ClusterEnvironment::Production {
        security_row =
            security_row.child(safety_pill(SafetyPillKind::ProdLocked, env_label, theme));
    } else if let Some(ec) = env_colors {
        security_row = security_row.child(status_pill(env_label, StatusGlyph::Triangle, ec, theme));
    } else {
        security_row = security_row.child(chip_pill(env_label, theme));
    }
    if item.is_ro {
        security_row = security_row.child(safety_pill(
            SafetyPillKind::ClusterReadOnly,
            tr(lang, "shell.read_only_badge"),
            theme,
        ));
    }
    if let Some(bg_secs) = item.break_glass_secs {
        security_row = security_row.child(safety_pill(
            SafetyPillKind::BreakGlassUnlocked,
            &format!("BG {:02}:{:02}", bg_secs / 60, bg_secs % 60),
            theme,
        ));
    }
    if let Some(auth) = &item.auth_provider
        && !auth.trim().is_empty()
    {
        let t = auth.trim();
        if t.to_ascii_lowercase().contains("exec") {
            security_row = security_row.child(status_pill(
                t,
                StatusGlyph::Triangle,
                theme.k8s.pending,
                theme,
            ));
        } else {
            security_row = security_row.child(chip_pill(t, theme));
        }
    }
    if item.insecure_skip_tls_verify {
        security_row = security_row.child(status_pill(
            tr(lang, "catalog.tls_insecure_badge"),
            StatusGlyph::Triangle,
            theme.k8s.pending,
            theme,
        ));
    }
    if let Some(badge) = &item.local_badge {
        security_row = security_row.child(status_pill(
            &format!("{} · {badge}", tr(lang, "catalog.local_dev_badge")),
            StatusGlyph::CircleFilled,
            theme.k8s.running,
            theme,
        ));
    }
    if let Some(ver) = &item.server_version {
        security_row = security_row.child(chip_pill(&strip_distro_version(ver), theme));
    }

    // Live cached telemetry strip
    let mut telemetry_parts = Vec::new();
    if item.nodes_total > 0 {
        telemetry_parts.push(format!("Nodes {}/{}", item.nodes_ready, item.nodes_total));
    }
    if item.pods_total > 0 {
        telemetry_parts.push(format!("Pods {}", item.pods_total));
    }
    if let Some(grade) = &item.sanitizer_grade {
        telemetry_parts.push(format!("Grade {grade}"));
    }
    if item.incidents_count > 0 {
        telemetry_parts.push(format!("{} inc", item.incidents_count));
    } else if item.alerts_count == 1 {
        telemetry_parts.push("1 alert".to_owned());
    } else if item.alerts_count > 1 {
        telemetry_parts.push(format!("{} alerts", item.alerts_count));
    }
    if item.active_pfs > 0 {
        telemetry_parts.push(format!("PF:{}", item.active_pfs));
    }
    let telemetry_line = if telemetry_parts.is_empty() {
        item.server_url.clone()
    } else {
        telemetry_parts.join("  ·  ")
    };

    let mut actions = row()
        .w_full()
        .min_w(0.0)
        .gap(5.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            Button::new(if item.is_active {
                tr(lang, "catalog.open_active")
            } else {
                tr(lang, "catalog.open")
            })
            .variant(if item.is_active {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SelectCluster(cid_open.clone()));
            })
            .build(k),
        );

    if item.is_connected {
        actions = actions.child(
            Button::new("Pods")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SelectResourceKind(ResourceKindRef::pod()));
                    dispatch(
                        s,
                        tx,
                        GuiAction::OpenClusterView {
                            cluster_id: cid_pods.clone(),
                            view: ActiveView::Workloads,
                        },
                    );
                })
                .build(k),
        );
    }

    if matches!(item.conn_state, ClusterConnectionState::SignInNeeded(_)) {
        let cid_reauth = item.cid.clone();
        actions = actions.child(
            Button::new(tr(lang, "cluster.reauth"))
                .variant(ButtonVariant::Danger)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ReauthCluster(cid_reauth.clone()));
                })
                .build(k),
        );
    } else {
        let is_conn = item.is_connected;
        actions = actions.child(
            Button::new(if is_conn {
                tr(lang, "cluster.disconnect")
            } else {
                tr(lang, "cluster.connect")
            })
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                if is_conn {
                    dispatch(s, tx, GuiAction::DisconnectCluster(cid_conn.clone()));
                } else {
                    dispatch(s, tx, GuiAction::ConnectCluster(cid_conn.clone()));
                }
            })
            .build(k),
        );
    }

    actions = actions
        .child(spacer())
        .child(
            Button::new(if item.is_pinned {
                tr(lang, "catalog.unpin")
            } else {
                tr(lang, "catalog.pin")
            })
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::TogglePinHotbar(cid_pin.clone()));
            })
            .build(k),
        )
        .child(
            Button::new(if item.is_ro {
                tr(lang, "catalog.unlock_rw")
            } else {
                tr(lang, "catalog.lock_ro")
            })
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleClusterReadOnly(cid_ro.clone()));
            })
            .build(k),
        )
        .child(
            Button::new(tr(lang, "catalog.quick_edit"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::OpenCatalogQuickEdit(cid_edit.clone()));
                })
                .build(k),
        );

    let is_connecting_empty = matches!(item.conn_state, ClusterConnectionState::Connecting)
        && item.nodes_total == 0
        && item.pods_total == 0
        && item.incidents_count == 0
        && item.alerts_count == 0;
    let telemetry_el = if is_connecting_empty {
        skeleton_card(ctx.reduced_motion, theme, tr(lang, "cluster.connecting"))
    } else {
        text(telemetry_line)
            .font(k.ty.small)
            .color(if item.is_connected {
                k.c.text_base
            } else {
                k.c.text_muted
            })
            .truncate()
            .w_full()
            .min_w(0.0)
    };

    let mut inner = col()
        .grow(1.0)
        .min_w(0.0)
        .padding(10.0)
        .gap(7.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .child(monogram_tile(gui, item, 32.0, theme))
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(1.0)
                        .child(
                            text(item.display_name.clone())
                                .role("button")
                                .label(item.display_name.clone())
                                .font(theme.ty_section)
                                .color(k.c.text_base)
                                .truncate()
                                .w_full()
                                .min_w(0.0)
                                .on_press(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::SelectCluster(cid_title.clone()));
                                }),
                        )
                        .child(
                            text(item.context_name.clone())
                                .font(theme.ty_mono_num)
                                .color(k.c.text_muted)
                                .truncate()
                                .w_full()
                                .min_w(0.0),
                        ),
                ),
        )
        .child(security_row)
        .child(telemetry_el)
        .child(actions);

    if gui.catalog_editing_cluster.as_ref() == Some(item.cid) {
        inner = inner.child(render_quick_edit_row(ctx, item));
    }

    row()
        .key(format!("catalog-cluster-card-{}", item.cid.0))
        .grow(1.0)
        .min_w(290.0)
        .radius(8.0)
        .fill(k.c.layer_01)
        .border(
            if item.is_active { 1.5 } else { 1.0 },
            if item.is_active {
                k.c.text_accent
            } else {
                k.c.border_weak
            },
        )
        .on_double_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SelectCluster(cid_dbl.clone()));
        })
        .child(el().w(3.0).radius(2.0).fill(rail).a11y_hidden())
        .child(inner)
}

fn render_cluster_table<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    items: &[&ClusterTelemetry<'_>],
) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let mut table = card_shell(theme).key("catalog-table-view").gap(4.0).child(
        row()
            .w_full()
            .min_w(0.0)
            .px(6.0)
            .py(4.0)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                text(tr(lang, "catalog.field_name"))
                    .font(theme.ty_overline)
                    .color(k.c.text_faint)
                    .grow(2.0)
                    .min_w(140.0),
            )
            .child(
                text(tr(lang, "catalog.field_env"))
                    .font(theme.ty_overline)
                    .color(k.c.text_faint)
                    .w(78.0),
            )
            .child(
                text(tr(lang, "catalog.sort_status"))
                    .font(theme.ty_overline)
                    .color(k.c.text_faint)
                    .w(96.0),
            )
            .child(
                text(tr(lang, "catalog.sort_version"))
                    .font(theme.ty_overline)
                    .color(k.c.text_faint)
                    .w(68.0),
            )
            .child(
                text("Nodes / Pods")
                    .font(theme.ty_overline)
                    .color(k.c.text_faint)
                    .w(96.0),
            )
            .child(spacer()),
    );

    for item in items {
        let (conn_label, conn_glyph, conn_colors) = conn_badge(item.conn_state, lang, theme);
        let (env_label, env_colors) = env_badge(item.env, lang, theme);
        let cid_open = item.cid.clone();
        let cid_dbl = item.cid.clone();
        let cid_edit = item.cid.clone();
        let np = if item.nodes_total > 0 || item.pods_total > 0 {
            format!(
                "{}/{} · {}",
                item.nodes_ready, item.nodes_total, item.pods_total
            )
        } else {
            "—".to_owned()
        };

        let mut r = row()
            .key(format!("catalog-table-row-{}", item.cid.0))
            .w_full()
            .min_w(0.0)
            .px(6.0)
            .py(6.0)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .radius(6.0)
            .fill(if item.is_active {
                k.c.layer_02
            } else {
                k.c.bg_deep
            })
            .border(1.0, k.c.border_weak)
            .on_double_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SelectCluster(cid_dbl.clone()));
            })
            .child(
                row()
                    .grow(2.0)
                    .min_w(140.0)
                    .gap(8.0)
                    .center_y()
                    .child(monogram_tile(gui, item, 24.0, theme))
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(0.0)
                            .child(
                                text(item.display_name.clone())
                                    .font(k.ty.small_medium)
                                    .color(k.c.text_base)
                                    .truncate()
                                    .w_full()
                                    .min_w(0.0),
                            )
                            .child(
                                text(item.context_name.clone())
                                    .font(theme.ty_mono_num)
                                    .color(k.c.text_muted)
                                    .truncate()
                                    .w_full()
                                    .min_w(0.0),
                            ),
                    ),
            )
            .child(if item.env == ClusterEnvironment::Production {
                safety_pill(SafetyPillKind::ProdLocked, env_label, theme)
            } else if let Some(ec) = env_colors {
                status_pill(env_label, StatusGlyph::Triangle, ec, theme)
            } else {
                chip_pill(env_label, theme)
            })
            .child(status_pill(conn_label, conn_glyph, conn_colors, theme))
            .child(chip_pill(
                &item
                    .server_version
                    .as_deref()
                    .map(strip_distro_version)
                    .unwrap_or_else(|| "—".to_owned()),
                theme,
            ))
            .child(
                text(np)
                    .font(theme.ty_mono_num)
                    .color(k.c.text_muted)
                    .w(96.0)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            )
            .child(spacer())
            .child(
                Button::new(tr(lang, "catalog.open"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SelectCluster(cid_open.clone()));
                    })
                    .build(k),
            )
            .child(
                Button::new(tr(lang, "catalog.quick_edit"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::OpenCatalogQuickEdit(cid_edit.clone()));
                    })
                    .build(k),
            );

        if gui.catalog_editing_cluster.as_ref() == Some(item.cid) {
            r = col()
                .w_full()
                .min_w(0.0)
                .gap(4.0)
                .child(r)
                .child(render_quick_edit_row(ctx, item));
        }
        table = table.child(r);
    }

    table
}

fn render_quick_edit_row<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    item: &ClusterTelemetry<'_>,
) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let cid_save = item.cid.clone();
    let default_env = item.env;

    let name_in = TextInput::new(&gui.widgets.catalog_edit_name)
        .placeholder(tr(lang, "catalog.field_name"))
        .label(tr(lang, "catalog.field_name"))
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.catalog_edit_name)
        .build(k)
        .key("catalog-quick-edit-name")
        .grow(1.0)
        .min_w(130.0);
    let folder_in = TextInput::new(&gui.widgets.catalog_edit_folder)
        .placeholder(tr(lang, "catalog.field_folder"))
        .label(tr(lang, "catalog.field_folder"))
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.catalog_edit_folder)
        .build(k)
        .key("catalog-quick-edit-folder")
        .grow(1.0)
        .min_w(110.0);

    let cid_dev = cid_save.clone();
    let cid_stg = cid_save.clone();
    let cid_prd = cid_save.clone();

    col()
        .key("catalog-quick-edit-row")
        .w_full()
        .min_w(0.0)
        .padding(8.0)
        .gap(6.0)
        .radius(6.0)
        .fill(k.c.bg_deep)
        .border(1.0, k.c.border_weak)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(name_in)
                .child(folder_in),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(tr(lang, "catalog.field_env"))
                        .font(k.ty.small)
                        .color(k.c.text_muted),
                )
                .child(
                    Button::new("DEV")
                        .variant(if default_env == ClusterEnvironment::Development {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Ghost
                        })
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            let name = s.gui().widgets.catalog_edit_name.text.trim().to_owned();
                            let fld = s.gui().widgets.catalog_edit_folder.text.trim().to_owned();
                            dispatch(
                                s,
                                tx,
                                GuiAction::SaveCatalogQuickEdit {
                                    cluster_id: cid_dev.clone(),
                                    display_name: name,
                                    folder: (!fld.is_empty()).then_some(fld),
                                    environment: ClusterEnvironment::Development,
                                },
                            );
                        })
                        .build(k),
                )
                .child(
                    Button::new("STAGING")
                        .variant(if default_env == ClusterEnvironment::Staging {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Ghost
                        })
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            let name = s.gui().widgets.catalog_edit_name.text.trim().to_owned();
                            let fld = s.gui().widgets.catalog_edit_folder.text.trim().to_owned();
                            dispatch(
                                s,
                                tx,
                                GuiAction::SaveCatalogQuickEdit {
                                    cluster_id: cid_stg.clone(),
                                    display_name: name,
                                    folder: (!fld.is_empty()).then_some(fld),
                                    environment: ClusterEnvironment::Staging,
                                },
                            );
                        })
                        .build(k),
                )
                .child(
                    Button::new(tr(lang, "shell.prod_badge"))
                        .variant(if default_env == ClusterEnvironment::Production {
                            ButtonVariant::Danger
                        } else {
                            ButtonVariant::Ghost
                        })
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            let name = s.gui().widgets.catalog_edit_name.text.trim().to_owned();
                            let fld = s.gui().widgets.catalog_edit_folder.text.trim().to_owned();
                            dispatch(
                                s,
                                tx,
                                GuiAction::SaveCatalogQuickEdit {
                                    cluster_id: cid_prd.clone(),
                                    display_name: name,
                                    folder: (!fld.is_empty()).then_some(fld),
                                    environment: ClusterEnvironment::Production,
                                },
                            );
                        })
                        .build(k),
                )
                .child(spacer())
                .child(
                    Button::new(tr(lang, "catalog.cancel_edit"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::CloseCatalogQuickEdit);
                        })
                        .build(k),
                )
                .child(
                    Button::new(tr(lang, "catalog.save_meta"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            let name = s.gui().widgets.catalog_edit_name.text.trim().to_owned();
                            let fld = s.gui().widgets.catalog_edit_folder.text.trim().to_owned();
                            dispatch(
                                s,
                                tx,
                                GuiAction::SaveCatalogQuickEdit {
                                    cluster_id: cid_save.clone(),
                                    display_name: name,
                                    folder: (!fld.is_empty()).then_some(fld),
                                    environment: default_env,
                                },
                            );
                        })
                        .build(k)
                        .key("catalog-quick-edit-save-btn"),
                ),
        )
}

fn render_projects_tab<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let proj_name_input = TextInput::new(&gui.widgets.project_name_edit)
        .placeholder(tr(lang, "catalog.project_name_placeholder"))
        .label(tr(lang, "projects.new"))
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.project_name_edit)
        .build(k)
        .w(210.0)
        .min_w(140.0);
    let proj_desc_input = TextInput::new(&gui.widgets.project_desc_edit)
        .placeholder(tr(lang, "catalog.project_desc_placeholder"))
        .label(tr(lang, "projects.title"))
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.project_desc_edit)
        .build(k)
        .grow(1.0)
        .min_w(140.0);

    let mut projects_card = card_shell(theme)
        .key("catalog-app-projects-card")
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(tr(lang, "projects.title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base),
                )
                .child(chip_pill(tr(lang, "nav.projects"), theme))
                .child(spacer()),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(proj_name_input)
                .child(proj_desc_input)
                .child(
                    Button::new(tr(lang, "projects.new"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::CreateAppProject);
                        })
                        .build(k)
                        .key("catalog-create-project-btn"),
                ),
        );

    if gui.app_projects.is_empty() {
        projects_card = projects_card.child(
            text(tr(lang, "catalog.empty_body"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for proj in &gui.app_projects {
            let del_id = proj.id.clone();
            let scope_summary = if proj.selectors.is_empty() {
                tr(lang, "catalog.ungrouped").to_owned()
            } else {
                proj.selectors
                    .iter()
                    .map(|sel| {
                        let ns = if sel.namespaces.is_empty() {
                            "*".to_owned()
                        } else {
                            sel.namespaces.join(",")
                        };
                        format!("{}:[{ns}]", sel.cluster_id.0)
                    })
                    .collect::<Vec<_>>()
                    .join("  •  ")
            };
            projects_card = projects_card.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .padding(8.0)
                    .gap(8.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .radius(6.0)
                    .fill(k.c.bg_deep)
                    .border(1.0, k.c.border_weak)
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(160.0)
                            .gap(2.0)
                            .child(
                                text(proj.name.clone())
                                    .font(k.ty.small_medium)
                                    .color(k.c.text_base)
                                    .truncate()
                                    .w_full()
                                    .min_w(0.0),
                            )
                            .child(
                                text(if proj.description.is_empty() {
                                    scope_summary
                                } else {
                                    format!("{}  •  {scope_summary}", proj.description)
                                })
                                .font(k.ty.small)
                                .color(k.c.text_muted)
                                .wrap()
                                .w_full()
                                .min_w(0.0),
                            ),
                    )
                    .child(
                        Button::new(tr(lang, "catalog.remove_project"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::DeleteAppProject(del_id.clone()));
                            })
                            .build(k),
                    ),
            );
        }
    }

    projects_card
}

fn render_workspaces_tab<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let mut ws_card = card_shell(theme).key("catalog-workspaces-card").child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                text(tr(lang, "catalog.tab_workspaces"))
                    .font(theme.ty_section)
                    .color(k.c.text_base),
            )
            .child(chip_pill(
                &gui.config.cluster_workspaces.len().to_string(),
                theme,
            ))
            .child(spacer())
            .child(
                Button::new(tr(lang, "nav.settings"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Settings));
                    })
                    .build(k),
            ),
    );

    if gui.config.cluster_workspaces.is_empty() {
        ws_card = ws_card.child(
            text(tr(lang, "catalog.workspaces_empty"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for ws in &gui.config.cluster_workspaces {
            let is_active = gui.active_workspace_id.as_deref() == Some(ws.id.as_str());
            let sw_id = ws.id.clone();
            ws_card = ws_card.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .padding(8.0)
                    .gap(8.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .radius(6.0)
                    .fill(k.c.bg_deep)
                    .border(1.0, k.c.border_weak)
                    .child(
                        text(ws.name.clone())
                            .font(k.ty.small_medium)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .min_w(120.0),
                    )
                    .child(chip_pill(&ws.cluster_ids.len().to_string(), theme))
                    .child(
                        Button::new(if is_active {
                            tr(lang, "catalog.open_active")
                        } else {
                            tr(lang, "workspace.switch")
                        })
                        .variant(if is_active {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Outline
                        })
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            let next = if is_active { None } else { Some(sw_id.clone()) };
                            dispatch(s, tx, GuiAction::SelectClusterWorkspace(next));
                        })
                        .build(k),
                    ),
            );
        }
    }

    let mut local_card = card_shell(theme).key("catalog-local-shortcuts-card").child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                text(tr(lang, "nav.local_clusters"))
                    .font(theme.ty_section)
                    .color(k.c.text_base),
            )
            .child(chip_pill(&gui.local_dev_clusters.len().to_string(), theme))
            .child(spacer())
            .child(
                Button::new(tr(lang, "catalog.open"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetActiveView(ActiveView::LocalClusters));
                    })
                    .build(k),
            ),
    );

    let mut seen_providers = BTreeSet::new();
    for dev in &gui.local_dev_clusters {
        seen_providers.insert(dev.badge_label.clone());
    }
    if !seen_providers.is_empty() {
        let mut pills = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
        for p in seen_providers {
            pills = pills.child(status_pill(
                &p,
                classify_status_glyph(&p, HealthLevel::Healthy),
                theme.k8s.running,
                theme,
            ));
        }
        local_card = local_card.child(pills);
    }

    col()
        .w_full()
        .min_w(0.0)
        .gap(12.0)
        .child(ws_card)
        .child(local_card)
}

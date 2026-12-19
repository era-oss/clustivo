//! Core Clustivo Desktop IDE Shell: Cluster Hotbar, Unified Top Header Bar,
//! Grouped Sidebar Navigation, Main Content Area, Right Inspector Drawer,
//! Bottom Resizable Dock, and Root Overlay Stack.

use clustivo_i18n::tr;
use clustivo_types::{
    ClusterConnectionState, Language, NamespaceScope, ResourceCategory, ResourceKindRef, ThemeKind,
};
use rune::{
    Color, Cx, El, FieldMenuRequest, PopupMenuRequest, ScrollSpec, Spring, Tx, col, el, row,
    spacer, text,
};
use rune_kit::shell::{PaneMotion, SidebarToggle, SplitView, Toolbar};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar};

use crate::host::GuiHost;
use crate::state::{ActiveView, BottomDockTab, GuiAction, PaletteMode};
use crate::theme::{ClustivoTheme, resolve_cached_theme};
use crate::views::palette::{OverlayMenuHooks, mount_overlays};
use crate::views::{ViewRenderCtx, chip_pill, h_divider, status_pill};

/// Renders the complete Clustivo desktop shell shared between live Rune and headless `CpuPainter`.
pub fn render_shell<S: GuiHost>(
    host: &S,
    cx: &mut Cx<S>,
    popup_menu: Option<&PopupMenuRequest>,
    field_menu: Option<&FieldMenuRequest>,
    on_close_popup: fn(&mut S, Option<&str>, &mut Tx),
    on_close_field: fn(&mut S, Option<&str>, &mut Tx),
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let gui = host.gui();
    let reduced_motion = gui.config.reduced_motion || cx.is_reduced_motion();
    if reduced_motion {
        cx.reduced_motion(true);
    }

    let theme_arc = resolve_cached_theme(
        gui.config.theme,
        cx.system_dark(),
        gui.config.clamped_font_scale(),
    );
    let theme = &*theme_arc;
    let k = &theme.kit;
    let ctx = ViewRenderCtx::new(host, theme, reduced_motion, dispatch);

    let mut layer = Vec::new();
    let sidebar_el = render_sidebar(&ctx);
    let toolbar = build_toolbar(&ctx);
    let main_view = crate::views::render_active_view(&ctx, &mut layer);
    let inspector_el = crate::views::inspector::render(&ctx);

    let mut center_col = col()
        .key("clustivo-center")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .fill(k.c.bg_base);

    // High-visibility 3px Production crimson strip along top of workspace
    if gui.is_production(None) {
        center_col = center_col.child(
            el().key("prod-accent-strip")
                .w_full()
                .h(3.0)
                .fill(theme.k8s.prod_lock.fg)
                .a11y_hidden(),
        );
    }

    center_col = center_col.child(
        col()
            .key("clustivo-main-content")
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .min_h(0.0)
            .child(main_view),
    );

    if gui.bottom_dock_open {
        center_col = center_col
            .child(h_divider(k.c.border_base))
            .child(render_bottom_dock(&ctx));
    }

    // Bottom status bar strip (always visible; shows dock toggle, active cluster, PF count)
    center_col = center_col
        .child(h_divider(k.c.border_weak))
        .child(render_status_bar(&ctx));

    let motion = if reduced_motion {
        PaneMotion::new()
    } else {
        PaneMotion::new().spring(Spring::new(0.28, 0.0))
    };

    let split = SplitView::new(center_col)
        .sidebar(
            &gui.widgets.sidebar_pane,
            |s: &mut S| &mut s.gui_mut().widgets.sidebar_pane,
            sidebar_el,
        )
        .inspector(
            &gui.widgets.inspector_pane,
            |s: &mut S| &mut s.gui_mut().widgets.inspector_pane,
            inspector_el,
        )
        .toolbar(toolbar)
        .toolbar_in_panel()
        .titlebar_inset(cx.titlebar_inset())
        .sidebar_toggle(SidebarToggle::new().past_lights(14.0).in_header())
        .pane_motion(motion)
        .reduced_motion(reduced_motion)
        .build(k);

    let hotbar = render_hotbar(&ctx);

    let body = row()
        .key("clustivo-root")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .fill(k.c.bg_deep)
        .child(hotbar)
        .child(el().w(1.0).h_full().fill(k.c.border_weak).a11y_hidden())
        .child(col().grow(1.0).h_full().min_w(0.0).min_h(0.0).child(split));

    mount_overlays(
        &ctx,
        OverlayMenuHooks {
            popup_menu,
            field_menu,
            on_close_popup,
            on_close_field,
        },
        &mut layer,
    );

    rune_kit::root(body, layer)
}

/// Leftmost pinned Cluster Hotbar rail with initials, connection dot, and Prod/RO badges.
fn render_hotbar<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let hotbar_ids = gui.hotbar_clusters();

    let mut rail = col()
        .key("clustivo-hotbar")
        .w(56.0)
        .h_full()
        .py(10.0)
        .px(6.0)
        .gap(8.0)
        .items_center()
        .fill(k.c.bg_deep)
        .child(
            col()
                .key("hotbar-brand")
                .size(38.0, 38.0)
                .center()
                .radius(10.0)
                .fill(k.c.text_accent.alpha(0.16))
                .border(1.0, k.c.text_accent)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Pulse));
                })
                .child(
                    text("CL")
                        .font(theme.ty_section)
                        .color(k.c.text_accent)
                        .a11y_hidden(),
                ),
        )
        .child(h_divider(k.c.border_weak));

    for (idx, cid) in hotbar_ids.iter().enumerate() {
        let is_active = gui.active_cluster.as_ref() == Some(cid);
        let is_in_merged = gui.selected_clusters.contains(cid);
        let is_prod = gui.is_production(Some(cid));
        let is_ro = gui.is_read_only(Some(cid));
        let initials = gui.cluster_initials(cid);
        let name = gui.cluster_display_name(cid);

        let conn_dot_color = gui
            .clusters
            .get(cid)
            .map(|cs| match &cs.entry.connection_state {
                ClusterConnectionState::Connected => theme.k8s.running.fg,
                ClusterConnectionState::Connecting => theme.k8s.pending.fg,
                ClusterConnectionState::SignInNeeded(_) | ClusterConnectionState::Error(_) => {
                    theme.k8s.failed.fg
                }
                ClusterConnectionState::Disconnected => theme.k8s.neutral.fg,
            })
            .unwrap_or(theme.k8s.neutral.fg);

        let border_col = if is_prod {
            theme.k8s.prod_lock.fg
        } else if is_active {
            k.c.text_accent
        } else if is_in_merged {
            theme.k8s.running.fg
        } else {
            k.c.border_weak
        };

        let click_cid = cid.clone();
        let mut badge_row = row().gap(2.0).justify_center().center_y();
        badge_row = badge_row.child(
            el().size(6.0, 6.0)
                .radius(3.0)
                .fill(conn_dot_color)
                .a11y_hidden(),
        );
        if is_ro {
            badge_row = badge_row.child(
                text("RO")
                    .font(theme.ty_overline)
                    .color(theme.k8s.read_only.fg)
                    .a11y_hidden(),
            );
        } else if is_prod {
            badge_row = badge_row.child(
                text("P")
                    .font(theme.ty_overline)
                    .color(theme.k8s.prod_lock.fg)
                    .a11y_hidden(),
            );
        }

        rail = rail.child(
            col()
                .key(format!("hotbar-cluster-{}", cid.0))
                .role("button")
                .label(format!("Cluster {} (Ctrl+{})", name, idx + 1))
                .size(42.0, 44.0)
                .center()
                .gap(2.0)
                .radius(8.0)
                .fill(if is_active {
                    k.c.layer_02
                } else {
                    k.c.layer_01
                })
                .border(if is_active || is_prod { 1.5 } else { 1.0 }, border_col)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    if tx.mods().shift {
                        dispatch(s, tx, GuiAction::ToggleMultiCluster(click_cid.clone()));
                    } else {
                        dispatch(s, tx, GuiAction::SelectCluster(click_cid.clone()));
                    }
                })
                .child(
                    text(initials)
                        .font(theme.ty_mono_num)
                        .color(if is_active {
                            k.c.text_base
                        } else {
                            k.c.text_muted
                        })
                        .a11y_hidden(),
                )
                .child(badge_row),
        );
    }

    rail = rail
        .child(spacer())
        .child(
            col()
                .key("hotbar-shortcuts-btn")
                .role("button")
                .label("Keyboard Shortcuts")
                .size(36.0, 32.0)
                .center()
                .radius(6.0)
                .fill(k.c.layer_01)
                .border(1.0, k.c.border_weak)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleShortcutsHelp);
                })
                .child(text("?").font(theme.ty_mono_num).color(k.c.text_muted)),
        )
        .child(
            col()
                .key("hotbar-settings-btn")
                .role("button")
                .label("Settings")
                .size(36.0, 32.0)
                .center()
                .radius(6.0)
                .fill(if gui.active_view == ActiveView::Settings {
                    k.c.layer_02
                } else {
                    k.c.layer_01
                })
                .border(1.0, k.c.border_weak)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Settings));
                })
                .child(text("⚙").font(theme.ty_mono_num).color(k.c.text_muted)),
        );

    rail
}

/// Unified single Toolbar header inside `SplitView::toolbar`.
fn build_toolbar<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> Toolbar {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let cluster_label = gui
        .active_cluster
        .as_ref()
        .map(|cid| gui.cluster_display_name(cid))
        .unwrap_or_else(|| "No Cluster".to_owned());

    let view_title = if gui.active_view == ActiveView::Workloads {
        format!("{} › {}", cluster_label, gui.active_kind.plural)
    } else {
        format!(
            "{} › {}",
            cluster_label,
            tr(lang, gui.active_view.i18n_key())
        )
    };

    let mut title_row = row().gap(8.0).center_y().shrink().min_w(0.0).child(
        text(view_title)
            .key("header-view-title")
            .font(theme.ty_page_title)
            .color(k.c.text_base)
            .truncate()
            .shrink()
            .min_w(0.0),
    );

    if gui.is_production(None) {
        title_row = title_row.child(status_pill(
            tr(lang, "shell.prod_badge"),
            theme.k8s.prod_lock,
            theme,
        ));
    }

    // Namespace quick cycle pill (`All NS` or active namespace)
    let ns_label = match &gui.namespace_scope {
        NamespaceScope::All => "All NS".to_owned(),
        NamespaceScope::Named(n) => format!("ns: {n}"),
        NamespaceScope::Multiple(list) => format!("ns ({})", list.len()),
    };
    let next_ns = next_namespace_scope(gui);
    let ns_btn = Button::new(ns_label)
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SelectNamespace(next_ns.clone()));
        })
        .build(k)
        .key("header-namespace-btn");

    // Global Read-Only Lock Pill
    let ro_active = gui.is_read_only(None);
    let ro_btn = Button::new(if ro_active {
        "🔒 RO".to_owned()
    } else {
        "RW".to_owned()
    })
    .variant(if ro_active {
        ButtonVariant::Outline
    } else {
        ButtonVariant::Ghost
    })
    .control_size(ControlSize::Small)
    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
        dispatch(s, tx, GuiAction::ToggleGlobalReadOnly);
    })
    .build(k)
    .key("header-ro-lock-btn");

    // Error Zoom Pill
    let ez_btn = Button::new(if gui.error_zoom {
        "Errors ●"
    } else {
        "Errors"
    })
    .variant(if gui.error_zoom {
        ButtonVariant::Danger
    } else {
        ButtonVariant::Ghost
    })
    .control_size(ControlSize::Small)
    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
        dispatch(s, tx, GuiAction::ToggleErrorZoom);
    })
    .build(k)
    .key("header-error-zoom-btn");

    // Command Palette (`:` / `Ctrl+K`) Trigger
    let palette_btn = Button::new("⌘K")
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::OpenPalette(PaletteMode::CommandPalette));
        })
        .build(k)
        .key("header-palette-btn");

    // Quick Theme Cycle & EN/VI Language Toggle
    let next_theme = match gui.config.theme {
        ThemeKind::Adaptive => ThemeKind::StudioLight,
        ThemeKind::StudioLight => ThemeKind::HighContrast,
        ThemeKind::HighContrast => ThemeKind::K9sDense,
        ThemeKind::K9sDense => ThemeKind::Adaptive,
    };
    let theme_btn = Button::new(match gui.config.theme {
        ThemeKind::Adaptive => "Dark",
        ThemeKind::StudioLight => "Light",
        ThemeKind::HighContrast => "AAA",
        ThemeKind::K9sDense => "k9s",
    })
    .variant(ButtonVariant::Ghost)
    .control_size(ControlSize::Small)
    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
        dispatch(s, tx, GuiAction::SetTheme(next_theme));
    })
    .build(k)
    .key("header-theme-btn");

    let next_lang = match lang {
        Language::En => Language::Vi,
        Language::Vi => Language::En,
    };
    let lang_btn = Button::new(lang.code().to_ascii_uppercase())
        .variant(ButtonVariant::Ghost)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SetLanguage(next_lang));
        })
        .build(k)
        .key("header-lang-btn");

    let trailing = row()
        .gap(5.0)
        .center_y()
        .shrink()
        .child(ns_btn)
        .child(ez_btn)
        .child(ro_btn)
        .child(palette_btn)
        .child(theme_btn)
        .child(lang_btn);

    Toolbar::new().leading(title_row).trailing(trailing)
}

fn next_namespace_scope(gui: &crate::state::GuiState) -> NamespaceScope {
    let namespaces = gui
        .active_cluster_state()
        .map(|c| c.namespaces.as_slice())
        .unwrap_or(&[]);
    if namespaces.is_empty() {
        return NamespaceScope::All;
    }
    match &gui.namespace_scope {
        NamespaceScope::All => NamespaceScope::Named(namespaces[0].clone()),
        NamespaceScope::Named(cur) => {
            if let Some(pos) = namespaces.iter().position(|n| n == cur)
                && pos + 1 < namespaces.len()
            {
                NamespaceScope::Named(namespaces[pos + 1].clone())
            } else {
                NamespaceScope::All
            }
        }
        NamespaceScope::Multiple(_) => NamespaceScope::All,
    }
}

/// Grouped Sidebar Navigation (Overview, K8s Resources by category + counts, CRDs, Intelligence).
fn render_sidebar<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let kinds = gui.available_kinds();

    let mut nav = col()
        .key("clustivo-sidebar")
        .w_full()
        .min_w(0.0)
        .padding(10.0)
        .gap(10.0);

    // Overview & Intelligence views
    nav = nav.child(sidebar_group_header("OVERVIEW & INSIGHTS", theme));
    let insight_views = [
        (ActiveView::Pulse, tr(lang, "nav.pulse"), None),
        (ActiveView::Topology, tr(lang, "nav.topology"), None),
        (ActiveView::NodeTopology, "Node Topology", None),
        (ActiveView::XRay, tr(lang, "nav.xray"), None),
        (ActiveView::Helm, tr(lang, "nav.helm"), None),
        (ActiveView::Sanitizer, tr(lang, "nav.sanitizer"), None),
        (ActiveView::Capacity, tr(lang, "nav.capacity"), None),
        (ActiveView::Rbac, tr(lang, "nav.rbac"), None),
        (ActiveView::Reachability, tr(lang, "nav.reachability"), None),
        (ActiveView::Timeline, "Timeline", None),
    ];
    let mut insight_col = col().w_full().min_w(0.0).gap(2.0);
    for (view, label, badge) in insight_views {
        let active = gui.active_view == view;
        insight_col = insight_col.child(sidebar_nav_item(
            &format!("nav-view-{view:?}"),
            label,
            badge,
            active,
            theme,
            move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetActiveView(view));
            },
        ));
    }
    nav = nav.child(insight_col);

    // K8s Resource Categories with live item counts
    let categories = [
        (ResourceCategory::Workloads, tr(lang, "nav.workloads")),
        (ResourceCategory::Networking, tr(lang, "nav.networking")),
        (ResourceCategory::Config, tr(lang, "nav.config")),
        (ResourceCategory::Storage, tr(lang, "nav.storage")),
        (ResourceCategory::Cluster, tr(lang, "nav.cluster")),
        (ResourceCategory::Rbac, tr(lang, "nav.rbac")),
        (ResourceCategory::Dra, "DRA & Accelerators"),
        (ResourceCategory::Custom, tr(lang, "nav.crds")),
    ];

    for (cat, heading) in categories {
        let cat_kinds: Vec<&ResourceKindRef> =
            kinds.iter().filter(|rk| rk.category == cat).collect();
        if cat_kinds.is_empty() {
            continue;
        }
        nav = nav.child(sidebar_group_header(&heading.to_ascii_uppercase(), theme));
        let mut group_col = col().w_full().min_w(0.0).gap(2.0);
        for rk in cat_kinds {
            let count = gui.count_for_kind(rk);
            let active = gui.active_view == ActiveView::Workloads
                && gui.active_kind.canonical_key() == rk.canonical_key();
            let rk_cloned = (*rk).clone();
            let badge = (count > 0).then(|| count.to_string());
            group_col = group_col.child(sidebar_nav_item(
                &format!("nav-kind-{}", rk.plural),
                &rk.kind,
                badge,
                active,
                theme,
                move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SelectResourceKind(rk_cloned.clone()));
                },
            ));
        }
        nav = nav.child(group_col);
    }

    col()
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .fill(k.c.bg_deep)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(nav)
        .scroll_bar(k)
}

fn sidebar_group_header(label: &str, theme: &ClustivoTheme) -> El {
    text(label)
        .font(theme.ty_overline)
        .color(theme.kit.c.text_faint)
        .px(8.0)
        .pt(4.0)
        .truncate()
        .shrink()
        .min_w(0.0)
}

fn sidebar_nav_item<S: GuiHost>(
    key_id: &str,
    label: &str,
    badge: Option<String>,
    active: bool,
    theme: &ClustivoTheme,
    on_press: impl Fn(&mut S, &mut Tx) + 'static,
) -> El {
    let k = &theme.kit;
    let mut r = row()
        .key(key_id.to_owned())
        .role("button")
        .label(label.to_owned())
        .w_full()
        .min_w(0.0)
        .px(8.0)
        .py(if theme.dense { 4.0 } else { 6.0 })
        .gap(6.0)
        .center_y()
        .radius(6.0)
        .fill(if active {
            k.c.layer_02
        } else {
            Color::TRANSPARENT
        })
        .border(
            1.0,
            if active {
                k.c.border_base
            } else {
                Color::TRANSPARENT
            },
        )
        .on_press_tx(on_press)
        .child(
            text(label)
                .font(if active {
                    k.ty.small_medium
                } else {
                    k.ty.small
                })
                .color(if active {
                    k.c.text_base
                } else {
                    k.c.text_muted
                })
                .truncate()
                .grow(1.0)
                .min_w(0.0),
        );
    if let Some(b) = badge {
        r = r.child(chip_pill(&b, theme));
    }
    r
}

/// Bottom Resizable Dock routing to Logs, Terminal, PortForwards, MinimizedDrawers, and Audit.
fn render_bottom_dock<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let mut tabs = row()
        .key("bottom-dock-tabs")
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(5.0)
        .gap(6.0)
        .center_y()
        .fill(k.c.bg_deep);

    let dock_builtins = [
        (BottomDockTab::Logs, tr(lang, "nav.logs").to_owned()),
        (BottomDockTab::Terminal, tr(lang, "nav.terminal").to_owned()),
        (
            BottomDockTab::PortForwards,
            format!(
                "{} ({})",
                tr(lang, "nav.port_forwards"),
                gui.port_forwards.len()
            ),
        ),
        (
            BottomDockTab::Audit,
            format!("Audit ({})", gui.audit_log.len()),
        ),
    ];

    for (tab, label) in dock_builtins {
        let active = gui.bottom_dock_tab == tab;
        let t_click = tab.clone();
        tabs = tabs.child(
            Button::new(label)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetBottomDockTab(t_click.clone()));
                })
                .build(k),
        );
    }

    // Minimized Inspector Drawers mounted as Bottom Dock Tabs!
    for drawer in &gui.minimized_drawers {
        let tab_enum = BottomDockTab::MinimizedDrawer(drawer.id.clone());
        let active = gui.bottom_dock_tab == tab_enum;
        tabs = tabs.child(
            Button::new(format!("🗗 {}", drawer.title))
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetBottomDockTab(tab_enum.clone()));
                })
                .build(k)
                .key(format!("dock-min-drawer-{}", drawer.id)),
        );
    }

    let cur_h = gui.bottom_dock_height;
    tabs = tabs
        .child(spacer())
        .child(
            Button::new("−")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ResizeBottomDock(cur_h - 48.0));
                })
                .build(k),
        )
        .child(
            Button::new("+")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ResizeBottomDock(cur_h + 48.0));
                })
                .build(k),
        )
        .child(
            Button::new("×")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleBottomDock);
                })
                .build(k)
                .key("bottom-dock-close-btn"),
        );

    let dock_body = match &gui.bottom_dock_tab {
        BottomDockTab::Logs => crate::views::logs::render(ctx),
        BottomDockTab::Terminal => crate::views::terminal::render(ctx),
        BottomDockTab::PortForwards => crate::views::port_forward::render(ctx),
        BottomDockTab::MinimizedDrawer(id) => {
            if let Some(tab) = gui.minimized_drawers.iter().find(|d| &d.id == id) {
                crate::views::inspector::render_minimized_dock_tab(ctx, tab)
            } else {
                crate::views::logs::render(ctx)
            }
        }
        BottomDockTab::Audit => render_audit_dock(ctx),
    };

    col()
        .key("clustivo-bottom-dock")
        .w_full()
        .h(gui.bottom_dock_height)
        .min_w(0.0)
        .fill(k.c.bg_base)
        .child(tabs)
        .child(h_divider(k.c.border_weak))
        .child(
            col()
                .w_full()
                .grow(1.0)
                .min_w(0.0)
                .min_h(0.0)
                .child(dock_body),
        )
}

fn render_audit_dock<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;

    if gui.audit_log.is_empty() {
        return crate::views::empty_state(
            "No Mutation Audit Entries Yet",
            "Every mutation or SafetyGuard block in this session is recorded here.",
            theme,
        );
    }

    let mut list = col().w_full().min_w(0.0).padding(10.0).gap(6.0);
    for entry in gui.audit_log.iter().take(50) {
        let colors = if entry.ok {
            theme.k8s.running
        } else {
            theme.k8s.failed
        };
        list = list.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .child(status_pill(&entry.action, colors, theme))
                .child(chip_pill(&entry.cluster_id.0, theme))
                .child(
                    text(entry.summary.clone())
                        .font(k.ty.small)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                ),
        );
    }

    col()
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(list)
        .scroll_bar(k)
}

fn render_status_bar<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let mode_tag = if gui.demo_mode { "DEMO" } else { "LIVE" };
    let pf_count = gui.port_forwards.len();
    let min_count = gui.minimized_drawers.len();

    let mut bar = row()
        .key("clustivo-status-bar")
        .w_full()
        .h(28.0)
        .min_w(0.0)
        .px(12.0)
        .gap(10.0)
        .center_y()
        .fill(k.c.bg_deep)
        .child(chip_pill(mode_tag, theme))
        .child(
            text(gui.status_message.clone())
                .font(k.ty.small)
                .color(k.c.text_muted)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(spacer());

    if min_count > 0 {
        bar = bar.child(chip_pill(&format!("{min_count} minimized"), theme));
    }

    bar = bar
        .child(
            Button::new(format!("Port-Forwards ({pf_count})"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetBottomDockTab(BottomDockTab::PortForwards),
                    );
                })
                .build(k)
                .key("status-pf-btn"),
        )
        .child(
            Button::new(if gui.bottom_dock_open {
                format!("▾ {}", tr(lang, "shell.toggle_dock"))
            } else {
                format!("▴ {}", tr(lang, "shell.toggle_dock"))
            })
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleBottomDock);
            })
            .build(k)
            .key("status-dock-toggle-btn"),
        );

    bar
}

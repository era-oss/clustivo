//! Core Clustivo Desktop IDE Shell: Cluster Hotbar (w/ right-click quick actions),
//! 64px Collapsible Icon Rail w/ flyouts, Developer/Operator Persona Sidebar w/ CRD domain tree,
//! Unified Toolbar w/ Searchable Namespace Picker, Multi-Tab Strip & Split Pane,
//! `Sign-in needed` Device-Code Banner, F-17 Auto-Update Banner, Bottom Dock, and Status Bar.

use std::collections::BTreeMap;

use clustivo_i18n::{tr, tr_fmt};
use clustivo_types::{
    ClusterConnectionState, Language, NamespaceScope, ResourceCategory, ResourceKindRef,
    SidebarPersona, ThemeKind, UpdateState,
};
use rune::{
    Color, Cx, El, FieldMenuRequest, PopupMenuRequest, ScrollSpec, Spring, Tx, col, el, row,
    spacer, text,
};
use rune_kit::shell::{PaneMotion, SidebarToggle, SplitView, Toolbar};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, TextInput};

use crate::host::GuiHost;
use crate::state::{
    ActiveView, BottomDockTab, GuiAction, PaletteMode, crd_domain_for_group, parse_sign_in_hint,
    strip_distro_version,
};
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
    let root_size = cx.layout_size("clustivo-root").unwrap_or([1280.0, 800.0]);
    let topology_pane_size = cx
        .layout_size("topology-canvas-frame")
        .filter(|s| s[0] >= 120.0 && s[1] >= 120.0)
        .unwrap_or([
            (root_size[0] - 280.0).max(320.0),
            (root_size[1] - 200.0).max(260.0),
        ]);
    let inspector_width = cx
        .layout_size("inspector-drawer")
        .map(|s| s[0])
        .filter(|w| *w >= 120.0)
        .unwrap_or(if root_size[0] <= 1024.0 { 360.0 } else { 480.0 });
    let ctx = ViewRenderCtx::new(
        host,
        theme,
        reduced_motion,
        topology_pane_size,
        inspector_width,
        dispatch,
    );

    let mut layer = Vec::new();
    let sidebar_el = render_sidebar(&ctx);
    let toolbar = build_toolbar(&ctx);
    let primary_view = crate::views::render_active_view(&ctx, &mut layer);
    let inspector_el = crate::views::inspector::render(&ctx);

    let main_view = if gui.split_pane_open {
        let secondary_view =
            crate::views::render_view_by_kind(gui.split_secondary_view, &ctx, &mut layer);
        let sec_header = render_split_secondary_header(&ctx);
        row()
            .key("clustivo-split-panes")
            .w_full()
            .h_full()
            .min_w(0.0)
            .min_h(0.0)
            .child(
                col()
                    .grow(1.0)
                    .h_full()
                    .min_w(0.0)
                    .min_h(0.0)
                    .child(primary_view),
            )
            .child(el().w(1.0).h_full().fill(k.c.border_base).a11y_hidden())
            .child(
                col()
                    .grow(1.0)
                    .h_full()
                    .min_w(0.0)
                    .min_h(0.0)
                    .child(sec_header)
                    .child(h_divider(k.c.border_weak))
                    .child(
                        col()
                            .w_full()
                            .grow(1.0)
                            .min_w(0.0)
                            .min_h(0.0)
                            .child(secondary_view),
                    ),
            )
    } else {
        primary_view
    };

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

    // F-17 Non-Intrusive Auto-Update / Rollback Banner
    if let Some(banner) = render_update_banner(&ctx) {
        center_col = center_col.child(banner).child(h_divider(k.c.border_weak));
    }

    // F-01.8 Sign-in needed device-code / exec-plugin stderr banner
    if let Some(signin_banner) = render_sign_in_banner(&ctx) {
        center_col = center_col
            .child(signin_banner)
            .child(h_divider(k.c.border_weak));
    }

    // Multi-Tab Workspace Strip + Split Pane toggle (`F-02.1`)
    center_col = center_col
        .child(render_workspace_tab_strip(&ctx))
        .child(h_divider(k.c.border_muted));

    let mut main_content_el = col()
        .key("clustivo-main-content")
        .role("region")
        .label(tr(ctx.lang, "app.name"))
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .min_h(0.0)
        .child(main_view);

    // Click-outside Inspector Drawer close when unpinned (`F-06.1`).
    // Child interactive controls (table rows, buttons) consume clicks before bubbling here.
    if gui.inspector.open && gui.inspector_click_outside_close {
        main_content_el = main_content_el.on_press_tx(move |s: &mut S, tx: &mut Tx| {
            if s.gui().inspector.open && s.gui().inspector_click_outside_close {
                dispatch(s, tx, GuiAction::CloseInspector);
            }
        });
    }

    center_col = center_col.child(main_content_el);

    if gui.bottom_dock_open {
        center_col = center_col
            .child(h_divider(k.c.border_base))
            .child(render_bottom_dock(&ctx));
    }

    // Bottom status bar strip (always visible; shows dock toggle, active cluster, PF count, updater)
    center_col = center_col
        .child(h_divider(k.c.border_weak))
        .child(render_status_bar(&ctx));

    let motion = if reduced_motion {
        PaneMotion::new()
    } else {
        PaneMotion::new().spring(Spring::new(0.28, 0.0))
    };

    let split = if gui.sidebar_icon_rail {
        SplitView::new(center_col)
            .inspector(
                &gui.widgets.inspector_pane,
                |s: &mut S| &mut s.gui_mut().widgets.inspector_pane,
                inspector_el,
            )
            .toolbar(toolbar)
            .toolbar_in_panel()
            .titlebar_inset(cx.titlebar_inset())
            .pane_motion(motion)
            .reduced_motion(reduced_motion)
            .build(k)
    } else {
        SplitView::new(center_col)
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
            .sidebar_toggle(
                SidebarToggle::new()
                    .past_lights(14.0)
                    .in_header()
                    .unread(gui.unread_error_count > 0),
            )
            .pane_motion(motion)
            .reduced_motion(reduced_motion)
            .build(k)
    };

    let hotbar = render_hotbar(&ctx);

    let mut body = row()
        .key("clustivo-root")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .fill(k.c.bg_deep)
        .child(hotbar)
        .child(el().w(1.0).h_full().fill(k.c.border_weak).a11y_hidden());

    if gui.sidebar_icon_rail {
        body = body
            .child(render_icon_rail(&ctx, &mut layer))
            .child(el().w(1.0).h_full().fill(k.c.border_weak).a11y_hidden());
    }

    body = body.child(col().grow(1.0).h_full().min_w(0.0).min_h(0.0).child(split));

    // Floating Shell Popovers: Searchable Namespace Picker & Hotbar Cluster Quick-Action Menu
    mount_namespace_picker_popover(&ctx, &mut layer);
    mount_hotbar_quick_menu(&ctx, &mut layer);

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

/// F-17 Auto-Update / Rollback Top Banner.
fn render_update_banner<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> Option<El> {
    let gui = ctx.gui;
    if !gui.should_show_update_banner() {
        return None;
    }
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    if let Some((ver, reason)) = &gui.update_rollback_notice {
        let msg = tr_fmt(
            lang,
            "update.rollback_body",
            &[("ver", ver), ("reason", reason)],
        );
        return Some(
            row()
                .key("update-rollback-banner")
                .w_full()
                .min_w(0.0)
                .px(12.0)
                .py(7.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .fill(theme.k8s.failed.bg)
                .child(status_pill(
                    tr(lang, "update.rollback_title"),
                    theme.k8s.failed,
                    theme,
                ))
                .child(
                    text(msg)
                        .font(k.ty.small)
                        .color(k.c.text_base)
                        .wrap()
                        .grow(1.0)
                        .min_w(180.0),
                )
                .child(
                    Button::new(tr(lang, "action.close"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::DismissRollbackNotice);
                        })
                        .build(k),
                ),
        );
    }

    match &gui.update_state {
        UpdateState::Available(info) => {
            let label = tr_fmt(lang, "update.available", &[("ver", &info.latest_version)]);
            Some(
                row()
                    .key("update-available-banner")
                    .w_full()
                    .min_w(0.0)
                    .px(12.0)
                    .py(6.0)
                    .gap(8.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .fill(k.c.info.bg)
                    .child(status_pill(&label, k.c.info, theme))
                    .child(
                        text(format!(
                            "v{} → v{} • Verified via Minisign Ed25519 + SHA-256",
                            info.current_version, info.latest_version
                        ))
                        .font(k.ty.small)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .min_w(140.0),
                    )
                    .child(
                        Button::new(tr(lang, "shell.whats_new_update"))
                            .variant(ButtonVariant::Submit)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::OpenUpdateModal);
                            })
                            .build(k)
                            .key("update-banner-open-modal-btn"),
                    )
                    .child(
                        Button::new(tr(lang, "update.remind_later_btn"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::DismissUpdateBanner);
                            })
                            .build(k),
                    ),
            )
        }
        UpdateState::Downloading(prog) => {
            let p = gui.update_progress.as_ref().unwrap_or(prog);
            let pct = (p.overall_fraction() * 100.0).round() as u32;
            Some(
                row()
                    .key("update-downloading-banner")
                    .w_full()
                    .min_w(0.0)
                    .px(12.0)
                    .py(6.0)
                    .gap(8.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .fill(k.c.info.bg)
                    .child(status_pill(
                        tr(lang, "update.stage.downloading"),
                        k.c.info,
                        theme,
                    ))
                    .child(
                        text(format!("{pct}% • {}", p.detail))
                            .font(k.ty.small)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .min_w(120.0),
                    )
                    .child(
                        Button::new(tr(lang, "update.open_modal_btn"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::OpenUpdateModal);
                            })
                            .build(k),
                    )
                    .child(
                        Button::new(tr(lang, "update.cancel_download_btn"))
                            .variant(ButtonVariant::Danger)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::CancelUpdate);
                            })
                            .build(k)
                            .key("update-banner-cancel-btn"),
                    ),
            )
        }
        UpdateState::Verifying { detail } => Some(
            row()
                .key("update-verifying-banner")
                .w_full()
                .min_w(0.0)
                .px(12.0)
                .py(6.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .fill(k.c.info.bg)
                .child(status_pill(
                    tr(lang, "update.stage.verifying"),
                    k.c.info,
                    theme,
                ))
                .child(
                    text(detail.clone())
                        .font(k.ty.small)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .min_w(120.0),
                )
                .child(
                    Button::new(tr(lang, "update.cancel_download_btn"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::CancelUpdate);
                        })
                        .build(k)
                        .key("update-banner-cancel-verify-btn"),
                ),
        ),
        UpdateState::StagedReady { target_version, .. } => Some(
            row()
                .key("update-staged-banner")
                .w_full()
                .min_w(0.0)
                .px(12.0)
                .py(6.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .fill(theme.k8s.running.bg)
                .child(status_pill(
                    tr(lang, "update.stage.completed"),
                    theme.k8s.running,
                    theme,
                ))
                .child(
                    text(format!(
                        "Clustivo v{target_version} verified & staged. Ready to restart."
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_base)
                    .truncate()
                    .grow(1.0)
                    .min_w(140.0),
                )
                .child(
                    Button::new(tr(lang, "update.restart_now_btn"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::OpenUpdateModal);
                        })
                        .build(k),
                ),
        ),
        UpdateState::ExternallyManaged {
            origin,
            release: Some(info),
        } => {
            let mgr = origin.manager_name().unwrap_or("package manager");
            Some(
                row()
                    .key("update-external-banner")
                    .w_full()
                    .min_w(0.0)
                    .px(12.0)
                    .py(6.0)
                    .gap(8.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .fill(theme.k8s.pending.bg)
                    .child(status_pill(
                        &tr_fmt(lang, "update.external_title", &[("manager", mgr)]),
                        theme.k8s.pending,
                        theme,
                    ))
                    .child(
                        text(format!("Clustivo v{} available", info.latest_version))
                            .font(k.ty.small)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .min_w(120.0),
                    )
                    .child(
                        Button::new(tr(lang, "update.copy_command_btn"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::OpenUpdateModal);
                            })
                            .build(k),
                    )
                    .child(
                        Button::new("×")
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::DismissUpdateBanner);
                            })
                            .build(k)
                            .label(tr(lang, "a11y.close_dialog")),
                    ),
            )
        }
        _ => None,
    }
}

/// F-01.8 Sign-in needed banner quoting stderr + extracted device-code & browser SSO URL.
fn render_sign_in_banner<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> Option<El> {
    let gui = ctx.gui;
    let cs = gui.active_cluster_state()?;
    let ClusterConnectionState::SignInNeeded(detail) = &cs.entry.connection_state else {
        return None;
    };
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let hint = parse_sign_in_hint(detail);
    let cid = cs.entry.cluster_id.clone();

    let mut bar = row()
        .key("sign-in-needed-banner")
        .w_full()
        .min_w(0.0)
        .px(12.0)
        .py(7.0)
        .gap(8.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .fill(theme.k8s.pending.bg)
        .child(status_pill(
            tr(lang, "cluster.sign_in_needed"),
            theme.k8s.failed,
            theme,
        ))
        .child(
            text(hint.detail.clone())
                .font(k.ty.small)
                .color(k.c.text_base)
                .wrap()
                .grow(1.0)
                .min_w(160.0),
        );

    if let Some(code) = hint.device_code {
        let copy_code = code.clone();
        bar = bar.child(
            Button::new(format!("Copy Code: {code}"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::CopyText {
                            label: "Device Code".to_owned(),
                            text: copy_code.clone(),
                            sensitive: false,
                        },
                    );
                })
                .build(k),
        );
    }

    if let Some(url) = hint.url {
        bar = bar.child(
            Button::new(tr(lang, "shell.open_sign_in_page"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::OpenExternalUrl(url.clone()));
                })
                .build(k),
        );
    }

    bar = bar.child(
        Button::new(tr(lang, "cluster.reauth"))
            .variant(ButtonVariant::Submit)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ReauthCluster(cid.clone()));
            })
            .build(k)
            .key("sign-in-reauth-btn"),
    );

    Some(bar)
}

/// Multi-tab `TabStrip` bar + Split Pane toggle (`F-02.1`).
fn render_workspace_tab_strip<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let mut strip = row()
        .key("clustivo-workspace-tabs")
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(4.0)
        .gap(5.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .fill(k.c.bg_deep);

    for tab in &gui.workspace_tabs {
        let active = tab.id == gui.active_tab_id;
        let sel_id = tab.id.clone();
        let close_id = tab.id.clone();
        let mut pill = row()
            .key(format!("workspace-tab-{}", tab.id))
            .gap(4.0)
            .px(8.0)
            .py(3.0)
            .radius(6.0)
            .center_y()
            .fill(if active { k.c.layer_02 } else { k.c.layer_01 })
            .border(
                1.0,
                if active {
                    k.c.text_accent
                } else {
                    k.c.border_weak
                },
            )
            .child(
                row()
                    .role("button")
                    .label(format!("Tab {}", tab.title))
                    .gap(5.0)
                    .center_y()
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SelectWorkspaceTab(sel_id.clone()));
                    })
                    .child(
                        el().size(5.0, 5.0)
                            .radius(3.0)
                            .fill(if active {
                                k.c.text_accent
                            } else {
                                k.c.text_faint
                            })
                            .a11y_hidden(),
                    )
                    .child(
                        text(tab.title.clone())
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
                            .shrink()
                            .min_w(0.0),
                    ),
            );
        if gui.workspace_tabs.len() > 1 {
            pill = pill.child(
                text("×")
                    .role("button")
                    .label(format!("{}: {}", tr(lang, "a11y.close_tab"), tab.title))
                    .font(k.ty.small)
                    .color(k.c.text_faint)
                    .px(3.0)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CloseWorkspaceTab(close_id.clone()));
                    }),
            );
        }
        strip = strip.child(pill);
    }

    strip = strip
        .child(
            Button::new("+")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::NewWorkspaceTab);
                })
                .build(k)
                .key("workspace-new-tab-btn")
                .label(tr(lang, "a11y.new_tab")),
        )
        .child(spacer())
        .child(
            Button::new(if gui.split_pane_open {
                format!("◫ {} (ON)", tr(lang, "shell.split_pane"))
            } else {
                format!("◫ {}", tr(lang, "shell.split_pane"))
            })
            .variant(if gui.split_pane_open {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Ghost
            })
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleSplitPane);
            })
            .build(k)
            .key("workspace-split-pane-btn"),
        );

    strip
}

fn render_split_secondary_header<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;

    let choices = [
        (ActiveView::Pulse, "Pulse"),
        (ActiveView::Topology, "Map"),
        (ActiveView::Timeline, "Timeline"),
        (ActiveView::Fleet, "Fleet"),
        (ActiveView::Catalog, "Catalog"),
    ];
    let mut bar = row()
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(4.0)
        .gap(4.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .fill(k.c.layer_01)
        .child(
            text(tr(ctx.lang, "shell.split_pane_label"))
                .font(theme.ty_overline)
                .color(k.c.text_muted),
        );
    for (v, lbl) in choices {
        let active = gui.split_secondary_view == v;
        bar = bar.child(
            Button::new(lbl)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetSplitSecondaryView(v));
                })
                .build(k),
        );
    }
    bar.child(spacer()).child(
        Button::new("×")
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleSplitPane);
            })
            .build(k)
            .label(tr(ctx.lang, "a11y.close_dialog")),
    )
}

/// 64px Collapsed Icon Rail (`F-02.1`) with keyboard/mouse flyout sections.
fn render_icon_rail<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let rail_items: &[(&str, &str, ActiveView)] = &[
        ("CAT", tr(lang, "nav.catalog"), ActiveView::Catalog),
        ("FLT", tr(lang, "nav.fleet"), ActiveView::Fleet),
        ("PLS", tr(lang, "nav.pulse"), ActiveView::Pulse),
        ("RES", tr(lang, "nav.workloads"), ActiveView::Workloads),
        ("MAP", tr(lang, "nav.topology"), ActiveView::Topology),
        ("HLM", tr(lang, "nav.helm"), ActiveView::Helm),
        ("SAN", tr(lang, "nav.sanitizer"), ActiveView::Sanitizer),
        ("CAP", tr(lang, "nav.capacity"), ActiveView::Capacity),
        ("SEC", tr(lang, "nav.security"), ActiveView::Security),
        ("ERR", tr(lang, "nav.error_logs"), ActiveView::ErrorLogs),
    ];

    let mut rail = col()
        .key("clustivo-icon-rail")
        .w(64.0)
        .h_full()
        .py(10.0)
        .px(6.0)
        .gap(6.0)
        .items_center()
        .fill(k.c.bg_deep)
        .child(
            Button::new("»")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .help(tr(lang, "shell.icon_rail"))
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleSidebarIconRail);
                })
                .build(k)
                .key("icon-rail-expand-btn")
                .label(tr(lang, "a11y.expand_sidebar")),
        )
        .child(h_divider(k.c.border_weak));

    for (abbr, label, view) in rail_items {
        let active = gui.active_view == *view;
        let has_unread = *view == ActiveView::ErrorLogs && gui.unread_error_count > 0;
        let v = *view;
        let a11y_lbl = if has_unread {
            format!("{} ({})", label, gui.unread_error_count)
        } else {
            (*label).to_owned()
        };
        rail = rail.child(
            col()
                .key(format!("icon-rail-{abbr}"))
                .role("button")
                .label(a11y_lbl)
                .w(50.0)
                .py(6.0)
                .center()
                .radius(6.0)
                .fill(if active {
                    k.c.layer_02
                } else if has_unread {
                    theme.k8s.failed.bg
                } else {
                    k.c.layer_01
                })
                .border(
                    1.0,
                    if active {
                        k.c.text_accent
                    } else if has_unread {
                        theme.k8s.failed.border
                    } else {
                        k.c.border_weak
                    },
                )
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetActiveView(v));
                    dispatch(s, tx, GuiAction::SetSidebarFlyout(None));
                })
                .child(text(*abbr).font(theme.ty_mono_num).color(if active {
                    k.c.text_accent
                } else if has_unread {
                    theme.k8s.failed.fg
                } else {
                    k.c.text_muted
                })),
        );
    }

    // Flyout trigger for K8s Resource Kinds
    let flyout_open = gui.sidebar_flyout_group.as_deref() == Some("kinds");
    rail = rail.child(
        col()
            .key("icon-rail-kinds-flyout-btn")
            .role("button")
            .label(tr(lang, "shell.resource_kinds_flyout"))
            .w(50.0)
            .py(6.0)
            .center()
            .radius(6.0)
            .fill(if flyout_open {
                k.c.layer_02
            } else {
                k.c.layer_01
            })
            .border(1.0, k.c.border_weak)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetSidebarFlyout(Some("kinds".to_owned())));
            })
            .child(text("K8S").font(theme.ty_mono_num).color(k.c.text_muted)),
    );

    if flyout_open {
        let mut flyout_list = col().w_full().min_w(0.0).gap(3.0).padding(8.0);
        for rk in gui.available_kinds().into_iter().take(16) {
            let rk_click = rk.clone();
            flyout_list = flyout_list.child(
                Button::new(format!("{} ({})", rk.kind, gui.count_for_kind(&rk)))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SelectResourceKind(rk_click.clone()));
                        dispatch(s, tx, GuiAction::SetSidebarFlyout(None));
                    })
                    .build(k),
            );
        }
        let flyout_card = k.elevate(
            col()
                .key("icon-rail-flyout-card")
                .w(210.0)
                .max_h(420.0)
                .radius(8.0)
                .fill(k.c.layer_01)
                .border(1.0, k.c.border_strong)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(flyout_list)
                .scroll_bar(k),
            &k.elevation.overlay,
        );
        layer.push(
            el().key("sidebar-flyout-backdrop")
                .absolute(0.0, 0.0)
                .w_full()
                .h_full()
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetSidebarFlyout(None));
                })
                .a11y_hidden(),
        );
        layer.push(flyout_card.pin(Some(126.0), Some(72.0), None, None));
    }

    rail
}

/// Leftmost pinned Cluster Hotbar rail with initials, connection dot, Prod/RO/LocalDev badges,
/// and right-click (`on_secondary_press_tx`) quick-action menu (`F-01.5`).
fn render_hotbar<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let hotbar_ids = gui.hotbar_clusters();

    let mut clusters_col = col().w_full().min_w(0.0).gap(8.0).items_center();

    for (idx, cid) in hotbar_ids.iter().enumerate() {
        let is_active = gui.active_cluster.as_ref() == Some(cid);
        let is_in_merged = gui.selected_clusters.contains(cid);
        let is_prod = gui.is_production(Some(cid));
        let is_ro = gui.is_read_only(Some(cid));
        let is_local = gui.local_dev_badge(cid).is_some();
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
        let rclick_cid = cid.clone();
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
        } else if is_local {
            badge_row = badge_row.child(
                text("L")
                    .font(theme.ty_overline)
                    .color(theme.k8s.running.fg)
                    .a11y_hidden(),
            );
        }

        clusters_col = clusters_col.child(
            col()
                .key(format!("hotbar-cluster-{}", cid.0))
                .role("button")
                .label(format!(
                    "{} {} (Ctrl+{})",
                    tr(lang, "shell.hotbar"),
                    name,
                    idx + 1
                ))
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
                .on_secondary_press(move |s: &mut S, _press, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleHotbarMenu(Some(rclick_cid.clone())));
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

    col()
        .key("clustivo-hotbar")
        .w(56.0)
        .h_full()
        .min_h(0.0)
        .py(10.0)
        .px(6.0)
        .gap(8.0)
        .items_center()
        .fill(k.c.bg_deep)
        .child(
            col()
                .key("hotbar-brand")
                .role("button")
                .label(tr(lang, "a11y.hotbar_brand"))
                .size(38.0, 38.0)
                .center()
                .radius(10.0)
                .fill(k.c.text_accent.alpha(0.16))
                .border(1.0, k.c.text_accent)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Fleet));
                })
                .child(
                    text("CL")
                        .font(theme.ty_section)
                        .color(k.c.text_accent)
                        .a11y_hidden(),
                ),
        )
        .child(h_divider(k.c.border_weak))
        .child(
            col()
                .key("hotbar-cluster-scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(clusters_col),
        )
        .child(h_divider(k.c.border_weak))
        .child(
            col()
                .key("hotbar-catalog-btn")
                .role("button")
                .label(tr(lang, "nav.catalog"))
                .size(36.0, 30.0)
                .center()
                .radius(6.0)
                .fill(if gui.active_view == ActiveView::Catalog {
                    k.c.layer_02
                } else {
                    k.c.layer_01
                })
                .border(1.0, k.c.border_weak)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Catalog));
                })
                .child(
                    text("☰")
                        .font(theme.ty_mono_num)
                        .color(k.c.text_muted)
                        .a11y_hidden(),
                ),
        )
        .child(
            col()
                .key("hotbar-shortcuts-btn")
                .role("button")
                .label(tr(lang, "shell.shortcuts_title"))
                .size(36.0, 30.0)
                .center()
                .radius(6.0)
                .fill(k.c.layer_01)
                .border(1.0, k.c.border_weak)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleShortcutsHelp);
                })
                .child(
                    text("?")
                        .font(theme.ty_mono_num)
                        .color(k.c.text_muted)
                        .a11y_hidden(),
                ),
        )
        .child(
            col()
                .key("hotbar-settings-btn")
                .role("button")
                .label(tr(lang, "nav.settings"))
                .size(36.0, 30.0)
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
                .child(
                    text("⚙")
                        .font(theme.ty_mono_num)
                        .color(k.c.text_muted)
                        .a11y_hidden(),
                ),
        )
}

/// Floating right-click quick-action menu for Hotbar clusters (`F-01.5`).
fn mount_hotbar_quick_menu<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, layer: &mut Vec<El>) {
    let Some(cid) = ctx.gui.hotbar_menu_cluster.clone() else {
        return;
    };
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let name = ctx.gui.cluster_display_name(&cid);
    let is_ro = ctx.gui.is_read_only(Some(&cid));
    let is_pinned = ctx.gui.config.hotbar_cluster_ids.contains(&cid);
    let cluster_idx = ctx
        .gui
        .hotbar_clusters()
        .iter()
        .position(|c| c == &cid)
        .unwrap_or(0);
    let anchor_y = (64.0 + cluster_idx as f32 * 52.0).clamp(56.0, 340.0);

    let cid_conn = cid.clone();
    let cid_disc = cid.clone();
    let cid_ro = cid.clone();
    let cid_pin = cid.clone();

    let card = k.elevate(
        col()
            .key("hotbar-quick-menu")
            .role("dialog")
            .label(tr(lang, "a11y.cluster_menu"))
            .w(210.0)
            .padding(10.0)
            .gap(6.0)
            .radius(8.0)
            .fill(k.c.layer_01)
            .border(1.0, k.c.border_strong)
            .child(
                row()
                    .w_full()
                    .center_y()
                    .child(
                        text(name)
                            .font(theme.ty_section)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(
                        Button::new("×")
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ToggleHotbarMenu(None));
                            })
                            .build(k)
                            .label(tr(lang, "a11y.close_dialog")),
                    ),
            )
            .child(h_divider(k.c.border_weak))
            .child(
                Button::new(tr(lang, "cluster.connect"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ConnectCluster(cid_conn.clone()));
                        dispatch(s, tx, GuiAction::ToggleHotbarMenu(None));
                    })
                    .build(k),
            )
            .child(
                Button::new(tr(lang, "cluster.disconnect"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::DisconnectCluster(cid_disc.clone()));
                        dispatch(s, tx, GuiAction::ToggleHotbarMenu(None));
                    })
                    .build(k),
            )
            .child(
                Button::new(if is_ro {
                    "Disable Read-Only Lock"
                } else {
                    "Enable Read-Only Lock"
                })
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleClusterReadOnly(cid_ro.clone()));
                    dispatch(s, tx, GuiAction::ToggleHotbarMenu(None));
                })
                .build(k),
            )
            .child(
                Button::new(if is_pinned {
                    "Unpin from Hotbar"
                } else {
                    "Pin to Hotbar"
                })
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::TogglePinHotbar(cid_pin.clone()));
                })
                .build(k),
            )
            .child(
                Button::new(tr(lang, "nav.settings"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Settings));
                        dispatch(s, tx, GuiAction::ToggleHotbarMenu(None));
                    })
                    .build(k),
            ),
        &k.elevation.overlay,
    );

    layer.push(
        el().key("hotbar-quick-menu-backdrop")
            .absolute(0.0, 0.0)
            .w_full()
            .h_full()
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleHotbarMenu(None));
            })
            .a11y_hidden(),
    );
    layer.push(card.pin(Some(64.0), Some(anchor_y), None, None));
}

/// Floating searchable Namespace Picker Popover (`F-01.6`).
fn mount_namespace_picker_popover<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, layer: &mut Vec<El>) {
    if !ctx.gui.ns_picker_open {
        return;
    }
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let search = TextInput::new(&gui.widgets.ns_picker_edit)
        .placeholder(tr(lang, "shell.filter_namespaces_placeholder"))
        .label(tr(lang, "shell.select_namespace"))
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.ns_picker_edit)
        .on_change(move |s: &mut S, tx: &mut Tx| {
            let val = s.gui().widgets.ns_picker_edit.text.clone();
            dispatch(s, tx, GuiAction::SetNamespacePickerFilter(val));
        })
        .build(k)
        .key("ns-picker-search-input")
        .w_full();

    let query = gui.ns_picker_filter.trim().to_ascii_lowercase();
    let namespaces = gui
        .active_cluster_state()
        .map(|c| c.namespaces.as_slice())
        .unwrap_or(&[]);

    let mut list = col().w_full().min_w(0.0).gap(3.0);
    list = list
        .child(
            Button::new(tr(lang, "shell.all_namespaces"))
                .variant(if gui.namespace_scope == NamespaceScope::All {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SelectNamespace(NamespaceScope::All));
                })
                .build(k),
        )
        .child(
            Button::new(tr(lang, "shell.prev_namespace"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::TogglePreviousNamespace);
                    dispatch(s, tx, GuiAction::ToggleNamespacePicker);
                })
                .build(k)
                .key("ns-picker-prev-btn"),
        );

    for ns in namespaces {
        if !query.is_empty() && !ns.to_ascii_lowercase().contains(&query) {
            continue;
        }
        let active = gui.namespace_scope == NamespaceScope::Named(ns.clone());
        let ns_click = ns.clone();
        list = list.child(
            Button::new(ns.clone())
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SelectNamespace(NamespaceScope::Named(ns_click.clone())),
                    );
                })
                .build(k),
        );
    }

    let popover = k.elevate(
        col()
            .key("ns-picker-popover")
            .w(260.0)
            .max_h(340.0)
            .padding(10.0)
            .gap(8.0)
            .radius(8.0)
            .fill(k.c.layer_01)
            .border(1.0, k.c.border_strong)
            .child(
                row()
                    .w_full()
                    .center_y()
                    .child(
                        text(tr(lang, "shell.select_namespace"))
                            .font(theme.ty_section)
                            .color(k.c.text_base)
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(
                        Button::new("×")
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ToggleNamespacePicker);
                            })
                            .build(k)
                            .label(tr(lang, "a11y.close_dialog")),
                    ),
            )
            .child(search)
            .child(
                col()
                    .w_full()
                    .grow(1.0)
                    .min_w(0.0)
                    .min_h(0.0)
                    .scroll(ScrollSpec {
                        stick_bottom: false,
                    })
                    .child(list)
                    .scroll_bar(k),
            ),
        &k.elevation.overlay,
    );

    layer.push(
        el().key("ns-picker-backdrop")
            .absolute(0.0, 0.0)
            .w_full()
            .h_full()
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleNamespacePicker);
            })
            .a11y_hidden(),
    );
    layer.push(popover.pin(None, Some(44.0), Some(180.0), None));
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
        if gui.sweep_all.active {
            format!("{cluster_label} › :all Resources")
        } else {
            format!("{cluster_label} › {}", gui.active_kind.plural)
        }
    } else {
        format!("{cluster_label} › {}", tr(lang, gui.active_view.i18n_key()))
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

    if let Some(ver) = gui
        .active_cluster_state()
        .and_then(|cs| cs.entry.server_version.as_deref())
    {
        title_row = title_row.child(chip_pill(&strip_distro_version(ver), theme));
    }

    if gui.is_production(None) {
        title_row = title_row.child(status_pill(
            tr(lang, "shell.prod_badge"),
            theme.k8s.prod_lock,
            theme,
        ));
    }

    // Searchable Namespace Picker trigger (`F-01.6`), truncated cleanly for narrow panes (`GUI-14`)
    let ns_label = match &gui.namespace_scope {
        NamespaceScope::All => "All NS ▾".to_owned(),
        NamespaceScope::Named(n) => format!("ns: {n} ▾"),
        NamespaceScope::Multiple(list) => format!("ns ({}) ▾", list.len()),
    };
    let ns_display = ns_label.clone();
    let ns_btn = Button::new(ns_label)
        .label_with(move |font, ink| {
            text(ns_display)
                .font(font)
                .color(ink)
                .truncate()
                .shrink()
                .min_w(0.0)
                .max_w(116.0)
        })
        .variant(if gui.ns_picker_open {
            ButtonVariant::Submit
        } else {
            ButtonVariant::Outline
        })
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleNamespacePicker);
        })
        .build(k)
        .key("header-namespace-btn")
        .shrink()
        .min_w(0.0);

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
    .key("header-ro-lock-btn")
    .label(tr(lang, "shell.read_only_badge"));

    // Error Zoom Pill
    let ez_btn = Button::new(if gui.error_zoom {
        format!("{} ●", tr(lang, "shell.error_zoom"))
    } else {
        tr(lang, "shell.error_zoom").to_owned()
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
        .key("header-palette-btn")
        .label(tr(lang, "shell.command_palette"));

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
    .key("header-theme-btn")
    .label(tr(lang, "settings.theme"));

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
        .key("header-lang-btn")
        .label(tr(lang, "settings.language"));

    let trailing = row()
        .gap(5.0)
        .center_y()
        .shrink()
        .min_w(0.0)
        .child(ns_btn)
        .child(ez_btn)
        .child(ro_btn)
        .child(palette_btn)
        .child(theme_btn)
        .child(lang_btn);

    Toolbar::new().leading(title_row).trailing(trailing)
}

/// Grouped Sidebar Navigation with Developer vs Operator persona toggle (`F-02.5`),
/// 64px Icon Rail collapse trigger (`F-02.1`), live counts, and collapsible CRD `domain › api-group › Kind` tree (`F-05.5`).
fn render_sidebar<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let kinds = gui.available_kinds();
    let is_dev_persona = gui.config.persona == SidebarPersona::Developer;

    // Persona toggle + 64px Icon Rail button
    let persona_bar = row()
        .key("sidebar-persona-bar")
        .w_full()
        .min_w(0.0)
        .gap(4.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            Button::new(tr(lang, "settings.persona.operator"))
                .variant(if !is_dev_persona {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetSidebarPersona(SidebarPersona::Operator),
                    );
                })
                .build(k)
                .key("persona-operator-btn"),
        )
        .child(
            Button::new(tr(lang, "settings.persona.developer"))
                .variant(if is_dev_persona {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetSidebarPersona(SidebarPersona::Developer),
                    );
                })
                .build(k)
                .key("persona-developer-btn"),
        )
        .child(spacer())
        .child(
            Button::new("«")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .help(tr(lang, "shell.toggle_sidebar"))
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleSidebarIconRail);
                })
                .build(k)
                .key("sidebar-collapse-rail-btn")
                .label(tr(lang, "a11y.collapse_sidebar")),
        );

    let mut nav = col()
        .key("clustivo-sidebar")
        .w_full()
        .min_w(0.0)
        .padding(10.0)
        .gap(10.0)
        .child(persona_bar);

    // Overview & Intelligence views ordered by Developer vs Operator persona (`F-02.5`)
    nav = nav.child(sidebar_group_header(
        &tr(lang, "shell.overview_insights").to_uppercase(),
        theme,
    ));
    let insight_views: Vec<(ActiveView, &str)> = if is_dev_persona {
        vec![
            (ActiveView::Pulse, tr(lang, "nav.pulse")),
            (ActiveView::Topology, tr(lang, "nav.topology")),
            (ActiveView::Helm, tr(lang, "nav.helm")),
            (ActiveView::Timeline, tr(lang, "nav.timeline")),
            (ActiveView::PromQl, tr(lang, "nav.promql")),
            (ActiveView::XRay, tr(lang, "nav.xray")),
            (ActiveView::Catalog, tr(lang, "nav.catalog")),
            (ActiveView::Fleet, tr(lang, "nav.fleet")),
            (ActiveView::AiPanel, tr(lang, "nav.ai_agent")),
            (ActiveView::ErrorLogs, tr(lang, "nav.error_logs")),
        ]
    } else {
        vec![
            (ActiveView::Catalog, tr(lang, "nav.catalog")),
            (ActiveView::Fleet, tr(lang, "nav.fleet")),
            (ActiveView::Pulse, tr(lang, "nav.pulse")),
            (ActiveView::Topology, tr(lang, "nav.topology")),
            (ActiveView::NodeTopology, tr(lang, "nav.node_topology")),
            (ActiveView::Heatmap, tr(lang, "nav.heatmap")),
            (ActiveView::XRay, tr(lang, "nav.xray")),
            (ActiveView::Helm, tr(lang, "nav.helm")),
            (ActiveView::PromQl, tr(lang, "nav.promql")),
            (ActiveView::Sanitizer, tr(lang, "nav.sanitizer")),
            (ActiveView::Upgrade, tr(lang, "nav.upgrade")),
            (ActiveView::Security, tr(lang, "nav.security")),
            (ActiveView::Capacity, tr(lang, "nav.capacity")),
            (ActiveView::Rbac, tr(lang, "nav.rbac")),
            (ActiveView::Reachability, tr(lang, "nav.reachability")),
            (ActiveView::Timeline, tr(lang, "nav.timeline")),
            (ActiveView::AiPanel, tr(lang, "nav.ai_agent")),
            (ActiveView::ErrorLogs, tr(lang, "nav.error_logs")),
        ]
    };
    let mut insight_col = col().w_full().min_w(0.0).gap(2.0);
    for (view, label) in insight_views {
        let active = gui.active_view == view;
        let has_open_tab = gui.workspace_tabs.iter().any(|t| t.view == view);
        let danger_unread = if view == ActiveView::ErrorLogs && gui.unread_error_count > 0 {
            Some(gui.unread_error_count)
        } else {
            None
        };
        insight_col = insight_col.child(sidebar_nav_item_with_danger(
            &format!("nav-view-{view:?}"),
            label,
            None,
            danger_unread,
            active,
            has_open_tab,
            theme,
            move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetActiveView(view));
            },
        ));
    }
    nav = nav.child(insight_col);

    // Core K8s Resource Categories (non-CRD) with live item counts
    let categories = if is_dev_persona {
        [
            (ResourceCategory::Workloads, tr(lang, "nav.workloads")),
            (ResourceCategory::Networking, tr(lang, "nav.networking")),
            (ResourceCategory::Config, tr(lang, "nav.config")),
            (ResourceCategory::Storage, tr(lang, "nav.storage")),
            (ResourceCategory::Cluster, tr(lang, "nav.cluster")),
            (ResourceCategory::Rbac, tr(lang, "nav.rbac")),
            (ResourceCategory::Dra, "DRA & Accelerators"),
        ]
    } else {
        [
            (ResourceCategory::Workloads, tr(lang, "nav.workloads")),
            (ResourceCategory::Cluster, tr(lang, "nav.cluster")),
            (ResourceCategory::Networking, tr(lang, "nav.networking")),
            (ResourceCategory::Storage, tr(lang, "nav.storage")),
            (ResourceCategory::Config, tr(lang, "nav.config")),
            (ResourceCategory::Rbac, tr(lang, "nav.rbac")),
            (ResourceCategory::Dra, "DRA & Accelerators"),
        ]
    };

    for (cat, heading) in categories {
        let cat_kinds: Vec<&ResourceKindRef> =
            kinds.iter().filter(|rk| rk.category == cat).collect();
        if cat_kinds.is_empty() {
            continue;
        }
        nav = nav.child(sidebar_group_header(&heading.to_uppercase(), theme));
        let mut group_col = col().w_full().min_w(0.0).gap(2.0);
        for rk in cat_kinds {
            let count = gui.count_for_kind(rk);
            let active = gui.active_view == ActiveView::Workloads
                && !gui.sweep_all.active
                && gui.active_kind.canonical_key() == rk.canonical_key();
            let has_tab = gui.workspace_tabs.iter().any(|t| {
                t.view == ActiveView::Workloads && t.kind.canonical_key() == rk.canonical_key()
            });
            let rk_cloned = (*rk).clone();
            let badge = (count > 0).then(|| count.to_string());
            let kind_label = localized_kind_nav_label(lang, rk);
            group_col = group_col.child(sidebar_nav_item(
                &format!("nav-kind-{}-{}", rk.group, rk.plural),
                kind_label,
                badge,
                active,
                has_tab,
                theme,
                move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SelectResourceKind(rk_cloned.clone()));
                },
            ));
        }
        nav = nav.child(group_col);
    }

    // Collapsible CRD Tree: domain › api-group › Kind (`F-05.5`)
    let crd_kinds: Vec<&ResourceKindRef> = kinds
        .iter()
        .filter(|rk| rk.category == ResourceCategory::Custom)
        .collect();
    if !crd_kinds.is_empty() {
        nav = nav.child(sidebar_group_header(
            &tr(lang, "nav.crds").to_uppercase(),
            theme,
        ));
        let mut by_domain: BTreeMap<String, BTreeMap<String, Vec<&ResourceKindRef>>> =
            BTreeMap::new();
        for rk in crd_kinds {
            let domain = crd_domain_for_group(&rk.group);
            by_domain
                .entry(domain)
                .or_default()
                .entry(rk.api_version())
                .or_default()
                .push(rk);
        }

        let mut crd_tree = col().w_full().min_w(0.0).gap(4.0);
        for (domain, groups) in by_domain {
            let collapsed = gui.collapsed_crd_domains.contains(&domain);
            let dom_click = domain.clone();
            let total_in_dom: usize = groups.values().map(Vec::len).sum();
            crd_tree = crd_tree.child(
                row()
                    .key(format!("crd-domain-{domain}"))
                    .role("button")
                    .label(format!("CRD domain {domain}"))
                    .w_full()
                    .min_w(0.0)
                    .px(6.0)
                    .py(4.0)
                    .gap(5.0)
                    .center_y()
                    .radius(5.0)
                    .fill(k.c.layer_01)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleCrdDomain(dom_click.clone()));
                    })
                    .child(
                        text(if collapsed { "▸" } else { "▾" })
                            .font(theme.ty_mono_num)
                            .color(k.c.text_faint),
                    )
                    .child(
                        text(domain.clone())
                            .font(k.ty.small_medium)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(chip_pill(&total_in_dom.to_string(), theme)),
            );

            if !collapsed {
                for (api_ver, list) in groups {
                    crd_tree = crd_tree.child(
                        text(api_ver)
                            .font(theme.ty_overline)
                            .color(k.c.text_faint)
                            .pl(14.0)
                            .truncate()
                            .w_full()
                            .min_w(0.0),
                    );
                    for rk in list {
                        let count = gui.count_for_kind(rk);
                        let active = gui.active_view == ActiveView::Workloads
                            && !gui.sweep_all.active
                            && gui.active_kind.canonical_key() == rk.canonical_key();
                        let rk_cloned = (*rk).clone();
                        let badge = (count > 0).then(|| count.to_string());
                        crd_tree = crd_tree.child(col().w_full().pl(10.0).child(sidebar_nav_item(
                            &format!("nav-crd-{}-{}", rk.group, rk.plural),
                            &rk.kind,
                            badge,
                            active,
                            false,
                            theme,
                            move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::SelectResourceKind(rk_cloned.clone()));
                            },
                        )));
                    }
                }
            }
        }
        nav = nav.child(crd_tree);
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
    has_open_tab: bool,
    theme: &ClustivoTheme,
    on_press: impl Fn(&mut S, &mut Tx) + 'static,
) -> El {
    sidebar_nav_item_with_danger(
        key_id,
        label,
        badge,
        None,
        active,
        has_open_tab,
        theme,
        on_press,
    )
}

#[allow(clippy::too_many_arguments)]
fn sidebar_nav_item_with_danger<S: GuiHost>(
    key_id: &str,
    label: &str,
    badge: Option<String>,
    danger_unread: Option<usize>,
    active: bool,
    has_open_tab: bool,
    theme: &ClustivoTheme,
    on_press: impl Fn(&mut S, &mut Tx) + 'static,
) -> El {
    let k = &theme.kit;
    let a11y_label = match danger_unread {
        Some(n) if n > 0 => format!("{label} ({n})"),
        _ => label.to_owned(),
    };
    let mut r = row()
        .key(key_id.to_owned())
        .role("button")
        .label(a11y_label)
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
        .on_press_tx(on_press);

    if has_open_tab {
        r = r.child(
            el().size(5.0, 5.0)
                .radius(3.0)
                .fill(k.c.text_accent)
                .a11y_hidden(),
        );
    }

    r = r.child(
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
    if let Some(unread) = danger_unread
        && unread > 0
    {
        r = r.child(
            row()
                .key("sidebar-error-logs-unread-badge")
                .shrink_by(0.0)
                .center_y()
                .px(6.0)
                .py(1.0)
                .radius(999.0)
                .fill(theme.k8s.failed.bg)
                .border(1.0, theme.k8s.failed.border)
                .child(
                    text(unread.to_string())
                        .font(theme.ty_mono_num)
                        .color(theme.k8s.failed.fg),
                ),
        );
    } else if let Some(b) = badge {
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
        .flex_wrap()
        .shrink()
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
                .build(k)
                .label(tr(lang, "a11y.zoom_out")),
        )
        .child(
            Button::new("+")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ResizeBottomDock(cur_h + 48.0));
                })
                .build(k)
                .label(tr(lang, "a11y.zoom_in")),
        )
        .child(
            Button::new("×")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleBottomDock);
                })
                .build(k)
                .key("bottom-dock-close-btn")
                .label(tr(lang, "a11y.close_dock")),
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
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let top_bar = row()
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(5.0)
        .gap(8.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .fill(k.c.layer_01)
        .child(
            text(tr(lang, "audit.history_title"))
                .font(theme.ty_section)
                .color(k.c.text_base),
        )
        .child(chip_pill("SQLite WAL", theme))
        .child(spacer())
        .child(
            Button::new(format!("{} →", tr(lang, "nav.error_logs")))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::ErrorLogs));
                })
                .build(k)
                .key("audit-view-error-logs-btn"),
        )
        .child(
            Button::new(tr(lang, "shell.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::LoadAuditHistory);
                })
                .build(k)
                .key("audit-reload-btn"),
        );

    let body = if gui.audit_log.is_empty() {
        crate::views::empty_state(
            tr(lang, "audit.empty"),
            "Every mutation or SafetyGuard block persisted in SQLite is recorded here.",
            theme,
        )
    } else {
        let mut list = col().w_full().min_w(0.0).padding(10.0).gap(6.0);
        for entry in gui.audit_log.iter().take(100) {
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
                    .child(chip_pill(&entry.target, theme))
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
            .grow(1.0)
            .min_w(0.0)
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(list)
            .scroll_bar(k)
    };

    col()
        .key("audit-dock-view")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .child(top_bar)
        .child(h_divider(k.c.border_weak))
        .child(body)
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

    let update_label = match &gui.update_state {
        UpdateState::Available(info) => format!("⬆ v{}", info.latest_version),
        UpdateState::StagedReady { target_version, .. } => format!("↻ v{target_version}"),
        UpdateState::Checking => tr(lang, "update.checking").to_owned(),
        _ => format!("v{}", env!("CARGO_PKG_VERSION")),
    };
    let update_highlighted = matches!(
        gui.update_state,
        UpdateState::Available(_) | UpdateState::StagedReady { .. }
    );

    let mut bar = row()
        .key("clustivo-status-bar")
        .w_full()
        .min_h(28.0)
        .min_w(0.0)
        .px(10.0)
        .py(2.0)
        .gap(6.0)
        .center_y()
        .clip_soft(0.0)
        .fill(k.c.bg_deep)
        .child(chip_pill(mode_tag, theme))
        .child(
            text(gui.status_message.clone())
                .font(k.ty.small)
                .color(k.c.text_muted)
                .truncate()
                .grow(1.0)
                .shrink()
                .min_w(0.0),
        );

    if min_count > 0 {
        bar = bar.child(chip_pill(&format!("{min_count} min"), theme));
    }

    let pf_short = format!("{} ({pf_count})", tr(lang, "nav.port_forwards"));
    let dock_short = if gui.bottom_dock_open {
        format!("▾ {}", tr(lang, "shell.toggle_dock"))
    } else {
        format!("▴ {}", tr(lang, "shell.toggle_dock"))
    };
    let pf_display = pf_short.clone();
    let dock_display = dock_short.clone();

    let unread_errs = gui.unread_error_count;
    let err_btn_label = if unread_errs > 0 {
        format!("⚠ {unread_errs}")
    } else {
        tr(lang, "nav.error_logs").to_owned()
    };
    let err_btn_a11y = if unread_errs > 0 {
        format!("{} ({unread_errs})", tr(lang, "nav.error_logs"))
    } else {
        tr(lang, "nav.error_logs").to_owned()
    };

    bar = bar
        .child(
            Button::new(err_btn_label)
                .variant(if unread_errs > 0 {
                    ButtonVariant::Danger
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::ErrorLogs));
                })
                .build(k)
                .key("status-error-logs-btn")
                .label(err_btn_a11y),
        )
        .child(
            Button::new(update_label)
                .variant(if update_highlighted {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::OpenUpdateModal);
                })
                .build(k)
                .key("status-update-btn"),
        )
        .child(
            Button::new(pf_short)
                .label_with(move |font, ink| {
                    text(pf_display)
                        .font(font)
                        .color(ink)
                        .truncate()
                        .shrink()
                        .min_w(0.0)
                        .max_w(160.0)
                })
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
            Button::new(dock_short)
                .label_with(move |font, ink| {
                    text(dock_display)
                        .font(font)
                        .color(ink)
                        .truncate()
                        .shrink()
                        .min_w(0.0)
                        .max_w(150.0)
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

/// Maps well-known Kubernetes resource kinds to their localized sidebar navigation labels.
fn localized_kind_nav_label(lang: Language, rk: &ResourceKindRef) -> &str {
    match rk.kind.as_str() {
        "Pod" => tr(lang, "nav.pods"),
        "Deployment" => tr(lang, "nav.deployments"),
        "StatefulSet" => tr(lang, "nav.statefulsets"),
        "DaemonSet" => tr(lang, "nav.daemonsets"),
        "Job" => tr(lang, "nav.jobs"),
        "Service" => tr(lang, "nav.services"),
        "Ingress" => tr(lang, "nav.ingresses"),
        _ => &rk.kind,
    }
}

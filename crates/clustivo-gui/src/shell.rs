//! Core Clustivo Desktop IDE Shell: Cluster Hotbar (w/ right-click quick actions),
//! 64px Collapsible Icon Rail w/ flyouts, Developer/Operator Persona Sidebar w/ CRD domain tree,
//! Unified Toolbar w/ Searchable Namespace Picker, Multi-Tab Strip & Split Pane,
//! `Sign-in needed` Device-Code Banner, F-17 Auto-Update Banner, Bottom Dock, and Status Bar.

use std::collections::BTreeMap;

use clustivo_i18n::{tr, tr_fmt};
use clustivo_types::{
    BreakGlassDuration, ClusterConnectionState, HealthLevel, KubeconfigPermissionStatus, Language,
    NamespaceScope, ResourceCategory, ResourceKindRef, SidebarPersona, ThemeKind,
    TrafficInterceptMode, TrafficInterceptTool, UpdateStage, UpdateState,
};
use rune::{
    Color, Cx, El, FieldMenuRequest, Icon, PopupMenuRequest, ScrollSpec, Spring, Tx, col, el, icon,
    row, spacer, text,
};
use rune_kit::shell::{
    PaneMotion, Sidebar, SidebarPeek, SidebarRow, SidebarSection, SidebarToggle, SplitPane,
    SplitView, Toolbar,
};
use rune_kit::{
    Button, ButtonVariant, CodeView, ControlSize, Placement, ScrollBar, TextInput, Tooltip,
};

use crate::components::modal::ModalFrame;
use crate::components::nav_registry::{GlobalNavSection, NavGroup, NavRegistry};
use crate::components::status::{
    SafetyPillKind, impersonation_banner, safety_pill as chrome_safety_pill,
};
use crate::host::GuiHost;
use crate::sidebar_icons;
use crate::state::{
    ActiveView, BottomDockPreset, BottomDockTab, GuiAction, InspectorPresentationMode,
    InspectorTab, LogsPresentationMode, PaletteMode, SidebarSectionId, ViewScope,
    crd_domain_for_group, format_utc_hms, parse_sign_in_hint, strip_distro_version,
};
use crate::theme::{
    ClustivoTheme, chrome, radius, resolve_cached_theme_with_overrides, spacing,
    tint_surface_for_cluster,
};
use crate::views::logs::LogsRenderMode;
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

    let active_custom_theme = gui
        .config
        .active_custom_theme_id
        .as_deref()
        .and_then(|id| gui.custom_themes.iter().find(|t| t.id == id));
    let theme_arc = resolve_cached_theme_with_overrides(
        gui.config.theme,
        cx.system_dark(),
        gui.config.clamped_font_scale(),
        gui.config.custom_accent_hex.as_deref(),
        active_custom_theme,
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
    let inspector_is_wide_modal =
        gui.inspector.open && gui.inspector.presentation == InspectorPresentationMode::WideModal;
    let narrow_inspector_overlay = gui.inspector.open
        && gui.inspector.presentation == InspectorPresentationMode::SideDrawer
        && root_size[0] < chrome::INSPECTOR_OVERLAY_BREAKPOINT_W;
    let overlay_inspector_w = 440.0_f32.min((root_size[0] - 24.0).max(260.0));

    let inspector_width = if narrow_inspector_overlay {
        overlay_inspector_w
    } else {
        cx.layout_size("inspector-drawer")
            .map(|s| s[0])
            .filter(|w| *w >= 120.0)
            .unwrap_or(if root_size[0] <= 1024.0 { 360.0 } else { 480.0 })
    };
    let ctx = ViewRenderCtx::new(
        host,
        theme,
        reduced_motion,
        topology_pane_size,
        inspector_width,
        dispatch,
    );

    let sidebar_est_w = if gui.sidebar_icon_rail {
        chrome::ICON_RAIL_W
    } else if gui.widgets.sidebar_pane.is_open() {
        gui.widgets.sidebar_pane.width().max(220.0)
    } else {
        0.0
    };
    let inspector_est_w =
        if gui.inspector.open && !inspector_is_wide_modal && !narrow_inspector_overlay {
            ctx.inspector_width
        } else {
            0.0
        };
    let toolbar_w = cx
        .layout_size("toolbar")
        .map(|s| s[0])
        .filter(|w| *w >= 120.0)
        .unwrap_or_else(|| {
            (root_size[0] - chrome::HOTBAR_W - sidebar_est_w - inspector_est_w).max(200.0)
        });

    let chrome_bg = if gui.active_view.scope() == ViewScope::Cluster
        && let Some(cid) = gui.active_cluster.as_ref()
    {
        let (ar, ag, ab) = gui.cluster_accent_rgb(cid);
        let accent = Color {
            r: rune::theme::srgb_decode(ar as f32 / 255.0),
            g: rune::theme::srgb_decode(ag as f32 / 255.0),
            b: rune::theme::srgb_decode(ab as f32 / 255.0),
            a: 1.0,
        };
        tint_surface_for_cluster(k.c.bg_deep, accent, gui.is_production(Some(cid)))
    } else {
        k.c.bg_deep
    };

    let mut layer = Vec::new();
    let sidebar_el = render_sidebar(&ctx);
    let toolbar = build_toolbar(&ctx, toolbar_w);
    let primary_view = crate::views::render_active_view(&ctx, &mut layer);
    let inspector_el = if inspector_is_wide_modal || narrow_inspector_overlay {
        col()
            .key("inspector-wide-side-placeholder")
            .w_full()
            .h_full()
            .fill(k.c.bg_deep)
    } else {
        crate::views::inspector::render(&ctx)
    };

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

    // High-visibility 3px Production crimson strip along top of cluster workspace
    if gui.active_view.scope() == ViewScope::Cluster && gui.is_production(None) {
        center_col = center_col.child(
            el().key("prod-accent-strip")
                .w_full()
                .h(3.0)
                .fill(theme.k8s.prod_lock.fg)
                .a11y_hidden(),
        );
    }

    // Extension Slot 7 (`SystemContextBannerSlot`): persistent banners below 3px Prod perimeter
    // (ready for RBAC impersonation `View As`, Air-Gapped Mode, Auto-Update, and Sign-In Needed).
    if let Some(sys_banners) = render_system_context_banners(&ctx) {
        center_col = center_col.child(sys_banners);
    }

    // Auto-hide Workspace Tab Strip when only 1 tab is open (saves 30px vertical height;
    // compact `+` and `Split` triggers live on the Toolbar right when hidden).
    if gui.workspace_tabs.len() > 1 || gui.split_pane_open {
        center_col = center_col
            .child(render_workspace_tab_strip(&ctx, chrome_bg))
            .child(h_divider(k.c.border_muted));
    }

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
        main_content_el = main_content_el.on_press(move |s: &mut S, tx: &mut Tx| {
            if s.gui().inspector.open && s.gui().inspector_click_outside_close {
                dispatch(s, tx, GuiAction::CloseInspector);
            }
        });
    }

    let center_split_h = cx
        .layout_size("clustivo-center-dock-split")
        .map(|s| s[1])
        .filter(|h| *h >= 240.0)
        .unwrap_or((root_size[1] - 118.0).max(360.0));

    if gui.bottom_dock_open {
        let min_main_h = (center_split_h * 0.18).max(120.0);
        let min_dock_h = 160.0;
        let max_dock_h = (center_split_h - min_main_h).max(min_dock_h);
        let effective_dock_h = if gui.bottom_dock_maximized {
            (center_split_h * 0.82).clamp(min_dock_h, max_dock_h)
        } else {
            gui.bottom_dock_height.clamp(min_dock_h, max_dock_h)
        };
        let ratio = (1.0 - (effective_dock_h / center_split_h)).clamp(0.18, 0.85);
        let span_for_cb = center_split_h;

        let split_main_dock = SplitPane::vertical(
            ratio,
            main_content_el,
            render_bottom_dock(&ctx, center_split_h),
        )
        .key("clustivo-center-dock-split")
        .handle_key("bottom-dock-resize-handle")
        .min_sizes(min_main_h, min_dock_h)
        .divider_width(1.0)
        .handle_size(6.0)
        .divider_color(k.c.border_base)
        .active_color(k.c.border_focus)
        .label(tr(ctx.lang, "dock.resize_handle_label"))
        .help(tr(ctx.lang, "dock.resize_handle_help"))
        .tab_stop(true)
        .on_change_tx(move |s: &mut S, new_ratio: f32, tx: &mut Tx| {
            let new_h = ((1.0 - new_ratio) * span_for_cb).round();
            dispatch(
                s,
                tx,
                GuiAction::ResizeBottomDockViewport {
                    height: new_h,
                    viewport_height: span_for_cb,
                },
            );
        })
        .on_double_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ResetBottomDockHeight);
        })
        .build(k);

        center_col = center_col.child(
            col()
                .w_full()
                .grow(1.0)
                .min_w(0.0)
                .min_h(0.0)
                .child(split_main_dock),
        );
    } else {
        center_col = center_col.child(main_content_el);
    }

    // Bottom status bar strip (always visible; shows dock toggle, active cluster, PF count, updater)
    center_col = center_col
        .child(h_divider(k.c.border_weak))
        .child(render_status_bar(&ctx, chrome_bg));

    let motion = if reduced_motion {
        PaneMotion::new()
    } else {
        PaneMotion::new().spring(Spring::new(0.28, 0.0))
    };

    let split = if gui.sidebar_icon_rail {
        let mut sv = SplitView::new(center_col)
            .toolbar(toolbar)
            .toolbar_in_panel()
            .titlebar_inset(cx.titlebar_inset())
            .pane_motion(motion)
            .reduced_motion(reduced_motion);
        if !narrow_inspector_overlay {
            sv = sv.inspector(
                &gui.widgets.inspector_pane,
                |s: &mut S| &mut s.gui_mut().widgets.inspector_pane,
                inspector_el,
            );
        }
        sv.build(k)
    } else {
        let mut sv = SplitView::new(center_col)
            .sidebar(
                &gui.widgets.sidebar_pane,
                |s: &mut S| &mut s.gui_mut().widgets.sidebar_pane,
                sidebar_el,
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
            .sidebar_peek(SidebarPeek::new())
            .pane_motion(motion)
            .reduced_motion(reduced_motion);
        if !narrow_inspector_overlay {
            sv = sv.inspector(
                &gui.widgets.inspector_pane,
                |s: &mut S| &mut s.gui_mut().widgets.inspector_pane,
                inspector_el,
            );
        }
        sv.build(k)
    };

    let hotbar = render_hotbar(&ctx, &mut layer);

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

    // Floating Shell Popovers: Namespace Picker, Quick Prefs & Hotbar Quick-Action Menu
    mount_namespace_picker_popover(&ctx, &mut layer);
    mount_quick_prefs_popover(&ctx, &mut layer);
    mount_hotbar_quick_menu(&ctx, &mut layer);
    if narrow_inspector_overlay {
        mount_inspector_slideover_overlay(&ctx, overlay_inspector_w, &mut layer);
    }
    mount_f20_f23_and_t4_modals(&ctx, root_size, &mut layer);

    mount_overlays(
        &ctx,
        root_size,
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

/// Extension Slot 7 (`SystemContextBannerSlot`): renders persistent global context banners
/// below the 3px Production perimeter strip (auto-update, sign-in needed, and future P0-1
/// RBAC impersonation / air-gapped notices via `components::status::impersonation_banner`).
fn render_system_context_banners<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> Option<El> {
    let k = &ctx.theme.kit;
    let mut stack = col()
        .key("system-context-banner-slot")
        .role("region")
        .label(tr(ctx.lang, "shell.system_context_aria"))
        .w_full()
        .min_w(0.0);
    let mut has_any = false;

    // Priority 0: Persistent non-dismissible Offline Case Replay banner (`P2-3`).
    // Rendered ABOVE `impersonation_banner` and forces strict Read-Only mode.
    if let Some(replay) = ctx.gui.active_case_replay() {
        let dispatch = ctx.dispatch;
        let replay_cid = replay.replay_cluster_id.clone();
        let ro_colors = ctx.theme.k8s.read_only;
        let warn_colors = ctx.theme.k8s.pending;
        let stripped_label = tr_fmt(
            ctx.lang,
            "case_replay.stripped_secrets_fmt",
            &[(
                "count",
                &replay.redaction_report.stripped_secret_objects.to_string(),
            )],
        );
        let detail = format!(
            "{} ({}) · {} · {}",
            replay.title, replay.case_id, replay.source_cluster_name, stripped_label
        );
        let replay_banner = row()
            .key("case-replay-active-banner")
            .role("status")
            .w_full()
            .min_w(0.0)
            .px(spacing::LG)
            .py(6.0)
            .gap(spacing::MD)
            .flex_wrap()
            .shrink()
            .center_y()
            .fill(warn_colors.bg)
            .border(1.0, warn_colors.border)
            .child(status_pill(
                tr(ctx.lang, "case_replay.banner_badge"),
                warn_colors,
                ctx.theme,
            ))
            .child(status_pill(
                tr(ctx.lang, "case_replay.banner_ro_enforced"),
                ro_colors,
                ctx.theme,
            ))
            .child(
                text(detail)
                    .font(k.ty.small_medium)
                    .color(k.c.text_base)
                    .wrap()
                    .grow(1.0)
                    .min_w(160.0),
            )
            .child(spacer())
            .child(
                Button::new(tr(ctx.lang, "case_replay.exit_btn"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::CloseIncidentCase {
                                replay_cluster_id: replay_cid.clone(),
                            },
                        );
                    })
                    .build(k)
                    .key("case-replay-exit-btn"),
            );
        stack = stack.child(replay_banner).child(h_divider(k.c.border_weak));
        has_any = true;
    }

    // Priority 1: Persistent non-dismissible purple RBAC Impersonation banner (`P0-1`).
    if let Some(imp_state) = ctx.gui.active_impersonation()
        && let Some(spec) = &imp_state.spec
    {
        let identity = spec.display_summary();
        let mode_label = if imp_state.forced_read_only {
            tr(ctx.lang, "impersonation.read_only_enforced")
        } else {
            tr(ctx.lang, "impersonation.mutations_allowed")
        };
        let mut summary = format!(
            "{} · {}",
            tr_fmt(
                ctx.lang,
                "impersonation.banner_prefix",
                &[("identity", &identity)],
            ),
            mode_label
        );
        if let Some(base) = &imp_state.base_identity
            && !base.trim().is_empty()
        {
            summary.push_str(" · ");
            summary.push_str(&tr_fmt(
                ctx.lang,
                "impersonation.base_identity",
                &[("identity", base)],
            ));
        }
        let dispatch = ctx.dispatch;
        let prefill_user = Some(spec.user.clone());
        let prefill_groups = (!spec.groups.is_empty()).then(|| spec.groups.join(", "));
        let banner = impersonation_banner(
            "impersonation-active-banner",
            &summary,
            tr(ctx.lang, "impersonation.switch_identity"),
            tr(ctx.lang, "impersonation.exit"),
            ctx.theme,
            move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::OpenImpersonationModal {
                        prefill_user: prefill_user.clone(),
                        prefill_groups: prefill_groups.clone(),
                    },
                );
            },
            move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ExitImpersonation);
            },
        );
        stack = stack.child(banner).child(h_divider(k.c.border_weak));
        has_any = true;
    }

    // Priority 2: Compact Air-Gapped Mode indicator banner (`P0-2`).
    if ctx.gui.config.air_gapped {
        let dispatch = ctx.dispatch;
        let colors = ctx.theme.k8s.read_only;
        let airgap_banner = row()
            .key("air-gapped-active-banner")
            .role("status")
            .w_full()
            .min_w(0.0)
            .px(spacing::LG)
            .py(5.0)
            .gap(spacing::MD)
            .flex_wrap()
            .shrink()
            .center_y()
            .fill(colors.bg)
            .border(1.0, colors.border)
            .child(
                text(tr(ctx.lang, "air_gapped.banner_title"))
                    .font(k.ty.small_medium)
                    .color(colors.fg)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            )
            .child(
                text(tr(ctx.lang, "air_gapped.banner_detail"))
                    .font(k.ty.small)
                    .color(k.c.text_base)
                    .wrap()
                    .grow(1.0)
                    .min_w(160.0),
            )
            .child(spacer())
            .child(
                Button::new(tr(ctx.lang, "nav.settings"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::EnterGlobalScope(ActiveView::Settings));
                    })
                    .build(k),
            );
        stack = stack.child(airgap_banner).child(h_divider(k.c.border_weak));
        has_any = true;
    }

    if let Some(banner) = render_update_banner(ctx) {
        stack = stack.child(banner).child(h_divider(k.c.border_weak));
        has_any = true;
    }
    if let Some(kc_banner) = render_kubeconfig_perms_banner(ctx) {
        stack = stack.child(kc_banner).child(h_divider(k.c.border_weak));
        has_any = true;
    }
    if let Some(signin_banner) = render_sign_in_banner(ctx) {
        stack = stack.child(signin_banner).child(h_divider(k.c.border_weak));
        has_any = true;
    }

    has_any.then_some(stack)
}

/// SEC-KC: Compact dismissible amber banner warning when local kubeconfig files are overly
/// permissive (wider than `0600`). Never auto-runs `chmod`; offers 1-click Copy instead.
fn render_kubeconfig_perms_banner<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> Option<El> {
    let gui = ctx.gui;
    if gui.kubeconfig_perms_banner_dismissed {
        return None;
    }
    let bad: Vec<_> = gui
        .kubeconfig_permission_findings
        .iter()
        .filter(|f| f.status == KubeconfigPermissionStatus::OverlyPermissive)
        .collect();
    let primary = bad.first()?;

    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let full_cmd = clustivo_types::format_chmod_600_command_many(
        bad.iter()
            .map(|f| (f.path.as_str(), Some(f.display_path.as_str()))),
    )
    .unwrap_or_else(|| {
        clustivo_types::format_chmod_600_command(&primary.path, Some(&primary.display_path))
    });

    let (message, copy_key) = if bad.len() == 1 {
        let reason_text = if primary.reasons.is_empty() {
            tr(lang, "kubeconfig_perms.reason.world_readable").to_owned()
        } else {
            primary
                .reasons
                .iter()
                .map(|code| {
                    let key = match code.as_str() {
                        "world-readable" => "kubeconfig_perms.reason.world_readable",
                        "world-writable" => "kubeconfig_perms.reason.world_writable",
                        "group-readable" => "kubeconfig_perms.reason.group_readable",
                        "group-writable" => "kubeconfig_perms.reason.group_writable",
                        "other-exec" => "kubeconfig_perms.reason.other_exec",
                        "group-exec" => "kubeconfig_perms.reason.group_exec",
                        _ => return code.clone(),
                    };
                    tr(lang, key).to_owned()
                })
                .collect::<Vec<_>>()
                .join(", ")
        };

        let mode = primary.mode_octal.as_deref().unwrap_or("0644");
        let cmd_path = full_cmd
            .strip_prefix("chmod 600 ")
            .unwrap_or(&primary.display_path)
            .to_owned();
        (
            tr_fmt(
                lang,
                "kubeconfig_perms.banner",
                &[
                    ("path", &primary.display_path),
                    ("mode", mode),
                    ("reason", &reason_text),
                    ("cmd_path", &cmd_path),
                ],
            ),
            "kubeconfig_perms.copy_chmod",
        )
    } else {
        let details = bad
            .iter()
            .map(|f| {
                format!(
                    "{} ({})",
                    f.display_path,
                    f.mode_octal.as_deref().unwrap_or("0644")
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        (
            tr_fmt(
                lang,
                "kubeconfig_perms.banner_many",
                &[
                    ("count", &bad.len().to_string()),
                    ("details", &details),
                    ("cmd", &full_cmd),
                ],
            ),
            "kubeconfig_perms.copy_chmod_all",
        )
    };

    let mut banner = row()
        .key("kubeconfig-perms-warning-banner")
        .role("status")
        .w_full()
        .min_w(0.0)
        .px(spacing::LG)
        .py(6.0)
        .gap(spacing::MD)
        .flex_wrap()
        .shrink()
        .center_y()
        .fill(theme.k8s.pending.bg)
        .border(1.0, theme.k8s.pending.border)
        .child(status_pill(
            tr(lang, "kubeconfig_perms.title"),
            theme.k8s.pending,
            theme,
        ))
        .child(
            text(message)
                .font(k.ty.small)
                .color(k.c.text_base)
                .wrap()
                .grow(1.0)
                .min_w(160.0),
        );

    let copy_label = tr(lang, copy_key).to_owned();
    banner = banner
        .child(
            Button::new(tr(lang, copy_key))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::CopyText {
                            label: copy_label.clone(),
                            text: full_cmd.clone(),
                            sensitive: false,
                        },
                    );
                })
                .build(k)
                .key("kubeconfig-perms-copy-chmod-btn"),
        )
        .child(
            Button::new(tr(lang, "kubeconfig_perms.dismiss"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::DismissKubeconfigPermsBanner);
                })
                .build(k)
                .key("kubeconfig-perms-dismiss-btn"),
        );

    Some(banner)
}

/// Narrow-pane (`< 1080px`) Inspector Slide-Over Overlay (`440px` clamped to `root_size[0] - 24px`)
/// with `k.c.scrim`, `k.elevate`, and `.modal(true, ...)` focus trap so the table is never crushed.
fn mount_inspector_slideover_overlay<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    overlay_w: f32,
    layer: &mut Vec<El>,
) {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let panel = col()
        .key("inspector-slideover-overlay")
        .role("dialog")
        .label(tr(lang, "inspector.overlay_label"))
        .w(overlay_w)
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .fill(k.c.bg_base)
        .border(
            if theme.high_contrast { 1.5 } else { 1.0 },
            k.c.border_strong,
        )
        .child(crate::views::inspector::render(ctx));

    // Invariant: `.modal(true, ...)` MUST be applied after `k.elevate(...)`.
    let dialog = k
        .elevate(panel, &k.elevation.overlay)
        .modal(true, |s: &mut S| {
            let g = s.gui_mut();
            if g.inspector.is_yaml_dirty() {
                g.inspector.dirty_yaml_guard =
                    Some(crate::state::DirtyYamlGuardAction::CloseInspector);
                g.bump_revision();
            } else {
                g.inspector.zeroize_sensitive();
                g.inspector.key = None;
                g.inspector.yaml.clear();
                g.inspector.yaml_draft.clear();
                g.inspector.yaml_editing = false;
                g.inspector.yaml_validation_error = None;
                g.inspector.raw_json = None;
                g.inspector.dirty_yaml_guard = None;
                g.image_layer_report = None;
                g.image_layer_loading = false;
                g.image_layer_error = None;
                g.image_layer_selected_idx = None;
                g.image_layer_selected_image = None;
                g.inspector.open = false;
                g.inspector.presentation = crate::state::InspectorPresentationMode::SideDrawer;
                g.widgets.inspector_pane.set_open(false);
                g.bump_revision();
            }
        })
        .modal_click_outside(true);

    layer.push(
        el().key("inspector-slideover-scrim")
            .absolute(0.0, 0.0)
            .w_full()
            .h_full()
            .fill(k.c.scrim)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::CloseInspector);
            })
            .a11y_hidden(),
    );
    layer.push(
        row()
            .key("inspector-slideover-layer")
            .absolute(0.0, 0.0)
            .w_full()
            .h_full()
            .min_w(0.0)
            .min_h(0.0)
            .child(spacer())
            .child(dialog),
    );
}

static ICON_SHELL_CHECK: Icon = Icon {
    name: "clustivo-shell-check",
    view: 16.0,
    body: r#"<path d="M3.5 8.5L6.5 11.5L12.5 4.5" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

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
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::DismissRollbackNotice);
                        })
                        .build(k),
                ),
        );
    }

    match &gui.update_state {
        UpdateState::Available(info) => {
            let label = tr_fmt(lang, "update.available", &[("ver", &info.latest_version)]);
            let detail = tr_fmt(
                lang,
                "update.banner_available_detail",
                &[
                    ("current", &info.current_version),
                    ("latest", &info.latest_version),
                ],
            );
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
                        text(detail)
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
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::OpenUpdateModal);
                            })
                            .build(k)
                            .key("update-banner-open-modal-btn"),
                    )
                    .child(
                        Button::new(tr(lang, "update.remind_later_btn"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::DismissUpdateBanner);
                            })
                            .build(k),
                    ),
            )
        }
        UpdateState::Downloading(prog) => {
            let p = gui.update_progress.as_ref().unwrap_or(prog);
            let pct = (p.overall_fraction() * 100.0).round() as u32;
            // T4-54: Disable Cancel once Installing or Finalizing begins.
            let cancel_disabled = matches!(
                p.stage,
                UpdateStage::Installing | UpdateStage::Finalizing | UpdateStage::Completed
            );
            let mut banner_row = row()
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
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::OpenUpdateModal);
                        })
                        .build(k),
                );
            if !cancel_disabled {
                banner_row = banner_row.child(
                    Button::new(tr(lang, "update.cancel_download_btn"))
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::CancelUpdate);
                        })
                        .build(k)
                        .key("update-banner-cancel-btn"),
                );
            }
            Some(banner_row)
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
                        .on_press(move |s: &mut S, tx: &mut Tx| {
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
                    text(tr_fmt(
                        lang,
                        "update.banner_staged_detail",
                        &[("ver", target_version)],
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
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::OpenUpdateModal);
                        })
                        .build(k),
                ),
        ),
        UpdateState::ExternallyManaged {
            origin,
            release: Some(info),
        } => {
            // T4-42: Localized strings + direct Copy Upgrade Command action with toast.
            let mgr = origin
                .manager_name()
                .unwrap_or_else(|| tr(lang, "update.package_manager_fallback"));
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
                        text(tr_fmt(
                            lang,
                            "update.banner_external_available",
                            &[("ver", &info.latest_version)],
                        ))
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
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::CopyExternalUpgradeCommand);
                            })
                            .build(k)
                            .key("update-external-copy-cmd-btn"),
                    )
                    .child(
                        Button::new("×")
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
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
                .on_press(move |s: &mut S, tx: &mut Tx| {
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
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::OpenExternalUrl(url.clone()));
                })
                .build(k),
        );
    }

    bar = bar.child(
        Button::new(tr(lang, "cluster.reauth"))
            .variant(ButtonVariant::Submit)
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ReauthCluster(cid.clone()));
            })
            .build(k)
            .key("sign-in-reauth-btn"),
    );

    Some(bar)
}

/// Multi-tab `TabStrip` bar + Split Pane toggle (`F-02.1`). Auto-hidden when only 1 tab is open.
fn render_workspace_tab_strip<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, chrome_bg: Color) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let bar_h = if theme.dense {
        chrome::TABSTRIP_H_DENSE
    } else {
        chrome::TABSTRIP_H
    };

    let mut strip = row()
        .key("clustivo-workspace-tabs")
        .w_full()
        .min_h(bar_h)
        .min_w(0.0)
        .px(10.0)
        .py(spacing::XS)
        .gap(5.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .fill(chrome_bg);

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
                    .on_press(move |s: &mut S, tx: &mut Tx| {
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
                    .on_press(move |s: &mut S, tx: &mut Tx| {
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
                .on_press(move |s: &mut S, tx: &mut Tx| {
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
            .on_press(move |s: &mut S, tx: &mut Tx| {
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
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetSplitSecondaryView(v));
                })
                .build(k),
        );
    }
    bar.child(spacer()).child(
        Button::new("×")
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleSplitPane);
            })
            .build(k)
            .label(tr(ctx.lang, "a11y.close_dialog")),
    )
}

/// Display metadata mapping each intelligence [`NavGroup`] to its sidebar section & SVG icon.
/// All view memberships come directly from [`components::nav_registry::NAV_ITEMS`] (single source of truth).
const SIDEBAR_DOMAIN_META: &[(SidebarSectionId, NavGroup, &str, &Icon)] = &[
    (
        SidebarSectionId::DomainObserve,
        NavGroup::Observe,
        "sidebar.group.observe",
        &sidebar_icons::ICON_OBSERVE,
    ),
    (
        SidebarSectionId::DomainDelivery,
        NavGroup::Delivery,
        "sidebar.group.delivery",
        &sidebar_icons::ICON_HELM,
    ),
    (
        SidebarSectionId::DomainSecurity,
        NavGroup::Security,
        "sidebar.group.security",
        &sidebar_icons::ICON_SECURITY,
    ),
    (
        SidebarSectionId::DomainCapacity,
        NavGroup::Capacity,
        "sidebar.group.capacity",
        &sidebar_icons::ICON_CAPACITY,
    ),
    (
        SidebarSectionId::DomainPlatform,
        NavGroup::Platform,
        "sidebar.group.platform",
        &sidebar_icons::ICON_FLEET,
    ),
];

/// Returns the ordered list of detected Add-on views for the active cluster via [`NavRegistry`].
#[cfg(test)]
fn detected_addon_views(modules: clustivo_types::DetectedEcosystemModules) -> Vec<ActiveView> {
    NavRegistry::detected_addons(SidebarPersona::Operator, modules)
        .into_iter()
        .map(|item| item.view)
        .collect()
}

/// 52px Collapsed SVG Domain Icon Rail (`sidebar-ux-redesign.md` §3.5) with anchored domain flyouts.
/// Driven 100% by [`NavRegistry`] so Sidebar and Icon Rail stay in exact 1:1 parity across all 46 views.
fn render_icon_rail<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let persona = gui.config.persona;
    let is_dev_persona = persona == SidebarPersona::Developer;
    let is_global_scope = gui.active_view.scope() == ViewScope::Global;
    let modules = gui.detected_modules();
    let addon_views: Vec<ActiveView> = NavRegistry::detected_addons(persona, modules)
        .into_iter()
        .map(|item| item.view)
        .collect();

    let mut rail = col()
        .key("clustivo-icon-rail")
        .w(chrome::ICON_RAIL_W)
        .h_full()
        .py(8.0)
        .px(5.0)
        .gap(5.0)
        .items_center()
        .fill(k.c.bg_deep)
        .child(
            Button::new("»")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .help(tr(lang, "shell.icon_rail"))
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleSidebarIconRail);
                })
                .build(k)
                .key("icon-rail-expand-btn")
                .label(tr(lang, "a11y.expand_sidebar")),
        )
        .child(h_divider(k.c.border_weak));

    type RailPressCb<H> = Box<dyn Fn(&mut H, &mut Tx) + 'static>;

    let make_rail_btn = |key_id: String,
                         svg: &'static Icon,
                         tooltip: &str,
                         active: bool,
                         dot_color: Option<Color>,
                         on_press: RailPressCb<S>|
     -> El {
        let icon_ink = if active {
            if theme.high_contrast {
                k.c.text_base
            } else {
                k.c.bg_accent
            }
        } else {
            k.c.icon_muted
        };
        let mut btn = row()
            .key(key_id)
            .role("button")
            .label(tooltip.to_owned())
            .help(tooltip.to_owned())
            .size(38.0, 34.0)
            .center()
            .radius(7.0)
            .fill(if active {
                k.c.pressed
            } else {
                Color::TRANSPARENT
            })
            .border(
                if active && theme.high_contrast {
                    1.5
                } else {
                    1.0
                },
                if active {
                    if theme.high_contrast {
                        k.c.border_strong
                    } else {
                        k.c.bg_accent.alpha(0.55)
                    }
                } else {
                    Color::TRANSPARENT
                },
            )
            .on_press(move |s: &mut S, tx: &mut Tx| on_press(s, tx))
            .child(icon(svg, 16.0).color(icon_ink).a11y_hidden());
        if active {
            btn = btn.child(
                el().absolute(0.0, 9.0)
                    .size(3.0, 16.0)
                    .radius(1.5)
                    .fill(k.c.bg_accent)
                    .a11y_hidden(),
            );
        }
        if let Some(dc) = dot_color {
            btn = btn.child(
                el().absolute(28.0, 5.0)
                    .size(6.0, 6.0)
                    .radius(3.0)
                    .fill(dc)
                    .a11y_hidden(),
            );
        }
        k.interactive(btn)
    };

    let dot_for = |hl: Option<HealthLevel>| match hl {
        Some(HealthLevel::Error) => Some(theme.k8s.failed.fg),
        Some(HealthLevel::Warning | HealthLevel::Pending) => Some(theme.k8s.pending.fg),
        _ => None,
    };

    if is_global_scope {
        for item in NavRegistry::global_views(GlobalNavSection::Fleet, persona) {
            let v = item.view;
            rail = rail.child(make_rail_btn(
                format!("icon-rail-global-{v:?}"),
                icon_for_view(v),
                tr(lang, v.i18n_key()),
                gui.active_view == v,
                dot_for(view_health_level(gui, v)),
                Box::new(move |s, tx| {
                    dispatch(s, tx, GuiAction::EnterGlobalScope(v));
                    dispatch(s, tx, GuiAction::SetSidebarFlyout(None));
                }),
            ));
        }
        rail = rail.child(h_divider(k.c.border_weak));
        for item in NavRegistry::global_views(GlobalNavSection::Tools, persona) {
            let v = item.view;
            rail = rail.child(make_rail_btn(
                format!("icon-rail-global-{v:?}"),
                icon_for_view(v),
                tr(lang, v.i18n_key()),
                gui.active_view == v,
                dot_for(view_health_level(gui, v)),
                Box::new(move |s, tx| {
                    dispatch(s, tx, GuiAction::EnterGlobalScope(v));
                    dispatch(s, tx, GuiAction::SetSidebarFlyout(None));
                }),
            ));
        }
    } else {
        // 1. Cluster Overview (`ActiveView::Pulse`)
        rail = rail.child(make_rail_btn(
            "icon-rail-PLS".to_owned(),
            &sidebar_icons::ICON_PULSE,
            tr(lang, "nav.cluster_overview"),
            gui.active_view == ActiveView::Pulse,
            dot_for(pulse_health_level(gui)),
            Box::new(move |s, tx| {
                dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Pulse));
                dispatch(s, tx, GuiAction::SetSidebarFlyout(None));
            }),
        ));

        // 2. Kubernetes Resources, AutoScaling & CRDs flyout
        let kinds_open = gui.sidebar_flyout_group.as_deref() == Some("kinds");
        rail = rail.child(make_rail_btn(
            "icon-rail-kinds-flyout-btn".to_owned(),
            &sidebar_icons::ICON_POD,
            tr(lang, "shell.resource_kinds_flyout"),
            kinds_open
                || gui.active_view == ActiveView::Workloads
                || gui.active_view == ActiveView::AutoScaling,
            None,
            Box::new(move |s, tx| {
                dispatch(s, tx, GuiAction::SetSidebarFlyout(Some("kinds".to_owned())));
            }),
        ));

        // 3. Auto-detected Add-ons flyout (only shown when at least one add-on is present)
        if !addon_views.is_empty() {
            let addons_open = gui.sidebar_flyout_group.as_deref() == Some("addons");
            let addons_active = addons_open || addon_views.contains(&gui.active_view);
            let addons_health = addon_views
                .iter()
                .filter_map(|&v| view_health_level(gui, v))
                .max();
            rail = rail.child(make_rail_btn(
                "icon-rail-addons-flyout-btn".to_owned(),
                &sidebar_icons::ICON_CRD,
                tr(lang, "sidebar.addons_section"),
                addons_active,
                dot_for(addons_health),
                Box::new(move |s, tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetSidebarFlyout(Some("addons".to_owned())),
                    );
                }),
            ));
        }

        // 4-8. Five Intelligence Domain flyouts (shared with full sidebar via NavRegistry; respects Developer persona)
        for &(sec_id, nav_group, title_key, svg) in SIDEBAR_DOMAIN_META {
            let slug = nav_group.slug();
            if is_dev_persona && sec_id == SidebarSectionId::DomainSecurity {
                continue;
            }
            let visible_views: Vec<ActiveView> =
                NavRegistry::views_in_group(nav_group, persona, modules)
                    .into_iter()
                    .map(|item| item.view)
                    .collect();
            if visible_views.is_empty() {
                continue;
            }
            let open = gui.sidebar_flyout_group.as_deref() == Some(slug);
            let active = open || visible_views.contains(&gui.active_view);
            let slug_owned = slug.to_owned();
            rail = rail.child(make_rail_btn(
                format!("icon-rail-domain-{slug}"),
                svg,
                tr(lang, title_key),
                active,
                dot_for(sidebar_domain_health(gui, sec_id)),
                Box::new(move |s, tx| {
                    dispatch(s, tx, GuiAction::SetSidebarFlyout(Some(slug_owned.clone())));
                }),
            ));
        }
    }

    // Bottom pinned Error Logs icon button
    let has_unread = gui.unread_error_count > 0;
    let err_label = if has_unread {
        format!(
            "{} ({})",
            tr(lang, "nav.error_logs"),
            gui.unread_error_count
        )
    } else {
        tr(lang, "nav.error_logs").to_owned()
    };
    rail = rail.child(spacer()).child(make_rail_btn(
        "icon-rail-ERR".to_owned(),
        &sidebar_icons::ICON_ERRORS,
        &err_label,
        gui.active_view == ActiveView::ErrorLogs,
        has_unread.then_some(theme.k8s.failed.fg),
        Box::new(move |s, tx| {
            dispatch(s, tx, GuiAction::SetActiveView(ActiveView::ErrorLogs));
            dispatch(s, tx, GuiAction::SetSidebarFlyout(None));
        }),
    ));

    // Anchored flyout panel for selected Icon Rail domain, Add-ons, or K8s Resource Kinds
    if !is_global_scope && let Some(group) = gui.sidebar_flyout_group.as_deref() {
        let (title, anchor_y, mut flyout_list) = match group {
            "kinds" => {
                let mut list = col().w_full().min_w(0.0).gap(3.0).padding(8.0);
                list = list.child(
                    Button::new(tr(lang, ActiveView::AutoScaling.i18n_key()))
                        .variant(if gui.active_view == ActiveView::AutoScaling {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Ghost
                        })
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetActiveView(ActiveView::AutoScaling));
                            dispatch(s, tx, GuiAction::SetSidebarFlyout(None));
                        })
                        .build(k)
                        .key("icon-rail-flyout-autoscaling"),
                );
                for rk in gui.available_kinds_slice() {
                    let rk_click = rk.clone();
                    list = list.child(
                        Button::new(format!(
                            "{} ({})",
                            localized_kind_nav_label(lang, rk),
                            gui.count_for_kind(rk)
                        ))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SelectResourceKind(rk_click.clone()));
                            dispatch(s, tx, GuiAction::SetSidebarFlyout(None));
                        })
                        .build(k),
                    );
                }
                (tr(lang, "shell.resource_kinds_flyout"), 84.0_f32, list)
            }
            "addons" => {
                let mut list = col().w_full().min_w(0.0).gap(3.0).padding(8.0);
                for &v in &addon_views {
                    let is_cur = gui.active_view == v;
                    let ic = icon_for_view(v);
                    let lbl = tr(lang, v.i18n_key());
                    list = list.child(
                        Button::new(lbl)
                            .label_with(move |font, ink| {
                                row()
                                    .gap(6.0)
                                    .center_y()
                                    .child(icon(ic, 13.0).color(ink).shrink_by(0.0).a11y_hidden())
                                    .child(
                                        text(lbl)
                                            .font(font)
                                            .color(ink)
                                            .truncate()
                                            .shrink()
                                            .min_w(0.0),
                                    )
                            })
                            .variant(if is_cur {
                                ButtonVariant::Submit
                            } else {
                                ButtonVariant::Ghost
                            })
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::SetActiveView(v));
                                dispatch(s, tx, GuiAction::SetSidebarFlyout(None));
                            })
                            .build(k)
                            .key(format!("icon-rail-addon-{v:?}")),
                    );
                }
                (tr(lang, "sidebar.addons_section"), 124.0_f32, list)
            }
            other => {
                let (idx, heading_key, views) = SIDEBAR_DOMAIN_META
                    .iter()
                    .enumerate()
                    .find(|(_, (_, g, _, _))| g.slug() == other)
                    .map(|(i, (_, g, l, _))| {
                        let list: Vec<ActiveView> =
                            NavRegistry::views_in_group(*g, persona, modules)
                                .into_iter()
                                .map(|item| item.view)
                                .collect();
                        (i, *l, list)
                    })
                    .unwrap_or((0, "sidebar.workspace_tools", Vec::new()));
                let mut list = col().w_full().min_w(0.0).gap(3.0).padding(8.0);
                for v in views {
                    let is_cur = gui.active_view == v;
                    list = list.child(
                        Button::new(tr(lang, v.i18n_key()))
                            .variant(if is_cur {
                                ButtonVariant::Submit
                            } else {
                                ButtonVariant::Ghost
                            })
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::SetActiveView(v));
                                dispatch(s, tx, GuiAction::SetSidebarFlyout(None));
                            })
                            .build(k),
                    );
                }
                (
                    tr(lang, heading_key),
                    (124.0 + idx as f32 * 39.0).min(300.0),
                    list,
                )
            }
        };

        let header = row()
            .w_full()
            .min_w(0.0)
            .px(10.0)
            .py(6.0)
            .gap(6.0)
            .center_y()
            .child(
                text(title.to_uppercase())
                    .font(theme.ty_overline)
                    .color(k.c.text_muted)
                    .truncate()
                    .grow(1.0)
                    .min_w(0.0),
            )
            .child(
                Button::new("×")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetSidebarFlyout(None));
                    })
                    .build(k)
                    .label(tr(lang, "a11y.close_dialog")),
            );
        flyout_list = col()
            .w_full()
            .min_w(0.0)
            .child(header)
            .child(h_divider(k.c.border_weak))
            .child(
                col()
                    .w_full()
                    .grow(1.0)
                    .min_w(0.0)
                    .min_h(0.0)
                    .scroll(ScrollSpec {
                        stick_bottom: false,
                    })
                    .child(flyout_list)
                    .scroll_bar(k),
            );

        let flyout_card = k.elevate(
            col()
                .key("icon-rail-flyout-card")
                .w(232.0)
                .max_h(420.0)
                .radius(8.0)
                .fill(k.c.layer_01)
                .border(1.0, k.c.border_strong)
                .child(flyout_list),
            &k.elevation.overlay,
        );
        layer.push(
            el().key("sidebar-flyout-backdrop")
                .absolute(0.0, 0.0)
                .w_full()
                .h_full()
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetSidebarFlyout(None));
                })
                .a11y_hidden(),
        );
        layer.push(flyout_card.pin(Some(114.0), Some(anchor_y), None, None));
    }

    rail
}

/// Leftmost pinned Cluster Hotbar rail with disambiguated badges, distinct per-cluster color
/// accents, hover tooltips, connection dots, Prod/RO/LocalDev badges, and right-click
/// (`on_secondary_press_tx`) quick-action menu (`F-01.5`).
fn render_hotbar<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let hotbar_ids = gui.hotbar_clusters();
    let badges = gui.hotbar_cluster_badges(&hotbar_ids);

    let in_global_scope = gui.active_view.scope() == ViewScope::Global;

    let mut clusters_col = col().w_full().min_w(0.0).gap(8.0).items_center();

    for (idx, cid) in hotbar_ids.iter().enumerate() {
        let is_active = !in_global_scope && gui.active_cluster.as_ref() == Some(cid);
        let is_background_selected = in_global_scope && gui.active_cluster.as_ref() == Some(cid);
        let is_in_merged = gui.selected_clusters.contains(cid);
        let is_prod = gui.is_production(Some(cid));
        let is_ro = gui.is_read_only(Some(cid));
        let is_local = gui.local_dev_badge(cid).is_some();
        let badge_label = badges
            .get(cid)
            .cloned()
            .unwrap_or_else(|| gui.cluster_initials(cid));
        let name = gui.cluster_display_name(cid);
        let (ar, ag, ab) = gui.cluster_accent_rgb(cid);
        let accent_col = Color {
            r: rune::theme::srgb_decode(f32::from(ar) / 255.0),
            g: rune::theme::srgb_decode(f32::from(ag) / 255.0),
            b: rune::theme::srgb_decode(f32::from(ab) / 255.0),
            a: 1.0,
        };

        let (conn_dot_color, conn_status_label) = gui
            .clusters
            .get(cid)
            .map(|cs| match &cs.entry.connection_state {
                ClusterConnectionState::Connected => (theme.k8s.running.fg, "Connected"),
                ClusterConnectionState::Connecting => (theme.k8s.pending.fg, "Connecting"),
                ClusterConnectionState::SignInNeeded(_) => (theme.k8s.failed.fg, "Sign-in needed"),
                ClusterConnectionState::Error(_) => (theme.k8s.failed.fg, "Error"),
                ClusterConnectionState::Disconnected => (theme.k8s.neutral.fg, "Disconnected"),
            })
            .unwrap_or((theme.k8s.neutral.fg, "Disconnected"));

        let border_col = if is_prod {
            theme.k8s.prod_lock.fg
        } else if is_active {
            accent_col
        } else if is_background_selected {
            accent_col.alpha(0.55)
        } else if is_in_merged {
            theme.k8s.running.fg
        } else {
            accent_col.alpha(0.30)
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

        let mut flags = Vec::new();
        flags.push(conn_status_label);
        if is_prod {
            flags.push("Prod");
        }
        if is_ro {
            flags.push("Read-Only");
        }
        if is_local {
            flags.push("Local");
        }
        let shortcut_hint = if idx < 9 {
            format!(" · Cmd/Ctrl+{}", idx + 1)
        } else {
            String::new()
        };
        let tooltip_text = format!(
            "{name}\n{}{shortcut_hint}\nAlt+Click merge · Shift+Click split · Right-click menu",
            flags.join(" · ")
        );

        let tile = row()
            .key(format!("hotbar-cluster-{}", cid.0))
            .role("button")
            .label(format!(
                "{} {} (Ctrl+{})",
                tr(lang, "shell.hotbar"),
                name,
                idx + 1
            ))
            .size(44.0, 44.0)
            .center_y()
            .radius(8.0)
            .fill(if is_active {
                accent_col.alpha(0.18)
            } else {
                k.c.layer_01
            })
            .border(if is_active || is_prod { 1.5 } else { 1.0 }, border_col)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                // T4-06: Shift+Click opens split pane; Alt+Click toggles merged multi-cluster view.
                if tx.mods().shift {
                    dispatch(s, tx, GuiAction::OpenClusterInSplitPane(click_cid.clone()));
                } else if tx.mods().alt {
                    dispatch(s, tx, GuiAction::ToggleMultiCluster(click_cid.clone()));
                } else {
                    dispatch(s, tx, GuiAction::SelectCluster(click_cid.clone()));
                }
            })
            .on_secondary_press(move |s: &mut S, _press, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleHotbarMenu(Some(rclick_cid.clone())));
            })
            .child(
                el().w(3.0)
                    .h(26.0)
                    .ml(2.0)
                    .radius(2.0)
                    .fill(if is_prod {
                        theme.k8s.prod_lock.fg
                    } else {
                        accent_col
                    })
                    .a11y_hidden(),
            )
            .child(
                col()
                    .grow(1.0)
                    .min_w(0.0)
                    .center()
                    .gap(2.0)
                    .child(
                        text(badge_label)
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

        let tipped_tile = Tooltip::new(format!("tt-hotbar-cluster-{}", cid.0))
            .placement(Placement::Right)
            .trigger(tile)
            .text(k, tooltip_text)
            .build(k, layer);
        clusters_col = clusters_col.child(tipped_tile);
    }

    let brand_icon = if theme.dark {
        &sidebar_icons::ICON_CLUSTIVO_BRAND_DARK
    } else {
        &sidebar_icons::ICON_CLUSTIVO_BRAND_LIGHT
    };
    let brand_bg = if theme.dark {
        k.c.bg_deep
    } else {
        k.c.layer_01
    };
    let brand_border = if theme.dark {
        Color::WHITE.alpha(0.16)
    } else {
        Color::BLACK.alpha(0.14)
    };
    let brand_btn = Tooltip::new("tt-hotbar-brand")
        .placement(Placement::Right)
        .trigger(
            col()
                .key("hotbar-brand")
                .role("button")
                .label(tr(lang, "a11y.hotbar_brand"))
                .size(34.0, 34.0)
                .center()
                .radius(9.0)
                .fill(brand_bg)
                .border(1.0, brand_border)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::EnterGlobalScope(ActiveView::Fleet));
                })
                .child(icon(brand_icon, 24.0).a11y_hidden()),
        )
        .text(k, tr(lang, "nav.fleet"))
        .build(k, layer);

    let global_hub_btn = Tooltip::new("tt-hotbar-global-hub")
        .placement(Placement::Right)
        .trigger(
            row()
                .key("hotbar-global-hub")
                .role("button")
                .label(tr(lang, "shell.all_clusters"))
                .size(44.0, 38.0)
                .center_y()
                .radius(8.0)
                .fill(if in_global_scope {
                    k.c.bg_accent.alpha(0.18)
                } else {
                    k.c.layer_01
                })
                .border(
                    if in_global_scope { 1.5 } else { 1.0 },
                    if in_global_scope {
                        k.c.bg_accent
                    } else {
                        k.c.border_weak
                    },
                )
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    let target = s.gui().last_global_view;
                    dispatch(s, tx, GuiAction::EnterGlobalScope(target));
                })
                .child(
                    el().w(3.0)
                        .h(22.0)
                        .ml(2.0)
                        .radius(2.0)
                        .fill(if in_global_scope {
                            k.c.bg_accent
                        } else {
                            Color::TRANSPARENT
                        })
                        .a11y_hidden(),
                )
                .child(
                    col().grow(1.0).min_w(0.0).center().child(
                        icon(&sidebar_icons::ICON_GLOBE, 16.0)
                            .color(if in_global_scope {
                                k.c.bg_accent
                            } else {
                                k.c.icon_muted
                            })
                            .a11y_hidden(),
                    ),
                ),
        )
        .text(k, tr(lang, "shell.all_clusters"))
        .build(k, layer);

    let catalog_btn = Tooltip::new("tt-hotbar-catalog")
        .placement(Placement::Right)
        .trigger(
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
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::EnterGlobalScope(ActiveView::Catalog));
                })
                .child(
                    icon(&sidebar_icons::ICON_CATALOG_GRID, 15.0)
                        .color(k.c.text_muted)
                        .a11y_hidden(),
                ),
        )
        .text(k, tr(lang, "nav.catalog"))
        .build(k, layer);

    let shortcuts_btn = Tooltip::new("tt-hotbar-shortcuts")
        .placement(Placement::Right)
        .trigger(
            col()
                .key("hotbar-shortcuts-btn")
                .role("button")
                .label(tr(lang, "shell.shortcuts_title"))
                .size(36.0, 30.0)
                .center()
                .radius(6.0)
                .fill(if gui.shortcuts_help_open {
                    k.c.layer_02
                } else {
                    k.c.layer_01
                })
                .border(
                    1.0,
                    if gui.shortcuts_help_open {
                        k.c.text_accent
                    } else {
                        k.c.border_weak
                    },
                )
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleShortcutsHelp);
                })
                .child(
                    text("?")
                        .font(theme.ty_mono_num)
                        .color(k.c.text_muted)
                        .a11y_hidden(),
                ),
        )
        .text(k, format!("{} (?)", tr(lang, "shell.shortcuts_title")))
        .build(k, layer);

    let settings_btn = Tooltip::new("tt-hotbar-settings")
        .placement(Placement::Right)
        .trigger(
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
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Settings));
                })
                .child(
                    icon(&sidebar_icons::ICON_SETTINGS, 15.0)
                        .color(k.c.text_muted)
                        .a11y_hidden(),
                ),
        )
        .text(k, tr(lang, "nav.settings"))
        .build(k, layer);

    col()
        .key("clustivo-hotbar")
        .w(chrome::HOTBAR_W)
        .h_full()
        .min_h(0.0)
        .py(10.0)
        .px(6.0)
        .gap(8.0)
        .items_center()
        .fill(k.c.bg_deep)
        .child(brand_btn)
        .child(global_hub_btn)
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
        .child(catalog_btn)
        .child(shortcuts_btn)
        .child(settings_btn)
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
    let cid_reauth = cid.clone();
    let cid_ro = cid.clone();
    let cid_bg = cid.clone();
    let cid_pin = cid.clone();
    let is_prod = ctx.gui.is_production(Some(&cid));
    let conn_state = ctx
        .gui
        .clusters
        .get(&cid)
        .map(|cs| cs.entry.connection_state.clone())
        .unwrap_or(ClusterConnectionState::Disconnected);

    let mut menu_col = col()
        .key("hotbar-quick-menu")
        .role("dialog")
        .label(tr(lang, "a11y.cluster_menu"))
        .w(220.0)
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
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleHotbarMenu(None));
                        })
                        .build(k)
                        .label(tr(lang, "a11y.close_dialog")),
                ),
        )
        .child(h_divider(k.c.border_weak));

    // T4-06: Contextual Connect / Disconnect / Reauth actions based on live connection state.
    let cid_terminal = cid.clone();
    match conn_state {
        ClusterConnectionState::Connected | ClusterConnectionState::Connecting => {
            menu_col = menu_col.child(
                Button::new(tr(lang, "cluster.disconnect"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::DisconnectCluster(cid_disc.clone()));
                        dispatch(s, tx, GuiAction::ToggleHotbarMenu(None));
                    })
                    .build(k),
            );
        }
        ClusterConnectionState::SignInNeeded(_) | ClusterConnectionState::Error(_) => {
            menu_col = menu_col.child(
                Button::new(tr(lang, "cluster.reauth"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ReauthCluster(cid_reauth.clone()));
                        dispatch(s, tx, GuiAction::ToggleHotbarMenu(None));
                    })
                    .build(k),
            );
        }
        ClusterConnectionState::Disconnected => {
            menu_col = menu_col.child(
                Button::new(tr(lang, "cluster.connect"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ConnectCluster(cid_conn.clone()));
                        dispatch(s, tx, GuiAction::ToggleHotbarMenu(None));
                    })
                    .build(k),
            );
        }
    }

    if is_prod && is_ro && !ctx.gui.config.global_read_only {
        menu_col = menu_col.child(
            Button::new(tr(lang, "break_glass.unlock_btn"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::OpenBreakGlassModal(cid_bg.clone()));
                    dispatch(s, tx, GuiAction::ToggleHotbarMenu(None));
                })
                .build(k)
                .key("hotbar-break-glass-btn"),
        );
    }

    menu_col = menu_col
        .child(
            Button::new(format!(">_ {}", tr(lang, "nav.terminal")))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    let switching_cluster = s.gui().active_cluster.as_ref() != Some(&cid_terminal);
                    dispatch(s, tx, GuiAction::SelectCluster(cid_terminal.clone()));
                    if switching_cluster {
                        let ns_valid = match &s.gui().namespace_scope {
                            NamespaceScope::All => true,
                            NamespaceScope::Named(ns) => s
                                .gui()
                                .clusters
                                .get(&cid_terminal)
                                .is_some_and(|cs| cs.namespaces.iter().any(|n| n == ns)),
                            NamespaceScope::Multiple(_) => false,
                        };
                        if !ns_valid {
                            dispatch(s, tx, GuiAction::SelectNamespace(NamespaceScope::All));
                        }
                    }
                    dispatch(s, tx, GuiAction::OpenLocalShell);
                    dispatch(s, tx, GuiAction::ToggleHotbarMenu(None));
                })
                .build(k)
                .key("hotbar-open-terminal-btn")
                .help("Open built-in cluster terminal (Ctrl/Cmd+Shift+T)"),
        )
        .child(
            Button::new(if is_ro {
                "Disable Read-Only Lock"
            } else {
                "Enable Read-Only Lock"
            })
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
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
            .on_press(move |s: &mut S, tx: &mut Tx| {
                // T4-06: Close menu immediately after Pin/Unpin.
                dispatch(s, tx, GuiAction::TogglePinHotbar(cid_pin.clone()));
                dispatch(s, tx, GuiAction::ToggleHotbarMenu(None));
            })
            .build(k),
        )
        .child(
            Button::new(tr(lang, "nav.settings"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Settings));
                    dispatch(s, tx, GuiAction::ToggleHotbarMenu(None));
                })
                .build(k),
        );

    let card = k.elevate(menu_col, &k.elevation.overlay);

    layer.push(
        el().key("hotbar-quick-menu-backdrop")
            .absolute(0.0, 0.0)
            .w_full()
            .h_full()
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleHotbarMenu(None));
            })
            .a11y_hidden(),
    );
    layer.push(card.pin(Some(64.0), Some(anchor_y), None, None));
}

/// Deterministic namespace accent dot color matching the Workloads table scope chips.
fn ns_picker_accent_color(ns: &str, theme: &ClustivoTheme) -> Color {
    let hash = ns.bytes().fold(0u32, |acc, b| {
        acc.wrapping_mul(31).wrapping_add(u32::from(b))
    });
    if theme.pod_colors.is_empty() {
        theme.kit.c.text_accent
    } else {
        theme.pod_colors[(hash as usize) % theme.pod_colors.len()]
    }
}

/// Floating searchable multi-select Namespace Picker Popover (`F-01.6`).
fn mount_namespace_picker_popover<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, layer: &mut Vec<El>) {
    if !ctx.gui.ns_picker_open {
        return;
    }
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let raw_query = gui.ns_picker_filter.trim().to_owned();
    let query = fold_search_text(&raw_query);
    let raw_query_submit = raw_query.clone();

    let search = TextInput::new(&gui.widgets.ns_picker_edit)
        .placeholder(tr(lang, "shell.filter_namespaces_placeholder"))
        .label(tr(lang, "shell.select_namespace"))
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.ns_picker_edit)
        .on_change(move |s: &mut S, tx: &mut Tx| {
            let val = s.gui().widgets.ns_picker_edit.text.clone();
            dispatch(s, tx, GuiAction::SetNamespacePickerFilter(val));
        })
        .on_submit(move |s: &mut S, tx: &mut Tx| {
            let typed = s.gui().widgets.ns_picker_edit.text.trim().to_owned();
            if typed.is_empty() && !raw_query_submit.is_empty() {
                dispatch(
                    s,
                    tx,
                    GuiAction::ToggleNamespaceInMultiScope(raw_query_submit.clone()),
                );
            } else if !typed.is_empty() {
                let q = fold_search_text(&typed);
                let target = s
                    .gui()
                    .union_selected_namespaces()
                    .into_iter()
                    .find(|n| fold_search_text(n) == q)
                    .unwrap_or(typed);
                dispatch(s, tx, GuiAction::ToggleNamespaceInMultiScope(target));
                s.gui_mut().widgets.ns_picker_edit = rune::TextEdit::new("");
                dispatch(s, tx, GuiAction::SetNamespacePickerFilter(String::new()));
            }
        })
        .build(k)
        .key("ns-picker-search-input")
        .w_full();

    // Union of namespaces from `NamespacesUpdated` and already-loaded resources (`T4-48`).
    let namespaces = gui.union_selected_namespaces();
    let active_selected_ns: Vec<String> = match &gui.namespace_scope {
        NamespaceScope::All => Vec::new(),
        NamespaceScope::Named(n) => vec![n.clone()],
        NamespaceScope::Multiple(v) => v.clone(),
    };
    let count_badge = if active_selected_ns.is_empty() {
        namespaces.len().to_string()
    } else {
        format!("{}/{}", active_selected_ns.len(), namespaces.len())
    };
    let footer_label = match &gui.namespace_scope {
        NamespaceScope::All => tr(lang, "shell.ns_all_loaded").to_owned(),
        NamespaceScope::Named(n) => format!("1 NS: {n}"),
        NamespaceScope::Multiple(v) => format!("{} NS selected", v.len()),
    };

    let mut selected_chips_row = row().w_full().min_w(0.0).gap(4.0).flex_wrap().shrink();
    for ns in &active_selected_ns {
        let ns_rm = ns.clone();
        let dot = ns_picker_accent_color(ns, theme);
        selected_chips_row = selected_chips_row.child(
            row()
                .key(format!("ns-picker-selected-chip-{ns}"))
                .role("button")
                .label(format!("Remove namespace {ns}"))
                .cursor(rune::Cursor::Pointer)
                .shrink()
                .min_w(0.0)
                .center_y()
                .gap(4.0)
                .px(6.0)
                .py(2.0)
                .radius(4.0)
                .fill(k.c.layer_02)
                .border(1.0, dot)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleNamespaceInMultiScope(ns_rm.clone()));
                })
                .child(el().size(6.0, 6.0).radius(3.0).fill(dot).a11y_hidden())
                .child(
                    text(ns.clone())
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(
                    text("×")
                        .font(theme.ty_mono_num)
                        .color(k.c.text_muted)
                        .a11y_hidden(),
                ),
        );
    }

    let quick_actions = row()
        .w_full()
        .min_w(0.0)
        .gap(4.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            Button::new(tr(lang, "shell.all_namespaces"))
                .variant(if gui.namespace_scope == NamespaceScope::All {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SelectNamespace(NamespaceScope::All));
                })
                .build(k)
                .key("ns-picker-all-btn"),
        )
        .child(
            Button::new(tr(lang, "shell.prev_namespace"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::TogglePreviousNamespace);
                    dispatch(s, tx, GuiAction::ToggleNamespacePicker);
                })
                .build(k)
                .key("ns-picker-prev-btn"),
        )
        .children((gui.namespace_scope != NamespaceScope::All).then(|| {
            Button::new(tr(lang, "shell.ns_clear_filter"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SelectNamespace(NamespaceScope::All));
                })
                .build(k)
                .key("ns-picker-clear-btn")
        }));

    let mut list = col().w_full().min_w(0.0).gap(3.0);
    let mut visible_count = 0usize;
    let mut has_exact_match = false;
    for ns in &namespaces {
        let folded = fold_search_text(ns);
        if !query.is_empty() && !folded.contains(&query) {
            continue;
        }
        if !query.is_empty() && folded == query {
            has_exact_match = true;
        }
        visible_count += 1;
        let is_checked = match &gui.namespace_scope {
            NamespaceScope::Named(n) => n == ns,
            NamespaceScope::Multiple(v) => v.iter().any(|x| x == ns),
            NamespaceScope::All => false,
        };
        let ns_toggle = ns.clone();
        let dot = ns_picker_accent_color(ns, theme);
        list = list.child(
            row()
                .key(format!("ns-picker-row-{ns}"))
                .role("checkbox")
                .label(format!("Toggle namespace {ns}"))
                .cursor(rune::Cursor::Pointer)
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .px(8.0)
                .py(5.0)
                .radius(5.0)
                .center_y()
                .fill(if is_checked {
                    k.c.layer_02
                } else {
                    k.c.layer_01
                })
                .border(1.0, if is_checked { dot } else { k.c.border_weak })
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::ToggleNamespaceInMultiScope(ns_toggle.clone()),
                    );
                })
                .child(
                    text(if is_checked { "☑" } else { "☐" })
                        .font(k.ty.small_medium)
                        .color(if is_checked {
                            k.c.text_accent
                        } else {
                            k.c.text_muted
                        })
                        .a11y_hidden(),
                )
                .child(el().size(7.0, 7.0).radius(3.5).fill(dot).a11y_hidden())
                .child(
                    text(ns.clone())
                        .font(if is_checked {
                            k.ty.small_medium
                        } else {
                            theme.ty_mono_num
                        })
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0),
                )
                .children(is_checked.then(|| {
                    text("✓")
                        .font(k.ty.small_medium)
                        .color(k.c.text_accent)
                        .a11y_hidden()
                })),
        );
    }

    if !raw_query.is_empty() && !has_exact_match {
        let ns_custom = raw_query.clone();
        let is_selected = active_selected_ns.iter().any(|x| x == &raw_query);
        list = list.child(
            Button::new(if is_selected {
                format!("✓ {raw_query}")
            } else {
                format!("+ {raw_query}")
            })
            .variant(if is_selected {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::ToggleNamespaceInMultiScope(ns_custom.clone()),
                );
                s.gui_mut().widgets.ns_picker_edit = rune::TextEdit::new("");
                dispatch(s, tx, GuiAction::SetNamespacePickerFilter(String::new()));
            })
            .build(k)
            .key("ns-picker-add-custom-btn")
            .w_full(),
        );
    }

    if visible_count == 0 && raw_query.is_empty() {
        list = list.child(
            col().w_full().min_w(0.0).padding(12.0).gap(4.0).child(
                text(tr(lang, "shell.no_namespaces_loaded"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            ),
        );
    }

    let popover = k.elevate(
        col()
            .key("ns-picker-popover")
            .w(312.0)
            .h(440.0)
            .max_h(440.0)
            .padding(10.0)
            .gap(8.0)
            .radius(8.0)
            .fill(k.c.layer_01)
            .border(1.0, k.c.border_strong)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .center_y()
                    .child(
                        text(tr(lang, "shell.select_namespace"))
                            .font(theme.ty_section)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(
                        row()
                            .px(6.0)
                            .py(1.0)
                            .radius(4.0)
                            .fill(k.c.layer_02)
                            .border(1.0, k.c.border_weak)
                            .child(
                                text(count_badge)
                                    .font(theme.ty_mono_num)
                                    .color(k.c.text_muted),
                            ),
                    )
                    .child(
                        Button::new("×")
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ToggleNamespacePicker);
                            })
                            .build(k)
                            .label(tr(lang, "a11y.close_dialog")),
                    ),
            )
            .child(search)
            .child(quick_actions)
            .children((!active_selected_ns.is_empty()).then_some(selected_chips_row))
            .child(
                col()
                    .key("ns-picker-list-scroll")
                    .w_full()
                    .grow(1.0)
                    .min_w(0.0)
                    .min_h(160.0)
                    .scroll(ScrollSpec {
                        stick_bottom: false,
                    })
                    .child(list)
                    .scroll_bar(k),
            )
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .center_y()
                    .child(
                        text(footer_label)
                            .font(theme.ty_overline)
                            .color(if gui.namespace_scope == NamespaceScope::All {
                                k.c.text_muted
                            } else {
                                k.c.text_accent
                            })
                            .truncate()
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(
                        Button::new(tr(lang, "shell.ns_done"))
                            .variant(ButtonVariant::Submit)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ToggleNamespacePicker);
                            })
                            .build(k)
                            .key("ns-picker-done-btn"),
                    ),
            ),
        &k.elevation.overlay,
    );

    layer.push(
        el().key("ns-picker-backdrop")
            .absolute(0.0, 0.0)
            .w_full()
            .h_full()
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleNamespacePicker);
            })
            .a11y_hidden(),
    );
    layer.push(popover.pin(None, Some(44.0), Some(180.0), None));
}

/// Subtle 1px vertical separator used inside toolbar and status bar chrome.
fn chrome_v_sep(color: Color, height: f32) -> El {
    el().w(1.0)
        .h(height)
        .fill(color)
        .shrink_by(0.0)
        .a11y_hidden()
}

/// Floating Quick Preferences popover on Toolbar right combining Theme, Language (EN/VI),
/// Font Scale, and Density (`Standard` / `Dense k9s`) — saves ~90px horizontal chrome on `960x620`.
fn mount_quick_prefs_popover<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, layer: &mut Vec<El>) {
    if !ctx.gui.quick_prefs_open {
        return;
    }
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let cur_scale = gui.config.clamped_font_scale();

    let mut theme_row = row()
        .w_full()
        .min_w(0.0)
        .gap(spacing::SM)
        .flex_wrap()
        .shrink();
    for (tk, key) in [
        (ThemeKind::Adaptive, "theme.short.adaptive"),
        (ThemeKind::StudioLight, "theme.short.studio_light"),
        (ThemeKind::HighContrast, "theme.short.high_contrast"),
        (ThemeKind::K9sDense, "theme.short.k9s_dense"),
    ] {
        let active = gui.config.theme == tk;
        theme_row = theme_row.child(
            Button::new(tr(lang, key))
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetTheme(tk));
                })
                .build(k)
                .key(format!("quick-prefs-theme-{tk:?}")),
        );
    }

    let mut lang_row = row()
        .w_full()
        .min_w(0.0)
        .gap(spacing::SM)
        .flex_wrap()
        .shrink();
    for (lg, lbl) in [(Language::En, "EN"), (Language::Vi, "VI")] {
        let active = lang == lg;
        lang_row = lang_row.child(
            Button::new(lbl)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetLanguage(lg));
                })
                .build(k)
                .key(format!("quick-prefs-lang-{lbl}")),
        );
    }

    let mut scale_row = row()
        .w_full()
        .min_w(0.0)
        .gap(spacing::SM)
        .flex_wrap()
        .shrink();
    for (scale, lbl) in [
        (0.9_f32, "0.9×"),
        (1.0, "1.0×"),
        (1.1, "1.1×"),
        (1.2, "1.2×"),
    ] {
        let active = (cur_scale - scale).abs() < 0.04;
        scale_row = scale_row.child(
            Button::new(lbl)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetFontScale(scale));
                })
                .build(k)
                .key(format!("quick-prefs-scale-{lbl}")),
        );
    }

    let is_dense = gui.config.theme == ThemeKind::K9sDense;
    let density_row = row()
        .w_full()
        .min_w(0.0)
        .gap(spacing::SM)
        .flex_wrap()
        .shrink()
        .child(
            Button::new(tr(lang, "shell.quick_prefs_density_standard"))
                .variant(if !is_dense {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    if s.gui().config.theme == ThemeKind::K9sDense {
                        dispatch(s, tx, GuiAction::SetTheme(ThemeKind::Adaptive));
                    }
                })
                .build(k)
                .key("quick-prefs-density-standard"),
        )
        .child(
            Button::new(tr(lang, "shell.quick_prefs_density_dense"))
                .variant(if is_dense {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetTheme(ThemeKind::K9sDense));
                })
                .build(k)
                .key("quick-prefs-density-dense"),
        );

    let card = k.elevate(
        col()
            .key("quick-prefs-popover")
            .role("dialog")
            .label(tr(lang, "shell.quick_prefs_title"))
            .w(292.0)
            .padding(spacing::LG)
            .gap(spacing::MD)
            .radius(radius::LG)
            .fill(k.c.layer_01)
            .border(
                if theme.high_contrast { 1.5 } else { 1.0 },
                k.c.border_strong,
            )
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .center_y()
                    .child(
                        text(tr(lang, "shell.quick_prefs_title"))
                            .font(theme.ty_section)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(
                        Button::new("×")
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::CloseQuickPrefs);
                            })
                            .build(k)
                            .key("quick-prefs-close-btn")
                            .label(tr(lang, "a11y.close_dialog")),
                    ),
            )
            .child(h_divider(k.c.border_weak))
            .child(
                text(tr(lang, "shell.quick_prefs_theme"))
                    .font(theme.ty_overline)
                    .color(k.c.text_faint),
            )
            .child(theme_row)
            .child(
                text(tr(lang, "shell.quick_prefs_language"))
                    .font(theme.ty_overline)
                    .color(k.c.text_faint),
            )
            .child(lang_row)
            .child(
                text(tr(lang, "shell.quick_prefs_font_scale"))
                    .font(theme.ty_overline)
                    .color(k.c.text_faint),
            )
            .child(scale_row)
            .child(
                text(tr(lang, "shell.quick_prefs_density"))
                    .font(theme.ty_overline)
                    .color(k.c.text_faint),
            )
            .child(density_row),
        &k.elevation.overlay,
    );

    layer.push(
        el().key("quick-prefs-backdrop")
            .absolute(0.0, 0.0)
            .w_full()
            .h_full()
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::CloseQuickPrefs);
            })
            .a11y_hidden(),
    );
    layer.push(card.pin(None, Some(46.0), Some(12.0), None));
}

/// Unified single Toolbar header inside `SplitView::toolbar`, adapting cleanly between
/// Global Mode (`All Clusters`) and Per-Cluster Mode (`lens-2026` §1.3, `BUG-18`).
///
/// 3-zone layout:
/// - Leading: breadcrumb title + version / PROD / Break-Glass status pills
/// - Trailing scope & actions: Namespace picker, Error Zoom | `+ YAML`, Terminal, `⌘K` | `+`/`◫` (when tab strip hidden) | RO, Quick Prefs
fn build_toolbar<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, toolbar_w: f32) -> Toolbar {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let in_global_scope = gui.active_view.scope() == ViewScope::Global;
    let font_scale = gui.config.clamped_font_scale();
    // Scale thresholds inversely with font scale so enlarged UI text also compacts gracefully.
    let eff_toolbar_w = toolbar_w / font_scale.max(1.0);
    let compact_toolbar = eff_toolbar_w < 840.0;
    let ultra_compact_toolbar = eff_toolbar_w < 720.0;
    let tab_strip_hidden = gui.workspace_tabs.len() <= 1 && !gui.split_pane_open;

    let cluster_label = gui
        .active_cluster
        .as_ref()
        .map(|cid| gui.cluster_display_name(cid))
        .unwrap_or_else(|| tr(lang, "shell.no_cluster").to_owned());

    let (crumb_prefix, crumb_leaf) = if in_global_scope {
        (
            tr(lang, "shell.all_clusters").to_owned(),
            tr(lang, gui.active_view.i18n_key()).to_owned(),
        )
    } else if gui.active_view == ActiveView::Workloads {
        if gui.sweep_all.active {
            (
                cluster_label,
                tr(lang, "shell.tab_all_resources").to_owned(),
            )
        } else {
            (cluster_label, gui.active_kind.plural.clone())
        }
    } else {
        (
            cluster_label,
            tr(lang, gui.active_view.i18n_key()).to_owned(),
        )
    };
    let view_title = format!("{crumb_prefix} › {crumb_leaf}");

    let mut title_row = row()
        .gap(if compact_toolbar { 5.0 } else { 7.0 })
        .center_y()
        .shrink()
        .min_w(0.0)
        .clip_rounded(0.0)
        .child(
            text(view_title)
                .key("header-view-title")
                .font(theme.ty_page_title)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        );

    if !in_global_scope {
        if !compact_toolbar
            && let Some(ver) = gui
                .active_cluster_state()
                .and_then(|cs| cs.entry.server_version.as_deref())
        {
            title_row = title_row.child(chrome_v_sep(k.c.border_weak, 14.0)).child(
                chip_pill(&strip_distro_version(ver), theme)
                    .key("header-version-pill")
                    .help(ver.to_owned()),
            );
        }

        if gui.is_production(None) {
            title_row = title_row.child(
                status_pill(tr(lang, "shell.prod_badge"), theme.k8s.prod_lock, theme)
                    .key("header-prod-pill"),
            );
        }

        // F-20.8 / BUG-18: Single unified Break-Glass Countdown Pill (removed duplicate from Status Bar).
        // Always suppressed on offline `.clustivo-case` replay clusters (`P2-3`, `qa` #1).
        let is_replay = gui.is_active_cluster_replay();
        let all_bg = gui.active_break_glass_states();
        if !is_replay && let Some(bg) = gui.active_break_glass_preferred() {
            let rem_secs = ((bg.expires_at_epoch_ms.saturating_sub(ctx.now_ms)).max(0) / 1_000)
                .min(86_400) as u64;
            let time_str = if rem_secs >= 3_600 {
                format!("{}h{:02}m", rem_secs / 3_600, (rem_secs % 3_600) / 60)
            } else {
                format!("{:02}:{:02}", rem_secs / 60, rem_secs % 60)
            };
            let bg_name = gui.cluster_display_name(&bg.cluster_id);
            let extra = if all_bg.len() > 1 {
                format!(" +{}", all_bg.len() - 1)
            } else {
                String::new()
            };
            let base_pill = tr_fmt(lang, "break_glass.countdown_pill", &[("time", &time_str)]);
            let pill_label = if compact_toolbar {
                format!("{base_pill}{extra}")
            } else {
                format!("{bg_name}: {base_pill}{extra}")
            };
            let bg_cid = bg.cluster_id.clone();
            title_row = title_row.child(
                Button::new(pill_label)
                    .variant(ButtonVariant::Danger)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RelockCluster(bg_cid.clone()));
                    })
                    .build(k)
                    .key("toolbar-break-glass-countdown-pill")
                    .max_w(if compact_toolbar { 132.0 } else { 220.0 }),
            );
        }
    }

    // Single-source-of-truth Safety Pill (`components::status::safety_pill`)
    let global_ro = gui.config.global_read_only;
    let cluster_ro = !in_global_scope && gui.is_cluster_only_read_only(None);
    let is_prod = !in_global_scope && gui.is_production(None);
    let bg_unlocked = !in_global_scope
        && !gui.is_active_cluster_replay()
        && gui.active_break_glass_preferred().is_some();
    let safety_kind = if bg_unlocked {
        SafetyPillKind::BreakGlassUnlocked
    } else if global_ro {
        SafetyPillKind::GlobalReadOnly
    } else if cluster_ro {
        SafetyPillKind::ClusterReadOnly
    } else if is_prod {
        SafetyPillKind::ProdLocked
    } else {
        SafetyPillKind::ReadWrite
    };
    let ro_full_label = if global_ro {
        tr(lang, "shell.ro_global")
    } else if cluster_ro {
        tr(lang, "shell.ro_cluster")
    } else if is_prod {
        tr(lang, "shell.prod_badge")
    } else {
        tr(lang, "shell.ro_rw")
    };
    let ro_short = if compact_toolbar && (global_ro || cluster_ro) {
        "RO"
    } else {
        ro_full_label
    };
    let ro_btn = row()
        .key("header-ro-lock-btn")
        .role("button")
        .label(tr(lang, "shell.read_only_badge"))
        .help(ro_full_label)
        .shrink_by(0.0)
        .focus_ring(2.0, 1.0, k.c.border_focus)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleGlobalReadOnly);
        })
        .child(chrome_safety_pill(safety_kind, ro_short, theme));

    // Command Palette (`Ctrl+K`) search-style pill trigger
    let palette_label = if compact_toolbar {
        "⌘K".to_owned()
    } else {
        format!("{}  ⌘K", tr(lang, "shell.search_shortcut"))
    };
    let palette_display = palette_label.clone();
    let palette_btn = Button::new(palette_label)
        .label_with(move |font, ink| {
            row()
                .gap(5.0)
                .center_y()
                .child(
                    icon(&sidebar_icons::ICON_SEARCH, 12.0)
                        .color(ink)
                        .shrink_by(0.0)
                        .a11y_hidden(),
                )
                .child(text(palette_display).font(font).color(ink))
        })
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::OpenPalette(PaletteMode::CommandPalette));
        })
        .build(k)
        .key("header-palette-btn")
        .label(tr(lang, "shell.command_palette"))
        .help(tr(lang, "shell.command_palette"));

    // Unified Quick Preferences Popover trigger (combines Theme, EN/VI, Font Scale, Density)
    let quick_prefs_btn = Button::new(tr(lang, "shell.quick_prefs"))
        .label_with(move |font, ink| {
            row()
                .gap(4.0)
                .center_y()
                .child(
                    icon(&sidebar_icons::ICON_SETTINGS, 13.0)
                        .color(ink)
                        .shrink_by(0.0)
                        .a11y_hidden(),
                )
                .child(if ultra_compact_toolbar {
                    el().size(0.0, 0.0).a11y_hidden()
                } else {
                    text(tr(lang, "shell.quick_prefs"))
                        .font(font)
                        .color(ink)
                        .truncate()
                        .shrink()
                        .min_w(0.0)
                })
        })
        .variant(if gui.quick_prefs_open {
            ButtonVariant::Submit
        } else {
            ButtonVariant::Ghost
        })
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleQuickPrefs);
        })
        .build(k)
        .key("header-quick-prefs-btn")
        .label(tr(lang, "shell.quick_prefs_title"))
        .help(tr(lang, "shell.quick_prefs_title"));

    let mut trailing = row()
        .gap(if ultra_compact_toolbar { 3.0 } else { 4.0 })
        .center_y()
        .shrink()
        .min_w(0.0);

    if !in_global_scope {
        // Scope group: Namespace picker + Error Zoom (single source of truth in Toolbar)
        let (ns_label, ns_help) = match &gui.namespace_scope {
            NamespaceScope::All => (
                format!("{} ▾", tr(lang, "shell.all_ns_short")),
                tr(lang, "shell.all_namespaces").to_owned(),
            ),
            NamespaceScope::Named(n) => (format!("ns: {n} ▾"), format!("Active namespace: {n}")),
            NamespaceScope::Multiple(list) => (
                format!("ns ({}) ▾", list.len()),
                format!("Active namespaces: {}", list.join(", ")),
            ),
        };
        let ns_display = ns_label.clone();
        let ns_max_w = if ultra_compact_toolbar { 76.0 } else { 112.0 };
        let ns_btn = Button::new(ns_label)
            .label_with(move |font, ink| {
                text(ns_display)
                    .font(font)
                    .color(ink)
                    .truncate()
                    .shrink()
                    .min_w(0.0)
                    .max_w(ns_max_w)
            })
            .variant(if gui.ns_picker_open {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleNamespacePicker);
            })
            .build(k)
            .key("header-namespace-btn")
            .help(ns_help)
            .shrink()
            .min_w(52.0);

        let ez_full_label = tr(lang, "shell.error_zoom");
        let ez_label = if ultra_compact_toolbar {
            if gui.error_zoom { "! ●" } else { "!" }.to_owned()
        } else if gui.error_zoom {
            format!("{ez_full_label} ●")
        } else {
            ez_full_label.to_owned()
        };
        let ez_btn = Button::new(ez_label)
            .variant(if gui.error_zoom {
                ButtonVariant::Danger
            } else {
                ButtonVariant::Ghost
            })
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleErrorZoom);
            })
            .build(k)
            .key("header-error-zoom-btn")
            .label(ez_full_label)
            .help(ez_full_label);

        let new_manifest_btn = Button::new(if ultra_compact_toolbar {
            "+"
        } else {
            tr(lang, "shell.new_manifest_short")
        })
        .variant(ButtonVariant::Ghost)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::OpenNewManifestLauncher);
        })
        .build(k)
        .key("header-new-manifest-btn")
        .label(tr(lang, "shell.new_manifest"))
        .help(tr(lang, "shell.new_manifest"));

        let terminal_label = if ultra_compact_toolbar {
            ">_".to_owned()
        } else {
            format!(">_ {}", tr(lang, "nav.terminal"))
        };
        let terminal_display = terminal_label.clone();
        let terminal_btn = Button::new(terminal_label)
            .label_with(move |font, ink| {
                text(terminal_display)
                    .font(font)
                    .color(ink)
                    .truncate()
                    .shrink()
                    .min_w(0.0)
            })
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .disabled(gui.active_cluster.is_none())
            .on_press(move |s: &mut S, tx: &mut Tx| {
                if s.gui().active_cluster.is_none() {
                    return;
                }
                dispatch(s, tx, GuiAction::OpenLocalShell);
            })
            .build(k)
            .key("header-terminal-btn")
            .label(tr(lang, "nav.terminal"))
            .help(tr(lang, "nav.terminal"))
            .shrink()
            .min_w(0.0);

        trailing = trailing
            .child(ns_btn)
            .child(ez_btn)
            .child(chrome_v_sep(k.c.border_weak, 14.0))
            .child(new_manifest_btn)
            .child(terminal_btn);
    }

    trailing = trailing.child(palette_btn);

    // When Workspace Tab Strip is auto-hidden (single tab, no split), expose compact `+` and `◫`.
    if tab_strip_hidden {
        trailing = trailing
            .child(
                Button::new("+")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::NewWorkspaceTab);
                    })
                    .build(k)
                    .key("workspace-new-tab-btn")
                    .label(tr(lang, "a11y.new_tab")),
            )
            .child(
                Button::new("◫")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleSplitPane);
                    })
                    .build(k)
                    .key("workspace-split-pane-btn")
                    .label(tr(lang, "shell.split_pane"))
                    .help(tr(lang, "shell.split_pane")),
            );
    }

    trailing = trailing
        .child(chrome_v_sep(k.c.border_weak, 14.0))
        .child(ro_btn)
        .child(quick_prefs_btn);

    Toolbar::new().leading(title_row).trailing(trailing)
}

/// Full Phase 1 + Phase 2 Redesign Sidebar (`sidebar-ux-redesign.md` + `lens-2026` §1).
///
/// Renders either the Global Mode Sidebar (when `gui.active_view.scope() == ViewScope::Global`)
/// or the Cluster Mode Sidebar built with native `rune_kit::shell::{Sidebar, SidebarSection, SidebarRow}`,
/// 16×16 monochrome SVGs, 3px left accent indicator, Unified Quick Filter, Dynamic Pinned section,
/// Cluster Overview, Core K8s Accordion with `More (N) ▸` progressive disclosure (above the fold
/// at 1280×800 & 960×620), CRDs, 5 Collapsible Intelligence Domains with semantic health dots,
/// single-line compact Persona footer (`Ops` / `Dev`), and fixed Error Logs / AI / Settings footer.
fn render_sidebar<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let row_h = if theme.dense { 22.0 } else { 26.0 };

    if gui.active_view.scope() == ViewScope::Global {
        return render_global_sidebar(ctx, row_h);
    }

    let kinds = gui.available_kinds_slice();
    let is_dev_persona = gui.config.persona == SidebarPersona::Developer;

    // Effective unified filter query (synced between `sidebar_filter_query` & `crd_search_query`)
    let raw_query = if !gui.sidebar_filter_query.trim().is_empty() {
        gui.sidebar_filter_query.trim()
    } else {
        gui.crd_search_query.trim()
    };
    let query_lower = fold_search_text(raw_query);
    let has_filter = !query_lower.is_empty();

    // -------------------------------------------------------------------------
    // Zone 0: Fixed Sidebar Header (`← All Clusters` + Unified Quick Filter)
    // -------------------------------------------------------------------------
    let cluster_name = gui
        .active_cluster
        .as_ref()
        .map(|cid| gui.cluster_display_name(cid))
        .unwrap_or_else(|| tr(lang, "shell.all_clusters").to_owned());

    let back_all_row = row()
        .key("sidebar-cluster-context-bar")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .center_y()
        .child(
            Button::new(format!("← {}", tr(lang, "shell.back_all_clusters")))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    let target = s.gui().last_global_view;
                    dispatch(s, tx, GuiAction::EnterGlobalScope(target));
                })
                .build(k)
                .key("sidebar-back-all-clusters-btn")
                .shrink_by(0.0),
        )
        .child(
            text(cluster_name)
                .font(theme.ty_overline)
                .color(k.c.text_faint)
                .truncate()
                .grow(1.0)
                .shrink()
                .min_w(0.0),
        );

    let filter_input = TextInput::new(&gui.widgets.sidebar_filter_edit)
        .placeholder(tr(lang, "sidebar.filter_placeholder"))
        .label(tr(lang, "sidebar.filter_placeholder"))
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.sidebar_filter_edit)
        .on_change(move |s: &mut S, tx: &mut Tx| {
            let q = s.gui().widgets.sidebar_filter_edit.text.clone();
            dispatch(s, tx, GuiAction::SetSidebarFilterQuery(q));
        })
        .build(k)
        .key("sidebar-crd-search")
        .grow(1.0)
        .min_w(0.0);

    let mut filter_row = row()
        .key("sidebar-filter-bar")
        .w_full()
        .min_w(0.0)
        .gap(4.0)
        .center_y()
        .child(
            icon(&sidebar_icons::ICON_SEARCH, 14.0)
                .color(k.c.icon_muted)
                .shrink_by(0.0)
                .a11y_hidden(),
        )
        .child(filter_input);
    if has_filter {
        filter_row = filter_row.child(
            Button::new("×")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ClearSidebarFilter);
                })
                .build(k)
                .key("sidebar-crd-search-clear")
                .label(clustivo_i18n::tr_key(
                    lang,
                    clustivo_i18n::MsgKey::ActionClear,
                )),
        );
    }

    let mut sb = Sidebar::new()
        .label(tr(lang, "app.name"))
        .inset(6.0)
        .header_gap(5.0)
        .header_padding(6.0, 4.0)
        .row_gap(1.0)
        .header(back_all_row)
        .header(filter_row);

    let mut total_filter_matches = 0usize;

    // -------------------------------------------------------------------------
    // Zone 1: Top Anchor (`Cluster Overview` + `Auto Scaling`) + Dynamic Star-to-Pin `Pinned`
    // -------------------------------------------------------------------------
    let pulse_label = tr(lang, "nav.cluster_overview");
    let pulse_matches = !has_filter
        || fold_search_text(pulse_label).contains(&query_lower)
        || "pulse".contains(&query_lower)
        || "overview".contains(&query_lower);
    if pulse_matches {
        if has_filter {
            total_filter_matches += 1;
        }
        let pulse_pin = "view:pulse".to_owned();
        let pulse_hl = pulse_health_level(gui);
        sb = sb.child(sidebar_icon_row(
            "nav-view-Pulse",
            pulse_label,
            &sidebar_icons::ICON_PULSE,
            None,
            pulse_hl,
            gui.active_view == ActiveView::Pulse,
            Some(pulse_pin),
            gui.is_sidebar_item_pinned("view:pulse"),
            row_h,
            lang,
            theme,
            move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Pulse));
            },
            dispatch,
        ));
    }

    let modules = gui.detected_modules();
    let autoscaling_label = tr(lang, "nav.autoscaling");
    let autoscaling_matches = !has_filter
        || fold_search_text(autoscaling_label).contains(&query_lower)
        || "autoscaling".contains(&query_lower)
        || "hpa".contains(&query_lower)
        || "keda".contains(&query_lower)
        || "karpenter".contains(&query_lower);
    if autoscaling_matches {
        if has_filter {
            total_filter_matches += 1;
        }
        let as_pin = "view:autoscaling".to_owned();
        sb = sb.child(sidebar_icon_row(
            "nav-view-AutoScaling",
            autoscaling_label,
            &sidebar_icons::ICON_CAPACITY,
            view_badge_text(gui, ActiveView::AutoScaling),
            view_health_level(gui, ActiveView::AutoScaling),
            gui.active_view == ActiveView::AutoScaling,
            Some(as_pin),
            gui.is_sidebar_item_pinned("view:autoscaling"),
            row_h,
            lang,
            theme,
            move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetActiveView(ActiveView::AutoScaling));
            },
            dispatch,
        ));
    }

    // Dynamic Pinned section (zero height when empty — Linear pattern)
    if !gui.pinned_sidebar_items.is_empty() && !has_filter {
        let mut pinned_rows = Vec::new();
        for pin_id in &gui.pinned_sidebar_items {
            if let Some(slug) = pin_id.strip_prefix("view:")
                && let Some(view) = ActiveView::from_slug(slug)
            {
                let lbl = tr(lang, view.i18n_key());
                let active = gui.active_view == view;
                pinned_rows.push(sidebar_icon_row(
                    &format!("nav-pinned-view-{slug}"),
                    lbl,
                    icon_for_view(view),
                    None,
                    view_health_level(gui, view),
                    active,
                    Some(pin_id.clone()),
                    true,
                    row_h,
                    lang,
                    theme,
                    move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetActiveView(view));
                    },
                    dispatch,
                ));
            } else if let Some(canonical) = pin_id.strip_prefix("kind:")
                && let Some(rk) = kinds
                    .iter()
                    .find(|k_ref| k_ref.canonical_key() == canonical)
            {
                let count = gui.count_for_kind(rk);
                let active = gui.active_view == ActiveView::Workloads
                    && !gui.sweep_all.active
                    && gui.active_kind.canonical_key() == rk.canonical_key();
                let rk_cloned = rk.clone();
                pinned_rows.push(sidebar_icon_row(
                    &format!("nav-pinned-kind-{}-{}", rk.group, rk.plural),
                    localized_kind_nav_label(lang, rk),
                    icon_for_kind(rk),
                    (count > 0).then(|| count.to_string()),
                    kind_health_level(gui, rk),
                    active,
                    Some(pin_id.clone()),
                    true,
                    row_h,
                    lang,
                    theme,
                    move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SelectResourceKind(rk_cloned.clone()));
                    },
                    dispatch,
                ));
            }
        }
        if !pinned_rows.is_empty() {
            let pinned_sec = SidebarSectionId::Pinned;
            let expanded = gui.sidebar_section_expanded(pinned_sec);
            let slug = pinned_sec.slug().to_owned();
            sb = sb.section(
                SidebarSection::new(tr(lang, "sidebar.pinned_section"))
                    .key(pinned_sec.key())
                    .collapsed(!expanded)
                    .count(pinned_rows.len())
                    .on_toggle(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleSidebarDomain(slug.clone()));
                    })
                    .rows(pinned_rows),
            );
        }
    }

    // -------------------------------------------------------------------------
    // Zone 2: Cluster-First Core Kubernetes Resource Accordion (Above the Fold!)
    // -------------------------------------------------------------------------
    let categories: &[(ResourceCategory, &str)] = if is_dev_persona {
        &[
            (ResourceCategory::Workloads, tr(lang, "nav.workloads")),
            (ResourceCategory::Networking, tr(lang, "nav.networking")),
            (ResourceCategory::Config, tr(lang, "nav.config")),
            (ResourceCategory::Cluster, tr(lang, "nav.cluster")),
            (ResourceCategory::Storage, tr(lang, "nav.storage")),
            (ResourceCategory::Rbac, tr(lang, "nav.rbac")),
            (ResourceCategory::Dra, tr(lang, "nav.device_resources")),
        ]
    } else {
        &[
            (ResourceCategory::Workloads, tr(lang, "nav.workloads")),
            (ResourceCategory::Networking, tr(lang, "nav.networking")),
            (ResourceCategory::Cluster, tr(lang, "nav.cluster")),
            (ResourceCategory::Config, tr(lang, "nav.config")),
            (ResourceCategory::Storage, tr(lang, "nav.storage")),
            (ResourceCategory::Rbac, tr(lang, "nav.rbac")),
            (ResourceCategory::Dra, tr(lang, "nav.device_resources")),
        ]
    };

    let sidebar_kinds_snap = gui.cached_sidebar_kinds(
        gui.active_cluster.as_ref(),
        kinds,
        &query_lower,
        is_dev_persona,
        lang,
        || {
            let mut by_category: std::collections::BTreeMap<
                ResourceCategory,
                Vec<ResourceKindRef>,
            > = std::collections::BTreeMap::new();
            let mut total = 0usize;
            let has_core_event = kinds
                .iter()
                .any(|rk| rk.group.is_empty() && rk.kind == "Event");
            for &(cat, _) in categories {
                let mut list: Vec<ResourceKindRef> = kinds
                    .iter()
                    .filter(|rk| rk.category == cat)
                    .filter(|rk| {
                        cat != ResourceCategory::Networking || !is_gateway_api_group(&rk.group)
                    })
                    .filter(|rk| {
                        // Deduplicate `events.k8s.io/v1` Event when core `v1` Event is present so
                        // `Cluster & Nodes` never lists `Event` twice.
                        !(cat == ResourceCategory::Cluster
                            && has_core_event
                            && rk.group == "events.k8s.io"
                            && rk.kind == "Event")
                    })
                    .filter(|rk| {
                        !has_filter
                            || kind_matches_filter(
                                rk,
                                localized_kind_nav_label(lang, rk),
                                &query_lower,
                            )
                    })
                    .cloned()
                    .collect();
                if list.is_empty() {
                    continue;
                }
                if has_filter {
                    total += list.len();
                }
                list.sort_by_key(|rk| (!is_primary_kind(cat, &rk.kind, is_dev_persona), 0u8));
                by_category.insert(cat, list);
            }
            crate::state::SidebarKindsSnapshot {
                by_category,
                total_filter_matches: total,
            }
        },
    );
    total_filter_matches += sidebar_kinds_snap.total_filter_matches;

    for &(cat, heading) in categories {
        // Avoid duplicating DRA when the dedicated auto-detected Device Resources module renders.
        if cat == ResourceCategory::Dra && modules.dra_or_gpu && !has_filter {
            continue;
        }
        let Some(cat_kinds_owned) = sidebar_kinds_snap.by_category.get(&cat) else {
            continue;
        };
        let cat_kinds: Vec<&ResourceKindRef> = cat_kinds_owned.iter().collect();

        let sec_id = SidebarSectionId::from_category(cat);
        let cat_slug = sec_id.slug().to_owned();
        let active_in_cat = gui.active_view == ActiveView::Workloads
            && !gui.sweep_all.active
            && cat_kinds
                .iter()
                .any(|rk| rk.canonical_key() == gui.active_kind.canonical_key());
        let expanded = effective_sidebar_section_expanded(gui, sec_id, active_in_cat, has_filter);

        let (primary_list, secondary_list): (Vec<&ResourceKindRef>, Vec<&ResourceKindRef>) =
            if has_filter {
                (cat_kinds.clone(), Vec::new())
            } else {
                cat_kinds
                    .iter()
                    .copied()
                    .partition(|rk| is_primary_kind(cat, &rk.kind, is_dev_persona))
            };
        let active_in_secondary = gui.active_view == ActiveView::Workloads
            && !gui.sweep_all.active
            && secondary_list
                .iter()
                .any(|rk| rk.canonical_key() == gui.active_kind.canonical_key());
        let more_override_key = format!("more:{cat_slug}");
        let more_expanded = if has_filter {
            true
        } else if let Some(&override_val) = gui.sidebar_domain_overrides.get(&more_override_key) {
            override_val
        } else {
            active_in_secondary || gui.sidebar_more_kinds_is_expanded(&cat_slug)
        };

        let mut sec_rows: Vec<El> = Vec::new();
        let mut worst_health: Option<HealthLevel> = None;
        let mut health_by_kind: std::collections::HashMap<String, Option<HealthLevel>> =
            std::collections::HashMap::with_capacity(cat_kinds.len());
        for rk in &cat_kinds {
            let hl = kind_health_level(gui, rk);
            worst_health = merge_health_level(worst_health, hl);
            health_by_kind.insert(rk.canonical_key(), hl);
        }

        let build_kind_row = |rk: &ResourceKindRef| -> El {
            let count = gui.count_for_kind(rk);
            let canonical = rk.canonical_key();
            let active = gui.active_view == ActiveView::Workloads
                && !gui.sweep_all.active
                && gui.active_kind.canonical_key() == canonical;
            let rk_cloned = rk.clone();
            let badge = (count > 0).then(|| count.to_string());
            let pin_id = format!("kind:{canonical}");
            let pinned = gui.is_sidebar_item_pinned(&pin_id);
            let hl = health_by_kind.get(&canonical).copied().flatten();
            sidebar_icon_row(
                &format!("nav-kind-{}-{}", rk.group, rk.plural),
                localized_kind_nav_label(lang, rk),
                icon_for_kind(rk),
                badge,
                hl,
                active,
                Some(pin_id),
                pinned,
                row_h,
                lang,
                theme,
                move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SelectResourceKind(rk_cloned.clone()));
                },
                dispatch,
            )
        };

        let visible_primary = if primary_list.is_empty() {
            &secondary_list[..]
        } else {
            &primary_list[..]
        };
        let foldable_secondary = if primary_list.is_empty() {
            &[][..]
        } else {
            &secondary_list[..]
        };

        for rk in visible_primary {
            sec_rows.push(build_kind_row(rk));
        }
        if !foldable_secondary.is_empty() {
            if more_expanded {
                for rk in foldable_secondary {
                    sec_rows.push(build_kind_row(rk));
                }
            }
            let more_slug = cat_slug.clone();
            let more_override_for_click = more_override_key.clone();
            let more_label = if more_expanded {
                format!("▾ {}", tr(lang, "sidebar.less_kinds"))
            } else {
                let cnt = foldable_secondary.len().to_string();
                format!(
                    "{} ▸",
                    tr_fmt(lang, "sidebar.more_kinds", &[("count", &cnt)])
                )
            };
            sec_rows.push(
                k.interactive(
                    row()
                        .key(format!("sidebar-more-kinds-{cat_slug}"))
                        .role("button")
                        .label(more_label.clone())
                        .w_full()
                        .min_w(0.0)
                        .h(22.0)
                        .pl(28.0)
                        .pr(8.0)
                        .center_y()
                        .radius(k.radius.md)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            let next_open = !more_expanded;
                            let g = s.gui_mut();
                            // Pre-seed visual state so ToggleSidebarDomain flips it to `next_open`
                            // and persists workspace state even when `active_in_secondary` had
                            // auto-opened the fold without an explicit override entry.
                            g.sidebar_domain_overrides
                                .insert(more_override_for_click.clone(), more_expanded);
                            if next_open {
                                g.sidebar_more_kinds_expanded.insert(more_slug.clone());
                            } else {
                                g.sidebar_more_kinds_expanded.remove(&more_slug);
                            }
                            dispatch(
                                s,
                                tx,
                                GuiAction::ToggleSidebarDomain(more_override_for_click.clone()),
                            );
                        })
                        .child(
                            text(more_label)
                                .font(k.ty.small)
                                .color(k.c.text_faint)
                                .truncate()
                                .grow(1.0)
                                .shrink()
                                .min_w(0.0),
                        ),
                ),
            );
        }

        let toggle_slug = cat_slug.clone();
        let mut section = SidebarSection::new(heading.to_uppercase())
            .key(sec_id.key())
            .collapsed(!expanded)
            .count(cat_kinds.len())
            .on_toggle(move |s: &mut S, tx: &mut Tx| {
                toggle_sidebar_section_from_visual(s, tx, toggle_slug.clone(), expanded, dispatch);
            })
            .rows(sec_rows);
        if let Some(dot) = health_dot_el(worst_health, theme) {
            section = section.action(dot);
        }
        sb = sb.section(section);
    }

    // -------------------------------------------------------------------------
    // Zone 2A: Unified Auto-Detected Add-ons & Ecosystem Section
    // Groups separately installed extensions (Argo CD, Flux CD, External Secrets,
    // Gateway API, and Device Resources) with official CNCF/K8s logos.
    // Strictly hidden when no add-on CRDs/APIs are present on the cluster!
    // -------------------------------------------------------------------------
    sb = append_addons_sidebar_section(
        sb,
        gui,
        kinds,
        modules,
        has_filter,
        &query_lower,
        &mut total_filter_matches,
        row_h,
        lang,
        theme,
        dispatch,
    );

    // -------------------------------------------------------------------------
    // Zone 2B: Collapsible Custom Resources (CRDs) — preserves existing test keys!
    // -------------------------------------------------------------------------
    let crd_kinds: Vec<&ResourceKindRef> = kinds
        .iter()
        .filter(|rk| rk.category == ResourceCategory::Custom && !is_gateway_api_group(&rk.group))
        .collect();
    if !crd_kinds.is_empty() {
        let crd_expanded = gui.crds_section_expanded || has_filter;
        let mut by_domain: BTreeMap<String, BTreeMap<String, Vec<&ResourceKindRef>>> =
            BTreeMap::new();
        let mut matched_crd_count = 0usize;
        for rk in &crd_kinds {
            let domain = crd_domain_for_group(&rk.group);
            if has_filter && !crd_matches_search(rk, &domain, &query_lower) {
                continue;
            }
            matched_crd_count += 1;
            by_domain
                .entry(domain)
                .or_default()
                .entry(rk.api_version())
                .or_default()
                .push(*rk);
        }
        if has_filter {
            total_filter_matches += matched_crd_count;
        }
        if !has_filter || matched_crd_count > 0 {
            let mut crd_rows: Vec<El> = Vec::new();
            for (domain, groups) in by_domain {
                let domain_expanded = has_filter || gui.expanded_crd_domains.contains(&domain);
                let dom_click = domain.clone();
                let total_in_dom: usize = groups.values().map(Vec::len).sum();
                crd_rows.push(
                    k.interactive(
                        row()
                            .key(format!("crd-domain-{domain}"))
                            .role("button")
                            .label(format!("CRD domain {domain}"))
                            .w_full()
                            .min_w(0.0)
                            .px(8.0)
                            .py(4.0)
                            .gap(5.0)
                            .center_y()
                            .radius(5.0)
                            .fill(k.c.layer_01)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ToggleCrdDomain(dom_click.clone()));
                            })
                            .child(
                                text(if domain_expanded { "▾" } else { "▸" })
                                    .font(theme.ty_mono_num)
                                    .color(k.c.text_faint)
                                    .a11y_hidden(),
                            )
                            .child(
                                text(domain.clone())
                                    .font(k.ty.small_medium)
                                    .color(k.c.text_base)
                                    .truncate()
                                    .grow(1.0)
                                    .shrink()
                                    .min_w(0.0),
                            )
                            .child(chip_pill(&total_in_dom.to_string(), theme)),
                    ),
                );
                if domain_expanded {
                    for (api_ver, list) in groups {
                        crd_rows.push(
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
                            let pin_id = format!("kind:{}", rk.canonical_key());
                            let pinned = gui.is_sidebar_item_pinned(&pin_id);
                            crd_rows.push(sidebar_icon_row(
                                &format!("nav-crd-{}-{}", rk.group, rk.plural),
                                &rk.kind,
                                &sidebar_icons::ICON_CRD,
                                badge,
                                kind_health_level(gui, rk),
                                active,
                                Some(pin_id),
                                pinned,
                                row_h,
                                lang,
                                theme,
                                move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::SelectResourceKind(rk_cloned.clone()),
                                    );
                                },
                                dispatch,
                            ));
                        }
                    }
                }
            }
            let badge_count = if has_filter {
                matched_crd_count
            } else {
                crd_kinds.len()
            };
            sb = sb.section(
                SidebarSection::new(tr(lang, "nav.crds").to_uppercase())
                    .key("sidebar-crds-header")
                    .collapsed(!crd_expanded)
                    .count(badge_count)
                    .on_toggle(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleCrdsSection);
                    })
                    .rows(crd_rows),
            );
        }
    }

    // -------------------------------------------------------------------------
    // Zone 3: Hairline Divider + 5 Collapsible Intelligence Domains
    // -------------------------------------------------------------------------
    sb = sb.child(
        col()
            .w_full()
            .min_w(0.0)
            .pt(6.0)
            .pb(2.0)
            .gap(4.0)
            .child(h_divider(k.c.border_weak))
            .child(
                text(tr(lang, "sidebar.workspace_tools").to_uppercase())
                    .font(theme.ty_overline)
                    .color(k.c.text_faint)
                    .px(8.0)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            ),
    );

    for &(sec_id, nav_group, title_key, _svg) in SIDEBAR_DOMAIN_META {
        let title = tr(lang, title_key);
        // Developer persona hides Security & Audit from default tree (100% discoverable via filter & Cmd+K!)
        if is_dev_persona && sec_id == SidebarSectionId::DomainSecurity && !has_filter {
            continue;
        }
        let matching_views: Vec<ActiveView> = NavRegistry::views_in_group(
            nav_group,
            if has_filter {
                SidebarPersona::Operator
            } else {
                gui.config.persona
            },
            modules,
        )
        .into_iter()
        .map(|item| item.view)
        .filter(|&v| {
            if !has_filter {
                return true;
            }
            let lbl = fold_search_text(tr(lang, v.i18n_key()));
            lbl.contains(&query_lower)
                || fold_search_text(v.as_slug()).contains(&query_lower)
                || fold_search_text(title).contains(&query_lower)
        })
        .collect();
        if matching_views.is_empty() {
            continue;
        }
        if has_filter {
            total_filter_matches += matching_views.len();
        }
        let active_in_domain = matching_views.contains(&gui.active_view);
        let expanded =
            effective_sidebar_section_expanded(gui, sec_id, active_in_domain, has_filter);
        let domain_rows: Vec<El> = matching_views
            .iter()
            .map(|&v| {
                let lbl = tr(lang, v.i18n_key());
                let active = gui.active_view == v;
                let pin_id = format!("view:{}", v.as_slug());
                let pinned = gui.is_sidebar_item_pinned(&pin_id);
                sidebar_icon_row(
                    &format!("nav-view-{v:?}"),
                    lbl,
                    icon_for_view(v),
                    view_badge_text(gui, v),
                    view_health_level(gui, v),
                    active,
                    Some(pin_id),
                    pinned,
                    row_h,
                    lang,
                    theme,
                    move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetActiveView(v));
                    },
                    dispatch,
                )
            })
            .collect();
        let slug = sec_id.slug().to_owned();
        let mut section = SidebarSection::new(title.to_uppercase())
            .key(sec_id.key())
            .collapsed(!expanded)
            .count(matching_views.len())
            .on_toggle(move |s: &mut S, tx: &mut Tx| {
                toggle_sidebar_section_from_visual(s, tx, slug.clone(), expanded, dispatch);
            })
            .rows(domain_rows);
        if let Some(dot) = health_dot_el(sidebar_domain_health(gui, sec_id), theme) {
            section = section.action(dot);
        }
        sb = sb.section(section);
    }

    if has_filter && total_filter_matches == 0 {
        sb = sb.child(
            text(tr(lang, "sidebar.no_matches"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .px(8.0)
                .py(8.0)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    // -------------------------------------------------------------------------
    // Zone 4: Compact Single-Line Persona Strip + Fixed Error Logs / AI / Settings Footer
    // -------------------------------------------------------------------------
    let persona_bar = row()
        .key("sidebar-persona-bar")
        .w_full()
        .min_w(0.0)
        .gap(4.0)
        .center_y()
        .child(
            Button::new(tr(lang, "sidebar.persona.ops_short"))
                .variant(if !is_dev_persona {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetSidebarPersona(SidebarPersona::Operator),
                    );
                })
                .build(k)
                .key("persona-operator-btn")
                .label(tr(lang, "settings.persona.operator")),
        )
        .child(
            Button::new(tr(lang, "sidebar.persona.dev_short"))
                .variant(if is_dev_persona {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetSidebarPersona(SidebarPersona::Developer),
                    );
                })
                .build(k)
                .key("persona-developer-btn")
                .label(tr(lang, "settings.persona.developer")),
        )
        .child(spacer())
        .child(
            Button::new("«")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .help(tr(lang, "shell.icon_rail"))
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleSidebarIconRail);
                })
                .build(k)
                .key("sidebar-collapse-rail-btn")
                .label(tr(lang, "a11y.collapse_sidebar")),
        );

    let footer_bar = render_sidebar_error_footer(ctx, row_h);

    let mut sidebar_root = col()
        .key("clustivo-sidebar")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .fill(k.c.bg_deep)
        .child(
            sb.footer(h_divider(k.c.border_weak))
                .footer(persona_bar)
                .footer(footer_bar)
                .build(k),
        );
    if gui.config.sidebar_vibrancy && gui.config.theme != ThemeKind::HighContrast {
        sidebar_root = sidebar_root.system_material(rune::SystemMaterial::Sidebar);
    }
    sidebar_root
}

/// Global Mode Sidebar rendered when `gui.active_view.scope() == ViewScope::Global` (`lens-2026` §1.3).
fn render_global_sidebar<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, row_h: f32) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let connected_count = gui
        .clusters
        .values()
        .filter(|cs| matches!(cs.entry.connection_state, ClusterConnectionState::Connected))
        .count();
    let total_clusters = gui.cluster_order.len().max(gui.clusters.len());

    let global_header = row()
        .key("sidebar-global-header")
        .w_full()
        .min_w(0.0)
        .px(6.0)
        .py(4.0)
        .gap(6.0)
        .center_y()
        .child(
            icon(&sidebar_icons::ICON_GLOBE, 15.0)
                .color(k.c.bg_accent)
                .shrink_by(0.0)
                .a11y_hidden(),
        )
        .child(
            text(tr(lang, "shell.all_clusters").to_uppercase())
                .font(theme.ty_overline)
                .color(k.c.text_base)
                .truncate()
                .grow(1.0)
                .shrink()
                .min_w(0.0),
        )
        .child(chip_pill(
            &format!("{connected_count}/{total_clusters}"),
            theme,
        ));

    let fleet_views = NavRegistry::global_views(GlobalNavSection::Fleet, gui.config.persona);
    let tool_views = NavRegistry::global_views(GlobalNavSection::Tools, gui.config.persona);

    let mut sb = Sidebar::new()
        .label(tr(lang, "shell.all_clusters"))
        .inset(6.0)
        .header_gap(4.0)
        .header_padding(6.0, 4.0)
        .row_gap(1.0)
        .header(global_header);

    for item in fleet_views {
        let v = item.view;
        let lbl = tr(lang, v.i18n_key());
        sb = sb.child(sidebar_icon_row(
            &format!("nav-view-{v:?}"),
            lbl,
            icon_for_view(v),
            (v == ActiveView::Catalog && total_clusters > 0).then(|| total_clusters.to_string()),
            view_health_level(gui, v),
            gui.active_view == v,
            None,
            false,
            row_h,
            lang,
            theme,
            move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::EnterGlobalScope(v));
            },
            dispatch,
        ));
    }

    sb = sb.child(
        col()
            .w_full()
            .min_w(0.0)
            .pt(6.0)
            .pb(2.0)
            .gap(4.0)
            .child(h_divider(k.c.border_weak))
            .child(
                text(tr(lang, "shell.global_tools").to_uppercase())
                    .font(theme.ty_overline)
                    .color(k.c.text_faint)
                    .px(8.0)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            ),
    );

    for item in tool_views {
        let v = item.view;
        let lbl = tr(lang, v.i18n_key());
        sb = sb.child(sidebar_icon_row(
            &format!("nav-view-{v:?}"),
            lbl,
            icon_for_view(v),
            view_badge_text(gui, v),
            view_health_level(gui, v),
            gui.active_view == v,
            None,
            false,
            row_h,
            lang,
            theme,
            move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::EnterGlobalScope(v));
            },
            dispatch,
        ));
    }

    let footer_bar = render_sidebar_error_footer(ctx, row_h);

    let mut sidebar_root = col()
        .key("clustivo-sidebar")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .fill(k.c.bg_deep)
        .child(
            sb.footer(h_divider(k.c.border_weak))
                .footer(footer_bar)
                .build(k),
        );
    if gui.config.sidebar_vibrancy && gui.config.theme != ThemeKind::HighContrast {
        sidebar_root = sidebar_root.system_material(rune::SystemMaterial::Sidebar);
    }
    sidebar_root
}

/// Shared pinned Activity & Log card + AI / Updates / Settings utility dock footer (`DR-39`, `error_logs_view_audit.rs`).
fn render_sidebar_error_footer<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, row_h: f32) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let unread = gui.unread_error_count;
    let err_active = gui.active_view == ActiveView::ErrorLogs;
    let nav_label = tr(lang, "nav.error_logs");

    let (card_fill, card_border, icon_color, label_color) = if err_active {
        (
            k.c.pressed,
            k.c.border_strong,
            k.c.text_accent,
            k.c.text_base,
        )
    } else if unread > 0 {
        (
            theme.k8s.failed.bg,
            theme.k8s.failed.border,
            theme.k8s.failed.fg,
            k.c.text_base,
        )
    } else {
        (k.c.layer_01, k.c.border_weak, k.c.icon_muted, k.c.text_base)
    };

    let mut activity_row = row()
        .key("nav-view-ErrorLogs")
        .role("button")
        .label(if unread > 0 {
            format!("{nav_label} ({unread})")
        } else {
            nav_label.to_owned()
        })
        .help(nav_label)
        .w_full()
        .min_w(0.0)
        .h((row_h + 6.0).max(32.0))
        .px(7.0)
        .gap(8.0)
        .center_y()
        .radius(k.radius.md)
        .fill(card_fill)
        .border(1.0, card_border)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::EnterGlobalScope(ActiveView::ErrorLogs));
        })
        .child(
            row()
                .size(22.0, 22.0)
                .shrink_by(0.0)
                .center()
                .radius(k.radius.sm)
                .fill(if unread > 0 {
                    theme.k8s.failed.bg
                } else if err_active {
                    k.c.bg_base
                } else {
                    k.c.bg_deep
                })
                .child(
                    icon(&sidebar_icons::ICON_ERRORS, 15.0)
                        .color(icon_color)
                        .shrink_by(0.0)
                        .a11y_hidden(),
                ),
        )
        .child(
            text(nav_label)
                .font(if err_active || unread > 0 {
                    k.ty.small_medium
                } else {
                    k.ty.small
                })
                .color(label_color)
                .truncate()
                .grow(1.0)
                .shrink()
                .min_w(0.0),
        );

    if unread > 0 {
        activity_row = activity_row.child(
            row()
                .key("sidebar-error-logs-unread-badge")
                .shrink_by(0.0)
                .center_y()
                .px(6.0)
                .py(1.0)
                .radius(999.0)
                .fill(theme.k8s.failed.fg)
                .child(
                    text(unread.to_string())
                        .font(theme.ty_mono_num)
                        .color(k.c.bg_base),
                ),
        );
    } else {
        activity_row = activity_row.child(
            el().size(6.0, 6.0)
                .shrink_by(0.0)
                .radius(3.0)
                .fill(if err_active {
                    k.c.text_accent
                } else {
                    theme.k8s.running.fg
                })
                .a11y_hidden(),
        );
    }

    col()
        .key("sidebar-error-logs-footer")
        .w_full()
        .min_w(0.0)
        .pt(3.0)
        .gap(4.0)
        .child(h_divider(k.c.border_weak))
        .child(k.interactive(activity_row))
}

#[allow(clippy::too_many_arguments)]
fn sidebar_icon_row<S: GuiHost>(
    key_id: &str,
    label: &str,
    svg: &'static Icon,
    badge: Option<String>,
    health: Option<HealthLevel>,
    active: bool,
    pin_id: Option<String>,
    is_pinned: bool,
    row_h: f32,
    lang: Language,
    theme: &ClustivoTheme,
    on_press: impl Fn(&mut S, &mut Tx) + 'static,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let mut trail = row().gap(4.0).center_y().shrink_by(0.0);
    let mut has_trail = false;

    if let Some(dot) = health_dot_el(health, theme) {
        trail = trail.child(dot);
        has_trail = true;
    }
    if let Some(b) = badge {
        trail = trail.child(chip_pill(&b, theme));
        has_trail = true;
    }
    if let Some(pid) = pin_id {
        let pin_icon = if is_pinned {
            &sidebar_icons::ICON_PIN_FILLED
        } else {
            &sidebar_icons::ICON_PIN
        };
        let pin_lbl = tr(
            lang,
            if is_pinned {
                "sidebar.unpin"
            } else {
                "sidebar.pin"
            },
        );
        trail = trail.child(
            row()
                .key(format!("pin-{key_id}"))
                .role("button")
                .label(pin_lbl)
                .help(pin_lbl)
                .size(18.0, 18.0)
                .center()
                .radius(4.0)
                .opacity(if is_pinned { 0.9 } else { 0.35 })
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::TogglePinSidebarItem(pid.clone()));
                })
                .child(
                    icon(pin_icon, 11.0)
                        .color(if is_pinned {
                            k.c.bg_accent
                        } else {
                            k.c.icon_faint
                        })
                        .a11y_hidden(),
                ),
        );
        has_trail = true;
    }

    let mut row_builder = SidebarRow::new(label)
        .icon(svg)
        .height(row_h)
        .selected(active)
        .on_select(on_press);
    if has_trail {
        row_builder = row_builder.trailing(trail);
    }
    let mut built = row_builder.build(k).key(key_id.to_owned());
    if active {
        built = built.child(
            el().absolute(0.0, ((row_h - 16.0) * 0.5).max(2.0))
                .size(3.0, 16.0)
                .radius(1.5)
                .fill(k.c.bg_accent)
                .a11y_hidden(),
        );
        if theme.high_contrast {
            built = built.border(1.5, k.c.border_strong);
        }
    }
    built
}

fn health_dot_el(health: Option<HealthLevel>, theme: &ClustivoTheme) -> Option<El> {
    let color = match health {
        Some(HealthLevel::Error) => theme.k8s.failed.fg,
        Some(HealthLevel::Warning | HealthLevel::Pending) => theme.k8s.pending.fg,
        _ => return None,
    };
    Some(
        el().size(6.0, 6.0)
            .radius(3.0)
            .shrink_by(0.0)
            .fill(color)
            .a11y_hidden(),
    )
}

fn merge_health_level(a: Option<HealthLevel>, b: Option<HealthLevel>) -> Option<HealthLevel> {
    match (a, b) {
        (Some(HealthLevel::Error), _) | (_, Some(HealthLevel::Error)) => Some(HealthLevel::Error),
        (Some(HealthLevel::Warning), _) | (_, Some(HealthLevel::Warning)) => {
            Some(HealthLevel::Warning)
        }
        (Some(HealthLevel::Pending), _) | (_, Some(HealthLevel::Pending)) => {
            Some(HealthLevel::Pending)
        }
        _ => None,
    }
}

fn is_primary_kind(cat: ResourceCategory, kind: &str, is_dev: bool) -> bool {
    match cat {
        ResourceCategory::Workloads => {
            if is_dev {
                matches!(kind, "Pod" | "Deployment" | "Job")
            } else {
                matches!(kind, "Pod" | "Deployment" | "StatefulSet" | "DaemonSet")
            }
        }
        ResourceCategory::Networking => matches!(kind, "Service" | "Ingress"),
        ResourceCategory::Cluster => {
            if is_dev {
                matches!(kind, "Node")
            } else {
                matches!(kind, "Node" | "Namespace" | "Event")
            }
        }
        ResourceCategory::Config => matches!(kind, "ConfigMap" | "Secret"),
        ResourceCategory::Storage => matches!(kind, "PersistentVolumeClaim" | "StorageClass"),
        ResourceCategory::Rbac => matches!(kind, "ServiceAccount" | "Role" | "ClusterRole"),
        ResourceCategory::Dra => matches!(kind, "ResourceClaim" | "DeviceClass" | "ResourceSlice"),
        ResourceCategory::Custom => true,
    }
}

/// Case- and diacritic-insensitive search folding for sidebar and namespace filtering,
/// covering Vietnamese precomposed letters, `đ`/`Đ`, and Unicode combining marks.
fn fold_search_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ('\u{0300}'..='\u{036F}').contains(&ch) {
            continue;
        }
        let folded = match ch {
            'đ' | 'Đ' => Some('d'),
            'à' | 'á' | 'ả' | 'ã' | 'ạ' | 'ă' | 'ằ' | 'ắ' | 'ẳ' | 'ẵ' | 'ặ' | 'â' | 'ầ' | 'ấ'
            | 'ẩ' | 'ẫ' | 'ậ' | 'À' | 'Á' | 'Ả' | 'Ã' | 'Ạ' | 'Ă' | 'Ằ' | 'Ắ' | 'Ẳ' | 'Ẵ' | 'Ặ'
            | 'Â' | 'Ầ' | 'Ấ' | 'Ẩ' | 'Ẫ' | 'Ậ' => Some('a'),
            'è' | 'é' | 'ẻ' | 'ẽ' | 'ẹ' | 'ê' | 'ề' | 'ế' | 'ể' | 'ễ' | 'ệ' | 'È' | 'É' | 'Ẻ'
            | 'Ẽ' | 'Ẹ' | 'Ê' | 'Ề' | 'Ế' | 'Ể' | 'Ễ' | 'Ệ' => Some('e'),
            'ì' | 'í' | 'ỉ' | 'ĩ' | 'ị' | 'Ì' | 'Í' | 'Ỉ' | 'Ĩ' | 'Ị' => Some('i'),
            'ò' | 'ó' | 'ỏ' | 'õ' | 'ọ' | 'ô' | 'ồ' | 'ố' | 'ổ' | 'ỗ' | 'ộ' | 'ơ' | 'ờ' | 'ớ'
            | 'ở' | 'ỡ' | 'ợ' | 'Ò' | 'Ó' | 'Ỏ' | 'Õ' | 'Ọ' | 'Ô' | 'Ồ' | 'Ố' | 'Ổ' | 'Ỗ' | 'Ộ'
            | 'Ơ' | 'Ờ' | 'Ớ' | 'Ở' | 'Ỡ' | 'Ợ' => Some('o'),
            'ù' | 'ú' | 'ủ' | 'ũ' | 'ụ' | 'ư' | 'ừ' | 'ứ' | 'ử' | 'ữ' | 'ự' | 'Ù' | 'Ú' | 'Ủ'
            | 'Ũ' | 'Ụ' | 'Ư' | 'Ừ' | 'Ứ' | 'Ử' | 'Ữ' | 'Ự' => Some('u'),
            'ỳ' | 'ý' | 'ỷ' | 'ỹ' | 'ỵ' | 'Ỳ' | 'Ý' | 'Ỷ' | 'Ỹ' | 'Ỵ' => {
                Some('y')
            }
            _ => None,
        };
        if let Some(base) = folded {
            out.push(base);
        } else {
            out.extend(ch.to_lowercase());
        }
    }
    out
}

fn kind_matches_filter(rk: &ResourceKindRef, localized_label: &str, query_lower: &str) -> bool {
    fold_search_text(&rk.kind).contains(query_lower)
        || fold_search_text(&rk.plural).contains(query_lower)
        || fold_search_text(localized_label).contains(query_lower)
        || rk
            .short_names
            .iter()
            .any(|s| fold_search_text(s).contains(query_lower))
}

fn is_gateway_api_group(group: &str) -> bool {
    group == "gateway.networking.k8s.io" || group == "gateway.networking.x-k8s.io"
}

fn gateway_api_sort_rank(kind: &str) -> u8 {
    match kind {
        "GatewayClass" => 0,
        "Gateway" => 1,
        "HTTPRoute" => 2,
        "GRPCRoute" => 3,
        "TLSRoute" => 4,
        "TCPRoute" => 5,
        "UDPRoute" => 6,
        "ReferenceGrant" => 7,
        "BackendTLSPolicy" => 8,
        "BackendLBPolicy" => 9,
        _ => 10,
    }
}

fn icon_for_kind(rk: &ResourceKindRef) -> &'static Icon {
    if is_gateway_api_group(&rk.group) {
        return &sidebar_icons::ICON_GATEWAY_API;
    }
    match rk.kind.as_str() {
        "Pod" => &sidebar_icons::ICON_POD,
        "Deployment" | "ReplicaSet" => &sidebar_icons::ICON_DEPLOY,
        "StatefulSet" => &sidebar_icons::ICON_STATEFUL,
        "DaemonSet" => &sidebar_icons::ICON_DAEMON,
        "Job" | "CronJob" => &sidebar_icons::ICON_JOB,
        "Service" | "Endpoints" | "EndpointSlice" => &sidebar_icons::ICON_SERVICE,
        "Ingress" | "IngressClass" | "Gateway" | "HTTPRoute" => &sidebar_icons::ICON_INGRESS,
        "Node" => &sidebar_icons::ICON_NODE,
        "Namespace" => &sidebar_icons::ICON_NAMESPACE,
        "Event" => &sidebar_icons::ICON_EVENTS,
        "Secret" => &sidebar_icons::ICON_SECRET,
        "ConfigMap" | "ResourceQuota" | "LimitRange" => &sidebar_icons::ICON_CONFIG,
        _ => match rk.category {
            ResourceCategory::Workloads => &sidebar_icons::ICON_POD,
            ResourceCategory::Networking => &sidebar_icons::ICON_SERVICE,
            ResourceCategory::Cluster => &sidebar_icons::ICON_NODE,
            ResourceCategory::Config => &sidebar_icons::ICON_CONFIG,
            ResourceCategory::Storage => &sidebar_icons::ICON_STORAGE,
            ResourceCategory::Rbac => &sidebar_icons::ICON_RBAC,
            ResourceCategory::Dra => &sidebar_icons::ICON_DRA,
            ResourceCategory::Custom => &sidebar_icons::ICON_CRD,
        },
    }
}

fn icon_for_view(view: ActiveView) -> &'static Icon {
    match view {
        ActiveView::Pulse => &sidebar_icons::ICON_PULSE,
        ActiveView::Workloads => &sidebar_icons::ICON_POD,
        ActiveView::Topology
        | ActiveView::NodeTopology
        | ActiveView::Heatmap
        | ActiveView::XRay
        | ActiveView::PromQl
        | ActiveView::Timeline
        | ActiveView::Traces
        | ActiveView::DnsProbe => &sidebar_icons::ICON_OBSERVE,
        ActiveView::Helm | ActiveView::Pipelines | ActiveView::GitOpsPr => {
            &sidebar_icons::ICON_HELM
        }
        ActiveView::TemplatesPreview => &sidebar_icons::ICON_CONFIG,
        ActiveView::Sanitizer
        | ActiveView::Security
        | ActiveView::Compliance
        | ActiveView::PolicyReports
        | ActiveView::AttackPaths
        | ActiveView::RuntimeSecurity
        | ActiveView::Reachability
        | ActiveView::Upgrade => &sidebar_icons::ICON_SECURITY,
        ActiveView::Rbac => &sidebar_icons::ICON_RBAC,
        ActiveView::Capacity | ActiveView::Images | ActiveView::Orphans | ActiveView::PvcDisk => {
            &sidebar_icons::ICON_CAPACITY
        }
        ActiveView::Catalog | ActiveView::Fleet | ActiveView::Compare => &sidebar_icons::ICON_FLEET,
        ActiveView::AuthHealth => &sidebar_icons::ICON_SECURITY,
        ActiveView::Rca => &sidebar_icons::ICON_PULSE,
        ActiveView::Kueue => &sidebar_icons::ICON_DRA,
        ActiveView::Federation => &sidebar_icons::ICON_GLOBE,
        ActiveView::LocalClusters => &sidebar_icons::ICON_NODE,
        ActiveView::TeamSync => &sidebar_icons::ICON_SERVICE,
        ActiveView::AiPanel => &sidebar_icons::ICON_AI,
        ActiveView::ErrorLogs => &sidebar_icons::ICON_ERRORS,
        ActiveView::Updates => &sidebar_icons::ICON_UPDATES,
        ActiveView::Settings => &sidebar_icons::ICON_SETTINGS,
        ActiveView::AutoScaling => &sidebar_icons::ICON_CAPACITY,
        ActiveView::DeviceResources => &sidebar_icons::ICON_DRA,
        ActiveView::ArgoCd => &sidebar_icons::ICON_ARGOCD,
        ActiveView::FluxCd => &sidebar_icons::ICON_FLUXCD,
        ActiveView::ExternalSecrets => &sidebar_icons::ICON_EXTERNAL_SECRETS,
        ActiveView::Cnpg => &sidebar_icons::ICON_CNPG,
        ActiveView::OpenEverest => &sidebar_icons::ICON_OPEN_EVEREST,
        ActiveView::Crossplane => &sidebar_icons::ICON_CRD,
        ActiveView::WhatIf => &sidebar_icons::ICON_SECURITY,
    }
}

fn kind_health_level(gui: &crate::state::GuiState, rk: &ResourceKindRef) -> Option<HealthLevel> {
    let cs = gui.active_cluster_state()?;
    let recs = cs.resources_by_kind.get(&rk.canonical_key())?;
    let mut worst = None;
    for r in recs {
        worst = merge_health_level(worst, Some(r.health));
        if worst == Some(HealthLevel::Error) {
            break;
        }
    }
    worst
}

fn pulse_health_level(gui: &crate::state::GuiState) -> Option<HealthLevel> {
    if !gui.active_break_glass_states().is_empty() {
        return Some(HealthLevel::Error);
    }
    let cs = gui.active_cluster_state()?;
    if cs.control_plane.as_ref().is_some_and(|cp| {
        matches!(
            cp.effective_livez_state(),
            clustivo_types::ControlPlaneProbeState::Failing
        ) || matches!(
            cp.effective_readyz_state(),
            clustivo_types::ControlPlaneProbeState::Failing
        )
    }) {
        return Some(HealthLevel::Error);
    }
    if !cs.incidents.is_empty() || !cs.prometheus_alerts.is_empty() {
        return Some(HealthLevel::Warning);
    }
    None
}

fn view_health_level(gui: &crate::state::GuiState, view: ActiveView) -> Option<HealthLevel> {
    if view == ActiveView::Updates {
        return match &gui.update_state {
            clustivo_types::UpdateState::StagedReady { .. } => Some(HealthLevel::Healthy),
            _ if gui.has_actionable_update() => Some(HealthLevel::Warning),
            _ => None,
        };
    }
    let cs = gui.active_cluster_state()?;
    match view {
        ActiveView::Pulse => pulse_health_level(gui),
        ActiveView::PromQl if !cs.prometheus_alerts.is_empty() => Some(HealthLevel::Error),
        ActiveView::Helm
            if cs
                .helm_releases
                .iter()
                .any(|r| r.status.eq_ignore_ascii_case("failed")) =>
        {
            Some(HealthLevel::Error)
        }
        ActiveView::Sanitizer if cs.sanitizer_report.as_ref().is_some_and(|r| r.score < 60) => {
            Some(HealthLevel::Error)
        }
        ActiveView::Sanitizer if cs.sanitizer_report.as_ref().is_some_and(|r| r.score < 80) => {
            Some(HealthLevel::Warning)
        }
        ActiveView::PolicyReports
            if cs.policy_reports.as_ref().is_some_and(|p| p.fail_count > 0) =>
        {
            Some(HealthLevel::Error)
        }
        ActiveView::AttackPaths
            if cs
                .attack_paths
                .as_ref()
                .is_some_and(|a| !a.chains.is_empty()) =>
        {
            Some(HealthLevel::Error)
        }
        ActiveView::RuntimeSecurity
            if cs
                .runtime_security
                .as_ref()
                .is_some_and(|r| !r.alerts.is_empty()) =>
        {
            Some(HealthLevel::Error)
        }
        ActiveView::PvcDisk
            if cs
                .pvc_disk_usage
                .iter()
                .any(|p| p.used_percent.is_some_and(|pct| pct >= 85.0)) =>
        {
            Some(HealthLevel::Error)
        }
        ActiveView::Orphans
            if cs
                .orphan_report
                .as_ref()
                .is_some_and(|o| !o.entries.is_empty()) =>
        {
            Some(HealthLevel::Warning)
        }
        ActiveView::AutoScaling => cs
            .autoscaling
            .as_ref()
            .and_then(|r| match r.overall_status {
                clustivo_types::AutoScalingOverallStatus::Blocked => Some(HealthLevel::Error),
                clustivo_types::AutoScalingOverallStatus::Degraded => Some(HealthLevel::Warning),
                clustivo_types::AutoScalingOverallStatus::Healthy => None,
            }),
        ActiveView::DeviceResources
            if cs
                .device_resources
                .as_ref()
                .is_some_and(|r| r.pending_claims_count > 0 || r.orphaned_claims_count > 0) =>
        {
            Some(HealthLevel::Warning)
        }
        ActiveView::ArgoCd
            if cs
                .argocd
                .as_ref()
                .is_some_and(|r| r.kpis.apps_degraded > 0 || r.kpis.rollouts_degraded > 0) =>
        {
            Some(HealthLevel::Error)
        }
        ActiveView::ArgoCd
            if cs
                .argocd
                .as_ref()
                .is_some_and(|r| r.kpis.apps_out_of_sync > 0 || r.kpis.rollouts_paused > 0) =>
        {
            Some(HealthLevel::Warning)
        }
        ActiveView::FluxCd
            if cs.fluxcd.as_ref().is_some_and(|r| {
                r.kpis.sources_failed > 0
                    || r.kpis.kustomizations_failed > 0
                    || r.kpis.helm_releases_failed > 0
            }) =>
        {
            Some(HealthLevel::Error)
        }
        ActiveView::ExternalSecrets
            if cs.external_secrets.as_ref().is_some_and(|r| {
                r.kpis.external_secrets_error > 0
                    || r.kpis.stores_invalid > 0
                    || r.kpis.cluster_external_secrets_error > 0
                    || r.kpis.push_secrets_error > 0
            }) =>
        {
            Some(HealthLevel::Error)
        }
        ActiveView::Cnpg
            if cs
                .cnpg
                .as_ref()
                .is_some_and(|r| r.kpis.clusters_degraded > 0 || r.kpis.backups_failed > 0) =>
        {
            Some(HealthLevel::Error)
        }
        ActiveView::OpenEverest
            if cs.open_everest.as_ref().is_some_and(|r| {
                r.kpis.instances_degraded > 0
                    || r.kpis.backups_failed > 0
                    || r.kpis.restores_failed > 0
            }) =>
        {
            Some(HealthLevel::Error)
        }
        ActiveView::Crossplane
            if cs.crossplane.as_ref().is_some_and(|r| {
                r.kpis.claims_ready < r.kpis.claims_total
                    || r.kpis.managed_ready < r.kpis.managed_total
            }) =>
        {
            Some(HealthLevel::Error)
        }
        ActiveView::Crossplane
            if cs
                .crossplane
                .as_ref()
                .is_some_and(|r| r.kpis.orphaned_count > 0 || r.kpis.paused_count > 0) =>
        {
            Some(HealthLevel::Warning)
        }
        ActiveView::WhatIf
            if cs.what_if_report.as_ref().is_some_and(|r| {
                matches!(
                    r.verdict,
                    clustivo_types::WhatIfVerdict::HighRisk
                        | clustivo_types::WhatIfVerdict::Blocked
                )
            }) =>
        {
            Some(HealthLevel::Error)
        }
        _ => None,
    }
}

fn view_badge_text(gui: &crate::state::GuiState, view: ActiveView) -> Option<String> {
    if view == ActiveView::Updates {
        return if matches!(
            gui.update_state,
            clustivo_types::UpdateState::StagedReady { .. }
        ) {
            Some("↻".to_owned())
        } else if gui.has_actionable_update() {
            Some("•".to_owned())
        } else {
            None
        };
    }
    let cs = gui.active_cluster_state()?;
    match view {
        ActiveView::PromQl if !cs.prometheus_alerts.is_empty() => {
            Some(cs.prometheus_alerts.len().to_string())
        }
        ActiveView::PolicyReports => cs
            .policy_reports
            .as_ref()
            .filter(|p| p.fail_count > 0)
            .map(|p| p.fail_count.to_string()),
        ActiveView::AttackPaths => cs
            .attack_paths
            .as_ref()
            .filter(|a| !a.chains.is_empty())
            .map(|a| a.chains.len().to_string()),
        ActiveView::Orphans => cs
            .orphan_report
            .as_ref()
            .filter(|o| !o.entries.is_empty())
            .map(|o| o.entries.len().to_string()),
        ActiveView::PvcDisk => {
            let high = cs
                .pvc_disk_usage
                .iter()
                .filter(|p| p.used_percent.is_some_and(|pct| pct >= 85.0))
                .count();
            (high > 0).then(|| high.to_string())
        }
        ActiveView::AiPanel if !gui.ai_pending_proposals.is_empty() => {
            Some(gui.ai_pending_proposals.len().to_string())
        }
        ActiveView::AutoScaling => cs
            .autoscaling
            .as_ref()
            .filter(|r| !r.needs_attention.is_empty())
            .map(|r| r.needs_attention.len().to_string()),
        ActiveView::DeviceResources => cs.device_resources.as_ref().and_then(|r| {
            let total = r.claims.len() + r.templates.len() + r.classes.len() + r.slices.len();
            (total > 0).then(|| total.to_string())
        }),
        ActiveView::ArgoCd => cs.argocd.as_ref().and_then(|r| {
            let total = r.kpis.apps_total
                + r.kpis.app_sets_total
                + r.kpis.projects_total
                + r.kpis.rollouts_total;
            (total > 0).then(|| total.to_string())
        }),
        ActiveView::FluxCd => cs.fluxcd.as_ref().and_then(|r| {
            let total = r.kpis.sources_total
                + r.kpis.kustomizations_total
                + r.kpis.helm_releases_total
                + r.kpis.notifications_total;
            (total > 0).then(|| total.to_string())
        }),
        ActiveView::ExternalSecrets => cs.external_secrets.as_ref().and_then(|r| {
            let total = r.kpis.external_secrets_total
                + r.kpis.stores_total
                + r.kpis.cluster_external_secrets_total
                + r.kpis.push_secrets_total
                + r.kpis.generators_total;
            (total > 0).then(|| total.to_string())
        }),
        ActiveView::Cnpg => cs.cnpg.as_ref().and_then(|r| {
            let total = r.kpis.clusters_total
                + r.kpis.backups_total
                + r.kpis.poolers_total
                + r.kpis.databases_total;
            (total > 0).then(|| total.to_string())
        }),
        ActiveView::OpenEverest => cs.open_everest.as_ref().and_then(|r| {
            let total = r.kpis.instances_total
                + r.kpis.providers_total
                + r.kpis.backups_total
                + r.kpis.restores_total;
            (total > 0).then(|| total.to_string())
        }),
        ActiveView::Crossplane => cs.crossplane.as_ref().and_then(|r| {
            let total = r.kpis.claims_total + r.kpis.xrs_total + r.kpis.managed_total;
            (total > 0).then(|| total.to_string())
        }),
        ActiveView::WhatIf => cs
            .what_if_report
            .as_ref()
            .map(|r| format!("{}", r.risk_score)),
        _ => None,
    }
}

fn sidebar_domain_health(
    gui: &crate::state::GuiState,
    sec: SidebarSectionId,
) -> Option<HealthLevel> {
    let views: &[ActiveView] = match sec {
        SidebarSectionId::DomainObserve => &[
            ActiveView::Topology,
            ActiveView::NodeTopology,
            ActiveView::Heatmap,
            ActiveView::XRay,
            ActiveView::PromQl,
            ActiveView::Timeline,
        ],
        SidebarSectionId::DomainDelivery => &[
            ActiveView::Helm,
            ActiveView::Pipelines,
            ActiveView::TemplatesPreview,
            ActiveView::GitOpsPr,
        ],
        SidebarSectionId::DomainSecurity => &[
            ActiveView::Sanitizer,
            ActiveView::Security,
            ActiveView::Compliance,
            ActiveView::PolicyReports,
            ActiveView::AttackPaths,
            ActiveView::RuntimeSecurity,
            ActiveView::Rbac,
            ActiveView::Reachability,
            ActiveView::Upgrade,
        ],
        SidebarSectionId::DomainCapacity => &[
            ActiveView::Capacity,
            ActiveView::Images,
            ActiveView::Orphans,
            ActiveView::PvcDisk,
        ],
        SidebarSectionId::DomainPlatform => &[
            ActiveView::Catalog,
            ActiveView::Fleet,
            ActiveView::Federation,
            ActiveView::LocalClusters,
            ActiveView::TeamSync,
            ActiveView::AiPanel,
        ],
        _ => return None,
    };
    let mut worst = None;
    for &v in views {
        worst = merge_health_level(worst, view_health_level(gui, v));
    }
    if sec == SidebarSectionId::DomainPlatform && !gui.active_break_glass_states().is_empty() {
        worst = Some(HealthLevel::Error);
    }
    worst
}

fn crd_matches_search(rk: &ResourceKindRef, domain: &str, query_lower: &str) -> bool {
    fold_search_text(&rk.kind).contains(query_lower)
        || fold_search_text(&rk.plural).contains(query_lower)
        || fold_search_text(&rk.group).contains(query_lower)
        || fold_search_text(&rk.api_version()).contains(query_lower)
        || fold_search_text(domain).contains(query_lower)
        || rk
            .short_names
            .iter()
            .any(|s| fold_search_text(s).contains(query_lower))
}

struct AddonGroup {
    element: El,
    active: bool,
    health: Option<HealthLevel>,
}

/// Computes whether a collapsible sidebar section should render expanded.
///
/// Active search filters force matching sections open so filtered results remain visible.
/// Otherwise, an explicit user override in `sidebar_domain_overrides` always takes precedence
/// over `active_in_section` auto-expansion so collapsing a section containing the active view
/// or resource kind always sticks.
fn effective_sidebar_section_expanded(
    gui: &crate::state::GuiState,
    sec_id: SidebarSectionId,
    active_in_section: bool,
    has_filter: bool,
) -> bool {
    if has_filter {
        return true;
    }
    if let Some(&override_val) = gui.sidebar_domain_overrides.get(sec_id.slug()) {
        return override_val;
    }
    active_in_section || sec_id.default_expanded(gui.config.persona)
}

/// Toggles a collapsible sidebar section relative to its rendered `currently_expanded` state.
///
/// When a default-collapsed section is visually open solely because `active_in_section`
/// auto-expanded it (with no entry in `sidebar_domain_overrides`), pre-seeding the override
/// with `currently_expanded` ensures `GuiAction::ToggleSidebarDomain` flips it to `false`
/// on the very first click instead of inverting it to `true`.
fn toggle_sidebar_section_from_visual<S: GuiHost>(
    s: &mut S,
    tx: &mut Tx,
    slug: String,
    currently_expanded: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) {
    s.gui_mut()
        .sidebar_domain_overrides
        .insert(slug.clone(), currently_expanded);
    dispatch(s, tx, GuiAction::ToggleSidebarDomain(slug));
}

#[allow(clippy::too_many_arguments)]
fn build_addon_group<S: GuiHost>(
    sec_id: SidebarSectionId,
    heading: &str,
    logo: &'static Icon,
    child_rows: Vec<El>,
    active_in_group: bool,
    expanded: bool,
    health: Option<HealthLevel>,
    row_h: f32,
    theme: &ClustivoTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> AddonGroup {
    let k = &theme.kit;
    let count = child_rows.len();
    let slug = sec_id.slug().to_owned();
    let chevron = if expanded {
        &sidebar_icons::ICON_EXPAND
    } else {
        &sidebar_icons::ICON_COLLAPSE
    };
    let mut header = row()
        .key(format!("{}-header", sec_id.key()))
        .role("button")
        .label(heading.to_owned())
        .description(format!("{count} items"))
        .expanded(expanded)
        .w_full()
        .min_w(0.0)
        .h(row_h.max(26.0))
        .px(8.0)
        .gap(6.0)
        .center_y()
        .radius(k.radius.md)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            toggle_sidebar_section_from_visual(s, tx, slug.clone(), expanded, dispatch);
        })
        .child(
            icon(logo, 16.0)
                .color(if active_in_group || expanded {
                    k.c.icon_base
                } else {
                    k.c.icon_muted
                })
                .shrink_by(0.0)
                .a11y_hidden(),
        )
        .child(
            text(heading.to_owned())
                .font(k.ty.small_medium)
                .color(if active_in_group || expanded {
                    k.c.text_base
                } else {
                    k.c.text_muted
                })
                .truncate()
                .grow(1.0)
                .shrink()
                .min_w(0.0),
        );
    if let Some(dot) = health_dot_el(health, theme) {
        header = header.child(dot);
    }
    header = header.child(chip_pill(&count.to_string(), theme)).child(
        icon(chevron, 11.0)
            .color(k.c.icon_faint)
            .shrink_by(0.0)
            .a11y_hidden(),
    );
    if active_in_group && !expanded {
        header = header.fill(k.c.bg_accent.alpha(0.14));
    }

    let mut group_col = col()
        .key(sec_id.key())
        .role("group")
        .label(heading.to_owned())
        .w_full()
        .min_w(0.0)
        .gap(1.0)
        .child(k.interactive(header));

    if expanded && !child_rows.is_empty() {
        let children_list = col()
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .gap(1.0)
            .children(child_rows);
        group_col = group_col.child(
            row()
                .w_full()
                .min_w(0.0)
                .pl(15.0)
                .gap(6.0)
                .child(el().w(1.0).h_full().fill(k.c.border_weak).a11y_hidden())
                .child(children_list),
        );
    }

    AddonGroup {
        element: group_col,
        active: active_in_group,
        health,
    }
}

#[allow(clippy::too_many_arguments)]
fn append_addons_sidebar_section<S: GuiHost>(
    mut sb: Sidebar,
    gui: &crate::state::GuiState,
    kinds: &[ResourceKindRef],
    modules: clustivo_types::DetectedEcosystemModules,
    has_filter: bool,
    query_lower: &str,
    total_filter_matches: &mut usize,
    row_h: f32,
    lang: Language,
    theme: &ClustivoTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> Sidebar {
    let outer_heading = tr(lang, "sidebar.addons_section");
    let outer_heading_matches = has_filter
        && (fold_search_text(outer_heading).contains(query_lower)
            || "add-on".contains(query_lower)
            || "addon".contains(query_lower)
            || "ecosystem".contains(query_lower)
            || "extension".contains(query_lower));
    let sub_has_filter = has_filter && !outer_heading_matches;

    let mut groups: Vec<AddonGroup> = Vec::new();

    // 1. Argo CD (official CNCF logo)
    if modules.show_argo_cd_section() {
        use crate::state::ArgoCdSubTab as Tab;
        let items: &[(Tab, &str, &str, &'static Icon, bool)] = &[
            (
                Tab::Dashboard,
                "argo.tab_dashboard",
                "dashboard",
                &sidebar_icons::ICON_PULSE,
                true,
            ),
            (
                Tab::Applications,
                "argo.tab_applications",
                "applications",
                &sidebar_icons::ICON_DEPLOY,
                true,
            ),
            (
                Tab::AppSets,
                "argo.tab_app_sets",
                "app-sets",
                &sidebar_icons::ICON_FLEET,
                true,
            ),
            (
                Tab::Projects,
                "argo.tab_projects",
                "projects",
                &sidebar_icons::ICON_NAMESPACE,
                true,
            ),
            (
                Tab::Rollouts,
                "argo.tab_rollouts",
                "rollouts",
                &sidebar_icons::ICON_OBSERVE,
                modules.argo_rollouts,
            ),
            (
                Tab::Settings,
                "argo.tab_settings",
                "settings",
                &sidebar_icons::ICON_SETTINGS,
                true,
            ),
        ];
        let heading = tr(lang, "nav.argocd");
        let matched: Vec<_> = items
            .iter()
            .copied()
            .filter(|(_, key, slug, _, visible)| {
                *visible
                    && (!sub_has_filter
                        || fold_search_text(tr(lang, key)).contains(query_lower)
                        || fold_search_text(heading).contains(query_lower)
                        || "argo".contains(query_lower)
                        || slug.contains(query_lower))
            })
            .collect();
        if !matched.is_empty() {
            if has_filter {
                *total_filter_matches += matched.len();
            }
            let sec_id = SidebarSectionId::EcoArgoCd;
            let active_in_group = gui.active_view == ActiveView::ArgoCd;
            let expanded =
                effective_sidebar_section_expanded(gui, sec_id, active_in_group, sub_has_filter);
            let rows: Vec<El> = matched
                .into_iter()
                .map(|(tab, key, slug, ic, _)| {
                    let active = active_in_group && gui.argocd_sub_tab == tab;
                    sidebar_icon_row(
                        &format!("nav-eco-argocd-{slug}"),
                        tr(lang, key),
                        ic,
                        None,
                        None,
                        active,
                        None,
                        false,
                        row_h,
                        lang,
                        theme,
                        move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetArgoCdSubTab(tab));
                            dispatch(s, tx, GuiAction::SetActiveView(ActiveView::ArgoCd));
                        },
                        dispatch,
                    )
                })
                .collect();
            groups.push(build_addon_group(
                sec_id,
                heading,
                &sidebar_icons::ICON_ARGOCD,
                rows,
                active_in_group,
                expanded,
                view_health_level(gui, ActiveView::ArgoCd),
                row_h,
                theme,
                dispatch,
            ));
        }
    }

    // 2. Flux CD (official CNCF logo)
    if modules.flux_cd {
        use crate::state::FluxCdSubTab as Tab;
        let items: &[(Tab, &str, &str, &'static Icon)] = &[
            (
                Tab::Dashboard,
                "flux.tab_dashboard",
                "dashboard",
                &sidebar_icons::ICON_PULSE,
            ),
            (
                Tab::Favorites,
                "flux.tab_favorites",
                "favorites",
                &sidebar_icons::ICON_STAR,
            ),
            (
                Tab::HelmReleases,
                "flux.tab_helm_releases",
                "helm-releases",
                &sidebar_icons::ICON_HELM,
            ),
            (
                Tab::Kustomizations,
                "flux.tab_kustomizations",
                "kustomizations",
                &sidebar_icons::ICON_CONFIG,
            ),
            (
                Tab::Notifications,
                "flux.tab_notifications",
                "notifications",
                &sidebar_icons::ICON_EVENTS,
            ),
            (
                Tab::Sources,
                "flux.tab_sources",
                "sources",
                &sidebar_icons::ICON_GLOBE,
            ),
            (
                Tab::Graph,
                "flux.tab_graph",
                "graph",
                &sidebar_icons::ICON_GLOBE,
            ),
        ];
        let heading = tr(lang, "nav.fluxcd");
        let matched: Vec<_> = items
            .iter()
            .copied()
            .filter(|(_, key, slug, _)| {
                !sub_has_filter
                    || fold_search_text(tr(lang, key)).contains(query_lower)
                    || fold_search_text(heading).contains(query_lower)
                    || "flux".contains(query_lower)
                    || slug.contains(query_lower)
            })
            .collect();
        if !matched.is_empty() {
            if has_filter {
                *total_filter_matches += matched.len();
            }
            let sec_id = SidebarSectionId::EcoFluxCd;
            let active_in_group = gui.active_view == ActiveView::FluxCd;
            let expanded =
                effective_sidebar_section_expanded(gui, sec_id, active_in_group, sub_has_filter);
            let rows: Vec<El> = matched
                .into_iter()
                .map(|(tab, key, slug, ic)| {
                    let active = active_in_group && gui.fluxcd_sub_tab == tab;
                    let row_label = if tab == Tab::Favorites {
                        tr(lang, key).trim_start_matches("★ ")
                    } else {
                        tr(lang, key)
                    };
                    sidebar_icon_row(
                        &format!("nav-eco-fluxcd-{slug}"),
                        row_label,
                        ic,
                        None,
                        None,
                        active,
                        None,
                        false,
                        row_h,
                        lang,
                        theme,
                        move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetFluxCdSubTab(tab));
                            dispatch(s, tx, GuiAction::SetActiveView(ActiveView::FluxCd));
                        },
                        dispatch,
                    )
                })
                .collect();
            groups.push(build_addon_group(
                sec_id,
                heading,
                &sidebar_icons::ICON_FLUXCD,
                rows,
                active_in_group,
                expanded,
                view_health_level(gui, ActiveView::FluxCd),
                row_h,
                theme,
                dispatch,
            ));
        }
    }

    // 3. External Secrets (official CNCF logo)
    if modules.external_secrets {
        use crate::state::ExternalSecretsSubTab as Tab;
        let items: &[(Tab, &str, &str, &'static Icon)] = &[
            (
                Tab::Dashboard,
                "eso.tab_dashboard",
                "dashboard",
                &sidebar_icons::ICON_PULSE,
            ),
            (
                Tab::ExternalSecrets,
                "eso.tab_external_secrets",
                "external-secrets",
                &sidebar_icons::ICON_SECRET,
            ),
            (
                Tab::SecretStores,
                "eso.tab_secret_stores",
                "secret-stores",
                &sidebar_icons::ICON_STORAGE,
            ),
            (
                Tab::ClusterExternalSecrets,
                "eso.tab_cluster_external_secrets",
                "cluster-external-secrets",
                &sidebar_icons::ICON_GLOBE,
            ),
            (
                Tab::PushSecrets,
                "eso.tab_push_secrets",
                "push-secrets",
                &sidebar_icons::ICON_INGRESS,
            ),
            (
                Tab::Generators,
                "eso.tab_generators",
                "generators",
                &sidebar_icons::ICON_AI,
            ),
        ];
        let heading = tr(lang, "nav.external_secrets");
        let matched: Vec<_> = items
            .iter()
            .copied()
            .filter(|(_, key, slug, _)| {
                !sub_has_filter
                    || fold_search_text(tr(lang, key)).contains(query_lower)
                    || fold_search_text(heading).contains(query_lower)
                    || "eso".contains(query_lower)
                    || "external".contains(query_lower)
                    || slug.contains(query_lower)
            })
            .collect();
        if !matched.is_empty() {
            if has_filter {
                *total_filter_matches += matched.len();
            }
            let sec_id = SidebarSectionId::EcoExternalSecrets;
            let active_in_group = gui.active_view == ActiveView::ExternalSecrets;
            let expanded =
                effective_sidebar_section_expanded(gui, sec_id, active_in_group, sub_has_filter);
            let rows: Vec<El> = matched
                .into_iter()
                .map(|(tab, key, slug, ic)| {
                    let active = active_in_group && gui.external_secrets_sub_tab == tab;
                    sidebar_icon_row(
                        &format!("nav-eco-eso-{slug}"),
                        tr(lang, key),
                        ic,
                        None,
                        None,
                        active,
                        None,
                        false,
                        row_h,
                        lang,
                        theme,
                        move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetExternalSecretsSubTab(tab));
                            dispatch(s, tx, GuiAction::SetActiveView(ActiveView::ExternalSecrets));
                        },
                        dispatch,
                    )
                })
                .collect();
            groups.push(build_addon_group(
                sec_id,
                heading,
                &sidebar_icons::ICON_EXTERNAL_SECRETS,
                rows,
                active_in_group,
                expanded,
                view_health_level(gui, ActiveView::ExternalSecrets),
                row_h,
                theme,
                dispatch,
            ));
        }
    }

    // 4. CloudNativePG (official CNCF logo)
    if modules.cnpg {
        use crate::state::CnpgSubTab as Tab;
        let items: &[(Tab, &str, &str, &'static Icon)] = &[
            (
                Tab::Dashboard,
                "cnpg.tab_dashboard",
                "dashboard",
                &sidebar_icons::ICON_PULSE,
            ),
            (
                Tab::Clusters,
                "cnpg.tab_clusters",
                "clusters",
                &sidebar_icons::ICON_STATEFUL,
            ),
            (
                Tab::Backups,
                "cnpg.tab_backups",
                "backups",
                &sidebar_icons::ICON_STORAGE,
            ),
            (
                Tab::Poolers,
                "cnpg.tab_poolers",
                "poolers",
                &sidebar_icons::ICON_SERVICE,
            ),
            (
                Tab::Databases,
                "cnpg.tab_databases",
                "databases",
                &sidebar_icons::ICON_CONFIG,
            ),
        ];
        let heading = tr(lang, "nav.cnpg");
        let matched: Vec<_> = items
            .iter()
            .copied()
            .filter(|(_, key, slug, _)| {
                !sub_has_filter
                    || fold_search_text(tr(lang, key)).contains(query_lower)
                    || fold_search_text(heading).contains(query_lower)
                    || "cnpg".contains(query_lower)
                    || "postgres".contains(query_lower)
                    || slug.contains(query_lower)
            })
            .collect();
        if !matched.is_empty() {
            if has_filter {
                *total_filter_matches += matched.len();
            }
            let sec_id = SidebarSectionId::EcoCnpg;
            let active_in_group = gui.active_view == ActiveView::Cnpg;
            let expanded =
                effective_sidebar_section_expanded(gui, sec_id, active_in_group, sub_has_filter);
            let rows: Vec<El> = matched
                .into_iter()
                .map(|(tab, key, slug, ic)| {
                    let active = active_in_group && gui.cnpg_sub_tab == tab;
                    sidebar_icon_row(
                        &format!("nav-eco-cnpg-{slug}"),
                        tr(lang, key),
                        ic,
                        None,
                        None,
                        active,
                        None,
                        false,
                        row_h,
                        lang,
                        theme,
                        move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetCnpgSubTab(tab));
                            dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Cnpg));
                        },
                        dispatch,
                    )
                })
                .collect();
            groups.push(build_addon_group(
                sec_id,
                heading,
                &sidebar_icons::ICON_CNPG,
                rows,
                active_in_group,
                expanded,
                view_health_level(gui, ActiveView::Cnpg),
                row_h,
                theme,
                dispatch,
            ));
        }
    }

    // 5. OpenEverest v2 (official OpenEverest logo)
    if modules.open_everest {
        use crate::state::OpenEverestSubTab as Tab;
        let items: &[(Tab, &str, &str, &'static Icon)] = &[
            (
                Tab::Dashboard,
                "everest.tab_dashboard",
                "dashboard",
                &sidebar_icons::ICON_PULSE,
            ),
            (
                Tab::Instances,
                "everest.tab_instances",
                "instances",
                &sidebar_icons::ICON_STATEFUL,
            ),
            (
                Tab::Providers,
                "everest.tab_providers",
                "providers",
                &sidebar_icons::ICON_CRD,
            ),
            (
                Tab::Backups,
                "everest.tab_backups",
                "backups",
                &sidebar_icons::ICON_STORAGE,
            ),
            (
                Tab::Extensions,
                "everest.tab_extensions",
                "extensions",
                &sidebar_icons::ICON_CONFIG,
            ),
        ];
        let heading = tr(lang, "nav.openeverest");
        let matched: Vec<_> = items
            .iter()
            .copied()
            .filter(|(_, key, slug, _)| {
                !sub_has_filter
                    || fold_search_text(tr(lang, key)).contains(query_lower)
                    || fold_search_text(heading).contains(query_lower)
                    || "openeverest".contains(query_lower)
                    || "everest".contains(query_lower)
                    || "database".contains(query_lower)
                    || slug.contains(query_lower)
            })
            .collect();
        if !matched.is_empty() {
            if has_filter {
                *total_filter_matches += matched.len();
            }
            let sec_id = SidebarSectionId::EcoOpenEverest;
            let active_in_group = gui.active_view == ActiveView::OpenEverest;
            let expanded =
                effective_sidebar_section_expanded(gui, sec_id, active_in_group, sub_has_filter);
            let rows: Vec<El> = matched
                .into_iter()
                .map(|(tab, key, slug, ic)| {
                    let active = active_in_group && gui.openeverest_sub_tab == tab;
                    sidebar_icon_row(
                        &format!("nav-eco-everest-{slug}"),
                        tr(lang, key),
                        ic,
                        None,
                        None,
                        active,
                        None,
                        false,
                        row_h,
                        lang,
                        theme,
                        move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetOpenEverestSubTab(tab));
                            dispatch(s, tx, GuiAction::SetActiveView(ActiveView::OpenEverest));
                        },
                        dispatch,
                    )
                })
                .collect();
            groups.push(build_addon_group(
                sec_id,
                heading,
                &sidebar_icons::ICON_OPEN_EVEREST,
                rows,
                active_in_group,
                expanded,
                view_health_level(gui, ActiveView::OpenEverest),
                row_h,
                theme,
                dispatch,
            ));
        }
    }

    // 6. Crossplane Composition DAG (auto-detected when Crossplane CRDs exist)
    if modules.crossplane {
        use crate::state::CrossplaneSubTab as Tab;
        let items: &[(Tab, &str, &str, &'static Icon)] = &[
            (
                Tab::Dag,
                "crossplane.tab_dag",
                "dag",
                &sidebar_icons::ICON_OBSERVE,
            ),
            (
                Tab::PipelinesAndPackages,
                "crossplane.tab_pipeline",
                "pipelines",
                &sidebar_icons::ICON_CONFIG,
            ),
            (
                Tab::XrdsAndCompositions,
                "crossplane.tab_xrds",
                "xrds",
                &sidebar_icons::ICON_CRD,
            ),
        ];
        let heading = tr(lang, "nav.crossplane");
        let matched: Vec<_> = items
            .iter()
            .copied()
            .filter(|(_, key, slug, _)| {
                !sub_has_filter
                    || tr(lang, key).to_ascii_lowercase().contains(query_lower)
                    || heading.to_ascii_lowercase().contains(query_lower)
                    || "crossplane".contains(query_lower)
                    || "xplane".contains(query_lower)
                    || slug.contains(query_lower)
            })
            .collect();
        if !matched.is_empty() {
            if has_filter {
                *total_filter_matches += matched.len();
            }
            let sec_id = SidebarSectionId::EcoCrossplane;
            let active_in_group = gui.active_view == ActiveView::Crossplane;
            let expanded =
                effective_sidebar_section_expanded(gui, sec_id, active_in_group, sub_has_filter);
            let rows: Vec<El> = matched
                .into_iter()
                .map(|(tab, key, slug, ic)| {
                    let active = active_in_group && gui.crossplane_sub_tab == tab;
                    sidebar_icon_row(
                        &format!("nav-eco-crossplane-{slug}"),
                        tr(lang, key),
                        ic,
                        None,
                        None,
                        active,
                        None,
                        false,
                        row_h,
                        lang,
                        theme,
                        move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetCrossplaneSubTab(tab));
                            dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Crossplane));
                        },
                        dispatch,
                    )
                })
                .collect();
            groups.push(build_addon_group(
                sec_id,
                heading,
                &sidebar_icons::ICON_CRD,
                rows,
                active_in_group,
                expanded,
                view_health_level(gui, ActiveView::Crossplane),
                row_h,
                theme,
                dispatch,
            ));
        }
    }

    // 4. Gateway API (official Kubernetes emblem)
    {
        let heading = tr(lang, "nav.gateway_api");
        let heading_matches = sub_has_filter && fold_search_text(heading).contains(query_lower);
        let mut gw_kinds: Vec<&ResourceKindRef> = kinds
            .iter()
            .filter(|rk| is_gateway_api_group(&rk.group))
            .filter(|rk| {
                !sub_has_filter
                    || heading_matches
                    || kind_matches_filter(rk, localized_kind_nav_label(lang, rk), query_lower)
            })
            .collect();
        if !gw_kinds.is_empty() {
            if has_filter {
                *total_filter_matches += gw_kinds.len();
            }
            gw_kinds.sort_by(|a, b| {
                gateway_api_sort_rank(&a.kind)
                    .cmp(&gateway_api_sort_rank(&b.kind))
                    .then_with(|| a.kind.cmp(&b.kind))
            });
            let sec_id = SidebarSectionId::K8sGatewayApi;
            let active_in_group = gui.active_view == ActiveView::Workloads
                && !gui.sweep_all.active
                && gw_kinds
                    .iter()
                    .any(|rk| rk.canonical_key() == gui.active_kind.canonical_key());
            let expanded =
                effective_sidebar_section_expanded(gui, sec_id, active_in_group, sub_has_filter);

            let mut worst_health: Option<HealthLevel> = None;
            let mut rows = Vec::with_capacity(gw_kinds.len());
            for rk in &gw_kinds {
                let kind_health = kind_health_level(gui, rk);
                worst_health = merge_health_level(worst_health, kind_health);
                let count = gui.count_for_kind(rk);
                let active = gui.active_view == ActiveView::Workloads
                    && !gui.sweep_all.active
                    && gui.active_kind.canonical_key() == rk.canonical_key();
                let rk_cloned = (*rk).clone();
                let badge = (count > 0).then(|| count.to_string());
                let pin_id = format!("kind:{}", rk.canonical_key());
                let pinned = gui.is_sidebar_item_pinned(&pin_id);
                let child_ic = match rk.kind.as_str() {
                    "GatewayClass" => &sidebar_icons::ICON_NAMESPACE,
                    "Gateway" => &sidebar_icons::ICON_INGRESS,
                    "ReferenceGrant" | "BackendTLSPolicy" => &sidebar_icons::ICON_SECURITY,
                    _ => &sidebar_icons::ICON_SERVICE,
                };
                rows.push(sidebar_icon_row(
                    &format!("nav-kind-{}-{}", rk.group, rk.plural),
                    localized_kind_nav_label(lang, rk),
                    child_ic,
                    badge,
                    kind_health,
                    active,
                    Some(pin_id),
                    pinned,
                    row_h,
                    lang,
                    theme,
                    move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SelectResourceKind(rk_cloned.clone()));
                    },
                    dispatch,
                ));
            }
            groups.push(build_addon_group(
                sec_id,
                heading,
                &sidebar_icons::ICON_GATEWAY_API,
                rows,
                active_in_group,
                expanded,
                worst_health,
                row_h,
                theme,
                dispatch,
            ));
        }
    }

    // 5. Device Resources (DRA / GPU accelerators)
    if modules.dra_or_gpu {
        use crate::state::DeviceResourcesSubTab as Tab;
        let items: &[(Tab, &str, &str, &'static Icon)] = &[
            (
                Tab::Overview,
                "dra.tab_overview",
                "overview",
                &sidebar_icons::ICON_PULSE,
            ),
            (
                Tab::Claims,
                "dra.tab_claims",
                "claims",
                &sidebar_icons::ICON_CONFIG,
            ),
            (
                Tab::Templates,
                "dra.tab_templates",
                "templates",
                &sidebar_icons::ICON_DEPLOY,
            ),
            (
                Tab::Classes,
                "dra.tab_classes",
                "classes",
                &sidebar_icons::ICON_NAMESPACE,
            ),
            (
                Tab::Slices,
                "dra.tab_slices",
                "slices",
                &sidebar_icons::ICON_STORAGE,
            ),
        ];
        let heading = tr(lang, "nav.device_resources");
        let matched: Vec<_> = items
            .iter()
            .copied()
            .filter(|(_, key, slug, _)| {
                !sub_has_filter
                    || fold_search_text(tr(lang, key)).contains(query_lower)
                    || fold_search_text(heading).contains(query_lower)
                    || "dra".contains(query_lower)
                    || "gpu".contains(query_lower)
                    || slug.contains(query_lower)
            })
            .collect();
        if !matched.is_empty() {
            if has_filter {
                *total_filter_matches += matched.len();
            }
            let sec_id = SidebarSectionId::EcoDeviceResources;
            let active_in_group = gui.active_view == ActiveView::DeviceResources;
            let expanded =
                effective_sidebar_section_expanded(gui, sec_id, active_in_group, sub_has_filter);
            let rows: Vec<El> = matched
                .into_iter()
                .map(|(tab, key, slug, ic)| {
                    let active = active_in_group && gui.device_resources_sub_tab == tab;
                    sidebar_icon_row(
                        &format!("nav-eco-dra-{slug}"),
                        tr(lang, key),
                        ic,
                        None,
                        None,
                        active,
                        None,
                        false,
                        row_h,
                        lang,
                        theme,
                        move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetDeviceResourcesSubTab(tab));
                            dispatch(s, tx, GuiAction::SetActiveView(ActiveView::DeviceResources));
                        },
                        dispatch,
                    )
                })
                .collect();
            groups.push(build_addon_group(
                sec_id,
                heading,
                &sidebar_icons::ICON_DRA,
                rows,
                active_in_group,
                expanded,
                view_health_level(gui, ActiveView::DeviceResources),
                row_h,
                theme,
                dispatch,
            ));
        }
    }

    if groups.is_empty() {
        return sb;
    }

    let mut worst_health: Option<HealthLevel> = None;
    let mut any_active = false;
    let mut group_els = Vec::with_capacity(groups.len());
    for g in groups {
        worst_health = merge_health_level(worst_health, g.health);
        any_active |= g.active;
        group_els.push(g.element);
    }

    let outer_sec_id = SidebarSectionId::EcosystemAddons;
    let outer_expanded =
        effective_sidebar_section_expanded(gui, outer_sec_id, any_active, has_filter);
    let outer_slug = outer_sec_id.slug().to_owned();
    let mut section = SidebarSection::new(outer_heading.to_uppercase())
        .key(outer_sec_id.key())
        .collapsed(!outer_expanded)
        .count(group_els.len())
        .on_toggle(move |s: &mut S, tx: &mut Tx| {
            toggle_sidebar_section_from_visual(s, tx, outer_slug.clone(), outer_expanded, dispatch);
        })
        .rows(group_els);
    if let Some(dot) = health_dot_el(worst_health, theme) {
        section = section.action(dot);
    }
    sb = sb.section(section);
    sb
}

/// Bottom Resizable Dock routing to Logs, Terminal, PortForwards, MinimizedDrawers, and Audit.
/// Hosted inside `SplitPane::vertical` (`clustivo-center-dock-split`) with `S / M / L / Max` presets.
fn render_bottom_dock<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, center_split_h: f32) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let mut tabs = row()
        .key("bottom-dock-tabs")
        .w_full()
        .min_h(34.0)
        .min_w(0.0)
        .px(10.0)
        .py(2.0)
        .gap(4.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .fill(k.c.bg_deep);

    let dock_builtins = [
        (BottomDockTab::Logs, tr(lang, "nav.logs").to_owned(), None),
        (
            BottomDockTab::Terminal,
            tr(lang, "nav.terminal").to_owned(),
            None,
        ),
        (
            BottomDockTab::PortForwards,
            tr(lang, "nav.port_forwards").to_owned(),
            Some(gui.port_forwards.len()),
        ),
        (
            BottomDockTab::Audit,
            tr(lang, "audit.tab").to_owned(),
            Some(gui.audit_log.len()),
        ),
    ];

    for (tab, label, count_opt) in dock_builtins {
        let active = gui.bottom_dock_tab == tab;
        let t_click = tab.clone();
        let mut inner = row().gap(5.0).center_y().child(
            text(label.clone())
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
        );
        if let Some(count) = count_opt
            && count > 0
        {
            inner = inner.child(
                el().px(5.0)
                    .py(1.0)
                    .radius(999.0)
                    .fill(if active { k.c.info.bg } else { k.c.layer_02 })
                    .child(
                        text(count.to_string())
                            .font(theme.ty_overline)
                            .color(if active {
                                k.c.text_accent
                            } else {
                                k.c.text_muted
                            }),
                    ),
            );
        }
        let tab_btn = k.interactive(
            col()
                .role("tab")
                .label(match count_opt {
                    Some(c) => format!("{label} ({c})"),
                    None => label,
                })
                .px(8.0)
                .pt(5.0)
                .pb(3.0)
                .gap(4.0)
                .items_center()
                .radius(k.radius.md)
                .fill(if active {
                    k.c.layer_01
                } else {
                    Color::TRANSPARENT
                })
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetBottomDockTab(t_click.clone()));
                })
                .child(inner)
                .child(
                    el().w_full()
                        .h(2.0)
                        .radius(1.0)
                        .fill(if active {
                            k.c.border_focus
                        } else {
                            Color::TRANSPARENT
                        })
                        .a11y_hidden(),
                ),
        );
        tabs = tabs.child(tab_btn);
    }

    // Minimized Inspector Drawers mounted as Bottom Dock Tabs
    for drawer in &gui.minimized_drawers {
        let tab_enum = BottomDockTab::MinimizedDrawer(drawer.id.clone());
        let active = gui.bottom_dock_tab == tab_enum;
        let drawer_title = drawer.title.clone();
        tabs = tabs.child(
            Button::new(drawer_title.clone())
                .label_with(move |font, ink| {
                    row()
                        .gap(5.0)
                        .center_y()
                        .child(
                            icon(&sidebar_icons::ICON_TEAR_OUT, 12.0)
                                .color(ink)
                                .shrink_by(0.0)
                                .a11y_hidden(),
                        )
                        .child(
                            text(drawer_title.clone())
                                .font(font)
                                .color(ink)
                                .truncate()
                                .shrink()
                                .min_w(0.0),
                        )
                })
                .variant(if active {
                    ButtonVariant::Outline
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetBottomDockTab(tab_enum.clone()));
                })
                .build(k)
                .key(format!("dock-min-drawer-{}", drawer.id)),
        );
    }

    // Right controls: segmented S | M | L | Max preset track + Pop-Out + Close
    tabs = tabs.child(spacer());
    let mut preset_group = row()
        .gap(1.0)
        .padding(2.0)
        .radius(6.0)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_muted)
        .center_y()
        .shrink_by(0.0);
    let presets: &[(BottomDockPreset, &str, &str)] = &[
        (BottomDockPreset::Small, "S", "dock-preset-s"),
        (BottomDockPreset::Medium, "M", "dock-preset-m"),
        (BottomDockPreset::Large, "L", "dock-preset-l"),
        (BottomDockPreset::Maximized, "Max", "dock-preset-max"),
    ];
    for &(preset, lbl, key_id) in presets {
        let active = match preset {
            BottomDockPreset::Maximized => gui.bottom_dock_maximized,
            BottomDockPreset::Small => {
                !gui.bottom_dock_maximized && (gui.bottom_dock_height - 200.0).abs() <= 24.0
            }
            BottomDockPreset::Medium => {
                !gui.bottom_dock_maximized && (gui.bottom_dock_height - 320.0).abs() <= 36.0
            }
            BottomDockPreset::Large => !gui.bottom_dock_maximized && gui.bottom_dock_height > 360.0,
        };
        let vh = center_split_h;
        let a11y = match preset {
            BottomDockPreset::Maximized => tr(lang, "dock.maximize"),
            _ => tr(lang, "dock.resize_handle_label"),
        };
        preset_group = preset_group.child(
            Button::new(lbl)
                .variant(if active {
                    ButtonVariant::Outline
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetBottomDockPreset {
                            preset,
                            viewport_height: vh,
                        },
                    );
                })
                .build(k)
                .key(key_id)
                .label(format!("{a11y} ({lbl})")),
        );
    }
    tabs = tabs
        .child(preset_group)
        .child(chrome_v_sep(k.c.border_weak, 14.0));

    if gui.bottom_dock_tab == BottomDockTab::Logs {
        tabs = tabs.child(
            Button::new(tr(lang, "logs.pop_out_modal"))
                .label_with(move |_font, ink| {
                    icon(&sidebar_icons::ICON_EXPAND_MODAL, 13.0)
                        .color(ink)
                        .shrink_by(0.0)
                        .a11y_hidden()
                })
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .help(tr(lang, "logs.pop_out_modal"))
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleLogsModal);
                })
                .build(k)
                .key("bottom-dock-popout-logs-btn")
                .label(tr(lang, "logs.pop_out_modal")),
        );
    }

    tabs = tabs.child(
        Button::new("×")
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleBottomDock);
            })
            .build(k)
            .key("bottom-dock-close-btn")
            .label(tr(lang, "a11y.close_dock")),
    );

    let dock_body = match &gui.bottom_dock_tab {
        BottomDockTab::Logs => {
            if gui.logs.presentation == LogsPresentationMode::Modal {
                crate::views::logs::render_popped_out_placeholder(ctx)
            } else {
                crate::views::logs::render_with_mode(ctx, LogsRenderMode::Docked)
            }
        }
        BottomDockTab::Terminal => crate::views::terminal::render(ctx),
        BottomDockTab::PortForwards => crate::views::port_forward::render(ctx),
        BottomDockTab::MinimizedDrawer(id) => {
            if let Some(tab) = gui.minimized_drawers.iter().find(|d| &d.id == id) {
                crate::views::inspector::render_minimized_dock_tab(ctx, tab)
            } else if gui.logs.presentation == LogsPresentationMode::Modal {
                crate::views::logs::render_popped_out_placeholder(ctx)
            } else {
                crate::views::logs::render_with_mode(ctx, LogsRenderMode::Docked)
            }
        }
        BottomDockTab::Audit => render_audit_dock(ctx),
    };

    col()
        .key("clustivo-bottom-dock")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .fill(k.c.bg_base)
        .child(el().w_full().h(1.0).fill(k.c.border_base).a11y_hidden())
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

    let mut ok_count = 0usize;
    let mut blocked_count = 0usize;
    for entry in &gui.audit_log {
        if entry.ok {
            ok_count += 1;
        } else {
            blocked_count += 1;
        }
    }

    let mut top_bar = row()
        .w_full()
        .min_w(0.0)
        .px(12.0)
        .py(6.0)
        .gap(8.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .fill(k.c.layer_01)
        .child(
            text(tr(lang, "audit.history_title"))
                .font(theme.ty_section)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(chip_pill("SQLite WAL", theme))
        .child(status_pill(
            &format!("{ok_count} OK"),
            theme.k8s.running,
            theme,
        ));
    if blocked_count > 0 {
        top_bar = top_bar.child(status_pill(
            &format!("{blocked_count} Blocked"),
            theme.k8s.failed,
            theme,
        ));
    }
    top_bar = top_bar
        .child(spacer())
        .child(
            Button::new(format!("{} →", tr(lang, "nav.error_logs")))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::ErrorLogs));
                })
                .build(k)
                .key("audit-view-error-logs-btn"),
        )
        .child(
            Button::new(tr(lang, "shell.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::LoadAuditHistory);
                })
                .build(k)
                .key("audit-reload-btn"),
        );

    let body = if gui.audit_log.is_empty() {
        crate::views::empty_state(
            tr(lang, "audit.empty"),
            tr(lang, "audit.empty_detail"),
            theme,
        )
    } else {
        let col_header = row()
            .w_full()
            .min_w(0.0)
            .px(12.0)
            .py(5.0)
            .gap(10.0)
            .center_y()
            .fill(k.c.bg_deep)
            .child(
                text(tr(lang, "audit.col.time"))
                    .font(theme.ty_overline)
                    .color(k.c.text_faint)
                    .w(70.0)
                    .shrink_by(0.0),
            )
            .child(
                text(tr(lang, "audit.col.status"))
                    .font(theme.ty_overline)
                    .color(k.c.text_faint)
                    .w(68.0)
                    .shrink_by(0.0),
            )
            .child(
                text(tr(lang, "audit.col.action"))
                    .font(theme.ty_overline)
                    .color(k.c.text_faint)
                    .w(118.0)
                    .shrink_by(0.0),
            )
            .child(
                text(tr(lang, "audit.col.target"))
                    .font(theme.ty_overline)
                    .color(k.c.text_faint)
                    .w(160.0)
                    .shrink()
                    .min_w(0.0),
            )
            .child(
                text(tr(lang, "audit.col.summary"))
                    .font(theme.ty_overline)
                    .color(k.c.text_faint)
                    .grow(1.0)
                    .truncate()
                    .min_w(0.0),
            );

        let mut list = col().w_full().min_w(0.0);
        for (idx, entry) in gui.audit_log.iter().take(100).enumerate() {
            let colors = if entry.ok {
                theme.k8s.running
            } else {
                theme.k8s.failed
            };
            let ts_str = format_utc_hms(entry.timestamp_epoch_ms);
            let entry_key = format!(
                "{}:{}:{}:{idx}",
                entry.timestamp_epoch_ms, entry.action, entry.target
            );
            let expanded = gui.expanded_audit_entries.contains(&entry_key);
            let key_click = entry_key.clone();
            let first_line = entry.summary.lines().next().unwrap_or("").to_owned();
            let row_bg = if expanded {
                k.c.layer_02
            } else if idx % 2 == 1 {
                k.c.layer_01.alpha(0.45)
            } else {
                Color::TRANSPARENT
            };
            let status_txt = if entry.ok {
                tr(lang, "audit.status_ok")
            } else {
                tr(lang, "audit.status_blocked")
            };
            let target_lbl = format!("{} · {}", entry.cluster_id.0, entry.target);

            let mut item_col = col().w_full().min_w(0.0).fill(row_bg).child(
                k.interactive(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .px(12.0)
                        .py(6.0)
                        .gap(10.0)
                        .center_y()
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::ToggleAuditEntryExpanded(key_click.clone()),
                            );
                        })
                        .child(
                            text(ts_str)
                                .font(theme.ty_mono_num)
                                .color(k.c.text_muted)
                                .w(70.0)
                                .shrink_by(0.0),
                        )
                        .child(
                            row()
                                .w(68.0)
                                .shrink_by(0.0)
                                .center_y()
                                .gap(5.0)
                                .child(
                                    el().size(6.0, 6.0)
                                        .radius(3.0)
                                        .fill(colors.fg)
                                        .a11y_hidden(),
                                )
                                .child(
                                    text(status_txt)
                                        .font(theme.ty_overline)
                                        .color(colors.fg)
                                        .truncate()
                                        .min_w(0.0),
                                ),
                        )
                        .child(
                            row().w(118.0).shrink_by(0.0).min_w(0.0).center_y().child(
                                row()
                                    .shrink()
                                    .min_w(0.0)
                                    .center_y()
                                    .px(6.0)
                                    .py(2.0)
                                    .radius(4.0)
                                    .fill(k.c.layer_02)
                                    .border(1.0, k.c.border_weak)
                                    .child(
                                        text(&entry.action)
                                            .font(theme.ty_mono_num)
                                            .color(k.c.text_muted)
                                            .truncate()
                                            .shrink()
                                            .min_w(0.0),
                                    ),
                            ),
                        )
                        .child(
                            text(target_lbl)
                                .font(theme.ty_mono_code)
                                .color(k.c.text_base)
                                .w(160.0)
                                .truncate()
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(
                            text(first_line)
                                .font(k.ty.small)
                                .color(k.c.text_muted)
                                .truncate()
                                .grow(1.0)
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(
                            text(if expanded { "▾" } else { "▸" })
                                .font(theme.ty_mono_num)
                                .color(k.c.text_faint)
                                .shrink_by(0.0),
                        ),
                ),
            );
            if expanded && !entry.summary.is_empty() {
                item_col = item_col.child(
                    col().w_full().min_w(0.0).px(12.0).pb(8.0).child(
                        col()
                            .w_full()
                            .min_w(0.0)
                            .padding(10.0)
                            .radius(6.0)
                            .fill(k.c.bg_deep)
                            .border(1.0, k.c.border_weak)
                            .child(
                                text(entry.summary.clone())
                                    .font(theme.ty_mono_code)
                                    .color(k.c.text_muted)
                                    .selectable(true)
                                    .wrap()
                                    .w_full()
                                    .min_w(0.0),
                            ),
                    ),
                );
            }
            item_col = item_col.child(h_divider(k.c.border_muted));
            list = list.child(item_col);
        }
        col()
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .min_h(0.0)
            .child(col_header)
            .child(h_divider(k.c.border_weak))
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
            )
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

fn render_status_bar<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, chrome_bg: Color) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let mode_tag = if gui.demo_mode { "DEMO" } else { "LIVE" };
    let mode_colors = if gui.demo_mode {
        theme.k8s.pending
    } else {
        theme.k8s.running
    };
    let mode_pill = row()
        .gap(4.0)
        .px(6.0)
        .py(2.0)
        .radius(4.0)
        .fill(mode_colors.bg)
        .border(1.0, mode_colors.border)
        .center_y()
        .shrink_by(0.0)
        .child(
            el().size(5.0, 5.0)
                .radius(2.5)
                .fill(mode_colors.fg)
                .a11y_hidden(),
        )
        .child(text(mode_tag).font(theme.ty_overline).color(mode_colors.fg));

    let pf_count = gui.port_forwards.len();
    let active_pf_count = gui
        .port_forwards
        .values()
        .filter(|pf| matches!(pf.state, clustivo_types::PortForwardState::Active))
        .count();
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

    // F-19: Live Daemon status indicator: green dot `Daemon (PID N)` vs muted `Standalone`
    let daemon_running = gui.daemon_status.running;
    let daemon_label = if daemon_running {
        match gui.daemon_status.pid {
            Some(pid) if pid > 0 => format!("Daemon (PID {pid})"),
            _ => "Daemon".to_owned(),
        }
    } else {
        tr(lang, "daemon.status_bar.standalone").to_owned()
    };
    let daemon_dot_col = if daemon_running {
        theme.k8s.running.fg
    } else {
        k.c.text_faint
    };
    let daemon_display = daemon_label.clone();
    let daemon_btn = Button::new(daemon_label)
        .label_with(move |font, ink| {
            row()
                .gap(5.0)
                .center_y()
                .child(
                    el().size(6.0, 6.0)
                        .radius(3.0)
                        .fill(daemon_dot_col)
                        .a11y_hidden(),
                )
                .child(text(daemon_display).font(font).color(ink))
        })
        .variant(if daemon_running {
            ButtonVariant::Outline
        } else {
            ButtonVariant::Ghost
        })
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshDaemonStatus);
            dispatch(s, tx, GuiAction::EnterGlobalScope(ActiveView::Settings));
        })
        .build(k)
        .key("status-daemon-pill-btn");

    let bar_h = if theme.dense {
        chrome::STATUSBAR_H_DENSE
    } else {
        chrome::STATUSBAR_H
    };
    let mut bar = row()
        .key("clustivo-status-bar")
        .w_full()
        .min_h(bar_h)
        .min_w(0.0)
        .px(8.0)
        .py(spacing::XS)
        .gap(4.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .clip_soft(0.0)
        .fill(chrome_bg)
        .child(mode_pill)
        .child(daemon_btn)
        .child(chrome_v_sep(k.c.border_weak, 12.0))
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
    let pf_dot_col = if active_pf_count > 0 {
        theme.k8s.running.fg
    } else {
        k.c.text_faint
    };

    let unread_errs = gui.unread_error_count;
    let err_btn_label = if unread_errs > 0 {
        unread_errs.to_string()
    } else {
        tr(lang, "nav.error_logs").to_owned()
    };
    let err_btn_a11y = if unread_errs > 0 {
        format!("{} ({unread_errs})", tr(lang, "nav.error_logs"))
    } else {
        tr(lang, "nav.error_logs").to_owned()
    };
    let mut err_btn = Button::new(err_btn_label.clone())
        .variant(if unread_errs > 0 {
            ButtonVariant::Danger
        } else {
            ButtonVariant::Ghost
        })
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SetActiveView(ActiveView::ErrorLogs));
        });
    if unread_errs > 0 {
        err_btn = err_btn.label_with(move |font, ink| {
            row()
                .gap(4.0)
                .center_y()
                .child(
                    icon(&sidebar_icons::ICON_WARNING_TRIANGLE, 12.0)
                        .color(ink)
                        .shrink_by(0.0)
                        .a11y_hidden(),
                )
                .child(text(err_btn_label.clone()).font(font).color(ink))
        });
    }

    bar = bar
        .child(
            err_btn
                .build(k)
                .key("status-error-logs-btn")
                .label(err_btn_a11y),
        )
        .child(chrome_v_sep(k.c.border_weak, 12.0))
        .child(
            Button::new(pf_short)
                .label_with(move |font, ink| {
                    row()
                        .gap(5.0)
                        .center_y()
                        .child(
                            el().size(5.0, 5.0)
                                .radius(2.5)
                                .fill(pf_dot_col)
                                .a11y_hidden(),
                        )
                        .child(
                            text(pf_display)
                                .font(font)
                                .color(ink)
                                .truncate()
                                .shrink()
                                .min_w(0.0)
                                .max_w(150.0),
                        )
                })
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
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
            Button::new(update_label)
                .variant(if update_highlighted {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::OpenUpdateModal);
                })
                .build(k)
                .key("status-update-btn"),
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
                        .max_w(140.0)
                })
                .variant(if gui.bottom_dock_open {
                    ButtonVariant::Outline
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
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
        "VolumeAttributesClass" => tr(lang, "nav.volume_attributes_classes"),
        "ServiceCIDR" => tr(lang, "nav.service_cidrs"),
        _ => &rk.kind,
    }
}

/// Mounts `F-20`, `F-23`, and `T4` modal overlays:
/// - `T4-20` Dirty YAML discard guard bar
/// - `T4-61` `+ New Manifest` launcher (Blank YAML + 36 built-in templates)
/// - `F-20.8` Cross-Cluster Global Search (`:find`, `Cmd/Ctrl+Shift+F`) modal
/// - `F-20.8` Break-Glass Production Unlock modal
/// - `F-20.5` In-Place Pod Vertical Resize dry-run/apply modal
/// - `F-23.6` Staging Traffic Intercept launcher modal
fn mount_f20_f23_and_t4_modals<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    root_size: [f32; 2],
    layer: &mut Vec<El>,
) {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    // 1. T4-20 Dirty YAML inline confirmation guard (`ModalFrame`)
    if gui.inspector.dirty_yaml_guard.is_some() {
        let body = col().w_full().min_w(0.0).padding(spacing::XL).child(
            text(tr(lang, "inspector.unsaved_yaml_prompt"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
        let footer = row()
            .w_full()
            .gap(spacing::MD)
            .flex_wrap()
            .shrink()
            .min_w(0.0)
            .child(spacer())
            .child(
                Button::new(tr(lang, "shell.keep_editing"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CancelDirtyYamlGuard);
                    })
                    .build(k),
            )
            .child(
                Button::new(tr(lang, "shell.discard_edits"))
                    .variant(ButtonVariant::Danger)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ConfirmDiscardDirtyYaml);
                    })
                    .build(k),
            );
        ModalFrame::new(
            "dirty-yaml-guard-modal",
            tr(lang, "inspector.unsaved_yaml_title"),
            tr(lang, "a11y.close_dialog"),
            420.0,
            210.0,
            root_size,
            theme,
            body,
        )
        .header_tint(theme.k8s.pending.bg)
        .footer(footer)
        .mount(
            layer,
            |s: &mut S| {
                let g = s.gui_mut();
                g.inspector.dirty_yaml_guard = None;
                g.bump_revision();
            },
            move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::CancelDirtyYamlGuard);
            },
        );
    }

    // 2. T4-61 `+ New Manifest` Launcher (`ModalFrame`, API dimming & Read-Only guard)
    if gui.new_manifest_open {
        let ro_active = gui.is_read_only(gui.active_cluster.as_ref());
        let mut tpl_list = col()
            .w_full()
            .min_w(0.0)
            .padding(spacing::XL)
            .gap(spacing::SM);
        tpl_list = tpl_list.child(
            Button::new(tr(lang, "shell.blank_yaml_manifest"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(ro_active)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::StartBlankManifest);
                })
                .build(k)
                .key("new-manifest-blank-btn"),
        );
        for tpl in &gui.yaml_templates {
            let yaml_body = tpl.yaml.clone();
            let suffix = if tpl.supported_in_cluster {
                ""
            } else {
                tr(lang, "shell.api_na_suffix")
            };
            tpl_list = tpl_list.child(
                Button::new(format!("{} — {} {suffix}", tpl.name, tpl.kind))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .disabled(ro_active)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CloseNewManifestLauncher);
                        dispatch(s, tx, GuiAction::InsertYamlTemplate(yaml_body.clone()));
                    })
                    .build(k)
                    .opacity(if tpl.supported_in_cluster { 1.0 } else { 0.45 }),
            );
        }
        ModalFrame::new(
            "new-manifest-launcher-modal",
            tr(lang, "inspector.new_manifest_title"),
            tr(lang, "a11y.close_dialog"),
            460.0,
            460.0,
            root_size,
            theme,
            tpl_list,
        )
        .mount(
            layer,
            |s: &mut S| {
                let g = s.gui_mut();
                g.new_manifest_open = false;
                g.bump_revision();
            },
            move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::CloseNewManifestLauncher);
            },
        );
    }

    // 3. F-20.8 Cross-Cluster Global Search (`:find`) Modal (`ModalFrame`)
    if gui.global_search.open {
        let search_input = TextInput::new(&gui.widgets.global_search_edit)
            .placeholder(tr(lang, "global_search.placeholder"))
            .label(tr(lang, "global_search.title"))
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.global_search_edit)
            .on_change(move |s: &mut S, tx: &mut Tx| {
                let q = s.gui().widgets.global_search_edit.text.clone();
                dispatch(s, tx, GuiAction::RunGlobalSearch(q));
            })
            .build(k)
            .key("global-search-input")
            .w_full();

        let mut results_col = col().w_full().min_w(0.0).gap(spacing::SM);
        if gui.global_search.results.is_empty() {
            results_col = results_col.child(
                text(if gui.global_search.loading {
                    tr(lang, "shell.global_search_loading")
                } else {
                    tr(lang, "shell.global_search_hint")
                })
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
            );
        } else {
            for hit in gui.global_search.results.iter().take(100) {
                let key = hit.key.clone();
                let ns = key.namespace.as_deref().unwrap_or("cluster");
                let label = format!(
                    "[{}] {}/{}/{} — {}",
                    hit.cluster_id.0, key.kind.kind, ns, key.name, hit.status
                );
                results_col = results_col.child(
                    Button::new(label)
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::CloseGlobalSearch);
                            dispatch(
                                s,
                                tx,
                                GuiAction::OpenInspector {
                                    key: key.clone(),
                                    tab: InspectorTab::Overview,
                                },
                            );
                        })
                        .build(k),
                );
            }
        }

        let body = col()
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .min_h(0.0)
            .padding(spacing::XL)
            .gap(spacing::MD)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(spacing::MD)
                    .center_y()
                    .child(search_input)
                    .child(chip_pill(tr(lang, "global_search.shortcut"), theme)),
            )
            .child(
                col()
                    .w_full()
                    .grow(1.0)
                    .min_w(0.0)
                    .min_h(0.0)
                    .scroll(ScrollSpec {
                        stick_bottom: false,
                    })
                    .child(results_col)
                    .scroll_bar(k),
            );

        ModalFrame::new(
            "global-search-modal",
            tr(lang, "global_search.title"),
            tr(lang, "a11y.close_dialog"),
            560.0,
            480.0,
            root_size,
            theme,
            body,
        )
        .scrollable(false)
        .mount(
            layer,
            |s: &mut S| {
                let g = s.gui_mut();
                g.global_search.open = false;
                g.bump_revision();
            },
            move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::CloseGlobalSearch);
            },
        );
    }

    // 4. F-20.8 Break-Glass Production Unlock Modal (`ModalFrame`)
    if gui.break_glass_modal.open {
        let mut dur_row = row()
            .w_full()
            .gap(spacing::SM)
            .flex_wrap()
            .shrink()
            .min_w(0.0);
        for d in BreakGlassDuration::ALL {
            let active = gui.break_glass_modal.duration == d;
            dur_row = dur_row.child(
                Button::new(d.label())
                    .variant(if active {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetBreakGlassDuration(d));
                    })
                    .build(k),
            );
        }

        let confirm_input = TextInput::new(&gui.widgets.break_glass_confirm_edit)
            .placeholder(gui.break_glass_modal.cluster_name.clone())
            .label(tr(lang, "break_glass.type_cluster_hint"))
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.break_glass_confirm_edit)
            .build(k)
            .key("break-glass-confirm-input")
            .w_full();

        let reason_input = TextInput::new(&gui.widgets.break_glass_reason_edit)
            .placeholder(tr(lang, "shell.break_glass_reason_placeholder"))
            .label(tr(lang, "break_glass.reason"))
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.break_glass_reason_edit)
            .build(k)
            .key("break-glass-reason-input")
            .w_full();

        let mut bg_body = col()
            .w_full()
            .min_w(0.0)
            .padding(spacing::XL)
            .gap(spacing::MD)
            .child(
                text(format!(
                    "{}: {}",
                    tr(lang, "break_glass.type_cluster_hint"),
                    gui.break_glass_modal.cluster_name
                ))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
            )
            .child(confirm_input)
            .child(
                text(tr(lang, "break_glass.duration"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            )
            .child(dur_row)
            .child(reason_input);
        if let Some(err) = &gui.break_glass_modal.error {
            bg_body = bg_body.child(
                text(err.clone())
                    .key("break-glass-error-banner")
                    .font(k.ty.small_medium)
                    .color(theme.k8s.failed.fg)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }
        let footer = row()
            .w_full()
            .gap(spacing::MD)
            .flex_wrap()
            .shrink()
            .min_w(0.0)
            .child(spacer())
            .child(
                Button::new(tr(lang, "action.close"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CloseBreakGlassModal);
                    })
                    .build(k),
            )
            .child(
                Button::new(tr(lang, "break_glass.unlock_btn"))
                    .variant(ButtonVariant::Danger)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SubmitBreakGlassUnlock);
                    })
                    .build(k),
            );
        ModalFrame::new(
            "break-glass-modal",
            tr(lang, "break_glass.dialog_title"),
            tr(lang, "a11y.close_dialog"),
            460.0,
            400.0,
            root_size,
            theme,
            bg_body,
        )
        .header_tint(theme.k8s.prod_lock.bg)
        .footer(footer)
        .mount(
            layer,
            |s: &mut S| {
                let g = s.gui_mut();
                g.break_glass_modal.open = false;
                g.bump_revision();
            },
            move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::CloseBreakGlassModal);
            },
        );
    }

    // 4b. P0-1 Ephemeral RBAC Impersonation Modal (`ModalFrame`)
    if gui.impersonation_modal_open {
        let user_input = TextInput::new(&gui.impersonation_user_edit)
            .placeholder(tr(lang, "impersonation.user_placeholder"))
            .label(tr(lang, "impersonation.user_label"))
            .on_edit(|s: &mut S| &mut s.gui_mut().impersonation_user_edit)
            .build(k)
            .key("impersonation-user-input")
            .w_full();

        let groups_input = TextInput::new(&gui.impersonation_groups_edit)
            .placeholder(tr(lang, "impersonation.groups_placeholder"))
            .label(tr(lang, "impersonation.groups_label"))
            .on_edit(|s: &mut S| &mut s.gui_mut().impersonation_groups_edit)
            .build(k)
            .key("impersonation-groups-input")
            .w_full();

        let uid_input = TextInput::new(&gui.impersonation_uid_edit)
            .placeholder(tr(lang, "impersonation.uid_label"))
            .label(tr(lang, "impersonation.uid_label"))
            .on_edit(|s: &mut S| &mut s.gui_mut().impersonation_uid_edit)
            .build(k)
            .key("impersonation-uid-input")
            .w_full();

        let extra_input = TextInput::new(&gui.impersonation_extra_edit)
            .placeholder("env=prod,stage; team=core")
            .label(tr(lang, "impersonation.extra_label"))
            .on_edit(|s: &mut S| &mut s.gui_mut().impersonation_extra_edit)
            .build(k)
            .key("impersonation-extra-input")
            .w_full();

        let allow_mut = gui.impersonation_draft_allow_mutations;
        let allow_mut_row = row()
            .key("impersonation-allow-mutations-toggle")
            .role("checkbox")
            .label(tr(lang, "impersonation.allow_mutations_label"))
            .cursor(rune::Cursor::Pointer)
            .w_full()
            .min_w(0.0)
            .gap(spacing::SM)
            .px(spacing::MD)
            .py(spacing::SM)
            .radius(radius::MD)
            .center_y()
            .fill(if allow_mut {
                theme.k8s.failed.bg
            } else {
                k.c.layer_02
            })
            .border(
                1.0,
                if allow_mut {
                    theme.k8s.failed.border
                } else {
                    k.c.border_weak
                },
            )
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleImpersonationAllowMutations);
            })
            .child(
                el().size(14.0, 14.0)
                    .shrink_by(0.0)
                    .radius(3.0)
                    .center()
                    .fill(if allow_mut {
                        theme.k8s.failed.fg
                    } else {
                        k.c.layer_01
                    })
                    .border(
                        1.0,
                        if allow_mut {
                            theme.k8s.failed.fg
                        } else {
                            k.c.border_strong
                        },
                    )
                    .child(if allow_mut {
                        icon(&ICON_SHELL_CHECK, 10.0)
                            .color(k.c.bg_base)
                            .a11y_hidden()
                    } else {
                        el().size(0.0, 0.0).a11y_hidden()
                    })
                    .a11y_hidden(),
            )
            .child(
                col()
                    .grow(1.0)
                    .min_w(0.0)
                    .gap(2.0)
                    .child(
                        text(tr(lang, "impersonation.allow_mutations_label"))
                            .font(k.ty.small_medium)
                            .color(k.c.text_base)
                            .wrap()
                            .w_full()
                            .min_w(0.0),
                    )
                    .child(
                        text(tr(lang, "impersonation.allow_mutations_warning"))
                            .font(k.ty.small)
                            .color(if allow_mut {
                                theme.k8s.failed.fg
                            } else {
                                k.c.text_muted
                            })
                            .wrap()
                            .w_full()
                            .min_w(0.0),
                    ),
            );

        let labeled_field = |label_txt: &str, input: El| {
            col()
                .w_full()
                .min_w(0.0)
                .gap(3.0)
                .child(
                    text(label_txt)
                        .font(theme.ty_overline)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(input)
        };

        let mut imp_body = col()
            .w_full()
            .min_w(0.0)
            .padding(spacing::XL)
            .gap(spacing::MD)
            .child(
                text(tr(lang, "impersonation.modal_subtitle"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            )
            .child(labeled_field(
                tr(lang, "impersonation.user_label"),
                user_input,
            ))
            .child(labeled_field(
                tr(lang, "impersonation.groups_label"),
                groups_input,
            ))
            .child(labeled_field(
                tr(lang, "impersonation.uid_label"),
                uid_input,
            ))
            .child(labeled_field(
                tr(lang, "impersonation.extra_label"),
                extra_input,
            ))
            .child(allow_mut_row);

        if let Some(err) = &gui.impersonation_error {
            imp_body = imp_body.child(
                text(err.clone())
                    .key("impersonation-error-banner")
                    .font(k.ty.small_medium)
                    .color(theme.k8s.failed.fg)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }

        let imp_footer = row()
            .w_full()
            .gap(spacing::MD)
            .flex_wrap()
            .shrink()
            .min_w(0.0)
            .child(spacer())
            .child(
                Button::new(tr(lang, "action.close"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CloseImpersonationModal);
                    })
                    .build(k),
            )
            .child(
                Button::new(tr(lang, "impersonation.quick_start"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        match s.gui().parse_impersonation_draft() {
                            Ok(spec) => {
                                dispatch(s, tx, GuiAction::SubmitImpersonation { spec });
                            }
                            Err(msg) => {
                                let g = s.gui_mut();
                                g.impersonation_error = Some(msg);
                                g.bump_revision();
                            }
                        }
                    })
                    .build(k),
            );

        ModalFrame::new(
            "impersonation-modal",
            tr(lang, "impersonation.modal_title"),
            tr(lang, "a11y.close_dialog"),
            480.0,
            490.0,
            root_size,
            theme,
            imp_body,
        )
        .header_tint(theme.k8s.terminating.bg)
        .footer(imp_footer)
        .mount(
            layer,
            |s: &mut S| {
                let g = s.gui_mut();
                g.impersonation_modal_open = false;
                g.impersonation_error = None;
                g.maybe_flush_pending_update_modal();
                g.bump_revision();
            },
            move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::CloseImpersonationModal);
            },
        );
    }

    // 4c. P2-3 Export Encrypted `.clustivo-case` Modal (`ModalFrame`)
    if gui.case_export_modal_open {
        let title_input = TextInput::new(&gui.widgets.case_export_title_edit)
            .placeholder(tr(lang, "case_replay.title_placeholder"))
            .label(tr(lang, "case_replay.title_label"))
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.case_export_title_edit)
            .build(k)
            .key("case-export-title-input")
            .w_full();

        let notes_input = TextInput::new(&gui.widgets.case_export_notes_edit)
            .placeholder(tr(lang, "case_replay.notes_label"))
            .label(tr(lang, "case_replay.notes_label"))
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.case_export_notes_edit)
            .build(k)
            .key("case-export-notes-input")
            .w_full();

        let path_input = TextInput::new(&gui.widgets.case_export_path_edit)
            .placeholder("incident.clustivo-case")
            .label(tr(lang, "case_replay.output_path_label"))
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.case_export_path_edit)
            .build(k)
            .key("case-export-path-input")
            .w_full();

        let pass_input = TextInput::new(&gui.widgets.case_export_passphrase_edit)
            .placeholder(tr(lang, "case_replay.passphrase_hint"))
            .label(tr(lang, "case_replay.passphrase_label"))
            .secure()
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.case_export_passphrase_edit)
            .build(k)
            .key("case-export-passphrase-input")
            .w_full();

        let pass_confirm_input = TextInput::new(&gui.widgets.case_export_passphrase_confirm_edit)
            .placeholder(tr(lang, "case_replay.passphrase_hint"))
            .label(tr(lang, "case_replay.passphrase_confirm_label"))
            .secure()
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.case_export_passphrase_confirm_edit)
            .build(k)
            .key("case-export-passphrase-confirm-input")
            .w_full();

        let include_opts: [(&'static str, &'static str, bool, GuiAction); 4] = [
            (
                "case-export-include-rca",
                tr(lang, "case_replay.include_rca"),
                gui.case_export_include_rca,
                GuiAction::ToggleCaseExportIncludeRca,
            ),
            (
                "case-export-include-webhooks",
                tr(lang, "case_replay.include_webhooks"),
                gui.case_export_include_webhooks,
                GuiAction::ToggleCaseExportIncludeWebhooks,
            ),
            (
                "case-export-include-helm-drift",
                tr(lang, "case_replay.include_helm_drift"),
                gui.case_export_include_helm_drift,
                GuiAction::ToggleCaseExportIncludeHelmDrift,
            ),
            (
                "case-export-include-logs",
                tr(lang, "case_replay.include_logs"),
                gui.case_export_include_logs,
                GuiAction::ToggleCaseExportIncludeLogs,
            ),
        ];
        let mut include_grid = row()
            .w_full()
            .min_w(0.0)
            .gap(spacing::SM)
            .flex_wrap()
            .shrink();
        for (key_id, opt_label, checked, action) in include_opts {
            let toggle = row()
                .key(key_id)
                .role("checkbox")
                .label(opt_label)
                .cursor(rune::Cursor::Pointer)
                .px(spacing::SM)
                .py(spacing::XS)
                .gap(spacing::XS)
                .radius(radius::SM)
                .center_y()
                .fill(if checked {
                    theme.k8s.running.bg
                } else {
                    k.c.layer_02
                })
                .border(
                    1.0,
                    if checked {
                        theme.k8s.running.border
                    } else {
                        k.c.border_weak
                    },
                )
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, action.clone());
                })
                .child(
                    el().size(14.0, 14.0)
                        .shrink_by(0.0)
                        .radius(3.0)
                        .center()
                        .fill(if checked {
                            theme.k8s.running.fg
                        } else {
                            k.c.layer_01
                        })
                        .border(
                            1.0,
                            if checked {
                                theme.k8s.running.fg
                            } else {
                                k.c.border_strong
                            },
                        )
                        .child(if checked {
                            icon(&ICON_SHELL_CHECK, 10.0)
                                .color(k.c.bg_base)
                                .a11y_hidden()
                        } else {
                            el().size(0.0, 0.0).a11y_hidden()
                        })
                        .a11y_hidden(),
                )
                .child(
                    text(opt_label)
                        .font(k.ty.small)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                );
            include_grid = include_grid.child(toggle);
        }

        let labeled_field = |label_txt: &str, input: El| {
            col()
                .w_full()
                .min_w(0.0)
                .gap(3.0)
                .child(
                    text(label_txt)
                        .font(theme.ty_overline)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(input)
        };

        let mut export_body = col()
            .w_full()
            .min_w(0.0)
            .padding(spacing::XL)
            .gap(spacing::MD)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(spacing::SM)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(status_pill(
                        tr(lang, "case_replay.secrets_excluded_badge"),
                        theme.k8s.running,
                        theme,
                    ))
                    .child(
                        text(tr(lang, "case_replay.encrypted_age_note"))
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .wrap()
                            .grow(1.0)
                            .min_w(160.0),
                    ),
            )
            .child(labeled_field(
                tr(lang, "case_replay.title_label"),
                title_input,
            ))
            .child(labeled_field(
                tr(lang, "case_replay.notes_label"),
                notes_input,
            ))
            .child(labeled_field(
                tr(lang, "case_replay.output_path_label"),
                path_input,
            ))
            .child(labeled_field(
                tr(lang, "case_replay.passphrase_label"),
                pass_input,
            ))
            .child(labeled_field(
                tr(lang, "case_replay.passphrase_confirm_label"),
                pass_confirm_input,
            ))
            .child(include_grid);

        if let Some(err) = &gui.case_modal_error {
            export_body = export_body.child(
                text(err.clone())
                    .key("case-export-error-banner")
                    .font(k.ty.small_medium)
                    .color(theme.k8s.failed.fg)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }

        let export_footer = row()
            .w_full()
            .gap(spacing::MD)
            .flex_wrap()
            .shrink()
            .min_w(0.0)
            .child(spacer())
            .child(
                Button::new(tr(lang, "case_replay.cancel_btn"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CloseCaseExportModal);
                    })
                    .build(k),
            )
            .child(
                Button::new(tr(lang, "case_replay.export_submit"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .disabled(gui.case_loading)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        let (title, notes, output_path, passphrase, passphrase_confirm) = {
                            let g = s.gui_mut();
                            let title = g.widgets.case_export_title_edit.text.clone();
                            let notes = g.widgets.case_export_notes_edit.text.clone();
                            let output_path = g.widgets.case_export_path_edit.text.clone();
                            let passphrase =
                                std::mem::take(&mut g.widgets.case_export_passphrase_edit.text);
                            let passphrase_confirm = std::mem::take(
                                &mut g.widgets.case_export_passphrase_confirm_edit.text,
                            );
                            g.zeroize_case_passphrases();
                            (title, notes, output_path, passphrase, passphrase_confirm)
                        };
                        dispatch(
                            s,
                            tx,
                            GuiAction::SubmitExportIncidentCase {
                                title,
                                notes,
                                output_path,
                                passphrase,
                                passphrase_confirm,
                            },
                        );
                    })
                    .build(k)
                    .key("case-export-submit-btn"),
            );

        ModalFrame::new(
            "case-export-modal",
            tr(lang, "case_replay.export_modal_title"),
            tr(lang, "a11y.close_dialog"),
            520.0,
            580.0,
            root_size,
            theme,
            export_body,
        )
        .header_tint(theme.k8s.pending.bg)
        .footer(export_footer)
        .mount(
            layer,
            |s: &mut S| {
                let g = s.gui_mut();
                g.case_export_modal_open = false;
                g.case_modal_error = None;
                g.case_loading = false;
                g.zeroize_case_passphrases();
                g.maybe_flush_pending_update_modal();
                g.bump_revision();
            },
            move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::CloseCaseExportModal);
            },
        );
    }

    // 4d. P2-3 Open Encrypted `.clustivo-case` Modal (`ModalFrame`)
    if gui.case_open_modal_open {
        let open_path_input = TextInput::new(&gui.widgets.case_open_path_edit)
            .placeholder("incident.clustivo-case")
            .label(tr(lang, "case_replay.file_path_label"))
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.case_open_path_edit)
            .build(k)
            .key("case-open-path-input")
            .w_full();

        let open_pass_input = TextInput::new(&gui.widgets.case_open_passphrase_edit)
            .placeholder(tr(lang, "case_replay.passphrase_hint"))
            .label(tr(lang, "case_replay.passphrase_label"))
            .secure()
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.case_open_passphrase_edit)
            .build(k)
            .key("case-open-passphrase-input")
            .w_full();

        let labeled_field = |label_txt: &str, input: El| {
            col()
                .w_full()
                .min_w(0.0)
                .gap(3.0)
                .child(
                    text(label_txt)
                        .font(theme.ty_overline)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(input)
        };

        let mut open_body = col()
            .w_full()
            .min_w(0.0)
            .padding(spacing::XL)
            .gap(spacing::MD)
            .child(
                text(tr(lang, "case_replay.encrypted_age_note"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            )
            .child(labeled_field(
                tr(lang, "case_replay.file_path_label"),
                open_path_input,
            ))
            .child(labeled_field(
                tr(lang, "case_replay.passphrase_label"),
                open_pass_input,
            ));

        if let Some(err) = &gui.case_modal_error {
            open_body = open_body.child(
                text(err.clone())
                    .key("case-open-error-banner")
                    .font(k.ty.small_medium)
                    .color(theme.k8s.failed.fg)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }

        let open_footer = row()
            .w_full()
            .gap(spacing::MD)
            .flex_wrap()
            .shrink()
            .min_w(0.0)
            .child(spacer())
            .child(
                Button::new(tr(lang, "case_replay.cancel_btn"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CloseCaseOpenModal);
                    })
                    .build(k),
            )
            .child(
                Button::new(tr(lang, "case_replay.open_submit"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .disabled(gui.case_loading)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        let (file_path, passphrase) = {
                            let g = s.gui_mut();
                            let file_path = g.widgets.case_open_path_edit.text.clone();
                            let passphrase =
                                std::mem::take(&mut g.widgets.case_open_passphrase_edit.text);
                            g.zeroize_case_passphrases();
                            (file_path, passphrase)
                        };
                        dispatch(
                            s,
                            tx,
                            GuiAction::SubmitOpenIncidentCase {
                                file_path,
                                passphrase,
                            },
                        );
                    })
                    .build(k)
                    .key("case-open-submit-btn"),
            );

        ModalFrame::new(
            "case-open-modal",
            tr(lang, "case_replay.open_modal_title"),
            tr(lang, "a11y.close_dialog"),
            480.0,
            340.0,
            root_size,
            theme,
            open_body,
        )
        .header_tint(theme.k8s.read_only.bg)
        .footer(open_footer)
        .mount(
            layer,
            |s: &mut S| {
                let g = s.gui_mut();
                g.case_open_modal_open = false;
                g.case_modal_error = None;
                g.case_loading = false;
                g.zeroize_case_passphrases();
                g.maybe_flush_pending_update_modal();
                g.bump_revision();
            },
            move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::CloseCaseOpenModal);
            },
        );
    }

    // 5. F-20.5 In-Place Pod Vertical Resize Modal (`BUG-13`: container picker, live defaults, diff & preview gate)
    if gui.pod_resize_modal.open {
        let pod_label = gui
            .pod_resize_modal
            .key
            .as_ref()
            .map(|k| k.name.clone())
            .unwrap_or_default();
        let pod_ro = gui.is_read_only(
            gui.pod_resize_modal
                .key
                .as_ref()
                .map(|k| &k.cluster_id)
                .or(gui.active_cluster.as_ref()),
        );
        let preview_ready = gui
            .pod_resize_modal
            .preview
            .as_ref()
            .is_some_and(|p| p.supported);
        let resize_unsupported = gui
            .pod_resize_modal
            .preview
            .as_ref()
            .is_some_and(|p| !p.supported);
        // BUG-13: Require Dry-Run Preview (`preview_ready`) before enabling Apply.
        let apply_disabled = pod_ro || !preview_ready || gui.pod_resize_modal.loading;

        let mut container_row = row()
            .key("pod-resize-container-picker")
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y();
        for (idx, c) in gui.pod_resize_modal.available_containers.iter().enumerate() {
            let selected = idx == gui.pod_resize_modal.selected_container_idx;
            container_row = container_row.child(
                Button::new(c.container_name.clone())
                    .variant(if selected {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SelectPodResizeContainer(idx));
                    })
                    .build(k)
                    .key(format!("pod-resize-container-{idx}")),
            );
        }

        let cpu_req = TextInput::new(&gui.widgets.pod_resize_cpu_req_edit)
            .placeholder("200m")
            .label(tr(lang, "resize.cpu_request"))
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.pod_resize_cpu_req_edit)
            .build(k)
            .w_full();
        let cpu_lim = TextInput::new(&gui.widgets.pod_resize_cpu_lim_edit)
            .placeholder("500m")
            .label(tr(lang, "resize.cpu_limit"))
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.pod_resize_cpu_lim_edit)
            .build(k)
            .w_full();
        let mem_req = TextInput::new(&gui.widgets.pod_resize_mem_req_edit)
            .placeholder("256Mi")
            .label(tr(lang, "resize.mem_request"))
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.pod_resize_mem_req_edit)
            .build(k)
            .w_full();
        let mem_lim = TextInput::new(&gui.widgets.pod_resize_mem_lim_edit)
            .placeholder("512Mi")
            .label(tr(lang, "resize.mem_limit"))
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.pod_resize_mem_lim_edit)
            .build(k)
            .w_full();
        let confirm = TextInput::new(&gui.widgets.pod_resize_confirm_edit)
            .placeholder(format!("`{pod_label}`"))
            .label(tr(lang, "resize.confirm_prod"))
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.pod_resize_confirm_edit)
            .build(k)
            .w_full();

        let preview_summary = match &gui.pod_resize_modal.preview {
            Some(p) if !p.supported => p
                .unsupported_reason
                .clone()
                .unwrap_or_else(|| tr(lang, "resize.unsupported").to_owned()),
            Some(p) => format!(
                "Dry-Run OK • {}: {} • {}: {}",
                tr(lang, "resize.policy_restart"),
                p.will_restart_containers.len(),
                tr(lang, "resize.policy_no_restart"),
                p.no_restart_containers.len()
            ),
            None => format!(
                "{} (required before Apply)",
                tr(lang, "resize.dry_run_preview")
            ),
        };

        let mut resize_col = col()
            .w_full()
            .min_w(0.0)
            .padding(spacing::XL)
            .gap(spacing::MD);
        if !gui.pod_resize_modal.available_containers.is_empty() {
            resize_col = resize_col.child(container_row);
        }
        resize_col = resize_col
            .child(cpu_req)
            .child(cpu_lim)
            .child(mem_req)
            .child(mem_lim)
            .child(
                text(preview_summary)
                    .font(k.ty.small)
                    .color(if resize_unsupported {
                        theme.k8s.failed.fg
                    } else if preview_ready {
                        theme.k8s.running.fg
                    } else {
                        k.c.text_muted
                    })
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );

        if let Some(p) = &gui.pod_resize_modal.preview
            && p.supported
            && (!p.before_yaml.trim().is_empty() || !p.after_yaml.trim().is_empty())
        {
            let mut diff_lines = Vec::new();
            for line in p.before_yaml.lines() {
                diff_lines.push(format!("- {line}"));
            }
            for line in p.after_yaml.lines() {
                diff_lines.push(format!("+ {line}"));
            }
            let diff_body = diff_lines.join("\n");
            resize_col = resize_col.child(
                col()
                    .key("pod-resize-preview-diff")
                    .w_full()
                    .max_h(140.0)
                    .min_w(0.0)
                    .padding(6.0)
                    .radius(6.0)
                    .fill(k.c.bg_deep)
                    .border(1.0, k.c.border_weak)
                    .scroll(ScrollSpec {
                        stick_bottom: false,
                    })
                    .child(CodeView::new(&diff_body).language("diff").build(k))
                    .scroll_bar(k),
            );
        }

        if let Some(st) = &gui.pod_resize_modal.status {
            let phase = st.status_resize.as_deref().unwrap_or("Applied");
            let mut status_text = format!("{}: {phase}", tr(lang, "resize.status_label"));
            if !st.conditions.is_empty() {
                status_text.push_str(" • ");
                status_text.push_str(&st.conditions.join("; "));
            }
            resize_col = resize_col.child(
                text(status_text)
                    .key("pod-resize-status-banner")
                    .font(k.ty.small_medium)
                    .color(theme.k8s.running.fg)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }

        if pod_ro {
            resize_col = resize_col.child(
                text(tr(lang, "safety.read_only_blocked"))
                    .font(k.ty.small)
                    .color(theme.k8s.failed.fg)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }

        let footer = row()
            .w_full()
            .gap(spacing::MD)
            .flex_wrap()
            .shrink()
            .min_w(0.0)
            .child(spacer())
            .child(
                Button::new(tr(lang, "action.close"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ClosePodResizeModal);
                    })
                    .build(k),
            )
            .child(
                Button::new(tr(lang, "resize.dry_run_preview"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::PreviewPodResize);
                    })
                    .build(k),
            )
            .child(
                Button::new(tr(lang, "resize.btn"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .disabled(apply_disabled)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ApplyPodResize);
                    })
                    .build(k)
                    .key("pod-resize-apply-btn"),
            );

        ModalFrame::new(
            "pod-resize-modal",
            format!("{} — {pod_label}", tr(lang, "resize.dialog_title")),
            tr(lang, "a11y.close_dialog"),
            540.0,
            560.0,
            root_size,
            theme,
            resize_col.child(confirm),
        )
        .footer(footer)
        .mount(
            layer,
            |s: &mut S| {
                let g = s.gui_mut();
                g.pod_resize_modal.open = false;
                g.bump_revision();
            },
            move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ClosePodResizeModal);
            },
        );
    }

    // 6. F-23.6 Traffic Intercept Modal
    if gui.traffic_intercept_modal.open {
        let mut tool_row = row().w_full().gap(6.0).flex_wrap().shrink().min_w(0.0);
        for (tool, label) in [
            (TrafficInterceptTool::MirrorD, "MirrorD"),
            (TrafficInterceptTool::Telepresence, "Telepresence"),
            (TrafficInterceptTool::KubectlSniff, "kubectl-sniff"),
        ] {
            let active = gui.traffic_intercept_modal.tool == tool;
            tool_row = tool_row.child(
                Button::new(label)
                    .variant(if active {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetTrafficInterceptTool(tool));
                    })
                    .build(k),
            );
        }

        let mut tool_status_row = row()
            .key("traffic-intercept-tool-status-row")
            .w_full()
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .min_w(0.0)
            .center_y();
        for st in &gui.traffic_intercept_tools {
            let name = match st.tool {
                TrafficInterceptTool::MirrorD => "MirrorD",
                TrafficInterceptTool::Telepresence => "telepresence",
                TrafficInterceptTool::KubectlSniff => "kubectl-sniff",
            };
            let ver = st
                .version
                .as_deref()
                .map(|v| format!(" {v}"))
                .unwrap_or_default();
            let badge_text = if st.available {
                format!("{name}: OK{ver}")
            } else {
                format!("{name}: missing")
            };
            tool_status_row = tool_status_row.child(status_pill(
                &badge_text,
                if st.available {
                    theme.k8s.running
                } else {
                    theme.k8s.neutral
                },
                theme,
            ));
        }

        let mut mode_row = row().w_full().gap(6.0).flex_wrap().shrink().min_w(0.0);
        for (mode, label) in [
            (
                TrafficInterceptMode::Mirror,
                tr(lang, "intercept.mode_mirror"),
            ),
            (
                TrafficInterceptMode::Steal,
                tr(lang, "intercept.mode_steal"),
            ),
            (TrafficInterceptMode::Sniff, "Sniff"),
        ] {
            let active = gui.traffic_intercept_modal.mode == mode;
            mode_row = mode_row.child(
                Button::new(label)
                    .variant(if active {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetTrafficInterceptMode(mode));
                    })
                    .build(k),
            );
        }

        let ports_row = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .child(
                TextInput::new(&gui.widgets.intercept_local_port_edit)
                    .placeholder("8080")
                    .label(tr(lang, "intercept.local_port"))
                    .on_edit(|s: &mut S| &mut s.gui_mut().widgets.intercept_local_port_edit)
                    .build(k)
                    .key("intercept-local-port-input")
                    .grow(1.0)
                    .min_w(120.0),
            )
            .child(
                TextInput::new(&gui.widgets.intercept_remote_port_edit)
                    .placeholder("8080")
                    .label(tr(lang, "intercept.remote_port"))
                    .on_edit(|s: &mut S| &mut s.gui_mut().widgets.intercept_remote_port_edit)
                    .build(k)
                    .key("intercept-remote-port-input")
                    .grow(1.0)
                    .min_w(120.0),
            );

        let local_cmd_in = TextInput::new(&gui.widgets.intercept_local_command_edit)
            .placeholder("cargo run --bin api  (required for MirrorD)")
            .label("Local Command")
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.intercept_local_command_edit)
            .build(k)
            .key("intercept-local-command-input")
            .w_full();
        let container_in = TextInput::new(&gui.widgets.intercept_container_edit)
            .placeholder("Container (optional)")
            .label("Target Container")
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.intercept_container_edit)
            .build(k)
            .key("intercept-container-input")
            .w_full();
        let queue_split_in = TextInput::new(&gui.widgets.intercept_queue_split_edit)
            .placeholder("Queue Split (queue_id=header:val, comma-separated)")
            .label(tr(lang, "intercept.queue_split"))
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.intercept_queue_split_edit)
            .build(k)
            .key("intercept-queue-split-input")
            .w_full();
        let header_in = TextInput::new(&gui.widgets.intercept_header_edit)
            .placeholder("X-Dev-User: alice")
            .label(tr(lang, "intercept.header_filter"))
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.intercept_header_edit)
            .build(k)
            .key("intercept-header-input")
            .w_full();
        let path_in = TextInput::new(&gui.widgets.intercept_path_edit)
            .placeholder("/api/v1/orders")
            .label(tr(lang, "intercept.path_filter"))
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.intercept_path_edit)
            .build(k)
            .key("intercept-path-input")
            .w_full();
        let bpf_in = TextInput::new(&gui.widgets.intercept_bpf_edit)
            .placeholder("tcp port 8080")
            .label(tr(lang, "intercept.bpf_filter"))
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.intercept_bpf_edit)
            .build(k)
            .key("intercept-bpf-input")
            .w_full();
        let confirm_in = TextInput::new(&gui.widgets.intercept_confirm_edit)
            .placeholder("target-workload")
            .label(tr(lang, "intercept.prod_confirm"))
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.intercept_confirm_edit)
            .build(k)
            .w_full();

        let mut modal_body = col()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .child(
                text(tr(lang, "intercept.tool"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            )
            .child(tool_row);
        if !gui.traffic_intercept_tools.is_empty() {
            modal_body = modal_body.child(tool_status_row);
        }
        modal_body = modal_body.child(mode_row);

        if gui.traffic_intercept_modal.mode == TrafficInterceptMode::Steal {
            modal_body = modal_body.child(
                col()
                    .key("traffic-intercept-steal-warning")
                    .w_full()
                    .min_w(0.0)
                    .padding(8.0)
                    .radius(6.0)
                    .fill(theme.k8s.failed.bg)
                    .border(1.0, theme.k8s.failed.border)
                    .child(
                        text(tr(lang, "intercept.steal_warning"))
                            .font(k.ty.small_medium)
                            .color(theme.k8s.failed.fg)
                            .wrap()
                            .w_full()
                            .min_w(0.0),
                    ),
            );
        }

        if let Some(err) = &gui.traffic_intercept_modal.validation_error {
            modal_body = modal_body.child(
                col()
                    .key("traffic-intercept-validation-error")
                    .w_full()
                    .min_w(0.0)
                    .padding(8.0)
                    .radius(6.0)
                    .fill(theme.k8s.failed.bg)
                    .border(1.0, theme.k8s.failed.border)
                    .child(
                        text(err.clone())
                            .font(k.ty.small_medium)
                            .color(theme.k8s.failed.fg)
                            .wrap()
                            .w_full()
                            .min_w(0.0),
                    ),
            );
        }

        modal_body = modal_body
            .child(local_cmd_in)
            .child(container_in)
            .child(ports_row)
            .child(header_in)
            .child(path_in)
            .child(queue_split_in)
            .child(bpf_in)
            .child(confirm_in);

        if let Some(prev) = &gui.traffic_intercept_modal.preview {
            let mut prev_card = col()
                .key("traffic-intercept-preview-card")
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .gap(4.0)
                .radius(6.0)
                .fill(k.c.bg_deep)
                .border(1.0, k.c.border_weak)
                .child(
                    text(prev.argv.join(" "))
                        .font(theme.ty_mono_code)
                        .color(k.c.text_base)
                        .selectable(true)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                );
            for w in &prev.warnings {
                prev_card = prev_card.child(
                    text(w.clone())
                        .font(k.ty.small)
                        .color(theme.k8s.pending.fg)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                );
            }
            if let Some(cfg_json) = &prev.generated_config_json {
                prev_card = prev_card.child(
                    text(cfg_json.clone())
                        .font(theme.ty_mono_code)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                );
            }
            modal_body = modal_body.child(prev_card);
        }

        let footer = row()
            .w_full()
            .gap(spacing::MD)
            .flex_wrap()
            .shrink()
            .min_w(0.0)
            .child(spacer())
            .child(
                Button::new(tr(lang, "action.close"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CloseTrafficInterceptModal);
                    })
                    .build(k),
            )
            .child(
                Button::new(tr(lang, "intercept.preview_btn"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::PreviewTrafficIntercept);
                    })
                    .build(k),
            )
            .child(
                Button::new(tr(lang, "intercept.launch_btn"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::LaunchTrafficIntercept);
                    })
                    .build(k),
            );

        ModalFrame::new(
            "traffic-intercept-modal",
            tr(lang, "intercept.dialog_title"),
            tr(lang, "a11y.close_dialog"),
            540.0,
            520.0,
            root_size,
            theme,
            col()
                .w_full()
                .min_w(0.0)
                .padding(spacing::XL)
                .child(modal_body),
        )
        .footer(footer)
        .mount(
            layer,
            |s: &mut S| {
                let g = s.gui_mut();
                g.traffic_intercept_modal.open = false;
                g.traffic_intercept_modal.validation_error = None;
                g.bump_revision();
            },
            move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::CloseTrafficInterceptModal);
            },
        );
    }

    // 7. Wave 1B Pop-Out Pod Logs Modal (`logs-modal`, zero stream reconnects, explicit `.h(...)` + `.modal(true, ...)` AFTER `k.elevate(...)`)
    if gui.logs.presentation == LogsPresentationMode::Modal {
        let modal_w = (root_size[0] - 64.0).clamp(640.0, 1240.0);
        let modal_h = (root_size[1] - 64.0).clamp(440.0, 820.0);
        let dialog = k
            .elevate(
                col()
                    .key("logs-modal")
                    .role("dialog")
                    .label(tr(lang, "nav.logs"))
                    .w(modal_w)
                    .h(modal_h)
                    .min_w(0.0)
                    .min_h(0.0)
                    .radius(10.0)
                    .fill(k.c.bg_base)
                    .border(1.0, k.c.border_strong)
                    .clip_soft(0.0)
                    .child(crate::views::logs::render_with_mode(
                        ctx,
                        LogsRenderMode::Modal,
                    )),
                &k.elevation.overlay,
            )
            .modal(true, |s: &mut S| {
                let g = s.gui_mut();
                g.logs.presentation = LogsPresentationMode::Docked;
                g.bottom_dock_open = true;
                g.bottom_dock_tab = BottomDockTab::Logs;
                g.bump_revision();
            })
            .modal_click_outside(true);

        layer.push(
            el().key("logs-modal-backdrop")
                .absolute(0.0, 0.0)
                .w_full()
                .h_full()
                .fill(k.c.scrim)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetLogsPresentation(LogsPresentationMode::Docked),
                    );
                })
                .a11y_hidden(),
        );
        layer.push(
            col()
                .absolute(0.0, 0.0)
                .w_full()
                .h_full()
                .center()
                .padding(24.0)
                .child(dialog),
        );
    }

    // 8. Wave 1B Inspector Wide Modal (`inspector-wide-modal`, explicit `.h(...)` + `.modal(true, ...)` AFTER `k.elevate(...)`)
    if gui.inspector.open && gui.inspector.presentation == InspectorPresentationMode::WideModal {
        let modal_w = (root_size[0] - 64.0).clamp(680.0, 1180.0);
        let modal_h = (root_size[1] - 64.0).clamp(460.0, 820.0);
        let wide_header = row()
            .key("inspector-wide-modal-bar")
            .w_full()
            .min_w(0.0)
            .px(12.0)
            .py(6.0)
            .gap(8.0)
            .center_y()
            .fill(k.c.bg_deep)
            .child(
                text(
                    gui.inspector
                        .key
                        .as_ref()
                        .map(|k_ref| format!("{} / {}", k_ref.kind.kind, k_ref.name))
                        .unwrap_or_else(|| tr(lang, "inspector.new_manifest_draft").to_owned()),
                )
                .font(theme.ty_section)
                .color(k.c.text_base)
                .truncate()
                .grow(1.0)
                .shrink()
                .min_w(0.0),
            )
            .child(
                Button::new(tr(lang, "inspector.dock_side"))
                    .label_with(move |font, ink| {
                        row()
                            .gap(5.0)
                            .center_y()
                            .child(
                                icon(&sidebar_icons::ICON_COLLAPSE_MODAL, 12.0)
                                    .color(ink)
                                    .shrink_by(0.0)
                                    .a11y_hidden(),
                            )
                            .child(text(tr(lang, "inspector.dock_side")).font(font).color(ink))
                    })
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::SetInspectorPresentation(
                                InspectorPresentationMode::SideDrawer,
                            ),
                        );
                    })
                    .build(k)
                    .key("inspector-wide-dock-side-btn")
                    .label(tr(lang, "inspector.dock_side")),
            )
            .child(
                Button::new("×")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CloseInspector);
                    })
                    .build(k)
                    .key("inspector-wide-close-btn")
                    .label(tr(lang, "a11y.close_inspector")),
            );

        let dialog = k
            .elevate(
                col()
                    .key("inspector-wide-modal")
                    .role("dialog")
                    .label(tr(lang, "inspector.expand_modal"))
                    .w(modal_w)
                    .h(modal_h)
                    .min_w(0.0)
                    .min_h(0.0)
                    .radius(10.0)
                    .fill(k.c.bg_deep)
                    .border(1.0, k.c.border_strong)
                    .clip_soft(0.0)
                    .child(wide_header)
                    .child(h_divider(k.c.border_weak))
                    .child(
                        col()
                            .w_full()
                            .grow(1.0)
                            .min_w(0.0)
                            .min_h(0.0)
                            .child(crate::views::inspector::render(ctx)),
                    ),
                &k.elevation.overlay,
            )
            .modal(true, |s: &mut S| {
                let g = s.gui_mut();
                g.inspector.presentation = InspectorPresentationMode::SideDrawer;
                g.widgets.inspector_pane.set_open(g.inspector.open);
                g.bump_revision();
            })
            .modal_click_outside(true);

        layer.push(
            el().key("inspector-wide-modal-backdrop")
                .absolute(0.0, 0.0)
                .w_full()
                .h_full()
                .fill(k.c.scrim)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetInspectorPresentation(InspectorPresentationMode::SideDrawer),
                    );
                })
                .a11y_hidden(),
        );
        layer.push(
            col()
                .absolute(0.0, 0.0)
                .w_full()
                .h_full()
                .center()
                .padding(24.0)
                .child(dialog),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_kind(
        group: &str,
        kind: &str,
        plural: &str,
        category: ResourceCategory,
    ) -> ResourceKindRef {
        ResourceKindRef {
            group: group.to_owned(),
            version: "v1".to_owned(),
            kind: kind.to_owned(),
            plural: plural.to_owned(),
            namespaced: kind != "GatewayClass",
            short_names: Vec::new(),
            category,
        }
    }

    #[test]
    fn gateway_api_group_and_icons_are_distinct() {
        assert!(is_gateway_api_group("gateway.networking.k8s.io"));
        assert!(is_gateway_api_group("gateway.networking.x-k8s.io"));
        assert!(!is_gateway_api_group("networking.k8s.io"));
        assert!(!is_gateway_api_group("inference.networking.x-k8s.io"));
        assert!(!is_gateway_api_group(""));

        let gw = mk_kind(
            "gateway.networking.k8s.io",
            "Gateway",
            "gateways",
            ResourceCategory::Networking,
        );
        let hr = mk_kind(
            "gateway.networking.k8s.io",
            "HTTPRoute",
            "httproutes",
            ResourceCategory::Networking,
        );
        let ing = mk_kind(
            "networking.k8s.io",
            "Ingress",
            "ingresses",
            ResourceCategory::Networking,
        );
        assert_eq!(
            icon_for_kind(&gw).name,
            sidebar_icons::ICON_GATEWAY_API.name
        );
        assert_eq!(
            icon_for_kind(&hr).name,
            sidebar_icons::ICON_GATEWAY_API.name
        );
        assert_eq!(icon_for_kind(&ing).name, sidebar_icons::ICON_INGRESS.name);
        assert_eq!(
            icon_for_view(ActiveView::ArgoCd).name,
            sidebar_icons::ICON_ARGOCD.name
        );
        assert_eq!(
            icon_for_view(ActiveView::FluxCd).name,
            sidebar_icons::ICON_FLUXCD.name
        );
        assert_ne!(
            icon_for_view(ActiveView::ArgoCd).name,
            icon_for_view(ActiveView::FluxCd).name
        );
        assert_eq!(
            icon_for_view(ActiveView::ExternalSecrets).name,
            sidebar_icons::ICON_EXTERNAL_SECRETS.name
        );
        assert_ne!(
            icon_for_view(ActiveView::ArgoCd).name,
            icon_for_view(ActiveView::Helm).name
        );
        assert_eq!(
            SidebarSectionId::from_slug("eco_addons"),
            Some(SidebarSectionId::EcosystemAddons)
        );
        assert_eq!(
            SidebarSectionId::EcosystemAddons.key(),
            "sidebar-section-addons"
        );
        assert!(SidebarSectionId::EcosystemAddons.default_expanded(SidebarPersona::Operator));
        assert!(SidebarSectionId::EcosystemAddons.default_expanded(SidebarPersona::Developer));
        // Official CNCF / Kubernetes logos must carry explicit hex colors so Rune classifies them as IconKind::Color.
        for logo in [
            &sidebar_icons::ICON_CLUSTIVO_BRAND_DARK,
            &sidebar_icons::ICON_CLUSTIVO_BRAND_LIGHT,
            &sidebar_icons::ICON_ARGOCD,
            &sidebar_icons::ICON_FLUXCD,
            &sidebar_icons::ICON_EXTERNAL_SECRETS,
            &sidebar_icons::ICON_CNPG,
            &sidebar_icons::ICON_OPEN_EVEREST,
            &sidebar_icons::ICON_GATEWAY_API,
        ] {
            assert!(
                logo.body.contains("fill=\"#") || logo.body.contains("stroke=\"#"),
                "expected color SVG attributes in {}",
                logo.name
            );
            assert!(
                !logo.body.contains("xlink:href"),
                "unexpected xlink:href in {}",
                logo.name
            );
        }
        assert_eq!(
            SidebarSectionId::from_slug("k8s_gateway_api"),
            Some(SidebarSectionId::K8sGatewayApi)
        );
        assert!(gateway_api_sort_rank("GatewayClass") < gateway_api_sort_rank("Gateway"));
        assert!(gateway_api_sort_rank("Gateway") < gateway_api_sort_rank("HTTPRoute"));
    }

    #[test]
    fn fold_search_text_handles_vietnamese_diacritics_and_case() {
        assert_eq!(fold_search_text("Tổng Quan Cụm"), "tong quan cum");
        assert_eq!(fold_search_text("TỔNG QUAN"), "tong quan");
        assert_eq!(fold_search_text("Điều Chỉnh"), "dieu chinh");
        assert_eq!(fold_search_text("ĐỊA CHỈ"), "dia chi");
        assert_eq!(
            fold_search_text("Bảo Mật & Kiểm Toán"),
            "bao mat & kiem toan"
        );
        // NFD decomposed form (e.g. `o` + combining circumflex + combining hook above)
        assert_eq!(fold_search_text("To\u{0302}\u{0309}ng"), "tong");
        assert!(fold_search_text("Tổng Quan Cụm").contains(&fold_search_text("tổng")));
        assert!(fold_search_text("Tổng Quan Cụm").contains(&fold_search_text("TONG")));
    }

    #[test]
    fn sidebar_cluster_category_deduplicates_events_k8s_io_when_core_event_present() {
        let core_ev = ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "Event".to_owned(),
            plural: "events".to_owned(),
            namespaced: true,
            short_names: vec!["ev".to_owned()],
            category: ResourceCategory::Cluster,
        };
        let api_ev = ResourceKindRef {
            group: "events.k8s.io".to_owned(),
            version: "v1".to_owned(),
            kind: "Event".to_owned(),
            plural: "events".to_owned(),
            namespaced: true,
            short_names: vec!["ev".to_owned()],
            category: ResourceCategory::Cluster,
        };
        let kinds = [core_ev.clone(), api_ev.clone()];
        let has_core_event = kinds
            .iter()
            .any(|rk| rk.group.is_empty() && rk.kind == "Event");
        let deduped: Vec<_> = kinds
            .iter()
            .filter(|rk| {
                !(rk.category == ResourceCategory::Cluster
                    && has_core_event
                    && rk.group == "events.k8s.io"
                    && rk.kind == "Event")
            })
            .collect();
        assert_eq!(deduped.len(), 1);
        assert_eq!(deduped[0].group, "");
    }

    #[test]
    fn icon_rail_nav_specs_cover_compliance_images_addons_and_global_scope() {
        let all_domain_views: Vec<ActiveView> = SIDEBAR_DOMAIN_META
            .iter()
            .flat_map(|&(_, group, _, _)| {
                NavRegistry::views_in_group(
                    group,
                    SidebarPersona::Operator,
                    clustivo_types::DetectedEcosystemModules::default(),
                )
                .into_iter()
                .map(|item| item.view)
            })
            .collect();
        assert!(all_domain_views.contains(&ActiveView::Compliance));
        assert!(all_domain_views.contains(&ActiveView::Images));
        assert!(
            NavRegistry::global_views(GlobalNavSection::Fleet, SidebarPersona::Operator)
                .iter()
                .any(|item| item.view == ActiveView::Catalog)
        );
        assert!(
            NavRegistry::global_views(GlobalNavSection::Tools, SidebarPersona::Operator)
                .iter()
                .any(|item| item.view == ActiveView::Settings)
        );

        let all_modules = clustivo_types::DetectedEcosystemModules {
            argo_cd: true,
            argo_rollouts: true,
            flux_cd: true,
            external_secrets: true,
            cnpg: true,
            open_everest: true,
            crossplane: true,
            dra_or_gpu: true,
            ..Default::default()
        };
        let addons = detected_addon_views(all_modules);
        for expected in [
            ActiveView::ArgoCd,
            ActiveView::FluxCd,
            ActiveView::ExternalSecrets,
            ActiveView::Cnpg,
            ActiveView::OpenEverest,
            ActiveView::Crossplane,
            ActiveView::DeviceResources,
        ] {
            assert!(
                addons.contains(&expected),
                "missing addon view {expected:?}"
            );
        }
        assert!(
            detected_addon_views(clustivo_types::DetectedEcosystemModules::default()).is_empty()
        );
    }
}

//! Auto-detected Argo CD (+ Argo Rollouts & read-only Settings) view.
//!
//! Displays Sync/Health KPIs, Applications, Application Sets, Projects, Rollouts (canary step
//! pipeline & blue-green cards + Analysis/Experiments), and strictly redacted read-only Settings
//! sourced from Kubernetes ConfigMaps and Secrets. All mutations flow through
//! `GuiAction::RequestMutation(ConfirmActionKind::...)` so `SafetyGuard` is never bypassed.

use clustivo_i18n::{tr, tr_fmt};
use clustivo_types::{
    ArgoAnalysisSummary, ArgoAppSetRow, ArgoCdDashboardReport, ArgoExperimentSummary,
    ArgoProjectRow, ArgoRolloutAction, ArgoRolloutStep, ArgoRolloutStrategy, ArgoRolloutSummary,
    ArgoSyncOptions, GitOpsAppSummary, GitOpsTool, HealthLevel, ObjectKey, ResourceCategory,
    ResourceKindRef, ResourceUid,
};
use rune::{
    Color, El, Icon, LineCap, Path, ScrollSpec, Shape, Tx, canvas_with, col, el, icon, row, spacer,
    text,
};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, StateColors, TextInput};

use crate::components::status::{StatusGlyph, classify_status_glyph, status_pill};
use crate::components::workbench::{empty_state_with_action, workbench_header};
use crate::host::GuiHost;
use crate::sidebar_icons::{ICON_ARGOCD, ICON_STAR};
use crate::state::{
    ActiveView, ArgoCdSubTab, ConfirmActionKind, FluxStatusFilter, GuiAction, InspectorTab,
};
use crate::theme::{ClustivoTheme, radius, spacing};
use crate::views::flux_dag::flux_item_matches_search_and_status;
use crate::views::{ViewRenderCtx, card_shell, chip_pill, h_divider, kv_row};

static ICON_STAR_FILLED: Icon = Icon {
    name: "clustivo-argocd-star-filled",
    view: 16.0,
    body: r#"<path d="M8 2.2L9.8 5.9L13.8 6.5L10.9 9.3L11.6 13.3L8 11.4L4.4 13.3L5.1 9.3L2.2 6.5L6.2 5.9L8 2.2Z" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="currentColor"/>"#,
};

fn sanitize_key(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "item".to_owned()
    } else {
        cleaned
    }
}

fn argo_app_object_key<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    app: &GitOpsAppSummary,
) -> ObjectKey {
    if let Some(cs) = ctx.gui.clusters.get(&app.cluster_id)
        && let Some(recs) = cs.resources_by_kind.get("argoproj.io/v1alpha1/Application")
        && let Some(rec) = recs.iter().find(|r| {
            r.key.name == app.name && r.key.namespace.as_deref() == Some(app.namespace.as_str())
        })
    {
        return rec.key.clone();
    }
    ObjectKey {
        cluster_id: app.cluster_id.clone(),
        kind: ResourceKindRef {
            group: "argoproj.io".to_owned(),
            version: "v1alpha1".to_owned(),
            kind: "Application".to_owned(),
            plural: "applications".to_owned(),
            namespaced: true,
            short_names: Vec::new(),
            category: ResourceCategory::Custom,
        },
        namespace: Some(app.namespace.clone()),
        name: app.name.clone(),
        uid: ResourceUid::from(""),
    }
}

fn sync_colors(status: &str, theme: &ClustivoTheme) -> StateColors {
    match status.to_ascii_lowercase().as_str() {
        "synced" => theme.k8s.running,
        "outofsync" | "out_of_sync" | "out of sync" => theme.k8s.pending,
        "error" | "failed" => theme.k8s.failed,
        _ => theme.k8s.neutral,
    }
}

fn health_colors(status: &str, theme: &ClustivoTheme) -> StateColors {
    match status.to_ascii_lowercase().as_str() {
        "healthy" | "succeeded" | "successful" | "completed" => theme.k8s.running,
        "progressing" | "suspended" | "paused" | "pending" | "running" => theme.k8s.pending,
        "degraded" | "missing" | "failed" | "error" | "aborted" | "inconclusive" => {
            theme.k8s.failed
        }
        _ => theme.k8s.neutral,
    }
}

fn sync_glyph(status: &str) -> StatusGlyph {
    match status.to_ascii_lowercase().as_str() {
        "synced" => StatusGlyph::CircleFilled,
        "outofsync" | "out_of_sync" | "out of sync" => StatusGlyph::Triangle,
        "error" | "failed" => StatusGlyph::Diamond,
        _ => StatusGlyph::CircleDashed,
    }
}

fn health_glyph(status: &str) -> StatusGlyph {
    match status.to_ascii_lowercase().as_str() {
        "healthy" | "succeeded" | "successful" | "completed" => StatusGlyph::CircleFilled,
        "progressing" | "suspended" | "paused" | "pending" | "running" => StatusGlyph::Triangle,
        "degraded" | "missing" | "failed" | "error" | "aborted" | "inconclusive" => {
            StatusGlyph::Diamond
        }
        _ => StatusGlyph::CircleDashed,
    }
}

fn level_glyph(level: HealthLevel) -> StatusGlyph {
    match level {
        HealthLevel::Healthy => StatusGlyph::CircleFilled,
        HealthLevel::Warning | HealthLevel::Pending => StatusGlyph::Triangle,
        HealthLevel::Error => StatusGlyph::Diamond,
        HealthLevel::Unknown => StatusGlyph::CircleDashed,
    }
}

fn level_colors(level: HealthLevel, theme: &ClustivoTheme) -> StateColors {
    match level {
        HealthLevel::Healthy => theme.k8s.running,
        HealthLevel::Warning | HealthLevel::Pending => theme.k8s.pending,
        HealthLevel::Error => theme.k8s.failed,
        HealthLevel::Unknown => theme.k8s.neutral,
    }
}

fn is_attention_app(app: &GitOpsAppSummary) -> bool {
    let sync = app.sync_status.to_ascii_lowercase();
    let health = app.health_status.to_ascii_lowercase();
    sync != "synced" || !matches!(health.as_str(), "healthy")
}

fn app_priority_rank(app: &GitOpsAppSummary) -> u8 {
    let health = app.health_status.to_ascii_lowercase();
    let sync = app.sync_status.to_ascii_lowercase();
    if matches!(health.as_str(), "degraded" | "missing" | "failed" | "error") {
        0
    } else if sync != "synced" {
        1
    } else if matches!(health.as_str(), "progressing" | "suspended") {
        2
    } else {
        3
    }
}

fn arc_path_range(cx: f32, cy: f32, r: f32, start_frac: f32, end_frac: f32) -> Path {
    let steps = 40_usize.max(((end_frac - start_frac).abs() * 64.0).ceil() as usize);
    let a0 = start_frac * std::f32::consts::TAU - std::f32::consts::FRAC_PI_2;
    let a1 = end_frac * std::f32::consts::TAU - std::f32::consts::FRAC_PI_2;
    let mut path = Path::new();
    for i in 0..=steps {
        let t = i as f32 / steps as f32;
        let a = a0 + (a1 - a0) * t;
        let x = cx + r * a.cos();
        let y = cy + r * a.sin();
        if i == 0 {
            path = path.move_to([x, y]);
        } else {
            path = path.line_to([x, y]);
        }
    }
    path
}

/// Renders a compact GPU-accelerated multi-segment donut gauge (`argocd.rs` Dashboard).
fn multi_donut_gauge(
    key: &str,
    segments: Vec<(usize, Color)>,
    center_value: String,
    center_label: &str,
    center_color: Color,
    track_color: Color,
    theme: &ClustivoTheme,
) -> El {
    let total: usize = segments.iter().map(|(c, _)| *c).sum();
    let label_str = center_label.to_owned();
    let sub_color = theme.kit.c.text_muted;
    let size = 76.0_f32;
    let canvas = canvas_with(move |[w, h], _scale| {
        let mut shape = Shape::new();
        let cx = w * 0.5;
        let cy = h * 0.5;
        let r = 31.0_f32.min(w.min(h) * 0.42);
        let sw = 7.0_f32;
        let track_path = arc_path_range(cx, cy, r, 0.0, 1.0);
        shape = shape.stroke_path(&track_path, sw, LineCap::Butt, track_color.alpha(0.22));
        if total > 0 {
            let mut start_frac = 0.0_f32;
            for (count, col) in &segments {
                if *count == 0 {
                    continue;
                }
                let f = *count as f32 / total as f32;
                let end_frac = (start_frac + f).min(1.0);
                let p = arc_path_range(cx, cy, r, start_frac, end_frac);
                shape = shape.stroke_path(&p, sw, LineCap::Butt, *col);
                start_frac = end_frac;
            }
        }
        shape
    })
    .size(size, size)
    .a11y_hidden();

    el().key(key.to_owned())
        .role("progressbar")
        .label(label_str.clone())
        .size(size, size)
        .shrink_by(0.0)
        .child(canvas.absolute(0.0, 0.0))
        .child(
            col()
                .size(size, size)
                .absolute(0.0, 0.0)
                .center()
                .child(
                    text(center_value)
                        .font(theme.ty_mono_num)
                        .color(center_color),
                )
                .child(text(label_str).font(theme.ty_overline).color(sub_color)),
        )
}

/// Renders an 8px horizontal stacked proportion bar (`argocd.rs` Dashboard).
fn stacked_status_bar(key: &str, segments: Vec<(usize, Color)>, track_color: Color) -> El {
    let total: usize = segments.iter().map(|(c, _)| *c).sum();
    let mut bar = row()
        .key(key.to_owned())
        .w_full()
        .min_w(0.0)
        .h(8.0)
        .gap(1.0)
        .radius(4.0)
        .fill(track_color);
    if total > 0 {
        for (count, col) in segments {
            if count > 0 {
                bar = bar.child(el().h(8.0).grow(count as f32).radius(2.0).fill(col));
            }
        }
    }
    bar
}

fn kpi_card(
    key: &str,
    title: &str,
    value: usize,
    colors: StateColors,
    theme: &ClustivoTheme,
) -> El {
    let k = &theme.kit;
    col()
        .key(key.to_owned())
        .shrink()
        .grow(1.0)
        .min_w(112.0)
        .padding(10.0)
        .gap(4.0)
        .radius(6.0)
        .fill(k.c.layer_02)
        .border(1.0, colors.border)
        .child(
            text(title)
                .font(k.ty.small)
                .color(k.c.text_muted)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(
            text(value.to_string())
                .font(theme.ty_page_title)
                .color(colors.fg)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
}

fn render_not_installed<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let open_overview = Button::new(tr(lang, "module.open_overview"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Pulse));
        })
        .build(k)
        .key("argo-open-overview-btn");

    col()
        .key("view-argocd")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(spacing::XL)
        .gap(spacing::LG)
        .child(workbench_header(
            "Argo CD",
            "GitOps",
            Some(&ICON_ARGOCD),
            None,
            theme,
        ))
        .child(
            card_shell(theme)
                .key("argo-not-installed-card")
                .gap(10.0)
                .child(
                    text(tr(lang, "argo.not_installed_title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                )
                .child(
                    text(tr(lang, "argo.not_installed_body"))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                )
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .flex_wrap()
                        .shrink()
                        .gap(8.0)
                        .child(open_overview),
                ),
        )
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let report_opt = gui.active_cluster_state().and_then(|cs| cs.argocd.as_ref());

    if !gui.detected_modules().show_argo_cd_section() && report_opt.is_none() {
        return render_not_installed(ctx);
    }

    let refresh_btn = Button::new(tr(lang, "shell.refresh"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::InspectArgoCd);
        })
        .build(k)
        .key("argo-refresh-btn");

    let subtitle = report_opt
        .map(|r| {
            tr_fmt(
                lang,
                "argo.namespace_subtitle",
                &[("ns", &r.install_namespace)],
            )
        })
        .unwrap_or_else(|| tr(lang, "argo.rollouts_subtitle").to_owned());

    let mut root = col()
        .key("view-argocd")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(spacing::XL)
        .gap(spacing::LG)
        .child(workbench_header(
            "Argo CD",
            &subtitle,
            Some(&ICON_ARGOCD),
            Some(refresh_btn),
            theme,
        ));

    let Some(report) = report_opt else {
        return root.child(empty_state_with_action(
            Some(&ICON_ARGOCD),
            "Argo CD",
            tr(lang, "argo.empty_snapshot"),
            Some(tr(lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectArgoCd);
            }),
        ));
    };

    let show_rollouts = report.rollouts_installed || !report.rollouts.is_empty();
    let active_tab = if gui.argocd_sub_tab == ArgoCdSubTab::Rollouts && !show_rollouts {
        ArgoCdSubTab::Dashboard
    } else {
        gui.argocd_sub_tab
    };

    let fav_count = report
        .apps
        .iter()
        .filter(|app| gui.is_favorite(&argo_app_object_key(ctx, app)))
        .count();

    let mut tab_bar = row()
        .key("argo-subtab-bar")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(tab_button(
            "argo-tab-dashboard",
            tr(lang, "argo.tab_dashboard"),
            None,
            active_tab == ArgoCdSubTab::Dashboard,
            ArgoCdSubTab::Dashboard,
            ctx,
        ))
        .child(tab_button(
            "argo-tab-favorites",
            tr(lang, "argo.tab_favorites"),
            Some(fav_count),
            active_tab == ArgoCdSubTab::Favorites,
            ArgoCdSubTab::Favorites,
            ctx,
        ))
        .child(tab_button(
            "argo-tab-applications",
            tr(lang, "argo.tab_applications"),
            Some(report.kpis.apps_total),
            active_tab == ArgoCdSubTab::Applications,
            ArgoCdSubTab::Applications,
            ctx,
        ))
        .child(tab_button(
            "argo-tab-app-sets",
            tr(lang, "argo.tab_app_sets"),
            Some(report.kpis.app_sets_total),
            active_tab == ArgoCdSubTab::AppSets,
            ArgoCdSubTab::AppSets,
            ctx,
        ))
        .child(tab_button(
            "argo-tab-projects",
            tr(lang, "argo.tab_projects"),
            Some(report.kpis.projects_total),
            active_tab == ArgoCdSubTab::Projects,
            ArgoCdSubTab::Projects,
            ctx,
        ));

    if show_rollouts {
        tab_bar = tab_bar.child(tab_button(
            "argo-tab-rollouts",
            tr(lang, "argo.tab_rollouts"),
            Some(report.kpis.rollouts_total),
            active_tab == ArgoCdSubTab::Rollouts,
            ArgoCdSubTab::Rollouts,
            ctx,
        ));
    }

    tab_bar = tab_bar.child(tab_button(
        "argo-tab-settings",
        tr(lang, "argo.tab_settings"),
        None,
        active_tab == ArgoCdSubTab::Settings,
        ArgoCdSubTab::Settings,
        ctx,
    ));

    root = root.child(tab_bar);

    let read_only = gui.is_read_only(gui.active_cluster.as_ref());
    let body = match active_tab {
        ArgoCdSubTab::Dashboard => render_dashboard(report, read_only, ctx),
        ArgoCdSubTab::Favorites => render_argo_favorites(report, read_only, ctx),
        ArgoCdSubTab::Applications => render_applications(report, read_only, ctx),
        ArgoCdSubTab::AppSets => render_app_sets(report, ctx),
        ArgoCdSubTab::Projects => render_projects(report, ctx),
        ArgoCdSubTab::Rollouts => render_rollouts(report, read_only, ctx),
        ArgoCdSubTab::Settings => render_settings(report, ctx),
    };

    root.child(
        col()
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(body)
            .scroll_bar(k),
    )
}

fn tab_button<S: GuiHost>(
    key: &str,
    label: &str,
    count: Option<usize>,
    active: bool,
    tab: ArgoCdSubTab,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let dispatch = ctx.dispatch;
    let text_label = match count {
        Some(n) => format!("{label} ({n})"),
        None => label.to_owned(),
    };
    Button::new(text_label)
        .variant(if active {
            ButtonVariant::Submit
        } else {
            ButtonVariant::Outline
        })
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SetArgoCdSubTab(tab));
        })
        .build(&ctx.theme.kit)
        .key(key.to_owned())
}

fn render_dashboard<S: GuiHost>(
    report: &ArgoCdDashboardReport,
    read_only: bool,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let kpis = &report.kpis;

    let mut body = col()
        .key("argo-dashboard-body")
        .w_full()
        .min_w(0.0)
        .gap(12.0);

    let sync_total = kpis.apps_synced + kpis.apps_out_of_sync + kpis.apps_unknown_sync;
    let sync_pct = if sync_total > 0 {
        format!(
            "{:.0}%",
            (kpis.apps_synced as f64 / sync_total as f64) * 100.0
        )
    } else {
        "—".to_owned()
    };
    let sync_accent = if kpis.apps_out_of_sync > 0 {
        theme.k8s.pending.fg
    } else if kpis.apps_synced > 0 {
        theme.k8s.running.fg
    } else {
        k.c.text_muted
    };
    let sync_segs = vec![
        (kpis.apps_synced, theme.k8s.running.fg),
        (kpis.apps_out_of_sync, theme.k8s.pending.fg),
        (kpis.apps_unknown_sync, k.c.border_base),
    ];

    let health_total = kpis.apps_healthy
        + kpis.apps_progressing
        + kpis.apps_degraded
        + kpis.apps_suspended
        + kpis.apps_missing;
    let health_pct = if health_total > 0 {
        format!(
            "{:.0}%",
            (kpis.apps_healthy as f64 / health_total as f64) * 100.0
        )
    } else {
        "—".to_owned()
    };
    let health_accent = if kpis.apps_degraded > 0 || kpis.apps_missing > 0 {
        theme.k8s.failed.fg
    } else if kpis.apps_progressing > 0 || kpis.apps_suspended > 0 {
        theme.k8s.pending.fg
    } else if kpis.apps_healthy > 0 {
        theme.k8s.running.fg
    } else {
        k.c.text_muted
    };
    let health_segs = vec![
        (kpis.apps_healthy, theme.k8s.running.fg),
        (kpis.apps_progressing, theme.k8s.pending.fg),
        (kpis.apps_suspended, k.c.info.fg),
        (kpis.apps_degraded + kpis.apps_missing, theme.k8s.failed.fg),
    ];

    // Sync & Health Hero Cards (side-by-side GPU Donut + Stacked Bar + KPIs)
    let sync_strip = card_shell(theme)
        .key("argo-sync-kpis")
        .grow(1.0)
        .min_w(280.0)
        .gap(8.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(tr(lang, "argo.sync_status_title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(spacer())
                .child(chip_pill(
                    &tr_fmt(
                        lang,
                        "argo.apps_count",
                        &[("count", &sync_total.to_string())],
                    ),
                    theme,
                )),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(12.0)
                .center_y()
                .flex_wrap()
                .shrink()
                .child(multi_donut_gauge(
                    "argo-sync-donut",
                    sync_segs.clone(),
                    sync_pct,
                    tr(lang, "compare.status_synced"),
                    sync_accent,
                    k.c.bg_deep,
                    theme,
                ))
                .child(
                    col()
                        .grow(1.0)
                        .min_w(160.0)
                        .gap(6.0)
                        .child(stacked_status_bar("argo-sync-bar", sync_segs, k.c.bg_deep))
                        .child(
                            row()
                                .w_full()
                                .min_w(0.0)
                                .gap(6.0)
                                .flex_wrap()
                                .shrink()
                                .child(kpi_card(
                                    "argo-kpi-synced",
                                    tr(lang, "compare.status_synced"),
                                    kpis.apps_synced,
                                    theme.k8s.running,
                                    theme,
                                ))
                                .child(kpi_card(
                                    "argo-kpi-outofsync",
                                    tr(lang, "argo.status_out_of_sync"),
                                    kpis.apps_out_of_sync,
                                    if kpis.apps_out_of_sync > 0 {
                                        theme.k8s.pending
                                    } else {
                                        theme.k8s.neutral
                                    },
                                    theme,
                                ))
                                .child(kpi_card(
                                    "argo-kpi-sync-unknown",
                                    tr(lang, "inspector.conditions.state_unknown"),
                                    kpis.apps_unknown_sync,
                                    theme.k8s.neutral,
                                    theme,
                                )),
                        ),
                ),
        );

    let health_strip = card_shell(theme)
        .key("argo-health-kpis")
        .grow(1.2)
        .min_w(320.0)
        .gap(8.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(tr(lang, "argo.health_status_title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(spacer())
                .child(chip_pill(
                    &tr_fmt(
                        lang,
                        "argo.total_count",
                        &[("count", &health_total.to_string())],
                    ),
                    theme,
                )),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(12.0)
                .center_y()
                .flex_wrap()
                .shrink()
                .child(multi_donut_gauge(
                    "argo-health-donut",
                    health_segs.clone(),
                    health_pct,
                    tr(lang, "autoscaling.status_healthy"),
                    health_accent,
                    k.c.bg_deep,
                    theme,
                ))
                .child(
                    col()
                        .grow(1.0)
                        .min_w(180.0)
                        .gap(6.0)
                        .child(stacked_status_bar(
                            "argo-health-bar",
                            health_segs,
                            k.c.bg_deep,
                        ))
                        .child(
                            row()
                                .w_full()
                                .min_w(0.0)
                                .gap(6.0)
                                .flex_wrap()
                                .shrink()
                                .child(kpi_card(
                                    "argo-kpi-healthy",
                                    tr(lang, "autoscaling.status_healthy"),
                                    kpis.apps_healthy,
                                    theme.k8s.running,
                                    theme,
                                ))
                                .child(kpi_card(
                                    "argo-kpi-progressing",
                                    tr(lang, "argo.status_progressing"),
                                    kpis.apps_progressing,
                                    if kpis.apps_progressing > 0 {
                                        theme.k8s.pending
                                    } else {
                                        theme.k8s.neutral
                                    },
                                    theme,
                                ))
                                .child(kpi_card(
                                    "argo-kpi-degraded",
                                    tr(lang, "autoscaling.status_degraded"),
                                    kpis.apps_degraded,
                                    if kpis.apps_degraded > 0 {
                                        theme.k8s.failed
                                    } else {
                                        theme.k8s.neutral
                                    },
                                    theme,
                                ))
                                .child(kpi_card(
                                    "argo-kpi-suspended",
                                    tr(lang, "kueue.state_suspended"),
                                    kpis.apps_suspended,
                                    if kpis.apps_suspended > 0 {
                                        theme.k8s.pending
                                    } else {
                                        theme.k8s.neutral
                                    },
                                    theme,
                                ))
                                .child(kpi_card(
                                    "argo-kpi-missing",
                                    tr(lang, "argo.status_missing"),
                                    kpis.apps_missing,
                                    if kpis.apps_missing > 0 {
                                        theme.k8s.failed
                                    } else {
                                        theme.k8s.neutral
                                    },
                                    theme,
                                )),
                        ),
                ),
        );
    body = body.child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(12.0)
            .flex_wrap()
            .shrink()
            .child(sync_strip)
            .child(health_strip),
    );

    // Rollouts summary strip (if installed)
    if report.rollouts_installed || !report.rollouts.is_empty() {
        let rollouts_strip = card_shell(theme)
            .key("argo-rollouts-summary-strip")
            .gap(8.0)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(
                        text(tr(ctx.lang, "argo.tab_rollouts"))
                            .font(theme.ty_section)
                            .color(k.c.text_base)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(spacer())
                    .child(chip_pill(
                        &tr_fmt(
                            lang,
                            "argo.analyses_count",
                            &[("count", &report.analyses.len().to_string())],
                        ),
                        theme,
                    ))
                    .child(chip_pill(
                        &tr_fmt(
                            lang,
                            "argo.experiments_count",
                            &[("count", &report.experiments.len().to_string())],
                        ),
                        theme,
                    )),
            )
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .flex_wrap()
                    .shrink()
                    .child(kpi_card(
                        "argo-kpi-rollouts-healthy",
                        tr(lang, "autoscaling.status_healthy"),
                        kpis.rollouts_healthy,
                        theme.k8s.running,
                        theme,
                    ))
                    .child(kpi_card(
                        "argo-kpi-rollouts-paused",
                        tr(lang, "argo.status_paused"),
                        kpis.rollouts_paused,
                        if kpis.rollouts_paused > 0 {
                            theme.k8s.pending
                        } else {
                            theme.k8s.neutral
                        },
                        theme,
                    ))
                    .child(kpi_card(
                        "argo-kpi-rollouts-progressing",
                        tr(lang, "argo.status_progressing"),
                        kpis.rollouts_progressing,
                        if kpis.rollouts_progressing > 0 {
                            theme.k8s.pending
                        } else {
                            theme.k8s.neutral
                        },
                        theme,
                    ))
                    .child(kpi_card(
                        "argo-kpi-rollouts-degraded",
                        tr(lang, "autoscaling.status_degraded"),
                        kpis.rollouts_degraded,
                        if kpis.rollouts_degraded > 0 {
                            theme.k8s.failed
                        } else {
                            theme.k8s.neutral
                        },
                        theme,
                    )),
            );
        body = body.child(rollouts_strip);
    }

    // Prioritized OutOfSync / Degraded Apps table
    let mut attention: Vec<&GitOpsAppSummary> = report
        .apps
        .iter()
        .filter(|app| is_attention_app(app))
        .collect();
    attention.sort_by_key(|a| (app_priority_rank(a), a.namespace.as_str(), a.name.as_str()));

    let mut triage_card = card_shell(theme).key("argo-triage-apps").gap(8.0).child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                text(tr(lang, "argo.triage_title"))
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            )
            .child(chip_pill(&attention.len().to_string(), theme)),
    );

    if attention.is_empty() {
        triage_card = triage_card.child(
            text(tr(lang, "argo.triage_all_healthy"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for (idx, app) in attention.iter().enumerate() {
            if idx > 0 {
                triage_card = triage_card.child(h_divider(k.c.border_weak));
            }
            triage_card =
                triage_card.child(render_app_row("argo-triage", idx, app, read_only, ctx));
        }
    }

    body.child(triage_card)
}

fn render_argo_favorites<S: GuiHost>(
    report: &ArgoCdDashboardReport,
    read_only: bool,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let favs: Vec<&GitOpsAppSummary> = report
        .apps
        .iter()
        .filter(|app| ctx.gui.is_favorite(&argo_app_object_key(ctx, app)))
        .collect();
    if favs.is_empty() {
        return empty_state_with_action(
            Some(&ICON_STAR),
            tr(ctx.lang, "argo.watchlist_empty_title"),
            tr(ctx.lang, "argo.watchlist_empty_body"),
            None,
            theme,
            None::<fn(&mut S, &mut Tx)>,
        );
    }
    let mut list = card_shell(theme)
        .key("argo-favorites-table")
        .gap(8.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    icon(&ICON_STAR_FILLED, 14.0)
                        .color(k.c.text_accent)
                        .a11y_hidden(),
                )
                .child(
                    text(tr(ctx.lang, "argo.favorites_title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(chip_pill(&favs.len().to_string(), theme)),
        );
    for (idx, app) in favs.iter().enumerate() {
        if idx > 0 {
            list = list.child(h_divider(k.c.border_weak));
        }
        list = list.child(render_app_row("argo-fav", idx, app, read_only, ctx));
    }
    list
}

fn render_applications<S: GuiHost>(
    report: &ArgoCdDashboardReport,
    read_only: bool,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    if report.apps.is_empty() {
        return empty_state_with_action(
            Some(&ICON_ARGOCD),
            tr(lang, "argo.no_apps_title"),
            tr(lang, "argo.no_apps_body"),
            Some(tr(lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectArgoCd);
            }),
        );
    }

    let filtered: Vec<&GitOpsAppSummary> = report
        .apps
        .iter()
        .filter(|app| {
            let key = argo_app_object_key(ctx, app);
            let health = match app.health_status.to_ascii_lowercase().as_str() {
                "healthy" => HealthLevel::Healthy,
                "degraded" | "missing" | "failed" | "error" => HealthLevel::Error,
                "progressing" | "suspended" => HealthLevel::Pending,
                _ => HealthLevel::Unknown,
            };
            let status_str = format!("{} {}", app.sync_status, app.health_status);
            flux_item_matches_search_and_status(
                &app.name,
                &app.namespace,
                &app.revision,
                app.message.as_deref(),
                &status_str,
                health,
                app.suspended,
                ctx.gui.is_favorite(&key),
                &ctx.gui.argo_search_query,
                ctx.gui.argo_status_filter,
            )
        })
        .collect();

    let search_input = TextInput::new(&ctx.gui.widgets.argo_search_edit)
        .placeholder(tr(lang, "argo.search_placeholder"))
        .label(tr(lang, "argo.search_label"))
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.argo_search_edit)
        .on_change(move |s: &mut S, tx: &mut Tx| {
            let val = s.gui().widgets.argo_search_edit.text.clone();
            dispatch(s, tx, GuiAction::SetArgoSearchQuery(val));
        })
        .build(k)
        .key("argo-search-input")
        .grow(1.0)
        .min_w(180.0);

    let mut chips_row = row().gap(4.0).flex_wrap().shrink().min_w(0.0).center_y();
    for (f, key_suffix, lbl) in [
        (
            FluxStatusFilter::All,
            "All",
            tr(lang, "timeline.filter_all"),
        ),
        (
            FluxStatusFilter::Failing,
            "OutOfSync / Degraded",
            tr(lang, "argo.filter_failing"),
        ),
        (
            FluxStatusFilter::Reconciling,
            "Progressing",
            tr(lang, "argo.status_progressing"),
        ),
        (
            FluxStatusFilter::Suspended,
            "Suspended",
            tr(lang, "kueue.state_suspended"),
        ),
        (
            FluxStatusFilter::Ready,
            "Synced",
            tr(lang, "compare.status_synced"),
        ),
        (
            FluxStatusFilter::Favorites,
            "Favorites",
            tr(lang, "flux.filter_favorites"),
        ),
    ] {
        let active = ctx.gui.argo_status_filter == f;
        chips_row = chips_row.child(
            Button::new(lbl)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetArgoStatusFilter(f));
                })
                .build(k)
                .key(format!("argo-filter-{key_suffix}")),
        );
    }

    let mut list = card_shell(theme)
        .key("argo-applications-table")
        .gap(8.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(tr(ctx.lang, "argo.tab_applications"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(chip_pill(
                    &format!("{}/{}", filtered.len(), report.apps.len()),
                    theme,
                )),
        )
        .child(
            row()
                .key("argo-filter-bar")
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(search_input)
                .child(chips_row),
        );

    if filtered.is_empty() {
        return list.child(
            text(tr(lang, "argo.no_apps_match"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    for (idx, app) in filtered.iter().enumerate() {
        if idx > 0 {
            list = list.child(h_divider(k.c.border_weak));
        }
        list = list.child(render_app_row("argo-app", idx, app, read_only, ctx));
    }
    list
}

fn render_app_row<S: GuiHost>(
    prefix: &str,
    idx: usize,
    app: &GitOpsAppSummary,
    read_only: bool,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let key = argo_app_object_key(ctx, app);
    let key_scope = format!(
        "{prefix}-{idx}-{}-{}",
        sanitize_key(&app.namespace),
        sanitize_key(&app.name)
    );

    let key_sync = key.clone();
    let key_refresh = key.clone();
    let key_hard_refresh = key.clone();
    let key_terminate = key.clone();
    let key_fav = key.clone();
    let is_fav = ctx.gui.is_favorite(&key);
    let key_inspect = key;

    let mut header = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            row()
                .key(format!("{key_scope}-star"))
                .role("button")
                .label(if is_fav {
                    tr(lang, "flux.fav_remove")
                } else {
                    tr(lang, "flux.fav_add")
                })
                .help(if is_fav {
                    tr(lang, "flux.fav_remove")
                } else {
                    tr(lang, "flux.fav_add")
                })
                .size(24.0, 24.0)
                .shrink_by(0.0)
                .center()
                .radius(radius::SM)
                .fill(if is_fav {
                    k.c.layer_02
                } else {
                    Color::TRANSPARENT
                })
                .border(
                    1.0,
                    if is_fav {
                        k.c.border_focus
                    } else {
                        Color::TRANSPARENT
                    },
                )
                .focus_ring(2.0, 1.0, k.c.border_focus)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleFavoriteResource(key_fav.clone()));
                })
                .child(
                    icon(
                        if is_fav {
                            &ICON_STAR_FILLED
                        } else {
                            &ICON_STAR
                        },
                        14.0,
                    )
                    .color(if is_fav {
                        theme.k8s.pending.fg
                    } else {
                        k.c.text_muted
                    })
                    .a11y_hidden(),
                ),
        )
        .child(
            text(format!("{}/{}", app.namespace, app.name))
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(status_pill(
            &app.sync_status,
            sync_glyph(&app.sync_status),
            sync_colors(&app.sync_status, theme),
            theme,
        ))
        .child(status_pill(
            &app.health_status,
            health_glyph(&app.health_status),
            health_colors(&app.health_status, theme),
            theme,
        ));

    if app.suspended {
        header = header.child(status_pill(
            tr(lang, "kueue.state_suspended"),
            StatusGlyph::Square,
            theme.k8s.pending,
            theme,
        ));
    }
    if !app.revision.trim().is_empty() {
        header = header.child(chip_pill(
            &tr_fmt(lang, "flux.rev_chip", &[("rev", &app.revision)]),
            theme,
        ));
    }

    let mut meta = col().w_full().min_w(0.0).gap(4.0).child(header);
    if !app.source_url.trim().is_empty() {
        meta = meta.child(
            text(app.source_url.clone())
                .font(theme.ty_mono_num)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }
    if let Some(msg) = app
        .message
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
    {
        meta = meta.child(
            text(msg)
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    let actions = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            Button::new(tr(lang, "argo.action_sync"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(read_only)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestMutation(ConfirmActionKind::GitOpsSync {
                            key: key_sync.clone(),
                            options: ArgoSyncOptions::default(),
                        }),
                    );
                })
                .build(k)
                .key(format!("{key_scope}-sync")),
        )
        .child(
            Button::new(tr(lang, "argo.action_refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(read_only)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestMutation(ConfirmActionKind::GitOpsReconcile {
                            key: key_refresh.clone(),
                            tool: GitOpsTool::ArgoCd,
                        }),
                    );
                })
                .build(k)
                .key(format!("{key_scope}-refresh")),
        )
        .child(
            Button::new(tr(lang, "argo.action_hard_refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(read_only)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestMutation(ConfirmActionKind::ArgoCdHardRefresh {
                            key: key_hard_refresh.clone(),
                        }),
                    );
                })
                .build(k)
                .key(format!("{key_scope}-hard-refresh")),
        )
        .child(
            Button::new(tr(lang, "argo.action_terminate"))
                .variant(ButtonVariant::Danger)
                .control_size(ControlSize::Small)
                .disabled(read_only)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestMutation(ConfirmActionKind::ArgoCdTerminateOperation {
                            key: key_terminate.clone(),
                        }),
                    );
                })
                .build(k)
                .key(format!("{key_scope}-terminate")),
        )
        .child(
            Button::new(tr(lang, "table.inspect"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::OpenInspector {
                            key: key_inspect.clone(),
                            tab: InspectorTab::Overview,
                        },
                    );
                })
                .build(k)
                .key(format!("{key_scope}-inspect")),
        );

    col()
        .key(key_scope)
        .w_full()
        .min_w(0.0)
        .py(4.0)
        .gap(6.0)
        .child(meta)
        .child(actions)
}

fn render_app_sets<S: GuiHost>(report: &ArgoCdDashboardReport, ctx: &ViewRenderCtx<'_, S>) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;

    if report.app_sets.is_empty() {
        let dispatch = ctx.dispatch;
        return empty_state_with_action(
            Some(&ICON_ARGOCD),
            tr(ctx.lang, "argo.no_app_sets_title"),
            tr(ctx.lang, "argo.no_app_sets_body"),
            Some(tr(ctx.lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectArgoCd);
            }),
        );
    }

    let mut card = card_shell(theme).key("argo-app-sets-table").gap(8.0).child(
        text(tr(ctx.lang, "argo.tab_app_sets"))
            .font(theme.ty_section)
            .color(k.c.text_base)
            .truncate()
            .shrink()
            .min_w(0.0),
    );

    for (idx, set) in report.app_sets.iter().enumerate() {
        if idx > 0 {
            card = card.child(h_divider(k.c.border_weak));
        }
        card = card.child(render_app_set_row(idx, set, ctx));
    }
    card
}

fn render_app_set_row<S: GuiHost>(
    idx: usize,
    set: &ArgoAppSetRow,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let key = set.key.clone();
    let row_key = format!(
        "argo-appset-{idx}-{}-{}",
        sanitize_key(&set.namespace),
        sanitize_key(&set.name)
    );

    let mut chips = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            text(format!("{}/{}", set.namespace, set.name))
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(status_pill(
            match set.health {
                HealthLevel::Healthy => tr(ctx.lang, "autoscaling.status_healthy"),
                HealthLevel::Warning => tr(ctx.lang, "overview.ev_reason_warning"),
                HealthLevel::Pending => tr(ctx.lang, "alerts.pending"),
                HealthLevel::Error => tr(ctx.lang, "autoscaling.status_degraded"),
                HealthLevel::Unknown => tr(ctx.lang, "inspector.conditions.state_unknown"),
            },
            level_glyph(set.health),
            level_colors(set.health, theme),
            theme,
        ))
        .child(chip_pill(
            &tr_fmt(
                ctx.lang,
                "argo.apps_count",
                &[("count", &set.generated_app_count.to_string())],
            ),
            theme,
        ));

    for generator in &set.generators {
        chips = chips.child(chip_pill(generator, theme));
    }

    chips = chips.child(spacer()).child(
        Button::new(tr(ctx.lang, "table.inspect"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::OpenInspector {
                        key: key.clone(),
                        tab: InspectorTab::Overview,
                    },
                );
            })
            .build(k)
            .key(format!("{row_key}-inspect")),
    );

    col().key(row_key).w_full().min_w(0.0).py(4.0).child(chips)
}

fn render_projects<S: GuiHost>(report: &ArgoCdDashboardReport, ctx: &ViewRenderCtx<'_, S>) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;

    if report.projects.is_empty() {
        let dispatch = ctx.dispatch;
        return empty_state_with_action(
            Some(&ICON_ARGOCD),
            tr(ctx.lang, "argo.no_projects_title"),
            tr(ctx.lang, "argo.no_projects_body"),
            Some(tr(ctx.lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectArgoCd);
            }),
        );
    }

    let mut card = card_shell(theme).key("argo-projects-table").gap(8.0).child(
        text(tr(ctx.lang, "argo.tab_projects"))
            .font(theme.ty_section)
            .color(k.c.text_base)
            .truncate()
            .shrink()
            .min_w(0.0),
    );

    for (idx, proj) in report.projects.iter().enumerate() {
        if idx > 0 {
            card = card.child(h_divider(k.c.border_weak));
        }
        card = card.child(render_project_row(idx, proj, ctx));
    }
    card
}

fn render_project_row<S: GuiHost>(
    idx: usize,
    proj: &ArgoProjectRow,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let key = proj.key.clone();
    let row_key = format!(
        "argo-project-{idx}-{}-{}",
        sanitize_key(&proj.namespace),
        sanitize_key(&proj.name)
    );

    let header = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            text(format!("{}/{}", proj.namespace, proj.name))
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(status_pill(
            match proj.health {
                HealthLevel::Healthy => tr(ctx.lang, "autoscaling.status_healthy"),
                HealthLevel::Warning => tr(ctx.lang, "overview.ev_reason_warning"),
                HealthLevel::Pending => tr(ctx.lang, "alerts.pending"),
                HealthLevel::Error => tr(ctx.lang, "pf.state_error"),
                HealthLevel::Unknown => tr(ctx.lang, "inspector.conditions.state_unknown"),
            },
            level_glyph(proj.health),
            level_colors(proj.health, theme),
            theme,
        ))
        .child(chip_pill(
            &tr_fmt(
                ctx.lang,
                "argo.destinations_count",
                &[("count", &proj.destination_count.to_string())],
            ),
            theme,
        ))
        .child(chip_pill(
            &tr_fmt(
                ctx.lang,
                "argo.apps_count",
                &[("count", &proj.app_count.to_string())],
            ),
            theme,
        ))
        .child(spacer())
        .child(
            Button::new(tr(ctx.lang, "table.inspect"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::OpenInspector {
                            key: key.clone(),
                            tab: InspectorTab::Overview,
                        },
                    );
                })
                .build(k)
                .key(format!("{row_key}-inspect")),
        );

    let mut item = col()
        .key(row_key)
        .w_full()
        .min_w(0.0)
        .py(4.0)
        .gap(4.0)
        .child(header);

    if !proj.description.trim().is_empty() {
        item = item.child(
            text(proj.description.clone())
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    if !proj.source_repos.is_empty() {
        let mut repos_row = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
        for repo in &proj.source_repos {
            repos_row = repos_row.child(chip_pill(repo, theme));
        }
        item = item.child(repos_row);
    }
    item
}

fn render_rollouts<S: GuiHost>(
    report: &ArgoCdDashboardReport,
    read_only: bool,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;

    let mut body = col().key("argo-rollouts-tab").w_full().min_w(0.0).gap(12.0);

    if report.rollouts.is_empty() {
        body = body.child(
            card_shell(theme).child(
                text(tr(ctx.lang, "argo.no_rollouts_body"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            ),
        );
    } else {
        for (idx, rollout) in report.rollouts.iter().enumerate() {
            body = body.child(render_rollout_card(idx, rollout, read_only, ctx));
        }
    }

    // AnalysisRuns / AnalysisTemplates
    let mut analyses_card = card_shell(theme).key("argo-analyses-table").gap(8.0).child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                text(tr(ctx.lang, "argo.analyses_title"))
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            )
            .child(chip_pill(&report.analyses.len().to_string(), theme)),
    );
    if report.analyses.is_empty() {
        analyses_card = analyses_card.child(
            text(tr(ctx.lang, "argo.no_analyses_body"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for (idx, analysis) in report.analyses.iter().enumerate() {
            if idx > 0 {
                analyses_card = analyses_card.child(h_divider(k.c.border_weak));
            }
            analyses_card = analyses_card.child(render_analysis_row(idx, analysis, ctx));
        }
    }
    body = body.child(analyses_card);

    // Experiments
    let mut exp_card = card_shell(theme)
        .key("argo-experiments-table")
        .gap(8.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(tr(ctx.lang, "argo.experiments_title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(chip_pill(&report.experiments.len().to_string(), theme)),
        );
    if report.experiments.is_empty() {
        exp_card = exp_card.child(
            text(tr(ctx.lang, "argo.no_experiments_body"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for (idx, exp) in report.experiments.iter().enumerate() {
            if idx > 0 {
                exp_card = exp_card.child(h_divider(k.c.border_weak));
            }
            exp_card = exp_card.child(render_experiment_row(idx, exp, ctx));
        }
    }
    body.child(exp_card)
}

fn render_rollout_step_pill(step: &ArgoRolloutStep, theme: &ClustivoTheme) -> El {
    let glyph = if step.completed {
        StatusGlyph::CircleFilled
    } else if step.paused {
        StatusGlyph::Square
    } else if step.current {
        StatusGlyph::Triangle
    } else {
        StatusGlyph::CircleDashed
    };
    let colors = if step.completed {
        theme.k8s.running
    } else if step.paused || step.current {
        theme.k8s.pending
    } else {
        theme.k8s.neutral
    };
    let label = if step.detail.trim().is_empty() {
        step.kind.clone()
    } else {
        format!("{} {}", step.kind, step.detail)
    };
    status_pill(&label, glyph, colors, theme)
}

fn render_rollout_card<S: GuiHost>(
    idx: usize,
    rollout: &ArgoRolloutSummary,
    read_only: bool,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let card_key = format!(
        "argo-rollout-{idx}-{}-{}",
        sanitize_key(&rollout.namespace),
        sanitize_key(&rollout.name)
    );

    let strategy_label = match rollout.strategy {
        ArgoRolloutStrategy::Canary => tr(lang, "argo.strategy_canary"),
        ArgoRolloutStrategy::BlueGreen => tr(lang, "argo.strategy_blue_green"),
        ArgoRolloutStrategy::Unknown => tr(lang, "inspector.conditions.state_unknown"),
    };

    let mut header = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            text(format!("{}/{}", rollout.namespace, rollout.name))
                .font(theme.ty_section)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(chip_pill(strategy_label, theme))
        .child(status_pill(
            &rollout.phase,
            health_glyph(&rollout.phase),
            health_colors(&rollout.phase, theme),
            theme,
        ))
        .child(chip_pill(
            &tr_fmt(
                lang,
                "argo.replicas_ratio",
                &[
                    ("ready", &rollout.replicas_ready.to_string()),
                    ("updated", &rollout.replicas_updated.to_string()),
                    ("desired", &rollout.replicas_desired.to_string()),
                ],
            ),
            theme,
        ));

    if rollout.paused {
        header = header.child(status_pill(
            tr(lang, "argo.status_paused"),
            StatusGlyph::Square,
            theme.k8s.pending,
            theme,
        ));
    }
    if let Some(weight) = rollout.canary_weight {
        header = header.child(chip_pill(
            &tr_fmt(lang, "argo.weight_chip", &[("weight", &weight.to_string())]),
            theme,
        ));
    }
    if rollout.total_steps > 0 {
        let cur = rollout.current_step_index.map_or(0, |i| i + 1);
        header = header.child(chip_pill(
            &tr_fmt(
                lang,
                "argo.step_chip",
                &[
                    ("cur", &cur.to_string()),
                    ("total", &rollout.total_steps.to_string()),
                ],
            ),
            theme,
        ));
    }

    let mut card = card_shell(theme)
        .key(card_key.clone())
        .gap(8.0)
        .child(header);

    if let Some(msg) = rollout
        .message
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
    {
        card = card.child(
            text(msg)
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    match rollout.strategy {
        ArgoRolloutStrategy::BlueGreen => {
            let mut bg_box = col()
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .gap(4.0)
                .radius(6.0)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_weak)
                .child(kv_row(
                    tr(lang, "argo.active_service"),
                    rollout.active_service.as_deref().unwrap_or("—"),
                    theme,
                ))
                .child(kv_row(
                    tr(lang, "argo.preview_service"),
                    rollout.preview_service.as_deref().unwrap_or("—"),
                    theme,
                ))
                .child(kv_row(
                    tr(lang, "argo.auto_promotion"),
                    match rollout.auto_promotion_enabled {
                        Some(true) => tr(lang, "argo.enabled"),
                        Some(false) => tr(lang, "argo.manual"),
                        None => "—",
                    },
                    theme,
                ));
            if let Some(img) = &rollout.stable_image {
                bg_box = bg_box.child(kv_row(tr(lang, "argo.stable_image"), img, theme));
            }
            if let Some(img) = &rollout.canary_image {
                bg_box = bg_box.child(kv_row(tr(lang, "argo.preview_image"), img, theme));
            }
            card = card.child(bg_box);
        }
        _ => {
            if !rollout.steps.is_empty() {
                let mut strip = row()
                    .key(format!("{card_key}-steps"))
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y();
                for (s_idx, step) in rollout.steps.iter().enumerate() {
                    if s_idx > 0 {
                        strip = strip.child(
                            text("→")
                                .font(k.ty.small)
                                .color(k.c.text_muted)
                                .shrink_by(0.0),
                        );
                    }
                    strip = strip.child(render_rollout_step_pill(step, theme));
                }
                card = card.child(strip);
            }
            if rollout.stable_image.is_some() || rollout.canary_image.is_some() {
                let mut imgs = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
                if let Some(img) = &rollout.stable_image {
                    imgs = imgs.child(chip_pill(
                        &tr_fmt(lang, "argo.stable_chip", &[("img", img)]),
                        theme,
                    ));
                }
                if let Some(img) = &rollout.canary_image {
                    imgs = imgs.child(chip_pill(
                        &tr_fmt(lang, "argo.canary_chip", &[("img", img)]),
                        theme,
                    ));
                }
                card = card.child(imgs);
            }
        }
    }

    let action_btn =
        |suffix: &str, label: &str, variant: ButtonVariant, action: ArgoRolloutAction| {
            let key = rollout.key.clone();
            Button::new(label)
                .variant(variant)
                .control_size(ControlSize::Small)
                .disabled(read_only)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestMutation(ConfirmActionKind::ArgoRolloutMutate {
                            key: key.clone(),
                            action,
                        }),
                    );
                })
                .build(k)
                .key(format!("{card_key}-{suffix}"))
        };

    let key_inspect = rollout.key.clone();
    let actions = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(action_btn(
            "promote-step",
            tr(lang, "argo.rollout_promote_step"),
            ButtonVariant::Submit,
            ArgoRolloutAction::PromoteStep,
        ))
        .child(action_btn(
            "promote-full",
            tr(lang, "argo.rollout_promote_full"),
            ButtonVariant::Outline,
            ArgoRolloutAction::PromoteFull,
        ))
        .child(action_btn(
            "abort",
            tr(lang, "argo.rollout_abort"),
            ButtonVariant::Danger,
            ArgoRolloutAction::Abort,
        ))
        .child(action_btn(
            "retry",
            tr(lang, "argo.rollout_retry"),
            ButtonVariant::Outline,
            ArgoRolloutAction::Retry,
        ))
        .child(action_btn(
            "restart",
            tr(lang, "argo.rollout_restart"),
            ButtonVariant::Outline,
            ArgoRolloutAction::Restart,
        ))
        .child(
            Button::new(tr(lang, "table.inspect"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::OpenInspector {
                            key: key_inspect.clone(),
                            tab: InspectorTab::Overview,
                        },
                    );
                })
                .build(k)
                .key(format!("{card_key}-inspect")),
        );

    card.child(actions)
}

fn render_analysis_row<S: GuiHost>(
    idx: usize,
    analysis: &ArgoAnalysisSummary,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let key = analysis.key.clone();
    let row_key = format!("argo-analysis-{idx}-{}", sanitize_key(&analysis.name));
    let qualified = match &analysis.namespace {
        Some(ns) if !ns.is_empty() => format!("{ns}/{}", analysis.name),
        _ => analysis.name.clone(),
    };

    let mut r = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(chip_pill(&analysis.kind, theme))
        .child(
            text(qualified)
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(status_pill(
            &analysis.phase,
            health_glyph(&analysis.phase),
            health_colors(&analysis.phase, theme),
            theme,
        ))
        .child(chip_pill(
            &tr_fmt(
                ctx.lang,
                "argo.analysis_metrics",
                &[
                    ("total", &analysis.metric_count.to_string()),
                    ("pass", &analysis.pass_count.to_string()),
                    ("fail", &analysis.fail_count.to_string()),
                ],
            ),
            theme,
        ));

    for provider in &analysis.providers {
        r = r.child(chip_pill(provider, theme));
    }

    r = r.child(spacer()).child(
        Button::new(tr(ctx.lang, "table.inspect"))
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::OpenInspector {
                        key: key.clone(),
                        tab: InspectorTab::Overview,
                    },
                );
            })
            .build(k)
            .key(format!("{row_key}-inspect")),
    );

    col().key(row_key).w_full().min_w(0.0).py(4.0).child(r)
}

fn render_experiment_row<S: GuiHost>(
    idx: usize,
    exp: &ArgoExperimentSummary,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let key = exp.key.clone();
    let row_key = format!(
        "argo-experiment-{idx}-{}-{}",
        sanitize_key(&exp.namespace),
        sanitize_key(&exp.name)
    );

    let mut item = col()
        .key(row_key.clone())
        .w_full()
        .min_w(0.0)
        .py(4.0)
        .gap(4.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(format!("{}/{}", exp.namespace, exp.name))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(status_pill(
                    &exp.phase,
                    health_glyph(&exp.phase),
                    health_colors(&exp.phase, theme),
                    theme,
                ))
                .child(chip_pill(
                    &tr_fmt(
                        ctx.lang,
                        "argo.templates_count",
                        &[("count", &exp.template_count.to_string())],
                    ),
                    theme,
                ))
                .child(spacer())
                .child(
                    Button::new(tr(ctx.lang, "table.inspect"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::OpenInspector {
                                    key: key.clone(),
                                    tab: InspectorTab::Overview,
                                },
                            );
                        })
                        .build(k)
                        .key(format!("{row_key}-inspect")),
                ),
        );

    if let Some(msg) = exp
        .message
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
    {
        item = item.child(
            text(msg)
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }
    item
}

fn render_settings<S: GuiHost>(report: &ArgoCdDashboardReport, ctx: &ViewRenderCtx<'_, S>) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let s = &report.settings;

    let mut body = col()
        .key("argo-settings-body")
        .w_full()
        .min_w(0.0)
        .gap(12.0)
        .child(
            card_shell(theme)
                .key("argo-settings-readonly-banner")
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(chip_pill(
                            &tr_fmt(
                                ctx.lang,
                                "argo.namespace_subtitle",
                                &[("ns", &s.install_namespace)],
                            ),
                            theme,
                        ))
                        .child(status_pill(
                            tr(ctx.lang, "argo.read_only_redacted"),
                            StatusGlyph::CircleDashed,
                            theme.k8s.neutral,
                            theme,
                        )),
                )
                .child(
                    text(tr(ctx.lang, "argo.settings_readonly_note"))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        );

    // Repositories
    let mut repos_card = card_shell(theme).key("argo-settings-repos").gap(8.0).child(
        text(tr_fmt(
            ctx.lang,
            "argo.repos_title",
            &[("count", &s.repositories.len().to_string())],
        ))
        .font(theme.ty_section)
        .color(k.c.text_base)
        .truncate()
        .shrink()
        .min_w(0.0),
    );
    if s.repositories.is_empty() {
        repos_card = repos_card.child(
            text(tr(ctx.lang, "argo.no_repos_body"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for (idx, repo) in s.repositories.iter().enumerate() {
            if idx > 0 {
                repos_card = repos_card.child(h_divider(k.c.border_weak));
            }
            let mut pills = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(chip_pill(&repo.repo_type, theme));
            if let Some(proj) = &repo.project {
                pills = pills.child(chip_pill(
                    &tr_fmt(ctx.lang, "argo.project_chip", &[("proj", proj)]),
                    theme,
                ));
            }
            if repo.enable_oci {
                pills = pills.child(chip_pill("OCI", theme));
            }
            if repo.insecure {
                pills = pills.child(status_pill(
                    tr(ctx.lang, "argo.insecure"),
                    StatusGlyph::Triangle,
                    theme.k8s.pending,
                    theme,
                ));
            }
            if repo.is_creds_template {
                pills = pills.child(status_pill(
                    "creds-template",
                    classify_status_glyph("unknown", HealthLevel::Unknown),
                    theme.k8s.neutral,
                    theme,
                ));
            }
            pills = pills.child(chip_pill(&repo.secret_name, theme));
            repos_card = repos_card.child(
                col()
                    .key(format!(
                        "argo-repo-{idx}-{}",
                        sanitize_key(&repo.secret_name)
                    ))
                    .w_full()
                    .min_w(0.0)
                    .py(3.0)
                    .gap(4.0)
                    .child(
                        text(repo.url.clone())
                            .font(theme.ty_mono_num)
                            .color(k.c.text_base)
                            .wrap()
                            .w_full()
                            .min_w(0.0),
                    )
                    .child(pills),
            );
        }
    }
    body = body.child(repos_card);

    // Clusters
    let mut clusters_card = card_shell(theme)
        .key("argo-settings-clusters")
        .gap(8.0)
        .child(
            text(tr_fmt(
                ctx.lang,
                "argo.clusters_title",
                &[("count", &s.clusters.len().to_string())],
            ))
            .font(theme.ty_section)
            .color(k.c.text_base)
            .truncate()
            .shrink()
            .min_w(0.0),
        );
    if s.clusters.is_empty() {
        clusters_card = clusters_card.child(
            text(tr(ctx.lang, "argo.no_clusters_body"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for (idx, cl) in s.clusters.iter().enumerate() {
            if idx > 0 {
                clusters_card = clusters_card.child(h_divider(k.c.border_weak));
            }
            let mut ns_row = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
            if cl.namespaces.is_empty() {
                ns_row = ns_row.child(chip_pill(tr(ctx.lang, "argo.all_namespaces"), theme));
            } else {
                for ns in &cl.namespaces {
                    ns_row = ns_row.child(chip_pill(ns, theme));
                }
            }
            clusters_card = clusters_card.child(
                col()
                    .key(format!("argo-cluster-{idx}-{}", sanitize_key(&cl.name)))
                    .w_full()
                    .min_w(0.0)
                    .py(3.0)
                    .gap(4.0)
                    .child(
                        text(cl.name.clone())
                            .font(k.ty.small_medium)
                            .color(k.c.text_base)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(
                        text(cl.server.clone())
                            .font(theme.ty_mono_num)
                            .color(k.c.text_muted)
                            .wrap()
                            .w_full()
                            .min_w(0.0),
                    )
                    .child(ns_row),
            );
        }
    }
    body = body.child(clusters_card);

    // argocd-cm
    let mut cm_card = card_shell(theme).key("argo-settings-cm").gap(6.0).child(
        text(format!("argocd-cm ({})", s.config_entries.len()))
            .font(theme.ty_section)
            .color(k.c.text_base)
            .truncate()
            .shrink()
            .min_w(0.0),
    );
    if s.config_entries.is_empty() {
        cm_card = cm_card.child(
            text(tr(ctx.lang, "argo.no_cm_entries"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for entry in &s.config_entries {
            cm_card = cm_card.child(kv_row(&entry.key, &entry.value_summary, theme));
        }
    }
    body = body.child(cm_card);

    // argocd-rbac-cm
    let mut rbac_card = card_shell(theme).key("argo-settings-rbac").gap(6.0).child(
        text(format!("argocd-rbac-cm ({})", s.rbac_entries.len()))
            .font(theme.ty_section)
            .color(k.c.text_base)
            .truncate()
            .shrink()
            .min_w(0.0),
    );
    if s.rbac_entries.is_empty() {
        rbac_card = rbac_card.child(
            text(tr(ctx.lang, "argo.no_rbac_entries"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for entry in &s.rbac_entries {
            rbac_card = rbac_card.child(kv_row(&entry.key, &entry.value_summary, theme));
        }
    }
    body = body.child(rbac_card);

    // argocd-gpg-keys-cm
    let mut gpg_card = card_shell(theme).key("argo-settings-gpg").gap(6.0).child(
        text(format!("argocd-gpg-keys-cm ({})", s.gpg_key_ids.len()))
            .font(theme.ty_section)
            .color(k.c.text_base)
            .truncate()
            .shrink()
            .min_w(0.0),
    );
    if s.gpg_key_ids.is_empty() {
        gpg_card = gpg_card.child(
            text(tr(ctx.lang, "argo.no_gpg_keys"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        let mut keys_row = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
        for key_id in &s.gpg_key_ids {
            keys_row = keys_row.child(chip_pill(key_id, theme));
        }
        gpg_card = gpg_card.child(keys_row);
    }

    body.child(gpg_card)
}

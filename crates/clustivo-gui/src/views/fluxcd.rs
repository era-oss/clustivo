//! Auto-detected Flux CD view (`*.toolkit.fluxcd.io`, `fluxcd.controlplane.io`,
//! `source.extensions.fluxcd.io`, `image.toolkit.fluxcd.io`) upgraded with Flux Operator Web UI
//! Mission Control workflows (`FL-01`–`FL-08`).
//!
//! All mutations route strictly through `GuiAction::RequestMutation(ConfirmActionKind::...)`
//! so `SafetyGuard` read-only locks and production confirmation gates are never bypassed.

use std::collections::{BTreeMap, BTreeSet};

use clustivo_i18n::{format_age, format_bytes, tr, tr_fmt};
use clustivo_types::{
    FluxDashboardReport, FluxEventRow, FluxImageAutomationSummary, FluxInputProviderSummary,
    FluxLineageEdge, FluxLineageNode, FluxManagedResourceStatus, FluxNotificationSummary,
    FluxReconcilerDeepDive, FluxResourceSetSummary, FluxSourceKind, FluxSourceSummary,
    GitOpsAppSummary, GitOpsTool, HealthLevel, ObjectKey, ResourceCategory, ResourceKindRef,
    ResourceUid,
};
use rune::{
    Color, El, Icon, LineCap, Path, ScrollSpec, Shape, Tx, canvas_with, col, el, icon, row, spacer,
    text,
};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, StateColors, TextInput};

use crate::components::status::{StatusGlyph, status_pill};
use crate::components::workbench::{empty_state_with_action, workbench_header};
use crate::host::GuiHost;
use crate::sidebar_icons::{ICON_FLUXCD, ICON_STAR};
use crate::state::{
    ActiveView, ConfirmActionKind, FluxCdSubTab, FluxLineageDisplayMode, FluxStatusFilter,
    GuiAction, InspectorTab,
};
use crate::theme::{ClustivoTheme, radius, spacing};
use crate::views::flux_dag::{
    flux_event_matches_filter, flux_item_matches_search_and_status, render_controller_health_strip,
    render_flux_dag_canvas,
};
use crate::views::{ViewRenderCtx, card_shell, chip_pill, h_divider};

static ICON_STAR_FILLED: Icon = Icon {
    name: "clustivo-fluxcd-star-filled",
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

fn flux_app_object_key<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    app: &GitOpsAppSummary,
) -> ObjectKey {
    let (canonical, group, version, kind, plural) = match app.tool {
        GitOpsTool::FluxHelmRelease => (
            "helm.toolkit.fluxcd.io/v2/HelmRelease",
            "helm.toolkit.fluxcd.io",
            "v2",
            "HelmRelease",
            "helmreleases",
        ),
        _ => (
            "kustomize.toolkit.fluxcd.io/v1/Kustomization",
            "kustomize.toolkit.fluxcd.io",
            "v1",
            "Kustomization",
            "kustomizations",
        ),
    };
    if let Some(cs) = ctx.gui.clusters.get(&app.cluster_id)
        && let Some(recs) = cs.resources_by_kind.get(canonical)
        && let Some(rec) = recs.iter().find(|r| {
            r.key.name == app.name && r.key.namespace.as_deref() == Some(app.namespace.as_str())
        })
    {
        return rec.key.clone();
    }
    ObjectKey {
        cluster_id: app.cluster_id.clone(),
        kind: ResourceKindRef {
            group: group.to_owned(),
            version: version.to_owned(),
            kind: kind.to_owned(),
            plural: plural.to_owned(),
            namespaced: true,
            short_names: Vec::new(),
            category: ResourceCategory::Custom,
        },
        namespace: Some(app.namespace.clone()),
        name: app.name.clone(),
        uid: ResourceUid::from(""),
    }
}

fn reconciler_detail_key(app: &GitOpsAppSummary) -> String {
    let kind = match app.tool {
        GitOpsTool::FluxHelmRelease => "HelmRelease",
        _ => "Kustomization",
    };
    format!("{kind}/{}/{}", app.namespace, app.name)
}

fn favorite_star_button<S: GuiHost>(
    btn_key: &str,
    obj_key: ObjectKey,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let is_fav = ctx.gui.is_favorite(&obj_key);
    let dispatch = ctx.dispatch;
    let k = &ctx.theme.kit;
    let lang = ctx.lang;
    row()
        .key(btn_key.to_owned())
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
            dispatch(s, tx, GuiAction::ToggleFavoriteResource(obj_key.clone()));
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
                ctx.theme.k8s.pending.fg
            } else {
                k.c.text_muted
            })
            .a11y_hidden(),
        )
}

fn state_glyph(status: &str, health: HealthLevel, suspended: bool) -> StatusGlyph {
    if suspended {
        return StatusGlyph::Square;
    }
    let lower = status.to_ascii_lowercase();
    if lower.contains("fail")
        || lower.contains("error")
        || lower.contains("false")
        || lower.contains("degraded")
        || lower.contains("outofsync")
        || health == HealthLevel::Error
    {
        StatusGlyph::Diamond
    } else if lower.contains("reconcil")
        || lower.contains("progress")
        || lower.contains("pend")
        || lower.contains("suspend")
        || lower.contains("terminating")
        || lower.contains("terminated")
        || health == HealthLevel::Pending
        || health == HealthLevel::Warning
    {
        StatusGlyph::Triangle
    } else if lower.contains("ready")
        || lower.contains("sync")
        || lower.contains("healthy")
        || lower.contains("current")
        || lower.contains("true")
        || lower.contains("succeed")
        || lower.contains("deployed")
        || health == HealthLevel::Healthy
    {
        StatusGlyph::CircleFilled
    } else {
        StatusGlyph::CircleDashed
    }
}

fn state_colors(
    status: &str,
    health: HealthLevel,
    suspended: bool,
    theme: &ClustivoTheme,
) -> StateColors {
    if suspended {
        return theme.k8s.pending;
    }
    let lower = status.to_ascii_lowercase();
    if lower.contains("fail")
        || lower.contains("error")
        || lower.contains("false")
        || lower.contains("degraded")
        || lower.contains("outofsync")
        || health == HealthLevel::Error
    {
        theme.k8s.failed
    } else if lower.contains("reconcil")
        || lower.contains("progress")
        || lower.contains("pend")
        || lower.contains("suspend")
        || lower.contains("terminating")
        || lower.contains("terminated")
        || health == HealthLevel::Pending
        || health == HealthLevel::Warning
    {
        theme.k8s.pending
    } else if lower.contains("ready")
        || lower.contains("sync")
        || lower.contains("healthy")
        || lower.contains("current")
        || lower.contains("true")
        || lower.contains("succeed")
        || lower.contains("deployed")
        || health == HealthLevel::Healthy
    {
        theme.k8s.running
    } else {
        theme.k8s.neutral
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

fn flux_stacked_bar(key: &str, segments: Vec<(usize, Color)>, track_color: Color) -> El {
    let total: usize = segments.iter().map(|(c, _)| *c).sum();
    let mut bar = row()
        .key(key.to_owned())
        .w_full()
        .min_w(0.0)
        .h(7.0)
        .gap(1.0)
        .radius(3.5)
        .fill(track_color);
    if total > 0 {
        for (count, col) in segments {
            if count > 0 {
                bar = bar.child(el().h(7.0).grow(count as f32).radius(2.0).fill(col));
            }
        }
    }
    bar
}

fn flux_donut_gauge(
    key: &str,
    segments: Vec<(usize, Color)>,
    center_value: String,
    center_color: Color,
    track_color: Color,
    lang: clustivo_types::Language,
    theme: &ClustivoTheme,
) -> El {
    let total: usize = segments.iter().map(|(c, _)| *c).sum();
    let sub_color = theme.kit.c.text_muted;
    let size = 72.0_f32;
    let canvas = canvas_with(move |[w, h], _scale| {
        let mut shape = Shape::new();
        let cx = w * 0.5;
        let cy = h * 0.5;
        let r = 29.0_f32.min(w.min(h) * 0.42);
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

    let ready_lbl = tr(lang, "col.ready");
    el().key(key.to_owned())
        .role("progressbar")
        .label(ready_lbl)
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
                .child(text(ready_lbl).font(theme.ty_overline).color(sub_color)),
        )
}

fn domain_kpi_card(
    key: &str,
    title: &str,
    total: usize,
    summary_line: String,
    accent: StateColors,
    segments: Vec<(usize, Color)>,
    theme: &ClustivoTheme,
) -> El {
    let k = &theme.kit;
    col()
        .key(key.to_owned())
        .shrink()
        .grow(1.0)
        .min_w(140.0)
        .padding(10.0)
        .gap(5.0)
        .radius(6.0)
        .fill(k.c.layer_02)
        .border(1.0, accent.border)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .child(
                    text(title)
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    text(total.to_string())
                        .font(theme.ty_kpi)
                        .color(accent.fg)
                        .shrink_by(0.0),
                ),
        )
        .child(flux_stacked_bar(
            &format!("{key}-bar"),
            segments,
            k.c.bg_deep,
        ))
        .child(
            text(summary_line)
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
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
        .key("flux-open-overview-btn");

    col()
        .key("view-fluxcd")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(spacing::XL)
        .gap(spacing::LG)
        .child(workbench_header(
            "Flux CD",
            "GitOps Toolkit",
            Some(&ICON_FLUXCD),
            None,
            theme,
        ))
        .child(
            card_shell(theme)
                .key("flux-not-installed-card")
                .gap(10.0)
                .child(
                    text(tr(lang, "flux.not_installed_title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                )
                .child(
                    text(tr(lang, "flux.not_installed_body"))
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

    let report_opt = gui.active_cluster_state().and_then(|cs| cs.fluxcd.as_ref());

    if !gui.detected_modules().flux_cd && report_opt.is_none() {
        return render_not_installed(ctx);
    }

    let refresh_btn = Button::new(tr(lang, "shell.refresh"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::InspectFluxCd);
        })
        .build(k)
        .key("flux-refresh-btn");

    let mut root = col()
        .key("view-fluxcd")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(spacing::XL)
        .gap(spacing::MD)
        .child(workbench_header(
            "Flux CD",
            tr(lang, "flux.mission_control_subtitle"),
            Some(&ICON_FLUXCD),
            Some(refresh_btn),
            theme,
        ));

    let Some(report) = report_opt else {
        return root.child(empty_state_with_action(
            Some(&ICON_FLUXCD),
            "Flux CD",
            tr(lang, "flux.empty_snapshot"),
            Some(tr(lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectFluxCd);
            }),
        ));
    };

    // FL-01: Controller Health & Distribution Strip
    if let Some(ctrl_strip) = render_controller_health_strip(report, ctx) {
        root = root.child(ctrl_strip);
    }

    let has_resource_sets = !report.resource_sets.is_empty() || !report.input_providers.is_empty();
    let has_image_auto = !report.image_automations.is_empty();
    let fav_count = count_flux_favorites(report, ctx);

    let active_tab = match gui.fluxcd_sub_tab {
        FluxCdSubTab::ResourceSets if !has_resource_sets => FluxCdSubTab::Dashboard,
        FluxCdSubTab::ImageAuto if !has_image_auto => FluxCdSubTab::Dashboard,
        other => other,
    };

    let mut tab_bar = row()
        .key("flux-subtab-bar")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(tab_button(
            "flux-tab-dashboard",
            tr(lang, "flux.tab_dashboard"),
            None,
            active_tab == FluxCdSubTab::Dashboard,
            FluxCdSubTab::Dashboard,
            ctx,
        ))
        .child(tab_button(
            "flux-tab-favorites",
            tr(lang, "flux.tab_favorites"),
            Some(fav_count),
            active_tab == FluxCdSubTab::Favorites,
            FluxCdSubTab::Favorites,
            ctx,
        ))
        .child(tab_button(
            "flux-tab-kustomizations",
            tr(lang, "flux.tab_kustomizations"),
            Some(report.kpis.kustomizations_total),
            active_tab == FluxCdSubTab::Kustomizations,
            FluxCdSubTab::Kustomizations,
            ctx,
        ))
        .child(tab_button(
            "flux-tab-helm-releases",
            tr(lang, "flux.tab_helm_releases"),
            Some(report.kpis.helm_releases_total),
            active_tab == FluxCdSubTab::HelmReleases,
            FluxCdSubTab::HelmReleases,
            ctx,
        ));

    if has_resource_sets {
        tab_bar = tab_bar.child(tab_button(
            "flux-tab-resource-sets",
            tr(lang, "flux.tab_resource_sets"),
            Some(report.resource_sets.len()),
            active_tab == FluxCdSubTab::ResourceSets,
            FluxCdSubTab::ResourceSets,
            ctx,
        ));
    }

    tab_bar = tab_bar.child(tab_button(
        "flux-tab-sources",
        tr(lang, "flux.tab_sources"),
        Some(report.kpis.sources_total),
        active_tab == FluxCdSubTab::Sources,
        FluxCdSubTab::Sources,
        ctx,
    ));

    if has_image_auto {
        tab_bar = tab_bar.child(tab_button(
            "flux-tab-image-auto",
            tr(lang, "flux.tab_image_auto"),
            Some(report.image_automations.len()),
            active_tab == FluxCdSubTab::ImageAuto,
            FluxCdSubTab::ImageAuto,
            ctx,
        ));
    }

    tab_bar = tab_bar
        .child(tab_button(
            "flux-tab-notifications",
            tr(lang, "flux.tab_notifications"),
            Some(report.kpis.notifications_total),
            active_tab == FluxCdSubTab::Notifications,
            FluxCdSubTab::Notifications,
            ctx,
        ))
        .child(tab_button(
            "flux-tab-graph",
            tr(lang, "flux.tab_graph"),
            Some(report.lineage.nodes.len()),
            active_tab == FluxCdSubTab::Graph,
            FluxCdSubTab::Graph,
            ctx,
        ));

    root = root.child(tab_bar);

    let read_only = gui.is_read_only(gui.active_cluster.as_ref());
    let body = match active_tab {
        FluxCdSubTab::Dashboard => render_dashboard(report, read_only, ctx),
        FluxCdSubTab::Favorites => render_favorites_tab(report, read_only, ctx),
        FluxCdSubTab::HelmReleases => render_reconcilers(
            "flux-helm-releases-table",
            tr(lang, "flux.tab_helm_releases"),
            report,
            &report.helm_releases,
            true,
            read_only,
            ctx,
        ),
        FluxCdSubTab::Kustomizations => render_reconcilers(
            "flux-kustomizations-table",
            tr(lang, "flux.tab_kustomizations"),
            report,
            &report.kustomizations,
            false,
            read_only,
            ctx,
        ),
        FluxCdSubTab::ResourceSets => render_resource_sets(report, read_only, ctx),
        FluxCdSubTab::ImageAuto => render_image_automations(report, read_only, ctx),
        FluxCdSubTab::Notifications => render_notifications(report, ctx),
        FluxCdSubTab::Sources => render_sources(report, read_only, ctx),
        FluxCdSubTab::Graph => render_graph_tab(report, ctx),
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

fn count_flux_favorites<S: GuiHost>(
    report: &FluxDashboardReport,
    ctx: &ViewRenderCtx<'_, S>,
) -> usize {
    let mut n = 0usize;
    for app in report
        .kustomizations
        .iter()
        .chain(report.helm_releases.iter())
    {
        if ctx.gui.is_favorite(&flux_app_object_key(ctx, app)) {
            n += 1;
        }
    }
    for src in &report.sources {
        if ctx.gui.is_favorite(&src.key) {
            n += 1;
        }
    }
    for rs in &report.resource_sets {
        if ctx.gui.is_favorite(&rs.key) {
            n += 1;
        }
    }
    for ia in &report.image_automations {
        if ctx.gui.is_favorite(&ia.key) {
            n += 1;
        }
    }
    n
}

fn tab_button<S: GuiHost>(
    key: &str,
    label: &str,
    count: Option<usize>,
    active: bool,
    tab: FluxCdSubTab,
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
            dispatch(s, tx, GuiAction::SetFluxCdSubTab(tab));
        })
        .build(&ctx.theme.kit)
        .key(key.to_owned())
}

/// FL-08: Shared Search & Status Filter Bar for Reconcilers, Sources, Notifications, etc.
fn render_flux_filter_bar<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, show_source_kinds: bool) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let search_input = TextInput::new(&gui.widgets.flux_search_edit)
        .placeholder(tr(lang, "flux.search_placeholder"))
        .label(tr(lang, "flux.search_label"))
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.flux_search_edit)
        .on_change(move |s: &mut S, tx: &mut Tx| {
            let val = s.gui().widgets.flux_search_edit.text.clone();
            dispatch(s, tx, GuiAction::SetFluxSearchQuery(val));
        })
        .build(k)
        .key("flux-search-input")
        .grow(1.0)
        .min_w(180.0);

    let chips = [
        (
            FluxStatusFilter::All,
            "All",
            tr(lang, "timeline.filter_all"),
        ),
        (
            FluxStatusFilter::Failing,
            "Failing",
            tr(lang, "flux.filter_failing"),
        ),
        (
            FluxStatusFilter::Reconciling,
            "Reconciling",
            tr(lang, "flux.filter_reconciling"),
        ),
        (
            FluxStatusFilter::Suspended,
            "Suspended",
            tr(lang, "kueue.state_suspended"),
        ),
        (FluxStatusFilter::Ready, "Ready", tr(lang, "col.ready")),
        (
            FluxStatusFilter::Favorites,
            "Favorites",
            tr(lang, "flux.filter_favorites"),
        ),
    ];

    let mut status_row = row()
        .key("flux-status-filter-chips")
        .gap(4.0)
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .center_y();
    for (f, key_suffix, lbl) in chips {
        let active = gui.flux_status_filter == f;
        status_row = status_row.child(
            Button::new(lbl)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetFluxStatusFilter(f));
                })
                .build(k)
                .key(format!("flux-filter-{key_suffix}")),
        );
    }

    let mut wrap = col()
        .key("flux-filter-bar")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(search_input)
                .child(status_row),
        );

    if show_source_kinds {
        let all_kinds_lbl = tr(lang, "flux.filter_all_kinds");
        let kinds: &[(&str, &str, Option<&str>)] = &[
            ("All Kinds", all_kinds_lbl, None),
            ("Git", "Git", Some("GitRepository")),
            ("OCI", "OCI", Some("OCIRepository")),
            ("HelmRepo", "HelmRepo", Some("HelmRepository")),
            ("HelmChart", "HelmChart", Some("HelmChart")),
            ("Bucket", "Bucket", Some("Bucket")),
            ("ExtArtifact", "ExtArtifact", Some("ExternalArtifact")),
        ];
        let mut kind_row = row()
            .key("flux-source-kind-chips")
            .w_full()
            .min_w(0.0)
            .gap(4.0)
            .flex_wrap()
            .shrink()
            .center_y();
        for (key_suffix, lbl, kind_opt) in kinds {
            let active = gui.flux_source_kind_filter.as_deref() == *kind_opt;
            let next_val = kind_opt.map(str::to_owned);
            kind_row = kind_row.child(
                Button::new(*lbl)
                    .variant(if active {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Ghost
                    })
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetFluxSourceKindFilter(next_val.clone()));
                    })
                    .build(k)
                    .key(format!("flux-src-kind-{key_suffix}")),
            );
        }
        wrap = wrap.child(kind_row);
    }

    wrap
}

fn render_graph_tab<S: GuiHost>(report: &FluxDashboardReport, ctx: &ViewRenderCtx<'_, S>) -> El {
    card_shell(ctx.theme)
        .key("flux-full-graph-tab")
        .gap(8.0)
        .child(
            text(tr(ctx.lang, "flux.graph_heading"))
                .font(ctx.theme.ty_section)
                .color(ctx.theme.kit.c.text_base)
                .wrap()
                .w_full()
                .min_w(0.0),
        )
        .child(render_flux_dag_canvas(report, 460.0, ctx))
}

fn render_favorites_tab<S: GuiHost>(
    report: &FluxDashboardReport,
    read_only: bool,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;

    let fav_ks: Vec<&GitOpsAppSummary> = report
        .kustomizations
        .iter()
        .filter(|a| ctx.gui.is_favorite(&flux_app_object_key(ctx, a)))
        .collect();
    let fav_hr: Vec<&GitOpsAppSummary> = report
        .helm_releases
        .iter()
        .filter(|a| ctx.gui.is_favorite(&flux_app_object_key(ctx, a)))
        .collect();
    let fav_src: Vec<&FluxSourceSummary> = report
        .sources
        .iter()
        .filter(|s| ctx.gui.is_favorite(&s.key))
        .collect();

    if fav_ks.is_empty() && fav_hr.is_empty() && fav_src.is_empty() {
        return empty_state_with_action(
            Some(&ICON_STAR),
            tr(ctx.lang, "flux.watchlist_empty_title"),
            tr(ctx.lang, "flux.watchlist_empty_body"),
            None,
            theme,
            None::<fn(&mut S, &mut Tx)>,
        );
    }

    let mut card = card_shell(theme)
        .key("flux-favorites-board")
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
                    text(tr(ctx.lang, "flux.favorites_title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(chip_pill(
                    &(fav_ks.len() + fav_hr.len() + fav_src.len()).to_string(),
                    theme,
                )),
        );

    let mut shown = 0usize;
    for app in fav_ks {
        if shown > 0 {
            card = card.child(h_divider(k.c.border_weak));
        }
        card = card.child(render_reconciler_row(
            "flux-fav-ks",
            shown,
            report,
            app,
            false,
            read_only,
            ctx,
        ));
        shown += 1;
    }
    for app in fav_hr {
        if shown > 0 {
            card = card.child(h_divider(k.c.border_weak));
        }
        card = card.child(render_reconciler_row(
            "flux-fav-hr",
            shown,
            report,
            app,
            true,
            read_only,
            ctx,
        ));
        shown += 1;
    }
    for src in fav_src {
        if shown > 0 {
            card = card.child(h_divider(k.c.border_weak));
        }
        card = card.child(render_source_row(shown, src, read_only, ctx));
        shown += 1;
    }

    card
}

fn render_dashboard<S: GuiHost>(
    report: &FluxDashboardReport,
    read_only: bool,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let kpis = &report.kpis;

    let sources_accent = if kpis.sources_failed > 0 {
        theme.k8s.failed
    } else if kpis.sources_suspended > 0 {
        theme.k8s.pending
    } else if kpis.sources_total > 0 {
        theme.k8s.running
    } else {
        theme.k8s.neutral
    };
    let kust_accent = if kpis.kustomizations_failed > 0 {
        theme.k8s.failed
    } else if kpis.kustomizations_reconciling > 0 || kpis.kustomizations_suspended > 0 {
        theme.k8s.pending
    } else if kpis.kustomizations_total > 0 {
        theme.k8s.running
    } else {
        theme.k8s.neutral
    };
    let hr_accent = if kpis.helm_releases_failed > 0 {
        theme.k8s.failed
    } else if kpis.helm_releases_suspended > 0 {
        theme.k8s.pending
    } else if kpis.helm_releases_total > 0 {
        theme.k8s.running
    } else {
        theme.k8s.neutral
    };

    let overall_ready = kpis.sources_ready + kpis.kustomizations_ready + kpis.helm_releases_ready;
    let overall_failed =
        kpis.sources_failed + kpis.kustomizations_failed + kpis.helm_releases_failed;
    let overall_suspended =
        kpis.sources_suspended + kpis.kustomizations_suspended + kpis.helm_releases_suspended;
    let overall_rec = kpis.kustomizations_reconciling;
    let overall_total = overall_ready + overall_failed + overall_suspended + overall_rec;
    let overall_pct = if overall_total > 0 {
        format!(
            "{:.0}%",
            (overall_ready as f64 / overall_total as f64) * 100.0
        )
    } else {
        "—".to_owned()
    };
    let overall_accent = if overall_failed > 0 {
        theme.k8s.failed.fg
    } else if overall_rec > 0 || overall_suspended > 0 {
        theme.k8s.pending.fg
    } else if overall_ready > 0 {
        theme.k8s.running.fg
    } else {
        k.c.text_muted
    };
    let overall_segs = vec![
        (overall_ready, theme.k8s.running.fg),
        (overall_rec, k.c.info.fg),
        (overall_suspended, theme.k8s.pending.fg),
        (overall_failed, theme.k8s.failed.fg),
    ];

    let mut kpi_cards = row()
        .grow(1.0)
        .min_w(240.0)
        .gap(8.0)
        .flex_wrap()
        .shrink()
        .child(domain_kpi_card(
            "flux-kpi-sources",
            tr(lang, "flux.tab_sources"),
            kpis.sources_total,
            tr_fmt(
                lang,
                "flux.sources_summary",
                &[
                    ("ready", &kpis.sources_ready.to_string()),
                    ("failed", &kpis.sources_failed.to_string()),
                    ("suspended", &kpis.sources_suspended.to_string()),
                ],
            ),
            sources_accent,
            vec![
                (kpis.sources_ready, theme.k8s.running.fg),
                (kpis.sources_suspended, theme.k8s.pending.fg),
                (kpis.sources_failed, theme.k8s.failed.fg),
            ],
            theme,
        ))
        .child(domain_kpi_card(
            "flux-kpi-kustomizations",
            tr(lang, "flux.tab_kustomizations"),
            kpis.kustomizations_total,
            tr_fmt(
                lang,
                "flux.kust_summary",
                &[
                    ("ready", &kpis.kustomizations_ready.to_string()),
                    ("reconciling", &kpis.kustomizations_reconciling.to_string()),
                    ("failed", &kpis.kustomizations_failed.to_string()),
                    ("suspended", &kpis.kustomizations_suspended.to_string()),
                ],
            ),
            kust_accent,
            vec![
                (kpis.kustomizations_ready, theme.k8s.running.fg),
                (kpis.kustomizations_reconciling, k.c.info.fg),
                (kpis.kustomizations_suspended, theme.k8s.pending.fg),
                (kpis.kustomizations_failed, theme.k8s.failed.fg),
            ],
            theme,
        ))
        .child(domain_kpi_card(
            "flux-kpi-helm-releases",
            tr(lang, "flux.tab_helm_releases"),
            kpis.helm_releases_total,
            tr_fmt(
                lang,
                "flux.sources_summary",
                &[
                    ("ready", &kpis.helm_releases_ready.to_string()),
                    ("failed", &kpis.helm_releases_failed.to_string()),
                    ("suspended", &kpis.helm_releases_suspended.to_string()),
                ],
            ),
            hr_accent,
            vec![
                (kpis.helm_releases_ready, theme.k8s.running.fg),
                (kpis.helm_releases_suspended, theme.k8s.pending.fg),
                (kpis.helm_releases_failed, theme.k8s.failed.fg),
            ],
            theme,
        ));

    if kpis.resource_sets_total > 0 {
        kpi_cards = kpi_cards.child(domain_kpi_card(
            "flux-kpi-resource-sets",
            tr(lang, "flux.tab_resource_sets"),
            kpis.resource_sets_total,
            tr_fmt(
                lang,
                "flux.resource_sets_summary",
                &[
                    ("ready", &kpis.resource_sets_ready.to_string()),
                    ("failed", &kpis.resource_sets_failed.to_string()),
                    ("providers", &report.input_providers.len().to_string()),
                ],
            ),
            if kpis.resource_sets_failed > 0 {
                theme.k8s.failed
            } else {
                theme.k8s.running
            },
            vec![
                (kpis.resource_sets_ready, theme.k8s.running.fg),
                (kpis.resource_sets_failed, theme.k8s.failed.fg),
            ],
            theme,
        ));
    } else {
        kpi_cards = kpi_cards.child(domain_kpi_card(
            "flux-kpi-notifications",
            tr(lang, "flux.tab_notifications"),
            kpis.notifications_total,
            tr(lang, "flux.notifications_summary").to_owned(),
            theme.k8s.neutral,
            vec![(kpis.notifications_total, k.c.info.fg)],
            theme,
        ));
    }

    let kpi_strip = card_shell(theme).key("flux-domain-kpis").gap(10.0).child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(12.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(flux_donut_gauge(
                "flux-overall-donut",
                overall_segs,
                overall_pct,
                overall_accent,
                k.c.bg_deep,
                lang,
                theme,
            ))
            .child(kpi_cards),
    );

    // FL-04: Upgraded Lineage Card with Graph (ZoomPan) / Tree toggle
    let lineage_card = render_lineage_card(report, ctx);

    // Failed / Suspended reconcilers triage (with Managed Inventory & Deep-Dive!)
    let attention: Vec<&GitOpsAppSummary> = report
        .helm_releases
        .iter()
        .chain(report.kustomizations.iter())
        .filter(|app| {
            let sync = app.sync_status.to_ascii_lowercase();
            let health = app.health_status.to_ascii_lowercase();
            app.suspended
                || sync.contains("fail")
                || sync.contains("error")
                || sync.contains("false")
                || sync.contains("outofsync")
                || health.contains("fail")
                || health.contains("error")
                || health.contains("degrad")
                || health.contains("false")
        })
        .collect();

    let mut triage_card = card_shell(theme)
        .key("flux-triage-reconcilers")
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
                    text(tr(lang, "flux.triage_title"))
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
            text(tr(lang, "flux.triage_all_healthy"))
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
            let is_helm = app.tool == GitOpsTool::FluxHelmRelease;
            triage_card = triage_card.child(render_reconciler_row(
                "flux-triage",
                idx,
                report,
                app,
                is_helm,
                read_only,
                ctx,
            ));
        }
    }

    // FL-08: Recent Flux Events with wildcard/exclusion filter + Warnings toggle + clickable objects
    let events_card = render_events_card(report, ctx);

    col()
        .key("flux-dashboard-body")
        .w_full()
        .min_w(0.0)
        .gap(12.0)
        .child(kpi_strip)
        .child(lineage_card)
        .child(triage_card)
        .child(events_card)
}

fn render_lineage_card<S: GuiHost>(report: &FluxDashboardReport, ctx: &ViewRenderCtx<'_, S>) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let lineage = &report.lineage;
    let mode = ctx.gui.flux_lineage_mode;

    let mut card = card_shell(theme).key("flux-lineage-card").gap(8.0).child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                text(tr(ctx.lang, "flux.lineage_title"))
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            )
            .child(chip_pill(
                &tr_fmt(
                    ctx.lang,
                    "flux.nodes_count",
                    &[("count", &lineage.nodes.len().to_string())],
                ),
                theme,
            ))
            .child(chip_pill(
                &tr_fmt(
                    ctx.lang,
                    "flux.edges_count",
                    &[("count", &lineage.edges.len().to_string())],
                ),
                theme,
            ))
            .child(spacer())
            .child(
                Button::new(tr(ctx.lang, "flux.tab_graph"))
                    .variant(if mode == FluxLineageDisplayMode::Graph {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::SetFluxLineageMode(FluxLineageDisplayMode::Graph),
                        );
                    })
                    .build(k)
                    .key("flux-lineage-mode-graph"),
            )
            .child(
                Button::new(tr(ctx.lang, "flux.mode_tree"))
                    .variant(if mode == FluxLineageDisplayMode::Tree {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::SetFluxLineageMode(FluxLineageDisplayMode::Tree),
                        );
                    })
                    .build(k)
                    .key("flux-lineage-mode-tree"),
            ),
    );

    if lineage.nodes.is_empty() {
        return card.child(
            text(tr(ctx.lang, "flux.lineage_empty"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    if mode == FluxLineageDisplayMode::Graph {
        return card.child(render_flux_dag_canvas(report, 310.0, ctx));
    }

    let node_by_id: BTreeMap<&str, &FluxLineageNode> =
        lineage.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut children_by_from: BTreeMap<&str, Vec<&FluxLineageEdge>> = BTreeMap::new();
    let mut has_incoming: BTreeSet<&str> = BTreeSet::new();
    for edge in &lineage.edges {
        if node_by_id.contains_key(edge.from_id.as_str())
            && node_by_id.contains_key(edge.to_id.as_str())
        {
            children_by_from
                .entry(edge.from_id.as_str())
                .or_default()
                .push(edge);
            has_incoming.insert(edge.to_id.as_str());
        }
    }

    let mut roots: Vec<&FluxLineageNode> = lineage
        .nodes
        .iter()
        .filter(|n| !has_incoming.contains(n.id.as_str()))
        .collect();
    if roots.is_empty() {
        roots = lineage.nodes.iter().collect();
    }

    for (r_idx, root_node) in roots.iter().enumerate() {
        if r_idx > 0 {
            card = card.child(h_divider(k.c.border_weak));
        }
        let mut group = col()
            .key(format!(
                "flux-lineage-root-{r_idx}-{}",
                sanitize_key(&root_node.id)
            ))
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .child(render_lineage_node_button(
                &format!("flux-ln-root-{r_idx}"),
                root_node,
                None,
                ctx,
            ));

        if let Some(edges) = children_by_from.get(root_node.id.as_str()) {
            let mut visited = BTreeSet::new();
            visited.insert(root_node.id.as_str());
            let mut children_col = col().w_full().min_w(0.0).pl(14.0).gap(4.0);
            for (e_idx, edge) in edges.iter().enumerate() {
                if let Some(child_node) = node_by_id.get(edge.to_id.as_str()) {
                    children_col = children_col.child(render_lineage_node_button(
                        &format!("flux-ln-child-{r_idx}-{e_idx}"),
                        child_node,
                        Some(&edge.relation),
                        ctx,
                    ));
                    if visited.insert(child_node.id.as_str())
                        && let Some(grand_edges) = children_by_from.get(child_node.id.as_str())
                    {
                        for (g_idx, g_edge) in grand_edges.iter().enumerate() {
                            if let Some(grand_node) = node_by_id.get(g_edge.to_id.as_str()) {
                                children_col =
                                    children_col.child(col().w_full().min_w(0.0).pl(14.0).child(
                                        render_lineage_node_button(
                                            &format!("flux-ln-grand-{r_idx}-{e_idx}-{g_idx}"),
                                            grand_node,
                                            Some(&g_edge.relation),
                                            ctx,
                                        ),
                                    ));
                            }
                        }
                    }
                }
            }
            group = group.child(children_col);
        }
        card = card.child(group);
    }

    card
}

fn render_lineage_node_button<S: GuiHost>(
    key_prefix: &str,
    node: &FluxLineageNode,
    relation: Option<&str>,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let obj_key = node.key.clone();
    let colors = state_colors(&node.status, node.health, node.suspended, theme);

    let mut content = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y();
    if let Some(rel) = relation {
        content = content.child(chip_pill(rel, theme));
    }
    content = content
        .child(chip_pill(&node.kind, theme))
        .child(
            text(format!("{}/{}", node.namespace, node.name))
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(status_pill(
            &node.status,
            state_glyph(&node.status, node.health, node.suspended),
            colors,
            theme,
        ));
    if node.suspended {
        content = content.child(status_pill(
            tr(ctx.lang, "kueue.state_suspended"),
            StatusGlyph::Square,
            theme.k8s.pending,
            theme,
        ));
    }
    if node.downstream_impacted && node.health != HealthLevel::Error {
        content = content.child(status_pill(
            tr(ctx.lang, "flux.impacted"),
            StatusGlyph::Triangle,
            theme.k8s.pending,
            theme,
        ));
    }
    if !node.detail.trim().is_empty() {
        content = content.child(
            text(node.detail.clone())
                .font(theme.ty_mono_num)
                .color(k.c.text_muted)
                .truncate()
                .shrink()
                .min_w(0.0),
        );
    }
    content = content.child(spacer()).child(
        Button::new(tr(ctx.lang, "table.inspect"))
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::OpenInspector {
                        key: obj_key.clone(),
                        tab: InspectorTab::Overview,
                    },
                );
            })
            .build(k)
            .key(format!("{key_prefix}-inspect")),
    );

    row()
        .key(key_prefix.to_owned())
        .w_full()
        .min_w(0.0)
        .px(8.0)
        .py(4.0)
        .radius(6.0)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_weak)
        .child(content)
}

fn render_events_card<S: GuiHost>(report: &FluxDashboardReport, ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;

    let filtered: Vec<&FluxEventRow> = report
        .recent_events
        .iter()
        .filter(|ev| {
            flux_event_matches_filter(
                ev,
                &gui.flux_event_filter,
                gui.flux_events_warnings_only,
                gui.flux_event_kind_filter.as_deref(),
            )
        })
        .collect();

    let ev_filter_input = TextInput::new(&gui.widgets.flux_event_filter_edit)
        .placeholder(tr(ctx.lang, "flux.event_filter_placeholder"))
        .label(tr(ctx.lang, "flux.event_filter_label"))
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.flux_event_filter_edit)
        .on_change(move |s: &mut S, tx: &mut Tx| {
            let val = s.gui().widgets.flux_event_filter_edit.text.clone();
            dispatch(s, tx, GuiAction::SetFluxEventFilter(val));
        })
        .build(k)
        .key("flux-event-filter-input")
        .grow(1.0)
        .min_w(180.0);

    let warn_btn = Button::new(if gui.flux_events_warnings_only {
        tr(ctx.lang, "flux.warnings_only_on")
    } else {
        tr(ctx.lang, "flux.warnings_only")
    })
    .variant(if gui.flux_events_warnings_only {
        ButtonVariant::Submit
    } else {
        ButtonVariant::Outline
    })
    .control_size(ControlSize::Small)
    .on_press(move |s: &mut S, tx: &mut Tx| {
        dispatch(s, tx, GuiAction::ToggleFluxEventsWarningsOnly);
    })
    .build(k)
    .key("flux-events-warnings-toggle");

    let exclude_ok_btn = Button::new("!ReconciliationSucceeded")
        .variant(
            if gui.flux_event_filter.contains("!ReconciliationSucceeded") {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Ghost
            },
        )
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            let next = if s
                .gui()
                .flux_event_filter
                .contains("!ReconciliationSucceeded")
            {
                s.gui()
                    .flux_event_filter
                    .replace("!ReconciliationSucceeded", "")
                    .trim()
                    .to_owned()
            } else if s.gui().flux_event_filter.trim().is_empty() {
                "!ReconciliationSucceeded".to_owned()
            } else {
                format!(
                    "{} !ReconciliationSucceeded",
                    s.gui().flux_event_filter.trim()
                )
            };
            s.gui_mut().widgets.flux_event_filter_edit = rune::TextEdit::new(next.clone());
            dispatch(s, tx, GuiAction::SetFluxEventFilter(next));
        })
        .build(k)
        .key("flux-events-exclude-ok-btn");

    let mut events_card = card_shell(theme)
        .key("flux-recent-events")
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
                    text(tr(ctx.lang, "flux.recent_events_title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(chip_pill(
                    &format!("{}/{}", filtered.len(), report.recent_events.len()),
                    theme,
                )),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(ev_filter_input)
                .child(warn_btn)
                .child(exclude_ok_btn),
        );

    if filtered.is_empty() {
        events_card = events_card.child(
            text(if report.recent_events.is_empty() {
                tr(ctx.lang, "flux.no_events")
            } else {
                tr(ctx.lang, "flux.no_events_match")
            })
            .font(k.ty.small)
            .color(k.c.text_muted)
            .wrap()
            .w_full()
            .min_w(0.0),
        );
    } else {
        for (idx, ev) in filtered.iter().enumerate() {
            if idx > 0 {
                events_card = events_card.child(h_divider(k.c.border_weak));
            }
            events_card = events_card.child(render_event_row(idx, &report.cluster_id, ev, ctx));
        }
    }
    events_card
}

fn render_event_row<S: GuiHost>(
    idx: usize,
    cluster_id: &clustivo_types::ClusterId,
    ev: &FluxEventRow,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let age = if ev.timestamp_epoch_ms > 0 {
        format_age(
            ctx.lang,
            ev.timestamp_epoch_ms,
            ctx.now_ms.max(ev.timestamp_epoch_ms),
        )
    } else {
        "—".to_owned()
    };
    let ev_is_warn = ev.event_type.eq_ignore_ascii_case("warning")
        || ev.event_type.eq_ignore_ascii_case("error");
    let ev_colors = if ev_is_warn {
        theme.k8s.pending
    } else {
        theme.k8s.neutral
    };
    let ev_glyph = if ev_is_warn {
        StatusGlyph::Triangle
    } else {
        StatusGlyph::CircleFilled
    };
    let target = match &ev.involved_namespace {
        Some(ns) if !ns.is_empty() => format!("{}: {ns}/{}", ev.involved_kind, ev.involved_name),
        _ => format!("{}: {}", ev.involved_kind, ev.involved_name),
    };

    let obj_key = event_involved_object_key(cluster_id, ev);
    let reason_label = match &ev.actor {
        Some(actor) => format!("{} ({actor})", ev.reason),
        None => ev.reason.clone(),
    };

    col()
        .key(format!("flux-event-{idx}"))
        .w_full()
        .min_w(0.0)
        .py(3.0)
        .gap(3.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(status_pill(&ev.event_type, ev_glyph, ev_colors, theme))
                .child(chip_pill(&reason_label, theme))
                .child(
                    Button::new(target)
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::OpenInspector {
                                    key: obj_key.clone(),
                                    tab: InspectorTab::Overview,
                                },
                            );
                        })
                        .build(k)
                        .key(format!("flux-event-target-{idx}")),
                )
                .child(chip_pill(&format!("×{}", ev.count.max(1)), theme))
                .child(spacer())
                .child(
                    text(age)
                        .font(theme.ty_mono_num)
                        .color(k.c.text_muted)
                        .shrink_by(0.0),
                ),
        )
        .child(
            text(ev.message.clone())
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        )
}

fn event_involved_object_key(
    cluster_id: &clustivo_types::ClusterId,
    ev: &FluxEventRow,
) -> ObjectKey {
    let (group, version, plural) = match ev.involved_kind.as_str() {
        "Kustomization" => ("kustomize.toolkit.fluxcd.io", "v1", "kustomizations"),
        "HelmRelease" => ("helm.toolkit.fluxcd.io", "v2", "helmreleases"),
        "GitRepository" => ("source.toolkit.fluxcd.io", "v1", "gitrepositories"),
        "HelmRepository" => ("source.toolkit.fluxcd.io", "v1", "helmrepositories"),
        "HelmChart" => ("source.toolkit.fluxcd.io", "v1", "helmcharts"),
        "OCIRepository" => ("source.toolkit.fluxcd.io", "v1", "ocirepositories"),
        "Bucket" => ("source.toolkit.fluxcd.io", "v1", "buckets"),
        "ResourceSet" => ("fluxcd.controlplane.io", "v1", "resourcesets"),
        "Deployment" => ("apps", "v1", "deployments"),
        "Pod" => ("", "v1", "pods"),
        _ => ("toolkit.fluxcd.io", "v1", "resources"),
    };
    ObjectKey {
        cluster_id: cluster_id.clone(),
        kind: ResourceKindRef {
            group: group.to_owned(),
            version: version.to_owned(),
            kind: ev.involved_kind.clone(),
            plural: plural.to_owned(),
            namespaced: ev.involved_namespace.is_some(),
            short_names: Vec::new(),
            category: ResourceCategory::Custom,
        },
        namespace: ev.involved_namespace.clone(),
        name: ev.involved_name.clone(),
        uid: ResourceUid::default(),
    }
}

fn render_reconcilers<S: GuiHost>(
    key: &str,
    title: &str,
    report: &FluxDashboardReport,
    apps: &[GitOpsAppSummary],
    is_helm_release: bool,
    read_only: bool,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;

    if apps.is_empty() {
        let dispatch = ctx.dispatch;
        return empty_state_with_action(
            Some(&ICON_FLUXCD),
            title,
            tr(ctx.lang, "flux.no_objects_scope"),
            Some(tr(ctx.lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectFluxCd);
            }),
        );
    }

    let filtered: Vec<&GitOpsAppSummary> = apps
        .iter()
        .filter(|app| {
            let obj_key = flux_app_object_key(ctx, app);
            let health = match app.health_status.as_str() {
                "Healthy" => HealthLevel::Healthy,
                "Degraded" => HealthLevel::Error,
                "Progressing" => HealthLevel::Pending,
                _ => HealthLevel::Unknown,
            };
            flux_item_matches_search_and_status(
                &app.name,
                &app.namespace,
                &app.revision,
                app.message.as_deref(),
                &app.sync_status,
                health,
                app.suspended,
                ctx.gui.is_favorite(&obj_key),
                &ctx.gui.flux_search_query,
                ctx.gui.flux_status_filter,
            )
        })
        .collect();

    let mut card = card_shell(theme)
        .key(key.to_owned())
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
                    text(title)
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(chip_pill(
                    &format!("{}/{}", filtered.len(), apps.len()),
                    theme,
                )),
        )
        .child(render_flux_filter_bar(ctx, false));

    if filtered.is_empty() {
        card = card.child(
            text(tr(ctx.lang, "flux.no_reconcilers_match"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
        return card;
    }

    for (idx, app) in filtered.iter().enumerate() {
        if idx > 0 {
            card = card.child(h_divider(k.c.border_weak));
        }
        card = card.child(render_reconciler_row(
            key,
            idx,
            report,
            app,
            is_helm_release,
            read_only,
            ctx,
        ));
    }
    card
}

#[allow(clippy::too_many_arguments)]
fn render_reconciler_row<S: GuiHost>(
    prefix: &str,
    idx: usize,
    report: &FluxDashboardReport,
    app: &GitOpsAppSummary,
    is_helm_release: bool,
    read_only: bool,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let obj_key = flux_app_object_key(ctx, app);
    let detail_id = reconciler_detail_key(app);
    let deep = report.reconciler_details.get(&detail_id);
    let is_expanded = ctx.gui.flux_expanded_reconcilers.contains(&detail_id);
    let row_key = format!(
        "{prefix}-{idx}-{}-{}",
        sanitize_key(&app.namespace),
        sanitize_key(&app.name)
    );

    let tool = if is_helm_release {
        GitOpsTool::FluxHelmRelease
    } else {
        GitOpsTool::FluxKustomization
    };

    let mut header = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(favorite_star_button(
            &format!("{row_key}-star"),
            obj_key.clone(),
            ctx,
        ))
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
            state_glyph(&app.sync_status, HealthLevel::Unknown, false),
            state_colors(&app.sync_status, HealthLevel::Unknown, false, theme),
            theme,
        ))
        .child(status_pill(
            &app.health_status,
            state_glyph(&app.health_status, HealthLevel::Unknown, app.suspended),
            state_colors(
                &app.health_status,
                HealthLevel::Unknown,
                app.suspended,
                theme,
            ),
            theme,
        ));

    if app.suspended {
        let susp_label = match (
            deep.and_then(|d| d.suspended_by.as_deref()),
            deep.and_then(|d| d.suspended_at.as_deref()),
        ) {
            (Some(by), Some(at)) => {
                let short_at = at.get(..10).unwrap_or(at);
                tr_fmt(
                    lang,
                    "flux.suspended_by_at",
                    &[("by", by), ("at", short_at)],
                )
            }
            (Some(by), None) => tr_fmt(lang, "flux.suspended_by", &[("by", by)]),
            (None, Some(at)) => {
                let short_at = at.get(..10).unwrap_or(at);
                tr_fmt(lang, "flux.suspended_at", &[("at", short_at)])
            }
            (None, None) => tr(lang, "kueue.state_suspended").to_owned(),
        };
        header = header.child(status_pill(
            &susp_label,
            StatusGlyph::Square,
            theme.k8s.pending,
            theme,
        ));
    }

    if let Some(d) = deep
        && d.has_revision_drift
    {
        header = header.child(status_pill(
            tr(lang, "flux.drift_badge"),
            StatusGlyph::Triangle,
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

    // FL-06: Applied vs Attempted revision drift line
    if let Some(d) = deep
        && d.has_revision_drift
    {
        let applied = d.last_applied_revision.as_deref().unwrap_or("none");
        let attempted = d.last_attempted_revision.as_deref().unwrap_or("none");
        meta = meta.child(
            text(tr_fmt(
                lang,
                "flux.applied_attempted",
                &[("applied", applied), ("attempted", attempted)],
            ))
            .font(theme.ty_mono_num)
            .color(theme.k8s.pending.fg)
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

    let key_pull = obj_key.clone();
    let key_reconcile = obj_key.clone();
    let key_force = obj_key.clone();
    let key_suspend = obj_key.clone();
    let key_inspect = obj_key;
    let suspend_target = !app.suspended;

    let is_external_artifact = deep
        .and_then(|d| d.source_ref_kind.as_deref())
        .is_some_and(|sk| sk == "ExternalArtifact");
    let source_suspended = deep.is_some_and(|d| d.source_suspended);
    let pull_disabled = read_only || app.suspended || source_suspended || is_external_artifact;
    let pull_help = if read_only {
        tr(lang, "flux.blocked_read_only")
    } else if is_external_artifact {
        tr(lang, "flux.pull_external_artifact_help")
    } else if app.suspended || source_suspended {
        tr(lang, "flux.pull_suspended_help")
    } else {
        tr(lang, "flux.pull_source_help")
    };

    let mut actions = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            Button::new(tr(lang, "flux.action_pull_source"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(pull_disabled)
                .help(pull_help)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestMutation(ConfirmActionKind::FluxPullSource {
                            key: key_pull.clone(),
                        }),
                    );
                })
                .build(k)
                .key(format!("{row_key}-pull")),
        )
        .child(
            Button::new(tr(lang, "flux.action_reconcile"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(read_only)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestMutation(ConfirmActionKind::GitOpsReconcile {
                            key: key_reconcile.clone(),
                            tool,
                        }),
                    );
                })
                .build(k)
                .key(format!("{row_key}-reconcile")),
        )
        .child(
            Button::new(tr(lang, "flux.action_force_sync"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(read_only)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestMutation(ConfirmActionKind::FluxForceSync {
                            key: key_force.clone(),
                        }),
                    );
                })
                .build(k)
                .key(format!("{row_key}-force-sync")),
        )
        .child(
            Button::new(if app.suspended {
                tr(lang, "flux.action_resume")
            } else {
                tr(lang, "flux.action_suspend")
            })
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .disabled(read_only)
            .help(if app.suspended {
                tr(lang, "flux.resume_help")
            } else {
                tr(lang, "flux.suspend_help")
            })
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::RequestMutation(ConfirmActionKind::GitOpsSuspend {
                        key: key_suspend.clone(),
                        tool,
                        suspend: suspend_target,
                    }),
                );
            })
            .build(k)
            .key(format!("{row_key}-suspend")),
        );

    if is_helm_release {
        let cluster_id = app.cluster_id.clone();
        let ns = app.namespace.clone();
        let name = app.name.clone();
        actions = actions.child(
            Button::new(tr(lang, "flux.open_decoded_helm"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::OpenDecodedHelmRelease {
                            cluster_id: cluster_id.clone(),
                            namespace: ns.clone(),
                            name: name.clone(),
                        },
                    );
                })
                .build(k)
                .key(format!("{row_key}-open-helm")),
        );
    }

    if let Some(d) = deep {
        let toggle_id = detail_id.clone();
        let details_count = d.conditions.len() + d.history.len() + d.values_from.len();
        actions = actions.child(
            Button::new(if is_expanded {
                tr_fmt(
                    lang,
                    "flux.hide_details",
                    &[("count", &details_count.to_string())],
                )
            } else {
                tr_fmt(
                    lang,
                    "flux.show_details",
                    &[("count", &details_count.to_string())],
                )
            })
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::ToggleFluxReconcilerExpanded(toggle_id.clone()),
                );
            })
            .build(k)
            .key(format!("{row_key}-toggle-details")),
        );
    }

    actions = actions.child(
        Button::new(tr(ctx.lang, "table.inspect"))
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
            .key(format!("{row_key}-inspect")),
    );

    let mut row_col = col()
        .key(row_key.clone())
        .w_full()
        .min_w(0.0)
        .py(4.0)
        .gap(6.0)
        .child(meta)
        .child(actions);

    // FL-03: Managed Inventory (always visible when non-empty!)
    if let Some(d) = deep
        && !d.inventory.is_empty()
    {
        row_col = row_col.child(render_managed_inventory_list(
            &row_key,
            &d.inventory,
            read_only,
            ctx,
        ));
    }

    // FL-06: Collapsible Deep-Dive (Conditions timeline, HelmRelease history + Diff, redacted valuesFrom)
    if let Some(d) = deep
        && is_expanded
    {
        row_col = row_col.child(render_reconciler_deep_dive(&row_key, app, d, ctx));
    }

    row_col
}

/// FL-03: Managed Inventory rows with live `kstatus` + quick `Logs` / `Restart` / `Inspect` actions.
fn render_managed_inventory_list<S: GuiHost>(
    row_key: &str,
    inventory: &[FluxManagedResourceStatus],
    read_only: bool,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;

    let mut box_el = col()
        .key(format!("{row_key}-inventory"))
        .w_full()
        .min_w(0.0)
        .pl(12.0)
        .py(6.0)
        .pr(8.0)
        .gap(4.0)
        .radius(6.0)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_weak)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .child(
                    text(tr(ctx.lang, "flux.inventory_title"))
                        .font(theme.ty_overline)
                        .color(k.c.text_muted),
                )
                .child(chip_pill(&inventory.len().to_string(), theme)),
        );

    for (idx, item) in inventory.iter().enumerate() {
        let colors = state_colors(&item.kstatus, item.health, false, theme);
        let qualified = if item.namespace.is_empty() {
            format!("{}/{}", item.kind, item.name)
        } else {
            format!("{}/{}/{}", item.kind, item.namespace, item.name)
        };
        let is_workload = matches!(
            item.kind.as_str(),
            "Deployment" | "StatefulSet" | "DaemonSet" | "Pod"
        );
        let can_restart = matches!(
            item.kind.as_str(),
            "Deployment" | "StatefulSet" | "DaemonSet"
        );

        let mut inv_row = row()
            .key(format!("{row_key}-inv-{idx}"))
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(status_pill(
                &item.kstatus,
                state_glyph(&item.kstatus, item.health, false),
                colors,
                theme,
            ))
            .child(
                text(qualified)
                    .font(theme.ty_mono_num)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            );
        if let Some(ready) = &item.ready_summary {
            inv_row = inv_row.child(chip_pill(ready, theme));
        }
        inv_row = inv_row.child(spacer());

        if let Some(obj_key) = item.object_key.clone() {
            if is_workload {
                let log_key = obj_key.clone();
                inv_row = inv_row.child(
                    Button::new(tr(ctx.lang, "nav.logs"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::StartLogsForKey {
                                    key: log_key.clone(),
                                    previous: false,
                                },
                            );
                        })
                        .build(k)
                        .key(format!("{row_key}-inv-{idx}-logs")),
                );
            }
            if can_restart {
                let restart_key = obj_key.clone();
                inv_row = inv_row.child(
                    Button::new(tr(ctx.lang, "daemon.btn.restart"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .disabled(read_only)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestMutation(ConfirmActionKind::RolloutRestart {
                                    key: restart_key.clone(),
                                }),
                            );
                        })
                        .build(k)
                        .key(format!("{row_key}-inv-{idx}-restart")),
                );
            }
            inv_row = inv_row.child(
                Button::new(tr(ctx.lang, "table.inspect"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::OpenInspector {
                                key: obj_key.clone(),
                                tab: InspectorTab::Overview,
                            },
                        );
                    })
                    .build(k)
                    .key(format!("{row_key}-inv-{idx}-inspect")),
            );
        }

        box_el = box_el.child(inv_row);
    }

    box_el
}

/// FL-06: Reconciliation History, Conditions Timeline, Metadata & Redacted `valuesFrom` Deep-Dive.
fn render_reconciler_deep_dive<S: GuiHost>(
    row_key: &str,
    app: &GitOpsAppSummary,
    deep: &FluxReconcilerDeepDive,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;

    let mut panel = col()
        .key(format!("{row_key}-deep-dive"))
        .w_full()
        .min_w(0.0)
        .padding(10.0)
        .gap(8.0)
        .radius(6.0)
        .fill(k.c.bg_deep)
        .border(1.0, k.c.border_weak);

    // Spec metadata chips
    let mut meta_chips = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y();
    if let Some(iv) = &deep.interval {
        meta_chips = meta_chips.child(chip_pill(
            &tr_fmt(ctx.lang, "flux.interval_chip", &[("val", iv)]),
            theme,
        ));
    }
    if let Some(to) = &deep.timeout {
        meta_chips = meta_chips.child(chip_pill(
            &tr_fmt(ctx.lang, "flux.timeout_chip", &[("val", to)]),
            theme,
        ));
    }
    if let Some(tns) = &deep.target_namespace {
        meta_chips = meta_chips.child(chip_pill(
            &tr_fmt(ctx.lang, "flux.target_ns_chip", &[("val", tns)]),
            theme,
        ));
    }
    if let Some(sa) = &deep.service_account {
        meta_chips = meta_chips.child(chip_pill(
            &tr_fmt(ctx.lang, "flux.sa_chip", &[("val", sa)]),
            theme,
        ));
    }
    panel = panel.child(meta_chips);

    // Conditions timeline
    if !deep.conditions.is_empty() {
        let mut cond_col = col().w_full().min_w(0.0).gap(4.0).child(
            text(tr(ctx.lang, "flux.conditions_title"))
                .font(theme.ty_overline)
                .color(k.c.text_muted),
        );
        for (c_idx, cond) in deep.conditions.iter().enumerate() {
            let c_col = state_colors(&cond.status, HealthLevel::Unknown, false, theme);
            let mut r = row()
                .key(format!("{row_key}-cond-{c_idx}"))
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(chip_pill(&cond.condition_type, theme))
                .child(status_pill(
                    &cond.status,
                    state_glyph(&cond.status, HealthLevel::Unknown, false),
                    c_col,
                    theme,
                ));
            if !cond.reason.is_empty() {
                r = r.child(chip_pill(&cond.reason, theme));
            }
            if let Some(ts) = &cond.last_transition_time {
                r = r.child(
                    text(ts.clone())
                        .font(theme.ty_mono_num)
                        .color(k.c.text_faint)
                        .shrink_by(0.0),
                );
            }
            cond_col = cond_col.child(r);
            if !cond.message.is_empty() {
                cond_col = cond_col.child(
                    text(cond.message.clone())
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                );
            }
        }
        panel = panel.child(cond_col);
    }

    // HelmRelease reconciliation history (`status.history[]`) + Diff Revisions
    if !deep.history.is_empty() {
        let mut hist_col = col().w_full().min_w(0.0).gap(4.0).child(
            text(tr(ctx.lang, "flux.history_title"))
                .font(theme.ty_overline)
                .color(k.c.text_muted),
        );
        for (h_idx, h) in deep.history.iter().enumerate() {
            let h_col = state_colors(&h.status, HealthLevel::Unknown, false, theme);
            let short_digest = h.config_digest.get(..16).unwrap_or(&h.config_digest);
            let mut h_row = row()
                .key(format!("{row_key}-hist-{h_idx}"))
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(chip_pill(&format!("v{}", h.version), theme))
                .child(status_pill(
                    &h.status,
                    state_glyph(&h.status, HealthLevel::Unknown, false),
                    h_col,
                    theme,
                ))
                .child(
                    text(format!("{}@{}", h.chart_name, h.chart_version))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                );
            if !h.app_version.is_empty() {
                h_row = h_row.child(chip_pill(
                    &tr_fmt(
                        ctx.lang,
                        "flux.app_version_chip",
                        &[("ver", &h.app_version)],
                    ),
                    theme,
                ));
            }
            if !short_digest.is_empty() {
                h_row = h_row.child(chip_pill(short_digest, theme));
            }
            if let Some(prev) = deep.history.get(h_idx + 1)
                && prev.version > 0
                && h.version > 0
            {
                let ns = app.namespace.clone();
                let name = app.name.clone();
                let from_rev = prev.version;
                let to_rev = h.version;
                h_row = h_row.child(spacer()).child(
                    Button::new(tr_fmt(
                        ctx.lang,
                        "flux.diff_revisions",
                        &[("from", &from_rev.to_string()), ("to", &to_rev.to_string())],
                    ))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::DiffHelmRevisions {
                                namespace: ns.clone(),
                                name: name.clone(),
                                from_rev,
                                to_rev,
                            },
                        );
                        dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Helm));
                    })
                    .build(k)
                    .key(format!("{row_key}-hist-diff-{h_idx}")),
                );
            }
            hist_col = hist_col.child(h_row);
        }
        panel = panel.child(hist_col);
    }

    // Redacted `spec.valuesFrom[]` + redacted inline `spec.values`
    if !deep.values_from.is_empty() || deep.inline_values_redacted.is_some() {
        let mut val_col = col().w_full().min_w(0.0).gap(4.0).child(
            text(tr(ctx.lang, "flux.values_redacted_title"))
                .font(theme.ty_overline)
                .color(k.c.text_muted),
        );
        for (v_idx, vf) in deep.values_from.iter().enumerate() {
            let is_secret = vf.kind.eq_ignore_ascii_case("secret");
            let vf_key = ObjectKey {
                cluster_id: app.cluster_id.clone(),
                kind: ResourceKindRef {
                    group: String::new(),
                    version: "v1".to_owned(),
                    kind: vf.kind.clone(),
                    plural: if is_secret {
                        "secrets".to_owned()
                    } else {
                        "configmaps".to_owned()
                    },
                    namespaced: true,
                    short_names: Vec::new(),
                    category: ResourceCategory::Config,
                },
                namespace: Some(vf.namespace.clone()),
                name: vf.name.clone(),
                uid: ResourceUid::default(),
            };
            val_col = val_col.child(
                row()
                    .key(format!("{row_key}-vf-{v_idx}"))
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(status_pill(
                        &vf.kind,
                        if is_secret {
                            StatusGlyph::Triangle
                        } else {
                            StatusGlyph::CircleDashed
                        },
                        if is_secret {
                            theme.k8s.pending
                        } else {
                            theme.k8s.neutral
                        },
                        theme,
                    ))
                    .child(
                        text(format!("{}/{} [{}]", vf.namespace, vf.name, vf.values_key))
                            .font(theme.ty_mono_num)
                            .color(k.c.text_base)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(
                        text(vf.redacted_note.clone())
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    )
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
                                        key: vf_key.clone(),
                                        tab: InspectorTab::Overview,
                                    },
                                );
                            })
                            .build(k)
                            .key(format!("{row_key}-vf-open-{v_idx}")),
                    ),
            );
        }
        if let Some(redacted_json) = &deep.inline_values_redacted {
            val_col = val_col.child(
                col()
                    .w_full()
                    .min_w(0.0)
                    .padding(8.0)
                    .radius(4.0)
                    .fill(k.c.layer_01)
                    .child(
                        text(redacted_json.clone())
                            .font(theme.ty_mono_num)
                            .color(k.c.text_muted)
                            .wrap()
                            .w_full()
                            .min_w(0.0),
                    ),
            );
        }
        panel = panel.child(val_col);
    }

    panel
}

/// FL-02: Conditional `ResourceSets` & `ResourceSetInputProviders` tab.
fn render_resource_sets<S: GuiHost>(
    report: &FluxDashboardReport,
    read_only: bool,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let mut out = col()
        .key("flux-resource-sets-tab")
        .w_full()
        .min_w(0.0)
        .gap(12.0);

    let mut rs_card = card_shell(theme).key("flux-rsets-card").gap(8.0).child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .center_y()
            .child(
                text(tr(ctx.lang, "flux.resource_sets_heading"))
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            )
            .child(chip_pill(&report.resource_sets.len().to_string(), theme)),
    );

    for (idx, rs) in report.resource_sets.iter().enumerate() {
        if idx > 0 {
            rs_card = rs_card.child(h_divider(k.c.border_weak));
        }
        rs_card = rs_card.child(render_resource_set_row(idx, rs, read_only, ctx));
    }
    out = out.child(rs_card);

    if !report.input_providers.is_empty() {
        let mut ip_card = card_shell(theme)
            .key("flux-input-providers-card")
            .gap(8.0)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .center_y()
                    .child(
                        text(tr(ctx.lang, "flux.input_providers_heading"))
                            .font(theme.ty_section)
                            .color(k.c.text_base)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(chip_pill(&report.input_providers.len().to_string(), theme)),
            );
        for (idx, ip) in report.input_providers.iter().enumerate() {
            if idx > 0 {
                ip_card = ip_card.child(h_divider(k.c.border_weak));
            }
            ip_card = ip_card.child(render_input_provider_row(idx, ip, read_only, ctx));
        }
        out = out.child(ip_card);
    }

    out
}

fn render_resource_set_row<S: GuiHost>(
    idx: usize,
    rs: &FluxResourceSetSummary,
    read_only: bool,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let row_key = format!("flux-rset-{idx}-{}", sanitize_key(&rs.name));
    let key_rec = rs.key.clone();
    let key_susp = rs.key.clone();
    let key_insp = rs.key.clone();
    let susp_target = !rs.suspended;

    let mut hdr = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(favorite_star_button(
            &format!("{row_key}-star"),
            rs.key.clone(),
            ctx,
        ))
        .child(
            text(format!("{}/{}", rs.namespace, rs.name))
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(status_pill(
            &rs.status,
            state_glyph(&rs.status, rs.health, rs.suspended),
            state_colors(&rs.status, rs.health, rs.suspended, theme),
            theme,
        ))
        .child(chip_pill(
            &tr_fmt(
                ctx.lang,
                "flux.inputs_count",
                &[("count", &rs.input_count.to_string())],
            ),
            theme,
        ));
    if !rs.providers.is_empty() {
        let provs = rs.providers.join(", ");
        hdr = hdr.child(chip_pill(
            &tr_fmt(ctx.lang, "flux.from_providers", &[("providers", &provs)]),
            theme,
        ));
    }
    if let Some(sched) = &rs.schedule {
        hdr = hdr.child(status_pill(
            &tr_fmt(ctx.lang, "flux.schedule_chip", &[("schedule", sched)]),
            StatusGlyph::CircleDashed,
            theme.k8s.neutral,
            theme,
        ));
    }

    let actions = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            Button::new(tr(ctx.lang, "flux.action_reconcile"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(read_only)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestMutation(ConfirmActionKind::GitOpsReconcile {
                            key: key_rec.clone(),
                            tool: GitOpsTool::FluxResourceSet,
                        }),
                    );
                })
                .build(k)
                .key(format!("{row_key}-reconcile")),
        )
        .child(
            Button::new(if rs.suspended {
                tr(ctx.lang, "flux.action_resume")
            } else {
                tr(ctx.lang, "flux.action_suspend")
            })
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .disabled(read_only)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::RequestMutation(ConfirmActionKind::GitOpsSuspend {
                        key: key_susp.clone(),
                        tool: GitOpsTool::FluxResourceSet,
                        suspend: susp_target,
                    }),
                );
            })
            .build(k)
            .key(format!("{row_key}-suspend")),
        )
        .child(
            Button::new(tr(ctx.lang, "table.inspect"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::OpenInspector {
                            key: key_insp.clone(),
                            tab: InspectorTab::Overview,
                        },
                    );
                })
                .build(k)
                .key(format!("{row_key}-inspect")),
        );

    let mut item = col()
        .key(row_key.clone())
        .w_full()
        .min_w(0.0)
        .py(4.0)
        .gap(5.0)
        .child(hdr);
    if let Some(msg) = rs.message.as_deref().filter(|m| !m.is_empty()) {
        item = item.child(
            text(msg)
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }
    item = item.child(actions);
    if !rs.inventory.is_empty() {
        item = item.child(render_managed_inventory_list(
            &row_key,
            &rs.inventory,
            read_only,
            ctx,
        ));
    }
    item
}

fn render_input_provider_row<S: GuiHost>(
    idx: usize,
    ip: &FluxInputProviderSummary,
    read_only: bool,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let key_rec = ip.key.clone();
    let key_insp = ip.key.clone();

    col()
        .key(format!("flux-rsip-{idx}-{}", sanitize_key(&ip.name)))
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
                .child(chip_pill(&ip.provider_type, theme))
                .child(
                    text(format!("{}/{}", ip.namespace, ip.name))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(status_pill(
                    &ip.status,
                    state_glyph(&ip.status, ip.health, ip.suspended),
                    state_colors(&ip.status, ip.health, ip.suspended, theme),
                    theme,
                ))
                .child(chip_pill(
                    &tr_fmt(
                        ctx.lang,
                        "flux.exported_count",
                        &[("count", &ip.exported_count.to_string())],
                    ),
                    theme,
                ))
                .child(spacer())
                .child(
                    Button::new(tr(ctx.lang, "flux.action_reconcile"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(read_only)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestMutation(ConfirmActionKind::GitOpsReconcile {
                                    key: key_rec.clone(),
                                    tool: GitOpsTool::FluxResourceSet,
                                }),
                            );
                        })
                        .build(k)
                        .key(format!("flux-rsip-{idx}-reconcile")),
                )
                .child(
                    Button::new(tr(ctx.lang, "table.inspect"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::OpenInspector {
                                    key: key_insp.clone(),
                                    tab: InspectorTab::Overview,
                                },
                            );
                        })
                        .build(k)
                        .key(format!("flux-rsip-{idx}-inspect")),
                ),
        )
        .child(
            text(ip.url.clone())
                .font(theme.ty_mono_num)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        )
}

/// FL-02: Conditional `Image Automation` tab (`ImageRepository` -> `ImagePolicy` -> `ImageUpdateAutomation`).
fn render_image_automations<S: GuiHost>(
    report: &FluxDashboardReport,
    read_only: bool,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let mut card = card_shell(theme)
        .key("flux-image-auto-table")
        .gap(8.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .child(
                    text(tr(ctx.lang, "flux.image_auto_heading"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(chip_pill(
                    &report.image_automations.len().to_string(),
                    theme,
                )),
        );

    for (idx, ia) in report.image_automations.iter().enumerate() {
        if idx > 0 {
            card = card.child(h_divider(k.c.border_weak));
        }
        card = card.child(render_image_auto_row(idx, ia, read_only, ctx));
    }
    card
}

fn render_image_auto_row<S: GuiHost>(
    idx: usize,
    ia: &FluxImageAutomationSummary,
    read_only: bool,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let row_key = format!("flux-img-{idx}-{}", sanitize_key(&ia.name));
    let key_rec = ia.key.clone();
    let key_susp = ia.key.clone();
    let key_insp = ia.key.clone();
    let susp_target = !ia.suspended;

    let mut hdr = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(favorite_star_button(
            &format!("{row_key}-star"),
            ia.key.clone(),
            ctx,
        ))
        .child(chip_pill(ia.kind.as_kind_str(), theme))
        .child(
            text(format!("{}/{}", ia.namespace, ia.name))
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(status_pill(
            &ia.status,
            state_glyph(&ia.status, ia.health, ia.suspended),
            state_colors(&ia.status, ia.health, ia.suspended, theme),
            theme,
        ));
    if let Some(tag) = &ia.latest_tag {
        hdr = hdr.child(status_pill(
            tag,
            StatusGlyph::CircleFilled,
            theme.k8s.running,
            theme,
        ));
    }
    hdr = hdr
        .child(spacer())
        .child(
            Button::new(tr(ctx.lang, "flux.action_reconcile"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(read_only)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestMutation(ConfirmActionKind::GitOpsReconcile {
                            key: key_rec.clone(),
                            tool: GitOpsTool::FluxImageAutomation,
                        }),
                    );
                })
                .build(k)
                .key(format!("{row_key}-reconcile")),
        )
        .child(
            Button::new(if ia.suspended {
                tr(ctx.lang, "flux.action_resume")
            } else {
                tr(ctx.lang, "flux.action_suspend")
            })
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .disabled(read_only)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::RequestMutation(ConfirmActionKind::GitOpsSuspend {
                        key: key_susp.clone(),
                        tool: GitOpsTool::FluxImageAutomation,
                        suspend: susp_target,
                    }),
                );
            })
            .build(k)
            .key(format!("{row_key}-suspend")),
        )
        .child(
            Button::new(tr(ctx.lang, "table.inspect"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::OpenInspector {
                            key: key_insp.clone(),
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
        .child(hdr);
    if !ia.detail.is_empty() {
        item = item.child(
            text(ia.detail.clone())
                .font(theme.ty_mono_num)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }
    if let Some(msg) = ia.message.as_deref().filter(|m| !m.is_empty()) {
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

fn render_notifications<S: GuiHost>(
    report: &FluxDashboardReport,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;

    if report.notifications.is_empty() {
        let dispatch = ctx.dispatch;
        return empty_state_with_action(
            Some(&ICON_FLUXCD),
            tr(ctx.lang, "flux.no_notifications_title"),
            tr(ctx.lang, "flux.no_notifications_body"),
            Some(tr(ctx.lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectFluxCd);
            }),
        );
    }

    let filtered: Vec<&FluxNotificationSummary> = report
        .notifications
        .iter()
        .filter(|n| {
            flux_item_matches_search_and_status(
                &n.name,
                &n.namespace,
                &n.detail,
                n.message.as_deref(),
                &n.status,
                n.health,
                n.suspended,
                ctx.gui.is_favorite(&n.key),
                &ctx.gui.flux_search_query,
                ctx.gui.flux_status_filter,
            )
        })
        .collect();

    let mut card = card_shell(theme)
        .key("flux-notifications-table")
        .gap(8.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .child(
                    text(tr(ctx.lang, "flux.tab_notifications"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(chip_pill(
                    &format!("{}/{}", filtered.len(), report.notifications.len()),
                    theme,
                )),
        )
        .child(render_flux_filter_bar(ctx, false));

    for (idx, notif) in filtered.iter().enumerate() {
        if idx > 0 {
            card = card.child(h_divider(k.c.border_weak));
        }
        card = card.child(render_notification_row(idx, notif, ctx));
    }
    card
}

fn render_notification_row<S: GuiHost>(
    idx: usize,
    notif: &FluxNotificationSummary,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let key = notif.key.clone();
    let row_key = format!(
        "flux-notif-{idx}-{}-{}",
        sanitize_key(&notif.namespace),
        sanitize_key(&notif.name)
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
                .child(chip_pill(notif.kind.as_kind_str(), theme))
                .child(chip_pill(&notif.api_version, theme))
                .child(
                    text(format!("{}/{}", notif.namespace, notif.name))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(status_pill(
                    &notif.status,
                    state_glyph(&notif.status, notif.health, notif.suspended),
                    state_colors(&notif.status, notif.health, notif.suspended, theme),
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
    if !notif.detail.trim().is_empty() {
        item = item.child(
            text(notif.detail.clone())
                .font(theme.ty_mono_num)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }
    if let Some(msg) = notif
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

/// FL-07 + FL-08: Sources tab with Search/Kind filter, Artifact Size, Digest, Reconcile & Suspend/Resume!
fn render_sources<S: GuiHost>(
    report: &FluxDashboardReport,
    read_only: bool,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;

    if report.sources.is_empty() {
        let dispatch = ctx.dispatch;
        return empty_state_with_action(
            Some(&ICON_FLUXCD),
            tr(ctx.lang, "flux.no_sources_title"),
            tr(ctx.lang, "flux.no_sources_body"),
            Some(tr(ctx.lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectFluxCd);
            }),
        );
    }

    let filtered: Vec<&FluxSourceSummary> = report
        .sources
        .iter()
        .filter(|src| {
            let kind_ok = ctx
                .gui
                .flux_source_kind_filter
                .as_deref()
                .is_none_or(|kf| kf == src.kind.as_kind_str());
            kind_ok
                && flux_item_matches_search_and_status(
                    &src.name,
                    &src.namespace,
                    src.revision.as_deref().unwrap_or(&src.reference),
                    src.message.as_deref(),
                    &src.status,
                    src.health,
                    src.suspended,
                    ctx.gui.is_favorite(&src.key),
                    &ctx.gui.flux_search_query,
                    ctx.gui.flux_status_filter,
                )
        })
        .collect();

    let mut card = card_shell(theme)
        .key("flux-sources-table")
        .gap(8.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .child(
                    text(tr(ctx.lang, "flux.tab_sources"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(chip_pill(
                    &format!("{}/{}", filtered.len(), report.sources.len()),
                    theme,
                )),
        )
        .child(render_flux_filter_bar(ctx, true));

    if filtered.is_empty() {
        card = card.child(
            text(tr(ctx.lang, "flux.no_sources_match"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
        return card;
    }

    for (idx, src) in filtered.iter().enumerate() {
        if idx > 0 {
            card = card.child(h_divider(k.c.border_weak));
        }
        card = card.child(render_source_row(idx, src, read_only, ctx));
    }
    card
}

fn render_source_row<S: GuiHost>(
    idx: usize,
    src: &FluxSourceSummary,
    read_only: bool,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let key_rec = src.key.clone();
    let key_susp = src.key.clone();
    let key_insp = src.key.clone();
    let susp_target = !src.suspended;
    let is_ext_artifact = src.kind == FluxSourceKind::ExternalArtifact;
    let row_key = format!(
        "flux-source-{idx}-{}-{}",
        sanitize_key(&src.namespace),
        sanitize_key(&src.name)
    );

    let mut header = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(favorite_star_button(
            &format!("{row_key}-star"),
            src.key.clone(),
            ctx,
        ))
        .child(chip_pill(src.kind.as_kind_str(), theme))
        .child(
            text(format!("{}/{}", src.namespace, src.name))
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(status_pill(
            &src.status,
            state_glyph(&src.status, src.health, src.suspended),
            state_colors(&src.status, src.health, src.suspended, theme),
            theme,
        ));
    if src.suspended {
        let susp_label = match src.suspended_by.as_deref() {
            Some(by) => tr_fmt(lang, "flux.suspended_by", &[("by", by)]),
            None => tr(lang, "kueue.state_suspended").to_owned(),
        };
        header = header.child(status_pill(
            &susp_label,
            StatusGlyph::Square,
            theme.k8s.pending,
            theme,
        ));
    }
    if let Some(sz) = src.artifact_size_bytes {
        header = header.child(chip_pill(&format_bytes(lang, sz), theme));
    }
    if !src.reference.trim().is_empty() {
        header = header.child(chip_pill(
            &tr_fmt(lang, "flux.ref_chip", &[("val", &src.reference)]),
            theme,
        ));
    }
    if let Some(rev) = src
        .revision
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty())
    {
        header = header.child(chip_pill(
            &tr_fmt(lang, "flux.rev_chip", &[("rev", rev)]),
            theme,
        ));
    }
    if let Some(digest) = src.artifact_digest.as_deref().filter(|d| !d.is_empty()) {
        let short = digest.get(..18).unwrap_or(digest);
        header = header.child(chip_pill(short, theme));
    }

    let actions = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            Button::new(tr(lang, "flux.action_reconcile"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(read_only || is_ext_artifact)
                .help(if is_ext_artifact {
                    tr(lang, "flux.ext_artifact_help")
                } else if read_only {
                    tr(lang, "flux.blocked_read_only")
                } else {
                    tr(lang, "flux.reconcile_source_help")
                })
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestMutation(ConfirmActionKind::GitOpsReconcile {
                            key: key_rec.clone(),
                            tool: GitOpsTool::FluxSource,
                        }),
                    );
                })
                .build(k)
                .key(format!("{row_key}-reconcile")),
        )
        .child(
            Button::new(if src.suspended {
                tr(lang, "flux.action_resume")
            } else {
                tr(lang, "flux.action_suspend")
            })
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .disabled(read_only || is_ext_artifact)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::RequestMutation(ConfirmActionKind::GitOpsSuspend {
                        key: key_susp.clone(),
                        tool: GitOpsTool::FluxSource,
                        suspend: susp_target,
                    }),
                );
            })
            .build(k)
            .key(format!("{row_key}-suspend")),
        )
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
                            key: key_insp.clone(),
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
        .gap(5.0)
        .child(header);
    if !src.url.trim().is_empty() {
        let meta_line = match src.last_updated.as_deref() {
            Some(ts) => tr_fmt(
                lang,
                "flux.source_updated",
                &[("url", &src.url), ("ts", ts)],
            ),
            None => src.url.clone(),
        };
        item = item.child(
            text(meta_line)
                .font(theme.ty_mono_num)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }
    if let Some(msg) = src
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
    item.child(actions)
}

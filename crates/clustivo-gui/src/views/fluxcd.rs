//! Auto-detected Flux CD view (`source/kustomize/helm/notification.toolkit.fluxcd.io`).
//!
//! Displays domain KPIs, interactive `Source → Reconciler` lineage graph, failed/suspended
//! reconcilers triage, recent Flux events, Helm Releases (with 1-click jump to decoded Helm
//! release), Kustomizations, Notifications, and Sources. All mutations route through
//! `GuiAction::RequestMutation(ConfirmActionKind::...)`.

use std::collections::{BTreeMap, BTreeSet};

use clustivo_i18n::{format_age, tr};
use clustivo_types::{
    FluxDashboardReport, FluxEventRow, FluxLineageEdge, FluxLineageNode, FluxNotificationSummary,
    FluxSourceSummary, GitOpsAppSummary, GitOpsTool, HealthLevel, ObjectKey, ResourceCategory,
    ResourceKindRef, ResourceUid,
};
use rune::{
    Color, El, LineCap, Path, ScrollSpec, Shape, Tx, canvas_with, col, el, row, spacer, text,
};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, StateColors};

use crate::host::GuiHost;
use crate::state::{ActiveView, ConfirmActionKind, FluxCdSubTab, GuiAction, InspectorTab};
use crate::theme::ClustivoTheme;
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, h_divider, status_pill, view_header,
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
        || health == HealthLevel::Error
    {
        theme.k8s.failed
    } else if lower.contains("reconcil")
        || lower.contains("progress")
        || lower.contains("pend")
        || lower.contains("suspend")
        || health == HealthLevel::Pending
        || health == HealthLevel::Warning
    {
        theme.k8s.pending
    } else if lower.contains("ready")
        || lower.contains("sync")
        || lower.contains("healthy")
        || lower.contains("true")
        || lower.contains("succeed")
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

    el().key(key.to_owned())
        .role("progressbar")
        .label("Ready")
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
                .child(text("Ready").font(theme.ty_overline).color(sub_color)),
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
        .min_w(150.0)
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
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
        .padding(16.0)
        .gap(12.0)
        .child(view_header("Flux CD", "GitOps Toolkit", None, theme))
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
                    text("No *.toolkit.fluxcd.io CRDs were detected on this cluster. Clustivo stays 100% agentless and activates this module automatically when Flux CD is installed.")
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
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
        .padding(16.0)
        .gap(12.0)
        .child(view_header(
            "Flux CD",
            "GitOps Toolkit",
            Some(refresh_btn),
            theme,
        ));

    let Some(report) = report_opt else {
        return root.child(empty_state(
            "Flux CD",
            "No Flux CD snapshot loaded yet. Click Refresh to inspect sources, reconcilers, lineage, and notifications.",
            theme,
        ));
    };

    let active_tab = gui.fluxcd_sub_tab;
    let tab_bar = row()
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
            "flux-tab-helm-releases",
            tr(lang, "flux.tab_helm_releases"),
            Some(report.kpis.helm_releases_total),
            active_tab == FluxCdSubTab::HelmReleases,
            FluxCdSubTab::HelmReleases,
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
            "flux-tab-notifications",
            tr(lang, "flux.tab_notifications"),
            Some(report.kpis.notifications_total),
            active_tab == FluxCdSubTab::Notifications,
            FluxCdSubTab::Notifications,
            ctx,
        ))
        .child(tab_button(
            "flux-tab-sources",
            tr(lang, "flux.tab_sources"),
            Some(report.kpis.sources_total),
            active_tab == FluxCdSubTab::Sources,
            FluxCdSubTab::Sources,
            ctx,
        ));

    root = root.child(tab_bar);

    let read_only = gui.is_read_only(gui.active_cluster.as_ref());
    let body = match active_tab {
        FluxCdSubTab::Dashboard => render_dashboard(report, read_only, ctx),
        FluxCdSubTab::HelmReleases => render_reconcilers(
            "flux-helm-releases-table",
            tr(lang, "flux.tab_helm_releases"),
            &report.helm_releases,
            true,
            read_only,
            ctx,
        ),
        FluxCdSubTab::Kustomizations => render_reconcilers(
            "flux-kustomizations-table",
            tr(lang, "flux.tab_kustomizations"),
            &report.kustomizations,
            false,
            read_only,
            ctx,
        ),
        FluxCdSubTab::Notifications => render_notifications(report, ctx),
        FluxCdSubTab::Sources => render_sources(report, ctx),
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
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SetFluxCdSubTab(tab));
        })
        .build(&ctx.theme.kit)
        .key(key.to_owned())
}

fn render_dashboard<S: GuiHost>(
    report: &FluxDashboardReport,
    read_only: bool,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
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
                theme,
            ))
            .child(
                row()
                    .grow(1.0)
                    .min_w(260.0)
                    .gap(8.0)
                    .flex_wrap()
                    .shrink()
                    .child(domain_kpi_card(
                        "flux-kpi-sources",
                        "Sources",
                        kpis.sources_total,
                        format!(
                            "{} ready · {} fail · {} susp",
                            kpis.sources_ready, kpis.sources_failed, kpis.sources_suspended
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
                        "Kustomizations",
                        kpis.kustomizations_total,
                        format!(
                            "{} ready · {} rec · {} fail · {} susp",
                            kpis.kustomizations_ready,
                            kpis.kustomizations_reconciling,
                            kpis.kustomizations_failed,
                            kpis.kustomizations_suspended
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
                        "Helm Releases",
                        kpis.helm_releases_total,
                        format!(
                            "{} ready · {} fail · {} susp",
                            kpis.helm_releases_ready,
                            kpis.helm_releases_failed,
                            kpis.helm_releases_suspended
                        ),
                        hr_accent,
                        vec![
                            (kpis.helm_releases_ready, theme.k8s.running.fg),
                            (kpis.helm_releases_suspended, theme.k8s.pending.fg),
                            (kpis.helm_releases_failed, theme.k8s.failed.fg),
                        ],
                        theme,
                    ))
                    .child(domain_kpi_card(
                        "flux-kpi-notifications",
                        "Notifications",
                        kpis.notifications_total,
                        "Alerts, Providers & Receivers".to_owned(),
                        theme.k8s.neutral,
                        vec![(kpis.notifications_total, k.c.info.fg)],
                        theme,
                    )),
            ),
    );

    // Source -> Reconciler Lineage card
    let lineage_card = render_lineage_card(report, ctx);

    // Failed / Suspended reconcilers triage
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
                    text("Failed & Suspended Reconcilers")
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
            text("All Flux Kustomizations and HelmReleases are healthy and active.")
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
                app,
                is_helm,
                read_only,
                ctx,
            ));
        }
    }

    // Recent Flux Events
    let mut events_card = card_shell(theme).key("flux-recent-events").gap(8.0).child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                text("Recent Flux Events")
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            )
            .child(chip_pill(&report.recent_events.len().to_string(), theme)),
    );
    if report.recent_events.is_empty() {
        events_card = events_card.child(
            text("No recent Flux controller events captured.")
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for (idx, ev) in report.recent_events.iter().enumerate() {
            if idx > 0 {
                events_card = events_card.child(h_divider(k.c.border_weak));
            }
            events_card = events_card.child(render_event_row(idx, ev, ctx));
        }
    }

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
    let lineage = &report.lineage;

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
            .child(chip_pill(&format!("{} nodes", lineage.nodes.len()), theme))
            .child(chip_pill(&format!("{} edges", lineage.edges.len()), theme)),
    );

    if lineage.nodes.is_empty() {
        return card.child(
            text("No Source → Reconciler lineage relationships discovered yet.")
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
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
        // Fallback when graph is purely cyclic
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
        content = content
            .child(
                text("↳")
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .shrink_by(0.0),
            )
            .child(chip_pill(rel, theme));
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
        .child(status_pill(&node.status, colors, theme));
    if node.suspended {
        content = content.child(status_pill("Suspended", theme.k8s.pending, theme));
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
        Button::new("Inspect")
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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

fn render_event_row<S: GuiHost>(idx: usize, ev: &FluxEventRow, ctx: &ViewRenderCtx<'_, S>) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let age = if ev.timestamp_epoch_ms > 0 {
        format_age(
            ctx.lang,
            ev.timestamp_epoch_ms,
            ctx.now_ms.max(ev.timestamp_epoch_ms),
        )
    } else {
        "—".to_owned()
    };
    let ev_colors = if ev.event_type.eq_ignore_ascii_case("warning")
        || ev.event_type.eq_ignore_ascii_case("error")
    {
        theme.k8s.pending
    } else {
        theme.k8s.neutral
    };
    let target = match &ev.involved_namespace {
        Some(ns) if !ns.is_empty() => format!("{}: {ns}/{}", ev.involved_kind, ev.involved_name),
        _ => format!("{}: {}", ev.involved_kind, ev.involved_name),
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
                .child(status_pill(&ev.event_type, ev_colors, theme))
                .child(chip_pill(&ev.reason, theme))
                .child(
                    text(target)
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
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

fn render_reconcilers<S: GuiHost>(
    key: &str,
    title: &str,
    apps: &[GitOpsAppSummary],
    is_helm_release: bool,
    read_only: bool,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;

    if apps.is_empty() {
        return empty_state(title, "No objects detected in the selected scope.", theme);
    }

    let mut card = card_shell(theme).key(key.to_owned()).gap(8.0).child(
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
            .child(chip_pill(&apps.len().to_string(), theme)),
    );

    for (idx, app) in apps.iter().enumerate() {
        if idx > 0 {
            card = card.child(h_divider(k.c.border_weak));
        }
        card = card.child(render_reconciler_row(
            key,
            idx,
            app,
            is_helm_release,
            read_only,
            ctx,
        ));
    }
    card
}

fn render_reconciler_row<S: GuiHost>(
    prefix: &str,
    idx: usize,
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
            state_colors(&app.sync_status, HealthLevel::Unknown, false, theme),
            theme,
        ))
        .child(status_pill(
            &app.health_status,
            state_colors(
                &app.health_status,
                HealthLevel::Unknown,
                app.suspended,
                theme,
            ),
            theme,
        ));

    if app.suspended {
        header = header.child(status_pill("Suspended", theme.k8s.pending, theme));
    }
    if !app.revision.trim().is_empty() {
        header = header.child(chip_pill(&format!("rev: {}", app.revision), theme));
    }

    let mut meta = col().w_full().min_w(0.0).gap(4.0).child(header);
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

    let key_reconcile = obj_key.clone();
    let key_force = obj_key.clone();
    let key_suspend = obj_key.clone();
    let key_inspect = obj_key;
    let suspend_target = !app.suspended;

    let mut actions = row()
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
                .disabled(read_only)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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

    actions = actions.child(
        Button::new("Inspect")
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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

    col()
        .key(row_key)
        .w_full()
        .min_w(0.0)
        .py(4.0)
        .gap(6.0)
        .child(meta)
        .child(actions)
}

fn render_notifications<S: GuiHost>(
    report: &FluxDashboardReport,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;

    if report.notifications.is_empty() {
        return empty_state(
            "No Notifications",
            "No Flux Alert, Provider, or Receiver objects detected.",
            theme,
        );
    }

    let mut card = card_shell(theme)
        .key("flux-notifications-table")
        .gap(8.0)
        .child(
            text(tr(ctx.lang, "flux.tab_notifications"))
                .font(theme.ty_section)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        );

    for (idx, notif) in report.notifications.iter().enumerate() {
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
                    state_colors(&notif.status, notif.health, notif.suspended, theme),
                    theme,
                ))
                .child(spacer())
                .child(
                    Button::new("Inspect")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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

fn render_sources<S: GuiHost>(report: &FluxDashboardReport, ctx: &ViewRenderCtx<'_, S>) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;

    if report.sources.is_empty() {
        return empty_state(
            "No Sources",
            "No GitRepository, HelmRepository, HelmChart, OCIRepository, or Bucket objects detected.",
            theme,
        );
    }

    let mut card = card_shell(theme).key("flux-sources-table").gap(8.0).child(
        text(tr(ctx.lang, "flux.tab_sources"))
            .font(theme.ty_section)
            .color(k.c.text_base)
            .truncate()
            .shrink()
            .min_w(0.0),
    );

    for (idx, src) in report.sources.iter().enumerate() {
        if idx > 0 {
            card = card.child(h_divider(k.c.border_weak));
        }
        card = card.child(render_source_row(idx, src, ctx));
    }
    card
}

fn render_source_row<S: GuiHost>(
    idx: usize,
    src: &FluxSourceSummary,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let key = src.key.clone();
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
        .child(chip_pill(src.kind.as_kind_str(), theme))
        .child(chip_pill(&src.api_version, theme))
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
            state_colors(&src.status, src.health, src.suspended, theme),
            theme,
        ));
    if src.suspended {
        header = header.child(status_pill("Suspended", theme.k8s.pending, theme));
    }
    if !src.reference.trim().is_empty() {
        header = header.child(chip_pill(&format!("ref: {}", src.reference), theme));
    }
    if let Some(rev) = src
        .revision
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty())
    {
        header = header.child(chip_pill(&format!("rev: {rev}"), theme));
    }
    header = header.child(spacer()).child(
        Button::new("Inspect")
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
    if !src.url.trim().is_empty() {
        item = item.child(
            text(src.url.clone())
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
    item
}

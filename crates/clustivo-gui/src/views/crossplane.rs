//! Crossplane Composition / Claim / XR / Pipeline Function / Managed Resource DAG Debugger
//! (`:crossplane`).
//!
//! Features:
//! - Summary KPI strip (Providers, Functions, XRDs, Claims, XRs, Managed, Orphaned/Stuck/Paused)
//! - Interactive `ZoomPan` DAG canvas (`Claim -> XR -> Composition -> Pipeline Steps / Functions -> Managed -> ProviderConfig / Provider`)
//! - Propagated root-cause error highlighting & degraded path indicators
//! - Step/Function pipeline inspector, Condition & Event drill-down
//! - Filters (search, readiness, XRD/Provider), SafetyGuard-gated Pause/Resume/Reconcile,
//!   and Jump-to-Inspect links.

use std::collections::{BTreeSet, HashMap};

use clustivo_i18n::{tr, tr_fmt};
use clustivo_types::{
    CrossplaneCompositionSummary, CrossplaneMutationAction, CrossplaneNode, CrossplaneNodeKind,
    CrossplanePackageSummary, CrossplaneRelationKind, CrossplaneReport, CrossplaneXrdSummary,
    HealthLevel, Language,
};
use rune::{Color, El, LineCap, ScrollSpec, Shape, Tx, canvas, col, el, row, spacer, text};
use rune_kit::zoom_pan::Canvas;
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, StateColors, TextInput};

use crate::components::skeleton::{skeleton_card, skeleton_table_rows};
use crate::components::status::{StatusGlyph, status_pill};
use crate::components::workbench::{KpiItem, empty_state_with_action, kpi_strip, workbench_header};
use crate::host::GuiHost;
use crate::sidebar_icons::ICON_CRD;
use crate::state::{CrossplaneReadinessFilter, CrossplaneSubTab, GuiAction, InspectorTab};
use crate::theme::{ClustivoTheme, spacing};
use crate::views::{ViewRenderCtx, card_shell, chip_pill, h_divider};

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
        "node".to_owned()
    } else {
        cleaned
    }
}

fn node_colors(node: &CrossplaneNode, theme: &ClustivoTheme) -> StateColors {
    if node.health == HealthLevel::Error {
        theme.k8s.failed
    } else if node.orphaned || node.paused || node.health == HealthLevel::Warning {
        theme.k8s.pending
    } else if node.health == HealthLevel::Healthy {
        theme.k8s.running
    } else {
        theme.k8s.neutral
    }
}

fn health_colors(h: HealthLevel, theme: &ClustivoTheme) -> StateColors {
    match h {
        HealthLevel::Healthy => theme.k8s.running,
        HealthLevel::Warning | HealthLevel::Pending => theme.k8s.pending,
        HealthLevel::Error => theme.k8s.failed,
        HealthLevel::Unknown => theme.k8s.neutral,
    }
}

fn health_glyph(h: HealthLevel) -> StatusGlyph {
    match h {
        HealthLevel::Healthy => StatusGlyph::CircleFilled,
        HealthLevel::Warning | HealthLevel::Pending => StatusGlyph::Triangle,
        HealthLevel::Error => StatusGlyph::Diamond,
        HealthLevel::Unknown => StatusGlyph::CircleDashed,
    }
}

fn node_glyph(node: &CrossplaneNode) -> StatusGlyph {
    if node.health == HealthLevel::Error {
        StatusGlyph::Diamond
    } else if node.orphaned || node.paused || node.health == HealthLevel::Warning {
        StatusGlyph::Triangle
    } else if node.health == HealthLevel::Healthy {
        StatusGlyph::CircleFilled
    } else {
        StatusGlyph::CircleDashed
    }
}

fn edge_color(rel: CrossplaneRelationKind, degraded: bool, theme: &ClustivoTheme) -> Color {
    if degraded {
        return theme.k8s.failed.fg;
    }
    let k = &theme.kit;
    match rel {
        CrossplaneRelationKind::ClaimToXr => k.c.info.fg,
        CrossplaneRelationKind::XrToComposition => k.c.info.fg,
        CrossplaneRelationKind::CompositionToStep | CrossplaneRelationKind::StepToFunction => {
            theme.k8s.pending.fg
        }
        CrossplaneRelationKind::XrToManaged | CrossplaneRelationKind::StepToManaged => {
            theme.k8s.running.fg
        }
        CrossplaneRelationKind::ManagedToProviderConfig
        | CrossplaneRelationKind::ProviderConfigToProvider
        | CrossplaneRelationKind::XrdDefinesXr => k.c.text_muted,
    }
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let tab_bar = row()
        .gap(4.0)
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .center_y()
        .child(tab_btn(
            tr(lang, "crossplane.tab_dag"),
            CrossplaneSubTab::Dag,
            gui.crossplane_sub_tab == CrossplaneSubTab::Dag,
            theme,
            dispatch,
        ))
        .child(tab_btn(
            tr(lang, "crossplane.tab_pipeline"),
            CrossplaneSubTab::PipelinesAndPackages,
            gui.crossplane_sub_tab == CrossplaneSubTab::PipelinesAndPackages,
            theme,
            dispatch,
        ))
        .child(tab_btn(
            tr(lang, "crossplane.tab_xrds"),
            CrossplaneSubTab::XrdsAndCompositions,
            gui.crossplane_sub_tab == CrossplaneSubTab::XrdsAndCompositions,
            theme,
            dispatch,
        ))
        .child(
            Button::new(tr(lang, "shell.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::InspectCrossplane);
                })
                .build(k)
                .key("crossplane-refresh-btn"),
        );

    let mut root = col()
        .key("crossplane-view")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(spacing::XL)
        .gap(spacing::MD)
        .child(workbench_header(
            tr(lang, "nav.crossplane"),
            tr(lang, "crossplane.subtitle"),
            Some(&ICON_CRD),
            Some(tab_bar),
            theme,
        ));

    let Some(report) = gui
        .active_cluster_state()
        .and_then(|c| c.crossplane.as_ref())
    else {
        return root.child(
            col()
                .key("crossplane-loading-skeleton")
                .w_full()
                .min_w(0.0)
                .gap(spacing::MD)
                .child(skeleton_card(
                    ctx.reduced_motion,
                    theme,
                    tr(lang, "crossplane.loading_dag"),
                ))
                .child(skeleton_table_rows(
                    5,
                    ctx.reduced_motion,
                    theme,
                    tr(lang, "crossplane.scanning"),
                )),
        );
    };

    if !report.installed {
        return root.child(empty_state_with_action(
            Some(&ICON_CRD),
            tr(lang, "crossplane.not_installed_title"),
            tr(lang, "crossplane.not_installed_body"),
            Some(tr(lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectCrossplane);
            }),
        ));
    }

    // 1. Summary KPI Strip
    let kpis = &report.kpis;
    let providers_val = format!("{}/{}", kpis.providers_healthy, kpis.providers_total);
    let functions_val = format!("{}/{}", kpis.functions_healthy, kpis.functions_total);
    let xrds_val = kpis.xrds_total.to_string();
    let claims_val = format!("{}/{}", kpis.claims_ready, kpis.claims_total);
    let xrs_val = format!("{}/{}", kpis.xrs_ready, kpis.xrs_total);
    let managed_val = format!("{}/{}", kpis.managed_ready, kpis.managed_total);
    let kpi_items = [
        KpiItem {
            key: "xp-kpi-providers",
            label: tr(lang, "crossplane.kpi_providers"),
            value: &providers_val,
            value_color: Some(if kpis.providers_healthy == kpis.providers_total {
                theme.k8s.running.fg
            } else {
                theme.k8s.failed.fg
            }),
            active: kpis.providers_healthy < kpis.providers_total,
        },
        KpiItem {
            key: "xp-kpi-functions",
            label: tr(lang, "crossplane.kpi_functions"),
            value: &functions_val,
            value_color: Some(if kpis.functions_healthy == kpis.functions_total {
                theme.k8s.running.fg
            } else {
                theme.k8s.failed.fg
            }),
            active: kpis.functions_healthy < kpis.functions_total,
        },
        KpiItem {
            key: "xp-kpi-xrds",
            label: tr(lang, "crossplane.kpi_xrds"),
            value: &xrds_val,
            value_color: Some(k.c.info.fg),
            active: false,
        },
        KpiItem {
            key: "xp-kpi-claims",
            label: tr(lang, "crossplane.kpi_claims"),
            value: &claims_val,
            value_color: Some(if kpis.claims_ready == kpis.claims_total {
                theme.k8s.running.fg
            } else {
                theme.k8s.failed.fg
            }),
            active: kpis.claims_ready < kpis.claims_total,
        },
        KpiItem {
            key: "xp-kpi-xrs",
            label: tr(lang, "crossplane.kpi_xrs"),
            value: &xrs_val,
            value_color: Some(if kpis.xrs_ready == kpis.xrs_total {
                theme.k8s.running.fg
            } else {
                theme.k8s.failed.fg
            }),
            active: kpis.xrs_ready < kpis.xrs_total,
        },
        KpiItem {
            key: "xp-kpi-managed",
            label: tr(lang, "crossplane.kpi_managed"),
            value: &managed_val,
            value_color: Some(
                if kpis.orphaned_count > 0 || kpis.managed_ready < kpis.managed_total {
                    theme.k8s.pending.fg
                } else {
                    theme.k8s.running.fg
                },
            ),
            active: kpis.orphaned_count > 0,
        },
    ];
    let strip = kpi_strip(&kpi_items, theme).key("crossplane-kpi-strip");
    root = root.child(strip);

    // Cycle warnings banner (if any)
    if !report.cycle_warnings.is_empty() {
        let mut warn = col()
            .w_full()
            .min_w(0.0)
            .padding(8.0)
            .gap(4.0)
            .radius(6.0)
            .fill(theme.k8s.failed.bg)
            .border(1.0, theme.k8s.failed.border);
        for w in report.cycle_warnings.iter().take(3) {
            warn = warn.child(
                text(w.clone())
                    .font(k.ty.small_medium)
                    .color(theme.k8s.failed.fg)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }
        root = root.child(warn);
    }

    match gui.crossplane_sub_tab {
        CrossplaneSubTab::Dag => {
            root = root.child(render_dag_tab(report, ctx));
        }
        CrossplaneSubTab::PipelinesAndPackages => {
            root = root.child(render_pipelines_and_packages_tab(report, ctx));
        }
        CrossplaneSubTab::XrdsAndCompositions => {
            root = root.child(render_xrds_and_compositions_tab(report, ctx));
        }
    }

    root
}

fn tab_btn<S: GuiHost>(
    label: &str,
    tab: CrossplaneSubTab,
    active: bool,
    theme: &ClustivoTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    Button::new(label)
        .variant(if active {
            ButtonVariant::Submit
        } else {
            ButtonVariant::Outline
        })
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SetCrossplaneSubTab(tab));
        })
        .build(k)
        .key(format!("crossplane-tab-{tab:?}"))
}

fn render_dag_tab<S: GuiHost>(report: &CrossplaneReport, ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    // Filter Bar: search + readiness + provider/XRD filter pills + zoom controls
    let search_input = TextInput::new(&gui.widgets.crossplane_search_edit)
        .placeholder(tr(lang, "crossplane.search_placeholder"))
        .label(tr(lang, "crossplane.search_label"))
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.crossplane_search_edit)
        .build(k)
        .key("crossplane-search-input")
        .w(188.0)
        .shrink()
        .min_w(130.0);

    let mut filter_bar = row()
        .key("crossplane-filter-bar")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(search_input);

    for (rf, label) in [
        (
            CrossplaneReadinessFilter::All,
            tr(lang, "timeline.filter_all"),
        ),
        (CrossplaneReadinessFilter::Ready, tr(lang, "col.ready")),
        (
            CrossplaneReadinessFilter::Degraded,
            tr(lang, "autoscaling.status_degraded"),
        ),
        (
            CrossplaneReadinessFilter::Orphaned,
            tr(lang, "crossplane.filter_orphaned"),
        ),
    ] {
        let active = gui.crossplane_readiness_filter == rf;
        filter_bar = filter_bar.child(
            Button::new(label)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetCrossplaneReadinessFilter(rf));
                })
                .build(k)
                .key(format!("crossplane-filter-{rf:?}")),
        );
    }

    // Provider / XRD scope pills
    let mut scope_options: Vec<String> = Vec::new();
    let mut seen_scopes = BTreeSet::new();
    for p in &report.providers {
        if seen_scopes.insert(p.name.clone()) {
            scope_options.push(p.name.clone());
        }
    }
    for x in &report.xrds {
        if seen_scopes.insert(x.kind.clone()) {
            scope_options.push(x.kind.clone());
        }
    }
    if !scope_options.is_empty() {
        let is_all = gui.crossplane_scope_filter.is_none();
        filter_bar = filter_bar.child(
            Button::new(tr(lang, "crossplane.all_scopes"))
                .variant(if is_all {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetCrossplaneScopeFilter(None));
                })
                .build(k),
        );
        for sc in scope_options.into_iter().take(2) {
            let active = gui.crossplane_scope_filter.as_deref() == Some(sc.as_str());
            let sc_click = sc.clone();
            filter_bar = filter_bar.child(
                Button::new(sc)
                    .variant(if active {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Ghost
                    })
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::SetCrossplaneScopeFilter(Some(sc_click.clone())),
                        );
                    })
                    .build(k),
            );
        }
    }

    // Zoom controls
    let zoom_pct = (gui.widgets.crossplane_zoom.scale() * 100.0).round() as i32;
    filter_bar = filter_bar.child(spacer()).child(
        row()
            .gap(4.0)
            .center_y()
            .shrink()
            .child(
                Button::new("-")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        s.gui_mut().widgets.crossplane_zoom.zoom_by(0.85, tx);
                    })
                    .build(k)
                    .key("crossplane-zoom-out"),
            )
            .child(
                text(format!("{zoom_pct}%"))
                    .font(theme.ty_mono_num)
                    .color(k.c.text_muted),
            )
            .child(
                Button::new("+")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        s.gui_mut().widgets.crossplane_zoom.zoom_by(1.18, tx);
                    })
                    .build(k)
                    .key("crossplane-zoom-in"),
            )
            .child(
                Button::new(tr(lang, "crossplane.zoom_fit"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        s.gui_mut().widgets.crossplane_zoom.fit(tx);
                    })
                    .build(k)
                    .key("crossplane-zoom-reset"),
            ),
    );

    // Filter nodes
    let query = gui
        .widgets
        .crossplane_search_edit
        .text
        .trim()
        .to_ascii_lowercase();
    let scope_filter = gui
        .crossplane_scope_filter
        .as_deref()
        .map(str::to_ascii_lowercase);
    let visible_ids: BTreeSet<String> = report
        .nodes
        .iter()
        .filter(|n| {
            let match_readiness = match gui.crossplane_readiness_filter {
                CrossplaneReadinessFilter::All => true,
                CrossplaneReadinessFilter::Ready => n.health == HealthLevel::Healthy && !n.orphaned,
                CrossplaneReadinessFilter::Degraded => {
                    matches!(n.health, HealthLevel::Error | HealthLevel::Warning) || n.stuck
                }
                CrossplaneReadinessFilter::Orphaned => n.orphaned,
            };
            if !match_readiness {
                return false;
            }
            if let Some(sc) = &scope_filter {
                let hay = format!(
                    "{} {} {} {} {}",
                    n.name,
                    n.resource_kind,
                    n.provider.as_deref().unwrap_or(""),
                    n.xrd_name.as_deref().unwrap_or(""),
                    n.composition_name.as_deref().unwrap_or("")
                )
                .to_ascii_lowercase();
                if !hay.contains(sc.as_str()) {
                    return false;
                }
            }
            if !query.is_empty() {
                let hay = format!(
                    "{} {} {} {} {} {}",
                    n.name,
                    n.resource_kind,
                    n.namespace.as_deref().unwrap_or(""),
                    n.provider.as_deref().unwrap_or(""),
                    n.composition_name.as_deref().unwrap_or(""),
                    n.propagated_error.as_deref().unwrap_or("")
                )
                .to_ascii_lowercase();
                if !hay.contains(&query) {
                    return false;
                }
            }
            true
        })
        .map(|n| n.id.clone())
        .collect();

    // Pick selected node (default to first degraded Claim/Managed node or first node)
    let selected_node = gui
        .crossplane_selected_node_id
        .as_deref()
        .and_then(|id| report.nodes.iter().find(|n| n.id == id))
        .or_else(|| {
            report
                .nodes
                .iter()
                .find(|n| n.health == HealthLevel::Error && n.kind == CrossplaneNodeKind::Claim)
        })
        .or_else(|| {
            report
                .nodes
                .iter()
                .find(|n| visible_ids.contains(&n.id))
                .or_else(|| report.nodes.first())
        });

    let canvas_el = build_crossplane_canvas(report, &visible_ids, selected_node, ctx);
    let drilldown_el = render_selected_node_drilldown(report, selected_node, ctx);

    col()
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .min_h(0.0)
        .gap(10.0)
        .child(filter_bar)
        .child(
            col()
                .key("crossplane-dag-canvas-frame")
                .w_full()
                .grow(1.0)
                .min_w(0.0)
                .min_h(230.0)
                .radius(8.0)
                .fill(k.c.bg_deep)
                .border(1.0, k.c.border_weak)
                .clip_soft(0.0)
                .child(canvas_el),
        )
        .child(drilldown_el)
}

fn build_crossplane_canvas<S: GuiHost>(
    report: &CrossplaneReport,
    visible_ids: &BTreeSet<String>,
    selected_node: Option<&CrossplaneNode>,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;

    let mut pos_by_id: HashMap<&str, (f32, f32, f32, f32)> = HashMap::new();
    let mut layer_x: HashMap<usize, f32> = HashMap::new();
    let mut max_x = 960.0_f32;
    let mut max_y = 360.0_f32;

    for node in &report.nodes {
        let w = node.w.max(200.0);
        let h = node.h.max(70.0);
        pos_by_id.insert(node.id.as_str(), (node.x, node.y, w, h));
        layer_x.entry(node.layer).or_insert(node.x);
        max_x = max_x.max(node.x + w + 48.0);
        max_y = max_y.max(node.y + h + 48.0);
    }
    let content_size = [max_x.max(920.0), max_y.max(360.0)];

    // Layer 1: Directional edges + column guide lines
    let mut shape = Shape::new();
    for (&_layer, &lx) in &layer_x {
        shape = shape.stroke_with(
            vec![[lx - 12.0, 12.0], [lx - 12.0, content_size[1] - 12.0]],
            false,
            1.0,
            LineCap::Round,
            k.c.border_weak.alpha(0.35),
        );
    }

    for edge in &report.edges {
        let (Some(&(fx, fy, fw, fh)), Some(&(tx, ty, _tw, th))) = (
            pos_by_id.get(edge.from.as_str()),
            pos_by_id.get(edge.to.as_str()),
        ) else {
            continue;
        };
        let both_vis = visible_ids.contains(&edge.from) && visible_ids.contains(&edge.to);
        let base_col = edge_color(edge.relation, edge.degraded, theme);
        let col = if both_vis {
            base_col
        } else {
            base_col.alpha(0.14)
        };
        let p0 = [fx + fw, fy + fh * 0.5];
        let p1 = [tx, ty + th * 0.5];
        let mx = (p0[0] + p1[0]) * 0.5;
        let mid1 = [mx, p0[1]];
        let mid2 = [mx, p1[1]];
        let width = if edge.degraded { 2.4 } else { 1.5 };
        shape = shape.stroke(vec![p0, mid1, mid2, p1], width, col);

        // Arrowhead
        let dx = p1[0] - mid2[0];
        let dy = p1[1] - mid2[1];
        let len = (dx * dx + dy * dy).sqrt().max(0.001);
        let ux = dx / len;
        let uy = dy / len;
        let base_cx = p1[0] - ux * 6.5;
        let base_cy = p1[1] - uy * 6.5;
        let a = [base_cx - uy * 3.5, base_cy + ux * 3.5];
        let b = [base_cx + uy * 3.5, base_cy - ux * 3.5];
        shape = shape.triangles([p1, a, b], [col]);
    }

    let mut stage = el()
        .key("crossplane-dag-stage")
        .size(content_size[0], content_size[1])
        .child(
            canvas(shape)
                .size(content_size[0], content_size[1])
                .absolute(0.0, 0.0),
        );

    // Layer column headings
    for (layer_idx, title) in [
        (0usize, tr(ctx.lang, "crossplane.lane_claims")),
        (1, tr(ctx.lang, "crossplane.lane_xr")),
        (2, tr(ctx.lang, "crossplane.lane_compositions")),
        (3, tr(ctx.lang, "crossplane.lane_pipeline")),
        (4, tr(ctx.lang, "crossplane.lane_managed")),
        (5, tr(ctx.lang, "crossplane.lane_providers")),
    ] {
        if let Some(&lx) = layer_x.get(&layer_idx) {
            stage = stage.child(
                text(title)
                    .font(theme.ty_overline)
                    .color(k.c.text_faint)
                    .absolute(lx, 18.0),
            );
        }
    }

    // Layer 2: Interactive Crossplane Node Cards
    let selected_id = selected_node.map(|n| n.id.as_str());
    for node in &report.nodes {
        let vis = visible_ids.contains(&node.id);
        let is_selected = selected_id == Some(node.id.as_str());
        let colors = node_colors(node, theme);
        let nid = node.id.clone();

        let status_tag = if node.orphaned {
            tr(ctx.lang, "crossplane.tag_orphan")
        } else if node.paused {
            tr(ctx.lang, "crossplane.tag_paused")
        } else if node.health == HealthLevel::Error {
            tr(ctx.lang, "crossplane.tag_error")
        } else if node.ready == Some(true) {
            tr(ctx.lang, "crossplane.tag_ready")
        } else {
            tr(ctx.lang, "crossplane.tag_syncing")
        };

        let card = col()
            .key(format!("xp-node-{}", sanitize_key(&node.id)))
            .absolute(node.x, node.y)
            .size(node.w.max(200.0), node.h.max(70.0))
            .padding(8.0)
            .gap(4.0)
            .radius(8.0)
            .fill(if is_selected {
                k.c.layer_02
            } else {
                k.c.layer_01
            })
            .border(
                if is_selected { 2.0 } else { 1.0 },
                if is_selected {
                    k.c.info.fg
                } else {
                    colors.border
                },
            )
            .opacity(if vis { 1.0 } else { 0.22 })
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SelectCrossplaneNode(Some(nid.clone())));
            })
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(5.0)
                    .center_y()
                    .child(
                        el().size(7.0, 7.0)
                            .radius(4.0)
                            .fill(colors.fg)
                            .shrink_by(0.0)
                            .a11y_hidden(),
                    )
                    .child(
                        text(format!("{} · {}", node.kind.label(), node.resource_kind))
                            .font(theme.ty_overline)
                            .color(colors.fg)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(spacer())
                    .child(
                        text(status_tag)
                            .font(theme.ty_overline)
                            .color(colors.fg)
                            .shrink_by(0.0),
                    ),
            )
            .child(
                text(node.name.clone())
                    .font(theme.ty_mono_num)
                    .color(k.c.text_base)
                    .truncate()
                    .w_full()
                    .min_w(0.0),
            )
            .child(
                text(
                    node.propagated_error
                        .as_deref()
                        .or(node.namespace.as_deref())
                        .or(node.provider.as_deref())
                        .unwrap_or(node.api_version.as_str())
                        .to_owned(),
                )
                .font(k.ty.small)
                .color(if node.propagated_error.is_some() {
                    theme.k8s.failed.fg
                } else {
                    k.c.text_muted
                })
                .truncate()
                .w_full()
                .min_w(0.0),
            );
        stage = stage.child(card);
    }

    let pane = [
        ctx.topology_pane_size[0].max(240.0),
        (ctx.topology_pane_size[1] * 0.56).max(220.0),
    ];
    Canvas::new(
        |s: &mut S| &mut s.gui_mut().widgets.crossplane_zoom,
        content_size,
        stage,
    )
    .key("crossplane-zoom-pan")
    .label(tr(ctx.lang, "nav.crossplane"))
    .padding(16.0)
    .min_scale(0.25)
    .max_scale(2.2)
    .build(&gui.widgets.crossplane_zoom, pane)
}

fn render_selected_node_drilldown<S: GuiHost>(
    report: &CrossplaneReport,
    selected: Option<&CrossplaneNode>,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let Some(node) = selected else {
        return card_shell(theme).child(
            text(tr(lang, "crossplane.select_node_hint"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    };

    let read_only = gui.is_read_only(gui.active_cluster.as_ref());
    let colors = node_colors(node, theme);

    let mut actions = row().gap(6.0).flex_wrap().shrink().min_w(0.0).center_y();
    if let Some(obj_key) = node.key.clone() {
        let inspect_key = obj_key.clone();
        actions = actions.child(
            Button::new(tr(lang, "crossplane.jump_inspect"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::OpenInspector {
                            key: inspect_key.clone(),
                            tab: InspectorTab::Overview,
                        },
                    );
                })
                .build(k)
                .key("crossplane-jump-inspect"),
        );

        if matches!(
            node.kind,
            CrossplaneNodeKind::Claim
                | CrossplaneNodeKind::CompositeResource
                | CrossplaneNodeKind::ManagedResource
        ) {
            let pause_action = if node.paused {
                CrossplaneMutationAction::Resume
            } else {
                CrossplaneMutationAction::Pause
            };
            let pause_label = if node.paused {
                tr(lang, "flux.action_resume")
            } else {
                tr(lang, "crossplane.action_pause")
            };
            let pause_key = obj_key.clone();
            actions = actions.child(
                Button::new(pause_label)
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(read_only)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::CrossplaneMutateAnnotation {
                                key: pause_key.clone(),
                                action: pause_action,
                            },
                        );
                    })
                    .build(k)
                    .key("crossplane-pause-btn"),
            );
            let rec_key = obj_key;
            actions = actions.child(
                Button::new(tr(lang, "flux.action_reconcile"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(read_only)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::CrossplaneMutateAnnotation {
                                key: rec_key.clone(),
                                action: CrossplaneMutationAction::TriggerReconcile,
                            },
                        );
                    })
                    .build(k)
                    .key("crossplane-reconcile-btn"),
            );
        }
    }

    let mut card = card_shell(theme).key("crossplane-node-inspector").child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(status_pill(
                node.kind.label(),
                node_glyph(node),
                colors,
                theme,
            ))
            .child(
                text(format!("{} / {}", node.resource_kind, node.name))
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            )
            .child(chip_pill(&node.api_version, theme))
            .child(spacer())
            .child(actions),
    );

    if let Some(err_msg) = &node.propagated_error {
        card = card.child(
            col()
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .radius(6.0)
                .fill(theme.k8s.failed.bg)
                .border(1.0, theme.k8s.failed.border)
                .child(
                    text(tr_fmt(lang, "crossplane.root_cause", &[("err", err_msg)]))
                        .font(k.ty.small_medium)
                        .color(theme.k8s.failed.fg)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        );
    }

    // Two-column detail: Conditions + Pipeline Steps / Related Events
    let mut left_col = col().grow(1.0).min_w(220.0).gap(4.0).child(
        text(tr(lang, "flux.conditions_title"))
            .font(theme.ty_overline)
            .color(k.c.text_muted),
    );
    if node.conditions.is_empty() {
        left_col = left_col.child(
            text(tr(lang, "crossplane.no_conditions"))
                .font(k.ty.small)
                .color(k.c.text_faint)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for c in &node.conditions {
            let ok = c.status.eq_ignore_ascii_case("true");
            let sc = if ok {
                theme.k8s.running
            } else {
                theme.k8s.failed
            };
            left_col = left_col.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(status_pill(
                        &format!("{}={}", c.condition_type, c.status),
                        if ok {
                            StatusGlyph::CircleFilled
                        } else {
                            StatusGlyph::Diamond
                        },
                        sc,
                        theme,
                    ))
                    .child(
                        text(if c.message.is_empty() {
                            c.reason.clone()
                        } else {
                            format!("{}: {}", c.reason, c.message)
                        })
                        .font(k.ty.small)
                        .color(k.c.text_base)
                        .wrap()
                        .grow(1.0)
                        .min_w(0.0),
                    ),
            );
        }
    }

    let mut right_col = col().grow(1.0).min_w(220.0).gap(4.0);
    // Show pipeline steps if this node belongs to a Composition
    if let Some(comp_name) = &node.composition_name
        && let Some(comp) = report.compositions.iter().find(|c| &c.name == comp_name)
        && !comp.pipeline_steps.is_empty()
    {
        right_col = right_col.child(
            text(tr_fmt(
                lang,
                "crossplane.pipeline_title",
                &[("name", &comp.name)],
            ))
            .font(theme.ty_overline)
            .color(k.c.text_muted),
        );
        for (idx, st) in comp.pipeline_steps.iter().enumerate() {
            right_col = right_col.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(chip_pill(&format!("#{}", idx + 1), theme))
                    .child(
                        text(format!("{} -> {}", st.step_name, st.function_ref))
                            .font(theme.ty_mono_num)
                            .color(k.c.text_base)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(status_pill(
                        &st.input_summary,
                        health_glyph(st.health),
                        health_colors(st.health, theme),
                        theme,
                    )),
            );
        }
    }

    let related_events: Vec<_> = report
        .events
        .iter()
        .filter(|e| e.involved_name == node.name)
        .collect();
    let has_node_events = !related_events.is_empty();
    let shown_events = if has_node_events {
        related_events
    } else {
        report.events.iter().take(2).collect::<Vec<_>>()
    };
    right_col = right_col.child(
        text(if has_node_events {
            tr(lang, "crossplane.node_events")
        } else {
            tr(lang, "crossplane.recent_events")
        })
        .font(theme.ty_overline)
        .color(k.c.text_muted),
    );
    if shown_events.is_empty() {
        right_col = right_col.child(
            text(tr(lang, "crossplane.no_events"))
                .font(k.ty.small)
                .color(k.c.text_faint)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for ev in shown_events.into_iter().take(3) {
            let is_warn = ev.event_type.eq_ignore_ascii_case("warning");
            right_col = right_col.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(status_pill(
                        &ev.reason,
                        if is_warn {
                            StatusGlyph::Triangle
                        } else {
                            StatusGlyph::CircleFilled
                        },
                        if is_warn { theme.k8s.failed } else { k.c.info },
                        theme,
                    ))
                    .child(
                        text(format!("(x{}) {}", ev.count, ev.message))
                            .font(k.ty.small)
                            .color(k.c.text_base)
                            .wrap()
                            .grow(1.0)
                            .min_w(0.0),
                    ),
            );
        }
    }

    card.child(h_divider(k.c.border_weak)).child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(12.0)
            .flex_wrap()
            .shrink()
            .child(left_col)
            .child(right_col),
    )
}

fn render_pipelines_and_packages_tab<S: GuiHost>(
    report: &CrossplaneReport,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;

    let mut body = col().w_full().min_w(0.0).gap(10.0);

    body = body.child(render_pkg_card(
        tr(ctx.lang, "crossplane.installed_providers"),
        &report.providers,
        ctx.lang,
        theme,
        dispatch,
    ));
    body = body.child(render_pkg_card(
        tr(ctx.lang, "crossplane.installed_functions"),
        &report.functions,
        ctx.lang,
        theme,
        dispatch,
    ));

    col()
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(body)
        .scroll_bar(k)
}

fn render_pkg_card<S: GuiHost>(
    title: &str,
    items: &[CrossplanePackageSummary],
    lang: Language,
    theme: &ClustivoTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let mut card = card_shell(theme).child(
        text(title)
            .font(theme.ty_section)
            .color(k.c.text_base)
            .truncate()
            .shrink()
            .min_w(0.0),
    );
    if items.is_empty() {
        return card.child(
            text(tr(lang, "crossplane.none_installed"))
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    }
    for pkg in items {
        let mut r = row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(status_pill(
                if pkg.healthy {
                    tr(lang, "autoscaling.status_healthy")
                } else {
                    tr(lang, "dra.health_unhealthy")
                },
                health_glyph(pkg.health),
                health_colors(pkg.health, theme),
                theme,
            ))
            .child(
                text(pkg.name.clone())
                    .font(theme.ty_mono_num)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            )
            .child(
                text(pkg.package_image.clone())
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .grow(1.0)
                    .min_w(0.0),
            );
        if let Some(key) = pkg.key.clone() {
            r = r.child(
                Button::new(tr(lang, "table.inspect"))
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
                    .build(k),
            );
        }
        card = card.child(h_divider(k.c.border_weak)).child(r);
    }
    card
}

fn render_xrds_and_compositions_tab<S: GuiHost>(
    report: &CrossplaneReport,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;

    let mut xrd_card = card_shell(theme).child(
        text(tr(ctx.lang, "crossplane.xrds_title"))
            .font(theme.ty_section)
            .color(k.c.text_base),
    );
    for xrd in &report.xrds {
        xrd_card = xrd_card
            .child(h_divider(k.c.border_weak))
            .child(render_xrd_row(xrd, ctx.lang, theme, dispatch));
    }

    let mut comp_card = card_shell(theme).child(
        text(tr(ctx.lang, "crossplane.comps_title"))
            .font(theme.ty_section)
            .color(k.c.text_base),
    );
    for comp in &report.compositions {
        comp_card = comp_card
            .child(h_divider(k.c.border_weak))
            .child(render_comp_row(comp, ctx.lang, theme, dispatch));
    }

    let body = col()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(xrd_card)
        .child(comp_card);

    col()
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(body)
        .scroll_bar(k)
}

fn render_xrd_row<S: GuiHost>(
    xrd: &CrossplaneXrdSummary,
    lang: Language,
    theme: &ClustivoTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let mut r = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(status_pill(
            if xrd.established {
                tr(lang, "crossplane.established")
            } else {
                tr(lang, "alerts.pending")
            },
            health_glyph(xrd.health),
            health_colors(xrd.health, theme),
            theme,
        ))
        .child(
            text(xrd.name.clone())
                .font(theme.ty_mono_num)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(chip_pill(
            &tr_fmt(
                lang,
                "crossplane.xrd_summary",
                &[
                    ("xr", &xrd.kind),
                    ("xr_count", &xrd.xr_count.to_string()),
                    ("claim", xrd.claim_kind.as_deref().unwrap_or("none")),
                    ("claim_count", &xrd.claim_count.to_string()),
                ],
            ),
            theme,
        ))
        .child(spacer());
    if let Some(key) = xrd.key.clone() {
        r = r.child(
            Button::new(tr(lang, "table.inspect"))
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
                .build(k),
        );
    }
    r
}

fn render_comp_row<S: GuiHost>(
    comp: &CrossplaneCompositionSummary,
    lang: Language,
    theme: &ClustivoTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let mut header = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(status_pill(
            &comp.mode,
            health_glyph(comp.health),
            health_colors(comp.health, theme),
            theme,
        ))
        .child(
            text(comp.name.clone())
                .font(theme.ty_mono_num)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(chip_pill(
            &tr_fmt(
                lang,
                "crossplane.comp_summary",
                &[
                    ("kind", &comp.composite_type_kind),
                    ("count", &comp.xrs_using.to_string()),
                ],
            ),
            theme,
        ))
        .child(spacer());
    if let Some(key) = comp.key.clone() {
        header = header.child(
            Button::new(tr(lang, "table.inspect"))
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
                .build(k),
        );
    }

    let mut wrap_col = col().w_full().min_w(0.0).gap(4.0).child(header);
    for (idx, st) in comp.pipeline_steps.iter().enumerate() {
        wrap_col = wrap_col.child(
            row()
                .w_full()
                .min_w(0.0)
                .pl(12.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(chip_pill(
                    &tr_fmt(
                        lang,
                        "crossplane.step_chip",
                        &[("num", &(idx + 1).to_string())],
                    ),
                    theme,
                ))
                .child(
                    text(format!("{} -> {}", st.step_name, st.function_ref))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .grow(1.0)
                        .min_w(0.0),
                ),
        );
    }
    wrap_col
}

//! XRay OwnerReferences & Selector Hierarchy Tree view with expand/collapse,
//! health rollups, inline status pills, pod restart counts, and click-to-inspect.

use std::collections::HashMap;

use clustivo_i18n::{tr, tr_fmt};
use clustivo_types::{ClusterConnectionState, HealthLevel, XRayTreeNode};
use rune::{El, ScrollSpec, Tx, col, el, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar};

use crate::components::icon_btn::IconChromeButton;
use crate::components::skeleton::skeleton_table_rows;
use crate::components::status::{
    StatusGlyph, classify_status_glyph, status_pill as ds_status_pill,
};
use crate::components::workbench::{KpiItem, empty_state_with_action, kpi_strip, workbench_header};
use crate::host::GuiHost;
use crate::sidebar_icons::{ICON_COLLAPSE, ICON_EXPAND, ICON_POD};
use crate::state::{GuiAction, InspectorTab};
use crate::theme::chrome;
use crate::views::{ViewRenderCtx, chip_pill};

const MAX_VISIBLE_XRAY_NODES: usize = 300;

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let trailing = row()
        .gap(6.0)
        .shrink_by(0.0)
        .child(
            Button::new(tr(lang, "common.expand_all"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetXRayAllExpanded(true));
                })
                .build(k),
        )
        .child(
            Button::new(tr(lang, "common.collapse_all"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetXRayAllExpanded(false));
                })
                .build(k),
        )
        .child(
            Button::new(tr(lang, "shell.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshXRay);
                })
                .build(k),
        );

    let roots = gui
        .active_cluster_state()
        .map_or(&[][..], |c| c.xray_roots.as_slice());

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .padding(16.0)
        .gap(10.0)
        .child(workbench_header(
            tr(lang, "nav.xray"),
            tr(lang, "xray.subtitle"),
            Some(&ICON_POD),
            Some(trailing),
            theme,
        ));

    if roots.is_empty() {
        let is_connecting = gui.active_cluster_state().is_some_and(|c| {
            matches!(c.entry.connection_state, ClusterConnectionState::Connecting)
        });
        if is_connecting {
            return content.child(skeleton_table_rows(
                6,
                ctx.reduced_motion,
                theme,
                tr(lang, "xray.building"),
            ));
        }
        return content.child(empty_state_with_action(
            Some(&ICON_POD),
            tr(lang, "xray.empty_title"),
            tr(lang, "xray.empty_detail"),
            Some(tr(lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::RefreshXRay);
            }),
        ));
    }

    let mut rollups: HashMap<&str, (usize, usize, usize)> = HashMap::new();
    let (total_nodes, total_err, total_warn) = summarize_forest(roots, &mut rollups);
    let healthy_nodes = total_nodes.saturating_sub(total_err + total_warn);
    let nodes_s = total_nodes.to_string();
    let healthy_s = healthy_nodes.to_string();
    let warn_s = total_warn.to_string();
    let err_s = total_err.to_string();
    content = content.child(
        kpi_strip(
            &[
                KpiItem {
                    key: "xray-kpi-nodes",
                    label: tr(lang, "common.kpi_nodes"),
                    value: &nodes_s,
                    value_color: Some(k.c.text_base),
                    active: false,
                },
                KpiItem {
                    key: "xray-kpi-healthy",
                    label: tr(lang, "common.kpi_healthy"),
                    value: &healthy_s,
                    value_color: Some(theme.k8s.running.fg),
                    active: false,
                },
                KpiItem {
                    key: "xray-kpi-warn",
                    label: tr(lang, "xray.kpi_warn_pending"),
                    value: &warn_s,
                    value_color: Some(if total_warn > 0 {
                        theme.k8s.pending.fg
                    } else {
                        k.c.text_muted
                    }),
                    active: false,
                },
                KpiItem {
                    key: "xray-kpi-error",
                    label: tr(lang, "common.kpi_error"),
                    value: &err_s,
                    value_color: Some(if total_err > 0 {
                        theme.k8s.failed.fg
                    } else {
                        k.c.text_muted
                    }),
                    active: false,
                },
            ],
            theme,
        )
        .key("xray-kpi-strip"),
    );

    let mut rendered_count = 0usize;
    let mut tree_col = col().w_full().min_w(0.0).gap(4.0);
    for node in roots {
        if rendered_count >= MAX_VISIBLE_XRAY_NODES {
            break;
        }
        tree_col = tree_col.child(render_node(node, 0, &rollups, &mut rendered_count, ctx));
    }
    if total_nodes > rendered_count && rendered_count >= MAX_VISIBLE_XRAY_NODES {
        tree_col = tree_col.child(
            text(tr_fmt(
                lang,
                "xray.truncated_note",
                &[
                    ("shown", &rendered_count.to_string()),
                    ("total", &total_nodes.to_string()),
                ],
            ))
            .font(theme.ty_overline)
            .color(k.c.text_faint)
            .wrap()
            .w_full()
            .min_w(0.0),
        );
    }
    content = content.child(tree_col);

    col()
        .key("xray-view")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(content)
        .scroll_bar(k)
}

fn summarize_forest<'a>(
    nodes: &'a [XRayTreeNode],
    rollups: &mut HashMap<&'a str, (usize, usize, usize)>,
) -> (usize, usize, usize) {
    let mut total = 0usize;
    let mut err = 0usize;
    let mut warn = 0usize;
    for n in nodes {
        let (t, e, w) = rollup_counts(n, rollups);
        total += t;
        err += e;
        warn += w;
    }
    (total, err, warn)
}

fn rollup_counts<'a>(
    node: &'a XRayTreeNode,
    rollups: &mut HashMap<&'a str, (usize, usize, usize)>,
) -> (usize, usize, usize) {
    let mut total = 1usize;
    let mut err = usize::from(node.health == HealthLevel::Error);
    let mut warn = usize::from(matches!(
        node.health,
        HealthLevel::Warning | HealthLevel::Pending
    ));
    for c in &node.children {
        let (ct, ce, cw) = rollup_counts(c, rollups);
        total += ct;
        err += ce;
        warn += cw;
    }
    let res = (total, err, warn);
    rollups.insert(node.id.as_str(), res);
    res
}

fn render_node<S: GuiHost>(
    node: &XRayTreeNode,
    depth: usize,
    rollups: &HashMap<&str, (usize, usize, usize)>,
    rendered_count: &mut usize,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    *rendered_count += 1;
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let nav_key = node.key.clone();
    let toggle_id = node.id.clone();
    let has_children = !node.children.is_empty();
    let collapsed = gui.xray_collapsed.contains(&node.id);
    let colors = theme.status_colors(&node.status, node.health);
    let indent = (depth as f32 * 20.0).min(140.0);

    let (desc_total, desc_err, desc_warn) = rollups.get(node.id.as_str()).copied().unwrap_or((
        1,
        usize::from(node.health == HealthLevel::Error),
        usize::from(matches!(
            node.health,
            HealthLevel::Warning | HealthLevel::Pending
        )),
    ));
    let restarts = gui
        .find_record(&node.key)
        .and_then(|r| r.restarts)
        .unwrap_or(0);

    let row_h = if theme.dense {
        chrome::TABLE_ROW_H_DENSE
    } else {
        chrome::TABLE_ROW_H
    };
    let mut line = row()
        .key(format!("xray-node-{}", node.id))
        .w_full()
        .min_w(0.0)
        .min_h(row_h)
        .pl(indent + 8.0)
        .pr(10.0)
        .py(5.0)
        .gap(8.0)
        .center_y()
        .radius(6.0)
        .fill(if depth == 0 {
            k.c.layer_01
        } else {
            k.c.bg_base.mix(k.c.layer_01, 0.72)
        })
        .border(
            1.0,
            if node.health == HealthLevel::Error {
                theme.k8s.failed.border
            } else {
                k.c.border_muted
            },
        );

    if depth > 0 {
        line = line.child(
            el().size(10.0, 1.5)
                .fill(k.c.border_strong)
                .shrink_by(0.0)
                .a11y_hidden(),
        );
    }

    if has_children {
        let toggle_icon = if collapsed {
            &ICON_COLLAPSE
        } else {
            &ICON_EXPAND
        };
        line = line.child(
            IconChromeButton::new(
                format!("xray-toggle-{}", node.id),
                toggle_icon,
                format!("{}: {}", tr(ctx.lang, "a11y.xray_node"), node.label),
                theme,
            )
            .box_size(24.0)
            .icon_size(14.0)
            .build(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleXRayNode(toggle_id.clone()));
            }),
        );
    } else {
        line = line.child(
            el().size(8.0, 8.0)
                .radius(4.0)
                .fill(colors.fg)
                .shrink_by(0.0)
                .a11y_hidden(),
        );
    }

    line = line.child(chip_pill(&node.key.kind.kind, theme)).child(
        text(node.label.clone())
            .role("button")
            .label(format!(
                "{}: {}",
                tr(ctx.lang, "a11y.xray_node"),
                node.label
            ))
            .font(theme.ty_mono_num)
            .color(k.c.text_base)
            .truncate()
            .grow(1.0)
            .min_w(0.0)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::OpenInspector {
                        key: nav_key.clone(),
                        tab: InspectorTab::Overview,
                    },
                );
            }),
    );

    if restarts > 0 {
        line = line.child(ds_status_pill(
            &tr_fmt(
                ctx.lang,
                "common.restarts_count",
                &[("count", &restarts.to_string())],
            ),
            if restarts >= 3 {
                StatusGlyph::Diamond
            } else {
                StatusGlyph::Triangle
            },
            if restarts >= 3 {
                theme.k8s.failed
            } else {
                theme.k8s.pending
            },
            theme,
        ));
    }

    if has_children && desc_total > 1 {
        let (rollup_glyph, rollup_colors) = if desc_err > 0 {
            (StatusGlyph::Diamond, theme.k8s.failed)
        } else if desc_warn > 0 {
            (StatusGlyph::Triangle, theme.k8s.pending)
        } else {
            (StatusGlyph::CircleFilled, theme.k8s.running)
        };
        line = line.child(ds_status_pill(
            &tr_fmt(
                ctx.lang,
                "xray.ok_ratio",
                &[
                    (
                        "ok",
                        &desc_total.saturating_sub(desc_err + desc_warn).to_string(),
                    ),
                    ("total", &desc_total.to_string()),
                ],
            ),
            rollup_glyph,
            rollup_colors,
            theme,
        ));
    }

    line = line.child(ds_status_pill(
        &node.status,
        classify_status_glyph(&node.status, node.health),
        colors,
        theme,
    ));

    let mut branch = col().w_full().min_w(0.0).gap(3.0).child(line);
    if !collapsed {
        for child in &node.children {
            if *rendered_count >= MAX_VISIBLE_XRAY_NODES {
                break;
            }
            branch = branch.child(render_node(child, depth + 1, rollups, rendered_count, ctx));
        }
    }
    branch
}

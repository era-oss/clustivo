//! XRay OwnerReferences & Selector Hierarchy Tree view with expand/collapse,
//! health rollups, inline status pills, pod restart counts, and click-to-inspect.

use std::collections::HashMap;

use clustivo_i18n::tr;
use clustivo_types::{HealthLevel, XRayTreeNode};
use rune::{El, ScrollSpec, Tx, col, el, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar};

use crate::host::GuiHost;
use crate::state::{GuiAction, InspectorTab};
use crate::views::{ViewRenderCtx, chip_pill, empty_state, status_pill, view_header};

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
            Button::new("Expand All")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetXRayAllExpanded(true));
                })
                .build(k),
        )
        .child(
            Button::new("Collapse All")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetXRayAllExpanded(false));
                })
                .build(k),
        )
        .child(
            Button::new(tr(lang, "shell.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
        .child(view_header(
            tr(lang, "nav.xray"),
            "Expandable ownerReferences & selector tree with health rollups and restart counts",
            Some(trailing),
            theme,
        ));

    if roots.is_empty() {
        return content.child(empty_state(
            "XRay Tree Empty",
            "Click Refresh or press `:xray` to build the resource ownership tree.",
            theme,
        ));
    }

    let mut rollups: HashMap<&str, (usize, usize, usize)> = HashMap::new();
    let (total_nodes, total_err, total_warn) = summarize_forest(roots, &mut rollups);
    content = content.child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .child(chip_pill(&format!("{total_nodes} nodes"), theme))
            .child(status_pill(
                &format!(
                    "{} healthy",
                    total_nodes.saturating_sub(total_err + total_warn)
                ),
                theme.k8s.running,
                theme,
            ))
            .child(status_pill(
                &format!("{total_warn} warn/pending"),
                theme.k8s.pending,
                theme,
            ))
            .child(status_pill(
                &format!("{total_err} error"),
                theme.k8s.failed,
                theme,
            )),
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
            text(format!(
                "… Showing first {rendered_count} visible nodes of {total_nodes} total (collapse branches to inspect others)"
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

    let mut line = row()
        .key(format!("xray-node-{}", node.id))
        .w_full()
        .min_w(0.0)
        .pl(indent + 8.0)
        .pr(10.0)
        .py(6.0)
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
        line = line.child(
            Button::new(if collapsed { "▸" } else { "▾" })
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleXRayNode(toggle_id.clone()));
                })
                .build(k)
                .label(format!(
                    "{}: {}",
                    tr(ctx.lang, "a11y.xray_node"),
                    node.label
                )),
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
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
        line = line.child(status_pill(
            &format!("{restarts} restarts"),
            if restarts >= 3 {
                theme.k8s.failed
            } else {
                theme.k8s.pending
            },
            theme,
        ));
    }

    if has_children && desc_total > 1 {
        let rollup_colors = if desc_err > 0 {
            theme.k8s.failed
        } else if desc_warn > 0 {
            theme.k8s.pending
        } else {
            theme.k8s.running
        };
        line = line.child(status_pill(
            &format!(
                "{}/{} ok",
                desc_total.saturating_sub(desc_err + desc_warn),
                desc_total
            ),
            rollup_colors,
            theme,
        ));
    }

    line = line.child(status_pill(&node.status, colors, theme));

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

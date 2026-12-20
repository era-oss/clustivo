//! 4-Layout Resource Topology Map (`ZoomPan` + directional connector canvas)
//! and hierarchical Node Topology (`Region -> Zone -> Node` donuts + Pod health squares).

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use clustivo_i18n::{format_bytes, format_millicores, tr, tr_fmt};
use clustivo_types::{
    HealthLevel, ResourceRecord, TopologyGraph, TopologyLayoutKind, TopologyRelationKind,
};
use rune::{Color, El, LineCap, ScrollSpec, Shape, Tx, canvas, col, el, row, spacer, text};
use rune_kit::zoom_pan::Canvas;
use rune_kit::{Button, ButtonVariant, ControlSize, ProgressCircle, ScrollBar};

use crate::host::GuiHost;
use crate::state::{ActiveView, GuiAction, InspectorTab};
use crate::theme::ClustivoTheme;
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, health_dot_color, status_pill, view_header,
};

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    // Mode toggle: Resource Map vs Node Topology
    let mode_toggle = row()
        .gap(4.0)
        .shrink_by(0.0)
        .child(
            Button::new(tr(lang, "nav.topology"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Topology));
                })
                .build(k),
        )
        .child(
            Button::new(tr(lang, "nav.node_topology"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::NodeTopology));
                })
                .build(k),
        );

    let mut content = col()
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(14.0)
        .gap(10.0)
        .child(view_header(
            tr(lang, "nav.topology"),
            "OwnerReferences, Selector, Ingress/Gateway, Mount, RBAC & NetworkPolicy graph",
            Some(mode_toggle),
            theme,
        ));

    // Interactive Controls Bar: Layouts + Kind Bridging + Ego Map + Blast Radius + Zoom Controls
    let layouts = [
        (
            TopologyLayoutKind::Architecture,
            tr(lang, "topology.layout.architecture"),
        ),
        (TopologyLayoutKind::Lanes, tr(lang, "topology.layout.lanes")),
        (
            TopologyLayoutKind::Grouped,
            tr(lang, "topology.layout.grouped"),
        ),
        (TopologyLayoutKind::Force, tr(lang, "topology.layout.force")),
    ];

    let mut controls = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y();
    for (lk, label) in layouts {
        let active = gui.topology_layout == lk;
        controls = controls.child(
            Button::new(label)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetTopologyLayout(lk));
                })
                .build(k),
        );
    }

    controls = controls
        .child(el().w(1.0).h(18.0).fill(k.c.border_weak).a11y_hidden())
        .child(
            Button::new(if gui.topology_kind_bridging {
                "Kind Bridge ●"
            } else {
                "Kind Bridge"
            })
            .variant(if gui.topology_kind_bridging {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleTopologyKindBridging);
            })
            .build(k)
            .key("topology-kind-bridge-btn"),
        );

    for (hops, label) in [
        (0u8, tr(lang, "timeline.filter_all")),
        (1, tr(lang, "topology.ego_1hop")),
        (2, tr(lang, "topology.ego_2hop")),
    ] {
        let active = gui.topology_ego_hops == hops;
        controls = controls.child(
            Button::new(label)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetTopologyEgoHops(hops));
                })
                .build(k),
        );
    }

    controls = controls
        .child(
            Button::new(if gui.topology_blast_radius {
                format!("{} ●", tr(lang, "topology.blast_radius"))
            } else {
                tr(lang, "topology.blast_radius").to_owned()
            })
            .variant(if gui.topology_blast_radius {
                ButtonVariant::Danger
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleTopologyBlastRadius);
            })
            .build(k)
            .key("topology-blast-radius-btn"),
        )
        .child(
            Button::new(if gui.topology_traffic_overlay {
                format!("{} ●", tr(lang, "topology.traffic_overlay"))
            } else {
                tr(lang, "topology.traffic_overlay").to_owned()
            })
            .variant(if gui.topology_traffic_overlay {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleTopologyTrafficOverlay);
            })
            .build(k)
            .key("topology-traffic-overlay-btn"),
        )
        .child(
            Button::new("Kubeshark")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::LaunchKubeshark);
                })
                .build(k),
        )
        .child(
            Button::new(tr(lang, "topology.export_pdf"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ExportTopologyPdf);
                })
                .build(k)
                .key("topology-export-pdf-btn"),
        )
        .child(
            Button::new(tr(lang, "topology.export_svg"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ExportTopologySvg);
                })
                .build(k)
                .key("topology-export-svg-btn"),
        )
        .child(
            Button::new(tr(lang, "topology.export_png"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ExportTopologyPng);
                })
                .build(k)
                .key("topology-export-png-btn"),
        )
        .child(spacer())
        .child(
            row()
                .gap(4.0)
                .shrink_by(0.0)
                .center_y()
                .child(
                    Button::new("−")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(|s: &mut S, tx: &mut Tx| {
                            s.gui_mut().widgets.topology_zoom.zoom_by(0.8, tx);
                        })
                        .build(k)
                        .label(tr(lang, "a11y.zoom_out")),
                )
                .child(chip_pill(
                    &format!(
                        "{:.0}%",
                        (gui.widgets.topology_zoom.scale() * 100.0).max(25.0)
                    ),
                    theme,
                ))
                .child(
                    Button::new("Fit")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press_tx(|s: &mut S, tx: &mut Tx| {
                            s.gui_mut().widgets.topology_zoom.fit(tx);
                        })
                        .build(k)
                        .label(tr(lang, "a11y.zoom_reset")),
                )
                .child(
                    Button::new("+")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(|s: &mut S, tx: &mut Tx| {
                            s.gui_mut().widgets.topology_zoom.zoom_by(1.25, tx);
                        })
                        .build(k)
                        .label(tr(lang, "a11y.zoom_in")),
                ),
        );

    content = content.child(controls);

    let Some(graph) = gui.active_cluster_state().and_then(|c| c.topology.as_ref()) else {
        return content.child(empty_state(
            "Topology Not Built Yet",
            "Select a layout above to build the cluster relationship graph.",
            theme,
        ));
    };

    // Guard / fallback banners (Force >400 node fallback or >1,500 resource namespace guard)
    if let Some(banner) = &graph.fallback_banner {
        content = content.child(banner_strip(banner, theme.k8s.pending, theme));
    } else if gui.topology_layout == TopologyLayoutKind::Force && graph.nodes.len() > 400 {
        content = content.child(banner_strip(
            "Force layout auto-fell back to Architecture (>400 nodes) to preserve 60 fps responsiveness.",
            theme.k8s.pending,
            theme,
        ));
    }
    if !graph.over_limit_namespaces.is_empty() {
        let ns_list: Vec<String> = graph
            .over_limit_namespaces
            .iter()
            .take(5)
            .map(|(n, c)| format!("{n} ({c})"))
            .collect();
        content = content.child(banner_strip(
            &format!(
                "1,500-node safeguard active — scope to a namespace or hide Pods/ReplicaSets: {}",
                ns_list.join(", ")
            ),
            theme.k8s.failed,
            theme,
        ));
    }

    // Legend & metrics strip
    content = content.child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(chip_pill(&format!("{} nodes", graph.nodes.len()), theme))
            .child(chip_pill(&format!("{} edges", graph.edges.len()), theme))
            .child(chip_pill(&format!("{} groups", graph.groups.len()), theme))
            .child(edge_legend_chip(
                "Owner",
                edge_color(TopologyRelationKind::Owner, theme),
                theme,
            ))
            .child(edge_legend_chip(
                "Route",
                edge_color(TopologyRelationKind::Route, theme),
                theme,
            ))
            .child(edge_legend_chip(
                "Selector",
                edge_color(TopologyRelationKind::Selector, theme),
                theme,
            ))
            .child(edge_legend_chip(
                "Mount",
                edge_color(TopologyRelationKind::Mount, theme),
                theme,
            ))
            .child(edge_legend_chip(
                "Bridged",
                edge_color(TopologyRelationKind::Bridged, theme),
                theme,
            )),
    );

    // Build GPU ZoomPan Canvas with group frames, directional edges + arrows, and interactive node cards
    let canvas_el = build_topology_canvas(graph, ctx);

    content = content.child(
        col()
            .key("topology-canvas-frame")
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .min_h(320.0)
            .radius(8.0)
            .fill(k.c.bg_deep)
            .border(1.0, k.c.border_weak)
            .clip_soft(0.0)
            .child(canvas_el),
    );

    col()
        .key("topology-view")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .child(content)
}

fn build_topology_canvas<S: GuiHost>(graph: &TopologyGraph, ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;

    // Normalize coordinates cleanly if graph is sparse or missing explicit positions
    let mut node_pos: HashMap<&str, (f32, f32, f32, f32)> = HashMap::new();
    let mut node_by_id: HashMap<&str, &clustivo_types::TopologyNode> = HashMap::new();
    let mut max_x = 960.0_f32;
    let mut max_y = 520.0_f32;
    for node in &graph.nodes {
        let w = node.w.max(176.0);
        let h = node.h.max(62.0);
        node_pos.insert(node.id.as_str(), (node.x, node.y, w, h));
        node_by_id.insert(node.id.as_str(), node);
        max_x = max_x.max(node.x + w + 48.0);
        max_y = max_y.max(node.y + h + 48.0);
    }
    for g in &graph.groups {
        max_x = max_x.max(g.x + g.w + 32.0);
        max_y = max_y.max(g.y + g.h + 32.0);
    }
    let content_size = [max_x.max(920.0), max_y.max(460.0)];

    let traffic_edges = gui
        .active_cluster_state()
        .map_or(&[][..], |c| c.traffic_edges.as_slice());

    // Compute ego subgraph highlight set if enabled
    let ego_set: Option<BTreeSet<String>> = if gui.topology_ego_hops > 0 {
        let center_id = gui
            .topology_ego_center
            .as_ref()
            .and_then(|ck| {
                graph
                    .nodes
                    .iter()
                    .find(|n| &n.key == ck)
                    .map(|n| n.id.clone())
            })
            .or_else(|| graph.nodes.first().map(|n| n.id.clone()));
        center_id.map(|cid| compute_ego_nodes(graph, &cid, gui.topology_ego_hops))
    } else {
        None
    };

    // Hover / selected-node direct path highlight set (dim non-connected nodes & edges)
    let focus_anchor = gui
        .topology_hovered_node_id
        .as_deref()
        .or(gui.topology_selected_node_id.as_deref());
    let focus_set: Option<BTreeSet<String>> =
        focus_anchor.map(|anchor| compute_ego_nodes(graph, anchor, 1));

    // Layer 1: Vector shape drawing group frames + directional edges with arrowheads
    let mut shape = Shape::new();
    let mut edge_badges: Vec<(f32, f32, String, bool, bool)> = Vec::new();
    for g in &graph.groups {
        shape = shape
            .rounded_rect([g.x, g.y, g.w, g.h], 10.0, k.c.layer_01.alpha(0.45))
            .stroke_with(
                vec![
                    [g.x, g.y],
                    [g.x + g.w, g.y],
                    [g.x + g.w, g.y + g.h],
                    [g.x, g.y + g.h],
                ],
                true,
                1.0,
                LineCap::Round,
                k.c.border_base.alpha(0.8),
            );
    }

    for edge in &graph.edges {
        let (Some(&(fx, fy, fw, fh)), Some(&(tx, ty, tw, th))) = (
            node_pos.get(edge.from.as_str()),
            node_pos.get(edge.to.as_str()),
        ) else {
            continue;
        };
        let in_ego = ego_set
            .as_ref()
            .is_none_or(|s| s.contains(edge.from.as_str()) && s.contains(edge.to.as_str()));
        let in_focus = focus_anchor.is_none_or(|anchor| edge.from == anchor || edge.to == anchor);
        let active = in_ego && in_focus;
        let base_col = edge_color(edge.relation, theme);
        let col = if active {
            base_col
        } else {
            base_col.alpha(0.12)
        };

        let sx = fx + fw * 0.5;
        let sy = fy + fh;
        let ex = tx + tw * 0.5;
        let ey = ty;

        // Connect cleanly horizontally when nodes are roughly same row
        let (p0, p1, mid1, mid2) = if (fy - ty).abs() < fh * 0.8 {
            let right = ex >= sx;
            let p0 = [if right { fx + fw } else { fx }, fy + fh * 0.5];
            let p1 = [if right { tx } else { tx + tw }, ty + th * 0.5];
            let mx = (p0[0] + p1[0]) * 0.5;
            (p0, p1, [mx, p0[1]], [mx, p1[1]])
        } else {
            let my = (sy + ey) * 0.5;
            ([sx, sy], [ex, ey], [sx, my], [ex, my])
        };

        let width = if gui.topology_blast_radius
            && graph
                .nodes
                .iter()
                .any(|n| n.id == edge.to && n.in_blast_radius)
        {
            2.4
        } else if edge.relation == TopologyRelationKind::Bridged {
            2.0
        } else {
            1.4
        };

        shape = shape.stroke(vec![p0, mid1, mid2, p1], width, col);

        // Directional arrowhead triangle at target
        let dx = p1[0] - mid2[0];
        let dy = p1[1] - mid2[1];
        let len = (dx * dx + dy * dy).sqrt().max(0.001);
        let ux = dx / len;
        let uy = dy / len;
        let arrow_len = 6.5;
        let wing = 3.5;
        let base_cx = p1[0] - ux * arrow_len;
        let base_cy = p1[1] - uy * arrow_len;
        let a = [base_cx - uy * wing, base_cy + ux * wing];
        let b = [base_cx + uy * wing, base_cy - ux * wing];
        shape = shape.triangles([p1, a, b], [col]);

        if gui.topology_traffic_overlay
            && let (Some(fn_node), Some(tn_node)) = (
                node_by_id.get(edge.from.as_str()),
                node_by_id.get(edge.to.as_str()),
            )
            && let Some(m) = crate::state::match_traffic_edge(
                traffic_edges,
                &fn_node.key.name,
                fn_node.key.namespace.as_deref(),
                &tn_node.key.name,
                tn_node.key.namespace.as_deref(),
            )
        {
            let mid_x = (mid1[0] + mid2[0]) * 0.5;
            let mid_y = (mid1[1] + mid2[1]) * 0.5;
            let rps_str = format!("{:.1}", m.requests_per_sec);
            let err_str = format!("{:.1}", m.error_rate_percent);
            let label = format!(
                "{} · {}",
                tr_fmt(ctx.lang, "topology.traffic_rps", &[("rps", &rps_str)]),
                tr_fmt(
                    ctx.lang,
                    "topology.traffic_error_rate",
                    &[("rate", &err_str)]
                )
            );
            edge_badges.push((mid_x, mid_y, label, m.error_rate_percent >= 1.0, active));
        }
    }

    let mut stage = el()
        .key("topology-stage")
        .size(content_size[0], content_size[1])
        .child(
            canvas(shape)
                .size(content_size[0], content_size[1])
                .absolute(0.0, 0.0),
        );

    // Group box title labels (+ live member health ratio in Grouped layout; zero fabricated 0.88 or inert scale badge)
    for g in &graph.groups {
        let mut grp_hdr = row()
            .absolute(g.x + 10.0, g.y + 6.0)
            .gap(6.0)
            .center_y()
            .child(
                text(g.title.clone())
                    .font(theme.ty_overline)
                    .color(k.c.text_muted),
            )
            .child(chip_pill(&g.kind, theme));
        if gui.topology_layout == TopologyLayoutKind::Grouped {
            let mut total_members = 0usize;
            let mut healthy_members = 0usize;
            for node in &graph.nodes {
                let cx = node.x + node.w * 0.5;
                let cy = node.y + node.h * 0.5;
                if cx >= g.x && cx <= g.x + g.w && cy >= g.y && cy <= g.y + g.h {
                    total_members += 1;
                    if node.health == HealthLevel::Healthy {
                        healthy_members += 1;
                    }
                }
            }
            if total_members > 0 {
                let ratio = (healthy_members as f32 / total_members as f32).clamp(0.0, 1.0);
                grp_hdr = grp_hdr
                    .child(
                        ProgressCircle::new(ratio)
                            .size(16.0)
                            .label(format!(
                                "{healthy_members}/{total_members} healthy in {}",
                                g.title
                            ))
                            .build(k),
                    )
                    .child(chip_pill(
                        &format!("{healthy_members}/{total_members}"),
                        theme,
                    ));
            }
        }
        stage = stage.child(grp_hdr);
    }

    // Layer 2: Interactive resource node cards inside zoomed coordinate space
    for node in &graph.nodes {
        let Some(&(nx, ny, nw, nh)) = node_pos.get(node.id.as_str()) else {
            continue;
        };
        let nav_key = node.key.clone();
        let dbl_key = node.key.clone();
        let enter_key = node.key.clone();
        let hover_id = node.id.clone();
        let select_id = node.id.clone();
        let colors = theme.status_colors(&node.key.kind.kind, node.health);
        let in_ego = ego_set.as_ref().is_none_or(|s| s.contains(&node.id));
        let in_focus = focus_set.as_ref().is_none_or(|s| s.contains(&node.id));
        let is_selected = gui.topology_selected_node_id.as_deref() == Some(node.id.as_str());
        let is_blast = gui.topology_blast_radius && node.in_blast_radius;
        let border_col = if is_blast {
            theme.k8s.failed.fg
        } else if is_selected {
            k.c.text_accent
        } else {
            colors.border
        };

        let mut card = col()
            .key(format!("topo-node-{}", node.id))
            .role("button")
            .label(format!("{} {}", node.key.kind.kind, node.key.name))
            .absolute(nx, ny)
            .size(nw, nh)
            .padding(8.0)
            .gap(3.0)
            .radius(8.0)
            .fill(k.c.layer_01)
            .border(if is_blast || is_selected { 2.0 } else { 1.0 }, border_col)
            .opacity(if in_ego && in_focus { 1.0 } else { 0.22 })
            .on_hover_change(move |s: &mut S, hovered: bool, tx: &mut Tx| {
                let target = if hovered {
                    Some(hover_id.clone())
                } else if s.gui().topology_hovered_node_id.as_deref() == Some(hover_id.as_str()) {
                    None
                } else {
                    return;
                };
                dispatch(s, tx, GuiAction::HoverTopologyNode(target));
            })
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::SelectTopologyNode(Some(select_id.clone())),
                );
                if s.gui().topology_ego_hops > 0 {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SelectTopologyEgoCenter(Some(nav_key.clone())),
                    );
                }
                dispatch(
                    s,
                    tx,
                    GuiAction::OpenInspector {
                        key: nav_key.clone(),
                        tab: InspectorTab::Overview,
                    },
                );
            })
            .on_double_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::OpenTopologyNodeInNewTab(dbl_key.clone()));
            })
            .on_key(move |s: &mut S, ev: &rune::KeyEvent, tx: &mut Tx| {
                if ev.key == rune::Key::Enter {
                    dispatch(
                        s,
                        tx,
                        GuiAction::OpenTopologyNodeInNewTab(enter_key.clone()),
                    );
                    true
                } else {
                    false
                }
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
                        text(node.key.kind.kind.clone())
                            .font(theme.ty_overline)
                            .color(colors.fg)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(spacer())
                    .child(if is_blast {
                        text("BLAST")
                            .font(theme.ty_overline)
                            .color(theme.k8s.failed.fg)
                    } else {
                        text(node.key.namespace.clone().unwrap_or_default())
                            .font(k.ty.small)
                            .color(k.c.text_faint)
                            .truncate()
                            .shrink()
                            .min_w(0.0)
                    }),
            )
            .child(
                text(node.key.name.clone())
                    .font(theme.ty_mono_num)
                    .color(k.c.text_base)
                    .truncate()
                    .w_full()
                    .min_w(0.0),
            );

        if gui.topology_traffic_overlay {
            let mut total_rps = 0.0_f64;
            let mut max_err = 0.0_f64;
            let mut matched_any = false;
            for m in traffic_edges {
                let ns_ok = match (node.key.namespace.as_deref(), m.target_namespace.as_deref()) {
                    (Some(a), Some(b)) => a == b,
                    _ => true,
                };
                if ns_ok
                    && (node.key.name == m.target_workload
                        || node.key.name == m.source_workload
                        || node.key.name.contains(&m.target_workload)
                        || node.key.name.contains(&m.source_workload))
                {
                    total_rps += m.requests_per_sec;
                    max_err = max_err.max(m.error_rate_percent);
                    matched_any = true;
                }
            }
            if matched_any {
                card = card.child(
                    text(format!("{total_rps:.1} rps · {max_err:.1}% err"))
                        .font(theme.ty_overline)
                        .color(if max_err >= 1.0 {
                            theme.k8s.failed.fg
                        } else {
                            k.c.info.fg
                        }),
                );
            }
        }
        if !node.badges.is_empty() {
            let mut b_row = row().w_full().min_w(0.0).gap(4.0).flex_wrap().shrink();
            for b in node.badges.iter().take(2) {
                b_row = b_row.child(
                    text(b.clone())
                        .font(theme.ty_overline)
                        .color(k.c.text_muted),
                );
            }
            card = card.child(b_row);
        }

        stage = stage.child(card);
    }

    // Layer 3: Real Hubble/Istio edge RPS & error-rate badges
    for (idx, (mx, my, label, is_err, active)) in edge_badges.into_iter().enumerate() {
        let badge_colors = if is_err { theme.k8s.failed } else { k.c.info };
        stage = stage.child(
            row()
                .key(format!("topo-edge-traffic-{idx}"))
                .absolute((mx - 52.0).max(4.0), (my - 10.0).max(4.0))
                .px(6.0)
                .py(2.0)
                .radius(4.0)
                .fill(k.c.bg_base)
                .border(1.0, badge_colors.border)
                .opacity(if active { 0.96 } else { 0.2 })
                .child(text(label).font(theme.ty_overline).color(badge_colors.fg)),
        );
    }

    let pane = [
        ctx.topology_pane_size[0].max(240.0),
        ctx.topology_pane_size[1].max(200.0),
    ];
    Canvas::new(
        |s: &mut S| &mut s.gui_mut().widgets.topology_zoom,
        content_size,
        stage,
    )
    .key("topology-zoom-pan")
    .label(tr(ctx.lang, "nav.topology"))
    .padding(20.0)
    .min_scale(0.18)
    .max_scale(2.5)
    .build(&gui.widgets.topology_zoom, pane)
}

fn compute_ego_nodes(graph: &TopologyGraph, center: &str, max_hops: u8) -> BTreeSet<String> {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(center.to_owned());
    queue.push_back((center.to_owned(), 0u8));

    while let Some((cur, depth)) = queue.pop_front() {
        if depth >= max_hops {
            continue;
        }
        for edge in &graph.edges {
            if edge.from == cur && visited.insert(edge.to.clone()) {
                queue.push_back((edge.to.clone(), depth + 1));
            }
            if edge.to == cur && visited.insert(edge.from.clone()) {
                queue.push_back((edge.from.clone(), depth + 1));
            }
        }
    }
    visited
}

fn edge_color(rel: TopologyRelationKind, theme: &ClustivoTheme) -> Color {
    match rel {
        TopologyRelationKind::Owner => theme.kit.c.text_accent,
        TopologyRelationKind::Route => theme.k8s.running.fg,
        TopologyRelationKind::Selector => theme.k8s.pending.fg,
        TopologyRelationKind::Mount => theme.k8s.terminating.fg,
        TopologyRelationKind::Rbac => theme.k8s.failed.fg,
        TopologyRelationKind::NetPol => theme.kit.c.info.fg,
        TopologyRelationKind::Bridged => theme.kit.c.text_strong,
    }
}

fn edge_legend_chip(label: &str, color: Color, theme: &ClustivoTheme) -> El {
    row()
        .shrink_by(0.0)
        .center_y()
        .gap(4.0)
        .px(6.0)
        .py(2.0)
        .radius(4.0)
        .fill(theme.kit.c.layer_01)
        .border(1.0, theme.kit.c.border_muted)
        .child(el().size(8.0, 2.5).radius(1.0).fill(color).a11y_hidden())
        .child(
            text(label)
                .font(theme.ty_overline)
                .color(theme.kit.c.text_muted),
        )
}

fn banner_strip(msg: &str, colors: rune_kit::StateColors, theme: &ClustivoTheme) -> El {
    row()
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(6.0)
        .radius(6.0)
        .fill(colors.bg)
        .border(1.0, colors.border)
        .child(
            text(msg)
                .font(theme.kit.ty.small)
                .color(colors.fg)
                .wrap()
                .w_full()
                .min_w(0.0),
        )
}

/// Hierarchical **Node Topology** view (`Region -> Zone -> Node` donuts + Pod health micro-squares).
pub fn render_node_topology<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let mode_toggle = row()
        .gap(4.0)
        .shrink_by(0.0)
        .child(
            Button::new(tr(lang, "nav.topology"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Topology));
                })
                .build(k),
        )
        .child(
            Button::new(tr(lang, "nav.node_topology"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::NodeTopology));
                })
                .build(k),
        );

    let nodes = gui
        .active_cluster_state()
        .and_then(|c| c.resources_by_kind.get("/v1/Node"))
        .map_or(&[][..], Vec::as_slice);
    let pods = gui
        .active_cluster_state()
        .and_then(|c| c.resources_by_kind.get("/v1/Pod"))
        .map_or(&[][..], Vec::as_slice);

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(view_header(
            tr(lang, "nav.node_topology"),
            "Cluster → Region → Availability Zone → Node CPU/Memory donuts & Pod health squares",
            Some(mode_toggle),
            theme,
        ));

    if nodes.is_empty() {
        return content.child(empty_state(
            "No Nodes Discovered",
            "Connect to a cluster to inspect Node zones, conditions, and allocatable capacity.",
            theme,
        ));
    }

    // Group nodes by Region -> Zone
    let mut regions: BTreeMap<String, BTreeMap<String, Vec<&ResourceRecord>>> = BTreeMap::new();
    for node in nodes {
        let region = node
            .labels
            .get("topology.kubernetes.io/region")
            .cloned()
            .unwrap_or_else(|| "default-region".to_owned());
        let zone = node
            .labels
            .get("topology.kubernetes.io/zone")
            .cloned()
            .unwrap_or_else(|| "default-zone".to_owned());
        regions
            .entry(region)
            .or_default()
            .entry(zone)
            .or_default()
            .push(node);
    }

    for (region, zones) in regions {
        let mut region_card = card_shell(theme).child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .child(
                    text(format!("REGION  {region}"))
                        .font(theme.ty_overline)
                        .color(k.c.text_accent),
                )
                .child(chip_pill(&format!("{} zones", zones.len()), theme)),
        );

        let mut zones_row = row().w_full().min_w(0.0).gap(12.0).flex_wrap().shrink();
        for (zone, zone_nodes) in zones {
            let mut zone_box = col()
                .grow(1.0)
                .min_w(260.0)
                .padding(10.0)
                .gap(8.0)
                .radius(8.0)
                .fill(k.c.bg_base)
                .border(1.0, k.c.border_base)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .center_y()
                        .child(
                            text(format!("ZONE  {zone}"))
                                .font(theme.ty_overline)
                                .color(k.c.text_muted),
                        )
                        .child(chip_pill(&format!("{} nodes", zone_nodes.len()), theme)),
                );

            for node in zone_nodes {
                let nav_key = node.key.clone();
                let colors = theme.status_colors(&node.status_phase, node.health);
                let node_pods: Vec<&ResourceRecord> = pods
                    .iter()
                    .filter(|p| p.node_name.as_deref() == Some(node.key.name.as_str()))
                    .collect();

                let cpu_alloc = node.cpu_limit_m.unwrap_or(4000).max(1);
                let cpu_used = node.cpu_usage_m.unwrap_or(node.cpu_request_m.unwrap_or(0));
                let cpu_pct = (cpu_used as f32 / cpu_alloc as f32).clamp(0.0, 1.0);

                let mem_alloc = node.mem_limit_bytes.unwrap_or(16_000_000_000).max(1);
                let mem_used = node
                    .mem_usage_bytes
                    .unwrap_or(node.mem_request_bytes.unwrap_or(0));
                let mem_pct = (mem_used as f32 / mem_alloc as f32).clamp(0.0, 1.0);

                let mut pod_squares = row().w_full().min_w(0.0).gap(3.0).flex_wrap().shrink();
                if node_pods.is_empty() {
                    pod_squares = pod_squares.child(
                        text("No pods assigned")
                            .font(k.ty.small)
                            .color(k.c.text_faint),
                    );
                } else {
                    for p in &node_pods {
                        let sq_col = health_dot_color(p.health, theme);
                        pod_squares = pod_squares
                            .child(el().size(11.0, 11.0).radius(2.5).fill(sq_col).a11y_hidden());
                    }
                }

                let role = node
                    .labels
                    .get("kubernetes.io/role")
                    .or_else(|| node.extra_columns.get("roles"))
                    .cloned()
                    .unwrap_or_else(|| "worker".to_owned());

                zone_box = zone_box.child(
                    col()
                        .role("button")
                        .label(format!(
                            "{}: {}",
                            tr(lang, "a11y.topology_node"),
                            node.key.name
                        ))
                        .w_full()
                        .min_w(0.0)
                        .padding(10.0)
                        .gap(8.0)
                        .radius(8.0)
                        .fill(k.c.layer_01)
                        .border(1.0, colors.border)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::OpenInspector {
                                    key: nav_key.clone(),
                                    tab: InspectorTab::Overview,
                                },
                            );
                        })
                        .child(
                            row()
                                .w_full()
                                .min_w(0.0)
                                .gap(6.0)
                                .center_y()
                                .child(
                                    text(node.key.name.clone())
                                        .font(theme.ty_mono_num)
                                        .color(k.c.text_base)
                                        .truncate()
                                        .grow(1.0)
                                        .min_w(0.0),
                                )
                                .child(chip_pill(&role, theme))
                                .child(status_pill(&node.status_phase, colors, theme)),
                        )
                        .child(
                            row()
                                .w_full()
                                .min_w(0.0)
                                .gap(16.0)
                                .flex_wrap()
                                .shrink()
                                .center_y()
                                .child(
                                    row()
                                        .gap(6.0)
                                        .center_y()
                                        .child(
                                            ProgressCircle::new(cpu_pct)
                                                .size(30.0)
                                                .label("CPU usage")
                                                .build(k),
                                        )
                                        .child(
                                            col()
                                                .child(
                                                    text(format!("CPU {:.0}%", cpu_pct * 100.0))
                                                        .font(k.ty.small_medium)
                                                        .color(k.c.text_base),
                                                )
                                                .child(
                                                    text(format!(
                                                        "{}/{}",
                                                        format_millicores(lang, cpu_used),
                                                        format_millicores(lang, cpu_alloc)
                                                    ))
                                                    .font(theme.ty_overline)
                                                    .color(k.c.text_muted),
                                                ),
                                        ),
                                )
                                .child(
                                    row()
                                        .gap(6.0)
                                        .center_y()
                                        .child(
                                            ProgressCircle::new(mem_pct)
                                                .size(30.0)
                                                .label("Memory usage")
                                                .build(k),
                                        )
                                        .child(
                                            col()
                                                .child(
                                                    text(format!("MEM {:.0}%", mem_pct * 100.0))
                                                        .font(k.ty.small_medium)
                                                        .color(k.c.text_base),
                                                )
                                                .child(
                                                    text(format!(
                                                        "{}/{}",
                                                        format_bytes(lang, mem_used),
                                                        format_bytes(lang, mem_alloc)
                                                    ))
                                                    .font(theme.ty_overline)
                                                    .color(k.c.text_muted),
                                                ),
                                        ),
                                ),
                        )
                        .child(
                            col()
                                .w_full()
                                .min_w(0.0)
                                .gap(4.0)
                                .child(
                                    text(format!("Pods ({})", node_pods.len()))
                                        .font(theme.ty_overline)
                                        .color(k.c.text_faint),
                                )
                                .child(pod_squares),
                        ),
                );
            }
            zones_row = zones_row.child(zone_box);
        }
        region_card = region_card.child(zones_row);
        content = content.child(region_card);
    }

    col()
        .key("node-topology-view")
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

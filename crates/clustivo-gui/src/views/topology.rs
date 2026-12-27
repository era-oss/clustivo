//! 4-Layout Resource Topology Map (`ZoomPan` + directional connector canvas)
//! and hierarchical Node Topology (`Region -> Zone -> Node` donuts + Pod health squares).

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use clustivo_i18n::{format_bytes, format_millicores, tr, tr_fmt};
use clustivo_types::{
    HealthLevel, HubbleStreamFilter, HubbleVerdict, NamespaceScope, NodeTopologyCard,
    ResourceRecord, TopologyGraph, TopologyLayoutKind, TopologyOverlayMode, TopologyRelationKind,
    TrafficEdgeMetric,
};
use rune::{Color, El, Icon, LineCap, ScrollSpec, Shape, Tx, canvas, col, el, row, spacer, text};
use rune_kit::zoom_pan::Canvas;
use rune_kit::{Button, ButtonVariant, ControlSize, ProgressCircle, ScrollBar, StateColors};

use crate::components::icon_btn::{IconChromeButton, IconChromeVariant};
use crate::components::status::{classify_status_glyph, status_pill as ds_status_pill};
use crate::host::GuiHost;
use crate::state::{ActiveView, GuiAction, InspectorTab, format_utc_hms};
use crate::theme::{ClustivoTheme, chrome, radius, spacing};
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, health_dot_color, view_header,
};

thread_local! {
    static TOPOLOGY_LIST_VIEW: Cell<bool> = const { Cell::new(false) };
}

static ICON_TOPO_ZOOM_OUT: Icon = Icon {
    name: "clustivo-topo-zoom-out",
    view: 16.0,
    body: r#"<path d="M3.5 8H12.5" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" fill="none"/>"#,
};
static ICON_TOPO_ZOOM_IN: Icon = Icon {
    name: "clustivo-topo-zoom-in",
    view: 16.0,
    body: r#"<path d="M8 3.5V12.5M3.5 8H12.5" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" fill="none"/>"#,
};
static ICON_TOPO_FIT: Icon = Icon {
    name: "clustivo-topo-fit",
    view: 16.0,
    body: r#"<path d="M2.5 5.6V3.5A1 1 0 0 1 3.5 2.5H5.6M10.4 2.5H12.5A1 1 0 0 1 13.5 3.5V5.6M13.5 10.4V12.5A1 1 0 0 1 12.5 13.5H10.4M5.6 13.5H3.5A1 1 0 0 1 2.5 12.5V10.4" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><circle cx="8" cy="8" r="1.5" fill="currentColor"/>"#,
};
static ICON_TOPO_LIST: Icon = Icon {
    name: "clustivo-topo-list",
    view: 16.0,
    body: r#"<path d="M5.5 4.2H13.5M5.5 8H13.5M5.5 11.8H13.5M2.6 4.2H2.8M2.6 8H2.8M2.6 11.8H2.8" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" fill="none"/>"#,
};

fn status_pill(label: &str, colors: StateColors, theme: &ClustivoTheme) -> El {
    ds_status_pill(
        label,
        classify_status_glyph(label, HealthLevel::Unknown),
        colors,
        theme,
    )
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    // Mode toggle: Resource Map vs Hubble L7 Flows vs Node Topology
    let hubble_tab = gui.topology_hubble_tab;
    let mode_toggle = row()
        .gap(4.0)
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .child(
            Button::new(tr(lang, "nav.topology"))
                .variant(if !hubble_tab {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleTopologyHubbleTab(false));
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Topology));
                })
                .build(k)
                .key("topology-tab-map"),
        )
        .child(
            Button::new(tr(lang, "hubble.nav"))
                .variant(if hubble_tab {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleTopologyHubbleTab(true));
                    if let Some(cid) = s.gui().active_cluster.clone() {
                        dispatch(
                            s,
                            tx,
                            GuiAction::FetchHubbleL7Flows(HubbleStreamFilter {
                                cluster_id: cid,
                                namespace: s.gui().selected_single_namespace(),
                                ..Default::default()
                            }),
                        );
                    }
                })
                .build(k)
                .key("topology-tab-hubble"),
        )
        .child(
            Button::new(tr(lang, "nav.node_topology"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleTopologyHubbleTab(false));
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::NodeTopology));
                })
                .build(k)
                .key("topology-tab-nodes"),
        );

    let mut content = col()
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(spacing::MD)
        .gap(spacing::MD)
        .child(view_header(
            if hubble_tab {
                tr(lang, "hubble.title")
            } else {
                tr(lang, "nav.topology")
            },
            if hubble_tab {
                "Cilium Hubble Relay L7 HTTP / DNS / gRPC flow verdicts & service p50/p95/p99 latencies"
            } else {
                "OwnerReferences, Selector, Ingress/Gateway, Mount, RBAC & NetworkPolicy graph"
            },
            Some(mode_toggle),
            theme,
        ));

    if hubble_tab {
        content = content.child(render_hubble_l7_inspector(ctx));
        return col()
            .key("topology-hubble-view")
            .w_full()
            .h_full()
            .min_w(0.0)
            .min_h(0.0)
            .child(content);
    }

    // Floating Overlay Controls Pill Bar (moved on top of canvas to free vertical space at 960x620)
    let list_view_on = TOPOLOGY_LIST_VIEW.with(Cell::get);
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
        .key("topology-floating-controls-bar")
        .role("toolbar")
        .gap(spacing::SM)
        .flex_wrap()
        .shrink()
        .min_w(0.0)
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
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetTopologyLayout(lk));
                })
                .build(k),
        );
    }

    controls = controls
        .child(el().w(1.0).h(16.0).fill(k.c.border_weak).a11y_hidden())
        .child(
            Button::new(if gui.topology_kind_bridging {
                "Bridge ON"
            } else {
                "Bridge"
            })
            .variant(if gui.topology_kind_bridging {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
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
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetTopologyEgoHops(hops));
                })
                .build(k),
        );
    }

    let devsec_on = gui.topology_overlay_mode == TopologyOverlayMode::DevSecAttackSurface;
    controls = controls
        .child(
            Button::new(if gui.topology_blast_radius {
                format!("{} ON", tr(lang, "topology.blast_radius"))
            } else {
                tr(lang, "topology.blast_radius").to_owned()
            })
            .variant(if gui.topology_blast_radius {
                ButtonVariant::Danger
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleTopologyBlastRadius);
            })
            .build(k)
            .key("topology-blast-radius-btn"),
        )
        .child(
            Button::new(if devsec_on {
                format!("{} ON", tr(lang, "attack_paths.devsec_overlay"))
            } else {
                tr(lang, "attack_paths.devsec_overlay").to_owned()
            })
            .variant(if devsec_on {
                ButtonVariant::Danger
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                let next =
                    if s.gui().topology_overlay_mode == TopologyOverlayMode::DevSecAttackSurface {
                        TopologyOverlayMode::Standard
                    } else {
                        TopologyOverlayMode::DevSecAttackSurface
                    };
                dispatch(s, tx, GuiAction::SetTopologyOverlayMode(next));
                if next == TopologyOverlayMode::DevSecAttackSurface {
                    dispatch(s, tx, GuiAction::AnalyzeAttackPaths);
                }
            })
            .build(k)
            .key("topology-devsec-overlay-btn"),
        )
        .child(
            Button::new(if gui.topology_traffic_overlay {
                format!("{} ON", tr(lang, "hubble.l7_overlay"))
            } else {
                tr(lang, "hubble.l7_overlay").to_owned()
            })
            .variant(if gui.topology_traffic_overlay {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleTopologyTrafficOverlay);
            })
            .build(k)
            .key("topology-traffic-overlay-btn"),
        )
        .child(
            Button::new("Kubeshark")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::LaunchKubeshark);
                })
                .build(k),
        )
        .child(
            Button::new(tr(lang, "topology.export_pdf"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ExportTopologyPdf);
                })
                .build(k)
                .key("topology-export-pdf-btn"),
        )
        .child(
            Button::new(tr(lang, "topology.export_svg"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ExportTopologySvg);
                })
                .build(k)
                .key("topology-export-svg-btn"),
        )
        .child(
            Button::new(tr(lang, "topology.export_png"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ExportTopologyPng);
                })
                .build(k)
                .key("topology-export-png-btn"),
        )
        .child(el().w(1.0).h(16.0).fill(k.c.border_weak).a11y_hidden())
        .child(
            IconChromeButton::new(
                "topology-list-view-toggle",
                &ICON_TOPO_LIST,
                if list_view_on {
                    "Switch to Canvas Map View"
                } else {
                    "Switch to Accessible List View"
                },
                theme,
            )
            .box_size(24.0)
            .icon_size(14.0)
            .variant(IconChromeVariant::Outline)
            .active(list_view_on)
            .build(move |s: &mut S, _tx: &mut Tx| {
                TOPOLOGY_LIST_VIEW.with(|c| c.set(!c.get()));
                s.gui_mut().bump_revision();
            }),
        )
        .child(
            row()
                .gap(spacing::XS)
                .shrink_by(0.0)
                .center_y()
                .child(
                    IconChromeButton::new(
                        "topology-zoom-out-btn",
                        &ICON_TOPO_ZOOM_OUT,
                        tr(lang, "a11y.zoom_out"),
                        theme,
                    )
                    .box_size(24.0)
                    .icon_size(14.0)
                    .variant(IconChromeVariant::Outline)
                    .tooltip(format!("{} (-)", tr(lang, "a11y.zoom_out")))
                    .build(|s: &mut S, tx: &mut Tx| {
                        s.gui_mut().widgets.topology_zoom.zoom_by(0.8, tx);
                    }),
                )
                .child(chip_pill(
                    &format!(
                        "{:.0}%",
                        (gui.widgets.topology_zoom.scale() * 100.0).max(25.0)
                    ),
                    theme,
                ))
                .child(
                    IconChromeButton::new(
                        "topology-zoom-fit-btn",
                        &ICON_TOPO_FIT,
                        tr(lang, "a11y.zoom_reset"),
                        theme,
                    )
                    .box_size(24.0)
                    .icon_size(14.0)
                    .variant(IconChromeVariant::Ghost)
                    .tooltip("Auto-fit / Reset zoom (0)")
                    .build(|s: &mut S, tx: &mut Tx| {
                        s.gui_mut().widgets.topology_zoom.fit(tx);
                    }),
                )
                .child(
                    IconChromeButton::new(
                        "topology-zoom-in-btn",
                        &ICON_TOPO_ZOOM_IN,
                        tr(lang, "a11y.zoom_in"),
                        theme,
                    )
                    .box_size(24.0)
                    .icon_size(14.0)
                    .variant(IconChromeVariant::Outline)
                    .tooltip(format!("{} (+)", tr(lang, "a11y.zoom_in")))
                    .build(|s: &mut S, tx: &mut Tx| {
                        s.gui_mut().widgets.topology_zoom.zoom_by(1.25, tx);
                    }),
                ),
        );

    let floating_pill = row()
        .max_w((ctx.topology_pane_size[0] - 24.0).max(240.0))
        .min_w(0.0)
        .px(spacing::MD)
        .py(spacing::SM)
        .radius(radius::LG)
        .fill(theme.surface_glass)
        .border(if theme.high_contrast { 1.5 } else { 1.0 }, k.c.border_weak)
        .flex_wrap()
        .shrink()
        .child(controls);

    let Some(graph) = gui.active_cluster_state().and_then(|c| c.topology.as_ref()) else {
        return content.child(floating_pill).child(empty_state(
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
        let mut guard_row = row()
            .key("topology-over-limit-banner")
            .w_full()
            .min_w(0.0)
            .px(10.0)
            .py(6.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .radius(6.0)
            .fill(theme.k8s.failed.bg)
            .border(1.0, theme.k8s.failed.border)
            .child(
                text("1,500-node safeguard active — pick a namespace or bridge Pods/ReplicaSets:")
                    .font(k.ty.small)
                    .color(theme.k8s.failed.fg)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        for (ns_name, count) in graph.over_limit_namespaces.iter().take(6) {
            let ns_pick = ns_name.clone();
            guard_row = guard_row.child(
                Button::new(format!("{ns_name} ({count})"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::SelectNamespace(NamespaceScope::Named(ns_pick.clone())),
                        );
                    })
                    .build(k),
            );
        }
        guard_row = guard_row.child(
            Button::new("Hide Pods & ReplicaSets")
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    if !s.gui().topology_kind_bridging {
                        dispatch(s, tx, GuiAction::ToggleTopologyKindBridging);
                    }
                })
                .build(k)
                .key("topology-hide-pods-rs-btn"),
        );
        content = content.child(guard_row);
    }

    // Legend & metrics strip
    let mut legend_row = row()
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
        ));
    if gui.topology_blast_radius {
        let anchor_id = gui
            .topology_selected_node_id
            .as_deref()
            .or_else(|| graph.nodes.first().map(|n| n.id.as_str()));
        if let Some(anchor) = anchor_id {
            let impacted = compute_blast_radius_nodes(graph, anchor);
            let downstream_count = impacted.len().saturating_sub(1);
            legend_row = legend_row.child(status_pill(
                &format!("Blast Radius: {downstream_count} downstream"),
                theme.k8s.failed,
                theme,
            ));
        }
    }
    content = content.child(legend_row);

    // Build GPU ZoomPan Canvas with floating overlay pill bar OR accessible List View
    let canvas_frame = if list_view_on {
        col()
            .key("topology-canvas-frame")
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .min_h(320.0)
            .gap(spacing::SM)
            .padding(spacing::SM)
            .radius(radius::LG)
            .fill(k.c.bg_deep)
            .border(1.0, k.c.border_weak)
            .child(floating_pill)
            .child(build_topology_list_view(graph, ctx))
    } else {
        let canvas_el = build_topology_canvas(graph, ctx);
        col()
            .key("topology-canvas-frame")
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .min_h(320.0)
            .radius(radius::LG)
            .fill(k.c.bg_deep)
            .border(1.0, k.c.border_weak)
            .clip_soft(0.0)
            .child(canvas_el)
            .child(floating_pill.absolute(8.0, 8.0))
    };

    content = content.child(canvas_frame);

    col()
        .key("topology-view")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .on_key(|s: &mut S, ev: &rune::KeyEvent, tx: &mut Tx| {
            if let rune::Key::Text(ch) = &ev.key {
                match ch.as_str() {
                    "+" | "=" => {
                        s.gui_mut().widgets.topology_zoom.zoom_by(1.25, tx);
                        return true;
                    }
                    "-" | "_" => {
                        s.gui_mut().widgets.topology_zoom.zoom_by(0.8, tx);
                        return true;
                    }
                    "0" => {
                        s.gui_mut().widgets.topology_zoom.fit(tx);
                        return true;
                    }
                    _ => {}
                }
            }
            false
        })
        .child(content)
}

/// Accessible keyboard-navigable tabular alternative to the spatial topology canvas (`map-text-alternative`).
fn build_topology_list_view<S: GuiHost>(graph: &TopologyGraph, ctx: &ViewRenderCtx<'_, S>) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;

    let mut in_deg: HashMap<&str, usize> = HashMap::with_capacity(graph.nodes.len());
    let mut out_deg: HashMap<&str, usize> = HashMap::with_capacity(graph.nodes.len());
    for edge in &graph.edges {
        *out_deg.entry(edge.from.as_str()).or_insert(0) += 1;
        *in_deg.entry(edge.to.as_str()).or_insert(0) += 1;
    }

    let mut rows = col()
        .key("topology-list-view")
        .role("table")
        .label("Topology nodes accessible list view")
        .w_full()
        .min_w(0.0)
        .gap(spacing::XS)
        .padding(spacing::SM)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .min_h(chrome::TABLE_HEADER_H_DENSE)
                .px(spacing::MD)
                .gap(spacing::MD)
                .center_y()
                .child(
                    text("RESOURCE")
                        .font(theme.ty_overline)
                        .color(k.c.text_faint)
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    text("KIND")
                        .font(theme.ty_overline)
                        .color(k.c.text_faint)
                        .shrink_by(0.0),
                )
                .child(
                    text("LINKS")
                        .font(theme.ty_overline)
                        .color(k.c.text_faint)
                        .shrink_by(0.0),
                )
                .child(
                    text("STATUS")
                        .font(theme.ty_overline)
                        .color(k.c.text_faint)
                        .shrink_by(0.0),
                ),
        );

    for node in &graph.nodes {
        let nav_key = node.key.clone();
        let select_id = node.id.clone();
        let colors = theme.status_colors(&node.key.kind.kind, node.health);
        let glyph = classify_status_glyph(&node.key.kind.kind, node.health);
        let status_label = match node.health {
            HealthLevel::Healthy => "Healthy",
            HealthLevel::Warning => "Warning",
            HealthLevel::Pending => "Pending",
            HealthLevel::Error => "Error",
            HealthLevel::Unknown => "Unknown",
        };
        let inbound = in_deg.get(node.id.as_str()).copied().unwrap_or(0);
        let outbound = out_deg.get(node.id.as_str()).copied().unwrap_or(0);
        let qualified = node.key.display_qualified();

        rows = rows.child(
            row()
                .key(format!("topo-list-row-{}", node.id))
                .role("button")
                .label(format!(
                    "{} {} ({status_label}, {inbound} in, {outbound} out)",
                    node.key.kind.kind, qualified
                ))
                .w_full()
                .min_w(0.0)
                .min_h(if theme.dense {
                    chrome::TABLE_ROW_H_DENSE
                } else {
                    chrome::TABLE_ROW_H
                })
                .px(spacing::MD)
                .py(spacing::XS)
                .gap(spacing::MD)
                .flex_wrap()
                .shrink()
                .center_y()
                .radius(radius::MD)
                .fill(k.c.layer_01)
                .border(1.0, k.c.border_muted)
                .hover_fill(k.c.layer_02)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SelectTopologyNode(Some(select_id.clone())),
                    );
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
                    text(qualified)
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .min_w(120.0),
                )
                .child(chip_pill(&node.key.kind.kind, theme))
                .child(chip_pill(&format!("{inbound} in / {outbound} out"), theme))
                .child(ds_status_pill(status_label, glyph, colors, theme)),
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
        .child(rows)
        .scroll_bar(k)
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
        max_x = max_x.max(node.x + w + 24.0);
        max_y = max_y.max(node.y + h + 24.0);
    }
    for g in &graph.groups {
        max_x = max_x.max(g.x + g.w + 16.0);
        max_y = max_y.max(g.y + g.h + 16.0);
    }
    let content_size = [max_x.max(920.0), max_y.max(460.0)];

    let mut combined_traffic_edges: Vec<&TrafficEdgeMetric> = gui
        .active_cluster_state()
        .map(|c| c.traffic_edges.iter().collect())
        .unwrap_or_default();
    if let Some(hubble) = gui
        .active_cluster_state()
        .and_then(|c| c.hubble_flows.as_ref())
    {
        for e in &hubble.topology_edges {
            combined_traffic_edges.push(e);
        }
    }
    let traffic_edges: &[&TrafficEdgeMetric] = combined_traffic_edges.as_slice();
    let traffic_by_workload: HashMap<&str, Vec<&TrafficEdgeMetric>> =
        if gui.topology_traffic_overlay && !traffic_edges.is_empty() {
            let mut idx: HashMap<&str, Vec<&TrafficEdgeMetric>> =
                HashMap::with_capacity(traffic_edges.len().saturating_mul(2));
            for &m in traffic_edges {
                if !m.target_workload.is_empty() {
                    idx.entry(m.target_workload.as_str()).or_default().push(m);
                }
                if !m.source_workload.is_empty() && m.source_workload != m.target_workload {
                    idx.entry(m.source_workload.as_str()).or_default().push(m);
                }
            }
            idx
        } else {
            HashMap::new()
        };

    let devsec_on = gui.topology_overlay_mode == TopologyOverlayMode::DevSecAttackSurface;
    let attack_tags_by_obj = gui
        .active_cluster_state()
        .and_then(|c| c.attack_paths.as_ref())
        .map(|r| &r.tags_by_object);
    let runtime_alerts = gui
        .active_cluster_state()
        .and_then(|c| c.runtime_security.as_ref())
        .map_or(&[][..], |r| r.alerts.as_slice());

    // BUG-02: Compute directed downstream blast radius strictly from selected anchor
    // (avoiding stale pre-flagged nodes from a previous selection when an anchor is active).
    let blast_set: Option<BTreeSet<String>> = if gui.topology_blast_radius {
        let impacted = if let Some(anchor) = gui.topology_selected_node_id.as_deref() {
            compute_blast_radius_nodes(graph, anchor)
        } else {
            let preflagged: BTreeSet<String> = graph
                .nodes
                .iter()
                .filter(|n| n.in_blast_radius)
                .map(|n| n.id.clone())
                .collect();
            if !preflagged.is_empty() {
                preflagged
            } else if let Some(first) = graph.nodes.first() {
                compute_blast_radius_nodes(graph, &first.id)
            } else {
                BTreeSet::new()
            }
        };
        Some(impacted)
    } else {
        None
    };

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
            .rounded_rect([g.x, g.y, g.w, g.h], 10.0, k.c.layer_01.alpha(0.72))
            .stroke_with(
                vec![
                    [g.x, g.y],
                    [g.x + g.w, g.y],
                    [g.x + g.w, g.y + g.h],
                    [g.x, g.y + g.h],
                ],
                true,
                1.2,
                LineCap::Round,
                k.c.border_base.alpha(0.95),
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
        let in_blast = blast_set
            .as_ref()
            .is_none_or(|s| s.contains(edge.from.as_str()) && s.contains(edge.to.as_str()));
        let active = in_ego && in_focus && in_blast;
        let base_col = if blast_set.is_some() && in_blast {
            theme.k8s.failed.fg
        } else {
            edge_color(edge.relation, theme)
        };
        let col = if active {
            base_col
        } else {
            base_col.alpha(0.30)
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

        let width = if blast_set.as_ref().is_some_and(|s| s.contains(&edge.to)) {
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
            && let Some(m) = match_traffic_edge_refs(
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
            let mut label = format!(
                "{} · {}",
                tr_fmt(ctx.lang, "topology.traffic_rps", &[("rps", &rps_str)]),
                tr_fmt(
                    ctx.lang,
                    "topology.traffic_error_rate",
                    &[("rate", &err_str)]
                )
            );
            // T4-38: Append p95 latency to traffic edge pills
            if let Some(lat) = m.p95_latency_ms {
                label.push_str(&format!(" · {lat:.0}ms p95"));
            }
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
    let group_member_counts: Vec<(usize, usize)> =
        if gui.topology_layout == TopologyLayoutKind::Grouped && !graph.groups.is_empty() {
            let mut counts = vec![(0usize, 0usize); graph.groups.len()];
            for node in &graph.nodes {
                let cx = node.x + node.w * 0.5;
                let cy = node.y + node.h * 0.5;
                let healthy = usize::from(node.health == HealthLevel::Healthy);
                for (gi, g) in graph.groups.iter().enumerate() {
                    if cx >= g.x && cx <= g.x + g.w && cy >= g.y && cy <= g.y + g.h {
                        counts[gi].0 += 1;
                        counts[gi].1 += healthy;
                        break;
                    }
                }
            }
            counts
        } else {
            Vec::new()
        };
    for (gi, g) in graph.groups.iter().enumerate() {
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
        if let Some(&(total_members, healthy_members)) = group_member_counts.get(gi)
            && total_members > 0
        {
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
        let is_blast = blast_set.as_ref().is_some_and(|s| s.contains(&node.id));
        let dimmed_by_blast = blast_set.is_some() && !is_blast;

        // F-20.4 DevSec Overlay risk tags lookup
        let devsec_tags = if devsec_on {
            attack_tags_by_obj.and_then(|map| {
                let qualified = node.key.display_qualified();
                map.get(&qualified)
                    .or_else(|| map.get(&node.key.name))
                    .or_else(|| {
                        let k_key = format!(
                            "{}/{}/{}",
                            node.key.kind.kind,
                            node.key.namespace.as_deref().unwrap_or(""),
                            node.key.name
                        );
                        map.get(&k_key)
                    })
            })
        } else {
            None
        };
        let has_devsec_risk = devsec_tags.is_some_and(|t| !t.is_empty());

        // F-23.8 Runtime Alert count matching this node
        let node_alert_count: usize = runtime_alerts
            .iter()
            .filter(|al| {
                let ns_match = match (node.key.namespace.as_deref(), al.namespace.as_deref()) {
                    (Some(a), Some(b)) => a == b,
                    (None, None) => true,
                    _ => false,
                };
                ns_match
                    && al.pod_name.as_deref().is_some_and(|pod| {
                        pod == node.key.name || pod.starts_with(&format!("{}-", node.key.name))
                    })
            })
            .count();

        let border_col = if is_blast || node_alert_count > 0 || has_devsec_risk {
            theme.k8s.failed.fg
        } else if is_selected {
            k.c.text_accent
        } else {
            colors.border
        };
        let node_opacity = if dimmed_by_blast {
            0.52
        } else if in_ego && in_focus {
            1.0
        } else {
            0.48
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
            .border(
                if is_blast || is_selected || node_alert_count > 0 || has_devsec_risk {
                    2.0
                } else {
                    1.0
                },
                border_col,
            )
            .opacity(node_opacity)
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
            .on_press(move |s: &mut S, tx: &mut Tx| {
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
            .on_double_press(move |s: &mut S, tx: &mut Tx| {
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
                    } else if node_alert_count > 0 {
                        text(format!("ALERT ({node_alert_count})"))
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
            let mut max_p95: Option<f64> = None;
            let mut matched_any = false;
            let candidates: &[&TrafficEdgeMetric] = traffic_by_workload
                .get(node.key.name.as_str())
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            // Always preserve prefix/substring fallback when no exact workload name matches,
            // regardless of edge count.
            let use_fallback = candidates.is_empty();
            let iter_edges = if use_fallback {
                traffic_edges
            } else {
                candidates
            };
            for &m in iter_edges {
                let ns_ok = match (node.key.namespace.as_deref(), m.target_namespace.as_deref()) {
                    (Some(a), Some(b)) => a == b,
                    _ => true,
                };
                if ns_ok
                    && (!use_fallback
                        || node.key.name == m.target_workload
                        || node.key.name == m.source_workload
                        || node.key.name.contains(&m.target_workload)
                        || node.key.name.contains(&m.source_workload))
                {
                    total_rps += m.requests_per_sec;
                    max_err = max_err.max(m.error_rate_percent);
                    if let Some(lat) = m.p95_latency_ms {
                        max_p95 = Some(max_p95.map_or(lat, |cur| cur.max(lat)));
                    }
                    matched_any = true;
                }
            }
            if matched_any {
                let p95_part = max_p95
                    .map(|lat| format!(" · {lat:.0}ms p95"))
                    .unwrap_or_default();
                card = card.child(
                    text(format!("{total_rps:.1} rps · {max_err:.1}% err{p95_part}"))
                        .font(theme.ty_overline)
                        .color(if max_err >= 1.0 {
                            theme.k8s.failed.fg
                        } else {
                            k.c.info.fg
                        })
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                );
            }
        }
        if let Some(tags) = devsec_tags
            && !tags.is_empty()
        {
            let mut d_row = row().w_full().min_w(0.0).gap(4.0).flex_wrap().shrink();
            for tag in tags.iter().take(2) {
                d_row = d_row.child(
                    text(format!("{tag:?}"))
                        .font(theme.ty_overline)
                        .color(theme.k8s.failed.fg),
                );
            }
            card = card.child(d_row);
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
                .opacity(if active { 0.96 } else { 0.48 })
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
    .padding(24.0)
    .min_scale(0.18)
    .max_scale(2.5)
    .build(&gui.widgets.topology_zoom, pane)
}

/// Zero-clone, zero-alloc counterpart to `state::match_traffic_edge` over borrowed edge refs.
fn match_traffic_edge_refs<'a>(
    metrics: &[&'a TrafficEdgeMetric],
    from_name: &str,
    from_ns: Option<&str>,
    to_name: &str,
    to_ns: Option<&str>,
) -> Option<&'a TrafficEdgeMetric> {
    let workload_matches = |node_name: &str, metric_wl: &str| {
        node_name == metric_wl
            || node_name
                .strip_prefix(metric_wl)
                .is_some_and(|rest| rest.starts_with('-'))
            || metric_wl
                .strip_prefix(node_name)
                .is_some_and(|rest| rest.starts_with('-'))
            || node_name.contains(metric_wl)
    };
    let ns_matches = |node_ns: Option<&str>, metric_ns: Option<&str>| match (node_ns, metric_ns) {
        (Some(a), Some(b)) => a == b,
        _ => true,
    };
    metrics.iter().copied().find(|m| {
        workload_matches(from_name, &m.source_workload)
            && workload_matches(to_name, &m.target_workload)
            && ns_matches(from_ns, m.source_namespace.as_deref())
            && ns_matches(to_ns, m.target_namespace.as_deref())
    })
}

fn compute_ego_nodes(graph: &TopologyGraph, center: &str, max_hops: u8) -> BTreeSet<String> {
    let mut adj: HashMap<&str, Vec<&str>> = HashMap::with_capacity(graph.nodes.len());
    for edge in &graph.edges {
        adj.entry(edge.from.as_str())
            .or_default()
            .push(edge.to.as_str());
        adj.entry(edge.to.as_str())
            .or_default()
            .push(edge.from.as_str());
    }

    let mut visited: BTreeSet<&str> = BTreeSet::new();
    let mut queue: VecDeque<(&str, u8)> = VecDeque::new();
    visited.insert(center);
    queue.push_back((center, 0u8));

    while let Some((cur, depth)) = queue.pop_front() {
        if depth >= max_hops {
            continue;
        }
        if let Some(neighbors) = adj.get(cur) {
            for &next in neighbors {
                if visited.insert(next) {
                    queue.push_back((next, depth + 1));
                }
            }
        }
    }
    visited.into_iter().map(str::to_owned).collect()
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

fn compute_blast_radius_nodes(graph: &TopologyGraph, anchor: &str) -> BTreeSet<String> {
    crate::state::reachable_downstream_nodes(graph, anchor)
}

fn render_hubble_l7_inspector<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let hubble = gui
        .active_cluster_state()
        .and_then(|cs| cs.hubble_flows.as_ref());

    let toolbar = row()
        .key("hubble-l7-toolbar")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            Button::new(tr(lang, "shell.refresh"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    if let Some(cid) = s.gui().active_cluster.clone() {
                        dispatch(
                            s,
                            tx,
                            GuiAction::FetchHubbleL7Flows(HubbleStreamFilter {
                                cluster_id: cid,
                                namespace: s.gui().selected_single_namespace(),
                                ..Default::default()
                            }),
                        );
                    }
                })
                .build(k)
                .key("hubble-fetch-btn"),
        )
        .child(
            Button::new(tr(lang, "hubble.start_stream"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    if let Some(cid) = s.gui().active_cluster.clone() {
                        dispatch(
                            s,
                            tx,
                            GuiAction::StartHubbleFlowStream(HubbleStreamFilter {
                                cluster_id: cid,
                                namespace: s.gui().selected_single_namespace(),
                                ..Default::default()
                            }),
                        );
                    }
                })
                .build(k)
                .key("hubble-start-stream-btn"),
        )
        .child(
            Button::new(tr(lang, "hubble.stop_stream"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::StopHubbleFlowStream);
                })
                .build(k)
                .key("hubble-stop-stream-btn"),
        )
        .child(spacer())
        .child(
            Button::new(if gui.topology_traffic_overlay {
                format!("{} ●", tr(lang, "hubble.l7_overlay"))
            } else {
                tr(lang, "hubble.l7_overlay").to_owned()
            })
            .variant(if gui.topology_traffic_overlay {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleTopologyTrafficOverlay);
            })
            .build(k),
        );

    let mut body = col().w_full().min_w(0.0).gap(10.0).child(toolbar);

    let Some(batch) = hubble else {
        return body.child(empty_state(
            tr(lang, "hubble.title"),
            "Click Refresh or Start Stream to inspect Cilium Hubble L7 HTTP/DNS/gRPC flows.",
            theme,
        ));
    };

    if !batch.service_summaries.is_empty() {
        let mut svc_grid = row().w_full().min_w(0.0).gap(8.0).flex_wrap().shrink();
        for sum in &batch.service_summaries {
            let p50 = sum
                .p50_latency_ms
                .map(|v| format!("{v:.1}ms"))
                .unwrap_or_else(|| "—".to_owned());
            let p95 = sum
                .p95_latency_ms
                .map(|v| format!("{v:.1}ms"))
                .unwrap_or_else(|| "—".to_owned());
            let p99 = sum
                .p99_latency_ms
                .map(|v| format!("{v:.1}ms"))
                .unwrap_or_else(|| "—".to_owned());
            svc_grid = svc_grid.child(
                card_shell(theme)
                    .grow(1.0)
                    .min_w(260.0)
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(6.0)
                            .flex_wrap()
                            .shrink()
                            .center_y()
                            .child(
                                text(format!(
                                    "{}/{} → {}/{}",
                                    sum.source_namespace,
                                    sum.source_workload,
                                    sum.dest_namespace,
                                    sum.dest_workload
                                ))
                                .font(theme.ty_mono_num)
                                .color(k.c.text_base)
                                .truncate()
                                .shrink()
                                .min_w(0.0),
                            )
                            .child(chip_pill(&format!("{:?}", sum.protocol), theme)),
                    )
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(6.0)
                            .flex_wrap()
                            .shrink()
                            .child(chip_pill(
                                &format!("{}: {p50}", tr(lang, "hubble.p50")),
                                theme,
                            ))
                            .child(chip_pill(
                                &format!("{}: {p95}", tr(lang, "hubble.p95")),
                                theme,
                            ))
                            .child(chip_pill(
                                &format!("{}: {p99}", tr(lang, "hubble.p99")),
                                theme,
                            ))
                            .child(status_pill(
                                &format!(
                                    "{} {:.1}%",
                                    tr(lang, "hubble.error_rate"),
                                    sum.error_rate_percent
                                ),
                                if sum.error_rate_percent >= 1.0 {
                                    theme.k8s.failed
                                } else {
                                    theme.k8s.running
                                },
                                theme,
                            ))
                            .child(chip_pill(
                                &format!(
                                    "{} fwd / {} drop",
                                    sum.forwarded_flows, sum.dropped_flows
                                ),
                                theme,
                            )),
                    ),
            );
        }
        body = body.child(svc_grid);
    }

    let mut flows_col = col().w_full().min_w(0.0).gap(6.0);
    if batch.flows.is_empty() {
        flows_col = flows_col.child(empty_state(
            "No L7 Flows Captured",
            "Start the Hubble stream or fetch recent flows to inspect per-request L7 verdicts.",
            theme,
        ));
    } else {
        let recent_flows = recent_hubble_flows(&batch.flows, 200);
        flows_col = flows_col.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(chip_pill(
                    &format!(
                        "Showing newest {} of {} flows",
                        recent_flows.len(),
                        batch.flows.len()
                    ),
                    theme,
                )),
        );
        // BUG-P5-09: Render Hubble live flow table newest-first (`.iter().rev().take(200)`)
        // so live flows never freeze on the oldest 200 ring-buffer entries.
        for (idx, fl) in recent_flows.into_iter().enumerate() {
            let (v_label, v_colors) = match fl.verdict {
                HubbleVerdict::Forwarded => {
                    (tr(lang, "hubble.verdict_forwarded"), theme.k8s.running)
                }
                HubbleVerdict::Dropped => (tr(lang, "hubble.verdict_dropped"), theme.k8s.failed),
                HubbleVerdict::Audit => (tr(lang, "hubble.verdict_audit"), theme.k8s.pending),
                HubbleVerdict::Error => ("Error", theme.k8s.failed),
                HubbleVerdict::Unknown => ("Unknown", theme.k8s.neutral),
            };
            let mut hdr_row = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(chip_pill(&format_utc_hms(fl.timestamp_epoch_ms), theme))
                .child(status_pill(v_label, v_colors, theme))
                .child(chip_pill(&format!("{:?}", fl.protocol), theme))
                .child(
                    text(format!(
                        "{}/{} → {}/{}:{}",
                        fl.source_namespace,
                        fl.source_pod,
                        fl.dest_namespace,
                        fl.dest_pod,
                        fl.dest_port
                    ))
                    .font(theme.ty_mono_num)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
                )
                .child(spacer());
            if let Some(lat) = fl.latency_ms {
                hdr_row = hdr_row.child(chip_pill(&format!("{lat:.1}ms"), theme));
            }
            let mut row_card = card_shell(theme)
                .key(format!("hubble-flow-row-{idx}"))
                .child(hdr_row);
            if let Some(summary) = &fl.l7_summary {
                row_card = row_card.child(
                    text(summary.clone())
                        .font(theme.ty_mono_code)
                        .color(if fl.is_error {
                            theme.k8s.failed.fg
                        } else {
                            k.c.text_muted
                        })
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                );
            }
            if let Some(reason) = &fl.drop_reason {
                row_card = row_card.child(
                    text(format!("Drop reason: {reason}"))
                        .font(k.ty.small)
                        .color(theme.k8s.failed.fg)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                );
            }
            flows_col = flows_col.child(row_card);
        }
    }

    col()
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(body.child(flows_col))
        .scroll_bar(k)
}

/// Hierarchical **Node Topology** view (`Region -> Zone -> Node` donuts + clickable Pod squares, `T4-36`, `T4-58`).
pub fn render_node_topology<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let mode_toggle = row()
        .gap(4.0)
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .child(
            Button::new(tr(lang, "nav.topology"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleTopologyHubbleTab(false));
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Topology));
                })
                .build(k),
        )
        .child(
            Button::new(tr(lang, "hubble.nav"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleTopologyHubbleTab(true));
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Topology));
                })
                .build(k),
        )
        .child(
            Button::new(tr(lang, "nav.node_topology"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::NodeTopology));
                })
                .build(k),
        );

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(view_header(
            tr(lang, "nav.node_topology"),
            "Cluster → Region → Availability Zone → Node Pool, Taints, GPU/DRA, CPU/Memory donuts & clickable Pods",
            Some(mode_toggle),
            theme,
        ));

    // T4-36: Bind directly to `cs.node_topology` whenever available
    if let Some(nt) = gui
        .active_cluster_state()
        .and_then(|c| c.node_topology.as_ref())
        && !nt.regions.is_empty()
    {
        content = content.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .child(chip_pill(&format!("{} nodes", nt.total_nodes), theme))
                .child(chip_pill(&format!("{} pods", nt.total_pods), theme))
                .child(chip_pill(&format!("{} GPUs", nt.total_gpus), theme))
                .child(chip_pill(
                    &format!("{} DRA devices", nt.total_dra_devices),
                    theme,
                )),
        );

        for reg in &nt.regions {
            let mut region_card = card_shell(theme).child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(
                        text(format!("REGION  {}", reg.region))
                            .font(theme.ty_overline)
                            .color(k.c.text_accent),
                    )
                    .child(chip_pill(&format!("{} zones", reg.zones.len()), theme)),
            );

            let mut zones_row = row().w_full().min_w(0.0).gap(12.0).flex_wrap().shrink();
            for z in &reg.zones {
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
                            .flex_wrap()
                            .shrink()
                            .center_y()
                            .child(
                                text(format!("ZONE  {}", z.zone))
                                    .font(theme.ty_overline)
                                    .color(k.c.text_muted),
                            )
                            .child(chip_pill(&format!("{} nodes", z.nodes.len()), theme)),
                    );

                for node_card in &z.nodes {
                    zone_box = zone_box.child(render_node_topology_card(node_card, ctx));
                }
                zones_row = zones_row.child(zone_box);
            }
            region_card = region_card.child(zones_row);
            content = content.child(region_card);
        }

        return col()
            .key("node-topology-view")
            .w_full()
            .h_full()
            .min_w(0.0)
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(content)
            .scroll_bar(k);
    }

    // Fallback when `cs.node_topology` hasn't been computed yet (still zero fabricated capacities + clickable pods)
    let nodes = gui
        .active_cluster_state()
        .and_then(|c| c.resources_by_kind.get("/v1/Node"))
        .map_or(&[][..], Vec::as_slice);
    let pods = gui
        .active_cluster_state()
        .and_then(|c| c.resources_by_kind.get("/v1/Pod"))
        .map_or(&[][..], Vec::as_slice);

    if nodes.is_empty() {
        return content.child(empty_state(
            "No Nodes Discovered",
            "Connect to a cluster to inspect Node zones, conditions, and allocatable capacity.",
            theme,
        ));
    }

    // Pre-bucket pods by node_name once in O(Pods) instead of O(Nodes * Pods) scans.
    let mut pods_by_node: HashMap<&str, Vec<&ResourceRecord>> = HashMap::with_capacity(nodes.len());
    for pod in pods {
        if let Some(nn) = pod.node_name.as_deref() {
            pods_by_node.entry(nn).or_default().push(pod);
        }
    }

    let mut regions: BTreeMap<String, BTreeMap<String, Vec<&ResourceRecord>>> = BTreeMap::new();
    for node in nodes {
        let region = node
            .labels
            .get("topology.kubernetes.io/region")
            .or_else(|| node.labels.get("failure-domain.beta.kubernetes.io/region"))
            .cloned()
            .unwrap_or_else(|| "default-region".to_owned());
        let zone = node
            .labels
            .get("topology.kubernetes.io/zone")
            .or_else(|| node.labels.get("failure-domain.beta.kubernetes.io/zone"))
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
                .flex_wrap()
                .shrink()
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
                let node_pods: &[&ResourceRecord] = pods_by_node
                    .get(node.key.name.as_str())
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);

                let cpu_alloc = node.cpu_limit_m.unwrap_or(0);
                let cpu_used = node.cpu_usage_m.or(node.cpu_request_m);
                let cpu_pct = match (cpu_used, cpu_alloc) {
                    (Some(u), a) if a > 0 => (u as f32 / a as f32).clamp(0.0, 1.0),
                    _ => 0.0,
                };
                let mem_alloc = node.mem_limit_bytes.unwrap_or(0);
                let mem_used = node.mem_usage_bytes.or(node.mem_request_bytes);
                let mem_pct = match (mem_used, mem_alloc) {
                    (Some(u), a) if a > 0 => (u as f64 / a as f64).clamp(0.0, 1.0) as f32,
                    _ => 0.0,
                };

                let mut pod_squares = row().w_full().min_w(0.0).gap(3.0).flex_wrap().shrink();
                if node_pods.is_empty() {
                    pod_squares = pod_squares.child(
                        text("No pods assigned")
                            .font(k.ty.small)
                            .color(k.c.text_faint),
                    );
                } else {
                    const MAX_NODE_POD_SQUARES: usize = 48;
                    for &p in node_pods.iter().take(MAX_NODE_POD_SQUARES) {
                        let p_key = p.key.clone();
                        let sq_col = health_dot_color(p.health, theme);
                        pod_squares = pod_squares.child(
                            el().key(format!("node-pod-sq-{}", p.key.uid.0))
                                .role("button")
                                .label(format!("Pod {} ({})", p.key.name, p.status_phase))
                                .size(11.0, 11.0)
                                .radius(2.5)
                                .fill(sq_col)
                                .on_press(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::OpenInspector {
                                            key: p_key.clone(),
                                            tab: InspectorTab::Overview,
                                        },
                                    );
                                }),
                        );
                    }
                    if node_pods.len() > MAX_NODE_POD_SQUARES {
                        pod_squares = pod_squares.child(chip_pill(
                            &format!("+{} more", node_pods.len() - MAX_NODE_POD_SQUARES),
                            theme,
                        ));
                    }
                }

                let role = node
                    .labels
                    .keys()
                    .find_map(|k_lbl| k_lbl.strip_prefix("node-role.kubernetes.io/"))
                    .or_else(|| node.labels.get("kubernetes.io/role").map(String::as_str))
                    .or_else(|| node.extra_columns.get("Roles").map(String::as_str))
                    .or_else(|| node.extra_columns.get("roles").map(String::as_str))
                    .unwrap_or("worker")
                    .to_owned();

                let cpu_sub = if cpu_alloc > 0 {
                    format!(
                        "{}/{}",
                        cpu_used
                            .map(|u| format_millicores(lang, u))
                            .unwrap_or_else(|| "N/A".to_owned()),
                        format_millicores(lang, cpu_alloc)
                    )
                } else {
                    "N/A".to_owned()
                };
                let mem_sub = if mem_alloc > 0 {
                    format!(
                        "{}/{}",
                        mem_used
                            .map(|u| format_bytes(lang, u))
                            .unwrap_or_else(|| "N/A".to_owned()),
                        format_bytes(lang, mem_alloc)
                    )
                } else {
                    "N/A".to_owned()
                };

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
                        .on_press(move |s: &mut S, tx: &mut Tx| {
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
                                .flex_wrap()
                                .shrink()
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
                                                    text(if cpu_alloc > 0 && cpu_used.is_some() {
                                                        format!("CPU {:.0}%", cpu_pct * 100.0)
                                                    } else {
                                                        "CPU N/A".to_owned()
                                                    })
                                                    .font(k.ty.small_medium)
                                                    .color(k.c.text_base),
                                                )
                                                .child(
                                                    text(cpu_sub)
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
                                                    text(if mem_alloc > 0 && mem_used.is_some() {
                                                        format!("MEM {:.0}%", mem_pct * 100.0)
                                                    } else {
                                                        "MEM N/A".to_owned()
                                                    })
                                                    .font(k.ty.small_medium)
                                                    .color(k.c.text_base),
                                                )
                                                .child(
                                                    text(mem_sub)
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

fn render_node_topology_card<S: GuiHost>(
    node: &NodeTopologyCard,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let nav_key = node.key.clone();
    let colors = theme.status_colors(&node.status, node.health);

    let cpu_ratio = node
        .cpu
        .actual_ratio
        .unwrap_or(node.cpu.requested_ratio)
        .clamp(0.0, 1.0);
    let mem_ratio = node
        .memory
        .actual_ratio
        .unwrap_or(node.memory.requested_ratio)
        .clamp(0.0, 1.0);

    let cpu_label = if node.cpu.allocatable == 0 {
        "CPU N/A".to_owned()
    } else if let Some(act) = node.cpu.actual_ratio {
        format!("CPU {:.0}%", (act * 100.0).clamp(0.0, 999.0))
    } else {
        format!(
            "CPU req {:.0}%",
            (node.cpu.requested_ratio * 100.0).clamp(0.0, 999.0)
        )
    };
    let cpu_sub = if node.cpu.allocatable == 0 {
        "N/A".to_owned()
    } else {
        let used = node.cpu.actual.unwrap_or(node.cpu.requested);
        format!(
            "{}/{}",
            format_millicores(lang, used),
            format_millicores(lang, node.cpu.allocatable)
        )
    };

    let mem_label = if node.memory.allocatable == 0 {
        "MEM N/A".to_owned()
    } else if let Some(act) = node.memory.actual_ratio {
        format!("MEM {:.0}%", (act * 100.0).clamp(0.0, 999.0))
    } else {
        format!(
            "MEM req {:.0}%",
            (node.memory.requested_ratio * 100.0).clamp(0.0, 999.0)
        )
    };
    let mem_sub = if node.memory.allocatable == 0 {
        "N/A".to_owned()
    } else {
        let used = node.memory.actual.unwrap_or(node.memory.requested);
        format!(
            "{}/{}",
            format_bytes(lang, used),
            format_bytes(lang, node.memory.allocatable)
        )
    };

    let mut meta_pills = row()
        .w_full()
        .min_w(0.0)
        .gap(4.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(chip_pill(&format!("pool:{}", node.node_pool), theme));

    for r in &node.roles {
        meta_pills = meta_pills.child(chip_pill(r, theme));
    }
    if !node.schedulable {
        meta_pills = meta_pills.child(status_pill("SchedulingDisabled", theme.k8s.pending, theme));
    }
    if node.gpu_allocatable > 0 {
        meta_pills = meta_pills.child(chip_pill(
            &format!("GPU {}/{}", node.gpu_requested, node.gpu_allocatable),
            theme,
        ));
    }
    if node.dra_devices > 0 || node.dra_slices > 0 {
        meta_pills = meta_pills.child(chip_pill(
            &format!("DRA {} ({} slices)", node.dra_devices, node.dra_slices),
            theme,
        ));
    }
    for taint in &node.taints {
        meta_pills = meta_pills.child(status_pill(taint, theme.k8s.pending, theme));
    }

    let mut pod_squares = row().w_full().min_w(0.0).gap(3.0).flex_wrap().shrink();
    if node.pods.is_empty() {
        pod_squares = pod_squares.child(
            text("No pods assigned")
                .font(k.ty.small)
                .color(k.c.text_faint),
        );
    } else {
        for p in &node.pods {
            let p_key = p.key.clone();
            let sq_col = health_dot_color(p.health, theme);
            pod_squares = pod_squares.child(
                el().key(format!("nt-pod-sq-{}", p.key.uid.0))
                    .role("button")
                    .label(format!("Pod {} ({})", p.key.name, p.status))
                    .size(11.0, 11.0)
                    .radius(2.5)
                    .fill(sq_col)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::OpenInspector {
                                key: p_key.clone(),
                                tab: InspectorTab::Overview,
                            },
                        );
                    }),
            );
        }
    }

    col()
        .key(format!("nt-node-card-{}", node.node_name))
        .role("button")
        .label(format!(
            "{}: {}",
            tr(lang, "a11y.topology_node"),
            node.node_name
        ))
        .w_full()
        .min_w(0.0)
        .padding(10.0)
        .gap(8.0)
        .radius(8.0)
        .fill(k.c.layer_01)
        .border(1.0, colors.border)
        .on_press(move |s: &mut S, tx: &mut Tx| {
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
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(node.node_name.clone())
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(status_pill(&node.status, colors, theme)),
        )
        .child(meta_pills)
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
                            ProgressCircle::new(cpu_ratio)
                                .size(30.0)
                                .label("CPU usage")
                                .build(k),
                        )
                        .child(
                            col()
                                .child(text(cpu_label).font(k.ty.small_medium).color(k.c.text_base))
                                .child(text(cpu_sub).font(theme.ty_overline).color(k.c.text_muted)),
                        ),
                )
                .child(
                    row()
                        .gap(6.0)
                        .center_y()
                        .child(
                            ProgressCircle::new(mem_ratio)
                                .size(30.0)
                                .label("Memory usage")
                                .build(k),
                        )
                        .child(
                            col()
                                .child(text(mem_label).font(k.ty.small_medium).color(k.c.text_base))
                                .child(text(mem_sub).font(theme.ty_overline).color(k.c.text_muted)),
                        ),
                ),
        )
        .child(
            col()
                .w_full()
                .min_w(0.0)
                .gap(4.0)
                .child(
                    text(format!(
                        "Pods ({}/{})",
                        node.pods.len(),
                        node.pods_ratio.allocatable
                    ))
                    .font(theme.ty_overline)
                    .color(k.c.text_faint),
                )
                .child(pod_squares),
        )
}

/// Returns up to `limit` newest Hubble flow records in reverse chronological order (`BUG-P5-09`).
#[must_use]
fn recent_hubble_flows(
    flows: &[clustivo_types::HubbleFlowRecord],
    limit: usize,
) -> Vec<&clustivo_types::HubbleFlowRecord> {
    flows.iter().rev().take(limit).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::{
        ClusterId, HubbleFlowRecord, ObjectKey, ResourceCategory, ResourceKindRef, ResourceUid,
        TopologyEdge, TopologyNode,
    };

    fn dummy_node(id: &str) -> TopologyNode {
        TopologyNode {
            id: id.to_owned(),
            key: ObjectKey {
                cluster_id: ClusterId::new("c1"),
                kind: ResourceKindRef {
                    group: String::new(),
                    version: "v1".to_owned(),
                    kind: "Pod".to_owned(),
                    plural: "pods".to_owned(),
                    namespaced: true,
                    short_names: Vec::new(),
                    category: ResourceCategory::Workloads,
                },
                namespace: Some("default".to_owned()),
                name: id.to_owned(),
                uid: ResourceUid::new(format!("uid-{id}")),
            },
            health: HealthLevel::Healthy,
            x: 0.0,
            y: 0.0,
            w: 180.0,
            h: 64.0,
            badges: Vec::new(),
            in_blast_radius: false,
            group_id: None,
        }
    }

    #[test]
    fn hubble_flows_render_newest_200_first_bug_p5_09() {
        let flows: Vec<HubbleFlowRecord> = (0..260_i64)
            .map(|i| HubbleFlowRecord {
                timestamp_epoch_ms: 1_700_000_000_000 + i * 1_000,
                source_pod: format!("pod-{i}"),
                ..Default::default()
            })
            .collect();
        let visible = recent_hubble_flows(&flows, 200);
        assert_eq!(visible.len(), 200);
        assert_eq!(visible[0].source_pod, "pod-259");
        assert_eq!(visible[199].source_pod, "pod-60");
    }

    #[test]
    fn blast_radius_follows_directed_downstream_only_bug_02() {
        let graph = TopologyGraph {
            cluster_id: ClusterId::new("c1"),
            nodes: vec![
                dummy_node("deploy"),
                dummy_node("rs"),
                dummy_node("pod"),
                dummy_node("unrelated-upstream"),
            ],
            edges: vec![
                TopologyEdge {
                    from: "deploy".to_owned(),
                    to: "rs".to_owned(),
                    relation: TopologyRelationKind::Owner,
                    label: None,
                },
                TopologyEdge {
                    from: "rs".to_owned(),
                    to: "pod".to_owned(),
                    relation: TopologyRelationKind::Owner,
                    label: None,
                },
                TopologyEdge {
                    from: "unrelated-upstream".to_owned(),
                    to: "deploy".to_owned(),
                    relation: TopologyRelationKind::Owner,
                    label: None,
                },
            ],
            groups: Vec::new(),
            ..Default::default()
        };
        let impacted = compute_blast_radius_nodes(&graph, "rs");
        assert!(impacted.contains("rs"));
        assert!(impacted.contains("pod"));
        assert!(
            !impacted.contains("deploy"),
            "Owner upstream parent must not be included in downstream blast radius"
        );
        assert!(!impacted.contains("unrelated-upstream"));
    }
}

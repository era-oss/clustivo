//! 4-Layout Resource Topology Map & Node Topology views (Track F upgradeable module).

use clustivo_i18n::tr;
use clustivo_types::TopologyLayoutKind;
use rune::{El, ScrollSpec, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar};

use crate::host::GuiHost;
use crate::state::{GuiAction, InspectorTab};
use crate::views::{ViewRenderCtx, card_shell, chip_pill, empty_state, status_pill, view_header};

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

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

    let mut layout_btns = row().gap(6.0).flex_wrap().shrink().min_w(0.0);
    for (lk, label) in layouts {
        let active = gui.topology_layout == lk;
        layout_btns = layout_btns.child(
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

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(view_header(
            tr(lang, "nav.topology"),
            "OwnerReferences, Selector, Ingress/Gateway, Mount & NetworkPolicy graph",
            Some(layout_btns),
            theme,
        ));

    let Some(graph) = gui.active_cluster_state().and_then(|c| c.topology.as_ref()) else {
        return content.child(empty_state(
            "Topology Not Built Yet",
            "Select a layout above to build the cluster relationship graph.",
            theme,
        ));
    };

    if let Some(banner) = &graph.fallback_banner {
        content = content.child(
            row()
                .w_full()
                .padding(8.0)
                .radius(6.0)
                .fill(theme.k8s.pending.bg)
                .border(1.0, theme.k8s.pending.border)
                .child(
                    text(banner.clone())
                        .font(k.ty.small)
                        .color(theme.k8s.pending.fg)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        );
    }

    let mut node_grid = row().w_full().min_w(0.0).gap(10.0).flex_wrap();
    for node in graph.nodes.iter().take(36) {
        let nav_key = node.key.clone();
        let colors = theme.status_colors(&node.key.kind.kind, node.health);
        let mut card = col()
            .w(210.0)
            .min_w(160.0)
            .padding(10.0)
            .gap(4.0)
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
            .child(status_pill(&node.key.kind.kind, colors, theme))
            .child(
                text(node.key.name.clone())
                    .font(theme.ty_mono_num)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            );
        if let Some(ns) = &node.key.namespace {
            card = card.child(text(ns.clone()).font(k.ty.small).color(k.c.text_muted));
        }
        node_grid = node_grid.child(card);
    }

    content = content
        .child(
            row()
                .gap(8.0)
                .flex_wrap()
                .child(chip_pill(&format!("{} nodes", graph.nodes.len()), theme))
                .child(chip_pill(&format!("{} edges", graph.edges.len()), theme))
                .child(chip_pill(&format!("{} groups", graph.groups.len()), theme)),
        )
        .child(node_grid);

    col()
        .key("topology-view")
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

pub fn render_node_topology<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;

    let nodes = gui
        .active_cluster_state()
        .and_then(|c| c.resources_by_kind.get("/v1/Node"))
        .map_or(&[][..], Vec::as_slice);

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(view_header(
            "Node Topology",
            "Cluster -> Region -> Availability Zone -> Nodes & Allocatable capacity",
            None,
            theme,
        ));

    if nodes.is_empty() {
        return content.child(empty_state(
            "No Nodes Discovered",
            "Connect to a cluster to inspect Node zones, conditions, and allocatable capacity.",
            theme,
        ));
    }

    let mut grid = row().w_full().min_w(0.0).gap(10.0).flex_wrap();
    for node in nodes {
        let nav_key = node.key.clone();
        let zone = node
            .labels
            .get("topology.kubernetes.io/zone")
            .cloned()
            .unwrap_or_else(|| "default-zone".to_owned());
        let colors = theme.status_colors(&node.status_phase, node.health);
        grid = grid.child(
            card_shell(theme)
                .w(260.0)
                .min_w(200.0)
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
                        .child(status_pill(&node.status_phase, colors, theme)),
                )
                .child(chip_pill(&format!("zone: {zone}"), theme)),
        );
    }

    content = content.child(grid);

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

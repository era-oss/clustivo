//! High-Density Pod/Node Tile Heatmap route hook (`F-11.6`).
//! Initial functional tile view provided by Track R1-E1; expanded with grouping & coloring controls in Track R1-E2.

use clustivo_i18n::tr;
use rune::{El, ScrollSpec, Tx, col, row, text};
use rune_kit::ScrollBar;

use crate::host::GuiHost;
use crate::state::{GuiAction, InspectorTab, effective_status_label};
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, h_divider, health_dot_color, view_header,
};

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let pods = gui
        .active_cluster_state()
        .and_then(|cs| cs.resources_by_kind.get("/v1/Pod"))
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let header = view_header(
        tr(lang, "heatmap.title"),
        &format!("{} pods visualized by live health status", pods.len()),
        None,
        theme,
    );

    let grid = if pods.is_empty() {
        empty_state(
            "No Pods Loaded",
            "Connect to a cluster to visualize Pod & Node tiles.",
            theme,
        )
    } else {
        let mut tiles = row().w_full().min_w(0.0).gap(6.0).flex_wrap();
        for pod in pods.iter().take(200) {
            let dot = health_dot_color(pod.health, theme);
            let key_click = pod.key.clone();
            tiles = tiles.child(
                col()
                    .role("button")
                    .label(pod.key.name.clone())
                    .w(156.0)
                    .padding(8.0)
                    .gap(4.0)
                    .radius(6.0)
                    .fill(dot.alpha(0.14))
                    .border(1.0, dot.alpha(0.45))
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::OpenInspector {
                                key: key_click.clone(),
                                tab: InspectorTab::Overview,
                            },
                        );
                    })
                    .child(
                        text(pod.key.name.clone())
                            .font(theme.ty_mono_num)
                            .color(k.c.text_base)
                            .truncate()
                            .w_full()
                            .min_w(0.0),
                    )
                    .child(
                        row()
                            .gap(4.0)
                            .center_y()
                            .child(chip_pill(&effective_status_label(pod), theme)),
                    ),
            );
        }
        card_shell(theme).child(tiles)
    };

    let body = col()
        .w_full()
        .min_w(0.0)
        .padding(14.0)
        .gap(12.0)
        .child(header)
        .child(h_divider(k.c.border_weak))
        .child(grid);

    col()
        .key("heatmap-view")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(body)
        .scroll_bar(k)
}

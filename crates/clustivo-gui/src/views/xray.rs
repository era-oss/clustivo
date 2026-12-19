//! XRay OwnerReferences & Reference Tree view (Track F upgradeable module).

use clustivo_i18n::tr;
use clustivo_types::XRayTreeNode;
use rune::{El, ScrollSpec, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar};

use crate::host::GuiHost;
use crate::state::{GuiAction, InspectorTab};
use crate::views::{ViewRenderCtx, empty_state, status_pill, view_header};

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let refresh_btn = Button::new(tr(lang, "shell.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshXRay);
        })
        .build(k);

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
            "Recursive ownerReferences and workload dependency hierarchy",
            Some(refresh_btn),
            theme,
        ));

    if roots.is_empty() {
        return content.child(empty_state(
            "XRay Tree Empty",
            "Click Refresh or press `:xray` to build the resource ownership tree.",
            theme,
        ));
    }

    for node in roots {
        content = content.child(render_node(node, 0, ctx));
    }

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

fn render_node<S: GuiHost>(node: &XRayTreeNode, depth: usize, ctx: &ViewRenderCtx<'_, S>) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let nav_key = node.key.clone();
    let colors = theme.status_colors(&node.status, node.health);
    let indent = (depth as f32 * 18.0).min(126.0);

    let mut branch = col().w_full().min_w(0.0).gap(4.0).child(
        row()
            .w_full()
            .min_w(0.0)
            .pl(indent + 8.0)
            .pr(8.0)
            .py(5.0)
            .gap(8.0)
            .center_y()
            .radius(6.0)
            .fill(k.c.layer_01)
            .border(1.0, k.c.border_muted)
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
                text(node.label.clone())
                    .font(theme.ty_mono_num)
                    .color(k.c.text_base)
                    .truncate()
                    .grow(1.0)
                    .min_w(0.0),
            )
            .child(status_pill(&node.status, colors, theme)),
    );

    for child in &node.children {
        branch = branch.child(render_node(child, depth + 1, ctx));
    }
    branch
}
